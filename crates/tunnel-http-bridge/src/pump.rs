//! Streaming a local HTTP body into BODY records under byte credit, and the
//! explicit phase of the opposite hand-off: a receiving pump delivering a
//! decoded direction to its local body ([`Delivery`]).

use std::pin::Pin;
use std::task::Poll;

use bytes::Bytes;
use http_body::Body;
use tunnel_http_forward::{
    END_RECORD, HttpErrorCode, RECORD_HEADER_LEN, RecordKind, encode_record,
};
use tunnel_protocol::HEADER_LEN;

use crate::body::BodySender;
use crate::body_zstd::Encoder;
use crate::exchange::Exchange;
use crate::progress::{self, BudgetClock, ProgressKind, WaitMark};
use crate::stream::SendError;

/// The most a TLS record carries.
const TLS_RECORD_LEN: usize = 16 * 1024;
/// The header of a client's WebSocket message shorter than 64 KiB: opcode,
/// lengths and mask.  A relay's has no mask and is shorter.
const WEBSOCKET_HEADER_LEN: usize = 8;
/// The most body bytes in one plain record.  Its frame, sent as a WebSocket
/// message, then fills four TLS records.  The largest record there is needs a
/// fifth for its last 78 bytes, and that one costs a write on this side and a
/// read and a wake-up on the other.
pub(crate) const BODY_CHUNK_LEN: usize =
    4 * TLS_RECORD_LEN - WEBSOCKET_HEADER_LEN - HEADER_LEN - RECORD_HEADER_LEN;

/// Why a pump stopped early.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PumpError {
    /// The exchange was already stopped by another failure.
    Stopped,
    /// The local body was invalid or failed.
    Source(HttpErrorCode),
    /// The outbound stream is gone.
    Sink(HttpErrorCode),
    /// A transport progress budget expired (`HTTP_DEADLINE_EXCEEDED`).
    Progress(ProgressKind),
}

/// Queue bytes on the exchange's outbound direction, abandoning the wait as
/// soon as the exchange stops.  A send blocked on output credit for longer
/// than the credit-stall budget (not counting this endpoint's recorded
/// freeze) fails; each completed send starts a fresh stall clock.
pub(crate) async fn send(exchange: &Exchange, data: Bytes) -> Result<(), PumpError> {
    if exchange.is_stopped() {
        return Err(PumpError::Stopped);
    }
    match exchange.peer.try_send_data(data) {
        Ok(None) => Ok(()),
        Ok(Some(data)) => send_waiting(exchange, data).await,
        Err(SendError::Terminated) => Err(PumpError::Stopped),
        Err(SendError::Closed) => Err(PumpError::Sink(HttpErrorCode::StreamInterrupted)),
    }
}

/// Await one DATA send after the synchronous queue/credit fast path could not
/// accept it.  Keeping this slow path separate means ordinary body chunks do
/// not construct a progress clock or a `select!` future when credit is ready.
async fn send_waiting(exchange: &Exchange, data: Bytes) -> Result<(), PumpError> {
    let mut stall = BudgetClock::new(ProgressKind::CreditStall, &exchange.budgets);
    stall.arm();
    let mark = WaitMark::now(&exchange.pause);
    tokio::select! {
        biased;
        () = exchange.stopped() => Err(PumpError::Stopped),
        result = exchange.peer.send_data(data) => match result {
            Ok(()) => Ok(()),
            Err(SendError::Terminated) => Err(PumpError::Stopped),
            Err(SendError::Closed) => Err(PumpError::Sink(HttpErrorCode::StreamInterrupted)),
        },
        kind = progress::expired([stall], mark, exchange.pause.clone()) => {
            Err(PumpError::Progress(kind))
        }
    }
}

/// Put header and payload in one bounded allocation. Both owner actors can
/// transfer this allocation to replay. Splits at smaller credit windows are
/// still handled by the queue and carry no record semantics.
///
/// With an encoder, a chunk that compresses goes out as several records in
/// one buffer, which is still one write and never longer than the plain one.
async fn send_body_records(
    exchange: &Exchange,
    encoder: &mut Option<Encoder>,
    data: Bytes,
) -> Result<(), PumpError> {
    for (index, chunk) in data.chunks(BODY_CHUNK_LEN).enumerate() {
        // next_frame charged the first chunk. A single large body frame
        // can otherwise keep this pump busy for many ready queue writes.
        if index != 0 {
            tokio::task::consume_budget().await;
        }
        if let Some(encoder) = encoder
            && let Some(records) = encoder.encode(exchange, chunk).await?
        {
            send(exchange, records).await?;
            continue;
        }
        let mut record = Vec::new();
        encode_record(RecordKind::Body, chunk, &mut record)
            .map_err(|_| PumpError::Source(HttpErrorCode::BadRecord))?;
        send(exchange, Bytes::from(record)).await?;
    }
    Ok(())
}

/// The longest head and body that leave together. A body still waiting for
/// the answer to a compression offer never waits this early.
const TOGETHER_LEN: usize = 8 * 1024;

/// What a direction sends first, and where [`pump_body`] goes on from there.
pub(crate) struct Opening {
    /// The head record, and behind it whatever part of a small message was
    /// there already: its whole body, and END.
    pub(crate) lead: Bytes,
    rest: Rest,
}

/// The state of a body behind its [`Opening`].
#[derive(Default)]
pub(crate) struct Rest {
    /// Read from the body, but not part of the lead.
    next: Option<Option<Result<http_body::Frame<Bytes>, ()>>>,
    sent: u64,
    ended: bool,
}

impl Opening {
    pub(crate) fn into_parts(self) -> (Bytes, Rest) {
        (self.lead, self.rest)
    }

    /// A short message is one DATA frame this way instead of three. Nothing
    /// waits for a body: one that is not there yet gets a single turn of the
    /// scheduler, in which hyper hands over what it has already read. A body
    /// that fails, or breaks its length, still fails behind its head.
    pub(crate) async fn gather<B>(
        exchange: &Exchange,
        head: Bytes,
        mut body: Pin<&mut B>,
        declared: Option<u64>,
        limit: u64,
        encoder: &mut Option<Encoder>,
    ) -> Result<Self, PumpError>
    where
        B: Body<Data = Bytes>,
    {
        let mut rest = Rest::default();
        let room = TOGETHER_LEN.min(exchange.peer.capacity());
        let whole =
            |len: usize| head.len() + len + 2 * RECORD_HEADER_LEN <= room && len as u64 <= limit;
        let short = declared
            .and_then(|declared| usize::try_from(declared).ok())
            .is_some_and(whole);
        if !short {
            return Ok(Self { lead: head, rest });
        }
        let mut lead;
        if !body.is_end_stream() {
            rest.next = match ready_frame(body.as_mut()).await {
                None => {
                    tokio::task::yield_now().await;
                    ready_frame(body.as_mut()).await
                }
                there => there,
            };
            let data = match &rest.next {
                Some(Some(Ok(frame))) => frame.data_ref(),
                _ => None,
            };
            let Some(data) = data.filter(|data| Some(data.len() as u64) == declared) else {
                return Ok(Self { lead: head, rest });
            };
            lead = Vec::from(head);
            let records = match encoder {
                Some(encoder) if !data.is_empty() => encoder.encode(exchange, data).await?,
                _ => None,
            };
            match records {
                // An empty frame is no record.
                _ if data.is_empty() => {}
                Some(records) => lead.extend_from_slice(&records),
                None => encode_record(RecordKind::Body, data, &mut lead)
                    .map_err(|_| PumpError::Source(HttpErrorCode::BadRecord))?,
            }
            rest.sent = data.len() as u64;
            rest.next = None;
        } else if declared == Some(0) {
            lead = Vec::from(head);
        } else {
            // It ends short of its length.
            return Ok(Self { lead: head, rest });
        }
        // Without this the body may yet turn out to have trailers.
        if body.is_end_stream() {
            lead.extend_from_slice(&END_RECORD);
            rest.ended = true;
        }
        Ok(Self {
            lead: Bytes::from(lead),
            rest,
        })
    }
}

/// The next frame, if the body has it now.
async fn ready_frame<B>(
    mut body: Pin<&mut B>,
) -> Option<Option<Result<http_body::Frame<Bytes>, ()>>>
where
    B: Body<Data = Bytes>,
{
    let mut next = std::pin::pin!(next_frame(body.as_mut()));
    std::future::poll_fn(|cx| {
        Poll::Ready(match next.as_mut().poll(cx) {
            Poll::Ready(frame) => Some(frame),
            Poll::Pending => None,
        })
    })
    .await
}

/// Pump a local body to END and FIN.  One body frame is held at a time, and
/// the next is polled only after the previous one fit the outbound credit.
/// The declared length is checked on every chunk (long) and at the end
/// (short); discovered non-empty trailers fail the direction.
pub(crate) async fn pump_body<B>(
    exchange: &Exchange,
    mut body: Pin<&mut B>,
    declared: Option<u64>,
    limit: u64,
    mut encoder: Option<Encoder>,
    Rest {
        mut next,
        mut sent,
        ended,
    }: Rest,
) -> Result<(), PumpError>
where
    B: Body<Data = Bytes>,
{
    loop {
        let next = match next.take() {
            Some(read) => read,
            None => tokio::select! {
                biased;
                () = exchange.stopped() => return Err(PumpError::Stopped),
                next = next_frame(body.as_mut()) => next,
            },
        };
        let frame = match next {
            None => break,
            Some(Err(_)) => return Err(PumpError::Source(HttpErrorCode::StreamInterrupted)),
            Some(Ok(frame)) => frame,
        };
        let data = match frame.into_data() {
            Ok(data) => data,
            Err(frame) => {
                if frame
                    .trailers_ref()
                    .is_some_and(|trailers| !trailers.is_empty())
                {
                    return Err(PumpError::Source(HttpErrorCode::UnsupportedFeature));
                }
                continue;
            }
        };
        if data.is_empty() {
            continue;
        }
        let total = sent
            .checked_add(data.len() as u64)
            .ok_or(PumpError::Source(HttpErrorCode::BodyLimit))?;
        if declared.is_some_and(|declared| total > declared) {
            return Err(PumpError::Source(HttpErrorCode::LengthMismatch));
        }
        if total > limit {
            return Err(PumpError::Source(HttpErrorCode::BodyLimit));
        }
        sent = total;
        send_body_records(exchange, &mut encoder, data).await?;
    }
    if declared.is_some_and(|declared| declared != sent) {
        return Err(PumpError::Source(HttpErrorCode::LengthMismatch));
    }
    if !ended {
        send(exchange, Bytes::from_static(&END_RECORD)).await?;
    }
    exchange.peer.finish().map_err(|error| match error {
        SendError::Terminated => PumpError::Stopped,
        SendError::Closed => PumpError::Sink(HttpErrorCode::StreamInterrupted),
    })
}

/// Poll one frame, discarding the error value so no body error type (and no
/// message it might carry) is held or reported.
pub(crate) async fn next_frame<B>(
    mut body: Pin<&mut B>,
) -> Option<Result<http_body::Frame<Bytes>, ()>>
where
    B: Body<Data = Bytes>,
{
    // The source may always be ready (even with empty frames) and DATA
    // can use try_send throughout. Both pumps and the watchdog share a
    // task. Charge each poll so a queued RESET or deadline gets a turn.
    tokio::task::consume_budget().await;
    std::future::poll_fn(|cx| {
        body.as_mut()
            .poll_frame(cx)
            .map(|frame| frame.map(|result| result.map_err(drop)))
    })
    .await
}

/// Where a receiving pump is in handing one decoded direction to its local
/// body.  The record reader is the grammar authority (it rejects a second
/// head, a body after END, a FIN before END); this is the hand-off state the
/// pump keeps beside it, and the [`BodySender`] exists only in the phases
/// that can still use it.
#[derive(Debug)]
pub(crate) enum Delivery {
    /// No head yet: there is no body to deliver to.
    AwaitHead,
    /// The head was handed over and body bytes are delivered.  `remaining`
    /// counts the declared octets not yet received, if a length was declared
    /// and this pump tracks it.
    Body {
        sender: BodySender,
        remaining: Option<u64>,
    },
    /// The local reader dropped the body: later body bytes are still
    /// validated by the record reader, then discarded.
    Discarding,
    /// END passed; only the outer FIN may follow.  The sender is kept so the
    /// body ends cleanly only at FIN.
    AwaitFin { sender: Option<BodySender> },
    /// FIN passed and the body, if still held, ended successfully.
    Complete,
    /// The pump stopped early and the body, if still held, was failed.
    Failed,
}

/// Everything that can change a [`Delivery`].
#[derive(Debug)]
pub(crate) enum DeliveryEvent {
    /// The direction's head was decoded and its body channel built.
    Head {
        sender: BodySender,
        declared: Option<u64>,
    },
    /// Body bytes of this length were decoded.
    Body(u64),
    /// The local reader dropped the body.
    ReaderGone,
    /// The END record.
    End,
    /// The outer FIN, accepted by the record reader.
    Fin,
    /// The pump is stopping without FIN.
    Stop(HttpErrorCode),
}

/// What a transition asks the pump to do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeliveryEffect {
    /// Nothing further.
    Applied,
    /// Deliver the bytes to [`Delivery::sender`].  `last_declared` is true
    /// when they are (or follow) the last declared octet: only END and FIN
    /// may follow, so the FIN-after-END budget starts.
    Deliver { last_declared: bool },
    /// The bytes have no reader: drop them.
    Discard,
    /// Start the FIN-after-END budget.
    ArmFin,
    /// The event is not legal in this phase; nothing changed.
    Refused,
}

impl Delivery {
    /// The only place a delivery phase changes.
    pub(crate) fn transition(&mut self, event: DeliveryEvent) -> DeliveryEffect {
        let (next, effect) = match (std::mem::replace(self, Self::Failed), event) {
            (Self::AwaitHead, DeliveryEvent::Head { sender, declared }) => (
                Self::Body {
                    sender,
                    remaining: declared,
                },
                if declared == Some(0) {
                    DeliveryEffect::ArmFin
                } else {
                    DeliveryEffect::Applied
                },
            ),
            (Self::Body { sender, remaining }, DeliveryEvent::Body(len)) => {
                let remaining = remaining.map(|remaining| remaining.saturating_sub(len));
                (
                    Self::Body { sender, remaining },
                    DeliveryEffect::Deliver {
                        last_declared: remaining == Some(0),
                    },
                )
            }
            (Self::Discarding, DeliveryEvent::Body(_)) => {
                (Self::Discarding, DeliveryEffect::Discard)
            }
            (Self::Body { .. }, DeliveryEvent::ReaderGone) => {
                (Self::Discarding, DeliveryEffect::Applied)
            }
            (Self::Body { sender, .. }, DeliveryEvent::End) => (
                Self::AwaitFin {
                    sender: Some(sender),
                },
                DeliveryEffect::ArmFin,
            ),
            (Self::Discarding, DeliveryEvent::End) => {
                (Self::AwaitFin { sender: None }, DeliveryEffect::ArmFin)
            }
            (Self::AwaitFin { sender }, DeliveryEvent::Fin) => {
                if let Some(sender) = sender {
                    sender.finish();
                }
                (Self::Complete, DeliveryEffect::Applied)
            }
            // A completed delivery stays complete.
            (Self::Complete, DeliveryEvent::Stop(_)) => (Self::Complete, DeliveryEffect::Refused),
            (phase, DeliveryEvent::Stop(code)) => {
                let already = matches!(phase, Self::Failed);
                if let Self::Body { sender, .. }
                | Self::AwaitFin {
                    sender: Some(sender),
                } = phase
                {
                    sender.fail(code);
                }
                (
                    Self::Failed,
                    if already {
                        DeliveryEffect::Refused
                    } else {
                        DeliveryEffect::Applied
                    },
                )
            }
            // Dropping a refused head drops its body sender, which fails
            // that body.
            (phase, _) => (phase, DeliveryEffect::Refused),
        };
        *self = next;
        effect
    }

    /// The body to deliver to, while one is being fed.
    pub(crate) const fn sender(&self) -> Option<&BodySender> {
        match self {
            Self::Body { sender, .. } => Some(sender),
            _ => None,
        }
    }
}

/// Why a receiving pump left its frame loop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Exit {
    /// The peer's RESET or the loss of its carrier was read: nothing more
    /// can arrive.
    PeerTerminated,
    /// This endpoint stopped first; the peer's remaining frames are
    /// discarded up to its own terminal frame.
    Local,
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;

    use super::*;
    use crate::body::ChannelBody;

    #[tokio::test]
    async fn each_body_record_uses_one_handoff_and_returns_its_credit() {
        use crate::stream::{Frame, channel};
        use tunnel_http_forward::{MAX_RECORD_LEN, RecordHeader};

        let (peer, mut rx, stats) = channel(2 * MAX_RECORD_LEN);
        let exchange = Exchange::new(
            peer,
            crate::status::Execution::NotDispatched,
            crate::progress::PauseSignal::never(),
            crate::BridgeConfig::default().progress(),
        );
        let source = Bytes::from(vec![9; BODY_CHUNK_LEN + 17]);
        send_body_records(&exchange, &mut None, source)
            .await
            .unwrap();
        assert_eq!(stats.queued(), BODY_CHUNK_LEN + 17 + 2 * RECORD_HEADER_LEN);
        for len in [BODY_CHUNK_LEN, 17] {
            let Some(Frame::Data(data)) = rx.recv().await else {
                panic!("expected DATA");
            };
            let header = RecordHeader::new(RecordKind::Body, len as u32).unwrap();
            assert_eq!(data[..RECORD_HEADER_LEN], header.encode());
            assert_eq!(data[RECORD_HEADER_LEN..], vec![9; len]);
            let original = data.as_ptr();
            let owned = crate::carrier::into_payload(data);
            assert_eq!(owned.as_ptr(), original);
        }
        assert_eq!(stats.queued(), 0);
    }

    /// What a full record becomes on a WebSocket, header by header.
    #[tokio::test]
    async fn a_full_record_fills_whole_tls_records_on_a_websocket() {
        use crate::stream::{Frame, channel};
        use tunnel_http_forward::MAX_RECORD_LEN;
        use tunnel_protocol::frame::Frame as WireFrame;

        let (peer, mut rx, _) = channel(2 * MAX_RECORD_LEN);
        let exchange = Exchange::new(
            peer,
            crate::status::Execution::Dispatched,
            crate::progress::PauseSignal::never(),
            crate::BridgeConfig::default().progress(),
        );
        let source = Bytes::from(vec![9; 100_000]);
        send_body_records(&exchange, &mut None, source)
            .await
            .unwrap();
        let Some(Frame::Data(record)) = rx.recv().await else {
            panic!("expected DATA");
        };
        let frame = WireFrame::data(1, 1, 1, 1, 0, record).encode().unwrap();
        assert!(u16::try_from(frame.len()).is_ok());
        assert_eq!(WEBSOCKET_HEADER_LEN + frame.len(), 4 * TLS_RECORD_LEN);
    }

    struct Frames(std::collections::VecDeque<Result<http_body::Frame<Bytes>, ()>>);

    impl Body for Frames {
        type Data = Bytes;
        type Error = ();

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, ()>>> {
            Poll::Ready(self.0.pop_front())
        }
    }

    /// What reaches the carrier for a body in these frames, one item each.
    async fn sent(
        declared: Option<u64>,
        frames: Vec<Result<http_body::Frame<Bytes>, ()>>,
        capacity: usize,
    ) -> (Result<(), PumpError>, Vec<crate::stream::Frame>) {
        let (peer, mut rx, _) = crate::stream::channel(capacity);
        let exchange = Exchange::new(
            peer,
            crate::status::Execution::Dispatched,
            crate::progress::PauseSignal::never(),
            crate::BridgeConfig::default().progress(),
        );
        let items = tokio::spawn(async move {
            let mut items = Vec::new();
            while let Some(frame) = rx.recv().await {
                items.push(frame);
            }
            items
        });
        let mut body = std::pin::pin!(Frames(frames.into()));
        let head = Bytes::from_static(b"head");
        let opening =
            Opening::gather(&exchange, head, body.as_mut(), declared, 1 << 20, &mut None).await;
        let (lead, rest) = opening.unwrap().into_parts();
        super::send(&exchange, lead).await.unwrap();
        let result = pump_body(&exchange, body, declared, 1 << 20, None, rest).await;
        drop(exchange);
        let items = items.await.unwrap();
        (result, items)
    }

    fn data_frame(len: usize) -> Result<http_body::Frame<Bytes>, ()> {
        Ok(http_body::Frame::data(Bytes::from(vec![7; len])))
    }

    fn body_record(len: usize) -> Vec<u8> {
        let mut record = Vec::new();
        encode_record(RecordKind::Body, &vec![7; len], &mut record).unwrap();
        record
    }

    #[tokio::test]
    async fn a_short_body_leaves_with_its_head() {
        use crate::stream::Frame::{Data, Fin};
        let lead = |rest: &[u8]| Data([b"head", rest].concat().into());
        // This body only says that it has ended when it is read again.
        let (result, items) = sent(Some(100), vec![data_frame(100)], 1 << 20).await;
        assert_eq!(result, Ok(()));
        assert_eq!(
            items,
            [
                lead(&body_record(100)),
                Data(Bytes::from_static(&END_RECORD)),
                Fin
            ]
        );
        for frames in [vec![], vec![data_frame(0)]] {
            let (result, items) = sent(Some(0), frames, 1 << 20).await;
            assert_eq!(result, Ok(()));
            let bytes: Vec<u8> = items
                .iter()
                .filter_map(|item| match item {
                    Data(data) => Some(data.to_vec()),
                    _ => None,
                })
                .flatten()
                .collect();
            assert_eq!(bytes, [&b"head"[..], &END_RECORD].concat());
            assert_eq!(items.last(), Some(&Fin));
        }
    }

    /// Everything that isn't one whole short body goes out as it did before,
    /// and a body that breaks its promise fails behind its head.
    #[tokio::test]
    async fn any_other_body_follows_its_head() {
        use crate::stream::Frame::Data;
        let trailers = || {
            let mut fields = http::HeaderMap::new();
            fields.insert("x-late", http::HeaderValue::from_static("1"));
            Ok(http_body::Frame::trailers(fields))
        };
        let mismatch = Err(PumpError::Source(HttpErrorCode::LengthMismatch));
        for (label, declared, frames, capacity, expected) in [
            ("no length", None, vec![data_frame(5)], 1 << 20, Ok(())),
            (
                "in two pieces",
                Some(10),
                vec![data_frame(5), data_frame(5)],
                1 << 20,
                Ok(()),
            ),
            (
                "long",
                Some(9_000),
                vec![data_frame(9_000)],
                1 << 20,
                Ok(()),
            ),
            (
                "more than the credit",
                Some(100),
                vec![data_frame(100)],
                64,
                Ok(()),
            ),
            ("too short", Some(6), vec![data_frame(5)], 1 << 20, mismatch),
            ("too long", Some(4), vec![data_frame(5)], 1 << 20, mismatch),
            ("nothing of it", Some(4), vec![], 1 << 20, mismatch),
            (
                "failed",
                Some(4),
                vec![Err(())],
                1 << 20,
                Err(PumpError::Source(HttpErrorCode::StreamInterrupted)),
            ),
            (
                "only trailers",
                Some(4),
                vec![trailers()],
                1 << 20,
                Err(PumpError::Source(HttpErrorCode::UnsupportedFeature)),
            ),
        ] {
            let (result, items) = sent(declared, frames, capacity).await;
            assert_eq!(result, expected, "{label}");
            assert_eq!(
                items.first(),
                Some(&Data(Bytes::from_static(b"head"))),
                "{label}"
            );
        }
        // Trailers behind a whole body are found before END is promised.
        let (result, items) = sent(Some(5), vec![data_frame(5), trailers()], 1 << 20).await;
        assert_eq!(
            result,
            Err(PumpError::Source(HttpErrorCode::UnsupportedFeature))
        );
        assert_eq!(
            items,
            [Data([b"head", &body_record(5)[..]].concat().into())]
        );
    }

    #[tokio::test]
    async fn a_single_ready_frame_yields_between_records_to_cancellation() {
        use crate::stream::channel;
        use tunnel_http_forward::MAX_RECORD_LEN;

        // Give every record room. The cancellation runs on the same task
        // as soon as the pump yields, with no help from backpressure.
        const RECORDS: usize = 256;
        let (peer, _rx, stats) = channel(RECORDS * MAX_RECORD_LEN);
        let exchange = Exchange::new(
            peer,
            crate::status::Execution::Dispatched,
            crate::progress::PauseSignal::never(),
            crate::BridgeConfig::default().progress(),
        );
        let source = Bytes::from(vec![0; RECORDS * BODY_CHUNK_LEN]);
        let mut plain = None;
        let (result, ()) = tokio::join!(
            biased;
            send_body_records(&exchange, &mut plain, source),
            async {
                assert!(exchange.abort(HttpErrorCode::Cancelled).is_some());
            },
        );
        assert_eq!(result, Err(PumpError::Stopped));
        assert!((BODY_CHUNK_LEN..RECORDS * BODY_CHUNK_LEN).contains(&stats.queued()));
    }

    fn head(declared: Option<u64>) -> (DeliveryEvent, ChannelBody) {
        let (sender, body) = ChannelBody::channel(4, declared, None);
        (DeliveryEvent::Head { sender, declared }, body)
    }

    fn name(phase: &Delivery) -> &'static str {
        match phase {
            Delivery::AwaitHead => "await_head",
            Delivery::Body { .. } => "body",
            Delivery::Discarding => "discarding",
            Delivery::AwaitFin { sender: Some(_) } => "await_fin",
            Delivery::AwaitFin { sender: None } => "await_fin_discarding",
            Delivery::Complete => "complete",
            Delivery::Failed => "failed",
        }
    }

    /// Build each phase by its legal path.
    fn built(target: &str) -> (Delivery, Option<ChannelBody>) {
        let mut phase = Delivery::AwaitHead;
        if target == "await_head" {
            return (phase, None);
        }
        let (event, body) = head(None);
        phase.transition(event);
        let events: &[fn() -> DeliveryEvent] = match target {
            "body" => &[],
            "discarding" => &[|| DeliveryEvent::ReaderGone],
            "await_fin" => &[|| DeliveryEvent::End],
            "await_fin_discarding" => &[|| DeliveryEvent::ReaderGone, || DeliveryEvent::End],
            "complete" => &[|| DeliveryEvent::End, || DeliveryEvent::Fin],
            "failed" => &[|| DeliveryEvent::Stop(HttpErrorCode::Cancelled)],
            other => panic!("unknown phase {other}"),
        };
        for event in events {
            assert_ne!(phase.transition(event()), DeliveryEffect::Refused);
        }
        assert_eq!(name(&phase), target);
        (phase, Some(body))
    }

    const PHASES: [&str; 7] = [
        "await_head",
        "body",
        "discarding",
        "await_fin",
        "await_fin_discarding",
        "complete",
        "failed",
    ];

    #[tokio::test]
    async fn the_legal_path_delivers_and_ends_the_body_at_fin() {
        let mut phase = Delivery::AwaitHead;
        assert!(phase.sender().is_none());
        let (event, body) = head(Some(3));
        assert_eq!(phase.transition(event), DeliveryEffect::Applied);
        assert_eq!(
            phase.transition(DeliveryEvent::Body(2)),
            DeliveryEffect::Deliver {
                last_declared: false
            }
        );
        assert_eq!(
            phase.transition(DeliveryEvent::Body(1)),
            DeliveryEffect::Deliver {
                last_declared: true
            }
        );
        let sender = phase.sender().expect("a body is being fed");
        sender.send(Bytes::from_static(b"abc")).await.expect("send");
        assert_eq!(phase.transition(DeliveryEvent::End), DeliveryEffect::ArmFin);
        assert!(phase.sender().is_none(), "nothing is delivered after END");
        assert_eq!(
            phase.transition(DeliveryEvent::Fin),
            DeliveryEffect::Applied
        );
        assert_eq!(name(&phase), "complete");
        let collected = body.collect().await.expect("a clean end").to_bytes();
        assert_eq!(collected.as_ref(), b"abc");
    }

    #[test]
    fn a_declared_empty_body_starts_the_fin_budget_at_its_head() {
        let mut phase = Delivery::AwaitHead;
        let (event, _body) = head(Some(0));
        assert_eq!(phase.transition(event), DeliveryEffect::ArmFin);
    }

    #[tokio::test]
    async fn a_dropped_reader_discards_and_still_completes() {
        let (mut phase, _body) = built("discarding");
        assert_eq!(
            phase.transition(DeliveryEvent::Body(9)),
            DeliveryEffect::Discard
        );
        assert!(phase.sender().is_none());
        assert_eq!(phase.transition(DeliveryEvent::End), DeliveryEffect::ArmFin);
        assert_eq!(
            phase.transition(DeliveryEvent::Fin),
            DeliveryEffect::Applied
        );
        assert_eq!(name(&phase), "complete");
    }

    #[tokio::test]
    async fn stopping_fails_a_held_body_and_never_a_completed_one() {
        for start in ["body", "await_fin"] {
            let (mut phase, body) = built(start);
            assert_eq!(
                phase.transition(DeliveryEvent::Stop(HttpErrorCode::BodyLimit)),
                DeliveryEffect::Applied
            );
            assert_eq!(name(&phase), "failed");
            let error = body.expect("body").collect().await.expect_err("failed");
            assert_eq!(error.code(), HttpErrorCode::BodyLimit);
        }
        let (mut phase, body) = built("complete");
        assert_eq!(
            phase.transition(DeliveryEvent::Stop(HttpErrorCode::BodyLimit)),
            DeliveryEffect::Refused
        );
        assert_eq!(name(&phase), "complete");
        assert!(body.expect("body").collect().await.is_ok());
        for start in ["await_head", "discarding", "await_fin_discarding"] {
            let (mut phase, _body) = built(start);
            assert_eq!(
                phase.transition(DeliveryEvent::Stop(HttpErrorCode::BodyLimit)),
                DeliveryEffect::Applied
            );
            assert_eq!(name(&phase), "failed");
        }
    }

    /// Every (phase, event) pair outside the table is refused and leaves the
    /// phase where it was.
    #[tokio::test]
    async fn every_other_event_is_refused() {
        let legal: &[(&str, &str)] = &[
            ("await_head", "head"),
            ("body", "body"),
            ("body", "reader_gone"),
            ("body", "end"),
            ("discarding", "body"),
            ("discarding", "end"),
            ("await_fin", "fin"),
            ("await_fin_discarding", "fin"),
            ("await_head", "stop"),
            ("body", "stop"),
            ("discarding", "stop"),
            ("await_fin", "stop"),
            ("await_fin_discarding", "stop"),
        ];
        for start in PHASES {
            for event in ["head", "body", "reader_gone", "end", "fin", "stop"] {
                let (mut phase, _body) = built(start);
                let (head_event, _head_body) = head(None);
                let effect = phase.transition(match event {
                    "head" => head_event,
                    "body" => DeliveryEvent::Body(1),
                    "reader_gone" => DeliveryEvent::ReaderGone,
                    "end" => DeliveryEvent::End,
                    "fin" => DeliveryEvent::Fin,
                    _ => DeliveryEvent::Stop(HttpErrorCode::Cancelled),
                });
                let refused = effect == DeliveryEffect::Refused;
                assert_eq!(
                    refused,
                    !legal.contains(&(start, event)),
                    "{start} + {event} gave {effect:?}"
                );
                if refused {
                    assert_eq!(name(&phase), start, "{start} + {event}");
                }
            }
        }
    }
}
