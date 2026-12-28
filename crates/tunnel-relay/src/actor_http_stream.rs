//! Owner-actor support for `http-forward/1` logical streams (implementation
//! gates 3 and 4 of docs/http-forwarding.md).
//!
//! An HTTP stream reuses the M2 stream admission, authorization challenge,
//! sequence, replay, rotation-freeze and FORGET machinery of the consumer
//! echo stream.  It differs in these ways:
//!
//! * DATA carries raw `http-forward/1` record bytes: no length prefix, and a
//!   write resolves when its chunk is sequenced (or parks for send credit or
//!   replay capacity), not when a response record arrives.
//! * The directions are independent half-closes.  A connector FIN only ends
//!   the response direction; the owner neither marks the stream terminal nor
//!   answers it with its own FIN.  The owner's FIN is an explicit request.
//! * Received DATA stays in a per-stream buffer charged to the session
//!   budget until the reader takes it.  WINDOW_UPDATE is issued only then,
//!   so the connector can never have more unread bytes queued here than the
//!   owner's advertised window.
//! * A connector RESET is also published out of band (with whether it
//!   followed the connector's FIN), and a matching `RESULT_STATUS` detail is
//!   retained for the reader.  A close that cannot prove both directions
//!   finished emits `RESET(CANCELLED)`, never a FIN, so truncation can never
//!   look like completion.
//! * Gate 4: the owner follows the record framing of what it sequenced and
//!   what it received (headers only, never payload), publishes its rotation
//!   freeze to the exchange tasks so their progress budgets pause, captures
//!   each HTTP stream's record position when it freezes for a scheduled
//!   rotation, and sends a scoped control `CANCEL` when a local
//!   `RESET(CANCELLED)` has to wait behind that freeze.

use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tunnel_http_bridge::{Execution, PauseController, PauseSignal};
use tunnel_http_forward::{HttpErrorCode, RecordTracker, TrackerSnapshot};
use tunnel_protocol::{HttpWindow, ResultDetail, reset_reason};

#[path = "actor_http_stream_state.rs"]
mod half_close;

use self::half_close::{OnceLatch, ReceiveEvent, ReceiveHalf, SendEvent, SendHalf};
use super::*;
use crate::http_forward_diagnostics::{
    HttpForgetRecord, HttpOwnerStreamRecord, HttpRecordPosition, HttpRotationObservation,
    RelayHttpStreamSnapshot,
};

/// The OPEN operation name for an HTTP forwarding stream.
pub(crate) const HTTP_FORWARD_STREAM_OPERATION: &str = "http_forward";

/// The OPEN operation name for a filesystem 9P stream.
///
/// A separate name from `http_forward` although the two share every byte of the
/// carrier machinery: the OPEN names the adapter the connector will run, and a
/// 9P stream announced as an HTTP one would be a lie the connector's own
/// allowlist could not check.
pub(crate) const FS_STREAM_OPERATION: &str = "fs_9p";

/// A connector RESET observed by the owner, ahead of ordered delivery.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct HttpPeerReset {
    pub(crate) reason: u16,
    /// The connector's FIN preceded this RESET in sequence order.
    pub(crate) after_fin: bool,
}

/// Why the **owner actor** tore a stream down, for an ingress that has to
/// name a reason to its consumer.
///
/// This is deliberately **not** a general mirror of `close_session`'s reason
/// string.  A session is torn down for roughly thirty distinct reasons —
/// relay shutdown, an authority outage, an owner fence, a rotation or
/// recovery failure, a queue that refused a frame, a device framing fault —
/// and almost none of them mean "the device went away".  Reporting them all
/// as one thing is how a close code becomes a lie.
///
/// So only the causes an ingress can state **accurately** are carried, and
/// every other reason publishes nothing and keeps whatever close it already
/// had.  A new variant belongs here only with evidence for the claim it
/// would let an ingress make.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum StreamTeardownCause {
    /// The **device's own transport ended**.  The relay is healthy and the
    /// device it was proxying to is not, which is the one thing an ingress may
    /// report as a backend that went away.
    ///
    /// Two teardowns qualify, and they are the two halves of a single event: a
    /// connector that stops closes both of its sockets, and whichever loss the
    /// relay notices first decides the reason.  Control first is
    /// `CONTROL_CLOSED`, from `disconnect_control`.  Data first is a frame
    /// that fails to queue, which tears the session down as
    /// `REVERSE_CHANNEL_UNAVAILABLE` — but **only** with the carrier's sender
    /// actually closed.  That same reason used to be how a queue budget
    /// refusal arrived too, and a budget refusal is the relay declining to
    /// buffer while the device is fine; since M4-37 a backpressure refusal of
    /// a flow-control frame closes as `FLOW_CONTROL_UNDELIVERABLE` instead, and
    /// the sender check is kept as defence in depth.  M4-35 measured the race
    /// at 7 red in 24 gate-9 runs on the measuring host.
    DeviceGone,
}

/// One ordered read result.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum HttpRead {
    Data(Vec<u8>),
    /// The last bytes of the direction, with the FIN that was behind them.
    Last(Vec<u8>),
    Fin,
    Reset(u16),
    /// The stream is gone or was released locally.
    Closed,
}

/// The owner's record position and holdings when it froze its writer for a
/// scheduled rotation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct HttpFreezeCapture {
    pub(crate) request: TrackerSnapshot,
    pub(crate) request_fin_sequenced: bool,
    pub(crate) response: TrackerSnapshot,
    pub(crate) response_fin_received: bool,
    pub(crate) parked_bytes: usize,
    pub(crate) receive_buffered: usize,
    pub(crate) deferred_terminal: Option<&'static str>,
    pub(crate) frozen_last_emitted: u64,
}

/// Only HTTP can prove that a stale initial grant stopped dispatch.
/// The filesystem adapter shares the carrier but has no such status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StatusGrace {
    Filesystem,
    Eligible,
    Until(tokio::time::Instant),
}

/// Per-stream HTTP state on the owner.
pub(crate) struct HttpStreamState {
    /// Peer reserved the start of this stream before the owner sent OPEN.
    pub(super) reserved_open: Option<tunnel_protocol::http_open::InitialRequest>,
    /// Such a stream's OPENED has yet to come.
    pub(super) undecided: Option<super::UndecidedOpen>,
    chunks: VecDeque<Vec<u8>>,
    /// Fixed by OPEN. Credit advances by the bytes the reader consumes.
    receive_window: usize,
    /// Only for a WebSocket: whether it needs more than its first window.
    pub(super) bulk: Option<BulkMark>,
    /// What the relay's whole pool lends this stream for its wide window.
    pub(super) wide_credit: Option<OwnedSemaphorePermit>,
    buffered: usize,
    buffered_high_water: usize,
    parked_high_water: usize,
    replay_high_water: usize,
    delivered_bytes: u64,
    /// Credit released by reads but still waiting for a WINDOW_UPDATE.
    credit_owed: u64,
    #[cfg(feature = "relay-confirmation-batching")]
    pub(super) pending_ack: confirm::PendingAck,
    reader: Option<oneshot::Sender<HttpRead>>,
    /// The connector→owner half-close (FIN buffered/delivered, RESET).
    receive: ReceiveHalf,
    /// The owner→connector half-close: what was requested, what was
    /// sequenced, and whether a RESET waited behind a rotation freeze.
    send: SendHalf,
    reset_tx: watch::Sender<Option<HttpPeerReset>>,
    /// Why the owner actor tore this stream down, when it is a cause an
    /// ingress may accurately report.  See [`StreamTeardownCause`].
    terminal_tx: watch::Sender<Option<StreamTeardownCause>>,
    status_tx: watch::Sender<Option<ResultDetail>>,
    status_grace: StatusGrace,
    freeze_tx: PauseController,
    recorded: OnceLatch,
    /// Framing of the owner→device bytes actually sequenced.
    request_tracker: RecordTracker,
    /// Framing of the device→owner bytes received in order.
    response_tracker: RecordTracker,
    cancel_sent: OnceLatch,
    freeze_capture: Option<HttpFreezeCapture>,
    /// M3-22: this stream's own most recent rotation observations, newest
    /// last, at most [`STREAM_ROTATION_OBSERVATIONS`].  The relay-wide ring
    /// holds only the last 64 observations of every stream on the relay, and
    /// one rotation records one observation per HTTP stream the session still
    /// holds, so a rotation over more than 64 streams could evict a live
    /// stream's observation before any reader saw it.  Kept with the stream,
    /// it lives exactly as long as the stream and is bounded by the stream
    /// table.
    recent_observations: VecDeque<HttpRotationObservation>,
    /// M6-C190: payload-free timing and authorization counters, logged with
    /// the owner-stream record when the stream does not end with both FINs.
    pub(crate) trace: HttpStreamTrace,
}

/// M6-C190: when this owner stream was created and how its connector
/// authorization challenges were answered.  Counters and elapsed
/// milliseconds only.
#[derive(Clone, Copy, Debug)]
pub(crate) struct HttpStreamTrace {
    pub(crate) created_at: std::time::Instant,
    /// Challenges the relay started answering (sent to the catalog).
    pub(crate) challenges_started: u32,
    /// Challenges ignored because another was still in flight.
    pub(crate) challenges_ignored_in_flight: u32,
    /// Confirmations queued toward the connector.
    pub(crate) confirmations_sent: u32,
    /// Milliseconds from creation to the first confirmation.
    pub(crate) first_confirmation_ms: Option<u64>,
    /// Chunks of this stream a full writer queue parked (each counted once).
    pub(crate) writer_parks: u32,
    /// The stream's head record is parked for writer room and has already
    /// been counted, so a re-park is not counted as a new chunk.
    pub(crate) head_writer_parked: bool,
}

impl HttpStreamTrace {
    fn new() -> Self {
        Self {
            created_at: std::time::Instant::now(),
            challenges_started: 0,
            challenges_ignored_in_flight: 0,
            confirmations_sent: 0,
            first_confirmation_ms: None,
            writer_parks: 0,
            head_writer_parked: false,
        }
    }

    pub(crate) fn age_ms(&self) -> u64 {
        u64::try_from(self.created_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn note_confirmation(&mut self) {
        self.confirmations_sent = self.confirmations_sent.saturating_add(1);
        if self.first_confirmation_ms.is_none() {
            self.first_confirmation_ms = Some(self.age_ms());
        }
    }
}

/// M3-22: rotation observations retained per HTTP stream.
pub(crate) const STREAM_ROTATION_OBSERVATIONS: usize = 4;

/// Each accepted chunk needs both a retained payload and an encoded frame.
/// Only the owner actor charges the session. Until both fit, the pump owns
/// its single in-flight chunk and cannot drain any more bridge credit.
pub(super) const MAX_WRITE_CHARGE: usize =
    tunnel_protocol::MAX_PAYLOAD_LEN + tunnel_protocol::MAX_FRAME_LEN;

/// A piece of an upload waits at its own call while this much is queued for
/// the exit's data socket, so that a frame of another call has little ahead
/// of it: at 300 Mbit/s this is 7 ms (M6-C948). The exit does the same.
pub(super) const BULK_QUEUE_BYTES: usize = 256 * 1024;
/// A larger piece than this is part of an upload.
const SMALL_WRITE_BYTES: usize = 4 * 1024;

/// The most HTTP/2 streams one caller connection may open at once.
const MAX_CALLER_STREAMS: u32 = 1_024;

pub(super) enum LegacyBlock {
    Wait(Vec<CancellationToken>),
    Full,
}

/// What this relay may promise all its HTTP streams above the ordinary window
/// (`http_wide_credit_mib`), one permit for each KiB.
#[derive(Clone, Debug)]
pub(super) struct WideCredit(Arc<Semaphore>);

impl WideCredit {
    pub(super) fn new(mib: usize) -> Self {
        Self(Arc::new(Semaphore::new(
            mib.saturating_mul(1024).min(Semaphore::MAX_PERMITS),
        )))
    }

    /// The part of a window that is charged.
    pub(super) fn above_standard(window: usize) -> usize {
        window.saturating_sub(HttpWindow::Standard.bytes())
    }

    /// Hold this many bytes, or `None` when the relay has promised the rest.
    pub(super) fn take(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        let permits = u32::try_from(bytes.div_ceil(1024)).ok()?;
        self.0.clone().try_acquire_many_owned(permits).ok()
    }
}

/// What a WebSocket starts with, each way. T3 Code's apps get the end of a
/// long conversation in one message, and at 200 ms that is no slower.
const WEBSOCKET_WINDOW: usize = 256 * 1024;

/// Tells a WebSocket that carries a large transfer from one that is only
/// open. It looks at the clock once for each [`Self::BYTES`], not at each read.
#[derive(Clone, Copy, Debug)]
pub(super) struct BulkMark {
    at: std::time::Instant,
    delivered: u64,
}

impl BulkMark {
    /// Eight first windows in this time is one for each half second, so also
    /// a line with a round trip of 400 ms gets there.
    const BYTES: u64 = 8 * WEBSOCKET_WINDOW as u64;
    const WITHIN: std::time::Duration = std::time::Duration::from_secs(4);

    pub(super) fn new() -> Self {
        Self {
            at: std::time::Instant::now(),
            delivered: 0,
        }
    }

    fn passes(&mut self, delivered: u64, now: impl FnOnce() -> std::time::Instant) -> bool {
        if delivered.saturating_sub(self.delivered) < Self::BYTES {
            return false;
        }
        let now = now();
        let took = now.saturating_duration_since(self.at);
        *self = Self { at: now, delivered };
        took <= Self::WITHIN
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum HttpWindows {
    /// Older exits need enough send credit for one whole HTTP record.
    Legacy { request: usize, response: usize },
    Split {
        request: usize,
        response_pool: tunnel_http_bridge::stream::ResponseBudget,
    },
    /// An explicitly matched M2 profile.  The response pool is deliberately
    /// separate from the ordinary v1/split pool: large credits are opt-in,
    /// symmetric, and remain reserved until the stream is forgotten.
    Large {
        selected: HttpWindow,
        /// A 512 or 1024 KiB window can also use the original 20 MiB pool.
        /// Record whether both peers selected the 32 MiB pool.
        large_pool: bool,
        /// Both peers allow the 1 MiB grant to include framing room.
        framing: bool,
        response_pool: tunnel_http_bridge::stream::ResponseBudget,
    },
}

impl HttpWindows {
    pub(super) fn legacy(request: usize) -> Self {
        Self::Legacy {
            request,
            response: request.max(tunnel_http_forward::MAX_RECORD_LEN),
        }
    }

    fn request_limit(budget: &QueueBudget) -> usize {
        (budget.data_limit() / 16).min(wire::M2_INITIAL_WINDOW_BYTES)
    }

    fn needs_whole_record_headroom(request: usize) -> bool {
        request < tunnel_http_forward::MAX_RECORD_LEN
    }

    /// HTTP/2 settings are advertised before the caller selects an exit.
    /// Reserve connection credit for siblings only on relays small enough
    /// that a whole response record exceeds the request window.
    /// The long-distance pool also opts callers into its larger, separately
    /// bounded connection credit. A stream beyond the advertised count waits
    /// at the caller, while one that the router refuses does not. So only the
    /// 256-stream profile advertises more than the ordinary 100, and no more
    /// than the calls that one exit can run and keep waiting. Only the proxy
    /// route lets calls wait. Every call also needs a relay-wide permit until
    /// it waits, so the count stays within those permits too.
    pub(super) fn caller_window(
        limits: &RelayLimits,
        serves_proxy: bool,
    ) -> tunnel_transport::Http2RequestWindow {
        let budget = QueueBudget::new(limits.max_queue_bytes);
        if limits.http_window_large_pool {
            tunnel_transport::Http2RequestWindow::Distant {
                max_streams: match limits.http_open_profile {
                    crate::HttpOpenProfile::Small256 => {
                        let waiting = if serves_proxy {
                            limits.waiting_per_exit()
                        } else {
                            0
                        };
                        let streams = (crate::HTTP_OPEN_SMALL_256_STREAMS + waiting)
                            .min(limits.max_pending_operations);
                        u32::try_from(streams)
                            .unwrap_or(u32::MAX)
                            .min(MAX_CALLER_STREAMS)
                    }
                    crate::HttpOpenProfile::Standard => 100,
                },
            }
        } else if Self::needs_whole_record_headroom(Self::request_limit(&budget)) {
            tunnel_transport::Http2RequestWindow::Shared
        } else {
            tunnel_transport::Http2RequestWindow::Full
        }
    }

    pub(super) fn negotiate(budget: &QueueBudget, features: &[String]) -> Self {
        let request = Self::request_limit(budget);
        if !features
            .iter()
            .any(|f| f == tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE)
        {
            return Self::legacy(request);
        }
        let request = tunnel_protocol::HTTP_WINDOW_CAPS
            .iter()
            .find(|(feature, _)| features.iter().any(|f| f == feature))
            .map_or(request, |(_, limit)| request.min(*limit));
        // Keep at least a quarter of the data lane for request writes
        // and their replay, even when every reader stops at once.
        Self::Split {
            request,
            response_pool: tunnel_http_bridge::stream::ResponseBudget::new(
                budget.data_limit() / 4 * 3,
            ),
        }
    }

    /// Negotiate the relay's explicit M2 HTTP profile after the protocol
    /// HELLO/WELCOME capability selection.  Keeping this alongside the
    /// legacy method is intentional: old split-v1 exits retain their exact
    /// admission and reservation behavior, while the new profile cannot be
    /// selected accidentally by a Standard relay.
    #[cfg(test)]
    pub(super) fn negotiate_configured(
        budget: &QueueBudget,
        features: &[String],
        selected: HttpWindow,
    ) -> Self {
        Self::negotiate_configured_with_pool(budget, features, selected, false, false)
    }

    /// Negotiate the explicit larger aggregate pool only when the peer named
    /// its separate capability.  Keeping this as a distinct entry point lets
    /// old callers retain the 20 MiB profile even when their per-stream
    /// ceiling is 512 or 1024 KiB.
    pub(super) fn negotiate_configured_with_pool(
        budget: &QueueBudget,
        features: &[String],
        selected: HttpWindow,
        large_pool: bool,
        large_profile_256: bool,
    ) -> Self {
        let large_pool = large_pool && selected.large_pool_selected(features);
        let large_profile_256 = large_profile_256
            && tunnel_protocol::http_open::advertised_once(
                features,
                tunnel_protocol::http_open::PROFILE_256_FEATURE,
            );
        if !selected.is_standard() && selected.select(features) == selected {
            return Self::Large {
                selected,
                large_pool,
                framing: Self::framing_selected(large_pool && large_profile_256, features),
                response_pool: if large_pool {
                    if large_profile_256 {
                        tunnel_http_bridge::stream::ResponseBudget::extended_large_256()
                    } else {
                        tunnel_http_bridge::stream::ResponseBudget::extended_large()
                    }
                } else {
                    tunnel_http_bridge::stream::ResponseBudget::extended()
                },
            };
        }
        Self::negotiate(budget, features)
    }

    /// The WELCOME and the grants must agree, so both ask here.
    pub(super) fn framing_selected(small_256: bool, features: &[String]) -> bool {
        small_256
            && tunnel_protocol::http_open::advertised_once(
                features,
                tunnel_protocol::HTTP_WINDOW_FRAMING_FEATURE,
            )
    }

    /// Whether this session has selected the opt-in symmetric profile.
    pub(super) const fn is_extended(self) -> bool {
        matches!(self, Self::Large { .. })
    }

    /// Both window capabilities are required for the larger local proxy hold.
    pub(super) const fn has_large_proxy_pool(self) -> bool {
        matches!(
            self,
            Self::Large {
                selected: HttpWindow::MiB1,
                large_pool: true,
                ..
            }
        )
    }

    pub(super) fn reserve(&mut self, http: &HttpStreamState) {
        match self {
            // A single transfer can use the full window. Once a reader
            // is active, only promise one whole record to each newcomer.
            Self::Legacy { response, .. } => *response = tunnel_http_forward::MAX_RECORD_LEN,
            Self::Split { response_pool, .. } | Self::Large { response_pool, .. } => {
                response_pool.reserve(http.receive_window)
            }
        }
    }

    /// Legacy exits cannot split a response record. Reserve active grants
    /// even before any response arrives. Unacknowledged replay still counts
    /// when its reader has already closed.
    pub(super) fn legacy_block(self, session: &DeviceSession) -> Option<LegacyBlock> {
        let Self::Legacy { response, .. } = self else {
            return None;
        };
        let budget = &session.queue_budget;
        let pool = (budget.data_limit() / 4 * 3)
            .min(tunnel_http_bridge::stream::ResponseBudget::MAX_POOL_BYTES);
        let mut remaining = pool.saturating_sub(budget.used());
        let readers = session.streams.values().filter_map(|stream| {
            let http = stream.http.as_ref()?;
            (!stream.closed.is_cancelled()).then_some((http, &stream.closed))
        });
        for (http, _) in readers.clone() {
            // Buffered response bytes already appear in the queue charge.
            remaining = remaining.saturating_sub(http.receive_window.saturating_sub(http.buffered));
        }
        if remaining >= response {
            return None;
        }
        // Only collect tokens on a blocked legacy admission. Picking one
        // arbitrary stream can strand uploads behind a long-lived reader.
        let live: Vec<_> = readers.map(|(_, closed)| closed.clone()).collect();
        Some(if live.is_empty() {
            LegacyBlock::Full
        } else {
            LegacyBlock::Wait(live)
        })
    }

    /// Return (request, response) only for the new OPEN. Active streams
    /// keep the same grant for their lifetime, including across rotation.
    ///
    /// A grant is reserved while its stream lives, and a WebSocket lives for
    /// hours. With whole grants three open apps left every new transfer of
    /// their exit half a window.
    pub(super) fn for_open(self, websocket: bool) -> (usize, usize) {
        match self {
            Self::Legacy { request, response } => (request, response),
            Self::Split {
                request,
                response_pool,
            } => (request, response_pool.grant(request)),
            Self::Large {
                selected,
                framing,
                response_pool,
                ..
            } => {
                let ceiling = selected.ceiling(framing);
                let grant = response_pool.grant(if websocket {
                    ceiling.min(WEBSOCKET_WINDOW)
                } else {
                    ceiling
                });
                (grant, grant)
            }
        }
    }
}

/// The largest HTTP chunk that fits an empty data lane. At the minimum
/// configured capacity the header would put a full-sized record 64 bytes
/// over budget. Split the byte stream before the actor can see such a write.
pub(super) fn request_handoff_capacity(budget: &QueueBudget) -> usize {
    let payload = budget
        .data_limit()
        .saturating_sub(tunnel_protocol::HEADER_LEN)
        / 2;
    payload.min(tunnel_http_bridge::HANDOFF_CAPACITY)
}

/// Whether a write waits at its call: for room in the queue, or, if it is a
/// piece of an upload, for what is ahead of it. The second is a courtesy to
/// other calls and must not get a write refused, so it takes no more than
/// half of what may wait.
pub(super) fn waits(budget: &QueueBudget, len: usize) -> bool {
    let waiting = budget.usage.waiting_http_bytes.load(Ordering::Acquire);
    temporarily_full(budget, len, 0)
        || (is_behind_bulk(budget, len) && waiting + len <= most_waiting(budget) / 2)
}

fn is_behind_bulk(budget: &QueueBudget, len: usize) -> bool {
    len > SMALL_WRITE_BYTES && budget.writer_is_busy()
}

fn most_waiting(budget: &QueueBudget) -> usize {
    budget.data_limit().min(4 * 1024 * 1024)
}

pub(super) fn temporarily_full(budget: &QueueBudget, len: usize, charged: usize) -> bool {
    debug_assert!(len <= tunnel_protocol::MAX_PAYLOAD_LEN);
    let needed = len * 2 + tunnel_protocol::HEADER_LEN;
    // An impossible write must still get a hard refusal.
    len != 0
        && needed <= budget.data_limit()
        && needed
            > budget
                .data_limit()
                .saturating_sub(budget.used().saturating_sub(charged))
}

type EchoReply = oneshot::Sender<Result<Vec<u8>, EchoOutcome>>;

pub(super) enum StreamWriteReply {
    Echo(EchoReply),
    Http(oneshot::Sender<Result<HttpWrite, EchoOutcome>>),
}

impl From<EchoReply> for StreamWriteReply {
    fn from(reply: EchoReply) -> Self {
        Self::Echo(reply)
    }
}

impl StreamWriteReply {
    pub(super) fn send(self, result: Result<Vec<u8>, EchoOutcome>) -> Result<(), ()> {
        match self {
            Self::Echo(reply) => reply.send(result).map_err(drop),
            Self::Http(reply) => reply
                .send(result.map(|_| HttpWrite::Accepted))
                .map_err(drop),
        }
    }
}

pub(super) enum HttpWrite {
    Accepted,
    Waiting(Box<WaitingWrite>),
}

impl HttpWrite {
    pub(super) fn wait(
        key: SessionKey,
        operation_id: String,
        body: Vec<u8>,
        budget: QueueBudget,
        closed: CancellationToken,
    ) -> Result<Self, EchoOutcome> {
        // The bridge still holds the original byte permits and queue
        // charge. Cap that subset of the existing handoffs across the
        // device too, including on smaller configured sessions.
        let bytes = body.len();
        let limit = most_waiting(&budget);
        if budget
            .usage
            .waiting_http_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|next| *next <= limit)
            })
            .is_err()
        {
            budget.pressure().record_data_refusal();
            return Err(EchoOutcome::Failure {
                code: "RESOURCE_EXHAUSTED",
                execution: "not_dispatched",
            });
        }
        Ok(Self::Waiting(Box::new(WaitingWrite {
            key,
            operation_id,
            body,
            charge: WaitCharge { budget, bytes },
            closed,
        })))
    }
}

struct WaitCharge {
    budget: QueueBudget,
    bytes: usize,
}

impl Drop for WaitCharge {
    fn drop(&mut self) {
        self.budget
            .usage
            .waiting_http_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

pub(super) struct WaitingWrite {
    pub(super) key: SessionKey,
    pub(super) operation_id: String,
    pub(super) body: Vec<u8>,
    charge: WaitCharge,
    closed: CancellationToken,
}

impl WaitingWrite {
    pub(super) async fn writable(&self) -> bool {
        let budget = &self.charge.budget;
        loop {
            // Register first to catch a release between checking and waiting.
            let room = budget.usage.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            let len = self.body.len();
            if !temporarily_full(budget, len, 0) && !is_behind_bulk(budget, len) {
                return !self.closed.is_cancelled();
            }
            tokio::select! {
                () = self.closed.cancelled() => return false,
                () = room => {}
            }
        }
    }
}

/// The watchers an HTTP ingress task receives with its registration.
pub(crate) struct HttpStreamWatchers {
    pub(crate) peer_reset: watch::Receiver<Option<HttpPeerReset>>,
    /// Why the owner actor tore this stream down, when it is a cause an
    /// ingress may accurately report.
    pub(crate) terminal: watch::Receiver<Option<StreamTeardownCause>>,
    pub(crate) result_status: watch::Receiver<Option<ResultDetail>>,
    /// Paused while this owner's writer is frozen for rotation or recovery.
    pub(crate) freeze: PauseSignal,
}

/// The registration an HTTP ingress task receives.
pub(crate) struct HttpStreamRegistration {
    pub(crate) base: ConsumerStreamRegistration,
    pub(crate) request_handoff_capacity: usize,
    pub(crate) peer_reset: watch::Receiver<Option<HttpPeerReset>>,
    /// Why the owner actor tore this stream down, when it is a cause an
    /// ingress may accurately report.
    pub(crate) terminal: watch::Receiver<Option<StreamTeardownCause>>,
    pub(crate) result_status: watch::Receiver<Option<ResultDetail>>,
    pub(crate) freeze: PauseSignal,
    /// The OPEN carried the BODY_ZSTD marker, so both ends of this stream
    /// may send those records.
    pub(crate) body_zstd: bool,
}

/// Only a pre-dispatch decision can return a wait. The caller still
/// owns the bounded ingress slot and the untouched request body.
pub(super) enum HttpAdmission {
    Admitted(Box<HttpStreamRegistration>),
    Wait(Box<HttpAdmissionWait>),
}

pub(super) struct HttpAdmissionWait {
    /// Legacy readers signal closure individually. A busy proxy shares
    /// one lazy wake for the next actual stream retirement.
    pub(super) wake: Vec<CancellationToken>,
    pub(super) session: SessionKey,
    pub(super) consumer: AuthenticatedConsumer,
    pub(super) grant: GrantSnapshot,
    pub(super) request_id: Option<String>,
}

impl HttpAdmissionWait {
    pub(super) async fn capacity_available(&self) {
        use futures_util::StreamExt as _;

        if let [only] = self.wake.as_slice() {
            only.cancelled().await;
            return;
        }
        let mut waiting = self
            .wake
            .iter()
            .map(CancellationToken::cancelled)
            .collect::<futures_util::stream::FuturesUnordered<_>>();
        waiting.next().await;
    }
}

/// What `reset_http_stream` did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct HttpResetOutcome {
    /// The RESET was queued, deferred in order, or already present.
    pub(crate) accepted: bool,
}

/// Actor-wide HTTP bookkeeping done between commands.
#[derive(Debug, Default)]
pub(crate) struct HttpMaintenance {
    /// Earliest outstanding data-before-control deadline per session.
    pub(super) status_wakes: deadline_wake::DeadlineWakes,
    /// Exits asked to keep an opening offer fresh.
    pub(super) warm_exits: super::WarmExits<SessionKey>,
    /// Sessions whose required HTTP `CANCEL` could not be queued, collected
    /// where the send was refused and fenced after the command.
    cancel_undeliverable: Vec<(SessionKey, CancelRefusal)>,
    /// Required CANCELs that could not reach the control writer. Preserve
    /// the cause at the refusal, before session cleanup releases capacity.
    pub(super) cancel_refusals: [u64; 4],
    /// How many sessions had their HTTP streams visited to re-publish a
    /// freeze transition (a local counter for regression tests).
    pub(crate) freeze_stream_scans: u64,
    /// M6-C190: per session, the HTTP streams whose head record waits for
    /// room in that session's full writer queue, retried in stream order
    /// after every command and on the tick.  At most one entry per stream,
    /// so it is bounded by the stream tables; lookups are O(1) per session
    /// and O(log n) per stream.
    pub(crate) writer_held: IssuedMap<SessionKey, std::collections::BTreeSet<u64>>,
    /// M6-C190: chunks a full writer queue parked (each chunk counted once,
    /// however many retries it took), for the relay snapshot and metrics.
    pub(crate) writer_parks_total: u64,
    /// M6-C190 review: retries that popped a parked chunk and found the
    /// writer still full, so re-parked it.  The retry checks the writer's
    /// room before popping, so this stays near zero; it is kept to show that.
    pub(crate) writer_reparks_total: u64,
    /// One bucket per HTTP OPEN queued for the first time. A queued OPEN
    /// alone says nothing about authorization or a side effect at the exit.
    pub(super) initial_response_windows: [u64; 4],
    /// Ordinary and reserved OPENs, then reserved first DATA before OPENED.
    pub(super) openings: [u64; 3],
    /// Matched HTTP-forward OPEN refusals by fixed protocol pair class, in
    /// the order of `runtime::HTTP_OPEN_REFUSALS`.
    pub(super) open_refusals: [u64; 5],
    /// Matched slots, batches releasing at least one slot, full-journal waits.
    pub(super) reclamation: [u64; 3],
    /// Only previously unadvertised bytes on HTTP and 9P streams. Each
    /// increase counts once, when the writer first accepts the new limit.
    pub(super) delayed_credit_on_read: u64,
    pub(super) delayed_credit_on_command: u64,
    pub(super) delayed_credit_on_sweep: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CancelRefusal {
    Encoding,
    Budget,
    Full,
    Closed,
}

impl CancelRefusal {
    const fn label(self) -> &'static str {
        crate::runtime::HTTP_CANCEL_REFUSALS[self as usize]
    }
}

impl HttpMaintenance {
    /// Only exact pairs get a specific label. Several distinct refusal
    /// reasons use the same RESOURCE_EXHAUSTED code.
    pub(super) fn note_open_refusal(&mut self, code: &str, reason: &str) {
        use tunnel_protocol::open_refusal as refusal;
        let exact = |item: refusal::OpenRefusal| item.code() == code && item.reason() == reason;
        let index = if exact(refusal::AUTHORIZATION_WINDOW_EXPIRED) {
            0
        } else if exact(refusal::STREAM_LIMIT) {
            1
        } else if exact(refusal::OPEN_ADMISSION_FULL) {
            2
        } else if exact(refusal::OPEN_RETENTION_FULL) || exact(refusal::OPEN_IDEMPOTENCY_FULL) {
            3
        } else {
            4
        };
        let count = &mut self.open_refusals[index];
        *count = count.saturating_add(1);
    }

    pub(super) fn note_initial_response_window(&mut self, window: u64) {
        let index = match window {
            ..=131_072 => 0,
            262_144 => 1,
            524_288 => 2,
            1_048_576 | 1_114_112 => 3,
            _ => return,
        };
        let count = &mut self.initial_response_windows[index];
        *count = count.saturating_add(1);
    }

    pub(crate) fn note_writer_held(&mut self, key: &SessionKey, stream_id: u64) {
        if let Some(streams) = self.writer_held.get_mut(key) {
            streams.insert(stream_id);
        } else {
            self.writer_held
                .insert(key.clone(), std::collections::BTreeSet::from([stream_id]));
        }
    }

    pub(crate) fn is_writer_held(&self, key: &SessionKey, stream_id: u64) -> bool {
        self.writer_held
            .get(key)
            .is_some_and(|streams| streams.contains(&stream_id))
    }

    pub(crate) fn is_writer_held_session(&self, key: &SessionKey) -> bool {
        self.writer_held.contains_key(key)
    }

    /// Stop tracking one stream; returns whether it was tracked.
    pub(crate) fn clear_writer_held(&mut self, key: &SessionKey, stream_id: u64) -> bool {
        let Some(streams) = self.writer_held.get_mut(key) else {
            return false;
        };
        let removed = streams.remove(&stream_id);
        if streams.is_empty() {
            self.writer_held.remove(key);
        }
        removed
    }
}

/// Return the unsequenced body if a writer slot was unavailable. The
/// actor can park it on a full queue or a confirmed recovery handoff.
pub(super) enum HttpQueueError {
    WriterFull(Vec<u8>),
    WriterClosed(Vec<u8>),
    Refused(&'static str),
}

/// One raw HTTP write is bounded by one DATA payload. Reserve both charges
/// and the writer slot first, so no failed handoff can advance a sequence
/// cursor or clone the stream's retained replay and fingerprint maps (EC-030).
/// Return the ACK actually handed to the writer. An empty write sends nothing.
pub(super) fn enqueue_http_chunk(
    stream: &mut M2Stream,
    epoch: u64,
    generation: u64,
    data_tx: &mpsc::Sender<DataOutbound>,
    budget: &QueueBudget,
    body: Vec<u8>,
) -> Result<Option<u64>, HttpQueueError> {
    use HttpQueueError::{Refused, WriterFull};

    const { assert!(wire::MAX_BODY_BYTES <= tunnel_protocol::MAX_PAYLOAD_LEN) };
    if body.is_empty() {
        return Ok(None);
    }
    let sequence = stream
        .sequence
        .direction(Direction::RelayToConnector)
        .last_emitted()
        .checked_add(1)
        .ok_or(Refused("STREAM_LIMIT"))?;
    let ack = stream
        .sequence
        .direction(Direction::ConnectorToRelay)
        .recv_contiguous();
    let payload_len = body.len();
    let frame = Frame::data(
        epoch,
        generation,
        stream.sequence.stream_id(),
        sequence,
        ack,
        body,
    );
    let encoded = frame.encode().map_err(|_| Refused("FRAME_LIMIT"))?;
    let total = payload_len + encoded.len();
    if !budget.reserve_data(total) {
        budget.pressure().record_data_refusal();
        return Err(Refused("RESOURCE_EXHAUSTED"));
    }
    let permit = match data_tx.try_reserve() {
        Ok(permit) => permit,
        Err(error) => {
            budget.release(total);
            budget.pressure().record_data_refusal();
            return Err(match error {
                mpsc::error::TrySendError::Full(()) => WriterFull(frame.payload),
                mpsc::error::TrySendError::Closed(()) => {
                    HttpQueueError::WriterClosed(frame.payload)
                }
            });
        }
    };
    if stream
        .sequence
        .send_owned_frame(Direction::RelayToConnector, frame)
        .is_err()
    {
        budget.release(total);
        return Err(Refused("RESOURCE_EXHAUSTED"));
    }
    // After commit the replay charge belongs to the stream until ACK and
    // the encoded charge belongs to the carrier queue until the writer drains.
    stream.budget_bytes += payload_len;
    stream.send_bytes = stream.send_bytes.saturating_add(payload_len);
    if let Some(http) = stream.http.as_mut() {
        http.note_replay(
            stream
                .sequence
                .direction(Direction::RelayToConnector)
                .replay_bytes(),
        );
        http.observe_sequenced(&encoded[tunnel_protocol::HEADER_LEN..]);
        http.trace.head_writer_parked = false;
    }
    let bytes = encoded.len();
    permit.send(DataOutbound::Binary(QueuedBytes::new(
        encoded,
        budget.clone(),
    )));
    budget.pressure().record_data_enqueue(bytes);
    budget
        .pressure()
        .latch_data_depth(data_occupancy(data_tx).depth);
    Ok(Some(ack))
}

impl HttpStreamState {
    /// The shared raw-stream state is also used by filesystem 9P.  Large
    /// HTTP reservations must include retained HTTP streams, but never make
    /// a filesystem stream consume the HTTP response pool.
    pub(crate) fn is_http_forward(&self) -> bool {
        !matches!(self.status_grace, StatusGrace::Filesystem)
    }

    pub(crate) fn new(
        frozen: bool,
        receive_window: usize,
        operation: &str,
    ) -> (Self, HttpStreamWatchers) {
        let (reset_tx, reset_rx) = watch::channel(None);
        let (terminal_tx, terminal_rx) = watch::channel(None);
        let (status_tx, status_rx) = watch::channel(None);
        let freeze_tx = PauseController::new(frozen);
        let freeze_rx = freeze_tx.signal();
        (
            Self {
                reserved_open: None,
                undecided: None,
                chunks: VecDeque::new(),
                receive_window,
                bulk: None,
                wide_credit: None,
                buffered: 0,
                buffered_high_water: 0,
                parked_high_water: 0,
                replay_high_water: 0,
                delivered_bytes: 0,
                credit_owed: 0,
                #[cfg(feature = "relay-confirmation-batching")]
                pending_ack: confirm::PendingAck::default(),
                reader: None,
                receive: ReceiveHalf::Open,
                send: SendHalf::default(),
                reset_tx,
                terminal_tx,
                status_tx,
                status_grace: if operation == HTTP_FORWARD_STREAM_OPERATION {
                    StatusGrace::Eligible
                } else {
                    StatusGrace::Filesystem
                },
                freeze_tx,
                recorded: OnceLatch::default(),
                request_tracker: RecordTracker::new(),
                response_tracker: RecordTracker::new(),
                cancel_sent: OnceLatch::default(),
                freeze_capture: None,
                recent_observations: VecDeque::new(),
                trace: HttpStreamTrace::new(),
            },
            HttpStreamWatchers {
                peer_reset: reset_rx,
                terminal: terminal_rx,
                result_status: status_rx,
                freeze: freeze_rx,
            },
        )
    }

    pub(crate) const fn local_terminal(&self) -> bool {
        self.send.terminal_requested()
    }

    /// The owner reset this stream locally.
    pub(crate) const fn local_reset_sent(&self) -> bool {
        self.send.reset_requested().is_some()
    }

    /// Record the owner's FIN request.  Returns whether it was newly
    /// recorded; a stream with a local terminal already keeps it.
    pub(crate) fn mark_local_fin(&mut self) -> bool {
        self.send.apply(SendEvent::RequestFin)
    }

    /// Record the owner's local RESET.  The first reason wins; returns
    /// whether this call recorded it.
    pub(crate) fn mark_local_reset(&mut self, reason: u16) -> bool {
        self.send.apply(SendEvent::RequestReset(reason))
    }

    pub(crate) fn note_parked(&mut self, parked_bytes: usize) {
        self.parked_high_water = self.parked_high_water.max(parked_bytes);
    }

    pub(crate) fn note_replay(&mut self, replay_bytes: usize) {
        self.replay_high_water = self.replay_high_water.max(replay_bytes);
    }

    /// Follow the framing of a chunk that was just sequenced toward the
    /// device.  Only record headers are inspected.
    pub(crate) fn observe_sequenced(&mut self, chunk: &[u8]) {
        self.request_tracker.observe(chunk);
    }

    /// The owner's terminal frame was sequenced on `generation`.
    pub(crate) fn note_terminal_sequenced(
        &mut self,
        terminal: Terminal,
        sequence: u64,
        generation: u64,
    ) {
        // A repeat is refused by the machine and changes nothing: the first
        // sequenced RESET keeps its position.
        self.send.apply(SendEvent::TerminalSequenced {
            terminal,
            sequence,
            generation,
        });
    }

    /// A RESET was deferred behind the rotation freeze.
    pub(crate) fn note_reset_deferred(&mut self) {
        self.send.apply(SendEvent::ResetDeferredByFreeze);
    }

    /// Whether a local cancellation still needs the device to learn of it
    /// out of band: the device has neither finished nor reset its direction
    /// and no CANCEL was sent yet.
    pub(crate) const fn cancel_needed(&self) -> bool {
        !self.cancel_sent.is_set() && !self.receive.ended()
    }

    pub(crate) fn note_cancel(&mut self) {
        self.cancel_sent.set();
    }

    /// Publish this owner's writer-freeze state to the exchange task.
    pub(crate) fn publish_freeze(&self, frozen: bool) {
        self.freeze_tx.set(frozen);
    }

    /// Capture the record position at a scheduled rotation freeze.
    pub(crate) fn capture_freeze(
        &mut self,
        parked_bytes: usize,
        pending_terminal: Option<Terminal>,
        last_emitted: u64,
    ) {
        self.freeze_capture = Some(HttpFreezeCapture {
            request: self.request_tracker.snapshot(),
            request_fin_sequenced: self.send.fin_sequenced(),
            response: self.response_tracker.snapshot(),
            response_fin_received: self.receive.fin_received(),
            parked_bytes,
            receive_buffered: self.buffered,
            deferred_terminal: terminal_label(pending_terminal),
            frozen_last_emitted: last_emitted,
        });
    }

    pub(crate) fn take_freeze_capture(&mut self) -> Option<HttpFreezeCapture> {
        self.freeze_capture.take()
    }

    /// Whether a close can end this stream with FIN only: the owner already
    /// sent its terminal and the connector finished or reset its direction.
    pub(crate) fn completed(&self) -> bool {
        self.local_terminal() && self.receive.ended()
    }

    /// Accept one ordered connector DATA payload.  Returns `false` when it
    /// would exceed the advertised window, which the sequence state already
    /// forbids, so a violation is a protocol error.
    pub(crate) fn accept_data(&mut self, payload: Vec<u8>) -> bool {
        if payload.is_empty() {
            return true;
        }
        let Some(buffered) = self.buffered.checked_add(payload.len()) else {
            return false;
        };
        if buffered > self.receive_window {
            return false;
        }
        self.response_tracker.observe(&payload);
        self.buffered = buffered;
        self.buffered_high_water = self.buffered_high_water.max(buffered);
        self.chunks.push_back(payload);
        true
    }

    /// A reader waits here and there is something for it.
    pub(super) fn has_for_waiting_reader(&self) -> bool {
        self.reader.is_some() && (!self.chunks.is_empty() || self.receive.fin_received())
    }

    /// Wake only after applying the whole ordered batch. The reader must
    /// come back through the actor to release bytes and advertise credit.
    /// [`RelayActor::serve_due_readers`] spares it that trip where a command
    /// brought the bytes.
    pub(super) fn wake_reader(&mut self) {
        if self.has_for_waiting_reader()
            && let Some(reader) = self.reader.take()
        {
            let _ = reader.send(HttpRead::Data(Vec::new()));
        }
    }

    pub(crate) fn accept_fin(&mut self) {
        // A repeated FIN is refused by the machine and changes nothing.
        self.receive.apply(ReceiveEvent::Fin);
    }

    /// Publish why the owner actor is tearing this stream down, so an ingress
    /// that must name a reason to its consumer can name the right one.
    ///
    /// **Must be called before the stream's `closed` token is cancelled.**
    /// That ordering is the same invariant M4-25 established for the
    /// authorization reset: an ingress woken by the cancellation reads this
    /// slot on its way out, so publishing afterwards would race the reader and
    /// silently degrade the close it produces.
    ///
    /// The first cause wins, matching [`Self::accept_reset`]: a connector
    /// RESET that already explained the stream keeps its explanation.
    pub(crate) fn publish_terminal_cause(&self, cause: StreamTeardownCause) {
        self.terminal_tx.send_if_modified(|slot| {
            if slot.is_some() {
                return false;
            }
            *slot = Some(cause);
            true
        });
    }

    /// Called only for an ordered peer RESET, before publishing it to the
    /// reader. A FIN on the request side is normal. A local reset, response
    /// bytes or a response FIN exclude a first-grant failure. Never extend a
    /// deadline for a duplicate reset or create one for a synthetic reset.
    pub(super) fn begin_status_grace(&mut self, reason: u16) -> bool {
        if !matches!(
            reason,
            reset_reason::AUTHORIZATION_STALE | reset_reason::AUTHORIZATION_EXPIRED
        ) || self.status_grace != StatusGrace::Eligible
            || !self.cancel_needed()
            || self.send.reset_requested().is_some()
            || self.delivered_bytes != 0
            || self.buffered != 0
            || self.status_tx.is_closed()
            || self.status_tx.borrow().is_some()
        {
            return false;
        }
        self.status_grace = StatusGrace::Until(
            tokio::time::Instant::now() + crate::http::forward::RESULT_STATUS_GRACE,
        );
        true
    }

    pub(super) fn pending_status_deadline(&self) -> Option<tokio::time::Instant> {
        if let StatusGrace::Until(at) = self.status_grace
            && !self.status_tx.is_closed()
            && self.status_tx.borrow().is_none()
        {
            return Some(at);
        }
        None
    }

    /// Accept the connector RESET: undelivered bytes are discarded (their
    /// charge is returned by the caller) and the reader learns of it.
    pub(crate) fn accept_reset(&mut self, reason: u16) -> usize {
        let after_fin = self.receive.fin_received();
        // Only the first RESET is recorded and published.
        if self.receive.apply(ReceiveEvent::Reset(reason)) {
            self.reset_tx
                .send_replace(Some(HttpPeerReset { reason, after_fin }));
        }
        let discarded = self.buffered;
        self.chunks.clear();
        self.buffered = 0;
        // Nothing is kept for the reader from here on.
        self.wide_credit = None;
        if let Some(reader) = self.reader.take() {
            let _ = reader.send(HttpRead::Reset(reason));
        }
        discarded
    }

    /// A rotation or ACK debt can retain the stream beyond the reader's
    /// grace. Do not publish late evidence even when that happens.
    fn accept_status(&self, detail: ResultDetail) -> bool {
        if let StatusGrace::Until(at) = self.status_grace
            && tokio::time::Instant::now() >= at
        {
            return false;
        }
        self.status_tx.send_if_modified(|current| {
            if current.is_some() {
                return false;
            }
            *current = Some(detail);
            true
        })
    }

    /// Record that no byte of this request was ever sequenced, so no handler
    /// can have started (task row M6-C821). A status from the connector that
    /// arrived first is kept.
    pub(super) fn publish_unsent(&self) {
        self.status_tx.send_if_modified(|current| {
            if current.is_some() {
                return false;
            }
            *current = Some(ResultDetail {
                code: HttpErrorCode::StreamInterrupted.as_str().to_owned(),
                execution: Execution::NotDispatched.as_str().to_owned(),
            });
            true
        });
    }

    /// Return only the bytes the reader's channel accepted. Cancellation
    /// can race the actor's initial is_closed check. Keep rejected DATA
    /// charged and first in line, and a rejected FIN available exactly once.
    fn serve_read(&mut self, stream_terminal: bool, response: oneshot::Sender<HttpRead>) -> usize {
        if let Some(reason) = self.receive.reset() {
            let _ = response.send(HttpRead::Reset(reason));
        } else if self.send.reset_requested().is_some() {
            let _ = response.send(HttpRead::Closed);
        } else if let Some(chunk) = self.chunks.pop_front() {
            let len = chunk.len();
            let ended = if self.chunks.is_empty() {
                self.receive.on_event(ReceiveEvent::DeliverFin).ok()
            } else {
                None
            };
            let read = if ended.is_some() {
                HttpRead::Last(chunk)
            } else {
                HttpRead::Data(chunk)
            };
            if let Err(HttpRead::Data(chunk) | HttpRead::Last(chunk)) = response.send(read) {
                self.chunks.push_front(chunk);
                return 0;
            }
            if let Some(ended) = ended {
                self.receive = ended;
            }
            self.buffered = self.buffered.saturating_sub(len);
            self.delivered_bytes = self.delivered_bytes.saturating_add(len as u64);
            self.credit_owed = self.credit_owed.saturating_add(len as u64);
            return len;
        } else if let Ok(next) = self.receive.on_event(ReceiveEvent::DeliverFin) {
            if response.send(HttpRead::Fin).is_ok() {
                self.receive = next;
            }
        } else if stream_terminal {
            let _ = response.send(HttpRead::Closed);
        } else {
            self.park_reader(response);
        }
        0
    }

    /// Park a reader; a reader it replaces learns the stream closed.
    pub(crate) fn park_reader(&mut self, reader: oneshot::Sender<HttpRead>) {
        if reader.is_closed() {
            return;
        }
        if let Some(previous) = self.reader.replace(reader) {
            let _ = previous.send(HttpRead::Closed);
        }
    }

    #[cfg(feature = "relay-confirmation-batching")]
    pub(super) const fn receive_window(&self) -> usize {
        self.receive_window
    }

    #[cfg(all(test, feature = "relay-confirmation-batching"))]
    pub(super) const fn set_receive_window_for_test(&mut self, window: usize) {
        self.receive_window = window;
    }

    pub(crate) const fn credit_owed(&self) -> u64 {
        self.credit_owed
    }

    pub(crate) fn settle_credit(&mut self) {
        self.credit_owed = 0;
    }

    #[cfg(test)]
    pub(crate) const fn buffered(&self) -> usize {
        self.buffered
    }

    /// Release everything held for the reader.  Returns the discarded bytes
    /// whose budget charge the caller must return.
    pub(crate) fn release(&mut self) -> usize {
        let discarded = self.buffered;
        self.chunks.clear();
        self.buffered = 0;
        // Nothing is kept for the reader from here on.
        self.wide_credit = None;
        if let Some(reader) = self.reader.take() {
            let _ = reader.send(HttpRead::Closed);
        }
        discarded
    }

    fn live_snapshot(
        &self,
        parked_bytes: usize,
        pending_terminal: Option<Terminal>,
        send_credit: u64,
        sent_bytes: u64,
        frozen: bool,
    ) -> RelayHttpStreamSnapshot {
        RelayHttpStreamSnapshot {
            request: HttpRecordPosition::from(self.request_tracker.snapshot()),
            request_fin_sequenced: self.send.fin_sequenced(),
            response: HttpRecordPosition::from(self.response_tracker.snapshot()),
            response_fin_received: self.receive.fin_received(),
            parked_bytes,
            receive_buffered_bytes: self.buffered,
            send_credit,
            sent_bytes,
            deferred_terminal: terminal_label(pending_terminal),
            local_reset: self.send.reset_requested(),
            peer_reset: self.receive.reset(),
            cancel_sent: self.cancel_sent.is_set(),
            reset_sequence: self.send.reset_sequence().map(|(sequence, _)| sequence),
            reset_generation: self.send.reset_sequence().map(|(_, generation)| generation),
            reset_deferred_by_freeze: self.send.reset_deferred_by_freeze(),
            frozen,
            rotation_observations: self.recent_observations.iter().cloned().collect(),
        }
    }

    /// Keep `observation` with the stream (M3-22).
    pub(crate) fn remember_observation(&mut self, observation: HttpRotationObservation) {
        if self.recent_observations.len() >= STREAM_ROTATION_OBSERVATIONS {
            self.recent_observations.pop_front();
        }
        self.recent_observations.push_back(observation);
    }
}

/// Record one stream's rotation observation with the stream itself and on
/// the relay-wide ring (M3-22).
fn record_observation(
    http: &mut HttpStreamState,
    observation: HttpRotationObservation,
    diagnostics: &HttpForwardDiagnostics,
) {
    http.remember_observation(observation.clone());
    diagnostics.record_rotation(observation);
}

const fn terminal_label(terminal: Option<Terminal>) -> Option<&'static str> {
    match terminal {
        Some(Terminal::Fin) => Some("fin"),
        Some(Terminal::Reset(_)) => Some("reset"),
        None => None,
    }
}

/// The readers that a command's frames brought something for. They get it
/// once the whole command is applied, its ACKs included.
#[derive(Default)]
pub(super) struct DueReaders {
    /// A command is being applied that serves its readers at its end.
    pub(super) held: bool,
    /// Its streams with a waiting reader, all of one session.
    streams: Vec<u64>,
}

impl DueReaders {
    pub(super) fn note(&mut self, stream_id: u64) {
        if !self.streams.contains(&stream_id) {
            self.streams.push(stream_id);
        }
    }
}

impl RelayActor {
    /// Give the readers that waited for this command's frames what came, as
    /// if each had asked again just now: the same checks, the same release of
    /// bytes and the same credit, without the trip there and back.
    pub(super) fn serve_due_readers(&mut self, key: &SessionKey) {
        self.due_readers.held = false;
        while let Some(stream_id) = self.due_readers.streams.pop() {
            let waiting = self
                .session_mut(key)
                .and_then(|session| session.streams.get_mut(&stream_id))
                .and_then(|stream| {
                    let reader = stream.http.as_mut()?.reader.take()?;
                    Some((stream.operation_id.clone(), reader))
                });
            if let Some((operation_id, reader)) = waiting {
                self.read_http_stream(key, stream_id, &operation_id, reader);
            }
        }
    }

    /// Take the next ordered read for an HTTP stream, or park the reader.
    pub(super) fn read_http_stream(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
        response: oneshot::Sender<HttpRead>,
    ) {
        if response.is_closed() {
            return;
        }
        let Some(session) = self.session_mut(key) else {
            let _ = response.send(HttpRead::Closed);
            return;
        };
        #[cfg(feature = "relay-confirmation-batching")]
        let batch_credit = session.can_batch_confirmations();
        let Some(stream) = session
            .streams
            .get_mut(&stream_id)
            .filter(|s| s.operation_id == operation_id)
        else {
            let _ = response.send(HttpRead::Closed);
            return;
        };
        let Some(http) = stream.http.as_mut() else {
            let _ = response.send(HttpRead::Closed);
            return;
        };
        let terminal = stream.terminal || stream.closed.is_cancelled();
        let len = http.serve_read(terminal, response);
        if len == 0 {
            return;
        }
        let delivered = http.delivered_bytes;
        let bulk = http
            .bulk
            .as_mut()
            .is_some_and(|mark| mark.passes(delivered, std::time::Instant::now));
        release_m2_bytes(&session.queue_budget, stream, len);
        stream.receive_bytes = stream.receive_bytes.saturating_add(len);
        // Advertise the released credit.  The update is applied to
        // the sequence only once it is queued, so a refused queue
        // slot -- or no active carrier at all -- keeps the debt
        // instead of recording credit the connector never learns
        // about. Track a refused update once, even when the reader
        // consumes several more chunks while the writer is full.
        // With no carrier the activation path reissues credit.
        #[cfg(feature = "relay-confirmation-batching")]
        if batch_credit
            && !stream.credit_reissue_pending
            && let Some(http) = stream.http.as_mut().filter(|http| http.is_http_forward())
        {
            if http.receive.fin_received() {
                http.settle_credit();
                return;
            }
            // Never skip the read that triggers a wide WebSocket window,
            // or delay a previous refusal that is already due for retry.
            if !bulk
                && confirm::credit_can_wait(http.credit_owed, http.receive_window)
                && !session.http_credit_waiting.contains(&stream_id)
            {
                return;
            }
        }
        if let Some(carrier) = &session.active_carrier {
            let reissue = stream.credit_reissue_pending;
            // A slot may have opened after an earlier refusal. Leave
            // ACKs and deferred terminals first use of it this turn.
            let published = if session.owed_acks.is_empty()
                && !session.terminal_fin_failure_deadline.is_armed()
            {
                Self::advertise_owed_http_credit(
                    stream,
                    stream_id,
                    &carrier.tx,
                    &session.queue_budget,
                    session.key.epoch,
                    session.generation,
                )
            } else {
                None
            };
            match published {
                Some(total) if reissue || total > len as u64 => {
                    session.http_credit_waiting.retain(|&id| id != stream_id);
                    let counter = &mut self.http_maintenance.delayed_credit_on_read;
                    *counter = counter.saturating_add(total.saturating_sub(len as u64));
                }
                None if !session.http_credit_waiting.contains(&stream_id) => {
                    session.http_credit_waiting.push_back(stream_id);
                }
                _ => {}
            }
        }
        if bulk {
            // Only out of room that new transfers do not need.
            let whole = HttpWindow::FRAMED_MIB1_BYTES as u64;
            self.grow_http_response(key, stream_id, operation_id, whole);
        }
    }

    fn http_writer_has_control_room(&self, session: &DeviceSession) -> bool {
        let Some(tx) = session.data_tx().filter(|tx| !tx.is_closed()) else {
            return false;
        };
        let budget = &session.queue_budget;
        let room = || {
            tx.capacity() != 0
                && budget.limit().saturating_sub(budget.used()) >= tunnel_protocol::HEADER_LEN
        };
        #[cfg(feature = "relay-confirmation-batching")]
        if !session.ack_wakes.is_empty() {
            if room() {
                return true;
            }
            // An ACK can drain between the priority passes. Register before
            // the final capacity check so that release cannot be lost.
            confirm::AckRetry::arm(budget, &self.command_tx, &session.key);
        }
        room()
    }

    /// A full writer can leave the exit waiting for a WINDOW_UPDATE while
    /// the reader waits for that very stream to send more DATA. Use traffic
    /// on the same session to notice space before the 500 ms fallback tick.
    /// Preserve ACK priority. Send a deferred request FIN or RESET first so
    /// an exit that already sent its reply can release its stream slot.
    pub(super) fn retry_http_writer_controls(&mut self, scope: &DeviceScope) {
        let Some(session) = self.sessions.get(scope) else {
            return;
        };
        let terminals = session.terminal_fin_failure_deadline.is_armed();
        if Self::rotation_frozen(session) || !self.http_writer_has_control_room(session) {
            return;
        }
        if !session.owed_acks.is_empty() {
            let key = session.key.clone();
            self.retry_owed_acks(&key);
            // A paid ACK may be relying on this one writer notification.
            // After real receipts clear, finish eligible terminals before
            // returning to that wake. Keep the ordinary credit turn unchanged.
            #[cfg(feature = "relay-confirmation-batching")]
            if terminals
                && self.session_for(&key).is_some_and(|s| {
                    !s.ack_wakes.is_empty()
                        && s.owed_acks.is_empty()
                        && self.http_writer_has_control_room(s)
                })
            {
                self.retry_failed_terminals(&key);
            }
            return;
        }
        if terminals {
            self.retry_failed_terminals(&session.key.clone());
        }
        let Some(session) = self.sessions.get_mut(scope) else {
            return;
        };
        let Some(carrier) = &session.active_carrier else {
            return;
        };
        let tx = &carrier.tx;
        // Bound both retries and checks for credit already paid by another
        // read, rotation or tick. FORGET removes the ID with the stream.
        const MAX_UPDATES_PER_TURN: usize = 8;
        let limit = tx.capacity().min(MAX_UPDATES_PER_TURN);
        for _ in 0..limit {
            let Some(&id) = session.http_credit_waiting.front() else {
                break;
            };
            if let Some(stream) = session.streams.get_mut(&id)
                && !stream.terminal
            {
                let Some(paid) = Self::advertise_owed_http_credit(
                    stream,
                    id,
                    tx,
                    &session.queue_budget,
                    session.key.epoch,
                    session.generation,
                ) else {
                    // A full queue leaves the oldest stream first in line.
                    break;
                };
                let counter = &mut self.http_maintenance.delayed_credit_on_command;
                *counter = counter.saturating_add(paid);
            }
            session.http_credit_waiting.pop_front();
        }
    }

    /// Queue one WINDOW_UPDATE carrying every byte of receive credit this
    /// stream's reads have released and not yet advertised. Returns the
    /// newly published byte count, or `None` if the update is still owed.
    ///
    /// The debt is settled only once the update is queued; the sequence's
    /// advertised credit moves in the same step, so a refusal leaves both the
    /// debt and the credit exactly as they were.
    fn advertise_owed_http_credit(
        stream: &mut M2Stream,
        stream_id: u64,
        data_tx: &mpsc::Sender<DataOutbound>,
        queue_budget: &QueueBudget,
        epoch: u64,
        generation: u64,
    ) -> Option<u64> {
        let owed = stream.http.as_ref().map_or(0, HttpStreamState::credit_owed);
        if owed == 0 && !stream.credit_reissue_pending {
            return Some(0);
        }
        Self::advertise_receive_credit(
            stream,
            stream_id,
            owed,
            data_tx,
            queue_budget,
            epoch,
            generation,
        )
        .then_some(owed)
    }

    /// Queue one WINDOW_UPDATE carrying the stream's whole advertised
    /// connector-to-relay credit plus `owed`, and settle any HTTP debt once
    /// it is queued.  The update is absolute and only ever increases, so
    /// resending credit the connector already has is harmless on the wire.
    fn advertise_receive_credit(
        stream: &mut M2Stream,
        stream_id: u64,
        owed: u64,
        data_tx: &mpsc::Sender<DataOutbound>,
        queue_budget: &QueueBudget,
        epoch: u64,
        generation: u64,
    ) -> bool {
        let current = stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .receive_credit();
        let Some(limit) = current.checked_add(owed) else {
            return false;
        };
        let update = Frame::window_update(epoch, generation, stream_id, limit);
        if queue_sequence_update(data_tx, queue_budget, &mut stream.sequence, update, true) {
            // A later read can publish the entire limit before the tick.
            stream.credit_reissue_pending = false;
            if let Some(http) = stream.http.as_mut() {
                http.settle_credit();
            }
            return true;
        }
        false
    }

    /// Raise one reply's window once its head declares a large body, or a
    /// WebSocket turns out to carry one. The exit then sends the rest without waiting for each window to return.
    pub(super) fn grow_http_response(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
        declared: u64,
    ) {
        let wide_credit = self.wide_credit.clone();
        let Some(session) = self.session_mut(key) else {
            return;
        };
        if !session.http_response_growth || Self::rotation_frozen(session) {
            return;
        }
        let HttpWindows::Large {
            mut response_pool, ..
        } = session.http_windows
        else {
            return;
        };
        for stream in session.streams.values() {
            if let Some(http) = stream.http.as_ref().filter(|http| http.is_http_forward()) {
                response_pool.reserve(http.receive_window);
            }
        }
        let (Some(carrier), Some(stream)) =
            (&session.active_carrier, session.streams.get_mut(&stream_id))
        else {
            return;
        };
        if stream.operation_id != operation_id || stream.terminal {
            return;
        }
        let Some(http) = stream.http.as_ref().filter(|http| http.is_http_forward()) else {
            return;
        };
        let window = http.receive_window;
        let target = usize::try_from(declared)
            .unwrap_or(usize::MAX)
            .min(HttpWindow::GROWN_BYTES);
        let grown = response_pool.grow(window, target);
        if grown == window {
            return;
        }
        let Some(credit) = wide_credit.take(grown - window) else {
            return;
        };
        let owed = http.credit_owed().saturating_add((grown - window) as u64);
        // A refused update changes neither the credit nor the reservation.
        if Self::advertise_receive_credit(
            stream,
            stream_id,
            owed,
            &carrier.tx,
            &session.queue_budget,
            session.key.epoch,
            session.generation,
        ) && let Some(http) = stream.http.as_mut()
        {
            http.receive_window = grown;
            match &mut http.wide_credit {
                Some(held) => held.merge(credit),
                None => http.wide_credit = Some(credit),
            }
        }
    }

    /// Pay every receive-credit debt this session's streams hold: credit a
    /// consumer read released but could not advertise (M4-29), and a whole
    /// stream's credit marked for reissue on rotation or recovery (M4-52).
    ///
    /// A consumer read is the only event that advertises released credit, so
    /// a read taken while the session had **no active data carrier** — the
    /// window between a failed data socket and its retained recovery's
    /// activation — or while the data queue refused the update left a debt
    /// that nothing else would ever pay: the connector parks its next write
    /// for want of it and the consumer waits for the reply that write
    /// carries. Measured in `verify-m4-fs-data-recovery`: 65,541 bytes owed
    /// at activation, and a 65,536-byte `Rread` parked five bytes short.
    ///
    /// Each debt is cleared only when its update is queued. A refusal stops
    /// publication and indexes the remaining HTTP and 9P streams for early
    /// retry. The tick also retries until the successor has room (M4-52:
    /// the first pass after activation competes with the re-driven held
    /// frames for the same bounded channel). Echo and filesystem streams are
    /// covered alike. A no-op without an active carrier.
    pub(super) fn redrive_owed_http_credit(&mut self, key: &SessionKey) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        let Some(data_tx) = session.data_tx().cloned() else {
            return;
        };
        let queue_budget = session.queue_budget.clone();
        let generation = session.generation;
        let epoch = session.key.epoch;
        let mut paid = 0_u64;
        let mut blocked = false;
        for (&stream_id, stream) in &mut session.streams {
            if stream.terminal {
                stream.credit_reissue_pending = false;
                continue;
            }
            let owed = stream.http.as_ref().map_or(0, HttpStreamState::credit_owed);
            if owed == 0 && !stream.credit_reissue_pending {
                continue;
            }
            if blocked
                || !Self::advertise_receive_credit(
                    stream,
                    stream_id,
                    owed,
                    &data_tx,
                    &queue_budget,
                    epoch,
                    generation,
                )
            {
                blocked = true;
                if stream.http.is_some() && !session.http_credit_waiting.contains(&stream_id) {
                    session.http_credit_waiting.push_back(stream_id);
                }
                continue;
            }
            paid = paid.saturating_add(owed);
        }
        // A sweep can settle a previous refusal before the next command.
        // A new refusal must go to the back, even for that same stream.
        session.http_credit_waiting.retain(|id| {
            session.streams.get(id).is_some_and(|stream| {
                !stream.terminal
                    && stream.http.as_ref().is_some_and(|http| {
                        stream.credit_reissue_pending || http.credit_owed() != 0
                    })
            })
        });
        let counter = &mut self.http_maintenance.delayed_credit_on_sweep;
        *counter = counter.saturating_add(paid);
    }

    /// Mark every live stream's whole connector-to-relay receive credit for
    /// reissue on the carrier a retained recovery has just activated, and
    /// pay what the successor's queue will take now (task row M4-52).
    ///
    /// The relay records credit as advertised the moment its WINDOW_UPDATE is
    /// queued, and a data socket that dies with that update still queued
    /// takes it with it. Recovery reconciles cursors and acknowledgements but
    /// never credit, so the connector could be left short of credit the relay
    /// believes it granted -- measured on hosted x86_64 Linux as a
    /// 65,536-byte `Rread` parked on the connector after recovery completed.
    /// The connector does the same for its own direction. What the queue
    /// refuses now stays marked and is retried from the tick.
    pub(super) fn reissue_receive_credit_after_recovery(&mut self, key: &SessionKey) {
        if let Some(session) = self.session_mut(key) {
            for stream in session.streams.values_mut() {
                stream.credit_reissue_pending = !stream.terminal
                    && stream
                        .sequence
                        .direction(Direction::ConnectorToRelay)
                        .receive_credit()
                        > 0;
            }
        }
        self.redrive_owed_http_credit(key);
    }

    /// Queue the owner's FIN after every sequenced or parked DATA chunk.
    pub(super) fn finish_http_stream(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
    ) -> bool {
        let queued = {
            let Some(session) = self.session_mut(key) else {
                return false;
            };
            let frozen = Self::rotation_frozen(session);
            let Some(stream) = session.streams.get_mut(&stream_id) else {
                return false;
            };
            if stream.operation_id != operation_id
                || stream.terminal
                || (stream.admission.open_pending() && !stream.reserved_http())
            {
                return false;
            }
            let Some(http) = stream.http.as_mut() else {
                return false;
            };
            if !http.mark_local_fin() {
                return false;
            }
            if frozen || !stream.pending_records.is_empty() {
                stream.pending_terminal.get_or_insert(Terminal::Fin);
                return true;
            }
            let queued =
                Self::queue_stream_terminal_frame_mode(session, stream_id, Terminal::Fin, true);
            if !queued && let Some(stream) = session.streams.get_mut(&stream_id) {
                // Keep the FIN for an ordered retry, exactly as a refused
                // RESET is kept (below): every tick while the failure
                // deadline runs, and on ACK/WINDOW_UPDATE.  Before M6-C151 a
                // FIN refused by a momentarily full writer queue was marked
                // failed with nothing left to retry, so the deadline always
                // expired and a burst of consumer load ended the whole device
                // session with `TERMINAL_FIN_TIMEOUT`.
                stream.pending_terminal.get_or_insert(Terminal::Fin);
                // The ordered FIN is already retained for the successor.
                // Reporting failure here would abort the ingress pump.
                if session.active_disconnect_pending() {
                    return true;
                }
            }
            queued
        };
        if !queued {
            self.mark_terminal_fin_failure(key, stream_id);
        }
        queued
    }

    /// Queue a scoped control `CANCEL` for an HTTP stream whose local
    /// cancellation cannot reach the device in order yet. Record a send
    /// only after the control writer accepts the message.
    fn send_http_cancel(session: &mut DeviceSession, stream_id: u64) -> Result<(), CancelRefusal> {
        let Some(stream) = session.streams.get(&stream_id) else {
            return Ok(());
        };
        let message = wire::encode_control_message(&wire::cancel(
            &session.key.session_id,
            session.key.epoch,
            stream_id,
            &stream.operation_id,
        ))
        .map_err(|_| CancelRefusal::Encoding)?;
        queue_control(&session.control_tx, &session.queue_budget, message).map_err(|reason| {
            match reason {
                QueueRefusal::Budget => CancelRefusal::Budget,
                QueueRefusal::Full => CancelRefusal::Full,
                QueueRefusal::Closed => CancelRefusal::Closed,
            }
        })?;
        if let Some(http) = session
            .streams
            .get_mut(&stream_id)
            .and_then(|stream| stream.http.as_mut())
        {
            http.note_cancel();
        }
        Ok(())
    }

    /// Send the scoped `CANCEL` a local cancellation needs, when it needs
    /// one, and remember the session for fencing if it could not be queued.
    pub(super) fn cancel_http_if_needed(&mut self, key: &SessionKey, stream_id: u64, reason: u16) {
        if reason == reset_reason::CANCELLED
            && let Some(session) = self.session_mut(key)
            && session
                .streams
                .get(&stream_id)
                .and_then(|stream| stream.http.as_ref())
                .is_some_and(HttpStreamState::cancel_needed)
            && let Err(cause) = Self::send_http_cancel(session, stream_id)
        {
            let count = &mut self.http_maintenance.cancel_refusals[cause as usize];
            *count = count.saturating_add(1);
            self.http_maintenance
                .cancel_undeliverable
                .push((key.clone(), cause));
        }
    }

    /// Reset an HTTP stream with a registered reason code.  Parked chunks
    /// were never sequenced and are dropped; the RESET follows everything
    /// already emitted, including an earlier FIN.  A cancellation deferred
    /// behind the rotation freeze is also sent as a control `CANCEL`, so the
    /// device stops promptly while the RESET keeps its sequence position.
    pub(super) fn reset_http_stream(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
        reason: u16,
    ) -> HttpResetOutcome {
        let reason = if reset_reason::is_registered(reason) {
            reason
        } else {
            reset_reason::ADAPTER_FAILURE
        };
        let mut outcome = HttpResetOutcome::default();
        let queued = {
            let Some(session) = self.session_mut(key) else {
                return outcome;
            };
            let frozen = Self::rotation_frozen(session);
            let queue_budget = session.queue_budget.clone();
            let Some(stream) = session.streams.get_mut(&stream_id) else {
                return outcome;
            };
            if stream.operation_id != operation_id
                || stream.terminal
                || (stream.admission.open_pending() && !stream.reserved_http())
            {
                return outcome;
            }
            let Some(http) = stream.http.as_mut() else {
                return outcome;
            };
            outcome.accepted = true;
            if !http.mark_local_reset(reason) {
                return outcome;
            }
            // Before `release` wakes the reader, which looks for this proof.
            stream.publish_if_unsent();
            let Some(http) = stream.http.as_mut() else {
                return outcome;
            };
            let discarded = http.release();
            release_m2_bytes(&queue_budget, stream, discarded);
            let parked = stream.pending_record_bytes;
            stream.pending_record_bytes = 0;
            for (_, waiter) in stream.pending_records.drain(..) {
                let _ = waiter.send(Err(EchoOutcome::Failure {
                    code: "STREAM_RESET",
                    execution: "unknown",
                }));
            }
            release_m2_bytes(&queue_budget, stream, parked);
            let sent_terminal = stream
                .sequence
                .direction(Direction::RelayToConnector)
                .send_terminal();
            if matches!(sent_terminal, Some(Terminal::Reset(_))) {
                return outcome;
            }
            // Replace a FIN that has not been sequenced. A frozen or
            // disappearing writer retains the RESET for the successor.
            stream.pending_terminal = None;
            if !frozen
                && Self::queue_stream_terminal_frame_mode(
                    session,
                    stream_id,
                    Terminal::Reset(reason),
                    true,
                )
            {
                true
            } else {
                let deferred = frozen || session.active_disconnect_pending();
                if let Some(stream) = session.streams.get_mut(&stream_id) {
                    stream.pending_terminal = Some(Terminal::Reset(reason));
                    if deferred && let Some(http) = stream.http.as_mut() {
                        http.note_reset_deferred();
                    }
                }
                deferred
            }
        };
        if !queued {
            self.mark_terminal_fin_failure(key, stream_id);
        }
        // The device must learn of a cancellation that is not on the wire
        // yet — deferred behind a freeze or refused by the writer queue — so
        // it is also sent out of band.
        let deferred = self
            .session_for(key)
            .and_then(|session| session.streams.get(&stream_id))
            .is_some_and(|stream| stream.pending_terminal.is_some());
        if deferred {
            self.cancel_http_if_needed(key, stream_id, reason);
        }
        outcome
    }

    /// The first-refusal map already holds the affected IDs in stream
    /// order. Avoid walking and sorting the whole roster on a busy tunnel.
    /// `flush_pending_terminal` removes each paid ID and leaves the other
    /// streams' original deadlines intact.
    pub(super) fn retry_failed_terminals(&mut self, key: &SessionKey) {
        let Some(session) = self.session_for(key) else {
            return;
        };
        if !session.terminal_fin_failure_deadline.is_armed() || Self::rotation_frozen(session) {
            return;
        }
        let Some(tx) = session.data_tx().cloned() else {
            return;
        };
        #[cfg(feature = "relay-confirmation-batching")]
        let wake_budget = (!session.ack_wakes.is_empty()).then(|| session.queue_budget.clone());
        let ids = session
            .terminal_fin_failed_at
            .keys()
            .copied()
            .filter(|id| {
                session.streams.get(id).is_some_and(|stream| {
                    stream.terminal_fin_failure
                        && stream.pending_terminal.is_some()
                        && stream.pending_records.is_empty()
                })
            })
            .collect::<Vec<_>>();
        for stream_id in ids {
            // A previous control may have used the last slot or the last
            // data bytes. Watch before trying the FIN, including when its
            // sibling's ACK can fit entirely in the control reserve.
            #[cfg(feature = "relay-confirmation-batching")]
            if let Some(budget) = &wake_budget {
                let fin_needs_space = budget.data_limit().saturating_sub(budget.used())
                    < tunnel_protocol::HEADER_LEN
                    && self
                        .session_for(key)
                        .and_then(|s| s.streams.get(&stream_id))
                        .is_some_and(|s| s.pending_terminal == Some(Terminal::Fin));
                if tx.capacity() == 0 || fin_needs_space {
                    confirm::AckRetry::arm(budget, &self.command_tx, key);
                }
            }
            if tx.capacity() == 0 || tx.is_closed() {
                break;
            }
            self.flush_pending_terminal(key, stream_id);
        }
    }

    /// Retain the connector's bounded `RESULT_STATUS` detail for the exact
    /// stream and operation.  A status for a forgotten or non-HTTP stream is
    /// a late, bounded message and is ignored.
    pub(super) fn accept_http_result_status(
        &mut self,
        key: &SessionKey,
        status: &tunnel_protocol::ResultStatus,
    ) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        let Some(stream) = session.streams.get_mut(&status.stream_id) else {
            return;
        };
        if stream.operation_id != status.operation_id {
            return;
        }
        if let (Some(http), Some(detail)) = (stream.http.as_ref(), status.detail.clone())
            && http.accept_status(detail)
            && matches!(http.status_grace, StatusGrace::Until(_))
        {
            self.refresh_http_status_wake(key, tokio::time::Instant::now());
            let _ = self.flush_owner_stream_forgets(key);
        }
    }

    /// Only stale resets and their resolutions visit the bounded stream
    /// table. Skip expired entries even if rotation still holds the roster.
    pub(super) fn refresh_http_status_wake(&mut self, key: &SessionKey, now: tokio::time::Instant) {
        let next = self.session_for(key).and_then(|session| {
            session
                .streams
                .values()
                .filter_map(|stream| stream.http.as_ref()?.pending_status_deadline())
                .filter(|at| *at > now)
                .min()
        });
        match next {
            Some(at) => self.http_maintenance.status_wakes.arm(at, key),
            None => self.http_maintenance.status_wakes.remove(key),
        }
    }

    pub(super) fn service_http_status_wakes(&mut self, now: tokio::time::Instant) {
        for key in self.http_maintenance.status_wakes.take_due(now) {
            self.refresh_http_status_wake(&key, now);
            let _ = self.flush_owner_stream_forgets(&key);
        }
    }

    /// Re-publish one session's writer-freeze state to its HTTP exchange
    /// tasks when, and only when, it changed since the last publication.
    /// Returns whether the session's streams were visited.
    pub(super) fn refresh_session_http_freeze(session: &mut DeviceSession) -> bool {
        let frozen = Self::rotation_frozen(session);
        if frozen == session.http_freeze_published {
            return false;
        }
        session.http_freeze_published = frozen;
        for stream in session.streams.values_mut() {
            if let Some(http) = stream.http.as_ref() {
                http.publish_freeze(frozen);
            }
        }
        true
    }

    pub(super) fn refresh_tick_http_freezes(&mut self, keys: &[SessionKey]) {
        let mut visited = 0_u64;
        for key in keys {
            if self
                .session_mut(key)
                .is_some_and(Self::refresh_session_http_freeze)
            {
                visited += 1;
            }
        }
        self.http_maintenance.freeze_stream_scans = self
            .http_maintenance
            .freeze_stream_scans
            .saturating_add(visited);
    }

    pub(super) async fn after_command_http_maintenance(&mut self, scope: HttpMaintenanceScope) {
        // Retry only the session named by a scoped command. A sibling's
        // parked write waits for its own command or the next tick, so it
        // cannot take the current session's slot from an ACK, pending
        // terminal, or older credit update. Each stream's own queued DATA
        // still precedes its FIN.
        let retry_scope = match &scope {
            HttpMaintenanceScope::Session(scope) => Some(scope.clone()),
            // A Tick retries each parked session at its existing per-session
            // point in the maintenance pass. Shutdown/surrender either skip
            // this hook or remove the sessions, so a second fleet scan here
            // would be redundant and could reintroduce O(N^2) work.
            HttpMaintenanceScope::All | HttpMaintenanceScope::None => None,
        };
        self.refresh_http_session_state(scope).await;
        if let Some(scope) = retry_scope {
            self.retry_writer_held_http_for_scope(&scope);
        }
    }

    /// Publish changes in writer freeze, retry refused controls and fence
    /// undeliverable cancellations. Ordinary per-frame traffic looks up only
    /// its own session and skips retries when there is no outstanding work.
    pub(super) async fn refresh_http_session_state(&mut self, scope: HttpMaintenanceScope) {
        let visited = match scope {
            HttpMaintenanceScope::None => 0,
            HttpMaintenanceScope::Session(scope) => {
                if let Some(session) = self.sessions.get_mut(&scope) {
                    let scanned = Self::refresh_session_http_freeze(session);
                    let controls = !session.http_credit_waiting.is_empty()
                        || session.terminal_fin_failure_deadline.is_armed();
                    #[cfg(feature = "relay-confirmation-batching")]
                    let wakes = !session.ack_wakes.is_empty();
                    #[cfg(feature = "relay-confirmation-batching")]
                    let controls = controls || (wakes && !session.owed_acks.is_empty());
                    if controls {
                        self.retry_http_writer_controls(&scope);
                    }
                    #[cfg(feature = "relay-confirmation-batching")]
                    if wakes && let Some(session) = self.sessions.get_mut(&scope) {
                        session.retry_ack_wakes(&self.command_tx);
                    }
                    usize::from(scanned)
                } else {
                    0
                }
            }
            HttpMaintenanceScope::All => self
                .sessions
                .values_mut()
                .map(|session| usize::from(Self::refresh_session_http_freeze(session)))
                .sum(),
        };
        self.http_maintenance.freeze_stream_scans = self
            .http_maintenance
            .freeze_stream_scans
            .saturating_add(visited as u64);
        if self.http_maintenance.cancel_undeliverable.is_empty() {
            return;
        }
        let mut undeliverable = std::mem::take(&mut self.http_maintenance.cancel_undeliverable);
        undeliverable.sort_by(|(left, _), (right, _)| left.session_id.cmp(&right.session_id));
        undeliverable.dedup_by(|(left, _), (right, _)| left == right);
        for (key, cause) in undeliverable {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                phase = "http_cancel_undeliverable",
                reason = cause.label(),
                "Fencing the session after a refused HTTP CANCEL"
            );
            self.close_session(&key, CANCEL_UNDELIVERABLE).await;
        }
    }

    /// Capture each HTTP stream's record position as the owner freezes its
    /// writer at QUIESCE.
    pub(super) fn capture_http_freeze(session: &mut DeviceSession) {
        for stream in session.streams.values_mut() {
            let last_emitted = stream
                .sequence
                .direction(Direction::RelayToConnector)
                .last_emitted();
            let parked = stream.pending_record_bytes;
            let pending_terminal = stream.pending_terminal;
            if let Some(http) = stream.http.as_mut() {
                http.capture_freeze(parked, pending_terminal, last_emitted);
            }
        }
    }

    /// Turn the captured positions into rotation observations at the
    /// commit decision, adding the fences and acknowledgement cursors.
    pub(super) fn record_http_rotation_observations(
        session: &mut DeviceSession,
        completed: Option<&RelayRotationSnapshot>,
        rotation: u64,
        diagnostics: &HttpForwardDiagnostics,
    ) {
        let find = |pairs: Option<&Vec<(u64, u64)>>, stream_id: u64| {
            pairs.and_then(|pairs| {
                pairs
                    .iter()
                    .find(|(id, _)| *id == stream_id)
                    .map(|(_, value)| *value)
            })
        };
        let attempt = completed.and_then(|snapshot| snapshot.attempt.clone());
        for (stream_id, stream) in &mut session.streams {
            let Some(capture) = stream
                .http
                .as_mut()
                .and_then(HttpStreamState::take_freeze_capture)
            else {
                continue;
            };
            let observation = HttpRotationObservation {
                stream_id: *stream_id,
                operation_id: stream.operation_id.clone(),
                request_id: stream.request_id.clone(),
                rotation,
                rotation_id: attempt
                    .as_ref()
                    .map(|attempt| attempt.rotation_id.clone())
                    .unwrap_or_default(),
                old_generation: attempt.as_ref().map_or(0, |attempt| attempt.old_generation),
                new_generation: attempt.as_ref().map_or(0, |attempt| attempt.new_generation),
                request: HttpRecordPosition::from(capture.request),
                request_fin_sequenced: capture.request_fin_sequenced,
                response: HttpRecordPosition::from(capture.response),
                response_fin_received: capture.response_fin_received,
                parked_bytes: capture.parked_bytes,
                receive_buffered_bytes: capture.receive_buffered,
                deferred_terminal: capture.deferred_terminal,
                frozen_last_emitted: capture.frozen_last_emitted,
                relay_fence: find(
                    completed.map(|snapshot| &snapshot.relay_fence_sequences),
                    *stream_id,
                ),
                connector_fence: find(
                    completed.map(|snapshot| &snapshot.connector_fence_sequences),
                    *stream_id,
                ),
                relay_acknowledged: find(
                    completed.map(|snapshot| &snapshot.relay_ack_sequences),
                    *stream_id,
                ),
                connector_acknowledged: find(
                    completed.map(|snapshot| &snapshot.connector_ack_sequences),
                    *stream_id,
                ),
            };
            if let Some(http) = stream.http.as_mut() {
                record_observation(http, observation, diagnostics);
            }
        }
    }

    /// Record that the owner published `STREAM_FORGET` for an HTTP stream.
    pub(super) fn http_forget_record(stream: &M2Stream) -> Option<HttpForgetRecord> {
        stream.http.as_ref()?;
        Some(HttpForgetRecord {
            stream_id: stream.sequence.stream_id(),
            operation_id: stream.operation_id.clone(),
            request_id: stream.request_id.clone(),
        })
    }

    /// The live, payload-free HTTP view of one stream for the snapshot.
    pub(super) fn http_stream_snapshot(
        stream: &M2Stream,
        frozen: bool,
    ) -> Option<RelayHttpStreamSnapshot> {
        let http = stream.http.as_ref()?;
        let send = stream.sequence.direction(Direction::RelayToConnector);
        Some(http.live_snapshot(
            stream.pending_record_bytes,
            stream.pending_terminal,
            send.send_credit(),
            send.sent_bytes(),
            frozen,
        ))
    }

    /// The owner stream's bounded high-water marks, given once, when the
    /// stream is released.
    #[must_use]
    pub(super) fn http_owner_record(stream: &mut M2Stream) -> Option<HttpOwnerStreamRecord> {
        let snapshot = stream.sequence.snapshot();
        let sent = snapshot.direction(Direction::RelayToConnector);
        let send_credit = stream
            .sequence
            .direction(Direction::RelayToConnector)
            .send_credit();
        let live = OwnerStreamLive {
            authorization_in_flight: stream.authorization_in_flight,
            authorized: stream.authorized_until.is_some(),
            authorization_failure: stream.authorization_failure_code,
            open_pending: stream.admission.open_pending(),
            credit_held: stream.credit_held,
            pending_records: stream.pending_records.len(),
            pending_record_bytes: stream.pending_record_bytes,
            pending_terminal: stream.pending_terminal.is_some(),
            send_credit,
        };
        let http = stream.http.as_mut()?;
        if !http.recorded.set() {
            return None;
        }
        let (release, reset_reason) = match (http.send.reset_requested(), http.receive.reset()) {
            (Some(reason), _) | (None, Some(reason)) => ("reset", Some(reason)),
            (None, None) if http.send.fin_requested() && http.receive.fin_received() => {
                ("fin", None)
            }
            _ => ("closed", None),
        };
        let record = HttpOwnerStreamRecord {
            stream_id: stream.sequence.stream_id(),
            operation_id: stream.operation_id.clone(),
            request_id: stream.request_id.clone(),
            receive_buffer_high_water: http.buffered_high_water,
            receive_window: http.receive_window,
            parked_bytes_high_water: http.parked_high_water,
            replay_bytes_high_water: http.replay_high_water,
            sent_bytes: sent.sent_bytes,
            delivered_bytes: http.delivered_bytes,
            release,
            reset_reason,
            request: HttpRecordPosition::from(http.request_tracker.snapshot()),
            response: HttpRecordPosition::from(http.response_tracker.snapshot()),
            reset_sequence: http.send.reset_sequence().map(|(sequence, _)| sequence),
            reset_generation: http.send.reset_sequence().map(|(_, generation)| generation),
            reset_deferred_by_freeze: http.send.reset_deferred_by_freeze(),
            cancel_sent: http.cancel_sent.is_set(),
        };
        if record.release != "fin" && crate::http_forward_diagnostics::exchange_log_enabled() {
            log_unfinished_owner_stream(&record, &live, http);
        }
        Some(record)
    }
}

/// M6-C190: the owner stream's live state when it was released, beside its
/// record.  Flags, counts and byte totals only.
#[derive(Debug)]
struct OwnerStreamLive {
    authorization_in_flight: bool,
    authorized: bool,
    authorization_failure: Option<&'static str>,
    open_pending: bool,
    credit_held: bool,
    pending_records: usize,
    pending_record_bytes: usize,
    pending_terminal: bool,
    send_credit: u64,
}

/// M6-C190: one warn line for an owner HTTP stream released without both
/// FINs, so a stalled exchange can be attributed from the relay log.  The
/// record and the live state carry identifiers, counters, phases and elapsed
/// milliseconds only — never a header, path, body or credential.
fn log_unfinished_owner_stream(
    record: &HttpOwnerStreamRecord,
    live: &OwnerStreamLive,
    http: &HttpStreamState,
) {
    let trace = http.trace;
    tracing::warn!(
        target: "tunnel_relay::http_forward_stream",
        phase = "http_forward_owner_stream_unfinished",
        record = %serde_json::to_string(record).unwrap_or_default(),
        age_ms = trace.age_ms(),
        challenges_started = trace.challenges_started,
        challenges_ignored_in_flight = trace.challenges_ignored_in_flight,
        confirmations_sent = trace.confirmations_sent,
        first_confirmation_ms = trace.first_confirmation_ms,
        writer_parks = trace.writer_parks,
        authorization_in_flight = live.authorization_in_flight,
        authorized = live.authorized,
        authorization_failure = live.authorization_failure,
        open_pending = live.open_pending,
        credit_held = live.credit_held,
        pending_records = live.pending_records,
        pending_record_bytes = live.pending_record_bytes,
        pending_terminal = live.pending_terminal,
        send_credit = live.send_credit,
        credit_owed = http.credit_owed,
        receive_buffered = http.buffered,
        peer_fin = http.receive.fin_received(),
        local_fin = http.send.fin_requested(),
        request_fin_sequenced = http.send.fin_sequenced(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_http_forward::{END_RECORD, RecordKind, RecordPosition, encode_body};

    const WINDOW: usize = 131_072;

    fn state() -> (HttpStreamState, HttpStreamWatchers) {
        HttpStreamState::new(false, WINDOW, HTTP_FORWARD_STREAM_OPERATION)
    }

    #[test]
    fn wide_credit_is_lent_and_comes_back() {
        const MIB: usize = 1 << 20;
        assert_eq!(WideCredit::above_standard(WINDOW), 0);
        assert_eq!(WideCredit::above_standard(MIB), MIB - WINDOW);
        let pool = WideCredit::new(2);
        let (mut state, _watchers) = state();
        state.wide_credit = pool.take(MIB);
        assert!(state.wide_credit.is_some());
        assert!(pool.take(MIB + 1).is_none(), "the rest is not enough");
        let more = pool.take(MIB).unwrap();
        state.wide_credit.as_mut().unwrap().merge(more);
        assert!(pool.take(1).is_none());
        assert!(pool.take(0).is_some(), "an ordinary window costs nothing");
        drop(state);
        assert!(pool.take(2 * MIB).is_some());
        // An ended stream can be kept until the exit has forgotten it.
        for end in [
            |state: &mut HttpStreamState| state.accept_reset(reset_reason::CANCELLED),
            HttpStreamState::release,
        ] {
            let (mut state, _watchers) = self::state();
            state.wide_credit = pool.take(2 * MIB);
            assert!(pool.take(1).is_none());
            end(&mut state);
            assert!(pool.take(2 * MIB).is_some());
        }
    }

    fn read_now(http: &mut HttpStreamState, terminal: bool) -> Option<HttpRead> {
        let (tx, mut rx) = oneshot::channel();
        let released = http.serve_read(terminal, tx);
        let read = rx.try_recv().ok();
        assert_eq!(
            released,
            match &read {
                Some(HttpRead::Data(bytes) | HttpRead::Last(bytes)) => bytes.len(),
                _ => 0,
            }
        );
        read
    }

    #[test]
    fn refused_data_and_fin_stay_in_order_without_releasing_credit() {
        // Call the handoff directly to reproduce cancellation after the
        // fast-path is_closed check, without racing an executor.
        let (mut http, _) = state();
        let first = vec![1; 32];
        let allocation = first.as_ptr();
        assert!(http.accept_data(first));
        assert!(http.accept_data(vec![2; 16]));
        http.accept_fin();

        let (tx, rx) = oneshot::channel();
        drop(rx);
        assert_eq!(http.serve_read(false, tx), 0);
        assert_eq!(http.buffered(), 48);
        assert_eq!(http.delivered_bytes, 0);
        assert_eq!(http.credit_owed(), 0);
        let Some(HttpRead::Data(first)) = read_now(&mut http, false) else {
            panic!("first chunk was lost");
        };
        assert_eq!(first.as_ptr(), allocation);
        assert_eq!(first, vec![1; 32]);

        // The last bytes and the FIN that goes with them stay together.
        let (tx, rx) = oneshot::channel();
        drop(rx);
        assert_eq!(http.serve_read(true, tx), 0);
        assert_eq!(http.buffered(), 16);
        assert_eq!(read_now(&mut http, true), Some(HttpRead::Last(vec![2; 16])));
        assert_eq!(http.buffered(), 0);
        assert_eq!(read_now(&mut http, true), Some(HttpRead::Closed));
        assert_eq!(http.delivered_bytes, 48);
        assert_eq!(http.credit_owed(), 48);
    }

    #[test]
    fn response_window_counts_are_disjoint_and_saturating() {
        let mut counters = HttpMaintenance::default();
        for kib in [8, 16, 32, 64, 128, 256, 512, 1024] {
            counters.note_initial_response_window(kib * 1024);
        }
        assert_eq!(counters.initial_response_windows, [5, 1, 1, 1]);
        counters.initial_response_windows[2] = u64::MAX;
        counters.note_initial_response_window(512 * 1024);
        assert_eq!(counters.initial_response_windows, [5, 1, u64::MAX, 1]);
    }

    #[test]
    fn caller_window_is_shared_only_when_requests_are_smaller_than_a_legacy_record() {
        use tunnel_transport::Http2RequestWindow::{Distant, Full, Shared};
        let boundary = super::RESERVED_CONTROL_BYTES + 16 * tunnel_http_forward::MAX_RECORD_LEN;
        assert_eq!(boundary, 1152 * 1024);
        for (limit, expected) in [
            (256 * 1024, Shared),
            (boundary - 1, Shared),
            (boundary, Full),
            (4 * 1024 * 1024, Full),
            (64 * 1024 * 1024, Full),
        ] {
            let mut limits = RelayLimits {
                max_queue_bytes: limit,
                ..RelayLimits::default()
            };
            assert_eq!(HttpWindows::caller_window(&limits, true), expected);
            limits.http_window_large_pool = true;
            assert_eq!(
                HttpWindows::caller_window(&limits, true),
                Distant { max_streams: 100 }
            );
            limits.http_open_profile = crate::HttpOpenProfile::Small256;
            for (permits, places, max_streams) in [
                (512, None, 512),
                (1_023, None, 1_023),
                (1_024, None, 1_024),
                (8_192, None, 1_024),
                (8_192, Some(4_096), 1_024),
                (512, Some(32), 288),
                (512, Some(0), 256),
            ] {
                limits.max_pending_operations = permits;
                limits.max_waiting_per_exit = places;
                assert_eq!(
                    HttpWindows::caller_window(&limits, true),
                    Distant { max_streams }
                );
                // No other route lets calls wait.
                assert_eq!(
                    HttpWindows::caller_window(&limits, false),
                    Distant { max_streams: 256 }
                );
            }
        }
    }

    #[test]
    fn split_http_windows_only_tighten_for_known_exit_caps() {
        let split = tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned();
        let mut features = vec![split, "http-window-max-8k-v10".to_owned()];
        let normal = QueueBudget::new(4 * 1024 * 1024);
        let small = QueueBudget::new(256 * 1024);
        assert_eq!(
            HttpWindows::negotiate(&normal, &features).for_open(false),
            (WINDOW, WINDOW)
        );
        for (name, cap) in tunnel_protocol::HTTP_WINDOW_CAPS.into_iter().rev() {
            features.push(name.to_owned());
            assert_eq!(
                HttpWindows::negotiate(&normal, &features).for_open(false),
                (cap, cap)
            );
            assert_eq!(
                HttpWindows::negotiate(&small, &features).for_open(false),
                (8192, 8192)
            );
        }
        assert_eq!(
            HttpWindows::negotiate(&normal, &features[1..]).for_open(false),
            (WINDOW, WINDOW)
        );
    }

    #[test]
    fn only_a_fast_transfer_makes_a_websocket_a_bulk_one() {
        use std::time::Duration;
        let start = std::time::Instant::now();
        let at = |seconds| move || start + Duration::from_secs(seconds);
        let mut mark = BulkMark {
            at: start,
            delivered: 0,
        };
        let step = BulkMark::BYTES;
        // Too little says nothing, and the clock is not even asked.
        assert!(!mark.passes(step - 1, || unreachable!()));
        // The messages of a day add up to as much.
        assert!(!mark.passes(step, at(86_400)));
        assert!(!mark.passes(2 * step - 1, || unreachable!()));
        assert!(mark.passes(2 * step, at(86_404)));
        assert!(!mark.passes(3 * step, at(86_409)));
    }

    #[test]
    fn small_http_windows_require_exit_support_and_keep_bidirectional_headroom() {
        let capable = [tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned()];
        let legacy = ["http-window-split-v10".to_owned()];
        for (ceiling, expected, fallback) in [
            (256, 8, 64),
            (640, 32, 64),
            (1152, 64, 64),
            (2176, 128, 128),
            (4096, 128, 128),
        ] {
            let budget = QueueBudget::new(ceiling * 1024);
            let mut policy = HttpWindows::negotiate(&budget, &capable);
            for _ in 0..3 {
                policy.reserve(
                    &HttpStreamState::new(false, expected * 1024, HTTP_FORWARD_STREAM_OPERATION).0,
                );
            }
            let (window, response) = policy.for_open(false);
            assert_eq!(window, response);
            assert_eq!(window, expected * 1024);
            assert_eq!(
                HttpWindows::negotiate(&budget, &legacy).for_open(false),
                (expected * 1024, fallback * 1024)
            );
            assert_eq!(
                HttpWindows::negotiate(&budget, &[]).for_open(false),
                (expected * 1024, fallback * 1024)
            );
            for _ in 0..4 {
                assert!(budget.reserve_data(window)); // unread response
                assert!(budget.reserve_data(window)); // outstanding replay
                assert!(budget.reserve_data(window + tunnel_protocol::HEADER_LEN));
                assert!(budget.reserve_control(tunnel_protocol::HEADER_LEN));
            }
            assert!(budget.reserve_control(budget.control_reserved()));
        }
    }

    #[tokio::test]
    async fn a_whole_http_record_fits_across_handoffs_at_the_minimum_session_budget() {
        let maximum = tunnel_http_bridge::HANDOFF_CAPACITY;
        for extra in [0, 1, 63, 64, 65, 4096] {
            let budget = QueueBudget::new(256 * 1024 + extra);
            let capacity = request_handoff_capacity(&budget);
            assert_eq!(capacity, (maximum - 32 + extra / 2).min(maximum));
            let (tx, mut rx, _) = tunnel_http_bridge::channel(capacity);
            let sent = tokio::spawn(async move {
                tx.send_data(vec![7; maximum].into()).await.unwrap();
                tx.finish().unwrap();
            });
            let mut received = 0;
            while let Some(tunnel_http_bridge::Frame::Data(chunk)) = rx.recv().await {
                let charge = chunk.len() * 2 + tunnel_protocol::HEADER_LEN;
                assert!(budget.reserve_data(charge));
                assert!(budget.reserve_control(budget.control_reserved()));
                budget.release(charge + budget.control_reserved());
                received += chunk.len();
            }
            sent.await.unwrap();
            assert_eq!(received, maximum);
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn split_http_windows_limit_concurrent_responses_without_throttling_requests() {
        let features = [tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned()];
        for extra in [0, 1, 63, 4_095] {
            for kib in [256, 512, 640, 1152, 2176, 3072, 4096, 8192, 65_532] {
                let budget = QueueBudget::new(kib * 1024 + extra);
                let mut policy = HttpWindows::negotiate(&budget, &features);
                let mut sum = 0;
                let mut previous = WINDOW;
                let (request, _) = policy.for_open(false);
                for active in 0..64 {
                    let (send, receive) = policy.for_open(false);
                    assert_eq!(send, request);
                    assert!(receive > 0 && receive <= send && receive <= previous);
                    if kib >= 4096 {
                        assert_eq!(send, WINDOW);
                        if active < 12 {
                            assert_eq!(receive, WINDOW);
                        }
                        assert!(receive >= 16 * 1024);
                    }
                    policy.reserve(
                        &HttpStreamState::new(false, receive, HTTP_FORWARD_STREAM_OPERATION).0,
                    );
                    previous = receive;
                    sum += receive;
                }
                assert!(sum * 4 <= 3 * budget.data_limit());
                assert!(sum <= 2_560 * 1024);
            }
        }
    }

    #[test]
    fn extended_http_windows_require_a_matching_split_and_peer_cap() {
        let split = tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned();
        let budget = QueueBudget::new(tunnel_protocol::HttpWindow::RELAY_QUEUE_BYTES);

        let features = vec![split.clone(), "http-window-max-1024k-v2".to_owned()];
        let selected = tunnel_protocol::HttpWindow::KiB512.select(&features);
        let policy = HttpWindows::negotiate_configured(&budget, &features, selected);
        assert_eq!(selected, tunnel_protocol::HttpWindow::KiB512);
        assert!(policy.is_extended());
        assert_eq!(policy.for_open(false), (512 * 1024, 512 * 1024));

        let features = vec![split, "http-window-max-512k-v2".to_owned()];
        let selected = tunnel_protocol::HttpWindow::MiB1.select(&features);
        let policy = HttpWindows::negotiate_configured(&budget, &features, selected);
        assert_eq!(selected, tunnel_protocol::HttpWindow::KiB512);
        assert_eq!(policy.for_open(false), (512 * 1024, 512 * 1024));

        let features = vec!["http-window-max-512k-v2".to_owned()];
        let selected = tunnel_protocol::HttpWindow::MiB1.select(&features);
        let policy = HttpWindows::negotiate_configured(&budget, &features, selected);
        assert!(selected.is_standard());
        assert!(!policy.is_extended());
        assert_eq!(policy.for_open(false), (WINDOW, WINDOW));
    }

    #[test]
    fn framing_room_needs_the_small_256_profile_and_one_peer_offer() {
        use tunnel_protocol::HttpWindow;
        let framing = tunnel_protocol::HTTP_WINDOW_FRAMING_FEATURE.to_owned();
        let base = vec![
            tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned(),
            HttpWindow::MiB1.feature().unwrap().to_owned(),
            tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE.to_owned(),
            tunnel_protocol::http_open::PROFILE_256_FEATURE.to_owned(),
        ];
        let budget = QueueBudget::new(HttpWindow::RELAY_QUEUE_BYTES);
        for (offers, small_256, expected) in [
            (0, true, HttpWindow::MiB1.bytes()),
            (1, true, HttpWindow::FRAMED_MIB1_BYTES),
            (2, true, HttpWindow::MiB1.bytes()),
            (1, false, HttpWindow::MiB1.bytes()),
        ] {
            let mut features = base.clone();
            features.extend(std::iter::repeat_n(framing.clone(), offers));
            let policy = HttpWindows::negotiate_configured_with_pool(
                &budget,
                &features,
                HttpWindow::MiB1,
                true,
                small_256,
            );
            assert_eq!(policy.for_open(false), (expected, expected));
            assert_eq!(
                HttpWindows::framing_selected(small_256, &features),
                expected == HttpWindow::FRAMED_MIB1_BYTES
            );
        }
    }

    #[test]
    fn extended_http_large_pool_requires_the_separate_peer_capability() {
        let split = tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned();
        let max = tunnel_protocol::HttpWindow::MiB1
            .feature()
            .unwrap()
            .to_owned();
        let pool = tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE.to_owned();
        let profile_256 = tunnel_protocol::http_open::PROFILE_256_FEATURE.to_owned();
        let features = vec![split, max, pool, profile_256];
        let budget = QueueBudget::new(tunnel_protocol::HttpWindow::RELAY_QUEUE_BYTES);
        let selected = tunnel_protocol::HttpWindow::MiB1.select(&features);

        let mut ordinary =
            HttpWindows::negotiate_configured_with_pool(&budget, &features, selected, false, false);
        let mut large =
            HttpWindows::negotiate_configured_with_pool(&budget, &features, selected, true, false);
        for _ in 0..21 {
            let (state, _) =
                HttpStreamState::new(false, selected.bytes(), HTTP_FORWARD_STREAM_OPERATION);
            ordinary.reserve(&state);
            large.reserve(&state);
        }
        assert_eq!(ordinary.for_open(false), (128 * 1024, 128 * 1024));
        assert_eq!(large.for_open(false), (512 * 1024, 512 * 1024));

        let mut large_256 =
            HttpWindows::negotiate_configured_with_pool(&budget, &features, selected, true, true);
        let mut total = 0;
        for _ in 0..tunnel_http_bridge::stream::ResponseBudget::LARGE_PROFILE_SLOTS {
            let (_, grant) = large_256.for_open(false);
            assert!((64 * 1024..=selected.bytes()).contains(&grant));
            total += grant;
            let (state, _) = HttpStreamState::new(false, grant, HTTP_FORWARD_STREAM_OPERATION);
            large_256.reserve(&state);
        }
        assert!(total <= tunnel_http_bridge::stream::ResponseBudget::EXTENDED_LARGE_POOL_BYTES);

        let without_pool = features[..2].to_vec();
        let fallback = HttpWindows::negotiate_configured_with_pool(
            &budget,
            &without_pool,
            selected,
            true,
            false,
        );
        assert_eq!(
            fallback.for_open(false),
            (selected.bytes(), selected.bytes())
        );
    }

    #[test]
    fn extended_http_grants_are_fair_and_retained_until_forget() {
        let features = vec![
            tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned(),
            "http-window-max-512k-v2".to_owned(),
        ];
        let budget = QueueBudget::new(tunnel_protocol::HttpWindow::RELAY_QUEUE_BYTES);
        let selected = tunnel_protocol::HttpWindow::KiB512.select(&features);
        let mut policy = HttpWindows::negotiate_configured(&budget, &features, selected);
        let requested = selected.bytes();
        assert_eq!(policy.for_open(false), (requested, requested));

        let mut grants = Vec::new();
        for _ in 0..64 {
            let (request, response) = policy.for_open(false);
            assert_eq!(request, response, "extended grants stay symmetric");
            assert!(request > 0 && request <= requested);
            grants.push(request);
            let (state, _) = HttpStreamState::new(false, response, HTTP_FORWARD_STREAM_OPERATION);
            policy.reserve(&state);
        }
        assert!(grants.windows(2).all(|pair| pair[1] <= pair[0]));
        assert!(
            grants.iter().sum::<usize>()
                <= tunnel_http_bridge::stream::ResponseBudget::EXTENDED_POOL_BYTES
        );
        assert!(policy.for_open(false).0 < requested);

        // The actor rebuilds this pool from the retained stream table after
        // FORGET, so no reservation survives when the table is empty.
        let fresh = HttpWindows::negotiate_configured(&budget, &features, selected);
        assert_eq!(fresh.for_open(false), (requested, requested));
    }

    #[test]
    fn reads_cannot_grow_a_smaller_response_window() {
        let (mut http, _watchers) =
            HttpStreamState::new(false, 8_192, HTTP_FORWARD_STREAM_OPERATION);
        for _ in 0..3 {
            assert!(http.accept_data(vec![1; 8_192]));
            assert!(!http.accept_data(vec![2]));
            assert!(
                matches!(read_now(&mut http, false), Some(HttpRead::Data(data)) if data.len() == 8_192)
            );
        }
        assert_eq!(http.buffered_high_water, 8_192);
    }

    /// M3-22: one rotation records one observation per HTTP stream the
    /// session holds.  Over more than 64 streams the relay-wide ring drops a
    /// live stream's observation within that same rotation, which is the
    /// `observations=[]` signature; the stream's own copy survives it.
    #[test]
    fn a_rotation_over_many_streams_cannot_lose_a_live_streams_observation() {
        let diagnostics = HttpForwardDiagnostics::default();
        let streams = crate::http_forward_diagnostics::MAX_HTTP_FORWARD_RECORDS + 6;
        let mut states: Vec<HttpStreamState> = (0..streams).map(|_| state().0).collect();
        for (index, http) in states.iter_mut().enumerate() {
            record_observation(
                http,
                HttpRotationObservation {
                    stream_id: index as u64 + 1,
                    operation_id: format!("op-{index}"),
                    rotation: 7,
                    ..HttpRotationObservation::default()
                },
                &diagnostics,
            );
        }
        let ring = diagnostics.snapshot(&Default::default()).rotations;
        assert!(
            !ring.iter().any(|observation| observation.stream_id == 1),
            "the ring evicted the first stream's observation in the same rotation"
        );
        let own = states[0].live_snapshot(0, None, 0, 0, false);
        assert_eq!(own.rotation_observations.len(), 1);
        assert_eq!(own.rotation_observations[0].stream_id, 1);
        assert_eq!(own.rotation_observations[0].rotation, 7);
        // Bounded per stream, newest last.
        for rotation in 8..=12 {
            record_observation(
                &mut states[0],
                HttpRotationObservation {
                    stream_id: 1,
                    rotation,
                    ..HttpRotationObservation::default()
                },
                &diagnostics,
            );
        }
        let own = states[0].live_snapshot(0, None, 0, 0, false);
        assert_eq!(
            own.rotation_observations
                .iter()
                .map(|observation| observation.rotation)
                .collect::<Vec<_>>(),
            vec![9, 10, 11, 12]
        );
    }

    #[test]
    fn received_data_is_bounded_by_the_window_and_owes_credit_only_when_read() {
        let (mut http, _) = state();
        assert!(http.accept_data(vec![1; 100_000]));
        assert!(http.accept_data(vec![2; 31_072]));
        // One byte above the advertised window is a protocol violation and
        // is not buffered.
        assert!(!http.accept_data(vec![3; 1]));
        assert_eq!(http.buffered(), WINDOW);
        assert_eq!(http.credit_owed(), 0, "receipt never releases credit");
        let Some(HttpRead::Data(chunk)) = read_now(&mut http, false) else {
            panic!("expected a chunk");
        };
        assert_eq!(chunk.len(), 100_000);
        assert_eq!(http.buffered(), 31_072);
        assert_eq!(http.credit_owed(), 100_000);
        // A refused WINDOW_UPDATE keeps the debt; the next read adds to it.
        let Some(HttpRead::Data(_)) = read_now(&mut http, false) else {
            panic!("expected a chunk");
        };
        assert_eq!(http.credit_owed(), WINDOW as u64);
        http.settle_credit();
        assert_eq!(http.credit_owed(), 0);
        assert_eq!(read_now(&mut http, false), None);
    }

    #[test]
    fn response_fin_is_a_half_close_delivered_after_buffered_bytes() {
        let (mut http, _) = state();
        // A FIN that comes after its reader took the bytes comes alone, and
        // not after a reader that has left.
        assert!(http.accept_data(b"abc".to_vec()));
        assert_eq!(
            read_now(&mut http, false),
            Some(HttpRead::Data(b"abc".to_vec()))
        );
        http.accept_fin();
        assert!(!http.completed(), "the owner has not finished its side");
        let (tx, rx) = oneshot::channel();
        drop(rx);
        assert_eq!(http.serve_read(false, tx), 0);
        assert_eq!(read_now(&mut http, false), Some(HttpRead::Fin));
        // FIN is delivered once; a released stream then reads as closed.
        assert_eq!(read_now(&mut http, false), None);
        assert_eq!(read_now(&mut http, true), Some(HttpRead::Closed));
        // Rebuilt through the transition (was a direct `local_fin` write).
        assert!(http.mark_local_fin());
        assert!(http.completed());
    }

    #[test]
    fn reset_after_fin_is_published_with_its_order_and_discards_unread_bytes() {
        let (mut http, watchers) = state();
        assert!(http.accept_data(vec![9; 500]));
        http.accept_fin();
        assert_eq!(http.accept_reset(reset_reason::CANCELLED), 500);
        assert_eq!(
            *watchers.peer_reset.borrow(),
            Some(HttpPeerReset {
                reason: reset_reason::CANCELLED,
                after_fin: true
            })
        );
        // A second RESET keeps the first observation.
        assert_eq!(http.accept_reset(reset_reason::ADAPTER_FAILURE), 0);
        assert_eq!(
            watchers.peer_reset.borrow().map(|reset| reset.reason),
            Some(reset_reason::CANCELLED)
        );
        assert_eq!(
            read_now(&mut http, false),
            Some(HttpRead::Reset(reset_reason::CANCELLED))
        );
        assert!(!http.cancel_needed(), "the device already reset");
    }

    #[tokio::test(start_paused = true)]
    async fn m6_c427_only_a_possible_initial_http_reset_waits_for_status() {
        let stale = reset_reason::AUTHORIZATION_STALE;
        let detail = ResultDetail {
            code: "HTTP_STREAM_INTERRUPTED".to_owned(),
            execution: "not_dispatched".to_owned(),
        };
        let (mut fs, _fs_watchers) = HttpStreamState::new(false, WINDOW, FS_STREAM_OPERATION);
        assert!(!fs.begin_status_grace(stale));
        let (mut abandoned, _) = state();
        assert!(!abandoned.begin_status_grace(stale));
        for (case, expected) in [
            ("open", true),
            ("request-fin", true),
            ("response", false),
            ("consumed", false),
            ("response-fin", false),
            ("reset", false),
            ("cancel", false),
            ("synthetic", false),
            ("status", false),
            ("expired", true),
            ("other-reason", false),
        ] {
            let (mut http, watchers) = state();
            let mut reason = stale;
            match case {
                "open" => {}
                "request-fin" => assert!(http.mark_local_fin()),
                "response" => assert!(http.accept_data(vec![1])),
                "consumed" => {
                    assert!(http.accept_data(vec![1]));
                    assert_eq!(read_now(&mut http, false), Some(HttpRead::Data(vec![1])));
                }
                "response-fin" => http.accept_fin(),
                "reset" => assert!(http.mark_local_reset(reset_reason::CANCELLED)),
                "cancel" => http.note_cancel(),
                "synthetic" => assert_eq!(http.accept_reset(stale), 0),
                "status" => assert!(http.accept_status(detail.clone())),
                "expired" => reason = reset_reason::AUTHORIZATION_EXPIRED,
                "other-reason" => reason = reset_reason::ADAPTER_FAILURE,
                _ => unreachable!(),
            }
            let now = tokio::time::Instant::now();
            assert_eq!(http.begin_status_grace(reason), expected, "{case}");
            http.accept_reset(reason);
            let deadline = expected.then_some(now + std::time::Duration::from_millis(500));
            assert_eq!(http.pending_status_deadline(), deadline, "{case}");
            tokio::time::advance(std::time::Duration::from_millis(1)).await;
            assert!(!http.begin_status_grace(stale), "{case}");
            assert_eq!(http.pending_status_deadline(), deadline, "{case}");
            drop(watchers);
            assert_eq!(http.pending_status_deadline(), None, "{case}");
        }
    }

    #[test]
    fn a_parked_reader_learns_of_reset_and_release_exactly_once() {
        let (mut http, _) = state();
        let (first, mut first_rx) = oneshot::channel();
        http.park_reader(first);
        let (cancelled, gone) = oneshot::channel();
        drop(gone);
        http.park_reader(cancelled);
        assert!(matches!(
            first_rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        let (second, mut second_rx) = oneshot::channel();
        http.park_reader(second);
        assert_eq!(first_rx.try_recv(), Ok(HttpRead::Closed), "replaced");
        assert_eq!(http.accept_reset(reset_reason::ADAPTER_FAILURE), 0);
        assert_eq!(
            second_rx.try_recv(),
            Ok(HttpRead::Reset(reset_reason::ADAPTER_FAILURE))
        );
        let (mut http, _) = state();
        assert!(http.accept_data(vec![1; 10]));
        let (reader, mut reader_rx) = oneshot::channel();
        http.park_reader(reader);
        // Terminal discard: release returns the charge of unread bytes.
        assert_eq!(http.release(), 10);
        assert_eq!(reader_rx.try_recv(), Ok(HttpRead::Closed));
        assert_eq!(http.release(), 0);
    }

    #[test]
    fn a_local_reset_closes_reads_and_status_keeps_the_first_detail() {
        let (mut http, watchers) = state();
        http.mark_local_reset(reset_reason::CANCELLED);
        http.mark_local_reset(reset_reason::ADAPTER_FAILURE);
        assert_eq!(http.send.reset_requested(), Some(reset_reason::CANCELLED));
        assert_eq!(read_now(&mut http, false), Some(HttpRead::Closed));
        http.accept_status(ResultDetail {
            code: "HTTP_CANCELLED".into(),
            execution: "dispatched".into(),
        });
        http.accept_status(ResultDetail {
            code: "HTTP_BODY_LIMIT".into(),
            execution: "unknown".into(),
        });
        assert_eq!(
            watchers
                .result_status
                .borrow()
                .as_ref()
                .map(|detail| detail.code.as_str()),
            Some("HTTP_CANCELLED")
        );
    }

    #[test]
    fn freeze_publication_and_capture_record_the_exact_position() {
        let (mut http, watchers) = state();
        let mut request = Vec::new();
        let head = tunnel_http_forward::RecordHeader::new(RecordKind::RequestHead, 2)
            .expect("head")
            .encode();
        request.extend_from_slice(&head);
        request.extend_from_slice(b"{}");
        encode_body(&[5; 40], &mut request);
        // Sequenced: HEAD plus the BODY header and 10 payload bytes.
        http.observe_sequenced(&request[..10 + 8 + 10]);
        assert!(http.accept_data(END_RECORD[..3].to_vec()));
        http.publish_freeze(true);
        assert!(watchers.freeze.is_paused());
        http.capture_freeze(30, Some(Terminal::Reset(reset_reason::CANCELLED)), 7);
        let capture = http.take_freeze_capture().expect("captured");
        assert_eq!(capture.request.heads, 1);
        assert_eq!(capture.request.bodies, 1);
        assert_eq!(
            capture.request.position,
            RecordPosition::Payload {
                kind: RecordKind::Body,
                received: 10,
                total: 40
            }
        );
        assert_eq!(
            capture.response.position,
            RecordPosition::Header { received: 3 }
        );
        assert_eq!(capture.parked_bytes, 30);
        assert_eq!(capture.receive_buffered, 3);
        assert_eq!(capture.deferred_terminal, Some("reset"));
        assert_eq!(capture.frozen_last_emitted, 7);
        assert!(http.take_freeze_capture().is_none(), "taken once");
        http.publish_freeze(false);
        assert!(!watchers.freeze.is_paused());
    }

    #[test]
    fn deferred_terminal_bookkeeping_and_cancel_are_one_shot() {
        let (mut http, _) = state();
        assert!(http.cancel_needed());
        http.note_reset_deferred();
        http.note_cancel();
        assert!(!http.cancel_needed(), "at most one CANCEL per stream");
        http.note_terminal_sequenced(Terminal::Fin, 4, 1);
        http.note_terminal_sequenced(Terminal::Reset(reset_reason::CANCELLED), 5, 2);
        http.note_terminal_sequenced(Terminal::Reset(reset_reason::CANCELLED), 6, 3);
        let snapshot = http.live_snapshot(0, None, 0, 0, false);
        assert!(snapshot.request_fin_sequenced);
        assert_eq!(snapshot.reset_sequence, Some(5));
        assert_eq!(snapshot.reset_generation, Some(2));
        assert!(snapshot.reset_deferred_by_freeze);
        assert!(snapshot.cancel_sent);
        // A device that already finished needs no cancellation.
        let (mut finished, _) = state();
        finished.accept_fin();
        assert!(!finished.cancel_needed());
    }

    #[test]
    fn http_open_refusal_counter_uses_exact_protocol_pairs_and_saturates() {
        let mut maintenance = HttpMaintenance::default();
        let exact = [
            tunnel_protocol::open_refusal::AUTHORIZATION_WINDOW_EXPIRED,
            tunnel_protocol::open_refusal::STREAM_LIMIT,
            tunnel_protocol::open_refusal::OPEN_ADMISSION_FULL,
            tunnel_protocol::open_refusal::OPEN_RETENTION_FULL,
            tunnel_protocol::open_refusal::OPEN_IDEMPOTENCY_FULL,
        ];
        for refusal in exact {
            maintenance.note_open_refusal(refusal.code(), refusal.reason());
        }
        assert_eq!(maintenance.open_refusals, [1, 1, 1, 2, 0]);

        // A known code paired with the wrong reason, and a known reason paired
        // with the wrong code, are both deliberately opaque `other` events.
        maintenance.note_open_refusal(
            tunnel_protocol::open_refusal::AUTHORIZATION_WINDOW_EXPIRED.code(),
            tunnel_protocol::open_refusal::OPEN_ADMISSION_FULL.reason(),
        );
        maintenance.note_open_refusal(
            "not-a-protocol-code",
            tunnel_protocol::open_refusal::AUTHORIZATION_WINDOW_EXPIRED.reason(),
        );
        assert_eq!(maintenance.open_refusals, [1, 1, 1, 2, 2]);

        maintenance.open_refusals[4] = u64::MAX;
        maintenance.note_open_refusal("unknown", "unknown");
        assert_eq!(maintenance.open_refusals[4], u64::MAX);
    }
}
