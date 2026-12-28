//! Whose turn it is in an exchange: the client's, to send more of its request
//! or to read more of its answer, or the service's.
//!
//! A client that takes its time holds one of a machine's few places.  That
//! harms nobody until there are none left.  Then those go whose client keeps
//! the service waiting ([`crate::share`]), and never one that waits for the
//! service itself, such as a chat, an event stream or a long question.

use std::{
    fmt,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    BoxError,
    body::{Body, HttpBody},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use http::{HeaderValue, StatusCode, header};
use hyper::body::{Frame, SizeHint};
use sync_wrapper::SyncWrapper;
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::{edge, share::Held, tunnels::TunnelError};

/// A client is slow that did nothing for this long, or less than [`SLOW`] in
/// all that it was waited for in such a while.
const PATIENCE: Duration = Duration::from_secs(3);
/// Bytes a second.  A poor mobile network has several times as much.
const SLOW: u64 = 8 * 1024;

const ENDED: &str = "its place was needed";

/// One direction.  Only the task that moves it writes here; the times are in
/// microseconds since the exchange began.
#[derive(Debug, Default)]
struct Turn {
    /// Since when it is the client's, plus one, or zero while it is not.
    since: AtomicU64,
    /// How long that was in this while, and what it moved.
    waited: AtomicU64,
    moved: AtomicU64,
    /// What the while before this one came to.
    was_slow: AtomicBool,
}

const LONG: u64 = PATIENCE.as_secs() * 1_000_000;

const fn is_slow(waited: u64, moved: u64) -> bool {
    waited >= LONG && moved < SLOW * waited / 1_000_000
}

impl Turn {
    fn is_clients(&self, now: u64) {
        if self.since.load(Ordering::Relaxed) == 0 {
            self.since.store(now + 1, Ordering::Relaxed);
        }
    }

    fn is_services(&self, now: u64) {
        let since = self.since.swap(0, Ordering::Relaxed);
        if since == 0 {
            return;
        }
        let waited = self.waited.load(Ordering::Relaxed) + (now + 1).saturating_sub(since);
        self.waited.store(waited, Ordering::Relaxed);
    }

    fn moved(&self, bytes: usize) {
        let moved = self.moved.load(Ordering::Relaxed) + bytes as u64;
        let waited = self.waited.load(Ordering::Relaxed);
        if waited < LONG {
            self.moved.store(moved, Ordering::Relaxed);
            return;
        }
        self.was_slow
            .store(is_slow(waited, moved), Ordering::Relaxed);
        self.waited.store(0, Ordering::Relaxed);
        self.moved.store(0, Ordering::Relaxed);
    }

    /// `None` while it is not the client's, or whether that one is slow.
    fn waits_for_client(&self, now: u64) -> Option<bool> {
        let since = self.since.load(Ordering::Relaxed).checked_sub(1)?;
        let this_time = now.saturating_sub(since);
        let waited = self.waited.load(Ordering::Relaxed) + this_time;
        Some(
            this_time >= LONG
                || self.was_slow.load(Ordering::Relaxed)
                || is_slow(waited, self.moved.load(Ordering::Relaxed)),
        )
    }
}

/// Why an exchange ends before its time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Why {
    /// Its client keeps the service waiting.
    Stalled,
    /// Its place was only lent, and an app that the machine knows has come.
    TakenBack,
}

/// An answer on its way, with the place it is sent in.
struct Answer {
    body: Body,
    _held: Held,
}

pub(crate) struct Exchange {
    began: Instant,
    upload: Turn,
    answer: Turn,
    leave: CancellationToken,
    /// How it ended, once: `None` when by itself.
    over: OnceLock<Option<Why>>,
    /// Of a WebSocket that somebody else carries.
    carried: OnceLock<CancellationToken>,
    /// Here, so that it can end while the client reads nothing: its connection
    /// asks for no more of it then.
    sent: watch::Sender<Option<SyncWrapper<Answer>>>,
}

impl fmt::Debug for Exchange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut exchange = formatter.debug_struct("Exchange");
        exchange.field("upload", &self.upload);
        exchange
            .field("answer", &self.answer)
            .finish_non_exhaustive()
    }
}

impl Exchange {
    pub(crate) fn new() -> Self {
        Self {
            began: Instant::now(),
            upload: Turn::default(),
            answer: Turn::default(),
            leave: CancellationToken::new(),
            over: OnceLock::new(),
            carried: OnceLock::new(),
            sent: watch::Sender::new(None),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.began.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    /// `None` when it waits for the service, or has to leave already.
    /// Otherwise whether its client is slow.
    pub(crate) fn waits_for_client(&self) -> Option<bool> {
        if self.leave.is_cancelled() {
            return None;
        }
        let now = self.now();
        let turns = [&self.upload, &self.answer];
        let waiting = turns.into_iter().filter_map(|it| it.waits_for_client(now));
        waiting.reduce(|one, other| one || other)
    }

    /// It has given its place back.  Whoever chose it a moment ago to make
    /// room has the place as well, and nobody was cut off for that.
    pub(crate) fn finish(&self) {
        let _ = self.over.set(None);
    }

    /// End it, for somebody else to have its place.
    pub(crate) fn end(&self, why: Why) {
        if self.over.set(Some(why)).is_err() {
            return;
        }
        match why {
            Why::Stalled => edge::count_stalled(),
            Why::TakenBack => edge::count_taken_back(),
        }
        self.leave.cancel();
        if let Some(carried) = self.carried.get() {
            carried.cancel();
        }
        drop(self.sent.send_replace(None));
    }

    pub(crate) fn has_to_leave(&self) -> WaitForCancellationFutureOwned {
        self.leave.clone().cancelled_owned()
    }

    /// Cancel `carried` too when it ends early.
    pub(crate) fn ends(&self, carried: CancellationToken) {
        let carried = self.carried.get_or_init(|| carried);
        if self.leave.is_cancelled() {
            carried.cancel();
        }
    }

    /// What its client hears, if it had to leave before there was an answer.
    pub(crate) fn told(&self) -> Option<Response> {
        self.over.get().copied().flatten().map(|why| {
            if why == Why::TakenBack {
                return edge::unavailable(TunnelError::Busy);
            }
            let mut response = (
                StatusCode::REQUEST_TIMEOUT,
                [
                    (header::CONTENT_TYPE, "text/plain; charset=UTF-8"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                "the request came too slowly for a busy device\n",
            )
                .into_response();
            let headers = response.headers_mut();
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            edge::mark_error(headers, edge::STALLED);
            response
        })
    }
}

/// What a client sends.
pub(crate) struct Upload {
    body: Body,
    exchange: Arc<Exchange>,
    leave: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl Upload {
    pub(crate) fn new(body: Body, exchange: Arc<Exchange>) -> Self {
        let leave = Box::pin(exchange.has_to_leave());
        Self {
            body,
            exchange,
            leave,
        }
    }
}

impl HttpBody for Upload {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.leave.as_mut().poll(context).is_ready() {
            return Poll::Ready(Some(Err(ENDED.into())));
        }
        let frame = Pin::new(&mut self.body).poll_frame(context);
        let exchange = &self.exchange;
        if let Poll::Ready(frame) = &frame {
            exchange.upload.is_services(exchange.now());
            if let Some(Ok(frame)) = frame {
                exchange.upload.moved(size(frame));
            }
        } else {
            exchange.upload.is_clients(exchange.now());
        }
        frame.map(|frame| frame.map(|frame| frame.map_err(Into::into)))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Upload {
    /// The service has all of it, or wants no more.
    fn drop(&mut self) {
        self.exchange.upload.is_services(self.exchange.now());
    }
}

/// What a client reads.  The answer itself is in its [`Exchange`].
pub(crate) struct Sent {
    exchange: Arc<Exchange>,
    leave: Pin<Box<WaitForCancellationFutureOwned>>,
    ended: bool,
}

impl Sent {
    pub(crate) fn new(exchange: Arc<Exchange>, body: Body, held: Held) -> Self {
        let ended = body.is_end_stream();
        let answer = Answer { body, _held: held };
        exchange.sent.send_replace(Some(SyncWrapper::new(answer)));
        // end cancels before taking the answer. If it already ran before
        // publication, the client may never poll again to give up the slot.
        if exchange.leave.is_cancelled() {
            drop(exchange.sent.send_replace(None));
        }
        Self {
            leave: Box::pin(exchange.has_to_leave()),
            exchange,
            ended,
        }
    }
}

impl HttpBody for Sent {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.exchange.answer.is_services(self.exchange.now());
        // Not the answer then, which may still be there for a moment: whoever
        // takes it away wakes nobody who waits for more of it.
        if self.leave.as_mut().poll(context).is_ready() {
            self.ended = true;
            return Poll::Ready(Some(Err(ENDED.into())));
        }
        let mut ended = true;
        let mut frame = Poll::Ready(Some(Err(ENDED.into())));
        self.exchange.sent.send_if_modified(|sent| {
            if let Some(answer) = sent {
                let body = &mut answer.get_mut().body;
                frame = Pin::new(&mut *body)
                    .poll_frame(context)
                    .map(|frame| frame.map(|frame| frame.map_err(Into::into)));
                ended = body.is_end_stream();
            }
            false
        });
        self.ended = ended;
        if let Poll::Ready(Some(Ok(frame))) = &frame {
            self.exchange.answer.moved(size(frame));
            // Nothing is asked of the client after the last one.
            if !ended {
                self.exchange.answer.is_clients(self.exchange.now());
            }
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.ended
    }
}

impl Drop for Sent {
    fn drop(&mut self) {
        // The place too, which is not given back within the change.
        drop(self.exchange.sent.send_replace(None));
    }
}

fn size(frame: &Frame<Bytes>) -> usize {
    frame.data_ref().map_or(0, Bytes::len)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1_000_000;

    #[derive(Default)]
    struct Woken(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// An exchange with a place, and its answer.
    fn answered(body: Body) -> (Arc<Exchange>, Sent) {
        let shares = crate::share::Shares::new(100, 100);
        let client = std::net::IpAddr::from([192, 0, 2, 1]);
        let id = uuid::Uuid::from_u128(1);
        let mut held = shares.stream(client, id, "ann", id).expect("a place");
        let exchange = held.exchange(&mut http::Request::new(Body::empty()));
        (exchange.clone(), Sent::new(exchange, body, held))
    }

    fn poll(sent: &mut Sent, woken: &Arc<Woken>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let waker = woken.clone().into();
        Pin::new(sent).poll_frame(&mut Context::from_waker(&waker))
    }

    #[test]
    fn a_late_answer_cannot_hold_an_evicted_place_until_polled() {
        let shares = crate::share::Shares::new(1, 1);
        let id = uuid::Uuid::from_u128(1);
        let place = || shares.stream([192, 0, 2, 1].into(), id, "ann", id);
        let mut held = place().unwrap();
        let exchange = held.exchange(&mut http::Request::new(Body::empty()));
        // The answer arrives after end has already removed any body.
        exchange.end(Why::Stalled);
        let mut sent = Sent::new(exchange, Body::from("late"), held);
        let next = place().expect("a stalled client might never poll its answer");
        assert!(matches!(
            poll(&mut sent, &Arc::default()),
            Poll::Ready(Some(Err(_)))
        ));
        drop(sent);
        assert!(place().is_none(), "the place is returned exactly once");
        drop(next);
        assert!(place().is_some());
    }

    /// Its connection asks for more just when the exchange has to leave and
    /// the answer is not taken away yet.  Nobody would wake it later.
    #[test]
    fn a_reader_does_not_wait_for_an_answer_that_is_going() {
        let silent = futures_util::stream::pending::<Result<Bytes, BoxError>>();
        let (exchange, mut sent) = answered(Body::from_stream(silent));
        let woken = Arc::default();
        assert!(poll(&mut sent, &woken).is_pending());
        // The first half of `end`.
        exchange.leave.cancel();
        assert_eq!(woken.0.load(Ordering::Relaxed), 1);
        assert!(matches!(poll(&mut sent, &woken), Poll::Ready(Some(Err(_)))));
        assert!(sent.is_end_stream());
    }

    /// Somebody chose it to make room, and it was over before they said so.
    #[test]
    fn what_ended_by_itself_was_not_cut_off() {
        let (exchange, sent) = answered(Body::from("all of it"));
        drop(sent);
        exchange.end(Why::Stalled);
        assert!(exchange.told().is_none());
        assert!(!exchange.leave.is_cancelled());

        let (exchange, sent) = answered(Body::from("all of it"));
        exchange.end(Why::Stalled);
        drop(sent);
        assert!(exchange.told().is_some());
    }

    #[test]
    fn nobody_waits_for_a_client_that_has_it_all() {
        let (exchange, mut sent) = answered(Body::from("all of it"));
        assert!(matches!(
            poll(&mut sent, &Arc::default()),
            Poll::Ready(Some(Ok(_)))
        ));
        assert!(sent.is_end_stream());
        assert_eq!(exchange.waits_for_client(), None);
        let more = futures_util::stream::iter([Ok::<_, BoxError>("a"), Ok("b")]);
        let (exchange, mut sent) = answered(Body::from_stream(more));
        assert!(matches!(
            poll(&mut sent, &Arc::default()),
            Poll::Ready(Some(Ok(_)))
        ));
        assert_eq!(exchange.waits_for_client(), Some(false));
    }

    /// A piece of `bytes` that took the client `took`, again and again.
    fn moves(turn: &Turn, now: &mut u64, pieces: u64, bytes: usize, took: u64) {
        for _ in 0..pieces {
            turn.is_clients(*now);
            *now += took;
            turn.is_services(*now);
            turn.moved(bytes);
        }
    }

    #[test]
    fn who_does_nothing_or_little_is_slow() {
        let (turn, mut now) = (Turn::default(), 0);
        assert_eq!(turn.waits_for_client(now), None);
        turn.is_clients(now);
        assert_eq!(turn.waits_for_client(now + SECOND), Some(false));
        assert_eq!(turn.waits_for_client(now + 3 * SECOND), Some(true));
        // As much as nothing, five times a second.
        let turn = Turn::default();
        moves(&turn, &mut now, 20, 1, SECOND / 5);
        turn.is_clients(now);
        assert_eq!(turn.waits_for_client(now), Some(true));
        // One that made up for it since.
        moves(&turn, &mut now, 40, 1 << 14, SECOND / 5);
        turn.is_clients(now);
        assert_eq!(turn.waits_for_client(now), Some(false));
        // What it did long ago does not help.
        moves(&turn, &mut now, 1, 1 << 30, 1);
        moves(&turn, &mut now, 40, 1, SECOND / 5);
        turn.is_clients(now);
        assert_eq!(turn.waits_for_client(now), Some(true));
    }

    #[test]
    fn time_that_the_service_takes_is_not_the_clients() {
        let (turn, mut now) = (Turn::default(), 0);
        for _ in 0..10 {
            moves(&turn, &mut now, 1, 100, SECOND / 100);
            now += 60 * SECOND;
            assert_eq!(turn.waits_for_client(now), None);
        }
        turn.is_clients(now);
        assert_eq!(turn.waits_for_client(now), Some(false));
    }
}
