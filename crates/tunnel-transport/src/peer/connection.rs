//! Pooled client connection lifecycle, phase machine, idle eviction, and
//! bounded task draining.

use std::{
    future::Future,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::Request;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

use super::{
    ClientSender, PeerCarrier, PeerClientStream, PeerDestination, PeerOpenProgress,
    PeerRequestPolicy, PeerTransportError, PeerTransportLimits, PeerTransportOpenStage,
    SharedPeerPins, VerifyPinSnapshot, classify_client_stream_error, map_probe_error,
    stream_budgets, tcp,
    wire::{self, ClientRx, ClientTx, H2Response, H3Tx},
    with_checkout_deadline,
};
use crate::{
    peer_silence::{self, LastLook, PeerSilence},
    tls::TlsIdentity,
};

/// One peer connection, whatever carries it: what closes it and says whether
/// it has ended.
#[derive(Clone)]
pub(super) enum PeerLink {
    Quic(quinn::Connection),
    Tcp(tcp::TcpLink),
}

impl PeerLink {
    /// Close the connection. Only QUIC can tell the peer why.
    pub(super) fn close(&self, code: u32, reason: &[u8]) {
        match self {
            Self::Quic(connection) => connection.close(quinn::VarInt::from_u32(code), reason),
            Self::Tcp(link) => link.close(),
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        match self {
            Self::Quic(connection) => connection.close_reason().is_some(),
            Self::Tcp(link) => link.is_closed(),
        }
    }

    /// The transport itself has ended. A caller also observes local cancellation.
    pub(super) async fn closed(&self) {
        match self {
            Self::Quic(connection) => {
                connection.closed().await;
            }
            Self::Tcp(link) => link.closed().await,
        }
    }

    /// The QUIC connection itself, for tests that speak QUIC directly.
    #[cfg(test)]
    pub(super) fn quic(&self) -> &quinn::Connection {
        match self {
            Self::Quic(connection) => connection,
            Self::Tcp(_) => panic!("this peer connection is not QUIC"),
        }
    }

    /// QUIC's own frame counters; a TCP carrier has none.
    pub(super) fn stats(&self) -> Option<quinn::ConnectionStats> {
        match self {
            Self::Quic(connection) => Some(connection.stats()),
            Self::Tcp(_) => None,
        }
    }
}

/// The value of a pooled connection's use counter once its idle eviction has
/// claimed it.  No open is admitted after that.
pub(super) const CONNECTION_EVICTED: u64 = u64::MAX;

/// Count one request open against a pooled connection's use counter.
/// Returns `false` when idle eviction has already claimed the connection.
pub(super) fn record_connection_use(uses: &AtomicU64) -> bool {
    uses.try_update(Ordering::AcqRel, Ordering::Acquire, |uses| {
        (uses != CONNECTION_EVICTED).then(|| uses.saturating_add(1).min(CONNECTION_EVICTED - 1))
    })
    .is_ok()
}

/// What the watcher of a pooled client connection needs to close it once it
/// has gone unused for the configured idle timeout (E1-23).
///
/// Before QUIC keep-alive, an unused pooled connection was closed by the
/// QUIC idle timeout.  Keep-alive holds a healthy connection open
/// indefinitely, so the pool's idle eviction is explicit: a connection with
/// no request stream, on which no request has been opened for
/// `idle_timeout`, is closed by this side.
pub(super) struct ConnectionIdleEviction {
    /// Checkouts and opens counted on the connection;
    /// [`CONNECTION_EVICTED`] once claimed.
    pub(super) uses: Arc<AtomicU64>,
    /// Handles to the connection that callers currently hold.
    pub(super) handles: Arc<AtomicUsize>,
    pub(super) stream_permits: Arc<Semaphore>,
    pub(super) max_streams: usize,
    pub(super) idle_timeout: Duration,
    pub(super) phase: Arc<ClientConnectionEvents>,
}

/// One observation of an unused connection: its use counter and when it was
/// first seen with that value and no stream.
#[derive(Clone, Copy)]
pub(super) struct IdleMark {
    pub(super) uses: u64,
    pub(super) since: Instant,
}

impl ConnectionIdleEviction {
    /// How often the connection is sampled.  A use is therefore noticed
    /// within one interval, and eviction happens between one and one and a
    /// quarter idle timeouts after the last use, never earlier.
    pub(super) fn sample_interval(&self) -> Duration {
        std::cmp::max(self.idle_timeout / 4, Duration::from_millis(1))
    }

    /// When to look at the connection next: one sample interval on, or the
    /// instant an unused connection's idle timeout ends if that is sooner.
    ///
    /// It keeps sampling while a connection is marked unused.  Sleeping
    /// straight through to the end of the idle timeout would notice a use
    /// made in between only then, and restart the idle period from that
    /// late sample: eviction up to two idle timeouts after the last use.
    pub(super) fn next_sample(&self, mark: Option<IdleMark>, now: Instant) -> Instant {
        let periodic = now + self.sample_interval();
        match mark {
            Some(mark) => {
                std::cmp::max(std::cmp::min(mark.since + self.idle_timeout, periodic), now)
            }
            None => periodic,
        }
    }

    /// Sample the connection.  Returns `true` once it has been claimed for
    /// eviction; the caller then closes it.
    ///
    /// The claim is one compare-and-swap on the use counter against the
    /// value first seen `idle_timeout` ago with no stream and no handle out.
    /// The pool counts a checkout on that counter before it hands the
    /// connection out ([`ConnectionHandleLease::checkout`]), so a checkout
    /// either lands first (the claim fails and the connection stays) or
    /// finds the connection claimed, and the pool dials a replacement.  A
    /// handle that was handed out is counted in `handles` until its last
    /// clone is dropped, so it is never claimed under its holder.
    pub(super) fn claim_if_idle(&self, mark: &mut Option<IdleMark>, now: Instant) -> bool {
        // A caller holding a handle may open on it at any moment, however
        // long ago it was checked out: the connection is in use.
        if self.stream_permits.available_permits() != self.max_streams
            || self.handles.load(Ordering::Acquire) != 0
        {
            *mark = None;
            return false;
        }
        let uses = self.uses.load(Ordering::Acquire);
        match *mark {
            Some(seen) if seen.uses == uses => {
                if now.saturating_duration_since(seen.since) < self.idle_timeout {
                    return false;
                }
                if self
                    .uses
                    .compare_exchange(
                        uses,
                        CONNECTION_EVICTED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    return true;
                }
                *mark = None;
                false
            }
            _ => {
                *mark = Some(IdleMark { uses, since: now });
                false
            }
        }
    }
}

/// Watch one peer connection for the reasons this side closes it without
/// being asked: its peer's pin is withdrawn, its peer went silent, or (pooled
/// client connections only) it has gone unused for the configured idle timeout.
pub(super) fn spawn_pin_watcher(
    identity: &TlsIdentity,
    pins: &SharedPeerPins,
    connection: &PeerLink,
    cancel: CancellationToken,
    idle: Option<ConnectionIdleEviction>,
    silence: Option<PeerSilence>,
    last_look: LastLook,
) -> JoinHandle<()> {
    let pin = identity.spki_sha256();
    let mut updates = pins.subscribe();
    let connection = connection.clone();
    tokio::spawn(async move {
        // An absolute instant, kept across loop iterations: pin updates
        // must not be able to postpone the idle sample.
        let mut mark = None;
        let mut next_sample = idle.as_ref().map(|_| Instant::now());
        let gone = async {
            match &connection {
                PeerLink::Quic(connection) => {
                    peer_silence::until_gone(connection, silence, &last_look).await;
                }
                // Its driver asks, because it holds the only way to.
                PeerLink::Tcp(_) => std::future::pending().await,
            }
        };
        tokio::pin!(gone);
        loop {
            if !updates.borrow().contains(pin) {
                cancel.cancel();
                connection.close(0, b"peer pin revoked");
                break;
            }
            tokio::select! {
                _ = cancel.cancelled() => break,
                changed = updates.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
                () = &mut gone => {
                    if let Some(idle) = &idle {
                        publish_client_connection_event(
                            &idle.phase,
                            ClientConnectionEvent::Shutdown,
                        );
                    }
                    cancel.cancel();
                    connection.close(0, b"peer silent");
                    tracing::warn!("closed a connection to a peer that stopped answering");
                    break;
                }
                _ = idle_sample_due(next_sample) => {
                    let Some(idle) = &idle else { continue };
                    let now = Instant::now();
                    if !idle.claim_if_idle(&mut mark, now) {
                        next_sample = Some(idle.next_sample(mark, now));
                    } else {
                        // The same order as every local close: publish the
                        // phase, cancel, then close QUIC, without yielding.
                        publish_client_connection_event(
                            &idle.phase,
                            ClientConnectionEvent::Shutdown,
                        );
                        cancel.cancel();
                        connection.close(0, b"peer connection idle");
                        tracing::debug!("closed an unused pooled peer connection");
                        break;
                    }
                }
            }
        }
    })
}

/// Resolve when the next idle sample is due, or never for a connection that
/// has no idle eviction.
pub(super) async fn idle_sample_due(next_sample: Option<Instant>) {
    match next_sample {
        Some(next_sample) => tokio::time::sleep_until(next_sample).await,
        None => std::future::pending().await,
    }
}

pub(super) struct ClientConnection {
    /// See [`PeerConnectionHandle::incarnation`].
    pub(super) incarnation: u64,
    pub(super) destination: PeerDestination,
    pub(super) identity: TlsIdentity,
    pub(super) pin_provider: SharedPeerPins,
    pub(super) connection: PeerLink,
    pub(super) sender: RequestSender,
    /// Join requests to the one task that owns the handles of this
    /// connection's driver and pin watcher
    /// ([`supervise_client_connection`]).
    pub(super) joins: mpsc::Sender<JoinRequest>,
    pub(super) stream_permits: Arc<Semaphore>,
    /// Checkouts and request opens counted on this connection, shared with
    /// its watcher's idle eviction ([`ConnectionIdleEviction`]).
    pub(super) uses: Arc<AtomicU64>,
    /// Handles to this connection currently held by callers
    /// ([`ConnectionHandleLease`]).
    pub(super) handles: Arc<AtomicUsize>,
    pub(super) connection_bytes: Arc<AtomicUsize>,
    pub(super) limits: PeerTransportLimits,
    /// Emergency and local close.  Also cancelled from outside this
    /// connection: by the owning client's shutdown (it is a child of the
    /// client's token) and by the pin watcher on revocation.
    pub(super) cancel: CancellationToken,
    /// Where this connection is in its life; see [`ClientConnectionPhase`].
    /// A peer-observed GOAWAY is kept apart from `cancel` so existing
    /// streams stay alive until their leases are returned.
    pub(super) phase: Arc<ClientConnectionEvents>,
    /// Whether the peer acknowledges nothing at the moment
    /// ([`crate::peer_silence`]).
    pub(super) last_look: LastLook,
    /// The local peer identity generation read immediately before this
    /// connection's handshake began (0 when the client has no rotating
    /// identity).  Read *before* the dial, so a rotation racing the handshake
    /// can only make a connection look older than it is -- which retires it
    /// early -- and never newer.
    pub(super) local_generation: u64,
    /// Which of the client's carriers it runs over, by its place in the list.
    pub(super) carrier: usize,
    pub(super) runs_over: PeerCarrier,
    pub(super) _connection_permit: OwnedSemaphorePermit,
}

/// How a client connection opens a request stream.
pub(super) enum RequestSender {
    Http3 {
        /// The connection's HTTP/3 request sender as it was built.  It is
        /// never used in place: every open dispatches on its own clone,
        /// which is how HTTP/3 shares one connection between concurrent
        /// requests.
        ///
        /// As built it still carries the connection's one GREASE frame, and
        /// so does every clone of it: a clone's first dispatched request
        /// stream writes that frame when it finishes.  Only opens that find
        /// `dispatched` empty clone this one.
        built: ClientSender,
        /// A sender that has dispatched a request, set once by the first
        /// open that succeeds.  Its GREASE frame is spent, so the clones
        /// every later open dispatches on write none: the frame goes out
        /// once per connection, as it did when all opens shared one sender.
        /// Opens that race the connection's very first dispatch each still
        /// carry one.
        dispatched: OnceLock<ClientSender>,
    },
    Http2 {
        sender: h2::client::SendRequest<Bytes>,
        /// The largest body chunk to hand to a caller.
        largest: usize,
    },
}

impl RequestSender {
    pub(super) async fn open(
        &self,
        request: Request<()>,
    ) -> Result<(ClientTx, ClientRx), PeerTransportError> {
        match self {
            Self::Http3 { built, dispatched } => {
                let (mut sender, first_dispatch) = match dispatched.get() {
                    Some(sender) => (sender.clone(), false),
                    None => (built.clone(), true),
                };
                let stream = sender
                    .send_request(request)
                    .await
                    .map_err(classify_client_stream_error)?;
                if first_dispatch {
                    // This sender's GREASE frame went to the stream just
                    // opened.  Losing the race to another first dispatch
                    // drops it instead.
                    let _ = dispatched.set(sender);
                }
                let (send, recv) = stream.split();
                Ok((ClientTx::H3(H3Tx::new(send)), ClientRx::H3(recv)))
            }
            Self::Http2 { sender, largest } => {
                let classify = |error| wire::classify_h2_error(&error);
                let mut sender = sender.clone().ready().await.map_err(classify)?;
                let (response, send) = sender.send_request(request, false).map_err(classify)?;
                Ok((
                    ClientTx::H2(send),
                    ClientRx::H2(H2Response::Head(response, *largest)),
                ))
            }
        }
    }
}

/// Why this side closed a pooled client connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LocalCloseCause {
    /// An ordinary shutdown, replacement or drop.
    Shutdown,
    /// [`PeerClient::retire_local_generations_before`] closed it; its streams
    /// report [`PeerTransportError::LocalIdentityRetired`].
    IdentityRetired,
}

/// The life of one pooled client connection.
///
/// `Live -> RemoteGoAway -> Closed`, or `Live -> Closed` directly.  The
/// tasks behind a closed connection are joined by its supervisor
/// ([`supervise_client_connection`]), whose own `Serving -> Joining ->
/// Joined` progress is that task's control flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ClientConnectionPhase {
    /// Usable for new request streams.
    Live,
    /// The peer sent (or implied) GOAWAY. Open no more streams. On HTTP/3
    /// the driver acknowledges it once every stream lease is returned.
    RemoteGoAway,
    /// This side closed the connection.  `remote_goaway` records whether a
    /// peer GOAWAY had also been observed, so a later open is still refused
    /// as the pre-dispatch [`PeerTransportError::GoAway`].
    Closed {
        cause: LocalCloseCause,
        remote_goaway: bool,
    },
}

/// What can move a [`ClientConnectionPhase`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ClientConnectionEvent {
    /// A peer GOAWAY was observed, at request open, on an open stream, or by
    /// the driver.
    RemoteGoAway,
    /// This side is shutting the connection down.
    Shutdown,
    /// This side is closing the connection because its local identity was
    /// retired.
    IdentityRetired,
}

impl ClientConnectionPhase {
    /// Whether a peer GOAWAY has been observed on this connection.
    pub(super) fn remote_goaway(self) -> bool {
        matches!(
            self,
            Self::RemoteGoAway
                | Self::Closed {
                    remote_goaway: true,
                    ..
                }
        )
    }

    /// Whether this connection was closed because its identity was retired.
    pub(super) fn identity_retired(self) -> bool {
        matches!(
            self,
            Self::Closed {
                cause: LocalCloseCause::IdentityRetired,
                ..
            }
        )
    }
}

/// Events only accumulate. Retirement includes local shutdown, so a
/// later ordinary shutdown cannot erase it. Remote GOAWAY is independent.
#[derive(Default)]
pub(super) struct ClientConnectionEvents {
    pub(super) flags: AtomicU8,
    pub(super) goaway: tokio::sync::Notify,
    pub(super) waiting_h2: AtomicUsize,
}

impl ClientConnectionEvents {
    const GOAWAY: u8 = 1;
    const SHUTDOWN: u8 = 2;
    const RETIRED: u8 = 4;

    pub(super) fn current(&self) -> ClientConnectionPhase {
        let flags = self.flags.load(Ordering::Acquire);
        let remote_goaway = flags & Self::GOAWAY != 0;
        if flags & Self::SHUTDOWN != 0 {
            let cause = if flags & Self::RETIRED != 0 {
                LocalCloseCause::IdentityRetired
            } else {
                LocalCloseCause::Shutdown
            };
            ClientConnectionPhase::Closed {
                cause,
                remote_goaway,
            }
        } else if remote_goaway {
            ClientConnectionPhase::RemoteGoAway
        } else {
            ClientConnectionPhase::Live
        }
    }

    pub(super) fn register_h2_wait(&self) -> WaitingH2<'_> {
        self.waiting_h2.fetch_add(1, Ordering::Relaxed);
        WaitingH2(&self.waiting_h2)
    }
}

/// The H2 driver only needs to inspect its sender while checkouts wait.
pub(super) struct WaitingH2<'a>(&'a AtomicUsize);

impl Drop for WaitingH2<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) fn publish_client_connection_event(
    phase: &ClientConnectionEvents,
    event: ClientConnectionEvent,
) -> bool {
    use ClientConnectionEvents as Events;
    let mask = match event {
        ClientConnectionEvent::RemoteGoAway => Events::GOAWAY,
        ClientConnectionEvent::Shutdown => Events::SHUTDOWN,
        ClientConnectionEvent::IdentityRetired => Events::SHUTDOWN | Events::RETIRED,
    };
    let old = phase.flags.fetch_or(mask, Ordering::AcqRel);
    if old & mask == mask {
        return false;
    }
    if event == ClientConnectionEvent::RemoteGoAway {
        phase.goaway.notify_waiters();
    }
    true
}

/// A stop can arrive between polling the stop future and the checkout
/// in one poll. Local close publishes the phase before cancelling the
/// token. A token can also be cancelled independently of the phase.
pub(super) fn after_stream_wait(
    phase: ClientConnectionPhase,
    cancel: &CancellationToken,
    transport_closed: impl FnOnce() -> bool,
    result: Result<OwnedSemaphorePermit, PeerTransportError>,
) -> Result<OwnedSemaphorePermit, PeerTransportError> {
    if matches!(phase, ClientConnectionPhase::Closed { .. }) || cancel.is_cancelled() {
        Err(PeerTransportError::Cancelled)
    } else if phase.remote_goaway() && matches!(result, Ok(_) | Err(PeerTransportError::Capacity)) {
        Err(PeerTransportError::GoAway)
    } else if result.is_ok() && transport_closed() {
        // TCP driver exit and QUIC connection loss are independent of
        // local cancellation. Dropping the grant returns just this place.
        Err(PeerTransportError::Quic(
            "peer connection is closed".to_owned(),
        ))
    } else {
        result
    }
}

/// Inspect a dedicated HTTP/2 sender that never dispatches requests. It
/// has no pending stream, so poll_ready reports the connection state but
/// does not register a waker for subsequent GOAWAY frames.
pub(super) fn h2_open_error(sender: &mut h2::client::SendRequest<Bytes>) -> Option<h2::Error> {
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match sender.poll_ready(&mut context) {
        std::task::Poll::Ready(Err(error)) => Some(error),
        _ => None,
    }
}

pub(super) fn observe_h2_goaway(
    sender: &mut h2::client::SendRequest<Bytes>,
    phase: &ClientConnectionEvents,
) {
    if let Some(error) = h2_open_error(sender)
        && error.is_go_away()
        && matches!(wire::classify_h2_error(&error), PeerTransportError::GoAway)
    {
        publish_client_connection_event(phase, ClientConnectionEvent::RemoteGoAway);
    }
}

/// Resolve once a peer GOAWAY has been observed on the connection.
pub(super) async fn remote_goaway_observed(phase: &ClientConnectionEvents) {
    // An announcement after this creation wakes the Notified even if
    // it has not yet been polled. Earlier announcements set the bit.
    let announced = phase.goaway.notified();
    if !phase.current().remote_goaway() {
        announced.await;
    }
}

/// A request to join one client connection's driver and pin watcher.  The
/// first one joins them under its deadline; every later one is answered `Ok`
/// at once, whether or not that join has finished.
pub(super) struct JoinRequest {
    pub(super) deadline: Instant,
    pub(super) reply: oneshot::Sender<Result<(), PeerTransportError>>,
}

/// Join requests buffered for one client connection's supervisor.
///
/// One: a caller whose request does not fit waits in `send`.  The supervisor
/// answers every request after the first without waiting, so the queue
/// drains as fast as the task is scheduled.
pub(super) const CONNECTION_JOIN_QUEUE: usize = 1;

/// Own the handles of one client connection's driver and pin watcher.
///
/// Single ownership replaces a shared take-once slot: the two handles are
/// joined here exactly once.  The task is `Serving` until the first join
/// request, `Joining` while it joins the two tasks under that request's
/// deadline, and `Joined` afterwards.  When the connection is dropped
/// without a join, the request channel closes and both tasks are aborted.
pub(super) async fn supervise_client_connection(
    mut joins: mpsc::Receiver<JoinRequest>,
    driver: JoinHandle<Result<(), PeerTransportError>>,
    pin_watcher: JoinHandle<()>,
) {
    // Serving.
    let Some(JoinRequest { deadline, reply }) = joins.recv().await else {
        driver.abort();
        pin_watcher.abort();
        return;
    };

    // Joining.  Later requests are answered while the join is in progress.
    let join = join_client_connection_tasks(driver, pin_watcher, deadline);
    tokio::pin!(join);
    let mut connection_alive = true;
    let result = loop {
        tokio::select! {
            biased;
            result = &mut join => break result,
            request = joins.recv(), if connection_alive => match request {
                Some(request) => {
                    let _ = request.reply.send(Ok(()));
                }
                None => connection_alive = false,
            },
        }
    };
    let _ = reply.send(result);

    // Joined.
    while let Some(request) = joins.recv().await {
        let _ = request.reply.send(Ok(()));
    }
}

/// Join a closed client connection's driver and pin watcher under one
/// absolute deadline, aborting whichever does not stop in time.
pub(super) async fn join_client_connection_tasks(
    driver: JoinHandle<Result<(), PeerTransportError>>,
    pin_watcher: JoinHandle<()>,
    deadline: Instant,
) -> Result<(), PeerTransportError> {
    let mut first_error = None;
    match join_handle_until(driver, deadline).await {
        Some(Err(error)) => first_error = Some(PeerTransportError::Task(error)),
        Some(Ok(Err(error))) => first_error = Some(error),
        None => {
            first_error.get_or_insert(PeerTransportError::Timeout);
            tracing::warn!("peer HTTP/3 driver exceeded drain timeout");
        }
        Some(Ok(Ok(()))) => {}
    }
    match join_handle_until(pin_watcher, deadline).await {
        Some(Err(error)) => {
            first_error.get_or_insert(PeerTransportError::Task(error));
        }
        None => {
            first_error.get_or_insert(PeerTransportError::Timeout);
            tracing::warn!("peer pin watcher exceeded drain timeout");
        }
        Some(Ok(())) => {}
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// The QUIC application close code a relay uses when it closes a connection
/// established under a local peer identity it has retired.  Distinct from
/// the transport's ordinary `0` so a peer's diagnostics can tell a rotation
/// apart from a shutdown.
pub const LOCAL_IDENTITY_RETIRED_CODE: u32 = 0x4b52;

/// The close reason sent with [`LOCAL_IDENTITY_RETIRED_CODE`].
pub const LOCAL_IDENTITY_RETIRED_REASON: &[u8] = b"local identity retired";

impl ClientConnection {
    pub(super) fn phase(&self) -> ClientConnectionPhase {
        self.phase.current()
    }

    /// Apply `event` to this connection.  Closing it, for either cause, also
    /// cancels its token, as every local close does (M7-C105), so the driver
    /// classifies the close as the one this side asked for.
    pub(super) fn on_event(&self, event: ClientConnectionEvent) {
        publish_client_connection_event(&self.phase, event);
        match event {
            ClientConnectionEvent::RemoteGoAway => {}
            ClientConnectionEvent::Shutdown | ClientConnectionEvent::IdentityRetired => {
                self.cancel.cancel();
            }
        }
    }

    /// Record a stream-level outcome on its pooled connection.
    ///
    /// A typed [`PeerTransportError::GoAway`] observed on an already opened
    /// stream means the peer is closing this connection, so later opens are
    /// gated pre-dispatch here exactly as they are after a GOAWAY observed at
    /// request open; the existing driver still owns the bounded
    /// acknowledgement and lease drain.  A refusal alone leaves the connection
    /// as it is, and its caller, whose time may be short, is told at once: a
    /// GOAWAY that follows ends the connection by itself.  Every other result
    /// passes through.
    pub(super) fn observe_stream_result<T>(
        &self,
        result: Result<T, PeerTransportError>,
    ) -> Result<T, PeerTransportError> {
        let over_quic = matches!(self.connection, PeerLink::Quic(_));
        let result = match result {
            Err(PeerTransportError::Capacity) if over_quic && self.phase().remote_goaway() => {
                Err(PeerTransportError::GoAway)
            }
            result => result,
        };
        // Over TCP one refused stream says nothing about the connection. A
        // peer that closes says so with a GOAWAY, which `PeerPool::serve` sees.
        if matches!(result, Err(PeerTransportError::GoAway)) && over_quic {
            self.on_event(ClientConnectionEvent::RemoteGoAway);
        }
        match result {
            // The typed cause wins over whatever the torn-down stream reported.
            Err(_) if self.phase().identity_retired() => {
                Err(PeerTransportError::LocalIdentityRetired)
            }
            Err(PeerTransportError::H3(_) | PeerTransportError::Quic(_)) if self.is_silent() => {
                Err(PeerTransportError::Silent)
            }
            other => other,
        }
    }

    /// Whether the peer acknowledges nothing at the moment.
    pub(super) fn is_silent(&self) -> bool {
        self.last_look.is_silent(self.received())
    }

    /// How often something has arrived, as [`LastLook`] counts it.
    pub(super) fn received(&self) -> u64 {
        match &self.connection {
            PeerLink::Quic(connection) => connection.stats().udp_rx.datagrams,
            PeerLink::Tcp(link) => link.received(),
        }
    }

    /// `waiting`, or `None` once the peer is silent.
    pub(super) async fn unless_silent<T>(&self, waiting: impl Future<Output = T>) -> Option<T> {
        if self.limits.silence.is_none() {
            return Some(waiting.await);
        }
        tokio::select! {
            biased;
            result = waiting => Some(result),
            () = self.last_look.silence(|| self.received()) => None,
        }
    }

    pub(super) fn has_ended(&self) -> bool {
        self.connection.is_closed() || self.cancel.is_cancelled()
    }

    /// Whether the peer has said over TCP that it takes no more requests on
    /// this connection.  It can stay open for as long as an earlier request
    /// lasts.  An HTTP/3 connection ends by itself then ([`Self::phase`]).
    pub(super) fn peer_closes_over_tcp(&self) -> bool {
        match &self.sender {
            RequestSender::Http3 { .. } => false,
            RequestSender::Http2 { sender, .. } => {
                self.phase().remote_goaway() || h2_open_error(&mut sender.clone()).is_some()
            }
        }
    }

    /// Close this connection because its local identity was retired.
    pub(super) async fn retire_local_identity(&self, deadline: Instant) {
        // Cancel before closing, as every local close does (M7-C105), so the
        // driver classifies the close as the one this side asked for.
        self.on_event(ClientConnectionEvent::IdentityRetired);
        self.connection
            .close(LOCAL_IDENTITY_RETIRED_CODE, LOCAL_IDENTITY_RETIRED_REASON);
        let _ = self.shutdown_until(deadline).await;
    }

    // The driver can end while an admitted stream still owns its permit.
    // Observe that end directly. Closing the semaphore also wakes drains.
    pub(super) async fn acquire_stream_permit_until(
        &self,
        deadline: Instant,
    ) -> Result<OwnedSemaphorePermit, PeerTransportError> {
        if self.cancel.is_cancelled() {
            return Err(PeerTransportError::Cancelled);
        }
        let mut queued = false;
        let result = mesh_transport::flow::acquire_stream_before(
            &self.stream_permits,
            deadline,
            || {
                queued = true;
                async {
                    let _waiting = match &self.sender {
                        RequestSender::Http2 { sender, .. } => {
                            // Register before checking h2. A GOAWAY is either
                            // already recorded or the driver sees this waiter
                            // after processing the frame under that same lock.
                            let waiting = self.phase.register_h2_wait();
                            observe_h2_goaway(&mut sender.clone(), &self.phase);
                            Some(waiting)
                        }
                        RequestSender::Http3 { .. } => None,
                    };
                    tokio::select! {
                        biased;
                        () = self.cancel.cancelled() => PeerTransportError::Cancelled,
                        () = remote_goaway_observed(&self.phase) => PeerTransportError::GoAway,
                        _ = self.connection.closed() => {
                            // Local shutdown can race the first branch.
                            if self.cancel.is_cancelled() {
                                PeerTransportError::Cancelled
                            } else if self.phase().remote_goaway() {
                                PeerTransportError::GoAway
                            } else {
                                PeerTransportError::Quic("peer connection is closed".to_owned())
                            }
                        }
                    }
                }
            },
            || PeerTransportError::Capacity,
        )
        .await;
        if queued {
            return after_stream_wait(
                self.phase(),
                &self.cancel,
                || self.connection.is_closed(),
                result,
            );
        }
        let permit = result?;
        // The initial token check already ran in this poll. Recheck only
        // the phase for a shutdown or GOAWAY racing the immediate grant.
        match self.phase() {
            ClientConnectionPhase::Live => Ok(permit),
            ClientConnectionPhase::RemoteGoAway => Err(PeerTransportError::GoAway),
            ClientConnectionPhase::Closed { .. } => Err(PeerTransportError::Cancelled),
        }
    }

    pub(super) async fn open(
        self: &Arc<Self>,
        request: Request<()>,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.open_until(request, Instant::now() + self.limits.stream_timeout)
            .await
    }

    /// Open a request stream before an absolute caller-owned deadline.
    ///
    /// The permit wait has its own configured stream checkout bound, clipped
    /// to the caller deadline, and is the only setup step classified as
    /// [`PeerTransportError::Capacity`] on expiry.  The H3 request dispatch
    /// retains the ordinary [`PeerTransportError::Timeout`] classification
    /// when its deadline expires.
    pub(super) async fn open_until(
        self: &Arc<Self>,
        request: Request<()>,
        deadline: Instant,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.open_until_with_progress(request, deadline, None).await
    }

    pub(super) async fn open_until_with_progress(
        self: &Arc<Self>,
        request: Request<()>,
        deadline: Instant,
        progress: Option<&PeerOpenProgress>,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.pin_provider
            .snapshot()
            .verify(&self.identity)
            .map_err(map_probe_error)?;
        // Counted before anything else can wait: idle eviction claims the
        // connection only if no open has been counted since it was last
        // seen unused.
        if !record_connection_use(&self.uses) || self.connection.is_closed() {
            return Err(PeerTransportError::Quic(
                "peer connection is closed".to_owned(),
            ));
        }
        if self.phase().remote_goaway() {
            // Once a peer GOAWAY has been observed, do not acquire a permit
            // or touch the sender again.  The existing driver owns the
            // bounded acknowledgement and stream-lease drain.
            return Err(PeerTransportError::GoAway);
        }
        let permit_deadline = std::cmp::min(deadline, Instant::now() + self.limits.stream_timeout);
        if let Some(progress) = progress {
            progress.set_stage(PeerTransportOpenStage::StreamPermitCheckout);
        }
        let permit = self.acquire_stream_permit_until(permit_deadline).await?;
        // `SenderLock` is never recorded: dispatch is no longer serialised
        // per connection, so no open waits for a sender.
        if let Some(progress) = progress {
            progress.set_stage(PeerTransportOpenStage::H3Dispatch);
        }
        let (send, recv) =
            with_checkout_deadline(&self.cancel, deadline, self.sender.open(request))
                .await?
                .inspect_err(|error| {
                    if matches!(error, PeerTransportError::GoAway) {
                        // Do not reuse the emergency token: a peer that is
                        // closing has not dispatched this request
                        // (`RemoteClosing`, or an `H3_REQUEST_REJECTED` reset
                        // of a raced stream), while existing streams must
                        // remain alive until their leases are returned.
                        self.on_event(ClientConnectionEvent::RemoteGoAway);
                    }
                })?;

        let budgets = stream_budgets(&self.limits, self.connection_bytes.clone(), permit);
        if let Some(progress) = progress {
            progress.set_stage(PeerTransportOpenStage::Complete);
        }
        Ok(PeerClientStream::new(
            send,
            recv,
            budgets,
            self.clone(),
            self.limits.idle_timeout,
        ))
    }

    /// Cancel this connection's token and close the connection, in that order and
    /// without yielding in between.
    pub(super) fn close_for_shutdown(&self) {
        self.on_event(ClientConnectionEvent::Shutdown);
        self.connection.close(0, b"shutdown");
    }

    pub(super) async fn shutdown_until(&self, deadline: Instant) -> Result<(), PeerTransportError> {
        self.close_for_shutdown();
        let (reply, joined) = oneshot::channel();
        if self
            .joins
            .send(JoinRequest { deadline, reply })
            .await
            .is_err()
        {
            // The supervisor is gone, and the tasks it owned with it.
            return Ok(());
        }
        joined.await.unwrap_or(Ok(()))
    }

    pub(super) async fn shutdown(&self) -> Result<(), PeerTransportError> {
        self.shutdown_until(Instant::now() + self.limits.drain_timeout)
            .await
    }
}

pub(super) async fn join_handle_until<T>(
    mut handle: JoinHandle<T>,
    deadline: Instant,
) -> Option<Result<T, tokio::task::JoinError>> {
    match timeout_at(deadline, &mut handle).await {
        Ok(result) => Some(result),
        Err(_) => {
            handle.abort();
            let _ = handle.await;
            None
        }
    }
}

pub(super) async fn join_handle_until_bounded<T>(
    mut handle: JoinHandle<T>,
    deadline: Instant,
) -> Option<Result<T, tokio::task::JoinError>> {
    match timeout_at(deadline, &mut handle).await {
        Ok(result) => Some(result),
        Err(_) => {
            handle.abort();
            // Do not await an aborted planned-drain task beyond the shared
            // deadline.  A task that does not join in this final bounded
            // window is reported as incomplete by the caller; dropping the
            // handle here cannot extend the transport drain budget.
            let _ = timeout_at(deadline, &mut handle).await;
            None
        }
    }
}

pub(super) const FORCED_JOIN_GRACE: Duration = Duration::from_millis(100);

/// How the bounded join of one task group ended.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum DrainOutcome {
    /// Every task joined before the deadline.
    #[default]
    Joined,
    /// The deadline passed and the remaining tasks were aborted; they then
    /// joined.
    Forced,
    /// The aborted tasks did not join within the final bounded window.
    Incomplete,
}

impl DrainOutcome {
    /// Whether tasks had to be aborted at the deadline.
    pub(super) fn forced(self) -> bool {
        self != Self::Joined
    }

    /// Whether aborted tasks were left unjoined.
    pub(super) fn incomplete(self) -> bool {
        self == Self::Incomplete
    }
}

pub(super) async fn drain_peer_tasks(
    tasks: &mut JoinSet<Result<(), PeerTransportError>>,
    deadline: Instant,
    cancellation_requested: bool,
    first_error: &mut Option<PeerTransportError>,
    label: &'static str,
) -> DrainOutcome {
    drain_peer_tasks_with_grace(
        tasks,
        deadline,
        cancellation_requested,
        first_error,
        label,
        true,
        true,
    )
    .await
}

/// Drain a task group without recording an individual task's own error as the
/// group's failure.  Used for forwarded-stream groups, where a stream ending
/// with an error is a stream-local lifecycle event (exactly as in normal
/// serving) and only a forced-deadline abort or a task panic fails the drain.
pub(super) async fn drain_peer_tasks_without_recording_task_errors(
    tasks: &mut JoinSet<Result<(), PeerTransportError>>,
    deadline: Instant,
    cancellation_requested: bool,
    first_error: &mut Option<PeerTransportError>,
    label: &'static str,
) -> DrainOutcome {
    drain_peer_tasks_with_grace(
        tasks,
        deadline,
        cancellation_requested,
        first_error,
        label,
        true,
        false,
    )
    .await
}

pub(super) async fn drain_peer_tasks_with_grace(
    tasks: &mut JoinSet<Result<(), PeerTransportError>>,
    deadline: Instant,
    cancellation_requested: bool,
    first_error: &mut Option<PeerTransportError>,
    label: &'static str,
    reserve_grace: bool,
    record_task_errors: bool,
) -> DrainOutcome {
    let wait_deadline = if cancellation_requested || !reserve_grace {
        deadline
    } else {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining > FORCED_JOIN_GRACE {
            deadline - FORCED_JOIN_GRACE
        } else {
            deadline
        }
    };
    let mut outcome = DrainOutcome::default();
    loop {
        match timeout_at(wait_deadline, tasks.join_next()).await {
            Ok(Some(Ok(Ok(())))) => {}
            Ok(Some(Ok(Err(error)))) if cancellation_requested || !record_task_errors => {
                tracing::debug!(
                    ?error,
                    task_group = label,
                    "peer task stopped during shutdown"
                );
            }
            Ok(Some(Ok(Err(error)))) => {
                first_error.get_or_insert(error);
            }
            Ok(Some(Err(error))) => {
                first_error.get_or_insert(PeerTransportError::Task(error));
            }
            Ok(None) => break,
            Err(_) => {
                tracing::warn!(
                    task_group = label,
                    "peer drain deadline exceeded; aborting tasks"
                );
                outcome = DrainOutcome::Forced;
                // A forced abort is a terminal timeout outcome even when all
                // cancelled tasks subsequently join. Never report a forced
                // drain as a clean success. Emergency cancellation preserves
                // the existing full join; planned drains reserve the final
                // grace window and report incomplete cleanup explicitly.
                if !cancellation_requested {
                    first_error.get_or_insert(PeerTransportError::Timeout);
                }
                tasks.abort_all();
                if cancellation_requested {
                    while tasks.join_next().await.is_some() {}
                    break;
                }
                loop {
                    match timeout_at(deadline, tasks.join_next()).await {
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(_) => {
                            outcome = DrainOutcome::Incomplete;
                            first_error.get_or_insert(PeerTransportError::Timeout);
                            tasks.abort_all();
                            break;
                        }
                    }
                }
                break;
            }
        }
    }
    outcome
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        self.on_event(ClientConnectionEvent::Shutdown);
        self.connection.close(0, b"connection dropped");
        // Dropping `joins` closes the supervisor's channel: if the driver
        // and the pin watcher were never joined, it aborts them.
    }
}

/// One caller's hold on a pooled connection, shared by every clone of its
/// [`PeerConnectionHandle`].  While any exists, idle eviction leaves the
/// connection alone (E1-23).
pub(super) struct ConnectionHandleLease {
    handles: Arc<AtomicUsize>,
    // A checkout normally has just one owner. Allocate the shared
    // lifetime only when a caller makes a second handle.
    pub(super) shared: OnceLock<Arc<()>>,
}

impl ConnectionHandleLease {
    /// Take a lease on a pooled connection that is about to be handed out.
    /// `None` when idle eviction has already claimed the connection: the
    /// caller must treat it as unusable and dial a replacement.
    ///
    /// The use is counted first.  Once that has succeeded a pending claim
    /// can no longer win its compare-and-swap, and the next claim needs a
    /// fresh idle period, by which time the handle count is visible.
    pub(super) fn checkout(uses: &AtomicU64, handles: &Arc<AtomicUsize>) -> Option<Self> {
        if !record_connection_use(uses) {
            return None;
        }
        Some(Self::hold(handles))
    }

    /// Take a lease on a connection this caller has just dialled, which no
    /// idle period can have elapsed on.
    pub(super) fn dialed(uses: &AtomicU64, handles: &Arc<AtomicUsize>) -> Self {
        let lease = Self::hold(handles);
        let _ = record_connection_use(uses);
        lease
    }

    pub(super) fn hold(handles: &Arc<AtomicUsize>) -> Self {
        handles.fetch_add(1, Ordering::AcqRel);
        Self {
            handles: Arc::clone(handles),
            shared: OnceLock::new(),
        }
    }
}

impl Clone for ConnectionHandleLease {
    fn clone(&self) -> Self {
        let group = self.shared.get_or_init(|| Arc::new(()));
        Self {
            handles: self.handles.clone(),
            shared: OnceLock::from(Arc::clone(group)),
        }
    }
}

impl Drop for ConnectionHandleLease {
    fn drop(&mut self) {
        // Every shared owner consumes its token this way, so exactly
        // one releases the checkout even when the drops race.
        if self
            .shared
            .take()
            .is_none_or(|group| Arc::into_inner(group).is_some())
        {
            self.handles.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// A reusable handle to one authenticated, pooled peer connection.
///
/// A pooled connection is not closed as unused while a handle to it exists.
#[derive(Clone)]
pub struct PeerConnectionHandle {
    pub(super) inner: Arc<ClientConnection>,
    pub(super) _lease: ConnectionHandleLease,
}

impl PeerConnectionHandle {
    /// Return the destination selected by the caller's membership snapshot.
    #[must_use]
    pub fn destination(&self) -> &PeerDestination {
        &self.inner.destination
    }

    /// A number that no other connection of this process has, also not a later
    /// one to the same destination.
    #[must_use]
    pub fn incarnation(&self) -> u64 {
        self.inner.incarnation
    }

    /// Return the verified peer identity obtained from the TLS connection.
    #[must_use]
    pub fn peer_identity(&self) -> &TlsIdentity {
        &self.inner.identity
    }

    /// Body bytes currently charged against this connection's budget:
    /// in-flight sends and received chunks not yet dropped.  A payload-free
    /// diagnostic (task row M7-C120): it reads the same counter the budget
    /// enforces.
    #[must_use]
    pub fn body_bytes_charged(&self) -> usize {
        self.inner.connection_bytes.load(Ordering::Acquire)
    }

    /// Open one request stream on this reusable connection.
    pub async fn open(&self, request: Request<()>) -> Result<PeerClientStream, PeerTransportError> {
        self.inner.open(request).await
    }

    /// Open one request stream before an absolute transport deadline.
    ///
    /// This is used by bounded health probes so stream-permit exhaustion can
    /// be reported as capacity even when the probe deadline is shorter than
    /// the connection's normal stream checkout timeout.  HTTP/3 dispatch
    /// retains its normal timeout classification.
    pub async fn open_until(
        &self,
        request: Request<()>,
        deadline: Instant,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.inner.open_until(request, deadline).await
    }

    /// Open one request stream while recording the bounded transport stage.
    ///
    /// The observer is scoped to this attempt and does not alter admission,
    /// deadlines, or transport error classification.
    pub async fn open_with_progress(
        &self,
        request: Request<()>,
        progress: &PeerOpenProgress,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.inner
            .open_until_with_progress(
                request,
                Instant::now() + self.inner.limits.stream_timeout,
                Some(progress),
            )
            .await
    }

    /// Authorize and open a request using a caller-owned membership snapshot.
    ///
    /// This check is local to the caller and is deliberately repeated by a
    /// receiving [`PeerServer`] before it admits the request body.
    pub async fn open_with_policy<P>(
        &self,
        request: Request<()>,
        policy: &P,
    ) -> Result<PeerClientStream, PeerTransportError>
    where
        P: PeerRequestPolicy,
    {
        if !policy.authorize(&self.inner.identity, &request) {
            return Err(PeerTransportError::PolicyRejected);
        }
        self.inner.open(request).await
    }

    /// Cancel and join the connection's HTTP/3 driver task.
    pub async fn shutdown(&self) -> Result<(), PeerTransportError> {
        self.inner.shutdown().await
    }
}
