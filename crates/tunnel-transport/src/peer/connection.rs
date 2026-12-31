//! Pooled client connection lifecycle, phase machine, idle eviction, and
//! bounded task draining.

use std::{
    future::Future,
    pin::pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};

use arc_swap::ArcSwapOption;
use http::Request;
use mesh_transport::admission::{AdmissionReservation, AdmissionResource};
use mesh_transport::http2 as shared_h2;
use mesh_transport::isolation::{
    IsolationBudget, IsolationLimits, IsolationPermit, IsolationUsage, WorkClass,
};
use mesh_transport::pool::{Handle, IdleEviction, LinkLease, LinkUsage};
use tokio::{
    sync::OwnedSemaphorePermit,
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

#[cfg(feature = "http3")]
use super::{ClientSender, classify_client_stream_error, wire::H3Tx};
use super::{
    DrainOutcome, PeerCarrier, PeerClientStream, PeerDestination, PeerOpenProgress,
    PeerRequestPolicy, PeerTransportError, PeerTransportLimits, PeerTransportOpenStage,
    SharedPeerPins, VerifyPinSnapshot, map_probe_error, stream_budgets, tcp,
    wire::{self, ClientRx, ClientTx},
    with_checkout_deadline,
};
#[cfg(feature = "http3")]
use crate::peer_silence;
use crate::{
    peer_silence::{LastLook, PeerSilence},
    tls::TlsIdentity,
};

/// One peer connection, whatever carries it: what closes it and says whether
/// it has ended.
#[derive(Clone)]
pub(super) enum PeerLink {
    #[cfg(feature = "http3")]
    Quic(quinn::Connection),
    Tcp(tcp::TcpLink),
}

#[derive(Default)]
pub(super) struct PeerLinkFrameStats {
    pub(super) frame_tx_max_streams_bidi: u64,
    pub(super) frame_rx_max_streams_bidi: u64,
    pub(super) frame_tx_streams_blocked_bidi: u64,
    pub(super) frame_rx_streams_blocked_bidi: u64,
    pub(super) frame_tx_reset_stream: u64,
    pub(super) frame_rx_reset_stream: u64,
    pub(super) frame_tx_stop_sending: u64,
    pub(super) frame_rx_stop_sending: u64,
}

impl PeerLink {
    /// Close the connection. Only QUIC can tell the peer why.
    pub(super) fn close(&self, code: u32, reason: &[u8]) {
        match self {
            #[cfg(feature = "http3")]
            Self::Quic(connection) => connection.close(quinn::VarInt::from_u32(code), reason),
            Self::Tcp(link) => link.close(),
        }
        #[cfg(not(feature = "http3"))]
        let _ = (code, reason);
    }

    pub(super) fn is_closed(&self) -> bool {
        match self {
            #[cfg(feature = "http3")]
            Self::Quic(connection) => connection.close_reason().is_some(),
            Self::Tcp(link) => link.is_closed(),
        }
    }

    /// The transport itself has ended. A caller also observes local cancellation.
    pub(super) async fn closed(&self) {
        match self {
            #[cfg(feature = "http3")]
            Self::Quic(connection) => {
                connection.closed().await;
            }
            Self::Tcp(link) => link.closed().await,
        }
    }

    /// The QUIC connection itself, for tests that speak QUIC directly.
    #[cfg(all(test, feature = "http3"))]
    pub(super) fn quic(&self) -> &quinn::Connection {
        match self {
            Self::Quic(connection) => connection,
            Self::Tcp(_) => panic!("this peer connection is not QUIC"),
        }
    }

    /// QUIC's own frame counters; a TCP carrier has none.
    pub(super) fn stats(&self) -> PeerLinkFrameStats {
        #[cfg(feature = "http3")]
        if let Self::Quic(connection) = self {
            let stats = connection.stats();
            return PeerLinkFrameStats {
                frame_tx_max_streams_bidi: stats.frame_tx.max_streams_bidi,
                frame_rx_max_streams_bidi: stats.frame_rx.max_streams_bidi,
                frame_tx_streams_blocked_bidi: stats.frame_tx.streams_blocked_bidi,
                frame_rx_streams_blocked_bidi: stats.frame_rx.streams_blocked_bidi,
                frame_tx_reset_stream: stats.frame_tx.reset_stream,
                frame_rx_reset_stream: stats.frame_rx.reset_stream,
                frame_tx_stop_sending: stats.frame_tx.stop_sending,
                frame_rx_stop_sending: stats.frame_rx.stop_sending,
            };
        }
        PeerLinkFrameStats::default()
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
    idle: Option<(IdleEviction, Arc<ClientConnectionEvents>)>,
    silence: Option<PeerSilence>,
    last_look: LastLook,
) -> JoinHandle<()> {
    #[cfg(not(feature = "http3"))]
    let _ = (silence, last_look);
    let pin = identity.spki_sha256();
    let mut updates = pins.subscribe();
    let connection = connection.clone();
    tokio::spawn(async move {
        let (idle, phase) = idle.unzip();
        // One future across loop iterations: pin updates must not be able to
        // postpone the idle eviction.
        let unused = async {
            match idle {
                Some(idle) => idle.claimed().await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(unused);
        let gone = async {
            match &connection {
                #[cfg(feature = "http3")]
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
                    if let Some(phase) = &phase {
                        publish_client_connection_event(phase, ClientConnectionEvent::Shutdown);
                    }
                    cancel.cancel();
                    connection.close(0, b"peer silent");
                    tracing::warn!("closed a connection to a peer that stopped answering");
                    break;
                }
                () = &mut unused => {
                    // The same order as every local close: publish the
                    // phase, cancel, then close QUIC, without yielding.
                    if let Some(phase) = &phase {
                        publish_client_connection_event(phase, ClientConnectionEvent::Shutdown);
                    }
                    cancel.cancel();
                    connection.close(0, b"peer connection idle");
                    tracing::debug!("closed an unused pooled peer connection");
                    break;
                }
            }
        }
    })
}

pub(super) struct ClientConnection {
    /// See [`PeerConnectionHandle::incarnation`].
    pub(super) incarnation: u64,
    pub(super) destination: PeerDestination,
    pub(super) identity: TlsIdentity,
    pub(super) pin_provider: SharedPeerPins,
    pub(super) connection: PeerLink,
    pub(super) sender: RequestSender,
    pub(super) tasks: ConnectionTasks,
    /// The stream permits, and the checkouts, opens and handles counted on
    /// this connection. Its watcher's idle eviction shares them.
    pub(super) usage: LinkUsage,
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
    /// Counts this link from before its handshake through drain and teardown.
    pub(super) connection_admission: AdmissionReservation,
    /// One opt-in RPC/bulk partition shared by every handle to this link.
    pub(super) isolation: OnceLock<ConnectionIsolation>,
}

pub(super) struct ConnectionIsolation {
    limits: IsolationLimits,
    budget: IsolationBudget,
}

/// How a client connection opens a request stream.
pub(super) enum RequestSender {
    #[cfg(feature = "http3")]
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
        sender: shared_h2::Client,
    },
}

impl RequestSender {
    pub(super) async fn open(
        &self,
        request: Request<()>,
    ) -> Result<(ClientTx, ClientRx), PeerTransportError> {
        match self {
            #[cfg(feature = "http3")]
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
            Self::Http2 { sender } => {
                let stream = sender
                    .open(request)
                    .await
                    .map_err(wire::map_shared_h2_error)?;
                let (send, recv) = stream.split();
                Ok((ClientTx::H2(send), ClientRx::H2(Some(recv))))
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
/// `Live -> RemoteGoAway -> Closed`, or `Live -> Closed` directly.
/// [`ConnectionTasks`] joins the tasks behind a closed connection once.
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
pub(super) fn after_stream_wait<T>(
    phase: ClientConnectionPhase,
    cancel: &CancellationToken,
    transport_closed: impl FnOnce() -> bool,
    result: Result<T, PeerTransportError>,
) -> Result<T, PeerTransportError> {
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
pub(super) fn h2_open_error(sender: &shared_h2::Client) -> bool {
    sender.is_going_away()
}

pub(super) fn observe_h2_goaway(sender: &shared_h2::Client, phase: &ClientConnectionEvents) {
    if h2_open_error(sender) {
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

/// One owner for both handles. The first shutdown takes them together.
/// Until then a pooled connection needs no join task or request queue.
#[cfg_attr(test, derive(Default))]
pub(super) struct ConnectionTasks(ArcSwapOption<RunningTasks>);

struct RunningTasks {
    runtime: tokio::runtime::Handle,
    driver: JoinHandle<Result<(), PeerTransportError>>,
    pin_watcher: JoinHandle<()>,
}

impl ConnectionTasks {
    pub(super) fn new(
        driver: JoinHandle<Result<(), PeerTransportError>>,
        pin_watcher: JoinHandle<()>,
    ) -> Self {
        Self(ArcSwapOption::from_pointee(RunningTasks {
            runtime: tokio::runtime::Handle::current(),
            driver,
            pin_watcher,
        }))
    }

    pub(super) async fn join(&self, deadline: Instant) -> Result<(), PeerTransportError> {
        let Some(tasks) = self.0.swap(None) else {
            // Later callers never wait on the first caller's join.
            return Ok(());
        };
        // The private slot is only ever swapped out, never read or cloned.
        let RunningTasks {
            runtime,
            driver,
            pin_watcher,
        } = Arc::into_inner(tasks).expect("the task slot owns the only reference");
        // Spawn before yielding, on the connection's runtime. Dropping the
        // caller now detaches the join, preserving its original deadline.
        runtime
            .spawn(join_client_connection_tasks(driver, pin_watcher, deadline))
            .await
            .unwrap_or(Ok(()))
    }
}

impl Drop for ConnectionTasks {
    fn drop(&mut self) {
        if let Some(tasks) = self.0.swap(None) {
            tasks.driver.abort();
            tasks.pin_watcher.abort();
        }
    }
}

/// Join a closed client connection's driver and pin watcher under one
/// absolute deadline, aborting whichever does not stop in time.
async fn join_client_connection_tasks(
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

enum StreamStop {
    Retired,
    Transport(PeerTransportError),
}

impl ClientConnection {
    pub(super) fn configure_isolation(
        &self,
        limits: IsolationLimits,
    ) -> Result<(), PeerTransportError> {
        let Some(connection_slots) = limits.rpc_slots.checked_add(limits.bulk_slots) else {
            return Err(PeerTransportError::InvalidLimits);
        };
        if connection_slots > self.limits.max_streams_per_connection {
            return Err(PeerTransportError::InvalidLimits);
        }
        if let Some(isolation) = self.isolation.get() {
            return if isolation.limits == limits {
                Ok(())
            } else {
                Err(PeerTransportError::InvalidLimits)
            };
        }

        let budget = IsolationBudget::new(self.connection_admission.budget().clone(), limits)
            .map_err(|_| PeerTransportError::InvalidLimits)?;
        match self.isolation.set(ConnectionIsolation { limits, budget }) {
            Ok(()) => Ok(()),
            Err(_) => self
                .isolation
                .get()
                .filter(|isolation| isolation.limits == limits)
                .map_or(Err(PeerTransportError::InvalidLimits), |_| Ok(())),
        }
    }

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
        #[cfg(feature = "http3")]
        let over_quic = matches!(self.connection, PeerLink::Quic(_));
        #[cfg(not(feature = "http3"))]
        let over_quic = false;
        let result = match result {
            Err(PeerTransportError::Capacity) if over_quic && self.phase().remote_goaway() => {
                Err(PeerTransportError::GoAway)
            }
            result => result,
        };
        // Over TCP one refused stream says nothing about the connection. A
        // peer that closes says so with a GOAWAY, which the pool sees.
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
            #[cfg(feature = "http3")]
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
            #[cfg(feature = "http3")]
            RequestSender::Http3 { .. } => false,
            RequestSender::Http2 { sender } => {
                self.phase().remote_goaway() || h2_open_error(sender)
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

    /// Only blocked checkouts need a GOAWAY listener and a transport waker.
    async fn stream_wait_interrupted(&self) -> PeerTransportError {
        let _waiting = match &self.sender {
            RequestSender::Http2 { sender } => {
                // Register before checking h2. A GOAWAY is either
                // already recorded or the driver sees this waiter
                // after processing the frame under that same lock.
                let waiting = self.phase.register_h2_wait();
                observe_h2_goaway(sender, &self.phase);
                Some(waiting)
            }
            #[cfg(feature = "http3")]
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

    async fn reserve_active_stream_until(
        &self,
        deadline: Instant,
    ) -> Result<AdmissionReservation, PeerTransportError> {
        let mut reservation = pin!(self.connection_admission.budget().reserve_until(
            AdmissionResource::ActiveStreams,
            1,
            deadline,
        ));
        // Retain this exact reservation (including its wake registration and
        // deadline) when it parks. A second try would count a refusal twice.
        let result = match futures_util::poll!(reservation.as_mut()) {
            Poll::Ready(result) => result,
            Poll::Pending => tokio::select! {
                biased;
                error = self.stream_wait_interrupted() => return Err(error),
                result = reservation => result,
            },
        };
        // Check even a synchronous grant before handing it to the sender.
        after_stream_wait(
            self.phase(),
            &self.cancel,
            || self.connection.is_closed(),
            result.map_err(Into::into),
        )
    }

    async fn reserve_isolated_stream_until(
        &self,
        isolation: &IsolationBudget,
        class: WorkClass,
        deadline: Instant,
    ) -> Result<Option<(AdmissionReservation, IsolationPermit)>, PeerTransportError> {
        let mut reservation = pin!(isolation.reserve_until(class, deadline));
        // Keep the same admission future while parked so a wake or deadline
        // is observed once and every partial class/shared charge rolls back.
        let result = match futures_util::poll!(reservation.as_mut()) {
            Poll::Ready(result) => result,
            Poll::Pending => tokio::select! {
                biased;
                error = self.stream_wait_interrupted() => return Err(error),
                () = self.usage.wait_retired() => return self.locally_retired(),
                result = reservation => result,
            },
        };
        let isolated = after_stream_wait(
            self.phase(),
            &self.cancel,
            || self.connection.is_closed(),
            result.map_err(|_| PeerTransportError::Capacity),
        )?;
        Ok(Some(isolated.into_parts()))
    }

    // A peer GOAWAY can coincide with local retirement. Preserve the
    // peer's signal. Only a purely local refusal says nothing about it.
    fn locally_retired<T>(&self) -> Result<Option<T>, PeerTransportError> {
        // Without a waiting open the h2 driver may have processed GOAWAY
        // without publishing it to the connection phase.
        match &self.sender {
            RequestSender::Http2 { sender } => observe_h2_goaway(sender, &self.phase),
            #[cfg(feature = "http3")]
            RequestSender::Http3 { .. } => {}
        }
        if self.phase().remote_goaway() {
            Err(PeerTransportError::GoAway)
        } else if self.cancel.is_cancelled() && !self.usage.drained_by_pool() {
            Err(PeerTransportError::Cancelled)
        } else {
            Ok(None)
        }
    }

    // The last admitted stream can release its permit and let the pool
    // close this link between any two live checks. Never reinterpret an
    // error from shared admission, send or receive after try_admit_open.
    fn before_admission_error<T>(
        &self,
        error: PeerTransportError,
    ) -> Result<Option<T>, PeerTransportError> {
        if matches!(
            error,
            PeerTransportError::Cancelled | PeerTransportError::Quic(_)
        ) && self.usage.drained_by_pool()
        {
            self.locally_retired()
        } else {
            Err(error)
        }
    }

    // The driver can end while an admitted stream still owns its permit.
    // Observe that end directly. Closing the semaphore also wakes drains.
    #[cfg(test)]
    pub(super) async fn acquire_stream_permit_until(
        &self,
        deadline: Instant,
    ) -> Result<Option<OwnedSemaphorePermit>, PeerTransportError> {
        let mut charge = self
            .connection_admission
            .budget()
            .try_reserve(AdmissionResource::QueuedWork, 1)?;
        self.acquire_stream_permit_for_open(deadline, &mut charge)
            .await
    }

    async fn acquire_stream_permit_for_open(
        &self,
        deadline: Instant,
        charge: &mut AdmissionReservation,
    ) -> Result<Option<OwnedSemaphorePermit>, PeerTransportError> {
        if self.cancel.is_cancelled() {
            return self.before_admission_error(PeerTransportError::Cancelled);
        }
        if self.usage.is_retired() {
            return self.locally_retired();
        }
        let mut queued = false;
        let result = mesh_transport::flow::acquire_stream_before(
            self.usage.streams(),
            deadline,
            || {
                queued = true;
                // Retirement interrupts only this local wait. An admitted
                // permit already participates in the drain. Recheck cancel
                // and peer GOAWAY below if they race local retirement.
                async move {
                    // Ordinary opens can hold a local permit while waiting
                    // for shared stream capacity. A classified open must
                    // return its shared stream before parking for a local
                    // permit, or the two can wait on each other. Keep only
                    // its class place and one bounded queue reservation.
                    if charge.resource() == AdmissionResource::ActiveStreams {
                        *charge = match self
                            .connection_admission
                            .budget()
                            .try_reserve(AdmissionResource::QueuedWork, 1)
                        {
                            Ok(queued) => queued,
                            Err(error) => return StreamStop::Transport(error.into()),
                        };
                    }
                    tokio::select! {
                        biased;
                        () = self.usage.wait_retired() => StreamStop::Retired,
                        error = self.stream_wait_interrupted() => StreamStop::Transport(error),
                    }
                }
            },
            || StreamStop::Transport(PeerTransportError::Capacity),
        )
        .await;
        let result = match result {
            Err(StreamStop::Retired) => return self.locally_retired(),
            Err(StreamStop::Transport(error)) => Err(error),
            Ok(permit) => Ok(permit),
        };
        let result = if queued {
            after_stream_wait(
                self.phase(),
                &self.cancel,
                || self.connection.is_closed(),
                result,
            )
        } else {
            result
        };
        let permit = match result {
            Ok(permit) => permit,
            Err(error) => return self.before_admission_error(error),
        };
        // This RMW is the admission point against pool retirement. A permit
        // that arrived after retirement is returned before any sender is
        // touched; one admitted before it remains covered by the drain.
        if !self.usage.try_admit_open() {
            return self.locally_retired();
        }
        // The initial token check already ran in this poll. Recheck only
        // the phase for a shutdown or GOAWAY racing the immediate grant.
        match self.phase() {
            ClientConnectionPhase::Live => Ok(Some(permit)),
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
        self.open_if_current(request, deadline, progress)
            .await?
            .ok_or(PeerTransportError::GoAway)
    }

    pub(super) async fn open_with_class_until(
        self: &Arc<Self>,
        request: Request<()>,
        class: WorkClass,
        deadline: Instant,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.open_with_class_if_current(request, class, deadline, None)
            .await?
            .ok_or(PeerTransportError::GoAway)
    }

    pub(super) async fn open_with_class_if_current(
        self: &Arc<Self>,
        request: Request<()>,
        class: WorkClass,
        deadline: Instant,
        progress: Option<&PeerOpenProgress>,
    ) -> Result<Option<PeerClientStream>, PeerTransportError> {
        self.open_if_current_with_class(request, deadline, progress, Some(class))
            .await
    }

    async fn open_if_current(
        self: &Arc<Self>,
        request: Request<()>,
        deadline: Instant,
        progress: Option<&PeerOpenProgress>,
    ) -> Result<Option<PeerClientStream>, PeerTransportError> {
        self.open_if_current_with_class(request, deadline, progress, None)
            .await
    }

    async fn open_if_current_with_class(
        self: &Arc<Self>,
        request: Request<()>,
        deadline: Instant,
        progress: Option<&PeerOpenProgress>,
        class: Option<WorkClass>,
    ) -> Result<Option<PeerClientStream>, PeerTransportError> {
        if class.is_some() && self.isolation.get().is_none() {
            return Err(PeerTransportError::InvalidLimits);
        }
        self.pin_provider
            .snapshot()
            .verify(&self.identity)
            .map_err(map_probe_error)?;
        if self.usage.is_retired() {
            return self.locally_retired();
        }
        // Counted before anything else can wait: idle eviction claims the
        // connection only if no open has been counted since it was last
        // seen unused.
        if !self.usage.record_use() || self.connection.is_closed() {
            return self.before_admission_error(PeerTransportError::Quic(
                "peer connection is closed".to_owned(),
            ));
        }
        if self.phase().remote_goaway() {
            // Once a peer GOAWAY has been observed, do not acquire a permit
            // or touch the sender again.  The existing driver owns the
            // bounded acknowledgement and stream-lease drain.
            return Err(PeerTransportError::GoAway);
        }
        let budget = self.connection_admission.budget();
        let permit_deadline = std::cmp::min(deadline, Instant::now() + self.limits.stream_timeout);
        if let Some(progress) = progress {
            progress.set_stage(PeerTransportOpenStage::StreamPermitCheckout);
        }
        let (mut charge, class_permit) = if let Some(class) = class {
            let isolation = &self
                .isolation
                .get()
                .expect("classified opens checked the installed policy")
                .budget;
            let Some((admission, permit)) = self
                .reserve_isolated_stream_until(isolation, class, permit_deadline)
                .await?
            else {
                return Ok(None);
            };
            (admission, Some(permit))
        } else {
            (budget.try_reserve(AdmissionResource::QueuedWork, 1)?, None)
        };
        let Some(permit) = self
            .acquire_stream_permit_for_open(permit_deadline, &mut charge)
            .await?
        else {
            return Ok(None);
        };
        let (stream_admission, queued) = if charge.resource() == AdmissionResource::ActiveStreams {
            (charge, None)
        } else {
            (
                self.reserve_active_stream_until(permit_deadline).await?,
                Some(charge),
            )
        };
        // Waiting for a stream place must not carry the old pin into dispatch.
        self.pin_provider
            .snapshot()
            .verify(&self.identity)
            .map_err(map_probe_error)?;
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

        let budgets = stream_budgets(
            &self.limits,
            self.connection_bytes.clone(),
            permit,
            stream_admission,
        );
        drop(queued);
        if let Some(progress) = progress {
            progress.set_stage(PeerTransportOpenStage::Complete);
        }
        Ok(Some(PeerClientStream::new(
            send,
            recv,
            budgets,
            self.clone(),
            class_permit,
        )))
    }

    /// Cancel this connection's token and close the connection, in that order and
    /// without yielding in between.
    pub(super) fn close_for_shutdown(&self) {
        self.on_event(ClientConnectionEvent::Shutdown);
        self.connection.close(0, b"shutdown");
    }

    pub(super) async fn shutdown_until(&self, deadline: Instant) -> Result<(), PeerTransportError> {
        self.close_for_shutdown();
        self.tasks.join(deadline).await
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
    }
}

/// A reusable handle to one authenticated, pooled peer connection.
///
/// A pooled connection is not closed as unused while a handle to it exists.
#[derive(Clone)]
pub struct PeerConnectionHandle {
    pub(super) inner: Arc<ClientConnection>,
    pub(super) _lease: LinkLease,
}

impl From<Handle<ClientConnection>> for PeerConnectionHandle {
    fn from(handle: Handle<ClientConnection>) -> Self {
        let (inner, _lease) = handle.into_parts();
        Self { inner, _lease }
    }
}

impl PeerConnectionHandle {
    /// Enable one bounded RPC/bulk partition on this existing connection.
    ///
    /// The partition subdivides this connection's existing peer/global
    /// active-stream budget. It does not dial, add capacity or change the
    /// default open methods. The class caps must also fit the connection's
    /// configured concurrent-stream limit. Cloned handles share the same
    /// policy; repeating the same limits is idempotent, while a different
    /// policy is refused.
    pub fn configure_isolation(&self, limits: IsolationLimits) -> Result<(), PeerTransportError> {
        self.inner.configure_isolation(limits)
    }

    /// Return the fixed-cardinality class counters when isolation is enabled.
    #[must_use]
    pub fn isolation_usage(&self) -> Option<IsolationUsage> {
        self.inner
            .isolation
            .get()
            .map(|isolation| isolation.budget.usage())
    }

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

    /// Open one request using the explicitly selected RPC or bulk class.
    ///
    /// Call [`Self::configure_isolation`] first. Capacity, cancellation,
    /// deadline, GOAWAY and local-retirement outcomes match the ordinary
    /// connection open path; the class slot and peer/global stream charge are
    /// acquired as one admission.
    pub async fn open_with_class(
        &self,
        request: Request<()>,
        class: WorkClass,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.open_with_class_until(
            request,
            class,
            Instant::now() + self.inner.limits.stream_timeout,
        )
        .await
    }

    /// Open one classified request before the caller's absolute deadline.
    pub async fn open_with_class_until(
        &self,
        request: Request<()>,
        class: WorkClass,
        deadline: Instant,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.inner
            .open_with_class_until(request, class, deadline)
            .await
    }

    /// Open one classified request while preserving local pool retirement as
    /// `Ok(None)` and accepting an optional bounded progress observer.
    pub async fn open_with_class_if_current(
        &self,
        request: Request<()>,
        class: WorkClass,
        deadline: Instant,
        progress: Option<&PeerOpenProgress>,
    ) -> Result<Option<PeerClientStream>, PeerTransportError> {
        self.inner
            .open_with_class_if_current(request, class, deadline, progress)
            .await
    }

    /// Open a request while distinguishing local pool retirement.
    ///
    /// `Ok(None)` means the pool retired this link before stream
    /// admission. No sender was called. A GOAWAY observed from the peer
    /// remains an error, including one racing dispatch. The caller owns
    /// route validation and no request is replayed here.
    pub async fn open_if_current(
        &self,
        request: Request<()>,
        deadline: Instant,
        progress: Option<&PeerOpenProgress>,
    ) -> Result<Option<PeerClientStream>, PeerTransportError> {
        self.inner
            .open_if_current(request, deadline, progress)
            .await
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
    /// receiving [`PeerServer`](crate::PeerServer) before it admits the request body.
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
