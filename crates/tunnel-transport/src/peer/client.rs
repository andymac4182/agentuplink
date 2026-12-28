//! Public [`PeerClient`] facade, QUIC/TCP dialing, and pool operations.

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::Request;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

use super::{
    CAPACITY_RELEASE_GRACE, CONNECTION_JOIN_QUEUE, Checkout, ClientConnection,
    ClientConnectionEvent, ClientConnectionEvents, ConnectionHandleLease, ConnectionIdleEviction,
    DialTurn, POOL_COMMAND_QUEUE, PeerClientStream, PeerConnectionHandle, PeerDestination,
    PeerLink, PeerPinSnapshot, PeerPool, PeerPoolConnectionStats, PeerPoolShared, PeerPoolStats,
    PeerRequestPolicy, PeerTransportError, PeerTransportLimits, PoolCommand, RequestSender,
    SharedPeerPins, VerifyPinSnapshot, choice, configure_quic_connection, map_probe_error,
    observe_h2_goaway, planned_drain_result, publish_client_connection_event,
    remote_goaway_observed, run_peer_pool, spawn_pin_watcher, supervise_client_connection, tcp,
    with_checkout_deadline,
};
use crate::{
    peer_probe::{ApprovedPeerPins, PeerProbeError, verified_peer_identity},
    peer_silence::LastLook,
    tls::TlsIdentity,
};

/// An authenticated connection that is not in the pool yet.
pub(super) struct Dialed {
    pub(super) link: PeerLink,
    pub(super) identity: TlsIdentity,
    pub(super) sender: RequestSender,
    pub(super) driver_task: JoinHandle<Result<(), PeerTransportError>>,
}

/// An on-demand authenticated peer client with one pooled connection and one
/// in-flight dial per destination.
#[derive(Clone)]
pub struct PeerClient {
    pub(super) endpoint: quinn::Endpoint,
    pub(super) pin_provider: SharedPeerPins,
    pub(super) limits: PeerTransportLimits,
    pub(super) connections: Arc<Semaphore>,
    pub(super) state: Arc<PeerPoolShared>,
    pub(super) cancel: CancellationToken,
    pub(super) local_identity: Option<Arc<crate::RotatingPeerIdentity>>,
    /// What this client dials over, the preferred one first.
    pub(super) dialers: Arc<[choice::Dialer]>,
}

impl PeerClient {
    /// Construct a client from a Quinn endpoint configured with the mandatory
    /// TLS 1.3 peer client configuration.
    pub fn new(
        endpoint: quinn::Endpoint,
        approved_pins: ApprovedPeerPins,
        limits: PeerTransportLimits,
    ) -> Result<Self, PeerTransportError> {
        let pin_provider = SharedPeerPins::new(approved_pins)?;
        Self::new_with_pin_provider(endpoint, pin_provider, limits)
    }

    /// Construct a client backed by a caller-updated dynamic peer pin
    /// snapshot.  The initial snapshot may be empty, which fails closed until
    /// the caller publishes approved keys.
    pub fn new_with_pin_provider(
        endpoint: quinn::Endpoint,
        pin_provider: SharedPeerPins,
        limits: PeerTransportLimits,
    ) -> Result<Self, PeerTransportError> {
        limits.validate()?;
        Ok(Self {
            endpoint,
            pin_provider,
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            state: PeerPoolShared::new(),
            cancel: CancellationToken::new(),
            limits,
            local_identity: None,
            dialers: Arc::new([choice::Dialer::Quic]),
        })
    }

    /// Track the rotating local identity this client's endpoint presents.
    ///
    /// The endpoint's client configuration must resolve its certificate
    /// through the same [`crate::RotatingPeerIdentity`]
    /// ([`crate::RotatingPeerIdentity::quinn_client_config`]).  With it, a
    /// pooled connection established under an older generation is not used
    /// for new streams once the identity changes: it moves to a bounded drain
    /// set and a fresh connection presents the current identity.
    #[must_use]
    pub fn with_local_identity(mut self, identity: Arc<crate::RotatingPeerIdentity>) -> Self {
        self.local_identity = Some(identity);
        self
    }

    /// The bounds every connection of this client has.
    #[must_use]
    pub const fn limits(&self) -> &PeerTransportLimits {
        &self.limits
    }

    /// The way to this client's pool task, which the first use spawns.
    pub(super) fn pool(&self) -> &mpsc::Sender<PoolCommand> {
        self.state.commands.get_or_init(|| {
            let (commands, receiver) = mpsc::channel(POOL_COMMAND_QUEUE);
            tokio::spawn(run_peer_pool(
                receiver,
                PeerPool::new(
                    self.limits.clone(),
                    self.cancel.clone(),
                    self.state.draining.clone(),
                    self.connections.clone(),
                    choice::Choices::new(&self.dialers, &self.limits),
                ),
            ));
            commands
        })
    }

    /// Send one command to the pool task and wait for its answer.  `None`
    /// when the task is gone, which only a stopped runtime causes.
    pub(super) async fn ask_pool<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> PoolCommand,
    ) -> Option<T> {
        let (reply, answer) = oneshot::channel();
        self.pool().send(command(reply)).await.ok()?;
        answer.await.ok()
    }

    /// Close every connection -- pooled or draining -- established under a
    /// local identity generation older than `generation`, and return how many
    /// were closed.  In-flight streams on them end with a transport error.
    pub async fn retire_local_generations_before(&self, generation: u64) -> usize {
        let retired = self
            .ask_pool(|reply| PoolCommand::TakeGenerationsBefore { generation, reply })
            .await
            .unwrap_or_default();
        let count = retired.len();
        let deadline = Instant::now() + Duration::from_secs(1);
        for connection in retired {
            connection.retire_local_identity(deadline).await;
        }
        count
    }

    /// The number of connections still draining under a superseded local
    /// peer identity.  Bounded by [`MAX_ROTATION_DRAINING_CONNECTIONS`].
    #[must_use]
    pub fn draining_connection_count(&self) -> usize {
        self.state
            .draining
            .borrow()
            .iter()
            .filter(|connection| connection.strong_count() > 0)
            .count()
    }

    /// Return a pooled connection, dialing at most once concurrently for this
    /// destination.
    pub async fn connect(
        &self,
        destination: PeerDestination,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        self.connect_to(destination, false).await
    }

    /// [`Self::connect`] for a request, which may go over any of the
    /// connections to its destination if the limits spread them
    /// ([`PeerTransportLimits::spreading_over`]).  When every one is full and
    /// there can be no more, this fails at once with
    /// [`PeerTransportError::Capacity`].
    pub async fn connect_for_request(
        &self,
        destination: PeerDestination,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        self.connect_to(destination, self.limits.spread).await
    }

    /// [`Self::connect`], to find out whether a silent peer answers again.
    ///
    /// The packets that went unanswered are sent again after longer and longer
    /// waits, so an old connection may learn seconds late that its path works.
    /// This connects anew beside it. Whichever hears from the peer first is
    /// returned, and what the old connection carries stays on it.
    pub async fn connect_past_silence(
        &self,
        destination: PeerDestination,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        let pooled = self.connect(destination).await?;
        if !pooled.inner.is_silent() {
            return Ok(pooled);
        }
        let dialed = tokio::select! {
            biased;
            () = pooled.inner.last_look.heard_again() => return Ok(pooled),
            dialed = self.dial_beside(&pooled.inner) => dialed?,
        };
        drop(pooled);
        let lease = ConnectionHandleLease::dialed(&dialed.uses, &dialed.handles);
        if self.replace_silent(&dialed).await {
            return Ok(PeerConnectionHandle {
                inner: dialed,
                _lease: lease,
            });
        }
        // Only a failed replacement needs another owned destination.
        // The parallel dial used the exact same link as the pooled one.
        let retry = dialed.destination.clone();
        drop(lease);
        drop(dialed);
        self.connect(retry).await
    }

    /// Whether requests to one peer are spread over several connections.
    #[must_use]
    pub const fn spreads(&self) -> bool {
        self.limits.spread
    }

    /// Whether several links may lead to this peer and the first of them
    /// answers.  Trouble on another link then says nothing of the peer.
    pub async fn first_link_answers(&self, destination: &PeerDestination) -> bool {
        if !self.limits.spread {
            return false;
        }
        let destination = destination.clone().on_link(0);
        self.ask_pool(|reply| PoolCommand::Get { destination, reply })
            .await
            .flatten()
            .is_some_and(|first| {
                !first.connection.is_closed() && !first.cancel.is_cancelled() && !first.is_silent()
            })
    }

    pub(super) async fn connect_to(
        &self,
        destination: PeerDestination,
        spread: bool,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        if self.cancel.is_cancelled() {
            return Err(PeerTransportError::Cancelled);
        }
        let current_pins = self.pin_provider.snapshot();
        if current_pins.is_empty() {
            return Err(PeerTransportError::PinsUnavailable);
        }
        let deadline = Instant::now() + self.limits.handshake_timeout;
        let (reply, checkout) = oneshot::channel();
        with_checkout_deadline(
            &self.cancel,
            deadline,
            self.pool().send(PoolCommand::Checkout {
                destination,
                spread,
                pins: current_pins,
                local_identity: self.local_identity.clone(),
                reply,
            }),
        )
        .await?
        .map_err(|_| PeerTransportError::Cancelled)?;
        // Waiting here is waiting for this destination's dial turn: the pool
        // answers once no other caller is dialing it.
        let checkout = with_checkout_deadline(&self.cancel, deadline, checkout)
            .await?
            .map_err(|_| PeerTransportError::Cancelled)??;
        let (destination, previous, local_generation, begin_with, peer_closes, turn) =
            match checkout {
                Checkout::Reuse {
                    handle,
                    try_earlier,
                } => {
                    if try_earlier {
                        self.try_earlier_carriers(&handle.inner);
                    }
                    return Ok(handle);
                }
                Checkout::Dial {
                    destination,
                    previous,
                    local_generation,
                    begin_with,
                    peer_closes,
                    turn,
                } => (
                    destination,
                    previous,
                    local_generation,
                    begin_with,
                    peer_closes,
                    turn,
                ),
            };
        // An error below drops `turn`, which ends it as a failed dial.
        if let Some(previous) = previous {
            // How the predecessor ended says nothing about this dial: one
            // whose peer went silent, for example, reports a timeout.
            if let Err(error) = previous.shutdown_until(deadline).await {
                tracing::debug!(%error, "a replaced relay peer connection had failed");
            }
        }
        let order = choice::order(self.dialers.len(), begin_with);
        let dialed = self
            .dial(destination, local_generation, deadline, &order)
            .await
            .map_err(|error| match error {
                // Nobody has taken over from the peer that is closing. The
                // caller learns what it would have learned on the old
                // connection: the peer closes, and this request never ran.
                PeerTransportError::Timeout
                | PeerTransportError::Quic(_)
                | PeerTransportError::H3(_)
                    if peer_closes =>
                {
                    PeerTransportError::GoAway
                }
                error => error,
            })?;
        self.finish_dial(turn, dialed).await
    }

    /// End a dial turn with the connection it dialed.
    ///
    /// A dial that finishes after [`Self::shutdown`] began is not pooled:
    /// the pool closes it, this joins its tasks as shutdown joins the
    /// others, and the caller gets the same `Cancelled` a dial interrupted
    /// by shutdown gets.  Its connection permit is released with it.
    pub(super) async fn finish_dial(
        &self,
        turn: DialTurn,
        dialed: Arc<ClientConnection>,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        // Held before the connection is pooled, so it is never pooled
        // without its dialler's handle counted.
        let lease = ConnectionHandleLease::dialed(&dialed.uses, &dialed.handles);
        match turn.connected(dialed.clone()).await {
            // No pool task is left to refuse it, which only a stopped
            // runtime causes.
            Ok(true) | Err(_) => Ok(PeerConnectionHandle {
                _lease: lease,
                inner: dialed,
            }),
            Ok(false) => {
                let _ = dialed
                    .shutdown_until(Instant::now() + self.limits.drain_timeout)
                    .await;
                Err(if self.cancel.is_cancelled() {
                    PeerTransportError::Cancelled
                } else {
                    PeerTransportError::Quic("peer connection is closed".to_owned())
                })
            }
        }
    }

    /// Dial `destination` over the first of the carriers in `order` that
    /// connects, and build its pooled connection.  Only the holder of the
    /// destination's [`DialTurn`] calls this.
    pub(super) async fn dial(
        &self,
        destination: PeerDestination,
        local_generation: u64,
        deadline: Instant,
        order: &[usize],
    ) -> Result<Arc<ClientConnection>, PeerTransportError> {
        // Connection-pool exhaustion is a typed capacity condition and must
        // be reported as one, promptly.  Waiting on the semaphore under the
        // handshake deadline reported `Timeout` instead: it is
        // `with_checkout_deadline` that maps deadline expiry to `Timeout`,
        // and the `?` propagated that before the `map_err` intended to
        // produce `Capacity`, which only ever saw the semaphore's own closed
        // error.  So a caller learned nothing about capacity, and learned it
        // only after the whole handshake budget: the readiness probe
        // recorded the route `Unreachable` rather than `CapacityExhausted`,
        // collapsing the distinction that model is built on.
        //
        // A permit can also be moments from release: the caller has just
        // shut down the unusable pooled connection the pool removed for this
        // destination, and its permit lands when the last handle to it
        // drops.  Refusing instantly turns that ordinary replacement into a
        // spurious capacity error (measured: the peer-capacity gate went
        // from roughly one failure in six to five in fourteen).  So take a
        // free permit immediately, otherwise wait a short bounded grace
        // that stays well inside a probe's budget, and report exhaustion as
        // typed capacity either way.
        let connection_permit = self.connection_permit(deadline).await?;
        self.dial_with(
            connection_permit,
            destination,
            local_generation,
            deadline,
            order,
        )
        .await
    }

    pub(super) async fn connection_permit(
        &self,
        deadline: Instant,
    ) -> Result<OwnedSemaphorePermit, PeerTransportError> {
        if let Ok(permit) = self.connections.clone().try_acquire_owned() {
            return Ok(permit);
        }
        let grace = deadline.min(Instant::now() + CAPACITY_RELEASE_GRACE);
        match timeout_at(grace, self.connections.clone().acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) | Err(_) => Err(PeerTransportError::Capacity),
        }
    }

    /// [`Self::dial`] with a connection permit in hand.
    pub(super) async fn dial_with(
        &self,
        connection_permit: OwnedSemaphorePermit,
        destination: PeerDestination,
        local_generation: u64,
        deadline: Instant,
        order: &[usize],
    ) -> Result<Arc<ClientConnection>, PeerTransportError> {
        let choice::Reached {
            carrier,
            dialed:
                Dialed {
                    link: connection,
                    identity,
                    sender,
                    driver_task,
                },
            cancel: connection_cancel,
            phase,
            stream_permits: driver_stream_permits,
            last_look,
        } = choice::first_to_connect(&self.dialers, order, |carrier| {
            self.reach(&destination, deadline, carrier)
        })
        .await?;
        let uses = Arc::new(AtomicU64::new(0));
        let handles = Arc::new(AtomicUsize::new(0));
        let pin_watcher = spawn_pin_watcher(
            &identity,
            &self.pin_provider,
            &connection,
            connection_cancel.clone(),
            Some(ConnectionIdleEviction {
                uses: uses.clone(),
                handles: handles.clone(),
                stream_permits: driver_stream_permits.clone(),
                max_streams: self.limits.max_streams_per_connection,
                idle_timeout: self.limits.idle_timeout,
                phase: phase.clone(),
            }),
            self.limits.silence,
            last_look.clone(),
        );

        let (joins, join_requests) = mpsc::channel(CONNECTION_JOIN_QUEUE);
        tokio::spawn(supervise_client_connection(
            join_requests,
            driver_task,
            pin_watcher,
        ));

        static INCARNATIONS: AtomicU64 = AtomicU64::new(1);
        let pooled = Arc::new(ClientConnection {
            incarnation: INCARNATIONS.fetch_add(1, Ordering::Relaxed),
            destination,
            identity,
            pin_provider: self.pin_provider.clone(),
            connection,
            sender,
            joins,
            stream_permits: driver_stream_permits,
            uses,
            handles,
            connection_bytes: Arc::new(AtomicUsize::new(0)),
            limits: self.limits.clone(),
            cancel: connection_cancel,
            phase,
            last_look,
            local_generation,
            carrier,
            runs_over: self.dialers[carrier].carrier(),
            _connection_permit: connection_permit,
        });
        Ok(pooled)
    }

    /// Connect to `destination` over one carrier.
    pub(super) async fn reach(
        &self,
        destination: &PeerDestination,
        deadline: Instant,
        carrier: usize,
    ) -> Result<choice::Reached, PeerTransportError> {
        let cancel = self.cancel.child_token();
        let phase = Arc::new(ClientConnectionEvents::default());
        let stream_permits = Arc::new(Semaphore::new(self.limits.max_streams_per_connection));
        let last_look = LastLook::default();
        let dialed = match &self.dialers[carrier] {
            choice::Dialer::Tcp(dialer) => {
                self.dial_tcp(dialer, destination, deadline, &cancel, &last_look, &phase)
                    .await?
            }
            choice::Dialer::Quic => {
                self.dial_quic(destination, deadline, &cancel, &phase, &stream_permits)
                    .await?
            }
        };
        Ok(choice::Reached {
            carrier,
            dialed,
            cancel,
            phase,
            stream_permits,
            last_look,
        })
    }

    /// Connect over TCP: the same checks as [`Self::dial_quic`], on another
    /// carrier.
    pub(super) async fn dial_tcp(
        &self,
        dialer: &tcp::TcpDialer,
        destination: &PeerDestination,
        deadline: Instant,
        connection_cancel: &CancellationToken,
        last_look: &LastLook,
        phase: &Arc<ClientConnectionEvents>,
    ) -> Result<Dialed, PeerTransportError> {
        let (io, identity) = with_checkout_deadline(
            &self.cancel,
            deadline,
            dialer.dial(destination, &self.limits),
        )
        .await??;
        self.pin_provider
            .snapshot()
            .verify(&identity)
            .map_err(map_probe_error)?;
        let (sender, link, driver) = with_checkout_deadline(
            &self.cancel,
            deadline,
            tcp::start_client(io, &self.limits, self.dialers.len() > 1, last_look.clone()),
        )
        .await??;
        let cancel = connection_cancel.clone();
        let phase = phase.clone();
        let mut probe = sender.clone();
        let mut driver = driver;
        let driver_task = tokio::spawn(async move {
            // The H2 connection can accept GOAWAY and remain pending until
            // admitted streams finish. Only inspect it when a request is
            // queued, after a real driver poll. Terminal results have their
            // own wakeup via TcpLink::closed.
            let driver = std::future::poll_fn(move |cx| {
                let result = driver.as_mut().poll(cx);
                if result.is_pending() && phase.waiting_h2.load(Ordering::Relaxed) != 0 {
                    observe_h2_goaway(&mut probe, &phase);
                }
                result
            });
            tokio::select! {
                biased;
                () = cancel.cancelled() => Ok(()),
                result = driver => {
                    if let Err(error) = &result {
                        tracing::debug!(%error, "relay peer connection over TCP ended");
                    }
                    result
                }
            }
        });
        Ok(Dialed {
            link: PeerLink::Tcp(link),
            identity,
            sender: RequestSender::Http2 {
                sender,
                largest: self.limits.max_chunk_bytes,
            },
            driver_task,
        })
    }

    /// Connect over QUIC and start HTTP/3.
    pub(super) async fn dial_quic(
        &self,
        destination: &PeerDestination,
        deadline: Instant,
        connection_cancel: &CancellationToken,
        phase: &Arc<ClientConnectionEvents>,
        stream_permits: &Arc<Semaphore>,
    ) -> Result<Dialed, PeerTransportError> {
        let connecting = self
            .endpoint
            .connect(destination.address, &destination.server_name)
            .map_err(|error| PeerTransportError::Quic(error.to_string()))?;
        let connection = with_checkout_deadline(&self.cancel, deadline, connecting)
            .await?
            .map_err(|error| match error {
                // The peer has no room for one more link from this relay.
                quinn::ConnectionError::ConnectionClosed(close)
                    if self.limits.spread
                        && close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED =>
                {
                    PeerTransportError::Capacity
                }
                error => PeerTransportError::Quic(error.to_string()),
            })?;
        configure_quic_connection(&connection, &self.limits)?;
        let identity = verified_peer_identity(&connection).map_err(map_probe_error)?;
        if let Err(error) = self.pin_provider.snapshot().verify(&identity) {
            if let PeerProbeError::UnapprovedPeer(pin) = &error {
                // A QUIC client can reject the authenticated server before
                // the server receives the last flight of client mTLS. Keep
                // a bounded record after closing, without logging certificates.
                // Use the same code and reason as Quinn's implicit close.
                connection.close(quinn::VarInt::from_u32(0), b"");
                tracing::warn!(
                    "closed unapproved peer before HTTP/3: spki={pin} local_port={} peer_port={}",
                    self.endpoint.local_addr().map_or(0, |addr| addr.port()),
                    destination.address.port(),
                );
            }
            return Err(map_probe_error(error));
        }

        let quic = h3_quinn::Connection::new(connection.clone());
        let mut builder = h3::client::builder();
        builder.max_field_section_size(self.limits.max_header_bytes as u64);
        let (mut driver, sender) =
            with_checkout_deadline(&self.cancel, deadline, builder.build::<_, _, Bytes>(quic))
                .await?
                .map_err(|error| PeerTransportError::H3(error.to_string()))?;
        if self.dialers.len() > 1 {
            // QUIC alone proves the key. Another carrier may work where this
            // peer never gets to HTTP/3 ([`tcp::start_client`]).
            with_checkout_deadline(&self.cancel, deadline, driver.wait_for_peer_settings())
                .await?
                .map_err(|error| PeerTransportError::H3(error.to_string()))?;
        }
        let driver_cancel = connection_cancel.clone();
        let driver_phase = phase.clone();
        let driver_wait_permits = stream_permits.clone();
        let driver_max_streams = self.limits.max_streams_per_connection;
        let driver_drain_timeout = self.limits.drain_timeout;
        let driver_connection = connection.clone();
        let driver_task = tokio::spawn(async move {
            let mut driver = driver;
            loop {
                tokio::select! {
                    biased;
                    _ = driver_cancel.cancelled() => {
                        let _ = driver.shutdown(0).await;
                        break Ok(());
                    }
                    _ = remote_goaway_observed(&driver_phase) => {
                    let permit_count = match u32::try_from(driver_max_streams) {
                        Ok(count) => count,
                        Err(_) => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"invalid peer stream permit bound",
                            );
                            return Err(PeerTransportError::InvalidLimits);
                        }
                    };
                    let deadline = Instant::now() + driver_drain_timeout;
                    // Keep polling the HTTP/3 driver while existing stream
                    // leases drain.  Waiting only on the semaphore can
                    // starve control/QPACK progress for an admitted stream.
                    let mut idle = Box::pin(driver.wait_idle());
                    let all_streams = tokio::select! {
                        biased;
                        _ = driver_cancel.cancelled() => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer emergency during GOAWAY acknowledgement",
                            );
                            return Ok(());
                        }
                        connection_result = &mut idle => {
                            // The connection went idle before the stream
                            // leases drained.  That is only a failure if
                            // the close itself was one: a peer that
                            // finished its own planned close first ends
                            // the connection with no error, and the wait
                            // below classifies exactly that case with
                            // `planned_idle_result`.  Classifying it the
                            // same way here is what keeps a benign close
                            // from being reported as a transport failure
                            // depending on which branch of this race wins.
                            let result =
                                planned_drain_result(connection_result, &driver_cancel);
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                if result.is_ok() {
                                    b"peer connection closed cleanly during GOAWAY drain"
                                        as &[u8]
                                } else {
                                    b"peer HTTP/3 driver stopped during GOAWAY drain" as &[u8]
                                },
                            );
                            return result;
                        }
                        result = timeout_at(
                            deadline,
                            driver_wait_permits.acquire_many_owned(permit_count),
                        ) => result,
                    };
                    drop(idle);
                    let Ok(Ok(_all_streams)) = all_streams else {
                        driver_connection.close(
                            quinn::VarInt::from_u32(0),
                            b"peer GOAWAY stream drain deadline",
                        );
                        return Err(PeerTransportError::Timeout);
                    };
                    let shutdown = tokio::select! {
                        biased;
                        _ = driver_cancel.cancelled() => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer emergency during GOAWAY acknowledgement",
                            );
                            return Ok(());
                        }
                        result = timeout_at(deadline, driver.shutdown(0)) => result,
                    };
                    match shutdown {
                        Ok(Ok(())) => {}
                        // This connection's own shutdown, drop or pin
                        // withdrawal closed it while the acknowledgement
                        // was being written (M7-C105).
                        Ok(Err(_)) if driver_cancel.is_cancelled() => return Ok(()),
                        // The peer finished its own planned close first:
                        // it closed the connection cleanly (application
                        // code 0 or H3_NO_ERROR) while this side was
                        // writing its acknowledgement.  That is the end
                        // the drain waits for, not a failure, and the
                        // idle wait below classifies it the same way
                        // (M7-C116).
                        Ok(Err(error))
                            if error.is_h3_no_error()
                                || error.is_remote_no_error_application_close() =>
                        {
                            return Ok(());
                        }
                        Ok(Err(error)) => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer GOAWAY acknowledgement failed",
                            );
                            return Err(PeerTransportError::H3(error.to_string()));
                        }
                        Err(_) => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer GOAWAY acknowledgement deadline",
                            );
                            return Err(PeerTransportError::Timeout);
                        }
                    }
                    let idle = tokio::select! {
                        biased;
                        _ = driver_cancel.cancelled() => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer emergency during GOAWAY wait",
                            );
                            return Ok(());
                        }
                        result = timeout_at(deadline, driver.wait_idle()) => result,
                    };
                    let idle_result = match idle {
                        Err(_) => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer GOAWAY idle deadline",
                            );
                            Err(PeerTransportError::Timeout)
                        }
                        Ok(connection_result) => {
                            let result =
                                planned_drain_result(connection_result, &driver_cancel);
                            if result.is_err() {
                                driver_connection.close(
                                    quinn::VarInt::from_u32(0),
                                    b"peer GOAWAY idle failure",
                                );
                            }
                            result
                        }
                    };
                    break idle_result;
                    }
                    result = driver.wait_for_remote_goaway() => {
                        if result.is_ok() {
                            // Reuse the same bounded acknowledgement path
                            // as an attempted post-GOAWAY open. The typed
                            // gate remains in `open_until`; this passive
                            // event only removes the need for a failed
                            // probe to wake the driver.
                            publish_client_connection_event(
                                &driver_phase,
                                ClientConnectionEvent::RemoteGoAway,
                            );
                        } else {
                            // A normal close or protocol error before
                            // GOAWAY preserves the existing terminal
                            // driver behavior and is never promoted to a
                            // planned drain.
                            break Ok(());
                        }
                    }
                }
            }
        });
        Ok(Dialed {
            link: PeerLink::Quic(connection),
            identity,
            sender: RequestSender::Http3 {
                built: sender,
                dispatched: OnceLock::new(),
            },
            driver_task,
        })
    }

    /// Return the current dynamic peer pin snapshot used for admission.
    #[must_use]
    pub fn pin_snapshot(&self) -> PeerPinSnapshot {
        self.pin_provider.snapshot()
    }

    pub(super) fn connection_stats(
        &self,
        connection: &ClientConnection,
    ) -> PeerPoolConnectionStats {
        PeerPoolConnectionStats {
            available_stream_permits: connection.stream_permits.available_permits(),
            max_stream_permits: self.limits.max_streams_per_connection,
            closed: connection.connection.is_closed() || connection.cancel.is_cancelled(),
            carrier: connection.runs_over,
        }
    }

    /// Return bounded, redacted pool admission counters for diagnostics.
    ///
    /// The snapshot deliberately reports only semaphore counts and terminal
    /// state.  It is read-only and does not keep any pooled connection alive.
    pub async fn pool_stats(&self) -> PeerPoolStats {
        let pooled_connections = self
            .ask_pool(|reply| PoolCommand::List { reply })
            .await
            .unwrap_or_default()
            .iter()
            .map(|connection| self.connection_stats(connection))
            .collect();
        PeerPoolStats {
            available_connection_permits: self.connections.available_permits(),
            max_connection_permits: self.limits.max_connections,
            pooled_connections,
        }
    }

    /// Return one bounded, redacted admission snapshot for a selected route.
    ///
    /// This diagnostic view correlates a caller's route with its pooled
    /// connection without exposing the destination address or TLS name.
    pub async fn pool_stats_for(
        &self,
        destination: &PeerDestination,
    ) -> Option<PeerPoolConnectionStats> {
        let destination = destination.clone();
        self.ask_pool(|reply| PoolCommand::Get { destination, reply })
            .await
            .flatten()
            .map(|connection| self.connection_stats(&connection))
    }

    /// Close and join one pooled peer connection, if present.
    pub async fn close_peer(
        &self,
        destination: &PeerDestination,
    ) -> Result<(), PeerTransportError> {
        let destination = destination.clone();
        let connection = self
            .ask_pool(|reply| PoolCommand::Take { destination, reply })
            .await
            .flatten();
        if let Some(connection) = connection {
            connection
                .shutdown_until(Instant::now() + self.limits.drain_timeout)
                .await?;
        }
        Ok(())
    }

    /// Close and join every pooled connection whose SPKI pin is absent from
    /// the current dynamic snapshot.
    ///
    /// Pin watchers close revoked connections immediately; this method gives
    /// callers an explicit joined cleanup point after publishing a snapshot.
    pub async fn refresh_pins(&self) -> Result<usize, PeerTransportError> {
        let pins = self.pin_provider.snapshot();
        let stale = self
            .ask_pool(|reply| PoolCommand::TakeUnpinned { pins, reply })
            .await
            .unwrap_or_default();
        let count = stale.len();
        let deadline = Instant::now() + self.limits.drain_timeout;
        let mut first_error = None;
        for connection in stale {
            if let Err(error) = connection.shutdown_until(deadline).await {
                first_error.get_or_insert(error);
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(count)
    }

    /// Open a request using a pooled connection selected from the destination.
    pub async fn open(
        &self,
        destination: PeerDestination,
        request: Request<()>,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.connect(destination).await?.open(request).await
    }

    /// Authorize and open a request using a caller-owned membership snapshot.
    pub async fn open_with_policy<P>(
        &self,
        destination: PeerDestination,
        request: Request<()>,
        policy: &P,
    ) -> Result<PeerClientStream, PeerTransportError>
    where
        P: PeerRequestPolicy,
    {
        self.connect(destination)
            .await?
            .open_with_policy(request, policy)
            .await
    }

    /// Cancel and join every pooled connection driver task.
    pub async fn shutdown(&self) -> Result<(), PeerTransportError> {
        let connections = self
            .ask_pool(|reply| PoolCommand::BeginShutdown { reply })
            .await
            .unwrap_or_default();
        // Already cancelled by the pool task; this covers one that is gone.
        self.cancel.cancel();
        let deadline = Instant::now() + self.limits.drain_timeout;
        let mut first_error = None;
        for connection in connections {
            if let Err(error) = connection.shutdown_until(deadline).await {
                first_error.get_or_insert(error);
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        let _ = self.ask_pool(|reply| PoolCommand::Clear { reply }).await;
        Ok(())
    }
}
