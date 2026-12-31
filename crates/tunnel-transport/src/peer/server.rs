//! Peer server accept loop, incoming connection lifecycle, and request
//! dispatch.

use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

#[cfg(feature = "http3")]
use bytes::Bytes;
use mesh_transport::admission::AdmissionResource;
#[cfg(feature = "http3")]
use mesh_transport::admission::{AdmissionReservation, GlobalAdmissionReservation};
#[cfg(feature = "http3")]
use mesh_transport::requests::RequestGuard;
use mesh_transport::requests::RequestOutcome;
#[cfg(feature = "http3")]
use std::sync::atomic::AtomicUsize;
#[cfg(feature = "http3")]
use tokio::time::sleep_until;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;

#[cfg(feature = "http3")]
use super::{
    ConnectionDrain, DrainEvent, FORCED_JOIN_GRACE, PeerConnectionDrain, PeerLink,
    PeerServerConnectionDiagnostics, PeerServerStream, PlannedDrainStep, VerifyPinSnapshot,
    configure_quic_connection, drain_peer_tasks_without_recording_task_errors, join_handle_until,
    join_handle_until_bounded, map_probe_error, spawn_pin_watcher, stream_budgets,
    wire::{H3Tx, ServerRx, ServerTx},
};
use super::{
    DiagnosticsSlot, PeerAdmissionDirectory, PeerEndpoint, PeerRequestHandler, PeerRequestPolicy,
    PeerServerDiagnostics, PeerShutdownMode, PeerTcpListener, PeerTransportError,
    PeerTransportLimits, PlannedDrainSignal, SharedPeerPins, drain_peer_tasks,
    drain_peer_tasks_with_grace, tcp,
};
use crate::peer_probe::ApprovedPeerPins;
#[cfg(feature = "http3")]
use crate::peer_probe::verified_peer_identity;
#[cfg(feature = "http3")]
use crate::{peer_silence::LastLook, tls::TlsIdentity};

/// A server supervisor for authenticated, long-lived peer requests.
pub struct PeerServer<P, H>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    endpoint: PeerEndpoint,
    pin_provider: SharedPeerPins,
    limits: PeerTransportLimits,
    /// Shared inbound and outbound peer accounting for this trust domain.
    admission: Arc<PeerAdmissionDirectory>,
    policy: Arc<P>,
    handler: Arc<H>,
    diagnostics: Arc<PeerServerDiagnostics>,
    /// The free list of diagnostics cells, owned by the listener supervisor.
    diagnostics_slots: mpsc::Receiver<usize>,
    tcp: Option<PeerTcpListener>,
}

/// Read the TLS server name the calling peer presented on this connection.
///
/// The value comes from the completed handshake, so it is what the caller
/// actually sent rather than anything this side derived. Returning `None`
/// when the handshake carried no server name keeps the observation honest
/// instead of substituting a local default.
#[cfg(feature = "http3")]
pub(super) fn observed_server_name(connection: &quinn::Connection) -> Option<String> {
    connection
        .handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?
        .server_name
}

impl<P, H> PeerServer<P, H>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    /// Construct a server over a Quinn endpoint configured with mandatory
    /// TLS 1.3 relay peer authentication.
    #[cfg(feature = "http3")]
    pub fn new(
        endpoint: quinn::Endpoint,
        approved_pins: ApprovedPeerPins,
        limits: PeerTransportLimits,
        policy: P,
        handler: H,
    ) -> Result<Self, PeerTransportError> {
        let pin_provider = SharedPeerPins::new(approved_pins)?;
        Self::new_with_pin_provider(endpoint, pin_provider, limits, policy, handler)
    }

    /// Construct a server backed by caller-updated dynamic peer pin state.
    /// The initial snapshot may be empty, which rejects every peer until the
    /// caller publishes approved keys.
    #[cfg(feature = "http3")]
    pub fn new_with_pin_provider(
        endpoint: quinn::Endpoint,
        pin_provider: SharedPeerPins,
        limits: PeerTransportLimits,
        policy: P,
        handler: H,
    ) -> Result<Self, PeerTransportError> {
        Self::new_with_endpoint(
            PeerEndpoint::Quic(endpoint),
            pin_provider,
            limits,
            policy,
            handler,
            None,
        )
    }

    /// Construct a TCP-only peer server without a Quinn endpoint.
    ///
    /// The supplied listener decides which HTTP/1 and HTTP/2 carriers it
    /// accepts. The listener must be configured with the peer TLS server
    /// identity and credentials before construction.
    pub fn new_http2(
        listener: PeerTcpListener,
        approved_pins: ApprovedPeerPins,
        limits: PeerTransportLimits,
        policy: P,
        handler: H,
    ) -> Result<Self, PeerTransportError> {
        let pin_provider = SharedPeerPins::new(approved_pins)?;
        Self::new_http2_with_pin_provider(listener, pin_provider, limits, policy, handler)
    }

    /// Construct a TCP-only peer server with caller-updated peer pins.
    pub fn new_http2_with_pin_provider(
        listener: PeerTcpListener,
        pin_provider: SharedPeerPins,
        limits: PeerTransportLimits,
        policy: P,
        handler: H,
    ) -> Result<Self, PeerTransportError> {
        Self::new_with_endpoint(
            PeerEndpoint::TcpOnly { source_ip: None },
            pin_provider,
            limits,
            policy,
            handler,
            Some(listener),
        )
    }

    fn new_with_endpoint(
        endpoint: PeerEndpoint,
        pin_provider: SharedPeerPins,
        limits: PeerTransportLimits,
        policy: P,
        handler: H,
        tcp: Option<PeerTcpListener>,
    ) -> Result<Self, PeerTransportError> {
        limits.validate()?;
        let (diagnostics, diagnostics_slots) = PeerServerDiagnostics::new(limits.max_connections);
        let admission = Arc::new(limits.default_inbound_admission_directory()?);
        Ok(Self {
            endpoint,
            pin_provider,
            limits,
            admission,
            policy: Arc::new(policy),
            handler: Arc::new(handler),
            diagnostics,
            diagnostics_slots,
            tcp,
        })
    }

    /// Share one peer/global admission directory with other inbound or
    /// outbound transports in the same caller-selected trust domain.
    /// Install it before serving begins.
    #[must_use]
    pub fn with_admission_directory(mut self, admission: Arc<PeerAdmissionDirectory>) -> Self {
        self.admission = admission;
        self
    }

    /// Also accept peers over TCP, under the same limits, pins, policy,
    /// handler and shutdown as the QUIC endpoint.
    #[must_use]
    pub fn with_tcp(mut self, listener: PeerTcpListener) -> Self {
        self.tcp = Some(listener);
        self
    }

    /// Return the bounded in-process target-side diagnostics view.
    pub fn diagnostics(&self) -> Arc<PeerServerDiagnostics> {
        self.diagnostics.clone()
    }

    /// Run until cancellation, then close the endpoint and join all
    /// connection and request tasks immediately.
    pub async fn serve(self, cancel: CancellationToken) -> Result<(), PeerTransportError> {
        self.serve_with_mode(cancel, PeerShutdownMode::Emergency)
            .await
    }

    /// Run until cancellation, then send HTTP/3 GOAWAY to established
    /// connections and join admitted streams under the transport drain
    /// deadline.  Pin revocation and connection-local cancellation remain
    /// emergency closes; this mode only applies to the caller's planned
    /// listener shutdown signal.
    pub async fn serve_planned(self, cancel: CancellationToken) -> Result<(), PeerTransportError> {
        self.serve_with_mode(cancel, PeerShutdownMode::PlannedDrain)
            .await
    }

    /// Run with independent emergency and planned listener signals.
    ///
    /// An ordinary process/identity/pin cancellation remains emergency and
    /// closes immediately.  The separate planned token is the only signal
    /// allowed to enter the bounded HTTP/3 GOAWAY drain.  This seam is used by
    /// the in-process three-relay acceptance fixture; it does not change the
    /// default [`Self::serve`] behavior.
    pub async fn serve_with_planned_shutdown(
        self,
        emergency: CancellationToken,
        planned: CancellationToken,
    ) -> Result<(), PeerTransportError> {
        serve_peer_inner(
            self.endpoint,
            self.pin_provider,
            self.limits,
            self.admission,
            self.policy,
            self.handler,
            self.diagnostics,
            self.diagnostics_slots,
            self.tcp,
            emergency,
            PeerShutdownMode::PlannedDrain,
            Some(planned),
        )
        .await
    }

    async fn serve_with_mode(
        self,
        cancel: CancellationToken,
        mode: PeerShutdownMode,
    ) -> Result<(), PeerTransportError> {
        serve_peer_inner(
            self.endpoint,
            self.pin_provider,
            self.limits,
            self.admission,
            self.policy,
            self.handler,
            self.diagnostics,
            self.diagnostics_slots,
            self.tcp,
            cancel,
            mode,
            None,
        )
        .await
    }
}

/// Serve authenticated peer HTTP/3 requests until cancellation.
#[cfg(feature = "http3")]
pub async fn serve_peer<P, H>(
    endpoint: quinn::Endpoint,
    approved_pins: ApprovedPeerPins,
    limits: PeerTransportLimits,
    policy: P,
    handler: H,
    cancel: CancellationToken,
) -> Result<(), PeerTransportError>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    PeerServer::new(endpoint, approved_pins, limits, policy, handler)?
        .serve(cancel)
        .await
}

/// A peer connection that has not completed its handshake.
pub(super) enum Incoming {
    #[cfg(feature = "http3")]
    Quic(Box<quinn::Incoming>),
    Tcp(tcp::Incoming),
}

/// A peer connection whose certificate chain has been verified.
pub(super) enum Established {
    #[cfg(feature = "http3")]
    Quic(quinn::Connection),
    Tcp(Box<tcp::Established>),
}

impl Incoming {
    /// The relay it comes from: the address of its one endpoint over QUIC,
    /// and its host over TCP, where every connection has a port of its own.
    pub(super) fn peer(&self) -> SocketAddr {
        match self {
            #[cfg(feature = "http3")]
            Self::Quic(incoming) => incoming.remote_address(),
            Self::Tcp(incoming) => SocketAddr::new(incoming.peer, 0),
        }
    }

    /// Close it before its handshake.
    pub(super) fn refuse(self) {
        match self {
            #[cfg(feature = "http3")]
            Self::Quic(incoming) => incoming.refuse(),
            Self::Tcp(incoming) => drop(incoming),
        }
    }

    /// A failed probe never admitted a request. Resolve it here so the
    /// listener observes the same result whether it joins this task while
    /// serving or after receiving a planned shutdown signal.
    pub(super) async fn establish_until(
        self,
        limits: &PeerTransportLimits,
        deadline: Instant,
    ) -> Result<Option<Established>, PeerTransportError> {
        let reason = match timeout_at(deadline, self.establish(limits)).await {
            Ok(Ok(connection)) => return Ok(Some(connection)),
            Err(_) | Ok(Err(PeerTransportError::Timeout)) => "deadline",
            Ok(Err(PeerTransportError::Cancelled)) => "cancelled",
            Ok(Err(PeerTransportError::Quic(_))) => "transport",
            Ok(Err(PeerTransportError::Authentication(_))) => "authentication",
            Ok(Err(error)) => return Err(error),
        };
        tracing::debug!(reason, "peer handshake closed before admission");
        Ok(None)
    }

    async fn establish(
        self,
        limits: &PeerTransportLimits,
    ) -> Result<Established, PeerTransportError> {
        match self {
            #[cfg(feature = "http3")]
            Self::Quic(incoming) => (*incoming)
                .await
                .map(Established::Quic)
                .map_err(|error| PeerTransportError::Quic(error.to_string())),
            Self::Tcp(incoming) => incoming
                .establish(limits)
                .await
                .map(|connection| Established::Tcp(Box::new(connection))),
        }
    }
}

/// The next TCP peer connection; never, for a server without a TCP listener.
pub(super) async fn accept_tcp(listener: Option<&PeerTcpListener>) -> tcp::Incoming {
    let Some(listener) = listener else {
        return std::future::pending().await;
    };
    loop {
        match listener.accept().await {
            Ok(incoming) => return incoming,
            // Out of descriptors, or a connection that ended while it
            // waited: neither ends the listener.
            Err(error) => {
                tracing::debug!(%error, "could not accept a relay peer connection");
                let class = crate::transient_accept_error(&error).unwrap_or("other");
                tokio::time::sleep(crate::accept_error_backoff(class)).await;
            }
        }
    }
}

async fn accept_incoming(
    endpoint: &PeerEndpoint,
    tcp: Option<&PeerTcpListener>,
) -> Option<Incoming> {
    #[cfg(feature = "http3")]
    if let PeerEndpoint::Quic(endpoint) = endpoint {
        return tokio::select! {
            incoming = endpoint.accept() => incoming.map(|incoming| Incoming::Quic(Box::new(incoming))),
            incoming = accept_tcp(tcp) => Some(Incoming::Tcp(incoming)),
        };
    }
    #[cfg(not(feature = "http3"))]
    let _ = endpoint;
    Some(Incoming::Tcp(accept_tcp(tcp).await))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_peer_inner<P, H>(
    endpoint: PeerEndpoint,
    pin_provider: SharedPeerPins,
    limits: PeerTransportLimits,
    admission: Arc<PeerAdmissionDirectory>,
    policy: Arc<P>,
    handler: Arc<H>,
    diagnostics: Arc<PeerServerDiagnostics>,
    mut diagnostics_slots: mpsc::Receiver<usize>,
    tcp: Option<PeerTcpListener>,
    cancel: CancellationToken,
    mode: PeerShutdownMode,
    planned_cancel: Option<CancellationToken>,
) -> Result<(), PeerTransportError>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    // With several links to a peer, those from each address: one client opens
    // all of its own from one.  An entry has a clone for each connection.
    let mut from_address: std::collections::HashMap<SocketAddr, Arc<()>> =
        std::collections::HashMap::new();
    let mut tasks = JoinSet::new();
    let child_cancel = cancel.child_token();
    let planned = PlannedDrainSignal::new();
    let planned_cancel_enabled = planned_cancel.is_some();
    let mut requested_mode = mode;
    let mut supervisor_error = None;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                // With the dual-signal API this is the emergency path. The
                // legacy PlannedDrain API has no second token, so its caller
                // cancellation remains the planned signal.
                requested_mode = if planned_cancel_enabled {
                    PeerShutdownMode::Emergency
                } else {
                    mode
                };
                break;
            }
            _ = async {
                if let Some(token) = &planned_cancel {
                    token.cancelled().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if planned_cancel_enabled => {
                requested_mode = PeerShutdownMode::PlannedDrain;
                break;
            }
            // Before the next one: it holds its memory until then, and there may
            // always be a next one.
            Some(result) = tasks.join_next() => {
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::debug!(?error, "peer connection closed"),
                    Err(error) => {
                        supervisor_error = Some(PeerTransportError::Task(error));
                        break;
                    }
                }
            }
            incoming = accept_incoming(&endpoint, tcp.as_ref()) => {
                let Some(incoming) = incoming else { break };
                let permit = match permits.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => continue,
                };
                let link = if limits.spread {
                    from_address.retain(|_, links| Arc::strong_count(links) > 1);
                    let further = from_address.contains_key(&incoming.peer());
                    let others = limits.kept_back() - limits.for_successors();
                    // This one has its permit already.
                    if further && permits.available_permits() < others {
                        // Refused before the handshake, so nothing was sent
                        // that could have been acted on.
                        incoming.refuse();
                        continue;
                    }
                    Some(from_address.entry(incoming.peer()).or_default().clone())
                } else {
                    None
                };
                let pin_provider = pin_provider.clone();
                let limits = limits.clone();
                let admission = admission.clone();
                let global_connection = match admission
                    .try_reserve_global(AdmissionResource::Connections, 1)
                {
                    Ok(reservation) => reservation,
                    Err(error) => {
                        tracing::debug!(%error, "refused relay peer handshake at global admission limit");
                        incoming.refuse();
                        continue;
                    }
                };
                let policy = policy.clone();
                let handler = handler.clone();
                // A connection permit and a diagnostics cell are released
                // together, the cell first, so a cell is free whenever a
                // permit is.  A connection without one is served unobserved.
                let diagnostics_slot =
                    diagnostics_slots
                        .try_recv()
                        .ok()
                        .map(|index| DiagnosticsSlot {
                            diagnostics: diagnostics.clone(),
                            index,
                        });
                // In planned mode the caller cancellation is the drain
                // request itself.  Keep established connection/stream
                // cancellation independent so admitted handlers survive
                // long enough to observe GOAWAY and finish under the shared
                // deadline.  Emergency mode retains the existing child
                // token propagation.
                // A dual-signal server gives established connection tasks an
                // emergency child token while the planned signal is carried by
                // `planned`. The legacy PlannedDrain form already has a
                // cancelled parent token, so it keeps its independent token.
                let connection_cancel = if planned_cancel_enabled {
                    child_cancel.child_token()
                } else {
                    match mode {
                        PeerShutdownMode::Emergency => child_cancel.child_token(),
                        PeerShutdownMode::PlannedDrain => CancellationToken::new(),
                    }
                };
                let planned = planned.clone();
                let handshake_deadline = Instant::now() + limits.handshake_timeout;
                tasks.spawn(async move {
                    let _permit = permit;
                    let _link = link;
                    let diagnostics_slot = diagnostics_slot;
                    let handshake_cancel = connection_cancel.clone();
                    let handshake_planned = planned.clone();
                    let Some(connection) = (tokio::select! {
                        biased;
                        _ = handshake_cancel.cancelled() => None,
                        _ = handshake_planned.draining(), if mode == PeerShutdownMode::PlannedDrain => None,
                        result = incoming.establish_until(&limits, handshake_deadline) => result?,
                    }) else {
                        return Ok(());
                    };
                    match connection {
                        #[cfg(feature = "http3")]
                        Established::Quic(connection) => {
                            serve_incoming_connection(
                                connection,
                                &pin_provider,
                                &limits,
                                admission,
                                global_connection,
                                policy,
                                handler,
                                diagnostics_slot,
                                connection_cancel,
                                mode,
                                planned,
                            )
                            .await
                        }
                        Established::Tcp(connection) => {
                            tcp::serve_connection(
                                *connection,
                                &pin_provider,
                                &limits,
                                admission,
                                global_connection,
                                policy,
                                handler,
                                diagnostics_slot,
                                connection_cancel,
                                mode,
                                planned,
                                handshake_deadline,
                            )
                            .await
                        }
                    }
                });
            }
        }
    }

    // A peer that dials now is refused at once, as over QUIC, instead of
    // waiting for an answer until this side has drained.
    drop(tcp);
    let deadline = Instant::now() + limits.drain_timeout;
    match requested_mode {
        PeerShutdownMode::Emergency => {
            child_cancel.cancel();
            endpoint.close(b"peer shutdown");
            let _ = drain_peer_tasks(
                &mut tasks,
                deadline,
                cancel.is_cancelled(),
                &mut supervisor_error,
                "peer-connections",
            )
            .await;
        }
        PeerShutdownMode::PlannedDrain => {
            // Quinn Endpoint::close() also closes established connections.
            // Remove the server configuration first so existing H3
            // connections can send GOAWAY and drain independently.
            endpoint.stop_accepting();
            planned.close_admission();
            planned.begin_drain(deadline);
            let _ = drain_planned_connections(&mut tasks, deadline, &mut supervisor_error).await;
            // All connection tasks have either drained or been joined/aborted
            // at the shared deadline before the endpoint is closed.
            endpoint.close(b"peer planned drain");
            child_cancel.cancel();
        }
    }
    if let Some(error) = supervisor_error {
        return Err(error);
    }
    Ok(())
}

/// Established connections get the full shared deadline. Keep their
/// failures visible even if the listener has stopped accepting new peers.
pub(super) async fn drain_planned_connections(
    tasks: &mut JoinSet<Result<(), PeerTransportError>>,
    deadline: Instant,
    first_error: &mut Option<PeerTransportError>,
) -> super::DrainOutcome {
    drain_peer_tasks_with_grace(
        tasks,
        deadline,
        false,
        first_error,
        "peer-connections",
        false,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "http3")]
pub(super) async fn serve_incoming_connection<P, H>(
    connection: quinn::Connection,
    pin_provider: &SharedPeerPins,
    limits: &PeerTransportLimits,
    admission: Arc<PeerAdmissionDirectory>,
    global_connection: GlobalAdmissionReservation,
    policy: Arc<P>,
    handler: Arc<H>,
    diagnostics_slot: Option<DiagnosticsSlot>,
    cancel: CancellationToken,
    mode: PeerShutdownMode,
    planned: PlannedDrainSignal,
) -> Result<(), PeerTransportError>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    configure_quic_connection(&connection, limits)?;
    let identity = verified_peer_identity(&connection).map_err(map_probe_error)?;
    pin_provider
        .snapshot()
        .verify(&identity)
        .map_err(map_probe_error)?;
    let peer_id = policy
        .admission_peer_id(&identity)
        .filter(|peer_id| !peer_id.is_empty())
        .ok_or_else(|| {
            PeerTransportError::Authentication(
                "authenticated peer has no admission identity".to_owned(),
            )
        })?;
    let peer_admission = admission.budget_for(peer_id)?;
    // This reservation begins as global-only before TLS reveals an identity.
    // Binding it keeps the global charge continuous while adding the stable
    // authenticated node scope; it remains held through connection drain.
    let _connection_admission = peer_admission.bind_global_reservation(global_connection)?;

    // Preserve the production listener's setup contract: build the H3
    // connection, then let request acceptance drive peer control-frame
    // progress. The standalone shared adapter has a stricter SETTINGS-ready
    // constructor and is not used for this compatibility path.
    let quic = h3_quinn::Connection::new(connection.clone());
    let mut builder = h3::server::builder();
    builder.max_field_section_size(limits.max_header_bytes as u64);
    let mut h3_connection = timeout(limits.handshake_timeout, builder.build::<_, Bytes>(quic))
        .await
        .map_err(|_| PeerTransportError::Timeout)?
        .map_err(|error| PeerTransportError::H3(error.to_string()))?;
    // No idle eviction on the accepting side: the dialling side owns the
    // pooled connection and closes it when unused.  A dialler that vanished
    // is detected by its silence where that is noticed, and by the QUIC
    // liveness timeout otherwise.  What it carried, the data sockets of this
    // relay's devices for one, can only come back once that is known.
    let link = PeerLink::Quic(connection.clone());
    let pin_watcher = spawn_pin_watcher(
        &identity,
        pin_provider,
        &link,
        cancel.clone(),
        None,
        limits.silence,
        LastLook::default(),
    );
    let places = Places::new(limits);
    // Drop the cell lease (and remove the row) before the close waiter.
    let closed = std::pin::pin!(connection.closed());
    let lease = diagnostics_slot;
    let connection_diagnostics = lease.as_ref().and_then(|slot| {
        slot.register(
            identity.role_id(),
            observed_server_name(&connection),
            &link,
            closed,
            places.free.clone(),
            limits.max_streams_per_connection,
        )
    });
    let connection_bytes = Arc::new(AtomicUsize::new(0));
    let mut stream_tasks = JoinSet::new();
    let stream_cancel = cancel.child_token();
    let mut connection_error = None;
    let mut drain = ConnectionDrain::new(connection_diagnostics.clone());

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                // A pin revocation or connection-local emergency wins if it
                // races the listener's planned signal.  If the planned
                // signal was already published, the deadline selection below
                // retains its absolute budget while preserving the emergency
                // close path.
                break;
            }
            _ = planned.draining(), if mode == PeerShutdownMode::PlannedDrain => {
                drain.on_event(DrainEvent::PlannedRequested);
                break;
            }
            // Before the next one: it holds its memory until then, and there may
            // always be a next one.
            Some(result) = stream_tasks.join_next() => {
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::debug!(?error, "HTTP/3 peer stream closed"),
                    Err(error) => {
                        connection_error = Some(PeerTransportError::Task(error));
                        break;
                    }
                }
            }
            result = h3_connection.accept() => {
                let resolver = match result {
                    Ok(Some(resolver)) => resolver,
                    Ok(None) => break,
                    Err(error) => {
                        connection_error = Some(PeerTransportError::H3(error.to_string()));
                        break;
                    }
                };
                if let Some(connection_diagnostics) = &connection_diagnostics {
                    connection_diagnostics.requests.record_accepted();
                }
                let Some(place) = places.find() else {
                    if let Some(connection_diagnostics) = &connection_diagnostics {
                        connection_diagnostics.requests.record_refused();
                    }
                    resolver.reject(h3::error::Code::H3_REQUEST_REJECTED);
                    continue;
                };
                let queued_work = if matches!(&place, Place::Wait(..)) {
                    match peer_admission.try_reserve(AdmissionResource::QueuedWork, 1) {
                        Ok(reservation) => Some(reservation),
                        Err(error) => {
                            if let Some(connection_diagnostics) = &connection_diagnostics {
                                connection_diagnostics.requests.record_refused();
                            }
                            tracing::debug!(%error, "refused queued HTTP/3 peer stream at shared admission limit");
                            resolver.reject(h3::error::Code::H3_REQUEST_REJECTED);
                            continue;
                        }
                    }
                } else {
                    None
                };
                let stream_admission = if queued_work.is_none() {
                    match peer_admission.try_reserve(AdmissionResource::ActiveStreams, 1) {
                        Ok(reservation) => Some(reservation),
                        Err(error) => {
                            if let Some(connection_diagnostics) = &connection_diagnostics {
                                connection_diagnostics.requests.record_refused();
                            }
                            tracing::debug!(%error, "refused HTTP/3 peer stream at shared admission limit");
                            resolver.reject(h3::error::Code::H3_REQUEST_REJECTED);
                            continue;
                        }
                    }
                } else {
                    None
                };
                let identity = identity.clone();
                let policy = policy.clone();
                let handler = handler.clone();
                let limits = limits.clone();
                let pin_provider = pin_provider.clone();
                let stream_cancel = stream_cancel.child_token();
                let connection_bytes = connection_bytes.clone();
                let peer_admission = peer_admission.clone();
                let connection_diagnostics = connection_diagnostics.clone();
                let planned = planned.clone();
                stream_tasks.spawn(async move {
                    let mut resolver = resolver;
                    let waited = matches!(place, Place::Wait(..));
                    let mut permit = place.take(&stream_cancel, std::future::pending()).await;
                    // A caller that has sent its whole request can only give up
                    // the answer. A reset request is found when it is resolved
                    // below.
                    if waited && permit.is_some() && resolver.transport_stream().is_stopped() {
                        permit = None;
                    }
                    let Some(permit) = permit else {
                        if let Some(connection_diagnostics) = &connection_diagnostics {
                            connection_diagnostics.requests.record_refused();
                        }
                        resolver.reject(h3::error::Code::H3_REQUEST_REJECTED);
                        return Ok(());
                    };
                    drop(queued_work);
                    let stream_admission = match stream_admission {
                        Some(reservation) => reservation,
                        None => match peer_admission
                            .try_reserve(AdmissionResource::ActiveStreams, 1)
                        {
                            Ok(reservation) => reservation,
                            Err(error) => {
                                if let Some(connection_diagnostics) = &connection_diagnostics {
                                    connection_diagnostics.requests.record_refused();
                                }
                                tracing::debug!(%error, "refused HTTP/3 peer stream after queued admission");
                                resolver.reject(h3::error::Code::H3_REQUEST_REJECTED);
                                return Ok(());
                            }
                        },
                    };
                    handle_incoming_stream(
                        resolver,
                        identity,
                        pin_provider,
                        policy,
                        handler,
                        limits,
                        connection_bytes,
                        stream_admission,
                        permit,
                        connection_diagnostics,
                        stream_cancel,
                        planned,
                    )
                    .await
                });
            }
        }
    }

    // Once the listener has begun its planned drain, every connection task
    // -- including one leaving by the emergency ordering -- shares that
    // drain's absolute deadline.
    let planned_deadline = match mode {
        PeerShutdownMode::PlannedDrain => planned.draining_deadline(),
        PeerShutdownMode::Emergency => None,
    };
    if drain.state() == PeerConnectionDrain::Serving {
        drain.on_event(DrainEvent::EmergencyRequested {
            planned_deadline_published: planned_deadline.is_some(),
        });
    }
    let deadline = planned_deadline.unwrap_or_else(|| Instant::now() + limits.drain_timeout);
    if matches!(drain.state(), PeerConnectionDrain::Planned(_)) {
        let drain_wait_deadline = {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining > FORCED_JOIN_GRACE {
                deadline - FORCED_JOIN_GRACE
            } else {
                deadline
            }
        };
        // Send GOAWAY while QUIC is still open.  The accepted stream tasks
        // remain live while the H3 connection is driven to its post-GOAWAY
        // completion boundary.
        match timeout_at(drain_wait_deadline, h3_connection.shutdown(0)).await {
            Ok(Ok(())) => drain.on_event(DrainEvent::GoAwaySent),
            Ok(Err(error)) => {
                connection_error = Some(PeerTransportError::H3(error.to_string()));
                connection.close(quinn::VarInt::from_u32(0), b"peer planned drain failure");
                drain.on_event(DrainEvent::GoAwayFailed);
            }
            Err(_) => {
                connection_error = Some(PeerTransportError::Timeout);
                connection.close(quinn::VarInt::from_u32(0), b"peer planned drain failure");
                drain.on_event(DrainEvent::GoAwayDeadline);
            }
        }
        while drain.state() == PeerConnectionDrain::Planned(PlannedDrainStep::GoAwaySent) {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    // A pin revocation or connection-local emergency
                    // cancellation wins over a planned drain already in
                    // progress. The watcher has already closed QUIC;
                    // leave the planned loop immediately and join below.
                    connection_error.get_or_insert(PeerTransportError::Cancelled);
                    connection.close(quinn::VarInt::from_u32(0), b"peer emergency during drain");
                    drain.on_event(DrainEvent::Emergency);
                }
                _ = sleep_until(drain_wait_deadline) => {
                    connection_error.get_or_insert(PeerTransportError::Timeout);
                    let streams_outstanding = !stream_tasks.is_empty();
                    connection.close(quinn::VarInt::from_u32(0), b"peer planned drain deadline");
                    drain.on_event(DrainEvent::Deadline { streams_outstanding });
                }
                result = h3_connection.accept() => match result {
                    Ok(Some(resolver)) => {
                        // h3 rejects streams above the GOAWAY boundary
                        // before returning a resolver. If a resolver does
                        // surface here, consume and reset it with
                        // H3_REQUEST_REJECTED ("not processed") without
                        // dispatching; it is a bounded late-admission
                        // observation, not an application success.
                        if let Ok(Ok((_request, mut stream))) =
                            timeout_at(
                                drain_wait_deadline,
                                resolver.resolve_request_with_rejection_on_cancel(
                                    h3::error::Code::H3_REQUEST_REJECTED,
                                ),
                            ).await
                        {
                            stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
                            stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
                        }
                    }
                    Ok(None) => drain.on_event(DrainEvent::H3Complete),
                    Err(error) => {
                        connection_error = Some(PeerTransportError::H3(error.to_string()));
                        connection.close(quinn::VarInt::from_u32(0), b"peer planned H3 error");
                        drain.on_event(DrainEvent::H3Failed);
                    }
                },
                Some(result) = stream_tasks.join_next() => match result {
                    Ok(Ok(())) => {}
                    // A forwarded stream ending with an error is a
                    // stream-local lifecycle event, exactly as in normal
                    // serving.  Peers tearing down around GOAWAY reset
                    // their streams (H3_REQUEST_CANCELLED/REJECTED); that
                    // is the expected drain outcome, not a listener
                    // failure.  Only a task panic or the forced-deadline
                    // path above fails the drain.
                    Ok(Err(error)) => {
                        tracing::debug!(
                            ?error,
                            "peer stream closed during planned drain"
                        );
                    }
                    Err(error) => {
                        connection_error = Some(PeerTransportError::Task(error));
                    }
                },
            }
        }
        while drain.state() == PeerConnectionDrain::Planned(PlannedDrainStep::H3Complete) {
            if stream_tasks.is_empty() {
                drain.on_event(DrainEvent::StreamsReturned);
                break;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    connection_error.get_or_insert(PeerTransportError::Cancelled);
                    connection.close(quinn::VarInt::from_u32(0), b"peer emergency during drain");
                    drain.on_event(DrainEvent::Emergency);
                }
                _ = sleep_until(drain_wait_deadline) => {
                    connection_error.get_or_insert(PeerTransportError::Timeout);
                    connection.close(quinn::VarInt::from_u32(0), b"peer planned drain deadline");
                    drain.on_event(DrainEvent::Deadline { streams_outstanding: true });
                }
                Some(result) = stream_tasks.join_next() => match result {
                    Ok(Ok(())) => {}
                    // A forwarded stream's own error is stream-local, as in
                    // normal serving; the drain joins it rather than
                    // treating an expected GOAWAY-induced reset as a
                    // listener failure.
                    Ok(Err(error)) => {
                        tracing::debug!(
                            ?error,
                            "peer stream closed during planned drain"
                        );
                    }
                    Err(error) => {
                        connection_error = Some(PeerTransportError::Task(error));
                    }
                },
            }
        }
        stream_cancel.cancel();
        // Join any stragglers.  Stream-handler errors here are stream-local and
        // must not fail the listener (matching normal serving); only a forced
        // abort at the shared deadline is reported as incomplete cleanup.
        let stream_drain = drain_peer_tasks_without_recording_task_errors(
            &mut stream_tasks,
            deadline,
            false,
            &mut connection_error,
            "peer-streams",
        )
        .await;
        // This is the terminal action after GOAWAY/accepted-stream draining.
        // A drain that was cut short has already closed QUIC, with the
        // reason for it.
        let completed_in_order =
            drain.state() == PeerConnectionDrain::Planned(PlannedDrainStep::StreamsReturned);
        drain.on_event(DrainEvent::TasksJoined(stream_drain));
        if completed_in_order {
            connection.close(
                quinn::VarInt::from_u64(h3::error::Code::H3_NO_ERROR.value())
                    .expect("H3_NO_ERROR fits a QUIC application close code"),
                b"peer planned drain",
            );
        }
    } else {
        // Preserve the existing emergency ordering for process cancellation,
        // pin revocation, and connection-local failures.
        stream_cancel.cancel();
        connection.close(quinn::VarInt::from_u32(0), b"peer drain");
        if timeout_at(deadline, h3_connection.shutdown(0))
            .await
            .is_err()
        {
            tracing::warn!("HTTP/3 peer connection drain deadline exceeded");
        }
        // A forwarded stream's own terminal error is stream-local; the
        // emergency close already cancelled it, and an expected reset must not
        // be promoted to a listener failure.  Only a forced-deadline abort is
        // reported as incomplete cleanup below.
        let stream_drain = drain_peer_tasks_without_recording_task_errors(
            &mut stream_tasks,
            deadline,
            cancel.is_cancelled() && planned_deadline.is_none(),
            &mut connection_error,
            "peer-streams",
        )
        .await;
        drain.on_event(DrainEvent::TasksJoined(stream_drain));
    }
    cancel.cancel();
    let pin_watcher_result = if planned_deadline.is_some() {
        join_handle_until_bounded(pin_watcher, deadline).await
    } else {
        join_handle_until(pin_watcher, deadline).await
    };
    match pin_watcher_result {
        Some(Err(error)) => {
            connection_error.get_or_insert(PeerTransportError::Task(error));
        }
        None => {
            tracing::warn!("peer pin watcher exceeded drain timeout");
            connection_error.get_or_insert(PeerTransportError::Timeout);
            drain.on_event(DrainEvent::PinWatcherAbandoned);
        }
        Some(Ok(())) => {}
    }
    if let Some(error) = connection_error {
        return Err(error);
    }
    Ok(())
}

/// How long a request waits for the place of one that has just ended. The peer
/// can know of that end, and send the next request, before this side has let go
/// of the place.
pub(super) const PLACE_GRACE: Duration = Duration::from_millis(50);

/// The places for requests on one connection the relay serves.
#[derive(Clone)]
pub(super) struct Places {
    pub(super) free: Arc<Semaphore>,
    /// How many requests may wait for one, so that a peer that sends and
    /// resets them quickly cannot pile up work.
    pub(super) waiting: Arc<Semaphore>,
}

/// What a request finds when it arrives.
pub(super) enum Place {
    Taken(OwnedSemaphorePermit),
    Wait(Places, OwnedSemaphorePermit),
}

impl Places {
    pub(super) fn new(limits: &PeerTransportLimits) -> Self {
        Self {
            free: Arc::new(Semaphore::new(limits.max_streams_per_connection)),
            waiting: Arc::new(Semaphore::new(limits.max_streams_per_connection)),
        }
    }

    /// `None` refuses the request at once.
    pub(super) fn find(&self) -> Option<Place> {
        if let Ok(place) = self.free.clone().try_acquire_owned() {
            return Some(Place::Taken(place));
        }
        let waiting = self.waiting.clone().try_acquire_owned().ok()?;
        Some(Place::Wait(self.clone(), waiting))
    }
}

impl Place {
    /// Wait a moment for the place, unless the connection ends or the request
    /// is `gone`.
    pub(super) async fn take(
        self,
        cancel: &CancellationToken,
        gone: impl Future<Output = ()>,
    ) -> Option<OwnedSemaphorePermit> {
        let (places, _waiting) = match self {
            Self::Taken(place) => return Some(place),
            Self::Wait(places, waiting) => (places, waiting),
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            () = gone => None,
            place = timeout(PLACE_GRACE, places.free.acquire_owned()) => place.ok()?.ok(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "http3")]
pub(super) async fn handle_incoming_stream<P, H>(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    identity: TlsIdentity,
    pin_provider: SharedPeerPins,
    policy: Arc<P>,
    handler: Arc<H>,
    limits: PeerTransportLimits,
    connection_bytes: Arc<AtomicUsize>,
    stream_admission: AdmissionReservation,
    permit: OwnedSemaphorePermit,
    diagnostics: Option<Arc<PeerServerConnectionDiagnostics>>,
    cancel: CancellationToken,
    planned: PlannedDrainSignal,
) -> Result<(), PeerTransportError>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    let mut diagnostics =
        RequestGuard::new(diagnostics.as_ref().map(|connection| &connection.requests));
    let result = async {
        if !pin_provider.snapshot().contains(identity.spki_sha256()) {
            resolver.reject(h3::error::Code::H3_REQUEST_CANCELLED);
            cancel.cancel();
            return Err(PeerTransportError::Authentication(
                "peer SPKI pin was revoked".to_owned(),
            ));
        }
        let (request, mut stream) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            _ = planned.draining() => return Ok(()),
            result = timeout(
                limits.idle_timeout,
                resolver.resolve_request_with_rejection_on_cancel(
                    h3::error::Code::H3_REQUEST_REJECTED,
                ),
            ) => {
                result
                    .map_err(|_| PeerTransportError::Timeout)?
                    .map_err(|error| PeerTransportError::H3(error.to_string()))?
            }
        };
        if planned.admission_closed() {
            // A planned drain closed admission before this stream was
            // dispatched.  Reset with H3_REQUEST_REJECTED ("not processed")
            // so the caller classifies it as a pre-dispatch GoAway rather than
            // an ambiguous cancellation.
            stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
            stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
            return Ok(());
        }
        diagnostics.mark_active();
        if !policy.authorize(&identity, &request) {
            stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            return Err(PeerTransportError::PolicyRejected);
        }
        if !planned.begin_admission() {
            // The planned-drain admission boundary closed while this stream was
            // resolving; it was never dispatched, so signal not-processed.
            stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
            stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
            return Ok(());
        }
        let budgets = stream_budgets(&limits, connection_bytes, permit, stream_admission);
        let (send, recv) = stream.split();
        let stream = PeerServerStream::new(
            ServerTx::H3(H3Tx::new(send)),
            ServerRx::H3(recv),
            budgets,
            limits.idle_timeout,
        );
        let handler_future = handler.handle(identity, request, stream);
        tokio::select! {
            biased;
            // The handler owns the request stream after admission.  On
            // cancellation its future is dropped, then the enclosing
            // connection performs the bounded QUIC close/join at the shared
            // deadline; do not move the stream into two select branches.
            _ = cancel.cancelled() => Ok(()),
            result = handler_future => result,
        }
    }
    .await;
    diagnostics.finish(request_outcome(
        cancel.is_cancelled() || planned.is_draining(),
        &result,
    ));
    result
}

pub(super) fn request_outcome(
    cancelled: bool,
    result: &Result<(), PeerTransportError>,
) -> RequestOutcome {
    match result {
        _ if cancelled => RequestOutcome::Cancelled,
        Err(PeerTransportError::Cancelled) => RequestOutcome::Cancelled,
        Ok(()) => RequestOutcome::Completed,
        Err(_) => RequestOutcome::Error,
    }
}
