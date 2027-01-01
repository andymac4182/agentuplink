//! Public [`PeerClient`] facade, QUIC/TCP dialing, and pool operations.

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

#[cfg(feature = "http3")]
use bytes::Bytes;
use http::Request;
#[cfg(feature = "http3")]
use tokio::time::timeout_at;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use mesh_transport::admission::{AdmissionBudget, AdmissionReservation, AdmissionResource};
#[cfg(feature = "http3")]
use mesh_transport::http3::{SettingsError, wait_for_peer_settings_until};
use mesh_transport::pool::{self, IdleEviction, LinkUsage, Pool};

use super::{
    ClientConnection, ClientConnectionEvents, ConnectionTasks, PeerAdmission,
    PeerAdmissionDirectory, PeerClientStream, PeerConnectionHandle, PeerDestination, PeerEndpoint,
    PeerLink, PeerPinSnapshot, PeerPolicyId, PeerPool, PeerPoolConnectionStats, PeerPoolStats,
    PeerRequestPolicy, PeerTransportError, PeerTransportLimits, PeerTunnelConnector,
    PeerTunnelRoute, PeerTunnelStream, RequestSender, SharedPeerPins, VerifyPinSnapshot, choice,
    map_probe_error, observe_h2_goaway, spawn_pin_watcher, tcp, with_checkout_deadline,
};
#[cfg(feature = "http3")]
use super::{ClientConnectionEvent, publish_client_connection_event, remote_goaway_observed};
#[cfg(feature = "http3")]
use super::{configure_quic_connection, planned_drain_result};
#[cfg(feature = "http3")]
use crate::peer_probe::{PeerProbeError, verified_peer_identity};
use crate::{peer_probe::ApprovedPeerPins, peer_silence::LastLook, tls::TlsIdentity};

/// An authenticated connection that is not in the pool yet.
pub(super) struct Dialed {
    pub(super) link: PeerLink,
    pub(super) identity: TlsIdentity,
    pub(super) sender: RequestSender,
    pub(super) driver_task: JoinHandle<Result<(), PeerTransportError>>,
}

struct TcpConnectionSetup<'a> {
    deadline: Instant,
    connection_cancel: &'a CancellationToken,
    last_look: &'a LastLook,
    phase: &'a Arc<ClientConnectionEvents>,
    tunnel: Option<PeerTunnelStream>,
}

#[cfg(feature = "http3")]
fn map_settings_error(error: SettingsError) -> PeerTransportError {
    match error {
        SettingsError::Timeout => PeerTransportError::Timeout,
        SettingsError::Connection(error) => PeerTransportError::H3(error.to_string()),
    }
}

/// An on-demand authenticated peer client with one pooled connection and one
/// in-flight dial per destination.
#[derive(Clone)]
pub struct PeerClient {
    pub(super) endpoint: PeerEndpoint,
    pub(super) pin_provider: SharedPeerPins,
    pub(super) limits: PeerTransportLimits,
    pub(super) connections: Arc<Semaphore>,
    /// Bounded peer scopes and their shared global resource limits.
    pub(super) admission: Arc<PeerAdmissionDirectory>,
    pub(super) pool: PeerPool,
    /// What this client's connections have in common ([`PeerPolicyId`]).
    pub(super) policy: PeerPolicyId,
    pub(super) cancel: CancellationToken,
    pub(super) local_identity: Option<Arc<crate::RotatingPeerIdentity>>,
    /// What this client dials over, the preferred one first.
    pub(super) dialers: Arc<[choice::Dialer]>,
    /// Optional caller-owned route selector for each new physical connection.
    pub(super) peer_tunnel_connector: Option<Arc<dyn PeerTunnelConnector>>,
}

impl PeerClient {
    /// Construct a client from a Quinn endpoint configured with the mandatory
    /// TLS 1.3 peer client configuration.
    #[cfg(feature = "http3")]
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
    #[cfg(feature = "http3")]
    pub fn new_with_pin_provider(
        endpoint: quinn::Endpoint,
        pin_provider: SharedPeerPins,
        limits: PeerTransportLimits,
    ) -> Result<Self, PeerTransportError> {
        Self::new_with_endpoint(
            PeerEndpoint::Quic(endpoint),
            pin_provider,
            limits,
            Arc::new([choice::Dialer::Quic]),
        )
    }

    /// Construct a TCP-only peer client without a Quinn endpoint.
    ///
    /// Call [`Self::with_carriers`] with the relay's TLS client configuration
    /// before opening a request. The builder may select HTTP/1 or HTTP/2 and
    /// rejects HTTP/3 unless this client was constructed with a Quinn endpoint.
    pub fn new_http2(
        approved_pins: ApprovedPeerPins,
        limits: PeerTransportLimits,
        source_ip: Option<std::net::IpAddr>,
    ) -> Result<Self, PeerTransportError> {
        let pin_provider = SharedPeerPins::new(approved_pins)?;
        Self::new_http2_with_pin_provider(pin_provider, limits, source_ip)
    }

    /// Construct a TCP-only peer client with caller-updated peer pins.
    ///
    /// Call [`Self::with_carriers`] with the relay's TLS client configuration
    /// before opening a request.
    pub fn new_http2_with_pin_provider(
        pin_provider: SharedPeerPins,
        limits: PeerTransportLimits,
        source_ip: Option<std::net::IpAddr>,
    ) -> Result<Self, PeerTransportError> {
        Self::new_with_endpoint(
            PeerEndpoint::TcpOnly { source_ip },
            pin_provider,
            limits,
            Arc::from([]),
        )
    }

    fn new_with_endpoint(
        endpoint: PeerEndpoint,
        pin_provider: SharedPeerPins,
        limits: PeerTransportLimits,
        dialers: Arc<[choice::Dialer]>,
    ) -> Result<Self, PeerTransportError> {
        limits.validate()?;
        let admission = Arc::new(limits.default_admission_directory()?);
        Ok(Self {
            endpoint,
            pin_provider,
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            admission,
            pool: PeerPool::default(),
            policy: PeerPolicyId::unique(),
            cancel: CancellationToken::new(),
            limits,
            local_identity: None,
            dialers,
            peer_tunnel_connector: None,
        })
    }

    /// Share one bounded peer/global admission directory across clients in
    /// the same caller-selected trust domain. Destinations with a canonical
    /// peer ID use it as their key; standalone destinations use their TLS
    /// server name. Its peer entries, global limits and lifetime are owned by
    /// the caller. A different directory starts a new pool policy. Existing
    /// clients and their connections keep their original resource charges.
    #[must_use]
    pub fn with_admission_directory(mut self, admission: Arc<PeerAdmissionDirectory>) -> Self {
        if !Arc::ptr_eq(&self.admission, &admission) {
            // A clone must never dispatch through a link charged to the old
            // directory. The pool and its outer connection limit stay shared.
            self.policy = PeerPolicyId::unique();
            self.admission = admission;
        }
        self
    }

    /// Clone the peer/global admission directory installed on this client.
    ///
    /// A relay can pass this handle to its inbound [`PeerServer`](super::PeerServer)
    /// so both directions share the same configured resource ceilings.
    #[must_use]
    pub fn admission_directory(&self) -> Arc<PeerAdmissionDirectory> {
        Arc::clone(&self.admission)
    }

    /// Track the rotating local identity this client's endpoint presents.
    ///
    /// The endpoint's client configuration must resolve its certificate
    /// through the same [`crate::RotatingPeerIdentity`]
    /// ([`crate::RotatingPeerIdentity::quinn_client_config`]).  With it, a
    /// pooled connection established under an older generation is not used
    /// for new streams once the identity changes: it moves to a bounded drain
    /// set and a fresh connection presents the current identity.
    ///
    /// Connections made before this call, by this client or a clone of it, are
    /// not used by the returned one.
    #[must_use]
    pub fn with_local_identity(mut self, identity: Arc<crate::RotatingPeerIdentity>) -> Self {
        self.local_identity = Some(identity);
        self.policy = PeerPolicyId::unique();
        self
    }

    /// Select a direct or caller-owned byte-stream tunnel for each new peer
    /// connection. Tunnel streams carry the normal peer mTLS and HTTP/2
    /// handshake, preserving the peer certificate, hostname, and pin checks.
    /// A connector error fails the dial without a direct fallback. A tunnel
    /// route requires an HTTP/2 carrier in this client's configured list.
    ///
    /// Installing a connector starts a new pool policy, so an existing direct
    /// connection cannot be reused by the returned client.
    #[must_use]
    pub fn with_peer_tunnel_connector(mut self, connector: Arc<dyn PeerTunnelConnector>) -> Self {
        self.peer_tunnel_connector = Some(connector);
        self.pool = PeerPool::default();
        self.policy = PeerPolicyId::unique();
        self
    }

    /// The bounds every connection of this client has.
    #[must_use]
    pub const fn limits(&self) -> &PeerTransportLimits {
        &self.limits
    }

    /// This client's pool, which the first use starts.
    pub(super) fn pool(&self) -> &Pool<choice::Choices> {
        self.pool.get_or_init(|| {
            Pool::start(
                self.limits.pool(),
                self.connections.clone(),
                self.cancel.clone(),
                choice::Choices::new(&self.dialers, &self.limits),
            )
            .expect("the limits were validated with the client")
        })
    }

    /// Close every connection -- pooled or draining -- established under a
    /// local identity generation older than `generation`, and return how many
    /// were closed.  In-flight streams on them end with a transport error.
    pub async fn retire_local_generations_before(&self, generation: u64) -> usize {
        let retired = self
            .pool()
            .take_epochs_before(self.policy, generation)
            .await;
        let count = retired.len();
        let deadline = Instant::now() + Duration::from_secs(1);
        for connection in retired {
            connection.retire_local_identity(deadline).await;
        }
        count
    }

    /// The number of connections still draining under a superseded local
    /// peer identity.  Bounded by [`MAX_ROTATION_DRAINING_CONNECTIONS`](crate::MAX_ROTATION_DRAINING_CONNECTIONS).
    #[must_use]
    pub fn draining_connection_count(&self) -> usize {
        self.pool.get().map_or(0, Pool::draining)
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
            () = pooled.inner.last_look.heard_again() => {
                self.check_checkout(&pooled.inner).await?;
                return Ok(pooled);
            },
            dialed = self.dial_beside(&pooled.inner) => dialed?,
        };
        drop(pooled);
        // The parallel dial used the exact same link as the pooled one.
        let destination = dialed.destination.clone();
        let key = destination.clone().into_key(self.policy);
        match self.pool().replace_silent(key, dialed).await {
            Some(handle) => {
                self.check_checkout(handle.link()).await?;
                Ok(handle.into())
            }
            None => self.connect(destination).await,
        }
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
        let first = destination.clone().on_link(0).into_key(self.policy);
        let first = self.pool().get(first).await;
        first.is_some_and(|first| !first.has_ended() && !first.is_silent())
    }

    pub(super) async fn connect_to(
        &self,
        destination: PeerDestination,
        spread: bool,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        if self.cancel.is_cancelled() {
            return Err(PeerTransportError::Cancelled);
        }
        if self.dialers.is_empty() {
            return Err(PeerTransportError::CarriersNotConfigured);
        }
        let current_pins = self.pin_provider.snapshot();
        if current_pins.is_empty() {
            return Err(PeerTransportError::PinsUnavailable);
        }
        let budget = self
            .admission
            .budget_for(destination.admission_key().to_owned())?;
        let queued = budget.try_reserve(AdmissionResource::QueuedWork, 1)?;
        let deadline = Instant::now() + self.limits.handshake_timeout;
        let request = pool::Request {
            key: destination.into_key(self.policy),
            any_link: spread,
            admission: PeerAdmission {
                pin_provider: self.pin_provider.clone(),
                local_identity: self.local_identity.clone(),
            },
            deadline,
        };
        let pool::Checkout { handle, try_better } = self
            .pool()
            .checkout_prepared(
                request,
                move |deadline| async move {
                    let connection = budget
                        .reserve_until(AdmissionResource::Connections, 1, deadline)
                        .await?;
                    drop(queued);
                    Ok(connection)
                },
                move |dial, connection| self.dial_in_turn(dial, connection),
            )
            .await?;
        self.check_checkout(handle.link()).await?;
        if try_better {
            self.try_earlier_carriers(handle.link());
        }
        Ok(handle.into())
    }

    async fn check_checkout(
        &self,
        connection: &ClientConnection,
    ) -> Result<(), PeerTransportError> {
        if let Err(error) = self.pin_provider.snapshot().verify(&connection.identity) {
            // The pin can change after the pool decides and before we receive
            // the handle. Close refused links before we return.
            self.pool()
                .close_refused(PeerAdmission {
                    pin_provider: self.pin_provider.clone(),
                    local_identity: None,
                })
                .await?;
            return Err(map_probe_error(error));
        }
        Ok(())
    }

    /// Dial the connection that the pool gave this caller the turn for.
    pub(super) async fn dial_in_turn(
        &self,
        dial: pool::Dial<choice::Choices>,
        connection_admission: AdmissionReservation,
    ) -> Result<Arc<ClientConnection>, PeerTransportError> {
        let order = choice::order(self.dialers.len(), dial.begin_with);
        self.dial_with_admission(
            dial.permit,
            PeerDestination::from_key(dial.key),
            dial.epoch,
            dial.deadline,
            &order,
            connection_admission,
        )
        .await
        .map_err(|error| match error {
            // Nobody has taken over from the peer that is closing. The
            // caller learns what it would have learned on the old
            // connection: the peer closes, and this request never ran.
            PeerTransportError::Timeout
            | PeerTransportError::Quic(_)
            | PeerTransportError::H3(_)
                if dial.peer_closes =>
            {
                PeerTransportError::GoAway
            }
            error => error,
        })
    }

    /// Dial `destination` over the first of the carriers in `order` that
    /// connects, and build its pooled connection.
    pub(super) async fn dial_with(
        &self,
        connection_permit: OwnedSemaphorePermit,
        destination: PeerDestination,
        local_generation: u64,
        deadline: Instant,
        order: &[usize],
    ) -> Result<Arc<ClientConnection>, PeerTransportError> {
        if self.cancel.is_cancelled() {
            return Err(PeerTransportError::Cancelled);
        }
        let budget = self
            .admission
            .budget_for(destination.admission_key().to_owned())?;
        let queued = budget.try_reserve(AdmissionResource::QueuedWork, 1)?;
        let connection_admission = budget.try_reserve(AdmissionResource::Connections, 1)?;
        drop(queued);
        self.dial_with_admission(
            connection_permit,
            destination,
            local_generation,
            deadline,
            order,
            connection_admission,
        )
        .await
    }

    async fn dial_with_admission(
        &self,
        connection_permit: OwnedSemaphorePermit,
        destination: PeerDestination,
        local_generation: u64,
        deadline: Instant,
        order: &[usize],
        connection_admission: AdmissionReservation,
    ) -> Result<Arc<ClientConnection>, PeerTransportError> {
        let attempt_budget = connection_admission.budget().clone();
        let mut first_admission = Some(connection_admission);
        let route = match &self.peer_tunnel_connector {
            Some(connector) => Some(
                with_checkout_deadline(&self.cancel, deadline, connector.connect(&destination))
                    .await??,
            ),
            None => None,
        };
        let (reached, connection_admission) = match route {
            Some(PeerTunnelRoute::Tunnel(stream)) => {
                let carrier = self
                    .dialers
                    .iter()
                    .position(|dialer| dialer.carrier() == super::PeerCarrier::Http2)
                    .ok_or(PeerTransportError::CarriersNotConfigured)?;
                let admission = Self::reserve_carrier_attempt(
                    &attempt_budget,
                    first_admission.take(),
                    deadline,
                )
                .await?;
                let reached =
                    Box::pin(self.reach(&destination, deadline, carrier, Some(stream))).await?;
                (reached, admission)
            }
            Some(PeerTunnelRoute::Direct) | None => {
                choice::first_to_connect(&self.dialers, order, deadline, |carrier| {
                    let initial = first_admission.take();
                    let budget = attempt_budget.clone();
                    let destination = destination.clone();
                    let client = self;
                    async move {
                        let admission =
                            Self::reserve_carrier_attempt(&budget, initial, deadline).await?;
                        let until = choice::attempt_deadline(&budget, order, carrier, deadline);
                        let reached =
                            Box::pin(client.reach(&destination, until, carrier, None)).await?;
                        Ok((reached, admission))
                    }
                })
                .await?
            }
        };
        let (carrier, dialed, connection_cancel, phase, usage, last_look) = reached.into_parts();
        let Dialed {
            link: connection,
            identity,
            sender,
            driver_task,
        } = dialed;
        let pin_watcher = spawn_pin_watcher(
            &identity,
            &self.pin_provider,
            &connection,
            connection_cancel.clone(),
            Some((
                IdleEviction::new(usage.clone(), self.limits.idle_timeout),
                phase.clone(),
            )),
            self.limits.silence,
            last_look.clone(),
        );

        static INCARNATIONS: AtomicU64 = AtomicU64::new(1);
        let pooled = Arc::new(ClientConnection {
            incarnation: INCARNATIONS.fetch_add(1, Ordering::Relaxed),
            destination,
            identity,
            pin_provider: self.pin_provider.clone(),
            connection,
            sender,
            tasks: ConnectionTasks::new(driver_task, pin_watcher),
            usage,
            connection_bytes: Arc::new(AtomicUsize::new(0)),
            connection_admission,
            limits: self.limits.clone(),
            cancel: connection_cancel,
            phase,
            last_look,
            local_generation,
            carrier,
            runs_over: self.dialers[carrier].carrier(),
            _connection_permit: connection_permit,
            isolation: OnceLock::new(),
        });
        Ok(pooled)
    }

    /// Reserve each physical carrier handshake separately. The checkout's
    /// first reservation is supplied by the pool-preparation phase; a racing
    /// or retry carrier gets its own bounded queue and connection admission.
    /// A losing connected carrier is closed and its driver aborted before its
    /// reservation is released.
    pub(super) async fn reserve_carrier_attempt(
        budget: &AdmissionBudget,
        initial: Option<AdmissionReservation>,
        deadline: Instant,
    ) -> Result<AdmissionReservation, PeerTransportError> {
        if let Some(initial) = initial {
            return Ok(initial);
        }
        let queued = budget.try_reserve(AdmissionResource::QueuedWork, 1)?;
        let admission = budget
            .reserve_until(AdmissionResource::Connections, 1, deadline)
            .await?;
        drop(queued);
        Ok(admission)
    }

    /// Connect to `destination` over one carrier.
    async fn reach(
        &self,
        destination: &PeerDestination,
        deadline: Instant,
        carrier: usize,
        tunnel: Option<PeerTunnelStream>,
    ) -> Result<choice::Reached, PeerTransportError> {
        let cancel = self.cancel.child_token();
        let phase = Arc::new(ClientConnectionEvents::default());
        let usage = LinkUsage::new(self.limits.max_streams_per_connection);
        let last_look = LastLook::default();
        if tunnel.is_some() && self.dialers[carrier].carrier() != super::PeerCarrier::Http2 {
            return Err(PeerTransportError::CarriersNotConfigured);
        }
        let dialed = match &self.dialers[carrier] {
            choice::Dialer::Tcp(dialer) => {
                self.dial_tcp(
                    dialer,
                    destination,
                    TcpConnectionSetup {
                        deadline,
                        connection_cancel: &cancel,
                        last_look: &last_look,
                        phase: &phase,
                        tunnel,
                    },
                )
                .await?
            }
            #[cfg(feature = "http3")]
            choice::Dialer::Quic => {
                self.dial_quic(destination, deadline, &cancel, &phase, usage.streams())
                    .await?
            }
        };
        Ok(choice::Reached {
            carrier,
            dialed: Some(dialed),
            cancel: Some(cancel),
            phase,
            usage,
            last_look,
        })
    }

    /// Connect over TCP: the same checks as [`Self::dial_quic`], on another
    /// carrier.
    async fn dial_tcp(
        &self,
        dialer: &tcp::TcpDialer,
        destination: &PeerDestination,
        setup: TcpConnectionSetup<'_>,
    ) -> Result<Dialed, PeerTransportError> {
        let TcpConnectionSetup {
            deadline,
            connection_cancel,
            last_look,
            phase,
            tunnel,
        } = setup;
        let (io, identity, peer_identity) = with_checkout_deadline(&self.cancel, deadline, async {
            match tunnel {
                Some(stream) => dialer.dial_tunneled(stream, destination, deadline).await,
                None => dialer.dial(destination, &self.limits, deadline).await,
            }
        })
        .await??;
        self.pin_provider
            .snapshot()
            .verify(&identity)
            .map_err(map_probe_error)?;
        let (sender, link, driver) = with_checkout_deadline(
            &self.cancel,
            deadline,
            tcp::start_client(
                io,
                peer_identity,
                &self.limits,
                self.dialers.len() > 1,
                last_look.clone(),
                deadline,
            ),
        )
        .await??;
        let cancel = connection_cancel.clone();
        let phase = phase.clone();
        let probe = sender.clone();
        let mut driver = driver;
        let driver_task = tokio::spawn(async move {
            // The H2 connection can accept GOAWAY and remain pending until
            // admitted streams finish. Only inspect it when a request is
            // queued, after a real driver poll. Terminal results have their
            // own wakeup via TcpLink::closed.
            let driver = std::future::poll_fn(move |cx| {
                let result = driver.as_mut().poll(cx);
                if result.is_pending() && phase.waiting_h2.load(Ordering::Relaxed) != 0 {
                    observe_h2_goaway(&probe, &phase);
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
            sender: RequestSender::Http2 { sender },
            driver_task,
        })
    }

    /// Connect over QUIC and start HTTP/3.
    #[cfg(feature = "http3")]
    pub(super) async fn dial_quic(
        &self,
        destination: &PeerDestination,
        deadline: Instant,
        connection_cancel: &CancellationToken,
        phase: &Arc<ClientConnectionEvents>,
        stream_permits: &Arc<Semaphore>,
    ) -> Result<Dialed, PeerTransportError> {
        let PeerEndpoint::Quic(endpoint) = &self.endpoint else {
            return Err(PeerTransportError::Http3Unavailable);
        };
        let connecting = endpoint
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
                    endpoint.local_addr().map_or(0, |addr| addr.port()),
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
            with_checkout_deadline(
                &self.cancel,
                deadline,
                wait_for_peer_settings_until(deadline, driver.wait_for_peer_settings()),
            )
            .await?
            .map_err(map_settings_error)?;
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
            available_stream_permits: connection.usage.streams().available_permits(),
            max_stream_permits: self.limits.max_streams_per_connection,
            closed: connection.has_ended(),
            carrier: connection.runs_over,
        }
    }

    /// Return bounded, redacted pool admission counters for diagnostics.
    ///
    /// The snapshot deliberately reports only semaphore counts and terminal
    /// state.  It is read-only and does not keep any pooled connection alive.
    pub async fn pool_stats(&self) -> PeerPoolStats {
        let pooled_connections = self
            .pool()
            .links()
            .await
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
        let key = destination.clone().into_key(self.policy);
        let connection = self.pool().get(key).await?;
        Some(self.connection_stats(&connection))
    }

    /// Close and join one pooled peer connection, if present.
    pub async fn close_peer(
        &self,
        destination: &PeerDestination,
    ) -> Result<(), PeerTransportError> {
        let key = destination.clone().into_key(self.policy);
        self.pool().close(key).await
    }

    /// Close and join every pooled connection whose SPKI pin is absent from
    /// the current dynamic snapshot.
    ///
    /// Pin watchers close revoked connections immediately; this method gives
    /// callers an explicit joined cleanup point after publishing a snapshot.
    pub async fn refresh_pins(&self) -> Result<usize, PeerTransportError> {
        let current = PeerAdmission {
            pin_provider: self.pin_provider.clone(),
            local_identity: None,
        };
        self.pool().close_refused(current).await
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
        self.pool().shutdown().await
    }
}
