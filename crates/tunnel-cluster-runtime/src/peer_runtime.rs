//! Relay-side HTTP/3 peer forwarding.
//!
//! This module is the narrow adapter between the public/device Axum routers
//! and the authenticated, bounded peer transport.  It deliberately does not
//! decide ownership or membership itself: [`OwnerRouter`] reads the
//! authoritative catalog and a caller-owned [`PeerBindingProvider`] supplies
//! the signed membership evidence needed before a peer dial.  The owner
//! token, source identity, and one-hop budget are carried in the first
//! charged peer record of every stream.

#[path = "peer_readiness.rs"]
pub mod peer_readiness;

mod inbound;
mod probing;
mod types;
mod wire;

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use chrono::{DateTime, Utc};
#[cfg(test)]
use http::StatusCode;
use http::{Request, Response};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time::Instant as TokioInstant,
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::Catalog;
use tunnel_cluster::{
    envelope::{InternalRoute, PeerIdentity, RequestEnvelope, decode_envelope},
    peer_frame::{
        ConnectionBudget, PeerFrameError, PeerRecord, PeerRecordDecoder, PeerRecordKind,
        StreamBudget, TotalBytes,
    },
};
use tunnel_transport::{
    PeerAdmissionDirectory, PeerClient, PeerClientRecv, PeerClientSend, PeerClientStream,
    PeerDestination, PeerRequestPolicy, PeerServerStream, PeerTransportError, TlsIdentity,
};

pub use inbound::{
    ForwardHints, InboundPeerRecv, InboundPeerRequest, InboundPeerSend, PeerBodyZstd,
};
pub use probing::{probe_failure_may_be_absence, says_nothing_of_peer, withdraw_failed_route};
pub use types::{
    ABSENT_PEER_RETRY_AFTER_MS, BudgetOf, DestinationBudgets, OWNER_NOT_READY_RETRY_AFTER_MS,
    PEER_BODY_ZSTD_HEADER, PEER_EXIT_LOAD_HEADER, PeerAdmissionCancellationFuture,
    PeerBindingFuture, PeerBindingProvider, PeerIngressHandler, PeerIngressHandlerFuture,
    PeerOpenDiagnostic, PeerOpenDiagnosticStage, PeerRuntimeError, PeerRuntimeHandler,
    PeerUnreadyDiagnostics, STREAM_LIMIT_RETRY_AFTER_MS, device_authentication_context,
    forwarded_caller_context, names,
};

#[cfg(test)]
use inbound::set_body_zstd;
use inbound::take_exit_load;
use peer_readiness::{PeerListenerState, PeerReadiness, PeerRouteTarget, RouteRefusal, WayTo};
#[cfg(test)]
use types::{
    CONSUMER_RECORD_PREFIX_LEN, ConsumerUnaryPhase, MAX_CONSUMER_RESPONSE_BODY,
    MAX_CONSUMER_UNARY_BODY, PEER_ADMISSION_CAPACITY, PEER_ADMISSION_HEADER,
    PEER_ADMISSION_OWNER_NOT_READY, PEER_ADMISSION_ROTATION_FREEZE, PEER_ERROR_CODE_HEADER,
    PEER_ERROR_EXECUTION_HEADER, PEER_HTTP_OPENING_HEADER, PEER_HTTP_REOPEN_HEADER,
    PEER_RETRY_AFTER_MS_HEADER, PEER_RETRYABLE_HEADER, RuntimeOpenStage,
    attribute_admission_failure,
};
use types::{
    CONSUMER_STREAMS_PATH, ConsumerUnaryResponse, DEVICE_CONTROL_PATH, DEVICE_DATA_PATH,
    HEALTH_PATH, MAX_ENVELOPE_RECORD, MAX_RECORD_BYTES, MAX_STREAM_LIMIT_RETRY_AFTER_MS,
    MOVE_WAITING_PLACES, OPERATION_STATUS_PATH, PEER_METHOD, admission_cancellation_error, budget,
    classify_clean_peer_eof, frame_consumer_unary_body, owner_changed_retry_after,
    owner_not_ready_retry_after, peer_destination, rotation_freeze_retry_after, route_path,
    stream_limit_retry_after,
};
use wire::{
    Unread, decode_when_room, encode_when_room, finish_client_send, record_send_deadline,
    recv_client_chunk, recv_client_response, send_failure_cancels_stream, send_record,
};

use crate::barrier::{PeerAdmissionBarrier, PeerAdmissionScope};
#[cfg(test)]
use crate::clock::HttpOpening;
use crate::clock::{Custody, HttpDispatch, LocalReadinessCheck};
use crate::even_out::{LOOK, LoadSample, PeerLoads, RelayLoad, ReleaseCheck};
use crate::membership_runtime::{PeerAdmissionCancellation, peer_admission_lost};
use crate::relay_beacon::RelayLiveness;
use crate::routing::{OwnerRoute, OwnerRouter, OwnerRoutingError, OwnerScope};

/// The owner-router and transport context installed before public admission
/// is enabled.
#[derive(Clone)]
pub struct PeerRuntime {
    pub(super) client: PeerClient,
    router: Arc<OwnerRouter<dyn Catalog>>,
    pub(super) bindings: Arc<dyn PeerBindingProvider>,
    pub(super) source: PeerIdentity,
    pub(super) readiness: Option<Arc<PeerReadiness>>,
    /// This relay's liveness beacon and its bounded reads of its peers'
    /// beacons (task row E1-14).  `None` keeps the gate exactly as it was:
    /// an unreachable required route is never excused.
    pub(super) liveness: Option<Arc<RelayLiveness>>,
    /// Cluster-level record budgets are shared by all request streams on one
    /// direct destination, or on one of several links to it.  The transport applies an independent connection
    /// budget to the encoded HTTP/3 body.
    budgets: Arc<DestinationBudgets>,
    /// What all records from and to peers may hold together, when there may be
    /// more than one connection to each peer.
    records: Option<TotalBytes>,
    waiting_places: Arc<Semaphore>,
    /// Ends every such wait when this relay stops.
    pub(super) stopping: CancellationToken,
    /// This relay lets its exits go and stops soon. It still serves.
    pub(super) leaving: Arc<AtomicBool>,
    /// Our last local sample, absent unless rebalancing is enabled.
    pub(super) load: watch::Sender<Option<(LoadSample, u64)>>,
    /// Shared with the probe listener even if it cloned this runtime
    /// before public readiness was configured.
    pub(super) load_checks: Arc<OnceLock<Arc<dyn LocalReadinessCheck>>>,
}

/// An owner read by the caller, and when that read was started.
pub type OwnerReadAt = (
    tunnel_catalog::OwnerRead,
    crate::routing::AuthorityReadStart,
);

impl PeerRuntime {
    /// Construct a peer runtime around an already configured HTTP/3 client.
    ///
    /// The client must use the relay peer mTLS configuration.  Membership is
    /// supplied separately so Redis cannot bootstrap trust by itself.
    pub fn new(
        client: PeerClient,
        router: Arc<OwnerRouter<dyn Catalog>>,
        bindings: Arc<dyn PeerBindingProvider>,
        source_node_id: impl Into<String>,
        source_boot_id: impl Into<String>,
    ) -> Self {
        Self::new_inner(
            client,
            router,
            bindings,
            source_node_id,
            source_boot_id,
            None,
        )
    }

    /// Construct a cluster peer runtime with explicit listener, route, and
    /// capacity readiness state.  The plain [`Self::new`] constructor remains
    /// available for the single-relay M1/M2 profile and focused fixtures.
    pub fn new_with_readiness(
        client: PeerClient,
        router: Arc<OwnerRouter<dyn Catalog>>,
        bindings: Arc<dyn PeerBindingProvider>,
        source_node_id: impl Into<String>,
        source_boot_id: impl Into<String>,
        readiness: Arc<PeerReadiness>,
    ) -> Self {
        Self::new_inner(
            client,
            router,
            bindings,
            source_node_id,
            source_boot_id,
            Some(readiness),
        )
    }

    /// This runtime with a table of its peers, for a fixture made without one.
    #[cfg(any(test, feature = "test-support"))]
    pub fn watching(&self, readiness: Arc<PeerReadiness>) -> Self {
        Self {
            readiness: Some(readiness),
            ..self.clone()
        }
    }

    fn new_inner(
        client: PeerClient,
        router: Arc<OwnerRouter<dyn Catalog>>,
        bindings: Arc<dyn PeerBindingProvider>,
        source_node_id: impl Into<String>,
        source_boot_id: impl Into<String>,
        readiness: Option<Arc<PeerReadiness>>,
    ) -> Self {
        let limits = client.limits();
        let records = limits.spread.then(|| TotalBytes::new(MAX_RECORD_BYTES));
        let budgets = DestinationBudgets::new(limits.max_destinations, records.clone());
        let budgets = Arc::new(budgets);
        Self {
            records,
            client,
            router,
            bindings,
            source: PeerIdentity::new(source_node_id, source_boot_id),
            readiness,
            liveness: None,
            budgets,
            waiting_places: Arc::new(Semaphore::new(MOVE_WAITING_PLACES)),
            stopping: CancellationToken::new(),
            leaving: Arc::default(),
            load: watch::Sender::default(),
            load_checks: Arc::default(),
        }
    }

    /// Install relay liveness evidence (task row E1-14), before the runtime
    /// is shared.
    ///
    /// With it, a required route whose authenticated probe got no answer is
    /// excused from the readiness gate once the shared authority has
    /// reported that peer's liveness beacon absent on consecutive refresh
    /// passes.  It changes nothing else: the beacon is never an input to
    /// routing, binding, admission or trust, and an excused peer is never
    /// routable.
    #[must_use]
    pub fn with_relay_liveness(mut self, liveness: Arc<RelayLiveness>) -> Self {
        self.liveness = Some(liveness);
        self
    }

    /// The relay liveness state behind the absent-peer excuse, when
    /// installed.  Diagnostics only.
    #[must_use]
    pub fn relay_liveness(&self) -> Option<&Arc<RelayLiveness>> {
        self.liveness.as_ref()
    }

    /// Build the transport adapter for the owner-side private listener.
    ///
    /// The returned handler is suitable for
    /// `PeerServer::new_with_pin_provider`.  It retains the runtime and the
    /// owner callback in `Arc`s so every transport stream can be supervised
    /// and joined by the transport server.
    pub fn server_handler<H>(self: &Arc<Self>, handler: H) -> PeerRuntimeHandler<H>
    where
        H: PeerIngressHandler,
    {
        PeerRuntimeHandler {
            runtime: Arc::clone(self),
            handler: Arc::new(handler),
        }
    }

    /// Return the policy and handler pair required by
    /// `PeerServer::new_with_pin_provider`.
    ///
    /// Root startup owns the QUIC endpoint, dynamic approved-pin snapshot,
    /// transport limits, and shutdown token.  Keeping those inputs outside
    /// this crate avoids a second endpoint or trust-store owner while still
    /// making the application ingress adapter a single typed value.
    pub fn server_components<H>(
        self: &Arc<Self>,
        handler: H,
    ) -> (impl PeerRequestPolicy, PeerRuntimeHandler<H>)
    where
        H: PeerIngressHandler,
    {
        (Self::server_policy(), self.server_handler(handler))
    }

    /// Return the exact peer/global accounting directory used by outbound
    /// requests. Production relay construction shares it with `PeerServer`
    /// before the private listener starts accepting connections.
    #[must_use]
    pub fn admission_directory(&self) -> Arc<PeerAdmissionDirectory> {
        self.client.admission_directory()
    }

    /// Return the current bounded admission state supplied by the membership
    /// provider. This is deliberately a boolean so health output cannot leak
    /// backend errors, endpoints, membership records, or key pins.
    ///
    /// **The transport pin set is read here, from this runtime's own client,
    /// and that is the point (M7-C89).** Every peer dial begins by refusing
    /// an empty pin snapshot (`PinsUnavailable`), so an empty set means no
    /// peer-hop request can be dispatched however healthy the rest of this
    /// state looks. The membership invalidation callback empties that set
    /// synchronously, while the route and capacity state below is only
    /// withdrawn on the next peer refresh tick; reading readiness from the
    /// other views alone therefore reported ready, and admitted public work,
    /// for up to one tick after every dial had become impossible. Reading the
    /// very `SharedPeerPins` the dial reads makes readiness and dispatch
    /// capability withdraw and recover together by construction, for
    /// `/readyz` and public admission alike, since both are this one call.
    ///
    /// This does not make a relay unready for having no peers: a cluster
    /// relay's published set carries its own key while membership is `Ready`
    /// (startup refuses to serve otherwise), except where the refresh tick
    /// already withdraws peer trust on the same empty set -- a stale
    /// checkpoint or a lapsed local record, which empty the verified route
    /// targets before stored readiness leaves `Ready`. A relay without a peer
    /// runtime -- the M1/M2 profile -- never reaches this method.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        !self.client.pin_snapshot().is_empty()
            && self.bindings.is_ready()
            && self
                .readiness
                .as_ref()
                .is_none_or(|readiness| readiness.is_ready())
    }

    /// What `/readyz` and the readiness metric answer: [`Self::is_ready`],
    /// and the installed route evidence still covers the route set signed
    /// membership requires at this instant (task row E1-43).
    ///
    /// The route table is replaced only by a refresh pass, and membership
    /// moves on its own task: after a trust change (a peer key withdrawn,
    /// retired or re-signed, a member added or moved) the table alone still
    /// read ready until the next pass reset the affected route to `Pending`,
    /// so `/readyz` answered true and public work was then refused.  The
    /// rule is the install's own (`RequiredRoute::survives`), so this is
    /// false exactly where that pass would withdraw readiness, never for a
    /// record that only re-signs the same keys or adds one, and the refresh
    /// loop runs the pass on the publication.
    ///
    /// Admission deliberately stays on [`Self::is_ready`].  Until the pass
    /// has run, a request is judged on its own route: one for a peer whose
    /// proven key was withdrawn is refused `PEER_UNTRUSTED`, `not_dispatched`,
    /// at the peer binding (the answer `verify-m7-membership-hint-drop` and
    /// IN-05 require), and one for any other route is served.  So this is
    /// never true while `is_ready` is false, and the only interval in which
    /// they differ is the one in which this already answers unready: a
    /// balancer is told to stop before the relay refuses, not after.
    #[must_use]
    pub fn reports_ready(&self) -> bool {
        let ready = self.is_ready()
            && !self.leaving.load(Ordering::Acquire)
            && self.readiness.as_ref().is_none_or(|readiness| {
                self.required_route_targets()
                    .is_none_or(|targets| readiness.is_ready_for(&targets))
            });
        // Also remember failures observed outside the publication path,
        // for example a binding provider withdrawing its own readiness.
        if !ready && let Some(readiness) = &self.readiness {
            readiness.interrupt_settling();
        }
        ready
    }

    /// The routes to other relays that current signed membership requires,
    /// when the binding provider has signed membership.
    pub(super) fn required_route_targets(&self) -> Option<Vec<PeerRouteTarget>> {
        let mut targets = self.bindings.route_targets()?;
        targets.retain(|target| target.node_id() != self.source.node_id);
        Some(targets)
    }

    /// Whether the installed route evidence still stands for the route set
    /// signed membership requires now (task row E1-43).  `false` means
    /// [`Self::reports_ready`] is being held false until a refresh pass installs
    /// and probes the current set, so the refresh loop runs that pass at
    /// once.  Reads only; `true` without peer readiness or signed membership.
    #[must_use]
    pub fn route_evidence_current(&self) -> bool {
        self.readiness.as_ref().is_none_or(|readiness| {
            self.required_route_targets()
                .is_none_or(|targets| readiness.evidence_covers(&targets))
        })
    }

    /// The three prerequisites [`Self::is_ready`] combines, read separately
    /// (task row E1-34).  Diagnostics only: booleans and route counters, and
    /// nothing here influences admission.
    #[must_use]
    pub fn unready_diagnostics(&self) -> PeerUnreadyDiagnostics {
        PeerUnreadyDiagnostics {
            pins_empty: self.client.pin_snapshot().is_empty(),
            bindings_ready: self.bindings.is_ready(),
            routes: self
                .readiness
                .as_ref()
                .map(|readiness| readiness.snapshot()),
            route_evidence_current: self.route_evidence_current(),
        }
    }

    /// The signed-membership readiness behind [`Self::is_ready`], when the
    /// binding provider has one (task row M0-03).
    #[must_use]
    pub fn membership_readiness(&self) -> Option<crate::MembershipReadiness> {
        self.bindings.membership_readiness()
    }

    /// Return the optional process-local peer readiness state.
    #[must_use]
    pub fn peer_readiness(&self) -> Option<Arc<PeerReadiness>> {
        self.readiness.clone()
    }

    /// Return bounded, redacted transport-pool counters for fixture
    /// diagnostics.  This is observational and cannot change admission.
    pub async fn peer_pool_stats(&self) -> tunnel_transport::PeerPoolStats {
        self.client.pool_stats().await
    }

    /// Reconcile the pooled transport against the current dynamic SPKI set.
    ///
    /// Pin watchers already close revoked certificates asynchronously; this
    /// joined pass gives membership refresh a bounded cleanup point for those
    /// connections. Same-pin membership record/deadline changes are handled by
    /// the per-admission cancellation edge carried by each exchange.
    pub async fn refresh_peer_pins(&self) -> Result<(), PeerRuntimeError> {
        self.client
            .refresh_pins()
            .await
            .map(|_| ())
            .map_err(Into::into)
    }

    /// Return the redacted pool counters for a selected remote owner route.
    ///
    /// This is fixture diagnostics only: it correlates the route under test
    /// with its pooled connection without exposing destination addresses or
    /// TLS names and cannot change admission.
    pub async fn route_pool_stats(
        &self,
        route: &OwnerRoute,
    ) -> Option<tunnel_transport::PeerPoolConnectionStats> {
        let OwnerRoute::Remote {
            peer: Some(binding),
            ..
        } = route
        else {
            return None;
        };
        let destination = peer_destination(binding).ok()?;
        self.client.pool_stats_for(&destination).await
    }

    /// Update the private listener state after the deployment boundary has
    /// successfully bound or begun draining the QUIC endpoint.
    pub fn set_peer_listener_state(&self, state: PeerListenerState) {
        if let Some(readiness) = &self.readiness {
            readiness.set_listener_state(state);
        }
    }

    /// Begin this relay's ordered stop (task row E1-39): unready and
    /// admitting no public work from here on, as `Draining` is, while a
    /// peer's probe is still answered until the private listener stops.
    /// See [`PeerReadiness::begin_ordered_stop`].
    pub fn begin_ordered_stop(&self) {
        self.stopping.cancel();
        if let Some(readiness) = &self.readiness {
            readiness.begin_ordered_stop();
        }
    }

    /// How many connections take new requests over each listed transport.
    pub async fn connections_by_transport(&self) -> Vec<(&'static str, usize)> {
        let open = self.client.pool_stats().await.pooled_connections;
        let over = |carrier| {
            let mut count = 0;
            for connection in &open {
                count += usize::from(connection.carrier == carrier && !connection.closed);
            }
            (carrier.as_str(), count)
        };
        self.client.carriers().into_iter().map(over).collect()
    }

    /// What this relay may reach the others over, the preferred one first.
    #[must_use]
    pub fn peer_transports(&self) -> String {
        names(&self.client.carriers())
    }

    /// Publish a bounded observation of available peer transport capacity.
    pub async fn set_peer_capacity(&self, available: usize) {
        if let Some(readiness) = &self.readiness {
            readiness.set_available_capacity(available).await;
        }
    }

    /// Withdraw peer readiness because this relay's own cluster prerequisites
    /// are not currently satisfied.
    ///
    /// Reachability and capacity evidence is dropped and the route revision is
    /// fenced, so `/readyz` and public admission fail closed immediately. The
    /// verified route and pin set stays installed: it is this relay's signed
    /// evidence of which peer certificates are approved, and it is what lets
    /// an authenticated peer's bounded reachability probe still be answered
    /// while this relay is unready. Discarding it instead couples each
    /// relay's readiness to the other's, which cannot converge.
    pub async fn withdraw_peer_readiness(&self) {
        if let Some(readiness) = &self.readiness {
            readiness.reset_route_probes().await;
        }
    }

    /// Withdraw peer readiness and the verified route set together, because no
    /// current signed peer key material could be published at all. Without
    /// approved pins there is no trust evidence to admit any peer, so probe
    /// admission must fail closed as well.
    pub async fn withdraw_peer_trust(&self) {
        if let Some(readiness) = &self.readiness {
            // One step: cancelled anywhere, neither half is left behind.
            readiness.withdraw_trust().await;
        }
    }

    /// Whether the owner that `route` names is a peer that does not answer,
    /// where such peers are tolerated.
    pub fn misses(&self, route: &OwnerRoute) -> bool {
        let OwnerRoute::Remote {
            peer: Some(binding),
            ..
        } = route
        else {
            return false;
        };
        let target = PeerRouteTarget::from_verified_binding(binding);
        self.readiness.as_ref().is_some_and(|readiness| {
            readiness.tolerates_unreachable()
                && readiness.route_refusal(&target) == Some(RouteRefusal::Gone)
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn client_for_test(&self) -> &PeerClient {
        &self.client
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_test_budgets(
        &self,
        bindings: Arc<dyn PeerBindingProvider>,
        links: usize,
        total: TotalBytes,
    ) -> Self {
        let mut runtime = Self::clone(self);
        runtime.bindings = bindings;
        runtime.budgets = Arc::new(DestinationBudgets::new(links, Some(total.clone())));
        runtime.records = Some(total);
        runtime
    }

    /// Cancel and join all outbound HTTP/3 client connection drivers owned by
    /// this runtime.  The relay supervisor calls this after the inbound peer
    /// server and public listeners have stopped accepting work.
    pub async fn shutdown(&self) -> Result<(), PeerRuntimeError> {
        if let Some(readiness) = &self.readiness {
            readiness.set_listener_state(PeerListenerState::Draining);
            readiness.clear_available_capacity().await;
        }
        self.client.shutdown().await.map_err(Into::into)
    }

    /// Return the synchronous pre-body policy for the private listener.
    ///
    /// It checks the authenticated role, method, query shape, and fixed route
    /// set.  Exact node/boot/SPKI membership and deadline checks happen in
    /// [`Self::accept_inbound`] immediately after the first charged envelope
    /// record is decoded.
    pub fn server_policy() -> impl PeerRequestPolicy {
        |identity: &TlsIdentity, request: &Request<()>| {
            identity.role().is_peer()
                && request.uri().query().is_none()
                && ((request.method() == http::Method::GET && request.uri().path() == HEALTH_PATH)
                    || (request.method() == http::Method::POST
                        && matches!(
                            request.uri().path(),
                            DEVICE_CONTROL_PATH
                                | DEVICE_DATA_PATH
                                | CONSUMER_STREAMS_PATH
                                | OPERATION_STATUS_PATH
                                | HEALTH_PATH
                        )))
        }
    }

    /// Return the source identity placed into internal envelopes.
    #[must_use]
    pub fn source(&self) -> &PeerIdentity {
        &self.source
    }

    /// Resolve a current owner and obtain a verified peer binding before any
    /// remote connection is attempted.
    pub async fn resolve(
        &self,
        scope: OwnerScope,
        now: DateTime<Utc>,
    ) -> Result<OwnerRoute, PeerRuntimeError> {
        let (route, observed_at) = self.router.resolve_observed(scope, now, None).await?;
        self.bind_observed_route(scope, route, observed_at).await
    }

    /// [`Self::resolve`] for a consumer's request.  A remembered route says
    /// that the device is here for seconds after it went to another relay, so
    /// `held` is asked first.  What it finds out is remembered for the
    /// requests that wait for the device ([`Self::whereabouts`]).
    ///
    /// `known` is an owner that the caller has just read together with its
    /// grant.  It takes the place of the first resolution and counts as what
    /// it is, a read.
    pub async fn locate<F>(
        &self,
        scope: OwnerScope,
        known: Option<OwnerReadAt>,
        held: impl Fn(tunnel_catalog::OwnerToken) -> F,
    ) -> Result<OwnerRoute, PeerRuntimeError>
    where
        F: Future<Output = Custody>,
    {
        let first_is_read = known.is_some();
        let (mut asked, mut route) = match known {
            Some((owner, since)) => (since.asked(), self.resolve_read(scope, owner, since).await),
            None => (
                std::time::Instant::now(),
                self.resolve(scope, Utc::now()).await,
            ),
        };
        for read in [first_is_read, true] {
            match &route {
                Ok(OwnerRoute::Local { owner }) => {
                    match held(owner.token.clone()).await {
                        Custody::Held => break,
                        Custody::Coming => {
                            if self.router.comes_as(&owner.token, read).await {
                                let retry_after_ms = OWNER_NOT_READY_RETRY_AFTER_MS;
                                return Err(PeerRuntimeError::OwnerNotReady { retry_after_ms });
                            }
                        }
                        Custody::Gone => {
                            self.router.leave(&owner.token).await;
                            if read {
                                return Err(OwnerRoutingError::NoLiveOwner(scope).into());
                            }
                        }
                    }
                    asked = std::time::Instant::now();
                    route = self.resolve_fresh(scope, Utc::now()).await;
                    continue;
                }
                Err(PeerRuntimeError::Routing(OwnerRoutingError::NoLiveOwner(_))) => {
                    self.router.unowned(scope, asked).await;
                }
                Ok(OwnerRoute::Remote { .. }) | Err(_) => {}
            }
            break;
        }
        route
    }

    /// This relay just refused a request because the session of `owner` ended.
    pub async fn left(&self, owner: &tunnel_catalog::OwnerToken) {
        self.router.leave(owner).await;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn invalidate_routes_for_test(&self, scope: OwnerScope) {
        self.router.invalidate(scope).await;
    }

    /// See [`OwnerRouter::stall`].
    #[cfg(any(test, feature = "test-support"))]
    pub async fn stall_routes(&self, full: bool) -> tokio::sync::oneshot::Sender<()> {
        self.router.stall(full).await
    }

    /// See [`OwnerRouter::whereabouts`].
    pub async fn whereabouts(&self, scope: OwnerScope) -> crate::routing::Whereabouts {
        self.router.whereabouts(scope).await
    }

    /// A place among the requests that wait for a device on its way from one
    /// relay to another.  They hold no relay-wide permit meanwhile.
    pub fn waiting_place(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.waiting_places).try_acquire_owned().ok()
    }

    /// Answer `/readyz` not ready from here on and go on serving: this relay
    /// lets its exits go before it stops (task row M7-C266).
    pub fn begin_leaving(&self) {
        self.leaving.store(true, Ordering::Release);
    }

    pub fn track_load_readiness(&self, checks: Arc<dyn LocalReadinessCheck>) {
        self.load_checks.get_or_init(|| {
            if let Some(readiness) = &self.readiness {
                checks.track_settling(readiness);
            }
            checks
        });
    }

    pub(super) fn local_checks_ready(&self) -> bool {
        self.load_checks
            .get()
            .is_none_or(|checks| checks.is_ready())
    }

    pub fn ready_for_load(&self) -> bool {
        self.reports_ready() && self.local_checks_ready()
    }

    /// Tell the other relays how many exits this one holds, or nothing.
    /// Use the readiness period at the original observation. An actor
    /// reply that crosses a withdrawal must not revive a settled sample.
    pub fn set_load(&self, load: Option<(RelayLoad, u64)>) {
        self.load
            .send_replace(load.map(|(it, period)| ((it, std::time::Instant::now()), period)));
    }

    /// What each other relay that signed membership requires said last, with
    /// nothing for one that did not answer its last health request.
    pub fn peer_loads(&self) -> Option<PeerLoads> {
        let readiness = self.readiness.as_ref()?;
        let targets = self.required_route_targets()?;
        Some(readiness.peer_loads(targets))
    }

    /// Recheck the exact signed routes and counts after waiting in the
    /// relay actor's queue and before each removal in a batch. No network
    /// or catalog work runs on the actor. A queued check owns no runtime.
    pub fn release_check(
        self: &Arc<Self>,
        observed: PeerLoads,
        sampled: std::time::Instant,
        shutdown: CancellationToken,
    ) -> ReleaseCheck {
        let runtime = Arc::downgrade(self);
        Box::new(move || {
            let Some(peer) = runtime.upgrade() else {
                return false;
            };
            !peer.client.pin_snapshot().is_empty()
                && peer.bindings.is_ready()
                && peer.required_route_targets().as_deref() == Some(observed.targets.as_slice())
                && peer.local_checks_ready()
                && peer
                    .readiness
                    .as_ref()
                    .is_some_and(|readiness| readiness.confirms_loads(&observed))
                && !peer.leaving.load(Ordering::Acquire)
                && !peer.stopping.is_cancelled()
                && !shutdown.is_cancelled()
                && sampled.elapsed() < LOOK
        })
    }

    /// Resolves once this relay stops.  A request that only waits must not
    /// hold that up.
    pub async fn stops(&self) {
        self.stopping.cancelled().await;
    }

    /// [`Self::waiting_place`] for a request whose way to the owner's relay
    /// broke.  Half of the places stay free for devices on their way.
    pub fn waiting_place_for_a_way(&self) -> Option<OwnedSemaphorePermit> {
        // Take the place before checking the reserve. Checking first lets
        // concurrent callers all observe the same final available place.
        let place = self.waiting_place()?;
        (self.waiting_places.available_permits() >= MOVE_WAITING_PLACES / 2).then_some(place)
    }

    /// Whether this relay may serve again, once that is known: true when it
    /// reaches enough peers, and false when it did not a moment ago either.
    pub async fn ready_again(&self) -> bool {
        let Some(readiness) = &self.readiness else {
            return false;
        };
        let mut changes = readiness.route_changes();
        loop {
            changes.borrow_and_update();
            if self.is_ready() {
                return true;
            }
            let waits = !self.client.pin_snapshot().is_empty()
                && self.bindings.is_ready()
                && readiness.can_wait_for_routes();
            if !waits || changes.changed().await.is_err() {
                return false;
            }
        }
    }

    /// What is known of the way to this relay, once it is not
    /// [`WayTo::LostLately`] any more.
    pub async fn way_to(&self, node_id: &str) -> WayTo {
        let Some(readiness) = &self.readiness else {
            return WayTo::Open;
        };
        let mut changes = readiness.route_changes();
        loop {
            changes.borrow_and_update();
            let way = readiness.way_to(node_id);
            // Nobody is told when time alone makes it `Lost`: a request waits
            // for less than that.
            if way != WayTo::LostLately || changes.changed().await.is_err() {
                return way;
            }
        }
    }

    /// Drop the cached route to a device, so that the next look for its owner
    /// reads the directory.
    pub async fn forget_route(&self, scope: OwnerScope) {
        self.router.invalidate(scope).await;
    }

    /// Route to the owner that the caller's own authority read returned,
    /// `since` the wall time it was started at.  The same checks and epoch
    /// fence apply as to a read made here.
    pub async fn resolve_read(
        &self,
        scope: OwnerScope,
        owner: tunnel_catalog::OwnerRead,
        since: crate::routing::AuthorityReadStart,
    ) -> Result<OwnerRoute, PeerRuntimeError> {
        let (route, observed_at) = self.observed_read(scope, (owner, since)).await?;
        self.bind_observed_route(scope, route, observed_at).await
    }

    async fn observed_read(
        &self,
        scope: OwnerScope,
        (owner, since): OwnerReadAt,
    ) -> Result<(OwnerRoute, DateTime<Utc>), PeerRuntimeError> {
        let observed_at = since.now();
        let route = self
            .router
            .route_read(scope, owner.0, observed_at, None)
            .await?;
        Ok((route, observed_at))
    }

    /// Resolve one independently authorized group candidate. `None` means a
    /// live, valid owner belongs to a node outside the current directory.
    /// Never infer that from a failed lookup, an untrusted key, or another
    /// boot of a listed node. Every routable owner uses the normal binding.
    pub async fn resolve_group_member(
        &self,
        scope: OwnerScope,
        read: Option<OwnerReadAt>,
    ) -> Result<Option<OwnerRoute>, PeerRuntimeError> {
        use crate::config::validate_cluster_identifier;
        let (route, observed_at) = match read {
            Some(read) => self.observed_read(scope, read).await?,
            None => self.router.lookup_observed(scope, Utc::now(), None).await?,
        };
        if let OwnerRoute::Remote { owner, .. } = &route
            && owner.token.node_id != self.source.node_id
            && self.bindings.outside_directory(&owner.token.node_id)
        {
            if !self.is_ready() {
                return Err(PeerRuntimeError::Membership(
                    "peer route readiness is unavailable".into(),
                ));
            }
            let token = &owner.token;
            for id in [&token.node_id, &token.boot_id, &token.session_id] {
                validate_cluster_identifier(id, "owner")
                    .map_err(|_| OwnerRoutingError::MalformedOwner)?;
            }
            return Ok(None);
        }
        self.bind_observed_route(scope, route, observed_at)
            .await
            .map(Some)
    }

    /// Recheck the directory before a device attachment or a new filesystem
    /// session. A handover can supersede the ingress's cached local or remote
    /// epoch even if the cached claim has time left.
    pub async fn resolve_fresh(
        &self,
        scope: OwnerScope,
        now: DateTime<Utc>,
    ) -> Result<OwnerRoute, PeerRuntimeError> {
        let (route, observed_at) = self.router.lookup_observed(scope, now, None).await?;
        self.bind_observed_route(scope, route, observed_at).await
    }

    async fn bind_observed_route(
        &self,
        scope: OwnerScope,
        route: OwnerRoute,
        observed_at: DateTime<Utc>,
    ) -> Result<OwnerRoute, PeerRuntimeError> {
        let OwnerRoute::Remote { owner, .. } = &route else {
            return Ok(route);
        };
        let binding = self
            .bindings
            .binding(&owner.token.node_id, &owner.token.boot_id, observed_at)
            .await?;
        if binding.valid_until() <= observed_at
            || binding.node_id() != owner.token.node_id
            || binding.boot_id() != owner.token.boot_id
        {
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
        // Attach the binding to the owner just read, never to an older cached
        // generation of the same node (M7-C107).  A cached remote owner is
        // still never used without current signed trust evidence.
        self.router
            .bind_remote(scope, route, observed_at, &binding)
            .await
            .map_err(Into::into)
    }

    /// Whether this relay goes on serving while a peer does not answer.
    pub fn tolerates_unreachable(&self) -> bool {
        self.readiness
            .as_ref()
            .is_some_and(|readiness| readiness.tolerates_unreachable())
    }

    /// Open one direct, one-hop request to the selected remote owner.
    pub async fn open(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
    ) -> Result<PeerExchange, PeerRuntimeError> {
        self.open_inner(route, envelope, None, None, ForwardHints::NONE, None)
            .await
    }

    /// Open one request through the ordinary validation/readiness path while
    /// optionally holding immediately before pooled HTTP/3 admission. The
    /// barrier is a fixture-only seam; all runtime checks remain in
    /// `open_inner`.
    pub async fn open_with_admission_barrier(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        barrier: &PeerAdmissionBarrier,
        scope: PeerAdmissionScope,
        budget: Duration,
        diagnostic: Option<&PeerOpenDiagnostic>,
    ) -> Result<PeerExchange, PeerRuntimeError> {
        self.open_inner(
            route,
            envelope,
            diagnostic,
            Some((barrier, scope, budget)),
            ForwardHints::NONE,
            None,
        )
        .await
    }

    /// Open one direct request while recording bounded per-attempt progress.
    ///
    /// The observer is scoped to this call and does not alter admission,
    /// deadlines, cancellation, or transport error classification.
    /// `body_zstd` asks the owner to use BODY_ZSTD records on this stream.
    pub async fn open_with_diagnostics(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        diagnostic: &PeerOpenDiagnostic,
        body_zstd: bool,
    ) -> Result<PeerExchange, PeerRuntimeError> {
        let hints = ForwardHints {
            body_zstd,
            ..ForwardHints::NONE
        };
        self.open_forwarded_http(route, envelope, diagnostic, hints, None)
            .await
    }

    /// The same for a forwarded HTTP request, with what this relay already
    /// knows about it.
    pub async fn open_forwarded_http(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        diagnostic: &PeerOpenDiagnostic,
        hints: ForwardHints,
        dispatch: Option<&mut HttpDispatch>,
    ) -> Result<PeerExchange, PeerRuntimeError> {
        self.open_inner(route, envelope, Some(diagnostic), None, hints, dispatch)
            .await
    }

    async fn open_inner(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        diagnostic: Option<&PeerOpenDiagnostic>,
        admission_barrier: Option<(&PeerAdmissionBarrier, PeerAdmissionScope, Duration)>,
        hints: ForwardHints,
        dispatch: Option<&mut HttpDispatch>,
    ) -> Result<PeerExchange, PeerRuntimeError> {
        if let Some(diagnostic) = diagnostic {
            diagnostic.set_runtime_stage(PeerOpenDiagnosticStage::Validation);
        }
        if self.readiness.as_ref().is_some_and(|_| !self.is_ready()) {
            return Err(PeerRuntimeError::Membership(
                "peer route readiness is unavailable".to_owned(),
            ));
        }
        let OwnerRoute::Remote { owner, peer } = route else {
            return Err(PeerRuntimeError::InvalidRoute(envelope.route));
        };
        let binding = peer
            .as_ref()
            .ok_or(PeerRuntimeError::PeerIdentityMismatch)?;
        if binding.node_id() != owner.token.node_id
            || binding.boot_id() != owner.token.boot_id
            || binding.valid_until() <= Utc::now()
        {
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
        if envelope.source != self.source
            || envelope.destination.owner_token != owner.token
            || envelope.hop_budget != tunnel_cluster::envelope::REQUIRED_HOP_BUDGET
        {
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
        let destination = peer_destination(binding)?;
        if let Some((barrier, scope, budget)) = admission_barrier {
            barrier
                .wait_before_peer_admission(scope, budget)
                .await
                .map(|_| ())
                .map_err(|_| PeerRuntimeError::Closed)?;
        }
        let mut request = Request::builder()
            .method(PEER_METHOD)
            .uri(format!(
                "https://{}{route}",
                binding.server_name(),
                route = route_path(envelope.route)
            ))
            .header("content-type", "application/octet-stream")
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        hints.write(request.headers_mut());
        let readiness_target = PeerRouteTarget::from_verified_binding(binding);
        // A route the refresh pass currently excuses as absent is not
        // routable (E1-14).  Answer at once instead of spending the peer
        // handshake deadline dialling a relay that shared evidence says is
        // gone.  A reachable or pending route is dialled, and so is a
        // merely unreachable one unless unreachable peers are tolerated
        // (M7-C225); a returned peer is routable again as soon as one
        // refresh pass has probed it.
        match self
            .readiness
            .as_ref()
            .and_then(|readiness| readiness.route_refusal(&readiness_target))
        {
            Some(RouteRefusal::Gone) => {
                return Err(PeerRuntimeError::PeerAbsent {
                    retry_after_ms: ABSENT_PEER_RETRY_AFTER_MS,
                });
            }
            // It tells of the first link only, and the pool knows them all.
            Some(RouteRefusal::Full) if self.client.spreads() => {}
            Some(RouteRefusal::Full) => {
                return Err(PeerRuntimeError::Capacity {
                    retry_after_ms: MAX_STREAM_LIMIT_RETRY_AFTER_MS,
                });
            }
            None => {}
        }
        if let Some(diagnostic) = diagnostic {
            diagnostic.set_runtime_stage(PeerOpenDiagnosticStage::PoolConnect);
        }
        let link = destination.clone();
        let connection = match self.client.connect_for_request(destination).await {
            Ok(connection) => connection,
            Err(error) => {
                // A dial refused because *this* relay publishes no approved
                // peer trust evidence says nothing about the route: no packet
                // was sent and the peer was never contacted.  Recording it as
                // unreachability would drop route readiness for a condition
                // entirely local to this process, and the readiness probe
                // that would clear it again needs the same missing evidence.
                // Every other transport error did reach, or fail to reach,
                // the peer, and still marks the route.
                let says_nothing = matches!(error, PeerTransportError::PinsUnavailable)
                    || self.readiness.as_ref().is_some_and(|readiness| {
                        self.tells_full(readiness) && says_nothing_of_peer(&error, false)
                    });
                let error = match error {
                    PeerTransportError::Timeout
                    | PeerTransportError::Quic(_)
                    | PeerTransportError::H3(_) => PeerRuntimeError::NotReached(error),
                    error => error.into(),
                };
                if let Some(readiness) = &self.readiness
                    && !says_nothing
                    && !self.client.first_link_answers(&link).await
                {
                    self.withdraw_route(readiness, &readiness_target, &error)
                        .await;
                }
                return Err(error);
            }
        };
        let identity = connection.peer_identity();
        // `binding` was selected before the handshake only to obtain the
        // signed endpoint/server name and exact node/boot route.  A signed
        // membership may contain more than one currently valid SPKI during
        // certificate overlap, so the preselected pin is not an identity
        // assertion.  The completed mTLS SPKI is validated immediately below
        // by `binding_for_certificate`, which also rechecks the signed
        // endpoint and trust deadline.
        if !identity.role().is_peer() || identity.role_id() != binding.node_id() {
            let _ = connection.shutdown().await;
            let error = PeerRuntimeError::PeerIdentityMismatch;
            if let Some(readiness) = &self.readiness {
                self.withdraw_route(readiness, &readiness_target, &error)
                    .await;
            }
            return Err(error);
        }
        let observed_spki = identity.spki_sha256().to_hex();
        let fresh_binding = match self
            .bindings
            .binding_for_certificate(
                binding.node_id(),
                binding.boot_id(),
                &observed_spki,
                Utc::now(),
            )
            .await
        {
            Ok(binding) => binding,
            Err(error) => {
                let _ = connection.shutdown().await;
                return Err(error);
            }
        };
        if fresh_binding.node_id() != binding.node_id()
            || fresh_binding.boot_id() != binding.boot_id()
            || fresh_binding.spki_sha256() != observed_spki
            || fresh_binding.peer_endpoint() != binding.peer_endpoint()
            || fresh_binding.server_name() != binding.server_name()
            || fresh_binding.valid_until() <= Utc::now()
        {
            let _ = connection.shutdown().await;
            let error = PeerRuntimeError::PeerIdentityMismatch;
            if let Some(readiness) = &self.readiness {
                self.withdraw_route(readiness, &readiness_target, &error)
                    .await;
            }
            return Err(error);
        }
        // Keep the process-local membership admission attached to this
        // request.  The binding check above proves the current certificate;
        // this second edge is what lets a later signed revocation, key expiry,
        // or checkpoint expiry interrupt a stream opened on a pooled H3
        // connection.  Operation/owner/device deadlines remain independent.
        let admission_cancellation = match self
            .bindings
            .admission_cancellation(
                binding.node_id(),
                binding.boot_id(),
                &observed_spki,
                Utc::now(),
            )
            .await
        {
            Ok(cancellation) => cancellation,
            Err(error) => {
                // Do not leave a pooled connection alive when its current
                // membership admission cannot be attached to this stream.
                let _ = connection.shutdown().await;
                return Err(error);
            }
        };
        if let Some(diagnostic) = diagnostic {
            diagnostic.set_runtime_stage(PeerOpenDiagnosticStage::StreamPermitCheckout);
        }
        // Keep the already authenticated admission edge live through stream
        // checkout/setup.  A revocation racing a permit or H3 dispatch must
        // cancel this attempt before the request can be admitted; the
        // transport's own shared checkout deadline still bounds every wait.
        let stream_open = connection.open_if_current(
            request,
            TokioInstant::now() + self.client.limits().stream_timeout,
            diagnostic.map(PeerOpenDiagnostic::transport_progress),
        );
        let stream_result = match admission_cancellation.as_ref() {
            Some(admission_cancellation) => tokio::select! {
                biased;
                _ = admission_cancellation.cancelled() => {
                    Err(admission_cancellation_error(Some(admission_cancellation)))
                },
                result = stream_open => result.map_err(Into::into),
            },
            None => stream_open.await.map_err(Into::into),
        };
        let stream = match stream_result {
            Ok(Some(stream)) => stream,
            // Local retirement refused the predecessor before dispatch.
            // Preserve both the refusal and the successor's route evidence.
            Ok(None) => return Err(PeerTransportError::GoAway.into()),
            Err(error) => {
                // Without tolerance readiness is withdrawn for any failure.
                let full = matches!(
                    &error,
                    PeerRuntimeError::Transport(error) if says_nothing_of_peer(error, true)
                );
                if let Some(readiness) = &self.readiness
                    && !(full && self.tells_full(readiness))
                    && !self.client.first_link_answers(&link).await
                {
                    self.withdraw_route(readiness, &readiness_target, &error)
                        .await;
                }
                return Err(error);
            }
        };
        if let Some(diagnostic) = diagnostic {
            diagnostic.set_runtime_stage(PeerOpenDiagnosticStage::EnvelopeSend);
        }
        let budget = self
            .budgets
            .checkout(if self.records.is_some() {
                BudgetOf::Link(connection.incarnation())
            } else {
                BudgetOf::Destination(connection.destination().clone())
            })
            .await?;
        // A stream that raced the peer's GOAWAY may still be refused after it
        // was opened; the hook withdraws this route's readiness on that typed
        // outcome exactly as an open-time failure does above.
        let route_hook = Some(Arc::new(RouteUnreachableHook {
            readiness: self
                .readiness
                .as_ref()
                .map(|readiness| (Arc::clone(readiness), readiness_target.clone())),
            link: (self.client.clone(), link),
            liveness: self.liveness.clone(),
            owner_route: (Arc::clone(&self.router), owner.token.clone()),
        }));
        let exchange = PeerExchange::new(
            stream,
            envelope,
            budget,
            admission_cancellation,
            route_hook,
            dispatch,
        )
        .await?;
        if let Some(diagnostic) = diagnostic {
            diagnostic.set_runtime_stage(PeerOpenDiagnosticStage::Complete);
        }
        Ok(exchange)
    }

    /// Whether a request that found no room on this side leaves the route as
    /// it is: where unreachable peers are tolerated, and where there are
    /// several links, of which all can be full while the peer is well.
    fn tells_full(&self, readiness: &PeerReadiness) -> bool {
        readiness.tolerates_unreachable() || self.records.is_some()
    }

    /// The owner router this runtime resolves and caches routes through.
    #[cfg(any(test, feature = "test-support"))]
    pub fn owner_router(&self) -> &Arc<OwnerRouter<dyn Catalog>> {
        &self.router
    }

    /// Forward one bounded consumer request while recording the head and
    /// body stages on the caller's observer in addition to the open stages.
    pub async fn forward_unary_with_diagnostics(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        body: &[u8],
        diagnostic: &PeerOpenDiagnostic,
    ) -> Result<Vec<u8>, PeerRuntimeError> {
        self.forward_unary_inner(route, envelope, body, Some(diagnostic))
            .await
    }

    /// Like [`Self::forward_unary_with_diagnostics`], releasing the owned
    /// request body once the request direction has finished writing.
    pub async fn forward_owned_unary_with_diagnostics(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        body: bytes::Bytes,
        diagnostic: &PeerOpenDiagnostic,
    ) -> Result<Vec<u8>, PeerRuntimeError> {
        self.forward_unary_inner(route, envelope, body, Some(diagnostic))
            .await
    }

    async fn forward_unary_inner(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        body: impl AsRef<[u8]>,
        diagnostic: Option<&PeerOpenDiagnostic>,
    ) -> Result<Vec<u8>, PeerRuntimeError> {
        let framed = frame_consumer_unary_body(body.as_ref())?;
        let exchange = self
            .open_inner(route, envelope, diagnostic, None, ForwardHints::NONE, None)
            .await?;
        let (mut send, mut recv) = exchange.split();
        if let Some(diagnostic) = diagnostic {
            diagnostic.mark(PeerOpenDiagnosticStage::Head);
        }
        // The body follows the envelope at once instead of waiting a round
        // trip for the owner's head.  An owner decides admission from the
        // envelope alone and reads no body before it has admitted the
        // request, so a refusal is still the typed, not-dispatched answer it
        // was.  It also ends the body's stream, so the head is read whatever
        // became of the body, and says more than that failure does.
        let sent = async {
            send.send_parts(
                PeerRecordKind::ConsumerChunk,
                &[&framed.prefix, framed.first],
            )
            .await?;
            for chunk in framed
                .tail
                .chunks(tunnel_cluster::peer_frame::MAX_CONSUMER_CHUNK_BODY)
            {
                send.send_message(PeerRecordKind::ConsumerChunk, chunk)
                    .await?;
            }
            send.finish().await
        }
        .await;
        drop(body);
        recv.accept_response().await?;
        if let Some(diagnostic) = diagnostic {
            diagnostic.mark(PeerOpenDiagnosticStage::Body);
        }
        sent?;
        let mut response = ConsumerUnaryResponse::default();
        while let Some(record) = recv.recv_message().await? {
            if record.kind() != PeerRecordKind::ConsumerChunk {
                return Err(PeerRuntimeError::UnexpectedRecord(record.kind()));
            }
            response.push(record.body())?;
        }
        response.finish()
    }

    /// Parse and authenticate the first envelope on an incoming peer stream.
    ///
    /// The owner callback must still resolve the current owner and call
    /// [`RequestEnvelope::validate`] with an authoritative destination and,
    /// for consumers, a freshly validated JWT/catalog access token.
    pub async fn accept_inbound(
        &self,
        identity: TlsIdentity,
        request: Request<()>,
        stream: PeerServerStream,
    ) -> Result<InboundPeerRequest, PeerRuntimeError> {
        if request.method() != http::Method::POST || request.uri().query().is_some() {
            return Err(PeerRuntimeError::Closed);
        }
        let expected_path = request.uri().path();
        let (mut send, mut recv) = stream.split();
        let connection_budget = budget(self.records.as_ref());
        let stream_budget = connection_budget
            .open_stream()
            .map_err(PeerFrameError::from)?;
        let mut decoder = PeerRecordDecoder::new(stream_budget.clone());
        let mut unread = None;
        let envelope_record = loop {
            if unread.is_none() {
                let Some(chunk) = recv.recv_owned_chunk().await? else {
                    return Err(PeerRuntimeError::Closed);
                };
                unread = Some(Unread::from(chunk));
            }
            let deadline = record_send_deadline(&stream_budget, None);
            if let Some(envelope) =
                decode_when_room(&mut decoder, &mut unread, deadline, None).await?
            {
                break envelope;
            }
        };
        if envelope_record.kind() != PeerRecordKind::CompleteControlText {
            return Err(PeerRuntimeError::UnexpectedRecord(envelope_record.kind()));
        }
        if envelope_record.body_len() > MAX_ENVELOPE_RECORD {
            return Err(PeerRuntimeError::Closed);
        }
        let envelope = decode_envelope(envelope_record.body())?;
        if route_path(envelope.route) != expected_path {
            return Err(PeerRuntimeError::InvalidRoute(envelope.route));
        }
        if !identity.role().is_peer() || identity.role_id() != envelope.source.node_id {
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
        let observed_spki = identity.spki_sha256().to_hex();
        let binding = match self
            .bindings
            .binding_for_certificate(
                &envelope.source.node_id,
                &envelope.source.boot_id,
                &observed_spki,
                Utc::now(),
            )
            .await
        {
            Ok(binding) => binding,
            Err(error) => {
                send.cancel();
                recv.cancel();
                return Err(error);
            }
        };
        if binding.node_id() != identity.role_id()
            || binding.boot_id() != envelope.source.boot_id
            || binding.spki_sha256() != observed_spki
            || binding.valid_until() <= Utc::now()
        {
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
        // Admission is deliberately acquired after the envelope and mTLS
        // identity have been matched.  It is a cancellation edge for this
        // forwarded stream, not a replacement for the independent owner,
        // authorization, or certificate-expiry checks in the handler.
        let admission_cancellation = match self
            .bindings
            .admission_cancellation(
                &envelope.source.node_id,
                &envelope.source.boot_id,
                &observed_spki,
                Utc::now(),
            )
            .await
        {
            Ok(cancellation) => cancellation,
            Err(error) => {
                send.cancel();
                recv.cancel();
                return Err(error);
            }
        };
        Ok(InboundPeerRequest {
            identity,
            request,
            envelope,
            binding,
            send,
            recv,
            decoder,
            unread,
            admission_cancellation,
            _connection_budget: connection_budget,
            _envelope_record: envelope_record,
        })
    }

    /// Return the private HTTP/3 path for a typed route.
    #[must_use]
    pub const fn path(route: InternalRoute) -> &'static str {
        route_path(route)
    }
}

/// Withdraws a selected route's readiness when a request on it observes the
/// peer's typed graceful-close outcome after the stream was already opened.
///
/// `open_inner` withdraws readiness for open-time failures itself; a stream
/// that raced the peer's GOAWAY can still be refused with `H3_REQUEST_REJECTED`
/// at the envelope-send or response boundary, and that peer is equally not a
/// viable route until it is re-probed.  The hook carries only the bounded route
/// target already validated for this request.
pub struct RouteUnreachableHook {
    readiness: Option<(Arc<PeerReadiness>, PeerRouteTarget)>,
    /// The peer, and who knows whether its first link answers.
    link: (PeerClient, PeerDestination),
    liveness: Option<Arc<RelayLiveness>>,
    /// The owner route cache this exchange was resolved through and the
    /// owner it named (task row M7-C110).
    owner_route: (Arc<OwnerRouter<dyn Catalog>>, tunnel_catalog::OwnerToken),
}

impl RouteUnreachableHook {
    async fn observe(&self, error: &PeerRuntimeError) {
        if let Some((readiness, target)) = self.readiness.as_ref()
            && matches!(
                error,
                PeerRuntimeError::Transport(
                    PeerTransportError::GoAway | PeerTransportError::Silent
                )
            )
            && !self.link.0.first_link_answers(&self.link.1).await
        {
            withdraw_failed_route(readiness, self.liveness.as_ref(), target, error).await;
        }
    }

    fn invalidate_owner_route(&self) {
        let (router, owner) = &self.owner_route;
        router.offer_leave(owner);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn observe_for_test(&self, error: &PeerRuntimeError) {
        self.observe(error).await;
    }
}

async fn observe_route_error(hook: Option<&Arc<RouteUnreachableHook>>, error: &PeerRuntimeError) {
    if let Some(hook) = hook {
        hook.observe(error).await;
    }
}

/// A live direct peer request after the initial envelope has been sent.
pub struct PeerExchange {
    send: PeerClientSend,
    recv: PeerClientRecv,
    budget: StreamBudget,
    admission_cancellation: Option<CancellationToken>,
    admission_context: Option<PeerAdmissionCancellation>,
    route_hook: Option<Arc<RouteUnreachableHook>>,
}

impl PeerExchange {
    #[cfg(any(test, feature = "test-support"))]
    pub fn route_hook_for_test(&self) -> Option<Arc<RouteUnreachableHook>> {
        self.route_hook.clone()
    }
    async fn new(
        stream: PeerClientStream,
        envelope: RequestEnvelope,
        connection_budget: ConnectionBudget,
        admission_context: Option<PeerAdmissionCancellation>,
        route_hook: Option<Arc<RouteUnreachableHook>>,
        dispatch: Option<&mut HttpDispatch>,
    ) -> Result<Self, PeerRuntimeError> {
        let (mut send, recv) = stream.split();
        // No room for the envelope is no room for the request: nothing of it
        // has been sent, and the caller hears that.
        let full = |_| PeerRuntimeError::Transport(PeerTransportError::Capacity);
        let budget = connection_budget.open_stream().map_err(full)?;
        let admission_cancellation = admission_context
            .as_ref()
            .map(PeerAdmissionCancellation::token);
        let bytes = envelope.encode()?;
        if bytes.len() > MAX_ENVELOPE_RECORD {
            return Err(PeerRuntimeError::Envelope(
                tunnel_cluster::envelope::EnvelopeError::MessageTooLarge {
                    length: bytes.len(),
                    maximum: MAX_ENVELOPE_RECORD,
                },
            ));
        }
        let deadline = record_send_deadline(&budget, admission_context.as_ref());
        let record = match encode_when_room(
            &budget,
            PeerRecordKind::CompleteControlText,
            &[&bytes],
            deadline,
            admission_context.as_ref(),
        )
        .await
        {
            Err(PeerRuntimeError::Frame(PeerFrameError::Resource(error))) => {
                return Err(full(error));
            }
            Err(PeerRuntimeError::Transport(PeerTransportError::Timeout)) => {
                return Err(PeerRuntimeError::Transport(PeerTransportError::Capacity));
            }
            encoded => encoded?,
        };
        // An HTTP/3 request head alone cannot reach the owner callback.
        // A partial envelope write, on the other hand, is ambiguous.
        if let Some(progress) = dispatch {
            *progress = HttpDispatch::Submitted;
        }
        if let Err(error) =
            send_record(&mut send, &record, deadline, admission_context.as_ref()).await
        {
            observe_route_error(route_hook.as_ref(), &error).await;
            return Err(error);
        }
        Ok(Self {
            send,
            recv,
            budget,
            admission_cancellation,
            admission_context,
            route_hook,
        })
    }

    /// Split request sending and response receiving for concurrent WebSocket
    /// pumps.  Both halves retain the same bounded stream budget.
    #[must_use]
    pub fn split(self) -> (PeerExchangeSend, PeerExchangeRecv) {
        let Self {
            send,
            recv,
            budget,
            admission_cancellation,
            admission_context,
            route_hook,
        } = self;
        (
            PeerExchangeSend {
                send,
                budget: budget.clone(),
                admission_context: admission_context.clone(),
                route_hook: route_hook.clone(),
            },
            PeerExchangeRecv {
                recv,
                decoder: PeerRecordDecoder::new(budget.clone()),
                unread: None,
                response: ResponsePhase::AwaitingHead,
                budget,
                admission_cancellation,
                admission_context,
                route_hook,
            },
        )
    }

    /// Cancel both directions of this request.
    pub fn cancel(&mut self) {
        self.send.cancel();
        self.recv.cancel();
    }
}

/// Request half of a live peer exchange.
pub struct PeerExchangeSend {
    send: PeerClientSend,
    budget: StreamBudget,
    admission_context: Option<PeerAdmissionCancellation>,
    route_hook: Option<Arc<RouteUnreachableHook>>,
}

impl PeerExchangeSend {
    /// Forward one complete WebSocket message while retaining its charge
    /// through the transport send.
    pub async fn send_message(
        &mut self,
        kind: PeerRecordKind,
        body: &[u8],
    ) -> Result<(), PeerRuntimeError> {
        self.send_parts(kind, &[body]).await
    }

    /// [`Self::send_message`] for a body the caller holds in pieces.
    pub async fn send_parts(
        &mut self,
        kind: PeerRecordKind,
        parts: &[&[u8]],
    ) -> Result<(), PeerRuntimeError> {
        let admission = self.admission_context.as_ref();
        let deadline = record_send_deadline(&self.budget, admission);
        let encoded = encode_when_room(&self.budget, kind, parts, deadline, admission).await;
        let result = match encoded {
            Ok(record) => send_record(&mut self.send, &record, deadline, admission).await,
            Err(error) => Err(error),
        };
        if send_failure_cancels_stream(&result) {
            self.send.cancel();
        }
        if let Err(error) = &result {
            observe_route_error(self.route_hook.as_ref(), error).await;
        }
        result
    }

    /// Finish the request direction.
    pub async fn finish(&mut self) -> Result<(), PeerRuntimeError> {
        let result = finish_client_send(&mut self.send, self.admission_context.as_ref()).await;
        if let Err(error) = &result {
            observe_route_error(self.route_hook.as_ref(), error).await;
        }
        result
    }

    /// Cancel the request direction.
    pub fn cancel(&mut self) {
        self.send.cancel();
    }
}

/// Where the response half of an exchange is: records are read only after
/// the owner's response head was accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponsePhase {
    /// The owner's response head has not been accepted.
    AwaitingHead,
    /// A successful head was accepted; body records follow.
    Body,
}

impl ResponsePhase {
    /// The only transition: a successful response head was accepted.  A
    /// refused head leaves the phase where it was.
    const fn head_accepted(self) -> Self {
        match self {
            Self::AwaitingHead | Self::Body => Self::Body,
        }
    }
}

/// Response half of a live peer exchange.
pub struct PeerExchangeRecv {
    recv: PeerClientRecv,
    decoder: PeerRecordDecoder,
    unread: Option<Unread>,
    response: ResponsePhase,
    budget: StreamBudget,
    admission_cancellation: Option<CancellationToken>,
    admission_context: Option<PeerAdmissionCancellation>,
    route_hook: Option<Arc<RouteUnreachableHook>>,
}

impl PeerExchangeRecv {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_test(
        recv: PeerClientRecv,
        budget: StreamBudget,
        admission_context: Option<PeerAdmissionCancellation>,
    ) -> Self {
        Self {
            recv,
            decoder: PeerRecordDecoder::new(budget.clone()),
            unread: None,
            response: ResponsePhase::Body,
            budget,
            admission_cancellation: admission_context
                .as_ref()
                .map(PeerAdmissionCancellation::token),
            admission_context,
            route_hook: None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn budget_for_test(&self) -> StreamBudget {
        self.budget.clone()
    }

    /// Check the same peer trust edge as the receive path after a public
    /// admission paused for an authority read.
    pub fn admission_lost(&self) -> bool {
        self.admission_context
            .as_ref()
            .is_some_and(peer_admission_lost)
            || self
                .admission_cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
    }

    /// Configured peer idle bound.  A caller whose loop has other wakeups
    /// keeps one absolute deadline from it with [`Self::recv_message_until`]:
    /// [`Self::recv_message`] restarts the bound on every call.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.recv.idle_timeout()
    }

    /// Accept the owner's response headers before reading records.
    pub async fn accept_response(&mut self) -> Result<Response<()>, PeerRuntimeError> {
        let mut response =
            match recv_client_response(&mut self.recv, self.admission_context.as_ref()).await {
                Ok(response) => response,
                Err(error) => {
                    observe_route_error(self.route_hook.as_ref(), &error).await;
                    return Err(error);
                }
            };
        take_exit_load(&mut response);
        if !response.status().is_success() {
            if let Some(retry_after_ms) = owner_not_ready_retry_after(&response) {
                return Err(PeerRuntimeError::OwnerNotReady { retry_after_ms });
            }
            if let Some(retry_after_ms) = rotation_freeze_retry_after(&response) {
                return Err(PeerRuntimeError::RotationFreeze { retry_after_ms });
            }
            if let Some(retry_after_ms) = stream_limit_retry_after(&response) {
                return Err(PeerRuntimeError::Capacity { retry_after_ms });
            }
            if let Some(retry_after_ms) = owner_changed_retry_after(&response) {
                // The route this ingress cached named an owner the peer no
                // longer is; drop it so the consumer's retry reads afresh.
                if let Some(hook) = self.route_hook.as_ref() {
                    hook.invalidate_owner_route();
                }
                return Err(PeerRuntimeError::OwnerChanged { retry_after_ms });
            }
            return Err(PeerRuntimeError::RemoteStatus(response.status()));
        }
        self.response = self.response.head_accepted();
        Ok(response)
    }

    /// Receive one complete peer record, preserving WebSocket message
    /// boundaries across arbitrary HTTP/3 body chunking, under the transport
    /// idle timeout.
    pub async fn recv_message(&mut self) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        self.recv_message_with(None).await
    }

    /// Receive one complete peer record under the caller's absolute deadline
    /// instead of the transport idle timeout.
    ///
    /// The ingress mirror of [`InboundPeerRecv::recv_message_until`]: a
    /// saturated-but-healthy owner is legitimately silent while this
    /// response is queued, so only resets, cancellation, response end and
    /// malformed records end the read early, and the caller's own bound (the
    /// consumer's absolute authorization deadline) applies otherwise.
    pub async fn recv_message_until(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        self.recv_message_with(Some(deadline)).await
    }

    async fn recv_message_with(
        &mut self,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        if self
            .admission_cancellation
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
        {
            self.recv.cancel();
            return Err(admission_cancellation_error(
                self.admission_context.as_ref(),
            ));
        }
        match self.response {
            ResponsePhase::AwaitingHead => {
                self.accept_response().await?;
            }
            ResponsePhase::Body => {}
        }
        loop {
            if self.unread.is_some() {
                let deadline =
                    deadline.unwrap_or_else(|| TokioInstant::now() + self.recv.idle_timeout());
                let admission = self.admission_context.as_ref();
                let decoded =
                    decode_when_room(&mut self.decoder, &mut self.unread, deadline, admission);
                let Some(record) = decoded.await? else {
                    continue;
                };
                if self
                    .admission_cancellation
                    .as_ref()
                    .is_some_and(|token| token.is_cancelled())
                {
                    self.recv.cancel();
                    return Err(admission_cancellation_error(
                        self.admission_context.as_ref(),
                    ));
                }
                return Ok(Some(record));
            }
            let chunk =
                match recv_client_chunk(&mut self.recv, self.admission_context.as_ref(), deadline)
                    .await
                {
                    Ok(chunk) => chunk,
                    Err(error) => {
                        observe_route_error(self.route_hook.as_ref(), &error).await;
                        return Err(error);
                    }
                };
            let Some(chunk) = chunk else {
                self.decoder.finish()?;
                return classify_clean_peer_eof(self.admission_context.as_ref());
            };
            self.unread = Some(chunk.into());
        }
    }

    /// Cancel the response direction.
    pub fn cancel(&mut self) {
        self.recv.cancel();
    }

    /// Return bounded diagnostics for this exchange.
    #[must_use]
    pub fn reserved_bytes(&self) -> usize {
        self.budget.reserved_bytes()
    }
}

#[cfg(test)]
mod tests;
