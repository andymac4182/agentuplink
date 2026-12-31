use super::*;

/// What an upgraded device socket needs. The task of the upgrade keeps room for
/// it as long as the socket is open, so it is one pointer there.
pub(super) struct DeviceSocketSetup {
    pub(super) admission: DeviceSocketAdmission,
    pub(super) proven: Option<Extension<OnKeyProven>>,
    pub(super) state: HttpState,
}

/// Run a device socket: first its setup, and once that has ended and its
/// memory is free, the task it answered. `held` is dropped after that task.
pub(super) fn run_device_socket<P: Send>(
    setup: impl Future<Output = Option<(DeviceSocketTask, P)>> + Send,
) -> impl Future<Output = ()> + Send {
    let setup = Box::pin(setup);
    async move {
        let Some((task, held)) = setup.await else {
            return;
        };
        task.await;
        drop(held);
    }
}

type ViewerConstraints = (
    Option<Extension<VerifiedViewerBinding>>,
    Option<Extension<VerifiedOrigin>>,
    Option<Extension<device_proof::ExpectedDeviceId>>,
);

pub(super) async fn control(
    State(state): State<HttpState>,
    identity: Option<Extension<TlsIdentity>>,
    (viewer_binding, origin, expected_device): ViewerConstraints,
    proven: Option<Extension<OnKeyProven>>,
    upgrade: WebSocketUpgrade,
    OwnedHeaders(headers): OwnedHeaders,
) -> Response {
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    let (authentication, accepted_subprotocol) = match device_authentication(
        &state,
        identity,
        viewer_binding,
        origin,
        expected_device.map(|Extension(expected)| expected),
        &headers,
        DeviceProofRole::Control,
    ) {
        Ok(authentication) => authentication,
        Err(response) => return *response,
    };
    let admission =
        match DeviceSocketAdmission::reserve(&state, authentication, DeviceProofRole::Control) {
            Ok(admission) => admission,
            Err(response) => return *response,
        };
    let max_control_bytes = state.limits.max_control_bytes;
    let setup = Box::new(DeviceSocketSetup {
        admission,
        proven,
        state,
    });
    upgrade
        .protocols([accepted_subprotocol])
        .read_buffer_size(DEVICE_CONTROL_READ_BYTES)
        .max_message_size(max_control_bytes)
        .max_frame_size(max_control_bytes)
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_CONTROL_BYTES * 2)
        .on_upgrade(move |socket| {
            run_device_socket(async move {
                let mut socket = Box::new(socket);
                let (identity, permit) = setup
                    .admission
                    .authenticate(&mut socket, DeviceProofRole::Control, None)
                    .await?;
                if let Some(Extension(proven)) = setup.proven {
                    proven.notify();
                }
                let socket = masque::DeviceSocket::WebSocket(socket);
                let task = handle_control_ingress(socket, identity, setup.state).await?;
                Some((task, permit))
            })
        })
        .into_response()
}

pub(super) async fn data(
    State(state): State<HttpState>,
    identity: Option<Extension<TlsIdentity>>,
    (viewer_binding, origin, expected_device): ViewerConstraints,
    proven: Option<Extension<OnKeyProven>>,
    upgrade: WebSocketUpgrade,
    OwnedHeaders(headers): OwnedHeaders,
) -> Response {
    // Every refusal this handler returns, here and below, is given before
    // the attachment ticket is redeemed: the ticket is only parsed from the
    // `Authorization` header (after the readiness gate and device
    // authentication, before the socket limit) and nothing is done with it
    // until `on_upgrade`, after the `101`.  The connector
    // relies on that (task row E1-34, `tunnel-exit-node`
    // `candidate_redial::DialFailure::RefusedBeforeUpgrade`): it redials a
    // candidate answered `429` or `503` with the same ticket, and keeps
    // admitting streams when those redials give up, because no relay can
    // have attached that candidate.  A gate added here that redeems or
    // consumes the ticket and then answers `429` or `503` would break both:
    // answer before touching the ticket, or redeem it only after the
    // upgrade.
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    let (authentication, accepted_subprotocol) = match device_authentication(
        &state,
        identity,
        viewer_binding,
        origin,
        expected_device.map(|Extension(expected)| expected),
        &headers,
        DeviceProofRole::Data,
    ) {
        Ok(authentication) => authentication,
        Err(response) => return *response,
    };
    let mut tickets = headers.get_all(header::AUTHORIZATION).iter();
    let ticket = tickets
        .next()
        .filter(|_| tickets.next().is_none())
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        })
        .unwrap_or("");
    if ticket.is_empty()
        || ticket.len() > MAX_CONTROL_BYTES.saturating_sub(7)
        || !ticket.bytes().all(|b| b.is_ascii_graphic() && b != b',')
    {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "DATA_TICKET_REQUIRED",
            "attachment ticket required",
            "not_dispatched",
        );
    }
    // `429 SOCKET_LIMIT`: the ticket has been parsed from the header above
    // and not redeemed (see the note at the top of this handler).
    let admission =
        match DeviceSocketAdmission::reserve(&state, authentication, DeviceProofRole::Data) {
            Ok(admission) => admission,
            Err(response) => return *response,
        };
    let ticket = ticket.to_owned();
    let setup = Box::new(DeviceSocketSetup {
        admission,
        proven,
        state,
    });
    upgrade
        .protocols([accepted_subprotocol])
        .read_buffer_size(DEVICE_DATA_READ_BYTES)
        .max_message_size(tunnel_protocol::MAX_FRAME_LEN)
        .max_frame_size(tunnel_protocol::MAX_FRAME_LEN)
        .write_buffer_size(masque::WRITE_BATCH_BYTES)
        .max_write_buffer_size(tunnel_protocol::MAX_FRAME_LEN * 2)
        .on_upgrade(move |socket| {
            run_device_socket(async move {
                let mut socket = Box::new(socket);
                // The ticket the upgrade carried is part of a key proof's signed
                // bytes, so a proof cannot be moved to another ticket.
                let (identity, permit) = setup
                    .admission
                    .authenticate(&mut socket, DeviceProofRole::Data, Some(&ticket))
                    .await?;
                if let Some(Extension(proven)) = setup.proven {
                    proven.notify();
                }
                let socket = masque::DeviceSocket::WebSocket(socket);
                let task = handle_data_ingress(socket, identity, ticket, setup.state).await?;
                Some((task, permit))
            })
        })
        .into_response()
}

/// How a device socket proves its key: in the TLS handshake, or in protocol.
pub(super) enum DeviceAuthentication {
    /// The listener verified a client certificate (the mTLS profile).
    Tls(TlsIdentity),
    /// A socket must complete a key proof after the upgrade. A protected
    /// proxy can also require it to match the verified viewer credential.
    KeyProof(
        device_proof::DeviceKeyProof,
        Option<TlsIdentity>,
        Option<device_proof::ExpectedDeviceId>,
    ),
}

/// Local to one relay handle. Track short overlaps even when both socket
/// changes happen between scrapes. No per-message bookkeeping is needed.
#[derive(Debug, Default)]
pub(crate) struct DeviceIngressCounts {
    pub(super) current: AtomicU64,
    pub(super) high_water: AtomicU64,
}

impl DeviceIngressCounts {
    pub(crate) fn snapshot(&self) -> (u64, u64) {
        let current = self.current.load(Ordering::Relaxed);
        // A new permit may still be publishing its high-water mark. Publish
        // it here too so a release cannot make the next scrape go backwards.
        let high = self.high_water.fetch_max(current, Ordering::Relaxed);
        (current, high.max(current))
    }
}

/// An authenticated local device ingress permit and its diagnostic gauges.
pub(super) struct DeviceIngressPermit {
    pub(super) _permit: OwnedSemaphorePermit,
    pub(super) held: Arc<DeviceIngressCounts>,
}

impl DeviceIngressPermit {
    pub(super) fn new(permit: OwnedSemaphorePermit, held: Arc<DeviceIngressCounts>) -> Self {
        let current = held.current.fetch_add(1, Ordering::Relaxed) + 1;
        held.high_water.fetch_max(current, Ordering::Relaxed);
        Self {
            _permit: permit,
            held,
        }
    }
}

impl Drop for DeviceIngressPermit {
    fn drop(&mut self) {
        // Run before the OwnedSemaphorePermit field is implicitly dropped:
        // releasing the semaphore first would let a new admission increment
        // the gauge before this socket decremented it.
        self.held.current.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What a device socket holds across its upgrade.
///
/// An mTLS socket is already authenticated, so it takes its device socket
/// permit before the upgrade, exactly as before key proof existed.  A
/// key-proof socket is not: it takes a slot in the small pending-proof
/// budget instead, and its device socket permit only once its proof has
/// verified, so unauthenticated sockets cannot spend device capacity.
pub(super) enum DeviceSocketAdmission {
    Tls(TlsIdentity, DeviceIngressPermit),
    KeyProof(
        device_proof::PendingProof,
        Arc<DeviceIngressCounts>,
        Option<TlsIdentity>,
        Option<device_proof::ExpectedDeviceId>,
    ),
}

impl DeviceSocketAdmission {
    /// Reserve before the upgrade, or answer the typed `429 SOCKET_LIMIT`.
    /// Never waits.
    pub(super) fn reserve(
        state: &HttpState,
        authentication: DeviceAuthentication,
        role: DeviceProofRole,
    ) -> Result<Self, Box<Response>> {
        let held = state.handle.device_ingress_permits();
        let reserved = match authentication {
            DeviceAuthentication::Tls(identity) => {
                let overlap = crate::actor::scheduled_rotations_preparing(state.limits.max_devices);
                device_proof::try_device_socket_permit(&state.admission, role, overlap)
                    .map(|permit| Self::Tls(identity, DeviceIngressPermit::new(permit, held)))
                    .ok_or("device socket capacity exhausted")
            }
            DeviceAuthentication::KeyProof(key_proof, viewer, expected_device) => key_proof
                .try_begin()
                .map(|pending| Self::KeyProof(pending, held, viewer, expected_device))
                .ok_or("device key proof capacity exhausted"),
        };
        reserved.map_err(|message| {
            Box::new(error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "SOCKET_LIMIT",
                message,
                "not_dispatched",
            ))
        })
    }

    /// The socket's identity and its device socket permit, after the key
    /// proof where one is owed.  Key-proof sockets use their own aggregate
    /// pool: data may consume its bounded overlap headroom, while controls
    /// stop at the steady ceiling and leave that headroom available.  The
    /// mTLS path enforces the same rule before upgrade in a separate pool. `None`:
    /// the socket was answered with its typed close and the caller drops it;
    /// no permit is held.
    pub(super) async fn authenticate(
        self,
        socket: &mut WebSocket,
        role: DeviceProofRole,
        attachment_ticket: Option<&str>,
    ) -> Option<(TlsIdentity, DeviceIngressPermit)> {
        match self {
            Self::Tls(identity, permit) => Some((identity, permit)),
            Self::KeyProof(pending, held, viewer, expected_device) => pending
                .prove(
                    socket,
                    role,
                    attachment_ticket,
                    viewer.as_ref(),
                    expected_device,
                )
                .await
                .map(|(identity, permit)| (identity, DeviceIngressPermit::new(permit, held))),
        }
    }
}

/// Decide a device socket's authentication profile before the upgrade.
///
/// Direct mTLS uses the ordinary subprotocol. A protected proxy that also
/// requires a proof must negotiate the proof subprotocol. A socket without
/// a TLS identity can use key proof only when the relay is configured for it
/// and the device offers the `+keyproof` subprotocol.
fn device_authentication(
    state: &HttpState,
    identity: Option<Extension<TlsIdentity>>,
    viewer_binding: Option<Extension<VerifiedViewerBinding>>,
    origin: Option<Extension<VerifiedOrigin>>,
    expected_device: Option<device_proof::ExpectedDeviceId>,
    headers: &HeaderMap,
    role: DeviceProofRole,
) -> Result<(DeviceAuthentication, &'static str), Box<Response>> {
    let (subprotocol, key_proof_subprotocol, subprotocol_required) = match role {
        DeviceProofRole::Control => (
            CONTROL_SUBPROTOCOL,
            CONTROL_KEY_PROOF_SUBPROTOCOL,
            "control WebSocket subprotocol required",
        ),
        DeviceProofRole::Data => (
            DATA_SUBPROTOCOL,
            DATA_KEY_PROOF_SUBPROTOCOL,
            "data WebSocket subprotocol required",
        ),
    };
    let subprotocol_refusal = || {
        Box::new(error_response(
            StatusCode::UPGRADE_REQUIRED,
            "SUBPROTOCOL_REQUIRED",
            subprotocol_required,
            "not_dispatched",
        ))
    };

    // A trusted embedded host can bind this request to a target device. This
    // is a separate proof policy from VerifiedViewerBinding: that existing
    // policy still requires the viewer and proof leaf to have the same SPKI
    // whenever its typed binding is present. The separate target-bound path
    // also requires the device's proof to match the target role ID, and no
    // TLS identity can bypass that proof.
    if let Some(expected_device) = expected_device {
        let viewer_identity = match (&identity, &viewer_binding, &origin) {
            (Some(Extension(identity)), Some(Extension(binding)), Some(Extension(origin)))
                if binding.matches(identity, origin) =>
            {
                Some(identity.clone())
            }
            (Some(_), None, None) | (None, None, None) => None,
            _ => return Err(Box::new(StatusCode::FORBIDDEN.into_response())),
        };
        let Some(proof) = &state.device_key_proof else {
            return Err(Box::new(error_response(
                StatusCode::UNAUTHORIZED,
                "DEVICE_MTLS_REQUIRED",
                "device key proof required",
                "not_dispatched",
            )));
        };
        if !subprotocol_offered(headers, key_proof_subprotocol) {
            return Err(subprotocol_refusal());
        }
        return Ok((
            DeviceAuthentication::KeyProof(proof.clone(), viewer_identity, Some(expected_device)),
            key_proof_subprotocol,
        ));
    }

    match identity {
        Some(Extension(identity)) => {
            match (viewer_binding, origin) {
                (Some(Extension(binding)), Some(Extension(origin)))
                    if binding.matches(&identity, &origin) =>
                {
                    if let Some(proof) = &state.device_key_proof {
                        if !subprotocol_offered(headers, key_proof_subprotocol) {
                            return Err(subprotocol_refusal());
                        }
                        return Ok((
                            DeviceAuthentication::KeyProof(proof.clone(), Some(identity), None),
                            key_proof_subprotocol,
                        ));
                    }
                }
                (None, None) => {}
                _ => return Err(Box::new(StatusCode::FORBIDDEN.into_response())),
            }
            if !subprotocol_offered(headers, subprotocol) {
                return Err(subprotocol_refusal());
            }
            Ok((DeviceAuthentication::Tls(identity), subprotocol))
        }
        None => {
            // A request on an authenticated proxy connection must not fall
            // back to the embedded key-proof profile when viewer validation
            // was omitted or failed to bind the request.
            if viewer_binding.is_some() || origin.is_some() {
                return Err(Box::new(StatusCode::FORBIDDEN.into_response()));
            }
            let offered_key_proof = subprotocol_offered(headers, key_proof_subprotocol);
            if !offered_key_proof && !subprotocol_offered(headers, subprotocol) {
                return Err(subprotocol_refusal());
            }
            match (&state.device_key_proof, offered_key_proof) {
                (Some(key_proof), true) => Ok((
                    DeviceAuthentication::KeyProof(key_proof.clone(), None, None),
                    key_proof_subprotocol,
                )),
                _ => Err(Box::new(error_response(
                    StatusCode::UNAUTHORIZED,
                    "DEVICE_MTLS_REQUIRED",
                    "device certificate required",
                    "not_dispatched",
                ))),
            }
        }
    }
}

pub(super) fn subprotocol_offered(headers: &HeaderMap, required: &str) -> bool {
    headers
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .map(str::trim)
                .any(|candidate| candidate == required)
        })
}

/// Why a cluster relay's device ingress could not route a device socket.
#[derive(Debug)]
pub(super) enum DeviceRouteError {
    /// The catalog holds no active device and credential for this
    /// certificate's key (task rows M6-C38 and M6-C43).  Unlike every other
    /// routing failure this one cannot heal by retrying, so the control
    /// ingress answers it with the typed identity close, as the owner-local
    /// path does, rather than a dropped socket.
    UnknownCredential,
    Peer(PeerRuntimeError),
}

impl From<PeerRuntimeError> for DeviceRouteError {
    fn from(error: PeerRuntimeError) -> Self {
        Self::Peer(error)
    }
}

pub(super) async fn remote_device_route(
    state: &HttpState,
    identity: &TlsIdentity,
    allow_fresh_control: bool,
) -> Result<Option<(Arc<PeerRuntime>, OwnerRoute)>, DeviceRouteError> {
    if state.peer.as_ref().is_some_and(|peer| !peer.is_ready()) {
        return Err(
            PeerRuntimeError::Membership("cluster readiness unavailable".to_owned()).into(),
        );
    }
    let Some(peer) = state.peer.clone() else {
        return Ok(None);
    };
    let Some(catalog) = state.catalog.as_ref() else {
        return Err(
            PeerRuntimeError::Membership("device owner catalog unavailable".to_owned()).into(),
        );
    };
    let device = catalog
        .resolve_device(&identity.spki_sha256().to_hex(), Utc::now())
        .await
        .map_err(|error| {
            PeerRuntimeError::Routing(crate::routing::OwnerRoutingError::Catalog(error))
        })?
        .ok_or(DeviceRouteError::UnknownCredential)?;
    let route = match peer
        .resolve_fresh(
            OwnerScope::new(device.tenant_id, device.device_id),
            Utc::now(),
        )
        .await
    {
        Ok(route) => route,
        Err(error) if allow_fresh_control && is_no_live_owner(&error) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    match route {
        OwnerRoute::Remote { .. } => Ok(Some((peer, route))),
        OwnerRoute::Local { .. } => Ok(None),
    }
}

/// How long a device's data socket is held for an owner that does not answer.
/// Shorter than the ten seconds after which owner and device give this socket
/// up and start another.
pub(super) const DATA_ROUTE_WAIT: Duration = Duration::from_secs(8);

/// [`remote_device_route`] for a data socket.  Where unreachable peers are
/// tolerated, a relay stays ready while it cannot reach the owner of some
/// devices.  A device that replaces a data socket it lost to the same cut may
/// come here.  Closing its socket would cost it one of its three attempts, and
/// the next one starts only ten seconds later, so the socket waits a while for
/// the owner to answer (task row M7-C244).
pub(super) async fn reachable_data_route(
    state: &HttpState,
    identity: &TlsIdentity,
) -> Result<Option<(Arc<PeerRuntime>, OwnerRoute)>, DeviceRouteError> {
    let deadline = tokio::time::Instant::now() + DATA_ROUTE_WAIT;
    loop {
        let found = remote_device_route(state, identity, false).await?;
        let Some((peer, route)) = &found else {
            return Ok(found);
        };
        if !peer.misses(route) {
            return Ok(found);
        }
        while peer.misses(route) {
            if tokio::time::Instant::now() >= deadline {
                return Ok(found);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

pub(super) fn cluster_unready_response(state: &HttpState) -> Option<Response> {
    (!cluster_is_ready(state)).then(|| {
        // E1-34: which prerequisite was missing when public work was refused.
        // Booleans and route counters only.
        if let Some(peer) = state.peer.as_ref() {
            let unready = peer.unready_diagnostics();
            tracing::debug!(
                phase = "cluster_unready_refusal",
                pins_empty = unready.pins_empty,
                bindings_ready = unready.bindings_ready,
                route_evidence_current = unready.route_evidence_current,
                routes_known = unready.routes.map(|routes| routes.routes_known),
                required_routes = unready.routes.map(|routes| routes.required_routes),
                reachable_routes = unready.routes.map(|routes| routes.reachable_routes),
                capacity_ready_routes = unready.routes.map(|routes| routes.capacity_ready_routes),
                capacity_known = unready
                    .routes
                    .map(|routes| routes.available_capacity.is_some()),
                excused_routes = unready.routes.map(|routes| routes.excused_routes),
            );
        }
        cluster_unready_error()
    })
}

pub(super) fn cluster_unready_error() -> Response {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "CLUSTER_UNREADY",
        "cluster readiness unavailable",
        "not_dispatched",
    )
}

pub(super) fn cluster_is_ready(state: &HttpState) -> bool {
    peer_admits_public_work(state.peer.as_ref())
}

/// Whether public work may be admitted, given this relay's optional peer
/// runtime.
///
/// Public admission is the single call to [`PeerRuntime::is_ready`], which
/// reads the transport pin set, membership readiness and the whole peer
/// readiness state, and `/readyz` is that same call with one further
/// condition ([`PeerRuntime::reports_ready`], task row E1-43): the installed
/// route evidence must still cover what signed membership requires. There is
/// therefore no second admission fence to raise or lower: `/readyz` is never
/// true while admission refuses, the two withdraw and recover together on
/// every other path, and they differ only between a trust change and the
/// refresh pass it starts, when `/readyz` is already unready. See
/// `peer_readiness_and_admission_never_disagree` and
/// `readiness_is_withheld_from_a_trust_change_until_the_route_is_proven_again`.
pub(crate) fn peer_admits_public_work(peer: Option<&Arc<PeerRuntime>>) -> bool {
    peer.is_none_or(|peer| peer.is_ready())
}

pub(super) async fn cluster_readiness_gate(
    State(state): State<HttpState>,
    request: Request,
    next: Next,
) -> Response {
    // An embedded relay has no device listener of its own to close. This
    // also catches new upgrades on connections accepted before the drain.
    if state.handle.drain.requested() {
        return cluster_unready_error();
    }
    match cluster_unready_response(&state) {
        None => next.run(request).await,
        Some(response) => response,
    }
}

/// What is left to do for a device socket once it is set up. The caller runs
/// it after the setup has ended, so none of tens of thousands of idle sockets
/// keeps room for the steps that led to it.
pub(super) type DeviceSocketTask = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Take a value out of its box and free the box now. An argument of an async
/// function is otherwise kept twice for as long as the function runs.
#[allow(clippy::boxed_local)] // Freeing the box is the point.
pub(super) fn unbox<T>(value: Box<T>) -> T {
    *value
}

pub(super) async fn handle_control_ingress(
    mut socket: masque::DeviceSocket,
    identity: TlsIdentity,
    state: HttpState,
) -> Option<DeviceSocketTask> {
    match Box::pin(remote_device_route(&state, &identity, true)).await {
        Ok(Some((peer, route))) => {
            let lease = state.handle.drain.forward_device()?;
            return Some(Box::pin(async move {
                let _lease = lease;
                // The forwarded attach is answered on its own request stream, and
                // a duplicate exact-scope owner is answered `409 CONFLICT`.  That
                // is the same refusal the owner-local path closes with
                // `OWNER_BUSY`, so the device must see the same typed, bounded,
                // non-retryable close whichever relay it reached.  Dropping the
                // status here left a remote duplicate claim reporting an untyped
                // transport failure while a local one reported the exact terminal
                // diagnostic, for the same condition.
                let device = identity.role_id().to_owned();
                let tolerant = peer.tolerates_unreachable();
                let mut answered = false;
                let forwarded = Box::pin(handle_remote_device_control(
                    &mut socket,
                    identity,
                    peer,
                    route,
                    &mut answered,
                ))
                .await;
                if let Err(error) = forwarded {
                    // M6-C38/M6-C43: every owner refusal no retry can fix reaches
                    // the device typed, exactly as the owner-local path closes it.
                    // M7-C237: so does the claim of a relay that is gone.  It holds
                    // for up to 30 s, and a device that is told so asks again
                    // within five; an untyped close it takes for an outage, and
                    // waits up to a minute.
                    let lost_owner = tolerant && !answered && is_unreachable_owner(&error);
                    if let Some((close, refusal)) = remote_control_refusal_close(&error)
                        .or_else(|| lost_owner.then(|| (owner_busy_close(), "owner_unreachable")))
                    {
                        log_device_refusal("control_forwarded", refusal, &device);
                        let _ = send_device_socket(&mut socket, close).await;
                    }
                    tracing::debug!(?error, "remote device control forwarding stopped");
                }
            }));
        }
        Ok(None) => {
            if !cluster_is_ready(&state) {
                let _ = send_device_socket(&mut socket, Message::Close(None)).await;
                return None;
            }
            return Some(Box::pin(handle_control(Box::new(ControlSocket {
                socket,
                identity,
                control_attach_barrier: state.control_attach_barrier.clone(),
                operation_timeout: state.limits.operation_timeout,
                handle: state.handle.clone(),
            }))));
        }
        Err(DeviceRouteError::UnknownCredential) => {
            // M6-C43: the owner-local path's identity refusal, on the cluster
            // path.  Before this the socket closed without a reason, which the
            // device's reconnect loop retried indefinitely.
            log_device_refusal("control_route", "credential_not_active", identity.role_id());
            let _ = send_device_socket(&mut socket, identity_rejected_close()).await;
        }
        Err(DeviceRouteError::Peer(error)) => {
            tracing::debug!(?error, "device control owner lookup failed");
            let _ = send_device_socket(&mut socket, Message::Close(None)).await;
        }
    }
    None
}

pub(super) async fn handle_data_ingress(
    mut socket: masque::DeviceSocket,
    identity: TlsIdentity,
    ticket: String,
    state: HttpState,
) -> Option<DeviceSocketTask> {
    match Box::pin(reachable_data_route(&state, &identity)).await {
        Ok(Some((peer, route))) => {
            let lease = state.handle.drain.forward_device()?;
            let forwarded = Box::pin(handle_remote_device_data(
                socket, identity, ticket, peer, route,
            ));
            return Some(Box::pin(async move {
                let _lease = lease;
                if let Err(error) = forwarded.await {
                    tracing::debug!(?error, "remote device data forwarding stopped");
                }
            }));
        }
        Ok(None) => {
            if !cluster_is_ready(&state) {
                let _ = send_device_socket(&mut socket, Message::Close(None)).await;
                return None;
            }
            return Some(Box::pin(handle_data(Box::new(DataSocket {
                socket,
                identity,
                ticket,
                handle: state.handle.clone(),
            }))));
        }
        Err(error) => {
            tracing::debug!(?error, "device data owner lookup failed");
            let _ = send_device_socket(&mut socket, Message::Close(None)).await;
        }
    }
    None
}

/// Where a consumer's request goes, now that it may be sent.  It waits for
/// nothing.
pub(super) async fn consumer_route(
    state: &HttpState,
    peer: &PeerRuntime,
    scope: OwnerScope,
    known: Option<OwnerReadAt>,
) -> Result<OwnerRoute, PeerRuntimeError> {
    peer.locate(scope, known, |owner| state.handle.holds_session(owner))
        .await
}

pub(super) fn is_no_live_owner(error: &PeerRuntimeError) -> bool {
    matches!(
        error,
        PeerRuntimeError::Routing(OwnerRoutingError::NoLiveOwner(_))
    )
}

/// Whether the relay that holds a device's claim did not answer at all.
pub(super) fn is_unreachable_owner(error: &PeerRuntimeError) -> bool {
    match error {
        PeerRuntimeError::PeerAbsent { .. } => true,
        PeerRuntimeError::Transport(error) => !matches!(error, PeerTransportError::Capacity),
        _ => false,
    }
}

/// `answered` is set when the owner has sent anything.
pub(super) async fn handle_remote_device_control(
    socket: &mut masque::DeviceSocket,
    identity: TlsIdentity,
    peer: Arc<PeerRuntime>,
    route: OwnerRoute,
    answered: &mut bool,
) -> Result<(), PeerRuntimeError> {
    let request_id = Uuid::new_v4().to_string();
    let destination = Destination::new(route.owner_token().clone(), Uuid::nil());
    let authentication = device_authentication_context(
        &identity,
        peer.source(),
        &destination,
        &request_id,
        Utc::now(),
    )?;
    let envelope = RequestEnvelope::new(
        InternalRoute::DeviceControl,
        request_id.clone(),
        peer.source().clone(),
        destination,
        20_000,
        None,
        InternalRequest::DeviceControl(tunnel_cluster::envelope::DeviceControlRequest {
            stream_id: request_id,
            authentication,
        }),
    );
    let exchange = peer.open(&route, envelope).await?;
    let (mut send, mut recv) = exchange.split();
    let mut liveness = ControlLiveness::new(tokio::time::Instant::now());
    let mut pings = control_ping_ticker();
    let nobody_asks = crate::silence::SilenceCheck::default();
    // Keep every fallible pump operation inside this result. Otherwise a `?`
    // bypasses the explicit cancellation below, leaving the owner dependent
    // on eventual transport cleanup to notice the vanished device.
    let result = async {
        loop {
            // Only the owner is asked whether this device is still here.
            let event = next_device_control_event(
                socket,
                &mut liveness,
                &mut pings,
                std::future::pending(),
                recv.recv_message(),
            )
            .await;
            let message = match event {
                DeviceControlEvent::Device(inbound) => {
                    let Some(inbound) = inbound else { break; };
                    let message = inbound.map_err(|_| PeerRuntimeError::Closed)?;
                    match message {
                        Message::Text(text) if text.len() <= MAX_CONTROL_BYTES => {
                            send.send_message(PeerRecordKind::CompleteControlText, text.as_bytes()).await?;
                            continue;
                        }
                        Message::Ping(payload) => Message::Pong(payload),
                        Message::Close(_) => break,
                        Message::Pong(_) => continue,
                        _ => break,
                    }
                }
                DeviceControlEvent::Outbound(remote) => {
                    let Some(record) = remote? else { break; };
                    *answered = true;
                    match record.kind() {
                        PeerRecordKind::CompleteControlText => {
                            let text = record.as_text().map_err(PeerRuntimeError::Frame)?;
                            Message::Text(text.to_owned().into())
                        }
                        PeerRecordKind::Close => break,
                        _ => break,
                    }
                }
                DeviceControlEvent::Ping => Message::Ping(Default::default()),
                DeviceControlEvent::IdleTimeout => {
                    tracing::info!(
                        device_id = %route.owner_token().device_id,
                        idle_timeout_ms = u64::try_from(DEVICE_CONTROL_IDLE_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
                        phase = "control_liveness_timeout",
                        route = "forwarded",
                    );
                    break;
                }
            };
            let write = send_device_socket(&mut *socket, message);
            if write_while_alive(write, &mut liveness, &nobody_asks).await != Some(true) {
                break;
            }
        }
        Ok(())
    }.await;
    // The ingress owns device-path liveness: owner traffic and successful
    // local writes cannot prove that the device still receives anything.
    // Reset both peer halves before attempting the bounded WebSocket close,
    // so the owner can release the session even if that write stalls.
    send.cancel();
    recv.cancel();
    // Preserve the caller's typed admission-refusal close on errors.
    if result.is_ok() {
        let _ = send_device_socket(&mut *socket, Message::Close(None)).await;
    }
    result
}

/// One scheduling decision of a device's control pump, on the owner or on the
/// relay that forwards to it. The generic stream and future allow the real
/// scheduling rules to be exercised with a paused clock, without adding a
/// fixture-only timeout to the wire protocol.
pub(super) enum DeviceControlEvent<E, P> {
    Device(Option<Result<Message, E>>),
    Outbound(P),
    Ping,
    IdleTimeout,
}

pub(super) async fn next_device_control_event<S, E, A, F, P>(
    socket: &mut S,
    liveness: &mut ControlLiveness,
    pings: &mut tokio::time::Interval,
    asked: A,
    outbound: F,
) -> DeviceControlEvent<E, P>
where
    S: futures_util::Stream<Item = Result<Message, E>> + Unpin,
    A: std::future::Future<Output = ()>,
    F: std::future::Future<Output = P>,
{
    let mut gone = std::pin::pin!(tokio::time::sleep_until(liveness.deadline()));
    let mut asked = std::pin::pin!(asked);
    let mut outbound = std::pin::pin!(outbound);
    std::future::poll_fn(|cx| {
        poll_device_control_event(
            cx,
            socket,
            liveness,
            pings,
            gone.as_mut(),
            |cx| asked.as_mut().poll(cx),
            |cx| outbound.as_mut().poll(cx),
        )
    })
    .await
}

/// The scheduling rules of [`next_device_control_event`]. `gone` ends at the
/// deadline that `liveness` had when the wait began: only an event moves it.
pub(super) fn poll_device_control_event<S, E, P>(
    cx: &mut Context<'_>,
    socket: &mut S,
    liveness: &mut ControlLiveness,
    pings: &mut tokio::time::Interval,
    gone: Pin<&mut tokio::time::Sleep>,
    asked: impl FnOnce(&mut Context<'_>) -> Poll<()>,
    outbound: impl FnOnce(&mut Context<'_>) -> Poll<P>,
) -> Poll<DeviceControlEvent<E, P>>
where
    S: futures_util::Stream<Item = Result<Message, E>> + Unpin,
{
    // A buffered device frame wins a simultaneous deadline. Only these
    // frames renew the deadline; even continuous output must not. Under
    // constant inbound traffic nothing else may be polled, which is
    // intended: a Ping would prove nothing more, and a device can slow
    // nobody's session but its own.
    if let Poll::Ready(inbound) = Pin::new(socket).poll_next(cx) {
        liveness.observe_inbound(tokio::time::Instant::now());
        return Poll::Ready(DeviceControlEvent::Device(inbound));
    }
    // Before the questions, however many come.
    if gone.poll(cx).is_ready() {
        return Poll::Ready(DeviceControlEvent::IdleTimeout);
    }
    // Asked while something else was written.
    if liveness.owes_ping() {
        liveness.pinged(tokio::time::Instant::now());
        return Poll::Ready(DeviceControlEvent::Ping);
    }
    // A new connection for this device was refused. Find out now whether
    // anyone is still here. Output that never ends must not hide it.
    if asked(cx).is_ready() {
        liveness.ask(tokio::time::Instant::now());
        liveness.pinged(tokio::time::Instant::now());
        return Poll::Ready(DeviceControlEvent::Ping);
    }
    if pings.poll_tick(cx).is_ready() {
        return Poll::Ready(DeviceControlEvent::Ping);
    }
    outbound(cx).map(DeviceControlEvent::Outbound)
}

pub(super) async fn handle_remote_device_data(
    socket: masque::DeviceSocket,
    identity: TlsIdentity,
    ticket: String,
    peer: Arc<PeerRuntime>,
    route: OwnerRoute,
) -> Result<(), PeerRuntimeError> {
    let request_id = Uuid::new_v4().to_string();
    let destination = Destination::new(route.owner_token().clone(), Uuid::nil());
    let authentication = device_authentication_context(
        &identity,
        peer.source(),
        &destination,
        &request_id,
        Utc::now(),
    )?;
    let envelope = RequestEnvelope::new(
        InternalRoute::DeviceData,
        request_id.clone(),
        peer.source().clone(),
        destination,
        20_000,
        None,
        InternalRequest::DeviceData(tunnel_cluster::envelope::DeviceDataRequest {
            stream_id: request_id,
            sequence: 1,
            authentication,
            bytes: Vec::new(),
        }),
    );
    let exchange = peer.open(&route, envelope).await?;
    let (mut send, mut recv) = exchange.split();
    // The ticket is private device-authentication material.  It is carried
    // only inside the mTLS peer stream before any data frame and is consumed
    // atomically by the owner actor; it is never copied into HTTP headers.
    let ticket_record = format!("Bearer {ticket}");
    send.send_message(
        PeerRecordKind::CompleteControlText,
        ticket_record.as_bytes(),
    )
    .await?;
    forwarded_data::pump_ingress(socket, &mut send, &mut recv).await
}

/// What [`handle_control`] starts with.
pub(super) struct ControlSocket {
    pub(super) socket: masque::DeviceSocket,
    pub(super) identity: TlsIdentity,
    pub(super) handle: Arc<RelayHandle>,
    pub(super) control_attach_barrier: Option<Arc<ControlAttachBarrier>>,
    pub(super) operation_timeout: Duration,
}

/// Take one control socket from its upgrade to the end of its session.
///
/// Like `serve_data`, the task of a quiet exit holds only the wait: admission
/// and the work on each message are futures of their own on the heap.
pub(super) async fn handle_control(start: Box<ControlSocket>) {
    let Some((mut cleanup, mut task)) = Box::pin(admit_control(start)).await else {
        return;
    };
    // EC-061: the closure cause for this task body.  The loop ends with a
    // cause only, so the tuple names the structural reason the socket stopped
    // rather than being reconstructed afterwards.  It is observational: no
    // branch, timeout or wire emission depends on it.
    let closure_cause = loop {
        let event = task.quiet().await;
        if let Some(cause) = Box::pin(task.deal_with(event)).await {
            break cause;
        }
    };
    // Close admission to this writer before releasing every queued charge.
    // The actor may still hold a sender until it processes the disconnect.
    task.rx.close();
    while task.rx.try_recv().is_ok() {}
    Box::pin(finish_control_task(
        &task.handle,
        task.key.clone(),
        closure_cause,
        &mut cleanup,
    ))
    .await;
}

/// Read an exit's HELLO, register it and send its WELCOME.
pub(super) async fn admit_control(
    start: Box<ControlSocket>,
) -> Option<(TerminalCleanupGuard, ControlSocketTask)> {
    let ControlSocket {
        mut socket,
        identity,
        handle,
        control_attach_barrier,
        operation_timeout,
    } = unbox(start);
    let first = match timeout(Duration::from_secs(10), socket.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        _ => return None,
    };
    let hello = match wire::parse_control(first.as_bytes()) {
        Ok(value) => value,
        Err(_) => return None,
    };
    // Fixture-only seam strictly between the device's HELLO and the
    // registration that produces its WELCOME.  Absent on every ordinary path.
    if let Some(barrier) = control_attach_barrier.as_ref() {
        Box::pin(barrier.wait_before_control_attach(operation_timeout)).await;
    }
    let device = identity.role_id().to_owned();
    // A device that gives up while it waits must not be admitted: it would
    // find its own abandoned session in its way when it comes back (M6-C893).
    let mut early = VecDeque::new();
    let registration = tokio::select! {
        biased;
        registration = Box::pin(handle.register_control(identity, hello)) => registration,
        () = device_leaves(&mut socket, &mut early) => return None,
    };
    let registration = match registration {
        Ok(value) => value,
        Err(error) => {
            // M6-C32: `register_control` answers `Unauthorized` only for an
            // identity it will never accept -- a HELLO whose `connector_id` is
            // not the certificate's device, a non-device role, or no active
            // catalog device and credential for this key.  M6-C38: a HELLO on
            // another protocol major is refused typed too.  Closing without a
            // frame left the device reporting a retryable transport loss for
            // faults no retry can fix.
            if let Some((close, refusal)) = control_refusal_close(&error) {
                log_device_refusal("control_hello", refusal, &device);
                let _ = send_device_socket(&mut socket, close).await;
            }
            return None;
        }
    };
    let key = registration.key.clone();
    let max_roster_entries = registration.max_roster_entries;
    let mut cleanup = handle.control_cleanup_guard(key.clone(), registration.place);
    if !send_device_socket(&mut socket, Message::Text(registration.welcome.into())).await {
        let failed = TaskClosureCause::WriteFailed;
        Box::pin(finish_control_task(&handle, key, failed, &mut cleanup)).await;
        return None;
    }
    let task = ControlSocketTask {
        socket,
        early,
        rx: registration.rx,
        handle,
        key,
        max_roster_entries,
        silence_check: registration.silence_check,
        round_trip: registration.round_trip,
        ping_clock: PingClock::default(),
        // M6-C68: the relay, not the device, must notice a vanished path.  It
        // pings every `DEVICE_CONTROL_PING_INTERVAL` and ends the session once
        // nothing at all has arrived for `DEVICE_CONTROL_IDLE_TIMEOUT`; the exit
        // is the same `finish_control_task` hand-off as a device's own close, so
        // the owner slot is released exactly as it is then.
        liveness: ControlLiveness::new(tokio::time::Instant::now()),
        pings: control_ping_ticker(),
    };
    Some((cleanup, task))
}

pub(super) struct ControlSocketTask {
    pub(super) socket: masque::DeviceSocket,
    /// What the exit sent while it waited for its WELCOME.
    pub(super) early: VecDeque<Message>,
    pub(super) rx: mpsc::Receiver<crate::actor::ControlOutbound>,
    pub(super) handle: Arc<RelayHandle>,
    pub(super) key: SessionKey,
    pub(super) max_roster_entries: usize,
    pub(super) silence_check: crate::silence::SilenceCheck,
    pub(super) round_trip: Arc<crate::round_trip::RoundTrip>,
    pub(super) ping_clock: PingClock,
    pub(super) liveness: ControlLiveness,
    pub(super) pings: tokio::time::Interval,
}

/// What a control socket's task has to deal with next.
pub(super) type ControlEvent = DeviceControlEvent<(), Option<crate::actor::ControlOutbound>>;

impl ControlSocketTask {
    /// Wait for the next event, and hold nothing but the wait.
    pub(super) async fn quiet(&mut self) -> ControlEvent {
        if let Some(message) = self.early.pop_front() {
            // It came while the device waited to be admitted.
            self.liveness.observe_inbound(tokio::time::Instant::now());
            return ControlEvent::Device(Some(Ok(message)));
        }
        // Polled in place: 20,000 exits hold 20,000 of these waits.
        let mut gone = std::pin::pin!(tokio::time::sleep_until(self.liveness.deadline()));
        std::future::poll_fn(move |cx| {
            poll_device_control_event(
                cx,
                &mut self.socket,
                &mut self.liveness,
                &mut self.pings,
                gone.as_mut(),
                |cx| self.silence_check.poll_asked(cx),
                |cx| self.rx.poll_recv(cx),
            )
        })
        .await
    }

    /// Deal with one event. A cause ends the task.
    pub(super) async fn deal_with(&mut self, event: ControlEvent) -> Option<TaskClosureCause> {
        // What this turn writes, with the charge it holds until then.
        let (message, charge) = match event {
            ControlEvent::Device(inbound) => match inbound {
                Some(Ok(Message::Text(text))) if text.len() <= MAX_CONTROL_BYTES => {
                    let Ok(message) = wire::parse_control_with_roster_limit(
                        text.as_bytes(),
                        self.max_roster_entries,
                    ) else {
                        return Some(TaskClosureCause::ProtocolError);
                    };
                    let _ = self.handle.inbound_control(self.key.clone(), message).await;
                    return None;
                }
                Some(Ok(Message::Ping(payload))) => (Message::Pong(payload), None),
                // The answer to the relay's own liveness Ping.  Beside being
                // observed as inbound it only says how far the exit is.
                Some(Ok(Message::Pong(payload))) => {
                    let now = tokio::time::Instant::now();
                    if let Some(sample) = self.ping_clock.pong(&payload, now) {
                        self.round_trip.observe(sample);
                    }
                    return None;
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                    return Some(TaskClosureCause::PeerClosed);
                }
                // The guarded text arm above already took every in-window
                // control frame, so this arm is exactly the over-window
                // one.  It ends as it always did; only the attribution
                // is new.
                Some(Ok(Message::Text(_))) => return Some(TaskClosureCause::RecordTooLarge),
                _ => return Some(TaskClosureCause::UnexpectedMessage),
            },
            ControlEvent::Outbound(Some(crate::actor::ControlOutbound::Text(text))) => {
                let (text, charge) = text.into_parts();
                (Message::Text(text), Some(charge))
            }
            ControlEvent::Outbound(Some(crate::actor::ControlOutbound::Close) | None) => {
                let _ = self.write(Message::Close(None)).await;
                return Some(TaskClosureCause::ServerClose);
            }
            ControlEvent::Ping => {
                let ping = self.ping_clock.ping(tokio::time::Instant::now());
                (Message::Ping(ping.to_vec().into()), None)
            }
            ControlEvent::IdleTimeout => {
                log_silent_device(&self.key);
                return Some(TaskClosureCause::LivenessTimeout);
            }
        };
        let sent = self.write(message).await;
        if let Some(mut charge) = charge {
            charge.release();
        }
        match sent {
            Some(true) => None,
            Some(false) => Some(TaskClosureCause::WriteFailed),
            None => {
                log_silent_device(&self.key);
                Some(TaskClosureCause::LivenessTimeout)
            }
        }
    }

    pub(super) async fn write(&mut self, message: Message) -> Option<bool> {
        let write = send_device_socket(&mut self.socket, message);
        write_while_alive(write, &mut self.liveness, &self.silence_check).await
    }
}

pub(super) fn log_silent_device(key: &SessionKey) {
    tracing::info!(
        device_id = %key.device_id,
        session_id = %key.session_id,
        epoch = key.epoch,
        idle_timeout_ms = u64::try_from(DEVICE_CONTROL_IDLE_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
        phase = "control_liveness_timeout",
    );
}

/// Finish `write`, but not past the moment at which the device counts as gone,
/// which a question asked in the meantime brings closer.
///
/// A write waits when the device takes nothing more, as on a path that is gone
/// once the socket's buffer is full. Nothing is read meanwhile, so `None` can
/// also mean a device that sends and never reads.
pub(super) async fn write_while_alive<T>(
    write: impl std::future::Future<Output = T>,
    liveness: &mut ControlLiveness,
    silence_check: &crate::silence::SilenceCheck,
) -> Option<T> {
    tokio::pin!(write);
    loop {
        tokio::select! {
            biased;
            done = &mut write => return Some(done),
            () = silence_check.asked() => liveness.ask(tokio::time::Instant::now()),
            () = tokio::time::sleep_until(liveness.deadline()) => return None,
        }
    }
}

/// The relay's keepalive on one device data socket (task row E1-10): a
/// WebSocket Ping every [`DEVICE_CONTROL_PING_INTERVAL`], sent by the relay
/// that holds the socket.
///
/// A data socket carries nothing while no stream is open, and a proxy in
/// front of the relay closes a connection that is silent for its idle
/// timeout; without this an idle device lost its data socket, and with it the
/// session, every time that timeout ran out.  Unlike the control socket there
/// is **no idle deadline** here: a device that stops answering is found by
/// the control socket's deadline, which ends the session and both sockets.
/// Every client already answers a Ping on a data socket; the Pong carries
/// nothing and is dropped.
pub(super) fn data_keepalive_ticker() -> tokio::time::Interval {
    ping_ticker(DEVICE_CONTROL_PING_INTERVAL)
}

/// The first Ping comes this soon after admission. It arms the device's own
/// deadline, and until then a device whose path has gone waits for good (task
/// row LOSS-05).
pub(super) const FIRST_PING: Duration = Duration::from_secs(1);

/// The relay's Ping schedule on one device control socket: the first Ping
/// soon after admission, and a late tick is delayed rather than burst.
pub(super) fn control_ping_ticker() -> tokio::time::Interval {
    ping_ticker(FIRST_PING)
}

pub(super) fn ping_ticker(first: Duration) -> tokio::time::Interval {
    let mut pings = tokio::time::interval_at(
        tokio::time::Instant::now() + first,
        DEVICE_CONTROL_PING_INTERVAL,
    );
    pings.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    pings
}

/// EC-061: the single exit of the owner-local control task.
///
/// The bounded closure tuple is recorded *before* the disconnect command is
/// sent, so it is strictly below the `Session` unregister tombstone the actor
/// stamps when `close_session` removes the session this key names.  Both
/// statements live in one function precisely so the ordering is exercised by
/// a regression instead of being asserted in prose.  Recording takes only the
/// diagnostics mutex: it performs no I/O, enters no actor mailbox and takes
/// no session lock, so it cannot change when the disconnect lands.
pub(super) async fn finish_control_task(
    handle: &RelayHandle,
    key: SessionKey,
    cause: TaskClosureCause,
    cleanup: &mut TerminalCleanupGuard,
) {
    handle.record_task_closure(
        &TaskClosureScope {
            tenant_id: key.tenant_id,
            device_id: key.device_id,
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            stream_id: None,
        },
        TaskClosureStage::Control,
        cause,
    );
    if matches!(
        timeout(Duration::from_secs(5), handle.disconnect_control(key)).await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
}

/// What [`handle_data`] starts with.
pub(super) struct DataSocket {
    pub(super) socket: masque::DeviceSocket,
    pub(super) identity: TlsIdentity,
    pub(super) ticket: String,
    pub(super) handle: Arc<RelayHandle>,
}

pub(super) async fn handle_data(start: Box<DataSocket>) {
    let DataSocket {
        socket,
        identity,
        ticket,
        handle,
    } = unbox(start);
    let path = match &socket {
        masque::DeviceSocket::WebSocket(_) => DataPath::WebSocket,
        masque::DeviceSocket::Masque(_) => DataPath::Masque,
    };
    let Ok(registration) = Box::pin(handle.attach_data(identity, ticket, path)).await else {
        return;
    };
    Box::pin(serve_data(socket, registration, handle)).await;
}

/// Carry one attached data socket until either side ends it.
///
/// An exit is quiet nearly all the time. The task then only waits, in the few
/// bytes of [`DataSocketTask::quiet`]; the state of the writes and reads is on
/// the heap from the first message until nothing has moved for a while.
///
/// Not an `async fn`: that would hold its arguments beside the state it makes
/// from them.
pub(super) fn serve_data(
    socket: masque::DeviceSocket,
    mut registration: DataRegistration,
    handle: Arc<RelayHandle>,
) -> impl Future<Output = ()> + Send {
    let carrier = Arc::new(registration.carrier.clone());
    let place = registration.place.take();
    let cleanup = handle.data_cleanup_guard(registration.carrier.clone(), place);
    let warm = registration
        .warm
        .take()
        .map(|candidate| Box::new(warm::WarmSocket::new(&registration.carrier, candidate)));
    let mut task = DataSocketTask {
        socket,
        carrier,
        registration,
        handle,
        warm,
        // E1-10: keep an idle data socket alive through a proxy's idle timeout.
        pings: data_keepalive_ticker(),
        write_abandoned: false,
        after_batch: None,
        cleanup,
    };
    async move {
        // EC-061: see `handle_control`.  The loop ends with a cause only.
        let closure_cause = loop {
            let woken = if warm_rests(task.warm.as_deref()) && task.after_batch.is_none() {
                Some(task.quiet().await)
            } else {
                None
            };
            if let Some(cause) = Box::pin(task.busy(woken)).await {
                break cause;
            }
        };
        Box::pin(task.finish(closure_cause)).await;
    }
}

/// How long nothing has to move on a data socket before its task is quiet.
/// It is quiet after one to two of these.
pub(super) const DATA_QUIET_AFTER: Duration = Duration::from_millis(500);

/// Delay the first check slightly so a short exchange only wakes its socket
/// once to release the busy future. For sustained traffic the timer still
/// runs twice per second, without being reset on every frame.
pub(super) struct DataActivity {
    looks: tokio::time::Interval,
    last: Option<tokio::time::Instant>,
}

impl DataActivity {
    pub(super) fn new() -> Self {
        let first = tokio::time::Instant::now() + DATA_QUIET_AFTER + DATA_QUIET_AFTER / 4;
        let mut looks = tokio::time::interval_at(first, DATA_QUIET_AFTER);
        looks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self { looks, last: None }
    }

    pub(super) fn record(&mut self) {
        self.last = Some(tokio::time::Instant::now());
    }

    pub(super) fn quiet(&self) -> bool {
        self.last.is_none()
    }

    pub(super) async fn check(&mut self) {
        self.looks.tick().await;
        if self
            .last
            .is_some_and(|last| last.elapsed() >= DATA_QUIET_AFTER)
        {
            self.last = None;
        }
    }
}

pub(super) struct DataSocketTask {
    pub(super) socket: masque::DeviceSocket,
    /// Goes with every frame, so it is shared and not copied.
    pub(super) carrier: Arc<crate::actor::CarrierKey>,
    pub(super) registration: DataRegistration,
    pub(super) handle: Arc<RelayHandle>,
    pub(super) warm: Option<Box<warm::WarmSocket>>,
    pub(super) pings: tokio::time::Interval,
    /// Set when a limited write was given up, perhaps half way.
    pub(super) write_abandoned: bool,
    /// What followed the last batch in the queue. It goes before the queue.
    pub(super) after_batch: Option<crate::actor::DataOutbound>,
    pub(super) cleanup: TerminalCleanupGuard,
}

#[cfg(test)]
thread_local! {
    /// How often a data socket of this test has gone quiet.
    pub(super) static TIMES_QUIET: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether a data socket has no filler to write, and none of its writes needs
/// a limit. Only an event of the socket itself changes that again.
pub(super) fn warm_rests(warm: Option<&warm::WarmSocket>) -> bool {
    warm.is_none_or(|warm| !warm.limits_writes() && !warm.wants_write())
}

/// What a data socket's task has to deal with next.
pub(super) enum DataEvent {
    /// The session is gone. What is still queued was admitted under an
    /// ownership or a credential that may be gone with it.
    Ended,
    Inbound(Option<Result<Message, ()>>),
    Outbound(Option<crate::actor::DataOutbound>),
    Ping,
    /// One filler message for each turn. `yield_now` is not ready when it is
    /// first polled, so a read that is waiting goes first; a check does the
    /// same for commands.
    Fill,
    /// Recheck whether the socket can release its busy future.
    Look,
}

impl DataSocketTask {
    pub(super) async fn finish(self, closure_cause: TaskClosureCause) {
        let Self {
            socket,
            mut registration,
            handle,
            write_abandoned,
            mut cleanup,
            ..
        } = self;
        if write_abandoned {
            // No Close and no flush: either could wait on the same full buffer.
            drop(socket);
        }
        finish_data_task(&handle, &mut registration, closure_cause, &mut cleanup).await;
    }

    /// Wait for the next event, and hold nothing but the wait.
    pub(super) async fn quiet(&mut self) -> DataEvent {
        #[cfg(test)]
        TIMES_QUIET.with(|times| times.set(times.get() + 1));
        let registration = &mut self.registration;
        tokio::select! {
            () = registration.ended.cancelled() => DataEvent::Ended,
            inbound = self.socket.next(), if !registration.draining.is_cancelled() => {
                DataEvent::Inbound(inbound)
            }
            outbound = registration.rx.recv() => DataEvent::Outbound(outbound),
            _ = self.pings.tick() => DataEvent::Ping,
        }
    }

    /// Deal with `woken` and all that follows, until the socket is quiet again
    /// (`None`) or done (the cause).
    pub(super) async fn busy(&mut self, mut woken: Option<DataEvent>) -> Option<TaskClosureCause> {
        let Self {
            socket,
            carrier,
            registration,
            handle,
            warm,
            pings,
            write_abandoned,
            after_batch,
            cleanup: _,
        } = self;
        let handle = &**handle;
        let carrier = &*carrier;
        let rx = &mut registration.rx;
        let ended = &registration.ended;
        let draining = &registration.draining;
        // What becomes of a binary message once its filler has been taken out.
        let deliver = |inbound: warm::Inbound, bytes: bytes::Bytes| async move {
            match inbound {
                warm::Inbound::Frame => {
                    let _ = handle.inbound_data_owned(Arc::clone(carrier), bytes).await;
                }
                warm::Inbound::Filler => {}
                warm::Inbound::BothDone => handle.warm_ready(carrier),
            }
        };
        // What followed the last frames on the socket. It goes before the
        // socket.
        let mut after_frames = None;
        // Keepalives alone don't keep the task busy.
        let mut activity = DataActivity::new();
        loop {
            let event = match woken.take() {
                Some(event) => event,
                None if activity.quiet()
                    && warm_rests(warm.as_deref())
                    && after_batch.is_none()
                    && after_frames.is_none() =>
                {
                    return None;
                }
                None => tokio::select! {
                    () = ended.cancelled() => DataEvent::Ended,
                    inbound = async {
                        match after_frames.take() {
                            Some(message) => message,
                            None => socket.next().await,
                        }
                    }, if !draining.is_cancelled() => DataEvent::Inbound(inbound),
                    outbound = async {
                        match after_batch.take() {
                            Some(item) => Some(item),
                            None => rx.recv().await,
                        }
                    } => DataEvent::Outbound(outbound),
                    _ = pings.tick() => DataEvent::Ping,
                    () = tokio::task::yield_now(),
                        if warm.as_ref().is_some_and(|warm| warm.wants_write()) =>
                    {
                        DataEvent::Fill
                    }
                    () = activity.check() => DataEvent::Look,
                },
            };
            match event {
                DataEvent::Look => {}
                DataEvent::Ended => {
                    let close = send_device_socket(socket, Message::Close(None));
                    *write_abandoned = !warm::within_limit(close).await;
                    return Some(TaskClosureCause::ServerClose);
                }
                DataEvent::Inbound(inbound) => {
                    // Both can be ready at once.
                    if draining.is_cancelled() {
                        continue;
                    }
                    match inbound {
                        Some(Ok(Message::Binary(bytes)))
                            if bytes.len() <= tunnel_protocol::frame::MAX_FRAME_LEN =>
                        {
                            activity.record();
                            if let Some(warm) = warm.as_mut() {
                                deliver(warm.inbound(&bytes), bytes).await;
                                continue;
                            }
                            after_frames = socket.ready_frame().await;
                            if after_frames.is_none() {
                                deliver(warm::Inbound::Frame, bytes).await;
                                continue;
                            }
                            let mut batch = crate::actor::InboundBatch::new_owned(bytes);
                            while !draining.is_cancelled()
                                && let Some(Some(Ok(Message::Binary(bytes)))) = &after_frames
                                && batch.has_room(bytes.len())
                            {
                                let Some(Some(Ok(Message::Binary(bytes)))) = after_frames.take()
                                else {
                                    unreachable!("the batch condition inspected this message");
                                };
                                batch.push_owned(bytes);
                                after_frames = socket.ready_frame().await;
                            }
                            let _ = handle.inbound_frames(Arc::clone(carrier), batch).await;
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            let pong = Message::Pong(payload);
                            let sent = match warm.as_mut().filter(|warm| warm.limits_writes()) {
                                Some(warm) => {
                                    let sent = warm.send(socket, pong, deliver).await;
                                    *write_abandoned = sent.is_err();
                                    sent
                                }
                                None => {
                                    let write = socket.send_data(pong, carrier, handle);
                                    unless_ended(ended, write_abandoned, write).await
                                }
                            };
                            if let Err(cause) = sent {
                                return Some(cause);
                            }
                        }
                        // The answer to a keepalive Ping; it carries nothing.
                        Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                            return Some(TaskClosureCause::PeerClosed);
                        }
                        // The guarded binary arm above took every in-window data
                        // frame, so this arm is exactly the over-window one.
                        Some(Ok(Message::Binary(_))) => {
                            return Some(TaskClosureCause::RecordTooLarge);
                        }
                        _ => return Some(TaskClosureCause::UnexpectedMessage),
                    }
                }
                DataEvent::Outbound(outbound) => {
                    activity.record();
                    // Both can be ready at once. Nothing that was queued counts
                    // any more, a barrier least of all: it would vouch for frames
                    // that were never written.
                    if ended.is_cancelled() {
                        let close = send_device_socket(socket, Message::Close(None));
                        *write_abandoned = !warm::within_limit(close).await;
                        return Some(TaskClosureCause::ServerClose);
                    }
                    match outbound {
                        Some(crate::actor::DataOutbound::Binary(bytes)) => {
                            let write = socket.send_queued(bytes, rx, ended, carrier, handle);
                            match unless_ended(ended, write_abandoned, write).await {
                                Ok(after) => *after_batch = after,
                                Err(cause) => return Some(cause),
                            }
                        }
                        Some(crate::actor::DataOutbound::Barrier(done)) => {
                            handle.complete_writer_barrier(carrier, done);
                        }
                        Some(crate::actor::DataOutbound::Close) | None => {
                            if draining.is_cancelled() {
                                // The peer may have sent input while reads were
                                // paused for the planned drain. Finish the
                                // WebSocket close handshake after the queued
                                // output, consuming that input before dropping
                                // the TCP socket.
                                let close = close_device_socket_after_drain(socket);
                                tokio::select! {
                                    biased;
                                    closed = warm::within_limit(close) => {
                                        *write_abandoned = !closed;
                                    }
                                    () = ended.cancelled() => *write_abandoned = true,
                                }
                            } else {
                                let close = send_device_socket(socket, Message::Close(None));
                                if warm.as_ref().is_some_and(|warm| warm.limits_writes()) {
                                    *write_abandoned = !warm::within_limit(close).await;
                                } else {
                                    tokio::select! {
                                        biased;
                                        _ = close => {}
                                        () = ended.cancelled() => *write_abandoned = true,
                                    }
                                }
                            }
                            return Some(TaskClosureCause::ServerClose);
                        }
                    }
                }
                DataEvent::Ping => {
                    let ping = Message::Ping(Default::default());
                    let sent = match warm.as_mut().filter(|warm| warm.limits_writes()) {
                        Some(warm) => {
                            let sent = warm.send(socket, ping, deliver).await;
                            *write_abandoned = sent.is_err();
                            sent
                        }
                        None => {
                            let write = socket.send_data(ping, carrier, handle);
                            unless_ended(ended, write_abandoned, write).await
                        }
                    };
                    if let Err(cause) = sent {
                        return Some(cause);
                    }
                }
                DataEvent::Fill => {
                    if !rx.is_empty() {
                        continue;
                    }
                    let Some(filler) = warm.as_mut() else {
                        continue;
                    };
                    let Some(message) = filler.next_message() else {
                        continue;
                    };
                    if let Err(cause) = filler.send(socket, message, deliver).await {
                        *write_abandoned = true;
                        return Some(cause);
                    }
                }
            }
        }
    }
}

/// Wait for a write to an exit, but no longer than its session lasts. A write
/// given up may have stopped half way, so nothing may follow it.
pub(super) async fn unless_ended<T>(
    ended: &tokio_util::sync::CancellationToken,
    write_abandoned: &mut bool,
    write: impl Future<Output = Result<T, TaskClosureCause>>,
) -> Result<T, TaskClosureCause> {
    tokio::select! {
        biased;
        sent = write => sent,
        () = ended.cancelled() => {
            *write_abandoned = true;
            Err(TaskClosureCause::ServerClose)
        }
    }
}

/// EC-061: the single exit of the owner-local data carrier task.
///
/// The closure tuple is recorded before the disconnect command is sent, so it
/// is strictly below the `DataCarrier` unregister tombstone the actor stamps
/// in `disconnect_data_at` when it drops `data_tx` and `active_carrier`.
pub(super) async fn finish_data_task(
    handle: &RelayHandle,
    registration: &mut DataRegistration,
    cause: TaskClosureCause,
    cleanup: &mut TerminalCleanupGuard,
) {
    let carrier = registration.carrier.clone();
    handle.record_task_closure(
        &TaskClosureScope {
            tenant_id: carrier.session.tenant_id,
            device_id: carrier.session.device_id,
            session_id: carrier.session.session_id.clone(),
            epoch: carrier.session.epoch,
            stream_id: None,
        },
        TaskClosureStage::Data,
        cause,
    );
    registration.close_for_disconnect();
    if matches!(
        timeout(Duration::from_secs(5), handle.disconnect_data(carrier)).await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
}

pub(super) async fn send_socket(socket: &mut WebSocket, message: Message) -> bool {
    send_socket_outcome(socket, message).await.is_sent()
}

/// How many messages of a device that is not admitted yet are kept. None is
/// due before its welcome, and no released exit sends one, so a device that
/// sends more is taken to have left. Pings don't count.
pub(crate) const MOST_EARLY: usize = 4;

/// Wait until the device closes its socket, or sends more than [`MOST_EARLY`]
/// messages. What it sends before it is admitted is kept in `early`. The
/// socket is read all the time, so that its close is always seen.
pub(super) async fn device_leaves(
    socket: &mut masque::DeviceSocket,
    early: &mut VecDeque<Message>,
) {
    loop {
        match socket.next().await {
            None | Some(Err(_) | Ok(Message::Close(_))) => return,
            Some(Ok(Message::Ping(payload))) => {
                if !send_device_socket(socket, Message::Pong(payload)).await {
                    return;
                }
            }
            Some(Ok(Message::Pong(_))) => {}
            Some(Ok(message)) => {
                if early.len() == MOST_EARLY {
                    tracing::debug!(phase = "too_many_early_messages", route = "local");
                    return;
                }
                early.push_back(message);
            }
        }
    }
}

pub(super) async fn send_device_socket(
    socket: &mut masque::DeviceSocket,
    message: Message,
) -> bool {
    socket.send(message).await
}

/// Close after an admitted data queue has drained, consuming any peer frames
/// that were buffered while reads were paused for the planned stop.
async fn close_device_socket_after_drain(socket: &mut masque::DeviceSocket) -> bool {
    if !send_device_socket(socket, Message::Close(None)).await {
        return false;
    }
    loop {
        match socket.next().await {
            Some(Ok(Message::Close(_))) | None | Some(Err(())) => return true,
            Some(Ok(_)) => {}
        }
    }
}

pub(super) async fn send_socket_until(
    socket: &mut WebSocket,
    message: Message,
    deadline: tokio::time::Instant,
) -> bool {
    send_socket_outcome_until(socket, message, deadline)
        .await
        .is_sent()
}

pub(super) async fn send_socket_outcome(
    socket: &mut WebSocket,
    message: Message,
) -> ConsumerWriteOutcome {
    send_until(
        socket.send(message),
        tokio::time::Instant::now() + Duration::from_secs(5),
    )
    .await
}

pub(super) async fn send_socket_outcome_until(
    socket: &mut WebSocket,
    message: Message,
    deadline: tokio::time::Instant,
) -> ConsumerWriteOutcome {
    send_until_or_expired(
        socket.send(message),
        tokio::time::Instant::now() + Duration::from_secs(5),
        deadline,
    )
    .await
}

/// Outcome of awaiting one actor stream write while the stream's closure
/// token, the consumer's absolute authorization deadline, and the peer
/// receive direction stay observable.
pub(super) enum BoundedStreamWrite<T, P> {
    Completed(T),
    StreamClosed,
    Expired,
    /// The peer receive direction produced an event first.  The write is
    /// still outstanding: the caller retains a successful read and keeps
    /// waiting, or treats a receive failure as the typed first cause.
    PeerEvent(P),
}

/// Await one actor stream write without losing sight of the stream or of the
/// peer.  The actor fails waiters when it closes a stream, but a record parked
/// behind a pending device authorization is otherwise bounded by nothing the
/// handler observes.  Closure and the absolute deadline are checked first,
/// matching the handlers' read loops, so a ready or late response cannot
/// outlive the consumer's authorization; a completed write is returned before
/// a concurrent peer event so a known outcome is never discarded.  The write
/// is pinned by the caller so a peer read-ahead does not abandon it.  An
/// abandoned write has an unknown outcome; the caller classifies it exactly
/// as a failed actor reply.
pub(super) async fn write_until_closed_or_expired<F, P>(
    write: std::pin::Pin<&mut F>,
    closed: &tokio_util::sync::CancellationToken,
    expires: &mut std::pin::Pin<&mut tokio::time::Sleep>,
    peer: P,
) -> BoundedStreamWrite<F::Output, P::Output>
where
    F: std::future::Future,
    P: std::future::Future,
{
    tokio::select! {
        biased;
        _ = closed.cancelled() => BoundedStreamWrite::StreamClosed,
        _ = expires.as_mut() => BoundedStreamWrite::Expired,
        result = write => BoundedStreamWrite::Completed(result),
        event = peer => BoundedStreamWrite::PeerEvent(event),
    }
}
