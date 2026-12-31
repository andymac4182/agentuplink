use super::*;

/// Build the owner-side callback installed on the private HTTP/3 listener.
///
/// The callback is deliberately after transport admission: the peer runtime
/// has already checked the peer certificate, signed membership binding, route
/// path, and first bounded envelope record.  This layer rechecks the current
/// Redis owner, envelope scope, device credential or verified caller context, then
/// enters the same relay actor used by local device sockets.
pub fn peer_ingress_handler(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    local_node_id: String,
    local_boot_id: String,
) -> impl PeerIngressHandler {
    peer_ingress_handler_with_http_forward(
        handle,
        catalog,
        oidc,
        local_node_id,
        local_boot_id,
        None,
    )
}

/// [`peer_ingress_handler`] for an owner that also validates relayed
/// `http-forward/1` exchanges against `http_forward`'s profile.  Without an
/// export the owner refuses forwarded HTTP streams.
pub fn peer_ingress_handler_with_http_forward(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    local_node_id: String,
    local_boot_id: String,
    http_forward: Option<crate::http::forward::HttpForwardExports>,
) -> impl PeerIngressHandler {
    let auth = Arc::new(CallerAuth::oidc(oidc).expect("valid OIDC caller policy"));
    peer_ingress_handler_with_caller_auth(
        handle,
        catalog,
        auth,
        local_node_id,
        local_boot_id,
        http_forward,
    )
}

/// Build the private owner callback with the same route policy used at
/// ingress. Only verified, owner-bound contexts are accepted on this path.
pub fn peer_ingress_handler_with_caller_auth(
    handle: RelayHandle,
    catalog: SharedCatalog,
    caller_auth: Arc<CallerAuth>,
    local_node_id: String,
    local_boot_id: String,
    http_forward: Option<crate::http::forward::HttpForwardExports>,
) -> impl PeerIngressHandler {
    peer_ingress_handler_with_control_attach_barrier(
        handle,
        catalog,
        caller_auth,
        local_node_id,
        local_boot_id,
        http_forward,
        None,
        None,
    )
}

pub(super) fn is_forwarded_http(request: &InternalRequest) -> bool {
    matches!(
        request,
        InternalRequest::ConsumerStreams(stream)
            if matches!(
                stream.required_scope.as_str(),
                crate::HTTP_FORWARD_OPERATION | crate::HTTP_CONNECT_OPERATION
            )
    )
}

/// A refusal can itself fail to reach the local writer. Keep its original
/// admission fault and wire result. The owner counts this separately from
/// a completed admission followed by a failed DATA or FIN.
pub(super) fn peer_admission_write(
    peers: &forward::HopAggregates,
    request: &InternalRequest,
    sent: Result<(), PeerRuntimeError>,
) -> Result<(), PeerRuntimeError> {
    if sent.is_err() && is_forwarded_http(request) {
        peers.record_response_failure();
    }
    sent
}

/// The ordinary peer callback with the existing bounded, one-shot fixture
/// barrier also available at forwarded HELLO registration. Production callers
/// supply `None`; no admission check or registration policy is bypassed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn peer_ingress_handler_with_control_attach_barrier(
    handle: RelayHandle,
    catalog: SharedCatalog,
    caller_auth: Arc<CallerAuth>,
    local_node_id: String,
    local_boot_id: String,
    http_forward: Option<crate::http::forward::HttpForwardExports>,
    control_attach_barrier: Option<(Arc<ControlAttachBarrier>, Duration)>,
    public_edge: Option<(crate::config::PublicEdge, Arc<CallerAuth>)>,
) -> impl PeerIngressHandler {
    move |request: InboundPeerRequest| {
        let handle = handle.clone();
        let catalog = catalog.clone();
        let caller_auth = caller_auth.clone();
        let local_node_id = local_node_id.clone();
        let local_boot_id = local_boot_id.clone();
        let http_forward = http_forward.clone();
        let control_attach_barrier = control_attach_barrier.clone();
        // Count the HTTP request as soon as the authenticated peer hands
        // it over. The last exit can leave during even the first catalog
        // read. Keep the guard through every refusal and the final writer.
        let response = if is_forwarded_http(&request.envelope().request) {
            handle.http_hop_aggregates().begin_response()
        } else {
            None
        };
        // Select the public export and its matching owner policy together.
        // The authenticated peer carries the verified actor's namespace.
        let edge = match &request.envelope().request {
            InternalRequest::ConsumerStreams(stream) => public_edge.as_ref().filter(|(edge, _)| {
                stream
                    .caller
                    .verified_caller
                    .actor
                    .issuer_namespace
                    .as_str()
                    == edge.verifier.config().issuer.as_str()
            }),
            _ => None,
        };
        let (caller_auth, http_forward) = match edge {
            Some((edge, edge_auth)) => (Arc::clone(edge_auth), Some(edge.exports.clone())),
            None => (caller_auth, http_forward),
        };
        async move {
            let sent = handle_peer_ingress(
                request,
                handle,
                catalog,
                caller_auth,
                &local_node_id,
                &local_boot_id,
                http_forward,
                control_attach_barrier,
            )
            .await;
            if let Some(response) = response {
                response.returned();
            }
            sent
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_peer_ingress(
    request: InboundPeerRequest,
    handle: RelayHandle,
    catalog: SharedCatalog,
    caller_auth: Arc<CallerAuth>,
    local_node_id: &str,
    local_boot_id: &str,
    http_forward: Option<crate::http::forward::HttpForwardExports>,
    control_attach_barrier: Option<(Arc<ControlAttachBarrier>, Duration)>,
) -> Result<(), PeerRuntimeError> {
    // The owner-side observer starts at the `owner` stage: every check
    // before the stream is split is this relay's own admission decision.
    // Handlers that unregister owner state record their tuple themselves
    // before that removal; this outer mapping only classifies faults that
    // escaped without a recorded tuple.
    let envelope = request.envelope();
    let service_id = match &envelope.request {
        InternalRequest::ConsumerStreams(_) => Some(envelope.destination.service_id),
        _ => None,
    };
    let fault = PeerFaultObserver::new(
        PeerFaultRole::Owner,
        PeerFaultContext::for_owner(
            &envelope.destination.owner_token,
            service_id,
            Some(envelope.request_id.clone()),
        ),
    );
    fault.mark(PeerOpenDiagnosticStage::Owner);
    let result = handle_peer_ingress_inner(
        request,
        &handle,
        catalog,
        caller_auth,
        local_node_id,
        local_boot_id,
        &fault,
        http_forward,
        control_attach_barrier,
    )
    .await;
    if let Err(error) = &result {
        handle.record_peer_fault(&fault, error);
    }
    result
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_peer_ingress_inner(
    request: InboundPeerRequest,
    handle: &RelayHandle,
    catalog: SharedCatalog,
    caller_auth: Arc<CallerAuth>,
    local_node_id: &str,
    local_boot_id: &str,
    fault: &PeerFaultObserver,
    http_forward: Option<crate::http::forward::HttpForwardExports>,
    control_attach_barrier: Option<(Arc<ControlAttachBarrier>, Duration)>,
) -> Result<(), PeerRuntimeError> {
    let envelope = request.envelope().clone();
    let admission =
        |sent| peer_admission_write(handle.http_hop_aggregates(), &envelope.request, sent);
    let destination = envelope.destination.clone();
    let started = crate::routing::AuthorityReadStart::here();
    // Every refusal before the stream is split is answered on this request's
    // own stream (task row M7-C110); see `reject_owner_changed`.
    // A permitted consumer's read brings the ownership with it.  Any other
    // request reads ownership by itself.  The answers are judged in the order
    // below either way: a request for another owner is refused as that
    // whatever its credential is.
    let owner_access = authenticate_forwarded_consumer(&caller_auth, &catalog, &envelope).await;
    // A catalog that failed that read is not read again for the owner: the
    // two waits would add up, and the ingress would give up on this refusal.
    // It never evaluated the credential: retryable, as for the public
    // boundary (2aefebca).  Only a rejected credential is a 401.
    if let Some(Err(CallerAuthError::Catalog(_))) = &owner_access {
        let _ = admission(request.reject_owner_not_ready().await);
        return Err(PeerRuntimeError::Membership(
            OWNER_AUTHORIZATION_UNAVAILABLE.to_owned(),
        ));
    }
    let owner = match &owner_access {
        Some(Ok((_, Some(tunnel_catalog::ServiceRead::Device(read))))) => read.owner.clone(),
        _ => None,
    };
    let owner = match owner {
        Some(read) => Ok(read.0),
        None => {
            catalog
                .current_owner(destination.tenant_id, destination.device_id, started.now())
                .await
        }
    };
    // The reads can take a while.  What they found is judged when they are
    // done, not when they began.
    let now = started.now();
    let owner = match owner {
        Ok(Some(owner)) => owner,
        Ok(None) => {
            // The owner the request named no longer holds the device.  The
            // owner-side fault keeps its `membership` classification.
            let _ = admission(request.reject_owner_changed().await);
            return Err(PeerRuntimeError::Membership(
                "owner is unavailable".to_owned(),
            ));
        }
        Err(_) => {
            let _ = admission(request.reject_owner_not_ready().await);
            return Err(PeerRuntimeError::Membership(
                "owner catalog unavailable".to_owned(),
            ));
        }
    };
    if owner.token != destination.owner_token
        || owner.token.node_id != local_node_id
        || owner.token.boot_id != local_boot_id
    {
        // Task row M7-C110: answer on this request's own stream with the
        // typed, retryable OWNER_CHANGED before returning.  Returning bare
        // let quinn finish the stream with no response headers, which the
        // ingress's HTTP/3 client raises as a connection error, taking down
        // every other request multiplexed on that peer connection.
        let _ = admission(request.reject_owner_changed().await);
        return Err(PeerRuntimeError::Membership(
            "peer request is not for this owner".to_owned(),
        ));
    }
    if owner.lease_expires_at <= now {
        // The claim is this relay's, but its Redis lease has lapsed: a
        // distinct bounded stage from an owner mismatch.
        fault.mark(PeerOpenDiagnosticStage::Lease);
        // The claim is still this relay's; the lease renewal may catch up.
        let _ = admission(request.reject_owner_not_ready().await);
        return Err(PeerRuntimeError::Membership(
            "peer owner lease has expired".to_owned(),
        ));
    }
    let Ok(verified_peer) = VerifiedPeerIdentity::from_verified_peer_binding(request.binding())
    else {
        let _ = admission(request.reject_refused(StatusCode::FORBIDDEN).await);
        return Err(PeerRuntimeError::Membership(
            "peer envelope rejected".to_owned(),
        ));
    };
    let (owner_access, service_read) = match owner_access {
        None => (None, None),
        Some(Ok((access, read))) => (Some(access), read),
        Some(Err(_)) => {
            let _ = admission(request.reject_refused(StatusCode::UNAUTHORIZED).await);
            return Err(PeerRuntimeError::Membership(
                "consumer authentication failed".to_owned(),
            ));
        }
    };
    if envelope
        .validate(now, &verified_peer, &destination, owner_access.as_ref())
        .is_err()
    {
        let _ = admission(request.reject_refused(StatusCode::FORBIDDEN).await);
        return Err(PeerRuntimeError::Membership(
            "peer envelope rejected".to_owned(),
        ));
    }

    match envelope.request.clone() {
        InternalRequest::DeviceControl(request_body) => {
            let device = match resolve_peer_device(&catalog, &request_body.authentication).await {
                Ok(device) => device,
                Err(error) => {
                    refuse_peer_admission(request, &error).await;
                    return Err(error);
                }
            };
            handle_peer_device_control(
                request,
                handle.clone(),
                device,
                fault,
                control_attach_barrier,
            )
            .await
        }
        InternalRequest::DeviceData(request_body) => {
            let device = match resolve_peer_device(&catalog, &request_body.authentication).await {
                Ok(device) => device,
                Err(error) => {
                    refuse_peer_admission(request, &error).await;
                    return Err(error);
                }
            };
            handle_peer_device_data(request, handle.clone(), device, fault).await
        }
        InternalRequest::ConsumerStreams(request_body)
            if matches!(
                request_body.required_scope.as_str(),
                crate::HTTP_FORWARD_OPERATION | crate::HTTP_CONNECT_OPERATION
            ) =>
        {
            let connects = request_body.required_scope == crate::HTTP_CONNECT_OPERATION;
            // The owner re-runs the shared resolver for the HTTP export type
            // and re-authorizes the grant operation itself; mTLS only
            // authenticated the forwarding relay.
            let access = owner_access.ok_or_else(|| {
                PeerRuntimeError::Membership("consumer authentication failed".to_owned())
            })?;
            let (grant, capabilities) = match owner_stream_grant_of_type(
                &catalog,
                &access.consumer,
                destination.device_id,
                destination.service_id,
                access.expires_at,
                crate::HTTP_FORWARD_SERVICE_TYPE,
                &request_body.required_scope,
                service_read,
            )
            .await
            {
                Ok(granted) => granted,
                Err(error) => {
                    let _ = admission(send_peer_refusal(request, &error).await);
                    return Err(error);
                }
            };
            // The owner selects the profile from its own catalog read, never
            // from the forwarding relay's choice.
            let export = http_forward.as_ref().and_then(|exports| {
                if connects {
                    exports.select_connect(&capabilities)
                } else {
                    exports.select(&capabilities)
                }
            });
            let sent = crate::http::forward::handle_peer_http_stream(
                request,
                handle.clone(),
                access.consumer,
                destination.device_id,
                destination.service_id,
                grant,
                access.expires_at,
                fault,
                export,
                connects,
                match handle.exit_counts().get() {
                    Some(counts) => {
                        let exit = OwnerScope::new(destination.tenant_id, destination.device_id);
                        counts
                            .watch(crate::http::exit_load::Behind {
                                exit,
                                service: destination.service_id,
                            })
                            .await
                    }
                    None => None,
                },
            )
            .await;
            admission(sent)
        }
        InternalRequest::ConsumerStreams(body)
            if body.required_scope == crate::FS_SESSION_OPERATION =>
        {
            let Some(access) = owner_access else {
                return request.reject_refused(StatusCode::UNAUTHORIZED).await;
            };
            fs::peer::at_owner(request, handle, &catalog, access, &body.bytes, fault).await
        }
        InternalRequest::ConsumerStreams(body) if body.required_scope != crate::ECHO_OPERATION => {
            request.reject_refused(StatusCode::BAD_REQUEST).await
        }
        InternalRequest::ConsumerStreams(request_body) => {
            let access = owner_access.ok_or_else(|| {
                PeerRuntimeError::Membership("consumer authentication failed".to_owned())
            })?;
            let grant = match owner_stream_grant(
                &catalog,
                &access.consumer,
                destination.device_id,
                destination.service_id,
                access.expires_at,
                service_read,
            )
            .await
            {
                Ok(grant) => grant,
                Err(error) => {
                    refuse_peer_admission(request, &error).await;
                    return Err(error);
                }
            };
            handle_peer_consumer_stream(
                request,
                handle.clone(),
                access.consumer,
                destination.device_id,
                destination.service_id,
                grant,
                access.expires_at,
                request_body.stream_id,
                fault,
            )
            .await
        }
        InternalRequest::Health(_) | InternalRequest::OperationStatus(_) => {
            let (mut send, _recv) = request.split();
            send.respond(StatusCode::OK).await?;
            send.finish().await
        }
    }
}

/// The owner-side refusals that mean "the owner could not read its
/// catalog", not "the request was denied" (review of PR #171, the 2aefebca
/// class): each is answered owner-not-ready (`503`, `not_dispatched`,
/// retryable) rather than a non-retryable `403`.
pub(super) const OWNER_DEVICE_CATALOG_UNAVAILABLE: &str = "device catalog unavailable";
pub(super) const OWNER_AUTHORIZATION_UNAVAILABLE: &str = "authorization unavailable";

pub(super) fn is_transient_owner_refusal(error: &PeerRuntimeError) -> bool {
    matches!(
        error,
        PeerRuntimeError::Membership(reason)
            if reason == OWNER_DEVICE_CATALOG_UNAVAILABLE
                || reason == OWNER_AUTHORIZATION_UNAVAILABLE
    )
}

/// Answer a device or grant refusal on the request's own stream (task row
/// M7-C110): a transient catalog failure as owner-not-ready, a real denial
/// as `403`.
pub(super) async fn refuse_peer_admission(request: InboundPeerRequest, error: &PeerRuntimeError) {
    let _ = send_peer_refusal(request, error).await;
}

pub(super) async fn send_peer_refusal(
    request: InboundPeerRequest,
    error: &PeerRuntimeError,
) -> Result<(), PeerRuntimeError> {
    if is_transient_owner_refusal(error) {
        request.reject_owner_not_ready().await
    } else {
        request.reject_refused(StatusCode::FORBIDDEN).await
    }
}

pub(super) async fn resolve_peer_device(
    catalog: &SharedCatalog,
    authentication: &tunnel_cluster::envelope::DeviceAuthenticationContext,
) -> Result<tunnel_catalog::DeviceIdentity, PeerRuntimeError> {
    let certificate = &authentication.certificate;
    let started = crate::routing::AuthorityReadStart::here();
    let device = catalog
        .resolve_device(&certificate.spki_fingerprint, started.now())
        .await
        .map_err(|_| PeerRuntimeError::Membership(OWNER_DEVICE_CATALOG_UNAVAILABLE.to_owned()))?
        .ok_or_else(|| {
            PeerRuntimeError::Membership("device credential is not active".to_owned())
        })?;
    if device.tenant_id != certificate.tenant_id
        || device.device_id != certificate.device_id
        || device.spki_fingerprint != certificate.spki_fingerprint
        || !device.device_active
        || !device.credential_active
        || device.credential_revoked_at.is_some()
        || device.expires_at <= started.now()
    {
        return Err(PeerRuntimeError::Membership(
            "device credential is not active".to_owned(),
        ));
    }
    Ok(device)
}

/// Match the public policy to the operation the owner is about to serve.
/// Discovery and file descriptors are always resolved at the public ingress.
fn supports_forwarded_operation(route: CallerRoute, upgrade: bool, operation: &str) -> bool {
    matches!(
        (route, upgrade, operation),
        (CallerRoute::Unary, false, crate::ECHO_OPERATION)
            | (CallerRoute::Streaming, true, crate::ECHO_OPERATION)
            | (
                CallerRoute::WebSocketUpgrade,
                true,
                crate::FS_SESSION_OPERATION
            )
            | (
                CallerRoute::HttpForward | CallerRoute::ExitGroup,
                _,
                crate::HTTP_FORWARD_OPERATION
            )
            | (
                CallerRoute::HttpForward | CallerRoute::ExitGroup,
                false,
                crate::HTTP_CONNECT_OPERATION
            )
    )
}

/// Authenticate the consumer a forwarded request names, reading the device,
/// service and grant it addresses in the same authority operation where the
/// catalog can.  `None` for a request that carries no consumer.
///
/// The read is this owner's own and is made for this request; nothing the
/// forwarding relay read is used.
pub(super) async fn authenticate_forwarded_consumer(
    caller_auth: &CallerAuth,
    catalog: &SharedCatalog,
    envelope: &RequestEnvelope,
) -> Option<
    Result<
        (
            tunnel_catalog::ValidatedAccessToken,
            Option<tunnel_catalog::ServiceRead>,
        ),
        CallerAuthError,
    >,
> {
    let InternalRequest::ConsumerStreams(stream) = &envelope.request else {
        return None;
    };
    let destination = &envelope.destination;
    let tenant = Some(destination.tenant_id);
    // A filesystem session reads its own service and grant revision.
    let reads_service = [
        crate::HTTP_FORWARD_OPERATION,
        crate::HTTP_CONNECT_OPERATION,
        crate::ECHO_OPERATION,
    ]
    .contains(&stream.required_scope.as_str());
    Some(
        async {
            if !supports_forwarded_operation(
                stream.public_route,
                stream.is_upgrade,
                &stream.required_scope,
            ) {
                return Err(CallerAuthError::InvalidContext);
            }
            let trusted = TrustedCallerContext::new(stream.caller.verified_caller.clone())?;
            let context = CallerRequestContext {
                route: CallerRoute::PeerForwarded,
                operation: &stream.required_scope,
                is_upgrade: stream.is_upgrade,
                original_path: None,
                transport_identity: None,
            };
            let verified = caller_auth
                .verify(
                    CallerCredentials {
                        authorization: None,
                        user_context: None,
                    },
                    context,
                    Some(&trusted),
                )
                .await?;
            caller_auth.validate_forwarded_context(
                &verified,
                stream.public_route,
                &stream.required_scope,
                stream.is_upgrade,
            )?;
            if reads_service {
                caller_auth
                    .resolve_for_service(
                        &**catalog,
                        verified,
                        tenant,
                        CallerRoute::PeerForwarded,
                        tunnel_catalog::ServiceQuery::Device {
                            device_id: destination.device_id,
                            service_id: destination.service_id,
                            operation: &stream.required_scope,
                            owner: true,
                        },
                    )
                    .await
            } else {
                caller_auth
                    .resolve_for_scope(
                        &**catalog,
                        verified,
                        tenant,
                        CallerRoute::PeerForwarded,
                        &stream.required_scope,
                    )
                    .await
                    .map(|access| (access, None))
            }
        }
        .await,
    )
}

pub(super) async fn owner_stream_grant(
    catalog: &SharedCatalog,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    expires_at: chrono::DateTime<Utc>,
    read: Option<tunnel_catalog::ServiceRead>,
) -> Result<tunnel_catalog::GrantSnapshot, PeerRuntimeError> {
    owner_stream_grant_of_type(
        catalog,
        consumer,
        device_id,
        service_id,
        expires_at,
        crate::ECHO_SERVICE_TYPE,
        crate::ECHO_OPERATION,
        read,
    )
    .await
    .map(|(grant, _)| grant)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn owner_stream_grant_of_type(
    catalog: &SharedCatalog,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    expires_at: chrono::DateTime<Utc>,
    service_type: &str,
    operation: &str,
    read: Option<tunnel_catalog::ServiceRead>,
) -> Result<(tunnel_catalog::GrantSnapshot, serde_json::Value), PeerRuntimeError> {
    // The device and the grant are one consistent authority read: the one
    // made with the consumer's identity, or one of its own.
    let (device, grant) = match read {
        Some(tunnel_catalog::ServiceRead::Device(read))
            if read.device_id == device_id && read.service_id == service_id =>
        {
            (read.device, read.grant)
        }
        Some(_) => {
            return Err(PeerRuntimeError::Membership(
                OWNER_AUTHORIZATION_UNAVAILABLE.to_owned(),
            ));
        }
        None => catalog
            .visible_device_and_grant(consumer, device_id, service_id, Utc::now())
            .await
            .map_err(|_| {
                PeerRuntimeError::Membership(OWNER_DEVICE_CATALOG_UNAVAILABLE.to_owned())
            })?,
    };
    let Some(device) = device
        .filter(|device| device.tenant_id == consumer.tenant_id && device.device_id == device_id)
    else {
        return Err(PeerRuntimeError::Membership(
            "service is not available".to_owned(),
        ));
    };
    // The owner repeats the ingress decision through the same resolver.  The
    // envelope carries an identifier, never a label, so a duplicate label
    // cannot reach dispatch here either: an ambiguous or missing target is
    // refused before any stream is opened.
    let service_id = crate::routing::resolve_service(
        &device.services,
        ServiceTarget::Id(service_id),
        service_type,
    )
    .map_err(|error| PeerRuntimeError::Membership(error.to_string()))?;
    let capabilities = device
        .services
        .iter()
        .find(|candidate| candidate.service_id == service_id)
        .map_or(serde_json::Value::Null, |candidate| {
            candidate.capabilities.clone()
        });
    // The read above can be a round trip older than this check, so the
    // deadline is judged again here with the scope and the operation.
    let grant = grant
        .ok_or_else(|| PeerRuntimeError::Membership("service is not authorized".to_owned()))?;
    if !grant.permits(consumer, device_id, service_id, operation, Utc::now()) {
        return Err(PeerRuntimeError::Membership(
            "service is not authorized".to_owned(),
        ));
    }
    let mut grant = grant;
    grant.valid_until = grant.valid_until.min(expires_at);
    Ok((grant, capabilities))
}

pub(super) async fn handle_peer_device_control(
    request: InboundPeerRequest,
    handle: RelayHandle,
    device: tunnel_catalog::DeviceIdentity,
    fault: &PeerFaultObserver,
    control_attach_barrier: Option<(Arc<ControlAttachBarrier>, Duration)>,
) -> Result<(), PeerRuntimeError> {
    let spki = device.spki_fingerprint.clone();
    let (mut send, mut recv) = request.split();
    let first = recv.recv_message().await?.ok_or(PeerRuntimeError::Closed)?;
    if first.kind() != PeerRecordKind::CompleteControlText {
        return Err(PeerRuntimeError::UnexpectedRecord(first.kind()));
    }
    let message = wire::parse_control(first.body()).map_err(|_| PeerRuntimeError::Closed)?;
    let hello = match message {
        tunnel_protocol::ControlMessage::Hello(hello) => hello,
        _ => return Err(PeerRuntimeError::UnexpectedRecord(first.kind())),
    };
    if let Some((barrier, budget)) = control_attach_barrier {
        barrier.wait_before_control_attach(budget).await;
    }
    // A refused registration -- a duplicate owner claim, an unauthorized
    // device, or a HELLO this cluster will not admit -- is an ordinary outcome
    // of this request, not a peer protocol violation.  It must be answered on
    // this request stream and finished, for the same reason the forwarded data
    // attachment below must be: returning here without responding finishes the
    // HTTP/3 request stream with no response headers, which the ingress
    // relay's h3 client raises as a CONNECTION-level `H3_FRAME_UNEXPECTED`,
    // tearing down the whole peer connection to this owner along with every
    // other forwarded device carrier multiplexed on it.
    //
    // As for a device of this relay, one that gives up while it waits is not
    // admitted: the ingress resets the request then.
    let mut early = VecDeque::new();
    let registration = tokio::select! {
        biased;
        registration = Box::pin(handle.register_forwarded_control(device, spki, hello)) => registration,
        () = peer_device_leaves(&mut recv, &mut early) => {
            Err(RelayError::Overloaded("the device left while it waited"))
        }
    };
    let registration = match registration {
        Ok(registration) => registration,
        Err(error) => {
            // A duplicate exact-scope owner keeps its own status, because the
            // local control path treats that refusal as its own typed outcome
            // rather than folding it in with an unauthorized device.  Neither
            // status carries session, owner, or device detail.
            let status = forwarded_control_refusal_status(&error);
            send.respond(status).await?;
            return send.finish().await;
        }
    };
    let key = registration.key.clone();
    let welcome = registration.welcome;
    let max_roster_entries = registration.max_roster_entries;
    let mut outbound = registration.rx;
    let mut cleanup = handle.control_cleanup_guard(key.clone(), registration.place);
    let peer_idle_timeout = recv.idle_timeout();
    let silence_check = registration.silence_check;
    let mut liveness = ControlLiveness::with_idle(tokio::time::Instant::now(), peer_idle_timeout);
    let mut pings = peer_control_ping_ticker(peer_idle_timeout);
    let result: Result<(), PeerRuntimeError> = async {
        send.respond(StatusCode::OK).await?;
        send.send_message(PeerRecordKind::CompleteControlText, welcome.as_bytes())
            .await?;
        loop {
            // A ticker or owner output must not restart the peer's receive
            // timeout. Keep one absolute deadline until a peer frame arrives.
            let deadline = liveness.deadline();
            let next = async {
                match early.pop_front() {
                    Some(record) => Ok(Some(record)),
                    None => recv.recv_message_until(deadline).await,
                }
            };
            let event = next_peer_control_event(
                next,
                silence_check.asked(),
                outbound.recv(),
                &mut pings,
                (deadline, liveness.owes_ping()),
            )
            .await;
            if matches!(event, PeerControlEvent::Asked) {
                liveness.ask(tokio::time::Instant::now());
            }
            match event {
                PeerControlEvent::Inbound(inbound) => {
                    let Some(record) = inbound? else {
                        break;
                    };
                    liveness.observe_inbound(tokio::time::Instant::now());
                    if record.kind() != PeerRecordKind::CompleteControlText {
                        break;
                    }
                    let message =
                        wire::parse_control_with_roster_limit(record.body(), max_roster_entries)
                            .map_err(|_| PeerRuntimeError::Closed)?;
                    handle
                        .inbound_control(key.clone(), message)
                        .await
                        .map_err(|_| PeerRuntimeError::Closed)?;
                }
                PeerControlEvent::Outbound(item) => match item {
                    Some(crate::actor::ControlOutbound::Text(mut text)) => {
                        let write =
                            send.send_message(PeerRecordKind::CompleteControlText, text.as_bytes());
                        let sent = write_while_alive(write, &mut liveness, &silence_check).await;
                        text.release();
                        sent.ok_or(PeerTransportError::Timeout)??;
                    }
                    Some(crate::actor::ControlOutbound::Close) | None => break,
                },
                PeerControlEvent::Ping | PeerControlEvent::Asked => {
                    liveness.pinged(tokio::time::Instant::now());
                    // WebSocket Pongs terminate at the ingress. This existing
                    // protocol PING reaches the device through the peer hop;
                    // its PONG keeps the otherwise quiet H3 request alive.
                    // Session and epoch, not a changing data generation, bind
                    // it across rotation. Both supported device clients
                    // already answer this protocol message.
                    let ping = wire::encode_control_message(
                        &tunnel_protocol::ControlMessage::Ping(tunnel_protocol::Ping::new(
                            wire::random_token(),
                            key.session_id.clone(),
                            key.epoch,
                            Uuid::new_v4().as_u64_pair().0,
                        )),
                    )
                    .map_err(|_| PeerRuntimeError::Closed)?;
                    let write =
                        send.send_message(PeerRecordKind::CompleteControlText, ping.as_bytes());
                    write_while_alive(write, &mut liveness, &silence_check)
                        .await
                        .ok_or(PeerTransportError::Timeout)??;
                }
                PeerControlEvent::IdleTimeout => {
                    return Err(PeerRuntimeError::Transport(PeerTransportError::Timeout));
                }
            }
        }
        Ok(())
    }
    .await;
    outbound.close();
    while outbound.try_recv().is_ok() {}
    if let Err(error) = &result {
        // Recorded before the owner's control registration is removed.
        handle.record_peer_fault(fault, error);
        send.cancel();
        recv.cancel();
    }
    if matches!(
        timeout(Duration::from_secs(5), handle.disconnect_control(key)).await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
    match result {
        Ok(()) => send.finish().await,
        Err(error) => Err(error),
    }
}

/// As [`device_leaves`], for a device whose socket ends at another relay. The
/// ingress is silent until it is answered, so its silence ends nothing here.
pub(crate) async fn peer_device_leaves(
    recv: &mut crate::peer_runtime::InboundPeerRecv,
    early: &mut VecDeque<tunnel_cluster::peer_frame::PeerRecord>,
) {
    let far = tokio::time::Instant::now() + Duration::from_secs(3_600);
    while let Ok(Some(record)) = recv.recv_message_until(far).await {
        if early.len() == MOST_EARLY {
            tracing::debug!(phase = "too_many_early_messages", route = "forwarded");
            return;
        }
        early.push_back(record);
    }
}

/// The owner must keep a quiet peer control stream active without allowing
/// its own writes to extend the inbound idle bound.
pub(super) enum PeerControlEvent<P, O> {
    Inbound(P),
    /// A new connection for this device was refused. Find out now whether
    /// anyone is still here.
    Asked,
    Outbound(O),
    Ping,
    IdleTimeout,
}

pub(super) async fn next_peer_control_event<F, P, A, G, O>(
    inbound: F,
    asked: A,
    outbound: G,
    pings: &mut tokio::time::Interval,
    // Whether the device was asked while something else was written.
    (deadline, owes_ping): (tokio::time::Instant, bool),
) -> PeerControlEvent<P, O>
where
    F: std::future::Future<Output = P>,
    A: std::future::Future<Output = ()>,
    G: std::future::Future<Output = O>,
{
    tokio::select! {
        biased;
        // Buffered inbound traffic wins a simultaneous deadline. Otherwise
        // neither periodic heartbeats nor a busy owner can starve expiry.
        received = inbound => PeerControlEvent::Inbound(received),
        () = tokio::time::sleep_until(deadline) => PeerControlEvent::IdleTimeout,
        () = std::future::ready(()), if owes_ping => PeerControlEvent::Ping,
        () = asked => PeerControlEvent::Asked,
        _ = pings.tick() => PeerControlEvent::Ping,
        item = outbound => PeerControlEvent::Outbound(item),
    }
}

/// The ingress relay's Keepalive schedule on one forwarded device-data
/// stream: the device keepalive interval, or a third of the peer idle bound
/// when that is shorter, so two consecutive keepalives can be late or lost
/// before either side's idle bound runs out.
pub(super) fn peer_keepalive_ticker(peer_idle_timeout: Duration) -> tokio::time::Interval {
    peer_control_ping_ticker(peer_idle_timeout)
}

pub(super) fn peer_control_ping_ticker(peer_idle_timeout: Duration) -> tokio::time::Interval {
    // Configured peer idle bounds are 1..=60 seconds. Dividing in Duration
    // retains a subsecond cadence at the one-second minimum. The transport
    // API also accepts smaller positive test bounds; never pass interval_at
    // a zero period when their division rounds down.
    let period = DEVICE_CONTROL_PING_INTERVAL
        .min(peer_idle_timeout / 3)
        .max(Duration::from_nanos(1));
    let mut pings = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    pings.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    pings
}

pub(super) async fn handle_peer_device_data(
    request: InboundPeerRequest,
    handle: RelayHandle,
    device: tunnel_catalog::DeviceIdentity,
    fault: &PeerFaultObserver,
) -> Result<(), PeerRuntimeError> {
    let device_id = device.device_id;
    let spki = device.spki_fingerprint.clone();
    let (mut send, mut recv) = request.split();
    let ticket_record = recv.recv_message().await?.ok_or(PeerRuntimeError::Closed)?;
    if ticket_record.kind() != PeerRecordKind::CompleteControlText {
        return Err(PeerRuntimeError::UnexpectedRecord(ticket_record.kind()));
    }
    let ticket = ticket_record
        .as_text()
        .map_err(PeerRuntimeError::Frame)?
        .strip_prefix("Bearer ")
        .or_else(|| ticket_record.as_text().ok()?.strip_prefix("bearer "))
        .ok_or(PeerRuntimeError::Closed)?
        .to_owned();
    // A refused attachment -- a spent, unknown, or wrong-session attachment
    // ticket -- is an ordinary outcome of this request, not a peer protocol
    // violation.  It must be answered on this request stream and finished.
    //
    // Returning here without responding leaves the HTTP/3 request stream
    // finished with no response headers, which the ingress relay's h3 client
    // raises as a CONNECTION-level `H3_FRAME_UNEXPECTED`.  That tears down the
    // whole peer connection to this owner and with it every other forwarded
    // device carrier multiplexed on it, including healthy installed ones; the
    // owner then sees those carriers vanish and closes their sessions with
    // `RECOVERY_START_FAILED`.  One refused attachment must never cost another
    // device its session.
    let mut registration = match handle.attach_forwarded_data(device, spki, ticket).await {
        Ok(registration) => registration,
        Err(_) => {
            // Forbidden, not unavailable: the ticket was refused on its merits
            // and retrying the same attachment cannot succeed.  The status
            // carries no ticket, session, or owner detail.
            send.respond(StatusCode::FORBIDDEN).await?;
            return send.finish().await;
        }
    };
    let carrier = registration.carrier.clone();
    let mut cleanup = handle.data_cleanup_guard(carrier.clone(), registration.place.take());
    let ended = registration.ended.clone();
    let result: Result<(), PeerRuntimeError> = async {
        if let Err(error) = send.respond(StatusCode::OK).await {
            handle.record_peer_transport_diagnostic(
                device_id,
                &carrier,
                PeerTransportDiagnosticRole::OwnerSend,
                peer_transport_diagnostic_outcome(&error),
            );
            return Err(error);
        }
        forwarded_data::pump_owner(&handle, device_id, &mut registration, &mut send, &mut recv)
            .await
    }
    .await;
    if let Err(error) = &result {
        // Recorded before the forwarded data carrier is disconnected.
        handle.record_peer_fault(fault, error);
    }
    // A reset takes back what the other relay has not read yet. Finishing the
    // stream would have it all delivered to an exit whose session is over.
    let reset = result.is_err() || ended.is_cancelled();
    if reset {
        send.cancel();
        recv.cancel();
    }
    registration.close_for_disconnect();
    if matches!(
        timeout(Duration::from_secs(5), handle.disconnect_data(carrier)).await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
    match result {
        Ok(()) if reset => Ok(()),
        Ok(()) => match send.finish().await {
            Ok(()) => Ok(()),
            Err(error) => {
                handle.record_peer_transport_diagnostic(
                    device_id,
                    &registration.carrier,
                    PeerTransportDiagnosticRole::OwnerSend,
                    peer_transport_diagnostic_outcome(&error),
                );
                Err(error)
            }
        },
        Err(error) => Err(error),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_peer_consumer_stream(
    request: InboundPeerRequest,
    handle: RelayHandle,
    consumer: tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    grant: tunnel_catalog::GrantSnapshot,
    consumer_expires_at: chrono::DateTime<Utc>,
    _stream_id: String,
    fault: &PeerFaultObserver,
) -> Result<(), PeerRuntimeError> {
    let request_id = request.envelope().request_id.clone();
    // Keep the shared admission reason alive through request splitting. The
    // membership invalidation may happen while this logical stream is in
    // flight; sampling before the split would turn that typed expiry into a
    // generic close.
    let admission_context = request.admission_cancellation_context();
    let admission_context_for_wait = admission_context.clone();
    let admission_cancelled = async move {
        if let Some(admission) = admission_context_for_wait {
            admission.cancelled().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(admission_cancelled);
    let mut registration = match handle
        .open_forwarded_echo_stream(
            consumer,
            device_id,
            service_id,
            grant,
            consumer_expires_at,
            (request_id.clone(), admission_context.clone()),
        )
        .await
    {
        Ok(registration) => registration,
        Err(RelayError::OwnerNotReady) => {
            // The actor raises this only after identity/scope/profile checks,
            // while the authenticated owner carrier or fence is still
            // incomplete.  Return a bounded H3 admission response before the
            // peer request is split or any ConsumerChunk body is read.
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::OwnerNotReady,
            );
            return request.reject_owner_not_ready().await;
        }
        Err(RelayError::RotationFreeze) => {
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::RotationFreeze,
            );
            return request.reject_rotation_freeze().await;
        }
        Err(RelayError::StreamLimit) => {
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::Capacity,
            );
            return request.reject_stream_limit().await;
        }
        // M6-C144 (review of #187): the owner lost the device's session after
        // the ingress resolved it here.  Nothing was dispatched, so the
        // ingress gets the retryable owner-not-ready refusal rather than a
        // closed exchange it must report as `unknown`, as for http-forward.
        Err(RelayError::DeviceOffline) => {
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::OwnerNotReady,
            );
            return request.reject_owner_not_ready().await;
        }
        Err(_) => return Err(PeerRuntimeError::Closed),
    };
    registration.claim_admission();
    let key = registration.key.clone();
    let diagnostic_context = PeerConsumerDiagnosticContext {
        tenant_id: key.tenant_id,
        device_id: key.device_id,
        session_id: key.session_id.clone(),
        epoch: key.epoch,
        service_id,
        request_id,
    };
    let stream_id = registration.stream_id;
    let operation_id = registration.operation_id.clone();
    let (mut send, mut recv) = request.split();
    // The guard carries the admission edge: if membership invalidation drops
    // this future before the loop below can classify the exit, the enqueued
    // cleanup still resolves the typed first cause from that edge.
    let mut cleanup = handle.echo_cleanup_guard(
        key.clone(),
        stream_id,
        operation_id.clone(),
        registration.place.take(),
        admission_context.clone(),
    );
    let registration = Arc::new(registration);
    let mut assembler = ConsumerRecordAssembler::new(STREAM_RECORD_LIMIT);
    let mut termination = PeerEchoTermination::Undetermined;
    let mut write_overload = false;
    // The owner bounds this stream by the consumer's absolute authorization
    // deadline itself; the forwarding relay's own timer is not relied upon.
    let expires_in = (consumer_expires_at - Utc::now())
        .to_std()
        .unwrap_or_default();
    let expires = tokio::time::sleep(expires_in);
    tokio::pin!(expires);
    // The receive direction stays serviced while an actor write is
    // outstanding, so a peer reset or membership cancellation arriving on it
    // cannot be suppressed by the parked send direction.  At most one peer
    // event read ahead of the parked write is retained here; it is replayed
    // by the loop below once the write resolves.  Beyond that single bounded
    // slot the transport's own flow control applies, exactly as before.
    let mut lookahead: PeerEchoLookahead<Option<PeerRecord>> = PeerEchoLookahead::Empty;
    let result: Result<(), PeerRuntimeError> = async {
        if let Err(error) = send.respond(StatusCode::OK).await {
            termination.observe_error(&error);
            let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
            handle.record_peer_consumer_diagnostic(
                &diagnostic_context,
                PeerConsumerDiagnosticRole::OwnerSend,
                outcome,
                h3_code,
            );
            return Err(error);
        }
        fault.mark(PeerOpenDiagnosticStage::Body);
        'peer: loop {
            tokio::select! {
                _ = &mut admission_cancelled => {
                    if admission_context.as_ref().is_some_and(|admission| {
                        admission.reason() == Some(crate::PeerInvalidationReason::TrustExpired)
                    }) {
                        termination.signal(PeerEchoSignal::MembershipExpired);
                    }
                    break;
                }
                _ = registration.closed.cancelled() => {
                    termination.signal(PeerEchoSignal::OwnerClosed);
                    break;
                }
                _ = &mut expires => {
                    // Authorization expiry ends the idle owner-side stream on
                    // the same graceful path as owner-initiated closure.
                    break;
                }
                inbound = async {
                    match lookahead.take() {
                        Some(inbound) => Ok(inbound),
                        None => recv.recv_message().await,
                    }
                } => {
                    let record = match inbound {
                        Ok(Some(record)) => record,
                        Ok(None) => {
                            handle.record_peer_consumer_diagnostic(
                                &diagnostic_context,
                                PeerConsumerDiagnosticRole::OwnerReceive,
                                PeerTransportDiagnosticOutcome::Closed,
                                None,
                            );
                            tracing::debug!(phase = "consumer_peer_stream_end", "consumer peer stream ended");
                            break;
                        }
                        Err(error) => {
                            termination.observe_error(&error);
                            let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
                            handle.record_peer_consumer_diagnostic(
                                &diagnostic_context,
                                PeerConsumerDiagnosticRole::OwnerReceive,
                                outcome,
                                h3_code,
                            );
                            return Err(error);
                        }
                    };
                    if record.kind() != PeerRecordKind::ConsumerChunk {
                        tracing::debug!(kind = ?record.kind(), phase = "consumer_peer_record_kind", "consumer peer record kind rejected");
                        break;
                    }
                    // Count the authenticated peer record synchronously before
                    // any bounded input parsing or application dispatch.
                    handle.record_consumer_chunk_read();
                    // The same shared decision as both public ingress paths:
                    // an over-limit prefix from a peer is rejected as soon as
                    // it is complete instead of being retained as an
                    // incomplete record.
                    if let Err(rejection) = assembler.push_owned(into_peer_record_body(record)) {
                        tracing::debug!(
                            rejection = ?rejection,
                            phase = rejection.phase(),
                            ingress = "owner_peer",
                            "consumer peer record rejected"
                        );
                        break;
                    }
                    loop {
                        let record = match assembler.next_record() {
                            Ok(Some(body)) => body,
                            Ok(None) => break,
                            Err(rejection) => {
                                tracing::debug!(
                                    rejection = ?rejection,
                                    phase = rejection.phase(),
                                    ingress = "owner_peer",
                                    "consumer peer record rejected"
                                );
                                break 'peer;
                            }
                        };
                        let body_len = record.body().len();
                        let write = handle.write_echo_record(&registration, record);
                        tokio::pin!(write);
                        // Keep the receive direction serviced while this
                        // write is outstanding.  A record or request end
                        // read ahead of the write is retained in the single
                        // lookahead slot and replayed after the response; a
                        // receive failure (peer reset or membership
                        // cancellation) ends the wait now instead of at the
                        // consumer's absolute deadline.  The transport idle
                        // timeout does not apply here: the ingress is
                        // legitimately silent while it waits for this parked
                        // response, so the read is bounded by the consumer's
                        // absolute deadline, the same instant `expires`
                        // observes.
                        let receive_deadline = expires.deadline();
                        let waited = loop {
                            let waited = tokio::select! {
                                _ = &mut admission_cancelled => {
                                    if admission_context.as_ref().is_some_and(|admission| {
                                        admission.reason() == Some(crate::PeerInvalidationReason::TrustExpired)
                                    }) {
                                        termination.signal(PeerEchoSignal::MembershipExpired);
                                        return Err(PeerRuntimeError::MembershipExpired);
                                    }
                                    return Err(PeerRuntimeError::Closed);
                                }
                                waited = write_until_closed_or_expired(
                                    write.as_mut(),
                                    &registration.closed,
                                    &mut expires,
                                    async {
                                        if lookahead.is_held() {
                                            std::future::pending::<()>().await;
                                        }
                                        recv.recv_message_until(receive_deadline).await
                                    },
                                ) => waited,
                            };
                            match waited {
                                BoundedStreamWrite::PeerEvent(Ok(inbound)) => {
                                    // The receive future above is parked
                                    // while the slot is held, so it is empty.
                                    if lookahead.hold(inbound).is_err() {
                                        return Err(PeerRuntimeError::Closed);
                                    }
                                }
                                other => break other,
                            }
                        };
                        // A write the actor ended before producing a response
                        // can be an OPEN refusal or an admitted QueueExhausted
                        // terminal.  End the loop so the corresponding coded
                        // close is sent to the ingress below (task row
                        // M6-C213).
                        if matches!(
                            waited,
                            BoundedStreamWrite::Completed(Err(_)) | BoundedStreamWrite::StreamClosed
                        )
                            && (registration.open_refusal().is_some()
                                || matches!(
                                    registration.terminal_reason(),
                                    Some(StreamTerminalCause::QueueExhausted)
                                ))
                        {
                            termination.signal(PeerEchoSignal::OwnerClosed);
                            break 'peer;
                        }
                        let response = match waited {
                            BoundedStreamWrite::Completed(Ok(response)) => response,
                            BoundedStreamWrite::Completed(Err(error)) => {
                                // This refusal does not close the actor registration.
                                // Keep membership and actor terminal evidence separate.
                                if pre_dispatch_echo_overload(&error) {
                                    write_overload = true;
                                    break 'peer;
                                }
                                tracing::debug!(
                                    error = ?error,
                                    body_len,
                                    phase = "consumer_actor_response",
                                    "consumer actor response failed"
                                );
                                return Err(PeerRuntimeError::Closed);
                            }
                            BoundedStreamWrite::StreamClosed => {
                                // The owner closed the stream while this
                                // record was outstanding.  Its outcome is
                                // unknown, exactly like a failed actor
                                // reply, so the same typed error applies.
                                termination.signal(PeerEchoSignal::OwnerClosed);
                                tracing::debug!(
                                    body_len,
                                    phase = "consumer_actor_stream_closed",
                                    "owner closed the stream while a record was outstanding"
                                );
                                return Err(PeerRuntimeError::Closed);
                            }
                            BoundedStreamWrite::Expired => {
                                tracing::debug!(
                                    body_len,
                                    phase = "consumer_actor_write_expired",
                                    "consumer authorization expired while a record was outstanding"
                                );
                                return Err(PeerRuntimeError::Closed);
                            }
                            BoundedStreamWrite::PeerEvent(Ok(_)) => {
                                unreachable!("read-ahead peer events are retained, not returned")
                            }
                            BoundedStreamWrite::PeerEvent(Err(error)) => {
                                // The receive direction failed while this
                                // record was outstanding.  The write's
                                // outcome is unknown, like a closed stream,
                                // but the receive failure is the typed first
                                // cause and is recorded as such.
                                termination.observe_error(&error);
                                let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
                                handle.record_peer_consumer_diagnostic(
                                    &diagnostic_context,
                                    PeerConsumerDiagnosticRole::OwnerReceive,
                                    outcome,
                                    h3_code,
                                );
                                tracing::debug!(
                                    error = ?error,
                                    body_len,
                                    phase = "consumer_actor_write_receive_failed",
                                    "peer receive direction failed while a record was outstanding"
                                );
                                return Err(error);
                            }
                        };
                        // The actor returns the complete length-prefixed echo record,
                        // exactly as it does for local consumer ingress.
                        if response.len() < 4 {
                            tracing::debug!(body_len, phase = "consumer_peer_response_length", "consumer actor response omitted length");
                            return Err(PeerRuntimeError::Closed);
                        }
                        let response_len = u32::from_be_bytes([response[0], response[1], response[2], response[3]]) as usize;
                        if response_len > MAX_BODY_BYTES.saturating_add(MAX_ECHO_CANARY_BYTES)
                            || response_len.saturating_add(4) != response.len()
                        {
                            tracing::debug!(
                                body_len,
                                response_len,
                                response_bytes = response.len(),
                                phase = "consumer_peer_response_limit",
                                "consumer actor response exceeded bounded length"
                            );
                            return Err(PeerRuntimeError::Closed);
                        }
                        for chunk in response.chunks(MAX_CONSUMER_PEER_BODY) {
                            if let Err(error) =
                                send.send_message(PeerRecordKind::ConsumerChunk, chunk).await
                            {
                                termination.observe_error(&error);
                                let (outcome, h3_code) =
                                    peer_consumer_diagnostic_outcome(&error);
                                handle.record_peer_consumer_diagnostic(
                                    &diagnostic_context,
                                    PeerConsumerDiagnosticRole::OwnerSend,
                                    outcome,
                                    h3_code,
                                );
                                return Err(error);
                            }
                        }
                    }
                }
            }
        }
        // Tell the ingress about a coded owner terminal before the request
        // ends.  A refused OPEN is still the pre-admission path; an admitted
        // QueueExhausted stream uses the same existing 1013 body as the local
        // adapter, so the peer record shape remains unchanged.
        if (termination.owner_closed() || write_overload)
            && let Some(body) = owner_consumer_close_record(
                registration.open_refusal(),
                registration.terminal_reason(),
                write_overload,
            )
            && let Err(error) = send.send_message(PeerRecordKind::Close, &body).await
        {
            termination.observe_error(&error);
            let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
            handle.record_peer_consumer_diagnostic(
                &diagnostic_context,
                PeerConsumerDiagnosticRole::OwnerSend,
                outcome,
                h3_code,
            );
            return Err(error);
        }
        Ok(())
    }
    .await;
    // Context-aware first cause, sampled at loop exit: the ingress relay
    // enforces the same signed trust deadline and may reset or end this
    // pooled stream before the owner's invalidation dispatcher runs.  The
    // admission edge's typed reason or its own passed monotonic deadline is
    // positive evidence of the earlier cause; a stream the actor closed
    // itself keeps the actor's recorded reason.
    if admission_context
        .as_ref()
        .is_some_and(|admission| admission.trust_expired())
    {
        termination.signal(PeerEchoSignal::MembershipExpiryInferred);
    }
    let result = match result {
        Ok(()) => match send.finish().await {
            Ok(()) => Ok(()),
            Err(error) => {
                if matches!(error, PeerRuntimeError::MembershipExpired) {
                    termination.signal(PeerEchoSignal::MembershipExpiryInferred);
                }
                let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
                handle.record_peer_consumer_diagnostic(
                    &diagnostic_context,
                    PeerConsumerDiagnosticRole::OwnerSend,
                    outcome,
                    h3_code,
                );
                Err(error)
            }
        },
        Err(error) => Err(error),
    };
    if let Err(error) = &result {
        // The tuple is recorded before the owner's stream registration is
        // closed so the fault outlives the owner state it describes.
        handle.record_peer_fault(fault, error);
        send.cancel();
        recv.cancel();
    }
    // E1-27: a stream whose forwarding peer has lost its admission -- for
    // any reason, not only expired trust -- is closed without the offer to
    // answer a later refresh on its merits.  Read from the edge itself.
    let peer_admission = if admission_context
        .as_ref()
        .is_some_and(crate::actor::peer_admission_lost)
    {
        crate::actor::PeerAdmissionAtClose::Cancelled
    } else {
        crate::actor::PeerAdmissionAtClose::LiveOrLocal
    };
    if matches!(
        timeout(
            Duration::from_secs(5),
            handle.close_forwarded_echo_stream(
                key,
                stream_id,
                operation_id,
                termination.terminal_cause(),
                peer_admission,
            ),
        )
        .await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
    result
}

#[cfg(test)]
mod route_tests {
    use super::{CallerRoute::*, supports_forwarded_operation};
    use crate::{
        ECHO_OPERATION, FS_SESSION_OPERATION, HTTP_CONNECT_OPERATION, HTTP_FORWARD_OPERATION,
    };

    #[test]
    fn a_peer_cannot_select_a_different_route_to_authorize_its_operation() {
        for (route, upgraded, operation, allowed) in [
            (Unary, false, ECHO_OPERATION, true),
            (Streaming, true, ECHO_OPERATION, true),
            (Unary, true, ECHO_OPERATION, false),
            (Streaming, false, ECHO_OPERATION, false),
            (WebSocketUpgrade, true, FS_SESSION_OPERATION, true),
            (Files, false, FS_SESSION_OPERATION, false),
            (Streaming, true, FS_SESSION_OPERATION, false),
            (WebSocketUpgrade, true, ECHO_OPERATION, false),
            (HttpForward, false, HTTP_FORWARD_OPERATION, true),
            (ExitGroup, true, HTTP_FORWARD_OPERATION, true),
            (HttpForward, false, HTTP_CONNECT_OPERATION, true),
            (ExitGroup, true, HTTP_CONNECT_OPERATION, false),
            (Discovery, false, HTTP_FORWARD_OPERATION, false),
            (PeerForwarded, false, HTTP_FORWARD_OPERATION, false),
        ] {
            assert_eq!(
                supports_forwarded_operation(route, upgraded, operation),
                allowed,
                "{route:?}, upgraded={upgraded}, {operation}"
            );
        }
    }
}
