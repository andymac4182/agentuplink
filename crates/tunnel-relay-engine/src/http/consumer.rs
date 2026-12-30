use super::*;

pub(super) async fn echo(
    State(state): State<HttpState>,
    connection: Connection,
    headers: HeaderMap,
    extensions: CallerRequestExtensions,
    Path((device, service)): Path<(String, String)>,
    request: Request,
) -> Response {
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    let (caller, permit) = match enter(
        &state,
        &headers,
        connection.as_deref(),
        CallerRoute::Unary,
        crate::ECHO_OPERATION,
        "echo",
        &extensions,
    )
    .await
    {
        Ok(entered) => entered,
        Err(response) => return response,
    };
    // What a running call needs is large, and a waiting one does without it.
    let target = (device, service);
    Box::pin(echo_with_place(state, target, request, caller, permit)).await
}

pub(super) async fn echo_with_place(
    state: HttpState,
    (device, service): (String, String),
    request: Request,
    caller: VerifiedCaller,
    _permit: OwnedSemaphorePermit,
) -> Response {
    let verified_caller = caller.clone();
    if state.catalog.is_none() {
        return catalog_missing_response();
    }
    let validated = match resolve_for_scope(
        &state,
        caller,
        CallerRoute::Unary,
        crate::ECHO_OPERATION,
        "echo",
    )
    .await
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    let device_id = match parse_uuid(&device) {
        Ok(value) => value,
        Err(()) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "not found",
                "not_dispatched",
            );
        }
    };
    let (service_id, mut grant) =
        match service_and_grant(&state, &validated.consumer, device_id, &service).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    if grant.valid_until <= Utc::now() || !grant.permissions.allows(crate::ECHO_OPERATION) {
        log_consumer_grant_refusal("echo", &validated.consumer, device_id, Some(service_id));
        return error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "echo is not authorized",
            "not_dispatched",
        );
    }
    // The relay-global permit above is already held; this second, tenant-scoped
    // reservation is what stops one owner scope from holding every permit for
    // the whole round trip.  It is taken only once the authenticated catalog
    // identity fixes the scope, and it is released on drop, so an abandoned or
    // cancelled request cannot leak it.
    let Some(_scope_permit) = state
        .scoped_admission
        .try_acquire(
            OwnerScope::new(grant.tenant_id, device_id),
            validated.consumer.principal_id,
        )
        .await
    else {
        return admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS);
    };
    let body = match timeout(
        Duration::from_secs(10),
        to_bytes(
            request.into_body(),
            state.limits.max_body_bytes.min(MAX_BODY_BYTES),
        ),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "BODY_LIMIT",
                "request body exceeds the echo limit or is incomplete",
                "not_dispatched",
            );
        }
        Err(_) => {
            return error_response(
                StatusCode::REQUEST_TIMEOUT,
                "BODY_TIMEOUT",
                "request body deadline exceeded",
                "not_dispatched",
            );
        }
    };
    if validated.expires_at <= Utc::now() {
        return refused_consumer_token_response("consumer token expired before dispatch");
    }
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    grant.valid_until = grant.valid_until.min(validated.expires_at);
    if let Some(peer) = state.peer.clone() {
        let scope = OwnerScope::new(grant.tenant_id, device_id);
        // One bounded stage/cause tuple per dispatch attempt.  The observer
        // starts unrouted and gains the owner identity once selected, so a
        // routing fault and an owner fault carry exactly the identifiers the
        // relay had at that stage.
        let mut fault = PeerFaultObserver::new(
            PeerFaultRole::Ingress,
            PeerFaultContext::unrouted(grant.tenant_id, device_id, Some(service_id)),
        );
        match consumer_route(&state, &peer, scope, None).await {
            Ok(route @ OwnerRoute::Remote { .. }) => {
                let request_id = Uuid::new_v4().to_string();
                fault.set_context(PeerFaultContext::for_owner(
                    route.owner_token(),
                    Some(service_id),
                    Some(request_id.clone()),
                ));
                let destination = Destination::new(route.owner_token().clone(), service_id);
                let forwarded = match ForwardedCallerContext::new(
                    verified_caller.clone(),
                    route.owner_token().clone(),
                ) {
                    Ok(value) => value,
                    Err(_) => {
                        // The token was already accepted above; only
                        // re-framing it for the owner failed.  Same text
                        // as every other refused token (M6-C53).
                        return refused_consumer_token_response(CONSUMER_TOKEN_REFUSED);
                    }
                };
                let envelope = RequestEnvelope::new(
                    InternalRoute::ConsumerStreams,
                    request_id.clone(),
                    peer.source().clone(),
                    destination,
                    20_000,
                    None,
                    InternalRequest::ConsumerStreams(
                        tunnel_cluster::envelope::ConsumerStreamsRequest {
                            stream_id: request_id,
                            required_scope: crate::ECHO_OPERATION.to_owned(),
                            public_route: CallerRoute::Unary,
                            is_upgrade: false,
                            caller: forwarded,
                            bytes: Vec::new(),
                        },
                    ),
                );
                match peer
                    .forward_unary_with_diagnostics(&route, envelope, &body, fault.diagnostic())
                    .await
                {
                    Ok(bytes) => {
                        return (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/octet-stream")],
                            bytes,
                        )
                            .into_response();
                    }
                    Err(error) => {
                        state.handle.record_peer_fault(&fault, &error);
                        return peer_failure_response(error);
                    }
                }
            }
            Ok(OwnerRoute::Local { .. }) => {}
            Err(error) => {
                state.handle.record_peer_fault(&fault, &error);
                return peer_failure_response(error);
            }
        }
    }
    let result = timeout(
        state.limits.operation_timeout,
        state.handle.dispatch_echo(
            validated.consumer,
            device_id,
            service_id,
            grant,
            body.to_vec(),
            validated.expires_at,
        ),
    )
    .await;
    match result {
        Ok(Ok(EchoOutcome::Success(bytes))) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            bytes,
        )
            .into_response(),
        Ok(Ok(EchoOutcome::Failure { code, execution })) => echo_failure_response(code, execution),
        Ok(Err(_)) => failure_outcome("REVERSE_CHANNEL_UNAVAILABLE", "not_dispatched"),
        Err(_) => failure_outcome("REVERSE_CHANNEL_INTERRUPTED", "unknown"),
    }
}

pub(super) struct RemoteConsumerAdmission {
    pub(super) request_id: String,
    pub(super) send: Option<PeerExchangeSend>,
    pub(super) recv: Option<PeerExchangeRecv>,
}

impl RemoteConsumerAdmission {
    pub(super) fn new(request_id: String, send: PeerExchangeSend, recv: PeerExchangeRecv) -> Self {
        Self {
            request_id,
            send: Some(send),
            recv: Some(recv),
        }
    }

    pub(super) fn into_parts(mut self) -> (String, PeerExchangeSend, PeerExchangeRecv) {
        (
            std::mem::take(&mut self.request_id),
            self.send.take().expect("peer admission send half present"),
            self.recv.take().expect("peer admission recv half present"),
        )
    }

    pub(super) async fn accept_response(
        &mut self,
    ) -> Result<axum::http::Response<()>, PeerRuntimeError> {
        self.recv
            .as_mut()
            .expect("peer admission response half present")
            .accept_response()
            .await
    }
}

impl Drop for RemoteConsumerAdmission {
    fn drop(&mut self) {
        if let Some(send) = self.send.as_mut() {
            send.cancel();
        }
        if let Some(recv) = self.recv.as_mut() {
            recv.cancel();
        }
    }
}

// The ingress chooses the operation and wire profile together.
#[derive(Clone, Copy)]
pub(super) enum StreamProfile {
    Echo,
    Filesystem { revision: u64 },
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn open_remote_consumer_admission(
    peer: &PeerRuntime,
    route: &OwnerRoute,
    service_id: Uuid,
    verified_caller: &VerifiedCaller,
    public_route: CallerRoute,
    is_upgrade: bool,
    profile: StreamProfile,
    request_id: String,
    peer_admission_barrier: Option<(&PeerAdmissionBarrier, PeerAdmissionScope)>,
    peer_admission_budget: Duration,
    diagnostic: &PeerOpenDiagnostic,
) -> Result<RemoteConsumerAdmission, PeerRuntimeError> {
    let (operation, bytes) = match profile {
        StreamProfile::Echo => (crate::ECHO_OPERATION, Vec::new()),
        StreamProfile::Filesystem { revision } => (
            crate::FS_SESSION_OPERATION,
            tunnel_cluster::envelope::FilesystemStreamProfile {
                grant_revision: revision,
            }
            .encode(),
        ),
    };
    let destination = Destination::new(route.owner_token().clone(), service_id);
    let caller = ForwardedCallerContext::new(verified_caller.clone(), route.owner_token().clone())
        .map_err(|_| PeerRuntimeError::PeerIdentityMismatch)?;
    let envelope = RequestEnvelope::new(
        InternalRoute::ConsumerStreams,
        request_id.clone(),
        peer.source().clone(),
        destination,
        20_000,
        None,
        InternalRequest::ConsumerStreams(tunnel_cluster::envelope::ConsumerStreamsRequest {
            stream_id: request_id.clone(),
            required_scope: operation.to_owned(),
            public_route,
            is_upgrade,
            caller,
            bytes,
        }),
    );
    let exchange = if let Some((barrier, scope)) = peer_admission_barrier {
        peer.open_with_admission_barrier(
            route,
            envelope,
            barrier,
            scope,
            peer_admission_budget,
            Some(diagnostic),
        )
        .await?
    } else {
        peer.open_with_diagnostics(route, envelope, diagnostic, false)
            .await?
    };
    let (send, recv) = exchange.split();
    let mut admission = RemoteConsumerAdmission::new(request_id, send, recv);
    diagnostic.mark(PeerOpenDiagnosticStage::Head);
    let response = admission.accept_response().await?;
    if matches!(profile, StreamProfile::Filesystem { .. }) && !fs::peer::accepted(&response) {
        return Err(PeerRuntimeError::Closed);
    }
    Ok(admission)
}

pub(super) async fn admit_local_consumer_stream(
    handle: &RelayHandle,
    consumer: tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    grant: tunnel_catalog::GrantSnapshot,
    consumer_expires_at: chrono::DateTime<Utc>,
) -> Result<(ConsumerStreamRegistration, TerminalCleanupGuard), Response> {
    let mut registration = handle
        .open_echo_stream(consumer, device_id, service_id, grant, consumer_expires_at)
        .await
        .map_err(|error| local_consumer_admission_response("stream", error))?;
    let cleanup = handle.echo_cleanup_guard(
        registration.key.clone(),
        registration.stream_id,
        registration.operation_id.clone(),
        registration.place.take(),
        None,
    );
    Ok((registration, cleanup))
}

/// Re-read the authoritative complete owner token after admission has
/// succeeded and immediately before the public WebSocket 101 response is
/// constructed.  Route observations are intentionally not sufficient here:
/// a replacement session may have committed while the authenticated peer
/// admission was waiting at the upgrade barrier.  A changed, missing, or
/// unreadable claim fails closed as a bounded pre-admission retry result.
pub(super) async fn revalidate_owner_before_upgrade(
    catalog: &SharedCatalog,
    route: &OwnerRoute,
    budget: Duration,
) -> Result<(), PeerRuntimeError> {
    let owner = timeout(
        budget,
        catalog.current_owner(
            route.owner_token().tenant_id,
            route.owner_token().device_id,
            Utc::now(),
        ),
    )
    .await
    .map_err(|_| PeerRuntimeError::OwnerNotReady {
        retry_after_ms: OWNER_NOT_READY_RETRY_AFTER_MS,
    })?
    .map_err(|_| PeerRuntimeError::OwnerNotReady {
        retry_after_ms: OWNER_NOT_READY_RETRY_AFTER_MS,
    })?;
    if owner
        .as_ref()
        .is_none_or(|claim| claim.token != *route.owner_token())
    {
        return Err(PeerRuntimeError::OwnerNotReady {
            retry_after_ms: OWNER_NOT_READY_RETRY_AFTER_MS,
        });
    }
    Ok(())
}

pub(super) async fn echo_stream(
    State(state): State<HttpState>,
    connection: Connection,
    headers: HeaderMap,
    extensions: CallerRequestExtensions,
    Path((device, service)): Path<(String, String)>,
    upgrade: WebSocketUpgrade,
) -> Response {
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    if !subprotocol_offered(&headers, ECHO_STREAM_SUBPROTOCOL) {
        return error_response(
            StatusCode::UPGRADE_REQUIRED,
            "SUBPROTOCOL_REQUIRED",
            "consumer stream subprotocol is required",
            "not_dispatched",
        );
    }
    let (caller, permit) = match enter(
        &state,
        &headers,
        connection.as_deref(),
        CallerRoute::Streaming,
        crate::ECHO_OPERATION,
        "stream",
        &extensions,
    )
    .await
    {
        Ok(entered) => entered,
        Err(response) => return response,
    };
    let target = (device, service);
    Box::pin(echo_stream_with_place(
        state, target, upgrade, caller, permit,
    ))
    .await
}

pub(super) async fn echo_stream_with_place(
    state: HttpState,
    (device, service): (String, String),
    upgrade: WebSocketUpgrade,
    caller: VerifiedCaller,
    permit: OwnedSemaphorePermit,
) -> Response {
    let verified_caller = caller.clone();
    if state.catalog.is_none() {
        return catalog_missing_response();
    }
    let validated = match resolve_for_scope(
        &state,
        caller,
        CallerRoute::Streaming,
        crate::ECHO_OPERATION,
        "stream",
    )
    .await
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    let device_id = match parse_uuid(&device) {
        Ok(value) => value,
        Err(()) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "not found",
                "not_dispatched",
            );
        }
    };
    let (service_id, mut grant) =
        match service_and_grant(&state, &validated.consumer, device_id, &service).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    if !grant.permissions.allows(crate::ECHO_OPERATION)
        || grant.valid_until <= Utc::now()
        || validated.expires_at <= Utc::now()
    {
        log_consumer_grant_refusal("stream", &validated.consumer, device_id, Some(service_id));
        return error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "echo stream is not authorized",
            "not_dispatched",
        );
    }
    grant.valid_until = grant.valid_until.min(validated.expires_at);
    // Layered under the relay-global permit taken above: the public stream is
    // long-lived, so without a tenant-scoped bound one owner scope's streams
    // refuse every other tenant's public request.  The guard travels into the
    // upgrade closure below and is released on drop, so an abandoned upgrade,
    // a failed peer admission and a normal close all release it exactly once.
    let Some(scope_permit) = state
        .scoped_admission
        .try_acquire(
            OwnerScope::new(grant.tenant_id, device_id),
            validated.consumer.principal_id,
        )
        .await
    else {
        return admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS);
    };
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    let handle = state.handle.clone();
    let consumer = validated.consumer;
    let consumer_expires_at = validated.expires_at;
    let dispatch_peer = state.peer.clone();
    let mut selected_route = None;
    let mut remote = None;
    let mut fault = PeerFaultObserver::new(
        PeerFaultRole::Ingress,
        PeerFaultContext::unrouted(grant.tenant_id, device_id, Some(service_id)),
    );
    if let Some(peer) = state.peer.clone() {
        let scope = OwnerScope::new(grant.tenant_id, device_id);
        match consumer_route(&state, &peer, scope, None).await {
            Ok(route @ OwnerRoute::Remote { .. }) => {
                let request_id = Uuid::new_v4().to_string();
                fault.set_context(PeerFaultContext::for_owner(
                    route.owner_token(),
                    Some(service_id),
                    Some(request_id.clone()),
                ));
                let peer_admission_barrier =
                    if let Some(barrier) = state.peer_admission_barrier.as_ref() {
                        let scope = match PeerAdmissionScope::from_route(&route, service_id) {
                            Some(scope) => scope,
                            None => {
                                let error = PeerRuntimeError::PeerIdentityMismatch;
                                handle.record_peer_fault(&fault, &error);
                                return peer_failure_response(error);
                            }
                        };
                        Some((barrier.as_ref(), scope))
                    } else {
                        None
                    };
                // The public WebSocket is not upgraded until this authenticated
                // peer admission completes.  Retain the same request identity
                // on a typed planned-drain failure so the bounded diagnostic
                // survives this pre-upgrade boundary; no payload or transport
                // text crosses the snapshot boundary.
                let admission = match timeout(
                    state.limits.operation_timeout,
                    open_remote_consumer_admission(
                        &peer,
                        &route,
                        service_id,
                        &verified_caller,
                        CallerRoute::Streaming,
                        true,
                        StreamProfile::Echo,
                        request_id.clone(),
                        peer_admission_barrier,
                        state.limits.operation_timeout,
                        fault.diagnostic(),
                    ),
                )
                .await
                {
                    Ok(result) => match result {
                        Ok(admission) => admission,
                        Err(error) => {
                            if matches!(
                                &error,
                                PeerRuntimeError::Transport(PeerTransportError::GoAway)
                            ) {
                                let owner = route.owner_token();
                                handle.record_peer_consumer_diagnostic(
                                    &PeerConsumerDiagnosticContext {
                                        tenant_id: owner.tenant_id,
                                        device_id: owner.device_id,
                                        session_id: owner.session_id.clone(),
                                        epoch: owner.epoch,
                                        service_id,
                                        request_id: request_id.clone(),
                                    },
                                    PeerConsumerDiagnosticRole::IngressSend,
                                    PeerTransportDiagnosticOutcome::GoAway,
                                    None,
                                );
                            }
                            handle.record_peer_fault(&fault, &error);
                            return peer_failure_response(error);
                        }
                    },
                    Err(_) => {
                        // The relay's own operation deadline elapsed; the
                        // observer still reports the exact stage reached.
                        handle.record_peer_fault_tuple(
                            &fault,
                            fault.stage(),
                            PeerFaultCause::Deadline,
                        );
                        return peer_failure_response(PeerRuntimeError::Closed);
                    }
                };
                selected_route = Some(route.clone());
                remote = Some((route, admission));
            }
            Ok(route @ OwnerRoute::Local { .. }) => {
                selected_route = Some(route);
            }
            Err(error) => {
                handle.record_peer_fault(&fault, &error);
                return peer_failure_response(error);
            }
        }
    }
    let local = if remote.is_none() {
        Some(
            match timeout(
                state.limits.operation_timeout,
                admit_local_consumer_stream(
                    &handle,
                    consumer,
                    device_id,
                    service_id,
                    grant,
                    consumer_expires_at,
                ),
            )
            .await
            {
                Ok(result) => match result {
                    Ok(admission) => admission,
                    Err(response) => return response,
                },
                Err(_) => {
                    return error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "REVERSE_CHANNEL_INTERRUPTED",
                        "reverse channel admission timed out",
                        "unknown",
                    );
                }
            },
        )
    } else {
        None
    };
    if let Some(barrier) = state.consumer_upgrade_barrier.as_ref() {
        barrier
            .wait_before_upgrade(state.limits.operation_timeout)
            .await;
    }
    if let Some(route) = selected_route.as_ref()
        && let Some(catalog) = state.catalog.as_ref()
        && let Err(error) =
            revalidate_owner_before_upgrade(catalog, route, state.limits.operation_timeout).await
    {
        if matches!(route, OwnerRoute::Remote { .. }) {
            fault.mark(PeerOpenDiagnosticStage::Lease);
            handle.record_peer_fault(&fault, &error);
        }
        return peer_failure_response(error);
    }
    upgrade
        .protocols([ECHO_STREAM_SUBPROTOCOL])
        .read_buffer_size(CONSUMER_WS_READ_BYTES)
        .max_message_size(MAX_BODY_BYTES.saturating_add(4))
        .max_frame_size(MAX_BODY_BYTES.saturating_add(4))
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_ECHO_WRITE_BYTES)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            let _scope_permit = scope_permit;
            if dispatch_peer.as_ref().is_some_and(|peer| !peer.is_ready()) {
                let mut socket = socket;
                let _ = send_socket(&mut socket, Message::Close(None)).await;
                return;
            }
            if let Some((route, admission)) = remote {
                handle_remote_consumer_stream(
                    socket,
                    RelayHandle::clone(&handle),
                    route,
                    service_id,
                    consumer_expires_at,
                    admission,
                )
                .await;
            } else if let Some((registration, cleanup)) = local {
                registration.claim_admission();
                handle_consumer_stream(
                    socket,
                    RelayHandle::clone(&handle),
                    registration,
                    cleanup,
                    device_id,
                    service_id,
                    consumer_expires_at,
                )
                .await;
            }
        })
        .into_response()
}

pub(super) async fn handle_consumer_stream(
    mut socket: WebSocket,
    handle: RelayHandle,
    registration: ConsumerStreamRegistration,
    mut cleanup: TerminalCleanupGuard,
    device_id: Uuid,
    service_id: Uuid,
    consumer_expires_at: chrono::DateTime<Utc>,
) {
    let key = registration.key.clone();
    let stream_id = registration.stream_id;
    let operation_id = registration.operation_id.clone();
    let mut assembler = ConsumerRecordAssembler::new(STREAM_RECORD_LIMIT);
    // The typed first cause this handler can prove for itself.  Only the
    // relay's own physical response-write deadline is established here; every
    // other exit stays unclassified so the actor's own close site keeps
    // whatever it can prove.
    let mut terminal_cause: Option<StreamTerminalCause> = None;
    // EC-061: the bounded closure cause for this adapter.  It is distinct
    // from `terminal_cause` above, which is the stream's typed terminal
    // classification carried to the actor's close site and can stay `None`;
    // this one always names the structural reason the adapter loop stopped.
    // It is observational: no exit decision below reads it.
    // Deliberately uninitialised: every exit from the loop below assigns a
    // cause before it breaks, and leaving this without a default makes the
    // compiler prove that rather than a comment claim it.  A new exit path
    // that forgets to name its cause fails to compile.
    let closure_cause: TaskClosureCause;
    let expires_in = (consumer_expires_at - Utc::now())
        .to_std()
        .unwrap_or_default();
    let expires = tokio::time::sleep(expires_in);
    tokio::pin!(expires);
    'connection: loop {
        let message = tokio::select! {
            biased;
            _ = registration.closed.cancelled() => { closure_cause = TaskClosureCause::StreamClosed; break; }
            _ = &mut expires => { closure_cause = TaskClosureCause::Expired; break; }
            message = socket.next() => message,
        };
        let Some(message) = message else {
            closure_cause = TaskClosureCause::PeerClosed;
            break;
        };
        let message = match message {
            Ok(message) => message,
            Err(_) => {
                closure_cause = TaskClosureCause::PeerClosed;
                break;
            }
        };
        match message {
            Message::Binary(bytes) => {
                // The shared bounded decision: the input window is checked
                // before any copy and an over-limit prefix is rejected as soon
                // as it is complete, even without a body.
                if let Err(rejection) = assembler.push(&bytes) {
                    tracing::debug!(
                        rejection = ?rejection,
                        phase = rejection.phase(),
                        ingress = "local",
                        "consumer record rejected"
                    );
                    closure_cause = TaskClosureCause::ProtocolError;
                    break 'connection;
                }
                loop {
                    let body = match assembler.next_body() {
                        Ok(Some(body)) => body,
                        Ok(None) => break,
                        Err(rejection) => {
                            tracing::debug!(
                                rejection = ?rejection,
                                phase = rejection.phase(),
                                ingress = "local",
                                "consumer record rejected"
                            );
                            closure_cause = TaskClosureCause::ProtocolError;
                            break 'connection;
                        }
                    };
                    // The write stays inside the same closure/deadline scope
                    // as the read loop: a parked record cannot hold this
                    // stream past its absolute authorization deadline or past
                    // the owner closing it.
                    // The public WebSocket has no peer receive direction to
                    // service while the write is outstanding.
                    let write = handle.write_echo_stream(
                        key.clone(),
                        stream_id,
                        operation_id.clone(),
                        body,
                    );
                    tokio::pin!(write);
                    let result = match write_until_closed_or_expired(
                        write.as_mut(),
                        &registration.closed,
                        &mut expires,
                        std::future::pending::<std::convert::Infallible>(),
                    )
                    .await
                    {
                        BoundedStreamWrite::Completed(result) => result,
                        BoundedStreamWrite::StreamClosed => {
                            closure_cause = TaskClosureCause::StreamClosed;
                            break 'connection;
                        }
                        BoundedStreamWrite::Expired => {
                            closure_cause = TaskClosureCause::Expired;
                            break 'connection;
                        }
                        BoundedStreamWrite::PeerEvent(never) => match never {},
                    };
                    let Ok(response) = result else {
                        closure_cause = TaskClosureCause::StreamFailed;
                        break 'connection;
                    };
                    if response.len() < 4 {
                        closure_cause = TaskClosureCause::StreamFailed;
                        break 'connection;
                    }
                    let response_len =
                        u32::from_be_bytes([response[0], response[1], response[2], response[3]])
                            as usize;
                    if response_len > MAX_BODY_BYTES.saturating_add(MAX_ECHO_CANARY_BYTES)
                        || response_len.saturating_add(4) != response.len()
                    {
                        closure_cause = TaskClosureCause::StreamFailed;
                        break 'connection;
                    }
                    let outcome =
                        send_socket_outcome(&mut socket, Message::Binary(response.into())).await;
                    if outcome.is_timed_out() {
                        let _ = handle
                            .record_consumer_response_timeout(ConsumerWriteScope::new(
                                device_id,
                                service_id,
                                ConsumerIngressKind::Local,
                            ))
                            .await;
                    }
                    // The stall itself is the proof, taken from the same
                    // outcome the bounded diagnostic already counts. The
                    // first such outcome wins; nothing about the loop's exit
                    // decision below changes.
                    if terminal_cause.is_none() {
                        terminal_cause = outcome.terminal_cause();
                    }
                    if !outcome.is_sent() {
                        closure_cause = TaskClosureCause::WriteFailed;
                        break 'connection;
                    }
                }
            }
            Message::Ping(payload) => {
                if !send_socket(&mut socket, Message::Pong(payload)).await {
                    closure_cause = TaskClosureCause::WriteFailed;
                    break;
                }
            }
            Message::Close(_) => {
                // Tungstenite queues the peer's close reply while reading.
                // Flush it before dropping the upgraded TLS connection.
                let _ = timeout(Duration::from_secs(5), socket.flush()).await;
                closure_cause = TaskClosureCause::PeerClosed;
                break;
            }
            Message::Pong(_) => {}
            Message::Text(_) => {
                closure_cause = TaskClosureCause::UnexpectedMessage;
                break;
            }
        }
    }
    let _ = send_socket(
        &mut socket,
        consumer_stream_close(registration.open_refusal(), registration.terminal_reason()),
    )
    .await;
    finish_consumer_task(
        &handle,
        key,
        stream_id,
        operation_id,
        terminal_cause,
        closure_cause,
        &mut cleanup,
    )
    .await;
}

/// The WebSocket close code of a local echo stream whose OPEN the connector
/// refused during a scheduled rotation freeze: 1013, Try Again Later.
pub(crate) const ROTATION_FREEZE_STREAM_CLOSE_CODE: u16 = 1013;

/// The WebSocket close code of a stream whose OPEN the device refused for a
/// reason other than a freeze or its capacity (`DEVICE_REJECTED`): 1011
/// (task row M6-C215).  In the filesystem contract 1011 reads `SESSION_LOST`,
/// the session ending without a verdict about effects; 1008 would read as an
/// expired or revoked credential, which a device refusal is not.
pub(crate) const DEVICE_REJECTED_STREAM_CLOSE_CODE: u16 = 1011;

/// The coded close for a stream whose OPEN the connector refused (task rows
/// M6-C210 and M6-C215), from the consumer-facing refusal code the actor
/// published (`connector_open_refusal_code`): `ROTATION_FREEZE` and
/// `RESOURCE_EXHAUSTED` close 1013 (Try Again Later, retryable), and
/// `DEVICE_REJECTED` closes 1011.  The reason is the code itself.  The 101
/// (or, forwarded, the peer's 200) precedes the connector's admission, so a
/// refusal can only be told in the close.  Nothing ran: the relay never
/// sends a record before OPENED.  Shared by the echo stream, the filesystem
/// session and the forwarded echo stream's peer `Close` record (M6-C213).
pub(crate) fn open_refusal_close(open_refusal: Option<&str>) -> Option<(u16, &'static str)> {
    match open_refusal? {
        crate::actor::ROTATION_FREEZE_ECHO_CODE => Some((
            ROTATION_FREEZE_STREAM_CLOSE_CODE,
            crate::actor::ROTATION_FREEZE_ECHO_CODE,
        )),
        "RESOURCE_EXHAUSTED" => Some((ROTATION_FREEZE_STREAM_CLOSE_CODE, "RESOURCE_EXHAUSTED")),
        "DEVICE_REJECTED" | crate::actor::OFFER_EXPIRED_CODE => {
            Some((DEVICE_REJECTED_STREAM_CLOSE_CODE, "DEVICE_REJECTED"))
        }
        _ => None,
    }
}

/// The body of the peer `Close` record an owner sends the ingress for a
/// forwarded echo stream whose OPEN the connector refused (task row
/// M6-C213): the two-byte close code and the reason, as the record kind
/// defines it.
pub(super) fn open_refusal_close_record(open_refusal: Option<&str>) -> Option<Vec<u8>> {
    let (code, reason) = open_refusal_close(open_refusal)?;
    let mut body = code.to_be_bytes().to_vec();
    body.extend_from_slice(reason.as_bytes());
    Some(body)
}

/// The owner-side peer `Close` body for a public echo stream.  A connector
/// refusal remains the pre-admission result and wins first.  An admitted
/// stream that the actor closed for valid DATA overload uses the same existing
/// 1013/`RESOURCE_EXHAUSTED` body; the peer record kind and body shape do not
/// change, and the ingress still emits only the public close frame.
pub(super) fn owner_consumer_close_record(
    open_refusal: Option<&str>,
    terminal_reason: Option<StreamTerminalCause>,
) -> Option<Vec<u8>> {
    if let Some(body) = open_refusal_close_record(open_refusal) {
        return Some(body);
    }
    if matches!(terminal_reason, Some(StreamTerminalCause::QueueExhausted)) {
        open_refusal_close_record(Some("RESOURCE_EXHAUSTED"))
    } else {
        None
    }
}

/// The coded close an ingress sends its consumer for a peer `Close` record
/// from the owner (task row M6-C213).  Only the exact bounded public close
/// bodies used for a refused OPEN or an admitted `QueueExhausted` terminal
/// ([`open_refusal_close`]) are carried; any other body keeps the codeless
/// close the ingress sent before M6-C213.
pub(super) fn forwarded_refusal_close(body: &[u8]) -> Option<CloseFrame> {
    let (code, reason) = body.split_first_chunk::<2>()?;
    let code = u16::from_be_bytes(*code);
    let reason = std::str::from_utf8(reason).ok()?;
    let (expected_code, expected_reason) = open_refusal_close(Some(reason))?;
    (code == expected_code).then(|| CloseFrame {
        code,
        reason: expected_reason.into(),
    })
}

/// The close a local consumer echo stream ends with (task rows M6-C210,
/// M6-C215 and M4-47).  An OPEN the connector refused never ran anything, and
/// the stream closes with the refusal's code ([`open_refusal_close`]); a freeze
/// refusal is counted under route `stream`.  An admitted QueueExhausted stream
/// uses 1013 `RESOURCE_EXHAUSTED` from its separate terminal latch.  Every
/// other end keeps the codeless close.
pub(super) fn consumer_stream_close(
    open_refusal: Option<&'static str>,
    terminal_reason: Option<StreamTerminalCause>,
) -> Message {
    let close = open_refusal_close(open_refusal).or_else(|| {
        matches!(terminal_reason, Some(StreamTerminalCause::QueueExhausted))
            .then_some((ROTATION_FREEZE_STREAM_CLOSE_CODE, "RESOURCE_EXHAUSTED"))
    });
    let Some((code, reason)) = close else {
        return Message::Close(None);
    };
    if open_refusal == Some(crate::actor::ROTATION_FREEZE_ECHO_CODE) {
        crate::metrics::count_local_rotation_freeze("stream");
    }
    Message::Close(Some(CloseFrame {
        code,
        reason: reason.into(),
    }))
}

/// EC-061: the single exit of the public consumer stream adapter.
///
/// The closure tuple is recorded before the close command is sent, so it is
/// strictly below the `ConsumerStream` unregister tombstone the actor stamps
/// at the first terminal transition inside `close_echo_stream_with_cause`,
/// where this stream's owner-side registration is actually released.
///
/// `terminal_cause` and the closure cause are deliberately separate.  The
/// first is the stream's typed terminal classification and is allowed to stay
/// `None` so the actor's own close site keeps whatever it can prove; the
/// second always names why this adapter stopped.  Neither is read by any exit
/// decision, and recording performs no I/O and enters no mailbox.
#[allow(clippy::too_many_arguments)]
pub(super) async fn finish_consumer_task(
    handle: &RelayHandle,
    key: SessionKey,
    stream_id: u64,
    operation_id: String,
    terminal_cause: Option<StreamTerminalCause>,
    closure_cause: TaskClosureCause,
    cleanup: &mut TerminalCleanupGuard,
) {
    handle.record_task_closure(
        &TaskClosureScope {
            tenant_id: key.tenant_id,
            device_id: key.device_id,
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            stream_id: Some(stream_id),
        },
        TaskClosureStage::ConsumerStream,
        closure_cause,
    );
    if matches!(
        timeout(
            Duration::from_secs(5),
            handle.close_echo_stream_with_cause(key, stream_id, operation_id, terminal_cause),
        )
        .await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
}

/// Which side the forwarded consumer loop polls first on its next turn.  It
/// alternates every turn so neither direction can starve the other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RemoteConsumerTurn {
    Remote,
    Local,
}

impl RemoteConsumerTurn {
    pub(super) const fn flipped(self) -> Self {
        match self {
            Self::Remote => Self::Local,
            Self::Local => Self::Remote,
        }
    }
}

/// How the forwarded consumer loop ended.
#[derive(Debug, PartialEq)]
pub(super) struct RemoteConsumerEnd {
    /// Whether the request pump already ran to completion inside the loop;
    /// otherwise it is stopped and awaited after it.
    pub(super) forwarder_finished: bool,
    pub(super) close: RemoteConsumerClose,
}

/// A cancelled WebSocket send may have queued a partial response. In that
/// case dropping the socket is the only way to avoid flushing data after
/// authorization expires. Otherwise a payload-free close is safe on expiry.
#[derive(Debug, PartialEq)]
pub(super) enum RemoteConsumerClose {
    Send(Option<CloseFrame>),
    Drop,
}

/// The phase of the forwarded consumer loop.  Each live phase is one shape of
/// the loop's `select!`.
#[derive(Debug, PartialEq)]
pub(super) enum RemoteConsumerPhase {
    /// No public frame is held outside the pump: the public socket is read.
    Reading { turn: RemoteConsumerTurn },
    /// One complete public frame is held outside the pump's channel, waiting
    /// for a slot.  The public socket is not read meanwhile.
    Holding {
        turn: RemoteConsumerTurn,
        frame: Vec<u8>,
    },
    /// The loop is over.
    Closing(RemoteConsumerEnd),
}

/// What one turn of the forwarded consumer loop came to.  `S` is the pump
/// slot a held frame is released into.
pub(super) enum RemoteConsumerStep<S> {
    /// The turn changed nothing about what is held.
    Continue,
    /// A public frame was accepted and must be held for the pump.
    Hold(Vec<u8>),
    /// The pump has a slot for the held frame.
    Slot(S),
    End(RemoteConsumerEnd),
}

/// A step its phase cannot take.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RemoteConsumerRefused {
    /// A second frame while one is still held: the public reader is paused.
    AlreadyHolding,
    /// A pump slot with no frame held for it.
    NothingHeld,
    /// Anything at all after the loop ended.
    Closed,
}

/// The phase a step leads to, and the held frame it released with the slot
/// that frame goes into.
pub(super) type RemoteConsumerTransition<S> = (RemoteConsumerPhase, Option<(S, Vec<u8>)>);

impl RemoteConsumerPhase {
    /// The only place the phase changes.  A released frame is returned with
    /// the slot it goes into.
    pub(super) fn on_step<S>(
        self,
        step: RemoteConsumerStep<S>,
    ) -> Result<RemoteConsumerTransition<S>, RemoteConsumerRefused> {
        Ok(match (self, step) {
            (Self::Closing(_), _) => return Err(RemoteConsumerRefused::Closed),
            (Self::Reading { .. } | Self::Holding { .. }, RemoteConsumerStep::End(end)) => {
                (Self::Closing(end), None)
            }
            (Self::Reading { turn }, RemoteConsumerStep::Continue) => (
                Self::Reading {
                    turn: turn.flipped(),
                },
                None,
            ),
            (Self::Reading { turn }, RemoteConsumerStep::Hold(frame)) => (
                Self::Holding {
                    turn: turn.flipped(),
                    frame,
                },
                None,
            ),
            (Self::Reading { .. }, RemoteConsumerStep::Slot(_)) => {
                return Err(RemoteConsumerRefused::NothingHeld);
            }
            (Self::Holding { turn, frame }, RemoteConsumerStep::Continue) => (
                Self::Holding {
                    turn: turn.flipped(),
                    frame,
                },
                None,
            ),
            (Self::Holding { turn, frame }, RemoteConsumerStep::Slot(slot)) => (
                Self::Reading {
                    turn: turn.flipped(),
                },
                Some((slot, frame)),
            ),
            (Self::Holding { .. }, RemoteConsumerStep::Hold(_)) => {
                return Err(RemoteConsumerRefused::AlreadyHolding);
            }
        })
    }
}

/// Why the owner side of a forwarded echo stream is ending, as far as the
/// loop itself has positive evidence.  It decides the terminal cause the
/// actor records and whether the owner's coded close is told to the ingress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PeerEchoTermination {
    /// Nothing typed has been observed: a plain end, expiry or failure.
    Undetermined,
    /// The peer's signed membership expired.
    MembershipExpired,
    /// The owner's actor closed the stream itself.  It keeps the actor's own
    /// recorded reason unless the coded close it then owed the ingress failed
    /// on an expired membership.
    OwnerClosed { membership_expired: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PeerEchoSignal {
    /// The stream's registration was closed by the owner's actor.
    OwnerClosed,
    /// A typed membership expiry: the admission edge's reason, or a transport
    /// error that names it.
    MembershipExpired,
    /// Weaker evidence of the same cause -- the admission edge's deadline
    /// sampled at loop exit, or the request's finish failing on it.  It never
    /// overrides a stream the owner closed itself.
    MembershipExpiryInferred,
}

impl PeerEchoTermination {
    /// The only place the termination changes.
    pub(super) const fn on_signal(self, signal: PeerEchoSignal) -> Self {
        match (self, signal) {
            (Self::Undetermined, PeerEchoSignal::OwnerClosed) => Self::OwnerClosed {
                membership_expired: false,
            },
            (
                Self::Undetermined,
                PeerEchoSignal::MembershipExpired | PeerEchoSignal::MembershipExpiryInferred,
            ) => Self::MembershipExpired,
            (
                Self::MembershipExpired,
                PeerEchoSignal::MembershipExpired | PeerEchoSignal::MembershipExpiryInferred,
            ) => Self::MembershipExpired,
            // The two facts are independent: whichever order they arrive in,
            // the stream was closed by its owner and the expiry is its cause.
            (Self::MembershipExpired, PeerEchoSignal::OwnerClosed)
            | (Self::OwnerClosed { .. }, PeerEchoSignal::MembershipExpired) => Self::OwnerClosed {
                membership_expired: true,
            },
            (
                closed @ Self::OwnerClosed { .. },
                PeerEchoSignal::OwnerClosed | PeerEchoSignal::MembershipExpiryInferred,
            ) => closed,
        }
    }

    pub(super) fn signal(&mut self, signal: PeerEchoSignal) {
        *self = self.on_signal(signal);
    }

    /// A transport error is typed evidence only when it names the expiry.
    pub(super) fn observe_error(&mut self, error: &PeerRuntimeError) {
        if matches!(error, PeerRuntimeError::MembershipExpired) {
            self.signal(PeerEchoSignal::MembershipExpired);
        }
    }

    pub(super) const fn owner_closed(self) -> bool {
        matches!(self, Self::OwnerClosed { .. })
    }

    pub(super) const fn terminal_cause(self) -> Option<StreamTerminalCause> {
        match self {
            Self::MembershipExpired
            | Self::OwnerClosed {
                membership_expired: true,
            } => Some(StreamTerminalCause::PeerMembershipExpired),
            Self::Undetermined
            | Self::OwnerClosed {
                membership_expired: false,
            } => None,
        }
    }
}

/// The single peer event the owner loop may read ahead of a parked actor
/// write.  `T` is the event: a record, or the request's end.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum PeerEchoLookahead<T> {
    Empty,
    Held(T),
}

/// A second event offered while one is still held.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct PeerEchoLookaheadFull;

impl<T> PeerEchoLookahead<T> {
    pub(super) const fn is_held(&self) -> bool {
        matches!(self, Self::Held(_))
    }

    /// Retain `event`.  Refused while one is held: the slot is the whole
    /// bound, and the receive direction is not read while it is occupied.
    pub(super) fn hold(&mut self, event: T) -> Result<(), PeerEchoLookaheadFull> {
        if self.is_held() {
            return Err(PeerEchoLookaheadFull);
        }
        *self = Self::Held(event);
        Ok(())
    }

    /// Replay the held event, leaving the slot empty.
    pub(super) fn take(&mut self) -> Option<T> {
        match std::mem::replace(self, Self::Empty) {
            Self::Held(event) => Some(event),
            Self::Empty => None,
        }
    }
}

pub(super) async fn handle_remote_consumer_stream(
    mut socket: WebSocket,
    handle: RelayHandle,
    route: OwnerRoute,
    service_id: Uuid,
    consumer_expires_at: chrono::DateTime<Utc>,
    admission: RemoteConsumerAdmission,
) {
    let (request_id, mut send, mut recv) = admission.into_parts();
    let owner = route.owner_token();
    let fault = PeerFaultObserver::new(
        PeerFaultRole::Ingress,
        PeerFaultContext::for_owner(owner, Some(service_id), Some(request_id.clone())),
    );
    fault.mark(PeerOpenDiagnosticStage::Body);
    let diagnostic_context = PeerConsumerDiagnosticContext {
        tenant_id: owner.tenant_id,
        device_id: owner.device_id,
        session_id: owner.session_id.clone(),
        epoch: owner.epoch,
        service_id,
        request_id,
    };
    let expires_in = (consumer_expires_at - Utc::now())
        .to_std()
        .unwrap_or_default();
    let consumer_deadline = tokio::time::Instant::now() + expires_in;
    let expires = tokio::time::sleep_until(consumer_deadline);
    tokio::pin!(expires);

    // Keep peer request writes in a dedicated bounded pump.  The old
    // single-task loop awaited `send_message` while it was also responsible
    // for reading the owner response.  Once HTTP/3 request credit filled,
    // that await could hold the loop until the transport idle timeout while
    // the owner response remained unread. The bounded pump retains at most
    // three complete public frames across its in-flight, queued, and pending
    // slots, emits their records in order, and retains the transport's
    // existing per-record/byte limits.
    let (forward_tx, mut forward_rx) = mpsc::channel::<Vec<u8>>(1);
    let (stop_forward_tx, mut stop_forward_rx) = oneshot::channel();
    let mut forwarder = Box::pin(async move {
        while let Some(bytes) = tokio::select! {
            biased;
            _ = &mut stop_forward_rx => {
                // Stop is terminal for this exchange. Cancelling an
                // in-flight record is safe because the stream is cancelled
                // below and the frame is never retried on another carrier.
                send.cancel();
                return Ok::<_, (PeerRuntimeError, usize, usize)>(());
            }
            bytes = forward_rx.recv() => bytes,
        } {
            for chunk in bytes.chunks(MAX_CONSUMER_PEER_BODY) {
                let chunk_len = chunk.len();
                let result = tokio::select! {
                    biased;
                    _ = &mut stop_forward_rx => {
                        // The handler is tearing down this exchange, so do
                        // not resume a partially written record.
                        send.cancel();
                        return Ok(());
                    }
                    result = send.send_message(PeerRecordKind::ConsumerChunk, chunk) => result,
                };
                if let Err(error) = result {
                    send.cancel();
                    return Err((error, bytes.len(), chunk_len));
                }
            }
        }
        send.cancel();
        Ok(())
    });
    // Same bounded decision as the owner-local handler, taken on the ingress
    // before any byte is queued for the peer: an over-limit prefix closes the
    // public stream here and is never forwarded.
    let mut cursor = ConsumerRecordCursor::new(STREAM_RECORD_LIMIT);

    enum RemoteConsumerEvent<Inbound, Remote, Slot> {
        Expired,
        Inbound(Inbound),
        Remote(Remote),
        ForwardSlot(Slot),
        ForwardDone(Result<(), (PeerRuntimeError, usize, usize)>),
    }

    // At most three complete public frames are retained: one in the pump,
    // one in the channel, and one outside the channel. Keeping the last one
    // outside makes reserve() cancellation-safe: if a response wins the
    // select, that frame remains held by the phase for the next iteration
    // rather than being dropped with a cancelled send future. The WebSocket
    // reader is intentionally paused while all three slots are occupied; the
    // pump's existing transport idle deadline and this exchange's absolute
    // expiry bound how long Ping/Close can wait without consuming another
    // Binary frame into an unaccounted queue.
    // The owner response read is bounded by the consumer's absolute
    // deadline, not by the peer transport idle timeout.  A saturated but
    // healthy owner is legitimately silent while it queues this response, so
    // an idle-window fault here fails the consumer's request with
    // `H3_REQUEST_CANCELLED` while its own authorization deadline is still
    // far away (the ingress mirror of the owner-side bound).  Owner reset,
    // GOAWAY, response end and membership loss still end the read promptly,
    // and the QUIC connection idle timeout remains armed underneath for a
    // peer that has actually gone away.
    // An exit that leaves the pump to be stopped, with no coded close.
    pub(super) fn ended<S>() -> RemoteConsumerStep<S> {
        RemoteConsumerStep::End(RemoteConsumerEnd {
            forwarder_finished: false,
            close: RemoteConsumerClose::Send(None),
        })
    }
    pub(super) fn interrupted_write<S>() -> RemoteConsumerStep<S> {
        RemoteConsumerStep::End(RemoteConsumerEnd {
            forwarder_finished: false,
            close: RemoteConsumerClose::Drop,
        })
    }
    let mut phase = RemoteConsumerPhase::Reading {
        turn: RemoteConsumerTurn::Remote,
    };
    let end = loop {
        let event = match &phase {
            RemoteConsumerPhase::Closing(_) => break phase,
            RemoteConsumerPhase::Holding {
                turn: RemoteConsumerTurn::Remote,
                ..
            } => {
                tokio::select! {
                    biased;
                    _ = &mut expires => RemoteConsumerEvent::Expired,
                    forward_done = &mut forwarder => RemoteConsumerEvent::ForwardDone(forward_done),
                    remote = recv.recv_message_until(consumer_deadline) => RemoteConsumerEvent::Remote(remote),
                    slot = forward_tx.reserve() => RemoteConsumerEvent::ForwardSlot(slot),
                }
            }
            RemoteConsumerPhase::Holding {
                turn: RemoteConsumerTurn::Local,
                ..
            } => {
                tokio::select! {
                    biased;
                    _ = &mut expires => RemoteConsumerEvent::Expired,
                    forward_done = &mut forwarder => RemoteConsumerEvent::ForwardDone(forward_done),
                    slot = forward_tx.reserve() => RemoteConsumerEvent::ForwardSlot(slot),
                    remote = recv.recv_message_until(consumer_deadline) => RemoteConsumerEvent::Remote(remote),
                }
            }
            RemoteConsumerPhase::Reading {
                turn: RemoteConsumerTurn::Remote,
            } => {
                tokio::select! {
                    biased;
                    _ = &mut expires => RemoteConsumerEvent::Expired,
                    forward_done = &mut forwarder => RemoteConsumerEvent::ForwardDone(forward_done),
                    remote = recv.recv_message_until(consumer_deadline) => RemoteConsumerEvent::Remote(remote),
                    inbound = socket.next() => RemoteConsumerEvent::Inbound(inbound),
                }
            }
            RemoteConsumerPhase::Reading {
                turn: RemoteConsumerTurn::Local,
            } => {
                tokio::select! {
                    biased;
                    _ = &mut expires => RemoteConsumerEvent::Expired,
                    forward_done = &mut forwarder => RemoteConsumerEvent::ForwardDone(forward_done),
                    inbound = socket.next() => RemoteConsumerEvent::Inbound(inbound),
                    remote = recv.recv_message_until(consumer_deadline) => RemoteConsumerEvent::Remote(remote),
                }
            }
        };

        let step = match event {
            RemoteConsumerEvent::Expired | RemoteConsumerEvent::ForwardSlot(Err(_)) => ended(),
            RemoteConsumerEvent::ForwardSlot(Ok(slot)) => RemoteConsumerStep::Slot(slot),
            RemoteConsumerEvent::ForwardDone(result) => {
                match result {
                    Ok(()) => {}
                    Err((error, body_len, chunk_len)) => {
                        let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
                        handle.record_peer_consumer_diagnostic(
                            &diagnostic_context,
                            PeerConsumerDiagnosticRole::IngressSend,
                            outcome,
                            h3_code,
                        );
                        handle.record_peer_fault(&fault, &error);
                        tracing::debug!(
                            error = ?error,
                            body_len,
                            chunk_len,
                            phase = "consumer_peer_forward",
                            "consumer peer request forwarding failed"
                        );
                    }
                }
                RemoteConsumerStep::End(RemoteConsumerEnd {
                    forwarder_finished: true,
                    close: RemoteConsumerClose::Send(None),
                })
            }
            RemoteConsumerEvent::Inbound(inbound) => match inbound {
                None | Some(Err(_)) => ended(),
                Some(Ok(Message::Binary(bytes))) => match cursor.forward(&bytes) {
                    Ok(forwardable) if forwardable.is_empty() => RemoteConsumerStep::Continue,
                    Ok(forwardable) => RemoteConsumerStep::Hold(forwardable),
                    Err(rejection) => {
                        tracing::debug!(
                            rejection = ?rejection,
                            phase = rejection.phase(),
                            ingress = "forwarded",
                            "consumer record rejected"
                        );
                        ended()
                    }
                },
                Some(Ok(Message::Ping(payload))) => {
                    if send_socket_until(&mut socket, Message::Pong(payload), consumer_deadline)
                        .await
                    {
                        RemoteConsumerStep::Continue
                    } else {
                        interrupted_write()
                    }
                }
                Some(Ok(Message::Pong(_))) => RemoteConsumerStep::Continue,
                Some(Ok(Message::Close(_) | Message::Text(_))) => ended(),
            },
            RemoteConsumerEvent::Remote(remote) => match remote {
                Ok(Some(record)) => match record.kind() {
                    PeerRecordKind::ConsumerChunk => {
                        let outcome = send_socket_outcome_until(
                            &mut socket,
                            Message::Binary(record.body().to_vec().into()),
                            consumer_deadline,
                        )
                        .await;
                        if outcome.is_timed_out() {
                            let _ = timeout_at(
                                consumer_deadline,
                                handle.record_consumer_response_timeout(ConsumerWriteScope::new(
                                    route.owner_token().device_id,
                                    service_id,
                                    ConsumerIngressKind::Forwarded,
                                )),
                            )
                            .await;
                        }
                        if outcome.is_sent() {
                            RemoteConsumerStep::Continue
                        } else {
                            tracing::debug!(
                                body_len = record.body_len(),
                                phase = "consumer_public_response_send",
                                "consumer response forwarding failed"
                            );
                            interrupted_write()
                        }
                    }
                    // The owner's coded close for an OPEN its connector
                    // refused (task row M6-C213).
                    PeerRecordKind::Close => RemoteConsumerStep::End(RemoteConsumerEnd {
                        forwarder_finished: false,
                        close: RemoteConsumerClose::Send(forwarded_refusal_close(record.body())),
                    }),
                    _ => ended(),
                },
                Ok(None) => {
                    handle.record_peer_consumer_diagnostic(
                        &diagnostic_context,
                        PeerConsumerDiagnosticRole::IngressReceive,
                        PeerTransportDiagnosticOutcome::Closed,
                        None,
                    );
                    tracing::debug!(
                        phase = "consumer_peer_stream_end",
                        "consumer peer stream ended"
                    );
                    ended()
                }
                Err(error) => {
                    let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
                    handle.record_peer_consumer_diagnostic(
                        &diagnostic_context,
                        PeerConsumerDiagnosticRole::IngressReceive,
                        outcome,
                        h3_code,
                    );
                    handle.record_peer_fault(&fault, &error);
                    tracing::debug!(error = %error, phase = "consumer_peer_receive", "remote consumer receive failed");
                    ended()
                }
            },
        };
        phase = match phase.on_step(step) {
            Ok((next, released)) => {
                if let Some((slot, frame)) = released {
                    slot.send(frame);
                }
                next
            }
            Err(refused) => {
                // Each select shape only offers the steps its phase takes, so
                // this is a defect in this loop, not a peer's doing.
                tracing::debug!(
                    refused = ?refused,
                    phase = "consumer_peer_loop_state",
                    "forwarded consumer loop refused a step"
                );
                RemoteConsumerPhase::Closing(RemoteConsumerEnd {
                    forwarder_finished: false,
                    close: RemoteConsumerClose::Send(None),
                })
            }
        };
    };
    let RemoteConsumerPhase::Closing(end) = end else {
        unreachable!("the loop only leaves from its closing phase")
    };
    drop(forward_tx);
    let _ = stop_forward_tx.send(());
    if !end.forwarder_finished {
        let _ = forwarder.await;
    }
    recv.cancel();
    if let RemoteConsumerClose::Send(frame) = end.close {
        // At ordinary expiry, the authorization timer would suppress the
        // close itself. Tear down the peer first and give only the empty
        // control frame the same physical bound as an owner-local close.
        if let Some(frame) = frame {
            let _ = send_socket_until(&mut socket, Message::Close(Some(frame)), consumer_deadline)
                .await;
        } else {
            let _ = send_socket(&mut socket, Message::Close(None)).await;
        }
    }
}
