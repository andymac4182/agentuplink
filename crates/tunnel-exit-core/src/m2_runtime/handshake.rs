use super::*;

/// Establish an M2 control/data session and hand ownership to the actor.
pub(crate) async fn connect_m2(
    options: SessionConnectOptions,
    service_registry: Box<dyn ServiceRegistry>,
    status_projection: Box<dyn StatusProjection>,
    hello_sent: &AtomicBool,
) -> Result<ConnectionHandle, ClientError> {
    options.config.validate()?;
    if options.cancellation.is_cancelled() {
        return Err(ClientError::Cancelled);
    }
    let transport = options.transport;
    let control_url = Url::parse(&options.config.relay_url)
        .map_err(|_| ClientError::Invalid("relay_url is not a valid URL"))?;
    let (readiness_tx, readiness_rx) = watch::channel(Readiness::Connecting);
    let (status_tx, status_rx) = watch::channel(ConnectionStatus::default());
    let mut control = open_socket(
        &control_url,
        transport.clone(),
        None,
        crate::CONTROL_SUBPROTOCOL,
        MAX_CONTROL_MESSAGE_BYTES,
        &options.cancellation,
    )
    .await?;
    readiness_tx
        .send(Readiness::ControlOpen)
        .map_err(|_| ClientError::Cancelled)?;
    let hello = m2_hello(&options.config);
    write_hello(
        send_control_direct(&mut control, &hello),
        hello_sent,
        &options.cancellation,
    )
    .await?;
    let welcome = receive_welcome(&mut control, hello.message_id(), &options.cancellation).await?;
    if !welcome
        .supported_features
        .iter()
        .any(|feature| feature == M2_FEATURE)
    {
        return Err(ClientError::Protocol(
            "relay did not negotiate ordered-rotation-v1".to_owned(),
        ));
    }
    // Pin the HTTP window mode from this WELCOME before opening the data
    // socket.  A relay that does not list the configured positive capability
    // deliberately falls back to the documented standard mode; an invalid or
    // larger selection is a protocol error and must not start a data session.
    let selected_http_window = accepted_http_window(&options.config, &welcome)?;
    let selected_http_window_large_pool =
        accepted_http_window_large_pool(&options.config, &welcome, selected_http_window);
    let negotiated_small_256 = accepted_small_256(
        &options.config,
        &welcome,
        selected_http_window,
        selected_http_window_large_pool,
    );
    // `http-open-reclaim-v1` is a sub-capability of the explicit small-256
    // profile. Validate it before opening the data socket so a peer cannot
    // make an impossible or ambiguous selection look like a legacy session.
    accepted_http_retirement(negotiated_small_256, &welcome)?;
    for feature in [
        tunnel_protocol::HTTP_WINDOW_FRAMING_FEATURE,
        tunnel_protocol::http_open::UPLOAD_FEATURE,
        tunnel_protocol::HTTP_RESPONSE_GROWTH_FEATURE,
    ] {
        accepted_small_256_extension(negotiated_small_256, &welcome, feature)?;
    }
    accepted_http_body_zstd(&options.config, &welcome)?;
    let owner_id = welcome
        .owner_id
        .clone()
        .ok_or_else(|| ClientError::Protocol("M2 WELCOME omitted owner identity".to_owned()))?;
    let owner_fence = if owner_fencing_selected(&welcome) {
        Some(complete_owner_fence(&mut control, &welcome, &owner_id, &options.cancellation).await?)
    } else {
        None
    };
    let session = SessionInfo {
        session_id: welcome.session_id.clone(),
        epoch: welcome.epoch,
        generation: welcome.generation,
    };
    let lazy_parked = welcome
        .supported_features
        .iter()
        .any(|feature| feature == tunnel_protocol::IDLE_DATA_PARK_LAZY_FEATURE);
    let rotation_config =
        negotiated_rotation_config(&options.config, &welcome, negotiated_small_256)?;
    let (data_sink, data_stream, active_local_addr, ready_info) = if lazy_parked {
        ask_for_a_sign_of_life(&mut control, &options.cancellation).await?;
        (
            None,
            None,
            None,
            SessionInfo {
                session_id: session.session_id.clone(),
                epoch: session.epoch,
                generation: session.generation,
            },
        )
    } else {
        let data_url = data_url_for(&control_url);
        readiness_tx
            .send(Readiness::DataOpening)
            .map_err(|_| ClientError::Cancelled)?;
        let data = open_socket(
            &data_url,
            transport.clone(),
            Some(&welcome.attachment_ticket),
            crate::DATA_SUBPROTOCOL,
            MAX_FRAME_LEN,
            &options.cancellation,
        )
        .await?;
        let data_ready = receive_data_ready(&mut control, &options.cancellation).await?;
        validate_data_ready_m2(&data_ready, &session, &welcome)?;
        ask_for_a_sign_of_life(&mut control, &options.cancellation).await?;
        let active_local_addr = socket_local_addr(&data);
        let (data_sink, data_stream) = split_device_socket(data);
        (
            Some(data_sink),
            Some(data_stream),
            active_local_addr,
            SessionInfo {
                session_id: data_ready.session_id.clone(),
                epoch: data_ready.epoch,
                generation: data_ready.generation,
            },
        )
    };
    let control_local_addr = socket_local_addr(&control);
    let control_path = options
        .config
        .connection
        .follow_network
        .then(|| tcp_path(&control))
        .flatten();
    let (control_sink, control_stream) = split_device_socket(control);
    let cancellation = options.cancellation.clone();
    let actor_cancel = cancellation.clone();
    // Only this session's config is pinned. A later full reconnect can
    // negotiate again. Candidate dials still use the usual credential path.
    let selected = transport.transport();
    let mut actor_config = options.config.clone();
    actor_config.connection.transport = selected;
    let mut initial_status = status_rx.borrow().clone();
    initial_status.phase = if lazy_parked {
        "parked".to_owned()
    } else {
        "active".to_owned()
    };
    initial_status.session_id = Some(session.session_id.clone());
    initial_status.epoch = Some(session.epoch);
    initial_status.active_generation = Some(session.generation);
    initial_status.active_connection_id = Some(welcome.connection_id.clone());
    initial_status.control_local_addr = control_local_addr;
    initial_status.active_local_addr = active_local_addr;
    let _ = status_tx.send(initial_status);
    let actor_status = status_tx.clone();
    let join = launch_ready_session(readiness_tx, ready_info, |actor_readiness| {
        // Pin before passing the large session future through spawn.
        tokio::spawn(Box::pin(run_m2_session(
            actor_config,
            Some(transport),
            session,
            welcome,
            owner_id,
            owner_fence,
            rotation_config,
            control_sink,
            control_stream,
            control_path,
            data_sink,
            data_stream,
            actor_cancel,
            actor_readiness,
            actor_status,
            control_local_addr,
            active_local_addr,
            None,
            service_registry,
            status_projection,
        )))
    })?;
    let lifecycle = ConnectionLifecycle::spawn(cancellation, join);
    Ok(ConnectionHandle {
        transport: selected,
        readiness: readiness_rx,
        status: status_rx,
        lifecycle,
    })
}

/// Hand the sole readiness sender to the actor only after publishing
/// Ready. It may publish Stopping and Closed on another worker before
/// spawn returns. A later Ready would erase the reason needed to reconnect.
pub(super) fn launch_ready_session(
    readiness: watch::Sender<Readiness>,
    info: SessionInfo,
    launch: impl FnOnce(watch::Sender<Readiness>) -> M2SupervisorJoin,
) -> Result<M2SupervisorJoin, ClientError> {
    readiness
        .send(Readiness::Ready(info))
        .map_err(|_| ClientError::Cancelled)?;
    Ok(launch(readiness))
}

// WELCOME's timer starts only after this flush. Bound the write itself,
// and retain the possible-registration signal even if the flush times out.
pub(super) async fn write_hello(
    write: impl std::future::Future<Output = Result<(), ClientError>>,
    hello_sent: &AtomicBool,
    cancellation: &CancellationToken,
) -> Result<(), ClientError> {
    while_connecting(
        async {
            hello_sent.store(true, Ordering::Relaxed);
            write.await
        },
        tokio::time::Instant::now() + crate::HANDSHAKE_TIMEOUT,
        cancellation,
    )
    .await
}

pub(super) fn m2_hello(config: &SessionConfig) -> ControlMessage {
    let mut features = M1_FEATURES
        .iter()
        .map(|feature| (*feature).to_owned())
        .collect::<Vec<_>>();
    features.push(M2_FEATURE.to_owned());
    features.push(OWNER_FENCING_FEATURE.to_owned());
    // The relay may echo this only when its M2 owner/fencing path can issue
    // bounded opening anchors.  Absence in WELCOME keeps the old challenge
    // round trip exactly unchanged.
    features.push(tunnel_protocol::http_open::FEATURE.to_owned());
    if offer_renewal::supported(&config.limits) {
        features.push(tunnel_protocol::http_open::RENEW_FEATURE.to_owned());
    }
    // The 256-stream profile is never inferred from a larger local queue. It
    // is advertised only by an exit explicitly configured for the profile;
    // the relay must list it back before any session receives the larger cap.
    if matches!(
        config.limits.http_open_profile,
        crate::config::HttpOpenProfile::Small256
    ) {
        features.push(tunnel_protocol::http_open::PROFILE_256_FEATURE.to_owned());
        features.push(tunnel_protocol::ROTATION_ROSTER_256_FEATURE.to_owned());
        features.push(tunnel_protocol::http_open::RECLAIM_FEATURE.to_owned());
        features.push(tunnel_protocol::http_open::TERMINAL_ACK_FEATURE.to_owned());
        features.push(tunnel_protocol::HTTP_WINDOW_FRAMING_FEATURE.to_owned());
        features.push(tunnel_protocol::http_open::UPLOAD_FEATURE.to_owned());
        features.push(tunnel_protocol::HTTP_RESPONSE_GROWTH_FEATURE.to_owned());
    }
    // M3-16: this connector handles `PRINCIPAL_SESSIONS_END`; a relay sends
    // it only to connectors that say so.
    features.push("principal-sessions-end-v1".to_owned());
    // Only owners that know this capability can issue an HTTP OPEN with
    // less than a complete record of initial credit.
    features.push(tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned());
    // A small exit can have far less space than its owner. Reserve
    // room for concurrent request bytes, replay and queued replies.
    let window = config.limits.max_queue_bytes / 32;
    if window < 128 * 1024
        && let Some((feature, _)) = tunnel_protocol::HTTP_WINDOW_CAPS
            .iter()
            .rev()
            .find(|(_, limit)| *limit <= window)
    {
        features.push((*feature).to_owned());
    }
    // Larger HTTP windows are an explicit opt-in.  Standard exits do not
    // advertise a positive capability, so an older relay and an unconfigured
    // exit retain the legacy 128 KiB behavior.
    if let Some(feature) = config.limits.http_window_kib.feature() {
        features.push(feature.to_owned());
        if config.limits.http_window_large_pool {
            features.push(tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE.to_owned());
        }
    }
    // E1-41/E1-51: this connector can report a lost rotation candidate.  It
    // does so only on a session whose WELCOME lists the feature back.
    features.push(tunnel_protocol::ROTATE_CANDIDATE_FAILED_FEATURE.to_owned());
    // The owner may ask for filler on a rotation candidate before traffic
    // moves to it, only on a session whose WELCOME lists this back.
    features.push(tunnel_protocol::ROTATE_WARM_CANDIDATE_FEATURE.to_owned());
    // Offering this changes nothing by itself: the relay must select it, and
    // then mark each stream of a service that asked for it.
    if config.limits.http_body_zstd {
        features.push(tunnel_protocol::HTTP_BODY_ZSTD_FEATURE.to_owned());
    }
    // The relay lists this back only when `idle_data_park_seconds` is set.
    // An older relay ignores the offer and keeps two sockets.
    features.push(tunnel_protocol::IDLE_DATA_PARK_FEATURE.to_owned());
    features.push(tunnel_protocol::IDLE_DATA_PARK_LAZY_FEATURE.to_owned());
    let hello = Hello {
        message_id: message_id(),
        connector_id: config.device_id.clone(),
        protocol_major: crate::PROTOCOL_MAJOR,
        protocol_minor: crate::PROTOCOL_MINOR,
        features,
        services: configured_services(config),
        rotation_policy: Some(tunnel_protocol::control::RotationPolicy::new(
            config.rotation.interval_seconds.saturating_mul(1_000),
            config
                .rotation
                .handshake_timeout_seconds
                .saturating_mul(1_000),
            config.rotation.overlap_seconds.saturating_mul(1_000),
        )),
    };
    ControlMessage::Hello(hello)
}

pub(super) fn accepted_http_window(
    config: &SessionConfig,
    welcome: &tunnel_protocol::Welcome,
) -> Result<tunnel_protocol::HttpWindow, ClientError> {
    config
        .limits
        .http_window_kib
        .accepted(&welcome.supported_features)
        .ok_or_else(|| {
            ClientError::Protocol("relay selected an invalid HTTP window capability".to_owned())
        })
}

pub(super) fn accepted_http_window_large_pool(
    config: &SessionConfig,
    welcome: &tunnel_protocol::Welcome,
    selected: tunnel_protocol::HttpWindow,
) -> bool {
    config.limits.http_window_large_pool
        && selected.large_pool_selected(&welcome.supported_features)
}

/// Apply exactly the same WELCOME decision when sizing the rotation
/// protocol and the live actor. No subset can enlarge a legacy session.
pub(super) fn accepted_small_256(
    config: &SessionConfig,
    welcome: &tunnel_protocol::Welcome,
    selected: tunnel_protocol::HttpWindow,
    large_pool: bool,
) -> bool {
    config.limits.http_open_profile == crate::config::HttpOpenProfile::Small256
        && selected == tunnel_protocol::HttpWindow::MiB1
        && large_pool
        && [
            tunnel_protocol::http_open::FEATURE,
            tunnel_protocol::http_open::PROFILE_256_FEATURE,
            tunnel_protocol::ROTATION_ROSTER_256_FEATURE,
        ]
        .into_iter()
        .all(|feature| {
            tunnel_protocol::http_open::advertised_once(&welcome.supported_features, feature)
        })
}

/// Select the HTTP stream-reclaim notice only when the complete, explicit
/// small-256 profile was selected exactly once. Absence remains the legacy
/// behavior; an advertised reclaim sub-capability without its parent profile
/// is an impossible selection and must fail the session rather than silently
/// changing the wire contract.
pub(super) fn accepted_http_reclaim(
    small_256: bool,
    welcome: &tunnel_protocol::Welcome,
) -> Result<bool, ClientError> {
    let reclaim_count = welcome
        .supported_features
        .iter()
        .filter(|feature| feature.as_str() == tunnel_protocol::http_open::RECLAIM_FEATURE)
        .count();
    if reclaim_count == 0 {
        return Ok(false);
    }
    if reclaim_count != 1 {
        return Err(ClientError::Protocol(
            "WELCOME selected duplicate http-open-reclaim-v1 capabilities".to_owned(),
        ));
    }
    if !small_256 {
        return Err(ClientError::Protocol(
            "WELCOME selected HTTP stream reclaim without the exact small-256 profile".to_owned(),
        ));
    }
    Ok(true)
}

/// An exit that offered both extensions still accepts an older owner
/// selecting neither, or reclaim notices alone. Check both at the socket
/// boundary and use the same result when creating the actor.
pub(super) fn accepted_http_retirement(
    small_256: bool,
    welcome: &tunnel_protocol::Welcome,
) -> Result<(bool, bool), ClientError> {
    let reclaim = accepted_http_reclaim(small_256, welcome)?;
    let feature = tunnel_protocol::http_open::TERMINAL_ACK_FEATURE;
    let features = &welcome.supported_features;
    let ack = features.iter().any(|value| value == feature);
    if ack && (!reclaim || !tunnel_protocol::http_open::advertised_once(features, feature)) {
        return Err(ClientError::Protocol(
            "WELCOME selected a duplicate or unsupported HTTP terminal ACK".to_owned(),
        ));
    }
    Ok((reclaim, ack))
}

/// A capability that only means something inside the small-256 profile. An
/// older relay omits it and keeps the profile's original behavior.
pub(super) fn accepted_small_256_extension(
    small_256: bool,
    welcome: &tunnel_protocol::Welcome,
    feature: &str,
) -> Result<bool, ClientError> {
    let features = &welcome.supported_features;
    let selected = features.iter().any(|value| value == feature);
    if selected && (!small_256 || !tunnel_protocol::http_open::advertised_once(features, feature)) {
        return Err(ClientError::Protocol(format!(
            "WELCOME selected a duplicate or unsupported {feature}"
        )));
    }
    Ok(selected)
}

pub(super) fn owner_fencing_selected(welcome: &tunnel_protocol::Welcome) -> bool {
    welcome
        .supported_features
        .iter()
        .any(|feature| feature == OWNER_FENCING_FEATURE)
}

pub(super) fn validate_owner_fence_context(
    fence: &OwnerFence,
    welcome: &tunnel_protocol::Welcome,
    owner_id: &str,
) -> Result<(), ClientError> {
    fence
        .validate()
        .map_err(|error| ClientError::Protocol(format!("invalid OWNER_FENCE: {error}")))?;
    if fence.session_id != welcome.session_id {
        return Err(ClientError::Protocol(
            "OWNER_FENCE session identity mismatch".to_owned(),
        ));
    }
    if fence.epoch != welcome.epoch {
        return Err(ClientError::Protocol(
            "OWNER_FENCE epoch does not match WELCOME".to_owned(),
        ));
    }
    if fence.owner_id != owner_id {
        return Err(ClientError::Protocol(
            "OWNER_FENCE owner identity does not match WELCOME".to_owned(),
        ));
    }
    Ok(())
}

pub(super) async fn send_control_before_deadline(
    socket: &mut ClientWebSocket,
    message: &ControlMessage,
    deadline: tokio::time::Instant,
    cancellation: &CancellationToken,
) -> Result<(), ClientError> {
    tokio::select! {
        _ = cancellation.cancelled() => Err(ClientError::Cancelled),
        result = tokio::time::timeout_at(deadline, send_control_direct(socket, message)) => {
            result.map_err(|_| ClientError::HandshakeTimeout)?
        }
    }
}

pub(super) async fn complete_owner_fence(
    socket: &mut ClientWebSocket,
    welcome: &tunnel_protocol::Welcome,
    owner_id: &str,
    cancellation: &CancellationToken,
) -> Result<OwnerFenceState, ClientError> {
    // This is the only bootstrap path that can transition a fresh control
    // session into an owner-authorized state.  No data carrier has been
    // allocated yet, so a prior local owner has no resources to retain or
    // accidentally reuse.  The typed state transition still invalidates any
    // prior owner before the acknowledgement is sent.
    let mut state = OwnerFenceState::new(welcome.session_id.clone())
        .map_err(|error| ClientError::Protocol(format!("invalid owner-fence session: {error}")))?;
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + OWNER_FENCE_HANDSHAKE_TIMEOUT;
    let timeout = tokio::time::sleep_until(deadline);
    tokio::pin!(timeout);
    loop {
        let next = tokio::select! {
            _ = &mut timeout => return Err(ClientError::HandshakeTimeout),
            _ = cancellation.cancelled() => return Err(ClientError::Cancelled),
            item = socket.next() => item,
        };
        match next {
            Some(Ok(Message::Text(text))) => {
                let message = decode_control(text.as_bytes())
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                match message {
                    ControlMessage::OwnerFence(fence) => {
                        validate_owner_fence_context(&fence, welcome, owner_id)?;
                        let now_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        let acknowledgement = state
                            .accept_fence(&fence, message_id(), now_ms)
                            .map_err(|error| {
                                ClientError::Protocol(format!("OWNER_FENCE rejected: {error}"))
                            })?;
                        let message = ControlMessage::OwnerFenced(acknowledgement.clone());
                        send_control_before_deadline(socket, &message, deadline, cancellation)
                            .await?;
                        let acknowledged_at =
                            started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        state
                            .acknowledgement_sent(&acknowledgement, acknowledged_at)
                            .map_err(|error| {
                                ClientError::Protocol(format!(
                                    "OWNER_FENCED acknowledgement expired: {error}"
                                ))
                            })?;
                        return Ok(state);
                    }
                    ControlMessage::Ping(ping) => {
                        let pong = ControlMessage::Pong(Pong::new(
                            message_id(),
                            ping.message_id,
                            ping.session_id,
                            ping.epoch,
                            ping.nonce,
                        ));
                        send_control_before_deadline(socket, &pong, deadline, cancellation).await?;
                    }
                    other => {
                        return Err(ClientError::Protocol(format!(
                            "expected OWNER_FENCE before data attachment, received {}",
                            other.kind_name()
                        )));
                    }
                }
            }
            Some(Ok(Message::Ping(payload))) => {
                tokio::select! {
                    _ = cancellation.cancelled() => return Err(ClientError::Cancelled),
                    result = tokio::time::timeout_at(deadline, socket.send(Message::Pong(payload))) => {
                        result
                            .map_err(|_| ClientError::HandshakeTimeout)?
                            .map_err(|error| ClientError::Transport {
                                scope: "control pong",
                                detail: sanitize_error(&error.to_string()),
                            })?;
                    }
                }
            }
            Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
            Some(Ok(Message::Close(_))) | None => {
                return Err(ClientError::Transport {
                    scope: "owner fencing handshake",
                    detail: "relay closed the control socket".to_owned(),
                });
            }
            Some(Ok(Message::Binary(_))) => {
                return Err(ClientError::Protocol(
                    "binary message on control socket during owner fencing".to_owned(),
                ));
            }
            Some(Err(error)) => {
                return Err(ClientError::Transport {
                    scope: "control read",
                    detail: sanitize_error(&error.to_string()),
                });
            }
        }
    }
}

pub(super) fn negotiated_rotation_config(
    local: &SessionConfig,
    welcome: &tunnel_protocol::Welcome,
    negotiated_small_256: bool,
) -> Result<RotationConfig, ClientError> {
    let interval_ms = welcome
        .rotation_interval_ms
        .unwrap_or(local.rotation.interval_seconds.saturating_mul(1_000));
    let handshake_ms = welcome.rotation_handshake_timeout_ms.unwrap_or(
        local
            .rotation
            .handshake_timeout_seconds
            .saturating_mul(1_000),
    );
    let overlap_ms = welcome
        .rotation_overlap_timeout_ms
        .unwrap_or(local.rotation.overlap_seconds.saturating_mul(1_000));
    let mut config =
        RotationConfig::new(interval_ms, handshake_ms, overlap_ms).map_err(|error| {
            ClientError::Protocol(format!("invalid negotiated rotation policy: {error}"))
        })?;
    if negotiated_small_256 {
        config.max_roster_entries = tunnel_protocol::MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES;
    }
    if let Some(recovery_ms) = welcome.rotation_recovery_timeout_ms {
        config.recovery_timeout_ms = recovery_ms;
        config.validate().map_err(|error| {
            ClientError::Protocol(format!("invalid negotiated recovery policy: {error}"))
        })?;
    }
    Ok(config)
}

pub(super) fn validate_data_ready_m2(
    ready: &DataReady,
    session: &SessionInfo,
    welcome: &tunnel_protocol::Welcome,
) -> Result<(), ClientError> {
    ready
        .validate_context(
            &session.session_id,
            session.epoch,
            welcome.generation,
            &welcome.connection_id,
        )
        .map_err(|error| ClientError::Protocol(error.to_string()))?;
    if ready.reply_to != welcome.message_id {
        return Err(ClientError::Protocol(
            "DATA_READY reply_to mismatch".to_owned(),
        ));
    }
    Ok(())
}
