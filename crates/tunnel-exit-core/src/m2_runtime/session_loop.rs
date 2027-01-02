use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_m2_session(
    mut config: SessionConfig,
    transport: Option<crate::device_transport::DeviceTransport>,
    session: SessionInfo,
    welcome: tunnel_protocol::Welcome,
    owner_id: String,
    owner_fence: Option<OwnerFenceState>,
    rotation_config: RotationConfig,
    control_sink: ClientSink,
    mut control_stream: ClientStream,
    control_path: Option<TcpPath>,
    data_sink: Option<ClientSink>,
    data_stream: Option<ClientStream>,
    cancellation: CancellationToken,
    readiness: watch::Sender<Readiness>,
    status: watch::Sender<ConnectionStatus>,
    control_local_addr: Option<std::net::SocketAddr>,
    active_local_addr: Option<std::net::SocketAddr>,
    test_writer_gate: Option<WriterTestGate>,
    service_registry: Box<dyn ServiceRegistry>,
    status_projection: Box<dyn StatusProjection>,
) -> Result<(), ClientError> {
    let follow_network = config.connection.follow_network;
    // WELCOME is the only negotiation point for this session.  Keep the
    // accepted mode on the actor rather than consulting the mutable-looking
    // configuration again when later streams arrive or carriers rotate.
    let http_window = accepted_http_window(&config, &welcome)?;
    let http_window_large_pool = accepted_http_window_large_pool(&config, &welcome, http_window);
    let http_open_enabled = tunnel_protocol::http_open::advertised_once(
        &welcome.supported_features,
        tunnel_protocol::http_open::FEATURE,
    );
    let http_open_renew = offer_renewal::supported(&config.limits)
        && http_open_enabled
        && tunnel_protocol::http_open::advertised_once(
            &welcome.supported_features,
            tunnel_protocol::http_open::RENEW_FEATURE,
        );
    let http_open_256_enabled =
        accepted_small_256(&config, &welcome, http_window, http_window_large_pool);
    let (http_reclaim_enabled, http_terminal_ack_enabled) =
        accepted_http_retirement(http_open_256_enabled, &welcome)?;
    let http_window_framing = accepted_small_256_extension(
        http_open_256_enabled,
        &welcome,
        tunnel_protocol::HTTP_WINDOW_FRAMING_FEATURE,
    )?;
    let http_response_growth = accepted_small_256_extension(
        http_open_256_enabled,
        &welcome,
        tunnel_protocol::HTTP_RESPONSE_GROWTH_FEATURE,
    )?;
    let http_open_uploads = accepted_small_256_extension(
        http_open_256_enabled,
        &welcome,
        tunnel_protocol::http_open::UPLOAD_FEATURE,
    )?;
    let http_body_zstd = SessionBodyZstd::new(
        config.limits.http_body_zstd,
        accepted_http_body_zstd(&config, &welcome)?,
    );
    let stream_limit = if http_open_256_enabled {
        config.limits.max_streams
    } else {
        config
            .limits
            .max_streams
            .min(crate::config::DEFAULT_MAX_STREAMS)
    };
    if matches!(
        config.limits.http_open_profile,
        crate::config::HttpOpenProfile::Small256
    ) && !http_open_256_enabled
    {
        // A high-profile exit can be reached by an old relay. Keep that
        // session's replay/frame shape at the historical bound until the
        // profile capability is actually selected.
        config.limits.max_queue_frames = config
            .limits
            .max_queue_frames
            .min(crate::config::DEFAULT_QUEUE_FRAMES);
        if http_window.is_standard() {
            config.limits.max_queue_bytes = config
                .limits
                .max_queue_bytes
                .min(crate::config::DEFAULT_QUEUE_BYTES);
        }
    }
    let (events_tx, mut events_rx) = mpsc::channel(M2_EVENT_CAPACITY);
    // Each HTTP exchange task holds at most one outstanding request.
    let (http_requests_tx, mut http_requests_rx) =
        mpsc::channel(stream_limit.max(1).saturating_mul(2));
    let (writer_failure_tx, mut writer_failure_rx) = mpsc::channel(2);
    let (control_frames, control_bytes) =
        control_queue_bounds(&config.limits, http_open_256_enabled);
    let (control_queue, control_receiver) = OutboundQueue::new(control_frames, control_bytes);
    #[cfg(test)]
    let read_gate_probe = test_writer_gate.clone();
    #[cfg(test)]
    let mut forget_tick_hook = read_gate_probe
        .clone()
        .filter(|gate| gate.forget_tick.get().is_some());
    let control_writer = tokio::spawn(writer_loop(
        control_sink,
        control_receiver,
        writer_failure_tx.clone(),
        cancellation.clone(),
        test_writer_gate,
    ));
    let session_queue_bytes = if matches!(
        config.limits.http_open_profile,
        crate::config::HttpOpenProfile::Small256
    ) && !http_open_256_enabled
        && http_window.is_standard()
    {
        config
            .limits
            .max_queue_bytes
            .min(crate::config::DEFAULT_QUEUE_BYTES)
    } else {
        config.limits.max_queue_bytes
    };
    let data_budget = Arc::new(QueueBudget::new(session_queue_bytes));
    let lazy_parked = welcome
        .supported_features
        .iter()
        .any(|feature| feature == tunnel_protocol::IDLE_DATA_PARK_LAZY_FEATURE);
    let active = match (data_sink, data_stream) {
        (Some(data_sink), Some(data_stream)) => {
            let active_key = CarrierKey::new(session.generation, welcome.connection_id.clone());
            spawn_carrier(
                active_key,
                data_sink,
                data_stream,
                events_tx.clone(),
                cancellation.clone(),
                active_local_addr,
                None,
            )
        }
        (None, None) if lazy_parked => recovery_placeholder(BTreeMap::new()),
        _ => {
            return Err(ClientError::Protocol(
                "data socket is required unless idle-data-park-lazy-v1 is selected".to_owned(),
            ));
        }
    };
    let rotation = RotationState::new(
        session.session_id.clone(),
        owner_id.clone(),
        session.epoch,
        session.generation,
        welcome.connection_id.clone(),
        rotation_config,
    )
    .map_err(|error| ClientError::Protocol(format!("invalid rotation state: {error}")))?;
    let open_journal = if http_open_256_enabled {
        OpenJournal::new_with_entry_limit(
            retained_stream_limit(stream_limit).max(1),
            M2_OPEN_JOURNAL_SMALL_256_ENTRIES,
            config.limits.max_queue_bytes.min(MAX_JOURNAL_BYTES),
        )
    } else {
        OpenJournal::new(
            retained_stream_limit(stream_limit).max(1),
            config.limits.max_queue_bytes.min(MAX_JOURNAL_BYTES),
        )
    };
    let pending_open_budget = Arc::new(QueueBudget::new(pending_open_budget_max(
        stream_limit,
        config.limits.max_queue_bytes,
    )));
    let mut actor = M2Actor {
        config,
        transport,
        http_window,
        http_window_large_pool,
        http_window_framing,
        http_open_enabled,
        http_open_256_enabled,
        http_open_uploads,
        http_response_growth,
        http_body_zstd,
        http_reclaim_enabled,
        http_terminal_ack_enabled,
        max_roster_entries: if http_open_256_enabled {
            tunnel_protocol::MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES
        } else {
            tunnel_protocol::MAX_ROTATION_ROSTER_ENTRIES
        },
        session,
        owner_id: owner_id.into(),
        owner_fence,
        rotation,
        control_queue,
        control_queue_counts: crate::ControlQueueCounts {
            frames: control_frames,
            bytes: control_bytes,
            ..Default::default()
        },
        pending_critical_controls: VecDeque::new(),
        pending_critical_control_bytes: 0,
        data_budget,
        events: events_tx.clone(),
        service_registry,
        http_requests: http_requests_tx,
        active,
        candidate: None,
        retiring: None,
        pending_candidate: None,
        pending_candidate_close: None,
        reports_candidate_failure: welcome
            .supported_features
            .iter()
            .any(|feature| feature == tunnel_protocol::ROTATE_CANDIDATE_FAILED_FEATURE),
        candidate_failure_reported: None,
        warms_candidates: welcome
            .supported_features
            .iter()
            .any(|feature| feature == tunnel_protocol::ROTATE_WARM_CANDIDATE_FEATURE),
        idle_park_selected: welcome.supported_features.iter().any(|feature| {
            feature == tunnel_protocol::IDLE_DATA_PARK_FEATURE
                || feature == tunnel_protocol::IDLE_DATA_PARK_LAZY_FEATURE
        }),
        data_parked: lazy_parked,
        pending_wake: None,
        candidate_warm: None,
        warm_totals: Arc::default(),
        recovery: None,
        completed_recovery: None,
        control_journal: None,
        rotation_journal: None,
        rotation_journal_attempt: None,
        rotation_journal_deadline_ms: None,
        rotation_prepare_message_id: None,
        phase_ids: RotationPhaseMessageIds::default(),
        completed_rotation: None,
        recovery_requested: false,
        first_recovery_trigger: None,
        released_recovery_connections: BTreeSet::new(),
        last_recovery_reset_reason: None,
        last_recovery_successor: None,
        last_recovery_attempt: None,
        last_recovery_attempt_started_at_ms: None,
        last_recovery_attempt_deadline_ms: None,
        closed_for_recovery: BTreeMap::new(),
        streams: LiveStreams::default(),
        open_journal,
        pending_open_budget,
        pending_open: None,
        pending_open_queue: VecDeque::new(),
        openings: HttpOpenings {
            renewal: offer_renewal::Renewal::negotiated(http_open_renew),
            ..HttpOpenings::default()
        },
        pending_authorization_refresh: None,
        remaining_http_refreshes: None,
        admission: Admission::Open,
        auth_expired_streams: 0,
        open_refusals_sent: crate::OpenRefusalCounts::default(),
        #[cfg(test)]
        expire_stream_calls: 0,
        #[cfg(test)]
        published_statuses: mpsc::unbounded_channel(),
        #[cfg(test)]
        published_history: Vec::new(),
        pending_outputs: PendingOutputs::default(),
        pending_output_bytes: 0,
        unframed_echo_bytes: 0,
        pending_echo_growth: None,
        peer_fence: None,
        local_fence: None,
        sent_drain_proof: false,
        quiesce: QuiesceStep::Idle,
        pending_retire: None,
        pending_forgets: BTreeMap::new(),
        pending_http_reclaims: BTreeSet::new(),
        due_readers: Vec::new(),
        due_proofs: Vec::new(),
        status_due: false,
        open_retention_exhausted_since: None,
        open_retention_paused_at: None,
        #[cfg(test)]
        read_gate_probe: read_gate_probe.clone(),
        forgotten_stream_through: 0,
        retired_streams: RetiredStreamIds::default(),
        peer_fence_message_id: None,
        rotation_started: Instant::now(),
        rotations_completed: 0,
        recoveries_completed: 0,
        socket_receive_timeouts: 0,
        relay_stopping: None,
        late_candidate_readiness_ignored: 0,
        unneeded_resets: 0,
        status_projection,
        status,
        cancellation: cancellation.clone(),
        control_local_addr,
    };
    actor.publish_status();
    #[cfg(test)]
    tests::c240_actor_loop::observe(&actor, None);
    let mut deadline_timer = tokio::time::interval_at(
        tokio::time::Instant::now() + M2_DEADLINE_POLL,
        M2_DEADLINE_POLL,
    );
    deadline_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut control_watch = Watched::asked(&mut control_stream);
    let network_lost = async move {
        if !follow_network {
            std::future::pending::<()>().await;
        }
        let moved = async {
            match control_path {
                Some((remote, local)) => tunnel_protocol::network::lost(remote, local).await,
                None => std::future::pending().await,
            }
        };
        // The relay lets go of a device that is silent for this long.
        let slept = tunnel_protocol::network::slept(tunnel_protocol::DEVICE_CONTROL_IDLE_TIMEOUT);
        tokio::select! {
            () = moved => crate::NETWORK_CHANGED,
            () = slept => crate::HOST_SLEPT,
        }
    };
    tokio::pin!(network_lost);
    let mut writer_wait = WriterWait::Idle;
    // The initial status above covers a quiet start. After any activity take
    // one final sample with empty queues before disarming the fallback tick.
    // The socket watchdogs, writer failure and cancellation stay independent.
    let mut sampled_idle = true;
    let result = loop {
        // The same gate the control branch below is guarded by: note a pause
        // or a resume for the M7-C95 give-up clock (task row M6-C148).
        actor.observe_control_read_gate_at(Instant::now());
        let poll_deadlines = !sampled_idle || !actor.maintenance_idle();
        #[cfg(test)]
        let poll_deadlines = poll_deadlines || forget_tick_hook.is_some();
        sampled_idle = false;
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => break Ok(()),
            Some(WriterFailure) = writer_failure_rx.recv() => break Err(ClientError::Transport {
                scope: "control writer",
                detail: "writer stopped".to_owned(),
            }),
            _ = deadline_timer.tick(), if poll_deadlines => {
                // Test *before* maintenance. If this pass clears the last
                // stream, barrier or carrier, sample its result next tick.
                sampled_idle = actor.maintenance_idle();
                if let Err(error) = actor.flush_pending_open() {
                    break Err(error);
                }
                if let Err(error) = actor.expire_http_open_anchors() {
                    break Err(error);
                }
                if let Err(error) = actor.flush_pending_critical_controls() {
                    break Err(error);
                }
                // STREAM_RECLAIMED is deliberately noncritical.  A queued
                // writer-full notice remains in the bounded set and is
                // retried after critical control traffic has drained.
                if let Err(error) = actor.flush_pending_http_reclaims(true) {
                    break Err(error);
                }
                if let Err(error) = actor.flush_pending_carrier_controls() {
                    break Err(error);
                }
                if let Err(error) = actor.flush_http_open_pending_resets() {
                    break Err(error);
                }
                if let Err(error) = actor.flush_maintenance_outputs().await {
                    break Err(error);
                }
                if let Err(error) = actor.apply_pending_quiesce() {
                    break Err(error);
                }
                if actor.pending_open.is_none()
                    && let Err(error) = actor.retry_pending_retire().await
                {
                    break Err(error);
                }
                #[cfg(test)]
                if let Some(gate) = forget_tick_hook.take()
                    && let Some(hook) = gate.forget_tick.get()
                {
                    (hook.seed)(&mut actor);
                    hook.entered.notify_one();
                    hook.release.notified().await;
                }
                if let Err(error) = actor.retry_pending_forget_barriers() {
                    break Err(error);
                }
                // A deferred OPEN retains its own pair and deadline, while
                // maintenance and inbound critical controls continue to make
                // bounded progress. Refresh admission handles queue pressure
                // without changing a stream's authorization state early.
                if let Err(error) = actor.refresh_authorizations().await {
                    break Err(error);
                }
                if let Err(error) = actor.handle_rotation_deadline().await {
                    break Err(error);
                }
                // Covers a writer draining without another incoming ACK.
                if actor.recovery.is_some()
                    && let Err(error) = actor.maybe_finish_recovery().await
                {
                    break Err(error);
                }
                if let Err(error) = actor.check_open_retention_exhaustion() {
                    break Err(error);
                }
            }
            // Back-pressure the owner rather than fail the session when the
            // critical spill is short of headroom (task row M6-C120).
            control = control_watch.next(), if actor.control_read_ready() => {
                if let Err(error) = actor.flush_pending_open() {
                    break Err(error);
                }
                if let Err(error) = actor.flush_pending_critical_controls() {
                    break Err(error);
                }
                match control {
                    Received::Item(Some(Ok(message))) => {
                        if let Err(error) = actor.handle_control_message(message).await {
                            break Err(error);
                        }
                    }
                    Received::Item(Some(Err(error))) => break Err(actor.control_lost_error(sanitize_error(&error.to_string()))),
                    Received::Item(None) => break Err(actor.control_lost_error("control socket closed".to_owned())),
                    // The relay's keepalive stopped arriving and nothing
                    // else did: the path is dead and no close will come.
                    Received::Silent => break Err(actor.control_silent_error()),
                }
            }
            // TCP cannot move, and no connection outlives a long sleep.
            // Reconnect now rather than after the silence.
            why = &mut network_lost => {
                break Err(ClientError::Transport {
                    scope: why,
                    detail: why.to_owned(),
                });
            }
            () = offer_renewal::sleep_until(actor.openings.renewal.next()) => {
                if let Err(error) = actor.renew_http_open_offer() {
                    break Err(error);
                }
            }
            // Critical control reads and the deadline tick stay ahead of
            // this optional continuation of the current HTTP refresh batch.
            true = wait_for_refresh_capacity(&actor.control_queue.sender), if actor.refresh_wake_eligible() => {
                if let Err(error) = actor.resume_http_refreshes().await {
                    break Err(error);
                }
            }
            Some(request) = http_requests_rx.recv() => {
                let turn = Instant::now();
                if let Err(error) = actor.handle_http_request(request).await {
                    break Err(error);
                }
                if let Err(error) = actor.drain_ready(turn, &mut http_requests_rx, &mut events_rx).await {
                    break Err(error);
                }
            }
            event = events_rx.recv() => {
                let Some(event) = event else { break Err(ClientError::Transport { scope: "data actor", detail: "event channel closed".to_owned() }); };
                let turn = Instant::now();
                if let Err(error) = actor.handle_event(event).await {
                    break Err(error);
                }
                if let Err(error) = actor.drain_ready(turn, &mut http_requests_rx, &mut events_rx).await {
                    break Err(error);
                }
            }
            // Last in the biased select. Activity on any other branch also
            // retries the queue below and cancels this capacity reservation.
            () = writer_wait.changed(&actor.active, &actor.data_budget), if writer_wait != WriterWait::Idle => {}
        }
        if let Err(error) = actor.finish_step().await {
            break Err(error);
        }
        if let Err(error) = actor.serve_due_readers().await {
            break Err(error);
        }
        writer_wait = if actor.pending_outputs.is_empty()
            && actor.active.pending_controls.is_empty()
            && actor.pending_echo_growth.is_none()
        {
            WriterWait::Idle
        } else {
            match actor.progress_pending_outputs().await {
                Ok(wait) => wait,
                Err(error) => break Err(error),
            }
        };
        actor.publish_due_status();
        #[cfg(test)]
        tests::c240_actor_loop::observe(&actor, None);
    };
    // Read before this loop cancels the token itself below: only a stop or a
    // dropped handle has cancelled it at this point.
    let result = m2_session_result(cancellation.is_cancelled(), result);
    readiness.send(Readiness::Stopping).ok();
    #[cfg(test)]
    tests::c240_actor_loop::phase("stopping");
    cancellation.cancel();
    // Keep the last HTTP progress and socket identity even if shutdown
    // overtakes the next sample. Publish Closed only after both joins.
    let final_status = actor.connection_status();
    // Closing can take seconds when the peer reads nothing. No call may reach
    // its service in that time: nobody can read its answer any more.
    actor.give_up_exchanges();
    actor.close_all_carriers().await;
    {
        // Preserve the original result-drop boundary before Closed publication.
        let _control_join = control_writer.await;
        #[cfg(test)]
        tests::c240_actor_loop::control_joined(matches!(
            _control_join,
            Ok(Ok(())) | Ok(Err(ClientError::Cancelled))
        ));
    }
    let reason = match &result {
        Ok(()) => "stopped".to_owned(),
        Err(ClientError::Cancelled) => "cancelled".to_owned(),
        Err(error) => error.safe_message(),
    };
    actor.publish_closed(final_status, &reason);
    readiness.send(Readiness::Closed { reason }).ok();
    #[cfg(test)]
    tests::c240_actor_loop::phase("closed");
    result
}

/// The M2 session's result once its loop has ended (task row M7-C84).
///
/// A stop cancels the shared token, and the carrier writers exit on that same
/// token.  The loop selects on cancellation first, but a stop that lands while
/// a deadline tick or an event is being handled resumes that body into a
/// writer that has already gone, so the body fails with, for example,
/// `stream forget barrier: data writer stopped before barrier completion`.
/// That error is the stop's own teardown, not a session fault, so once the
/// token was cancelled before the loop ended the session reports a stop.
/// Without a stop every error still fails the session.
pub(super) fn m2_session_result(
    cancellation_requested: bool,
    result: Result<(), ClientError>,
) -> Result<(), ClientError> {
    match result {
        Ok(()) => Ok(()),
        Err(error) => super::session_failure_result(cancellation_requested, error),
    }
}

pub(super) fn spawn_carrier(
    key: CarrierKey,
    socket_sink: ClientSink,
    socket_stream: ClientStream,
    events: mpsc::Sender<ActorEvent>,
    cancellation: CancellationToken,
    local_addr: Option<std::net::SocketAddr>,
    warm: Option<(WarmReading, WarmWriting)>,
) -> Carrier {
    let (warm_reading, warm_writing) = warm.unzip();
    let (tx, receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    let reader_key = key.clone();
    let reader_events = events.clone();
    let reader_cancel = cancellation.child_token();
    let reader_cancel_for_carrier = reader_cancel.clone();
    let reader = tokio::spawn(async move {
        carrier_reader_loop(
            reader_key,
            socket_stream,
            reader_events,
            reader_cancel,
            warm_reading,
        )
        .await;
    });
    let writer_key = key.clone();
    let writer_events = events;
    // Closing a single carrier ends its actor notifications and filler.
    // Only session shutdown cancels ordinary commands ahead of Close.
    let writer_closing = reader_cancel_for_carrier.clone();
    let writer_failure_announced = Arc::new(AtomicBool::new(false));
    let announced = Arc::clone(&writer_failure_announced);
    let writer = tokio::spawn(async move {
        carrier_writer_loop(
            writer_key,
            socket_sink,
            receiver,
            writer_events,
            (cancellation, writer_closing),
            announced,
            warm_writing,
        )
        .await;
    });
    Carrier {
        writer_failure_announced,
        key,
        local_addr,
        tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: reader_cancel_for_carrier,
        reader: Some(reader),
        writer: Some(writer),
    }
}

pub(super) async fn send_carrier_event(
    events: &mpsc::Sender<ActorEvent>,
    event: ActorEvent,
    cancellation: &CancellationToken,
) -> bool {
    tokio::select! {
        _ = cancellation.cancelled() => false,
        result = events.send(event) => result.is_ok(),
    }
}

/// Publish a data-writer failure before waiting for the actor's ordered event
/// queue.  Closing and dropping the command receiver makes the failure
/// visible to reservations immediately; the event still follows every event
/// already queued for the actor.
pub(super) async fn send_writer_failure(
    key: CarrierKey,
    mut receiver: mpsc::Receiver<CarrierCommand>,
    events: mpsc::Sender<ActorEvent>,
    cancellation: CancellationToken,
    writer_failure_announced: Arc<AtomicBool>,
) {
    writer_failure_announced.store(true, Ordering::Release);
    receiver.close();
    drop(receiver);
    let _ = send_carrier_event(
        &events,
        ActorEvent::Data(CarrierEvent::WriterFailed {
            key,
            detail: "data writer stopped",
        }),
        &cancellation,
    )
    .await;
}

async fn carrier_reader_loop(
    key: CarrierKey,
    stream: ClientStream,
    events: mpsc::Sender<ActorEvent>,
    cancellation: CancellationToken,
    mut warm: Option<WarmReading>,
) {
    let mut stream = Watched::new(stream);
    let mut peer_closed = false;
    let mut silent = false;
    loop {
        let next = tokio::select! {
            _ = cancellation.cancelled() => break,
            item = stream.next() => item,
        };
        let next = match next {
            Received::Item(item) => item,
            // Every data socket has this reader, a rotation's candidate
            // included, so each is held to the deadline on its own.
            Received::Silent => {
                silent = true;
                break;
            }
        };
        match next {
            Some(Ok(Message::Close(_))) => {
                peer_closed = true;
                break;
            }
            // Filler ends here. Invalid filler goes on to the actor, where
            // it is refused like any malformed frame.
            Some(Ok(Message::Binary(bytes)))
                if warm.as_mut().is_some_and(|warm| warm.take(&bytes)) => {}
            Some(Ok(message)) => {
                if !send_carrier_event(
                    &events,
                    ActorEvent::Data(CarrierEvent::Message {
                        key: key.clone(),
                        message: message.into(),
                    }),
                    &cancellation,
                )
                .await
                {
                    return;
                }
            }
            Some(Err(_)) | None => break,
        }
    }
    let _ = send_carrier_event(
        &events,
        ActorEvent::Data(CarrierEvent::ReaderClosed {
            key,
            peer_closed,
            silent,
        }),
        &cancellation,
    )
    .await;
}

/// Send a queued frame, and with it what is queued behind it, up to about one
/// TLS record: many small frames then cost one write instead of one each. It
/// takes only what is there already, so a lone frame never waits. The command
/// that ended the batch comes back, because it must follow the write.
pub(super) async fn send_queued<S: futures_util::Sink<Message> + Unpin>(
    sink: &mut S,
    mut first: QueuedCarrierFrame,
    queue: &mut mpsc::Receiver<CarrierCommand>,
) -> Result<Option<CarrierCommand>, S::Error> {
    // The first frame owns the whole batch's reservation until flush or
    // cancellation. All bytes were already charged against the same limit.
    let mut after = None;
    sink.feed(Message::Binary(std::mem::take(&mut first.bytes).into()))
        .await?;
    while first.bytes_len < WRITE_BATCH_BYTES {
        match queue.try_recv() {
            Ok(CarrierCommand::Frame(mut frame)) if Arc::ptr_eq(&first.budget, &frame.budget) => {
                first.bytes_len += std::mem::take(&mut frame.bytes_len);
                let bytes = std::mem::take(&mut frame.bytes);
                drop(frame);
                sink.feed(Message::Binary(bytes.into())).await?;
            }
            Ok(command) => {
                after = Some(command);
                break;
            }
            Err(_) => break,
        }
    }
    sink.flush().await?;
    Ok(after)
}

/// Why the writer loop went round.
enum WriterTurn {
    Cancelled,
    Command(Option<CarrierCommand>),
    WarmChanged(Result<(), tunnel_protocol::WarmError>),
    Filler,
}

/// While closing a carrier the actor joins its writer and cannot drain
/// the event queue. End any blocked notification on that carrier's close
/// token. The session token alone would strand the writer until timeout.
async fn carrier_writer_loop(
    key: CarrierKey,
    mut sink: ClientSink,
    mut receiver: mpsc::Receiver<CarrierCommand>,
    events: mpsc::Sender<ActorEvent>,
    (cancellation, closing): (CancellationToken, CancellationToken),
    writer_failure_announced: Arc<AtomicBool>,
    mut warm: Option<WarmWriting>,
) {
    let mut explicit_close = false;
    // What followed the last batch in the queue. It goes before the queue.
    let mut after_batch = None;
    loop {
        let wants_filler = warm
            .as_ref()
            .is_some_and(|warm| warm.wants_write() && !closing.is_cancelled());
        // Commands go before filler, and filler is one message per turn.
        let turn = tokio::select! {
            biased;
            _ = cancellation.cancelled() => WriterTurn::Cancelled,
            command = async {
                match after_batch.take() {
                    Some(command) => Some(command),
                    None => receiver.recv().await,
                }
            } => WriterTurn::Command(command),
            changed = async {
                match warm.as_mut() {
                    Some(warm) => warm.changed().await,
                    None => std::future::pending().await,
                }
            } => WriterTurn::WarmChanged(changed),
            () = std::future::ready(()), if wants_filler => WriterTurn::Filler,
        };
        let close_limit = if warm.as_ref().is_some_and(WarmWriting::may_block_close) {
            WARM_CLOSE_LIMIT
        } else {
            M2_CLOSE_TIMEOUT
        };
        let command = match turn {
            WriterTurn::Cancelled | WriterTurn::Command(None) => {
                let _ = tokio::time::timeout(close_limit, sink.close()).await;
                break;
            }
            WriterTurn::Command(Some(command)) => command,
            WriterTurn::WarmChanged(Ok(())) => continue,
            WriterTurn::WarmChanged(Err(_)) => {
                // The reader could not tell that this ACK was wrong. It ends
                // the session as the malformed frame that it is.
                let _ = send_carrier_event(
                    &events,
                    ActorEvent::Data(CarrierEvent::Message {
                        key: key.clone(),
                        message: CarrierMessage::Binary(Err(FrameError::InvalidMagic(
                            tunnel_protocol::warm::WARM_MAGIC,
                        ))),
                    }),
                    &closing,
                )
                .await;
                continue;
            }
            WriterTurn::Filler => {
                let Some(warm) = warm.as_mut() else {
                    continue;
                };
                match warm.write_one(&mut sink, &closing).await {
                    FillerWrite::Written => continue,
                    // The actor is waiting for this task. Only drop.
                    FillerWrite::Cancelled => return,
                    FillerWrite::Failed => {
                        drop(sink);
                        send_writer_failure(
                            key,
                            receiver,
                            events,
                            closing,
                            writer_failure_announced,
                        )
                        .await;
                        return;
                    }
                }
            }
        };
        match command {
            CarrierCommand::Frame(frame) => {
                let write = send_queued(&mut sink, frame, &mut receiver);
                let result = tokio::time::timeout(M2_WRITER_TIMEOUT, write).await;
                match result {
                    // Real traffic uses the socket now, so filler is over for
                    // good and this loop need not watch for it any more.
                    Ok(Ok(after)) => {
                        warm = None;
                        after_batch = after;
                    }
                    _ => {
                        send_writer_failure(
                            key,
                            receiver,
                            events,
                            closing,
                            writer_failure_announced,
                        )
                        .await;
                        return;
                    }
                }
            }
            CarrierCommand::Barrier => {
                let _ = send_carrier_event(
                    &events,
                    ActorEvent::Data(CarrierEvent::BarrierComplete { key: key.clone() }),
                    &closing,
                )
                .await;
            }
            CarrierCommand::Close(reply) => {
                explicit_close = true;
                let _ = tokio::time::timeout(close_limit, sink.close()).await;
                let _ = reply.send(());
                break;
            }
        }
    }
    if !explicit_close {
        let _ = send_carrier_event(
            &events,
            ActorEvent::Data(CarrierEvent::WriterClosed { key }),
            &closing,
        )
        .await;
    }
}

impl M2Actor {
    /// Return the immutable stream ceiling selected for this session. The
    /// process may be configured for `small-256`, but a missing/legacy peer
    /// capability keeps this actor at the ordinary 64-stream shape and thus
    /// avoids allocating larger channels or replay tables for idle exits.
    pub(super) fn stream_limit(&self) -> usize {
        if self.http_open_256_enabled {
            self.config.limits.max_streams
        } else {
            self.config
                .limits
                .max_streams
                .min(crate::config::DEFAULT_MAX_STREAMS)
        }
    }

    /// Signal each actual freeze edge, including a thaw within the same
    /// actor turn. Ordinary DATA and ACKs need no per-exchange watch update.
    ///
    /// Every freeze means that the handover has begun, or that the attempt or
    /// the old socket is lost, so it also ends filler on the candidate.
    pub(super) fn apply_admission(&mut self, event: AdmissionEvent) {
        // The end of a handover can be read after its connection was lost.
        // Nothing can carry a write until recovery has a new one.
        let event = if matches!(event, AdmissionEvent::Resume)
            && is_recovery_placeholder(&self.active.key)
        {
            AdmissionEvent::Freeze
        } else {
            event
        };
        if matches!(event, AdmissionEvent::Freeze)
            && let Some(warm) = self.candidate_warm.as_ref()
        {
            warm.apply(WarmEvent::Ended);
        }
        let before = self.admission.writes_frozen();
        self.admission.apply(event);
        let frozen = self.admission.writes_frozen();
        if !before && frozen {
            self.retire_http_open_state();
        }
        if before != frozen {
            for stream in self.streams.values() {
                if let Some(http) = stream.http.as_ref() {
                    http.publish_freeze(frozen);
                }
            }
        }
    }

    pub(super) fn now_ms(&self) -> u64 {
        self.rotation_started
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }

    /// Every timed obligation in the deadline branch must be absent. The
    /// writer can release budget without another actor event, so sample once
    /// after it drains too. Completed journals are consulted on inbound
    /// messages and have no timer-driven work.
    pub(super) fn maintenance_idle(&self) -> bool {
        self.streams.is_empty()
            && self.pending_open.is_none()
            && self.pending_open_queue.is_empty()
            && self.openings.anchors.values().all(|anchor| anchor.renewed)
            && self.openings.escrow.is_empty()
            && self.openings.pending_resets.is_empty()
            && self.openings.ready.is_empty()
            && self.openings.pending_auth.is_empty()
            && self.pending_authorization_refresh.is_none()
            && self.remaining_http_refreshes.is_none()
            && self.pending_http_reclaims.is_empty()
            && self.open_retention_exhausted_since.is_none()
            && self.open_retention_paused_at.is_none()
            && self.pending_critical_controls.is_empty()
            && self.active.pending_controls.is_empty()
            && self.pending_outputs.is_empty()
            && self.pending_forgets.is_empty()
            && self.data_budget.current() == 0
            && self.rotation.phase() == RotationPhase::Active
            && self.admission == Admission::Open
            && !self.recovery_requested
            && self.recovery.is_none()
            && self.candidate.is_none()
            && self.retiring.is_none()
            && self.pending_candidate.is_none()
            && self.pending_candidate_close.is_none()
            && self.pending_retire.is_none()
            && matches!(self.quiesce, QuiesceStep::Idle)
    }

    /// COMMIT promotes the socket but keeps its pending record until
    /// COMPLETE to correlate repeated DATA_READY. Only the old carrier can
    /// expire in Retiring, even if its local half has already closed.
    pub(super) fn candidate_deadline_elapsed(&self, now: u64) -> bool {
        self.rotation.phase() != RotationPhase::Retiring
            && self
                .pending_candidate
                .as_ref()
                .is_some_and(|pending| now >= pending.deadline_ms)
    }

    pub(super) async fn handle_rotation_deadline(&mut self) -> Result<(), ClientError> {
        let now = self.now_ms();
        if self.candidate_deadline_elapsed(now) {
            return self.expire_pending_candidate().await;
        }
        if self.poll_unattached_candidate() {
            return self.lose_unattached_candidate().await;
        }
        if self.recovery.as_ref().is_some_and(|recovery| {
            recovery
                .attempt_deadline_ms
                .is_some_and(|deadline| now >= deadline)
        }) {
            if self.pending_candidate.is_some() {
                return self.expire_pending_candidate().await;
            }
            return Err(ClientError::Transport {
                scope: "retained recovery",
                detail: self.retained_recovery_detail("recovery candidate phase deadline expired"),
            });
        }
        let before = self.rotation.phase();
        let after = self.rotation.tick(now);
        match after {
            RotationPhase::Aborting if before != RotationPhase::Aborting => {
                // The owner still decides whether the known-uncommitted
                // attempt is aborted.  Freeze old writes until that decision
                // arrives; the overlap deadline must never revive them.
                self.apply_admission(AdmissionEvent::Freeze);
                if self.pending_candidate.is_some() {
                    // Neither a late dial nor an installed candidate still
                    // awaiting QUIESCE can complete this aborted handshake.
                    return self.expire_pending_candidate().await;
                }
                self.publish_status();
            }
            RotationPhase::Recovering
                if before != RotationPhase::Recovering && self.recovery.is_none() =>
            {
                return Err(ClientError::Transport {
                    scope: "data rotation",
                    detail: if self.pending_candidate_close.is_some() {
                        "candidate abort owner decision not received before overlap deadline"
                    } else {
                        "rotation deadline requires retained recovery"
                    }
                    .to_owned(),
                });
            }
            RotationPhase::Recovering
                if self
                    .recovery
                    .as_ref()
                    .is_some_and(|recovery| self.now_ms() >= recovery.deadline_ms) =>
            {
                return Err(ClientError::Transport {
                    scope: "retained recovery",
                    detail: self.retained_recovery_detail("recovery episode deadline expired"),
                });
            }
            RotationPhase::Retiring
                if self.retiring.is_some() && self.rotation.status().deadline_forced_retirement =>
            {
                // protocol.md, absolute overlap deadline: "after commit,
                // forcibly close any old transport still lingering".  The
                // machine records the forced retirement without leaving
                // `Retiring`; the connector releases its own half here rather
                // than waiting for the owner's forced COMPLETE.  The carrier
                // guard makes this arm fire exactly once per attempt.
                self.force_retire_at_overlap_deadline().await?;
            }
            RotationPhase::Closed => {
                return Err(ClientError::Transport {
                    scope: "data rotation",
                    detail: "rotation state closed".to_owned(),
                });
            }
            _ => {}
        }
        Ok(())
    }

    /// Ordinary HTTP counters are sampled on the maintenance tick by
    /// flush_maintenance_outputs, even if no new frames arrive. Keep control,
    /// terminals, and the entire handover immediately visible.
    ///
    /// Outside a handover the frames of one turn share the snapshot at its
    /// end: a small call has several, and nobody can act on the ones between.
    pub(super) fn publish_frame_status(&mut self, id: u64, kind: FrameKind) {
        if self.rotation.phase() != RotationPhase::Active || self.recovery.is_some() {
            self.publish_status();
            return;
        }
        if matches!(
            kind,
            FrameKind::Data | FrameKind::Ack | FrameKind::WindowUpdate
        ) && self.streams.get(&id).is_some_and(|s| {
            s.operation == HTTP_FORWARD_OPERATION
                && s.is_http()
                && !s.terminal()
                && s.auth.is_current()
                && !s.input.reset()
        }) {
            return;
        }
        self.status_due = true;
    }

    /// Publish what the frames of this turn changed.
    pub(super) fn publish_due_status(&mut self) {
        if std::mem::take(&mut self.status_due) {
            self.publish_status();
        }
    }

    pub(super) fn connection_status(&self) -> ConnectionStatus {
        let mut status = ConnectionStatus::default();
        self.status_update()(&mut status);
        status
    }

    /// Compute the projection before entering the watch writer. Only the
    /// short, bounded fields that can reuse the last snapshot's storage
    /// need to be filled during publication.
    fn status_update(&self) -> impl FnOnce(&mut ConnectionStatus) + '_ {
        let attempt = self.rotation.attempt_status();
        let StreamTotals {
            emitted,
            received,
            replay_frames,
            replay_bytes,
            unconfirmed,
            refreshing,
            buffered_inputs,
            ..
        } = self.streams.totals();
        let candidate = self
            .candidate
            .as_ref()
            .map(|carrier| (carrier.key.generation, carrier.key.connection_id.as_str()));
        let pending_candidate = self.pending_candidate.as_ref().map(|pending| {
            (
                pending.attempt.new_generation,
                pending.attempt.new_connection_id.as_str(),
            )
        });
        let candidate = candidate.or(pending_candidate);
        let candidate_local_addr = self
            .candidate
            .as_ref()
            .and_then(|carrier| carrier.local_addr)
            .or_else(|| {
                self.pending_candidate
                    .as_ref()
                    .and_then(|pending| pending.local_addr)
            });
        let recovery_attempt = self
            .recovery
            .as_ref()
            .map(|recovery| recovery.begin.attempt_no)
            .or(self.last_recovery_attempt);
        // These timestamps come directly from RotationState::attempt_status().  The
        // state machine caps every recovery attempt with the immutable
        // episode deadline, so diagnostics can measure observed spacing
        // without mirroring a documented delay constant.
        let recovery_attempt_started_at_ms = self
            .recovery
            .as_ref()
            .and(attempt.map(|a| a.started_at_ms))
            .or(self.last_recovery_attempt_started_at_ms);
        let recovery_attempt_deadline_ms = self
            .recovery
            .as_ref()
            .and(attempt.map(|a| a.deadline_ms))
            .or(self.last_recovery_attempt_deadline_ms);
        // A completed episode is reported only once its verified reset
        // marker is recorded (M7-C123).  Activation moves the attempt into
        // `completed_recovery` and then flushes queued output, which
        // publishes, before it records the marker and the attempt number
        // alongside it; reporting the completed episode's deadline and
        // closure roster in that window tore the snapshot into closures
        // without an attempt.  Gated on the marker, that window publishes no
        // recovery fields at all, and the next snapshot publishes all of them.
        let completed_recovery = self
            .completed_recovery
            .as_ref()
            .filter(|_| self.last_recovery_reset_reason.is_some());
        let recovery_episode_deadline_ms = self
            .recovery
            .as_ref()
            .map(|recovery| recovery.deadline_ms)
            .or_else(|| completed_recovery.map(|recovery| recovery.deadline_ms));
        let recovery_closed_connection_ids = self
            .recovery
            .as_ref()
            .map(|recovery| recovery.local_closed.closed_connection_ids.as_slice())
            .or_else(|| {
                completed_recovery
                    .map(|recovery| recovery.local_closed.closed_connection_ids.as_slice())
            })
            .unwrap_or_default();
        let recovery_identity = self
            .recovery
            .as_ref()
            .map(|recovery| &recovery.begin.attempt)
            .or(self.last_recovery_successor.as_ref());
        let phase = match self.rotation.phase() {
            RotationPhase::Active => "active",
            RotationPhase::Preparing => "preparing",
            RotationPhase::Quiescing => "quiescing",
            RotationPhase::Draining => "draining",
            RotationPhase::Committing => "committing",
            RotationPhase::Retiring => "retiring",
            RotationPhase::Aborting => "aborting",
            RotationPhase::Recovering => "recovering",
            RotationPhase::Closed => "closed",
        };
        // What this connector's drain proof is waiting for (M6-C195): owner
        // fence entries naming a stream this connector holds no state for
        // (all of them, and those fenced above zero), and entries whose
        // received cursor is still below the fence.
        let mut drain_wait_unknown_streams = 0_usize;
        let mut drain_wait_unknown_nonzero_streams = 0_usize;
        let mut drain_wait_below_fence_streams = 0_usize;
        if self.rotation.phase() == RotationPhase::Draining
            && !self.sent_drain_proof
            && let Some(fence) = self.peer_fence.as_ref()
        {
            for entry in &fence.entries {
                match self.streams.get(&entry.stream_id) {
                    None => {
                        drain_wait_unknown_streams += 1;
                        if entry.last_emitted > 0 {
                            drain_wait_unknown_nonzero_streams += 1;
                        }
                    }
                    Some(stream)
                        if stream
                            .sequence
                            .direction(Direction::RelayToConnector)
                            .recv_contiguous()
                            < entry.last_emitted =>
                    {
                        drain_wait_below_fence_streams += 1;
                    }
                    Some(_) => {}
                }
            }
        }
        let mut next = ConnectionStatus {
            phase: String::new(),
            session_id: None,
            owner_id: Some(Arc::clone(&self.owner_id)),
            epoch: Some(self.session.epoch),
            active_generation: Some(self.rotation.active_generation()),
            active_connection_id: None,
            candidate_generation: candidate.as_ref().map(|(generation, _)| *generation),
            candidate_connection_id: None,
            rotation_id: None,
            streams: self.streams.len(),
            open_journal_entries: self.open_journal.entry_count(),
            open_journal_stream_ids: Vec::new(),
            open_streams_retired: self.retired_streams.retired_count(),
            open_retired_ranges_coalesced: self.retired_streams.coalesced_gaps,
            emitted_sequences: emitted,
            received_sequences: received,
            stream_auth: crate::StreamAuthCounters {
                unconfirmed_streams: unconfirmed,
                refreshes_in_flight: refreshing,
                buffered_inputs,
                expired_streams: self.auth_expired_streams,
            },
            drain_fences: attempt
                .map_or(0, |a| a.writers_frozen.into_iter().filter(|b| *b).count()),
            drain_acks: attempt.map_or(0, |a| a.drain_proofs.into_iter().filter(|b| *b).count()),
            drain_wait_unknown_streams,
            drain_wait_unknown_nonzero_streams,
            drain_wait_below_fence_streams,
            stream_cursors: self.stream_cursor_report(
                attempt.map_or([false; 2], |a| a.writers_frozen),
                attempt.map_or([false; 2], |a| a.drain_proofs),
            ),
            replay_frames,
            replay_bytes,
            queue_frames: self.pending_outputs.len(),
            queue_bytes: self.aggregate_retained_bytes(),
            rotations_completed: self.rotations_completed,
            recoveries_completed: self.recoveries_completed,
            socket_receive_timeouts: self.socket_receive_timeouts,
            late_candidate_readiness_ignored: self.late_candidate_readiness_ignored,
            unneeded_resets: self.unneeded_resets,
            candidate_warm: self.warm_totals.snapshot(),
            control_queue: self.control_queue_counts,
            http_body_zstd: self.http_body_zstd.snapshot(),
            tcp_start: self.config.connection.tcp_start_counts(),
            fs: self.status_projection.snapshot(),
            open_refusals_sent: self.open_refusals_sent,
            recovery_attempt,
            recovery_attempt_started_at_ms,
            recovery_attempt_deadline_ms,
            recovery_episode_deadline_ms,
            recovery_closed_connection_ids: Vec::new(),
            recovery_reset_reason: self.last_recovery_reset_reason,
            recovery_old_generation: recovery_identity.map(|a| a.old_generation),
            recovery_old_connection_id: None,
            recovery_successor_generation: recovery_identity.map(|a| a.new_generation),
            recovery_successor_connection_id: None,
            control_local_addr: self.control_local_addr,
            active_local_addr: self.active.local_addr,
            candidate_local_addr,
        };
        let session_id = self.session.session_id.as_str();
        let active_id = self.rotation.active_connection_id();
        fn refresh_string(previous: &mut Option<String>, value: Option<&str>) -> Option<String> {
            value.map(|current| {
                let mut buffer = previous.take().unwrap_or_default();
                current.clone_into(&mut buffer);
                buffer
            })
        }
        let stream_ids = self
            .open_journal
            .stream_ids(crate::OPEN_JOURNAL_STREAM_IDS_REPORTED);
        move |previous| {
            next.phase = std::mem::take(&mut previous.phase);
            phase.clone_into(&mut next.phase);
            next.session_id = refresh_string(&mut previous.session_id, Some(session_id));
            next.active_connection_id =
                refresh_string(&mut previous.active_connection_id, Some(active_id));
            next.candidate_connection_id = refresh_string(
                &mut previous.candidate_connection_id,
                candidate.map(|(_, id)| id),
            );
            next.rotation_id = refresh_string(
                &mut previous.rotation_id,
                attempt.map(|a| a.identity.rotation_id.as_str()),
            );
            next.recovery_old_connection_id = refresh_string(
                &mut previous.recovery_old_connection_id,
                recovery_identity.map(|a| a.old_connection_id.as_str()),
            );
            next.recovery_successor_connection_id = refresh_string(
                &mut previous.recovery_successor_connection_id,
                recovery_identity.map(|a| a.new_connection_id.as_str()),
            );
            // The closure roster has at most two entries.
            next.recovery_closed_connection_ids =
                std::mem::take(&mut previous.recovery_closed_connection_ids);
            recovery_closed_connection_ids.clone_into(&mut next.recovery_closed_connection_ids);
            next.open_journal_stream_ids = std::mem::take(&mut previous.open_journal_stream_ids);
            next.open_journal_stream_ids.clear();
            next.open_journal_stream_ids.extend(stream_ids);
            *previous = next;
        }
    }

    pub(super) fn publish_status(&self) {
        let update = self.status_update();
        self.status.send_modify(|status| {
            update(status);
            #[cfg(test)]
            let _ = self.published_statuses.0.send(status.clone());
        });
    }

    pub(super) fn publish_closed(&self, mut status: ConnectionStatus, reason: &str) {
        status.phase = if reason == "stopped" || reason == "cancelled" {
            "closed".to_owned()
        } else {
            "failed".to_owned()
        };
        let _ = self.status.send(status);
    }

    /// What every handled message is followed by.
    pub(super) async fn finish_step(&mut self) -> Result<(), ClientError> {
        self.progress_http_openings().await?;
        if self.openings.retire_failed {
            return Err(ClientError::Protocol(
                "HTTP opening escrow could not be reset during admission freeze".to_owned(),
            ));
        }
        Ok(())
    }

    /// Handle what is queued already behind the message that began `turn`, up
    /// to [`READY_BATCH`] more and within [`READY_TIME`], before the loop
    /// looks at its other sources again. Looking costs more than most
    /// messages do. Requests go first, as in the loop.
    pub(super) async fn drain_ready(
        &mut self,
        turn: Instant,
        requests: &mut mpsc::Receiver<HttpActorRequest>,
        events: &mut mpsc::Receiver<ActorEvent>,
    ) -> Result<(), ClientError> {
        for _ in 0..READY_BATCH {
            if self.cancellation.is_cancelled() || turn.elapsed() >= READY_TIME {
                break;
            }
            // `try_recv` never yields. Without this a full queue would keep the
            // worker thread for many turns in a row, and every other task of
            // that thread would wait. Nothing is taken yet, so nothing is lost.
            tokio::task::consume_budget().await;
            let request = requests.try_recv();
            let event = match &request {
                Ok(_) => None,
                Err(_) => events.try_recv().ok(),
            };
            if request.is_err() && event.is_none() {
                break;
            }
            self.finish_step().await?;
            if let Ok(request) = request {
                self.handle_http_request(request).await?;
            } else if let Some(event) = event {
                self.handle_event(event).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn handle_event(&mut self, event: ActorEvent) -> Result<(), ClientError> {
        match event {
            ActorEvent::Data(event) => self.handle_carrier_event(event).await,
        }
    }
}

/// An uninstalled socket is owned by this future alone. Dropping a
/// stalled close at the deadline proves local closure, never peer closure.
pub(super) async fn close_unattached_socket_by(
    socket: ClientWebSocket,
    connection_id: String,
    deadline: tokio::time::Instant,
) -> ClosureEvidence {
    if tokio::time::Instant::now() < deadline
        && let Ok(closed) = tokio::time::timeout_at(
            deadline,
            close_unattached_socket(socket, connection_id.clone()),
        )
        .await
    {
        return closed;
    }
    ClosureEvidence {
        connection_id,
        local_closed: true,
        peer_closed: false,
    }
}

pub(super) async fn close_unattached_socket(
    mut socket: ClientWebSocket,
    connection_id: String,
) -> ClosureEvidence {
    #[cfg(feature = "masque")]
    let close_completed = tokio::time::timeout(M2_CLOSE_TIMEOUT, socket.close())
        .await
        .is_ok();
    #[cfg(not(feature = "masque"))]
    let close_completed = tokio::time::timeout(M2_CLOSE_TIMEOUT, socket.close(None))
        .await
        .is_ok();
    // Dropping the owned socket after the bounded close attempt is the local
    // teardown proof even when the peer does not complete a WebSocket close
    // handshake.  Keep the graceful result separate for diagnostics.
    let local_closed = true;
    let peer_closed = if close_completed {
        matches!(
            tokio::time::timeout(M2_CLOSE_TIMEOUT, async {
                loop {
                    match socket.next().await {
                        Some(Ok(Message::Close(_))) | None => break true,
                        Some(Ok(_)) => continue,
                        Some(Err(_)) => break true,
                    }
                }
            })
            .await,
            Ok(true)
        )
    } else {
        false
    };
    ClosureEvidence {
        connection_id,
        local_closed,
        peer_closed,
    }
}

pub(super) fn no_stream_forget_state(stream_id: u64) -> ResumeDirectionState {
    ResumeDirectionState {
        stream_id,
        ..ResumeDirectionState::default()
    }
}

async fn join_carrier_task(mut task: JoinHandle<()>) -> bool {
    join_carrier_task_with_timeout(&mut task, M2_CLOSE_TIMEOUT).await
}

pub(super) async fn join_carrier_task_with_timeout(
    task: &mut JoinHandle<()>,
    timeout: Duration,
) -> bool {
    match tokio::time::timeout(timeout, &mut *task).await {
        Ok(_joined) => {
            #[cfg(test)]
            tests::c240_actor_loop::carrier_task_joined(_joined.is_ok());
            true
        }
        Err(_) => {
            #[cfg(test)]
            tests::c240_actor_loop::carrier_task_joined(false);
            // A timed-out task still owns the sink until it is explicitly
            // aborted and joined.  Dropping the handle here would detach the
            // task and invalidate the local-closure evidence.
            task.abort();
            let _ = task.await;
            true
        }
    }
}

/// A blocked command queue, close reply and two task joins share one
/// deadline. Keep polling the same close after aborting the socket owners:
/// dropping that future would detach their handles before the joins.
pub(super) async fn close_carrier_by(
    carrier: Carrier,
    deadline: tokio::time::Instant,
) -> ClosureEvidence {
    let owners =
        [&carrier.reader, &carrier.writer].map(|task| task.as_ref().map(JoinHandle::abort_handle));
    let close = close_carrier(carrier);
    tokio::pin!(close);
    if tokio::time::Instant::now() < deadline
        && let Ok(evidence) = tokio::time::timeout_at(deadline, &mut close).await
    {
        return evidence;
    }
    for task in owners.into_iter().flatten() {
        task.abort();
    }
    close.await
}

pub(super) async fn close_carrier(mut carrier: Carrier) -> ClosureEvidence {
    let connection_id = carrier.key.connection_id.clone();
    #[cfg(test)]
    let recovery_placeholder = is_recovery_placeholder(&carrier.key);
    carrier.reader_cancel.cancel();
    let (reply, wait) = oneshot::channel();
    let sent_close = matches!(
        tokio::time::timeout(
            M2_CLOSE_TIMEOUT,
            carrier.tx.send(CarrierCommand::Close(reply))
        )
        .await,
        Ok(Ok(()))
    );
    // The writer can exit on the session's cancellation while this Close is
    // being queued.  tokio's receiver drains its queue when it is dropped,
    // but a send that reserved its slot before the drop and stores its value
    // after the drain leaves the Close stranded until the last sender (held
    // here) is dropped, so its reply never comes.  A finished writer answers
    // no command, so its completion ends the wait as well (task row
    // M6-C158); without this, shutdown waited the whole close timeout.
    let mut writer_finished = false;
    let _writer_closed = if sent_close {
        match carrier.writer.as_mut() {
            Some(writer) => tokio::time::timeout(M2_CLOSE_TIMEOUT, async {
                tokio::select! {
                    biased;
                    reply = wait => reply.is_ok(),
                    _joined = writer => {
                        #[cfg(test)]
                        tests::c240_actor_loop::carrier_task_joined(_joined.is_ok());
                        writer_finished = true;
                        false
                    }
                }
            })
            .await
            .unwrap_or(false),
            None => tokio::time::timeout(M2_CLOSE_TIMEOUT, wait).await.is_ok(),
        }
    } else {
        false
    };
    // A writer whose completion was observed above has been joined; its
    // handle must not be polled again.
    if writer_finished {
        carrier.writer = None;
    }
    let writer_joined = if let Some(writer) = carrier.writer.take() {
        join_carrier_task(writer).await
    } else {
        true
    };
    let reader_joined = if let Some(reader) = carrier.reader.take() {
        join_carrier_task(reader).await
    } else {
        true
    };
    #[cfg(test)]
    if !recovery_placeholder {
        // The placeholder carries receive controls and has no socket to join.
        tests::c240_actor_loop::carrier_closed(&connection_id, writer_joined && reader_joined);
    }
    ClosureEvidence {
        connection_id,
        // Joining both carrier tasks proves that no local task still owns the
        // socket.  This remains true for the forced abort path above; peer
        // closure is tracked separately by the protocol handshake.
        local_closed: writer_joined && reader_joined,
        peer_closed: false,
    }
}
