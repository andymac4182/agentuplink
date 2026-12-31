use super::*;

/// These activation fixtures record the handshake as complete to avoid
/// queuing unrelated control replies. Build the actual empty replay cursor
/// and the READY proof for this attempt, just as the two requests do.
pub(super) async fn prepare_completed_empty_handshake(actor: &mut M2Actor) {
    assert!(
        actor
            .recovery
            .as_ref()
            .unwrap()
            .begin
            .roster
            .stream_ids
            .is_empty()
    );
    actor
        .maybe_prepare_recovery_plans(true)
        .await
        .expect("empty SNAPSHOT pair");
    actor
        .maybe_prepare_recovery_plans(false)
        .await
        .expect("empty READY pair");
}

/// Build a minimal retained-recovery context for attempt `attempt_no`
/// whose first candidate `closed_candidate` has already been released.
pub(super) fn installed_recovery_context(
    actor: &mut M2Actor,
    active_key: &CarrierKey,
    attempt_no: u64,
    closed_candidate: &str,
) {
    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        format!("control-lost-{attempt_no}"),
        active_key.generation,
        active_key.generation + attempt_no,
        active_key.connection_id.clone(),
        format!("candidate-{attempt_no}"),
    );
    let roster =
        tunnel_protocol::rotation_control::StreamRoster::new("control-lost-snapshot", vec![]);
    let now = actor.now_ms();
    let begin = RecoveryBegin {
        message_id: format!("control-lost-begin-{attempt_no}"),
        reply_to: String::new(),
        attempt: attempt.clone(),
        episode_id: "control-lost-episode".to_owned(),
        attempt_no,
        roster: roster.clone(),
        remaining_ms: 1_000,
    };
    let local_closed = RecoveryClosed {
        message_id: format!("control-lost-closed-{attempt_no}"),
        reply_to: begin.message_id.clone(),
        attempt,
        episode_id: begin.episode_id.clone(),
        attempt_no,
        closed_connection_ids: vec![closed_candidate.to_owned()],
        closure_digest: "control-lost-digest".to_owned(),
    };
    actor.recovery = Some(Box::new(RecoveryRuntime {
        begin,
        local_closed,
        progress: RecoveryProgress::begun(),
        deadline_ms: now.checked_add(1_000).expect("deadline"),
        attempt_deadline_ms: None,
        authenticated_closed_connection_ids: BTreeSet::new(),
        local_snapshots: Default::default(),
        remote_snapshots: Default::default(),
        remote_ready_snapshots: Default::default(),
        readiness: None,
        replay: None,
    }));
    actor.closed_for_recovery.insert(
        closed_candidate.to_owned(),
        ClosureEvidence::closed(closed_candidate),
    );
}

/// EC-058: a retry's RECOVERY_BEGIN carries the coordinator's own
/// remaining-duration sample, taken on the coordinator's monotonic clock.
/// Attempt one is processed slowest here, because this actor is still
/// releasing the lost carrier's reader/writer tasks while it arrives, so a
/// later attempt's sample can legitimately exceed this endpoint's own
/// remaining budget by that latency difference.  The retained absolute
/// episode deadline must win by clamping rather than by failing the
/// session; an already-expired episode still fails closed.
/// Fixed gap between the first episode sample and a retry's larger
/// sample, so the clamp is exercised without depending on elapsed time.
const CLAMP_SAMPLE_GAP_MS: u64 = 500;

#[tokio::test]
async fn recovery_retry_clamps_a_larger_remaining_sample_to_the_retained_deadline() {
    let (mut actor, active_key, active_receiver, mut control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    drop(active_receiver);
    let (active_tx, mut active_commands) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    let reader_cancel = actor.active.reader_cancel.clone();
    actor.active.tx = active_tx;
    actor.active.reader = Some(tokio::spawn(async move {
        reader_cancel.cancelled().await;
    }));
    actor.active.writer = Some(tokio::spawn(async move {
        while let Some(command) = active_commands.recv().await {
            if let CarrierCommand::Close(reply) = command {
                let _ = reply.send(());
                break;
            }
        }
    }));
    actor.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &active_key);

    let roster = tunnel_protocol::rotation_control::StreamRoster::new("clamp-snapshot", vec![]);
    let episode_id = "clamp-episode".to_owned();
    let budget = actor.rotation.config().recovery_timeout_ms;
    // Attempt one establishes the retained deadline from a sample that is
    // deliberately shorter than the coordinator's full budget, so the retry
    // below presents a larger sample by construction.  Deriving the gap
    // from elapsed wall-clock time instead makes the precondition vanish on
    // a fast machine, which is how this test failed in the workspace run.
    let first_sample = budget - CLAMP_SAMPLE_GAP_MS;
    let first_attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "clamp-one",
        active_key.generation,
        active_key.generation + 1,
        active_key.connection_id.clone(),
        "clamp-candidate-one",
    );
    actor
        .handle_recovery_begin(RecoveryBegin {
            message_id: "clamp-begin-one".to_owned(),
            reply_to: String::new(),
            attempt: first_attempt.clone(),
            episode_id: episode_id.clone(),
            attempt_no: 1,
            roster: roster.clone(),
            remaining_ms: first_sample,
        })
        .await
        .expect("attempt one establishes the retained episode deadline");
    let retained_deadline = actor
        .recovery
        .as_ref()
        .expect("attempt one recovery context")
        .deadline_ms;
    let _ = drain_control_messages(&mut control_receiver);

    let first_peer_closed = {
        let recovery = actor.recovery.as_ref().expect("recovery context");
        let mut closed = RecoveryClosed {
            message_id: "clamp-closed-one".to_owned(),
            reply_to: recovery.begin.message_id.clone(),
            attempt: recovery.begin.attempt.clone(),
            episode_id: recovery.begin.episode_id.clone(),
            attempt_no: recovery.begin.attempt_no,
            closed_connection_ids: recovery.local_closed.closed_connection_ids.clone(),
            closure_digest: String::new(),
        };
        closed.closure_digest = closed
            .closure_digest_for(RecoverySide::Relay)
            .expect("relay closure digest");
        closed
    };
    actor
        .handle_recovery_closed(first_peer_closed)
        .expect("owner closure proof authenticates the first pair");
    let reserve_now = actor.now_ms();
    actor
        .rotation
        .reserve_recovery_socket(reserve_now)
        .expect("attempt one reserves the recovery socket");
    actor
        .finish_recovery_candidate_loss(
            first_attempt,
            ClosureEvidence::closed("clamp-candidate-one"),
        )
        .await
        .expect("attempt one candidate loss records local closure");

    // The coordinator's attempt-two sample is its full remaining budget,
    // which exceeds this endpoint's remaining budget by the time attempt
    // one spent being processed here.
    let second_attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "clamp-two",
        active_key.generation,
        active_key.generation + 2,
        active_key.connection_id.clone(),
        "clamp-candidate-two",
    );
    assert!(
        budget > retained_deadline.saturating_sub(actor.now_ms()),
        "the retry sample must exceed the retained remaining budget for this test to bite"
    );
    assert_eq!(
        budget - first_sample,
        CLAMP_SAMPLE_GAP_MS,
        "the gap between the two samples is fixed, not a function of elapsed time"
    );
    actor
        .handle_recovery_begin(RecoveryBegin {
            message_id: "clamp-begin-two".to_owned(),
            reply_to: String::new(),
            attempt: second_attempt,
            episode_id,
            attempt_no: 2,
            roster,
            remaining_ms: budget,
        })
        .await
        .expect("a larger retry sample is clamped, not rejected");
    assert_eq!(
        actor
            .recovery
            .as_ref()
            .expect("attempt two recovery context")
            .deadline_ms,
        retained_deadline,
        "the retained absolute episode deadline is never extended"
    );
}

/// M7-C265: the relay's last words tell a stop in order from any other
/// end of this session.
#[tokio::test]
async fn a_relay_that_stops_in_order_is_told_from_a_lost_one() {
    for (code, epochs_on, scope) in [
        (RELAY_STOPPING_CODE, 0, crate::RELAY_STOPPING_SCOPE),
        (RELAY_LET_GO_CODE, 0, crate::RELAY_LET_GO_SCOPE),
        (RELAY_STOPPING_CODE, 1, "control read"),
        (RELAY_LET_GO_CODE, 1, "control read"),
        ("AUTHORITY_UNAVAILABLE", 0, "control read"),
    ] {
        let (mut actor, _, _carrier, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let ends = ControlMessage::Rejected(Rejected::new(
            "last".to_owned(),
            "words".to_owned(),
            actor.session.session_id.clone(),
            actor.session.epoch + epochs_on,
            1,
            "session".to_owned(),
            code.to_owned(),
            "device session closed".to_owned(),
        ));
        let ends = serde_json::to_string(&ends).expect("a message");
        let taken = actor.handle_control_message(Message::Text(ends.into()));
        taken.await.expect("it goes on until its socket closes");
        let lost = actor.control_lost_error("control socket closed".to_owned());
        let ClientError::Transport { scope: found, .. } = lost else {
            panic!("a transport error");
        };
        let expected = if cfg!(feature = "rolling-update") {
            scope
        } else {
            "control read"
        };
        assert_eq!(found, expected, "{code} {epochs_on}");
    }
}

/// EC-057/IN-09: the coordinator ends an exhausted episode by closing
/// control.  The connector must keep the data-carrier trigger and the
/// attempt number in its typed terminal diagnostic instead of reporting
/// an anonymous control failure; outside recovery the generic control
/// diagnostic is unchanged.
#[test]
fn control_loss_during_retained_recovery_keeps_trigger_and_attempt() {
    let (mut actor, active_key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    assert_eq!(
        actor
            .control_lost_error("control socket closed".to_owned())
            .to_string(),
        "control read failed"
    );
    actor.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &active_key);
    installed_recovery_context(&mut actor, &active_key, 3, "candidate-2");
    let error = actor.control_lost_error("control socket closed".to_owned());
    assert_eq!(error.code(), "TRANSPORT_ERROR");
    assert_eq!(
        error.to_string(),
        format!(
            "retained recovery failed: control socket closed during retained recovery; recovery_trigger=data_reader_closed; recovery_role=active; recovery_generation={}; recovery_attempt=3",
            active_key.generation,
        )
    );
    // E1-33, hosted Linux: the owner's RECOVERY_BEGIN can arrive before
    // this connector has seen its data carrier fail, so no carrier event
    // was recorded.  The episode names the owner's announcement, and its
    // end keeps both the cause and the attempt.  Before this the detail
    // carried an attempt with no trigger, which the closed diagnostic set
    // did not know, and the whole exit read "retained recovery failed:
    // bounded rotation state failure".
    let (mut owner_first, owner_first_key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    owner_first.remember_owner_began_recovery(owner_first_key.generation);
    installed_recovery_context(&mut owner_first, &owner_first_key, 3, "candidate-2");
    assert_eq!(
        owner_first
            .control_lost_error("control socket closed".to_owned())
            .to_string(),
        format!(
            "retained recovery failed: control socket closed during retained recovery; recovery_trigger=owner_recovery_begin; recovery_role=active; recovery_generation={}; recovery_attempt=3",
            owner_first_key.generation,
        )
    );
    // A carrier event this connector saw first is still the one named.
    let (mut carrier_first, carrier_first_key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    carrier_first.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &carrier_first_key);
    carrier_first.remember_owner_began_recovery(carrier_first_key.generation);
    assert_eq!(
        carrier_first
            .first_recovery_trigger
            .map(|trigger| trigger.class),
        Some(RecoveryTriggerClass::WriterFailed)
    );
    // And an attempt with no trigger at all keeps its cause and attempt.
    assert_eq!(
        ClientError::Transport {
            scope: "retained recovery",
            detail: "control socket closed during retained recovery; recovery_attempt=3".to_owned(),
        }
        .to_string(),
        "retained recovery failed: control socket closed during retained recovery; recovery_attempt=3"
    );
    assert_eq!(
        ClientError::Transport {
            scope: "retained recovery",
            detail: "control socket closed during retained recovery; recovery_attempt=4".to_owned(),
        }
        .to_string(),
        "retained recovery failed: control socket closed during retained recovery"
    );
    // An out-of-range attempt in a detail string cannot leak through the
    // closed diagnostic set.
    assert_eq!(
        ClientError::Transport {
            scope: "retained recovery",
            detail: "control socket closed during retained recovery; recovery_trigger=data_reader_closed; recovery_role=active; recovery_generation=1; recovery_attempt=4".to_owned(),
        }
        .to_string(),
        "retained recovery failed: control socket closed during retained recovery"
    );
}

/// A DATA_READY for a recovery candidate this connector already released
/// (the relay attached it before the handshake response was lost) is late
/// rather than foreign and must not end the session; readiness for any
/// unknown carrier without a pending candidate remains a violation.
#[tokio::test]
async fn late_data_ready_for_released_recovery_candidate_is_ignored() {
    let (mut actor, active_key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    installed_recovery_context(&mut actor, &active_key, 2, "candidate-1");
    assert!(actor.pending_candidate.is_none());
    let released = DataReady {
        message_id: "late-ready".to_owned(),
        reply_to: "late-prepare".to_owned(),
        session_id: "session".to_owned(),
        epoch: 1,
        generation: active_key.generation + 1,
        connection_id: "candidate-1".to_owned(),
    };
    actor
        .handle_candidate_ready(released.clone())
        .await
        .expect("late readiness for a released candidate is ignored");
    assert!(actor.candidate.is_none() && actor.pending_candidate.is_none());
    let foreign = DataReady {
        connection_id: "candidate-9".to_owned(),
        ..released.clone()
    };
    assert!(matches!(
        actor.handle_candidate_ready(foreign).await,
        Err(ClientError::Protocol(message)) if message == "unexpected DATA_READY"
    ));
    let other_session = DataReady {
        session_id: "other-session".to_owned(),
        ..released.clone()
    };
    assert!(matches!(
        actor.handle_candidate_ready(other_session).await,
        Err(ClientError::Protocol(message)) if message == "unexpected DATA_READY"
    ));
    actor.recovery = None;
    assert!(matches!(
        actor.handle_candidate_ready(released).await,
        Err(ClientError::Protocol(message)) if message == "unexpected DATA_READY"
    ));
}

/// Task row M7-C99: the late DATA_READY above must also survive the
/// actor's real dispatch, not only the handler.  `handle_control` routes
/// a DATA_READY that binds no pending recovery candidate into the
/// ordinary rotation journal, which refused it with "DATA_READY does not
/// bind a known rotation candidate" before `handle_candidate_ready`
/// could recognise the released candidate, so the CLI exited
/// `PROTOCOL_ERROR` in `verify-m7-i08-recovery-attempts` whenever the
/// fixture's candidate close overtook the owner's DATA_READY.
#[tokio::test]
async fn late_data_ready_for_released_recovery_candidate_survives_dispatch() {
    let (mut actor, active_key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    installed_recovery_context(&mut actor, &active_key, 2, "candidate-1");
    assert!(actor.pending_candidate.is_none());
    let released = DataReady {
        message_id: "late-ready".to_owned(),
        reply_to: "late-prepare".to_owned(),
        session_id: "session".to_owned(),
        epoch: 1,
        generation: active_key.generation + 1,
        connection_id: "candidate-1".to_owned(),
    };
    actor
        .handle_control(ControlMessage::DataReady(released.clone()))
        .await
        .expect("late readiness for a released candidate is ignored on dispatch");
    assert!(actor.candidate.is_none() && actor.pending_candidate.is_none());
    assert!(
        actor.rotation_journal.is_none(),
        "an ignored late DATA_READY must not open an ordinary rotation journal"
    );
    // Only the exact released candidate is exempt: a foreign carrier, a
    // foreign session and a released one outside recovery still fail.
    let foreign = DataReady {
        message_id: "foreign-ready".to_owned(),
        connection_id: "candidate-9".to_owned(),
        ..released.clone()
    };
    assert!(matches!(
        actor
            .handle_control(ControlMessage::DataReady(foreign))
            .await,
        Err(ClientError::Protocol(_))
    ));
    let other_session = DataReady {
        message_id: "other-session-ready".to_owned(),
        session_id: "other-session".to_owned(),
        ..released.clone()
    };
    assert!(matches!(
        actor
            .handle_control(ControlMessage::DataReady(other_session))
            .await,
        Err(ClientError::Protocol(_))
    ));
    actor.recovery = None;
    let outside_recovery = DataReady {
        message_id: "outside-recovery-ready".to_owned(),
        ..released
    };
    assert!(matches!(
        actor
            .handle_control(ControlMessage::DataReady(outside_recovery))
            .await,
        Err(ClientError::Protocol(_))
    ));
}

#[tokio::test]
async fn resume_context_mismatch_reports_wire_bound_category_and_first_trigger() {
    let (mut actor, active_key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let candidate_key = CarrierKey::new(active_key.generation + 1, "candidate");
    let (candidate_tx, _candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    actor.candidate = Some(Carrier {
        writer_failure_announced: Default::default(),
        key: candidate_key.clone(),
        local_addr: None,
        tx: candidate_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    });
    actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &active_key);

    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "resume-context-red",
        active_key.generation,
        candidate_key.generation,
        active_key.connection_id.clone(),
        candidate_key.connection_id.clone(),
    );
    let roster =
        tunnel_protocol::rotation_control::StreamRoster::new("resume-context-snapshot", vec![]);
    let now = actor.now_ms();
    let recovery_deadline = now
        .checked_add(1_000)
        .expect("test recovery deadline does not overflow");
    let begin = RecoveryBegin {
        message_id: "resume-context-begin".to_owned(),
        reply_to: String::new(),
        attempt: attempt.clone(),
        episode_id: "resume-context-episode".to_owned(),
        attempt_no: 1,
        roster: roster.clone(),
        remaining_ms: 1_000,
    };
    let local_closed = RecoveryClosed {
        message_id: "resume-context-closed".to_owned(),
        reply_to: begin.message_id.clone(),
        attempt: attempt.clone(),
        episode_id: begin.episode_id.clone(),
        attempt_no: begin.attempt_no,
        closed_connection_ids: vec![active_key.connection_id.clone()],
        closure_digest: "resume-context-digest".to_owned(),
    };
    actor.recovery = Some(Box::new(RecoveryRuntime {
        begin,
        local_closed,
        progress: RecoveryProgress::prepared_for_test("resume-context-prepare"),
        deadline_ms: recovery_deadline,
        attempt_deadline_ms: None,
        authenticated_closed_connection_ids: BTreeSet::new(),
        local_snapshots: Default::default(),
        remote_snapshots: Default::default(),
        remote_ready_snapshots: Default::default(),
        readiness: None,
        replay: None,
    }));

    let error = actor
        .handle_resume(Resume {
            message_id: "resume-context-request".to_owned(),
            reply_to: "resume-context-prepare".to_owned(),
            attempt,
            snapshot_id: roster.snapshot_id,
            stage: ResumeStage::Snapshot,
            direction: Direction::RelayToConnector,
            reconnect_credential: None,
            entries: Vec::new(),
            remaining_ms: MAX_ROTATION_RECOVERY_TIMEOUT_MS + 1,
        })
        .await
        .expect_err("the Resume budget must exceed the wire recovery bound");
    assert_eq!(
        error.to_string(),
        format!(
            "RESUME recovery remaining budget exceeds protocol bound; recovery_trigger=data_writer_failed; recovery_role=active; recovery_generation={}",
            active_key.generation,
        )
    );
    let rendered = error.to_string();
    assert!(!rendered.contains("resume-context"));
    assert!(!rendered.contains("candidate"));
}

#[tokio::test]
async fn resume_accepts_bounded_queue_staleness_without_extending_deadline() {
    let (mut actor, active_key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (candidate_tx, _candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    actor.candidate = Some(Carrier {
        writer_failure_announced: Default::default(),
        key: CarrierKey::new(active_key.generation + 1, "candidate"),
        local_addr: None,
        tx: candidate_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    });
    actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &active_key);

    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "resume-stale-valid",
        active_key.generation,
        active_key.generation + 1,
        active_key.connection_id.clone(),
        "candidate",
    );
    let roster =
        tunnel_protocol::rotation_control::StreamRoster::new("resume-stale-snapshot", vec![]);
    let now = actor.now_ms();
    let local_deadline = now
        .checked_add(1_000)
        .expect("test recovery deadline does not overflow");
    let begin = RecoveryBegin {
        message_id: "resume-stale-begin".to_owned(),
        reply_to: String::new(),
        attempt: attempt.clone(),
        episode_id: "resume-stale-episode".to_owned(),
        attempt_no: 1,
        roster: roster.clone(),
        remaining_ms: 1_000,
    };
    let local_closed = RecoveryClosed {
        message_id: "resume-stale-closed".to_owned(),
        reply_to: begin.message_id.clone(),
        attempt: attempt.clone(),
        episode_id: begin.episode_id.clone(),
        attempt_no: begin.attempt_no,
        closed_connection_ids: vec![active_key.connection_id.clone()],
        closure_digest: "resume-stale-digest".to_owned(),
    };
    let closed_evidence = ClosureEvidence::closed(active_key.connection_id.clone());
    actor
        .rotation
        .transport_lost(&attempt, now, RecoveryReason::OldTransportLost)
        .expect("valid fixture enters recovery from the active carrier");
    actor
        .rotation
        .close_for_recovery(
            active_key.connection_id.clone(),
            closed_evidence.clone(),
            now,
        )
        .expect("valid fixture records old-carrier closure");
    actor
        .rotation
        .begin_recovery(
            attempt.clone(),
            roster.clone(),
            now,
            RecoveryReason::OldTransportLost,
            local_deadline,
        )
        .expect("valid fixture starts the retained recovery episode");
    actor
        .rotation
        .reserve_recovery_socket(now)
        .expect("valid fixture reserves the candidate carrier");
    actor
        .closed_for_recovery
        .insert(active_key.connection_id.clone(), closed_evidence);
    actor.recovery = Some(Box::new(RecoveryRuntime {
        begin,
        local_closed,
        progress: RecoveryProgress::prepared_for_test("resume-stale-prepare"),
        deadline_ms: local_deadline,
        attempt_deadline_ms: None,
        authenticated_closed_connection_ids: BTreeSet::new(),
        local_snapshots: Default::default(),
        remote_snapshots: Default::default(),
        remote_ready_snapshots: Default::default(),
        readiness: None,
        replay: None,
    }));

    // The relay sampled 1,001 ms before its bounded control queue delay;
    // the connector still has a live 1,000 ms local deadline.  Accepting
    // this exact identity/roster message must not move that local cap.
    for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
        let index = direction.index();
        let id = format!("resume-stale-request-{index}");
        actor
            .handle_resume(Resume {
                message_id: id.clone(),
                reply_to: "resume-stale-prepare".to_owned(),
                attempt: attempt.clone(),
                snapshot_id: roster.snapshot_id.clone(),
                stage: ResumeStage::Snapshot,
                direction,
                reconnect_credential: None,
                entries: Vec::new(),
                remaining_ms: 1_001,
            })
            .await
            .expect("bounded sender queue staleness must not extend or fail the local deadline");
        let recovery = actor.recovery.as_ref().expect("recovery remains active");
        assert_eq!(recovery.deadline_ms, local_deadline);
        assert_eq!(
            recovery.progress.snapshot_request_id(index),
            Some(id.as_str())
        );
        // Even an empty roster needs the complete snapshot pair.
        for leg in 0..2 {
            assert_eq!(recovery.progress.snapshot_replied(leg), index == 1);
        }
    }
}

#[tokio::test]
async fn resume_rejects_expired_candidate_before_deadline_tick() {
    let (mut actor, active_key, _receiver, mut control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let candidate_key = CarrierKey::new(active_key.generation + 1, "candidate-expired");
    let (candidate_tx, _candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    actor.candidate = Some(Carrier {
        writer_failure_announced: Default::default(),
        key: candidate_key.clone(),
        local_addr: None,
        tx: candidate_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    });
    actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &active_key);

    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "resume-expired-candidate",
        active_key.generation,
        candidate_key.generation,
        active_key.connection_id.clone(),
        candidate_key.connection_id.clone(),
    );
    let roster =
        tunnel_protocol::rotation_control::StreamRoster::new("expired-candidate-snapshot", vec![]);
    let now = actor.now_ms();
    let episode_deadline = now
        .checked_add(1_000)
        .expect("test recovery deadline does not overflow");
    let begin = RecoveryBegin {
        message_id: "expired-candidate-begin".to_owned(),
        reply_to: String::new(),
        attempt: attempt.clone(),
        episode_id: "expired-candidate-episode".to_owned(),
        attempt_no: 1,
        roster: roster.clone(),
        remaining_ms: 1_000,
    };
    let local_closed = RecoveryClosed {
        message_id: "expired-candidate-closed".to_owned(),
        reply_to: begin.message_id.clone(),
        attempt: attempt.clone(),
        episode_id: begin.episode_id.clone(),
        attempt_no: begin.attempt_no,
        closed_connection_ids: vec![active_key.connection_id.clone()],
        closure_digest: "expired-candidate-digest".to_owned(),
    };
    let closed_evidence = ClosureEvidence::closed(active_key.connection_id.clone());
    actor
        .rotation
        .transport_lost(&attempt, now, RecoveryReason::OldTransportLost)
        .expect("fixture enters recovery from the active carrier");
    actor
        .rotation
        .close_for_recovery(
            active_key.connection_id.clone(),
            closed_evidence.clone(),
            now,
        )
        .expect("fixture records old-carrier closure");
    actor
        .rotation
        .begin_recovery(
            attempt.clone(),
            roster.clone(),
            now,
            RecoveryReason::OldTransportLost,
            episode_deadline,
        )
        .expect("fixture starts the retained recovery episode");
    actor
        .rotation
        .reserve_recovery_socket(now)
        .expect("fixture reserves the matching candidate carrier");
    actor
        .closed_for_recovery
        .insert(active_key.connection_id.clone(), closed_evidence);
    let immutable_episode_deadline = actor
        .rotation
        .status()
        .deadline_ms
        .expect("recovery episode retains its absolute deadline");
    assert_eq!(immutable_episode_deadline, episode_deadline);
    actor.recovery = Some(Box::new(RecoveryRuntime {
        begin,
        local_closed,
        progress: RecoveryProgress::prepared_for_test("expired-candidate-prepare"),
        deadline_ms: episode_deadline,
        attempt_deadline_ms: Some(now.saturating_sub(1)),
        authenticated_closed_connection_ids: BTreeSet::new(),
        local_snapshots: Default::default(),
        remote_snapshots: Default::default(),
        remote_ready_snapshots: Default::default(),
        readiness: None,
        replay: None,
    }));

    let error = actor
        .handle_resume(Resume {
            message_id: "expired-candidate-request".to_owned(),
            reply_to: "expired-candidate-prepare".to_owned(),
            attempt,
            snapshot_id: roster.snapshot_id,
            stage: ResumeStage::Snapshot,
            direction: Direction::RelayToConnector,
            reconnect_credential: None,
            entries: Vec::new(),
            remaining_ms: 900,
        })
        .await
        .expect_err("an expired candidate must fail before the next deadline tick");
    match error {
        ClientError::Transport { scope, detail } => {
            assert_eq!(scope, "retained recovery");
            assert!(detail.contains("recovery candidate phase deadline expired"));
        }
        other => panic!("expired candidate returned the wrong error category: {other:?}"),
    }
    assert_eq!(
        actor
            .recovery
            .as_ref()
            .expect("recovery remains active")
            .deadline_ms,
        episode_deadline
    );
    assert_eq!(
        actor.rotation.status().deadline_ms,
        Some(immutable_episode_deadline)
    );
    let recovery = actor.recovery.as_ref().expect("recovery remains active");
    for index in [0, 1] {
        assert!(recovery.progress.snapshot_request_id(index).is_none());
        assert!(!recovery.progress.snapshot_replied(index));
        assert!(recovery.progress.snapshot_reply(index).is_none());
    }
    assert!(recovery.readiness.is_none());
    assert!(actor.control_journal.is_none());
    assert!(actor.pending_candidate.is_none());
    assert_eq!(
        actor.candidate.as_ref().map(|candidate| &candidate.key),
        Some(&candidate_key)
    );
    assert!(matches!(
        control_receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn resume_rejects_stale_budget_after_local_deadline_expires() {
    let (mut actor, active_key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "resume-expired-local",
        active_key.generation,
        active_key.generation + 1,
        active_key.connection_id.clone(),
        "candidate",
    );
    let roster =
        tunnel_protocol::rotation_control::StreamRoster::new("resume-expired-snapshot", vec![]);
    let now = actor.now_ms();
    let begin = RecoveryBegin {
        message_id: "resume-expired-begin".to_owned(),
        reply_to: String::new(),
        attempt: attempt.clone(),
        episode_id: "resume-expired-episode".to_owned(),
        attempt_no: 1,
        roster: roster.clone(),
        remaining_ms: 1,
    };
    let local_closed = RecoveryClosed {
        message_id: "resume-expired-closed".to_owned(),
        reply_to: begin.message_id.clone(),
        attempt: attempt.clone(),
        episode_id: begin.episode_id.clone(),
        attempt_no: begin.attempt_no,
        closed_connection_ids: vec![active_key.connection_id.clone()],
        closure_digest: "resume-expired-digest".to_owned(),
    };
    actor.recovery = Some(Box::new(RecoveryRuntime {
        begin,
        local_closed,
        progress: RecoveryProgress::prepared_for_test("resume-expired-prepare"),
        deadline_ms: now.saturating_sub(1),
        attempt_deadline_ms: None,
        authenticated_closed_connection_ids: BTreeSet::new(),
        local_snapshots: Default::default(),
        remote_snapshots: Default::default(),
        remote_ready_snapshots: Default::default(),
        readiness: None,
        replay: None,
    }));

    let error = actor
        .handle_resume(Resume {
            message_id: "resume-expired-request".to_owned(),
            reply_to: "resume-expired-prepare".to_owned(),
            attempt,
            snapshot_id: roster.snapshot_id,
            stage: ResumeStage::Snapshot,
            direction: Direction::RelayToConnector,
            reconnect_credential: None,
            entries: Vec::new(),
            remaining_ms: 1,
        })
        .await
        .expect_err("expired local deadline must fail closed");
    assert!(
        error
            .to_string()
            .contains("RESUME recovery local deadline expired")
    );
}

#[tokio::test]
async fn recovery_candidate_loss_releases_each_retry_before_next_begin() {
    let (mut actor, active_key, active_receiver, mut control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    // The production close path emits local closure evidence only for a
    // carrier with owned reader/writer tasks.  The generic unit fixture has
    // an intentionally task-free carrier, so install real joinable tasks
    // rather than treating a dropped synthetic queue receiver as a close
    // proof.
    drop(active_receiver);
    let (active_tx, mut active_commands) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    let reader_cancel = actor.active.reader_cancel.clone();
    actor.active.tx = active_tx;
    actor.active.reader = Some(tokio::spawn(async move {
        reader_cancel.cancelled().await;
    }));
    actor.active.writer = Some(tokio::spawn(async move {
        while let Some(command) = active_commands.recv().await {
            if let CarrierCommand::Close(reply) = command {
                let _ = reply.send(());
                break;
            }
        }
    }));
    actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &active_key);

    let roster =
        tunnel_protocol::rotation_control::StreamRoster::new("retry-release-snapshot", vec![]);
    let episode_id = "retry-release-episode".to_owned();
    let first_attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "retry-release-one",
        active_key.generation,
        active_key.generation + 1,
        active_key.connection_id.clone(),
        "candidate-one",
    );
    let recovery_timeout_ms = actor.rotation.config().recovery_timeout_ms;
    let first_begin = RecoveryBegin {
        message_id: "retry-release-begin-one".to_owned(),
        reply_to: String::new(),
        attempt: first_attempt.clone(),
        episode_id: episode_id.clone(),
        attempt_no: 1,
        roster: roster.clone(),
        remaining_ms: recovery_timeout_ms,
    };
    actor
        .handle_recovery_begin(first_begin)
        .await
        .expect("first recovery begin closes the active carrier");
    assert_eq!(
        actor
            .recovery
            .as_ref()
            .expect("first recovery remains active")
            .local_closed
            .closed_connection_ids,
        vec![active_key.connection_id.clone()]
    );
    let _ = drain_control_messages(&mut control_receiver);

    // Authenticate the owner's matching closure record before the first
    // candidate is lost.  The next wire roster must then contain only the
    // newly failed candidate, while the old ID remains fenced locally.
    let relay_closed = |actor: &M2Actor, message_id: &str| {
        let recovery = actor.recovery.as_ref().expect("recovery context");
        let mut closed = RecoveryClosed {
            message_id: message_id.to_owned(),
            reply_to: recovery.begin.message_id.clone(),
            attempt: recovery.begin.attempt.clone(),
            episode_id: recovery.begin.episode_id.clone(),
            attempt_no: recovery.begin.attempt_no,
            closed_connection_ids: recovery.local_closed.closed_connection_ids.clone(),
            closure_digest: String::new(),
        };
        closed.closure_digest = closed
            .closure_digest_for(RecoverySide::Relay)
            .expect("relay closure digest");
        closed
    };
    let first_peer_closed = relay_closed(&actor, "retry-release-closed-one");
    actor
        .handle_recovery_closed(first_peer_closed)
        .expect("owner closure proof authenticates the first pair");

    let first_candidate = first_attempt.new_connection_id.clone();
    let first_reserve_now = actor.now_ms();
    actor
        .rotation
        .reserve_recovery_socket(first_reserve_now)
        .expect("first candidate reserves the recovery socket");
    actor
        .finish_recovery_candidate_loss(
            first_attempt.clone(),
            ClosureEvidence::closed(first_candidate.clone()),
        )
        .await
        .expect("first candidate loss records local closure");
    assert!(
        actor
            .rotation
            .status()
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.new_connection_id == first_candidate)
    );

    let second_candidate = "candidate-two".to_owned();
    let second_attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "retry-release-two",
        active_key.generation,
        active_key.generation + 2,
        active_key.connection_id.clone(),
        second_candidate.clone(),
    );
    let second_begin = RecoveryBegin {
        message_id: "retry-release-begin-two".to_owned(),
        reply_to: String::new(),
        attempt: second_attempt.clone(),
        episode_id: episode_id.clone(),
        attempt_no: 2,
        roster: roster.clone(),
        remaining_ms: actor
            .recovery
            .as_ref()
            .expect("first recovery deadline")
            .deadline_ms
            .saturating_sub(actor.now_ms())
            .max(1),
    };
    actor
        .handle_recovery_begin(second_begin)
        .await
        .expect("attempt two releases the failed candidate before allocation");
    assert_eq!(
        actor
            .recovery
            .as_ref()
            .expect("second recovery remains active")
            .local_closed
            .closed_connection_ids,
        vec![first_candidate.clone()]
    );
    assert!(
        actor
            .released_recovery_connections
            .contains(&first_candidate),
        "attempt two must mark the first candidate released only after close_for_recovery"
    );
    let _ = drain_control_messages(&mut control_receiver);
    let second_peer_closed = relay_closed(&actor, "retry-release-closed-two");
    actor
        .handle_recovery_closed(second_peer_closed)
        .expect("owner closure proof authenticates attempt two");

    let second_reserve_now = actor.now_ms();
    actor
        .rotation
        .reserve_recovery_socket(second_reserve_now)
        .expect("second candidate reserves the recovery socket");
    actor
        .finish_recovery_candidate_loss(
            second_attempt.clone(),
            ClosureEvidence::closed(second_candidate.clone()),
        )
        .await
        .expect("second candidate loss records local closure");

    let third_candidate = "candidate-three".to_owned();
    let third_attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "retry-release-three",
        active_key.generation,
        active_key.generation + 3,
        active_key.connection_id.clone(),
        third_candidate,
    );
    let third_begin = RecoveryBegin {
        message_id: "retry-release-begin-three".to_owned(),
        reply_to: String::new(),
        attempt: third_attempt,
        episode_id,
        attempt_no: 3,
        roster,
        remaining_ms: actor
            .recovery
            .as_ref()
            .expect("second recovery deadline")
            .deadline_ms
            .saturating_sub(actor.now_ms())
            .max(1),
    };
    actor
        .handle_recovery_begin(third_begin)
        .await
        .expect("attempt three releases the second failed candidate before allocation");
    assert_eq!(
        actor
            .recovery
            .as_ref()
            .expect("third recovery remains active")
            .begin
            .attempt_no,
        3
    );
    assert_eq!(
        actor
            .recovery
            .as_ref()
            .expect("third recovery closure roster")
            .local_closed
            .closed_connection_ids,
        vec![second_candidate]
    );
}

/// E1-33: a recovery candidate that is lost before its phase deadline
/// leaves the episode waiting for the coordinator's next attempt.  The
/// candidate's phase deadline used to stay armed after the candidate was
/// released, so the next maintenance tick past it ended the whole episode
/// (`recovery candidate phase deadline expired`) with the episode budget
/// unused.  The episode must outlive the lost candidate's deadline,
/// accept the next `RECOVERY_BEGIN`, and still end at the immutable
/// episode deadline.
#[tokio::test]
async fn a_lost_recovery_candidates_phase_deadline_does_not_end_the_episode() {
    let (mut actor, active_key, active_receiver, mut control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    drop(active_receiver);
    let (active_tx, mut active_commands) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    let reader_cancel = actor.active.reader_cancel.clone();
    actor.active.tx = active_tx;
    actor.active.reader = Some(tokio::spawn(async move {
        reader_cancel.cancelled().await;
    }));
    actor.active.writer = Some(tokio::spawn(async move {
        while let Some(command) = active_commands.recv().await {
            if let CarrierCommand::Close(reply) = command {
                let _ = reply.send(());
                break;
            }
        }
    }));
    actor.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &active_key);

    let roster =
        tunnel_protocol::rotation_control::StreamRoster::new("lost-candidate-snapshot", vec![]);
    let episode_id = "lost-candidate-episode".to_owned();
    let first_attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "lost-candidate-one",
        active_key.generation,
        active_key.generation + 1,
        active_key.connection_id.clone(),
        "lost-candidate-first",
    );
    let recovery_timeout_ms = actor.rotation.config().recovery_timeout_ms;
    actor
        .handle_recovery_begin(RecoveryBegin {
            message_id: "lost-candidate-begin-one".to_owned(),
            reply_to: String::new(),
            attempt: first_attempt.clone(),
            episode_id: episode_id.clone(),
            attempt_no: 1,
            roster: roster.clone(),
            remaining_ms: recovery_timeout_ms,
        })
        .await
        .expect("first recovery begin closes the active carrier");
    let _ = drain_control_messages(&mut control_receiver);
    let mut peer_closed = {
        let recovery = actor.recovery.as_ref().expect("recovery context");
        RecoveryClosed {
            message_id: "lost-candidate-closed-one".to_owned(),
            reply_to: recovery.begin.message_id.clone(),
            attempt: recovery.begin.attempt.clone(),
            episode_id: recovery.begin.episode_id.clone(),
            attempt_no: recovery.begin.attempt_no,
            closed_connection_ids: recovery.local_closed.closed_connection_ids.clone(),
            closure_digest: String::new(),
        }
    };
    peer_closed.closure_digest = peer_closed
        .closure_digest_for(RecoverySide::Relay)
        .expect("relay closure digest");
    actor
        .handle_recovery_closed(peer_closed)
        .expect("owner closure proof authenticates the first pair");

    // The owner's ROTATE_PREPARE reserves the socket, arms the
    // candidate's phase deadline and starts the dial.  Nothing is driven
    // by hand: the deadline below is the one the handler armed.
    let (reply_to, closure_digest) = {
        let recovery = actor.recovery.as_ref().expect("recovery context");
        (
            recovery.local_closed.message_id.clone(),
            recovery
                .progress
                .combined_digest()
                .expect("both closure proofs are combined")
                .to_owned(),
        )
    };
    const CANDIDATE_PHASE_MS: u64 = 50;
    actor
        .handle_rotate_prepare(RotatePrepare {
            message_id: "lost-candidate-prepare-one".to_owned(),
            reply_to,
            attempt: first_attempt.clone(),
            attachment_purpose: DataAttachmentPurpose::Recovery {
                episode_id: episode_id.clone(),
                attempt_no: 1,
                closure_digest,
            },
            attachment_ticket: "lost-candidate-ticket".to_owned(),
            reconnect_credential: None,
            remaining_ms: CANDIDATE_PHASE_MS,
        })
        .await
        .expect("the first recovery candidate is prepared");
    let (episode_deadline_ms, candidate_deadline_ms) = {
        let recovery = actor.recovery.as_ref().expect("recovery context");
        (
            recovery.deadline_ms,
            recovery
                .attempt_deadline_ms
                .expect("ROTATE_PREPARE arms the candidate's phase deadline"),
        )
    };
    assert!(
        candidate_deadline_ms < episode_deadline_ms,
        "the candidate's phase deadline is inside the episode"
    );

    // The dial failed: the carrier event closes the candidate and
    // records it as lost.
    let first_candidate = first_attempt.new_connection_id.clone();
    actor
        .handle_carrier_event(CarrierEvent::CandidateFailed {
            attempt: Box::new(first_attempt.clone()),
            refused_before_upgrade: true,
        })
        .await
        .expect("first candidate loss records local closure");
    assert!(
        actor.pending_candidate.is_none(),
        "the candidate is released"
    );

    // The condition: the lost candidate's phase deadline has passed and
    // the episode still has budget.
    tokio::time::timeout(Duration::from_secs(5), async {
        while actor.now_ms() <= candidate_deadline_ms {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the candidate's phase deadline passes");
    assert!(
        actor.now_ms() < episode_deadline_ms,
        "the episode still has budget"
    );

    actor
        .handle_rotation_deadline()
        .await
        .expect("a released candidate's phase deadline must not end an episode with budget");
    assert!(
        actor.recovery.is_some() && actor.rotation.phase() == RotationPhase::Recovering,
        "the episode waits for the coordinator's next attempt"
    );

    // The coordinator's next attempt is accepted and attests exactly the
    // lost candidate.
    actor
        .handle_recovery_begin(RecoveryBegin {
            message_id: "lost-candidate-begin-two".to_owned(),
            reply_to: String::new(),
            attempt: RotationAttemptIdentity::new(
                "session",
                1,
                "owner",
                "lost-candidate-two",
                active_key.generation,
                active_key.generation + 2,
                active_key.connection_id.clone(),
                "lost-candidate-second",
            ),
            episode_id,
            attempt_no: 2,
            roster,
            remaining_ms: episode_deadline_ms.saturating_sub(actor.now_ms()).max(1),
        })
        .await
        .expect("attempt two starts after the lost candidate's deadline");
    let expired_at = actor.now_ms();
    let recovery = actor.recovery.as_mut().expect("second attempt context");
    assert_eq!(recovery.begin.attempt_no, 2);
    assert_eq!(
        recovery.local_closed.closed_connection_ids,
        vec![first_candidate]
    );
    assert_eq!(
        recovery.deadline_ms, episode_deadline_ms,
        "a retry never moves the episode deadline"
    );

    // The bound that remains is the episode deadline, and it still ends
    // the episode with its own published detail.
    recovery.deadline_ms = expired_at;
    let error = actor
        .handle_rotation_deadline()
        .await
        .expect_err("the episode deadline still ends the episode");
    match error {
        ClientError::Transport { scope, detail } => {
            assert_eq!(scope, "retained recovery");
            assert!(
                detail.starts_with("recovery episode deadline expired"),
                "unexpected detail: {detail}"
            );
        }
        other => panic!("episode deadline returned the wrong error category: {other:?}"),
    }
}

/// M7-C123: recovery activation moves the attempt into
/// `completed_recovery` and then flushes queued output, which publishes a
/// status snapshot, before it records the verified reset marker and the
/// attempt number.  Every snapshot published on the way must describe
/// either the attempt or its verified completion, never a torn mix such
/// as the completed attempt's closure roster with no attempt number
/// (hosted CI run 36128683568: "attempt timing without an attempt").
#[tokio::test]
async fn recovery_activation_never_publishes_a_torn_attempt_status() {
    let (mut actor, old_key, _old_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let candidate_key = CarrierKey::new(2, "candidate");
    let (candidate_tx, _candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    actor.candidate = Some(Carrier {
        writer_failure_announced: Default::default(),
        key: candidate_key.clone(),
        local_addr: None,
        tx: candidate_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    });
    actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &old_key);
    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "recovery-torn",
        old_key.generation,
        candidate_key.generation,
        old_key.connection_id.clone(),
        candidate_key.connection_id.clone(),
    );
    let roster =
        tunnel_protocol::rotation_control::StreamRoster::new("recovery-torn-snapshot", vec![]);
    let now = actor.now_ms();
    let recovery_timeout_ms = actor.rotation.config().recovery_timeout_ms;
    let deadline = now
        .checked_add(recovery_timeout_ms)
        .expect("test recovery deadline does not overflow");
    actor
        .rotation
        .transport_lost(&attempt, now, RecoveryReason::OldTransportLost)
        .expect("carrier loss enters recovery");
    let closed_evidence = ClosureEvidence::closed(old_key.connection_id.clone());
    actor
        .rotation
        .close_for_recovery(old_key.connection_id.clone(), closed_evidence.clone(), now)
        .expect("carrier closure releases its rotation allocation");
    actor
        .rotation
        .begin_recovery(
            attempt.clone(),
            roster.clone(),
            now,
            RecoveryReason::OldTransportLost,
            deadline,
        )
        .expect("recovery attempt starts");
    actor
        .rotation
        .reserve_recovery_socket(now)
        .expect("replacement is reserved");
    let begin = RecoveryBegin {
        message_id: "recovery-torn-begin".to_owned(),
        reply_to: String::new(),
        attempt,
        episode_id: "recovery-torn-episode".to_owned(),
        attempt_no: 1,
        roster,
        remaining_ms: recovery_timeout_ms,
    };
    let local_closed = RecoveryClosed {
        message_id: "recovery-torn-closed".to_owned(),
        reply_to: begin.message_id.clone(),
        attempt: begin.attempt.clone(),
        episode_id: begin.episode_id.clone(),
        attempt_no: begin.attempt_no,
        closed_connection_ids: vec![old_key.connection_id.clone()],
        closure_digest: "recovery-torn-digest".to_owned(),
    };
    actor
        .closed_for_recovery
        .insert(old_key.connection_id.clone(), closed_evidence);
    actor.recovery = Some(Box::new(RecoveryRuntime {
        begin,
        local_closed,
        progress: RecoveryProgress::finished_for_test("recovery-torn-combined"),
        deadline_ms: deadline,
        attempt_deadline_ms: None,
        authenticated_closed_connection_ids: BTreeSet::new(),
        local_snapshots: Default::default(),
        remote_snapshots: Default::default(),
        remote_ready_snapshots: Default::default(),
        readiness: None,
        replay: None,
    }));
    prepare_completed_empty_handshake(&mut actor).await;
    published_statuses(&mut actor).clear();

    actor
        .maybe_finish_recovery()
        .await
        .expect("recovery activates its replacement");

    let statuses = published_statuses(&mut actor).clone();
    assert!(
        !statuses.is_empty(),
        "activation must publish at least one status snapshot"
    );
    for (index, status) in statuses.iter().enumerate() {
        let identity_present = status.recovery_old_generation.is_some()
            || status.recovery_old_connection_id.is_some()
            || status.recovery_successor_generation.is_some()
            || status.recovery_successor_connection_id.is_some();
        if status.recovery_attempt.is_some() {
            assert!(
                status.recovery_attempt_started_at_ms.is_some()
                    && status.recovery_attempt_deadline_ms.is_some()
                    && status.recovery_episode_deadline_ms.is_some()
                    && identity_present,
                "snapshot {index} named an attempt without its timing/identity: {status:?}"
            );
        } else {
            assert!(
                status.recovery_attempt_started_at_ms.is_none()
                    && status.recovery_attempt_deadline_ms.is_none()
                    && status.recovery_episode_deadline_ms.is_none()
                    && status.recovery_closed_connection_ids.is_empty(),
                "snapshot {index} reported attempt timing, an episode deadline or closures \
                 without an attempt: {status:?}"
            );
            assert!(
                status.recovery_reset_reason.is_some() || !identity_present,
                "snapshot {index} carried identity without a reset reason: {status:?}"
            );
        }
    }
    let last = statuses.last().expect("checked non-empty above");
    assert_eq!(last.recovery_attempt, Some(1));
    assert_eq!(
        last.recovery_reset_reason,
        Some(M2_RECOVERY_RESET_FENCED_SUCCESSOR)
    );
    assert_eq!(
        last.recovery_closed_connection_ids,
        vec![old_key.connection_id.clone()]
    );
    assert_eq!(last.recovery_episode_deadline_ms, Some(deadline));
}

#[tokio::test]
async fn successive_recovery_does_not_reuse_completed_episode_closures() {
    let (mut actor, old_key, _old_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let candidate_key = CarrierKey::new(2, "candidate");
    let (candidate_tx, candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    actor.candidate = Some(Carrier {
        writer_failure_announced: Default::default(),
        key: candidate_key.clone(),
        local_addr: None,
        tx: candidate_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    });
    actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &old_key);

    let first_attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "recovery-one",
        old_key.generation,
        candidate_key.generation,
        old_key.connection_id.clone(),
        candidate_key.connection_id.clone(),
    );
    let first_roster =
        tunnel_protocol::rotation_control::StreamRoster::new("recovery-one-snapshot", vec![]);
    let now = actor.now_ms();
    let recovery_timeout_ms = actor.rotation.config().recovery_timeout_ms;
    let first_deadline = now
        .checked_add(recovery_timeout_ms)
        .expect("test recovery deadline does not overflow");
    actor
        .rotation
        .transport_lost(&first_attempt, now, RecoveryReason::OldTransportLost)
        .expect("first carrier loss enters recovery");
    let first_closed_evidence = ClosureEvidence::closed(old_key.connection_id.clone());
    actor
        .rotation
        .close_for_recovery(
            old_key.connection_id.clone(),
            first_closed_evidence.clone(),
            now,
        )
        .expect("first carrier closure releases its rotation allocation");
    actor
        .rotation
        .begin_recovery(
            first_attempt.clone(),
            first_roster.clone(),
            now,
            RecoveryReason::OldTransportLost,
            first_deadline,
        )
        .expect("first recovery attempt starts");
    actor
        .rotation
        .reserve_recovery_socket(now)
        .expect("first replacement is reserved");

    let first_begin = RecoveryBegin {
        message_id: "recovery-one-begin".to_owned(),
        reply_to: String::new(),
        attempt: first_attempt,
        episode_id: "recovery-one-episode".to_owned(),
        attempt_no: 1,
        roster: first_roster,
        remaining_ms: recovery_timeout_ms,
    };
    let first_closed = RecoveryClosed {
        message_id: "recovery-one-closed".to_owned(),
        reply_to: first_begin.message_id.clone(),
        attempt: first_begin.attempt.clone(),
        episode_id: first_begin.episode_id.clone(),
        attempt_no: first_begin.attempt_no,
        closed_connection_ids: vec![old_key.connection_id.clone()],
        closure_digest: "recovery-one-digest".to_owned(),
    };
    actor
        .closed_for_recovery
        .insert(old_key.connection_id.clone(), first_closed_evidence);
    actor.recovery = Some(Box::new(RecoveryRuntime {
        begin: first_begin,
        local_closed: first_closed.clone(),
        progress: RecoveryProgress::finished_for_test("recovery-one-combined"),
        deadline_ms: first_deadline,
        attempt_deadline_ms: None,
        authenticated_closed_connection_ids: BTreeSet::new(),
        local_snapshots: Default::default(),
        remote_snapshots: Default::default(),
        remote_ready_snapshots: Default::default(),
        readiness: None,
        replay: None,
    }));

    prepare_completed_empty_handshake(&mut actor).await;
    actor
        .maybe_finish_recovery()
        .await
        .expect("first recovery activates its replacement");
    let completed = actor
        .completed_recovery
        .as_ref()
        .expect("first recovery attestation is retained after activation");
    assert_eq!(completed.local_closed, first_closed);
    assert!(
        actor.closed_for_recovery.is_empty(),
        "closure evidence from the completed episode must not enter the next episode"
    );
    assert!(
        actor.first_recovery_trigger.is_none(),
        "the next recovery must observe a new physical trigger"
    );

    // There is no carrier writer task in this unit fixture.  Drop the
    // command receiver before the second close so `close_carrier` records
    // immediate local teardown instead of waiting for an absent close ACK.
    drop(candidate_receiver);
    let second_old_key = actor.active.key.clone();
    actor
        .mark_carrier_closed(&second_old_key, false, false)
        .await
        .expect("second active carrier records local closure");
    let second_candidate_key = CarrierKey::new(3, "second-candidate");
    let second_attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "recovery-two",
        second_old_key.generation,
        second_candidate_key.generation,
        second_old_key.connection_id.clone(),
        second_candidate_key.connection_id.clone(),
    );
    let second_begin = RecoveryBegin {
        message_id: "recovery-two-begin".to_owned(),
        reply_to: String::new(),
        attempt: second_attempt,
        episode_id: "recovery-two-episode".to_owned(),
        attempt_no: 1,
        roster: tunnel_protocol::rotation_control::StreamRoster::new(
            "recovery-two-snapshot",
            vec![],
        ),
        remaining_ms: recovery_timeout_ms,
    };
    actor
        .handle_recovery_begin(second_begin.clone())
        .await
        .expect("second recovery starts from only the current closure");
    let second_recovery = actor
        .recovery
        .as_ref()
        .expect("second recovery remains in flight");
    assert_eq!(second_recovery.begin, second_begin);
    assert_eq!(
        second_recovery.local_closed.closed_connection_ids,
        [second_old_key.connection_id.as_str()]
    );
}

#[tokio::test]
async fn full_event_queue_send_cancels_without_detaching() {
    let (events, _receiver) = mpsc::channel(1);
    events
        .try_send(ActorEvent::Data(CarrierEvent::WriterClosed {
            key: CarrierKey::new(1, "filled"),
        }))
        .expect("fill event queue");
    let cancellation = CancellationToken::new();
    let send_cancellation = cancellation.clone();
    let send = tokio::spawn(async move {
        send_carrier_event(
            &events,
            ActorEvent::Data(CarrierEvent::WriterClosed {
                key: CarrierKey::new(2, "blocked"),
            }),
            &send_cancellation,
        )
        .await
    });
    tokio::task::yield_now().await;
    cancellation.cancel();
    assert!(!send.await.expect("event sender joined"));
}

#[tokio::test]
async fn timed_out_carrier_task_is_aborted_and_joined() {
    let (dropped, dropped_rx) = oneshot::channel::<()>();
    let mut task = tokio::spawn(async move {
        let _dropped = dropped;
        std::future::pending::<()>().await;
    });
    assert!(join_carrier_task_with_timeout(&mut task, Duration::from_millis(1)).await);
    assert!(dropped_rx.await.is_err());
    assert!(task.is_finished());
}

#[tokio::test]
async fn critical_control_spill_waits_for_pending_open_pair() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    actor
        .handle_control(ControlMessage::Open(test_open(9)))
        .await
        .expect("queue pressure should defer one bounded OPEN");
    actor
        .handle_control(ControlMessage::Ping(Ping::new(
            "ping-spill",
            "session",
            1,
            1,
        )))
        .await
        .expect("critical PING should spill while the OPEN pair waits");
    assert!(actor.pending_open.is_some());
    assert_eq!(actor.pending_critical_controls.len(), 1);
    let critical_deadline = actor
        .pending_critical_controls
        .front()
        .expect("spilled PONG should have a retained deadline")
        .deadline;
    assert!(!critical_deadline.expired());
    assert!(critical_deadline.remaining(Instant::now()) <= M2_CRITICAL_CONTROL_TIMEOUT);
    assert_eq!(control_receiver.len(), 15);

    control_receiver
        .try_recv()
        .expect("first queued response should drain");
    control_receiver
        .try_recv()
        .expect("second queued response should drain");
    actor
        .flush_pending_open()
        .expect("drained queue should admit the deferred OPEN");
    actor
        .flush_pending_critical_controls()
        .expect("critical response should drain after the OPEN pair");
    assert!(actor.pending_open.is_none());
    assert!(actor.pending_critical_controls.is_empty());

    let mut queued_messages = Vec::new();
    while let Ok(item) = control_receiver.try_recv() {
        let Message::Text(text) = &item.message else {
            continue;
        };
        queued_messages
            .push(decode_control(text.as_bytes()).expect("queued control should decode"));
    }
    assert!(matches!(
        queued_messages.get(queued_messages.len().saturating_sub(3)),
        Some(ControlMessage::Opened(opened)) if opened.stream_id == 9
    ));
    assert!(matches!(
        queued_messages.get(queued_messages.len().saturating_sub(2)),
        Some(ControlMessage::AuthorizationChallenge(challenge)) if challenge.stream_id == 9
    ));
    assert!(matches!(
        queued_messages.last(),
        Some(ControlMessage::Pong(pong)) if pong.reply_to == "ping-spill"
    ));
}

#[test]
fn critical_control_spill_accepts_one_maximum_protocol_frame() {
    let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let deadline = actor
        .critical_control_deadline()
        .expect("critical deadline should be representable");
    let frame = Message::Text("x".repeat(MAX_CONTROL_MESSAGE_BYTES).into());
    actor
        .defer_critical_control(frame.clone(), deadline)
        .expect("a maximum-size protocol control frame must fit the spill");
    assert_eq!(
        actor.pending_critical_control_bytes,
        MAX_CONTROL_MESSAGE_BYTES
    );
    assert_eq!(actor.pending_critical_controls.len(), 1);
    // The spill stays bounded in bytes (M6-C120 sized it for OPEN
    // refusals, not for arbitrarily many maximum frames), and the actor
    // stops reading control before a further maximum frame could miss.
    let fitting = actor.pending_critical_control_byte_limit() / MAX_CONTROL_MESSAGE_BYTES;
    for _ in 1..fitting {
        actor
            .defer_critical_control(frame.clone(), deadline)
            .expect("frames within the byte bound fit the spill");
    }
    assert!(!actor.control_read_ready());
    assert!(matches!(
        actor.defer_critical_control(frame, deadline),
        Err(ClientError::QueueLimit)
    ));
}

/// M6-C120: while one OPEN's response pair waits for writer room, every
/// later OPEN the connector refuses is a REJECTED that waits behind it
/// in the critical spill.  The spill held four frames, so the fifth
/// refusal returned `QueueLimit` from `handle_control`, which ends the
/// session: one consumer flood took the device from every user of it.
/// Here the connector's live limit is reached with a deferred OPEN at the
/// head, then the owner's remaining outstanding OPENs (up to its
/// retained-table bound) arrive: each must be refused with a retryable
/// REJECTED `RESOURCE_EXHAUSTED`, the admitted streams and the deferred
/// OPEN must survive, and the refusals must reach the writer in order
/// once it drains.
#[tokio::test]
async fn m6c120_open_refusals_behind_a_deferred_open_never_end_the_session() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    actor
        .handle_control(ControlMessage::Open(test_open(9)))
        .await
        .expect("queue pressure should defer one bounded OPEN");
    assert!(actor.pending_open.is_some());
    let admitted: Vec<u64> = actor.streams.keys().copied().collect();
    let limit = actor.config.limits.max_streams;

    // Fill the connector's bounded OPEN queue up to its live limit.
    let mut next_stream_id = 10_u64;
    while actor.active_stream_count() + actor.pending_open_queue.len() + 1 < limit {
        actor
            .handle_control(ControlMessage::Open(test_open(next_stream_id)))
            .await
            .expect("an OPEN below the live limit is queued");
        next_stream_id += 1;
    }
    let queued = actor.pending_open_queue.len();

    // Every further OPEN is over the limit and must be refused, never
    // end the session.  The owner can have at most its retained-table
    // bound of OPENs outstanding at once.
    let outstanding = retained_stream_limit(limit);
    let refused_from = next_stream_id;
    let refusals = outstanding - admitted.len() - 1 - queued;
    assert!(refusals > M2_PENDING_CRITICAL_CONTROL_FRAMES);
    for _ in 0..refusals {
        actor
            .handle_control(ControlMessage::Open(test_open(next_stream_id)))
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "OPEN {next_stream_id} over the limit must be refused, not end the \
                     session: {}",
                    error.safe_message()
                )
            });
        next_stream_id += 1;
    }
    assert_eq!(actor.pending_critical_controls.len(), refusals);
    for stream_id in &admitted {
        assert!(actor.streams.contains_key(stream_id));
    }
    assert!(actor.pending_open.is_some());
    assert_eq!(actor.pending_open_queue.len(), queued);

    // Drain the writer: the deferred OPEN is admitted first, then the
    // spilled refusals follow it in order.
    let mut messages = Vec::new();
    for _ in 0..(outstanding * 4) {
        messages.extend(drain_control_messages(&mut control_receiver));
        actor
            .flush_pending_open()
            .expect("a drained queue resolves the deferred OPEN");
        actor
            .flush_pending_critical_controls()
            .expect("refusals drain once the OPEN pair is queued");
        if actor.pending_open.is_none() && actor.pending_critical_controls.is_empty() {
            break;
        }
    }
    messages.extend(drain_control_messages(&mut control_receiver));
    assert!(actor.pending_critical_controls.is_empty());
    let refused: Vec<u64> = messages
        .iter()
        .filter_map(|message| match message {
            ControlMessage::Rejected(rejected) => {
                assert_eq!(rejected.code, "RESOURCE_EXHAUSTED");
                Some(rejected.stream_id)
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        refused,
        (refused_from..refused_from + refusals as u64).collect::<Vec<_>>()
    );
    assert!(messages.iter().any(|message| matches!(
        message,
        ControlMessage::Opened(opened) if opened.stream_id == 9
    )));
}

/// Task row M6-C142: an actor whose control writer (16 slots) is full,
/// with OPEN 9 deferred at the head and OPENs `10..=last` queued behind
/// it in receive order.
async fn m6c142_queued_opens(
    last: u64,
    max_streams: Option<usize>,
) -> (
    M2Actor,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    let (mut actor, _active_key, carrier_receiver, control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    if let Some(max_streams) = max_streams {
        actor.config.limits.max_streams = max_streams;
    }
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    for stream_id in 9..=last {
        actor
            .handle_control(ControlMessage::Open(test_open(stream_id)))
            .await
            .expect("an OPEN below the live limit is deferred or queued");
    }
    assert_eq!(
        actor.pending_open.as_ref().map(|open| open.open.stream_id),
        Some(9)
    );
    assert_eq!(
        actor
            .pending_open_queue
            .iter()
            .map(|open| open.open.stream_id)
            .collect::<Vec<_>>(),
        (10..=last).collect::<Vec<_>>()
    );
    assert!(actor.pending_critical_controls.is_empty());
    assert_eq!(control_receiver.len(), 15);
    (actor, carrier_receiver, control_receiver)
}

fn m6c142_opened(messages: &[ControlMessage]) -> Vec<u64> {
    messages
        .iter()
        .filter_map(|message| match message {
            ControlMessage::Opened(opened) => Some(opened.stream_id),
            _ => None,
        })
        .collect()
}

/// Task row M6-C142: one flush admits every queued OPEN the writer has
/// room for, in receive order.  Before the fix it admitted the head only,
/// and the rest waited one inbound control message or one 100 ms tick
/// each.
#[tokio::test]
async fn m6c142_one_flush_admits_every_queued_open_the_writer_has_room_for() {
    let (mut actor, _carrier, mut control_receiver) = m6c142_queued_opens(14, None).await;
    drain_control_messages(&mut control_receiver);
    actor
        .flush_pending_open()
        .expect("a drained writer admits the queued OPENs");
    assert!(actor.pending_open.is_none());
    assert_eq!(
        actor.pending_open_queue.len(),
        0,
        "one flush must admit every queued OPEN the writer has room for"
    );
    for stream_id in 9..=14 {
        assert!(actor.streams.contains_key(&stream_id));
    }
    let messages = drain_control_messages(&mut control_receiver);
    assert_eq!(messages.len(), 12, "one OPENED and one challenge each");
    assert_eq!(m6c142_opened(&messages), (9..=14).collect::<Vec<_>>());
    for (index, pair) in messages.chunks(2).enumerate() {
        let stream_id = 9 + index as u64;
        assert!(matches!(
            pair,
            [
                ControlMessage::Opened(opened),
                ControlMessage::AuthorizationChallenge(challenge),
            ] if opened.stream_id == stream_id && challenge.stream_id == stream_id
        ));
    }
}

/// Task row M6-C142: the drain stops at the first OPEN the control
/// writer cannot take a response pair for.  That OPEN stays the head,
/// those behind it stay queued in order, the writer never holds more
/// than its bound, and the next flush continues from the same OPEN.
#[tokio::test]
async fn m6c142_a_head_the_writer_refuses_blocks_the_opens_behind_it() {
    let (mut actor, _carrier, mut control_receiver) = m6c142_queued_opens(19, None).await;
    drain_control_messages(&mut control_receiver);
    actor
        .flush_pending_open()
        .expect("a drained writer admits the OPENs it has room for");
    // Sixteen slots take eight response pairs: OPENs 9..=16.
    assert_eq!(control_receiver.len(), 16, "the writer holds its bound");
    assert_eq!(
        actor.pending_open.as_ref().map(|open| open.open.stream_id),
        Some(17),
        "the first OPEN the writer refused stays the head"
    );
    assert_eq!(
        actor
            .pending_open_queue
            .iter()
            .map(|open| open.open.stream_id)
            .collect::<Vec<_>>(),
        vec![18, 19],
        "the OPENs behind a refused head are neither admitted nor reordered"
    );
    for stream_id in 17..=19 {
        assert!(!actor.streams.contains_key(&stream_id));
    }
    // A flush against the still-full writer changes nothing.
    actor
        .flush_pending_open()
        .expect("a full writer is back-pressure");
    assert_eq!(control_receiver.len(), 16);
    assert_eq!(actor.pending_open_queue.len(), 2);
    let mut messages = drain_control_messages(&mut control_receiver);
    actor
        .flush_pending_open()
        .expect("the rest is admitted once the writer drains");
    messages.extend(drain_control_messages(&mut control_receiver));
    assert!(actor.pending_open.is_none() && actor.pending_open_queue.is_empty());
    assert_eq!(m6c142_opened(&messages), (9..=19).collect::<Vec<_>>());
}

/// Task row M6-C142: draining the queue keeps the live stream limit.  The
/// limit is reached part way through the drain, so the OPENs past it are
/// refused, not admitted, in the same flush.
#[tokio::test]
async fn m6c142_a_drain_never_admits_past_the_live_stream_limit() {
    let (mut actor, _carrier, mut control_receiver) = m6c142_queued_opens(12, Some(12)).await;
    // Two more streams became live while the OPENs waited.
    actor.streams.insert(100, test_stream());
    actor.streams.insert(101, test_stream());
    assert_eq!(actor.active_stream_count(), 10);
    drain_control_messages(&mut control_receiver);
    actor
        .flush_pending_open()
        .expect("the drain answers every queued OPEN");
    assert!(actor.pending_open.is_none() && actor.pending_open_queue.is_empty());
    assert_eq!(
        actor.active_stream_count(),
        12,
        "the drain stops admitting at the live limit"
    );
    assert!(actor.streams.contains_key(&9) && actor.streams.contains_key(&10));
    assert!(!actor.streams.contains_key(&11) && !actor.streams.contains_key(&12));
    let messages = drain_control_messages(&mut control_receiver);
    assert_eq!(m6c142_opened(&messages), vec![9, 10]);
    let refused: Vec<u64> = messages
        .iter()
        .filter_map(|message| match message {
            ControlMessage::Rejected(rejected) => {
                assert_eq!(rejected.code, "RESOURCE_EXHAUSTED");
                Some(rejected.stream_id)
            }
            _ => None,
        })
        .collect();
    assert_eq!(refused, vec![11, 12]);
}

/// Task row M6-C142: a refusal the drain has to spill ends the drain.
/// The OPENs behind it are answered only after the spilled response, so
/// one flush adds at most one frame to the critical spill however many
/// OPENs are queued.
#[tokio::test]
async fn m6c142_a_spilled_refusal_ends_the_drain() {
    let (mut actor, _carrier, mut control_receiver) = m6c142_queued_opens(12, Some(12)).await;
    actor.streams.insert(100, test_stream());
    actor.streams.insert(101, test_stream());
    // Room for exactly the two response pairs of OPENs 9 and 10.
    let mut messages = Vec::new();
    for _ in 0..3 {
        let item = control_receiver.try_recv().expect("a queued response");
        if let Message::Text(text) = &item.message {
            messages.push(decode_control(text.as_bytes()).expect("control decodes"));
        }
    }
    actor
        .flush_pending_open()
        .expect("a refusal with no writer room is spilled, not fatal");
    assert_eq!(control_receiver.len(), 16);
    assert_eq!(actor.active_stream_count(), 12);
    assert_eq!(
        actor.pending_critical_controls.len(),
        1,
        "the refusal of OPEN 11 waits in the spill"
    );
    assert!(actor.pending_open.is_none());
    assert_eq!(
        actor
            .pending_open_queue
            .iter()
            .map(|open| open.open.stream_id)
            .collect::<Vec<_>>(),
        vec![12],
        "the OPEN behind a spilled refusal waits for it"
    );
    // Once the writer drains, the spilled refusal leaves first.
    for _ in 0..4 {
        messages.extend(drain_control_messages(&mut control_receiver));
        actor.flush_pending_open().expect("flush");
        actor.flush_pending_critical_controls().expect("spill");
    }
    messages.extend(drain_control_messages(&mut control_receiver));
    assert!(actor.pending_open_queue.is_empty());
    assert!(actor.pending_critical_controls.is_empty());
    let refused: Vec<u64> = messages
        .iter()
        .filter_map(|message| match message {
            ControlMessage::Rejected(rejected) => Some(rejected.stream_id),
            _ => None,
        })
        .collect();
    assert_eq!(refused, vec![11, 12]);
}

/// Task row M6-C303: an actor whose data carrier has no free slot and
/// whose bounded pending-output queue (four frames) is full of another
/// stream's outputs, with confirmed record streams `1..=streams`.
struct C303Saturated {
    actor: M2Actor,
    receiver: mpsc::Receiver<CarrierCommand>,
    _control: mpsc::Receiver<crate::QueuedMessage>,
    /// Every carrier slot; dropping them drains the writer.
    held: Vec<mpsc::OwnedPermit<CarrierCommand>>,
}

const C303_QUEUE_FRAMES: usize = 4;

fn c303_saturated(streams: u64) -> C303Saturated {
    const CAPACITY: usize = M2_CARRIER_RESERVED_FRAMES + 4;
    let (mut actor, _key, receiver, control) = test_actor_with_carrier(CAPACITY);
    let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
        .expect("test deadline");
    for stream_id in 1..=streams {
        let mut stream = test_stream();
        stream.sequence = StreamState::new(stream_id, 1024).expect("test sequence");
        stream.auth.deadline = long;
        stream.auth.operation_deadline = long;
        stream
            .auth
            .transition(AuthEvent::Confirm)
            .expect("a first confirmation");
        actor.streams.insert(stream_id, stream);
    }
    let held = (0..CAPACITY)
        .map(|_| {
            actor
                .active
                .tx
                .clone()
                .try_reserve_owned()
                .expect("a free carrier slot")
        })
        .collect::<Vec<_>>();
    actor.config.limits.max_queue_frames = C303_QUEUE_FRAMES;
    for _ in 0..C303_QUEUE_FRAMES {
        actor.pending_outputs.push_back(PendingOutput {
            stream_id: 900,
            kind: FrameKind::Ack,
            payload: Vec::new(),
            reset_reason: None,
        });
    }
    C303Saturated {
        actor,
        receiver,
        _control: control,
        held,
    }
}

impl C303Saturated {
    /// Drain the writer, flush as the actor tick does, and return each
    /// sequenced frame as (stream, kind, sequence, payload).
    async fn drain(&mut self) -> Vec<(u64, FrameKind, u64, Vec<u8>)> {
        self.held.clear();
        self.actor
            .flush_pending_outputs()
            .await
            .expect("retained outputs flush");
        let mut frames = Vec::new();
        while let Ok(command) = self.receiver.try_recv() {
            if let CarrierCommand::Frame(frame) = command {
                let frame = Frame::decode(&frame.bytes).expect("frame decodes");
                frames.push((frame.stream_id, frame.kind, frame.sequence, frame.payload));
            }
        }
        frames
    }
}

/// Every emitter outside the device HTTP handler that hands a stream
/// terminal to the pending-output queue (task row M6-C303).
#[derive(Debug, Clone, Copy)]
enum C303Emitter {
    AuthorizationExpiry,
    AuthorizationInvalidated,
    RecordLimit,
    FinInsideARecord,
    Fin,
    PeerReset,
    Cancel,
    ClosedDuringRefresh,
}

impl C303Emitter {
    const ALL: [Self; 8] = [
        Self::AuthorizationExpiry,
        Self::AuthorizationInvalidated,
        Self::RecordLimit,
        Self::FinInsideARecord,
        Self::Fin,
        Self::PeerReset,
        Self::Cancel,
        Self::ClosedDuringRefresh,
    ];

    async fn emit(self, actor: &mut M2Actor) -> Result<(), ClientError> {
        match self {
            Self::AuthorizationExpiry => actor.expire_stream(1).await,
            Self::AuthorizationInvalidated => {
                actor
                    .handle_authorization_invalidated(AuthorizationInvalidated::new(
                        "invalidated",
                        "session",
                        1,
                        1,
                        "challenge",
                        1,
                        "authorization changed",
                    ))
                    .await
            }
            Self::RecordLimit => {
                let oversized = (M2_MAX_RECORD_BYTES as u32 + 1).to_be_bytes().to_vec();
                actor.dispatch_stream_records(1, oversized).await
            }
            Self::FinInsideARecord => {
                actor
                    .streams
                    .get_mut(&1)
                    .expect("stream")
                    .record_buffer
                    .push(0);
                actor.dispatch_fin(1).await
            }
            Self::Fin => actor.dispatch_fin(1).await,
            Self::PeerReset => actor.handle_peer_reset(1).await,
            Self::Cancel => {
                actor
                    .handle_cancel(Cancel::new("cancel", "session", 1, 1, "operation"))
                    .await
            }
            Self::ClosedDuringRefresh => actor.finish_stream_closed_during_refresh(1).await,
        }
    }

    fn terminal(self) -> (FrameKind, Vec<u8>) {
        let reset = |reason: u16| (FrameKind::Reset, reason.to_be_bytes().to_vec());
        match self {
            Self::AuthorizationExpiry => reset(tunnel_protocol::reset_reason::AUTHORIZATION_STALE),
            Self::AuthorizationInvalidated => reset(M2_RESET_AUTH_EXPIRED),
            Self::RecordLimit | Self::FinInsideARecord => reset(M2_RESET_RECORD_LIMIT),
            Self::PeerReset | Self::Cancel => reset(M2_RESET_PROTOCOL),
            Self::Fin | Self::ClosedDuringRefresh => (FrameKind::Fin, Vec::new()),
        }
    }
}

/// Task row M6-C303.  Each emitter's terminal, handed over while the
/// carrier and the pending-output queue are both full, used to come back
/// to the actor loop as `QueueLimit` and end the whole device session.
/// It must be retained for its stream instead, and sequenced exactly
/// once when the writer drains.
#[tokio::test]
async fn m6c303_a_terminal_the_full_queues_refuse_never_ends_the_session() {
    for emitter in C303Emitter::ALL {
        let mut saturated = c303_saturated(1);
        let result = emitter.emit(&mut saturated.actor).await;
        assert!(
            result.is_ok(),
            "{emitter:?}: one stream's terminal must not end the session: {result:?}"
        );
        let (kind, payload) = emitter.terminal();
        assert_eq!(
            saturated.actor.pending_outputs.len(),
            C303_QUEUE_FRAMES + 1,
            "{emitter:?}: the terminal takes its stream's reserved slot"
        );
        let last = saturated
            .actor
            .pending_outputs
            .back()
            .expect("the terminal is retained");
        assert_eq!((last.stream_id, last.kind), (1, kind), "{emitter:?}");
        assert_eq!(
            saturated.actor.streams[&1]
                .sequence
                .direction(Direction::ConnectorToRelay)
                .last_emitted(),
            0,
            "{emitter:?}: nothing is sequenced before the writer has room"
        );
        // The same event again queues nothing more.
        let _ = emitter.emit(&mut saturated.actor).await;
        assert_eq!(
            saturated.actor.pending_outputs.len(),
            C303_QUEUE_FRAMES + 1,
            "{emitter:?}: a repeat is not queued twice"
        );
        let frames = saturated.drain().await;
        assert_eq!(
            frames,
            vec![(1, kind, 1, payload)],
            "{emitter:?}: the terminal is sequenced exactly once"
        );
        assert!(saturated.actor.pending_outputs.is_empty(), "{emitter:?}");
        assert!(saturated.actor.streams[&1].terminal(), "{emitter:?}");
    }
}

/// Task row M6-C303: the reserved terminal slots are bounded.  Every
/// stream may hold one FIN and one RESET beyond the frame bound and no
/// more, however often its terminals are emitted, and bulk output is
/// still refused at the frame bound.
#[tokio::test]
async fn m6c303_reserved_terminals_are_bounded_by_the_stream_table() {
    const STREAMS: u64 = 6;
    let mut saturated = c303_saturated(STREAMS);
    for _ in 0..3 {
        for stream_id in 1..=STREAMS {
            saturated
                .actor
                .emit_terminal(PendingOutput {
                    stream_id,
                    kind: FrameKind::Fin,
                    payload: Vec::new(),
                    reset_reason: None,
                })
                .await
                .expect("a FIN is retained");
            saturated
                .actor
                .invalidate_stream(stream_id, M2_RESET_AUTH_EXPIRED)
                .await
                .expect("a RESET is retained");
        }
    }
    assert_eq!(
        saturated.actor.pending_outputs.len(),
        C303_QUEUE_FRAMES + 2 * STREAMS as usize,
        "one FIN and one RESET for each stream, beyond the frame bound"
    );
    assert!(
        saturated.actor.pending_outputs.len()
            <= C303_QUEUE_FRAMES
                + 2 * retained_stream_limit(saturated.actor.config.limits.max_streams)
    );
    assert_eq!(
        saturated.actor.pending_output_bytes, 0,
        "a terminal retains no payload"
    );
    // Bulk output, and a terminal that did not ask for its reserved
    // slot (the device HTTP handler's, which holds it itself), are still
    // refused at the frame bound.
    for kind in [FrameKind::Data, FrameKind::Fin] {
        let refused = saturated
            .actor
            .emit_or_defer(PendingOutput {
                stream_id: 1,
                kind,
                payload: if kind == FrameKind::Data {
                    vec![7; 16]
                } else {
                    Vec::new()
                },
                reset_reason: None,
            })
            .await;
        assert!(
            matches!(refused, Err(ClientError::QueueLimit)),
            "{kind:?}: {refused:?}"
        );
    }
    // In order: each stream's FIN leaves first, and the RESET queued
    // behind it is dropped because the stream is then terminal.
    let frames = saturated.drain().await;
    assert_eq!(
        frames,
        (1..=STREAMS)
            .map(|stream_id| (stream_id, FrameKind::Fin, 1, Vec::new()))
            .collect::<Vec<_>>()
    );
    assert!(saturated.actor.pending_outputs.is_empty());
}

/// Task row M6-C303, the case left session-fatal on purpose.  A critical
/// control reply that finds the critical spill at its bound still
/// returns `QueueLimit` and ends the session: the spill is full only
/// when the control writer has taken nothing while the actor already
/// stopped reading control (`control_read_ready`), so the control
/// channel itself is not making progress, and a reply dropped or held
/// outside the bound would leave the owner waiting on a session that
/// cannot answer it.  Each spilled reply also carries a 5 s deadline
/// that ends the session the same way.
#[tokio::test]
async fn m6c303_a_control_reply_past_the_critical_spill_bound_ends_the_session() {
    let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let deadline = actor
        .critical_control_deadline()
        .expect("critical deadline should be representable");
    let frame = Message::Text("x".into());
    let limit = actor.pending_critical_control_frame_limit();
    for filled in 0..limit {
        assert_eq!(
            actor.control_read_ready(),
            filled + M2_PENDING_CRITICAL_CONTROL_FRAMES <= limit,
            "the actor stops reading control before the spill can fill"
        );
        actor
            .defer_critical_control(frame.clone(), deadline)
            .expect("a frame within the bound fits the spill");
    }
    assert!(!actor.control_read_ready());
    let result = actor
        .handle_control(ControlMessage::Ping(Ping::new("ping", "session", 1, 1)))
        .await;
    assert!(
        matches!(result, Err(ClientError::QueueLimit)),
        "a control reply past the spill's bound fails closed: {result:?}"
    );
    assert_eq!(actor.pending_critical_controls.len(), limit);
}

/// M6-C75 and E1-28: a relay WebSocket Ping on the control socket takes
/// nothing from the actor.  The WebSocket layer answers it, so it has no
/// slot in the control queue, no place in the critical spill and no
/// deadline: a Ping that arrives while an OPEN waits for its atomic pair
/// can neither take the pair's slot nor end the session.
#[tokio::test]
async fn a_control_websocket_ping_takes_no_queue_slot_and_no_spill() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    actor
        .handle_control(ControlMessage::Open(test_open(9)))
        .await
        .expect("queue pressure should defer one bounded OPEN");
    assert!(actor.pending_open.is_some());
    let queued = control_receiver.len();
    for payload in [vec![1], vec![2]] {
        actor
            .handle_control_message(Message::Ping(payload.into()))
            .await
            .expect("a WebSocket Ping behind a pending OPEN is accepted");
    }
    assert_eq!(control_receiver.len(), queued, "no Pong was queued");
    assert!(actor.pending_critical_controls.is_empty());
    assert!(actor.pending_open.is_some());

    let mut pongs = 0;
    while let Ok(item) = control_receiver.try_recv() {
        pongs += usize::from(matches!(item.message, Message::Pong(_)));
    }
    actor
        .flush_pending_open()
        .expect("a drained queue resolves the deferred OPEN");
    assert!(actor.pending_open.is_none());
    while let Ok(item) = control_receiver.try_recv() {
        pongs += usize::from(matches!(item.message, Message::Pong(_)));
    }
    assert_eq!(pongs, 0, "the actor sends no WebSocket Pong of its own");
}

#[tokio::test]
async fn critical_control_expiry_is_observed_while_open_pair_waits() {
    let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    actor
        .handle_control(ControlMessage::Open(test_open(9)))
        .await
        .expect("OPEN should wait for its atomic pair");
    actor
        .handle_control(ControlMessage::Ping(Ping::new(
            "ping-expired",
            "session",
            1,
            1,
        )))
        .await
        .expect("PONG should enter bounded spill");
    let expired_started = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("test instant should support a bounded subtraction");
    let expired_wall = SystemTime::now()
        .checked_sub(Duration::from_secs(1))
        .expect("test wall clock should support a bounded subtraction");
    actor
        .pending_critical_controls
        .front_mut()
        .expect("PONG should remain in spill")
        .deadline = DualDeadline::new(expired_started, expired_wall, Duration::from_millis(1))
        .expect("expired test deadline should be representable");

    assert!(matches!(
        actor.flush_pending_critical_controls(),
        Err(ClientError::Transport {
            scope: "control response",
            ..
        })
    ));
    assert!(actor.pending_open.is_some());
    assert!(actor.pending_critical_controls.is_empty());
    assert_eq!(actor.pending_critical_control_bytes, 0);
}

#[tokio::test]
async fn multiple_pending_opens_preserve_head_deadline_and_fifo_order() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    actor
        .handle_control(ControlMessage::Open(test_open(9)))
        .await
        .expect("first OPEN should be retained under queue pressure");

    let (first_message_id, first_operation_deadline, first_auth_deadline) = {
        let pending = actor
            .pending_open
            .as_ref()
            .expect("first OPEN should be the pending head");
        (
            pending.open.message_id.clone(),
            pending.operation_deadline.monotonic,
            pending
                .authorization
                .as_ref()
                .expect("deferred OPEN should retain its authorization deadline")
                .auth_deadline
                .monotonic,
        )
    };

    tokio::task::yield_now().await;
    actor
        .handle_control(ControlMessage::Open(test_open(10)))
        .await
        .expect("second OPEN should join the bounded pending FIFO");
    tokio::task::yield_now().await;
    actor
        .handle_control(ControlMessage::Open(test_open(11)))
        .await
        .expect("third OPEN should join the bounded pending FIFO");

    let head = actor
        .pending_open
        .as_ref()
        .expect("later OPENs must not replace the pending head");
    assert_eq!(head.open.message_id, first_message_id);
    assert_eq!(head.operation_deadline.monotonic, first_operation_deadline);
    assert_eq!(
        head.authorization
            .as_ref()
            .expect("pending head authorization must be retained")
            .auth_deadline
            .monotonic,
        first_auth_deadline
    );
    assert_eq!(actor.pending_open_queue.len(), 2);
    assert_eq!(actor.pending_open_queue[0].open.stream_id, 10);
    assert_eq!(actor.pending_open_queue[1].open.stream_id, 11);
    assert!(
        actor.pending_open_queue[0].operation_deadline.monotonic
            <= actor.pending_open_queue[1].operation_deadline.monotonic,
        "queued OPEN deadlines must retain receive order"
    );
    assert_eq!(actor.streams.len(), 8);

    control_receiver
        .try_recv()
        .expect("first queued response should drain");
    control_receiver
        .try_recv()
        .expect("second queued response should drain");
    actor
        .flush_pending_open()
        .expect("the retained head should admit after its pair has room");
    // The same flush goes on to the next queued OPEN (M6-C142); the
    // writer has one slot left, so it becomes the head and waits.
    assert_eq!(
        actor.pending_open.as_ref().map(|open| open.open.stream_id),
        Some(10)
    );
    assert_eq!(actor.pending_open_queue.len(), 1);
    assert_eq!(actor.pending_open_queue[0].open.stream_id, 11);
    assert!(actor.streams.contains_key(&9));
    assert!(!actor.streams.contains_key(&10));
}

#[tokio::test]
async fn expired_pending_open_does_not_block_spilled_critical_response() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    actor
        .handle_control(ControlMessage::Open(test_open(9)))
        .await
        .expect("queue pressure should retain the OPEN");
    actor
        .handle_control(ControlMessage::Ping(Ping::new(
            "expired-ping",
            "session",
            1,
            1,
        )))
        .await
        .expect("critical PING should spill behind the pending OPEN");

    let expired_started = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("test instant should support bounded subtraction");
    let expired_wall = SystemTime::now()
        .checked_sub(Duration::from_secs(1))
        .expect("test wall clock should support bounded subtraction");
    let expired = DualDeadline::new(expired_started, expired_wall, Duration::from_millis(1))
        .expect("expired test deadline should be representable");
    let pending = actor
        .pending_open
        .as_mut()
        .expect("queue pressure should retain the OPEN");
    pending.operation_deadline = expired;
    pending
        .authorization
        .as_mut()
        .expect("deferred OPEN should retain authorization state")
        .auth_deadline = expired;

    control_receiver
        .try_recv()
        .expect("first queued response should drain");
    control_receiver
        .try_recv()
        .expect("second queued response should drain");
    actor
        .flush_pending_open()
        .expect("expired OPEN should produce a bounded refusal");
    actor
        .flush_pending_critical_controls()
        .expect("the spilled critical response should still make progress");
    assert!(actor.pending_open.is_none());
    assert!(actor.pending_critical_controls.is_empty());

    let mut queued = Vec::new();
    while let Ok(item) = control_receiver.try_recv() {
        let Message::Text(text) = &item.message else {
            continue;
        };
        queued.push(decode_control(text.as_bytes()).expect("queued control should decode"));
    }
    let pong_index = queued.iter().position(
        |message| matches!(message, ControlMessage::Pong(pong) if pong.reply_to == "expired-ping"),
    );
    let rejection_index = queued.iter().position(|message| {
        matches!(
            message,
            ControlMessage::Rejected(rejected)
                if rejected.stream_id == 9 && rejected.code == "AUTHORIZATION_EXPIRED"
        )
    });
    assert!(
        pong_index.is_some(),
        "spilled critical PING should be delivered"
    );
    assert!(
        rejection_index.is_some(),
        "expired pending OPEN should receive a typed refusal"
    );
    assert!(
        pong_index.expect("spilled PING should have an index")
            < rejection_index.expect("expired OPEN should have an index"),
        "critical responses must retain their receive order"
    );
}

#[tokio::test]
async fn cancel_removes_pending_open_head_and_queued_entry() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    let head_open = test_open(9);
    let queued_open = test_open(10);
    actor
        .handle_control(ControlMessage::Open(head_open.clone()))
        .await
        .expect("first OPEN should be retained under queue pressure");
    actor
        .handle_control(ControlMessage::Open(queued_open.clone()))
        .await
        .expect("second OPEN should enter the bounded pending FIFO");
    let retained_before_cancel = actor.pending_open_budget.current();
    assert!(
        retained_before_cancel > 0,
        "the pending head and FIFO entry must hold parsed OPEN budget"
    );
    assert_eq!(
        actor
            .pending_open
            .as_ref()
            .expect("first OPEN should remain the pending head")
            .open
            .stream_id,
        head_open.stream_id
    );
    assert_eq!(actor.pending_open_queue.len(), 1);

    actor
        .handle_control(ControlMessage::Cancel(Cancel::new(
            "cancel-queued-open-wrong-operation",
            "session",
            1,
            queued_open.stream_id,
            "different-operation",
        )))
        .await
        .expect("mismatched CANCEL should remain best effort");
    assert_eq!(actor.pending_open_queue.len(), 1);

    actor
        .handle_control(ControlMessage::Cancel(Cancel::new(
            "cancel-queued-open",
            "session",
            1,
            queued_open.stream_id,
            queued_open.operation_id.clone(),
        )))
        .await
        .expect("CANCEL for a queued OPEN should be handled");
    assert!(
        actor
            .pending_open_queue
            .iter()
            .all(|pending| pending.open.stream_id != queued_open.stream_id),
        "CANCEL must remove a queued pending OPEN"
    );
    assert!(
        actor.pending_open_budget.current() < retained_before_cancel,
        "removing one queued OPEN must release only its parsed reservation"
    );
    assert!(actor.pending_open.is_some());

    actor
        .handle_control(ControlMessage::Cancel(Cancel::new(
            "cancel-head-open",
            "session",
            1,
            head_open.stream_id,
            head_open.operation_id,
        )))
        .await
        .expect("CANCEL for the pending head should be handled");
    assert!(
        actor.pending_open.is_none(),
        "CANCEL must remove the deferred OPEN head"
    );
    assert!(actor.pending_open_queue.is_empty());
    assert_eq!(
        actor.pending_open_budget.current(),
        0,
        "removing the pending head must release the final parsed reservation"
    );

    actor
        .flush_pending_open()
        .expect("canceled OPENs must not fail or become admitted on retry");
    assert_eq!(actor.streams.len(), 8);
    assert!(!actor.streams.contains_key(&head_open.stream_id));
    assert!(!actor.streams.contains_key(&queued_open.stream_id));
    while let Ok(item) = control_receiver.try_recv() {
        let Message::Text(text) = &item.message else {
            continue;
        };
        let message = decode_control(text.as_bytes()).expect("queued control should decode");
        assert!(!matches!(
            &message,
            ControlMessage::Opened(opened)
                if opened.stream_id == head_open.stream_id
                    || opened.stream_id == queued_open.stream_id
        ));
        assert!(!matches!(
            &message,
            ControlMessage::AuthorizationChallenge(challenge)
                if challenge.stream_id == head_open.stream_id
                    || challenge.stream_id == queued_open.stream_id
        ));
    }
}

#[tokio::test]
async fn duplicate_open_replays_original_responses_without_refreshing_admission() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let open = test_open(1);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("initial OPEN should be admitted");
    let initial = drain_control_messages(&mut control_receiver);
    assert_eq!(
        initial.len(),
        2,
        "OPEN admission must emit OPENED plus challenge"
    );
    assert!(matches!(
        initial.first(),
        Some(ControlMessage::Opened(opened))
            if opened.reply_to == open.message_id && opened.stream_id == open.stream_id
    ));
    assert!(matches!(
        initial.get(1),
        Some(ControlMessage::AuthorizationChallenge(challenge))
            if challenge.stream_id == open.stream_id
    ));
    let before = {
        let stream = actor
            .streams
            .get(&open.stream_id)
            .expect("initial OPEN should create one stream");
        (
            stream.auth.challenge_id.clone(),
            stream.auth.nonce.clone(),
            stream.auth.deadline.monotonic,
            stream.auth.deadline.wall,
            stream.auth.operation_deadline.monotonic,
            stream.auth.operation_deadline.wall,
        )
    };

    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("an identical OPEN retry should replay its bounded responses");
    let replay = drain_control_messages(&mut control_receiver);
    assert_eq!(
        replay,
        vec![initial[0].clone()],
        "identical OPEN must replay only the immutable OPENED response"
    );
    assert_eq!(
        actor.streams.len(),
        1,
        "a retry must not admit a second stream"
    );
    let after = {
        let stream = actor
            .streams
            .get(&open.stream_id)
            .expect("the original stream must remain admitted");
        (
            stream.auth.challenge_id.clone(),
            stream.auth.nonce.clone(),
            stream.auth.deadline.monotonic,
            stream.auth.deadline.wall,
            stream.auth.operation_deadline.monotonic,
            stream.auth.operation_deadline.wall,
        )
    };
    assert_eq!(
        after, before,
        "replay must not refresh challenge or operation deadlines"
    );
}

#[tokio::test]
async fn confirmed_open_retry_does_not_replay_authorization_refresh() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    // Use a short, valid grant window so the test observes the real
    // initial-confirmation -> refresh-confirmation transition without a
    // multi-second sleep.
    actor.config.limits.grant_timeout_ms = 250;
    let open = test_open(1);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("initial OPEN should be admitted");
    let initial = drain_control_messages(&mut control_receiver);
    assert_eq!(initial.len(), 2);
    let initial_challenge = match initial.get(1) {
        Some(ControlMessage::AuthorizationChallenge(challenge)) => challenge.clone(),
        other => panic!("initial OPEN should emit its challenge, got {other:?}"),
    };
    let initial_challenge_deadline = actor
        .streams
        .get(&open.stream_id)
        .expect("initial OPEN should create one stream")
        .auth
        .deadline;
    actor
        .handle_authorization_confirmed(AuthorizationConfirmed::new(
            "initial-confirmation",
            initial_challenge.message_id.clone(),
            "session",
            1,
            open.stream_id,
            initial_challenge.challenge_id.clone(),
            initial_challenge.nonce.clone(),
            initial_challenge.permission_digest.clone(),
            initial_challenge.grant_revision,
            250,
        ))
        .await
        .expect("the initial challenge should confirm");

    tokio::time::sleep(Duration::from_millis(20)).await;
    // Keep the original 250 ms challenge deadline as the historical
    // boundary, but give the actual refreshed grant a full five seconds
    // so scheduler load cannot make this assertion race its expiry.
    actor.config.limits.grant_timeout_ms = 5_000;
    actor
        .refresh_authorizations()
        .await
        .expect("the confirmed stream should receive a real refresh challenge");
    let refresh_messages = drain_control_messages(&mut control_receiver);
    let refresh_challenge = refresh_messages.iter().find_map(|message| match message {
        ControlMessage::AuthorizationChallenge(challenge) => Some(challenge.clone()),
        _ => None,
    });
    let refresh_challenge = refresh_challenge.expect("refresh should emit one challenge");
    actor
        .handle_authorization_confirmed(AuthorizationConfirmed::new(
            "refresh-confirmation",
            refresh_challenge.message_id.clone(),
            "session",
            1,
            open.stream_id,
            refresh_challenge.challenge_id.clone(),
            refresh_challenge.nonce.clone(),
            refresh_challenge.permission_digest.clone(),
            refresh_challenge.grant_revision,
            5_000,
        ))
        .await
        .expect("the refresh challenge should confirm");

    // Let the original challenge window expire while retaining the newer
    // confirmed grant. This is the state in which replaying the old
    // challenge would incorrectly refresh authorization.
    let wait = initial_challenge_deadline
        .monotonic
        .saturating_duration_since(Instant::now())
        + Duration::from_millis(2);
    tokio::time::sleep(wait).await;
    assert!(initial_challenge_deadline.expired());
    assert!(
        !actor
            .streams
            .get(&open.stream_id)
            .expect("the refreshed stream should remain active")
            .auth
            .deadline
            .expired()
    );
    let before = {
        let stream = actor
            .streams
            .get(&open.stream_id)
            .expect("the refreshed stream should remain active");
        (
            stream.auth.challenge_id.clone(),
            stream.auth.nonce.clone(),
            stream.auth.permission_digest.clone(),
            stream.auth.grant_revision,
            stream.auth.deadline.monotonic,
            stream.auth.deadline.wall,
            stream.auth.operation_deadline.monotonic,
            stream.auth.operation_deadline.wall,
        )
    };

    actor
        .handle_control(ControlMessage::Open(open))
        .await
        .expect("a confirmed OPEN retry should replay OPENED");
    let replay = drain_control_messages(&mut control_receiver);
    assert_eq!(
        replay,
        vec![initial[0].clone()],
        "a confirmed retry must not replay the independent auth challenge"
    );
    assert!(
        !replay
            .iter()
            .any(|message| matches!(message, ControlMessage::AuthorizationChallenge(_)))
    );
    let after = {
        let stream = actor
            .streams
            .get(&1)
            .expect("the refreshed stream should remain active");
        (
            stream.auth.challenge_id.clone(),
            stream.auth.nonce.clone(),
            stream.auth.permission_digest.clone(),
            stream.auth.grant_revision,
            stream.auth.deadline.monotonic,
            stream.auth.deadline.wall,
            stream.auth.operation_deadline.monotonic,
            stream.auth.operation_deadline.wall,
        )
    };
    assert_eq!(after, before, "a retry must not refresh any auth state");
}

#[tokio::test]
async fn duplicate_pending_open_coalesces_without_refreshing_deadlines() {
    let (mut actor, _active_key, _carrier_receiver, control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should fill the bounded response queue");
    let open = test_open(9);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("the first OPEN should wait for its atomic response pair");
    let retained_bytes = pending_open_retained_bytes(&open).expect("bounded OPEN estimate");
    assert_eq!(
        actor.pending_open_budget.current(),
        retained_bytes,
        "a deferred OPEN must reserve its parsed representation"
    );
    let before = {
        let pending = actor
            .pending_open
            .as_ref()
            .expect("the first OPEN should be the pending head");
        (
            pending.open.message_id.clone(),
            pending.operation_deadline.monotonic,
            pending.operation_deadline.wall,
            pending
                .authorization
                .as_ref()
                .expect("the pending OPEN should retain its challenge")
                .challenge_id
                .clone(),
            pending
                .authorization
                .as_ref()
                .expect("the pending OPEN should retain its challenge")
                .nonce
                .clone(),
            pending
                .authorization
                .as_ref()
                .expect("the pending OPEN should retain its challenge")
                .auth_deadline
                .monotonic,
            pending
                .authorization
                .as_ref()
                .expect("the pending OPEN should retain its challenge")
                .auth_deadline
                .wall,
        )
    };
    assert!(actor.pending_open_queue.is_empty());
    assert_eq!(control_receiver.len(), 15);

    actor
        .handle_control(ControlMessage::Open(open))
        .await
        .expect("an identical pending OPEN should be coalesced");
    assert_eq!(
        actor.pending_open_budget.current(),
        retained_bytes,
        "an idempotent pending retry must not double-charge parsed state"
    );
    assert!(
        actor.pending_open_queue.is_empty(),
        "a duplicate pending OPEN must not consume another FIFO slot"
    );
    let after = {
        let pending = actor
            .pending_open
            .as_ref()
            .expect("the original pending OPEN must remain the head");
        (
            pending.open.message_id.clone(),
            pending.operation_deadline.monotonic,
            pending.operation_deadline.wall,
            pending
                .authorization
                .as_ref()
                .expect("the pending OPEN should retain its challenge")
                .challenge_id
                .clone(),
            pending
                .authorization
                .as_ref()
                .expect("the pending OPEN should retain its challenge")
                .nonce
                .clone(),
            pending
                .authorization
                .as_ref()
                .expect("the pending OPEN should retain its challenge")
                .auth_deadline
                .monotonic,
            pending
                .authorization
                .as_ref()
                .expect("the pending OPEN should retain its challenge")
                .auth_deadline
                .wall,
        )
    };
    assert_eq!(
        after, before,
        "coalescing must preserve all original deadlines and IDs"
    );
    assert_eq!(
        control_receiver.len(),
        15,
        "coalescing must not emit a duplicate response"
    );
}

#[tokio::test]
async fn a_blocked_open_starts_no_exchange_and_transfers_its_strings_once() {
    let (mut actor, _active_key, _data, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor).await.unwrap();
    register_http_test_export(&mut actor);
    let initial_senders = actor.http_requests.strong_count();
    actor.handle_open(http_open(9, 1024)).unwrap();
    let retained = |actor: &M2Actor| {
        let pending = actor.pending_open.as_ref().unwrap();
        let proof = pending.authorization.as_ref().unwrap();
        [
            pending.open.operation_id.as_ptr(),
            pending.open.service_id.as_ptr(),
            pending.open.operation.as_ptr(),
            proof.challenge_id.as_ptr(),
            proof.nonce.as_ptr(),
            proof.permission_digest.as_ptr(),
        ]
    };
    let storage = retained(&actor);
    for _ in 0..3 {
        actor.flush_pending_open().unwrap();
        assert!(!actor.streams.contains_key(&9));
        assert_eq!(retained(&actor), storage);
        assert_eq!(actor.http_requests.strong_count(), initial_senders);
    }
    assert_eq!(drain_control_messages(&mut control).len(), 15);
    actor.flush_pending_open().unwrap();
    assert!(actor.pending_open.is_none());
    assert_eq!(actor.pending_open_budget.current(), 0);
    let stream = &actor.streams[&9];
    assert!(stream.http.is_some());
    assert_eq!(
        storage,
        [
            stream.operation_id.as_ptr(),
            stream.service_id.as_ptr(),
            stream.operation.as_ptr(),
            stream.auth.challenge_id.as_ptr(),
            stream.auth.nonce.as_ptr(),
            stream.auth.permission_digest.as_ptr(),
        ]
    );
    assert!(matches!(
        drain_control_messages(&mut control).as_slice(),
        [
            ControlMessage::Opened(_),
            ControlMessage::AuthorizationChallenge(_)
        ]
    ));
}

#[tokio::test]
async fn pending_open_budget_releases_after_deferred_pair_admission() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should fill the bounded response queue");
    let open = test_open(9);
    actor
        .handle_control(ControlMessage::Open(open))
        .await
        .expect("the OPEN should be retained until both response slots fit");
    assert!(actor.pending_open_budget.current() > 0);

    for _ in 0..15 {
        control_receiver
            .try_recv()
            .expect("the existing bounded responses should drain");
    }
    actor
        .flush_pending_open()
        .expect("the deferred atomic pair should admit after the drain");
    assert!(actor.pending_open.is_none());
    assert!(actor.pending_open_queue.is_empty());
    assert_eq!(
        actor.pending_open_budget.current(),
        0,
        "admission must release the parsed OPEN reservation exactly once"
    );
}

#[tokio::test]
async fn pending_open_budget_exhaustion_is_a_typed_rejection() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should fill the bounded response queue");
    let open = test_open(9);
    let estimate = pending_open_retained_bytes(&open).expect("bounded OPEN estimate");
    Arc::get_mut(&mut actor.pending_open_budget)
        .expect("test actor should own the parsed OPEN budget")
        .maximum = estimate.saturating_sub(1);

    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("parsed-OPEN exhaustion should return a bounded refusal");
    let response = drain_control_messages(&mut control_receiver);
    assert!(matches!(
        response.last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.reply_to == open.message_id
                && rejected.code == "RESOURCE_EXHAUSTED"
                && rejected.reason.contains("parsed OPEN retention")
    ));
    assert!(actor.pending_open.is_none());
    assert!(actor.pending_open_queue.is_empty());
    assert_eq!(
        actor.pending_open_budget.current(),
        0,
        "a typed parsed-OPEN refusal must not leave a reservation behind"
    );
}

#[tokio::test]
async fn changed_open_body_with_reused_message_id_is_a_protocol_error() {
    let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let first = test_open(1);
    actor
        .handle_control(ControlMessage::Open(first.clone()))
        .await
        .expect("initial OPEN should be admitted");
    let mut changed = test_open(2);
    changed.message_id = first.message_id;
    let error = actor
        .handle_control(ControlMessage::Open(changed))
        .await
        .expect_err("reusing an OPEN message ID with a changed body must fail closed");
    assert!(
        matches!(error, ClientError::Protocol(_)),
        "conflicting OPEN IDs must be typed as protocol errors: {error:?}"
    );
    assert_eq!(
        actor.streams.len(),
        1,
        "conflicting content must not admit another stream"
    );
    assert!(!actor.streams.contains_key(&2));
}

#[tokio::test]
async fn new_open_message_id_reusing_stream_id_is_typed_stream_exists() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let first = test_open(1);
    actor
        .handle_control(ControlMessage::Open(first))
        .await
        .expect("initial OPEN should be admitted");
    let mut duplicate_stream = test_open(2);
    duplicate_stream.message_id = "open-message-new-stream-id-conflict".to_owned();
    duplicate_stream.operation_id = "operation-new-stream-id-conflict".to_owned();
    duplicate_stream.stream_id = 1;
    actor
        .handle_control(ControlMessage::Open(duplicate_stream.clone()))
        .await
        .expect("a new message ID may receive a typed stream conflict");
    let messages = drain_control_messages(&mut control_receiver);
    assert!(matches!(
        messages.last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.reply_to == duplicate_stream.message_id
                && rejected.stream_id == duplicate_stream.stream_id
                && rejected.code == "STREAM_EXISTS"
    ));
    assert_eq!(
        actor.streams.len(),
        1,
        "STREAM_EXISTS must not replace the original stream"
    );
}

#[tokio::test]
async fn stream_forget_purges_matching_pending_open_before_journal_compaction() {
    let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);

    // Leave one response slot available: the first OPEN needs an atomic
    // two-message pair and therefore becomes the pending head. An
    // independent OPEN and then a second message ID for the first
    // stream/operation are retained behind it.
    for nonce in 0..15 {
        actor
            .handle_control(ControlMessage::Ping(Ping::new(
                format!("pending-forget-ping-{nonce}"),
                "session",
                1,
                nonce,
            )))
            .await
            .expect("bounded PONG burst should fit the control queue");
    }
    assert_eq!(control_receiver.len(), 15);

    let first = test_open(1);
    actor
        .handle_control(ControlMessage::Open(first.clone()))
        .await
        .expect("the first OPEN should wait for its atomic pair");
    assert!(actor.pending_open.is_some());

    let other = test_open(2);
    actor
        .handle_control(ControlMessage::Open(other.clone()))
        .await
        .expect("an independent OPEN should queue behind the head");
    let mut queued = first.clone();
    queued.message_id = "pending-forget-queued".to_owned();
    actor
        .handle_control(ControlMessage::Open(queued))
        .await
        .expect("the correlated second OPEN should retain FIFO order");
    let tail = test_open(3);
    actor
        .handle_control(ControlMessage::Open(tail.clone()))
        .await
        .expect("a later independent OPEN should retain its FIFO position");
    assert_eq!(actor.pending_open_queue.len(), 3);

    let other_deadline = actor.pending_open_queue[0].operation_deadline;
    // Room for exactly the first OPEN's pair.  One flush answers every
    // queued OPEN the writer has room for (M6-C142), so the independent
    // OPEN becomes the head and waits, with the correlated one behind it.
    control_receiver
        .try_recv()
        .expect("one queued PONG should drain");
    actor
        .flush_pending_open()
        .expect("the first OPEN should admit after the writer makes room");
    assert!(actor.streams.contains_key(&first.stream_id));
    assert_eq!(
        actor
            .pending_open
            .as_ref()
            .map(|open| open.open.message_id.clone()),
        Some(other.message_id.clone())
    );
    assert_eq!(actor.pending_open_queue.len(), 2);

    let (sequence, final_state) = test_owner_forget_sequence(first.stream_id);
    {
        let stream = actor
            .streams
            .get_mut(&first.stream_id)
            .expect("the first OPEN should own the stream");
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
    }
    actor
        .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
            message_id: "pending-forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: first.stream_id,
            operation_id: first.operation_id.clone(),
            direction: Direction::RelayToConnector,
            final_state,
        })
        .expect("correlated FORGET should queue its carrier barrier");
    assert!(matches!(
        carrier_receiver
            .try_recv()
            .expect("FORGET should queue a carrier barrier"),
        CarrierCommand::Barrier
    ));
    actor
        .handle_barrier_complete(&active_key)
        .expect("the carrier barrier should complete FORGET");
    assert!(!actor.streams.contains_key(&first.stream_id));

    let head = actor
        .pending_open
        .as_ref()
        .expect("the independent OPEN is still the head");
    assert_eq!(head.open.message_id, other.message_id);
    assert_eq!(
        head.operation_deadline.monotonic, other_deadline.monotonic,
        "purging the matching OPEN must not extend the next operation deadline"
    );
    assert_eq!(actor.pending_open_queue.len(), 1);
    assert_eq!(actor.pending_open_queue[0].open.message_id, tail.message_id);

    for _ in 0..2 {
        control_receiver
            .try_recv()
            .expect("a queued response should drain");
    }
    actor
        .flush_pending_open()
        .expect("the next independent OPEN should retain FIFO order");
    assert!(actor.streams.contains_key(&other.stream_id));
    assert_eq!(
        actor
            .pending_open
            .as_ref()
            .map(|open| open.open.message_id.clone()),
        Some(tail.message_id.clone())
    );
    assert!(actor.pending_open_queue.is_empty());
    assert!(!actor.streams.contains_key(&tail.stream_id));
}

#[tokio::test]
async fn stream_forget_releases_pending_open_budget_once() {
    let (mut actor, active_key, mut carrier_receiver, _control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    for nonce in 0..15 {
        actor
            .handle_control(ControlMessage::Ping(Ping::new(
                format!("pending-budget-forget-ping-{nonce}"),
                "session",
                1,
                nonce,
            )))
            .await
            .expect("bounded PONG burst should fit the control queue");
    }
    let open = test_open(1);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("the OPEN should retain its parsed state while its pair waits");
    assert!(actor.pending_open_budget.current() > 0);

    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "pending-budget-forget".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: open.stream_id,
        operation_id: open.operation_id,
        direction: Direction::RelayToConnector,
        final_state: no_stream_forget_state(open.stream_id),
    };
    actor
        .handle_stream_forget(forget.clone())
        .expect("FORGET should authenticate the retained pending OPEN");
    assert!(matches!(
        carrier_receiver
            .try_recv()
            .expect("FORGET should queue a carrier barrier"),
        CarrierCommand::Barrier
    ));
    actor
        .handle_barrier_complete(&active_key)
        .expect("the carrier barrier should complete pending cleanup");
    assert!(actor.pending_open.is_none());
    assert!(actor.pending_open_queue.is_empty());
    assert_eq!(
        actor.pending_open_budget.current(),
        0,
        "pending-only FORGET must release the parsed reservation"
    );

    actor
        .handle_stream_forget(forget)
        .expect("repeated FORGET should remain idempotent");
    assert_eq!(
        actor.pending_open_budget.current(),
        0,
        "repeated FORGET must not release parsed budget twice"
    );
}

#[tokio::test]
async fn rejected_open_reserves_stream_id_for_new_message_ids() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let mut rejected_open = test_open(1);
    rejected_open.service_id = "not-exported".to_owned();
    actor
        .handle_control(ControlMessage::Open(rejected_open.clone()))
        .await
        .expect("the first OPEN should receive a typed rejection");
    let first_response = drain_control_messages(&mut control_receiver);
    assert!(matches!(
        first_response.last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.code == "EXPORT_DENIED"
                && rejected.stream_id == rejected_open.stream_id
    ));
    assert!(actor.streams.is_empty());
    assert_eq!(
        actor.pending_open_budget.current(),
        0,
        "an immediate OPEN rejection must release parsed admission state"
    );

    let mut reused = test_open(2);
    reused.stream_id = rejected_open.stream_id;
    reused.message_id = "reused-rejected-stream".to_owned();
    actor
        .handle_control(ControlMessage::Open(reused.clone()))
        .await
        .expect("a reused stream ID should receive a typed conflict");
    let second_response = drain_control_messages(&mut control_receiver);
    assert!(matches!(
        second_response.last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.code == "STREAM_EXISTS"
                && rejected.stream_id == reused.stream_id
                && rejected.reply_to == reused.message_id
    ));
    assert!(
        !actor.streams.contains_key(&reused.stream_id),
        "a rejected OPEN must reserve its stream ID for the session"
    );
}

#[tokio::test]
async fn stream_reservation_uses_first_receive_order_for_pending_opens() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("the control queue should be full before the OPEN pair");
    let first = test_open(9);
    actor
        .handle_control(ControlMessage::Open(first.clone()))
        .await
        .expect("the first OPEN should retain the pending head");
    let mut second = first.clone();
    second.message_id = "later-same-stream".to_owned();
    actor
        .handle_control(ControlMessage::Open(second.clone()))
        .await
        .expect("the later same-stream OPEN should retain FIFO order");
    assert_eq!(actor.pending_open_queue.len(), 1);

    for _ in 0..15 {
        control_receiver
            .try_recv()
            .expect("the existing control responses should drain");
    }
    actor
        .flush_pending_open()
        .expect("the first received OPEN must be admitted");
    assert!(actor.streams.contains_key(&first.stream_id));

    actor
        .flush_pending_open()
        .expect("the later same-stream OPEN should receive a conflict");
    assert!(actor.streams.contains_key(&first.stream_id));
    let responses = drain_control_messages(&mut control_receiver);
    assert!(matches!(
        responses.last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.code == "STREAM_EXISTS"
                && rejected.reply_to == second.message_id
    ));
}

#[tokio::test]
async fn cancelled_pending_open_reserves_stream_id_for_new_message_ids() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("the control queue should be full before the OPEN pair");
    let cancelled = test_open(9);
    actor
        .handle_control(ControlMessage::Open(cancelled.clone()))
        .await
        .expect("the OPEN should retain a pending journal entry");
    actor
        .handle_control(ControlMessage::Cancel(Cancel::new(
            "cancel-stream-reservation",
            "session",
            1,
            cancelled.stream_id,
            cancelled.operation_id.clone(),
        )))
        .await
        .expect("CANCEL should compact the pending OPEN");
    assert!(actor.pending_open.is_none());

    let mut reused = test_open(10);
    reused.stream_id = cancelled.stream_id;
    reused.message_id = "reused-cancelled-stream".to_owned();
    actor
        .handle_control(ControlMessage::Open(reused.clone()))
        .await
        .expect("the reused stream should retain a bounded pending response");
    for _ in 0..15 {
        control_receiver
            .try_recv()
            .expect("the existing control responses should drain");
    }
    actor
        .flush_pending_open()
        .expect("the cancelled reservation should produce a typed conflict");
    assert!(!actor.streams.contains_key(&reused.stream_id));
    let responses = drain_control_messages(&mut control_receiver);
    assert!(matches!(
        responses.last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.code == "STREAM_EXISTS"
                && rejected.reply_to == reused.message_id
    ));
}

#[tokio::test]
async fn stream_forget_prioritizes_active_operation_over_rejected_entries() {
    let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let first = test_open(1);
    actor
        .handle_control(ControlMessage::Open(first.clone()))
        .await
        .expect("initial OPEN should be admitted");
    let mut rejected = test_open(2);
    rejected.message_id = "open-message-0-rejected".to_owned();
    rejected.operation_id = "operation-rejected".to_owned();
    rejected.stream_id = first.stream_id;
    actor
        .handle_control(ControlMessage::Open(rejected.clone()))
        .await
        .expect("a reused stream ID should receive a journaled rejection");
    let responses = drain_control_messages(&mut control_receiver);
    assert!(responses.iter().any(|message| matches!(
        message,
        ControlMessage::Rejected(rejected_response)
            if rejected_response.reply_to == rejected.message_id
                && rejected_response.code == "STREAM_EXISTS"
    )));
    let used_before_forget = actor.open_journal.used_bytes();

    let (sequence, final_state) = test_owner_forget_sequence(first.stream_id);
    {
        let stream = actor
            .streams
            .get_mut(&first.stream_id)
            .expect("the original stream should remain active");
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
    }
    let original_forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-original-operation".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: first.stream_id,
        operation_id: first.operation_id.clone(),
        direction: Direction::RelayToConnector,
        final_state,
    };
    actor
        .handle_stream_forget(original_forget)
        .expect("the active stream operation must win over an earlier rejection");
    assert!(matches!(
        carrier_receiver
            .try_recv()
            .expect("active FORGET barrier should queue"),
        CarrierCommand::Barrier
    ));
    actor
        .handle_barrier_complete(&active_key)
        .expect("active stream FORGET barrier should complete");
    let used_after_original = actor.open_journal.used_bytes();
    assert!(used_after_original < used_before_forget);
    assert!(actor.streams.is_empty());

    // The rejected entry has no M2Stream, but its exact operation remains
    // independently forgettable even after the stream-ID watermark moves.
    let rejected_forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-rejected-operation".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: rejected.stream_id,
        operation_id: rejected.operation_id,
        direction: Direction::RelayToConnector,
        final_state: no_stream_forget_state(rejected.stream_id),
    };
    actor
        .handle_stream_forget(rejected_forget)
        .expect("the rejected operation should retain its own cleanup identity");
    assert!(matches!(
        carrier_receiver
            .try_recv()
            .expect("rejected FORGET barrier should queue after watermark"),
        CarrierCommand::Barrier
    ));
    actor
        .handle_barrier_complete(&active_key)
        .expect("rejected FORGET barrier should compact its own journal entry");
    assert!(
        actor.open_journal.used_bytes() < used_after_original,
        "compacting the rejected entry must release only its own response charge"
    );
    assert!(
        actor
            .open_journal
            .retained_operation_matches(first.stream_id, "operation-rejected")
            .is_none()
    );
}

/// Drive one admitted stream through its owner-ordered reclamation and
/// return the responses the connector queued for it.
async fn open_forget_cycle(
    actor: &mut M2Actor,
    active_key: &CarrierKey,
    carrier_receiver: &mut mpsc::Receiver<CarrierCommand>,
    control_receiver: &mut mpsc::Receiver<crate::QueuedMessage>,
    stream_id: u64,
) -> (Vec<ControlMessage>, usize) {
    let open = test_open(stream_id);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("a sequential OPEN should be handled");
    let responses = drain_control_messages(control_receiver);
    let entries_while_live = actor.open_journal.entry_count();
    if !actor.streams.contains_key(&stream_id) {
        return (responses, entries_while_live);
    }
    let (sequence, final_state) = test_owner_forget_sequence(stream_id);
    {
        let stream = actor
            .streams
            .get_mut(&stream_id)
            .expect("admitted OPEN should have a stream");
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
    }
    actor
        .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
            message_id: format!("forget-{stream_id}"),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id,
            operation_id: open.operation_id.clone(),
            direction: Direction::RelayToConnector,
            final_state,
        })
        .expect("authenticated FORGET should queue its carrier barrier");
    while carrier_receiver.try_recv().is_ok() {}
    actor
        .handle_barrier_complete(active_key)
        .expect("carrier barrier should complete FORGET");
    (responses, entries_while_live)
}

/// The relay's unary echo window: `wire::MAX_ECHO_WINDOW_BYTES`, the
/// 64 KiB body bound plus the 256-byte canary.  Restated because the
/// relay crate is not a dependency of the connector.
const UNARY_ECHO_WINDOW: u64 = 64 * 1024 + 256;

/// The owner evidence the relay (task row M7-C92) derives for a completed
/// unary echo: its fixed DATA(1)+FIN(2) exchange, fully acknowledged.
fn unary_echo_owner_forget_state(stream_id: u64, body_len: u64) -> ResumeDirectionState {
    let snapshot = DirectionSnapshot {
        last_emitted: 2,
        peer_acked: 2,
        recv_contiguous: 0,
        delivered_contiguous: 0,
        send_credit: UNARY_ECHO_WINDOW,
        sent_bytes: body_len,
        receive_credit: UNARY_ECHO_WINDOW,
        received_bytes: 0,
        send_terminal: Some(tunnel_protocol::sequence::Terminal::Fin),
        send_terminal_sequence: Some(2),
        receive_terminal: None,
        receive_terminal_sequence: None,
        replay_floor: None,
        replay_bytes: 0,
        reorder_frames: 0,
        reorder_bytes: 0,
    };
    ResumeDirectionState::from_sequence_snapshot(stream_id, &snapshot)
        .expect("unary echo owner evidence is a valid resume state")
}

/// M7-C92: the owner's STREAM_FORGET for a completed unary echo is what
/// releases its OPEN journal entry, and the idempotency guarantee the
/// journal exists for still holds on both sides of it.  Before the
/// FORGET a replayed OPEN is deduplicated without a second dispatch;
/// after it the replay is past the OPEN retry horizon and is refused
/// `STREAM_EXISTS`, again without a second dispatch, whatever carrier or
/// rotation it arrives after.  The FORGET carries exactly the evidence
/// the relay derives, so this also proves the connector accepts it.
#[tokio::test]
async fn forgotten_unary_echo_open_replay_is_refused_without_second_dispatch() {
    let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let stream_id = 1;
    let body = b"unary-echo-body".to_vec();
    let open = Open::new(
        "unary-open-message",
        "session",
        1,
        stream_id,
        "unary-operation",
        "echo",
        "echo",
        UNARY_ECHO_WINDOW,
        UNARY_ECHO_WINDOW,
    );
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("the unary echo OPEN is admitted");
    let challenge = drain_control_messages(&mut control_receiver)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::AuthorizationChallenge(challenge) => Some(challenge),
            _ => None,
        })
        .expect("the OPEN is challenged");
    actor
        .handle_authorization_confirmed(AuthorizationConfirmed::new(
            "unary-confirmation",
            challenge.message_id.clone(),
            "session",
            1,
            stream_id,
            challenge.challenge_id.clone(),
            challenge.nonce.clone(),
            challenge.permission_digest.clone(),
            challenge.grant_revision,
            5_000,
        ))
        .await
        .expect("the challenge confirms");
    actor
        .handle_frame(
            active_key.clone(),
            Frame::data(1, 1, stream_id, 1, 0, body.clone()),
        )
        .await
        .expect("the relay's DATA is accepted");
    actor
        .handle_frame(active_key.clone(), Frame::fin(1, 1, stream_id, 2, 0))
        .await
        .expect("the relay's FIN is accepted");
    actor
        .flush_pending_outputs()
        .await
        .expect("the echo response flushes");
    actor
        .flush_pending_carrier_controls()
        .expect("the ACK feedback flushes");
    let frames = drain_carrier_frames(&mut carrier_receiver);
    let dispatches = |frames: &[Frame]| {
        frames
            .iter()
            .filter(|frame| frame.kind == FrameKind::Data && frame.stream_id == stream_id)
            .count()
    };
    assert!(dispatches(&frames) > 0, "the echo is dispatched once");
    let response_fin = frames
        .iter()
        .find(|frame| frame.kind == FrameKind::Fin && frame.stream_id == stream_id)
        .map(|frame| frame.sequence)
        .expect("the connector finishes its response");
    assert!(
        frames
            .iter()
            .filter(|frame| frame.stream_id == stream_id)
            .any(|frame| frame.ack == 2),
        "the connector acknowledges the relay's FIN, which the owner's proof requires"
    );
    actor
        .handle_frame(
            active_key.clone(),
            Frame::ack(1, 1, stream_id, response_fin),
        )
        .await
        .expect("the relay acknowledges the connector's FIN");

    // Inside the retention window a replay is deduplicated: the retained
    // OPENED is replayed and nothing is dispatched again.
    drain_control_messages(&mut control_receiver);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("a retained replay is answered from the journal");
    let replayed = drain_control_messages(&mut control_receiver);
    assert!(
        replayed.iter().any(|message| matches!(
            message,
            ControlMessage::Opened(opened) if opened.reply_to == open.message_id
        )),
        "the retained reply is replayed: {replayed:?}"
    );
    assert_eq!(dispatches(&drain_carrier_frames(&mut carrier_receiver)), 0);

    actor
        .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
            message_id: "unary-forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id,
            operation_id: open.operation_id.clone(),
            direction: Direction::RelayToConnector,
            final_state: unary_echo_owner_forget_state(stream_id, body.len() as u64),
        })
        .expect("the connector accepts the relay's unary evidence");
    while carrier_receiver.try_recv().is_ok() {}
    actor
        .handle_barrier_complete(&active_key)
        .expect("the FORGET barrier completes");
    assert!(!actor.streams.contains_key(&stream_id));
    assert_eq!(
        actor.open_journal.entry_count(),
        0,
        "the FORGET releases the unary echo's journal entry"
    );

    // Past the horizon the same OPEN is refused, not dispatched again.
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("a post-horizon replay is a typed refusal");
    assert!(matches!(
        drain_control_messages(&mut control_receiver).last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.code == "STREAM_EXISTS" && rejected.reply_to == open.message_id
    ));
    assert!(!actor.streams.contains_key(&stream_id));
    assert_eq!(dispatches(&drain_carrier_frames(&mut carrier_receiver)), 0);
    assert_eq!(
        actor.open_journal.entry_count(),
        0,
        "the refusal is not journaled"
    );
}

/// M7-C82: a long-lived session serves an unbounded number of sequential
/// streams.  Before the OPEN retry horizon this died at the 128th stream:
/// the journal refused admission and the owner's next STREAM_FORGET for
/// that unjournaled stream failed the session.
#[tokio::test]
async fn sequential_open_forget_cycles_keep_the_open_journal_bounded() {
    let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let cycles = 4 * M2_OPEN_JOURNAL_MAX_ENTRIES as u64;
    let mut peak_entries = 0;
    for stream_id in 1..=cycles {
        let (responses, entries_while_live) = open_forget_cycle(
            &mut actor,
            &active_key,
            &mut carrier_receiver,
            &mut control_receiver,
            stream_id,
        )
        .await;
        assert!(
            responses.iter().all(|message| !matches!(
                message,
                ControlMessage::Rejected(rejected) if rejected.stream_id == stream_id
            )),
            "stream {stream_id} must be admitted, not refused"
        );
        peak_entries = peak_entries.max(entries_while_live);
        assert!(actor.streams.is_empty());
    }
    assert_eq!(
        peak_entries, 1,
        "a sequential session retains one entry at a time"
    );
    assert_eq!(actor.open_journal.entry_count(), 0);
    assert_eq!(actor.open_journal.used_bytes(), 0);
    assert_eq!(actor.retired_streams.retired_count(), cycles);
    assert_eq!(
        actor.retired_streams.len(),
        1,
        "contiguous reclamation coalesces into one retained range"
    );
    assert_eq!(actor.retired_streams.coalesced_gaps, 0);
}

/// The refusal path keeps its meaning for genuinely concurrent work, and
/// the owner's later STREAM_FORGET for a stream refused before it could
/// be journaled is benign rather than session-fatal.
#[tokio::test]
async fn concurrent_live_entries_still_exhaust_and_their_forget_is_benign() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    for stream_id in 1..=(M2_OPEN_JOURNAL_MAX_ENTRIES as u64) {
        let open = test_open(stream_id);
        let canonical =
            encode_control(&ControlMessage::Open(open.clone())).expect("test OPEN should encode");
        assert!(matches!(
            actor.open_journal.observe(
                &open.message_id,
                &canonical,
                open.stream_id,
                &open.operation_id,
            ),
            Ok(OpenJournalObservation::New)
        ));
    }
    let refused = test_open(M2_OPEN_JOURNAL_MAX_ENTRIES as u64 + 1);
    actor
        .handle_control(ControlMessage::Open(refused.clone()))
        .await
        .expect("real exhaustion is a typed refusal, not a session failure");
    assert!(matches!(
        drain_control_messages(&mut control_receiver).last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.code == "RESOURCE_EXHAUSTED"
                && rejected.stream_id == refused.stream_id
    ));
    assert!(!actor.streams.contains_key(&refused.stream_id));

    actor
        .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-refused".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: refused.stream_id,
            operation_id: refused.operation_id.clone(),
            direction: Direction::RelayToConnector,
            final_state: no_stream_forget_state(refused.stream_id),
        })
        .expect("forgetting a stream refused before journaling must be benign");
    assert!(actor.pending_forgets.is_empty());
}

#[test]
fn retired_stream_ids_track_membership_exactly_and_stay_bounded() {
    let mut retired = RetiredStreamIds::default();
    let mut reference = BTreeSet::new();
    // Reclamation order follows completion, not allocation, so IDs arrive
    // out of order inside a bounded window of concurrently live streams.
    // Insert a deterministic permutation of each 64-ID window, repeating
    // some IDs, and check exact membership throughout.
    let mut state = 0x2545_F491_4F6C_DD1D_u64;
    let mut ids = Vec::new();
    for window in 0..64_u64 {
        let mut block = (1..=64_u64).map(|id| window * 64 + id).collect::<Vec<_>>();
        for index in (1..block.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            block.swap(index, (state % (index as u64 + 1)) as usize);
        }
        ids.extend(block.iter().copied());
        ids.extend(block.iter().take(3).copied());
    }
    for id in ids {
        retired.insert(id);
        reference.insert(id);
        assert!(retired.contains(id));
        assert!(retired.len() <= M2_RETIRED_STREAM_RANGES);
    }
    assert_eq!(retired.coalesced_gaps, 0);
    assert_eq!(retired.retired_count(), reference.len() as u64);
    for candidate in 1..9_000_u64 {
        assert_eq!(
            retired.contains(candidate),
            reference.contains(&candidate),
            "retired membership must be exact for {candidate}"
        );
    }
}

#[test]
fn retired_stream_ids_coalesce_the_lowest_gap_instead_of_growing() {
    let mut retired = RetiredStreamIds::default();
    for index in 0..=(M2_RETIRED_STREAM_RANGES as u64) {
        // Every other ID, so each insert opens a fresh range.
        retired.insert(index * 2 + 1);
    }
    assert_eq!(retired.len(), M2_RETIRED_STREAM_RANGES);
    assert_eq!(retired.coalesced_gaps, 1);
    // Coalescing can only make the record more permissive about an ID it
    // never saw; it never admits one.
    assert!(retired.contains(2));
    assert!(retired.contains(1));
    assert!(retired.contains(3));
    assert!(!retired.contains(M2_RETIRED_STREAM_RANGES as u64 * 2 + 4));
}

#[tokio::test]
async fn stream_forget_releases_open_journal_and_refuses_retries_past_the_horizon() {
    let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let open = test_open(1);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("initial OPEN should be admitted");
    let initial = drain_control_messages(&mut control_receiver);
    // Before the horizon a retry is still deduplicated: the retained
    // reply is replayed exactly and no second stream is admitted.
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("a retry for a live entry should replay its retained reply");
    let replayed = drain_control_messages(&mut control_receiver);
    assert_eq!(replayed.len(), 1);
    assert!(matches!(
        (initial.first(), replayed.first()),
        (Some(ControlMessage::Opened(first)), Some(ControlMessage::Opened(replay)))
            if first == replay
    ));
    assert_eq!(actor.streams.len(), 1);
    let used_before_forget = actor.open_journal.used_bytes();
    let (sequence, final_state) = test_owner_forget_sequence(open.stream_id);
    {
        let stream = actor
            .streams
            .get_mut(&open.stream_id)
            .expect("admitted OPEN should have a stream");
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
    }
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "open-journal-forget".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: open.stream_id,
        operation_id: open.operation_id.clone(),
        direction: Direction::RelayToConnector,
        final_state,
    };
    actor
        .handle_stream_forget(forget)
        .expect("authenticated FORGET should queue its carrier barrier");
    assert!(actor.streams.contains_key(&open.stream_id));
    assert!(matches!(
        carrier_receiver
            .try_recv()
            .expect("FORGET should queue a barrier"),
        CarrierCommand::Barrier
    ));
    actor
        .handle_barrier_complete(&active_key)
        .expect("carrier barrier should complete FORGET");
    assert!(!actor.streams.contains_key(&open.stream_id));
    // Past the OPEN retry horizon the whole entry is released, not just
    // its cached response, so a long-lived session's journal is bounded
    // by what it still holds.
    assert_eq!(actor.open_journal.used_bytes(), 0);
    assert!(used_before_forget > 0);
    assert_eq!(actor.open_journal.entry_count(), 0);
    assert!(actor.retired_streams.contains(open.stream_id));

    // The owner can never legitimately retry this message ID again. The
    // retired stream ID, not the released entry, refuses it, so the retry
    // is never dispatched a second time and no result is fabricated.
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("a retry past the horizon should receive a typed refusal");
    let stale = drain_control_messages(&mut control_receiver);
    assert!(matches!(
        stale.last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.code == "STREAM_EXISTS"
                && rejected.reply_to == open.message_id
    ));
    assert!(actor.streams.is_empty());
    // The refusal is not journaled.  Journaling it would retain a fresh
    // entry for a stream the owner has already forgotten and will never
    // forget again, so a rule-violating owner could leak one entry per
    // refusal until the session wedged at RESOURCE_EXHAUSTED.
    assert_eq!(actor.open_journal.entry_count(), 0);
    assert_eq!(actor.open_journal.used_bytes(), 0);

    // The connector can no longer tell that retry apart from a reused
    // message ID carrying different contents.  Both are refused before
    // admission rather than dispatched; the owner must not reuse a
    // message ID within a session.
    let mut changed = open.clone();
    changed.message_id = "open-journal-reused-id".to_owned();
    changed.operation_id = "open-journal-changed".to_owned();
    actor
        .handle_control(ControlMessage::Open(changed.clone()))
        .await
        .expect("a forgotten stream ID must be refused, never resurrected");
    let resurrected = drain_control_messages(&mut control_receiver);
    assert!(matches!(
        resurrected.last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.code == "STREAM_EXISTS"
                && rejected.reply_to == changed.message_id
    ));
    assert!(actor.streams.is_empty());
    assert_eq!(actor.open_journal.entry_count(), 0);
    assert_eq!(actor.open_journal.used_bytes(), 0);
}

/// A refusal past the horizon must not be able to fill the journal, even
/// from an owner that breaks the rule and retries forever.
#[tokio::test]
async fn repeated_post_horizon_retries_cannot_fill_the_open_journal() {
    let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let (_responses, _entries) = open_forget_cycle(
        &mut actor,
        &active_key,
        &mut carrier_receiver,
        &mut control_receiver,
        1,
    )
    .await;
    for index in 0..(4 * M2_OPEN_JOURNAL_MAX_ENTRIES) {
        let mut retry = test_open(1);
        retry.message_id = format!("post-horizon-{index}");
        actor
            .handle_control(ControlMessage::Open(retry.clone()))
            .await
            .expect("a post-horizon retry is refused, never a session failure");
        assert!(matches!(
            drain_control_messages(&mut control_receiver).last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "STREAM_EXISTS" && rejected.reply_to == retry.message_id
        ));
        assert_eq!(actor.open_journal.entry_count(), 0);
    }
    assert_eq!(actor.open_journal.used_bytes(), 0);
    // A fresh stream ID is still admitted afterwards.
    let (responses, _entries) = open_forget_cycle(
        &mut actor,
        &active_key,
        &mut carrier_receiver,
        &mut control_receiver,
        2,
    )
    .await;
    assert!(responses.iter().all(|message| !matches!(
        message,
        ControlMessage::Rejected(rejected) if rejected.stream_id == 2
    )));
}

#[test]
fn stream_forget_for_a_retired_stream_still_authenticates_its_context() {
    let (mut actor, _key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.forgotten_stream_through = 4;
    actor.retired_streams.insert(4);
    let benign = tunnel_protocol::rotation_control::StreamForget {
        message_id: "retired-forget".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: 4,
        operation_id: "operation-4".to_owned(),
        direction: Direction::RelayToConnector,
        final_state: no_stream_forget_state(4),
    };
    actor
        .handle_stream_forget(benign.clone())
        .expect("a retired stream ID in this session is benign");
    // An ID the owner allocated but never named in an OPEN sits below the
    // watermark and is benign for the same reason.
    let mut never_seen = benign.clone();
    never_seen.stream_id = 3;
    never_seen.final_state = no_stream_forget_state(3);
    actor
        .handle_stream_forget(never_seen)
        .expect("an ID below the watermark was allocated by this owner");
    // Benignity is decided only after the message authenticates.
    let mut stale_epoch = benign.clone();
    stale_epoch.epoch = 2;
    assert!(matches!(
        actor
            .handle_stream_forget(stale_epoch)
            .expect_err("a stale epoch must not be accepted for a retired ID"),
        ClientError::Protocol(message) if message == "STREAM_FORGET context mismatch"
    ));
    let mut other_session = benign;
    other_session.session_id = "other-session".to_owned();
    assert!(matches!(
        actor
            .handle_stream_forget(other_session)
            .expect_err("another session's message must not be accepted"),
        ClientError::Protocol(message) if message == "STREAM_FORGET context mismatch"
    ));
    assert!(carrier_receiver.try_recv().is_err());
}

#[test]
fn stream_forget_unknown_future_id_is_rejected_without_watermark_advance() {
    let (mut actor, _key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let error = actor
        .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
            message_id: "unknown-future-forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: 1,
            operation_id: "unknown-operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state: no_stream_forget_state(1),
        })
        .expect_err("unknown future stream IDs must not create tombstones");
    assert!(matches!(error, ClientError::Protocol(_)));
    assert!(actor.pending_forgets.is_empty());
    assert_eq!(actor.forgotten_stream_through, 0);
    assert!(carrier_receiver.try_recv().is_err());
}

#[tokio::test]
async fn rejected_open_stream_forget_releases_journal_response_once() {
    let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let mut rejected_open = test_open(1);
    rejected_open.service_id = "not-exported".to_owned();
    actor
        .handle_control(ControlMessage::Open(rejected_open.clone()))
        .await
        .expect("a locally denied OPEN should emit a typed rejection");
    // Exercise the stale stream-ID fence as well: a retained REJECTED
    // entry still needs its authenticated FORGET to reach reclamation
    // even when the watermark and the retired-stream record would
    // otherwise make a message for this ID benign.
    actor.forgotten_stream_through = rejected_open.stream_id;
    actor.retired_streams.insert(rejected_open.stream_id);
    let rejection = drain_control_messages(&mut control_receiver);
    assert!(matches!(
        rejection.last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.code == "EXPORT_DENIED"
                && rejected.stream_id == rejected_open.stream_id
                && rejected.operation_id == rejected_open.operation_id
    ));
    assert!(actor.streams.is_empty());
    let used_before_forget = actor.open_journal.used_bytes();
    assert!(used_before_forget > 0);

    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "rejected-open-forget".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: rejected_open.stream_id,
        operation_id: rejected_open.operation_id.clone(),
        direction: Direction::RelayToConnector,
        final_state: no_stream_forget_state(rejected_open.stream_id),
    };
    let mut wrong_forget = forget.clone();
    wrong_forget.operation_id = "wrong-rejected-operation".to_owned();
    let error = actor
        .handle_stream_forget(wrong_forget)
        .expect_err("wrong operation identity must not release a rejected OPEN");
    assert!(matches!(error, ClientError::Protocol(_)));
    assert!(carrier_receiver.try_recv().is_err());
    assert_eq!(actor.open_journal.used_bytes(), used_before_forget);

    actor
        .handle_stream_forget(forget.clone())
        .expect("STREAM_FORGET should authenticate the retained rejection");
    assert!(matches!(
        carrier_receiver
            .try_recv()
            .expect("forget barrier should be queued"),
        CarrierCommand::Barrier
    ));
    actor
        .handle_barrier_complete(&active_key)
        .expect("forget barrier should compact the rejected journal entry");
    assert!(actor.streams.is_empty());
    let used_after_forget = actor.open_journal.used_bytes();
    assert!(
        used_after_forget < used_before_forget,
        "STREAM_FORGET must release a rejected OPEN response even without an M2Stream"
    );

    actor
        .handle_stream_forget(forget)
        .expect("repeated STREAM_FORGET should be idempotent");
    assert_eq!(
        actor.open_journal.used_bytes(),
        used_after_forget,
        "repeated cleanup must not release the retained journal charge twice"
    );
}

#[tokio::test]
async fn open_journal_response_capacity_is_terminal_not_pending() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let open = test_open(1);
    let canonical =
        encode_control(&ControlMessage::Open(open.clone())).expect("test OPEN should encode");
    let entry_bytes = M2_OPEN_JOURNAL_ENTRY_OVERHEAD
        + open.message_id.len()
        + canonical.len()
        + open.operation_id.len();
    // Let the request fingerprint fit, but leave less than one immutable
    // OPENED response. This must be a typed terminal retention result,
    // rather than an endlessly retried pending OPEN.
    actor.open_journal.max_bytes = entry_bytes + 1;
    let error = actor
        .handle_control(ControlMessage::Open(open))
        .await
        .expect_err("permanent OPEN retention exhaustion must fail closed");
    assert!(matches!(error, ClientError::OpenRetentionFull));
    assert!(actor.pending_open.is_none());
    assert!(actor.pending_open_queue.is_empty());
    assert!(actor.streams.is_empty());
    assert_eq!(actor.open_journal.active_entries, 0);
    assert_eq!(actor.open_journal.tombstones, 1);
    assert!(control_receiver.try_recv().is_err());
}

#[tokio::test]
async fn full_open_tombstone_budget_rejects_new_ids_but_replays_known_open() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let known = test_open(1);
    actor
        .handle_control(ControlMessage::Open(known.clone()))
        .await
        .expect("known OPEN should be admitted");
    let original = drain_control_messages(&mut control_receiver);
    assert_eq!(original.len(), 2);
    for index in 0..(M2_OPEN_JOURNAL_MAX_ENTRIES - 1) {
        let message_id = format!("open-tombstone-{index}");
        let canonical = format!("canonical-{index}");
        assert!(matches!(
            actor.open_journal.observe(
                &message_id,
                canonical.as_bytes(),
                index as u64 + 1,
                &format!("operation-old-{index}"),
            ),
            Ok(OpenJournalObservation::New)
        ));
        actor
            .open_journal
            .compact(&message_id)
            .expect("bounded tombstone slot should compact");
    }
    let mut unknown = test_open(2);
    unknown.message_id = "open-after-tombstone-cap".to_owned();
    actor
        .handle_control(ControlMessage::Open(unknown))
        .await
        .expect("new IDs should receive bounded RESOURCE_EXHAUSTED refusal");
    let refusal = drain_control_messages(&mut control_receiver);
    assert!(matches!(
        refusal.last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.code == "RESOURCE_EXHAUSTED"
                && rejected.reason.contains("fresh session")
    ));

    actor
        .handle_control(ControlMessage::Open(known))
        .await
        .expect("known retry must remain available when new IDs are refused");
    let replay = drain_control_messages(&mut control_receiver);
    assert_eq!(
        replay,
        vec![original[0].clone()],
        "known OPEN must replay its immutable OPENED response without refreshing auth"
    );
    assert_eq!(actor.streams.len(), 1);
}

#[test]
fn open_journal_preserves_full_charge_and_shares_one_completed_response() {
    use tunnel_protocol::control::MAX_LIST_ENTRIES;

    let mut open = test_open(7);
    open.metadata.insert("resource".into(), "item-one".into());
    let message = ControlMessage::Open(open.clone());
    let canonical = encode_control(&message).unwrap();
    let fingerprint = RequestFingerprint::new(&message, MAX_LIST_ENTRIES).unwrap();
    let request_bytes = M2_OPEN_JOURNAL_ENTRY_OVERHEAD
        + open.message_id.len()
        + canonical.len()
        + open.operation_id.len();
    let response: Utf8Bytes = "one immutable reply".into();
    let total = request_bytes + M2_OPEN_JOURNAL_RESPONSE_OVERHEAD + response.len();
    let mut journal = OpenJournal::new(1, total);
    assert!(matches!(
        journal.observe_request(&open.message_id, fingerprint, 7, &open.operation_id),
        Ok(OpenJournalObservation::New)
    ));
    assert_eq!(journal.used_bytes(), request_bytes);
    assert!(matches!(
        journal.observe(&open.message_id, &canonical, 7, &open.operation_id),
        Ok(OpenJournalObservation::PendingDuplicate)
    ));
    let oversized: Utf8Bytes = "one immutable reply!".into();
    assert_eq!(
        journal.complete(&open.message_id, oversized),
        Err(OpenJournalError::Capacity)
    );
    assert_eq!(journal.used_bytes(), request_bytes);
    journal
        .complete(&open.message_id, response.clone())
        .unwrap();
    assert_eq!(journal.used_bytes(), total);

    open.metadata.insert("resource".into(), "item-two".into());
    let conflicting = ControlMessage::Open(open.clone());
    let changed = RequestFingerprint::new(&conflicting, MAX_LIST_ENTRIES).unwrap();
    assert_eq!(changed.encoded_len(), fingerprint.encoded_len());
    assert!(matches!(
        journal.observe_request(&open.message_id, changed, 7, &open.operation_id),
        Err(OpenJournalError::ConflictingMessage)
    ));
    let OpenJournalObservation::CompletedDuplicate(wire) = journal
        .observe_request(&open.message_id, fingerprint, 7, &open.operation_id)
        .unwrap()
    else {
        panic!("the original reply must survive the conflict")
    };
    assert_eq!(wire, response);
    assert_eq!(wire.as_ptr(), response.as_ptr());
    assert_eq!(journal.used_bytes(), total);
    journal.compact(&open.message_id).unwrap();
    assert_eq!(journal.used_bytes(), request_bytes);
    assert!(matches!(
        journal.observe_request(&open.message_id, fingerprint, 7, &open.operation_id),
        Ok(OpenJournalObservation::Tombstone)
    ));
    assert_eq!(journal.release_matching(7, &open.operation_id), 1);
    assert_eq!(journal.used_bytes(), 0);
}

#[test]
fn open_journal_forget_keeps_colliding_stream_ids_in_arrival_order() {
    let mut journal = OpenJournal::new(8, MAX_JOURNAL_BYTES);
    let observe = |journal: &mut OpenJournal, id: &str, stream, operation: &str| {
        assert!(matches!(
            journal.observe(id, id.as_bytes(), stream, operation),
            Ok(OpenJournalObservation::New)
        ));
    };
    observe(&mut journal, "first", 1, "retire");
    observe(&mut journal, "second", 1, "survive");
    observe(&mut journal, "third", 1, "retire");
    observe(&mut journal, "fourth", 1, "survive");
    observe(&mut journal, "sibling", 2, "retire");
    journal.compact("third").unwrap();
    let original = journal.used_bytes();
    assert_eq!(journal.release_matching(1, "other"), 0);
    assert_eq!(journal.used_bytes(), original);
    assert!(!journal.stream_message_is_reserved_by_other(1, "first"));
    assert_eq!(journal.release_matching(1, "retire"), 2);
    assert_eq!((journal.active_entries, journal.tombstones), (3, 0));
    assert!(!journal.stream_message_is_reserved_by_other(1, "second"));
    assert!(journal.stream_message_is_reserved_by_other(1, "fourth"));
    assert_eq!(journal.retained_operation_matches(1, "retire"), Some(false));
    assert_eq!(journal.retained_operation_matches(2, "retire"), Some(true));
    assert_eq!(journal.release_matching(1, "retire"), 0);
    assert_eq!(journal.release_matching(1, "survive"), 2);
    assert_eq!(journal.stream_ids(8).collect::<Vec<_>>(), [2]);
    assert_eq!(journal.release_matching(2, "retire"), 1);
    assert_eq!(journal.used_bytes(), 0);
    assert_eq!(journal.entry_count(), 0);
}

#[test]
fn open_journal_reserves_slots_for_active_forget_tombstones() {
    let mut journal = OpenJournal::new(16, MAX_JOURNAL_BYTES);
    for index in 0..(M2_OPEN_JOURNAL_MAX_ENTRIES - 16) {
        let message_id = format!("open-old-tombstone-{index}");
        let canonical = format!("old-canonical-{index}");
        assert!(matches!(
            journal.observe(
                &message_id,
                canonical.as_bytes(),
                index as u64 + 1,
                &format!("operation-old-{index}"),
            ),
            Ok(OpenJournalObservation::New)
        ));
        journal
            .compact(&message_id)
            .expect("reserved tombstone slot should compact");
    }

    let response = ControlMessage::Ping(Ping::new("open-journal-response", "session", 1, 1));
    let Message::Text(response) =
        M2Actor::encode_control_message(&response).expect("test response should encode")
    else {
        panic!("OPEN responses are text")
    };
    let mut active_ids = Vec::new();
    for index in 0..16 {
        let message_id = format!("open-active-{index}");
        let canonical = format!("active-canonical-{index}");
        assert!(matches!(
            journal.observe(
                &message_id,
                canonical.as_bytes(),
                index as u64 + 1,
                &format!("operation-active-{index}"),
            ),
            Ok(OpenJournalObservation::New)
        ));
        journal
            .complete(&message_id, response.clone())
            .expect("active response should fit its reserved slot");
        active_ids.push(message_id);
    }
    assert_eq!(journal.entries.len(), M2_OPEN_JOURNAL_MAX_ENTRIES);
    assert_eq!(journal.active_entries, 16);
    let before_forget = journal.used_bytes();
    for message_id in &active_ids {
        journal
            .compact(message_id)
            .expect("every active stream must retain a forget tombstone slot");
    }
    let after_forget = journal.used_bytes();
    assert!(after_forget < before_forget);
    assert_eq!(journal.active_entries, 0);
    assert_eq!(journal.tombstones, M2_OPEN_JOURNAL_MAX_ENTRIES);
    for message_id in &active_ids {
        journal
            .compact(message_id)
            .expect("duplicate cleanup must be idempotent");
    }
    assert_eq!(journal.used_bytes(), after_forget);
}

#[test]
fn small_256_open_journal_has_a_profile_scoped_512_entry_budget() {
    assert_eq!(M2_OPEN_JOURNAL_MAX_ENTRIES, MAX_JOURNAL_ENTRIES);
    assert_eq!(M2_RETIRED_STREAM_RANGES, MAX_JOURNAL_ENTRIES + 64);
    assert_eq!(
        retained_stream_limit(crate::config::DEFAULT_MAX_STREAMS),
        128
    );
    assert_eq!(
        retained_stream_limit(crate::config::HTTP_OPEN_SMALL_256_STREAMS),
        512
    );
    let mut journal = OpenJournal::new_with_entry_limit(
        crate::config::HTTP_OPEN_SMALL_256_STREAMS,
        M2_OPEN_JOURNAL_SMALL_256_ENTRIES,
        MAX_JOURNAL_BYTES,
    );
    for index in 0..M2_OPEN_JOURNAL_SMALL_256_ENTRIES {
        let message_id = format!("small-256-open-{index}");
        let canonical = format!("small-256-canonical-{index}");
        assert!(matches!(
            journal.observe(
                &message_id,
                canonical.as_bytes(),
                index as u64 + 1,
                &format!("small-256-operation-{index}"),
            ),
            Ok(OpenJournalObservation::New)
        ));
        journal
            .compact(&message_id)
            .expect("small-256 journal should retain each bounded tombstone");
    }
    assert_eq!(journal.entries.len(), M2_OPEN_JOURNAL_SMALL_256_ENTRIES);
    let error = journal
        .observe(
            "small-256-open-overflow",
            b"small-256-overflow",
            513,
            "small-256-operation-overflow",
        )
        .expect_err("small-256 journal must refuse its 513th retained entry");
    assert_eq!(error, OpenJournalError::Capacity);
}
