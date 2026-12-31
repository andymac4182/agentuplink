use super::*;

/// Drive one connector actor to `Retiring` with its old carrier still
/// owned, exactly as `ROTATE_COMMIT` leaves it.  The returned flag is set
/// by the old carrier's own task when it observes the close command, so a
/// forced closure is proven on the carrier channel rather than inferred.
pub(super) async fn retiring_connector_actor() -> (
    M2Actor,
    RotationAttemptIdentity,
    CarrierKey,
    Arc<AtomicBool>,
    tokio::task::JoinHandle<()>,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    retiring_connector_actor_with(async |_| {}).await
}

/// [`retiring_connector_actor`] with the writer frozen since QUIESCE, as
/// it is in production. Exercise the different pending output queues
/// just before COMMIT (M7-C98, M6-C444).
async fn retiring_connector_actor_with(
    while_frozen: impl AsyncFnOnce(&mut M2Actor),
) -> (
    M2Actor,
    RotationAttemptIdentity,
    CarrierKey,
    Arc<AtomicBool>,
    tokio::task::JoinHandle<()>,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    let (mut actor, old_key, old_receiver, control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, test_stream());

    let old_closed = Arc::new(AtomicBool::new(false));
    let observer = old_closed.clone();
    let old_carrier_task = tokio::spawn(async move {
        let mut receiver = old_receiver;
        while let Some(command) = receiver.recv().await {
            if let CarrierCommand::Close(reply) = command {
                observer.store(true, Ordering::SeqCst);
                let _ = reply.send(());
                break;
            }
        }
    });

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

    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "rotation",
        old_key.generation,
        candidate_key.generation,
        old_key.connection_id.clone(),
        candidate_key.connection_id.clone(),
    );
    let now = actor.now_ms();
    actor
        .rotation
        .prepare(attempt.clone(), now)
        .expect("rotation prepares");
    actor
        .rotation
        .candidate_ready(&attempt, now)
        .expect("candidate is ready");
    actor
        .rotation
        .quiesce(
            &attempt,
            tunnel_protocol::rotation_control::StreamRoster::new("snapshot", vec![1]),
            now,
        )
        .expect("rotation quiesces");
    let local_fence = FenceSnapshot::new(
        "snapshot",
        vec![tunnel_protocol::rotation_control::StreamFence::new(
            1,
            Direction::ConnectorToRelay,
            0,
        )],
    );
    let peer_fence = FenceSnapshot::new(
        "snapshot",
        vec![tunnel_protocol::rotation_control::StreamFence::new(
            1,
            Direction::RelayToConnector,
            0,
        )],
    );
    actor
        .rotation
        .frozen(
            &attempt,
            local_fence.clone(),
            Direction::ConnectorToRelay,
            now,
        )
        .expect("local fence is accepted");
    actor
        .rotation
        .frozen(
            &attempt,
            peer_fence.clone(),
            Direction::RelayToConnector,
            now,
        )
        .expect("peer fence is accepted");
    actor
        .rotation
        .drained(
            &attempt,
            tunnel_protocol::rotation_control::DrainProof::new(
                "snapshot",
                peer_fence.digest().expect("peer fence digest"),
                Direction::RelayToConnector,
                vec![tunnel_protocol::rotation_control::StreamAck::new(1, 0)],
            ),
            now,
        )
        .expect("peer drain proof is accepted");
    actor
        .rotation
        .drained(
            &attempt,
            tunnel_protocol::rotation_control::DrainProof::new(
                "snapshot",
                local_fence.digest().expect("local fence digest"),
                Direction::ConnectorToRelay,
                vec![tunnel_protocol::rotation_control::StreamAck::new(1, 0)],
            ),
            now,
        )
        .expect("local drain proof is accepted");
    actor.local_fence = Some(Arc::new(local_fence.clone()));
    actor.phase_ids.local_drained = Some("drained".to_owned());

    let commit = RotateCommit {
        message_id: "commit".to_owned(),
        reply_to: "drained".to_owned(),
        attempt: attempt.clone(),
        snapshot_id: "snapshot".to_owned(),
        drain_proofs: vec![
            tunnel_protocol::rotation_control::DrainProofRef {
                snapshot_id: "snapshot".to_owned(),
                fence_digest: local_fence.digest().expect("local fence digest"),
                direction: Direction::ConnectorToRelay,
            },
            tunnel_protocol::rotation_control::DrainProofRef {
                snapshot_id: "snapshot".to_owned(),
                fence_digest: peer_fence.digest().expect("peer fence digest"),
                direction: Direction::RelayToConnector,
            },
        ],
    };
    let scope = actor
        .rotation_journal_scope(&ControlMessage::RotateCommit(commit.clone()))
        .expect("commit belongs to the active rotation");
    actor
        .observe_rotation_message(&ControlMessage::RotateCommit(commit.clone()), scope)
        .expect("commit is journaled");
    actor.admission.apply(AdmissionEvent::Freeze);
    while_frozen(&mut actor).await;
    actor
        .handle_rotate_commit(commit)
        .await
        .expect("candidate is committed");
    assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
    assert_eq!(actor.active.key, candidate_key);
    assert_eq!(
        actor
            .retiring
            .as_ref()
            .expect("old carrier is still owned after commit")
            .key,
        old_key
    );
    // The stall this row is about: the connector never answered
    // `ROTATE_RETIRE`, so it holds no local retired message identifier to
    // correlate a completion against.
    assert!(actor.phase_ids.local_retired.is_none());
    (
        actor,
        attempt,
        candidate_key,
        old_closed,
        old_carrier_task,
        candidate_receiver,
        control_receiver,
    )
}

/// Move the actor clock past the absolute overlap deadline and the owner's
/// one bounded post-deadline grace without sleeping.  `now_ms` is measured
/// from `rotation_started`, so moving that start into the past advances the
/// clock monotonically.
pub(super) fn cross_overlap_deadline_and_grace(actor: &mut M2Actor) {
    let elapsed = tunnel_protocol::rotation::DEFAULT_OVERLAP_TIMEOUT_MS
        + tunnel_protocol::rotation::DEFAULT_HANDSHAKE_TIMEOUT_MS
        + 1_000;
    actor.rotation_started = Instant::now() - Duration::from_millis(elapsed);
}

/// Task row M7-C97: an OPEN the owner admits after ROTATE_COMMITTED and
/// before ROTATE_COMPLETE is admitted, not refused `GOAWAY` "connector is
/// draining".  The owner resumes admission at COMMITTED; before M7-C97
/// the connector resumed it only at COMPLETE, and the shipped-binary echo
/// gate failed about one run in seven with `503 DEVICE_REJECTED` when a
/// request landed in that window.
#[tokio::test]
async fn an_open_admitted_by_the_owner_while_retiring_is_not_refused_as_draining() {
    let (
        mut actor,
        _attempt,
        _candidate_key,
        _old_closed,
        _old_carrier_task,
        _candidate_receiver,
        mut control_receiver,
    ) = retiring_connector_actor().await;
    assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
    drain_control_messages(&mut control_receiver);
    let open = test_open(2);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("an OPEN while retiring is handled");
    let responses = drain_control_messages(&mut control_receiver);
    assert!(
        responses.iter().all(|message| !matches!(
            message,
            ControlMessage::Rejected(rejected) if rejected.reply_to == open.message_id
        )),
        "an OPEN the owner admitted after COMMITTED must not be refused: {responses:?}"
    );
    assert!(
        responses.iter().any(|message| matches!(
            message,
            ControlMessage::Opened(opened) if opened.reply_to == open.message_id
        )),
        "the OPEN is admitted on the activated carrier: {responses:?}"
    );
    assert!(actor.streams.contains_key(&open.stream_id));
    // Admission and the writer both resumed at COMMIT (M7-C98), on the
    // activated carrier only: the old carrier receives nothing.
    assert!(!actor.admission.writes_frozen());
    let old_frames = actor
        .retiring
        .as_ref()
        .map(|carrier| carrier.tx.max_capacity() - carrier.tx.capacity())
        .unwrap_or(0);
    assert_eq!(old_frames, 0, "nothing is queued on the retiring carrier");
}

/// Task row M7-C98.  protocol.md "Scheduled handover" step 5: the
/// connector "sends `ROTATE_COMMITTED`, then resumes its writer on `n`".
/// An adapter output held behind the freeze leaves on the activated
/// carrier right after COMMITTED, not at ROTATE_COMPLETE, and never on
/// the retiring carrier.  Before the fix the writer stayed frozen through
/// `Retiring`, so the output waited for the whole retirement -- up to the
/// overlap deadline plus a handshake grace when RETIRED is lost.
#[tokio::test]
async fn the_writer_resumes_on_the_activated_carrier_after_committed() {
    let (
        actor,
        _attempt,
        candidate_key,
        _old_closed,
        _old_carrier_task,
        mut candidate_receiver,
        mut control_receiver,
    ) = retiring_connector_actor_with(async |actor| {
        actor
            .emit_or_defer(PendingOutput {
                stream_id: 1,
                kind: FrameKind::Data,
                payload: b"held-behind-the-freeze".to_vec(),
                reset_reason: None,
            })
            .await
            .expect("hold adapter output");
        assert_eq!(actor.pending_outputs.len(), 1);
    })
    .await;
    assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
    assert!(
        !actor.admission.writes_frozen(),
        "the writer must resume at COMMITTED, not wait for ROTATE_COMPLETE"
    );
    assert!(
        actor.pending_outputs.is_empty(),
        "the held output was flushed"
    );
    assert_eq!(actor.active.key, candidate_key);
    let committed = drain_control_messages(&mut control_receiver);
    assert!(
        committed
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateCommitted(_))),
        "ROTATE_COMMITTED is queued first: {committed:?}"
    );
    let mut data = Vec::new();
    while let Ok(command) = candidate_receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command
            && let Ok(decoded) = Frame::decode(&frame.bytes)
            && decoded.kind == FrameKind::Data
        {
            data.push(decoded);
        }
    }
    assert_eq!(
        data.len(),
        1,
        "the held DATA leaves on the activated carrier"
    );
    assert_eq!(data[0].stream_id, 1);
    assert_eq!(data[0].sequence, 1, "sequences continue after the fence");
    assert_eq!(data[0].generation, candidate_key.generation);
    let old_frames = actor
        .retiring
        .as_ref()
        .map(|carrier| carrier.tx.max_capacity() - carrier.tx.capacity())
        .unwrap_or(0);
    assert_eq!(old_frames, 0, "nothing is queued on the retiring carrier");
}

/// No clock tick or inbound feedback between COMMIT and the inspection.
/// Only credit already available on this stream can be used.
#[tokio::test]
async fn scheduled_commit_retries_the_parked_writer_before_the_next_poll() {
    for operation in [HTTP_FORWARD_OPERATION, FS_STREAM_OPERATION] {
        for len in [1024, 1025] {
            let (write, mut written) = oneshot::channel();
            let (finish, mut finished) = oneshot::channel();
            let (mut actor, _, key, _, old, mut data, mut controls) =
                retiring_connector_actor_with(async |actor| {
                    let stream = actor.streams.get_mut(&1).expect("roster stream");
                    stream
                        .auth
                        .transition(AuthEvent::Confirm)
                        .expect("confirmed");
                    stream.operation = operation.to_owned();
                    let (notifier, _signal) = tunnel_http_bridge::reset_signal_pair();
                    stream.http = Some(m2_http::DeviceHttpState::new(
                        notifier,
                        1024,
                        tunnel_http_bridge::PauseController::new(true),
                        None,
                    ));
                    actor
                        .handle_http_request(HttpActorRequest::Write {
                            stream_id: 1,
                            data: vec![3; len],
                            fin: false,
                            reply: write,
                        })
                        .await
                        .expect("park during freeze");
                    actor
                        .handle_http_request(HttpActorRequest::Finish {
                            stream_id: 1,
                            reply: finish,
                        })
                        .await
                        .expect("defer FIN");
                    assert!(written.try_recv().is_err() && finished.try_recv().is_err());
                    assert!(actor.pending_outputs.is_empty());
                })
                .await;
            assert!(
                drain_control_messages(&mut controls)
                    .iter()
                    .any(|message| matches!(message, ControlMessage::RotateCommitted(_)))
            );
            let mut frames = Vec::new();
            while let Ok(command) = data.try_recv() {
                if let CarrierCommand::Frame(item) = command {
                    let frame = Frame::decode(&item.bytes).expect("valid frame");
                    if matches!(frame.kind, FrameKind::Data | FrameKind::Fin) {
                        assert_eq!(frame.generation, key.generation);
                        frames.push((frame.kind, frame.sequence, frame.payload.len()));
                    }
                }
            }
            if len == 1024 {
                assert_eq!(frames, [(FrameKind::Data, 1, len), (FrameKind::Fin, 2, 0)]);
                assert_eq!(written.try_recv(), Ok(true));
                assert_eq!(finished.try_recv(), Ok(true));
            } else {
                assert!(frames.is_empty());
                assert_eq!(written.try_recv(), Err(oneshot::error::TryRecvError::Empty));
                assert_eq!(
                    finished.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                );
            }
            actor.retry_all_http_parked().await.expect("retry");
            assert!(data.is_empty(), "no duplicate output or unearned credit");
            drop(actor);
            tokio::time::timeout(Duration::from_secs(1), old)
                .await
                .expect("old writer stopped")
                .expect("old writer joined");
        }
    }
}

/// Review S2 of M7-C97: once the active (new) carrier is lost while
/// `Retiring`, it is replaced by a placeholder, so an OPEN must be refused
/// as draining rather than admitted onto a carrier that cannot serve it.
#[tokio::test]
async fn an_open_after_the_active_carrier_dies_while_retiring_is_refused_as_draining() {
    let (
        mut actor,
        _attempt,
        candidate_key,
        _old_closed,
        _old_carrier_task,
        _candidate_receiver,
        mut control_receiver,
    ) = retiring_connector_actor().await;
    assert!(actor.admission.accepting());
    actor
        .mark_carrier_closed(&candidate_key, true, true)
        .await
        .expect("the active carrier's loss is recorded");
    drain_control_messages(&mut control_receiver);
    let open = test_open(2);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("an OPEN after carrier loss is handled");
    let responses = drain_control_messages(&mut control_receiver);
    assert!(
        responses.iter().any(|message| matches!(
            message,
            ControlMessage::Rejected(rejected)
                if rejected.reply_to == open.message_id && rejected.code == "GOAWAY"
        )),
        "an OPEN after the active carrier died must be refused: {responses:?}"
    );
    assert!(!actor.streams.contains_key(&open.stream_id));
}

/// Task rows M7-C98 and E1-22.  Since M7-C98 the writer runs in
/// `Retiring`, so losing the active (new) carrier there must freeze it as
/// it does in `Active`: the carrier is replaced by a placeholder whose
/// sender is closed from the moment it is made.  A terminal frame is the
/// one that shows it -- it may use the carrier's reserved slots, so an
/// unfrozen writer hands it straight to the placeholder and fails the
/// session as `data writer stopped` instead of retaining it for the
/// recovered carrier.  (A DATA frame is deferred by the placeholder's
/// one-slot queue whether or not the writer is frozen, and would prove
/// nothing.)
#[tokio::test]
async fn an_output_after_the_active_carrier_dies_while_retiring_is_retained_not_written() {
    let (
        mut actor,
        _attempt,
        candidate_key,
        _old_closed,
        _old_carrier_task,
        _candidate_receiver,
        _control_receiver,
    ) = retiring_connector_actor().await;
    assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
    assert!(
        !actor.admission.writes_frozen(),
        "the writer runs while retiring"
    );
    actor
        .mark_carrier_closed(&candidate_key, true, true)
        .await
        .expect("the active carrier's loss is recorded");
    assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
    assert!(is_recovery_placeholder(&actor.active.key));
    assert!(
        actor.admission.writes_frozen(),
        "losing the active carrier freezes the writer outside `Active` too"
    );

    actor
        .emit_or_defer(PendingOutput {
            stream_id: 1,
            kind: FrameKind::Fin,
            payload: Vec::new(),
            reset_reason: None,
        })
        .await
        .expect("an output with no carrier to take it is retained, not a session failure");
    assert_eq!(
        actor.pending_outputs.len(),
        1,
        "the FIN waits for the recovered carrier"
    );
    assert_eq!(actor.pending_outputs[0].kind, FrameKind::Fin);
    assert_eq!(
        actor.streams[&1]
            .sequence
            .direction(Direction::ConnectorToRelay)
            .last_emitted(),
        0,
        "no sequence was spent on a frame that could not be sent"
    );
}

/// protocol.md, reply-target table: "Owner COMPLETE | Connector RETIRED;
/// empty only for a forced completion whose connector RETIRED never
/// arrived".  A connector that stalled through the overlap deadline must
/// absorb that completion and release its own half of the old transport
/// instead of failing the session on reply correlation.
#[tokio::test]
async fn forced_complete_with_no_reply_target_is_absorbed_and_force_closes_the_old_carrier() {
    let (
        mut actor,
        attempt,
        candidate_key,
        old_closed,
        old_carrier_task,
        _candidate_receiver,
        _control_receiver,
    ) = retiring_connector_actor().await;
    cross_overlap_deadline_and_grace(&mut actor);

    let complete = RotateComplete {
        message_id: "complete".to_owned(),
        reply_to: String::new(),
        attempt: attempt.clone(),
        snapshot_id: "snapshot".to_owned(),
        forced: true,
        reason: Some("connector_retirement_missing".to_owned()),
    };
    actor
        .handle_rotate_complete(complete)
        .await
        .expect("a forced ROTATE_COMPLETE with an empty reply target is absorbed");

    assert!(
        old_closed.load(Ordering::SeqCst),
        "the connector must force-close its own half of the old transport"
    );
    assert!(actor.retiring.is_none());
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert_eq!(actor.active.key, candidate_key);
    assert_eq!(actor.rotations_completed, 1);
    assert_eq!(actor.recoveries_completed, 0);
    assert!(
        actor.rotation.status().deadline_forced_retirement,
        "the forced retirement stays visible in diagnostics"
    );
    assert!(actor.admission.accepting());
    assert!(!actor.admission.writes_frozen());
    old_carrier_task
        .await
        .expect("old carrier task joins after the forced closure");
}

/// The same wire message with a reply target that is neither empty nor this
/// connector's own `ROTATE_RETIRED` is still refused: relaxing correlation
/// for the forced shape must not become a way to address one connector's
/// attempt with another's reply header.
#[tokio::test]
async fn forced_complete_with_a_foreign_reply_target_is_refused() {
    let (
        mut actor,
        attempt,
        _candidate_key,
        old_closed,
        old_carrier_task,
        _candidate_receiver,
        _control_receiver,
    ) = retiring_connector_actor().await;
    cross_overlap_deadline_and_grace(&mut actor);

    let complete = RotateComplete {
        message_id: "complete".to_owned(),
        reply_to: "someone-elses-retired".to_owned(),
        attempt,
        snapshot_id: "snapshot".to_owned(),
        forced: true,
        reason: Some("connector_retirement_missing".to_owned()),
    };
    let error = actor
        .handle_rotate_complete(complete)
        .await
        .expect_err("a forced COMPLETE naming a foreign reply target is refused");
    assert!(
        matches!(&error, ClientError::Protocol(detail)
            if detail == "ROTATE_COMPLETE forced reply correlation mismatch"),
        "unexpected error: {error:?}"
    );
    assert!(
        !old_closed.load(Ordering::SeqCst),
        "a refused completion must not release the old transport"
    );
    assert!(actor.retiring.is_some());
    assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
    drop(actor);
    old_carrier_task
        .await
        .expect("old carrier task joins after the actor is dropped");
}

/// protocol.md, absolute overlap deadline: "after commit, forcibly close
/// any old transport still lingering", and Retire: "a connector that still
/// holds its half is required by its own deadline to force-close it before
/// the next attempt".  The deadline alone must do this, with no
/// `ROTATE_COMPLETE` from the owner at all.
#[tokio::test]
async fn overlap_deadline_alone_force_closes_the_connector_old_carrier() {
    let (
        mut actor,
        attempt,
        candidate_key,
        old_closed,
        old_carrier_task,
        _candidate_receiver,
        _control_receiver,
    ) = retiring_connector_actor_with(async |actor| {
        // Installation keeps this record behind the candidate carrier
        // for DATA_READY correlation until COMPLETE. A bare synthetic
        // carrier skips the competing expiry path entirely.
        let status = actor.rotation.status();
        actor.pending_candidate = Some(PendingCandidate {
            attempt: status.attempt.expect("attempt"),
            prepare_message_id: "prepare".to_owned(),
            recovery: false,
            deadline_ms: status.deadline_ms.expect("overlap deadline"),
            local_addr: None,
            dial: tokio::spawn(async {}),
            opened: oneshot::channel().1,
            state: CandidateState::installed(),
        });
    })
    .await;
    assert!(actor.pending_candidate.is_some());
    cross_overlap_deadline_and_grace(&mut actor);

    actor
        .handle_rotation_deadline()
        .await
        .expect("the overlap deadline retires the old carrier in place");

    assert!(
        old_closed.load(Ordering::SeqCst),
        "the connector must force-close its own old carrier at its own deadline"
    );
    assert!(actor.retiring.is_none());
    assert!(
        actor.rotation.status().deadline_forced_retirement,
        "the machine latches the forced retirement at the deadline"
    );
    // The connector's own closure is only one side's evidence: the attempt
    // still waits for the owner's completion, and the candidate is already
    // the active carrier.
    assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
    assert_eq!(actor.active.key, candidate_key);
    // The arm is idempotent: a second deadline tick releases nothing more.
    actor
        .handle_rotation_deadline()
        .await
        .expect("a repeated deadline tick is a no-op");
    assert!(actor.retiring.is_none());
    assert!(actor.pending_candidate_close.is_none());
    actor
        .handle_rotate_complete(RotateComplete {
            message_id: "complete".to_owned(),
            reply_to: String::new(),
            attempt,
            snapshot_id: "snapshot".to_owned(),
            forced: true,
            reason: Some("connector_retirement_missing".to_owned()),
        })
        .await
        .expect("the owner completes the committed rotation");
    assert!(actor.pending_candidate.is_none());
    assert_eq!(actor.active.key, candidate_key);
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert!(actor.admission.accepting());
    old_carrier_task
        .await
        .expect("old carrier task joins after the forced closure");
}

/// Task row M2-07: an actor whose candidate closed in `Preparing` and
/// which then read the owner's crossed `ROTATE_QUIESCE` for that attempt.
async fn actor_after_a_crossed_quiesce() -> (
    M2Actor,
    RotationAttemptIdentity,
    CarrierKey,
    RotateQuiesce,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    let (mut actor, active_key, _active_receiver, control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let candidate_key = CarrierKey::new(2, "candidate");
    // The receiver is dropped: the carrier has no task, so its close is
    // joined at once and the local closure is evidenced.
    let (candidate_tx, _) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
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
    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "rotation",
        active_key.generation,
        candidate_key.generation,
        active_key.connection_id.clone(),
        candidate_key.connection_id.clone(),
    );
    let now = actor.now_ms();
    actor
        .rotation
        .prepare(attempt.clone(), now)
        .expect("rotation prepares");
    actor
        .rotation
        .candidate_ready(&attempt, now)
        .expect("candidate is ready");
    actor.rotation_prepare_message_id = Some("prepare".to_owned());

    // The candidate socket closes before QUIESCE is read.
    actor
        .mark_carrier_closed(&candidate_key, true, true)
        .await
        .expect("a precommit candidate close defers to the owner's ABORT");
    assert!(actor.candidate.is_none());
    assert!(actor.pending_candidate.is_none());
    assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);
    assert_eq!(actor.admission, Admission::Frozen);

    // The owner's QUIESCE for that attempt arrives after the close.
    let quiesce = RotateQuiesce {
        message_id: "quiesce".to_owned(),
        reply_to: "prepare".to_owned(),
        attempt: attempt.clone(),
        roster: tunnel_protocol::rotation_control::StreamRoster::new("snapshot", Vec::new()),
        remaining_ms: 5_000,
    };
    actor
        .handle_control(ControlMessage::RotateQuiesce(quiesce.clone()))
        .await
        .expect("a QUIESCE crossing the candidate close is not a protocol error");
    assert!(actor.quiesce.pending().is_none(), "nothing to barrier");
    assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);
    assert_eq!(actor.admission, Admission::Frozen);

    (actor, attempt, candidate_key, quiesce, control_receiver)
}

/// Task row M2-07: the owner sends `ROTATE_QUIESCE` as soon as the
/// candidate is data-ready, and the candidate can close while that
/// QUIESCE is on the wire (the M2 candidate-abort gate closes it in any
/// precommit phase).  The connector then holds the closure for the
/// owner's ABORT and has neither a pending nor an installed candidate.
/// The crossed QUIESCE must not fail the session with a candidate
/// identity mismatch; the owner's ABORT must still settle the attempt.
#[tokio::test]
async fn a_quiesce_crossing_the_candidate_close_waits_for_the_owner_abort() {
    let (mut actor, attempt, candidate_key, quiesce, mut control_receiver) =
        actor_after_a_crossed_quiesce().await;
    // A QUIESCE for any other attempt is still refused.
    let mut other = quiesce;
    other.message_id = "quiesce-other".to_owned();
    other.attempt.new_connection_id = "other-candidate".to_owned();
    let refused = actor
        .handle_rotate_quiesce(other)
        .expect_err("an unrelated attempt keeps the identity check");
    assert!(
        refused.to_string().contains("candidate identity mismatch"),
        "{refused}"
    );

    // The owner observes the close and aborts; the connector answers
    // with its closure evidence.
    actor
        .handle_control(ControlMessage::RotateAbort(RotateAbort {
            message_id: "abort".to_owned(),
            reply_to: String::new(),
            attempt: attempt.clone(),
            reason: "candidate transport lost".to_owned(),
            remaining_ms: 5_000,
        }))
        .await
        .expect("the owner's ABORT settles the crossed attempt");
    assert_eq!(actor.rotation.phase(), RotationPhase::Aborting);
    // Kept until the final ABORTED (task row M6-C857).
    assert!(actor.pending_candidate_close.is_some());
    let aborted = drain_control_messages(&mut control_receiver)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateAborted(aborted) => Some(aborted),
            _ => None,
        })
        .expect("ROTATE_ABORTED is sent to the owner");
    assert_eq!(aborted.reply_to, "abort");
    assert_eq!(aborted.attempt, attempt);
    assert_eq!(aborted.closed_connection_id, candidate_key.connection_id);
}

/// Task row M6-C275: a `ROTATE_ABORT` for an attempt this connector was
/// never sent a `ROTATE_PREPARE` for is a protocol error.  The rotation
/// journal refuses it before `handle_rotate_abort` runs, because it binds
/// no attempt this connector holds, and `handle_control` returns the error
/// to its caller.  An owner must therefore not send one for an attempt it
/// has not published.
#[tokio::test]
async fn an_abort_for_an_attempt_never_prepared_is_a_protocol_error() {
    let (mut actor, active_key, _active_receiver, mut control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    let unpublished = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "rotation-never-prepared",
        active_key.generation,
        active_key.generation + 1,
        active_key.connection_id.clone(),
        "candidate-never-prepared",
    );
    let refused = actor
        .handle_control(ControlMessage::RotateAbort(RotateAbort {
            message_id: "abort".to_owned(),
            reply_to: String::new(),
            attempt: unpublished,
            reason: "candidate handshake timeout".to_owned(),
            remaining_ms: 5_000,
        }))
        .await
        .expect_err("an ABORT for an unknown attempt must not be accepted");
    assert!(
        matches!(
            &refused,
            ClientError::Protocol(detail)
                if detail == "rotation message does not bind the active attempt"
        ),
        "{refused}"
    );
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert!(
        drain_control_messages(&mut control_receiver)
            .iter()
            .all(|message| !matches!(message, ControlMessage::RotateAborted(_))),
        "no ROTATE_ABORTED answers it"
    );
}

/// Task row M2-07, review: a crossed QUIESCE never replaces the owner's
/// decision.  If ROTATE_ABORT never arrives, the overlap deadline moves
/// the attempt to `Recovering` and the session fails with the bounded,
/// retryable transport error, as it does for any undecided candidate
/// loss; the crossed QUIESCE does not keep the attempt alive.
#[tokio::test]
async fn a_crossed_quiesce_without_an_abort_reaches_the_overlap_deadline() {
    let (mut actor, _attempt, _candidate_key, _quiesce, _control_receiver) =
        actor_after_a_crossed_quiesce().await;
    cross_overlap_deadline_and_grace(&mut actor);
    let mut failure = None;
    for _ in 0..4 {
        if let Err(error) = actor.handle_rotation_deadline().await {
            failure = Some(error);
            break;
        }
    }
    let failure = failure.expect("the overlap deadline ends the undecided attempt");
    assert_eq!(actor.rotation.phase(), RotationPhase::Recovering);
    assert!(failure.retryable(), "{failure:?}");
    assert!(
        matches!(
            &failure,
            ClientError::Transport { scope: "data rotation", detail }
                if detail == "candidate abort owner decision not received before overlap deadline"
        ),
        "{failure:?}"
    );
}

/// Task row E1-34: an actor in `Preparing` whose candidate is still
/// dialling, as `handle_rotate_prepare` leaves it.
pub(super) fn actor_with_a_dialling_candidate() -> (
    M2Actor,
    RotationAttemptIdentity,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    let (mut actor, active_key, active_receiver, control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "rotation",
        active_key.generation,
        active_key.generation + 1,
        active_key.connection_id.clone(),
        "candidate",
    );
    let now = actor.now_ms();
    actor
        .rotation
        .prepare(attempt.clone(), now)
        .expect("rotation prepares");
    actor.rotation_prepare_message_id = Some("prepare".to_owned());
    actor.pending_candidate = Some(PendingCandidate {
        attempt: attempt.clone(),
        prepare_message_id: "prepare".to_owned(),
        recovery: false,
        deadline_ms: actor.rotation.status().deadline_ms.expect("overlap"),
        local_addr: None,
        dial: tokio::spawn(async {}),
        opened: oneshot::channel().1,
        state: CandidateState::dialing(),
    });
    assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);
    assert!(actor.admission.accepting());
    (actor, attempt, active_receiver, control_receiver)
}

/// Whether `open` was refused `GOAWAY` among the queued control replies.
fn refused_as_draining(responses: &[ControlMessage], open: &Open) -> bool {
    responses.iter().any(|message| {
        matches!(
            message,
            ControlMessage::Rejected(rejected)
                if rejected.reply_to == open.message_id && rejected.code == "GOAWAY"
        )
    })
}

/// Task row E1-34, measured in `verify-m7-trust-expiry` (4 failures in
/// 30 runs, "production echo closed before response") as one of the two
/// windows in which a connector waiting for the owner's ROTATE_ABORT
/// refused OPENs.  No relay redeemed the ticket of a candidate whose
/// every dial was refused before the upgrade: the owner holds no
/// candidate and aborts only at its handshake deadline.  Until then it forwards OPENs, and they must be admitted on
/// the old carrier, as they were while the dials were being refused.
/// The connector froze admission when the redials gave up and refused
/// every one of them `GOAWAY` "connector is draining".
#[tokio::test]
async fn an_open_after_a_never_upgraded_candidate_gives_up_is_admitted() {
    let (mut actor, attempt, _active_receiver, mut control_receiver) =
        actor_with_a_dialling_candidate();
    actor
        .handle_carrier_event(CarrierEvent::CandidateFailed {
            attempt: Box::new(attempt.clone()),
            refused_before_upgrade: true,
        })
        .await
        .expect("a refused candidate is recorded for the owner's ABORT");
    assert!(actor.pending_candidate.is_none());
    assert!(
        actor
            .pending_candidate_close
            .as_ref()
            .is_some_and(|(closed, evidence)| closed == &attempt && evidence.local_closed),
        "the closure is still held for the owner's ABORT"
    );
    assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);
    assert_eq!(
        actor.admission,
        Admission::Open,
        "nothing was lost: the old carrier is still the only data socket"
    );

    let open = test_open(2);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("an OPEN in the gap before the owner's ABORT is handled");
    let responses = drain_control_messages(&mut control_receiver);
    assert!(
        !refused_as_draining(&responses, &open),
        "an OPEN before the owner's ABORT must not be refused as draining: {responses:?}"
    );
    assert!(actor.streams.contains_key(&open.stream_id));
}

/// The other half, and the refusal the gate observed: a candidate that
/// failed any other way may have had its ticket redeemed, so its QUIESCE may
/// be on the wire.  It keeps the freeze, and an OPEN in the gap is
/// refused `GOAWAY`.
#[tokio::test]
async fn an_open_after_any_other_candidate_failure_is_still_refused_as_draining() {
    let (mut actor, attempt, _active_receiver, mut control_receiver) =
        actor_with_a_dialling_candidate();
    actor
        .handle_carrier_event(CarrierEvent::CandidateFailed {
            attempt: Box::new(attempt),
            refused_before_upgrade: false,
        })
        .await
        .expect("a lost candidate is recorded for the owner's ABORT");
    assert_eq!(actor.admission, Admission::Frozen);
    let open = test_open(2);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("an OPEN in the gap is handled");
    let responses = drain_control_messages(&mut control_receiver);
    assert!(refused_as_draining(&responses, &open), "{responses:?}");
    assert!(!actor.streams.contains_key(&open.stream_id));
}

/// The owner's decisions arriving after the give-up.  ROTATE_ABORT, the
/// only one it can make having seen no candidate, freezes admission and
/// old writes, is answered with this connector's closure, and its final
/// ROTATE_ABORTED returns the attempt to `Active` with admission open
/// and the stream admitted in the gap intact.
#[tokio::test]
async fn the_owner_abort_after_a_never_upgraded_give_up_settles_the_attempt() {
    let (mut actor, attempt, _active_receiver, mut control_receiver) =
        actor_with_a_dialling_candidate();
    actor
        .handle_carrier_event(CarrierEvent::CandidateFailed {
            attempt: Box::new(attempt.clone()),
            refused_before_upgrade: true,
        })
        .await
        .expect("a refused candidate is recorded");
    let open = test_open(2);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("the OPEN in the gap is admitted");
    drain_control_messages(&mut control_receiver);

    actor
        .handle_control(ControlMessage::RotateAbort(RotateAbort {
            message_id: "abort".to_owned(),
            reply_to: String::new(),
            attempt: attempt.clone(),
            reason: "candidate handshake deadline".to_owned(),
            remaining_ms: 5_000,
        }))
        .await
        .expect("the owner's ABORT is accepted after the give-up");
    assert_eq!(actor.rotation.phase(), RotationPhase::Aborting);
    assert_eq!(
        actor.admission,
        Admission::Frozen,
        "from ABORT to the final ABORTED the attempt is frozen as before"
    );
    // Kept until the final ABORTED (task row M6-C857).
    assert!(actor.pending_candidate_close.is_some());
    let late = test_open(3);
    actor
        .handle_control(ControlMessage::Open(late.clone()))
        .await
        .expect("an OPEN during the abort exchange is handled");
    let responses = drain_control_messages(&mut control_receiver);
    assert!(refused_as_draining(&responses, &late), "{responses:?}");
    let aborted = responses
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateAborted(aborted) => Some(aborted),
            _ => None,
        })
        .expect("ROTATE_ABORTED is sent to the owner");
    assert_eq!(aborted.reply_to, "abort");
    assert_eq!(aborted.closed_connection_id, attempt.new_connection_id);

    actor
        .handle_control(ControlMessage::RotateAborted(RotateAborted {
            message_id: "aborted-final".to_owned(),
            reply_to: aborted.message_id,
            attempt: attempt.clone(),
            reason: aborted.reason,
            closed_connection_id: attempt.new_connection_id.clone(),
        }))
        .await
        .expect("the owner's final ABORTED completes the abort");
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert_eq!(actor.admission, Admission::Open);
    assert!(
        actor.streams.contains_key(&open.stream_id),
        "the stream admitted before the ABORT survives it"
    );
    assert!(actor.pending_candidate_close.is_none());
}

/// No ROTATE_QUIESCE or ROTATE_COMMIT can follow a candidate whose
/// ticket no relay redeemed: both follow its DATA_READY.  If the owner sends
/// one anyway, the open admission must not let it through.  A QUIESCE for
/// the attempt restores the freeze and is not applied; a COMMIT is the
/// protocol error it always was, with no carrier promoted.
#[tokio::test]
async fn a_quiesce_or_commit_after_a_never_upgraded_give_up_fails_closed() {
    let (mut actor, attempt, _active_receiver, _control_receiver) =
        actor_with_a_dialling_candidate();
    let active_key = actor.active.key.clone();
    actor
        .handle_carrier_event(CarrierEvent::CandidateFailed {
            attempt: Box::new(attempt.clone()),
            refused_before_upgrade: true,
        })
        .await
        .expect("a refused candidate is recorded");
    assert_eq!(actor.admission, Admission::Open);

    let commit = RotateCommit {
        message_id: "commit".to_owned(),
        reply_to: "drained".to_owned(),
        attempt: attempt.clone(),
        snapshot_id: "snapshot".to_owned(),
        drain_proofs: Vec::new(),
    };
    let refused = actor
        .handle_control(ControlMessage::RotateCommit(commit))
        .await
        .expect_err("a COMMIT with no drain proof and no candidate is refused");
    assert!(matches!(refused, ClientError::Protocol(_)), "{refused:?}");
    assert_eq!(actor.active.key, active_key, "no carrier was promoted");
    assert!(actor.retiring.is_none());
    assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);

    actor
        .handle_control(ControlMessage::RotateQuiesce(RotateQuiesce {
            message_id: "quiesce".to_owned(),
            reply_to: "prepare".to_owned(),
            attempt,
            roster: tunnel_protocol::rotation_control::StreamRoster::new("snapshot", Vec::new()),
            remaining_ms: 5_000,
        }))
        .await
        .expect("a QUIESCE for the held closure is not a protocol error");
    assert!(actor.quiesce.pending().is_none(), "nothing to barrier");
    assert_eq!(
        actor.admission,
        Admission::Frozen,
        "an impossible QUIESCE still ends in the frozen state"
    );
}

/// An actor that gave up a never-upgraded candidate and so still admits
/// (task row E1-34), for the events that must end that.
async fn actor_admitting_after_a_never_upgraded_give_up() -> (
    M2Actor,
    RotationAttemptIdentity,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    let (mut actor, attempt, active_receiver, control_receiver) = actor_with_a_dialling_candidate();
    actor
        .handle_carrier_event(CarrierEvent::CandidateFailed {
            attempt: Box::new(attempt.clone()),
            refused_before_upgrade: true,
        })
        .await
        .expect("a refused candidate is recorded");
    assert_eq!(actor.admission, Admission::Open);
    assert!(actor.pending_candidate.is_none());
    (actor, attempt, active_receiver, control_receiver)
}

pub(super) fn candidate_failure_reports(
    messages: &[ControlMessage],
) -> Vec<&RotateCandidateFailed> {
    messages
        .iter()
        .filter_map(|message| match message {
            ControlMessage::RotateCandidateFailed(report) => Some(report),
            _ => None,
        })
        .collect()
}

/// E1-41/E1-51: one attempt is reported once, whatever calls for it
/// again, and only while the attempt can still be aborted.
#[tokio::test]
async fn a_candidate_failure_is_reported_once_an_attempt_and_not_once_aborting() {
    let (mut actor, attempt, _active_receiver, mut control_receiver) =
        actor_with_a_dialling_candidate();
    actor.reports_candidate_failure = true;
    drain_control_messages(&mut control_receiver);
    for loss in [
        CandidateLoss::DialFailed,
        CandidateLoss::Closed,
        CandidateLoss::RefusedBeforeUpgrade,
    ] {
        actor
            .report_candidate_failure(&attempt, loss)
            .expect("a report is queued or skipped");
    }
    let queued = drain_control_messages(&mut control_receiver);
    let reports = candidate_failure_reports(&queued);
    assert_eq!(reports.len(), 1, "{queued:?}");
    assert_eq!(reports[0].attempt, attempt);
    assert_eq!(reports[0].reason, "dial_failed");

    // A deadline loss is never reported, and nothing is reported once
    // the attempt is aborting.
    let (mut actor, attempt, _active_receiver, mut control_receiver) =
        actor_with_a_dialling_candidate();
    actor.reports_candidate_failure = true;
    drain_control_messages(&mut control_receiver);
    actor
        .report_candidate_failure(&attempt, CandidateLoss::Deadline)
        .expect("skipped");
    actor
        .rotation
        .abort(
            &attempt,
            actor.now_ms(),
            RecoveryReason::CandidateTransportLost,
        )
        .expect("the attempt aborts");
    actor
        .report_candidate_failure(&attempt, CandidateLoss::DialFailed)
        .expect("skipped");
    let queued = drain_control_messages(&mut control_receiver);
    assert!(candidate_failure_reports(&queued).is_empty(), "{queued:?}");
}

/// Every reason this connector can send is one the protocol accepts.
#[test]
fn every_reported_candidate_loss_uses_a_protocol_reason_code() {
    let mut reasons = Vec::new();
    for loss in [
        CandidateLoss::RefusedBeforeUpgrade,
        CandidateLoss::DialFailed,
        CandidateLoss::Closed,
        CandidateLoss::Deadline,
    ] {
        if let Some(reason) = loss.report_reason() {
            assert!(tunnel_protocol::ROTATE_CANDIDATE_FAILED_REASONS.contains(&reason));
            reasons.push(reason);
        }
    }
    assert_eq!(reasons, tunnel_protocol::ROTATE_CANDIDATE_FAILED_REASONS);
}

/// HELLO names the feature, so an owner that knows it can list it back.
#[test]
fn hello_names_the_candidate_failed_feature() {
    let ControlMessage::Hello(hello) = m2_hello(&SessionConfig::default()) else {
        panic!("m2_hello builds a HELLO");
    };
    assert!(
        hello
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::ROTATE_CANDIDATE_FAILED_FEATURE)
    );
}

/// The exemption ends at this connector's own candidate handshake
/// deadline.  The session loop polls `handle_rotation_deadline` on every
/// deadline tick whether or not a candidate is pending, so with the
/// candidate given up the attempt still enters `Aborting` and freezes,
/// and an OPEN is refused from then on; with no ROTATE_ABORT the overlap
/// deadline then ends it as it ends any undecided candidate loss.
#[tokio::test]
async fn the_handshake_deadline_freezes_an_attempt_left_open_by_a_never_upgraded_give_up() {
    let (mut actor, _attempt, _active_receiver, mut control_receiver) =
        actor_admitting_after_a_never_upgraded_give_up().await;
    // Past this connector's candidate handshake deadline, inside the
    // overlap budget.
    actor.rotation_started = Instant::now()
        - Duration::from_millis(tunnel_protocol::rotation::DEFAULT_HANDSHAKE_TIMEOUT_MS + 500);
    actor
        .handle_rotation_deadline()
        .await
        .expect("the handshake deadline alone does not end the session");
    assert_eq!(actor.rotation.phase(), RotationPhase::Aborting);
    assert_eq!(
        actor.admission,
        Admission::Frozen,
        "the connector's own handshake deadline freezes the attempt"
    );
    drain_control_messages(&mut control_receiver);
    let open = test_open(2);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("an OPEN after the handshake deadline is handled");
    let responses = drain_control_messages(&mut control_receiver);
    assert!(refused_as_draining(&responses, &open), "{responses:?}");

    cross_overlap_deadline_and_grace(&mut actor);
    let mut failure = None;
    for _ in 0..4 {
        let outcome = actor.handle_rotation_deadline().await;
        assert_eq!(actor.admission, Admission::Frozen);
        if let Err(error) = outcome {
            failure = Some(error);
            break;
        }
    }
    let failure = failure.expect("the overlap deadline ends the undecided attempt");
    assert_eq!(actor.rotation.phase(), RotationPhase::Recovering);
    assert!(
        matches!(
            &failure,
            ClientError::Transport { scope: "data rotation", detail }
                if detail == "candidate abort owner decision not received before overlap deadline"
        ),
        "{failure:?}"
    );
}

/// The exemption ends when the active carrier is lost: nothing can serve
/// a new stream, whatever the candidate's dials were answered.
#[tokio::test]
async fn losing_the_active_carrier_freezes_an_attempt_left_open_by_a_never_upgraded_give_up() {
    let (mut actor, _attempt, _active_receiver, mut control_receiver) =
        actor_admitting_after_a_never_upgraded_give_up().await;
    let active_key = actor.active.key.clone();
    actor
        .mark_carrier_closed(&active_key, true, true)
        .await
        .expect("the active carrier's loss is recorded");
    assert_eq!(actor.admission, Admission::Frozen);
    drain_control_messages(&mut control_receiver);
    let open = test_open(2);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("an OPEN after carrier loss is handled");
    let responses = drain_control_messages(&mut control_receiver);
    assert!(refused_as_draining(&responses, &open), "{responses:?}");
}

/// The exemption ends at the owner's RECOVERY_BEGIN: recovery owns the
/// data path, and the held closure of the given-up candidate is attested
/// in this connector's RECOVERY_CLOSED.
#[tokio::test]
async fn recovery_begin_freezes_an_attempt_left_open_by_a_never_upgraded_give_up() {
    let (mut actor, attempt, active_receiver, mut control_receiver) =
        actor_admitting_after_a_never_upgraded_give_up().await;
    // Carrier tasks that end when asked, so the active carrier's close
    // is evidenced.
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
    let active_key = actor.active.key.clone();
    let remaining_ms = actor.rotation.config().recovery_timeout_ms;
    actor
        .handle_recovery_begin(RecoveryBegin {
            message_id: "give-up-recovery-begin".to_owned(),
            reply_to: String::new(),
            attempt: RotationAttemptIdentity::new(
                "session",
                1,
                "owner",
                "give-up-recovery",
                active_key.generation,
                active_key.generation + 2,
                active_key.connection_id.clone(),
                "give-up-recovery-candidate",
            ),
            episode_id: "give-up-episode".to_owned(),
            attempt_no: 1,
            roster: tunnel_protocol::rotation_control::StreamRoster::new(
                "give-up-snapshot",
                vec![],
            ),
            remaining_ms,
        })
        .await
        .expect("RECOVERY_BEGIN is accepted after the give-up");
    assert_eq!(actor.admission, Admission::Frozen);
    assert!(actor.pending_candidate_close.is_none());
    let closed = drain_control_messages(&mut control_receiver)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RecoveryClosed(closed) => Some(closed),
            _ => None,
        })
        .expect("RECOVERY_CLOSED is sent");
    assert!(
        closed
            .closed_connection_ids
            .contains(&attempt.new_connection_id),
        "the given-up candidate is attested closed: {:?}",
        closed.closed_connection_ids
    );
}

/// Task row M6-C195: an OPEN in the owner's QUIESCE roster that this
/// connector refused leaves no stream here, and the owner fences it at
/// zero because it emitted nothing on it.  The measured stall: the
/// connector's drain proof waited for that stream forever, so under a
/// flood a data rotation stayed frozen for its whole overlap budget and
/// every unary echo in the roster ended `unknown`.  The owner's FROZEN
/// must be answered with a drain proof at once.
fn m6c195_draining_actor(
    roster: Vec<u64>,
) -> (
    M2Actor,
    RotationAttemptIdentity,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
    mpsc::Receiver<CarrierCommand>,
) {
    let (mut actor, old_key, old_receiver, control_receiver) =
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
    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "rotation",
        old_key.generation,
        candidate_key.generation,
        old_key.connection_id.clone(),
        candidate_key.connection_id.clone(),
    );
    let now = actor.now_ms();
    actor
        .rotation
        .prepare(attempt.clone(), now)
        .expect("rotation prepares");
    actor
        .rotation
        .candidate_ready(&attempt, now)
        .expect("candidate is ready");
    actor
        .rotation
        .quiesce(
            &attempt,
            tunnel_protocol::rotation_control::StreamRoster::new("snapshot", roster.clone()),
            now,
        )
        .expect("rotation quiesces");
    let local_fence = FenceSnapshot::new(
        "snapshot",
        roster
            .iter()
            .map(|stream_id| StreamFence::new(*stream_id, Direction::ConnectorToRelay, 0))
            .collect(),
    );
    actor
        .rotation
        .frozen(
            &attempt,
            local_fence.clone(),
            Direction::ConnectorToRelay,
            now,
        )
        .expect("local fence is accepted");
    actor.local_fence = Some(Arc::new(local_fence));
    actor.phase_ids.local_frozen = Some("connector-frozen".to_owned());
    (
        actor,
        attempt,
        old_receiver,
        control_receiver,
        candidate_receiver,
    )
}

fn m6c195_owner_frozen(
    actor: &mut M2Actor,
    attempt: &RotationAttemptIdentity,
    fences: Vec<(u64, u64)>,
) -> RotateFrozen {
    let frozen = RotateFrozen {
        message_id: "owner-frozen".to_owned(),
        reply_to: "connector-frozen".to_owned(),
        attempt: attempt.clone(),
        snapshot: FenceSnapshot::new(
            "snapshot",
            fences
                .into_iter()
                .map(|(stream_id, last)| {
                    StreamFence::new(stream_id, Direction::RelayToConnector, last)
                })
                .collect(),
        ),
    };
    let message = ControlMessage::RotateFrozen(frozen.clone());
    let scope = actor
        .rotation_journal_scope(&message)
        .expect("the owner's FROZEN belongs to the active rotation");
    actor
        .observe_rotation_message(&message, scope)
        .expect("the owner's FROZEN is journaled");
    frozen
}

/// Handle `message` while the control queue is full. The reply waits in
/// the bounded spill and is sent once when the writer catches up.
async fn m6c854_reply_past_a_full_queue(
    actor: &mut M2Actor,
    control: &mut mpsc::Receiver<crate::QueuedMessage>,
    message: ControlMessage,
) -> ControlMessage {
    while actor
        .control_queue
        .try_send(Message::Ping(vec![0].into()))
        .is_ok()
    {}
    actor
        .handle_control(message)
        .await
        .expect("a full control queue does not end the session");
    assert!(drain_control_messages(control).is_empty());
    actor
        .flush_pending_critical_controls()
        .expect("the writer caught up");
    let mut replies = drain_control_messages(control);
    assert_eq!(replies.len(), 1, "one reply: {replies:?}");
    actor
        .flush_pending_critical_controls()
        .expect("nothing is left");
    assert!(drain_control_messages(control).is_empty());
    replies.remove(0)
}

/// Task row M6-C854: every phase reply of the exit survives a full
/// control queue, so the relay is never left waiting for one.
#[tokio::test]
async fn m6c854_rotation_replies_survive_a_full_control_queue() {
    let (mut actor, attempt, old, mut control, _candidate) = m6c195_draining_actor(vec![]);
    let empty = FenceSnapshot::new("snapshot", vec![]);
    let digest = empty.digest().expect("digest");
    let reply = m6c854_reply_past_a_full_queue(
        &mut actor,
        &mut control,
        ControlMessage::RotateFrozen(RotateFrozen {
            message_id: "owner-frozen".to_owned(),
            reply_to: "connector-frozen".to_owned(),
            attempt: attempt.clone(),
            snapshot: empty,
        }),
    )
    .await;
    let ControlMessage::RotateDrained(drained) = reply else {
        panic!("expected DRAINED: {reply:?}");
    };
    actor
        .handle_control(ControlMessage::RotateDrained(RotateDrained {
            message_id: "owner-drained".to_owned(),
            reply_to: "connector-frozen".to_owned(),
            attempt: attempt.clone(),
            proof: tunnel_protocol::rotation_control::DrainProof::new(
                "snapshot",
                digest.clone(),
                Direction::ConnectorToRelay,
                vec![],
            ),
        }))
        .await
        .expect("owner's proof");
    let proof = |direction| tunnel_protocol::rotation_control::DrainProofRef {
        snapshot_id: "snapshot".to_owned(),
        fence_digest: digest.clone(),
        direction,
    };
    let reply = m6c854_reply_past_a_full_queue(
        &mut actor,
        &mut control,
        ControlMessage::RotateCommit(RotateCommit {
            message_id: "commit".to_owned(),
            reply_to: drained.message_id,
            attempt: attempt.clone(),
            snapshot_id: "snapshot".to_owned(),
            drain_proofs: vec![
                proof(Direction::RelayToConnector),
                proof(Direction::ConnectorToRelay),
            ],
        }),
    )
    .await;
    let ControlMessage::RotateCommitted(committed) = reply else {
        panic!("expected COMMITTED: {reply:?}");
    };
    // The old writer has stopped, so its closure is confirmed at once.
    drop(old);
    let reply = m6c854_reply_past_a_full_queue(
        &mut actor,
        &mut control,
        ControlMessage::RotateRetire(RotateRetire {
            message_id: "retire".to_owned(),
            reply_to: committed.message_id,
            attempt,
            snapshot_id: "snapshot".to_owned(),
        }),
    )
    .await;
    assert!(matches!(reply, ControlMessage::RotateRetired(_)));
}

/// The active carrier is lost before the owner's last message of the
/// handover is read. A FIN that is waiting must not go to the missing
/// connection, and the RECOVERY_BEGIN after it must find every other
/// connection released.
async fn m6c854_end_read_after_the_loss(
    mut actor: M2Actor,
    active: CarrierKey,
    end: ControlMessage,
    mut control: mpsc::Receiver<crate::QueuedMessage>,
) {
    actor
        .mark_carrier_closed(&active, true, true)
        .await
        .expect("the loss is recorded");
    actor
        .emit_or_defer(PendingOutput {
            stream_id: 1,
            kind: FrameKind::Fin,
            payload: Vec::new(),
            reset_reason: None,
        })
        .await
        .expect("the FIN waits");
    assert!(
        drain_control_messages(&mut control).is_empty(),
        "the owner cannot recover before the handover ends"
    );
    actor
        .handle_control(end)
        .await
        .expect("the end of the handover is accepted");
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert_eq!(actor.admission, Admission::Frozen);
    assert_eq!(actor.pending_outputs.len(), 1, "the FIN still waits");
    // The owner may not have noticed the loss, so the exit reports it.
    let sent = drain_control_messages(&mut control);
    let [ControlMessage::RotateRequest(request)] = sent.as_slice() else {
        panic!("expected one request: {sent:?}");
    };
    assert_eq!(request.reason.as_deref(), Some("data_loss"));
    assert_eq!(request.generation, active.generation);
    assert_eq!(request.connection_id, active.connection_id);
    actor.handle_rotation_deadline().await.expect("a tick");
    actor
        .mark_carrier_closed(&active, true, true)
        .await
        .expect("a second report of the same loss");
    assert!(drain_control_messages(&mut control).is_empty());
    let successor = CarrierKey::new(active.generation + 2, "m6c854-successor");
    c274_begin_recovery(&mut actor, &active, &successor).await;
    let _receiver = c274_finish_recovery(&mut actor, &successor).await;
    assert_eq!(actor.admission, Admission::Open);
    assert!(actor.pending_outputs.is_empty(), "the FIN is sent");
}

/// A connector that has answered RETIRE, and the COMPLETE it waits for.
async fn m6c854_retired_actor() -> (
    M2Actor,
    CarrierKey,
    RotateComplete,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    let (mut actor, attempt, active, _closed, _old, candidate, mut control) =
        retiring_connector_actor().await;
    actor
        .handle_control(ControlMessage::RotateRetire(RotateRetire {
            message_id: "retire".to_owned(),
            reply_to: actor.phase_ids.local_committed.clone().expect("COMMITTED"),
            attempt: attempt.clone(),
            snapshot_id: "snapshot".to_owned(),
        }))
        .await
        .expect("RETIRE");
    let retired = drain_control_messages(&mut control)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateRetired(retired) => Some(retired),
            _ => None,
        })
        .expect("RETIRED");
    let complete = RotateComplete {
        message_id: "complete".to_owned(),
        reply_to: retired.message_id,
        attempt,
        snapshot_id: "snapshot".to_owned(),
        forced: false,
        reason: None,
    };
    (actor, active, complete, candidate, control)
}

#[tokio::test]
async fn m6c854_a_complete_read_after_the_loss_lets_recovery_begin() {
    let (actor, active, complete, candidate, control) = m6c854_retired_actor().await;
    drop(candidate);
    let end = ControlMessage::RotateComplete(complete);
    m6c854_end_read_after_the_loss(actor, active, end, control).await;
}

/// Task row M6-C855: a COMPLETE past the attempt's deadline ends the
/// attempt once, and only with the right identity and reply target.
#[tokio::test]
async fn m6c855_a_complete_past_the_deadline_keeps_the_session() {
    for forced in [false, true] {
        let (mut actor, active, mut complete, _candidate, _control) = m6c854_retired_actor().await;
        complete.forced = forced;
        cross_overlap_deadline_and_grace(&mut actor);
        actor.handle_rotation_deadline().await.expect("a tick");
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);

        let mut foreign = complete.clone();
        foreign.reply_to = "someone-elses-retired".to_owned();
        actor
            .handle_control(ControlMessage::RotateComplete(foreign))
            .await
            .expect_err("another reply target");
        let mut other = complete.clone();
        other.snapshot_id = "other".to_owned();
        actor
            .handle_control(ControlMessage::RotateComplete(other))
            .await
            .expect_err("another snapshot");
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);

        actor
            .handle_control(ControlMessage::RotateComplete(complete.clone()))
            .await
            .expect("the late COMPLETE is accepted");
        assert_eq!(actor.rotation.phase(), RotationPhase::Active);
        assert_eq!(actor.rotations_completed, 1);
        assert_eq!(actor.active.key, active);
        assert!(actor.streams.contains_key(&1), "the stream is kept");
        assert!(actor.rotation_journal.is_none());
        actor
            .handle_control(ControlMessage::RotateComplete(complete))
            .await
            .expect_err("a second COMPLETE");
        assert_eq!(actor.rotations_completed, 1);

        // The next rotation starts as usual.
        let (_attempt, candidate_key, _receiver) =
            c274_prepare_rotation(&mut actor, "m6c855").await;
        assert!(candidate_key.generation > active.generation);
    }
}

/// The owner forces the retirement of a connector that never answered
/// RETIRE. Its COMPLETE always comes after the deadline.
#[tokio::test]
async fn m6c855_a_forced_complete_without_retired_keeps_the_session() {
    let (mut actor, attempt, active, old_closed, _old, _candidate, _control) =
        retiring_connector_actor().await;
    // The journal exists from PREPARE on in a real session.
    actor.rotation_journal_attempt = Some(attempt.clone());
    actor.rotation_journal_deadline_ms = actor.rotation.status().deadline_ms;
    actor.rotation_journal = Some(
        ControlJournal::new(
            MAX_JOURNAL_ENTRIES,
            1024 * 1024,
            actor.now_ms(),
            actor.rotation.status().deadline_ms.expect("deadline"),
        )
        .expect("journal"),
    );
    cross_overlap_deadline_and_grace(&mut actor);
    actor
        .handle_control(ControlMessage::RotateComplete(RotateComplete {
            message_id: "complete".to_owned(),
            reply_to: String::new(),
            attempt,
            snapshot_id: "snapshot".to_owned(),
            forced: true,
            reason: Some("connector_retirement_missing".to_owned()),
        }))
        .await
        .expect("the forced COMPLETE is accepted");
    assert!(old_closed.load(Ordering::SeqCst));
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert_eq!(actor.active.key, active);
}

#[tokio::test]
async fn m6c854_a_final_aborted_read_after_the_loss_lets_recovery_begin() {
    let (mut actor, attempt, old, mut control, candidate) = m6c195_draining_actor(vec![1]);
    actor.streams.insert(1, test_stream());
    let active = actor.active.key.clone();
    drop(candidate);
    actor
        .handle_control(ControlMessage::RotateAbort(RotateAbort {
            message_id: "abort".to_owned(),
            reply_to: String::new(),
            attempt: attempt.clone(),
            reason: "candidate transport lost".to_owned(),
            remaining_ms: 5_000,
        }))
        .await
        .expect("ABORT");
    let aborted = drain_control_messages(&mut control)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateAborted(aborted) => Some(aborted),
            _ => None,
        })
        .expect("ABORTED");
    drop(old);
    let end = ControlMessage::RotateAborted(RotateAborted {
        message_id: "owner-aborted".to_owned(),
        reply_to: aborted.message_id,
        attempt: attempt.clone(),
        reason: aborted.reason,
        closed_connection_id: attempt.new_connection_id,
    });
    m6c854_end_read_after_the_loss(actor, active, end, control).await;
}

/// A drain proof can cross the owner's ABORT on the control connection.
/// Having both proofs does not grant the connector a commit decision.
#[tokio::test]
async fn owner_abort_crossing_the_last_drain_keeps_the_old_generation() {
    let (mut actor, attempt, _old, mut control, _candidate) = m6c195_draining_actor(vec![]);
    let old = actor.active.key.clone();
    let frozen = m6c195_owner_frozen(&mut actor, &attempt, vec![]);
    actor.handle_rotate_frozen(frozen).expect("owner fence");
    let digest = actor
        .local_fence
        .as_ref()
        .expect("local fence")
        .digest()
        .expect("digest");
    actor
        .handle_control(ControlMessage::RotateDrained(RotateDrained {
            message_id: "owner-drained".to_owned(),
            reply_to: "connector-frozen".to_owned(),
            attempt: attempt.clone(),
            proof: tunnel_protocol::rotation_control::DrainProof::new(
                "snapshot",
                digest,
                Direction::ConnectorToRelay,
                vec![],
            ),
        }))
        .await
        .expect("owner's proof");
    assert_eq!(actor.rotation.phase(), RotationPhase::Committing);
    assert!(
        drain_control_messages(&mut control)
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateDrained(_)))
    );

    actor
        .handle_control(ControlMessage::RotateAbort(RotateAbort {
            message_id: "owner-abort".to_owned(),
            reply_to: String::new(),
            attempt: attempt.clone(),
            reason: "candidate lost".to_owned(),
            remaining_ms: 5_000,
        }))
        .await
        .expect("owner can still abort before COMMIT");
    assert_eq!(actor.rotation.phase(), RotationPhase::Aborting);
    assert_eq!(actor.admission, Admission::Frozen);
    assert_eq!(actor.active.key, old);
    assert!(actor.candidate.is_none());
    let reply = drain_control_messages(&mut control)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateAborted(reply) => Some(reply),
            _ => None,
        })
        .expect("connector confirms its candidate closed");
    assert_eq!(reply.reply_to, "owner-abort");
    assert_eq!(reply.closed_connection_id, attempt.new_connection_id);
    actor
        .handle_control(ControlMessage::RotateAborted(RotateAborted {
            message_id: "owner-aborted".to_owned(),
            reply_to: reply.message_id,
            closed_connection_id: attempt.new_connection_id.clone(),
            attempt,
            reason: reply.reason,
        }))
        .await
        .expect("only the owner's final closure resumes old writes");
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert_eq!(actor.admission, Admission::Open);
    assert_eq!(actor.active.key, old);
}

#[tokio::test]
async fn status_cursor_report_publishes_each_accepted_direction_on_the_watch() {
    let (mut actor, attempt, _old, _control, _candidate) = m6c195_draining_actor(vec![7]);
    let mut status = actor.status.subscribe();
    let frozen = m6c195_owner_frozen(&mut actor, &attempt, vec![(7, 0)]);
    actor.handle_rotate_frozen(frozen).expect("owner fence");

    assert!(status.has_changed().expect("watch open"));
    let first = status.borrow_and_update().clone();
    assert_eq!(first.phase, "draining");
    assert_eq!(first.drain_acks, 1);
    assert_eq!(first.streams, 0);
    assert_eq!(first.stream_cursors.total(), 1);
    let cursor = first
        .stream_cursors
        .iter()
        .next()
        .expect("roster-only stream");
    assert_eq!(cursor.stream_id, 7);
    assert_eq!(cursor.relay_to_connector.drain_ack, Some(0));
    assert_eq!(cursor.connector_to_relay.immutable_fence, Some(0));
    assert_eq!(cursor.connector_to_relay.drain_ack, None);

    let digest = actor
        .local_fence
        .as_ref()
        .expect("local fence")
        .digest()
        .expect("digest");
    actor
        .handle_control(ControlMessage::RotateDrained(RotateDrained {
            message_id: "owner-drained".to_owned(),
            reply_to: "connector-frozen".to_owned(),
            attempt,
            proof: tunnel_protocol::rotation_control::DrainProof::new(
                "snapshot",
                digest,
                Direction::ConnectorToRelay,
                vec![StreamAck::new(7, 0)],
            ),
        }))
        .await
        .expect("owner proof");

    assert!(
        status
            .has_changed()
            .expect("second proof published without another data frame")
    );
    let second = status.borrow_and_update();
    assert_eq!(second.phase, "committing");
    assert_eq!(second.drain_acks, 2);
    let cursor = second
        .stream_cursors
        .iter()
        .next()
        .expect("roster-only stream");
    assert_eq!(cursor.relay_to_connector.drain_ack, Some(0));
    assert_eq!(cursor.connector_to_relay.drain_ack, Some(0));
}

#[tokio::test]
async fn m6c195_a_refused_open_fenced_at_zero_does_not_withhold_the_drain_proof() {
    // Stream 7 was in the roster and refused here: no stream remains.
    let (mut actor, attempt, _old, mut control_receiver, _candidate) =
        m6c195_draining_actor(vec![7]);
    assert!(!actor.streams.contains_key(&7));
    let frozen = m6c195_owner_frozen(&mut actor, &attempt, vec![(7, 0)]);
    actor
        .handle_rotate_frozen(frozen)
        .expect("the owner's fence is accepted");

    assert!(
        actor.sent_drain_proof,
        "a stream fenced at zero that this connector refused must not withhold the drain \
         proof until the overlap deadline (M6-C195)"
    );
    let drained: Vec<_> = drain_control_messages(&mut control_receiver)
        .into_iter()
        .filter_map(|message| match message {
            ControlMessage::RotateDrained(drained) => Some(drained),
            _ => None,
        })
        .collect();
    assert_eq!(drained.len(), 1, "exactly one ROTATE_DRAINED is queued");
    assert_eq!(drained[0].reply_to, "owner-frozen");
    assert_eq!(drained[0].proof.direction, Direction::RelayToConnector);
    assert_eq!(drained[0].proof.ack_cursors, vec![StreamAck::new(7, 0)]);
}

/// The other shape the review of PR #226 named: a roster OPEN still in the
/// bounded deferred-admission queue when the owner's FROZEN arrives.  The
/// connector holds no stream for it yet, and the owner, which has not
/// been challenged for it, fenced it at zero.  The proof is sent at once
/// and the OPEN stays queued for admission or refusal after the freeze.
#[tokio::test]
async fn m6c195_a_deferred_roster_open_fenced_at_zero_does_not_withhold_the_drain_proof() {
    let (mut actor, attempt, _old, mut control_receiver, _candidate) =
        m6c195_draining_actor(vec![7]);
    let open = test_open(7);
    let reservation = actor
        .reserve_pending_open(&open)
        .expect("the deferred OPEN is within its budget");
    let pending = actor
        .prepare_pending_open(open, reservation)
        .expect("the deferred OPEN is well formed");
    actor.pending_open_queue.push_back(pending);
    assert!(!actor.streams.contains_key(&7));
    let frozen = m6c195_owner_frozen(&mut actor, &attempt, vec![(7, 0)]);
    actor
        .handle_rotate_frozen(frozen)
        .expect("the owner's fence is accepted");

    assert!(
        actor.sent_drain_proof,
        "a deferred roster OPEN fenced at zero must not withhold the drain proof (M6-C195)"
    );
    assert_eq!(
        drain_control_messages(&mut control_receiver)
            .iter()
            .filter(|message| matches!(message, ControlMessage::RotateDrained(_)))
            .count(),
        1
    );
    assert_eq!(
        actor.pending_open_queue.len(),
        1,
        "the deferred OPEN is still queued, neither admitted nor dropped"
    );
}

/// The exception stays narrow: a stream the owner fenced above zero was
/// dispatched, so this connector admitted it, and a proof must never
/// claim bytes it cannot account for.  It keeps waiting, bounded by the
/// overlap deadline.
#[tokio::test]
async fn m6c195_an_unknown_stream_fenced_above_zero_still_withholds_the_drain_proof() {
    let (mut actor, attempt, _old, mut control_receiver, _candidate) =
        m6c195_draining_actor(vec![7]);
    let frozen = m6c195_owner_frozen(&mut actor, &attempt, vec![(7, 2)]);
    actor
        .handle_rotate_frozen(frozen)
        .expect("the owner's fence is accepted");
    assert!(!actor.sent_drain_proof);
    assert!(
        drain_control_messages(&mut control_receiver)
            .iter()
            .all(|message| !matches!(message, ControlMessage::RotateDrained(_)))
    );
}

/// A test carrier with no reader or writer task, and its command queue.
pub(super) fn c274_carrier(key: &CarrierKey) -> (Carrier, mpsc::Receiver<CarrierCommand>) {
    let (tx, receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    (
        Carrier {
            writer_failure_announced: Default::default(),
            key: key.clone(),
            local_addr: None,
            tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        },
        receiver,
    )
}

/// Task row M6-C274: the owner's RECOVERY_BEGIN for the lost active
/// carrier `lost`, handled by the real `handle_recovery_begin`.
pub(super) async fn c274_begin_recovery(
    actor: &mut M2Actor,
    lost: &CarrierKey,
    successor: &CarrierKey,
) {
    c274_begin_recovery_episode(actor, lost, successor, "c274").await;
}

/// [`c274_begin_recovery`] for the episode named by `label`.
async fn c274_begin_recovery_episode(
    actor: &mut M2Actor,
    lost: &CarrierKey,
    successor: &CarrierKey,
    label: &str,
) {
    let remaining_ms = actor.rotation.config().recovery_timeout_ms;
    actor
        .handle_recovery_begin(RecoveryBegin {
            message_id: format!("{label}-recovery-begin"),
            reply_to: String::new(),
            attempt: RotationAttemptIdentity::new(
                "session",
                1,
                "owner",
                format!("{label}-recovery"),
                lost.generation,
                successor.generation,
                lost.connection_id.clone(),
                successor.connection_id.clone(),
            ),
            episode_id: format!("{label}-episode"),
            attempt_no: 1,
            roster: tunnel_protocol::rotation_control::StreamRoster::new(
                format!("{label}-recovery-snapshot"),
                vec![],
            ),
            remaining_ms,
        })
        .await
        .expect("RECOVERY_BEGIN is accepted after the carrier loss");
    assert_eq!(actor.rotation.phase(), RotationPhase::Recovering);
}

/// Task row M6-C274: activate `successor` for the episode
/// [`c274_begin_recovery`] began.  The closure/snapshot/READY handshake
/// is recorded as done (as the other recovery activation tests do); the
/// activation itself is the real `maybe_finish_recovery`.
pub(super) async fn c274_finish_recovery(
    actor: &mut M2Actor,
    successor: &CarrierKey,
) -> mpsc::Receiver<CarrierCommand> {
    let now = actor.now_ms();
    actor
        .rotation
        .reserve_recovery_socket(now)
        .expect("the recovery replacement is reserved");
    actor
        .recovery
        .as_mut()
        .expect("the recovery episode is in flight")
        .progress = RecoveryProgress::finished_for_test("c274-combined");
    let (carrier, receiver) = c274_carrier(successor);
    actor.candidate = Some(carrier);
    rotation_and_recovery::prepare_completed_empty_handshake(actor).await;
    actor
        .maybe_finish_recovery()
        .await
        .expect("recovery activates its replacement");
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert_eq!(&actor.active.key, successor);
    assert!(actor.recovery.is_none());
    receiver
}

/// Task row M6-C274: the owner's ordinary ROTATE_PREPARE for a rotation
/// away from the current active carrier, through the real journaled
/// `handle_control`, followed by the candidate's installation.  The
/// fixture has no relay to dial, so the dial `handle_rotate_prepare`
/// started is cancelled and joined and the candidate carrier is put in
/// place as `maybe_install_candidate` would leave it; that function's
/// trailing `apply_pending_quiesce` is left to the caller.
pub(super) async fn c274_prepare_rotation(
    actor: &mut M2Actor,
    label: &str,
) -> (
    RotationAttemptIdentity,
    CarrierKey,
    mpsc::Receiver<CarrierCommand>,
) {
    let old_key = actor.active.key.clone();
    let candidate_key = CarrierKey::new(old_key.generation + 1, format!("c274-{label}-candidate"));
    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        format!("c274-{label}-rotation"),
        old_key.generation,
        candidate_key.generation,
        old_key.connection_id.clone(),
        candidate_key.connection_id.clone(),
    );
    actor
        .handle_control(ControlMessage::RotatePrepare(RotatePrepare {
            message_id: format!("c274-{label}-prepare"),
            reply_to: String::new(),
            attempt: attempt.clone(),
            attachment_purpose: DataAttachmentPurpose::RotationCandidate,
            attachment_ticket: format!("c274-{label}-ticket"),
            reconnect_credential: None,
            remaining_ms: 5_000,
        }))
        .await
        .expect("ROTATE_PREPARE is accepted");
    assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);
    let (_, dial, _) = actor
        .pending_candidate
        .take()
        .expect("ROTATE_PREPARE started a candidate dial")
        .into_resources();
    dial.abort();
    let _ = dial.await;
    let now = actor.now_ms();
    actor
        .rotation
        .candidate_ready(&attempt, now)
        .expect("the candidate is ready");
    let (candidate, candidate_receiver) = c274_carrier(&candidate_key);
    actor.candidate = Some(candidate);
    (attempt, candidate_key, candidate_receiver)
}

/// Which of the two arrival orders a fresh rotation's QUIESCE takes
/// (`apply_pending_quiesce`: "Control delivery can beat the socket reader
/// event").
#[derive(Clone, Copy)]
enum C274QuiesceOrder {
    /// The candidate is installed first (`maybe_install_candidate` runs
    /// `apply_pending_quiesce`), then QUIESCE is read.
    CandidateInstalledFirst,
    /// QUIESCE is read before anything re-applies a held one.
    QuiesceFirst,
}

/// Task row M6-C274: drive one ordinary scheduled rotation from `Active`
/// through ROTATE_COMPLETE with the owner's real control messages, and
/// return the activated carrier's queue.  `active_receiver` is the
/// current active carrier's queue.
async fn c274_complete_a_fresh_rotation(
    actor: &mut M2Actor,
    active_receiver: mpsc::Receiver<CarrierCommand>,
    control_receiver: &mut mpsc::Receiver<crate::QueuedMessage>,
    order: C274QuiesceOrder,
) -> mpsc::Receiver<CarrierCommand> {
    let mut active_receiver = active_receiver;
    let _ = drain_control_messages(control_receiver);
    while active_receiver.try_recv().is_ok() {}
    let old_key = actor.active.key.clone();
    let completed_before = actor.rotations_completed;
    let recovered_before = actor.recoveries_completed;
    let (attempt, candidate_key, candidate_receiver) = c274_prepare_rotation(actor, "fresh").await;
    if matches!(order, C274QuiesceOrder::CandidateInstalledFirst) {
        // `maybe_install_candidate` and every deadline tick run this.
        actor
            .apply_pending_quiesce()
            .expect("installing the fresh candidate applies no stale QUIESCE");
    }

    let snapshot_id = "c274-fresh-snapshot";
    actor
        .handle_control(ControlMessage::RotateQuiesce(RotateQuiesce {
            message_id: "c274-fresh-quiesce".to_owned(),
            reply_to: "c274-fresh-prepare".to_owned(),
            attempt: attempt.clone(),
            roster: tunnel_protocol::rotation_control::StreamRoster::new(snapshot_id, vec![]),
            remaining_ms: 5_000,
        }))
        .await
        .expect("the fresh rotation's QUIESCE is accepted");
    assert_eq!(actor.rotation.phase(), RotationPhase::Quiescing);
    assert!(
        matches!(active_receiver.try_recv(), Ok(CarrierCommand::Barrier)),
        "the fresh rotation's fence barrier is queued on the active carrier"
    );
    actor
        .handle_barrier_complete(&old_key)
        .expect("the fence barrier drains");
    let local_frozen = drain_control_messages(control_receiver)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateFrozen(frozen) => Some(frozen),
            _ => None,
        })
        .expect("ROTATE_FROZEN is sent for the fresh rotation");
    assert_eq!(local_frozen.attempt, attempt);
    assert_eq!(local_frozen.reply_to, "c274-fresh-quiesce");

    let peer_fence = FenceSnapshot::new(snapshot_id, vec![]);
    actor
        .handle_control(ControlMessage::RotateFrozen(RotateFrozen {
            message_id: "c274-fresh-peer-frozen".to_owned(),
            reply_to: local_frozen.message_id.clone(),
            attempt: attempt.clone(),
            snapshot: peer_fence.clone(),
        }))
        .await
        .expect("the owner's fence is accepted");
    let local_drained = drain_control_messages(control_receiver)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateDrained(drained) => Some(drained),
            _ => None,
        })
        .expect("ROTATE_DRAINED is sent for the fresh rotation");
    actor
        .handle_control(ControlMessage::RotateDrained(RotateDrained {
            message_id: "c274-fresh-peer-drained".to_owned(),
            reply_to: local_frozen.message_id.clone(),
            attempt: attempt.clone(),
            proof: tunnel_protocol::rotation_control::DrainProof::new(
                snapshot_id,
                local_frozen.snapshot.digest().expect("local fence digest"),
                Direction::ConnectorToRelay,
                vec![],
            ),
        }))
        .await
        .expect("the owner's drain proof is accepted");
    actor
        .handle_control(ControlMessage::RotateCommit(RotateCommit {
            message_id: "c274-fresh-commit".to_owned(),
            reply_to: local_drained.message_id.clone(),
            attempt: attempt.clone(),
            snapshot_id: snapshot_id.to_owned(),
            drain_proofs: vec![
                tunnel_protocol::rotation_control::DrainProofRef {
                    snapshot_id: snapshot_id.to_owned(),
                    fence_digest: local_frozen.snapshot.digest().expect("local fence digest"),
                    direction: Direction::ConnectorToRelay,
                },
                tunnel_protocol::rotation_control::DrainProofRef {
                    snapshot_id: snapshot_id.to_owned(),
                    fence_digest: peer_fence.digest().expect("peer fence digest"),
                    direction: Direction::RelayToConnector,
                },
            ],
        }))
        .await
        .expect("the fresh rotation commits");
    assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
    let committed = drain_control_messages(control_receiver)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateCommitted(committed) => Some(committed),
            _ => None,
        })
        .expect("ROTATE_COMMITTED is sent for the fresh rotation");

    // The old carrier has no task: dropping its queue lets its close be
    // joined at once.
    drop(active_receiver);
    actor
        .handle_control(ControlMessage::RotateRetire(RotateRetire {
            message_id: "c274-fresh-retire".to_owned(),
            reply_to: committed.message_id.clone(),
            attempt: attempt.clone(),
            snapshot_id: snapshot_id.to_owned(),
        }))
        .await
        .expect("the fresh rotation retires the old carrier");
    let retired = drain_control_messages(control_receiver)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateRetired(retired) => Some(retired),
            _ => None,
        })
        .expect("ROTATE_RETIRED is sent for the fresh rotation");
    assert_eq!(retired.closed_connection_id, old_key.connection_id);
    actor
        .handle_control(ControlMessage::RotateComplete(RotateComplete {
            message_id: "c274-fresh-complete".to_owned(),
            reply_to: retired.message_id.clone(),
            attempt,
            snapshot_id: snapshot_id.to_owned(),
            forced: false,
            reason: None,
        }))
        .await
        .expect("the fresh rotation completes");
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert_eq!(actor.active.key, candidate_key);
    assert_eq!(actor.rotations_completed, completed_before + 1);
    assert_eq!(actor.recoveries_completed, recovered_before);
    assert!(actor.retiring.is_none());
    assert!(actor.candidate.is_none());
    candidate_receiver
}

/// Task row M6-C274: an actor that read ROTATE_QUIESCE, queued the fence
/// barrier on its active carrier, lost that carrier before the barrier
/// drained, and then recovered onto a successor.  Returns the actor in
/// `Active`, the successor's queue and the control queue.
async fn c274_actor_recovered_from_a_loss_in_quiescing() -> (
    M2Actor,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    let (mut actor, old_key, mut old_receiver, control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (attempt, candidate_key, candidate_receiver) =
        c274_prepare_rotation(&mut actor, "lost").await;

    actor
        .handle_control(ControlMessage::RotateQuiesce(RotateQuiesce {
            message_id: "c274-lost-quiesce".to_owned(),
            reply_to: "c274-lost-prepare".to_owned(),
            attempt,
            roster: tunnel_protocol::rotation_control::StreamRoster::new(
                "c274-lost-snapshot",
                vec![],
            ),
            remaining_ms: 5_000,
        }))
        .await
        .expect("QUIESCE is accepted");
    assert_eq!(actor.rotation.phase(), RotationPhase::Quiescing);
    assert!(
        matches!(old_receiver.try_recv(), Ok(CarrierCommand::Barrier)),
        "the fence barrier is queued on the active carrier"
    );
    assert!(actor.quiesce.barrier_queued());

    // The active carrier is lost before its barrier drains: no
    // BarrierComplete will ever arrive for it.  Neither carrier has a
    // task, so dropping the queues lets each close be joined at once.
    drop(old_receiver);
    drop(candidate_receiver);
    actor
        .mark_carrier_closed(&old_key, true, true)
        .await
        .expect("the active carrier's loss is recorded");
    let successor_key = CarrierKey::new(candidate_key.generation + 1, "c274-successor");
    c274_begin_recovery(&mut actor, &old_key, &successor_key).await;
    // The deadline tick runs this throughout the episode.
    actor
        .apply_pending_quiesce()
        .expect("a tick during recovery applies nothing");
    let successor_receiver = c274_finish_recovery(&mut actor, &successor_key).await;
    (actor, successor_receiver, control_receiver)
}

/// Task row M6-C274, candidate installed before QUIESCE.  Before the
/// fix the QUIESCE of the rotation that recovery superseded was still
/// held, so installing the next rotation's candidate re-applied it
/// against the new attempt and failed the session.
#[tokio::test]
async fn c274_a_rotation_after_a_carrier_loss_in_quiescing_completes() {
    let (mut actor, successor_receiver, mut control_receiver) =
        c274_actor_recovered_from_a_loss_in_quiescing().await;
    let _activated = c274_complete_a_fresh_rotation(
        &mut actor,
        successor_receiver,
        &mut control_receiver,
        C274QuiesceOrder::CandidateInstalledFirst,
    )
    .await;
}

#[tokio::test]
async fn completed_rotation_replays_one_shared_reply_and_suppresses_one_way_retries() {
    let (mut actor, active, mut control) = c274_actor_recovered_from_a_loss_in_quiescing().await;
    let _live = c274_complete_a_fresh_rotation(
        &mut actor,
        active,
        &mut control,
        C274QuiesceOrder::CandidateInstalledFirst,
    )
    .await;
    let now = actor.now_ms();
    let completed = actor.completed_rotation.as_mut().expect("retained attempt");
    let attempt = completed.attempt.clone();
    let journal = &mut completed.journal;
    let expected = journal
        .response_bytes("c274-fresh-quiesce", now)
        .unwrap()
        .unwrap()
        .clone();
    let retired = journal.response("c274-fresh-retire", now).unwrap().unwrap();
    let retired = decode_control(retired).unwrap();
    assert_eq!(
        journal.response("c274-fresh-complete", now).unwrap(),
        Some(&[][..])
    );
    let charge = journal.used_bytes();
    let rotations = actor.rotations_completed;
    let carrier = actor.active.key.clone();
    let request = RotateQuiesce {
        message_id: "c274-fresh-quiesce".to_owned(),
        reply_to: "c274-fresh-prepare".to_owned(),
        attempt: attempt.clone(),
        roster: tunnel_protocol::rotation_control::StreamRoster::new("c274-fresh-snapshot", vec![]),
        remaining_ms: 5000,
    };
    actor
        .handle_control(ControlMessage::RotateQuiesce(request.clone()))
        .await
        .unwrap();
    let sent = control
        .try_recv()
        .expect("exact cached FROZEN")
        .message
        .clone()
        .into_data();
    assert_eq!(sent, expected);
    assert_eq!(sent.as_ptr(), expected.as_ptr());
    actor
        .handle_control(ControlMessage::RotateComplete(RotateComplete {
            message_id: "c274-fresh-complete".to_owned(),
            reply_to: retired.message_id().to_owned(),
            attempt,
            snapshot_id: "c274-fresh-snapshot".to_owned(),
            forced: false,
            reason: None,
        }))
        .await
        .unwrap();
    let conflicting = RotateQuiesce {
        remaining_ms: 4000,
        ..request
    };
    assert!(
        actor
            .handle_control(ControlMessage::RotateQuiesce(conflicting))
            .await
            .is_err()
    );
    assert!(control.is_empty());
    assert_eq!(
        actor
            .completed_rotation
            .as_ref()
            .unwrap()
            .journal
            .used_bytes(),
        charge
    );
    assert_eq!(actor.rotations_completed, rotations);
    assert_eq!(actor.active.key, carrier);
}

/// Task row M6-C274, QUIESCE read first.  Before the fix the held
/// QUIESCE made the next rotation's own QUIESCE a "semantic duplicate"
/// with a changed message ID.
#[tokio::test]
async fn c274_a_quiesce_after_a_carrier_loss_in_quiescing_is_not_a_changed_duplicate() {
    let (mut actor, successor_receiver, mut control_receiver) =
        c274_actor_recovered_from_a_loss_in_quiescing().await;
    let _activated = c274_complete_a_fresh_rotation(
        &mut actor,
        successor_receiver,
        &mut control_receiver,
        C274QuiesceOrder::QuiesceFirst,
    )
    .await;
}

/// Task row M6-C274: a fence barrier that was queued on the lost carrier
/// must not be remembered against the successor.  Before the fix
/// `queue_pending_forget_barriers` skipped the active carrier for as
/// long as that barrier was "queued", which after the loss was forever,
/// so a STREAM_FORGET in `Active` never got its barrier and never
/// reclaimed the stream.
#[tokio::test]
async fn c274_a_stream_forget_after_a_carrier_loss_in_quiescing_is_not_stalled() {
    let (mut actor, mut successor_receiver, _control_receiver) =
        c274_actor_recovered_from_a_loss_in_quiescing().await;
    while successor_receiver.try_recv().is_ok() {}
    let (stream, final_state) = test_stream_with_owner_forget_proof(1);
    actor.streams.insert(1, stream);
    actor
        .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
            message_id: "c274-forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: 1,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        })
        .expect("STREAM_FORGET is accepted");
    assert!(
        matches!(successor_receiver.try_recv(), Ok(CarrierCommand::Barrier)),
        "the forget barrier is queued on the active carrier"
    );
    let active_key = actor.active.key.clone();
    actor
        .handle_barrier_complete(&active_key)
        .expect("the forget barrier drains");
    assert!(actor.pending_forgets.is_empty());
    assert!(!actor.streams.contains_key(&1), "the stream is reclaimed");
}

/// Task row M6-C274: the active carrier is lost in `Retiring` while the
/// owner's ROTATE_RETIRE is deferred behind ACK debt the old carrier's
/// full queue could not take.  Recovery closes the old carrier itself
/// and attests it in RECOVERY_CLOSED, so the deferred RETIRE is void.
/// Before the fix it was kept, and the next deadline tick retried it
/// against the recovery attempt and ended the session.
#[tokio::test]
async fn c274_a_deferred_retire_does_not_survive_a_carrier_loss_in_retiring() {
    let (
        mut actor,
        attempt,
        candidate_key,
        old_closed,
        old_carrier_task,
        candidate_receiver,
        mut control_receiver,
    ) = retiring_connector_actor().await;

    // The old carrier's queue is full and stream 1 still owes it an ACK.
    // This test's runtime is single-threaded and nothing below yields
    // before RETIRE is handled, so the old carrier's task cannot drain
    // the queue first.
    {
        let retiring = actor.retiring.as_mut().expect("old carrier is retiring");
        while retiring.tx.try_send(CarrierCommand::Barrier).is_ok() {}
        let mut debt = PendingCarrierControl::default();
        debt.record_ack(1);
        retiring.pending_controls.insert(1, debt);
    }
    let committed_message_id = actor
        .phase_ids
        .local_committed
        .clone()
        .expect("ROTATE_COMMITTED was sent");
    actor
        .handle_control(ControlMessage::RotateRetire(RotateRetire {
            message_id: "c274-deferred-retire".to_owned(),
            reply_to: committed_message_id,
            attempt,
            snapshot_id: "snapshot".to_owned(),
        }))
        .await
        .expect("RETIRE is accepted and deferred");
    assert!(
        actor.pending_retire.is_some(),
        "RETIRE waits for the old carrier's ACK debt"
    );
    assert!(actor.retiring.is_some());

    // The activated carrier is lost; it has no task, so dropping its
    // queue lets its close be joined at once.
    drop(candidate_receiver);
    actor
        .mark_carrier_closed(&candidate_key, true, true)
        .await
        .expect("the active carrier's loss is recorded");
    let successor_key = CarrierKey::new(candidate_key.generation + 1, "c274-successor");
    c274_begin_recovery(&mut actor, &candidate_key, &successor_key).await;
    assert!(
        old_closed.load(Ordering::SeqCst),
        "recovery closes the old carrier"
    );
    old_carrier_task.await.expect("old carrier task joins");
    assert!(actor.retiring.is_none());
    assert!(
        actor.rotation_journal.is_none(),
        "the superseded attempt's cached replies are released with its journal"
    );

    // What the deadline tick runs, during the episode and after it.
    actor
        .retry_pending_retire()
        .await
        .expect("a tick during recovery retries no superseded RETIRE");
    let successor_receiver = c274_finish_recovery(&mut actor, &successor_key).await;
    actor
        .retry_pending_retire()
        .await
        .expect("a tick after recovery retries no superseded RETIRE");
    assert!(actor.pending_retire.is_none());

    let _activated = c274_complete_a_fresh_rotation(
        &mut actor,
        successor_receiver,
        &mut control_receiver,
        C274QuiesceOrder::CandidateInstalledFirst,
    )
    .await;
}

/// Task row M6-C274 follow-up: an actor in `Active` holding stream 1 and
/// its owner-proven STREAM_FORGET, whose only carrier is then lost.
/// `barrier_queued` chooses whether the forget's drain barrier reached
/// the lost carrier's queue or was still waiting for room in it.
/// `connector_saw_the_loss` chooses whether this connector observed the
/// carrier close before the owner's RECOVERY_BEGIN, or the owner knew
/// first (E1-60) and RECOVERY_BEGIN itself closes the carrier, whose
/// reader and writer tasks are then joined by that close.
async fn c274_actor_with_a_forget_owed_on_a_lost_carrier(
    barrier_queued: bool,
    connector_saw_the_loss: bool,
) -> (M2Actor, CarrierKey, mpsc::Receiver<crate::QueuedMessage>) {
    let (mut actor, old_key, mut old_receiver, control_receiver) = test_actor_with_carrier(1);
    if !barrier_queued {
        // The one-frame queue is full when the FORGET arrives.
        actor
            .active
            .tx
            .try_send(CarrierCommand::Barrier)
            .expect("the queue has one slot");
    }
    let (stream, final_state) = test_stream_with_owner_forget_proof(1);
    actor.streams.insert(1, stream);
    actor
        .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
            message_id: "c274-owed-forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: 1,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        })
        .expect("STREAM_FORGET is accepted");
    let pending = actor
        .pending_forgets
        .get(&1)
        .expect("the FORGET is pending");
    assert_eq!(pending.carriers, vec![old_key.clone()]);
    assert_eq!(pending.barriers.queued(&old_key), barrier_queued);
    assert!(matches!(
        old_receiver.try_recv(),
        Ok(CarrierCommand::Barrier)
    ));

    if !connector_saw_the_loss {
        // The carrier is still attached here.  Its writer never reaches
        // the barrier; it ends only when RECOVERY_BEGIN closes it.
        let reader_cancel = actor.active.reader_cancel.clone();
        actor.active.reader = Some(tokio::spawn(async move {
            reader_cancel.cancelled().await;
        }));
        actor.active.writer = Some(tokio::spawn(async move {
            while let Some(command) = old_receiver.recv().await {
                if let CarrierCommand::Close(reply) = command {
                    let _ = reply.send(());
                    break;
                }
            }
        }));
        return (actor, old_key, control_receiver);
    }
    // The carrier is lost with the barrier undrained.  It has no task,
    // so dropping its queue lets its close be joined at once.
    drop(old_receiver);
    actor
        .mark_carrier_closed(&old_key, true, true)
        .await
        .expect("the active carrier's loss is recorded");
    // What the deadline tick runs before RECOVERY_BEGIN.  The closed
    // carrier's queue is gone, so there is nothing to barrier there and
    // nothing to fail on.
    actor
        .retry_pending_forget_barriers()
        .expect("a tick after the loss does not fail on the closed carrier");
    (actor, old_key, control_receiver)
}

/// Task row M6-C274 follow-up: recover, then require the FORGET to be
/// completed by a barrier on the successor, the only carrier left.
async fn c274_recover_and_reclaim_the_forgotten_stream(mut actor: M2Actor, old_key: CarrierKey) {
    let successor_key = CarrierKey::new(old_key.generation + 1, "c274-successor");
    c274_begin_recovery(&mut actor, &old_key, &successor_key).await;
    // What the deadline tick runs during the episode.
    actor
        .retry_pending_forget_barriers()
        .expect("a tick during recovery does not fail on the closed carrier");
    assert!(
        actor.pending_forgets.contains_key(&1),
        "nothing is reclaimed while no carrier is active"
    );
    let mut successor_receiver = c274_finish_recovery(&mut actor, &successor_key).await;
    while successor_receiver.try_recv().is_ok() {}
    assert!(
        actor.pending_forgets.contains_key(&1),
        "reclamation still waits for a barrier on the successor"
    );
    actor
        .retry_pending_forget_barriers()
        .expect("a tick after recovery queues the barrier on the successor");
    assert!(
        matches!(successor_receiver.try_recv(), Ok(CarrierCommand::Barrier)),
        "the forget barrier is queued on the successor carrier"
    );
    actor
        .handle_barrier_complete(&successor_key)
        .expect("the successor's barrier drains");
    assert!(actor.pending_forgets.is_empty());
    assert!(!actor.streams.contains_key(&1), "the stream is reclaimed");
}

/// Task row M6-C274 follow-up.  A FORGET whose barrier was queued on the
/// carrier that was then lost waited for that carrier's BarrierComplete
/// for ever: the stream was never reclaimed, and as a pre-QUIESCE forget
/// it also kept every later rotation's QUIESCE from being applied.
#[tokio::test]
async fn c274_a_forget_barrier_queued_on_a_lost_carrier_moves_to_the_successor() {
    for connector_saw_the_loss in [true, false] {
        let (actor, old_key, _control_receiver) =
            c274_actor_with_a_forget_owed_on_a_lost_carrier(true, connector_saw_the_loss).await;
        c274_recover_and_reclaim_the_forgotten_stream(actor, old_key).await;
    }
}

/// Task row M6-C274 follow-up.  A FORGET whose barrier had not been
/// queued yet (the carrier's queue was full) was retried by the next
/// deadline tick against a carrier that no longer existed, and ended the
/// session with "carrier disappeared before barrier completion".
#[tokio::test]
async fn c274_a_forget_barrier_not_yet_queued_on_a_lost_carrier_does_not_end_the_session() {
    for connector_saw_the_loss in [true, false] {
        let (actor, old_key, _control_receiver) =
            c274_actor_with_a_forget_owed_on_a_lost_carrier(false, connector_saw_the_loss).await;
        c274_recover_and_reclaim_the_forgotten_stream(actor, old_key).await;
    }
}

/// Task row M6-C274, found by the real-socket gate: a second recovery
/// episode in one session that begins inside an ordinary rotation.  The
/// first episode's completed record is still retained, and
/// `handle_recovery_begin` refused any new episode unless the rotation
/// phase was `Active`, so the session ended with "RECOVERY_BEGIN changed
/// while a recovery episode is active" although no episode was active.
#[tokio::test]
async fn c274_a_second_recovery_episode_may_begin_inside_a_rotation() {
    let (mut actor, mut successor_receiver, mut control_receiver) =
        c274_actor_recovered_from_a_loss_in_quiescing().await;
    assert!(
        actor.completed_recovery.is_some(),
        "the first episode's record is retained"
    );
    let first_successor = actor.active.key.clone();
    let (attempt, candidate_key, candidate_receiver) =
        c274_prepare_rotation(&mut actor, "second-loss").await;
    actor
        .handle_control(ControlMessage::RotateQuiesce(RotateQuiesce {
            message_id: "c274-second-loss-quiesce".to_owned(),
            reply_to: "c274-second-loss-prepare".to_owned(),
            attempt,
            roster: tunnel_protocol::rotation_control::StreamRoster::new(
                "c274-second-loss-snapshot",
                vec![],
            ),
            remaining_ms: 5_000,
        }))
        .await
        .expect("QUIESCE is accepted");
    assert_eq!(actor.rotation.phase(), RotationPhase::Quiescing);
    while successor_receiver.try_recv().is_ok() {}
    drop(successor_receiver);
    drop(candidate_receiver);
    actor
        .mark_carrier_closed(&first_successor, true, true)
        .await
        .expect("the active carrier's loss is recorded");

    let second_successor = CarrierKey::new(candidate_key.generation + 1, "c274-second-successor");
    c274_begin_recovery_episode(
        &mut actor,
        &first_successor,
        &second_successor,
        "c274-second",
    )
    .await;
    let second_receiver = c274_finish_recovery(&mut actor, &second_successor).await;
    assert_eq!(actor.recoveries_completed, 2);
    let _activated = c274_complete_a_fresh_rotation(
        &mut actor,
        second_receiver,
        &mut control_receiver,
        C274QuiesceOrder::CandidateInstalledFirst,
    )
    .await;
}

/// Task row M6-C274 follow-up: stream `stream_id` and its owner-proven
/// STREAM_FORGET, received now.
pub(super) fn c274_receive_a_forget(actor: &mut M2Actor, stream_id: u64) {
    let (stream, final_state) = test_stream_with_owner_forget_proof(stream_id);
    actor.streams.insert(stream_id, stream);
    actor
        .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
            message_id: format!("c274-forget-{stream_id}"),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        })
        .expect("STREAM_FORGET is accepted");
}

/// Task row M6-C274 follow-up, the overlap-deadline close site
/// (`force_close_retiring_carrier`).  A FORGET received in `Retiring`
/// names the old carrier; its barrier there never drains, and the forced
/// completion closes that carrier.  The FORGET waited for the closed
/// carrier's BarrierComplete for the rest of the session.
#[tokio::test]
async fn c274_a_forget_owed_on_a_force_closed_retiring_carrier_is_not_stalled() {
    let (
        mut actor,
        attempt,
        candidate_key,
        old_closed,
        old_carrier_task,
        _candidate_receiver,
        _control_receiver,
    ) = retiring_connector_actor().await;
    let old_key = actor.retiring.as_ref().expect("old carrier").key.clone();
    c274_receive_a_forget(&mut actor, 2);
    let pending = actor
        .pending_forgets
        .get(&2)
        .expect("the FORGET is pending");
    assert!(pending.barriers.queued(&old_key) && pending.barriers.queued(&candidate_key));
    actor
        .handle_barrier_complete(&candidate_key)
        .expect("the active carrier's barrier drains");
    assert!(actor.pending_forgets.contains_key(&2));

    cross_overlap_deadline_and_grace(&mut actor);
    actor
        .handle_rotate_complete(RotateComplete {
            message_id: "c274-forced-complete".to_owned(),
            reply_to: String::new(),
            attempt,
            snapshot_id: "snapshot".to_owned(),
            forced: true,
            reason: Some("connector_retirement_missing".to_owned()),
        })
        .await
        .expect("the forced completion is absorbed");
    assert!(old_closed.load(Ordering::SeqCst));
    old_carrier_task.await.expect("old carrier task joins");
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert!(
        actor.pending_forgets.is_empty() && !actor.streams.contains_key(&2),
        "the barrier owed on the force-closed carrier is satisfied by its close"
    );
}

/// Task row M6-C274 follow-up, the two candidate close sites of an
/// aborted rotation: the candidate's own close seen first
/// (`mark_carrier_closed`), or the owner's ROTATE_ABORT closing it
/// (`close_candidate_resources`).  A FORGET received in `Preparing`
/// names the installed candidate; before the fix it waited for the
/// closed candidate's BarrierComplete for the rest of the session and,
/// as a pre-QUIESCE forget, held back every later rotation's QUIESCE.
#[tokio::test]
async fn c274_a_forget_owed_on_an_aborted_candidate_is_not_stalled() {
    for connector_saw_the_close in [true, false] {
        let (mut actor, active_key, mut active_receiver, mut control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let (attempt, candidate_key, candidate_receiver) =
            c274_prepare_rotation(&mut actor, "aborted").await;
        c274_receive_a_forget(&mut actor, 2);
        let pending = actor
            .pending_forgets
            .get(&2)
            .expect("the FORGET is pending");
        assert!(pending.barriers.queued(&active_key) && pending.barriers.queued(&candidate_key));
        assert!(matches!(
            active_receiver.try_recv(),
            Ok(CarrierCommand::Barrier)
        ));
        actor
            .handle_barrier_complete(&active_key)
            .expect("the active carrier's barrier drains");
        assert!(actor.pending_forgets.contains_key(&2));

        // The candidate has no task: dropping its queue lets its close
        // be joined at once.
        drop(candidate_receiver);
        if connector_saw_the_close {
            actor
                .mark_carrier_closed(&candidate_key, true, true)
                .await
                .expect("the candidate close is held for the owner's ABORT");
        }
        let _ = drain_control_messages(&mut control_receiver);
        actor
            .handle_control(ControlMessage::RotateAbort(RotateAbort {
                message_id: "c274-abort".to_owned(),
                reply_to: String::new(),
                attempt: attempt.clone(),
                reason: "candidate transport lost".to_owned(),
                remaining_ms: 5_000,
            }))
            .await
            .expect("the owner's ABORT is accepted");
        assert!(actor.candidate.is_none());
        // What the deadline tick runs while the abort is settling.
        actor
            .retry_pending_forget_barriers()
            .expect("a tick does not fail on the closed candidate");
        let aborted = drain_control_messages(&mut control_receiver)
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateAborted(aborted) => Some(aborted),
                _ => None,
            })
            .expect("ROTATE_ABORTED is sent to the owner");
        actor
            .handle_control(ControlMessage::RotateAborted(RotateAborted {
                message_id: "c274-aborted-final".to_owned(),
                reply_to: aborted.message_id,
                attempt: attempt.clone(),
                reason: aborted.reason,
                closed_connection_id: attempt.new_connection_id.clone(),
            }))
            .await
            .expect("the owner's final ABORTED completes the abort");
        assert_eq!(actor.rotation.phase(), RotationPhase::Active);
        actor
            .retry_pending_forget_barriers()
            .expect("a tick after the abort does not fail on the closed candidate");
        assert!(
            actor.pending_forgets.is_empty() && !actor.streams.contains_key(&2),
            "the barrier owed on the closed candidate is satisfied by its close \
             (connector_saw_the_close={connector_saw_the_close})"
        );
    }
}
