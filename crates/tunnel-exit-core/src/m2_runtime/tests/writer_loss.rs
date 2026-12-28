//! A writer can announce failure and close while the actor is still
//! processing older events. Preserve unsent work without proving delivery.
use super::*;

fn queue_failure(actor: &M2Actor, receiver: mpsc::Receiver<CarrierCommand>) -> CarrierEvent {
    actor
        .active
        .writer_failure_announced
        .store(true, Ordering::Release);
    drop(receiver);
    assert!(actor.active.tx.is_closed());
    CarrierEvent::WriterFailed {
        key: actor.active.key.clone(),
        detail: "data writer stopped",
    }
}

fn terminal(kind: FrameKind) -> PendingOutput {
    PendingOutput {
        stream_id: 1,
        kind,
        payload: Vec::new(),
        reset_reason: (kind == FrameKind::Reset).then_some(M2_RESET_PROTOCOL),
    }
}

fn assert_no_output(actor: &M2Actor) {
    let stream = &actor.streams[&1];
    assert_eq!(
        stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .last_emitted(),
        0
    );
    assert!(!stream.output.fin() && !stream.output.reset());
}

#[tokio::test]
async fn queued_writer_failure_retains_fin_and_reset_without_emitting_them() {
    for kind in [FrameKind::Fin, FrameKind::Reset] {
        let (mut actor, _, receiver, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.streams.insert(1, test_stream());
        let failure = queue_failure(&actor, receiver);
        actor
            .emit_terminal(terminal(kind))
            .await
            .expect("park terminal");
        let check = |actor: &M2Actor| {
            assert_eq!(actor.pending_outputs.len(), 1);
            assert_eq!(actor.pending_outputs[0].kind, kind);
            assert_eq!(
                actor.streams[&1].output.reset_queued(),
                kind == FrameKind::Reset
            );
            assert_no_output(actor);
        };
        check(&actor);
        actor
            .handle_carrier_event(failure)
            .await
            .expect("writer failure");
        check(&actor);
    }
}

#[tokio::test]
async fn writer_failure_publishes_before_full_event_queue_and_preserves_order() {
    let (mut actor, key, receiver, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, test_stream());

    let cancellation = CancellationToken::new();
    let (events, mut event_receiver) = mpsc::channel(M2_EVENT_CAPACITY);
    for index in 0..M2_EVENT_CAPACITY {
        events
            .try_send(ActorEvent::Data(CarrierEvent::BarrierComplete {
                key: CarrierKey::new(1, format!("prior-{index}")),
            }))
            .expect("the synthetic actor event queue is bounded");
    }

    let published = actor.active.writer_failure_announced.clone();
    use futures_util::FutureExt as _;
    let mut failure = std::pin::pin!(send_writer_failure(
        key.clone(),
        receiver,
        events,
        cancellation,
        published.clone(),
    ));
    assert!(
        failure.as_mut().now_or_never().is_none(),
        "WriterFailed must wait behind prior events"
    );
    assert!(published.load(Ordering::Acquire));
    assert!(actor.active.tx.is_closed());

    actor
        .emit_terminal(terminal(FrameKind::Fin))
        .await
        .expect("a published writer failure defers the terminal");
    assert_eq!(actor.pending_outputs.len(), 1);
    assert!(matches!(
        actor.active.reserve_writer(),
        WriterReservation::Deferred
    ));

    c274_receive_a_forget(&mut actor, 2);
    assert!(!actor.pending_forgets[&2].barriers.queued(&key));

    for index in 0..M2_EVENT_CAPACITY {
        let Some(ActorEvent::Data(CarrierEvent::BarrierComplete { key: prior })) =
            event_receiver.recv().await
        else {
            panic!("the earlier actor event was lost or reordered at index {index}");
        };
        assert_eq!(prior, CarrierKey::new(1, format!("prior-{index}")));
    }
    failure.await;
    let Some(ActorEvent::Data(CarrierEvent::WriterFailed {
        key: failed_key,
        detail,
    })) = event_receiver.recv().await
    else {
        panic!("the ordered writer failure was not delivered");
    };
    assert_eq!(failed_key, key);
    assert_eq!(detail, "data writer stopped");
}

#[tokio::test]
async fn queued_writer_failure_parks_receive_ack_and_window_debt() {
    let (mut actor, key, receiver, control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, test_stream());
    let failure = queue_failure(&actor, receiver);
    let direction = Direction::RelayToConnector;
    let initial = actor.streams[&1]
        .sequence
        .direction(direction)
        .receive_credit();
    let payload = record(b"writer-loss");
    let expected = initial + payload.len() as u64;
    let mut peer = StreamState::new(1, initial).expect("owner stream");
    for frame in [
        Frame::data(1, key.generation, 1, 1, 0, payload),
        Frame::fin(1, key.generation, 1, 2, 0),
    ] {
        peer.send_frame(direction, &frame)
            .expect("owner sends frame");
        actor
            .handle_frame(key.clone(), frame)
            .await
            .expect("retain feedback");
    }
    let check = |actor: &M2Actor| {
        let pending = &actor.active.pending_controls[&1];
        assert_eq!(pending.acknowledged, Some(2));
        assert_eq!(pending.window_limit, Some(expected));
        assert!(pending.retry_on_capacity);
        assert_eq!(
            actor.streams[&1]
                .sequence
                .direction(direction)
                .receive_credit(),
            initial
        );
        assert!(actor.last_recovery_reset_reason.is_none());
        assert_no_output(actor);
    };
    check(&actor);
    actor
        .handle_carrier_event(failure)
        .await
        .expect("writer failure");
    assert!(is_recovery_placeholder(&actor.active.key));
    check(&actor);

    // Retain the actual stream and the owner's emitted prefix on both
    // sides of the recovery handshake, including the READY credit proof.
    super::replay_pressure::recover_refused_feedback(actor, key, control, &peer, expected).await;
}

#[tokio::test]
async fn writer_failure_keeps_control_open_and_defers_forget_and_quiesce_barriers() {
    let (mut actor, key, receiver, mut control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (attempt, candidate_key, mut candidate) =
        c274_prepare_rotation(&mut actor, "writer-loss").await;
    let failure = queue_failure(&actor, receiver);

    actor
        .handle_control(ControlMessage::RotateQuiesce(RotateQuiesce {
            message_id: "writer-loss-quiesce".to_owned(),
            reply_to: "c274-writer-loss-prepare".to_owned(),
            attempt,
            roster: tunnel_protocol::rotation_control::StreamRoster::new(
                "writer-loss-snapshot",
                vec![],
            ),
            remaining_ms: 5_000,
        }))
        .await
        .expect("defer QUIESCE");
    assert_eq!(actor.rotation.phase(), RotationPhase::Quiescing);
    assert!(!actor.quiesce.barrier_queued());
    assert!(matches!(
        candidate.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    // The candidate can accept only its own FORGET barrier.
    c274_receive_a_forget(&mut actor, 1);
    let barriers = &actor.pending_forgets[&1].barriers;
    assert!(!barriers.queued(&key));
    assert!(barriers.queued(&candidate_key));
    assert_eq!(barriers.completed_len(), 0);
    assert!(matches!(candidate.try_recv(), Ok(CarrierCommand::Barrier)));

    actor
        .handle_carrier_event(failure)
        .await
        .expect("writer failure");
    // A deadline tick can run before the owner's RECOVERY_BEGIN arrives.
    // The joined writer has no queue on which to prove a rotation fence.
    assert!(is_recovery_placeholder(&actor.active.key));
    assert!(!actor.has_pre_quiesce_forgets());
    actor.apply_pending_quiesce().expect("wait for recovery");
    assert!(actor.quiesce.pending().is_some());
    assert!(candidate.is_empty());
    actor
        .handle_control(ControlMessage::Ping(Ping::new(
            "writer-loss-ping",
            "session",
            1,
            9,
        )))
        .await
        .expect("control remains available");
    assert!(
        drain_control_messages(&mut control)
            .iter()
            .any(|message| matches!(message, ControlMessage::Pong(_)))
    );
    assert!(actor.pending_forgets.contains_key(&1));
    assert!(!actor.quiesce.barrier_queued());
}

#[tokio::test]
async fn closed_writer_without_queued_failure_remains_fail_closed() {
    let (mut actor, _, receiver, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, test_stream());
    drop(receiver);
    let error = actor
        .emit_terminal(terminal(FrameKind::Fin))
        .await
        .expect_err("unannounced writer loss is fatal");
    assert!(matches!(
        error,
        ClientError::Transport { scope: "data writer", detail } if detail == "data writer stopped"
    ));
    assert!(actor.pending_outputs.is_empty());
    assert_no_output(&actor);
}
