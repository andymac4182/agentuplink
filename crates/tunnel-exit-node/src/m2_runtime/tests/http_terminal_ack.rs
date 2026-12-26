//! The negotiated HTTP terminal ACK is an authenticated replay release only.
use super::*;

fn pending_http(
    stream_id: u64,
) -> (
    M2Stream,
    ResumeDirectionState,
    tunnel_protocol::HttpTerminalAck,
) {
    let mut owner = StreamState::new(stream_id, 1_024).expect("owner sequence");
    let mut connector = StreamState::new(stream_id, 1_024).expect("connector sequence");
    let body = Frame::data(1, 1, stream_id, 1, 0, b"response".to_vec());
    let response_fin = Frame::fin(1, 1, stream_id, 2, 0);
    for frame in [&body, &response_fin] {
        connector
            .send_frame(Direction::ConnectorToRelay, frame)
            .expect("connector frame");
        owner
            .receive_frame(Direction::ConnectorToRelay, frame)
            .expect("owner frame");
    }
    owner
        .mark_delivered(Direction::ConnectorToRelay, 2)
        .expect("owner response delivery");
    let request_fin = Frame::fin(1, 1, stream_id, 1, 0);
    owner
        .send_frame(Direction::RelayToConnector, &request_fin)
        .expect("owner request FIN");
    connector
        .receive_frame(Direction::RelayToConnector, &request_fin)
        .expect("connector request FIN");
    connector
        .mark_delivered(Direction::RelayToConnector, 1)
        .expect("connector request delivery");
    let request_ack = Frame::ack(1, 1, stream_id, 1);
    connector
        .send_frame(Direction::ConnectorToRelay, &request_ack)
        .expect("connector request ACK");
    owner
        .receive_frame(Direction::ConnectorToRelay, &request_ack)
        .expect("owner request ACK");

    let final_state = ResumeDirectionState::from_sequence_snapshot(
        stream_id,
        owner.snapshot().direction(Direction::RelayToConnector),
    )
    .expect("owner FIN proof");
    let mut stream = http_stream_awaiting_response(stream_id, 1_024);
    stream.sequence = connector;
    assert!(stream.input.transition(InputEvent::Fin));
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("response FIN state");
    let sender = stream.sequence.direction(Direction::ConnectorToRelay);
    let ack = tunnel_protocol::HttpTerminalAck {
        generation: 1,
        sequence: sender
            .send_terminal_sequence()
            .expect("connector FIN sequence"),
        received_bytes: sender.sent_bytes(),
    };
    (stream, final_state, ack)
}

fn fixture(
    stream_id: u64,
) -> (
    M2Actor,
    CarrierKey,
    mpsc::Receiver<CarrierCommand>,
    tunnel_protocol::rotation_control::StreamForget,
    tunnel_protocol::HttpTerminalAck,
) {
    let (mut actor, key, carrier, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.http_reclaim_enabled = true;
    actor.http_terminal_ack_enabled = true;
    let (stream, final_state, mut ack) = pending_http(stream_id);
    ack.generation = key.generation;
    actor.streams.insert(stream_id, stream);
    (
        actor,
        key,
        carrier,
        http_forget_for(stream_id, final_state),
        ack,
    )
}

fn control(
    forget: tunnel_protocol::rotation_control::StreamForget,
    ack: tunnel_protocol::HttpTerminalAck,
) -> ControlMessage {
    ControlMessage::HttpStreamForget(tunnel_protocol::HttpStreamForget { forget, ack })
}

fn c2r(actor: &M2Actor, stream_id: u64) -> (u64, Option<u64>, u64) {
    let state = actor.streams[&stream_id]
        .sequence
        .direction(Direction::ConnectorToRelay);
    (state.peer_acked(), state.replay_floor(), state.sent_bytes())
}

fn drain_carrier(carrier: &mut mpsc::Receiver<CarrierCommand>) {
    while carrier.try_recv().is_ok() {}
}

#[tokio::test]
async fn control_data_and_late_ack_orders_converge_without_dispatch_or_debt() {
    // Control-first is the pressure case: the C2R FIN remains in replay until
    // the nested ACK is applied, but the stream still waits for its barrier.
    let (mut actor, key, mut carrier, forget, ack) = fixture(41);
    let (other, _, _other_ack) = pending_http(42);
    actor.streams.insert(42, other);
    let other_before = c2r(&actor, 42);
    let message = control(forget, ack);
    actor
        .handle_control(message.clone())
        .await
        .expect("exact control proof");
    assert_eq!(c2r(&actor, 41), (ack.sequence, None, ack.received_bytes));
    assert_eq!(c2r(&actor, 42), other_before);
    assert!(actor.streams[&41].pending.is_empty());
    assert!(!actor.pending_forgets[&41].proof.pending());
    assert!(matches!(carrier.try_recv(), Ok(CarrierCommand::Barrier)));
    assert!(carrier.try_recv().is_err(), "one real writer barrier only");

    // Exact duplicates are idempotent. Delayed data ACKs are ignored after
    // the proof converges, so they cannot manufacture ACK/control debt.
    actor
        .handle_control(message)
        .await
        .expect("exact pending duplicate");
    actor
        .handle_frame(key.clone(), Frame::ack(1, key.generation, 41, ack.sequence))
        .await
        .expect("late data ACK");
    actor
        .handle_frame(key.clone(), Frame::ack(1, key.generation, 41, ack.sequence))
        .await
        .expect("duplicate late data ACK");
    assert_eq!(c2r(&actor, 41), (ack.sequence, None, ack.received_bytes));
    assert!(!actor.active.pending_controls.contains_key(&41));
    actor
        .handle_barrier_complete(&key)
        .expect("actual writer barrier");
    assert!(!actor.streams.contains_key(&41));

    // Data-first has the same result once the ordinary carrier ACK has
    // drained; applying the control copy remains cumulative and idempotent.
    let (mut actor, key, mut carrier, forget, ack) = fixture(43);
    actor
        .handle_frame(key.clone(), Frame::ack(1, key.generation, 43, ack.sequence))
        .await
        .expect("data ACK first");
    actor
        .flush_pending_carrier_controls()
        .expect("flush ordinary ACK");
    drain_carrier(&mut carrier);
    actor
        .handle_control(control(forget, ack))
        .await
        .expect("control copy after data ACK");
    assert_eq!(c2r(&actor, 43), (ack.sequence, None, ack.received_bytes));
    assert!(actor.streams.contains_key(&43));
    assert!(matches!(carrier.try_recv(), Ok(CarrierCommand::Barrier)));
}

#[tokio::test]
async fn response_ack_never_clears_request_ack_debt_or_renews_its_deadline() {
    let (mut actor, key, mut carrier, forget, ack) = fixture(44);
    actor
        .active
        .pending_controls
        .entry(44)
        .or_default()
        .record_ack(1);
    // The writer has no room, or the FORGET would send that ACK at once.
    while actor.active.tx.try_send(CarrierCommand::Barrier).is_ok() {}
    let message = control(forget.clone(), ack);
    actor
        .handle_control(message.clone())
        .await
        .expect("valid receipt");
    drain_carrier(&mut carrier);
    actor
        .queue_pending_forget_barriers(vec![44])
        .expect("the writer has room again");
    assert_eq!(c2r(&actor, 44), (ack.sequence, None, ack.received_bytes));
    let deadline = actor.pending_forgets[&44]
        .proof
        .deadline()
        .expect("request ACK pending");
    assert!(matches!(carrier.try_recv(), Ok(CarrierCommand::Barrier)));
    actor
        .handle_barrier_complete(&key)
        .expect("first barrier is insufficient");
    actor
        .handle_control(message)
        .await
        .expect("unchanged receipt");
    let mut changed = ack;
    changed.received_bytes += 1;
    assert!(
        actor
            .handle_control(control(forget, changed))
            .await
            .is_err()
    );
    assert_eq!(actor.pending_forgets[&44].proof.deadline(), Some(deadline));
    assert_eq!(actor.active.pending_controls[&44].acknowledged, Some(1));
    assert!(actor.pending_http_reclaims.is_empty());
    assert!(actor.streams.contains_key(&44));

    actor
        .flush_pending_carrier_controls()
        .expect("send request ACK");
    actor.refresh_pending_forget_proofs().expect("converge");
    assert!(matches!(carrier.try_recv(), Ok(CarrierCommand::Frame(_))));
    assert!(matches!(carrier.try_recv(), Ok(CarrierCommand::Barrier)));
    assert!(actor.pending_http_reclaims.is_empty());
    actor
        .handle_barrier_complete(&key)
        .expect("request ACK drained");
    assert!(actor.pending_http_reclaims.contains(&44));
    assert!(!actor.streams.contains_key(&44));
}

#[tokio::test]
async fn terminal_ack_mismatches_and_unnegotiated_or_pending_changes_are_inert() {
    let cases = [
        "identity",
        "session",
        "epoch",
        "operation_kind",
        "proof",
        "generation",
        "bytes",
        "sequence",
        "terminal",
        "direction",
        "operation",
        "non-http",
        "rejected",
    ];
    for (offset, case) in cases.into_iter().enumerate() {
        let id = 100 + offset as u64;
        let (mut actor, _key, mut carrier, mut forget, mut ack) = fixture(id);
        match case {
            "identity" => forget.stream_id += 1,
            "session" => forget.session_id.push_str("-other"),
            "epoch" => forget.epoch += 1,
            "operation_kind" => {
                actor.streams.get_mut(&id).unwrap().operation = FS_STREAM_OPERATION.to_owned()
            }
            "proof" => forget.final_state.sent_bytes += 1,
            "generation" => ack.generation += 1,
            "bytes" => ack.received_bytes += 1,
            "sequence" => ack.sequence += 1,
            "terminal" => {
                forget.final_state.send_terminal =
                    Some(tunnel_protocol::rotation_control::TerminalState::Reset { reason: 9 })
            }
            "direction" => forget.direction = Direction::ConnectorToRelay,
            "operation" => forget.operation_id = "different-operation".to_owned(),
            "non-http" => actor.streams.get_mut(&id).expect("stream").http = None,
            "rejected" => {
                actor.streams.remove(&id);
            }
            _ => unreachable!(),
        }
        let before = actor.streams.get(&id).map(|_| c2r(&actor, id));
        assert!(
            actor.handle_control(control(forget, ack)).await.is_err(),
            "{case} terminal ACK must fail"
        );
        assert_eq!(actor.streams.get(&id).map(|_| c2r(&actor, id)), before);
        assert!(!actor.pending_forgets.contains_key(&id));
        assert!(carrier.try_recv().is_err());
    }

    // A legacy session cannot apply the extension at all.
    let (mut actor, _key, mut carrier, forget, ack) = fixture(120);
    actor.http_terminal_ack_enabled = false;
    let before = c2r(&actor, 120);
    assert!(actor.handle_control(control(forget, ack)).await.is_err());
    assert_eq!(c2r(&actor, 120), before);
    assert!(actor.pending_forgets.is_empty());
    assert!(carrier.try_recv().is_err());

    // A changed duplicate pending on the legacy FORGET path cannot apply the
    // new ACK or trim the original replay/journal entry.
    let (mut actor, _key, mut carrier, forget, ack) = fixture(121);
    actor
        .handle_control(ControlMessage::StreamForget(forget.clone()))
        .await
        .expect("retain ordinary pending proof");
    let before = c2r(&actor, 121);
    assert!(actor.handle_control(control(forget, ack)).await.is_err());
    assert_eq!(c2r(&actor, 121), before);
    assert!(actor.pending_forgets.contains_key(&121));
    assert!(matches!(carrier.try_recv(), Ok(CarrierCommand::Barrier)));
    assert!(carrier.try_recv().is_err());
}
