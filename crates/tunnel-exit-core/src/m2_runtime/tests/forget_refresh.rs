//! Control can publish FORGET before the owner's final ACK crosses the data carrier.
use super::*;

const FIRST: u64 = 101;
const SECOND: u64 = 202;

fn expect_barrier(rx: &mut mpsc::Receiver<CarrierCommand>) {
    assert!(matches!(rx.try_recv(), Ok(CarrierCommand::Barrier)));
}

fn pending_pair() -> (M2Actor, mpsc::Receiver<CarrierCommand>) {
    let (mut actor, key, mut rx, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    for stream_id in [FIRST, SECOND] {
        let (sequence, final_state) = test_owner_forget_before_owner_ack(stream_id);
        let mut stream = test_stream();
        stream.sequence = sequence;
        assert!(stream.input.transition(InputEvent::Fin));
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("sequence the response FIN");
        actor.streams.insert(stream_id, stream);
        actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: format!("forget-refresh-{stream_id}"),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            })
            .expect("retain the proof while waiting for the owner's ACK");
        expect_barrier(&mut rx);
    }
    assert!(rx.try_recv().is_err());
    actor
        .handle_barrier_complete(&key)
        .expect("the carrier drains before either ACK, resetting both barriers");
    (actor, rx)
}

#[tokio::test]
async fn missing_acks_keep_their_deadlines_and_requeue_independently() {
    let (mut actor, mut rx) = pending_pair();
    let key = actor.active.key.clone();
    let deadlines = [FIRST, SECOND].map(|id| {
        actor.pending_forgets[&id]
            .proof
            .deadline()
            .expect("an awaiting proof has an absolute deadline")
    });
    for _ in 0..4 {
        actor
            .refresh_pending_forget_proofs()
            .expect("still waiting");
        for (id, deadline) in [FIRST, SECOND].into_iter().zip(deadlines) {
            let pending = &actor.pending_forgets[&id];
            assert_eq!(pending.proof.deadline(), Some(deadline));
            assert!(!pending.barriers.queued(&key));
        }
        assert!(rx.try_recv().is_err());
    }

    for id in [FIRST, SECOND] {
        actor
            .handle_frame(key.clone(), Frame::ack(1, 1, id, 1))
            .await
            .expect("accept the final owner ACK");
        expect_barrier(&mut rx);
        assert!(rx.try_recv().is_err());
        let pending = &actor.pending_forgets[&id];
        assert!(!pending.proof.pending());
        assert!(pending.barriers.queued(&key));
        assert!(actor.streams.contains_key(&id));
        if id == FIRST {
            let other = &actor.pending_forgets[&SECOND];
            assert_eq!(other.proof.deadline(), Some(deadlines[1]));
            assert!(!other.barriers.queued(&key));
        }
        actor
            .handle_barrier_complete(&key)
            .expect("drain the barrier");
        assert!(!actor.pending_forgets.contains_key(&id));
        assert!(!actor.streams.contains_key(&id));
    }
}

// The second stream becomes ready. The first has an ACK gap and a new
// contradiction. A full refresh must catch the latter before its deadline.
fn refresh_with_contradiction(change: impl FnOnce(&mut M2Actor)) -> ClientError {
    let (mut actor, mut rx) = pending_pair();
    let deadline = actor.pending_forgets[&FIRST]
        .proof
        .deadline()
        .expect("awaiting");
    change(&mut actor);
    actor
        .streams
        .get_mut(&SECOND)
        .expect("second")
        .sequence
        .receive_frame(Direction::RelayToConnector, &Frame::ack(1, 1, SECOND, 1))
        .expect("advance the other sender");
    let error = actor
        .refresh_pending_forget_proofs()
        .expect_err("reject contradictory evidence");
    let first = &actor.pending_forgets[&FIRST];
    assert_eq!(first.proof.deadline(), Some(deadline));
    assert!(!first.barriers.queued(&actor.active.key));
    assert!(rx.try_recv().is_err());
    error
}

#[test]
fn waiting_for_an_ack_cannot_hide_a_changed_operation() {
    let error = refresh_with_contradiction(|actor| {
        actor.streams.get_mut(&FIRST).expect("first").operation_id = "changed".to_owned();
    });
    assert!(matches!(error, ClientError::Protocol(message)
        if message == "STREAM_FORGET operation or terminal evidence mismatch"));
}

#[test]
fn waiting_for_an_ack_cannot_hide_local_adapter_debt() {
    let error = refresh_with_contradiction(|actor| {
        actor.streams.get_mut(&FIRST).expect("first").pending_bytes = 1;
    });
    assert!(matches!(error, ClientError::Protocol(_)));
}
