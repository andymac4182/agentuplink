//! The last messages of a handover, when a connection is lost or a deadline
//! passes while they are on the way.

use super::*;

fn requests(messages: &[ControlMessage]) -> usize {
    messages
        .iter()
        .filter(|message| matches!(message, ControlMessage::RotateRequest(_)))
        .count()
}

/// The owner's ABORT for `attempt`, and the exit's answer to it.
async fn abort(
    actor: &mut M2Actor,
    control: &mut mpsc::Receiver<crate::QueuedMessage>,
    attempt: &RotationAttemptIdentity,
) -> RotateAborted {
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
    drain_control_messages(control)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateAborted(aborted) => Some(aborted),
            _ => None,
        })
        .expect("ABORTED")
}

/// A loss that was reported while the rotation was being prepared is not
/// reported again when that rotation ends.
#[tokio::test]
async fn a_loss_reported_in_preparing_is_not_reported_again() {
    let (mut actor, active, active_receiver, mut control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (attempt, _candidate, candidate_receiver) =
        c274_prepare_rotation(&mut actor, "reported").await;
    drop((active_receiver, candidate_receiver));
    actor
        .mark_carrier_closed(&active, true, true)
        .await
        .expect("the loss is recorded");
    assert_eq!(requests(&drain_control_messages(&mut control)), 1);
    let aborted = abort(&mut actor, &mut control, &attempt).await;
    actor
        .handle_control(ControlMessage::RotateAborted(RotateAborted {
            message_id: "owner-aborted".to_owned(),
            reply_to: aborted.message_id,
            attempt: attempt.clone(),
            reason: aborted.reason,
            closed_connection_id: attempt.new_connection_id,
        }))
        .await
        .expect("the final ABORTED");
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert!(actor.recovery_requested);
    assert!(drain_control_messages(&mut control).is_empty());
}

/// Why the exit cannot answer a RETIRE at once.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Debt {
    /// The old connection's full queue refused an ACK.
    Ack,
    /// A STREAM_FORGET waits for its barrier on the old connection.
    Barrier,
}

/// An exit that has read the owner's RETIRE and still owes the old
/// connection something.
struct Deferred {
    actor: M2Actor,
    retire: RotateRetire,
    old: CarrierKey,
    old_closed: Arc<AtomicBool>,
    control: mpsc::Receiver<crate::QueuedMessage>,
    _candidate: mpsc::Receiver<CarrierCommand>,
}

async fn deferred_retire(debt: Debt) -> Deferred {
    let (mut actor, attempt, _active, old_closed, _old_task, candidate, mut control) =
        retiring_connector_actor().await;
    let retiring = actor.retiring.as_mut().expect("the old connection");
    let old = retiring.key.clone();
    match debt {
        Debt::Ack => {
            while retiring.tx.try_send(CarrierCommand::Barrier).is_ok() {}
            let mut owed = PendingCarrierControl::default();
            owed.record_ack(1);
            retiring.pending_controls.insert(1, owed);
        }
        Debt::Barrier => c274_receive_a_forget(&mut actor, 2),
    }
    let _ = drain_control_messages(&mut control);
    let retire = RotateRetire {
        message_id: "retire".to_owned(),
        reply_to: actor.phase_ids.local_committed.clone().expect("COMMITTED"),
        attempt,
        snapshot_id: "snapshot".to_owned(),
    };
    // A repeated RETIRE changes nothing while the first one waits.
    for _ in 0..2 {
        actor
            .handle_control(ControlMessage::RotateRetire(retire.clone()))
            .await
            .expect("RETIRE is accepted");
        assert!(actor.pending_retire.is_some(), "{debt:?}");
        assert!(drain_control_messages(&mut control).is_empty());
    }
    Deferred {
        actor,
        retire,
        old,
        old_closed,
        control,
        _candidate: candidate,
    }
}

impl Deferred {
    /// The old writer catches up.
    async fn settle(&mut self, debt: Debt) {
        match debt {
            Debt::Ack => {
                let retiring = self.actor.retiring.as_ref().expect("the old connection");
                while retiring.tx.capacity() < retiring.tx.max_capacity() {
                    tokio::task::yield_now().await;
                }
            }
            Debt::Barrier => self
                .actor
                .handle_barrier_complete(&self.old)
                .expect("the barrier drains"),
        }
    }

    /// What the maintenance tick does with a handover.
    async fn tick(&mut self) {
        self.actor
            .flush_pending_critical_controls()
            .expect("a tick sends owed replies");
        self.actor
            .flush_pending_carrier_controls()
            .expect("a tick sends owed ACKs");
        self.actor
            .retry_pending_retire()
            .await
            .expect("a tick retries RETIRE");
        self.actor
            .handle_rotation_deadline()
            .await
            .expect("a tick checks the deadline");
    }

    async fn complete(&mut self, reply_to: String, forced: bool) {
        self.actor
            .handle_control(ControlMessage::RotateComplete(RotateComplete {
                message_id: "complete".to_owned(),
                reply_to,
                attempt: self.retire.attempt.clone(),
                snapshot_id: "snapshot".to_owned(),
                forced,
                reason: None,
            }))
            .await
            .expect("COMPLETE");
        assert_eq!(self.actor.rotation.phase(), RotationPhase::Active);
        assert_eq!(self.actor.rotations_completed, 1);
    }
}

/// A RETIRE that has to wait is answered once, when the old writer has
/// caught up, and the handover then ends as usual.
async fn answered_once(debt: Debt) {
    let mut f = deferred_retire(debt).await;
    f.settle(debt).await;
    f.tick().await;
    f.tick().await;
    let sent = drain_control_messages(&mut f.control);
    let retired: Vec<_> = sent
        .iter()
        .filter_map(|message| match message {
            ControlMessage::RotateRetired(retired) => Some(retired.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(retired.len(), 1, "{debt:?}: {sent:?}");
    assert_eq!(retired[0].reply_to, f.retire.message_id);
    assert!(f.old_closed.load(Ordering::SeqCst));

    // A repeat now gets the same answer.
    f.actor
        .handle_control(ControlMessage::RotateRetire(f.retire.clone()))
        .await
        .expect("a repeated RETIRE");
    assert_eq!(
        drain_control_messages(&mut f.control),
        [ControlMessage::RotateRetired(retired[0].clone())]
    );
    f.complete(retired[0].message_id.clone(), false).await;
}

#[tokio::test]
async fn a_retire_deferred_for_an_ack_is_answered_once() {
    answered_once(Debt::Ack).await;
}

#[tokio::test]
async fn a_retire_deferred_for_a_forget_is_answered_once() {
    answered_once(Debt::Barrier).await;
}
