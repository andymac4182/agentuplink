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

#[tokio::test]
async fn park_wake_socket_loss_before_ready_requires_a_fresh_session() {
    let (mut actor, active, _receiver, mut control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.data_parked = true;
    actor.pending_wake = Some(tunnel_protocol::DataWake {
        session_id: actor.session.session_id.clone(),
        epoch: actor.session.epoch,
        generation: active.generation,
        connection_id: active.connection_id.clone(),
        ..tunnel_protocol::DataWake::default()
    });

    let result = actor.mark_carrier_closed(&active, true, true).await;
    assert!(matches!(
        result,
        Err(ClientError::Transport {
            scope: "park wake",
            ..
        })
    ));
    assert!(drain_control_messages(&mut control).is_empty());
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

/// The journal of a real session exists from PREPARE on.
fn open_journal(actor: &mut M2Actor, attempt: &RotationAttemptIdentity, deadline_ms: u64) {
    actor.rotation_journal_attempt = Some(attempt.clone());
    actor.rotation_journal_deadline_ms = Some(deadline_ms);
    actor.rotation_journal = Some(
        ControlJournal::new(
            MAX_JOURNAL_ENTRIES,
            1024 * 1024,
            actor.now_ms(),
            deadline_ms,
        )
        .expect("journal"),
    );
}

/// A RETIRE read after the attempt's deadline closes the old connection and
/// is not answered. The owner's forced COMPLETE then ends the attempt.
#[tokio::test]
async fn a_retire_read_past_the_deadline_keeps_the_session() {
    for ticked in [false, true] {
        let (mut actor, attempt, active, old_closed, _old_task, _candidate, mut control) =
            retiring_connector_actor().await;
        let deadline_ms = actor.rotation.status().deadline_ms.expect("deadline");
        open_journal(&mut actor, &attempt, deadline_ms);
        let _ = drain_control_messages(&mut control);
        let retire = RotateRetire {
            message_id: "retire".to_owned(),
            reply_to: actor.phase_ids.local_committed.clone().expect("COMMITTED"),
            attempt: attempt.clone(),
            snapshot_id: "snapshot".to_owned(),
        };
        cross_overlap_deadline_and_grace(&mut actor);
        if ticked {
            actor.handle_rotation_deadline().await.expect("a tick");
        }

        let mut foreign = retire.clone();
        foreign.reply_to = "someone-elses-committed".to_owned();
        let mut other = retire.clone();
        other.snapshot_id = "other".to_owned();
        let mut stranger = retire.clone();
        stranger.attempt.rotation_id = "another-rotation".to_owned();
        for wrong in [foreign, other, stranger] {
            actor
                .handle_control(ControlMessage::RotateRetire(wrong))
                .await
                .expect_err("a RETIRE that is not for this attempt");
        }
        assert_eq!(old_closed.load(Ordering::SeqCst), ticked);

        // A repeat changes nothing either.
        for _ in 0..2 {
            actor
                .handle_control(ControlMessage::RotateRetire(retire.clone()))
                .await
                .expect("the late RETIRE is accepted");
        }
        assert!(old_closed.load(Ordering::SeqCst));
        assert!(actor.retiring.is_none());
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
        assert!(drain_control_messages(&mut control).is_empty());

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
            .expect("the forced COMPLETE");
        assert_eq!(actor.rotation.phase(), RotationPhase::Active);
        assert_eq!(actor.active.key, active);
        assert!(actor.streams.contains_key(&1), "the stream is kept");
    }
}

/// The exit still holds a deferred RETIRE at the deadline, whether or not
/// the old writer has caught up by then.
#[tokio::test]
async fn a_retire_deferred_past_the_deadline_keeps_the_session() {
    for debt in [Debt::Ack, Debt::Barrier] {
        for settled in [false, true] {
            let mut f = deferred_retire(debt).await;
            if settled {
                f.settle(debt).await;
            }
            cross_overlap_deadline_and_grace(&mut f.actor);
            f.tick().await;
            assert!(f.old_closed.load(Ordering::SeqCst), "{debt:?} {settled}");
            assert!(f.actor.pending_retire.is_none());
            let sent = drain_control_messages(&mut f.control);
            assert!(
                !sent
                    .iter()
                    .any(|message| matches!(message, ControlMessage::RotateRetired(_))),
                "an owner refuses a RETIRED after the deadline: {sent:?}"
            );
            f.complete(String::new(), true).await;
        }
    }
}

/// The deadline passes while the exit closes the old connection.
#[tokio::test]
async fn a_deadline_crossed_by_the_close_keeps_the_session() {
    let (mut actor, attempt, _active, _closed, _old_task, _candidate, mut control) =
        retiring_connector_actor().await;
    let deadline_ms = actor.now_ms() + 500;
    open_journal(&mut actor, &attempt, deadline_ms);
    let _ = drain_control_messages(&mut control);
    // The old writer needs longer than the time that is left.
    let (tx, mut commands) = mpsc::channel(4);
    let until_past = actor.rotation_started + Duration::from_millis(deadline_ms + 20);
    let slow_writer = tokio::spawn(async move {
        while let Some(command) = commands.recv().await {
            if let CarrierCommand::Close(reply) = command {
                tokio::time::sleep_until(until_past.into()).await;
                let _ = reply.send(());
                break;
            }
        }
    });
    actor.retiring.as_mut().expect("the old connection").tx = tx;
    let retire = RotateRetire {
        message_id: "retire".to_owned(),
        reply_to: actor.phase_ids.local_committed.clone().expect("COMMITTED"),
        attempt,
        snapshot_id: "snapshot".to_owned(),
    };
    assert!(actor.now_ms() < deadline_ms, "RETIRE is read in time");
    actor
        .handle_control(ControlMessage::RotateRetire(retire))
        .await
        .expect("the session is kept");
    slow_writer.await.expect("the old writer ends");
    assert!(actor.retiring.is_none());
    assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
    assert!(drain_control_messages(&mut control).is_empty());
}

/// Begin a recovery after the loss of `lost`, and exchange both closure
/// records. The owner names `expected` in its own.
async fn agree_on_closures(
    actor: &mut M2Actor,
    control: &mut mpsc::Receiver<crate::QueuedMessage>,
    lost: &CarrierKey,
    expected: &[String],
) {
    let successor = CarrierKey::new(lost.generation + 2, "handover-end-successor");
    c274_begin_recovery(actor, lost, &successor).await;
    let closed = drain_control_messages(control)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RecoveryClosed(closed) => Some(closed),
            _ => None,
        })
        .expect("RECOVERY_CLOSED");
    assert_eq!(closed.closed_connection_ids, expected);
    let mut owner = RecoveryClosed {
        message_id: "owner-recovery-closed".to_owned(),
        closed_connection_ids: expected.to_vec(),
        ..closed
    };
    owner.closure_digest = owner
        .closure_digest_for(RecoverySide::Relay)
        .expect("digest");
    actor
        .handle_control(ControlMessage::RecoveryClosed(owner))
        .await
        .expect("both sides name the same connections");
    let _receiver = c274_finish_recovery(actor, &successor).await;
    assert_eq!(actor.admission, Admission::Open);
}

/// The owner loses the old connection after the exit has answered ABORT. It
/// then never sends its final ABORTED, and its recovery names both
/// connections of the attempt (task row M6-C857).
#[tokio::test]
async fn a_loss_during_an_abort_can_recover() {
    for candidate_closed_first in [false, true] {
        for exit_saw_the_loss in [false, true] {
            let (mut actor, active, active_receiver, mut control) =
                test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
            let (attempt, candidate, candidate_receiver) =
                c274_prepare_rotation(&mut actor, "aborted").await;
            drop((active_receiver, candidate_receiver));
            // Recovery counts a connection as open while it has a task.
            actor.active.writer = Some(tokio::spawn(async {}));
            if candidate_closed_first {
                actor
                    .mark_carrier_closed(&candidate, true, true)
                    .await
                    .expect("the candidate's close waits for ABORT");
            }
            let _ = abort(&mut actor, &mut control, &attempt).await;
            assert_eq!(actor.rotation.phase(), RotationPhase::Aborting);
            if exit_saw_the_loss {
                actor
                    .mark_carrier_closed(&active, true, true)
                    .await
                    .expect("the loss is recorded");
            }
            let mut both = [
                active.connection_id.clone(),
                candidate.connection_id.clone(),
            ];
            both.sort();
            agree_on_closures(&mut actor, &mut control, &active, &both).await;
        }
    }
}

/// Once the final ABORTED is read, the candidate belongs to no recovery.
#[tokio::test]
async fn a_loss_after_an_abort_names_only_the_old_connection() {
    let (mut actor, active, active_receiver, mut control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (attempt, _candidate, candidate_receiver) =
        c274_prepare_rotation(&mut actor, "aborted").await;
    drop((active_receiver, candidate_receiver));
    // Recovery counts a connection as open while it has a task.
    actor.active.writer = Some(tokio::spawn(async {}));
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
    assert!(actor.pending_candidate_close.is_none());
    let old = [active.connection_id.clone()];
    agree_on_closures(&mut actor, &mut control, &active, &old).await;
}
