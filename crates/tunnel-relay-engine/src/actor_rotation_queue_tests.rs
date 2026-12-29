//! A rotation message that the control queue refuses is sent later, once.
//!
//! Each test fills the real control queue at the moment the relay wants to
//! send one message, empties it and runs the maintenance tick.

use tokio::sync::mpsc;
use tunnel_protocol::rotation::RotationPhase;
use tunnel_protocol::rotation_control::{
    FenceSnapshot, ResumeDirectionState, ResumeStage, Resumed, RotateFrozen, RotateRetired,
    StreamFence,
};
use tunnel_protocol::{ControlMessage, Direction, Frame, FrameKind};

use super::super::stream_identity_tests::connector_recovery_closed;
use super::super::{
    CarrierKey, ControlOutbound, DataCarrier, DataOutbound, RotationStart, monotonic_millis,
    queue_control,
};
use super::{
    CONNECTOR_ABORTED_ID, CONNECTOR_COMMITTED_ID, CONNECTOR_FROZEN_ID, CONNECTOR_RETIRED_ID,
    FreezeFixture, STREAM_ID, drain_data, sequenced, wire,
};

/// Take every free place in the control queue except `free`.
fn fill_control(fixture: &FreezeFixture, free: usize) -> usize {
    let session = fixture.session();
    let mut fillers = 0;
    while session.control_tx.capacity() > free {
        queue_control(&session.control_tx, &session.queue_budget, "{}".to_owned())
            .expect("a free place");
        fillers += 1;
    }
    assert!(fillers > 0);
    fillers
}

/// Read the fillers, as a writer that is slow and then catches up.
fn read_fillers(fixture: &mut FreezeFixture, fillers: usize) {
    for _ in 0..fillers {
        let Ok(ControlOutbound::Text(mut queued)) = fixture.control_rx.try_recv() else {
            panic!("a filler is queued");
        };
        assert_eq!(queued.as_bytes(), b"{}");
        queued.release();
    }
}

fn names(messages: &[ControlMessage]) -> Vec<&'static str> {
    messages
        .iter()
        .map(|message| match message {
            ControlMessage::RotateFrozen(_) => "FROZEN",
            ControlMessage::RotateDrained(_) => "DRAINED",
            ControlMessage::RotateCommit(_) => "COMMIT",
            ControlMessage::RotateRetire(_) => "RETIRE",
            ControlMessage::RotateComplete(_) => "COMPLETE",
            ControlMessage::RotateAbort(_) => "ABORT",
            ControlMessage::RotateAborted(_) => "ABORTED",
            ControlMessage::Open(_) => "OPEN",
            ControlMessage::RecoveryBegin(_) => "RECOVERY_BEGIN",
            ControlMessage::RecoveryClosed(_) => "RECOVERY_CLOSED",
            ControlMessage::RotatePrepare(_) => "PREPARE",
            ControlMessage::Resume(resume) => match resume.stage {
                ResumeStage::Snapshot => "SNAPSHOT",
                ResumeStage::Ready => "READY",
            },
            ControlMessage::Rejected(_) => "session closed",
            other => panic!("unexpected control message: {other:?}"),
        })
        .collect()
}

/// The next tick sends exactly `expected`, and the one after it nothing.
async fn tick_sends_once(fixture: &mut FreezeFixture, expected: &[&str]) -> Vec<ControlMessage> {
    assert_eq!(names(&fixture.drain_control()), Vec::<&str>::new());
    fixture.actor.tick().await;
    let sent = fixture.drain_control();
    assert_eq!(names(&sent), expected);
    fixture.actor.tick().await;
    assert_eq!(names(&fixture.drain_control()), Vec::<&str>::new());
    sent
}

/// Both fences are recorded, and the relay's FROZEN and DRAINED are out.
async fn draining(label: &str) -> FreezeFixture {
    let mut fixture = FreezeFixture::new(label, false);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    fixture
}

/// Both proofs are recorded, but the queue had no place for COMMIT.
async fn refused_commit(label: &str) -> (FreezeFixture, usize) {
    let mut fixture = draining(label).await;
    let fillers = fill_control(&fixture, 0);
    fixture.send_connector_drain_proof().await;
    assert_eq!(fixture.phase(), RotationPhase::Committing);
    (fixture, fillers)
}

async fn committing(label: &str) -> FreezeFixture {
    let mut fixture = draining(label).await;
    fixture.connector_drained().await;
    fixture
}

#[tokio::test]
async fn a_refused_commit_is_sent_once_by_the_tick() {
    let (mut fixture, fillers) = refused_commit("queue-commit").await;
    // A tick that still finds the queue full changes nothing.
    fixture.actor.tick().await;
    let refused = fixture.rotation_status().commit_sent;

    read_fillers(&mut fixture, fillers);
    let sent = tick_sends_once(&mut fixture, &["COMMIT"]).await;
    let ControlMessage::RotateCommit(commit) = &sent[0] else {
        unreachable!("checked by name");
    };
    assert!(!refused, "a refused COMMIT is not recorded as sent");
    assert!(fixture.rotation_status().commit_sent);
    assert_eq!(fixture.rotation().commit_message_id, commit.message_id);

    // The rotation then ends as usual.
    fixture.commit_message_id = commit.message_id.clone();
    fixture.connector_committed().await;
    fixture.retire_old_carrier().await;
}

#[tokio::test]
async fn a_commit_refused_by_the_byte_budget_is_sent_once_by_the_tick() {
    let mut fixture = draining("queue-commit-budget").await;
    let budget = fixture.session().queue_budget.clone();
    let mut held = 0;
    while budget.reserve_control(1) {
        held += 1;
    }
    fixture.send_connector_drain_proof().await;
    assert_eq!(fixture.phase(), RotationPhase::Committing);
    assert!(!fixture.rotation_status().commit_sent);
    budget.release(held);
    tick_sends_once(&mut fixture, &["COMMIT"]).await;
}

/// A candidate lost while COMMIT is decided ends the session, sent or not.
/// Above all a COMMIT the tick has sent is never followed by an ABORT.
#[tokio::test]
async fn losing_the_candidate_after_a_refused_or_retried_commit_never_aborts() {
    for retried in [false, true] {
        let (mut fixture, fillers) = refused_commit("queue-commit-uncertain").await;
        read_fillers(&mut fixture, fillers);
        if retried {
            fixture.actor.tick().await;
        }
        assert_eq!(fixture.rotation_status().commit_sent, retried);
        fixture
            .actor
            .disconnect_data(fixture.candidate_carrier.clone())
            .await;
        assert!(!fixture.session_alive());
        let mut sent = Vec::new();
        while let Ok(item) = fixture.control_rx.try_recv() {
            if let ControlOutbound::Text(mut queued) = item {
                sent.push(wire::parse_control(queued.as_bytes()).expect("control message"));
                queued.release();
            }
        }
        let expected: &[&str] = if retried {
            &["COMMIT", "session closed"]
        } else {
            &["session closed"]
        };
        assert_eq!(names(&sent), expected);
    }
}

/// The journal holds only what was sent, so a repeated request gets the same
/// replies again and no others.
#[tokio::test]
async fn a_refused_frozen_is_sent_once_and_replayed_once() {
    let mut fixture = FreezeFixture::new("queue-frozen", false);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    let key = fixture.key.clone();
    let connector_frozen = ControlMessage::RotateFrozen(RotateFrozen {
        message_id: CONNECTOR_FROZEN_ID.to_owned(),
        reply_to: fixture.quiesce_message_id.clone(),
        attempt: fixture.attempt.clone(),
        snapshot: FenceSnapshot::new(
            fixture.snapshot_id.clone(),
            vec![StreamFence::new(STREAM_ID, Direction::ConnectorToRelay, 0)],
        ),
    });
    let fillers = fill_control(&fixture, 0);
    fixture
        .actor
        .inbound_control(key.clone(), connector_frozen.clone())
        .await;
    for _ in 0..3 {
        fixture.actor.tick().await;
    }
    assert!(fixture.rotation().frozen_message_id.is_empty());
    read_fillers(&mut fixture, fillers);
    let sent = tick_sends_once(&mut fixture, &["FROZEN", "DRAINED"]).await;

    fixture.actor.inbound_control(key, connector_frozen).await;
    assert_eq!(fixture.drain_control(), sent);
}

/// COMMIT must not overtake a DRAINED that was refused.
#[tokio::test]
async fn a_refused_drained_is_sent_once_and_before_commit() {
    let mut fixture = FreezeFixture::new("queue-drained", false);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    let fillers = fill_control(&fixture, 1);
    fixture.send_connector_fence(&[(STREAM_ID, 0)]).await;
    fixture.relay_frozen_message_id = fixture.rotation().frozen_message_id.clone();
    assert!(!fixture.relay_frozen_message_id.is_empty());
    assert_eq!(fixture.rotation_status().drain_proofs, [false, false]);
    fixture.send_connector_drain_proof().await;
    assert_eq!(fixture.phase(), RotationPhase::Draining);

    read_fillers(&mut fixture, fillers);
    assert_eq!(names(&fixture.drain_control()), ["FROZEN"]);
    tick_sends_once(&mut fixture, &["DRAINED", "COMMIT"]).await;
}

#[tokio::test]
async fn a_refused_retire_does_not_hold_the_switch_and_is_sent_once() {
    let mut fixture = committing("queue-retire").await;
    let fillers = fill_control(&fixture, 0);
    fixture.send_connector_committed().await;
    assert_eq!(fixture.phase(), RotationPhase::Retiring);
    assert_eq!(fixture.session().generation, fixture.attempt.new_generation);
    assert!(fixture.rotation().retire_message_id.is_empty());

    read_fillers(&mut fixture, fillers);
    let sent = tick_sends_once(&mut fixture, &["RETIRE"]).await;
    let ControlMessage::RotateRetire(retire) = &sent[0] else {
        unreachable!("checked by name");
    };
    assert_eq!(retire.reply_to, CONNECTOR_COMMITTED_ID);
    fixture.retire_message_id = retire.message_id.clone();
    fixture.retire_old_carrier().await;
}

#[tokio::test]
async fn a_refused_complete_is_sent_once_and_holds_back_the_next_rotation() {
    let mut fixture = committing("queue-complete").await;
    fixture.connector_committed().await;
    let fillers = fill_control(&fixture, 0);
    fixture.connector_retired().await;
    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;
    assert_eq!(fixture.phase(), RotationPhase::Active);
    assert_eq!(fixture.session().rotations_completed, 0);

    // The exit has not heard that this attempt ended.
    read_fillers(&mut fixture, fillers);
    let key = fixture.key.clone();
    let now_ms = monotonic_millis();
    assert!(matches!(
        fixture
            .actor
            .start_rotation_local_at(&key, None, "timer", now_ms),
        RotationStart::Rejected
    ));
    tick_sends_once(&mut fixture, &["COMPLETE"]).await;
    assert_eq!(fixture.session().rotations_completed, 1);
    assert!(matches!(
        fixture
            .actor
            .start_rotation_local_at(&key, None, "timer", now_ms),
        RotationStart::Started(_)
    ));
}

#[tokio::test]
async fn a_refused_final_aborted_is_sent_once() {
    let mut fixture = FreezeFixture::new("queue-aborted", false);
    let abort = fixture.abort_by_candidate_loss().await;
    let fillers = fill_control(&fixture, 0);
    fixture.send_connector_aborted(&abort).await;
    assert_eq!(fixture.phase(), RotationPhase::Active);
    read_fillers(&mut fixture, fillers);
    tick_sends_once(&mut fixture, &["ABORTED"]).await;
    assert!(fixture.rotation().attempt.is_none());
}

/// The active connection is lost while the end of the attempt is owed. The
/// exit still counts the attempt's other connection as open, so it must read
/// that message before RECOVERY_BEGIN, on the same queue.
async fn recovery_waits_for(
    mut fixture: FreezeFixture,
    fillers: usize,
    active: CarrierKey,
    end: &str,
) {
    let lost = active.connection_id.clone();
    fixture.actor.disconnect_data(active).await;
    assert!(fixture.session_alive());
    assert_eq!(fixture.phase(), RotationPhase::Recovering);
    // Room for the recovery messages alone is not enough.
    read_fillers(&mut fixture, 2);
    fixture.actor.tick().await;
    read_fillers(&mut fixture, fillers - 2);
    let sent = tick_sends_once(&mut fixture, &[end, "RECOVERY_BEGIN", "RECOVERY_CLOSED"]).await;
    match &sent[0] {
        ControlMessage::RotateComplete(complete) => {
            assert_eq!(complete.attempt, fixture.attempt);
            assert_eq!(complete.reply_to, CONNECTOR_RETIRED_ID);
            assert!(!complete.forced);
            assert_eq!(fixture.session().rotations_completed, 1);
        }
        ControlMessage::RotateAborted(aborted) => {
            assert_eq!(aborted.attempt, fixture.attempt);
            assert_eq!(aborted.reply_to, CONNECTOR_ABORTED_ID);
            assert_eq!(fixture.session().rotations_completed, 0);
        }
        other => panic!("unexpected end of the attempt: {other:?}"),
    }
    let ControlMessage::RecoveryClosed(closed) = &sent[2] else {
        unreachable!("checked by name");
    };
    assert_eq!(closed.closed_connection_ids, [lost]);
    assert!(fixture.session_alive());
}

#[tokio::test]
async fn an_owed_complete_is_sent_before_recovery_begins() {
    let mut fixture = committing("queue-complete-loss").await;
    fixture.connector_committed().await;
    let fillers = fill_control(&fixture, 0);
    fixture.connector_retired().await;
    let old = fixture.old_carrier.clone();
    fixture.actor.disconnect_data(old).await;
    assert_eq!(fixture.phase(), RotationPhase::Active);
    let active = fixture.candidate_carrier.clone();
    recovery_waits_for(fixture, fillers, active, "COMPLETE").await;
}

#[tokio::test]
async fn an_owed_final_aborted_is_sent_before_recovery_begins() {
    let mut fixture = FreezeFixture::new("queue-aborted-loss", false);
    let abort = fixture.abort_by_candidate_loss().await;
    let fillers = fill_control(&fixture, 0);
    fixture.send_connector_aborted(&abort).await;
    assert_eq!(fixture.phase(), RotationPhase::Active);
    let active = fixture.old_carrier.clone();
    recovery_waits_for(fixture, fillers, active, "ABORTED").await;
}

/// The exit is frozen until it reads the owner's ABORTED, so nothing that it
/// would refuse may go out before it.
#[tokio::test]
async fn an_owed_final_aborted_keeps_writes_and_opens_held() {
    let mut fixture = FreezeFixture::new("queue-aborted-held", false);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    let _held = fixture.write(b"held");
    let mut before = fixture.open();
    let abort = fixture.abort_by_candidate_loss().await;
    let fillers = fill_control(&fixture, 0);
    fixture.send_connector_aborted(&abort).await;
    assert_eq!(fixture.phase(), RotationPhase::Active);

    // The writer frees a place, and any command runs before the next tick.
    read_fillers(&mut fixture, 1);
    let key = fixture.key.clone();
    let mut after = fixture.open();
    fixture.actor.flush_frozen_writes(&key);
    fixture
        .actor
        .service_held_opens(tokio::time::Instant::now());
    assert!(before.try_recv().is_err(), "the held OPEN waits");
    assert!(after.try_recv().is_err(), "a new OPEN waits too");
    assert!(drain_data(&mut fixture.old_rx).is_empty());

    read_fillers(&mut fixture, fillers - 1);
    tick_sends_once(&mut fixture, &["ABORTED", "OPEN", "OPEN"]).await;
    assert!(before.try_recv().expect("an answer").is_ok());
    assert!(after.try_recv().expect("an answer").is_ok());
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        [(FrameKind::Data, 1, fixture.attempt.old_generation)]
    );
}

/// The exit gives up at the attempt's deadline, so the owner does too.
#[tokio::test]
async fn an_owed_final_aborted_ends_the_session_at_the_deadline() {
    let mut fixture = FreezeFixture::new("queue-aborted-deadline", false);
    let abort = fixture.abort_by_candidate_loss().await;
    fill_control(&fixture, 0);
    fixture.send_connector_aborted(&abort).await;
    let deadline_ms = fixture.rotation().attempt_deadline_ms.expect("deadline");
    let key = fixture.key.clone();
    let mut poll = |now_ms| {
        fixture
            .actor
            .poll_recovery_and_rotation_deadline_at(&key, now_ms)
    };
    assert_eq!(poll(deadline_ms - 1), None);
    assert_eq!(poll(deadline_ms), Some("ROTATION_DEADLINE_EXPIRED"));
}

fn refusals(fixture: &FreezeFixture) -> u64 {
    fixture
        .session()
        .queue_budget
        .pressure()
        .control_refusals
        .load(std::sync::atomic::Ordering::Acquire)
}

/// A busy exit sends thousands of frames each second. A message that the full
/// queue refused is not built, counted and logged again for each of them.
#[tokio::test]
async fn inbound_frames_do_not_retry_a_refused_message_in_a_full_queue() {
    let mut fixture = committing("queue-retire-frames").await;
    let fillers = fill_control(&fixture, 0);
    let before = refusals(&fixture);
    fixture.send_connector_committed().await;
    assert!(fixture.rotation().retire_message_id.is_empty());
    assert_eq!(refusals(&fixture), before + 1);

    let ack = Frame::ack(1, fixture.attempt.new_generation, STREAM_ID, 0)
        .encode()
        .expect("ACK encodes");
    let carrier = fixture.candidate_carrier.clone();
    for _ in 0..100 {
        fixture
            .actor
            .inbound_data(carrier.clone(), ack.clone())
            .await;
    }
    fixture.actor.tick().await;
    assert!(fixture.session_alive());
    assert_eq!(refusals(&fixture), before + 1, "refused and counted once");

    // With a free place, the next frame sends it. It need not wait for a tick.
    read_fillers(&mut fixture, fillers);
    fixture.actor.inbound_data(carrier, ack).await;
    assert_eq!(names(&fixture.drain_control()), ["RETIRE"]);
}

/// An owner whose RETIRE is out and whose attempt's deadline has passed, and
/// the exit's RETIRED for it. Each connection is closed on the exit's side.
async fn past_the_deadline(label: &str) -> (FreezeFixture, RotateRetired) {
    let mut fixture = FreezeFixture::with_overlap(label, false, Some(1_500));
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    let deadline_ms = fixture.overlap_deadline_ms();
    while monotonic_millis() < deadline_ms {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let retired = RotateRetired {
        message_id: CONNECTOR_RETIRED_ID.to_owned(),
        reply_to: fixture.retire_message_id.clone(),
        attempt: fixture.attempt.clone(),
        snapshot_id: fixture.snapshot_id.clone(),
        closed_connection_id: fixture.attempt.old_connection_id.clone(),
    };
    (fixture, retired)
}

/// A RETIRED that crosses the attempt's deadline is still the exit's
/// evidence. The attempt then ends at once and not after the grace.
#[tokio::test]
async fn a_retired_read_past_the_deadline_ends_the_attempt() {
    for ticked in [false, true] {
        let (mut fixture, retired) = past_the_deadline("late-retired").await;
        if ticked {
            fixture.actor.tick().await;
            assert_eq!(fixture.phase(), RotationPhase::Retiring);
        }
        let key = fixture.key.clone();
        fixture
            .actor
            .inbound_control(key, ControlMessage::RotateRetired(retired))
            .await;
        assert!(fixture.session_alive(), "ticked: {ticked}");
        fixture.actor.tick().await;
        let sent = fixture.drain_control();
        assert_eq!(names(&sent), ["COMPLETE"]);
        let ControlMessage::RotateComplete(complete) = &sent[0] else {
            unreachable!("checked by name");
        };
        assert!(complete.forced);
        assert_eq!(complete.reply_to, CONNECTOR_RETIRED_ID);
        assert_eq!(fixture.phase(), RotationPhase::Active);
        assert_eq!(fixture.session().rotations_completed, 1);
        assert_eq!(fixture.session().generation, fixture.attempt.new_generation);
    }
}

/// Only the answer to this attempt's RETIRE is taken late.
#[tokio::test]
async fn a_late_retired_for_another_retire_still_ends_the_session() {
    let (mut fixture, mut retired) = past_the_deadline("late-foreign-retired").await;
    retired.reply_to = "another-retire".to_owned();
    let key = fixture.key.clone();
    fixture
        .actor
        .inbound_control(key, ControlMessage::RotateRetired(retired))
        .await;
    assert!(!fixture.session_alive());
}

/// An owner that has lost its only data connection, with one DATA frame not
/// yet acknowledged, and has sent RECOVERY_BEGIN and RECOVERY_CLOSED.
async fn recovering(label: &str) -> FreezeFixture {
    let mut fixture = FreezeFixture::new(label, false);
    let _write = fixture.write(b"before the loss");
    fixture.quiesce();
    let _ = fixture.complete_barrier();
    let old = fixture.old_carrier.clone();
    fixture.actor.disconnect_data(old).await;
    assert_eq!(fixture.phase(), RotationPhase::Recovering);
    assert!(names(&fixture.drain_control()).ends_with(&["RECOVERY_BEGIN", "RECOVERY_CLOSED"]));
    fixture
}

/// The exit's candidate for the recovery attaches.
fn attach_recovery_candidate(fixture: &mut FreezeFixture) -> mpsc::Receiver<DataOutbound> {
    let session = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("session");
    let rotation = session.rotation.as_mut().expect("rotation");
    let attempt = rotation.attempt.clone().expect("attempt");
    let (tx, rx) = mpsc::channel(16);
    let context = CarrierKey {
        session: fixture.key.clone(),
        generation: attempt.new_generation,
        connection_id: attempt.new_connection_id,
    }
    .context();
    rotation
        .state
        .reserve_recovery_socket(monotonic_millis())
        .expect("a socket");
    rotation
        .recovery
        .as_mut()
        .expect("recovery")
        .progress
        .attach_candidate_for_test();
    rotation.candidate = Some(DataCarrier {
        context,
        tx,
        disconnecting: Default::default(),
    });
    rx
}

/// The exit's answers to the SNAPSHOT pair: it has received all DATA.
async fn answer_snapshots(fixture: &mut FreezeFixture, snapshots: &[ControlMessage]) {
    for (index, message) in snapshots.iter().enumerate() {
        let ControlMessage::Resume(resume) = message else {
            panic!("a SNAPSHOT: {message:?}");
        };
        let entries = resume
            .entries
            .iter()
            .map(|entry| ResumeDirectionState {
                stream_id: entry.stream_id,
                last_emitted: entry.recv_contiguous,
                peer_acked: entry.recv_contiguous,
                recv_contiguous: entry.last_emitted,
                delivered_contiguous: entry.last_emitted,
                sent_bytes: entry.received_bytes,
                received_bytes: entry.sent_bytes,
                send_credit: entry.receive_credit,
                receive_credit: entry.send_credit,
                ..Default::default()
            })
            .collect();
        let key = fixture.key.clone();
        fixture
            .actor
            .inbound_control(
                key,
                ControlMessage::Resumed(Resumed {
                    message_id: format!("resumed-{index}"),
                    reply_to: resume.message_id.clone(),
                    attempt: resume.attempt.clone(),
                    snapshot_id: resume.snapshot_id.clone(),
                    stage: ResumeStage::Snapshot,
                    direction: resume.direction,
                    entries,
                    replay: Vec::new(),
                }),
            )
            .await;
    }
}

/// The recovery PREPARE waits for a place, also when the exit repeats its
/// RECOVERY_CLOSED, and its ticket is made once.
#[tokio::test]
async fn a_refused_recovery_prepare_is_sent_once_by_the_tick() {
    let mut fixture = recovering("queue-recovery-prepare").await;
    let closed = connector_recovery_closed(&fixture.actor, &fixture.key);
    let tickets = fixture.actor.tickets.len();
    let fillers = fill_control(&fixture, 0);
    for _ in 0..2 {
        let key = fixture.key.clone();
        fixture
            .actor
            .inbound_control(key, ControlMessage::RecoveryClosed(closed.clone()))
            .await;
        fixture.actor.tick().await;
    }
    assert_eq!(fixture.actor.tickets.len(), tickets);

    read_fillers(&mut fixture, fillers);
    let sent = tick_sends_once(&mut fixture, &["PREPARE"]).await;
    let ControlMessage::RotatePrepare(prepare) = &sent[0] else {
        unreachable!("checked by name");
    };
    assert_eq!(prepare.reply_to, closed.message_id);
    assert!(
        fixture
            .actor
            .tickets
            .contains_key(&prepare.attachment_ticket)
    );
    assert_eq!(fixture.rotation().prepare_message_id, prepare.message_id);

    // A repeat now gets the same PREPARE.
    let key = fixture.key.clone();
    fixture
        .actor
        .inbound_control(key, ControlMessage::RecoveryClosed(closed))
        .await;
    assert_eq!(fixture.drain_control(), sent);
}

/// One free place is not enough for a pair, so nothing of it goes out.
#[tokio::test]
async fn a_refused_snapshot_pair_is_sent_once_by_the_tick() {
    for free in [0, 1] {
        let mut fixture = recovering("queue-recovery-snapshot").await;
        let _candidate = attach_recovery_candidate(&mut fixture);
        let fillers = fill_control(&fixture, free);
        let key = fixture.key.clone();
        fixture.actor.start_recovery_snapshots(&key);
        fixture.actor.tick().await;
        read_fillers(&mut fixture, fillers);
        let sent = tick_sends_once(&mut fixture, &["SNAPSHOT", "SNAPSHOT"]).await;
        answer_snapshots(&mut fixture, &sent).await;
        assert_eq!(names(&fixture.drain_control()), ["READY", "READY"]);
    }
}

#[tokio::test]
async fn a_refused_ready_pair_is_sent_once_by_the_tick() {
    for free in [0, 1] {
        let mut fixture = recovering("queue-recovery-ready").await;
        let _candidate = attach_recovery_candidate(&mut fixture);
        let key = fixture.key.clone();
        fixture.actor.start_recovery_snapshots(&key);
        let snapshots = fixture.drain_control();
        let fillers = fill_control(&fixture, free);
        answer_snapshots(&mut fixture, &snapshots).await;
        assert!(fixture.session_alive(), "free places: {free}");
        // A repeated answer and a full tick change nothing.
        answer_snapshots(&mut fixture, &snapshots).await;
        fixture.actor.tick().await;
        assert!(fixture.session_alive());

        read_fillers(&mut fixture, fillers);
        let sent = tick_sends_once(&mut fixture, &["READY", "READY"]).await;
        let recovery = fixture.rotation().recovery.as_ref().expect("recovery");
        assert!(recovery.progress.ready_sent());
        for (index, message) in sent.iter().enumerate() {
            assert_eq!(
                recovery.ready_message_ids[index].as_deref(),
                Some(message.message_id())
            );
        }
    }
}

#[tokio::test]
async fn a_ready_pair_refused_by_the_byte_budget_is_sent_once_by_the_tick() {
    let mut fixture = recovering("queue-recovery-ready-budget").await;
    let _candidate = attach_recovery_candidate(&mut fixture);
    let key = fixture.key.clone();
    fixture.actor.start_recovery_snapshots(&key);
    let snapshots = fixture.drain_control();
    let budget = fixture.session().queue_budget.clone();
    let mut held = 0;
    while budget.reserve_control(1) {
        held += 1;
    }
    answer_snapshots(&mut fixture, &snapshots).await;
    assert!(fixture.session_alive());
    budget.release(held);
    tick_sends_once(&mut fixture, &["READY", "READY"]).await;
}
