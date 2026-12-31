//! Deterministic regressions for the owner's bounded admission hold across a
//! data-rotation freeze (task row M3-15; owner decision 2026-09-25).
//!
//! Each scenario drives the real actor handlers through [`FreezeFixture`]:
//! a new OPEN that lands between QUIESCE and COMMITTED is held, never
//! refused as a fault, and leaves the hold exactly once with an explicit
//! outcome. The hold deadline is passed as an explicit instant, so nothing
//! here waits on the wall clock.
//!
//! **Witnesses.** Before the hold existed the relay answered every one of
//! these OPENs synchronously with `RelayError::OwnerNotReady`, so each test
//! below that asserts "held" (an empty receiver) is red on that code, and the
//! bound, cap, cancellation, abort, recovery, session-loss and shutdown tests
//! additionally assert counters that did not exist.

use std::time::Duration as StdDuration;

use tokio::time::Instant;

use tokio::sync::{mpsc, oneshot};
use tunnel_protocol::rotation::RotationPhase;

use super::super::freeze_hold::{
    self, HeldKind, HeldOpen, MAX_HELD_PER_DEVICE, MAX_HELD_PER_TENANT, MAX_HELD_TOTAL, MAX_HOLD,
};
use super::super::{Command, DeviceScope, DispatchRequest, EchoOutcome};
use super::{FreezeFixture, Observed, STREAM_ID, drain_data, sequenced};
use crate::HttpOpenProfile;
use crate::actor::{
    ConsumerStreamRegistration, HttpAdmission, HttpOpening, RelayError, Reservations,
    StreamAdmissionReply,
};
use crate::runtime::RotationFreezeHoldSnapshot;
use tunnel_protocol::{ControlMessage, FrameKind, HttpWindow};

pub(super) type Admission = oneshot::Receiver<Result<ConsumerStreamRegistration, RelayError>>;

impl FreezeFixture {
    /// One new consumer stream OPEN through the real admission path.
    pub(super) fn open(&mut self) -> Admission {
        let (response, receiver) = oneshot::channel();
        self.actor.open_echo_stream(
            self.consumer.clone(),
            self.device_id,
            self.service_id,
            self.grant.clone(),
            self.consumer_expires_at,
            response,
        );
        receiver
    }

    fn hold(&self) -> RotationFreezeHoldSnapshot {
        self.actor.freeze_hold.snapshot()
    }

    /// OPENs the relay queued since the last call, counting those drained by
    /// the phase helpers.
    fn opens_sent(&mut self) -> usize {
        let _ = self.drain_control();
        std::mem::take(&mut self.opens_drained)
    }

    /// QUIESCE through COMMITTED, asserting that nothing held was dispatched
    /// before COMMITTED.
    async fn commit_rotation(&mut self) {
        assert!(self.complete_barrier().is_empty());
        self.connector_frozen(0).await;
        self.connector_drained().await;
        assert_eq!(self.phase(), RotationPhase::Committing);
        self.connector_committed().await;
    }
}

fn assert_waiting(receiver: &mut Admission, label: &str) {
    match receiver.try_recv() {
        Err(oneshot::error::TryRecvError::Empty) => {}
        Ok(Ok(registration)) => panic!(
            "{label}: an OPEN during a freeze must be held, but stream {} was admitted",
            registration.stream_id
        ),
        Ok(Err(error)) => panic!("{label}: an OPEN during a freeze must be held, got {error}"),
        Err(oneshot::error::TryRecvError::Closed) => {
            panic!("{label}: the held OPEN was dropped without an answer")
        }
    }
}

fn admitted(receiver: &mut Admission, label: &str) -> u64 {
    match receiver.try_recv() {
        Ok(Ok(registration)) => registration.stream_id,
        Ok(Err(error)) => panic!("{label}: expected admission, got {error}"),
        Err(error) => panic!("{label}: expected an answer, got {error:?}"),
    }
}

fn refused(receiver: &mut Admission, label: &str) -> RelayError {
    match receiver.try_recv() {
        Ok(Err(error)) => error,
        Ok(Ok(registration)) => panic!(
            "{label}: expected a refusal, got admitted stream {}",
            registration.stream_id
        ),
        Err(error) => panic!("{label}: expected an answer, got {error:?}"),
    }
}

/// Every held OPEN leaves the hold through exactly one counter.
fn assert_partition(hold: RotationFreezeHoldSnapshot) {
    assert_eq!(
        hold.held,
        hold.currently_held
            + hold.released_on_commit
            + hold.released_on_abort
            + hold.released_on_recovery
            + hold.refused_after_bound
            + hold.cancelled
            + hold.released_on_session_loss
            + hold.refused_on_revocation,
        "every held OPEN leaves the hold exactly once: {hold:?}"
    );
}

#[test]
fn hold_bound_is_derived_from_the_handshake_budget_and_the_waiting_deadlines() {
    let operation = StdDuration::from_secs(30);
    // The relay default handshake budget (10 s) is capped at 1.5 s.
    assert_eq!(freeze_hold::hold_bound(10_000, &[operation]), MAX_HOLD);
    assert_eq!(MAX_HOLD, StdDuration::from_millis(1_500));
    // A tighter negotiated handshake budget wins.
    assert_eq!(
        freeze_hold::hold_bound(1_000, &[operation]),
        StdDuration::from_secs(1)
    );
    // Half the operation timeout, so the ingress admission deadline cannot
    // fire first and turn `not_dispatched` into `unknown`.
    assert_eq!(
        freeze_hold::hold_bound(10_000, &[StdDuration::from_secs(2)]),
        StdDuration::from_secs(1)
    );
    // Half the peer idle timeout on a cluster relay, for the ingress's wait
    // on the owner's response head.
    assert_eq!(
        freeze_hold::hold_bound(10_000, &[operation, StdDuration::from_secs(2)]),
        StdDuration::from_secs(1)
    );
    assert_eq!(
        freeze_hold::hold_bound(10_000, &[operation, StdDuration::from_secs(60)]),
        MAX_HOLD
    );
    // Half the filesystem client's handshake budget (the descriptor's
    // `requestTimeoutSeconds`), for an fs upgrade.
    assert_eq!(
        freeze_hold::hold_bound(10_000, &[operation, StdDuration::from_secs(2)]),
        StdDuration::from_secs(1)
    );
    let fs_budget =
        StdDuration::from_secs(tunnel_fs_core::default_limits().request_timeout_seconds());
    assert!(freeze_hold::hold_bound(10_000, &[operation, fs_budget]) <= fs_budget / 2);
    assert_eq!(freeze_hold::per_device_cap(64), MAX_HELD_PER_DEVICE);
    assert_eq!(freeze_hold::per_device_cap(3), 3);
    assert_eq!(freeze_hold::per_device_cap(0), 1);
}

#[tokio::test]
async fn writer_barrier_wake_keeps_opens_in_order_until_commit_without_a_tick() {
    use super::{ControlOutbound, Direction, DrainProof, RotateCommitted, StreamAck, wire};

    async fn next_control(rx: &mut mpsc::Receiver<ControlOutbound>) -> ControlMessage {
        let Some(ControlOutbound::Text(mut queued)) = tokio::time::timeout(MAX_HOLD, rx.recv())
            .await
            .expect("the actor made progress without a tick")
        else {
            panic!("control closed during handover")
        };
        let message = wire::parse_control(queued.as_bytes()).expect("control message");
        queued.release();
        message
    }

    // Drive the real mailbox including the post-command settlement of
    // held OPENs. There is no maintenance task to poll a missed barrier.
    let mut fixture = FreezeFixture::new("hold-wake", false);
    fixture.quiesce();
    let mut first = fixture.open();
    let mut second = fixture.open();
    fixture.send_connector_fence(&[(STREAM_ID, 0)]).await;
    fixture.signal_barrier();
    let commands = fixture.actor.command_tx.clone();
    let running = tokio::spawn(fixture.actor.run());
    let control = &mut fixture.control_rx;
    let ControlMessage::RotateFrozen(frozen) = next_control(control).await else {
        panic!("expected the relay fence");
    };
    assert_eq!(frozen.snapshot.entries.len(), 1);
    assert!(matches!(
        next_control(control).await,
        ControlMessage::RotateDrained(_)
    ));
    assert_waiting(&mut first, "after the writer wake");
    assert_waiting(&mut second, "after the writer wake");
    let proof = DrainProof::new(
        fixture.snapshot_id.clone(),
        frozen.snapshot.digest().expect("relay fence digest"),
        Direction::RelayToConnector,
        vec![StreamAck::new(STREAM_ID, 0)],
    );
    commands
        .send(Command::InboundControl {
            key: fixture.key.clone(),
            message: Box::new(wire::rotate_drained(
                &frozen.message_id,
                fixture.attempt.clone(),
                proof,
            )),
        })
        .await
        .unwrap();
    let ControlMessage::RotateCommit(commit) = next_control(control).await else {
        panic!("expected commit");
    };
    assert_waiting(&mut first, "commit in flight");
    assert_waiting(&mut second, "commit in flight");
    commands
        .send(Command::InboundControl {
            key: fixture.key,
            message: Box::new(ControlMessage::RotateCommitted(RotateCommitted {
                message_id: super::CONNECTOR_COMMITTED_ID.to_owned(),
                reply_to: commit.message_id,
                attempt: fixture.attempt,
                snapshot_id: fixture.snapshot_id,
            })),
        })
        .await
        .unwrap();
    let (response, received) = oneshot::channel();
    commands.send(Command::Snapshot { response }).await.unwrap();
    let snapshot = tokio::time::timeout(MAX_HOLD, received)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.rotation_freeze_hold.released_on_commit, 2);
    assert_eq!(snapshot.rotation_freeze_hold.currently_held, 0);
    assert_eq!(admitted(&mut first, "first"), STREAM_ID + 1);
    assert_eq!(admitted(&mut second, "second"), STREAM_ID + 2);
    let (shutdown, stopped) = oneshot::channel();
    commands.send(Command::Shutdown(shutdown)).await.unwrap();
    stopped.await.unwrap();
    running.await.unwrap();
}

#[tokio::test]
async fn an_open_during_a_freeze_is_admitted_after_commit() {
    let mut fixture = FreezeFixture::new("hold-commit", false);
    fixture.quiesce();
    // A record written while the writer is frozen, held for the new carrier.
    let _frozen = fixture.write(b"frozen-before-commit");

    let mut receiver = fixture.open();
    assert_waiting(&mut receiver, "quiescing");
    assert_eq!(
        fixture.opens_sent(),
        0,
        "a held OPEN never reaches the device during the freeze"
    );
    assert_eq!(fixture.session().streams.len(), 1);
    assert_eq!(fixture.hold().currently_held, 1);

    // The roster fixed at QUIESCE is untouched by the held OPEN.
    assert!(fixture.complete_barrier().is_empty());
    assert_eq!(
        fixture
            .relay_fence()
            .entries
            .iter()
            .map(|entry| entry.stream_id)
            .collect::<Vec<_>>(),
        vec![STREAM_ID]
    );
    fixture.connector_frozen(0).await;
    assert_waiting(&mut receiver, "draining");
    fixture.connector_drained().await;
    assert_waiting(&mut receiver, "committing");
    assert_eq!(fixture.opens_sent(), 0);
    fixture.connector_committed().await;

    // COMMITTED admits it, with no consumer-visible error.
    assert_eq!(admitted(&mut receiver, "after commit"), STREAM_ID + 1);
    assert_eq!(fixture.opens_sent(), 1, "exactly one OPEN, after COMMITTED");
    // Order: the frozen record was flushed onto the new carrier, in sequence,
    // before the held OPEN was admitted.
    assert_eq!(
        sequenced(&drain_data(&mut fixture.candidate_rx)),
        vec![(FrameKind::Data, 1, fixture.attempt.new_generation)]
    );
    assert_eq!(
        fixture.hold().released_with_deferred_writes,
        0,
        "the held OPEN was released only after the frozen writes were flushed"
    );
    assert_eq!(fixture.session().streams.len(), 2);
    let hold = fixture.hold();
    assert_eq!(hold.held, 1);
    assert_eq!(hold.released_on_commit, 1);
    assert_eq!(hold.admitted_after_hold, 1);
    assert_eq!(hold.currently_held, 0);
    assert_eq!(hold.refused_after_bound, 0);
    assert_partition(hold);
}

#[tokio::test]
async fn an_open_held_past_the_bound_is_refused_with_rotation_freeze() {
    let mut fixture = FreezeFixture::new("hold-bound", false);
    fixture.quiesce();
    let mut receiver = fixture.open();
    assert_waiting(&mut receiver, "held");

    // Inside the bound nothing changes.
    fixture
        .actor
        .service_held_opens(Instant::now() + MAX_HOLD / 2);
    assert_waiting(&mut receiver, "inside the bound");

    // Past the bound the freeze is still on, so the answer is the distinct
    // scheduled-freeze refusal, not the owner-not-ready fault refusal.
    fixture
        .actor
        .service_held_opens(Instant::now() + MAX_HOLD + StdDuration::from_millis(1));
    assert!(matches!(
        refused(&mut receiver, "past the bound"),
        RelayError::RotationFreeze
    ));
    let hold = fixture.hold();
    assert_eq!(hold.refused_after_bound, 1);
    assert_eq!(hold.currently_held, 0);
    assert!(hold.max_hold_wait_ms >= MAX_HOLD.as_millis() as u64);
    assert_partition(hold);

    // The refused OPEN is never dispatched later.
    fixture.commit_rotation().await;
    assert_eq!(fixture.opens_sent(), 0);
    assert_eq!(fixture.hold().admitted_after_hold, 0);
}

#[tokio::test]
async fn the_hold_cap_is_enforced_per_device() {
    let mut fixture = FreezeFixture::new("hold-cap", false);
    let cap = freeze_hold::per_device_cap(fixture.actor.options.limits.max_streams_per_device);
    assert_eq!(cap, MAX_HELD_PER_DEVICE);
    fixture.quiesce();

    let mut held: Vec<Admission> = (0..cap).map(|_| fixture.open()).collect();
    for (index, receiver) in held.iter_mut().enumerate() {
        assert_waiting(receiver, &format!("held {index}"));
    }
    let mut over = fixture.open();
    assert!(
        matches!(
            refused(&mut over, "over the cap"),
            RelayError::RotationFreeze
        ),
        "an OPEN over the cap is refused at once with the scheduled-freeze reason"
    );
    let hold = fixture.hold();
    assert_eq!(hold.held, cap as u64);
    assert_eq!(hold.currently_held, cap as u64);
    assert_eq!(hold.refused_hold_full, 1);

    fixture.commit_rotation().await;
    let mut stream_ids: Vec<u64> = held
        .iter_mut()
        .enumerate()
        .map(|(index, receiver)| admitted(receiver, &format!("held {index}")))
        .collect();
    let arrival_order = stream_ids.clone();
    stream_ids.sort_unstable();
    assert_eq!(arrival_order, stream_ids, "held OPENs are admitted FIFO");
    assert_eq!(fixture.opens_sent(), cap);
    let hold = fixture.hold();
    assert_eq!(hold.admitted_after_hold, cap as u64);
    assert_partition(hold);
}

#[tokio::test]
async fn a_consumer_cancelling_during_the_hold_dispatches_nothing() {
    let mut fixture = FreezeFixture::new("hold-cancel", false);
    fixture.quiesce();
    let receiver = fixture.open();
    let mut sibling = fixture.open();
    drop(receiver);

    fixture.commit_rotation().await;
    assert_eq!(admitted(&mut sibling, "sibling"), STREAM_ID + 1);
    assert_eq!(
        fixture.opens_sent(),
        1,
        "only the sibling's OPEN reaches the device"
    );
    let hold = fixture.hold();
    assert_eq!(hold.cancelled, 1);
    assert_eq!(hold.admitted_after_hold, 1);
    assert_partition(hold);
}

#[tokio::test]
async fn an_abort_during_the_hold_admits_on_the_resumed_old_carrier() {
    let mut fixture = FreezeFixture::new("hold-abort", false);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    let _frozen = fixture.write(b"frozen-before-abort");
    let mut receiver = fixture.open();
    let abort_message_id = fixture.abort_by_candidate_loss().await;
    // Still frozen while the abort completes.
    assert_waiting(&mut receiver, "aborting");
    let mut during_abort = fixture.open();
    assert_waiting(&mut during_abort, "opened while aborting");
    assert_eq!(fixture.opens_sent(), 0);

    fixture.connector_aborted(&abort_message_id).await;
    assert_eq!(admitted(&mut receiver, "after abort"), STREAM_ID + 1);
    assert_eq!(admitted(&mut during_abort, "after abort"), STREAM_ID + 2);
    assert_eq!(fixture.opens_sent(), 2);
    // Order: the frozen record resumed on the old carrier, in sequence, before
    // the held OPENs were admitted.
    let old = drain_data(&mut fixture.old_rx);
    assert_eq!(
        sequenced(&old),
        vec![(FrameKind::Data, 1, fixture.attempt.old_generation)]
    );
    assert!(!old.iter().any(|item| matches!(item, Observed::Close)));
    let hold = fixture.hold();
    assert_eq!(hold.released_with_deferred_writes, 0);
    assert_eq!(hold.released_on_abort, 2);
    assert_eq!(hold.released_on_commit, 0);
    assert_eq!(hold.admitted_after_hold, 2);
    assert_partition(hold);
}

#[tokio::test]
async fn recovery_during_the_hold_releases_with_the_fault_refusal() {
    let mut fixture = FreezeFixture::new("hold-recovery", false);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    let mut receiver = fixture.open();
    assert_waiting(&mut receiver, "draining");

    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;
    assert_eq!(fixture.phase(), RotationPhase::Recovering);
    // The actor settles held OPENs after every command.
    fixture.actor.service_held_opens(Instant::now());
    assert!(
        matches!(
            refused(&mut receiver, "recovery"),
            RelayError::OwnerNotReady
        ),
        "recovery is a fault state: the held OPEN gets the existing fault refusal"
    );
    assert_eq!(fixture.opens_sent(), 0);
    let hold = fixture.hold();
    assert_eq!(hold.released_on_recovery, 1);
    assert_eq!(hold.released_on_abort, 0);
    assert_eq!(hold.admitted_after_hold, 0);
    assert_partition(hold);

    // A new OPEN during recovery is not held: the fault refusal is unchanged.
    let mut late = fixture.open();
    assert!(matches!(
        refused(&mut late, "opened during recovery"),
        RelayError::OwnerNotReady
    ));
    assert_eq!(fixture.hold().held, 1);
}

#[tokio::test]
async fn session_loss_during_the_hold_releases_with_the_fault_refusal() {
    let mut fixture = FreezeFixture::new("hold-session-loss", false);
    fixture.quiesce();
    let mut receiver = fixture.open();
    assert_waiting(&mut receiver, "held");
    let mut echo = fixture.echo(b"held-echo").await;
    echo_waiting(&mut echo, "held");

    let key = fixture.key.clone();
    fixture
        .actor
        .close_session(&key, super::super::CONTROL_CLOSED_REASON)
        .await;
    assert!(
        matches!(
            refused(&mut receiver, "session loss"),
            RelayError::DeviceOffline
        ),
        "M6-C147: the device has no session left, so a held stream OPEN is \
         answered as ordinary admission answers an offline device, as a held \
         echo is"
    );
    match echo.try_recv() {
        Ok(EchoOutcome::Failure { code, execution }) => {
            assert_eq!(code, "DEVICE_OFFLINE");
            assert_eq!(execution, "not_dispatched");
        }
        other => panic!("expected the held echo's offline refusal, got {other:?}"),
    }
    let hold = fixture.actor.freeze_hold.snapshot();
    assert_eq!(hold.released_on_session_loss, 2);
    assert_partition(hold);
}

#[tokio::test]
async fn relay_shutdown_during_the_hold_releases_every_held_open() {
    let mut fixture = FreezeFixture::new("hold-shutdown", false);
    fixture.quiesce();
    let mut first = fixture.open();
    let mut second = fixture.open();

    fixture.actor.close_all().await;
    for (label, receiver) in [("first", &mut first), ("second", &mut second)] {
        assert!(
            matches!(refused(receiver, label), RelayError::DeviceOffline),
            "M6-C147: {label}: shutdown closed every session first"
        );
    }
    let hold = fixture.actor.freeze_hold.snapshot();
    assert_eq!(hold.released_on_session_loss, 2);
    assert_eq!(hold.currently_held, 0);
    assert_partition(hold);
}

#[tokio::test]
async fn owner_not_ready_fault_states_are_still_refused_at_once() {
    // No active carrier: a fault state, never held.
    let mut fixture = FreezeFixture::new("hold-fault", false);
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .active_carrier = None;
    let mut receiver = fixture.open();
    assert!(matches!(
        refused(&mut receiver, "no active carrier"),
        RelayError::OwnerNotReady
    ));
    assert_eq!(fixture.hold(), RotationFreezeHoldSnapshot::default());
}

// ---- the unary echo -------------------------------------------------------

impl FreezeFixture {
    /// One finite unary echo through the real dispatch path.
    async fn echo(&mut self, body: &[u8]) -> oneshot::Receiver<EchoOutcome> {
        let (response, receiver) = oneshot::channel();
        self.actor
            .dispatch_echo(DispatchRequest {
                consumer: self.consumer.clone(),
                device_id: self.device_id,
                service_id: self.service_id,
                grant: self.grant.clone(),
                body: body.to_vec(),
                consumer_expires_at: self.consumer_expires_at,
                response,
            })
            .await;
        receiver
    }

    /// Every unary echo OPEN the relay queued since the last drain.
    fn echo_opens(&mut self) -> Vec<u64> {
        self.drain_control()
            .into_iter()
            .filter_map(|message| match message {
                ControlMessage::Open(open) if open.operation == "echo" => Some(open.stream_id),
                _ => None,
            })
            .collect()
    }
}

fn echo_waiting(receiver: &mut oneshot::Receiver<EchoOutcome>, label: &str) {
    assert!(
        matches!(
            receiver.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ),
        "{label}: the unary echo must be held, not answered"
    );
}

#[tokio::test]
async fn announced_data_loss_refuses_new_open_even_before_the_writer_closes() {
    let mut fixture = FreezeFixture::new("admit-closing", false);
    let session = &fixture.actor.sessions[&fixture.key.scope()];
    let next = session.next_stream_id;
    let charge = session.queue_budget.used();
    let writer = session.active_carrier.as_ref().expect("active");
    writer
        .disconnecting
        .store(true, std::sync::atomic::Ordering::Release);
    assert!(!writer.tx.is_closed());
    for closed in [false, true] {
        if closed {
            fixture.old_rx.close();
        }
        let mut unary = fixture.echo(b"new call").await;
        let mut stream = fixture.open();
        assert!(matches!(
            unary.try_recv(),
            Ok(EchoOutcome::Failure {
                code: "DEVICE_OFFLINE",
                execution: "not_dispatched"
            })
        ));
        assert!(matches!(
            refused(&mut stream, "closing"),
            RelayError::OwnerNotReady
        ));
        assert_eq!(fixture.opens_sent(), 0);
        let session = &fixture.actor.sessions[&fixture.key.scope()];
        assert_eq!(session.next_stream_id, next);
        assert_eq!(session.queue_budget.used(), charge);
        assert_eq!(fixture.hold(), RotationFreezeHoldSnapshot::default());
    }
}

#[tokio::test]
async fn a_unary_echo_during_a_freeze_is_held_then_dispatched_after_commit() {
    let mut fixture = FreezeFixture::new("hold-echo-commit", false);
    fixture.quiesce();
    let mut receiver = fixture.echo(b"held-echo").await;
    echo_waiting(&mut receiver, "quiescing");
    assert!(
        fixture.echo_opens().is_empty(),
        "nothing reaches the device"
    );
    assert!(fixture.session().pending.is_empty(), "not in the roster");
    assert_eq!(fixture.hold().currently_held, 1);

    // Before the hold, a unary echo in a freeze was refused at once
    // (`RESOURCE_EXHAUSTED`); now it is dispatched after COMMITTED.
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    echo_waiting(&mut receiver, "committing");
    let before_commit = fixture.echo_opens();
    assert!(before_commit.is_empty());
    // `connector_committed` drains control itself, so the OPEN is observed
    // through the pending table and the counters.
    fixture.connector_committed().await;
    echo_waiting(&mut receiver, "dispatched, awaiting the device's answer");
    assert_eq!(fixture.session().pending.len(), 1, "dispatched once");
    let hold = fixture.hold();
    assert_eq!(hold.released_on_commit, 1);
    assert_eq!(hold.admitted_after_hold, 1);
    assert_partition(hold);
}

#[tokio::test]
async fn a_unary_echo_held_past_the_bound_is_refused_with_rotation_freeze() {
    let mut fixture = FreezeFixture::new("hold-echo-bound", false);
    fixture.quiesce();
    let mut receiver = fixture.echo(b"held-echo").await;
    echo_waiting(&mut receiver, "held");
    fixture
        .actor
        .service_held_opens(Instant::now() + MAX_HOLD + StdDuration::from_millis(1));
    match receiver.try_recv() {
        Ok(EchoOutcome::Failure { code, execution }) => {
            assert_eq!(code, "ROTATION_FREEZE");
            assert_eq!(execution, "not_dispatched");
        }
        other => panic!("expected the rotation-freeze refusal, got {other:?}"),
    }
    fixture.commit_rotation().await;
    assert!(fixture.session().pending.is_empty(), "never dispatched");
    assert_eq!(fixture.hold().refused_after_bound, 1);
}

#[tokio::test(start_paused = true)]
async fn removing_expired_and_cancelled_opens_preserves_fifo_and_budget() {
    let mut fixture = FreezeFixture::new("hold-mixed", false);
    fixture.quiesce();
    let mut first = fixture.open();
    let mut expired = Vec::new();
    let mut held = synthetic_held(&fixture, &mut expired);
    held.deadline = Instant::now();
    assert!(
        fixture
            .actor
            .freeze_hold
            .try_hold(fixture.key.scope(), held, MAX_HELD_PER_DEVICE)
            .is_none()
    );
    let cancelled = fixture.open();
    let mut last = fixture.open();
    drop(cancelled);
    fixture.actor.service_held_opens(Instant::now());
    assert!(matches!(
        expired[0].try_recv(),
        Ok(EchoOutcome::Failure {
            code: freeze_hold::ROTATION_FREEZE_ECHO_CODE,
            execution: "not_dispatched"
        })
    ));
    let hold = fixture.hold();
    assert_eq!(hold.currently_held, 2);
    assert_eq!(hold.cancelled, 1);
    assert_eq!(hold.refused_after_bound, 1);
    assert_waiting(&mut first, "first still held");
    assert_waiting(&mut last, "last still held");
    fixture.commit_rotation().await;
    assert_eq!(admitted(&mut first, "first"), STREAM_ID + 1);
    assert_eq!(admitted(&mut last, "last"), STREAM_ID + 2);
    assert_eq!(fixture.hold().currently_held, 0);
    assert_eq!(fixture.hold().admitted_after_hold, 2);
    assert_partition(fixture.hold());
}

#[tokio::test]
async fn a_unary_echo_cancelled_during_the_hold_dispatches_nothing() {
    let mut fixture = FreezeFixture::new("hold-echo-cancel", false);
    fixture.quiesce();
    let receiver = fixture.echo(b"held-echo").await;
    drop(receiver);
    fixture.commit_rotation().await;
    assert!(
        fixture.session().pending.is_empty(),
        "no echo was dispatched"
    );
    let hold = fixture.hold();
    assert_eq!(hold.cancelled, 1);
    assert_eq!(hold.admitted_after_hold, 0);
    assert_partition(hold);
}

// ---- successor session, caps and the real run loop -------------------------

#[tokio::test]
async fn a_successor_session_never_inherits_a_held_open() {
    let mut fixture = FreezeFixture::new("hold-successor", false);
    fixture.quiesce();
    let mut receiver = fixture.open();
    assert_waiting(&mut receiver, "held");

    // The same device reconnects: a successor session with a new key, not
    // frozen, takes the scope without the predecessor having been closed
    // through `close_session`.
    {
        let session = fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .expect("fixture session");
        std::sync::Arc::make_mut(&mut session.key).session_id = "hold-successor-next".to_owned();
        session.rotation = None;
    }
    fixture.actor.service_held_opens(Instant::now());
    assert!(
        matches!(
            refused(&mut receiver, "successor"),
            RelayError::OwnerNotReady
        ),
        "a held OPEN belongs to its session and is refused, not admitted on the successor; \
         the device is connected, so the refusal stays the retryable owner-not-ready one \
         and not DEVICE_OFFLINE (M6-C147)"
    );
    assert_eq!(fixture.opens_sent(), 0);
    let hold = fixture.hold();
    assert_eq!(hold.released_on_session_loss, 1);
    assert_eq!(hold.admitted_after_hold, 0);
}

/// A held unary echo for an arbitrary scope, for the pure cap tests.
fn synthetic_held(
    fixture: &FreezeFixture,
    receivers: &mut Vec<oneshot::Receiver<EchoOutcome>>,
) -> HeldOpen {
    let (response, receiver) = oneshot::channel();
    receivers.push(receiver);
    let now = Instant::now();
    HeldOpen {
        busy_proxy: false,
        key: fixture.key.clone(),
        kind: HeldKind::Echo(DispatchRequest {
            consumer: fixture.consumer.clone(),
            device_id: fixture.device_id,
            service_id: fixture.service_id,
            grant: fixture.grant.clone(),
            body: Vec::new(),
            consumer_expires_at: fixture.consumer_expires_at,
            response,
        }),
        held_at: now,
        deadline: now + MAX_HOLD,
    }
}

fn scope(tenant: u128, device: u128) -> DeviceScope {
    DeviceScope {
        tenant_id: uuid::Uuid::from_u128(tenant),
        device_id: uuid::Uuid::from_u128(device),
    }
}

type HttpAdmissionReply = oneshot::Receiver<Result<HttpAdmission, RelayError>>;

#[derive(Clone, Copy, Debug)]
enum SelectedHttp {
    Legacy,
    NoReservations,
    SmallerWindow,
    StandardPool,
    Bulk,
    Small,
}

/// Install the result of negotiation, including the window agreed by both peers.
fn configure_http_session(
    fixture: &mut FreezeFixture,
    profile: HttpOpenProfile,
    configured: usize,
    selection: SelectedHttp,
) {
    use SelectedHttp::*;
    let selected = match selection {
        Legacy => HttpWindow::Standard,
        SmallerWindow => HttpWindow::KiB512,
        _ => HttpWindow::MiB1,
    };
    let large_pool = !matches!(selection, Legacy | StandardPool);
    let reservations = !matches!(selection, Legacy | NoReservations);
    let large_profile = matches!(selection, Small);
    fixture.actor.options.limits.http_open_profile = profile;
    fixture.actor.options.limits.max_streams_per_device = configured;
    let mut features = Vec::new();
    if let Some(feature) = selected.feature() {
        features.push(tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned());
        features.push(feature.to_owned());
    }
    if large_pool {
        features.push(tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE.to_owned());
    }
    if large_profile {
        features.push(tunnel_protocol::http_open::PROFILE_256_FEATURE.to_owned());
    }
    let session = fixture
        .actor
        .session_mut(&fixture.key)
        .expect("fixture session");
    session.http_windows = super::super::http_stream::HttpWindows::negotiate_configured_with_pool(
        &session.queue_budget,
        &features,
        selected,
        large_pool,
        large_profile,
    );
    session.http_openings = Reservations::negotiated_profile(reservations, large_profile);
}

fn hold_http_request(
    fixture: &mut FreezeFixture,
    opening: HttpOpening,
    request_id: Option<&str>,
) -> (freeze_hold::Admission, HttpAdmissionReply) {
    let (response, receiver) = oneshot::channel();
    let result = fixture.actor.hold_request(
        fixture.key.scope(),
        fixture.key.clone(),
        10_000,
        HeldKind::Stream {
            consumer: fixture.consumer.clone(),
            device_id: fixture.device_id,
            service_id: fixture.service_id,
            context: fixture.grant.clone().into(),
            consumer_expires_at: fixture.consumer_expires_at,
            request_id: request_id.map(str::to_owned),
            response: StreamAdmissionReply::Http {
                response,
                opening,
                allow_body_zstd: false,
            },
        },
        None,
    );
    (result, receiver)
}

/// A request held during a rotation freeze is opened later, from the hold.
/// It keeps the caller's permission, and a service that did not opt in stays
/// without the marker.
#[tokio::test]
async fn a_request_held_during_a_freeze_keeps_its_body_zstd_permission() {
    for allow in [true, false] {
        let mut fixture = FreezeFixture::new("hold-zstd", false);
        fixture.grant.permissions.operations =
            std::collections::BTreeSet::from([crate::HTTP_FORWARD_OPERATION.to_owned()]);
        let key = fixture.key.clone();
        fixture.actor.session_mut(&key).unwrap().http_body_zstd = true;
        fixture.quiesce();
        let (response, mut receiver) = oneshot::channel();
        fixture.actor.open_consumer_stream(
            fixture.consumer.clone(),
            fixture.device_id,
            fixture.service_id,
            fixture.grant.clone(),
            fixture.consumer_expires_at,
            None,
            StreamAdmissionReply::Http {
                response,
                opening: HttpOpening::Proxy,
                allow_body_zstd: allow,
            },
        );
        assert!(receiver.try_recv().is_err(), "held during the freeze");
        assert_eq!(fixture.hold().currently_held, 1);
        assert!(fixture.complete_barrier().is_empty());
        fixture.connector_frozen(0).await;
        fixture.connector_drained().await;
        // Not `connector_committed`: it discards the OPEN this test reads.
        let committed = tunnel_protocol::rotation_control::RotateCommitted {
            message_id: super::CONNECTOR_COMMITTED_ID.to_owned(),
            reply_to: fixture.commit_message_id.clone(),
            attempt: fixture.attempt.clone(),
            snapshot_id: fixture.snapshot_id.clone(),
        };
        fixture.actor.handle_rotate_committed(&key, committed).await;
        let Ok(Ok(HttpAdmission::Admitted(registration))) = receiver.try_recv() else {
            panic!("COMMITTED releases the hold");
        };
        let open = fixture
            .drain_control()
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::Open(open) => Some(open),
                _ => None,
            })
            .expect("the released OPEN");
        assert_eq!(registration.body_zstd, allow);
        assert_eq!(
            open.metadata
                .get(tunnel_protocol::HTTP_BODY_ZSTD_KEY)
                .map(String::as_str),
            allow.then_some("v1")
        );
    }
}

#[tokio::test]
async fn negotiated_http_hold_caps_cover_profiles_routes_fallbacks_and_limits() {
    use crate::HttpOpenProfile::{Small256, Standard};
    use HttpOpening::{BodylessRead, FixedPost, Ordinary, Proxy};
    use SelectedHttp::*;
    let forwarded = Some("forwarded");
    for (profile, configured, selected, opening, request_id, cap) in [
        (Standard, 64, Bulk, BodylessRead, None, 64),
        (Standard, 64, Bulk, Proxy, None, 64),
        (Standard, 3, Bulk, Proxy, None, 3),
        (Standard, 12, Bulk, Proxy, None, 12),
        (Standard, 128, Bulk, Proxy, None, 64),
        (Standard, 64, Bulk, Ordinary, None, 8),
        (Standard, 64, Bulk, BodylessRead, forwarded, 8),
        (Standard, 64, NoReservations, BodylessRead, None, 8),
        (Standard, 64, SmallerWindow, BodylessRead, None, 8),
        (Standard, 64, StandardPool, Proxy, None, 8),
        (Small256, 256, Legacy, Proxy, None, 8),
        (Small256, 256, Bulk, BodylessRead, None, 8),
        (Small256, 256, Small, Ordinary, None, 8),
        (Small256, 256, Small, BodylessRead, forwarded, 8),
        (Small256, 256, Small, BodylessRead, None, 256),
        (Small256, 256, Small, FixedPost(1024), None, 256),
        (Small256, 256, Small, Proxy, None, 256),
    ] {
        let mut fixture = FreezeFixture::new("hold-busy", false);
        configure_http_session(&mut fixture, profile, configured, selected);
        fixture.quiesce();
        let mut replies = Vec::with_capacity(cap);
        for _ in 0..cap {
            let (result, receiver) = hold_http_request(&mut fixture, opening, request_id);
            assert!(
                matches!(result, freeze_hold::Admission::Held),
                "{profile:?} {configured} {selected:?} {opening:?} {request_id:?}"
            );
            replies.push(receiver);
        }
        let (_, mut excess) = hold_http_request(&mut fixture, opening, request_id);
        assert!(matches!(
            excess.try_recv(),
            Ok(Err(RelayError::RotationFreeze))
        ));
        assert_eq!(fixture.hold().currently_held, cap as u64);
        assert_eq!(fixture.hold().refused_hold_full, 1);
        assert_eq!(fixture.opens_sent(), 0);

        replies.remove(0);
        fixture.actor.service_held_opens(Instant::now());
        assert_eq!(fixture.hold().cancelled, 1);
        assert_eq!(
            fixture.actor.freeze_hold.refuse_revoked(
                &fixture.key,
                fixture.service_id,
                fixture.consumer.principal_id,
                Instant::now()
            ),
            cap as u64 - 1
        );
        for mut receiver in replies {
            assert!(matches!(
                receiver.try_recv(),
                Ok(Err(RelayError::Forbidden))
            ));
        }
        assert_eq!(fixture.hold().currently_held, 0);
        assert!(fixture.actor.freeze_hold.is_empty());
        assert_eq!(fixture.opens_sent(), 0);
    }
}

#[tokio::test]
async fn busy_holds_are_tenant_bounded_and_leave_room_for_legacy_callers() {
    let fixture = FreezeFixture::new("separate-holds", false);
    let mut hold = freeze_hold::FreezeHold::default();
    let mut replies = Vec::new();
    let mut enqueue = |tenant, device, busy_proxy, device_cap| {
        let mut held = synthetic_held(&fixture, &mut replies);
        held.busy_proxy = busy_proxy;
        hold.try_hold(scope(tenant, device), held, device_cap)
            .is_none()
    };
    // A Bulk-64 exit and a small-256 exit share the same tenant budget.
    for _ in 0..64 {
        assert!(enqueue(1, 0, true, 64));
    }
    assert!(!enqueue(1, 0, true, 64), "Bulk-64 device limit");
    for _ in 0..192 {
        assert!(enqueue(1, 1, true, crate::HTTP_OPEN_SMALL_256_STREAMS));
    }
    assert!(
        !enqueue(1, 2, true, crate::HTTP_OPEN_SMALL_256_STREAMS),
        "tenant limit"
    );
    for _ in 0..crate::HTTP_OPEN_SMALL_256_STREAMS {
        assert!(enqueue(2, 1, true, crate::HTTP_OPEN_SMALL_256_STREAMS));
    }
    assert!(
        !enqueue(3, 1, true, crate::HTTP_OPEN_SMALL_256_STREAMS),
        "global limit"
    );
    for _ in 0..MAX_HELD_PER_DEVICE {
        assert!(enqueue(1, 1, false, MAX_HELD_PER_DEVICE));
    }
    assert!(!enqueue(1, 1, false, MAX_HELD_PER_DEVICE));
    assert_eq!(
        hold.snapshot().currently_held,
        512 + MAX_HELD_PER_DEVICE as u64
    );
}

#[tokio::test]
async fn the_hold_cap_is_enforced_per_tenant() {
    let fixture = FreezeFixture::new("hold-tenant-cap", false);
    let mut hold = freeze_hold::FreezeHold::default();
    let mut receivers = Vec::new();
    let devices = MAX_HELD_PER_TENANT / MAX_HELD_PER_DEVICE;
    for device in 0..devices {
        for _ in 0..MAX_HELD_PER_DEVICE {
            assert!(
                hold.try_hold(
                    scope(1, device as u128),
                    synthetic_held(&fixture, &mut receivers),
                    MAX_HELD_PER_DEVICE,
                )
                .is_none()
            );
        }
    }
    // The tenant is full although this device has held nothing.
    assert!(
        hold.try_hold(
            scope(1, 999),
            synthetic_held(&fixture, &mut receivers),
            MAX_HELD_PER_DEVICE
        )
        .is_some(),
        "a tenant's {MAX_HELD_PER_TENANT} held requests fill its cap"
    );
    // Another tenant is unaffected.
    assert!(
        hold.try_hold(
            scope(2, 0),
            synthetic_held(&fixture, &mut receivers),
            MAX_HELD_PER_DEVICE
        )
        .is_none()
    );
    let snapshot = hold.snapshot();
    assert_eq!(snapshot.held, MAX_HELD_PER_TENANT as u64 + 1);
    assert_eq!(snapshot.refused_hold_full, 1);
}

#[tokio::test]
async fn the_hold_cap_is_enforced_per_relay() {
    let fixture = FreezeFixture::new("hold-relay-cap", false);
    let mut hold = freeze_hold::FreezeHold::default();
    let mut receivers = Vec::new();
    // One request per tenant, so neither the device nor the tenant cap binds.
    for tenant in 0..MAX_HELD_TOTAL {
        assert!(
            hold.try_hold(
                scope(10_000 + tenant as u128, 1),
                synthetic_held(&fixture, &mut receivers),
                MAX_HELD_PER_DEVICE,
            )
            .is_none()
        );
    }
    assert!(
        hold.try_hold(
            scope(99_999, 1),
            synthetic_held(&fixture, &mut receivers),
            MAX_HELD_PER_DEVICE
        )
        .is_some(),
        "the relay holds at most {MAX_HELD_TOTAL} requests"
    );
    let snapshot = hold.snapshot();
    assert_eq!(snapshot.currently_held, MAX_HELD_TOTAL as u64);
    assert_eq!(snapshot.refused_hold_full, 1);
}

/// The real actor loop answers a held OPEN at its deadline with no further
/// command: only the `sleep_until_hold_deadline` branch can wake it.
#[tokio::test(start_paused = true)]
async fn the_run_loop_refuses_a_held_open_at_its_deadline_without_a_command() {
    let mut fixture = FreezeFixture::new("hold-run-loop", false);
    fixture.quiesce();
    let receiver = fixture.open();
    let commands: mpsc::Sender<Command> = fixture.actor.command_tx.clone();
    let FreezeFixture {
        actor, control_rx, ..
    } = fixture;
    let started = Instant::now();
    let running = tokio::spawn(actor.run());
    let answer = tokio::time::timeout(MAX_HOLD * 4, receiver)
        .await
        .expect("the run loop answers the held OPEN on its own")
        .expect("the held OPEN is answered, not dropped");
    assert!(matches!(answer, Err(RelayError::RotationFreeze)));
    assert!(Instant::now() - started >= MAX_HOLD, "not before the bound");
    let (response, snapshot) = oneshot::channel();
    commands
        .send(Command::Snapshot { response })
        .await
        .expect("the actor is still running");
    let snapshot = snapshot.await.expect("snapshot");
    assert_eq!(snapshot.rotation_freeze_hold.refused_after_bound, 1);
    running.abort();
    drop(control_rx);
}

/// M3-16, review of #173: a consumer whose grant is revoked while its
/// request is held across a freeze is refused `not_dispatched` at once, and
/// the request is not admitted after COMMITTED with the stale grant.  Before
/// the fix the watch ended only device-side sessions and the held OPEN was
/// admitted on commit.
#[tokio::test]
async fn a_request_held_across_a_freeze_is_refused_when_its_grant_is_revoked() {
    let mut fixture = FreezeFixture::new("hold-revoked", false);
    fixture.quiesce();
    let mut receiver = fixture.open();
    assert_waiting(&mut receiver, "quiescing");
    let key = fixture.key.clone();
    fixture.actor.watch_principal(
        key.clone(),
        fixture.consumer.clone(),
        fixture.service_id,
        fixture.grant.tenant_id,
    );
    fixture.actor.finish_principal_watch(
        &key,
        fixture.service_id,
        fixture.consumer.principal_id,
        Ok(false),
    );
    assert!(matches!(
        refused(&mut receiver, "revoked while held"),
        RelayError::Forbidden
    ));
    fixture.commit_rotation().await;
    assert_eq!(fixture.opens_sent(), 0, "nothing reaches the device");
    let hold = fixture.hold();
    assert_eq!(hold.refused_on_revocation, 1);
    assert_eq!(hold.admitted_after_hold, 0);
    assert_partition(hold);
}
