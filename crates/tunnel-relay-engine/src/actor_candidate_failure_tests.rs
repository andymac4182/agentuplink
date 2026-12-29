//! `ROTATE_CANDIDATE_FAILED` through the real actor handlers (task rows
//! E1-41, E1-51).  The decision table itself is proven beside it in
//! `actor_candidate_failure.rs`; these show what the actor does with each
//! decision, on a session whose scheduled rotation is `Preparing` with no
//! candidate attached.

use tokio::sync::mpsc::error::TryRecvError;
use tunnel_protocol::ControlMessage;
use tunnel_protocol::rotation::RotationPhase;
use tunnel_protocol::rotation_control::{
    RotateAbort, RotateAborted, RotateCandidateFailed, RotateWarm, RotationAttemptIdentity,
};

use super::stream_identity_tests::{
    actor_with_a_preparing_rotation, actor_with_a_preparing_rotation_within, test_recovery_runtime,
};
use super::{
    CandidateFailureReports, ControlOutbound, ControlRegistration, RelayActor, SessionKey,
};

/// Long enough that nothing here can be the handshake deadline's doing.
const HANDSHAKE_MS: u64 = 1_500;

async fn negotiated(
    session: &str,
) -> (
    RelayActor,
    ControlRegistration,
    SessionKey,
    RotationAttemptIdentity,
) {
    let (mut actor, registration, key, _data_rx, _started) =
        actor_with_a_preparing_rotation(session, HANDSHAKE_MS).await;
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("session")
        .candidate_failure_reports = true;
    let attempt = attempt_of(&actor, &key).expect("the rotation has an attempt");
    assert!(
        !actor.tickets.is_empty(),
        "the candidate ticket is outstanding"
    );
    (actor, registration, key, attempt)
}

fn attempt_of(actor: &RelayActor, key: &SessionKey) -> Option<RotationAttemptIdentity> {
    actor
        .sessions
        .get(&key.scope())?
        .rotation
        .as_ref()?
        .attempt
        .clone()
}

fn phase(actor: &RelayActor, key: &SessionKey) -> Option<RotationPhase> {
    Some(
        actor
            .sessions
            .get(&key.scope())?
            .rotation
            .as_ref()?
            .state
            .phase(),
    )
}

fn report(attempt: &RotationAttemptIdentity, id: &str) -> ControlMessage {
    ControlMessage::RotateCandidateFailed(RotateCandidateFailed {
        message_id: id.to_owned(),
        attempt: attempt.clone(),
        reason: "dial_failed".to_owned(),
    })
}

/// Every ROTATE_ABORT queued so far, without waiting; any other queued
/// control message is dropped.
fn queued_aborts(registration: &mut ControlRegistration) -> Vec<RotateAbort> {
    let mut aborts = Vec::new();
    loop {
        match registration.rx.try_recv() {
            Ok(ControlOutbound::Text(mut queued)) => {
                let message =
                    crate::wire::parse_control(queued.as_bytes()).expect("relay control decodes");
                queued.release();
                if let ControlMessage::RotateAbort(abort) = message {
                    aborts.push(abort);
                }
            }
            Ok(ControlOutbound::Close) => panic!("the relay closed the control socket"),
            Err(TryRecvError::Empty) => return aborts,
            Err(TryRecvError::Disconnected) => panic!("the control queue closed"),
        }
    }
}

/// The report ends the attempt in the same actor turn: the ROTATE_ABORT is
/// queued, the unspent candidate ticket is withdrawn and the machine is
/// `Aborting`, with the handshake deadline still more than a second away.
///
/// Before the message existed the owner learnt of this loss only at that
/// deadline: with nothing but the report sent, no ROTATE_ABORT was queued
/// here at all.
#[tokio::test]
async fn a_report_for_the_preparing_attempt_aborts_it_at_once() {
    let (mut actor, mut registration, key, attempt) = negotiated("candidate-failed-accept").await;
    let started = std::time::Instant::now();
    assert!(queued_aborts(&mut registration).is_empty());

    actor
        .inbound_control(key.clone(), report(&attempt, "report-1"))
        .await;

    let aborts = queued_aborts(&mut registration);
    assert_eq!(aborts.len(), 1, "exactly one ROTATE_ABORT");
    assert_eq!(aborts[0].attempt, attempt);
    assert_eq!(aborts[0].reason, "candidate failed at connector");
    assert!(
        aborts[0].reply_to.is_empty(),
        "an owner decision, not a reply"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_millis(HANDSHAKE_MS / 2),
        "the abort did not wait for the handshake deadline"
    );
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Aborting));
    assert!(
        actor.tickets.is_empty(),
        "the candidate ticket was withdrawn"
    );
    assert_eq!(
        actor.snapshot().candidate_failure_reports,
        CandidateFailureReports {
            accepted: 1,
            ignored: 0
        }
    );
}

/// A second report for the same attempt, and the same report again, change
/// nothing: one attempt gets one ROTATE_ABORT.
#[tokio::test]
async fn a_duplicate_report_sends_no_second_abort() {
    let (mut actor, mut registration, key, attempt) = negotiated("candidate-failed-dup").await;
    for id in ["report-1", "report-1", "report-2"] {
        actor
            .inbound_control(key.clone(), report(&attempt, id))
            .await;
    }
    assert_eq!(queued_aborts(&mut registration).len(), 1);
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Aborting));
    assert_eq!(
        actor.snapshot().candidate_failure_reports,
        CandidateFailureReports {
            accepted: 1,
            ignored: 2
        }
    );
}

/// A report naming an earlier attempt of this session, or an attempt of
/// another session, leaves the current attempt preparing and its ticket
/// outstanding.
#[tokio::test]
async fn a_report_for_another_attempt_or_session_is_ignored() {
    let (mut actor, mut registration, key, attempt) = negotiated("candidate-failed-stale").await;
    let mut earlier = attempt.clone();
    earlier.rotation_id = "an-earlier-rotation".to_owned();
    let mut another_session = attempt.clone();
    another_session.session_id = "another-session".to_owned();
    let mut another_candidate = attempt.clone();
    another_candidate.new_connection_id = "another-candidate".to_owned();
    for (index, forged) in [earlier, another_session, another_candidate]
        .iter()
        .enumerate()
    {
        actor
            .inbound_control(key.clone(), report(forged, &format!("forged-{index}")))
            .await;
    }
    assert!(queued_aborts(&mut registration).is_empty());
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Preparing));
    assert_eq!(attempt_of(&actor, &key), Some(attempt));
    assert!(!actor.tickets.is_empty(), "the ticket is still outstanding");
    assert_eq!(
        actor.snapshot().candidate_failure_reports,
        CandidateFailureReports {
            accepted: 0,
            ignored: 3
        }
    );
}

/// The abort a report starts completes like any other, and the session's
/// rotation timer starts afresh: the connector is offered no new attempt
/// before the next interval, exactly as after a deadline abort.  A report
/// that arrives after the attempt has ended is late and ignored.
#[tokio::test]
async fn the_reported_abort_completes_and_a_late_report_is_ignored() {
    let (mut actor, mut registration, key, attempt) = negotiated("candidate-failed-done").await;
    actor
        .inbound_control(key.clone(), report(&attempt, "report-1"))
        .await;
    let abort = queued_aborts(&mut registration)
        .pop()
        .expect("the ROTATE_ABORT");
    let before = std::time::Instant::now();
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::RotateAborted(RotateAborted {
                message_id: "connector-aborted".to_owned(),
                reply_to: abort.message_id.clone(),
                attempt: attempt.clone(),
                reason: abort.reason.clone(),
                closed_connection_id: attempt.new_connection_id.clone(),
            }),
        )
        .await;
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
    assert_eq!(attempt_of(&actor, &key), None);
    let session = actor.sessions.get(&key.scope()).expect("session");
    assert!(
        session.last_rotation >= before,
        "the rotation interval starts afresh at the abort"
    );

    actor
        .inbound_control(key.clone(), report(&attempt, "report-late"))
        .await;
    assert!(queued_aborts(&mut registration).is_empty());
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
    assert_eq!(
        actor.snapshot().candidate_failure_reports,
        CandidateFailureReports {
            accepted: 1,
            ignored: 1
        }
    );
}

/// A session that did not negotiate the message must not send it: the
/// owner ends the session, as it does for any control message a connector
/// may not send.
#[tokio::test]
async fn a_report_on_a_session_that_did_not_negotiate_it_ends_the_session() {
    let (mut actor, _registration, key, _data_rx, _started) =
        actor_with_a_preparing_rotation("candidate-failed-unnegotiated", HANDSHAKE_MS).await;
    let attempt = attempt_of(&actor, &key).expect("attempt");
    actor
        .inbound_control(key.clone(), report(&attempt, "report-1"))
        .await;
    assert!(!actor.sessions.contains_key(&key.scope()));
    assert_eq!(
        actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("UNEXPECTED_ROTATE_CANDIDATE_FAILED")
    );
    assert_eq!(
        actor.snapshot().candidate_failure_reports,
        CandidateFailureReports::default()
    );
}

/// ROTATE_WARM goes from the owner to a connector only.
#[tokio::test]
async fn an_inbound_rotate_warm_ends_the_session() {
    let (mut actor, _registration, key, _data_rx, _started) =
        actor_with_a_preparing_rotation("inbound-rotate-warm", HANDSHAKE_MS).await;
    let attempt = attempt_of(&actor, &key).expect("attempt");
    let warm = ControlMessage::RotateWarm(RotateWarm {
        message_id: "warm-1".to_owned(),
        attempt,
        bytes_per_second: 1,
    });
    actor.inbound_control(key.clone(), warm).await;
    assert!(!actor.sessions.contains_key(&key.scope()));
    assert_eq!(
        actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("UNEXPECTED_ROTATE_WARM")
    );
}

fn reports(actor: &RelayActor) -> CandidateFailureReports {
    actor.snapshot().candidate_failure_reports
}

/// The owner's own handshake deadline and the connector's report can cross.
/// Whichever the owner acts on first sends the one ROTATE_ABORT; a report
/// that arrives after the deadline abort changes nothing.
#[tokio::test]
async fn a_report_that_crosses_the_owners_deadline_abort_sends_no_second_abort() {
    let (mut actor, mut registration, key, attempt) = negotiated("candidate-failed-crossing").await;
    actor.poll_rotation_deadline_at(&key, super::monotonic_millis() + HANDSHAKE_MS + 1);
    let aborts = queued_aborts(&mut registration);
    assert_eq!(aborts.len(), 1, "the deadline abort");
    assert_eq!(aborts[0].reason, "candidate handshake timeout");

    actor
        .inbound_control(key.clone(), report(&attempt, "report-late"))
        .await;

    assert!(queued_aborts(&mut registration).is_empty());
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Aborting));
    assert_eq!(
        reports(&actor),
        CandidateFailureReports {
            accepted: 0,
            ignored: 1
        }
    );
}

/// A report during a recovery episode is left to the recovery: nothing is
/// aborted and the episode is untouched.
#[tokio::test]
async fn a_report_during_a_recovery_episode_is_ignored() {
    let (mut actor, mut registration, key, attempt) = negotiated("candidate-failed-recovery").await;
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("session")
        .rotation
        .as_mut()
        .expect("rotation")
        .recovery = Some(Box::new(test_recovery_runtime(
        super::monotonic_millis(),
        1,
    )));

    actor
        .inbound_control(key.clone(), report(&attempt, "report-recovering"))
        .await;

    assert!(queued_aborts(&mut registration).is_empty());
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Preparing));
    assert_eq!(
        reports(&actor),
        CandidateFailureReports {
            accepted: 0,
            ignored: 1
        }
    );
}

/// The owner still holds a socket for the candidate that the connector says
/// it closed. The close can be stuck on a stalled path for longer than the
/// attempt lasts, so the report counts as the loss of that socket.
#[tokio::test]
async fn a_report_for_a_candidate_the_owner_holds_drops_it() {
    let (mut actor, mut registration, key, attempt) = negotiated("candidate-failed-attached").await;
    let (candidate_tx, _candidate_rx) = tokio::sync::mpsc::channel(4);
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("session")
        .rotation
        .as_mut()
        .expect("rotation")
        .candidate = Some(super::DataCarrier {
        disconnecting: Default::default(),
        context: super::CarrierContext::new(
            key.session_id.clone(),
            key.epoch,
            attempt.new_generation,
            attempt.new_connection_id.clone(),
        ),
        tx: candidate_tx,
    });

    actor
        .inbound_control(key.clone(), report(&attempt, "report-attached"))
        .await;
    // A duplicate finds the abort already sent.
    actor
        .inbound_control(key.clone(), report(&attempt, "report-again"))
        .await;

    let aborts = queued_aborts(&mut registration);
    assert_eq!(aborts.len(), 1);
    assert_eq!(aborts[0].attempt, attempt);
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Aborting));
    assert_eq!(
        reports(&actor),
        CandidateFailureReports {
            accepted: 1,
            ignored: 1
        }
    );
}

/// A report that reaches the owner after the attempt's absolute deadline is
/// refused by the pure machine, the second fence behind the decision table
/// (task row E1-63, item 2).
///
/// Nothing has polled the deadline yet, so the table still sees the current
/// attempt `Preparing`, unattached, with no abort sent, and says abort.  The
/// machine does not: its deadline has passed, and an abort decided now could
/// not complete inside the attempt.  The report is counted as ignored, no
/// ROTATE_ABORT is queued for it, the candidate ticket is left for the
/// deadline to withdraw, and the expiry is recorded as it is for any other
/// rotation message that arrives late.  The deadline poll then decides the
/// attempt, exactly as if the report had never been sent.
///
/// The rotation clock is the process monotonic clock, so this waits out a
/// 60 ms overlap window in real time.
#[tokio::test]
async fn a_report_after_the_attempts_deadline_is_refused_by_the_machine() {
    const SHORT_HANDSHAKE_MS: u64 = 30;
    const OVERLAP_MS: u64 = 60;
    let (mut actor, mut registration, key, _data_rx, started) =
        actor_with_a_preparing_rotation_within(
            "candidate-failed-refused",
            SHORT_HANDSHAKE_MS,
            OVERLAP_MS,
        )
        .await;
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("session")
        .candidate_failure_reports = true;
    let attempt = attempt_of(&actor, &key).expect("the rotation has an attempt");
    let tickets = actor.tickets.len();
    assert!(tickets > 0, "the candidate ticket is outstanding");
    let deadline_events = actor.rotation_deadline_events.len();

    // Past the attempt's absolute deadline, with no deadline poll in between:
    // this actor is not running its loop, so no wake and no tick can act.
    tokio::time::sleep(
        std::time::Duration::from_millis(OVERLAP_MS + 20).saturating_sub(started.elapsed()),
    )
    .await;
    assert_eq!(
        phase(&actor, &key),
        Some(RotationPhase::Preparing),
        "nothing has decided the attempt before the report"
    );
    assert!(queued_aborts(&mut registration).is_empty());

    actor
        .inbound_control(key.clone(), report(&attempt, "report-after-deadline"))
        .await;

    assert_eq!(
        reports(&actor),
        CandidateFailureReports {
            accepted: 0,
            ignored: 1
        },
        "the machine refused the abort, so the report changed nothing"
    );
    assert!(
        queued_aborts(&mut registration).is_empty(),
        "no ROTATE_ABORT is sent for a refused report"
    );
    assert_eq!(
        actor.tickets.len(),
        tickets,
        "the candidate ticket is not withdrawn by a refused report"
    );
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "a refused report does not end the session"
    );
    assert_eq!(attempt_of(&actor, &key), Some(attempt));
    assert_eq!(
        actor.rotation_deadline_events.len(),
        deadline_events + 1,
        "the expired deadline is recorded, as for any late rotation message"
    );

    // The deadline poll decides the attempt, as it would have without the
    // report: the overlap deadline has passed, so the session ends typed.
    assert_eq!(
        actor.poll_recovery_and_rotation_deadline_at(&key, super::monotonic_millis()),
        Some("ROTATION_DEADLINE_EXPIRED")
    );
}
