//! `ROTATE_CANDIDATE_FAILED` through the real actor handlers (task rows
//! E1-41, E1-51).  The decision table itself is proven beside it in
//! `actor_candidate_failure.rs`; these show what the actor does with each
//! decision, on a session whose scheduled rotation is `Preparing` with no
//! candidate attached.

use tokio::sync::mpsc::error::TryRecvError;
use tunnel_protocol::ControlMessage;
use tunnel_protocol::rotation::RotationPhase;
use tunnel_protocol::rotation_control::{
    RotateAbort, RotateAborted, RotateCandidateFailed, RotationAttemptIdentity,
};

use super::stream_identity_tests::{actor_with_a_preparing_rotation, test_recovery_runtime};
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
        .recovery = Some(test_recovery_runtime(super::monotonic_millis(), 1));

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

/// A report for an attempt whose candidate this owner holds is wrong about
/// the owner's side of it: the owner sees that socket itself and decides on
/// its own evidence.
#[tokio::test]
async fn a_report_for_a_candidate_the_owner_holds_is_ignored() {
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
