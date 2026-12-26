//! A rotation of a relay in a group: its ticket is made here, so PREPARE goes
//! out at once, and Redis is asked when the new data connection arrives.

use tokio::sync::mpsc::error::TryRecvError;
use tunnel_protocol::ControlMessage;
use tunnel_protocol::rotation::RotationPhase;
use tunnel_protocol::rotation_control::{RotateAbort, RotateAborted, RotationAttemptIdentity};

use super::stream_identity_tests::actor_with_a_rotation_due;
use super::{
    ControlOutbound, ControlRegistration, OwnerFencing, RelayActor, RotationStart, SessionKey,
};

/// Short enough to wait out in real time: the rotation clock is the process
/// monotonic clock.
const HANDSHAKE_MS: u64 = 60;
/// The attempt's absolute deadline, which no test here reaches.
const OVERLAP_MS: u64 = 4_000;

/// A cluster-profile session with a rotation due and nothing started.
async fn due(session: &str) -> (RelayActor, ControlRegistration, SessionKey) {
    let (mut actor, registration, key, data_rx) =
        actor_with_a_rotation_due(session, HANDSHAKE_MS, OVERLAP_MS).await;
    // The old carrier's queue stays open for the life of the test.
    std::mem::forget(data_rx);
    let session = actor.sessions.get_mut(&key.scope()).expect("session");
    session.owner_fencing = OwnerFencing::fenced_for_test(&session.key, &session.owner);
    session.candidate_failure_reports = true;
    (actor, registration, key)
}

/// Start a rotation; its PREPARE is queued when this returns.
fn start(actor: &mut RelayActor, key: &SessionKey) -> RotationAttemptIdentity {
    let started = actor.start_rotation(key, None, "policy_timer");
    assert!(matches!(started, RotationStart::Started(_)), "{started:?}");
    current_attempt(actor, key).expect("the attempt")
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

/// Every control message queued so far, without waiting.
fn queued(registration: &mut ControlRegistration) -> Vec<ControlMessage> {
    let mut messages = Vec::new();
    loop {
        match registration.rx.try_recv() {
            Ok(ControlOutbound::Text(mut queued)) => {
                messages
                    .push(crate::wire::parse_control(queued.as_bytes()).expect("control decodes"));
                queued.release();
            }
            Ok(ControlOutbound::Close) => panic!("the relay closed the control socket"),
            Err(TryRecvError::Empty) => return messages,
            Err(TryRecvError::Disconnected) => panic!("the control queue closed"),
        }
    }
}

fn prepares(messages: &[ControlMessage]) -> Vec<RotationAttemptIdentity> {
    messages
        .iter()
        .filter_map(|message| match message {
            ControlMessage::RotatePrepare(prepare) => Some(prepare.attempt.clone()),
            _ => None,
        })
        .collect()
}

fn the_abort(messages: Vec<ControlMessage>) -> RotateAbort {
    let mut aborts: Vec<RotateAbort> = messages
        .into_iter()
        .filter_map(|message| match message {
            ControlMessage::RotateAbort(abort) => Some(abort),
            _ => None,
        })
        .collect();
    assert_eq!(aborts.len(), 1, "exactly one ROTATE_ABORT");
    aborts.remove(0)
}

async fn past_the_handshake_deadline() {
    tokio::time::sleep(std::time::Duration::from_millis(HANDSHAKE_MS + 20)).await;
}

fn current_attempt(actor: &RelayActor, key: &SessionKey) -> Option<RotationAttemptIdentity> {
    actor
        .sessions
        .get(&key.scope())?
        .rotation
        .as_ref()?
        .attempt
        .clone()
}

async fn connector_aborted(actor: &mut RelayActor, key: &SessionKey, abort: &RotateAbort) {
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::RotateAborted(RotateAborted {
                message_id: format!("connector-aborted-{}", abort.attempt.rotation_id),
                reply_to: abort.message_id.clone(),
                attempt: abort.attempt.clone(),
                reason: abort.reason.clone(),
                closed_connection_id: abort.attempt.new_connection_id.clone(),
            }),
        )
        .await;
}

/// An attempt whose PREPARE was queued keeps the coordinated abort: at its
/// handshake deadline the owner sends the one ROTATE_ABORT and waits in
/// `Aborting` for the connector, exactly as before.
#[tokio::test]
async fn a_published_attempt_keeps_the_bilateral_abort() {
    let (mut actor, mut registration, key) = due("published-deadline").await;
    let attempt = start(&mut actor, &key);
    assert_eq!(prepares(&queued(&mut registration)), vec![attempt.clone()]);
    past_the_handshake_deadline().await;

    assert_eq!(
        actor.poll_recovery_and_rotation_deadline_at(&key, super::monotonic_millis()),
        None
    );

    let abort = the_abort(queued(&mut registration));
    assert_eq!(abort.attempt, attempt);
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Aborting));
    assert_eq!(current_attempt(&actor, &key), Some(attempt));
    assert!(
        actor.tickets.is_empty(),
        "the published candidate ticket is withdrawn with the abort"
    );
    connector_aborted(&mut actor, &key, &abort).await;
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
}

/// While Redis is silent nothing could let a new data connection in. A
/// rotation stays due, and starts when Redis answers.
#[tokio::test]
async fn no_scheduled_rotation_starts_while_redis_is_silent() {
    let (mut actor, _registration, key) = due("silent").await;
    let session = actor.sessions.get_mut(&key.scope()).unwrap();
    session.last_rotation = ago(6);
    for (answered, starts) in [(2, false), (0, true)] {
        let changes = tunnel_catalog::DeviceChanges {
            mark: tunnel_catalog::DeviceChangeMark {
                redis_run: "run".into(),
                number: 1,
            },
            devices: Some(Vec::new()),
            more: false,
        };
        actor.finish_device_changes(ago(answered), Ok(Some(changes)));
        actor.tick().await;
        assert_eq!(current_attempt(&actor, &key).is_some(), starts);
        assert!(actor.sessions.contains_key(&key.scope()));
    }
}

fn ago(seconds: u64) -> std::time::Instant {
    let now = std::time::Instant::now();
    now.checked_sub(std::time::Duration::from_secs(seconds))
        .unwrap()
}
