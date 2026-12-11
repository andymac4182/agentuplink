//! M6-C275: a rotation attempt aborted while its catalog ticket is still
//! being issued.
//!
//! On a cluster-profile session the attempt is reserved first and its
//! attachment ticket is issued by the catalog in the background; PREPARE is
//! published only when that result returns.  The attempt's handshake clock
//! runs meanwhile, and a connector report can name the attempt, so the
//! attempt can be `Aborting`, or already back to `Active`, when the result
//! arrives.  These drive the real handlers on a session whose issue is in
//! flight and deliver the result late, as the actor loop would.

use chrono::Utc;
use tokio::sync::mpsc::error::TryRecvError;
use tunnel_catalog::{AttachmentTicket, AttachmentTicketLocator};
use tunnel_protocol::ControlMessage;
use tunnel_protocol::rotation::RotationPhase;
use tunnel_protocol::rotation_control::{
    RotateAbort, RotateAborted, RotateCandidateFailed, RotationAttemptIdentity,
};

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

/// Start a rotation whose ticket the catalog has not answered for yet.
fn start_pending(actor: &mut RelayActor, key: &SessionKey) -> RotationAttemptIdentity {
    let started = actor.start_rotation(key, None, "policy_timer", None);
    assert!(
        matches!(started, RotationStart::Pending),
        "the rotation must start and wait for its catalog ticket, got {started:?}"
    );
    pending_attempt(actor, key).expect("the catalog issue is in flight")
}

fn pending_attempt(actor: &RelayActor, key: &SessionKey) -> Option<RotationAttemptIdentity> {
    Some(
        actor
            .sessions
            .get(&key.scope())?
            .rotation
            .as_ref()?
            .pending_ticket
            .as_ref()?
            .attempt
            .clone(),
    )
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

fn ticket(key: &SessionKey, label: &str) -> AttachmentTicket {
    AttachmentTicket {
        ticket: format!("{label}-ticket"),
        locator: AttachmentTicketLocator {
            tenant_id: key.tenant_id,
            device_id: key.device_id,
            digest: format!("{label}-digest"),
        },
        expires_at: Utc::now() + chrono::Duration::seconds(5),
    }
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

/// Let the handshake deadline pass with the ticket still in flight and poll
/// it as the deadline wake does.  Returns the owner's ROTATE_ABORT.
async fn abort_at_the_handshake_deadline(
    actor: &mut RelayActor,
    registration: &mut ControlRegistration,
    key: &SessionKey,
) -> RotateAbort {
    tokio::time::sleep(std::time::Duration::from_millis(HANDSHAKE_MS + 20)).await;
    assert_eq!(
        actor.poll_recovery_and_rotation_deadline_at(key, super::monotonic_millis()),
        None,
        "the handshake deadline aborts the attempt; it does not end the session"
    );
    assert_eq!(phase(actor, key), Some(RotationPhase::Aborting));
    let messages = queued(registration);
    assert!(
        prepares(&messages).is_empty(),
        "no PREPARE before the ticket"
    );
    the_abort(messages)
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

/// The next rotation runs to its PREPARE: it starts, its own ticket result
/// publishes the PREPARE for exactly that attempt and registers the ticket.
async fn the_next_rotation_prepares(
    actor: &mut RelayActor,
    registration: &mut ControlRegistration,
    key: &SessionKey,
    aborted: &RotationAttemptIdentity,
) {
    let next = start_pending(actor, key);
    assert_ne!(&next, aborted);
    actor
        .finish_catalog_ticket(key, &next, Ok(ticket(key, "next")))
        .await;
    assert!(actor.sessions.contains_key(&key.scope()));
    assert_eq!(prepares(&queued(registration)), vec![next.clone()]);
    assert_eq!(phase(actor, key), Some(RotationPhase::Preparing));
    assert_eq!(pending_attempt(actor, key), None);
    assert_eq!(actor.tickets.len(), 1, "the next attempt's ticket");
    assert!(
        actor
            .tickets
            .values()
            .all(|expected| expected.connection_id == next.new_connection_id)
    );
}

/// The reported defect.  The handshake deadline aborts the attempt while
/// its ticket is being issued and the connector acknowledges the abort, so
/// the session is `Active` with no attempt when the ticket arrives.  The
/// result is for an attempt that has ended: the session stays up, nothing is
/// published for it, and the next rotation prepares.
///
/// Before the fix the reservation survived the abort, the result matched it,
/// found no attempt deadline and closed the session
/// `ATTACHMENT_TICKET_EXPIRED`.
#[tokio::test]
async fn a_ticket_that_arrives_after_the_deadline_abort_completed_is_ignored() {
    let (mut actor, mut registration, key) = due("ticket-after-abort").await;
    let attempt = start_pending(&mut actor, &key);
    let abort = abort_at_the_handshake_deadline(&mut actor, &mut registration, &key).await;
    assert_eq!(abort.attempt, attempt);
    connector_aborted(&mut actor, &key, &abort).await;
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
    let _ = queued(&mut registration);

    actor
        .finish_catalog_ticket(&key, &attempt, Ok(ticket(&key, "late")))
        .await;

    assert!(
        actor.sessions.contains_key(&key.scope()),
        "a late ticket for an aborted attempt must not close the session"
    );
    assert!(
        prepares(&queued(&mut registration)).is_empty(),
        "no PREPARE for the aborted attempt"
    );
    assert!(actor.tickets.is_empty(), "its ticket is not registered");
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
    the_next_rotation_prepares(&mut actor, &mut registration, &key, &attempt).await;
}

/// The completed abort releases the reservation itself: the next rotation
/// does not wait for the catalog to answer for the aborted attempt.  That
/// answer, arriving while the next attempt's own issue is in flight, names
/// another attempt and changes nothing.
///
/// Before the fix the next rotation was refused for as long as the aborted
/// attempt's issue was outstanding.
#[tokio::test]
async fn the_next_rotation_does_not_wait_for_the_aborted_attempts_ticket() {
    let (mut actor, mut registration, key) = due("rotation-after-abort").await;
    let attempt = start_pending(&mut actor, &key);
    let abort = abort_at_the_handshake_deadline(&mut actor, &mut registration, &key).await;
    connector_aborted(&mut actor, &key, &abort).await;
    assert_eq!(
        pending_attempt(&actor, &key),
        None,
        "the completed abort must release the aborted attempt's reservation"
    );
    let _ = queued(&mut registration);

    let next = start_pending(&mut actor, &key);
    actor
        .finish_catalog_ticket(&key, &attempt, Ok(ticket(&key, "late")))
        .await;
    actor
        .finish_catalog_ticket(&key, &attempt, Err("late synthetic error".to_owned()))
        .await;
    assert!(actor.sessions.contains_key(&key.scope()));
    assert_eq!(pending_attempt(&actor, &key), Some(next.clone()));
    assert!(prepares(&queued(&mut registration)).is_empty());
    assert!(actor.tickets.is_empty());

    actor
        .finish_catalog_ticket(&key, &next, Ok(ticket(&key, "next")))
        .await;
    assert_eq!(prepares(&queued(&mut registration)), vec![next]);
    assert_eq!(actor.tickets.len(), 1);
}

/// The ticket can also arrive while the abort is still completing: the
/// ROTATE_ABORT is out and the connector has not answered.  The attempt no
/// longer admits a candidate, so its PREPARE must not follow its ABORT and
/// its ticket must not be registered; the abort then completes as usual.
///
/// Before the fix the PREPARE for the aborting attempt was queued behind the
/// ROTATE_ABORT and the ticket the abort had just withdrawn was registered.
#[tokio::test]
async fn a_ticket_that_arrives_while_the_deadline_abort_completes_publishes_no_prepare() {
    let (mut actor, mut registration, key) = due("ticket-during-abort").await;
    let attempt = start_pending(&mut actor, &key);
    let abort = abort_at_the_handshake_deadline(&mut actor, &mut registration, &key).await;

    actor
        .finish_catalog_ticket(&key, &attempt, Ok(ticket(&key, "late")))
        .await;

    assert!(actor.sessions.contains_key(&key.scope()));
    assert_eq!(
        prepares(&queued(&mut registration)),
        Vec::<RotationAttemptIdentity>::new(),
        "no PREPARE may follow the attempt's ROTATE_ABORT"
    );
    assert!(actor.tickets.is_empty(), "its ticket is not registered");
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Aborting));
    assert_eq!(pending_attempt(&actor, &key), None);

    connector_aborted(&mut actor, &key, &abort).await;
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
    let _ = queued(&mut registration);
    the_next_rotation_prepares(&mut actor, &mut registration, &key, &attempt).await;
}

/// A catalog failure for an attempt that is already aborting is no reason to
/// end the session: the ticket was not going to be used.
///
/// Before the fix it closed the session `ATTACHMENT_TICKET_UNAVAILABLE`.
#[tokio::test]
async fn a_ticket_failure_that_arrives_while_the_abort_completes_keeps_the_session() {
    let (mut actor, mut registration, key) = due("ticket-error-during-abort").await;
    let attempt = start_pending(&mut actor, &key);
    let abort = abort_at_the_handshake_deadline(&mut actor, &mut registration, &key).await;

    actor
        .finish_catalog_ticket(&key, &attempt, Err("late synthetic error".to_owned()))
        .await;

    assert!(
        actor.sessions.contains_key(&key.scope()),
        "a failed issue for an aborting attempt must not close the session"
    );
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Aborting));
    connector_aborted(&mut actor, &key, &abort).await;
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
    let _ = queued(&mut registration);
    the_next_rotation_prepares(&mut actor, &mut registration, &key, &attempt).await;
}

/// The other abort that can run while the ticket is in flight: a connector
/// report naming the attempt.  An honest connector cannot name an attempt
/// whose PREPARE it has not been sent, but the owner accepts a report on the
/// attempt's identity alone, so the path is reachable and is held to the
/// same rule.
///
/// Before the fix the late ticket published the PREPARE behind the
/// ROTATE_ABORT, as on the deadline path.
#[tokio::test]
async fn a_ticket_that_arrives_after_a_reported_abort_publishes_no_prepare() {
    let (mut actor, mut registration, key) = due("ticket-after-report").await;
    let attempt = start_pending(&mut actor, &key);
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::RotateCandidateFailed(RotateCandidateFailed {
                message_id: "report-during-issue".to_owned(),
                attempt: attempt.clone(),
                reason: "dial_failed".to_owned(),
            }),
        )
        .await;
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Aborting));
    let abort = the_abort(queued(&mut registration));

    actor
        .finish_catalog_ticket(&key, &attempt, Ok(ticket(&key, "late")))
        .await;

    assert!(actor.sessions.contains_key(&key.scope()));
    assert_eq!(
        prepares(&queued(&mut registration)),
        Vec::<RotationAttemptIdentity>::new(),
        "no PREPARE may follow the attempt's ROTATE_ABORT"
    );
    assert!(actor.tickets.is_empty());
    connector_aborted(&mut actor, &key, &abort).await;
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
    let _ = queued(&mut registration);
    the_next_rotation_prepares(&mut actor, &mut registration, &key, &attempt).await;
}

/// A session that ends with the issue in flight takes its reservation with
/// it: either late result finds no session and does nothing.  This pins
/// behaviour the fix did not change (it passes without the fix).
#[tokio::test]
async fn a_ticket_that_arrives_after_the_session_closed_does_nothing() {
    let (mut actor, _registration, key) = due("ticket-after-close").await;
    let attempt = start_pending(&mut actor, &key);
    actor.close_session(&key, "TEST_SESSION_CLOSED").await;
    assert!(!actor.sessions.contains_key(&key.scope()));

    actor
        .finish_catalog_ticket(&key, &attempt, Ok(ticket(&key, "late")))
        .await;
    actor
        .finish_catalog_ticket(&key, &attempt, Err("late synthetic error".to_owned()))
        .await;

    assert!(!actor.sessions.contains_key(&key.scope()));
    assert!(actor.tickets.is_empty());
}
