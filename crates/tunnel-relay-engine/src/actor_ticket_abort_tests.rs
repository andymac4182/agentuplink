//! M6-C275: a rotation attempt whose catalog ticket is still being issued.
//!
//! On a cluster-profile session the attempt is reserved first and its
//! attachment ticket is issued by the catalog in the background; PREPARE is
//! published only when that result returns.  Until then the connector has
//! never heard of the attempt, while the attempt's handshake clock already
//! runs.  An unpublished attempt is therefore retired by the owner alone:
//! no ROTATE_ABORT (a connector ends the session over one for an attempt it
//! was never sent; `an_abort_for_an_attempt_never_prepared_is_a_protocol_error`
//! in tunnel-exit-node), no wait for ROTATE_ABORTED, and the ticket that
//! returns late is ignored.  These drive the real handlers on a session
//! whose issue is in flight and deliver the result as the actor loop would.

use chrono::Utc;
use tokio::sync::mpsc::error::TryRecvError;
use tunnel_catalog::{AttachmentTicket, AttachmentTicketLocator, CatalogError};
use tunnel_protocol::ControlMessage;
use tunnel_protocol::rotation::{RecoveryReason, RotationPhase};
use tunnel_protocol::rotation_control::{
    RotateAbort, RotateAborted, RotateCandidateFailed, RotationAttemptIdentity,
};

use super::stream_identity_tests::actor_with_a_rotation_due;
use super::{
    CandidateFailureReports, ControlOutbound, ControlRegistration, OwnerFencing, RelayActor,
    RotationStart, SessionKey,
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

/// The next rotation runs to its PREPARE: it starts, its own ticket result
/// publishes the PREPARE for exactly that attempt and registers the ticket.
async fn the_next_rotation_prepares(
    actor: &mut RelayActor,
    registration: &mut ControlRegistration,
    key: &SessionKey,
    ended: &RotationAttemptIdentity,
) {
    let next = start_pending(actor, key);
    assert_ne!(&next, ended);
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

/// The handshake deadline passes with the ticket still in flight.  The
/// attempt is retired by the owner alone: nothing is sent to the connector,
/// the session is `Active` with no attempt and no reservation, and the
/// rotation interval starts afresh as after any ended attempt.  The ticket
/// (or the failure) that returns afterwards is ignored, and the next
/// rotation reaches its PREPARE.
///
/// Before this rule the owner sent ROTATE_ABORT for the unpublished attempt
/// and waited in `Aborting` for a ROTATE_ABORTED no connector sends.
#[tokio::test]
async fn the_handshake_deadline_retires_an_unpublished_attempt_without_an_abort() {
    let (mut actor, mut registration, key) = due("unpublished-deadline").await;
    let attempt = start_pending(&mut actor, &key);
    past_the_handshake_deadline().await;
    let before = std::time::Instant::now();

    assert_eq!(
        actor.poll_recovery_and_rotation_deadline_at(&key, super::monotonic_millis()),
        None,
        "retiring an unpublished attempt does not end the session"
    );

    let sent = queued(&mut registration);
    assert!(
        sent.is_empty(),
        "nothing may be sent for an attempt the connector never heard of: {sent:?}"
    );
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
    assert_eq!(current_attempt(&actor, &key), None);
    assert_eq!(pending_attempt(&actor, &key), None);
    assert!(actor.tickets.is_empty());
    let session = actor.sessions.get(&key.scope()).expect("session");
    assert!(
        session.last_rotation >= before,
        "the rotation interval starts afresh when the attempt is retired"
    );
    assert!(
        session
            .rotation
            .as_ref()
            .is_some_and(|rotation| rotation.tombstones.is_empty()),
        "an attempt that was never on the wire leaves no tombstone"
    );

    actor
        .finish_catalog_ticket(&key, &attempt, Ok(ticket(&key, "late")))
        .await;
    actor
        .finish_catalog_ticket(
            &key,
            &attempt,
            Err(CatalogError::Conflict("late synthetic error")),
        )
        .await;
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "a late ticket result for a retired attempt must not close the session"
    );
    assert!(queued(&mut registration).is_empty());
    assert!(actor.tickets.is_empty(), "its ticket is not registered");
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
    the_next_rotation_prepares(&mut actor, &mut registration, &key, &attempt).await;
}

/// A deadline poll that runs late, past the attempt's absolute (overlap)
/// deadline, still retires the unpublished attempt: the rule that ends a
/// session there is about an abort or drain the connector takes part in.
///
/// Before this rule the poll returned `ROTATION_DEADLINE_EXPIRED` and the
/// session was closed.
#[tokio::test]
async fn a_poll_past_the_overlap_deadline_still_retires_an_unpublished_attempt() {
    let (mut actor, mut registration, key) = due("unpublished-overlap").await;
    let _attempt = start_pending(&mut actor, &key);

    assert_eq!(
        actor.poll_recovery_and_rotation_deadline_at(
            &key,
            super::monotonic_millis() + OVERLAP_MS + 1
        ),
        None,
        "an unpublished attempt past its overlap deadline does not end the session"
    );

    assert!(queued(&mut registration).is_empty());
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
    assert_eq!(current_attempt(&actor, &key), None);
    assert_eq!(pending_attempt(&actor, &key), None);
}

/// An attempt whose PREPARE was queued keeps the coordinated abort: at its
/// handshake deadline the owner sends the one ROTATE_ABORT and waits in
/// `Aborting` for the connector, exactly as before.
#[tokio::test]
async fn a_published_attempt_keeps_the_bilateral_abort() {
    let (mut actor, mut registration, key) = due("published-deadline").await;
    let attempt = start_pending(&mut actor, &key);
    actor
        .finish_catalog_ticket(&key, &attempt, Ok(ticket(&key, "issued")))
        .await;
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

/// A connector report cannot name an attempt it was never sent.  One that
/// does is counted and ignored like any other report that does not match an
/// attempt the connector can know: nothing is aborted, the issue stays in
/// flight, and its ticket then publishes the PREPARE as usual.
///
/// Before this rule the report was accepted on the attempt's identity alone
/// and the owner sent ROTATE_ABORT for the unpublished attempt.
#[tokio::test]
async fn a_report_for_an_unpublished_attempt_is_counted_and_ignored() {
    let (mut actor, mut registration, key) = due("unpublished-report").await;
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

    assert!(actor.sessions.contains_key(&key.scope()));
    let sent = queued(&mut registration);
    assert!(sent.is_empty(), "no ROTATE_ABORT: {sent:?}");
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Preparing));
    assert_eq!(pending_attempt(&actor, &key), Some(attempt.clone()));
    assert_eq!(
        actor.snapshot().candidate_failure_reports,
        CandidateFailureReports {
            accepted: 0,
            ignored: 1
        }
    );

    actor
        .finish_catalog_ticket(&key, &attempt, Ok(ticket(&key, "issued")))
        .await;
    assert_eq!(prepares(&queued(&mut registration)), vec![attempt]);
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Preparing));
}

/// Put the attempt in `Aborting` with its ticket still in flight and the
/// ROTATE_ABORT queued.  No handler reaches this state any more (the
/// deadline retires an unpublished attempt and a report for one is
/// ignored); the three tests below hold the second fence, the one in
/// `finish_catalog_ticket` and at the abort's completion, against a future
/// abort cause that does.
fn force_the_abort(
    actor: &mut RelayActor,
    registration: &mut ControlRegistration,
    key: &SessionKey,
    attempt: &RotationAttemptIdentity,
) -> RotateAbort {
    actor
        .with_rotation_mut(key, |_session, rotation| {
            rotation.state.abort(
                attempt,
                super::monotonic_millis(),
                RecoveryReason::CandidateTransportLost,
            )
        })
        .expect("the machine aborts the preparing attempt");
    actor.emit_rotation_abort(key, "candidate handshake timeout");
    assert_eq!(phase(actor, key), Some(RotationPhase::Aborting));
    the_abort(queued(registration))
}

/// A ticket that returns while an abort of its attempt is completing must
/// not publish that attempt's PREPARE behind its ROTATE_ABORT, nor register
/// the ticket; the abort then completes as usual.
#[tokio::test]
async fn a_ticket_that_arrives_while_an_abort_completes_publishes_no_prepare() {
    let (mut actor, mut registration, key) = due("ticket-during-abort").await;
    let attempt = start_pending(&mut actor, &key);
    let abort = force_the_abort(&mut actor, &mut registration, &key, &attempt);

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
#[tokio::test]
async fn a_ticket_failure_that_arrives_while_an_abort_completes_keeps_the_session() {
    let (mut actor, mut registration, key) = due("ticket-error-during-abort").await;
    let attempt = start_pending(&mut actor, &key);
    let abort = force_the_abort(&mut actor, &mut registration, &key, &attempt);

    actor
        .finish_catalog_ticket(
            &key,
            &attempt,
            Err(CatalogError::Conflict("late synthetic error")),
        )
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

/// A completed abort releases the reservation itself, so the next rotation
/// does not wait for the catalog to answer for the aborted attempt; that
/// answer, arriving during the next attempt's own issue, changes nothing.
#[tokio::test]
async fn a_completed_abort_releases_the_reservation() {
    let (mut actor, mut registration, key) = due("rotation-after-abort").await;
    let attempt = start_pending(&mut actor, &key);
    let abort = force_the_abort(&mut actor, &mut registration, &key, &attempt);
    connector_aborted(&mut actor, &key, &abort).await;
    assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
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
        .finish_catalog_ticket(
            &key,
            &attempt,
            Err(CatalogError::Conflict("late synthetic error")),
        )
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

/// A session that ends with the issue in flight takes its reservation with
/// it: either late result finds no session and does nothing.  This pins
/// behaviour M6-C275 did not change (it passes without the fix).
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
        .finish_catalog_ticket(
            &key,
            &attempt,
            Err(CatalogError::Conflict("late synthetic error")),
        )
        .await;

    assert!(!actor.sessions.contains_key(&key.scope()));
    assert!(actor.tickets.is_empty());
}

/// Redis is away when a scheduled rotation asks for its ticket: the attempt
/// ends, unheard of by the exit, and its session and data connection stay
/// (M6-C906). A refusal is an answer and still ends the session.
#[tokio::test]
async fn a_ticket_without_an_answer_ends_only_its_attempt() {
    let lost = tunnel_catalog::UnknownWriteCause::ConnectionLost;
    for (error, stays) in [
        (
            CatalogError::Database(
                std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into(),
            ),
            true,
        ),
        (CatalogError::WriteOutcomeUnknown(lost), true),
        (CatalogError::Conflict("synthetic refusal"), false),
    ] {
        let (mut actor, mut registration, key) = due("no-answer").await;
        let attempt = start_pending(&mut actor, &key);
        let what = error.to_string();
        actor
            .finish_catalog_ticket(&key, &attempt, Err(error))
            .await;
        assert_eq!(actor.sessions.contains_key(&key.scope()), stays, "{what}");
        if !stays {
            continue;
        }
        assert_eq!(phase(&actor, &key), Some(RotationPhase::Active));
        assert_eq!(pending_attempt(&actor, &key), None);
        assert!(queued(&mut registration).is_empty());
        assert!(!actor.sessions[&key.scope()].holds_preparing_slot());
        the_next_rotation_prepares(&mut actor, &mut registration, &key, &attempt).await;
    }
}

/// While Redis is silent nothing could give a rotation its ticket. It stays
/// due, and starts when Redis answers.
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
        assert_eq!(pending_attempt(&actor, &key).is_some(), starts);
        assert!(actor.sessions.contains_key(&key.scope()));
    }
}

fn ago(seconds: u64) -> std::time::Instant {
    let now = std::time::Instant::now();
    now.checked_sub(std::time::Duration::from_secs(seconds))
        .unwrap()
}
