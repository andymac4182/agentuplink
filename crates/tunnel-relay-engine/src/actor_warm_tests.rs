//! Warming the rotation candidate, and what a held `Preparing` exposes.

use super::super::{
    Command, DataPath, DataRegistration, WarmCandidate, WarmCandidateCounters, WarmLink, warm,
};
use super::*;

/// Both ways the owner can learn that the old carrier is gone.
#[derive(Clone, Copy, Debug)]
enum Loss {
    SocketClosed,
    ConnectorReport,
}

async fn lose_old_carrier(fixture: &mut FreezeFixture, loss: Loss) {
    match loss {
        Loss::SocketClosed => {
            fixture
                .actor
                .disconnect_data(fixture.old_carrier.clone())
                .await;
        }
        Loss::ConnectorReport => {
            let report = m7c178_loss_report(
                fixture,
                fixture.attempt.old_generation,
                &fixture.attempt.old_connection_id,
            );
            fixture
                .actor
                .inbound_control(fixture.key.clone(), report)
                .await;
        }
    }
}

/// The candidate is attached and nothing is frozen yet, and the old carrier
/// goes. The attempt is abandoned and the session recovers. Before the fix
/// this state matched no rule and the session closed.
#[tokio::test]
async fn old_carrier_loss_while_preparing_with_a_candidate_enters_recovery() {
    for loss in [Loss::SocketClosed, Loss::ConnectorReport] {
        let mut fixture = FreezeFixture::new("preparing-old-loss", false);
        let _active = fixture.write(b"active-record");
        let retained = fixture.retained_cursors();
        assert_eq!(fixture.phase(), RotationPhase::Preparing);
        assert!(fixture.rotation().candidate.is_some());

        lose_old_carrier(&mut fixture, loss).await;

        assert!(fixture.session_alive(), "{loss:?} closed the session");
        assert_eq!(fixture.phase(), RotationPhase::Recovering, "{loss:?}");
        assert!(fixture.rotation().recovery.is_some());
        assert!(fixture.rotation().candidate.is_none());
        assert!(
            has_close(&drain_data(&mut fixture.candidate_rx)),
            "the candidate socket is closed"
        );
        assert_eq!(fixture.retained_cursors(), retained);
        let control = fixture.drain_control();
        let closed = control
            .iter()
            .find_map(|message| match message {
                ControlMessage::RecoveryClosed(closed) => Some(closed),
                _ => None,
            })
            .expect("the owner sends its closure list");
        let mut expected = vec![
            fixture.attempt.old_connection_id.clone(),
            fixture.attempt.new_connection_id.clone(),
        ];
        expected.sort();
        assert_eq!(closed.closed_connection_ids, expected);
        assert!(
            control
                .iter()
                .any(|message| matches!(message, ControlMessage::RecoveryBegin(_)))
        );
    }
}

const MIB: usize = 1024 * 1024;

/// Let the session look busy: `rate` bytes each way in one second. Returns
/// the end of that second, one second from now: the process clock starts at
/// zero, so there may be no past second to use.
fn make_busy(fixture: &mut FreezeFixture, negotiated: bool, rate: usize) -> u64 {
    let start_ms = super::super::monotonic_millis();
    let session = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("session");
    session.warm = warm::SessionWarm::new(negotiated);
    let pressure = session.queue_budget.pressure();
    session.warm.start = Some(pressure.byte_totals(start_ms));
    pressure.record_data_enqueue(rate);
    pressure.record_data_received(rate);
    start_ms + 1_000
}

/// What the actor does once the candidate's ticket has been accepted.
fn attach(fixture: &mut FreezeFixture, path: DataPath, now_ms: u64) -> Option<WarmCandidate> {
    let (_tx, rx) = mpsc::channel(1);
    let mut registration = DataRegistration {
        carrier: fixture.candidate_carrier.clone(),
        rx,
        warm: None,
        disconnecting: Default::default(),
        ended: Default::default(),
        draining: Default::default(),
        place: None,
    };
    fixture
        .actor
        .rotation_candidate_attached(&fixture.key, path, &mut registration, now_ms);
    registration.warm
}

/// A session whose candidate is warming, and the instant it began.
fn warming(label: &str) -> (FreezeFixture, WarmCandidate, u64) {
    let mut fixture = FreezeFixture::new(label, false);
    let now_ms = make_busy(&mut fixture, true, 10 * MIB);
    let candidate = attach(&mut fixture, DataPath::WebSocket, now_ms).expect("candidate");
    assert_eq!(fixture.phase(), RotationPhase::Preparing);
    assert_eq!(fixture.actor.warm_fleet.permits.len(), 1);
    (fixture, candidate, now_ms)
}

fn counters(fixture: &FreezeFixture) -> WarmCandidateCounters {
    fixture.actor.snapshot().warm_candidates
}

fn quiesces(control: &[ControlMessage]) -> usize {
    control
        .iter()
        .filter(|message| matches!(message, ControlMessage::RotateQuiesce(_)))
        .count()
}

fn is_cancelled(link: &WarmLink) -> bool {
    use futures_util::FutureExt;
    link.cancelled().now_or_never().is_some()
}

#[tokio::test]
async fn a_candidate_that_is_not_warmed_quiesces_at_once() {
    let started = WarmCandidateCounters::default();
    let cases = [
        (
            false,
            10 * MIB,
            DataPath::WebSocket,
            WarmCandidateCounters {
                skipped_not_negotiated: 1,
                ..started
            },
        ),
        (
            true,
            MIB / 2,
            DataPath::WebSocket,
            WarmCandidateCounters {
                skipped_quiet: 1,
                ..started
            },
        ),
        (
            true,
            10 * MIB,
            DataPath::Forwarded,
            WarmCandidateCounters {
                skipped_forwarded: 1,
                ..started
            },
        ),
        (
            true,
            10 * MIB,
            DataPath::Masque,
            WarmCandidateCounters {
                skipped_carrier: 1,
                ..started
            },
        ),
    ];
    for (negotiated, rate, path, expected) in cases {
        let mut fixture = FreezeFixture::new("warm-skipped", false);
        let now_ms = make_busy(&mut fixture, negotiated, rate);
        let candidate = attach(&mut fixture, path, now_ms);
        assert_eq!(fixture.phase(), RotationPhase::Quiescing, "{expected:?}");
        let control = fixture.drain_control();
        assert_eq!(quiesces(&control), 1);
        assert!(
            !control
                .iter()
                .any(|message| matches!(message, ControlMessage::RotateWarm(_)))
        );
        assert_eq!(counters(&fixture), expected);
        assert!(candidate.is_none(), "filler on it is a malformed frame");
    }
}

#[tokio::test]
async fn without_a_permit_the_candidate_quiesces_at_once() {
    let mut fixture = FreezeFixture::new("warm-permits", false);
    let now_ms = make_busy(&mut fixture, true, 10 * MIB);
    for index in 0..2 {
        let mut other = fixture.key.clone();
        std::sync::Arc::make_mut(&mut other).device_id = Uuid::from_u128(90_000 + index);
        assert!(
            fixture
                .actor
                .warm_fleet
                .permits
                .try_take(&other, now_ms, now_ms + 1_000)
        );
    }
    assert!(attach(&mut fixture, DataPath::WebSocket, now_ms).is_none());
    assert_eq!(fixture.phase(), RotationPhase::Quiescing);
    assert_eq!(counters(&fixture).skipped_permits, 1);
}

/// A relay with more than eight rotation slots has one free as soon as the
/// ninth session warms its candidate.  Counted against eight, the timer that
/// starts the next one was cleared until the policy's tick.
#[tokio::test]
async fn warming_frees_a_slot_of_all_that_the_relay_has() {
    let mut fixture = FreezeFixture::new("warm-slots", false);
    fixture.actor.options.limits.max_devices = 1_025;
    let slots = fixture.actor.rotation_slots();
    assert_eq!(slots, 9);
    let other = |index: u128| {
        let mut key = fixture.key.clone();
        std::sync::Arc::make_mut(&mut key).device_id = Uuid::from_u128(90_000 + index);
        key
    };
    let preparing = (0..8).map(other).chain([fixture.key.clone()]);
    let waiting = super::super::fleet_rotation::DeferredRotation {
        due_at: Instant::now(),
        key: other(8),
    };
    let refill = &mut fixture.actor.scheduled_rotation_refill;
    refill.begin_tick(preparing.collect::<Vec<_>>(), vec![waiting], slots);
    assert!(refill.next_deadline().is_none(), "every slot is taken");

    let now_ms = make_busy(&mut fixture, true, 10 * MIB);
    attach(&mut fixture, DataPath::WebSocket, now_ms).expect("candidate");

    let refill = &mut fixture.actor.scheduled_rotation_refill;
    assert_eq!(refill.preparing_len(), 8);
    assert!(refill.next_deadline().is_some(), "the next one starts soon");
}

#[tokio::test]
async fn both_ramps_done_ends_the_wait_and_nothing_earlier_does() {
    let (mut fixture, candidate, now_ms) = warming("warm-ready");
    assert_eq!(candidate.bytes_per_second, 10 * MIB as u64);
    let control = fixture.drain_control();
    assert_eq!(control.len(), 1, "{control:?}");
    let ControlMessage::RotateWarm(warm) = &control[0] else {
        panic!("expected ROTATE_WARM, got {control:?}");
    };
    assert_eq!(warm.attempt, fixture.attempt);
    assert_eq!(warm.bytes_per_second, 10 * MIB as u64);

    // The session holds no scheduler slot, and the tick does not cut it short.
    let keys = [fixture.key.clone()];
    assert!(fixture.actor.rotations_preparing(&keys).is_empty());
    fixture.actor.tick().await;
    fixture
        .actor
        .quiesce_when_warm(&fixture.key, now_ms + 3_999);
    assert_eq!(fixture.phase(), RotationPhase::Preparing);
    assert!(!candidate.link.stopped());

    // A message about another socket means nothing.
    candidate.link.set_ready();
    let mut stale = fixture.candidate_carrier.clone();
    stale.connection_id = "an-earlier-candidate".to_owned();
    fixture.actor.warm_ready(&stale);
    assert_eq!(fixture.phase(), RotationPhase::Preparing);

    for _ in 0..2 {
        let ready = Command::WarmReady(fixture.candidate_carrier.clone());
        fixture.actor.handle(ready).await;
    }
    assert_eq!(fixture.phase(), RotationPhase::Quiescing);
    assert_eq!(quiesces(&fixture.drain_control()), 1);
    assert!(candidate.link.stopped());
    assert!(!is_cancelled(&candidate.link));
    assert_eq!(fixture.actor.warm_fleet.permits.len(), 0);
    let counters = counters(&fixture);
    assert_eq!((counters.started, counters.both_done), (1, 1));
    assert_eq!((counters.bound_expired, counters.ended_early), (0, 0));
}

#[tokio::test]
async fn the_tick_finds_a_lost_ready_command() {
    let (mut fixture, candidate, _) = warming("warm-lost-command");
    candidate.link.set_ready();
    fixture.actor.tick().await;
    assert_eq!(fixture.phase(), RotationPhase::Quiescing);
    assert_eq!(counters(&fixture).both_done, 1);
}

#[tokio::test]
async fn the_warm_deadline_quiesces_and_never_aborts() {
    let (mut fixture, candidate, now_ms) = warming("warm-bound");
    let _ = fixture.drain_control();
    fixture.actor.arm_handshake_deadline_wake(&fixture.key);
    let armed = fixture
        .actor
        .deadline_wakes
        .armed_for(&fixture.key)
        .expect("a wake");
    assert!(armed <= tokio::time::Instant::now() + std::time::Duration::from_millis(5_001));

    fixture
        .actor
        .service_deadline_wakes(armed, now_ms + 4_000)
        .await;
    assert_eq!(fixture.phase(), RotationPhase::Quiescing);
    let control = fixture.drain_control();
    assert_eq!((control.len(), quiesces(&control)), (1, 1), "{control:?}");
    assert!(candidate.link.stopped());
    assert_eq!(counters(&fixture).bound_expired, 1);
    assert_eq!(fixture.actor.warm_fleet.permits.len(), 0);
}

/// QUIESCE cannot be queued when warming ends, at its deadline or before.
/// The filler stops and the permit returns all the same, the handshake
/// deadline is watched again, and the tick sends QUIESCE later.
#[tokio::test]
async fn a_blocked_quiesce_keeps_no_permit_and_restores_the_handshake_wake() {
    for both_done in [false, true] {
        let (mut fixture, _, _) = warming("warm-blocked");
        let _ = fixture.drain_control();
        // Warm again on the real clock. Unless both ramps finish, the
        // deadline has already passed.
        let now_ms = super::super::monotonic_millis();
        let (control, link) = warm::link(&fixture.actor.warm_fleet.traffic);
        let connection_id = fixture.attempt.new_connection_id.clone();
        let session = fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .expect("session");
        session.warm.on_event(warm::WarmEvent::Start {
            connection_id,
            deadline_ms: now_ms + if both_done { 200 } else { 0 },
            control,
        });
        let control_tx = session.control_tx.clone();
        fixture.actor.arm_handshake_deadline_wake(&fixture.key);
        while control_tx.try_send(ControlOutbound::Close).is_ok() {}
        if both_done {
            link.set_ready();
            let ready = Command::WarmReady(fixture.candidate_carrier.clone());
            fixture.actor.handle(ready).await;
        } else {
            let fired = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
            fixture.actor.service_deadline_wakes(fired, now_ms).await;
        }
        assert_eq!(fixture.phase(), RotationPhase::Preparing);
        assert!(link.stopped());
        assert_eq!(fixture.actor.warm_fleet.permits.len(), 0);
        let handshake_ms = fixture
            .rotation()
            .state
            .handshake_deadline_ms()
            .expect("handshake deadline");
        let left = std::time::Duration::from_millis(handshake_ms - now_ms);
        let armed = fixture
            .actor
            .deadline_wakes
            .armed_for(&fixture.key)
            .expect("the handshake wake");
        assert!(
            armed + std::time::Duration::from_secs(1) > tokio::time::Instant::now() + left,
            "both ramps done: {both_done}"
        );

        while fixture.control_rx.try_recv().is_ok() {}
        fixture.actor.tick().await;
        assert_eq!(fixture.phase(), RotationPhase::Quiescing);
    }
}

/// The connector lost the candidate, and its close is stuck on the stalled
/// path: the owner's socket still looks open. The report alone ends the
/// attempt, also when it crosses QUIESCE, and the old carrier lives on.
#[tokio::test]
async fn a_reported_candidate_loss_aborts_although_the_socket_looks_open() {
    for crosses_quiesce in [false, true] {
        let (mut fixture, candidate, now_ms) = warming("warm-reported-loss");
        let session = fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .expect("session");
        session.candidate_failure_reports = true;
        if crosses_quiesce {
            let bound_ms = now_ms + 4_000;
            fixture.actor.quiesce_when_warm(&fixture.key, bound_ms);
            assert_eq!(fixture.phase(), RotationPhase::Quiescing);
        }
        let _ = fixture.drain_control();
        let report = ControlMessage::RotateCandidateFailed(
            tunnel_protocol::rotation_control::RotateCandidateFailed {
                message_id: "candidate-lost".to_owned(),
                attempt: fixture.attempt.clone(),
                reason: "closed".to_owned(),
            },
        );
        fixture
            .actor
            .inbound_control(fixture.key.clone(), report)
            .await;

        assert!(fixture.session_alive());
        assert_eq!(fixture.phase(), RotationPhase::Aborting);
        assert!(fixture.rotation().candidate.is_none());
        assert!(is_cancelled(&candidate.link));
        assert_eq!(fixture.actor.warm_fleet.permits.len(), 0);
        let aborts = fixture
            .drain_control()
            .into_iter()
            .filter(|message| {
                matches!(message, ControlMessage::RotateAbort(abort)
                    if abort.attempt == fixture.attempt)
            })
            .count();
        assert_eq!(aborts, 1);
        let active = fixture.session().active_carrier.as_ref().expect("active");
        assert!(fixture.old_carrier.matches_context(&active.context));
        let reports = fixture.actor.snapshot().candidate_failure_reports;
        assert_eq!((reports.accepted, reports.ignored), (1, 0));

        // The socket task ends afterwards, which changes nothing more.
        let carrier = fixture.candidate_carrier.clone();
        fixture.actor.disconnect_data(carrier).await;
        assert_eq!(fixture.phase(), RotationPhase::Aborting);
    }
}

/// Every way to lose the candidate stops the filler at once, also in the
/// middle of a write, and returns the permit.
#[tokio::test]
async fn losing_the_attempt_cancels_the_filler() {
    for case in ["candidate", "old carrier", "abort", "session"] {
        let (mut fixture, candidate, now_ms) = warming("warm-cancelled");
        let key = fixture.key.clone();
        match case {
            "candidate" => {
                let carrier = fixture.candidate_carrier.clone();
                fixture.actor.disconnect_data(carrier).await;
                assert_eq!(fixture.phase(), RotationPhase::Aborting);
            }
            "old carrier" => {
                let carrier = fixture.old_carrier.clone();
                fixture.actor.disconnect_data(carrier).await;
                assert_eq!(fixture.phase(), RotationPhase::Recovering);
            }
            "abort" => {
                let handshake_ms = fixture
                    .rotation()
                    .state
                    .handshake_deadline_ms()
                    .expect("handshake deadline");
                assert!(handshake_ms > now_ms);
                let _ = fixture.actor.poll_rotation_deadline_at(&key, handshake_ms);
                assert_eq!(fixture.phase(), RotationPhase::Aborting);
            }
            _ => fixture.actor.close_session(&key, "TEST").await,
        }
        assert!(candidate.link.stopped(), "{case}");
        assert!(is_cancelled(&candidate.link), "{case}");
        assert_eq!(fixture.actor.warm_fleet.permits.len(), 0, "{case}");
        assert_eq!(counters(&fixture).ended_early, 1, "{case}");
    }
}

/// A committed candidate keeps its socket: nothing that later happens to the
/// warming state may cancel a write on it.
#[tokio::test]
async fn a_promoted_candidate_is_never_cancelled() {
    let (mut fixture, candidate, now_ms) = warming("warm-promoted");
    let _ = fixture.drain_control();
    // The fixture's own `quiesce` captures the ids it needs.
    fixture.quiesce();
    assert_eq!(counters(&fixture).ended_early, 1);
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    assert!(!candidate.link.promoted());
    fixture.connector_committed().await;
    assert!(candidate.link.promoted());
    fixture.retire_old_carrier().await;
    fixture.actor.end_warming(&fixture.key);
    fixture
        .actor
        .quiesce_when_warm(&fixture.key, now_ms + 9_000);
    assert!(!is_cancelled(&candidate.link));
}

#[tokio::test]
async fn both_directions_of_real_frames_are_counted() {
    let mut fixture = FreezeFixture::new("warm-totals", false);
    let totals = |fixture: &FreezeFixture| {
        let totals = fixture.session().queue_budget.pressure().byte_totals(0);
        (totals.outbound, totals.inbound)
    };
    let before = totals(&fixture);
    let (stream_id, _, _, _receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    let header = tunnel_protocol::HEADER_LEN as u64;
    // DATA then FIN.
    let sent = 2 * header + UNARY_BODY.len() as u64;
    assert_eq!(totals(&fixture), (before.0 + sent, before.1));
    fixture
        .connector_echo_response(stream_id, UNARY_REPLY, 1)
        .await;
    let received = 2 * header + UNARY_REPLY.len() as u64;
    assert_eq!(totals(&fixture).1, before.1 + received);
}

/// An offer that the exit sent just before it froze names the generation that
/// is ending. Its owner takes none until the move is over.
#[tokio::test]
async fn an_offer_that_arrives_during_a_move_is_not_kept() {
    let mut fixture = FreezeFixture::new("offer-while-moving", false);
    let now = std::time::Instant::now();
    for moving in [false, true] {
        if moving {
            fixture.quiesce();
        }
        let key = fixture.key.clone();
        let session = fixture.actor.session_mut(&key).expect("a session");
        session.http_openings = crate::actor::Reservations::negotiated(true).with_renewal(true);
        let (generation, stream_id) = (session.generation, session.next_stream_id - 1);
        let offer = tunnel_protocol::HttpOpenOffer {
            message_id: "own".to_owned(),
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            generation,
            stream_id,
        };
        session.take_renewed_offer(&offer, true, now);
        let kept = session.http_openings.offer(stream_id + 1, generation, now);
        assert_eq!(kept.is_none(), moving);
    }
}
