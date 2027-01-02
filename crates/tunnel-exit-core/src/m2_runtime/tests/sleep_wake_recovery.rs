//! Deterministic sleep/wake qualification through the exit actor.
//!
//! macOS and Linux monotonic clocks can stop during system sleep. Model that
//! without sleeping the test host: keep the monotonic sample before its
//! deadline and advance wall time beyond it.

use super::*;

const SUSPENSION: Duration = Duration::from_secs(45);
const AUTHORIZATION_WINDOW: Duration = Duration::from_secs(5);

#[tokio::test]
async fn delayed_confirmation_after_suspend_invalidates_held_input() {
    let (mut actor, key, mut carrier, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let challenge_started = Instant::now();
    let challenge_started_wall = SystemTime::now();
    let auth_deadline = DualDeadline::new(
        challenge_started,
        challenge_started_wall,
        AUTHORIZATION_WINDOW,
    )
    .expect("authorization deadline");
    let operation_deadline = DualDeadline::new(
        challenge_started,
        challenge_started_wall,
        Duration::from_secs(5 * 60),
    )
    .expect("operation deadline remains live during this suspension");

    let mut stream = test_stream();
    stream.sequence = StreamState::new(7, 1_024).expect("stream sequence");
    stream.auth.challenge_id = "sleep-challenge".to_owned();
    stream.auth.nonce = "sleep-nonce".to_owned();
    stream.auth.deadline = auth_deadline;
    stream.auth.operation_deadline = operation_deadline;
    stream
        .auth
        .transition(AuthEvent::Confirm)
        .expect("initial grant");
    stream
        .auth
        .transition(AuthEvent::Refresh)
        .expect("refresh starts");
    actor.streams.insert(7, stream);

    actor
        .handle_frame(key, Frame::data(1, 1, 7, 1, 0, record(&[0x2a])))
        .await
        .expect("data is held while the refresh is outstanding");
    assert_eq!(actor.streams[&7].pending.len(), 1);

    // The host's monotonic clock has advanced only one second, while the
    // wall clock has crossed both the relay's 30-second idle eviction and
    // this challenge's five-second authorization ceiling.
    let resumed_monotonic = challenge_started + Duration::from_secs(1);
    let resumed_wall = challenge_started_wall + SUSPENSION;
    assert!(resumed_monotonic < auth_deadline.monotonic);
    assert!(resumed_wall >= auth_deadline.wall);
    actor
        .handle_authorization_confirmed_at(
            AuthorizationConfirmed::new(
                "sleep-confirmation",
                "sleep-challenge-message",
                "session",
                1,
                7,
                "sleep-challenge",
                "sleep-nonce",
                "permission",
                1,
                5_000,
            ),
            resumed_monotonic,
            resumed_wall,
        )
        .await
        .expect("a stale confirmation ends only the affected stream");

    let stream = &actor.streams[&7];
    assert!(stream.auth.invalidated());
    assert!(stream.pending.is_empty(), "held input is discarded");
    assert_eq!(stream.pending_bytes, 0);
    assert_eq!(actor.auth_expired_streams, 1);
    let frames = drain_carrier_frames(&mut carrier);
    assert!(
        frames.iter().all(|frame| frame.kind != FrameKind::Data),
        "no held record reaches the adapter after resume"
    );
    let reset = frames
        .iter()
        .find(|frame| frame.kind == FrameKind::Reset)
        .expect("expired authorization emits a terminal reset");
    assert_eq!(
        reset.reset_reason().expect("reset framing"),
        Some(tunnel_protocol::reset_reason::AUTHORIZATION_STALE)
    );
}

#[tokio::test]
async fn post_suspend_data_is_reset_before_echo_dispatch() {
    let (mut actor, key, mut carrier, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let monotonic_now = Instant::now();
    let wall_now = SystemTime::now();
    let before_suspend = wall_now
        .checked_sub(SUSPENSION)
        .expect("wall time supports the modeled suspension");
    let auth_deadline = DualDeadline::new(monotonic_now, before_suspend, AUTHORIZATION_WINDOW)
        .expect("expired wall deadline and live monotonic deadline");
    let operation_deadline =
        DualDeadline::new(monotonic_now, wall_now, Duration::from_secs(5 * 60))
            .expect("operation deadline");

    let mut stream = test_stream();
    stream.sequence = StreamState::new(7, 1_024).expect("stream sequence");
    stream.auth.deadline = auth_deadline;
    stream.auth.operation_deadline = operation_deadline;
    stream
        .auth
        .transition(AuthEvent::Confirm)
        .expect("live grant");
    actor.streams.insert(7, stream);

    // The relay can have queued bytes before its idle eviction reaches the
    // sleeping device. On resume each record still crosses the dispatch-time
    // deadline check before the echo adapter can produce a reply.
    actor
        .handle_frame(key, Frame::data(1, 1, 7, 1, 0, record(&[0x2a])))
        .await
        .expect("stale input is terminated without failing the session");

    assert!(actor.streams[&7].auth.invalidated());
    assert_eq!(actor.auth_expired_streams, 1);
    let frames = drain_carrier_frames(&mut carrier);
    assert!(
        frames.iter().all(|frame| frame.kind != FrameKind::Data),
        "the stale request must not produce an echo reply"
    );
    let reset = frames
        .iter()
        .find(|frame| frame.kind == FrameKind::Reset)
        .expect("expired authorization emits a terminal reset");
    assert_eq!(
        reset.reset_reason().expect("reset framing"),
        Some(tunnel_protocol::reset_reason::AUTHORIZATION_STALE)
    );
}

#[tokio::test]
async fn sleep_wake_loss_during_rotation_recovers_on_a_new_generation() {
    let (mut actor, active, active_receiver, _control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (_attempt, candidate, candidate_receiver) =
        c274_prepare_rotation(&mut actor, "sleep-wake").await;
    drop((active_receiver, candidate_receiver));

    // Model the ordinary production event after a long host suspension: the
    // relay has already idle-evicted the old carrier when the device resumes.
    actor
        .mark_carrier_closed(&active, true, true)
        .await
        .expect("lost active carrier is recorded during rotation");
    let successor = CarrierKey::new(candidate.generation + 1, "sleep-wake-successor");
    c274_begin_recovery(&mut actor, &active, &successor).await;
    let _successor_receiver = c274_finish_recovery(&mut actor, &successor).await;

    assert_eq!(actor.active.key, successor);
    assert!(actor.recovery.is_none());
    assert_eq!(
        actor.rotation.phase(),
        tunnel_protocol::rotation::RotationPhase::Active
    );
}
