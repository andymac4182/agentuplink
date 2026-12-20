//! A positive reply is anchored at challenge creation, including transit time.
//! Advance the clocks independently without relying on a short real-time race.

use super::*;

#[test]
fn http_refreshes_spread_across_five_ticks_without_moving_either_expiry() {
    let start = Instant::now();
    let wall = SystemTime::now();
    for (span, leads) in [
        (500, [1_500; 5]),
        (1_899, [1_500; 5]),
        (1_900, [1_400, 1_300, 1_200, 1_100, 1_000]),
        (1_999, [1_499, 1_399, 1_299, 1_199, 1_099]),
        (2_000, [1_500, 1_400, 1_300, 1_200, 1_100]),
        (5_000, [1_500; 5]),
    ] {
        let duration = Duration::from_millis(span);
        let deadline = DualDeadline::new(start, wall, duration).expect("deadline");
        for id in 1..=64 {
            let lead = refresh_lead(id, HTTP_FORWARD_OPERATION, deadline);
            assert_eq!(lead, Duration::from_millis(leads[(id % 5) as usize]));
            for op in ["echo_stream", FS_STREAM_OPERATION] {
                assert_eq!(refresh_lead(id, op, deadline), M2_AUTH_REFRESH_MARGIN);
            }
        }
        assert!(deadline.expired_at(start + duration, wall));
        assert!(deadline.expired_at(start, wall + duration));
    }
}

fn awaiting_refresh(actor: &mut M2Actor, span_ms: u64) -> (DualDeadline, AuthorizationConfirmed) {
    let mut stream = http_stream_with_request_fin(7);
    let start = Instant::now();
    let wall = SystemTime::now();
    let operation = DualDeadline::new(start, wall, Duration::from_secs(60)).expect("operation");
    stream.auth.operation_deadline = operation;
    stream.auth.deadline =
        DualDeadline::new(start, wall, Duration::from_secs(5)).expect("challenge");
    stream
        .auth
        .transition(AuthEvent::Confirm)
        .expect("initial grant");
    stream.auth.transition(AuthEvent::Refresh).expect("renewal");
    let reply = AuthorizationConfirmed::new(
        "confirmation",
        "request",
        "session",
        1,
        7,
        stream.auth.challenge_id.clone(),
        stream.auth.nonce.clone(),
        stream.auth.permission_digest.clone(),
        stream.auth.grant_revision,
        span_ms,
    );
    actor.streams.insert(7, stream);
    (operation, reply)
}

#[tokio::test]
async fn a_late_http_confirmation_needs_a_new_nonce_before_the_next_poll() {
    let (mut actor, _key, _carrier, mut control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (operation, reply) = awaiting_refresh(&mut actor, 1_999);
    let delayed = Duration::from_millis(1_977);
    actor
        .handle_authorization_confirmed_at(
            reply.clone(),
            operation.started + delayed,
            operation.started_wall + delayed,
        )
        .await
        .expect("accept within the original deadline");
    let auth = &actor.streams[&7].auth;
    assert!(auth.refreshing(), "22 ms cannot cover the next 100 ms poll");
    assert!(!auth.confirmed());
    assert_eq!(auth.operation_deadline.monotonic, operation.monotonic);
    assert_eq!(auth.operation_deadline.wall, operation.wall);
    let item = control.try_recv().expect("one immediate challenge");
    let Message::Text(text) = &item.message else {
        panic!("text challenge")
    };
    let ControlMessage::AuthorizationChallenge(next) =
        decode_control(text.as_bytes()).expect("challenge")
    else {
        panic!("authorization challenge")
    };
    assert_eq!(next.stream_id, 7);
    assert_eq!(next.grant_revision, reply.grant_revision);
    assert_eq!(next.permission_digest, reply.permission_digest);
    assert_ne!(next.challenge_id, reply.challenge_id);
    assert_ne!(next.nonce, reply.nonce);
    assert_eq!(auth.challenge_id, next.challenge_id);
    assert_eq!(auth.nonce, next.nonce);
    assert!(control.try_recv().is_err());

    let fresh = AuthorizationConfirmed::new(
        "fresh",
        next.message_id,
        "session",
        1,
        7,
        next.challenge_id,
        next.nonce,
        next.permission_digest,
        next.grant_revision,
        5_000,
    );
    let arrival = delayed + Duration::from_millis(50);
    actor
        .handle_authorization_confirmed_at(
            fresh,
            operation.started + arrival,
            operation.started_wall + arrival,
        )
        .await
        .expect("the new challenge has its own live deadline");
    let auth = &actor.streams[&7].auth;
    assert!(auth.is_current());
    assert_eq!(auth.operation_deadline.monotonic, operation.monotonic);
    assert_eq!(auth.operation_deadline.wall, operation.wall);
    assert!(control.try_recv().is_err());
}

#[tokio::test]
async fn short_grants_do_not_spin_and_expired_answers_cannot_renew() {
    for (span_ms, elapsed_ms, wall_ms, expired) in [
        (50, 1, 1, false),
        (1_999, 1_898, 1_898, false),
        (1_999, 1_999, 1_977, true),
        (1_999, 1_977, 1_999, true),
        (1_999, 2_005, 2_005, true),
    ] {
        let (mut actor, _key, _carrier, mut control) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let (operation, reply) = awaiting_refresh(&mut actor, span_ms);
        actor
            .handle_authorization_confirmed_at(
                reply,
                operation.started + Duration::from_millis(elapsed_ms),
                operation.started_wall + Duration::from_millis(wall_ms),
            )
            .await
            .expect("handle confirmation");
        assert_eq!(actor.auth_expired_streams, u64::from(expired));
        assert_eq!(actor.streams[&7].auth.is_current(), !expired);
        assert!(actor.pending_authorization_refresh.is_none());
        while let Ok(item) = control.try_recv() {
            if let Message::Text(text) = &item.message {
                assert!(!matches!(
                    decode_control(text.as_bytes()),
                    Ok(ControlMessage::AuthorizationChallenge(_))
                ));
            }
        }
    }
}

#[tokio::test]
async fn a_blocked_refresh_cannot_renew_an_expired_grant() {
    let (mut actor, _key, _carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 1);
    actor
        .control_queue
        .try_send(Message::Text("occupied".into()))
        .expect("fill writer");
    let (operation, reply) = awaiting_refresh(&mut actor, 2_000);
    let delayed = Duration::from_millis(1_900);
    actor
        .handle_authorization_confirmed_at(
            reply,
            operation.started + delayed,
            operation.started_wall + delayed,
        )
        .await
        .expect("defer at exactly one poll remaining");
    assert!(actor.pending_authorization_refresh.is_some());
    let auth = &actor.streams[&7].auth;
    let expiry = Duration::from_secs(2);
    assert!(auth.is_current());
    assert_eq!(auth.deadline.monotonic, operation.started + expiry);
    assert_eq!(auth.deadline.wall, operation.started_wall + expiry);
    drop(control.try_recv().expect("drain writer"));
    actor
        .flush_pending_authorization_refresh(
            operation.started + expiry,
            operation.started_wall + expiry,
        )
        .await
        .expect("expire without renewing");
    assert!(actor.pending_authorization_refresh.is_none());
    assert!(actor.streams[&7].auth.invalidated());
    assert_eq!(actor.auth_expired_streams, 1);
}

#[tokio::test]
async fn http_refreshes_prioritize_earliest_dual_clock_deadline() {
    let (mut actor, _key, _carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let start = Instant::now();
    let wall = SystemTime::now();
    let operation = DualDeadline::new(start, wall, Duration::from_secs(60)).expect("operation");

    for stream_id in 1..=64 {
        // The two clocks are sampled separately. Only tie deadlines on
        // the same clock, so sampling jitter cannot change the order.
        let (monotonic_ms, wall_ms) = match stream_id {
            63 => (1_450, 1_100),
            62 | 64 => (1_200, 1_450),
            _ => (1_400, 1_450),
        };
        let mut deadline = DualDeadline::new(start, wall, Duration::from_millis(monotonic_ms))
            .expect("authorization deadline");
        deadline.wall = wall + Duration::from_millis(wall_ms);

        let mut stream = http_stream_with_request_fin(stream_id);
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        stream.auth.operation_deadline = operation;
        stream.auth.deadline = deadline;
        actor.streams.insert(stream_id, stream);
    }

    actor
        .refresh_authorizations()
        .await
        .expect("refresh burst should remain bounded");

    let pending = actor
        .pending_authorization_refresh
        .as_ref()
        .expect("one refresh remains deferred");
    assert_eq!(pending.challenge.stream_id, 14);
    let pending_nonce = pending.challenge.nonce.clone();
    let pending_deadline = pending.auth_deadline;

    actor
        .refresh_authorizations()
        .await
        .expect("a full writer must retain the deferred refresh");
    let retry = actor
        .pending_authorization_refresh
        .as_ref()
        .expect("the deferred refresh remains pending");
    assert_eq!(retry.challenge.stream_id, 14);
    assert_eq!(retry.challenge.nonce, pending_nonce);
    assert_eq!(retry.auth_deadline.monotonic, pending_deadline.monotonic);
    assert_eq!(retry.auth_deadline.wall, pending_deadline.wall);

    let mut queued_ids = Vec::with_capacity(16);
    for _ in 0..16 {
        let item = control.try_recv().expect("queued refresh challenge");
        let Message::Text(text) = &item.message else {
            panic!("refresh challenge should be text");
        };
        let ControlMessage::AuthorizationChallenge(challenge) =
            decode_control(text.as_bytes()).expect("queued challenge should decode")
        else {
            panic!("queued control should be an authorization challenge");
        };
        queued_ids.push(challenge.stream_id);
    }
    let mut expected = vec![63, 62, 64];
    expected.extend(1..=13);
    assert_eq!(queued_ids, expected);
}
