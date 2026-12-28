//! A positive reply is anchored at challenge creation, including transit time.
//! Advance the clocks independently without relying on a short real-time race.

use super::*;
use tunnel_protocol::MAX_AUTHORIZATION_MESSAGE_BYTES;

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

// A shared deadline orders the whole batch by stream ID. No timer needs
// to fire while a test drains the writer.
fn add_due_http(actor: &mut M2Actor, ids: std::ops::RangeInclusive<u64>) {
    let start = Instant::now();
    let wall = SystemTime::now();
    let grant = DualDeadline::new(start, wall, Duration::from_millis(1_400)).unwrap();
    let operation = DualDeadline::new(start, wall, Duration::from_secs(60)).unwrap();
    for id in ids {
        let mut stream = http_stream_with_request_fin(id);
        stream.auth.transition(AuthEvent::Confirm).unwrap();
        stream.auth.deadline = grant;
        stream.auth.operation_deadline = operation;
        actor.streams.insert(id, stream);
    }
}

fn take_challenge(control: &mut mpsc::Receiver<crate::QueuedMessage>) -> AuthorizationChallenge {
    let item = control.try_recv().expect("queued challenge");
    let Message::Text(text) = &item.message else {
        panic!("text control")
    };
    let ControlMessage::AuthorizationChallenge(challenge) =
        decode_control(text.as_bytes()).unwrap()
    else {
        panic!("authorization challenge")
    };
    challenge
}

#[tokio::test]
async fn http_writer_capacity_drains_only_the_current_batch_in_order() {
    use futures_util::FutureExt as _;
    let (mut actor, _key, _carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    actor.http_open_256_enabled = true;
    add_due_http(&mut actor, 1..=240);
    actor.refresh_authorizations().await.unwrap();
    let first = actor.pending_authorization_refresh.as_ref().unwrap();
    assert_eq!(first.challenge.stream_id, 17);
    let nonce = first.challenge.nonce.clone();
    let deadline = first.auth_deadline;
    let operation = actor.streams[&17].auth.operation_deadline;
    // A newly due grant must wait for the next maintenance pass, even
    // when a renewal unblocks many times before that pass.
    add_due_http(&mut actor, 241..=241);
    let writer = actor.control_queue.sender.clone();
    let mut id = 1;
    for _ in 0..28 {
        assert_eq!(control.len(), 16);
        assert!(actor.refresh_wake_eligible());
        {
            let mut wait = std::pin::pin!(wait_for_refresh_capacity(&writer));
            for _ in 0..8 {
                assert!(wait.as_mut().now_or_never().is_none());
                let next = take_challenge(&mut control);
                assert_eq!(next.stream_id, id);
                if id == 17 {
                    let auth = &actor.streams[&id].auth;
                    assert_eq!(next.nonce, nonce);
                    assert_eq!(auth.nonce, nonce);
                    assert_eq!(auth.deadline.monotonic, deadline.monotonic);
                    assert_eq!(auth.deadline.wall, deadline.wall);
                    assert_eq!(auth.operation_deadline.monotonic, operation.monotonic);
                    assert_eq!(auth.operation_deadline.wall, operation.wall);
                }
                id += 1;
            }
            assert_eq!(wait.as_mut().now_or_never(), Some(true));
        }
        assert_eq!(writer.capacity(), 8);
        actor.resume_http_refreshes().await.unwrap();
    }
    for wanted in id..=240 {
        assert_eq!(take_challenge(&mut control).stream_id, wanted);
    }
    assert!(control.is_empty());
    assert_eq!(actor.control_queue.budget.current(), 0);
    assert!(!actor.refresh_wake_eligible());
    assert!(actor.pending_authorization_refresh.is_none());
    assert!(actor.streams[&241].auth.is_current());
    actor.refresh_authorizations().await.unwrap();
    assert_eq!(take_challenge(&mut control).stream_id, 241);
    assert!(control.is_empty());
}

#[tokio::test]
async fn next_tick_reorders_the_tail_but_keeps_the_prepared_http_challenge_first() {
    let (mut actor, _key, _carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 2);
    actor.http_open_256_enabled = true;
    add_due_http(&mut actor, 1..=5);
    actor.refresh_authorizations().await.unwrap();
    let nonce = actor
        .pending_authorization_refresh
        .as_ref()
        .unwrap()
        .challenge
        .nonce
        .clone();
    // An earlier deadline appeared while the writer stayed full across
    // a tick. The pending challenge takes precedence even over that one.
    add_due_http(&mut actor, 6..=6);
    let original = actor.streams[&4].auth.deadline;
    actor.streams.get_mut(&6).unwrap().auth.deadline =
        original.shorten(Duration::from_millis(1_200)).unwrap();
    actor.refresh_authorizations().await.unwrap();
    drain_control_messages(&mut control);
    assert!(actor.refresh_wake_eligible());
    actor.resume_http_refreshes().await.unwrap();
    let first = take_challenge(&mut control);
    assert_eq!(first.stream_id, 3);
    assert_eq!(first.nonce, nonce);
    assert_eq!(take_challenge(&mut control).stream_id, 6);
    actor
        .streams
        .get_mut(&4)
        .unwrap()
        .auth
        .transition(AuthEvent::Invalidate)
        .unwrap();
    assert!(!actor.refresh_wake_eligible());
    actor.refresh_authorizations().await.unwrap();
    assert_eq!(take_challenge(&mut control).stream_id, 5);
    assert!(control.is_empty());
    assert!(actor.pending_authorization_refresh.is_none());
}

#[tokio::test]
async fn http_capacity_wait_yields_to_prior_controls_and_cancellation() {
    use futures_util::FutureExt as _;
    let (mut actor, _key, _carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 3);
    actor.http_open_256_enabled = true;
    add_due_http(&mut actor, 1..=6);
    actor.refresh_authorizations().await.unwrap();
    let writer = &actor.control_queue.sender;
    assert_eq!(take_challenge(&mut control).stream_id, 1);
    assert!(wait_for_refresh_capacity(writer).now_or_never().is_none());
    assert_eq!(writer.capacity(), 1, "cancelled wait must return its slot");
    drain_control_messages(&mut control);
    assert!(actor.refresh_wake_eligible());
    let budget = actor.control_queue.budget.clone();
    let charge = budget.maximum - MAX_AUTHORIZATION_MESSAGE_BYTES + 1;
    budget.reserve(charge).unwrap();
    assert!(!actor.refresh_wake_eligible());
    budget.release(charge);
    let open = test_open(7);
    let reservation = actor.reserve_pending_open(&open).unwrap();
    actor.pending_open = Some(actor.prepare_pending_open(open, reservation).unwrap());
    assert!(!actor.refresh_wake_eligible());
    actor.pending_open = None;
    actor
        .defer_critical_control(
            Message::Text("critical".into()),
            actor.streams[&4].auth.deadline,
        )
        .unwrap();
    assert!(!actor.refresh_wake_eligible());
    actor.flush_pending_critical_controls().unwrap();
    assert!(actor.refresh_wake_eligible());
    actor.resume_http_refreshes().await.unwrap();
    assert_eq!(
        control.try_recv().unwrap().message,
        Message::Text("critical".into())
    );
    assert_eq!(take_challenge(&mut control).stream_id, 4);
    assert_eq!(take_challenge(&mut control).stream_id, 5);
    assert!(actor.refresh_wake_eligible());
    control.close();
    assert!(!actor.refresh_wake_eligible());
}

#[tokio::test]
async fn http_capacity_resume_skips_stale_ids_and_stops_at_other_operations() {
    for other in ["echo_stream", FS_STREAM_OPERATION] {
        let (mut actor, _key, _carrier, mut control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 3);
        actor.http_open_256_enabled = true;
        add_due_http(&mut actor, 1..=11);
        actor.streams.get_mut(&10).unwrap().operation = other.to_owned();
        actor.refresh_authorizations().await.unwrap();
        drain_control_messages(&mut control);
        actor.streams.remove(&5);
        actor
            .streams
            .get_mut(&6)
            .unwrap()
            .auth
            .transition(AuthEvent::Invalidate)
            .unwrap();
        actor
            .streams
            .get_mut(&7)
            .unwrap()
            .output
            .transition(OutputEvent::FinSequenced)
            .unwrap();
        actor
            .streams
            .get_mut(&8)
            .unwrap()
            .auth
            .operation_deadline
            .wall = SystemTime::now();
        assert!(actor.refresh_wake_eligible());
        actor.resume_http_refreshes().await.unwrap();
        assert_eq!(take_challenge(&mut control).stream_id, 4);
        assert_eq!(take_challenge(&mut control).stream_id, 9);
        assert!(control.is_empty());
        assert!(!actor.refresh_wake_eligible());
        assert!(actor.streams[&10].auth.is_current());
        assert!(actor.streams[&11].auth.is_current());
        actor.refresh_authorizations().await.unwrap();
        assert!(actor.streams[&8].auth.invalidated());
        assert_eq!(take_challenge(&mut control).stream_id, 10);
        assert_eq!(take_challenge(&mut control).stream_id, 11);
        assert!(control.is_empty());
    }
}

#[tokio::test]
async fn capacity_wake_expires_a_blocked_challenge_on_either_clock() {
    for wall in [true, false] {
        let (mut actor, _key, _carrier, mut control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 1);
        actor.http_open_256_enabled = true;
        add_due_http(&mut actor, 1..=3);
        actor.refresh_authorizations().await.unwrap();
        assert_eq!(take_challenge(&mut control).stream_id, 1);
        if wall {
            actor
                .pending_authorization_refresh
                .as_mut()
                .unwrap()
                .auth_deadline
                .wall = SystemTime::now();
        } else {
            actor.streams.get_mut(&2).unwrap().auth.deadline.monotonic = Instant::now();
        }
        assert!(actor.refresh_wake_eligible());
        actor.resume_http_refreshes().await.unwrap();
        assert!(actor.streams[&2].auth.invalidated());
        assert_eq!(actor.auth_expired_streams, 1);
        assert_eq!(take_challenge(&mut control).stream_id, 3);
        assert!(!actor.refresh_wake_eligible());
        assert!(control.is_empty());
    }
}

#[tokio::test]
async fn refresh_wake_leaves_legacy_and_non_http_grants_on_the_timer() {
    for (wide, operation) in [
        (false, HTTP_FORWARD_OPERATION),
        (true, "echo_stream"),
        (true, FS_STREAM_OPERATION),
    ] {
        let (mut actor, _key, _carrier, mut control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 1);
        actor.http_open_256_enabled = wide;
        add_due_http(&mut actor, 1..=3);
        actor.streams.get_mut(&2).unwrap().operation = operation.to_owned();
        actor.refresh_authorizations().await.unwrap();
        assert_eq!(take_challenge(&mut control).stream_id, 1);
        assert!(!actor.refresh_wake_eligible());
        actor.refresh_authorizations().await.unwrap();
        assert_eq!(take_challenge(&mut control).stream_id, 2);
    }
}
