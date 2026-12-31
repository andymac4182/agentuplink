/// M6-C210: a local echo stream whose OPEN the connector refused `GOAWAY`
/// during a rotation freeze closes 1013 (Try Again Later) with reason
/// `ROTATION_FREEZE`; every other end keeps the codeless close.
#[test]
fn m6c210_an_echo_stream_refused_by_a_rotation_freeze_closes_try_again_later() {
    match super::consumer_stream_close(Some(crate::actor::ROTATION_FREEZE_ECHO_CODE), None, false) {
        Message::Close(Some(frame)) => {
            assert_eq!(frame.code, 1013);
            assert_eq!(frame.code, super::ROTATION_FREEZE_STREAM_CLOSE_CODE);
            assert_eq!(frame.reason.as_str(), "ROTATION_FREEZE");
        }
        other => panic!("unexpected close {other:?}"),
    }
    assert!(matches!(
        super::consumer_stream_close(None, None, false),
        Message::Close(None)
    ));
}

/// M6-C213: the owner's peer `Close` record for a refused OPEN carries
/// the local close exactly, and the ingress accepts only such a record:
/// a mismatched code, an unknown reason, a short or empty body (the
/// pre-M6-C213 codeless record) keeps the codeless close.
#[test]
fn m6c213_the_forwarded_refusal_close_is_exact() {
    for refusal in ["ROTATION_FREEZE", "RESOURCE_EXHAUSTED", "DEVICE_REJECTED"] {
        let body = super::open_refusal_close_record(Some(refusal)).expect("a refusal close");
        let frame = super::forwarded_refusal_close(&body).expect("accepted");
        assert_eq!(
            Some((frame.code, frame.reason.as_str())),
            super::open_refusal_close(Some(refusal)),
            "{refusal}"
        );
    }
    assert_eq!(super::open_refusal_close_record(None), None);
    let mut wrong_code = 1000u16.to_be_bytes().to_vec();
    wrong_code.extend_from_slice(b"DEVICE_REJECTED");
    for body in [
        wrong_code,
        [1011u16.to_be_bytes().as_slice(), b"AUTHORIZATION_REVOKED"].concat(),
        vec![0x03],
        Vec::new(),
    ] {
        assert!(super::forwarded_refusal_close(&body).is_none(), "{body:?}");
    }
}

/// M6-C214: a unary echo refused because this relay lost the device's
/// ownership (or its owner lease entered the safety margin) is answered
/// as admission answers an owner that is not ready: `503
/// PEER_UNAVAILABLE`, `not_dispatched`, retryable, with its hint.
#[tokio::test]
async fn m6c214_an_unavailable_owner_is_503_peer_unavailable_retryable() {
    let response =
        super::echo_failure_response(crate::actor::OWNER_UNAVAILABLE_CODE, "not_dispatched");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().get(header::RETRY_AFTER).is_some());
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("bounded body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
    assert_eq!(body["code"], "PEER_UNAVAILABLE");
    assert_eq!(body["execution"], "not_dispatched");
    assert_eq!(body["retryable"], true);
    assert!(body["retry_after_ms"].as_u64().is_some_and(|ms| ms > 0));
}

/// M6-C215: a refusal outside a freeze closes with its own code: 1013
/// `RESOURCE_EXHAUSTED` for capacity, 1011 `DEVICE_REJECTED` otherwise;
/// no refusal (or an unknown one) keeps the codeless close.
#[test]
fn m6c215_an_echo_stream_refused_outside_a_freeze_closes_with_its_code() {
    for (refusal, code) in [("RESOURCE_EXHAUSTED", 1013), ("DEVICE_REJECTED", 1011)] {
        match super::consumer_stream_close(Some(refusal), None, false) {
            Message::Close(Some(frame)) => {
                assert_eq!(frame.code, code, "{refusal}");
                assert_eq!(frame.reason.as_str(), refusal);
            }
            other => panic!("unexpected close {other:?}"),
        }
    }
    for other in [None, Some("AUTHORIZATION_REVOKED")] {
        assert!(
            matches!(
                super::consumer_stream_close(other, None, false),
                Message::Close(None)
            ),
            "{other:?}"
        );
    }
}

/// M4-47: an admitted response DATA overload is a typed terminal cause,
/// not an OPEN refusal.  The local echo adapter maps it to the same
/// retryable 1013 close while the ordinary terminal remains codeless.
#[test]
fn m4c47_admitted_echo_queue_exhaustion_closes_resource_exhausted() {
    match super::consumer_stream_close(
        None,
        Some(crate::runtime::StreamTerminalCause::QueueExhausted),
        false,
    ) {
        Message::Close(Some(frame)) => {
            assert_eq!(frame.code, 1013);
            assert_eq!(frame.reason.as_str(), "RESOURCE_EXHAUSTED");
        }
        other => panic!("unexpected close {other:?}"),
    }
    assert!(matches!(
        super::consumer_stream_close(None, None, false),
        Message::Close(None)
    ));
}

#[test]
fn echo_write_overload_requires_pre_dispatch_proof_on_both_ingresses() {
    use crate::{actor::EchoOutcome, runtime::StreamTerminalCause};
    for (code, execution, overload) in [
        ("RESOURCE_EXHAUSTED", "not_dispatched", true),
        ("RESOURCE_EXHAUSTED", "unknown", false),
        ("REVERSE_CHANNEL_UNAVAILABLE", "not_dispatched", false),
    ] {
        let error = EchoOutcome::Failure { code, execution };
        assert_eq!(super::pre_dispatch_echo_overload(&error), overload);
        let expected = overload.then_some((1013, "RESOURCE_EXHAUSTED"));
        for (refusal, terminal, want) in [
            (None, None, expected),
            (None, Some(StreamTerminalCause::DelayedCredit), None),
            (
                None,
                Some(StreamTerminalCause::QueueExhausted),
                Some((1013, "RESOURCE_EXHAUSTED")),
            ),
            (
                Some("DEVICE_REJECTED"),
                None,
                Some((1011, "DEVICE_REJECTED")),
            ),
            (Some("AUTHORIZATION_REVOKED"), None, None),
        ] {
            let Message::Close(local) = super::consumer_stream_close(refusal, terminal, overload)
            else {
                panic!("expected a close");
            };
            let peer = super::owner_consumer_close_record(refusal, terminal, overload)
                .map(|body| super::forwarded_refusal_close(&body).expect("valid peer close"));
            for frame in [local, peer] {
                assert_eq!(frame.as_ref().map(|f| (f.code, f.reason.as_str())), want);
            }
        }
    }
}

/// M4-47: the one-hop echo owner reuses the existing typed peer Close
/// record.  Pre-admission refusal remains a separate input to the helper,
/// so an ambiguous admitted terminal is never turned into a
/// `not_dispatched` HTTP outcome.
#[test]
fn m4c47_forwarded_echo_queue_exhaustion_uses_the_existing_close_record() {
    let body = super::owner_consumer_close_record(
        None,
        Some(crate::runtime::StreamTerminalCause::QueueExhausted),
        false,
    )
    .expect("queue exhaustion is coded");
    let frame = super::forwarded_refusal_close(&body).expect("one-hop close is typed");
    assert_eq!(frame.code, 1013);
    assert_eq!(frame.reason.as_str(), "RESOURCE_EXHAUSTED");
    assert!(super::owner_consumer_close_record(None, None, false).is_none());
    assert_eq!(
        super::owner_consumer_close_record(
            Some("RESOURCE_EXHAUSTED"),
            Some(crate::runtime::StreamTerminalCause::QueueExhausted),
            false,
        ),
        super::open_refusal_close_record(Some("RESOURCE_EXHAUSTED")),
    );
}

/// M6-C211: a unary echo whose challenge read failed is answered as
/// admission answers a catalog outage, `503 AUTHORIZATION_UNAVAILABLE`,
/// `not_dispatched`.
#[tokio::test]
async fn m6c211_an_unavailable_authorization_is_503_not_dispatched() {
    let response = echo_failure_response("AUTHORIZATION_UNAVAILABLE", "not_dispatched");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("bounded body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
    assert_eq!(body["code"], "AUTHORIZATION_UNAVAILABLE");
    assert_eq!(body["execution"], "not_dispatched");
}

/// M6-C120: an echo refused by the owner's per-device capacity before
/// dispatch is answered as retryable with a bounded `Retry-After`, so a
/// flooding consumer backs off instead of seeing the device as gone.
#[tokio::test]
async fn m6c120_echo_capacity_refusal_is_retryable_with_retry_after() {
    let response = echo_failure_response("RESOURCE_EXHAUSTED", "not_dispatched");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .expect("body reads");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
    assert_eq!(body["code"], "RESOURCE_EXHAUSTED");
    assert_eq!(body["execution"], "not_dispatched");
    assert_eq!(body["retryable"], true);
    assert_eq!(body["retry_after_ms"], super::ECHO_CAPACITY_RETRY_AFTER_MS);
    // An outcome that may have executed is never given a retry hint.
    let unknown = echo_failure_response("RESOURCE_EXHAUSTED", "unknown");
    assert!(unknown.headers().get(header::RETRY_AFTER).is_none());
}

// M6-C68: the device control idle deadline.  Only an inbound frame moves
// it, it never moves backwards, and a live device's Pong -- due every
// Ping interval -- keeps it ahead of the next Ping with room for two
// missed ones.
#[test]
fn control_liveness_deadline_follows_only_the_latest_inbound_frame() {
    use super::{ControlLiveness, DEVICE_CONTROL_IDLE_TIMEOUT, DEVICE_CONTROL_PING_INTERVAL};
    let admitted = tokio::time::Instant::now();
    let mut liveness = ControlLiveness::new(admitted);
    assert_eq!(liveness.deadline(), admitted + DEVICE_CONTROL_IDLE_TIMEOUT);
    let pong = admitted + DEVICE_CONTROL_PING_INTERVAL;
    liveness.observe_inbound(pong);
    assert_eq!(liveness.deadline(), pong + DEVICE_CONTROL_IDLE_TIMEOUT);
    liveness.observe_inbound(admitted);
    assert_eq!(
        liveness.deadline(),
        pong + DEVICE_CONTROL_IDLE_TIMEOUT,
        "an older observation must not pull the deadline back"
    );
    assert!(liveness.deadline() >= pong + DEVICE_CONTROL_PING_INTERVAL * 3);
}

#[tokio::test(start_paused = true)]
async fn forwarded_control_pings_then_expires_a_silent_device() {
    use super::{
        ControlLiveness, DeviceControlEvent, control_ping_ticker, next_device_control_event,
    };
    let admitted = tokio::time::Instant::now();
    let mut liveness = ControlLiveness::new(admitted);
    let mut pings = control_ping_ticker();
    let mut socket = futures_util::stream::pending::<Result<Message, ()>>();
    // The first arms the device's own deadline, so it comes early.
    for interval in 0..=2 {
        assert!(matches!(
            next_device_control_event(
                &mut socket,
                &mut liveness,
                &mut pings,
                std::future::pending::<()>(),
                std::future::pending::<()>(),
            )
            .await,
            DeviceControlEvent::Ping,
        ));
        assert_eq!(
            tokio::time::Instant::now(),
            admitted + super::FIRST_PING + super::DEVICE_CONTROL_PING_INTERVAL * interval,
        );
    }
    assert!(matches!(
        next_device_control_event(
            &mut socket,
            &mut liveness,
            &mut pings,
            std::future::pending::<()>(),
            std::future::pending::<()>(),
        )
        .await,
        DeviceControlEvent::IdleTimeout,
    ));
    assert_eq!(
        tokio::time::Instant::now(),
        admitted + super::DEVICE_CONTROL_IDLE_TIMEOUT,
    );
}

#[tokio::test(start_paused = true)]
async fn forwarded_control_owner_output_cannot_hide_a_dead_device() {
    use super::{
        ControlLiveness, DeviceControlEvent, control_ping_ticker, next_device_control_event,
    };
    let admitted = tokio::time::Instant::now();
    let mut liveness = ControlLiveness::new(admitted);
    let mut pings = control_ping_ticker();
    let mut socket = futures_util::stream::pending::<Result<Message, ()>>();
    assert!(matches!(
        next_device_control_event(
            &mut socket,
            &mut liveness,
            &mut pings,
            std::future::pending::<()>(),
            std::future::ready(()),
        )
        .await,
        DeviceControlEvent::Outbound(()),
    ));
    tokio::time::advance(super::DEVICE_CONTROL_IDLE_TIMEOUT).await;
    // Both a pending Ping and another owner record are ready. Neither
    // may starve expiry or reset it without an inbound device frame.
    assert!(matches!(
        next_device_control_event(
            &mut socket,
            &mut liveness,
            &mut pings,
            std::future::pending::<()>(),
            std::future::ready(()),
        )
        .await,
        DeviceControlEvent::IdleTimeout,
    ));
}

#[tokio::test(start_paused = true)]
async fn forwarded_control_buffered_pong_wins_a_simultaneous_deadline() {
    use super::{
        ControlLiveness, DeviceControlEvent, control_ping_ticker, next_device_control_event,
    };
    let admitted = tokio::time::Instant::now();
    let mut liveness = ControlLiveness::new(admitted);
    let mut pings = control_ping_ticker();
    let mut socket = futures_util::stream::iter([Ok::<_, ()>(Message::Pong(Default::default()))]);
    tokio::time::advance(super::DEVICE_CONTROL_IDLE_TIMEOUT).await;
    assert!(matches!(
        next_device_control_event(
            &mut socket,
            &mut liveness,
            &mut pings,
            std::future::pending::<()>(),
            std::future::ready(()),
        )
        .await,
        DeviceControlEvent::Device(Some(Ok(Message::Pong(_)))),
    ));
    assert_eq!(
        liveness.deadline(),
        tokio::time::Instant::now() + super::DEVICE_CONTROL_IDLE_TIMEOUT,
    );
}

#[tokio::test(start_paused = true)]
async fn peer_control_heartbeats_keep_the_configured_inbound_deadline() {
    use super::{PeerControlEvent, next_peer_control_event, peer_control_ping_ticker};
    // Exercise both validated configuration endpoints. In particular,
    // integer-second division must not turn the one-second bound into a
    // zero-period ticker, and emitted heartbeats cannot defer expiry.
    for seconds in [1, 60] {
        let idle = std::time::Duration::from_secs(seconds);
        let admitted = tokio::time::Instant::now();
        let deadline = admitted + idle;
        let mut pings = peer_control_ping_ticker(idle);
        let mut ping_count = 0;
        loop {
            let event = next_peer_control_event(
                std::future::pending::<()>(),
                std::future::pending::<()>(),
                std::future::pending::<()>(),
                &mut pings,
                (deadline, false),
            )
            .await;
            match event {
                PeerControlEvent::Ping => {
                    ping_count += 1;
                    assert!(tokio::time::Instant::now() < deadline);
                    assert!(ping_count <= 6, "heartbeats must not postpone expiry");
                }
                PeerControlEvent::IdleTimeout => break,
                _ => panic!("neither pending stream can produce an event"),
            }
        }
        assert!(ping_count >= 2, "multiple heartbeats precede idle expiry");
        assert_eq!(tokio::time::Instant::now(), deadline);
    }
}

#[tokio::test(start_paused = true)]
async fn peer_control_busy_owner_cannot_starve_heartbeat_or_expiry() {
    use super::{PeerControlEvent, next_peer_control_event, peer_control_ping_ticker};
    let idle = std::time::Duration::from_secs(60);
    let deadline = tokio::time::Instant::now() + idle;
    let mut pings = peer_control_ping_ticker(idle);
    assert!(matches!(
        next_peer_control_event(
            std::future::pending::<()>(),
            std::future::pending::<()>(),
            std::future::ready(()),
            &mut pings,
            (deadline, false),
        )
        .await,
        PeerControlEvent::Outbound(()),
    ));
    tokio::time::advance(super::DEVICE_CONTROL_PING_INTERVAL).await;
    assert!(matches!(
        next_peer_control_event(
            std::future::pending::<()>(),
            std::future::pending::<()>(),
            std::future::ready(()),
            &mut pings,
            (deadline, false),
        )
        .await,
        PeerControlEvent::Ping,
    ));
    tokio::time::advance(idle - super::DEVICE_CONTROL_PING_INTERVAL).await;
    assert!(matches!(
        next_peer_control_event(
            std::future::pending::<()>(),
            std::future::pending::<()>(),
            std::future::ready(()),
            &mut pings,
            (deadline, false),
        )
        .await,
        PeerControlEvent::IdleTimeout,
    ));
}

#[tokio::test(start_paused = true)]
async fn peer_control_buffered_inbound_wins_a_simultaneous_deadline() {
    use super::{PeerControlEvent, next_peer_control_event, peer_control_ping_ticker};
    let idle = std::time::Duration::from_secs(60);
    let deadline = tokio::time::Instant::now() + idle;
    let mut pings = peer_control_ping_ticker(idle);
    tokio::time::advance(idle).await;
    assert!(matches!(
        next_peer_control_event(
            std::future::ready("buffered inbound"),
            std::future::pending::<()>(),
            std::future::ready(()),
            &mut pings,
            (deadline, false),
        )
        .await,
        PeerControlEvent::Inbound("buffered inbound"),
    ));
}

/// The device's place is wanted, its path is gone, and the owner has
/// something to send at every turn.
#[tokio::test(start_paused = true)]
async fn output_that_never_ends_cannot_hide_a_question_or_its_deadline() {
    use super::{
        ControlLiveness, DeviceControlEvent, PeerControlEvent, control_ping_ticker,
        next_device_control_event, next_peer_control_event,
    };
    let check = crate::silence::SilenceCheck::default();
    let asked_at = tokio::time::Instant::now();
    let mut liveness = ControlLiveness::new(asked_at);
    let mut pings = control_ping_ticker();
    let mut socket = futures_util::stream::pending::<Result<Message, ()>>();
    check.ask();
    let mut probes = 0;
    loop {
        match next_device_control_event(
            &mut socket,
            &mut liveness,
            &mut pings,
            check.asked(),
            std::future::ready(()),
        )
        .await
        {
            DeviceControlEvent::Ping => probes += 1,
            // Each write takes a little while.
            DeviceControlEvent::Outbound(()) => {
                assert!(probes > 0, "the question goes before the queue");
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
            }
            DeviceControlEvent::IdleTimeout => break,
            DeviceControlEvent::Device(_) => panic!("the device sends nothing"),
        }
    }
    assert_eq!(asked_at.elapsed(), crate::silence::ANSWER_WITHIN);

    let now = tokio::time::Instant::now();
    let later = now + crate::silence::ANSWER_WITHIN;
    for (deadline, owes_ping, expected) in [
        (later, false, "asked"),
        (later, true, "ping"),
        // Questions that keep coming do not keep a device alive.
        (now, true, "gone"),
    ] {
        check.ask();
        let event = next_peer_control_event(
            std::future::pending::<()>(),
            check.asked(),
            std::future::ready(()),
            &mut pings,
            (deadline, owes_ping),
        );
        let got = match event.await {
            PeerControlEvent::Asked => "asked",
            PeerControlEvent::Ping => "ping",
            PeerControlEvent::IdleTimeout => "gone",
            PeerControlEvent::Inbound(()) | PeerControlEvent::Outbound(()) => "other",
        };
        assert_eq!(got, expected);
    }
}

/// The question comes while an ordinary message is written. That message
/// asks the device for nothing, so a live one would be taken for gone.
#[tokio::test(start_paused = true)]
async fn a_question_during_a_write_is_still_put_to_the_device() {
    use super::{
        ControlLiveness, DeviceControlEvent, control_ping_ticker, next_device_control_event,
        write_while_alive,
    };
    let second = std::time::Duration::from_secs(1);
    let check = crate::silence::SilenceCheck::default();
    let mut liveness = ControlLiveness::new(tokio::time::Instant::now());
    let mut pings = control_ping_ticker();
    // Just after the ordinary Ping, so that the next one is far away.
    pings.tick().await;
    let ask = async {
        tokio::time::sleep(second).await;
        check.ask();
    };
    let write = write_while_alive(tokio::time::sleep(second * 2), &mut liveness, &check);
    assert_eq!(tokio::join!(write, ask).0, Some(()));

    let mut socket = futures_util::stream::pending::<Result<Message, ()>>();
    let mut turn = async |liveness: &mut ControlLiveness| {
        next_device_control_event(
            &mut socket,
            liveness,
            &mut pings,
            check.asked(),
            std::future::pending::<()>(),
        )
        .await
    };
    let written = tokio::time::Instant::now();
    assert!(matches!(
        turn(&mut liveness).await,
        DeviceControlEvent::Ping
    ));
    assert_eq!(written.elapsed(), std::time::Duration::ZERO);
    // It has its full time to answer from then on.
    let end = turn(&mut liveness).await;
    assert!(matches!(end, DeviceControlEvent::IdleTimeout));
    assert_eq!(written.elapsed(), crate::silence::ANSWER_WITHIN);
}

#[tokio::test(start_paused = true)]
async fn a_write_that_waits_ends_with_the_device_and_sooner_when_asked() {
    use super::{ControlLiveness, write_while_alive};
    let check = crate::silence::SilenceCheck::default();
    let began = tokio::time::Instant::now();
    let mut liveness = ControlLiveness::new(began);
    let write = write_while_alive(std::future::pending::<()>(), &mut liveness, &check);
    assert_eq!(write.await, None);
    assert_eq!(began.elapsed(), super::DEVICE_CONTROL_IDLE_TIMEOUT);

    let began = tokio::time::Instant::now();
    let mut liveness = ControlLiveness::new(began);
    let ask = async {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        check.ask();
    };
    let write = write_while_alive(std::future::pending::<()>(), &mut liveness, &check);
    assert_eq!(tokio::join!(write, ask).0, None);
    assert_eq!(
        began.elapsed(),
        std::time::Duration::from_secs(2) + crate::silence::ANSWER_WITHIN
    );
    assert_eq!(
        write_while_alive(std::future::ready(7), &mut liveness, &check).await,
        Some(7),
        "a write that is done wins"
    );
}

use super::{
    ConsumerUpgradeBarrier, ControlAttachBarrier, PeerAdmissionBarrier, PeerAdmissionScope,
    PeerEchoLookahead, PeerEchoLookaheadFull, PeerEchoSignal, PeerEchoTermination,
    ROTATION_FREEZE_CODE, RemoteConsumerEnd, RemoteConsumerPhase, RemoteConsumerRefused,
    RemoteConsumerStep, RemoteConsumerTurn, control_refusal_close, echo_failure_response,
    forwarded_control_refusal_status, is_no_live_owner, local_consumer_admission_response,
    method_not_allowed, owner_busy_close, peer_consumer_diagnostic_outcome, peer_failure_response,
    remote_control_refusal_close, service_resolution_response, stream_limit_response,
};
use crate::runtime::StreamTerminalCause;
use crate::{
    actor::RelayError,
    peer_runtime::PeerRuntimeError,
    routing::{OwnerRoutingError, OwnerScope, ServiceResolutionError},
};
use axum::{
    extract::ws::Message,
    http::{HeaderMap, HeaderValue, StatusCode, header},
};
use std::sync::Arc;
use tunnel_catalog::CatalogError;
use tunnel_cluster_runtime::barrier::PeerAdmissionBarrierError;
use tunnel_protocol::{CONTROL_OWNER_BUSY_CLOSE_CODE, CONTROL_OWNER_BUSY_CLOSE_REASON};
use uuid::Uuid;

/// LOSS-08: however many exits hold all the calls that they can get, one
/// with nothing open gets a call through.
#[tokio::test]
async fn exits_full_of_calls_leave_room_for_the_others() {
    let limits = crate::RelayLimits::default();
    let device = |id: u128| OwnerScope::new(Uuid::from_u128(1), Uuid::from_u128(id));
    // How many calls each of `exits` gets, and how many a last one after.
    let run = async |exits: u128| {
        let relay = Arc::new(tokio::sync::Semaphore::new(limits.max_pending_operations));
        let scoped = super::ScopedAdmission::for_limits(&limits, Arc::clone(&relay));
        let mut held = Vec::new();
        let mut call = async |exit| {
            let permit = Arc::clone(&relay).try_acquire_owned().ok()?;
            let slot = scoped.try_acquire(device(exit), Uuid::nil()).await?;
            held.push((permit, slot));
            Some(())
        };
        let mut got = vec![0; usize::try_from(exits).unwrap()];
        for _ in 0..limits.max_pending_operations {
            for (exit, got) in (0..exits).zip(&mut got) {
                *got += usize::from(call(exit).await.is_some());
            }
        }
        let mut last = 0;
        while call(1_000).await.is_some() {
            last += 1;
        }
        (got, last)
    };
    let (one, last) = run(1).await;
    assert_eq!(one, [64], "one busy exit has its limit");
    assert!(last >= 50, "{last}");
    let (two, last) = run(2).await;
    assert!(two.iter().all(|got| (58..=61).contains(got)), "{two:?}");
    assert!(last >= 5, "{last}");
    for exits in [4, 16, 60] {
        let (_, last) = run(exits).await;
        assert!(last >= 1, "{exits} full exits leave {last}");
    }
    // Nothing is kept back from exits that have no call yet.
    let (many, _) = run(200).await;
    assert_eq!(many.iter().sum::<usize>(), limits.max_pending_operations);
}

#[tokio::test]
async fn consumer_upgrade_barrier_is_one_shot_and_bounded() {
    let barrier = ConsumerUpgradeBarrier::default();
    assert!(barrier.arm());
    assert!(!barrier.arm());

    let waiter = tokio::spawn({
        let barrier = barrier.clone();
        async move {
            barrier
                .wait_before_upgrade(std::time::Duration::from_secs(1))
                .await;
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(1), barrier.wait_reached())
        .await
        .expect("barrier should be reached");
    assert_eq!(barrier.hit_count(), 1);
    assert!(barrier.is_held());
    assert!(!barrier.arm());
    barrier.release();
    assert!(!barrier.is_held());
    waiter.await.expect("bounded barrier waiter");
    assert!(!barrier.arm());
}

#[tokio::test]
async fn control_attach_barrier_is_one_shot_and_bounded() {
    let barrier = ControlAttachBarrier::default();
    assert!(barrier.arm());
    assert!(!barrier.arm());

    let waiter = tokio::spawn({
        let barrier = barrier.clone();
        async move {
            barrier
                .wait_before_control_attach(std::time::Duration::from_secs(1))
                .await;
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(1), barrier.wait_reached())
        .await
        .expect("control attach barrier should be reached");
    assert_eq!(barrier.hit_count(), 1);
    assert!(barrier.is_held());
    assert!(!barrier.arm());
    barrier.release();
    assert!(!barrier.is_held());
    waiter.await.expect("bounded control attach waiter");
    assert!(!barrier.arm());
}

/// A released control-attach barrier is a pass-through, never a refusal:
/// a later control attach returns immediately and adds no hit.  This is
/// the property that makes the seam invisible to every control socket
/// other than the single one a fixture deliberately races.
#[tokio::test]
async fn released_control_attach_barrier_passes_later_attaches_through() {
    let barrier = ControlAttachBarrier::default();
    assert!(barrier.arm());
    barrier.release();
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        barrier.wait_before_control_attach(std::time::Duration::from_secs(30)),
    )
    .await
    .expect("a released barrier must not hold a later control attach");
    assert_eq!(barrier.hit_count(), 0);
    assert!(!barrier.is_held());
}

/// M6-C278 item 3: a release with no hit ends `wait_reached` on the
/// consumer and control barriers wherever the waiter is, not only when
/// the release came before the waiter's first check.  The waiter here is
/// already registered and parked when the release lands, which is the
/// same missing wake as a release between its two checks.
#[tokio::test]
async fn a_release_without_a_hit_ends_a_parked_wait_reached() {
    let consumer = ConsumerUpgradeBarrier::default();
    assert!(consumer.arm());
    let control = ControlAttachBarrier::default();
    assert!(control.arm());
    let waiters = tokio::spawn({
        let consumer = consumer.clone();
        let control = control.clone();
        async move {
            tokio::join!(consumer.wait_reached(), control.wait_reached());
        }
    });
    // Current-thread runtime: the waiters run to their parked await.
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!waiters.is_finished());
    consumer.release();
    control.release();
    tokio::time::timeout(std::time::Duration::from_secs(1), waiters)
        .await
        .expect("a release without a hit must end a parked wait_reached")
        .expect("waiter task");
    assert_eq!(consumer.hit_count(), 0);
    assert_eq!(control.hit_count(), 0);
}

/// An unarmed barrier holds nothing at all, so the seam cannot change
/// relay behaviour before a fixture arms it.
#[tokio::test]
async fn idle_control_attach_barrier_holds_nothing() {
    let barrier = ControlAttachBarrier::default();
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        barrier.wait_before_control_attach(std::time::Duration::from_secs(30)),
    )
    .await
    .expect("an idle barrier must not hold a control attach");
    assert_eq!(barrier.hit_count(), 0);
}

fn peer_admission_test_scope(seed: u128) -> PeerAdmissionScope {
    PeerAdmissionScope::for_owner(
        &tunnel_catalog::OwnerToken {
            tenant_id: Uuid::from_u128(seed),
            device_id: Uuid::from_u128(seed.saturating_add(1)),
            deployment_incarnation: format!("deployment-{seed}"),
            node_id: format!("node-{seed}"),
            boot_id: format!("boot-{seed}"),
            session_id: format!("session-{seed}"),
            epoch: seed as u64,
        },
        Uuid::from_u128(seed.saturating_add(2)),
    )
}

#[tokio::test]
async fn peer_admission_barrier_matches_scope_once_and_releases_waiter() {
    let barrier = PeerAdmissionBarrier::default();
    let expected = peer_admission_test_scope(10);
    let other = peer_admission_test_scope(20);
    assert!(barrier.arm(expected.clone()));
    assert!(!barrier.arm(other.clone()));

    let waiter = tokio::spawn({
        let barrier = barrier.clone();
        async move {
            barrier
                .wait_before_peer_admission(expected, std::time::Duration::from_secs(1))
                .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(1), barrier.wait_reached())
        .await
        .expect("peer admission barrier should be reached");
    assert_eq!(barrier.hit_count(), 1);
    assert_eq!(
        barrier.observed_scope(),
        Some(peer_admission_test_scope(10))
    );
    barrier.release();
    assert!(
        waiter
            .await
            .expect("peer admission waiter task should join")
            .expect("peer admission scope should match")
    );
    assert!(!barrier.arm(other));
}

#[tokio::test]
async fn peer_admission_barrier_rejects_wrong_scope_and_is_bounded() {
    let barrier = PeerAdmissionBarrier::default();
    let expected = peer_admission_test_scope(30);
    let wrong = peer_admission_test_scope(40);
    assert!(barrier.arm(expected));
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            barrier.wait_before_peer_admission(wrong, std::time::Duration::from_secs(1)),
        )
        .await
        .expect("wrong-scope barrier should finish"),
        Err(PeerAdmissionBarrierError::ScopeMismatch)
    );
    assert_eq!(barrier.hit_count(), 0);
    assert_eq!(barrier.observed_scope(), None);
    assert!(!barrier.arm(peer_admission_test_scope(50)));

    let timeout_barrier = PeerAdmissionBarrier::default();
    let timeout_scope = peer_admission_test_scope(60);
    assert!(timeout_barrier.arm(timeout_scope.clone()));
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            timeout_barrier
                .wait_before_peer_admission(timeout_scope, std::time::Duration::from_millis(5),),
        )
        .await
        .expect("timed barrier should finish"),
        Err(PeerAdmissionBarrierError::TimedOut)
    );
    assert_eq!(timeout_barrier.hit_count(), 1);
}

/// A pass-through barrier holds exactly the one armed handler, is never
/// reusable, and its release is sticky.
#[tokio::test]
async fn a_pass_through_barrier_holds_once_and_is_never_reusable() {
    let barrier = Arc::new(ConsumerUpgradeBarrier::default());
    // Not armed: not a barrier.
    barrier
        .wait_before_upgrade(std::time::Duration::from_secs(5))
        .await;
    assert_eq!(barrier.hit_count(), 0);
    assert!(barrier.arm());
    assert!(!barrier.arm(), "a second arm is refused");
    let held = {
        let barrier = Arc::clone(&barrier);
        tokio::spawn(async move {
            barrier
                .wait_before_upgrade(std::time::Duration::from_secs(30))
                .await;
        })
    };
    barrier.wait_reached().await;
    assert!(barrier.is_held());
    assert_eq!(barrier.hit_count(), 1);
    assert!(!barrier.arm(), "arming cannot reset a held barrier");
    assert!(barrier.is_held());
    barrier.release();
    held.await.expect("held handler");
    assert!(!barrier.is_held());
    assert!(!barrier.arm(), "a released barrier is never reusable");
    // A later handler passes straight through.
    barrier
        .wait_before_upgrade(std::time::Duration::from_secs(5))
        .await;
    assert_eq!(barrier.hit_count(), 1);

    // The bounded fallback releases a handler nobody released.
    let control = ControlAttachBarrier::default();
    assert!(control.arm());
    control
        .wait_before_control_attach(std::time::Duration::from_millis(5))
        .await;
    assert_eq!(control.hit_count(), 1);
    assert!(!control.is_held());
    control.wait_reached().await;
}

/// Every step of the forwarded consumer loop: the turn alternates on
/// every step, a held frame survives every turn until a slot takes it,
/// and steps a phase cannot take are refused.
#[test]
fn the_remote_consumer_phase_transition_table_is_exact() {
    use RemoteConsumerTurn::{Local, Remote};
    type Step = RemoteConsumerStep<&'static str>;
    let end = || RemoteConsumerEnd {
        forwarder_finished: true,
        close: super::RemoteConsumerClose::Send(None),
    };
    assert_eq!(Remote.flipped(), Local);
    assert_eq!(Local.flipped(), Remote);
    for turn in [Remote, Local] {
        let reading = || RemoteConsumerPhase::Reading { turn };
        let holding = || RemoteConsumerPhase::Holding {
            turn,
            frame: bytes::Bytes::from_static(&[7, 8]),
        };
        let next = turn.flipped();
        assert_eq!(
            reading().on_step(Step::Continue),
            Ok((RemoteConsumerPhase::Reading { turn: next }, None))
        );
        assert_eq!(
            reading().on_step(Step::Hold(bytes::Bytes::from_static(&[7, 8]))),
            Ok((
                RemoteConsumerPhase::Holding {
                    turn: next,
                    frame: bytes::Bytes::from_static(&[7, 8])
                },
                None
            ))
        );
        assert_eq!(
            reading().on_step(Step::Slot("slot")),
            Err(RemoteConsumerRefused::NothingHeld)
        );
        assert_eq!(
            reading().on_step(Step::End(end())),
            Ok((RemoteConsumerPhase::Closing(end()), None))
        );
        // The held frame is kept across a turn that did not place it.
        assert_eq!(
            holding().on_step(Step::Continue),
            Ok((
                RemoteConsumerPhase::Holding {
                    turn: next,
                    frame: bytes::Bytes::from_static(&[7, 8])
                },
                None
            ))
        );
        // A slot releases exactly the held frame into that slot.
        assert_eq!(
            holding().on_step(Step::Slot("slot")),
            Ok((
                RemoteConsumerPhase::Reading { turn: next },
                Some(("slot", bytes::Bytes::from_static(&[7, 8])))
            ))
        );
        assert_eq!(
            holding().on_step(Step::Hold(bytes::Bytes::from_static(&[9]))),
            Err(RemoteConsumerRefused::AlreadyHolding)
        );
        assert_eq!(
            holding().on_step(Step::End(end())),
            Ok((RemoteConsumerPhase::Closing(end()), None))
        );
    }
    let interrupted = || RemoteConsumerEnd {
        forwarder_finished: false,
        close: super::RemoteConsumerClose::Drop,
    };
    for phase in [
        RemoteConsumerPhase::Reading { turn: Local },
        RemoteConsumerPhase::Holding {
            turn: Remote,
            frame: bytes::Bytes::from_static(&[1]),
        },
    ] {
        assert_eq!(
            phase.on_step(Step::End(interrupted())),
            Ok((RemoteConsumerPhase::Closing(interrupted()), None))
        );
    }
    let closing = || RemoteConsumerPhase::Closing(end());
    for step in [
        Step::Continue,
        Step::Hold(bytes::Bytes::from_static(&[1])),
        Step::Slot("slot"),
        Step::End(end()),
    ] {
        assert_eq!(closing().on_step(step), Err(RemoteConsumerRefused::Closed));
    }
}

/// Every signal in every termination state of the owner echo loop.
#[test]
fn the_peer_echo_termination_table_is_exact() {
    use PeerEchoSignal::{MembershipExpired as Typed, MembershipExpiryInferred, OwnerClosed};
    use PeerEchoTermination as State;
    let closed = |membership_expired| State::OwnerClosed { membership_expired };
    let table = [
        (State::Undetermined, OwnerClosed, closed(false)),
        (State::Undetermined, Typed, State::MembershipExpired),
        (
            State::Undetermined,
            MembershipExpiryInferred,
            State::MembershipExpired,
        ),
        (State::MembershipExpired, OwnerClosed, closed(true)),
        (State::MembershipExpired, Typed, State::MembershipExpired),
        (
            State::MembershipExpired,
            MembershipExpiryInferred,
            State::MembershipExpired,
        ),
        (closed(false), OwnerClosed, closed(false)),
        // Only typed evidence reaches a stream its owner closed.
        (closed(false), Typed, closed(true)),
        (closed(false), MembershipExpiryInferred, closed(false)),
        (closed(true), OwnerClosed, closed(true)),
        (closed(true), Typed, closed(true)),
        (closed(true), MembershipExpiryInferred, closed(true)),
    ];
    for (state, signal, next) in table {
        assert_eq!(state.on_signal(signal), next, "{state:?} {signal:?}");
    }
    let expired = Some(StreamTerminalCause::PeerMembershipExpired);
    for (state, owner_closed, cause) in [
        (State::Undetermined, false, None),
        (State::MembershipExpired, false, expired),
        (closed(false), true, None),
        (closed(true), true, expired),
    ] {
        assert_eq!(state.owner_closed(), owner_closed, "{state:?}");
        assert_eq!(state.terminal_cause(), cause, "{state:?}");
    }
    // Only an error that names the expiry is typed evidence.
    let mut state = State::Undetermined;
    state.observe_error(&PeerRuntimeError::Closed);
    assert_eq!(state, State::Undetermined);
    state.observe_error(&PeerRuntimeError::MembershipExpired);
    assert_eq!(state, State::MembershipExpired);
}

/// The owner loop's read-ahead slot holds exactly one event.
#[test]
fn the_peer_echo_lookahead_holds_exactly_one_event() {
    let mut lookahead = PeerEchoLookahead::Empty;
    assert!(!lookahead.is_held());
    assert_eq!(lookahead.take(), None);
    assert_eq!(lookahead.hold(Some(1)), Ok(()));
    assert!(lookahead.is_held());
    assert_eq!(lookahead.hold(Some(2)), Err(PeerEchoLookaheadFull));
    assert_eq!(lookahead, PeerEchoLookahead::Held(Some(1)));
    assert_eq!(lookahead.take(), Some(Some(1)));
    assert_eq!(lookahead, PeerEchoLookahead::Empty);
    // The request's end is an event like any other.
    assert_eq!(lookahead.hold(None), Ok(()));
    assert_eq!(lookahead.take(), Some(None));
}

#[test]
fn caller_credential_extraction_rejects_duplicate_fields_and_combined_values() {
    let mut headers = HeaderMap::new();
    headers.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer one"),
    );
    headers.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer two"),
    );
    assert!(matches!(
        super::discovery::caller_credentials(&headers),
        Err(tunnel_catalog::CallerAuthError::AmbiguousCredential)
    ));
    headers.clear();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer one, Bearer two"),
    );
    assert!(matches!(
        super::discovery::caller_credentials(&headers),
        Err(tunnel_catalog::CallerAuthError::AmbiguousCredential)
    ));
    headers.clear();
    headers.append("user-context", HeaderValue::from_static("uct-one"));
    headers.append("user-context", HeaderValue::from_static("uct-two"));
    assert!(matches!(
        super::discovery::caller_credentials(&headers),
        Err(tunnel_catalog::CallerAuthError::AmbiguousCredential)
    ));
}

#[test]
fn only_a_missing_owner_allows_fresh_control_registration() {
    let scope = OwnerScope::new(Uuid::from_u128(1), Uuid::from_u128(2));
    assert!(is_no_live_owner(&PeerRuntimeError::Routing(
        OwnerRoutingError::NoLiveOwner(scope),
    )));
    assert!(!is_no_live_owner(&PeerRuntimeError::Routing(
        OwnerRoutingError::Catalog(CatalogError::InvalidInput("catalog unavailable")),
    )));
    assert!(!is_no_live_owner(&PeerRuntimeError::Routing(
        OwnerRoutingError::OwnerScopeMismatch,
    )));
}

#[test]
fn owner_busy_close_is_fixed_and_bounded() {
    assert!(matches!(
        owner_busy_close(),
        Message::Close(Some(frame))
            if frame.code == CONTROL_OWNER_BUSY_CLOSE_CODE
                && &*frame.reason == CONTROL_OWNER_BUSY_CLOSE_REASON
    ));
}

/// M6-C38/M6-C43: every HELLO refusal no retry can fix closes typed, on
/// the owner-local path and -- through the owner's status and the
/// ingress's reverse mapping -- on the forwarded path, and each path
/// gives the device the same close for the same refusal.  A refusal that
/// may heal stays untyped (`None`) so the device retries it, and on the
/// forwarded path it is no longer the `403` the ingress now reads as a
/// refused identity.
#[test]
fn control_refusals_close_typed_on_the_local_and_the_forwarded_path() {
    use crate::actor::RelayError;
    fn close_of(message: &Message) -> (u16, String) {
        match message {
            Message::Close(Some(frame)) => (frame.code, frame.reason.to_string()),
            other => panic!("not a close frame: {other:?}"),
        }
    }
    let cases = [
        (
            RelayError::OwnerBusy,
            (
                CONTROL_OWNER_BUSY_CLOSE_CODE,
                CONTROL_OWNER_BUSY_CLOSE_REASON,
            ),
        ),
        (
            RelayError::Unauthorized,
            (
                tunnel_protocol::CONTROL_IDENTITY_REJECTED_CLOSE_CODE,
                tunnel_protocol::CONTROL_IDENTITY_REJECTED_CLOSE_REASON,
            ),
        ),
        (
            RelayError::UnsupportedProtocolMajor,
            (
                tunnel_protocol::CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE,
                tunnel_protocol::CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON,
            ),
        ),
    ];
    for (error, (code, reason)) in cases {
        let (local, local_label) = control_refusal_close(&error).expect("typed locally");
        assert_eq!(close_of(&local), (code, reason.to_owned()), "{error}");
        let status = forwarded_control_refusal_status(&error);
        let (remote, remote_label) =
            remote_control_refusal_close(&PeerRuntimeError::RemoteStatus(status))
                .expect("typed through the ingress");
        assert_eq!(close_of(&remote), (code, reason.to_owned()), "{error}");
        assert_eq!(local_label, remote_label);
    }
    for transient in [
        RelayError::Catalog("catalog unavailable".to_owned()),
        RelayError::Overloaded("relay device capacity is exhausted"),
        RelayError::Shutdown,
        RelayError::Protocol("cluster session requires owner-fencing-v1".to_owned()),
    ] {
        assert!(control_refusal_close(&transient).is_none(), "{transient}");
        let status = forwarded_control_refusal_status(&transient);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{transient}");
        assert!(
            remote_control_refusal_close(&PeerRuntimeError::RemoteStatus(status)).is_none(),
            "{transient}"
        );
    }
    // Review of M6-C38, mixed-version cluster: an owner from before
    // M6-C38 answers `403` for every non-busy refusal, a catalog outage
    // included, so a new ingress must keep `403` retryable.  Only `409`
    // means the same thing to both versions.
    assert!(
        remote_control_refusal_close(&PeerRuntimeError::RemoteStatus(StatusCode::FORBIDDEN))
            .is_none(),
        "an old owner's catch-all 403 must not become a terminal close"
    );
    for error in [
        RelayError::Unauthorized,
        RelayError::UnsupportedProtocolMajor,
        RelayError::Catalog("catalog unavailable".to_owned()),
    ] {
        assert_ne!(
            forwarded_control_refusal_status(&error),
            StatusCode::FORBIDDEN,
            "{error}: a new owner never sends the old catch-all"
        );
    }
}

/// M7-C237: only an owner that did not answer is told to the device as a
/// claim that will end, and never one that refused or a relay that is full.
#[test]
fn only_a_relay_that_did_not_answer_leaves_a_claim_to_wait_out() {
    for lost in [
        PeerRuntimeError::PeerAbsent { retry_after_ms: 1 },
        PeerRuntimeError::Transport(super::PeerTransportError::Silent),
        PeerRuntimeError::Transport(super::PeerTransportError::Timeout),
    ] {
        assert!(super::is_unreachable_owner(&lost), "{lost}");
    }
    for other in [
        PeerRuntimeError::Transport(super::PeerTransportError::Capacity),
        PeerRuntimeError::Membership("not ready".to_owned()),
        PeerRuntimeError::PeerIdentityMismatch,
        PeerRuntimeError::Capacity { retry_after_ms: 1 },
        PeerRuntimeError::RemoteStatus(StatusCode::SERVICE_UNAVAILABLE),
        PeerRuntimeError::RemoteStatus(StatusCode::UNAUTHORIZED),
    ] {
        assert!(!super::is_unreachable_owner(&other), "{other}");
    }
}

#[tokio::test]
async fn rotation_freeze_refusal_is_distinct_from_the_owner_not_ready_fault_refusal() {
    // Task row M3-15.  The fault refusal is pinned byte for byte: its body
    // must not change when the scheduled freeze gets its own answer.
    const FAULT_BODY: &str = concat!(
        r#"{"code":"PEER_UNAVAILABLE","execution":"not_dispatched","#,
        r#""message":"selected owner is not ready; retry after the bounded hint","#,
        r#""retryable":true,"retry_after_ms":250}"#,
    );
    for (label, fault) in [
        (
            "local",
            local_consumer_admission_response("stream", RelayError::OwnerNotReady),
        ),
        (
            "forwarded",
            peer_failure_response(PeerRuntimeError::OwnerNotReady {
                retry_after_ms: 250,
            }),
        ),
    ] {
        assert_eq!(fault.status(), StatusCode::SERVICE_UNAVAILABLE, "{label}");
        assert_eq!(
            fault
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("1"),
            "{label}"
        );
        let body = axum::body::to_bytes(fault.into_body(), 1024)
            .await
            .expect("bounded fault body");
        assert_eq!(body, FAULT_BODY.as_bytes(), "{label} fault body");
    }

    // The scheduled freeze: same status, same hint and Retry-After, and a
    // distinct code, from the local owner, the unary echo route and
    // through a forwarded hop.
    for (label, freeze) in [
        (
            "local",
            local_consumer_admission_response("stream", RelayError::RotationFreeze),
        ),
        (
            "unary echo",
            echo_failure_response(crate::actor::ROTATION_FREEZE_ECHO_CODE, "not_dispatched"),
        ),
        (
            "forwarded",
            peer_failure_response(PeerRuntimeError::RotationFreeze {
                retry_after_ms: crate::actor::ROTATION_FREEZE_RETRY_AFTER_MS,
            }),
        ),
    ] {
        assert_eq!(freeze.status(), StatusCode::SERVICE_UNAVAILABLE, "{label}");
        assert_eq!(
            freeze
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("1"),
            "{label}: Retry-After is derived from retry_after_ms"
        );
        let body = axum::body::to_bytes(freeze.into_body(), 1024)
            .await
            .expect("bounded freeze body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("freeze response JSON");
        assert_eq!(body["code"], ROTATION_FREEZE_CODE, "{label}");
        assert_eq!(body["code"], "ROTATION_FREEZE", "{label}");
        assert_eq!(body["execution"], "not_dispatched", "{label}");
        assert_eq!(body["retryable"], true, "{label}");
        assert_eq!(body["retry_after_ms"], 250, "{label}");
        assert_ne!(
            body["message"], "selected owner is not ready; retry after the bounded hint",
            "{label}"
        );
    }
}

/// A local `ROTATION_FREEZE` refusal is counted in the metrics scrape's
/// `consumer_refusals_total{route,stage="rotation_freeze"}` under the
/// public route that refused it, and an owner-not-ready refusal is not
/// (it is not a freeze).  The counter is process-wide, so the test reads
/// deltas; other tests can only raise them.
#[test]
fn a_local_rotation_freeze_refusal_is_counted_by_route() {
    let count = |route: &'static str| {
        crate::metrics::consumer_refusals()
            .get(&(route, "rotation_freeze"))
            .copied()
            .unwrap_or(0)
    };
    let before = [count("echo"), count("stream"), count("http-forward")];
    drop(echo_failure_response(
        crate::actor::ROTATION_FREEZE_ECHO_CODE,
        "not_dispatched",
    ));
    drop(local_consumer_admission_response(
        "stream",
        RelayError::RotationFreeze,
    ));
    drop(local_consumer_admission_response(
        "http-forward",
        RelayError::RotationFreeze,
    ));
    drop(local_consumer_admission_response(
        "http-forward",
        RelayError::RotationFreeze,
    ));
    let after = [count("echo"), count("stream"), count("http-forward")];
    assert!(after[0] > before[0], "echo: {before:?} -> {after:?}");
    assert!(after[1] > before[1], "stream: {before:?} -> {after:?}");
    assert!(
        after[2] >= before[2] + 2,
        "http-forward: {before:?} -> {after:?}"
    );
    // A different refusal adds no rotation_freeze sample for its route.
    let other = count("devices");
    drop(local_consumer_admission_response(
        "devices",
        RelayError::OwnerNotReady,
    ));
    assert_eq!(count("devices"), other);
}

/// E1-14: a request whose owner relay is excused as absent is answered
/// as a not-dispatched, retryable peer-unavailable -- never `unknown`.
#[tokio::test]
async fn e1_14_absent_owner_relay_response_is_retryable_before_dispatch() {
    let response = peer_failure_response(PeerRuntimeError::PeerAbsent {
        retry_after_ms: crate::peer_runtime::ABSENT_PEER_RETRY_AFTER_MS,
    });
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("5")
    );
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("bounded retry body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("retry response JSON");
    assert_eq!(body["code"], "PEER_UNAVAILABLE");
    assert_eq!(body["execution"], "not_dispatched");
    assert_eq!(body["retryable"], true);
    assert_eq!(body["retry_after_ms"], 5_000);
    // The fault record names the cause; it is not a transport fault and
    // not the owner's decision.
    let cause =
        crate::peer_fault_diagnostics::PeerFaultCause::from_error(&PeerRuntimeError::PeerAbsent {
            retry_after_ms: 1,
        });
    assert_eq!(cause.as_str(), "peer_absent");
    assert!(!cause.is_owner_decision());
}

/// Task row M6-C147: of the routing failures, only "no live owner" is the
/// device being offline, and it answers exactly what a single relay
/// answers for a device with no session.  Every other routing failure
/// keeps `PEER_UNTRUSTED`.
#[tokio::test]
async fn only_no_live_owner_among_routing_failures_is_device_offline() {
    async fn parts(response: super::Response) -> (StatusCode, bool, serde_json::Value) {
        let status = response.status();
        let retry_after = response.headers().contains_key(header::RETRY_AFTER);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded body");
        (
            status,
            retry_after,
            serde_json::from_slice(&body).expect("JSON body"),
        )
    }
    let scope = OwnerScope::new(Uuid::from_u128(1), Uuid::from_u128(2));
    let offline = parts(peer_failure_response(PeerRuntimeError::Routing(
        OwnerRoutingError::NoLiveOwner(scope),
    )))
    .await;
    assert_eq!(offline.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(offline.2["code"], "DEVICE_OFFLINE", "{}", offline.2);
    assert_eq!(offline.2["execution"], "not_dispatched", "{}", offline.2);
    // Byte-for-byte the single relay's answer for a device with no
    // session, on the echo route and on a stream route.
    let single = parts(super::failure_outcome("DEVICE_OFFLINE", "not_dispatched")).await;
    assert_eq!(offline, single);
    let stream = parts(local_consumer_admission_response(
        "stream",
        RelayError::DeviceOffline,
    ))
    .await;
    assert_eq!(offline, stream);

    for other in [
        OwnerRoutingError::Catalog(CatalogError::InvalidInput("catalog unavailable")),
        OwnerRoutingError::OwnerScopeMismatch,
        OwnerRoutingError::OwnerIncarnationMismatch,
        OwnerRoutingError::MalformedOwner,
        OwnerRoutingError::DestinationTrustExpired,
        OwnerRoutingError::DestinationMismatch,
    ] {
        let label = format!("{other:?}");
        let answer = parts(peer_failure_response(PeerRuntimeError::Routing(other))).await;
        assert_eq!(answer.0, StatusCode::SERVICE_UNAVAILABLE, "{label}");
        assert_eq!(answer.2["code"], "PEER_UNTRUSTED", "{label}: {}", answer.2);
        assert_eq!(answer.2["execution"], "not_dispatched", "{label}");
    }
    for untrusted in [
        PeerRuntimeError::PeerIdentityMismatch,
        PeerRuntimeError::Membership("membership not ready".to_owned()),
    ] {
        let answer = parts(peer_failure_response(untrusted)).await;
        assert_eq!(answer.2["code"], "PEER_UNTRUSTED", "{}", answer.2);
    }
    let expired = parts(peer_failure_response(PeerRuntimeError::MembershipExpired)).await;
    assert_eq!(expired.2["code"], "PEER_UNAVAILABLE", "{}", expired.2);
    assert_eq!(expired.2["execution"], "unknown", "{}", expired.2);
}

#[tokio::test]
async fn owner_not_ready_response_is_retryable_before_dispatch() {
    let response = peer_failure_response(PeerRuntimeError::OwnerNotReady {
        retry_after_ms: 250,
    });
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("bounded retry body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("retry response JSON");
    assert_eq!(body["code"], "PEER_UNAVAILABLE");
    assert_eq!(body["execution"], "not_dispatched");
    assert_eq!(body["retryable"], true);
    assert_eq!(body["retry_after_ms"], 250);

    let generic = peer_failure_response(PeerRuntimeError::Closed);
    let generic_body = axum::body::to_bytes(generic.into_body(), 1024)
        .await
        .expect("bounded generic body");
    let generic_body: serde_json::Value =
        serde_json::from_slice(&generic_body).expect("generic response JSON");
    assert_eq!(generic_body["execution"], "unknown");
    assert!(generic_body.get("retryable").is_none());
    assert!(generic_body.get("retry_after_ms").is_none());

    let capacity = peer_failure_response(PeerRuntimeError::Capacity {
        retry_after_ms: 250,
    });
    assert_eq!(capacity.status(), StatusCode::TOO_MANY_REQUESTS);
    let capacity_body = axum::body::to_bytes(capacity.into_body(), 1024)
        .await
        .expect("bounded capacity response body");
    let capacity_body: serde_json::Value =
        serde_json::from_slice(&capacity_body).expect("capacity response JSON");
    assert_eq!(capacity_body["code"], "STREAM_LIMIT");
    assert_eq!(capacity_body["execution"], "not_dispatched");
    assert_eq!(capacity_body["retryable"], true);

    // Ingress-local transport capacity: every site that raises it does so
    // before anything is written to the owner -- the connection permit,
    // the per-connection stream permit, and the dial pool's destination
    // bound -- so the request provably never reached the owner.  Reporting
    // it as `unknown` claimed uncertainty the relay does not have and
    // denied a consumer the retry a safe request is entitled to.
    let transport_capacity = peer_failure_response(PeerRuntimeError::Transport(
        tunnel_transport::PeerTransportError::Capacity,
    ));
    assert_eq!(transport_capacity.status(), StatusCode::SERVICE_UNAVAILABLE);
    let transport_capacity_body = axum::body::to_bytes(transport_capacity.into_body(), 1024)
        .await
        .expect("bounded transport capacity body");
    let transport_capacity_body: serde_json::Value =
        serde_json::from_slice(&transport_capacity_body).expect("transport capacity response JSON");
    assert_eq!(transport_capacity_body["code"], "PEER_UNAVAILABLE");
    assert_eq!(transport_capacity_body["execution"], "not_dispatched");

    // Without a connection nothing was sent. The same errors on one that
    // was open say nothing about what the owner did.
    let refused = || tunnel_transport::PeerTransportError::Quic("refused".to_owned());
    for (error, execution) in [
        (PeerRuntimeError::NotReached(refused()), "not_dispatched"),
        (PeerRuntimeError::Transport(refused()), "unknown"),
    ] {
        let answer = peer_failure_response(error);
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(answer.into_body(), 1024).await;
        let body: serde_json::Value = serde_json::from_slice(&body.expect("body")).expect("JSON");
        assert_eq!(body["code"], "PEER_UNAVAILABLE");
        assert_eq!(body["execution"], execution);
    }
}

#[tokio::test]
async fn unpublished_peer_trust_is_not_dispatched_and_retryable() {
    // M7-C83.  A dial refused because this relay publishes no approved
    // peer trust evidence never opened a socket, never examined a peer
    // certificate and never wrote anything, so it is `not_dispatched`.
    // It used to fall into the generic transport arm below and answer
    // `unknown`, which is what a request issued just after a membership
    // re-sign received: certainty the relay did not have, and no retry a
    // safe request could act on.  The condition is this relay's own
    // transient state and clears on the bounded membership refresh tick,
    // so the answer also carries the hint.
    let response = peer_failure_response(PeerRuntimeError::Transport(
        tunnel_transport::PeerTransportError::PinsUnavailable,
    ));
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("5")
    );
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("bounded trust-unavailable body");
    let body: serde_json::Value =
        serde_json::from_slice(&body).expect("trust-unavailable response JSON");
    assert_eq!(body["code"], "PEER_UNAVAILABLE");
    assert_eq!(body["execution"], "not_dispatched");
    assert_eq!(body["retryable"], true);
    assert_eq!(body["retry_after_ms"], 5_000);

    // An authentication failure against a peer that *was* dialled stays
    // `unknown`: a certificate was examined, so the relay cannot claim
    // nothing happened.  The two must not collapse into one arm.
    let authentication = peer_failure_response(PeerRuntimeError::Transport(
        tunnel_transport::PeerTransportError::Authentication("peer".to_owned()),
    ));
    let authentication_body = axum::body::to_bytes(authentication.into_body(), 1024)
        .await
        .expect("bounded authentication body");
    let authentication_body: serde_json::Value =
        serde_json::from_slice(&authentication_body).expect("authentication response JSON");
    assert_eq!(authentication_body["execution"], "unknown");
    assert!(authentication_body.get("retryable").is_none());
}

#[tokio::test]
async fn shared_service_resolution_outcomes_map_to_one_public_code_each() {
    // M7-C47: the ambiguous and missing outcomes have exactly one public
    // envelope, so every route that uses the shared resolver reports the
    // same code for the same decision.
    let ambiguous = service_resolution_response(ServiceResolutionError::Ambiguous);
    assert_eq!(ambiguous.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(ambiguous.into_body(), 1024)
        .await
        .expect("bounded ambiguous body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("ambiguous JSON");
    assert_eq!(body["code"], "SERVICE_AMBIGUOUS");
    assert_eq!(body["execution"], "not_dispatched");
    assert!(body.get("retryable").is_none());

    let missing = service_resolution_response(ServiceResolutionError::NotFound);
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let body = axum::body::to_bytes(missing.into_body(), 1024)
        .await
        .expect("bounded not-found body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("not-found JSON");
    assert_eq!(body["code"], "SERVICE_NOT_FOUND");
    assert_eq!(body["execution"], "not_dispatched");
}

#[tokio::test]
async fn unserved_method_on_a_known_route_is_a_typed_not_dispatched_rejection() {
    // M7-C46: the relay never reselects on any method; a safe method shape
    // at the POST-only echo route ends here with a typed envelope.
    let response = method_not_allowed().await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("bounded method body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("method JSON");
    assert_eq!(body["code"], "METHOD_NOT_ALLOWED");
    assert_eq!(body["execution"], "not_dispatched");
    assert!(body.get("retryable").is_none());
}

#[test]
fn unrelated_h3_error_is_not_classified_as_goaway() {
    let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&PeerRuntimeError::Transport(
        tunnel_transport::PeerTransportError::H3("H3_FRAME_UNEXPECTED".to_owned()),
    ));
    assert_eq!(
        outcome,
        crate::peer_transport_diagnostics::PeerTransportDiagnosticOutcome::H3Error
    );
    assert_ne!(
        outcome,
        crate::peer_transport_diagnostics::PeerTransportDiagnosticOutcome::GoAway
    );
    assert_eq!(
        h3_code,
        Some(crate::peer_consumer_transport_diagnostics::PeerConsumerDiagnosticH3Code::FrameUnexpected)
    );
}

type EchoWrite = Result<Vec<u8>, crate::actor::EchoOutcome>;
type PeerRead = Result<Option<()>, PeerRuntimeError>;

// The relay's tokio build has no paused test clock, so these bounds use
// short real timers with generous upper margins, like the response-write
// deadline tests in `consumer_write_diagnostics`.

#[tokio::test]
async fn outstanding_stream_write_observes_stream_closure() {
    let closed = tokio_util::sync::CancellationToken::new();
    let expires = tokio::time::sleep(std::time::Duration::from_secs(60));
    tokio::pin!(expires);
    let write = std::future::pending::<EchoWrite>();
    tokio::pin!(write);
    let waiter = super::write_until_closed_or_expired(
        write.as_mut(),
        &closed,
        &mut expires,
        std::future::pending::<PeerRead>(),
    );
    let closer = async {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        closed.cancel();
    };
    let (outcome, ()) = tokio::join!(waiter, closer);
    assert!(matches!(outcome, super::BoundedStreamWrite::StreamClosed));
}

#[tokio::test]
async fn outstanding_stream_write_observes_a_peer_receive_failure() {
    // EC-045: the receive direction stays observable while the send
    // direction is parked on the write, and it ends the wait promptly
    // rather than at the absolute deadline.
    let closed = tokio_util::sync::CancellationToken::new();
    let expires = tokio::time::sleep(std::time::Duration::from_secs(60));
    tokio::pin!(expires);
    let write = std::future::pending::<EchoWrite>();
    tokio::pin!(write);
    let started = tokio::time::Instant::now();
    let outcome =
        super::write_until_closed_or_expired(write.as_mut(), &closed, &mut expires, async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            Err::<Option<()>, _>(PeerRuntimeError::Transport(
                tunnel_transport::PeerTransportError::H3("H3_REQUEST_CANCELLED".to_owned()),
            ))
        })
        .await;
    assert!(matches!(
        outcome,
        super::BoundedStreamWrite::PeerEvent(Err(PeerRuntimeError::Transport(
            tunnel_transport::PeerTransportError::H3(_)
        )))
    ));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    // The write itself was not abandoned by the peer event: the caller
    // still holds the pinned future and may keep waiting on it.
    assert!(matches!(
        futures_util::poll!(write.as_mut()),
        std::task::Poll::Pending
    ));
}

#[tokio::test]
async fn outstanding_stream_write_is_bounded_by_the_absolute_deadline() {
    let closed = tokio_util::sync::CancellationToken::new();
    let expires = tokio::time::sleep(std::time::Duration::from_millis(50));
    tokio::pin!(expires);
    let started = tokio::time::Instant::now();
    let write = std::future::pending::<EchoWrite>();
    tokio::pin!(write);
    let outcome = super::write_until_closed_or_expired(
        write.as_mut(),
        &closed,
        &mut expires,
        std::future::pending::<PeerRead>(),
    )
    .await;
    assert!(matches!(outcome, super::BoundedStreamWrite::Expired));
    let elapsed = started.elapsed();
    assert!(
        elapsed >= std::time::Duration::from_millis(50)
            && elapsed < std::time::Duration::from_secs(5),
        "the wait must end at the stream's absolute deadline, observed {elapsed:?}"
    );
}

#[tokio::test]
async fn completed_stream_write_is_returned_while_the_stream_is_live() {
    let closed = tokio_util::sync::CancellationToken::new();
    let expires = tokio::time::sleep(std::time::Duration::from_secs(60));
    tokio::pin!(expires);
    let write = async { Ok::<Vec<u8>, crate::actor::EchoOutcome>(vec![0, 0, 0, 1, 7]) };
    tokio::pin!(write);
    // A ready peer event never discards a completed write's known outcome.
    let outcome = super::write_until_closed_or_expired(
        write.as_mut(),
        &closed,
        &mut expires,
        std::future::ready(Ok::<Option<()>, PeerRuntimeError>(None)),
    )
    .await;
    assert!(matches!(
        outcome,
        super::BoundedStreamWrite::Completed(Ok(bytes)) if bytes == vec![0, 0, 0, 1, 7]
    ));
}

#[tokio::test]
async fn closure_and_expiry_take_precedence_over_a_ready_write() {
    let closed = tokio_util::sync::CancellationToken::new();
    closed.cancel();
    let expires = tokio::time::sleep(std::time::Duration::from_secs(60));
    tokio::pin!(expires);
    let write = std::future::ready(Ok::<Vec<u8>, crate::actor::EchoOutcome>(Vec::new()));
    tokio::pin!(write);
    let outcome = super::write_until_closed_or_expired(
        write.as_mut(),
        &closed,
        &mut expires,
        std::future::pending::<PeerRead>(),
    )
    .await;
    assert!(matches!(outcome, super::BoundedStreamWrite::StreamClosed));

    // A deadline that has already fired stays observable: the handlers
    // poll the same pinned timer again after their read loop saw it.
    let live = tokio_util::sync::CancellationToken::new();
    let expired = tokio::time::sleep(std::time::Duration::ZERO);
    tokio::pin!(expired);
    expired.as_mut().await;
    let write = std::future::ready(Ok::<Vec<u8>, crate::actor::EchoOutcome>(Vec::new()));
    tokio::pin!(write);
    let outcome = super::write_until_closed_or_expired(
        write.as_mut(),
        &live,
        &mut expired,
        std::future::pending::<PeerRead>(),
    )
    .await;
    assert!(matches!(outcome, super::BoundedStreamWrite::Expired));
}

#[tokio::test]
async fn goaway_response_is_typed_not_dispatched() {
    let response = peer_failure_response(PeerRuntimeError::Transport(
        tunnel_transport::PeerTransportError::GoAway,
    ));
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("bounded GOAWAY response body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("GOAWAY response JSON");
    assert_eq!(body["code"], "PEER_UNAVAILABLE");
    assert_eq!(body["execution"], "not_dispatched");
    assert!(body.get("retryable").is_none());
    assert!(body.get("retry_after_ms").is_none());
}

#[tokio::test]
async fn stream_limit_response_is_exactly_bounded_and_pre_dispatch() {
    let response = stream_limit_response(250);
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("bounded capacity body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("capacity response JSON");
    assert_eq!(body["code"], "STREAM_LIMIT");
    assert_eq!(body["execution"], "not_dispatched");
    assert_eq!(body["retryable"], true);
    assert_eq!(body["retry_after_ms"], 250);

    let clamped = stream_limit_response(60_000);
    let body = axum::body::to_bytes(clamped.into_body(), 1024)
        .await
        .expect("bounded clamped body");
    let body: serde_json::Value =
        serde_json::from_slice(&body).expect("clamped capacity response JSON");
    assert_eq!(body["retry_after_ms"], super::STREAM_LIMIT_RETRY_AFTER_MS);
}

#[cfg(test)]
mod consumer_authentication_status_tests {
    use super::super::{StatusCode, caller_authentication_response};
    use tunnel_catalog::{CallerAuthError, CallerVerificationError, CatalogError};

    #[tokio::test]
    async fn a_catalog_failure_is_unavailable_not_a_credential_rejection() {
        // The credential was never evaluated, so calling it rejected tells a
        // consumer holding good credentials that they were refused, and is
        // indistinguishable at the HTTP boundary from a real refusal.
        for error in [
            CallerAuthError::Catalog(CatalogError::Conflict("catalog unreachable")),
            CallerAuthError::InvalidPolicy,
            CallerAuthError::Verification(CallerVerificationError::Unavailable),
        ] {
            let response = caller_authentication_response(&error, "unit");
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(
                !response
                    .headers()
                    .contains_key(super::super::header::WWW_AUTHENTICATE)
            );
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded body");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("response JSON");
            assert_eq!(body["code"], "AUTHORIZATION_UNAVAILABLE");
            assert_eq!(body["execution"], "not_dispatched");
        }
    }

    #[tokio::test]
    async fn an_evaluated_credential_is_still_rejected_as_unauthorized() {
        // The other direction matters just as much: an availability status
        // must not start swallowing genuine credential rejections.
        // `InsufficientScope` is no longer among them: since M6-C53 it is a
        // `403`, asserted in `consumer_refusal_tests`.
        for error in [
            CallerAuthError::MissingCredential,
            CallerAuthError::Verification(CallerVerificationError::InvalidCredential),
            CallerAuthError::Verification(CallerVerificationError::Rejected),
            CallerAuthError::AmbiguousCredential,
            CallerAuthError::UnexpectedCredential,
            CallerAuthError::Expired,
            CallerAuthError::UnknownConsumer,
        ] {
            let response = caller_authentication_response(&error, "unit");
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "an evaluated credential failure must stay a rejection"
            );
            let expected = if matches!(error, CallerAuthError::MissingCredential) {
                "Bearer"
            } else {
                "Bearer error=\"invalid_token\""
            };
            assert_eq!(
                response
                    .headers()
                    .get_all(super::super::header::WWW_AUTHENTICATE)
                    .iter()
                    .count(),
                1
            );
            assert_eq!(
                response.headers()[super::super::header::WWW_AUTHENTICATE],
                expected
            );
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded body");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("response JSON");
            assert_eq!(body["code"], "UNAUTHORIZED");
            assert_eq!(body["execution"], "not_dispatched");
        }
    }

    #[tokio::test]
    async fn late_consumer_token_refusals_keep_their_body_and_publish_invalid_token() {
        for message in [
            "consumer token expired before dispatch",
            super::super::CONSUMER_TOKEN_REFUSED,
        ] {
            let response = super::super::refused_consumer_token_response(message);
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response.headers()[super::super::header::WWW_AUTHENTICATE],
                "Bearer error=\"invalid_token\""
            );
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded body");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).expect("response JSON"),
                serde_json::json!({
                    "code": "UNAUTHORIZED", "execution": "not_dispatched", "message": message,
                })
            );
        }
    }

    #[tokio::test]
    async fn opaque_peer_refusals_challenge_only_401_without_inventing_a_scope_verdict() {
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            let response =
                super::peer_failure_response(super::PeerRuntimeError::RemoteStatus(status));
            assert_eq!(response.status(), status);
            let challenge = response
                .headers()
                .get(super::super::header::WWW_AUTHENTICATE);
            assert_eq!(
                challenge.and_then(|value| value.to_str().ok()),
                (status == StatusCode::UNAUTHORIZED).then_some("Bearer")
            );
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded body");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("response JSON");
            assert_eq!(body["execution"], "not_dispatched");
            assert_eq!(body["message"], "owner forwarding did not complete");
            assert_eq!(
                body["code"],
                if status == StatusCode::UNAUTHORIZED {
                    "UNAUTHORIZED"
                } else {
                    "FORBIDDEN"
                }
            );
        }
        let grant = super::local_consumer_admission_response("unit", super::RelayError::Forbidden);
        assert_eq!(grant.status(), StatusCode::FORBIDDEN);
        assert!(
            !grant
                .headers()
                .contains_key(super::super::header::WWW_AUTHENTICATE)
        );
    }
}

#[tokio::test]
async fn final_header_extraction_moves_the_original_map_with_all_values() {
    use axum::{body::Body, extract::FromRequest};
    let request = axum::http::Request::builder()
        .header("x-example", "one")
        .header("x-example", "two")
        .body(Body::empty())
        .unwrap();
    let original = std::ptr::from_ref(&request.headers()["x-example"]);
    let super::OwnedHeaders(headers) = super::OwnedHeaders::from_request(request, &())
        .await
        .unwrap();
    assert_eq!(std::ptr::from_ref(&headers["x-example"]), original);
    assert!(headers.get_all("x-example").iter().eq(["one", "two"]));
}
