//! M7-C266. Drive the same FIN, ACK, FORGET and OPEN handlers as the
//! actor loop while advancing only the planned departure clock.

use super::*;
use crate::actor::{
    Command, ExitsLetGo, HTTP_FORWARD_STREAM_OPERATION, HttpAdmission, HttpOpening, RelayError,
    StreamAdmissionReply,
};
use tokio::time::{Instant as Clock, advance};

const NEWER: u64 = STREAM_ID + 1;

fn next_call(fixture: &mut FreezeFixture) -> Result<HttpAdmission, RelayError> {
    let mut grant = fixture.grant.clone();
    grant.permissions.operations = BTreeSet::from([crate::HTTP_FORWARD_OPERATION.to_owned()]);
    let (response, mut reply) = oneshot::channel();
    fixture.actor.open_consumer_stream(
        fixture.consumer.clone(),
        fixture.device_id,
        fixture.service_id,
        grant,
        fixture.consumer_expires_at,
        Some(Uuid::new_v4().to_string()),
        StreamAdmissionReply::Http {
            response,
            opening: HttpOpening::Ordinary,
            allow_body_zstd: false,
        },
    );
    reply.try_recv().expect("prompt admission decision")
}

async fn finish(fixture: &mut FreezeFixture, id: u64) {
    let key = fixture.key.clone();
    let op = fixture.session().streams[&id].operation_id.clone();
    let generation = fixture.attempt.old_generation;
    assert!(fixture.actor.finish_http_stream(&key, id, &op));
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        [(FrameKind::Fin, 1, generation)]
    );
    fixture
        .connector_frame(Frame::fin(1, generation, id, 1, 1))
        .await;
    let (response, _closed) = oneshot::channel();
    let close = Command::CloseEchoStream {
        key,
        stream_id: id,
        operation_id: op,
        cause: None,
        peer_admission: Default::default(),
        response,
    };
    let scope = close.http_maintenance_scope();
    fixture.actor.handle(close).await;
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(forgets.len(), 1);
    assert_eq!(forgets[0].stream_id, id);
    fixture.actor.after_command_http_maintenance(scope).await;
    fixture.actor.service_held_opens(Clock::now());
}

#[tokio::test(start_paused = true)]
async fn leaving_an_overlapping_pair_can_finish_between_polls() {
    let mut fixture = FreezeFixture::new("leaving-overlap", false);
    fixture.add_stream(NEWER);
    let _older = attach_http(&mut fixture);
    let _newer = attach_http_stream(&mut fixture, NEWER, HTTP_FORWARD_STREAM_OPERATION);
    let (done, mut gone) = oneshot::channel();
    fixture
        .actor
        .begin_leaving(Clock::now(), StdDuration::from_secs(20), done);
    advance(StdDuration::from_secs(10)).await;
    let polled = Clock::now();
    fixture.actor.let_exits_go(polled).await;

    finish(&mut fixture, STREAM_ID).await;
    assert_eq!(fixture.session().streams.len(), 1);
    assert!(gone.try_recv().is_err());
    let next = fixture.session().next_stream_id;
    advance(StdDuration::from_millis(10)).await;
    assert!(matches!(
        next_call(&mut fixture),
        Err(RelayError::OwnerNotReady)
    ));
    assert_eq!(fixture.session().next_stream_id, next);
    assert_eq!(fixture.actor.freeze_hold.snapshot().currently_held, 0);
    assert!(
        fixture.drain_control().is_empty(),
        "no new OPEN reached the exit"
    );

    advance(StdDuration::from_millis(50)).await;
    finish(&mut fixture, NEWER).await;
    assert!(polled.elapsed() < StdDuration::from_millis(100));
    assert_eq!(
        gone.try_recv().expect("before next tick"),
        ExitsLetGo { idle: 1, cut: 0 }
    );
    assert!(fixture.actor.sessions.is_empty());
    assert_eq!(fixture.opens_drained, 0);
    let Ok(ControlOutbound::Text(mut text)) = fixture.control_rx.try_recv() else {
        panic!("the idle exit receives LET_GO");
    };
    text.release();
    assert!(String::from_utf8_lossy(text.as_bytes()).contains("LET_GO"));
}

#[tokio::test(start_paused = true)]
async fn leaving_a_stuck_transfer_cannot_keep_new_calls_paused() {
    let mut fixture = FreezeFixture::new("leaving-stuck", false);
    fixture.add_stream(NEWER);
    let _older = attach_http(&mut fixture);
    let _newer = attach_http_stream(&mut fixture, NEWER, HTTP_FORWARD_STREAM_OPERATION);
    let (done, mut gone) = oneshot::channel();
    fixture
        .actor
        .begin_leaving(Clock::now(), StdDuration::from_secs(20), done);
    advance(StdDuration::from_secs(10)).await;
    finish(&mut fixture, STREAM_ID).await;
    let ready = fixture.actor.freeze_hold.when_ready(fixture.key.scope());
    advance(StdDuration::from_millis(249)).await;
    fixture.actor.service_held_opens(Clock::now());
    assert!(!ready.is_cancelled());
    assert!(matches!(
        next_call(&mut fixture),
        Err(RelayError::OwnerNotReady)
    ));
    advance(StdDuration::from_millis(1)).await;
    fixture
        .actor
        .prepare_exit_after_transfer(&fixture.key, STREAM_ID);
    fixture.actor.service_held_opens(Clock::now());
    assert!(
        ready.is_cancelled(),
        "the pause cannot be renewed immediately"
    );
    assert!(matches!(
        next_call(&mut fixture),
        Ok(HttpAdmission::Admitted(_))
    ));
    assert_eq!(fixture.session().streams.len(), 2);
    assert!(gone.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn leaving_never_pauses_before_an_idle_place_is_due_or_with_no_drain() {
    for leaving in [false, true] {
        let mut fixture = FreezeFixture::new("leaving-early", false);
        fixture.add_stream(NEWER);
        let _older = attach_http(&mut fixture);
        let _newer = attach_http_stream(&mut fixture, NEWER, HTTP_FORWARD_STREAM_OPERATION);
        if leaving {
            // A different, already idle exit takes the first slot. The
            // overlapping calls on this exit must not be paused yet.
            let key = SessionKey::new(SessionIdentity {
                tenant_id: Uuid::from_u128(1),
                device_id: Uuid::from_u128(2),
                session_id: "quiet".to_owned(),
                epoch: 1,
            });
            let identity = crate::actor::stream_identity_tests::ec061_identity(&key, Utc::now());
            let (mut other, _control) = admitted_control_actor(identity, key.clone());
            let session = other.sessions.remove(&key.scope()).expect("idle exit");
            fixture.actor.sessions.insert(key.scope(), session);
            fixture.actor.begin_leaving(
                Clock::now(),
                StdDuration::from_secs(20),
                oneshot::channel().0,
            );
            fixture.actor.let_exits_go(Clock::now()).await;
            assert!(!fixture.actor.sessions.contains_key(&key.scope()));
            assert_eq!(fixture.actor.sessions.len(), 1);
        }
        finish(&mut fixture, STREAM_ID).await;
        assert!(matches!(
            next_call(&mut fixture),
            Ok(HttpAdmission::Admitted(_))
        ));
        assert_eq!(fixture.session().streams.len(), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn leaving_a_rotation_hold_is_not_an_idle_exit() {
    let mut fixture = FreezeFixture::new("leaving-held", false);
    let key = fixture.key.clone();
    fixture
        .actor
        .session_mut(&key)
        .unwrap()
        .streams
        .remove(&STREAM_ID);
    let (done, mut gone) = oneshot::channel();
    fixture
        .actor
        .begin_leaving(Clock::now(), StdDuration::from_secs(20), done);
    advance(StdDuration::from_secs(10)).await;
    fixture.quiesce_roster(&[]);
    let mut held = fixture.open();
    fixture.actor.let_idle_exit_go(&key.scope()).await;
    fixture.actor.let_exits_go(Clock::now()).await;
    assert!(fixture.actor.session_for(&key).is_some());
    assert_eq!(fixture.actor.freeze_hold.snapshot().currently_held, 1);
    assert!(matches!(
        held.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(gone.try_recv().is_err());
}
