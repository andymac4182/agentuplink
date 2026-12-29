//! Admission of explicitly classified reads, before the owner can dispatch.

use std::{
    pin::pin,
    task::{Context, Poll, Waker},
};

use super::*;
use redis_transport::Stage;
use tokio::{task::unconstrained, time::timeout_at};

fn limited(shared: SharedConfig) -> (Owner, UnboundedReceiver<DuplexStream>, Arc<AtomicUsize>) {
    let (sender, peers) = unbounded_channel();
    let dials = Arc::new(AtomicUsize::new(0));
    let factory = Factory::new(
        Door {
            peers: sender,
            dials: Arc::clone(&dials),
            delay: Duration::ZERO,
            hold: None,
            fail: Arc::new(AtomicBool::new(false)),
        },
        Login::default(),
        Ready,
        ConnectConfig::default(),
    );
    let owner = Owner::new(
        Arc::new(factory),
        OwnerConfig {
            shared,
            ..OwnerConfig::default()
        },
    );
    (owner, peers, dials)
}

fn once<F: Future>(future: F) -> Poll<F::Output> {
    pin!(unconstrained(future)).poll(&mut Context::from_waker(Waker::noop()))
}

// No yield to the current-thread runtime. An old owner would enqueue the
// request and spin once its lane became live. On Pending this drops the
// acquisition before failing the assertion, without ever running that loop.
fn reject_now(owner: &Owner, request: Request, policy: RetryPolicy) {
    let result = once(owner.run_op(request, OpKind::Read, far(), policy));
    let Poll::Ready(Err(error)) = result else {
        panic!("expected rejection on the first poll, got {result:?}")
    };
    assert_eq!(error.kind(), &Kind::TooLarge);
    assert_eq!((error.stage(), error.sent()), (Stage::Check, Sent::No));
    assert_eq!(error.completed(), 0);
}

#[tokio::test(start_paused = true)]
async fn oversized_explicit_reads_never_enter_the_mailbox_or_dial() {
    let (owner, _peers, dials) = limited(SharedConfig {
        queue_bytes: 64,
        queue_commands: 1,
        ..SharedConfig::default()
    });
    // 84 and 65 wire bytes respectively. The two-command request fits
    // in bytes, but exceeds the lane's command capacity.
    reject_now(
        &owner,
        Request::new("GET").arg([b'x'; 64]),
        RetryPolicy::Never,
    );
    reject_now(
        &owner,
        Request::new("GET").arg([b'y'; 45]),
        RetryPolicy::SafeRead,
    );
    reject_now(
        &owner,
        Request::new("PING").and("PING"),
        RetryPolicy::SafeRead,
    );
    let snapshot = owner.diagnostics().snapshot();
    assert_eq!(snapshot.reasons.oversized, 3);
    assert_eq!(snapshot.reasons.capacity_refusal, 0);
    assert_eq!(snapshot.reasons.uncertain, 0);
    assert_eq!(snapshot.reasons.cancellation, 0);
    assert_eq!(snapshot.active_requests.peak, 0);
    assert_eq!(snapshot.queued_commands.peak, 0);
    assert_eq!(snapshot.queued_bytes.peak, 0);
    assert_eq!(snapshot.in_flight_batches.peak, 0);
    assert_eq!(snapshot.redis_wait.count, 0);
    owner.shutdown(far()).await.unwrap();
    assert_eq!(dials.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn an_invalid_follower_spares_its_siblings_and_the_write_between_them() {
    let (owner, mut peers, dials) = limited(SharedConfig {
        queue_bytes: 64,
        batch_bytes: 256,
        ..SharedConfig::default()
    });
    let mut a = pin!(owner.run_op(
        Request::new("GET").arg("k"),
        OpKind::Read,
        far(),
        RetryPolicy::Never
    ));
    let mut write = pin!(owner.run_op(
        Request::new("SET").arg("k").arg("new"),
        OpKind::Write,
        far(),
        RetryPolicy::Never
    ));
    let mut b = pin!(owner.run_op(
        Request::new("GET").arg("k"),
        OpKind::Read,
        far(),
        RetryPolicy::Never
    ));
    assert!(once(&mut a).is_pending());
    reject_now(
        &owner,
        Request::new("GET").arg([b'x'; 64]),
        RetryPolicy::SafeRead,
    );
    assert!(once(&mut write).is_pending());
    assert!(once(&mut b).is_pending());
    let server = async {
        let mut peer = peers.recv().await.unwrap();
        for (command, reply) in [
            ("PING", "+PONG\r\n"),
            ("GET k", "$3\r\nold\r\n"),
            ("SET k new", "+OK\r\n"),
            ("GET k", "$3\r\nnew\r\n"),
        ] {
            expect_words(&mut peer, command).await;
            peer.write_all(reply.as_bytes()).await.unwrap();
        }
        peer
    };
    let (a, write, b, _peer) = timeout_at(far(), async { tokio::join!(a, write, b, server) })
        .await
        .unwrap();
    assert_eq!(bulk(a.unwrap()), "old");
    assert_eq!(bulk(write.unwrap()), "OK");
    assert_eq!(bulk(b.unwrap()), "new");
    let snapshot = owner.diagnostics().snapshot();
    assert_eq!(snapshot.reasons.oversized, 1);
    assert_eq!(snapshot.reasons.uncertain, 0);
    assert_eq!(snapshot.active_requests.current, 0);
    assert_eq!(snapshot.queued_bytes.current, 0);
    assert_eq!(snapshot.in_flight_batches.current, 0);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    owner.shutdown(far()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn valid_reads_split_at_lane_limits_and_can_exceed_the_batch_target_alone() {
    // Each 44-byte key makes a 64-byte request. Cover the soft batch
    // target, the aggregate byte ceiling and the aggregate command ceiling.
    for (batch_bytes, queue_bytes, queue_commands) in [(32, 64, 2), (256, 64, 2), (256, 256, 1)] {
        let (owner, mut peers, _) = limited(SharedConfig {
            batch_bytes,
            queue_bytes,
            queue_commands,
            ..SharedConfig::default()
        });
        let read = |key| {
            owner.run_op(
                Request::new("GET").arg(key),
                OpKind::Read,
                far(),
                RetryPolicy::Never,
            )
        };
        let mut a = pin!(read([b'a'; 44]));
        let mut b = pin!(read([b'b'; 44]));
        assert!(once(&mut a).is_pending());
        assert!(once(&mut b).is_pending());
        let server = async {
            let mut peer = peers.recv().await.unwrap();
            expect_words(&mut peer, "PING").await;
            assert_eq!(owner.diagnostics().snapshot().queued_commands.current, 2);
            peer.write_all(b"+PONG\r\n").await.unwrap();
            for _ in 0..2 {
                let command = read_command(&mut peer).await.unwrap();
                let key = command.strip_prefix("GET ").unwrap();
                assert_eq!(key.len(), 44);
                peer.write_all(format!("$44\r\n{key}\r\n").as_bytes())
                    .await
                    .unwrap();
            }
            peer
        };
        let (a, b, _peer) = timeout_at(far(), async { tokio::join!(a, b, server) })
            .await
            .unwrap();
        assert_eq!(bulk(a.unwrap()), "a".repeat(44));
        assert_eq!(bulk(b.unwrap()), "b".repeat(44));
        assert_eq!(owner.diagnostics().snapshot().reasons.oversized, 0);
        owner.shutdown(far()).await.unwrap();
    }
}
