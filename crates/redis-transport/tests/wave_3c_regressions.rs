//! Hermetic regression tests covering Wave 3C issues #390–#402 in
//! `crates/redis-transport`.

use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Isolation, Kind, Login, OpKind, Owner, OwnerConfig,
    Place, Plan, Reply, ReplyLimits, Request, RetryPolicy, Sent, SharedConfig, SnapshotLimits,
    SnapshotRead, Stage, Value, Verify, execute_snapshot, plan, share_verified,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::{
        Notify,
        mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    },
    time::{Instant, sleep, timeout},
};

struct Pipe {
    peers: UnboundedSender<DuplexStream>,
    delay: Duration,
    hold: Option<Arc<Notify>>,
    dials: Arc<AtomicUsize>,
}

impl Dial for Pipe {
    type Stream = DuplexStream;

    async fn dial(&self, _deadline: Instant) -> Result<DuplexStream, Error> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        if let Some(hold) = &self.hold {
            hold.notified().await;
        }
        if !self.delay.is_zero() {
            sleep(self.delay).await;
        }
        let (client, server) = duplex(65536);
        self.peers
            .send(server)
            .map_err(|_| Error::refused("closed"))?;
        Ok(client)
    }
}

struct Ready;

impl Verify for Ready {
    type Identity = ();

    async fn verify(&self, _con: &mut Fresh<'_>) -> Result<(), Error> {
        Ok(())
    }
}

fn setup(shared: SharedConfig) -> (Owner, UnboundedReceiver<DuplexStream>) {
    setup_with(
        OwnerConfig {
            lanes: 1,
            shared,
            ..OwnerConfig::default()
        },
        Duration::from_millis(10),
        None,
    )
    .0
}

fn setup_with(
    config: OwnerConfig,
    delay: Duration,
    hold: Option<Arc<Notify>>,
) -> ((Owner, UnboundedReceiver<DuplexStream>), Arc<AtomicUsize>) {
    let (tx, rx) = unbounded_channel();
    let dials = Arc::new(AtomicUsize::new(0));
    let factory = Arc::new(Factory::new(
        Pipe {
            peers: tx,
            delay,
            hold,
            dials: Arc::clone(&dials),
        },
        Login::default(),
        Ready,
        ConnectConfig::default(),
    ));
    ((Owner::new(factory, config), rx), dials)
}

fn far() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

async fn settle() {
    for _ in 0..40 {
        tokio::task::yield_now().await;
    }
}

async fn wire(peer: &mut DuplexStream) -> String {
    let mut buf = [0; 4096];
    let n = timeout(Duration::from_secs(1), peer.read(&mut buf))
        .await
        .expect("no bytes")
        .unwrap();
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

const PING: &str = "*1\r\n$4\r\nPING\r\n";
const A: &str = "*2\r\n$3\r\nGET\r\n$1\r\na\r\n";
const B: &str = "*2\r\n$3\r\nGET\r\n$1\r\nb\r\n";
const SET: &str = "*3\r\n$3\r\nSET\r\n$1\r\na\r\n$1\r\nv\r\n";

fn one_slot() -> SharedConfig {
    SharedConfig {
        retained_replies: 1,
        ..Default::default()
    }
}

async fn warm(shared: SharedConfig) -> (Owner, DuplexStream, Reply) {
    let (owner, mut rx) = setup(shared);
    let (reply, peer) = tokio::join!(owner.run(Request::new("PING"), far()), async {
        let mut peer = rx.recv().await.unwrap();
        assert_eq!(wire(&mut peer).await, PING);
        peer.write_all(b"+PONG\r\n").await.unwrap();
        peer
    });
    settle().await;
    (owner, peer, reply.unwrap())
}

fn spawn_read(
    owner: &Owner,
    key: &'static str,
    deadline: Instant,
) -> tokio::task::JoinHandle<Result<Reply, Error>> {
    let owner = owner.clone();
    tokio::spawn(async move {
        owner
            .run_op(
                Request::new("GET").arg(key),
                OpKind::Read,
                deadline,
                RetryPolicy::Never,
            )
            .await
    })
}

// ============================================================================
// Issue #390: Cancel before shared admission & safe drain after dispatch
// ============================================================================

#[tokio::test(start_paused = true)]
async fn issue_390_cancel_before_shared_admission() {
    let (owner, mut peer, held) = warm(one_slot()).await;
    let x = owner.clone();
    let job = tokio::spawn(async move { x.run(Request::new("INCR").arg("k"), far()).await });
    settle().await;
    assert!(
        !job.is_finished(),
        "the increment should be waiting for the held slot"
    );
    assert!(
        timeout(Duration::from_millis(20), peer.read_u8())
            .await
            .is_err(),
        "expected no bytes yet"
    );
    job.abort();
    assert!(job.await.unwrap_err().is_cancelled());
    settle().await;
    drop(held);
    settle().await;
    let next = tokio::spawn(async move { owner.run(Request::new("PING"), far()).await });
    let cmd = wire(&mut peer).await;
    assert_eq!(
        cmd, PING,
        "cancelled command reached the wire before the live PING"
    );
    peer.write_all(b"+PONG\r\n").await.unwrap();
    assert!(matches!(
        next.await.unwrap().unwrap().value(),
        Value::Status(b"PONG")
    ));
}

#[tokio::test(start_paused = true)]
async fn issue_390_cancel_after_dispatch_preserves_wire_order() {
    let (owner, mut peer, held) = warm(SharedConfig::default()).await;
    drop(held);
    let x = owner.clone();
    let job = tokio::spawn(async move { x.run(Request::new("INCR").arg("k"), far()).await });
    assert_eq!(wire(&mut peer).await, "*2\r\n$4\r\nINCR\r\n$1\r\nk\r\n");
    // Cancel after bytes are already on the wire.
    job.abort();
    assert!(job.await.unwrap_err().is_cancelled());
    settle().await;
    // Peer answers the abandoned INCR, then receives a fresh PING.
    peer.write_all(b":1\r\n").await.unwrap();
    settle().await;
    let next = tokio::spawn(async move { owner.run(Request::new("PING"), far()).await });
    assert_eq!(wire(&mut peer).await, PING);
    peer.write_all(b"+PONG\r\n").await.unwrap();
    assert!(matches!(
        next.await.unwrap().unwrap().value(),
        Value::Status(b"PONG")
    ));
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires redis-server on PATH"]
async fn issue_390_cancelled_incr_does_not_change_real_redis() {
    use std::{
        os::unix::fs::DirBuilderExt,
        path::PathBuf,
        process::{Child, Command, Stdio},
    };
    use tokio::net::UnixStream;

    struct PrivateDial(PathBuf);
    impl Dial for PrivateDial {
        type Stream = UnixStream;
        async fn dial(&self, _deadline: Instant) -> Result<UnixStream, Error> {
            UnixStream::connect(&self.0)
                .await
                .map_err(|_| Error::refused("private test socket"))
        }
    }
    struct Server(Child, PathBuf);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_file(self.1.join("redis.sock"));
            let _ = std::fs::remove_dir(&self.1);
        }
    }
    let dir = PathBuf::from(format!("/tmp/uplink-probe-390-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let sock = dir.join("redis.sock");
    let child = Command::new("redis-server")
        .args(["--port", "0", "--save", "", "--appendonly", "no", "--dir"])
        .arg(&dir)
        .arg("--unixsocket")
        .arg(&sock)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _server = Server(child, dir);
    timeout(Duration::from_secs(3), async {
        while !sock.exists() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let factory = Arc::new(Factory::new(
        PrivateDial(sock.clone()),
        Login::default(),
        Ready,
        ConnectConfig::default(),
    ));
    let owner = Owner::new(
        factory,
        OwnerConfig {
            shared: one_slot(),
            ..Default::default()
        },
    );
    let held = owner
        .run(Request::new("GET").arg("k"), far())
        .await
        .unwrap();
    assert!(matches!(held.value(), Value::Null));
    let x = owner.clone();
    let job = tokio::spawn(async move { x.run(Request::new("INCR").arg("k"), far()).await });
    settle().await;
    assert!(!job.is_finished());
    job.abort();
    assert!(job.await.unwrap_err().is_cancelled());
    settle().await;
    let check = share_verified(
        UnixStream::connect(&sock).await.unwrap(),
        SharedConfig::default(),
    );
    let still_absent = check
        .run(Request::new("GET").arg("k"), far())
        .await
        .unwrap();
    assert!(matches!(still_absent.value(), Value::Null));
    drop(held);
    sleep(Duration::from_millis(75)).await;
    let after = owner
        .run(Request::new("GET").arg("k"), far())
        .await
        .unwrap();
    assert!(matches!(after.value(), Value::Null));
    owner.shutdown(far()).await.unwrap();
}

// ============================================================================
// Issue #391: Reject impossible oversized OpKind::Read without spinning
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_391_impossible_read_does_not_pin_owner() {
    let cfg = SharedConfig {
        queue_bytes: 64,
        ..Default::default()
    };
    let (owner, mut peer, reply) = warm(cfg).await;
    drop(reply);
    let mut call = Box::pin(owner.run_op(
        Request::new("GET").arg([b'x'; 256]),
        OpKind::Read,
        Instant::now() + Duration::from_millis(100),
        RetryPolicy::Never,
    ));
    let mut cx = Context::from_waker(Waker::noop());
    let mut result = call.as_mut().poll(&mut cx);
    if result.is_pending() {
        std::thread::sleep(Duration::from_millis(350));
        result = call.as_mut().poll(&mut cx);
    }
    drop(call);
    assert!(
        matches!(result, Poll::Ready(Err(ref e)) if e.sent() == Sent::No && matches!(e.kind(), Kind::TooLarge)),
        "expected immediate TooLarge and no send, got {result:?}"
    );
    // Subsequent small read and shutdown must still complete cleanly.
    let small = spawn_read(&owner, "a", far());
    assert_eq!(wire(&mut peer).await, A);
    peer.write_all(b"+ok\r\n").await.unwrap();
    assert!(matches!(
        small.await.unwrap().unwrap().value(),
        Value::Status(b"ok")
    ));
    owner.shutdown(far()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn issue_391_single_read_exceeding_batch_window_runs_alone() {
    let cfg = SharedConfig {
        batch_bytes: 16,
        queue_bytes: 128,
        ..Default::default()
    };
    let (owner, mut peer, reply) = warm(cfg).await;
    drop(reply);
    let big = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .run_op(
                    Request::new("GET").arg("0123456789abcdef"),
                    OpKind::Read,
                    far(),
                    RetryPolicy::Never,
                )
                .await
        })
    };
    let cmd = wire(&mut peer).await;
    assert_eq!(cmd, "*2\r\n$3\r\nGET\r\n$16\r\n0123456789abcdef\r\n");
    peer.write_all(b"$3\r\nval\r\n").await.unwrap();
    assert!(matches!(
        big.await.unwrap().unwrap().value(),
        Value::Bulk(b"val")
    ));
    owner.shutdown(far()).await.unwrap();
}

// ============================================================================
// Issue #392: Keep SafeRead retry ahead of later writes across reconnects
// ============================================================================

#[tokio::test(start_paused = true)]
async fn issue_392_no_retry_past_later_write() {
    let (owner, mut rx) = setup(Default::default());
    let x = owner.clone();
    let read = tokio::spawn(async move {
        x.run_with(Request::new("GET").arg("a"), far(), RetryPolicy::SafeRead)
            .await
    });
    let mut first = rx.recv().await.unwrap();
    assert_eq!(wire(&mut first).await, A);

    let x = owner.clone();
    let write =
        tokio::spawn(async move { x.run(Request::new("SET").arg("a").arg("v"), far()).await });
    settle().await;
    // The later write must stay queued while the retryable read is unresolved.
    let crossed = timeout(Duration::from_millis(40), wire(&mut first)).await;
    assert!(
        crossed.is_err(),
        "SET must not cross an unresolved SafeRead, saw {crossed:?}"
    );

    drop(first);
    let mut second = timeout(Duration::from_secs(1), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wire(&mut second).await, A);
    second.write_all(b"$1\r\nu\r\n").await.unwrap();
    let r = read.await.unwrap().unwrap();
    assert!(matches!(r.value(), Value::Bulk(b"u")));

    // Only after the retried read completes does SET go out.
    assert_eq!(wire(&mut second).await, SET);
    second.write_all(b"+OK\r\n").await.unwrap();
    assert!(matches!(
        write.await.unwrap().unwrap().value(),
        Value::Status(b"OK")
    ));
    owner.shutdown(far()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn issue_392_retry_limit_and_no_uncertain_write_replay() {
    let ((owner, mut rx), dials) = setup_with(
        OwnerConfig {
            lanes: 1,
            retries: 1,
            backoff: Duration::from_millis(5),
            ..OwnerConfig::default()
        },
        Duration::from_millis(5),
        None,
    );
    // Exhaust retries on a SafeRead across two disconnects.
    let x = owner.clone();
    let read = tokio::spawn(async move {
        x.run_with(Request::new("GET").arg("a"), far(), RetryPolicy::SafeRead)
            .await
    });
    let mut first = rx.recv().await.unwrap();
    assert_eq!(wire(&mut first).await, A);
    drop(first);
    let mut second = rx.recv().await.unwrap();
    assert_eq!(wire(&mut second).await, A);
    drop(second);
    let err = read.await.unwrap().unwrap_err();
    assert_eq!(err.sent(), Sent::Unknown);
    assert_eq!(dials.load(Ordering::SeqCst), 2);

    // An uncertain write must never be replayed.
    let x = owner.clone();
    let write = tokio::spawn(async move { x.run(Request::new("INCR").arg("k"), far()).await });
    let mut third = rx.recv().await.unwrap();
    assert_eq!(wire(&mut third).await, "*2\r\n$4\r\nINCR\r\n$1\r\nk\r\n");
    drop(third);
    let err = write.await.unwrap().unwrap_err();
    assert_eq!(err.sent(), Sent::Unknown);
    // No fourth dial triggered for replaying the mutation.
    assert!(timeout(Duration::from_millis(50), rx.recv()).await.is_err());
    owner.shutdown(far()).await.unwrap();
}

// ============================================================================
// Issue #393: Report partial pipeline completion accurately per original read
// ============================================================================

#[tokio::test(start_paused = true)]
async fn issue_393_partial_reply_count_is_per_caller() {
    let (owner, mut rx) = setup(Default::default());
    let a = spawn_read(&owner, "a", far());
    let b = spawn_read(&owner, "b", far());
    let mut peer = rx.recv().await.unwrap();
    assert_eq!(wire(&mut peer).await, format!("{A}{B}"));
    peer.write_all(b"+A\r\n").await.unwrap();
    drop(peer);
    let (a, b) = (a.await.unwrap(), b.await.unwrap());
    assert!(matches!(a.as_ref().unwrap().value(), Value::Status(b"A")));
    let b_err = b.as_ref().unwrap_err();
    assert_eq!(b_err.sent(), Sent::Unknown);
    assert_eq!(b_err.completed(), 0);
    let counts = (
        a.map_or_else(|e| e.completed(), |_| 1),
        b.map_or_else(|e| e.completed(), |_| 1),
    );
    assert_eq!(counts, (1, 0), "only the first caller's reply was received");
    owner.shutdown(far()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn issue_393_multi_command_reads_intersect_completed_prefix() {
    // Two original reads, each containing 2 commands (total 4 commands).
    for completed_replies in [1usize, 2, 3] {
        let (owner, mut rx) = setup(Default::default());
        let o1 = owner.clone();
        let o2 = owner.clone();
        let r1 = tokio::spawn(async move {
            o1.run_op(
                Request::new("GET").arg("a").and("GET").arg("a"),
                OpKind::Read,
                far(),
                RetryPolicy::Never,
            )
            .await
        });
        let r2 = tokio::spawn(async move {
            o2.run_op(
                Request::new("GET").arg("b").and("GET").arg("b"),
                OpKind::Read,
                far(),
                RetryPolicy::Never,
            )
            .await
        });
        let mut peer = rx.recv().await.unwrap();
        assert_eq!(wire(&mut peer).await, format!("{A}{A}{B}{B}"));
        let partial = "+OK\r\n".repeat(completed_replies);
        peer.write_all(partial.as_bytes()).await.unwrap();
        drop(peer);
        let (res1, res2) = (r1.await.unwrap(), r2.await.unwrap());
        match completed_replies {
            1 => {
                assert_eq!(res1.unwrap_err().completed(), 1);
                assert_eq!(res2.unwrap_err().completed(), 0);
            }
            2 => {
                let ok1 = res1.unwrap();
                assert_eq!(ok1.values().len(), 2);
                assert_eq!(res2.unwrap_err().completed(), 0);
            }
            3 => {
                let ok1 = res1.unwrap();
                assert_eq!(ok1.values().len(), 2);
                assert_eq!(res2.unwrap_err().completed(), 1);
            }
            _ => unreachable!(),
        }
        owner.shutdown(far()).await.unwrap();
    }
}

// ============================================================================
// Issue #394: Remove expired reads from an unsent merged batch
// ============================================================================

#[tokio::test(start_paused = true)]
async fn issue_394_expired_read_removed_before_first_byte() {
    let (owner, mut rx) = setup(one_slot());
    let x = owner.clone();
    let barrier = tokio::spawn(async move { x.run(Request::new("PING"), far()).await.unwrap() });
    let mut peer = rx.recv().await.unwrap();
    assert_eq!(wire(&mut peer).await, PING);
    let a = spawn_read(&owner, "a", Instant::now() + Duration::from_millis(100));
    let b = spawn_read(&owner, "b", far());
    settle().await;
    assert_eq!(owner.diagnostics().snapshot().queued_commands.current, 2);
    peer.write_all(b"+PONG\r\n").await.unwrap();
    let held = barrier.await.unwrap();
    settle().await;
    let expired = a.await.unwrap().unwrap_err();
    assert!(expired.timed_out());
    assert!(
        timeout(Duration::from_millis(1), peer.read_u8())
            .await
            .is_err()
    );
    drop(held);
    let cmd = wire(&mut peer).await;
    assert_eq!(
        (expired.sent(), cmd.as_str()),
        (Sent::No, B),
        "only the surviving read should leave"
    );
    peer.write_all(b"+B\r\n").await.unwrap();
    assert!(matches!(
        b.await.unwrap().unwrap().value(),
        Value::Status(b"B")
    ));
    owner.shutdown(far()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn issue_394_all_members_expire_before_dispatch_sends_nothing() {
    let (owner, mut peer, held) = warm(one_slot()).await;
    let short = Instant::now() + Duration::from_millis(80);
    let a = spawn_read(&owner, "a", short);
    let b = spawn_read(&owner, "b", short + Duration::from_millis(20));
    let err_a = a.await.unwrap().unwrap_err();
    let err_b = b.await.unwrap().unwrap_err();
    assert!(err_a.timed_out() && err_a.sent() == Sent::No);
    assert!(err_b.timed_out() && err_b.sent() == Sent::No);
    drop(held);
    settle().await;
    assert!(
        timeout(Duration::from_millis(20), peer.read_u8())
            .await
            .is_err(),
        "no expired reads may reach the wire"
    );
    let live = tokio::spawn({
        let owner = owner.clone();
        async move { owner.run(Request::new("PING"), far()).await }
    });
    assert_eq!(wire(&mut peer).await, PING);
    peer.write_all(b"+PONG\r\n").await.unwrap();
    assert!(matches!(
        live.await.unwrap().unwrap().value(),
        Value::Status(b"PONG")
    ));
    owner.shutdown(far()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn issue_394_unsent_merged_batch_rebuilds_without_expired_member() {
    // With retained_replies = 4 and batches = 1, a merged batch waits unsent in
    // Shared's Driver.waiting while an abandoned PING occupies the 1 in-flight batch.
    let cfg = SharedConfig {
        batches: 1,
        far_batches: 1,
        queue_commands: 4,
        queue_bytes: 128,
        retained_replies: 4,
        ..Default::default()
    };
    let (owner, mut peer, held) = warm(cfg).await;
    drop(held);
    // Hold an in-flight read batch? Instead use `run_op(OpKind::Read)` while a
    // cancelled/abandoned in-flight request holds `batches == 1` on `Shared`!
    let blocker = tokio::spawn({
        let owner = owner.clone();
        async move { owner.run(Request::new("PING"), far()).await }
    });
    assert_eq!(wire(&mut peer).await, PING);
    // Abort blocker AFTER PING is on the wire: Owner's unknown_non_safe_inflight
    // drops to 0, while Shared's Driver still has `batches == 1` waiting for
    // PING's reply!
    blocker.abort();
    let _ = blocker.await;
    settle().await;

    // Now enqueue two reads (a expires in 80ms, b lives 5s) with enough
    // retained_replies so Owner merges them into ONE batch and hands it to
    // Shared, where it waits UNSENT in `Driver.waiting` behind PING!
    let a = spawn_read(&owner, "a", Instant::now() + Duration::from_millis(80));
    let b = spawn_read(&owner, "b", far());
    let err_a = a.await.unwrap().unwrap_err();
    assert!(err_a.timed_out());
    assert_eq!(err_a.sent(), Sent::No, "a expired before dispatch");

    // Now answer the stalled PING so Shared dispatches the rebuilt batch.
    peer.write_all(b"+PONG\r\n").await.unwrap();
    assert_eq!(
        wire(&mut peer).await,
        B,
        "expired read a must be stripped from the unsent merged batch"
    );
    peer.write_all(b"+B\r\n").await.unwrap();
    assert!(matches!(
        b.await.unwrap().unwrap().value(),
        Value::Status(b"B")
    ));
    owner.shutdown(far()).await.unwrap();
}

// ============================================================================
// Issue #395: Route blocking BZMOVE commands to leased connections
// ============================================================================

#[tokio::test(start_paused = true)]
async fn issue_395_bzmove_requires_a_leased_connection() {
    for name in ["BZMOVE", "bzmove", "BzMove"] {
        assert_eq!(Request::new(name).place(), Place::Leased, "{name}");
        assert_eq!(
            Request::new("GET").arg("k").and(name).arg("s").place(),
            Place::Leased,
            "pipeline with {name}"
        );
    }
    assert_eq!(Request::new("GET").place(), Place::Shared);
    assert_eq!(Request::new("BZMPOP").place(), Place::Leased);
    assert_eq!(Request::new("BLMOVE").place(), Place::Leased);
    assert_eq!(Request::new("BZPOPMIN").place(), Place::Leased);
    assert_eq!(Request::new("BZPOPMAX").place(), Place::Leased);

    // Refused on both Shared and Owner before dispatch.
    let (client, mut peer) = duplex(4096);
    let shared = share_verified(client, SharedConfig::default());
    let err = shared
        .run(Request::new("bzmove").arg("a").arg("b"), far())
        .await
        .unwrap_err();
    assert_eq!((err.sent(), err.stage()), (Sent::No, Stage::Check));
    assert!(matches!(err.kind(), Kind::Refused(_)));
    assert!(
        timeout(Duration::from_millis(10), peer.read_u8())
            .await
            .is_err()
    );

    let (owner, mut rx) = setup(Default::default());
    let err = owner
        .run(Request::new("BZMOVE").arg("a").arg("b"), far())
        .await
        .unwrap_err();
    assert_eq!((err.sent(), err.stage()), (Sent::No, Stage::Check));
    assert!(matches!(err.kind(), Kind::Refused(_)));
    assert!(timeout(Duration::from_millis(20), rx.recv()).await.is_err());
    owner.shutdown(far()).await.unwrap();
}

// ============================================================================
// Issue #396: Enforce owner queue byte limit during connection setup
// ============================================================================

#[tokio::test(start_paused = true)]
async fn issue_396_queued_bytes_while_connecting_cancel_timeout_and_reconnect() {
    let hold = Arc::new(Notify::new());
    let ((owner, mut rx), _) = setup_with(
        OwnerConfig {
            lanes: 1,
            shared: SharedConfig {
                queue_bytes: 32,
                ..Default::default()
            },
            ..OwnerConfig::default()
        },
        Duration::from_millis(10),
        Some(Arc::clone(&hold)),
    );
    // Each GET a is 20 bytes; at most 1 (20 <= 32) may enter the owner queue.
    let jobs: Vec<_> = (0..4).map(|_| spawn_read(&owner, "a", far())).collect();
    settle().await;
    let g = owner.diagnostics().snapshot().queued_bytes;
    assert_eq!(g.limit, 32);
    assert!(
        g.current <= g.limit && g.peak <= g.limit,
        "owner queue exceeds byte limit before dial completes: {g:?}"
    );
    assert_eq!(g.current, 20);

    // Timeout while waiting for byte capacity returns Sent::No without raising peak.
    let timed = owner
        .run_op(
            Request::new("GET").arg("a"),
            OpKind::Read,
            Instant::now() + Duration::from_millis(20),
            RetryPolicy::Never,
        )
        .await
        .unwrap_err();
    assert!(timed.timed_out());
    assert_eq!((timed.sent(), timed.stage()), (Sent::No, Stage::Queue));
    assert!(owner.diagnostics().snapshot().queued_bytes.peak <= 32);

    // Abort all four waiting callers and confirm queued bytes return to 0.
    for job in jobs {
        job.abort();
        let _ = job.await;
    }
    settle().await;
    let after_cancel = owner.diagnostics().snapshot().queued_bytes;
    assert_eq!(after_cancel.current, 0);
    assert!(after_cancel.peak <= 32);

    // Unblock dial and exercise reconnect: capacity stays bounded and returns to 0.
    let a = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .run_with(Request::new("GET").arg("a"), far(), RetryPolicy::SafeRead)
                .await
        })
    };
    settle().await;
    hold.notify_waiters();
    let mut first = rx.recv().await.unwrap();
    assert_eq!(wire(&mut first).await, A);
    drop(first);
    settle().await;
    hold.notify_waiters();
    let mut second = rx.recv().await.unwrap();
    assert_eq!(wire(&mut second).await, A);
    second.write_all(b"+ok\r\n").await.unwrap();
    assert!(matches!(
        a.await.unwrap().unwrap().value(),
        Value::Status(b"ok")
    ));
    settle().await;
    let final_g = owner.diagnostics().snapshot().queued_bytes;
    assert_eq!(final_g.current, 0);
    assert!(final_g.peak <= 32);
    owner.shutdown(far()).await.unwrap();
}

// ============================================================================
// Issue #397: Keep split pipeline replies charged until their callers release
// ============================================================================

#[tokio::test(start_paused = true)]
async fn issue_397_split_views_keep_slot_capacity() {
    let (owner, mut rx) = setup(one_slot());
    let a = spawn_read(&owner, "a", far());
    let b = spawn_read(&owner, "b", far());
    let mut peer = rx.recv().await.unwrap();
    let cmd = wire(&mut peer).await;
    assert_eq!(cmd, A, "with retained_replies=1 reads must serialize");
    peer.write_all(b"+A\r\n").await.unwrap();
    let ra = a.await.unwrap().unwrap();
    assert!(
        timeout(Duration::from_millis(10), peer.read_u8())
            .await
            .is_err()
    );
    drop(ra);
    assert_eq!(wire(&mut peer).await, B);
    peer.write_all(b"+B\r\n").await.unwrap();
    assert!(matches!(
        b.await.unwrap().unwrap().value(),
        Value::Status(b"B")
    ));
    owner.shutdown(far()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn issue_397_split_views_charge_retained_bytes_and_release_on_errors() {
    let cfg = SharedConfig {
        retained_replies: 2,
        retained_bytes: 12,
        ..Default::default()
    };
    let (owner, mut rx) = setup(cfg);
    let a = spawn_read(&owner, "a", far());
    let b = spawn_read(&owner, "b", far());
    let mut peer = rx.recv().await.unwrap();
    assert_eq!(wire(&mut peer).await, format!("{A}{B}"));
    // Reply A is 14 bytes ($8\r\n12345678\r\n), reply B is 10 bytes ($4\r\nabcd\r\n).
    peer.write_all(b"$8\r\n12345678\r\n$4\r\nabcd\r\n")
        .await
        .unwrap();
    let ra = a.await.unwrap().unwrap();
    let rb = b.await.unwrap().unwrap();
    assert_eq!(
        owner.diagnostics().snapshot().retained_reply_slots.current,
        2
    );

    // Dropping rb frees 1 slot (1/2) but leaves 14 bytes >= retained_bytes (12),
    // so a third read must still block!
    drop(rb);
    let c = spawn_read(&owner, "a", far());
    settle().await;
    assert!(
        timeout(Duration::from_millis(20), peer.read_u8())
            .await
            .is_err(),
        "retained_bytes from split view ra must still block admission"
    );

    // Dropping ra frees the 14 bytes and lets c proceed.
    drop(ra);
    assert_eq!(wire(&mut peer).await, A);
    peer.write_all(b"+ok\r\n").await.unwrap();
    let rc = c.await.unwrap().unwrap();
    drop(rc);

    owner.shutdown(far()).await.unwrap();

    // Partial error in a merged batch releases the errored caller's slot immediately.
    let (owner2, mut rx2) = setup(SharedConfig {
        retained_replies: 2,
        ..Default::default()
    });
    let e1 = spawn_read(&owner2, "a", far());
    let e2 = spawn_read(&owner2, "b", far());
    let mut peer2 = rx2.recv().await.unwrap();
    assert_eq!(wire(&mut peer2).await, format!("{A}{B}"));
    peer2.write_all(b"-WRONGTYPE nope\r\n+B\r\n").await.unwrap();
    assert_eq!(
        e1.await.unwrap().unwrap_err().server().unwrap().code(),
        Some("WRONGTYPE")
    );
    let ok2 = e2.await.unwrap().unwrap();
    assert_eq!(
        owner2.diagnostics().snapshot().retained_reply_slots.current,
        1
    );
    drop(ok2);
    assert_eq!(
        owner2.diagnostics().snapshot().retained_reply_slots.current,
        0
    );
    owner2.shutdown(far()).await.unwrap();
}

// ============================================================================
// Issue #398: Respect reply size limits when merging adjacent owner reads
// ============================================================================

#[tokio::test(start_paused = true)]
async fn issue_398_group_only_if_replies_fit() {
    let cfg = SharedConfig {
        reply: ReplyLimits {
            bytes: 5,
            ..Default::default()
        },
        ..Default::default()
    };
    let (control, mut peers) = setup(cfg);
    let single = spawn_read(&control, "a", far());
    let mut socket = peers.recv().await.unwrap();
    let mut command = vec![0; A.len()];
    socket.read_exact(&mut command).await.unwrap();
    assert_eq!(command, A.as_bytes());
    socket.write_all(b"$-1\r\n").await.unwrap();
    assert!(matches!(
        single.await.unwrap().unwrap().value(),
        Value::Null
    ));
    drop((control, socket));

    let (owner, mut rx) = setup(cfg);
    let a = spawn_read(&owner, "a", far());
    let b = spawn_read(&owner, "b", far());
    let mut peer = rx.recv().await.unwrap();
    for expected in [A, B] {
        let mut request = vec![0u8; expected.len()];
        if timeout(Duration::from_millis(500), peer.read_exact(&mut request))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            assert_eq!(request, expected.as_bytes());
            if peer.write_all(b"$-1\r\n").await.is_err() {
                break;
            }
        } else {
            break;
        }
    }
    let results = [a.await.unwrap(), b.await.unwrap()];
    let successful = results
        .iter()
        .filter(|r| matches!(r, Ok(reply) if matches!(reply.value(), Value::Null)))
        .count();
    assert_eq!(
        successful, 2,
        "both missing GETs must succeed within their own reply budget, got {results:?}"
    );
    owner.shutdown(far()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn issue_398_exact_fit_merges_and_nine_bytes_splits() {
    // Exact fit: 2 GETs * 5 bytes = 10 bytes merges into one flush.
    let (owner, mut rx) = setup(SharedConfig {
        reply: ReplyLimits {
            bytes: 10,
            ..Default::default()
        },
        ..Default::default()
    });
    let a = spawn_read(&owner, "a", far());
    let b = spawn_read(&owner, "b", far());
    let mut peer = rx.recv().await.unwrap();
    assert_eq!(wire(&mut peer).await, format!("{A}{B}"));
    peer.write_all(b"$-1\r\n$-1\r\n").await.unwrap();
    assert!(matches!(a.await.unwrap().unwrap().value(), Value::Null));
    assert!(matches!(b.await.unwrap().unwrap().value(), Value::Null));
    owner.shutdown(far()).await.unwrap();

    // One byte shy (9 bytes) must split so each GET succeeds individually.
    let (owner, mut rx) = setup(SharedConfig {
        reply: ReplyLimits {
            bytes: 9,
            ..Default::default()
        },
        ..Default::default()
    });
    let a = spawn_read(&owner, "a", far());
    let b = spawn_read(&owner, "b", far());
    let mut peer = rx.recv().await.unwrap();
    assert_eq!(wire(&mut peer).await, A);
    peer.write_all(b"$-1\r\n").await.unwrap();
    assert_eq!(wire(&mut peer).await, B);
    peer.write_all(b"$-1\r\n").await.unwrap();
    assert!(matches!(a.await.unwrap().unwrap().value(), Value::Null));
    assert!(matches!(b.await.unwrap().unwrap().value(), Value::Null));
    owner.shutdown(far()).await.unwrap();
}

// ============================================================================
// Issue #399: Enforce total MGET snapshot limit on actual wire reply
// ============================================================================

fn snap_read(row_keys: Vec<Vec<u8>>, reply_budget: usize) -> SnapshotRead {
    SnapshotRead {
        isolation: Isolation {
            scope: b"s".to_vec(),
            connection: 1,
            db: 0,
            layout: 1,
            semantics: 1,
        },
        common_keys: vec![b"live".to_vec()],
        row_keys,
        reply_budget,
        cancelled: false,
    }
}

#[tokio::test(start_paused = true)]
async fn issue_399_total_snapshot_reply_is_bounded_and_drains_cleanly() {
    let (client, mut peer) = duplex(65536);
    let shared = share_verified(client, SharedConfig::default());
    let r = snap_read(vec![b"x".to_vec()], 1024);
    let reads = vec![r.clone(), r];
    let limits = SnapshotLimits {
        max_reply: 64,
        common_charge: 8,
        ..Default::default()
    };
    assert!(matches!(plan(&reads, limits), Plan::Shared { .. }));

    // 1. Oversized 275-byte frame fails both callers.
    let (rows, _) = tokio::join!(execute_snapshot(&shared, &reads, limits, far()), async {
        assert_eq!(
            wire(&mut peer).await,
            "*3\r\n$4\r\nMGET\r\n$4\r\nlive\r\n$1\r\nx\r\n"
        );
        peer.write_all(format!("*2\r\n$1\r\n1\r\n$256\r\n{}\r\n", "x".repeat(256)).as_bytes())
            .await
            .unwrap();
    });
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|res| matches!(res, Err(e) if matches!(e.kind(), Kind::TooLarge)))
    );

    // 2. Subsequent healthy read at exact limit succeeds on the same socket.
    // `*2\r\n$1\r\n1\r\n$45\r\n<45 bytes>\r\n` = 4 + 7 + 5 + 45 + 2 = 63; use 46 bytes => exact 64!
    let exact_payload = "y".repeat(46);
    let exact_frame = format!("*2\r\n$1\r\n1\r\n$46\r\n{exact_payload}\r\n");
    assert_eq!(exact_frame.len(), 64);
    let (rows, _) = tokio::join!(execute_snapshot(&shared, &reads, limits, far()), async {
        assert_eq!(
            wire(&mut peer).await,
            "*3\r\n$4\r\nMGET\r\n$4\r\nlive\r\n$1\r\nx\r\n"
        );
        peer.write_all(exact_frame.as_bytes()).await.unwrap();
    });
    assert_eq!(rows.len(), 2);
    for row in rows {
        let projected = row.unwrap();
        assert_eq!(projected.values[0].as_deref(), Some(b"1".as_slice()));
        assert_eq!(
            projected.values[1].as_deref(),
            Some(exact_payload.as_bytes())
        );
    }

    // 3. One byte over (65 bytes) fails both callers, then a final PING succeeds.
    let over_payload = "z".repeat(47);
    let over_frame = format!("*2\r\n$1\r\n1\r\n$47\r\n{over_payload}\r\n");
    assert_eq!(over_frame.len(), 65);
    let (rows, _) = tokio::join!(execute_snapshot(&shared, &reads, limits, far()), async {
        assert_eq!(
            wire(&mut peer).await,
            "*3\r\n$4\r\nMGET\r\n$4\r\nlive\r\n$1\r\nx\r\n"
        );
        peer.write_all(over_frame.as_bytes()).await.unwrap();
    });
    assert!(rows.iter().all(Result::is_err));

    let (pong, _) = tokio::join!(shared.run(Request::new("PING"), far()), async {
        assert_eq!(wire(&mut peer).await, PING);
        peer.write_all(b"+PONG\r\n").await.unwrap();
    });
    assert!(matches!(pong.unwrap().value(), Value::Status(b"PONG")));
}

// ============================================================================
// Issue #400: Charge actual projected MGET values to each caller's budget
// ============================================================================

#[tokio::test(start_paused = true)]
async fn issue_400_per_caller_projection_is_bounded() {
    let (client, mut peer) = duplex(65536);
    let shared = share_verified(client, SharedConfig::default());
    let tight = snap_read(vec![b"x".to_vec()], 32);
    let roomy = snap_read(vec![b"x".to_vec()], 1024);
    let reads = vec![tight, roomy];
    let limits = SnapshotLimits {
        max_reply: 4096,
        common_charge: 8,
        ..Default::default()
    };
    assert!(matches!(plan(&reads, limits), Plan::Shared { .. }));
    let (rows, _) = tokio::join!(execute_snapshot(&shared, &reads, limits, far()), async {
        assert_eq!(
            wire(&mut peer).await,
            "*3\r\n$4\r\nMGET\r\n$4\r\nlive\r\n$1\r\nx\r\n"
        );
        peer.write_all(format!("*2\r\n$1\r\n1\r\n$256\r\n{}\r\n", "x".repeat(256)).as_bytes())
            .await
            .unwrap();
    });
    assert_eq!(rows.len(), 2);
    assert!(matches!(rows[0], Err(ref e) if matches!(e.kind(), Kind::TooLarge)));
    let lengths: Vec<_> = rows
        .iter()
        .map(|v| {
            v.as_ref()
                .ok()
                .map(|r| r.values.iter().flatten().map(Vec::len).sum::<usize>())
        })
        .collect();
    assert_eq!(lengths, vec![None, Some(257)]);
}

#[tokio::test(start_paused = true)]
async fn issue_400_duplicates_missing_large_common_and_independent_fallback() {
    let (client, mut peer) = duplex(65536);
    let shared = share_verified(client, SharedConfig::default());
    let limits = SnapshotLimits {
        max_reply: 4096,
        common_charge: 4,
        ..Default::default()
    };

    // Duplicate slots count every materialized occurrence; missing slots cost 0.
    let dup_tight = snap_read(vec![b"d".to_vec(), b"d".to_vec()], 15); // 1 + 10 + 10 = 21 > 15
    let dup_exact = snap_read(vec![b"d".to_vec(), b"d".to_vec(), b"miss".to_vec()], 21); // 21 <= 21
    let reads = vec![dup_tight, dup_exact];
    assert!(matches!(plan(&reads, limits), Plan::Shared { .. }));
    let (rows, _) = tokio::join!(execute_snapshot(&shared, &reads, limits, far()), async {
        let _ = wire(&mut peer).await;
        peer.write_all(b"*3\r\n$1\r\n1\r\n$10\r\n0123456789\r\n$-1\r\n")
            .await
            .unwrap();
    });
    assert!(matches!(rows[0], Err(ref e) if matches!(e.kind(), Kind::TooLarge)));
    let ok = rows[1].as_ref().unwrap();
    assert_eq!(ok.index, 1);
    assert_eq!(ok.values[1].as_deref(), Some(b"0123456789".as_slice()));
    assert_eq!(ok.values[2].as_deref(), Some(b"0123456789".as_slice()));
    assert_eq!(ok.values[3], None);

    // Large common field exceeds caller 0's budget while caller 1 fits.
    let small_budget = snap_read(vec![b"miss".to_vec()], 16);
    let large_budget = snap_read(vec![b"miss".to_vec()], 128);
    let reads = vec![small_budget, large_budget];
    let (rows, _) = tokio::join!(execute_snapshot(&shared, &reads, limits, far()), async {
        let _ = wire(&mut peer).await;
        peer.write_all(format!("*2\r\n$64\r\n{}\r\n$-1\r\n", "c".repeat(64)).as_bytes())
            .await
            .unwrap();
    });
    assert!(matches!(rows[0], Err(ref e) if matches!(e.kind(), Kind::TooLarge)));
    assert_eq!(
        rows[1].as_ref().unwrap().values[0]
            .as_deref()
            .map(<[u8]>::len),
        Some(64)
    );

    // Single-caller fallback (Plan::Independent) also enforces reply_budget.
    let lone = vec![snap_read(vec![b"x".to_vec()], 8)];
    assert!(matches!(plan(&lone, limits), Plan::Independent(_)));
    let (rows, _) = tokio::join!(execute_snapshot(&shared, &lone, limits, far()), async {
        let _ = wire(&mut peer).await;
        peer.write_all(b"*2\r\n$1\r\n1\r\n$16\r\n0123456789abcdef\r\n")
            .await
            .unwrap();
    });
    assert_eq!(rows.len(), 1);
    assert!(matches!(rows[0], Err(ref e) if matches!(e.kind(), Kind::TooLarge)));
}

// ============================================================================
// Issue #401: Report live retained reply slots through Owner::diagnostics()
// ============================================================================

#[tokio::test(start_paused = true)]
async fn issue_401_owner_reports_retained_views_saturation_and_reconnect() {
    let (owner, mut rx) = setup(one_slot());
    let (reply, peer1) = tokio::join!(owner.run(Request::new("PING"), far()), async {
        let mut peer = rx.recv().await.unwrap();
        assert_eq!(wire(&mut peer).await, PING);
        peer.write_all(b"+PONG\r\n").await.unwrap();
        peer
    });
    let r1 = reply.unwrap();
    let gauge = owner.diagnostics().snapshot().retained_reply_slots;
    assert_eq!(gauge.current, 1);
    assert_eq!(gauge.peak, 1);
    assert_eq!(gauge.limit, 1);

    // Saturation while r1 is held: a short-deadline request times out cleanly.
    let timed = owner
        .run(
            Request::new("PING"),
            Instant::now() + Duration::from_millis(25),
        )
        .await
        .unwrap_err();
    assert!(timed.timed_out());
    assert_eq!(
        owner.diagnostics().snapshot().retained_reply_slots.current,
        1
    );

    // Drop peer1 while r1 is STILL held, reconnect on peer2, get r2.
    drop(peer1);
    settle().await;
    let (reply2, _peer2) = tokio::join!(owner.run(Request::new("PING"), far()), async {
        let mut peer = rx.recv().await.unwrap();
        assert_eq!(wire(&mut peer).await, PING);
        peer.write_all(b"+PONG\r\n").await.unwrap();
        peer
    });
    let r2 = reply2.unwrap();
    let both = owner.diagnostics().snapshot().retained_reply_slots;
    assert_eq!(both.current, 2);
    assert_eq!(both.peak, 2);
    drop(r1);
    assert_eq!(
        owner.diagnostics().snapshot().retained_reply_slots.current,
        1
    );
    drop(r2);
    let released = owner.diagnostics().snapshot().retained_reply_slots;
    assert_eq!(released.current, 0);
    assert_eq!(released.peak, 2);

    // Independent lanes contribute additively to the reported limit.
    let ((multi, _), _) = setup_with(
        OwnerConfig {
            lanes: 2,
            shared: SharedConfig {
                retained_replies: 3,
                ..Default::default()
            },
            ..OwnerConfig::default()
        },
        Duration::from_millis(5),
        None,
    );
    assert_eq!(multi.diagnostics().snapshot().retained_reply_slots.limit, 6);
    multi.shutdown(far()).await.unwrap();
    owner.shutdown(far()).await.unwrap();
}

// ============================================================================
// Issue #402: Release idle Redis socket when final Owner handle is dropped
// ============================================================================

#[tokio::test(start_paused = true)]
async fn issue_402_explicit_shutdown_control() {
    let (owner, mut peer, reply) = warm(one_slot()).await;
    drop(reply);
    owner.shutdown(far()).await.unwrap();
    assert_eq!(wire(&mut peer).await, "");
}

#[tokio::test(start_paused = true)]
async fn issue_402_last_idle_owner_releases_socket() {
    let (owner, mut peer, reply) = warm(one_slot()).await;
    drop(reply);
    settle().await;
    drop(owner);
    settle().await;
    let mut buf = [0];
    let read = timeout(Duration::from_secs(30), peer.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0))),
        "expected EOF after final handle dropped, got {read:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn issue_402_intermediate_clone_drop_keeps_owner_usable() {
    let (owner, mut peer, reply) = warm(one_slot()).await;
    drop(reply);
    let clone = owner.clone();
    drop(clone);
    settle().await;
    // Owner remains usable after dropping an intermediate clone.
    let next = tokio::spawn({
        let owner = owner.clone();
        async move { owner.run(Request::new("PING"), far()).await }
    });
    assert_eq!(wire(&mut peer).await, PING);
    peer.write_all(b"+PONG\r\n").await.unwrap();
    let r = next.await.unwrap().unwrap();
    assert!(matches!(r.value(), Value::Status(b"PONG")));
    drop(r);

    // Dropping the final clone releases the socket promptly.
    drop(owner);
    settle().await;
    let mut buf = [0];
    let read = timeout(Duration::from_secs(5), peer.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0))),
        "expected EOF after final handle dropped, got {read:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn issue_402_final_drop_during_slow_dial_does_not_reinstall() {
    let hold = Arc::new(Notify::new());
    let ((owner, mut rx), dials) = setup_with(
        OwnerConfig::default(),
        Duration::from_millis(5),
        Some(Arc::clone(&hold)),
    );
    let pending = {
        let owner = owner.clone();
        tokio::spawn(async move { owner.run(Request::new("PING"), far()).await })
    };
    while dials.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    pending.abort();
    let _ = pending.await;
    drop(owner);
    settle().await;
    hold.notify_waiters();
    settle().await;
    if let Ok(Some(mut peer)) = timeout(Duration::from_millis(50), rx.recv()).await {
        let mut buf = [0];
        let read = timeout(Duration::from_millis(50), peer.read(&mut buf)).await;
        assert!(matches!(read, Ok(Ok(0))));
    }
}
