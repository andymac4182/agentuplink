//! Disposable loopback Redis acceptance for GitHub issues #325–#333.
//! Every live case opts in with --ignored and owns its Redis supervisor.

// Keep the shared helper's tests distinct from real.rs and upstream_tls.rs.
#[path = "support/disposable.rs"]
mod mesh_disposable;

use std::{
    net::TcpListener,
    sync::{
        Arc, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use mesh_disposable::Redis;
use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Isolation, Kind, Login, OpKind, Owner, OwnerConfig,
    PreparedScript, Request, RetryPolicy, Script, Sent, SharedConfig, SnapshotLimits, SnapshotRead,
    Stage, Value, Verify, execute_snapshot, shared_cost, unshared_cost,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    net::TcpStream,
    sync::{mpsc, watch},
    time::{Instant, sleep, timeout_at},
};

fn close(redis: Arc<Redis>) {
    Arc::into_inner(redis)
        .expect("a Redis dial is still in progress")
        .close()
        .unwrap();
}

// A factory can outlive a child. Only #325 publishes a new child after
// explicit shutdown and a supervised restart on the exact same port.
struct TcpDialer {
    child: watch::Receiver<Weak<Redis>>,
    dials: Arc<AtomicUsize>,
    delay: Duration,
}

impl Dial for TcpDialer {
    type Stream = TcpStream;

    async fn dial(&self, deadline: Instant) -> Result<TcpStream, Error> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        if !self.delay.is_zero() {
            timeout_at(deadline, sleep(self.delay))
                .await
                .map_err(|_| Error::refused("dial timed out"))?;
        }
        let redis = self
            .child
            .borrow()
            .upgrade()
            .ok_or(Error::refused("Redis fixture closed"))?;
        // Includes both liveness checks and INFO on this exact connection,
        // under the caller's deadline, before even the factory PING.
        redis
            .checked_stream(deadline)
            .await
            .map_err(|_| Error::refused("unverified Redis child"))
    }
}

struct PingVerify;

impl Verify for PingVerify {
    type Identity = ();

    async fn verify(&self, conn: &mut Fresh<'_>) -> Result<(), Error> {
        let reply = conn.run(Request::new("PING")).await?;
        match reply.value() {
            Value::Status(b"PONG") => Ok(()),
            _ => Err(Error::refused("unexpected PING reply")),
        }
    }
}

fn make_owner_delayed(
    redis: &Arc<Redis>,
    config: OwnerConfig,
    delay: Duration,
) -> (Owner, Arc<AtomicUsize>) {
    let (_, child) = watch::channel(Arc::downgrade(redis));
    make_owner(child, config, delay)
}

fn make_owner(
    child: watch::Receiver<Weak<Redis>>,
    config: OwnerConfig,
    delay: Duration,
) -> (Owner, Arc<AtomicUsize>) {
    let dials = Arc::new(AtomicUsize::new(0));
    let dial = TcpDialer {
        child,
        dials: Arc::clone(&dials),
        delay,
    };
    (owner_for(dial, config), dials)
}

fn owner_for(dial: impl Dial, config: OwnerConfig) -> Owner {
    let factory = Factory::new(dial, Login::default(), PingVerify, ConnectConfig::default());
    Owner::new(Arc::new(factory), config)
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn bulk_string(reply: &redis_transport::Reply) -> Option<String> {
    match reply.value() {
        Value::Bulk(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        Value::Null => None,
        other => panic!("expected bulk or null, got {other:?}"),
    }
}

// Neither log classification nor the dial path below starts any process.
#[tokio::test]
async fn mesh_port_collision_never_probes_the_held_listener() {
    let held = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    held.set_nonblocking(true).unwrap();
    let addr = held.local_addr().unwrap();
    let conflict = "Could not create server TCP listening socket: bind: Address already in use";
    assert_eq!(
        mesh_disposable::startup_pid(41, false, conflict).unwrap(),
        None
    );
    assert_eq!(
        mesh_disposable::startup_pid(41, true, conflict).unwrap(),
        Some(0)
    );

    // A stale factory cannot treat a listener on the old port as a restart.
    let lost = Arc::new(Redis::disconnected(addr, 41));
    let (replace, child) = watch::channel(Arc::downgrade(&lost));
    let dial = TcpDialer {
        child,
        delay: Duration::ZERO,
        dials: Arc::new(AtomicUsize::new(0)),
    };
    assert_eq!(
        dial.dial(deadline()).await.unwrap_err().kind(),
        &Kind::Refused("unverified Redis child")
    );
    close(lost);
    assert_eq!(
        dial.dial(deadline()).await.unwrap_err().kind(),
        &Kind::Refused("Redis fixture closed")
    );
    let next = Arc::new(Redis::disconnected(addr, 42));
    replace.send(Arc::downgrade(&next)).unwrap();
    assert_eq!(
        dial.dial(deadline()).await.unwrap_err().kind(),
        &Kind::Refused("unverified Redis child")
    );
    close(next);
    assert_eq!(
        held.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test(start_paused = true)]
async fn mesh_early_exit_overrides_a_ready_log() {
    use mesh_disposable::startup_pid;
    use std::io::ErrorKind;
    let ready = "Ready to accept connections tcp";
    assert_eq!(startup_pid(41, false, "").unwrap(), None);
    assert_eq!(startup_pid(41, false, ready).unwrap(), Some(41));
    for log in [
        "",
        ready,
        "bind failed",
        "Address already in use",
        "bind\nAddress already in use",
    ] {
        assert!(startup_pid(41, true, log).is_err());
    }

    // The child can also vanish after readiness. Exercise the raw check on
    // a scripted stream with EOF and with a different server answering.
    let owner = mesh_disposable::Owner::disconnected(41);
    let other = format!("process_id:42\r\nrun_id:{}\r\n", "b".repeat(40));
    let wrong = format!("${}\r\n{other}\r\n", other.len());
    for (reply, kind) in [
        ("", ErrorKind::UnexpectedEof),
        (wrong.as_str(), ErrorKind::InvalidData),
    ] {
        let (mut socket, mut peer) = duplex(256);
        peer.write_all(reply.as_bytes()).await.unwrap();
        peer.shutdown().await.unwrap();
        let result = owner.verify_stream(&mut socket, deadline()).await;
        assert_eq!(result.unwrap_err().kind(), kind);
        drop(socket);
        let mut sent = Vec::new();
        peer.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n");
    }
}

/// Issue #325: single-flight first connect, real redis-server restart recovery,
/// stats, and clean shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires redis-server"]
async fn issue_325_owner_reuses_and_recovers_after_real_redis_restart() {
    let redis = Arc::new(Redis::launch(&[], None).await);
    let addr = redis.addr;
    let (replace, child) = watch::channel(Arc::downgrade(&redis));
    let (owner, dials) = make_owner(
        child,
        OwnerConfig {
            backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            ..OwnerConfig::default()
        },
        Duration::ZERO,
    );

    let mut tasks = Vec::new();
    for _ in 0..16 {
        let owner = owner.clone();
        tasks.push(tokio::spawn(async move {
            owner.run(Request::new("PING"), deadline()).await
        }));
    }
    for task in tasks {
        assert!(task.await.unwrap().is_ok());
    }
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert_eq!(owner.stats().connections, 1);

    // Restart Redis on the same loopback port.
    close(redis);
    let held = TcpListener::bind(addr).expect("lost the restart port");
    let replacement = Arc::new(
        Redis::launch_on(&[], None, held)
            .await
            .expect("Redis could not bind its restart port"),
    );
    assert_eq!(replacement.addr, addr);
    replace.send(Arc::downgrade(&replacement)).unwrap();

    let mut recovered = false;
    let stop = Instant::now() + Duration::from_secs(5);
    while Instant::now() < stop {
        if owner
            .run_with(Request::new("PING"), stop, RetryPolicy::SafeRead)
            .await
            .is_ok()
        {
            recovered = true;
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(recovered, "owner must recover after real redis restart");
    assert!(dials.load(Ordering::SeqCst) >= 2);
    assert!(owner.stats().connections >= 2);
    assert!(owner.stats().recoveries >= 1);
    assert!(owner.stats().last_recovery.is_some());
    assert!(owner.diagnostics().snapshot().reasons.reconnects >= 1);

    assert!(owner.shutdown(deadline()).await.is_ok());
    let after = owner
        .run(Request::new("PING"), deadline())
        .await
        .unwrap_err();
    assert_eq!(after.sent(), Sent::No);
    close(replacement);
}

/// Issue #326 + #333: pre-allocation oversized rejection, held reply slots,
/// capacity return to 0, and zero secret/payload leakage in diagnostics Debug.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires redis-server"]
async fn issue_326_and_333_bounds_and_diagnostics_on_real_redis() {
    let redis = Redis::launch(&[], None).await;
    let stream = redis.checked_stream(deadline()).await.unwrap();
    let shared = redis_transport::share_verified(
        stream,
        SharedConfig {
            queue_commands: 4,
            queue_bytes: 128,
            retained_replies: 2,
            retained_bytes: 1024,
            ..SharedConfig::default()
        },
    );
    let diag = shared.diagnostics();

    let oversized = shared
        .run(
            Request::new("SET")
                .arg("secret-key-name")
                .arg("x".repeat(256)),
            deadline(),
        )
        .await
        .unwrap_err();
    assert_eq!(oversized.kind(), &Kind::TooLarge);
    assert_eq!(oversized.sent(), Sent::No);

    let r1 = shared.run(Request::new("PING"), deadline()).await.unwrap();
    let r2 = shared.run(Request::new("PING"), deadline()).await.unwrap();
    assert_eq!(diag.snapshot().retained_reply_slots.current, 2);
    assert_eq!(diag.snapshot().retained_reply_slots.limit, 2);

    let third = shared
        .run(
            Request::new("PING"),
            Instant::now() + Duration::from_millis(40),
        )
        .await
        .unwrap_err();
    assert_eq!((third.sent(), third.stage()), (Sent::No, Stage::Queue));

    drop(r1);
    drop(r2);
    let r3 = shared.run(Request::new("PING"), deadline()).await.unwrap();
    drop(r3);
    sleep(Duration::from_millis(20)).await;

    let snap = diag.snapshot();
    assert_eq!(snap.queued_commands.current, 0);
    assert_eq!(snap.queued_bytes.current, 0);
    assert_eq!(snap.active_requests.current, 0);
    assert_eq!(snap.retained_reply_slots.current, 0);
    assert!(snap.reasons.oversized >= 1);
    assert!(snap.reasons.admission_timeout >= 1);
    assert!(snap.admission_wait.count >= 3);
    assert!(snap.redis_wait.count >= 3);
    let shown = format!("{snap:?}");
    assert!(!shown.contains("secret-key-name"));
    assert!(!shown.contains("127.0.0.1"));
    shared.drain(deadline()).await.unwrap();
    redis.close().unwrap();
}

/// Issue #327: `read A, read B, write, read C` groups A+B ahead of the write,
/// and C observes the write value on real `redis-server`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires redis-server"]
async fn issue_327_owner_batches_adjacent_reads_without_crossing_write() {
    let redis = Arc::new(Redis::launch(&[], None).await);
    let (owner, _) = make_owner_delayed(
        &redis,
        OwnerConfig {
            lanes: 1,
            shared: SharedConfig {
                batches: 2,
                far_batches: 2,
                batch_commands: 16,
                ..SharedConfig::default()
            },
            ..OwnerConfig::default()
        },
        Duration::from_millis(40),
    );
    owner
        .run_op(
            Request::new("SET").arg("k").arg("old"),
            OpKind::Write,
            deadline(),
            RetryPolicy::Never,
        )
        .await
        .unwrap();

    // Verify barrier ordering on a second cold owner so A, B, write, C all
    // queue before the connection finishes dialing.
    let (owner2, _) = make_owner_delayed(&redis, OwnerConfig::default(), Duration::from_millis(60));
    let o_a = owner2.clone();
    let o_b = owner2.clone();
    let o_w = owner2.clone();
    let o_c = owner2.clone();
    let a = tokio::spawn(async move {
        o_a.run_op(
            Request::new("GET").arg("k"),
            OpKind::Read,
            deadline(),
            RetryPolicy::SafeRead,
        )
        .await
    });
    let b = tokio::spawn(async move {
        o_b.run_op(
            Request::new("GET").arg("k"),
            OpKind::Read,
            deadline(),
            RetryPolicy::SafeRead,
        )
        .await
    });
    sleep(Duration::from_millis(5)).await;
    let w = tokio::spawn(async move {
        o_w.run_op(
            Request::new("SET").arg("k").arg("new"),
            OpKind::Write,
            deadline(),
            RetryPolicy::Never,
        )
        .await
    });
    sleep(Duration::from_millis(5)).await;
    let c = tokio::spawn(async move {
        o_c.run_op(
            Request::new("GET").arg("k"),
            OpKind::Read,
            deadline(),
            RetryPolicy::SafeRead,
        )
        .await
    });

    assert_eq!(
        bulk_string(&a.await.unwrap().unwrap()).as_deref(),
        Some("old")
    );
    assert_eq!(
        bulk_string(&b.await.unwrap().unwrap()).as_deref(),
        Some("old")
    );
    assert!(w.await.unwrap().is_ok());
    assert_eq!(
        bulk_string(&c.await.unwrap().unwrap()).as_deref(),
        Some("new")
    );
    owner.shutdown(deadline()).await.unwrap();
    owner2.shutdown(deadline()).await.unwrap();
    close(redis);
}

/// Issue #328: `execute_snapshot` shares one atomic MGET on real Redis and
/// observes a removed lease on the next batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires redis-server"]
async fn issue_328_shared_mget_snapshot_and_fresh_next_batch() {
    let redis = Redis::launch(&[], None).await;
    let stream = redis.checked_stream(deadline()).await.unwrap();
    let shared = redis_transport::share_verified(stream, SharedConfig::default());

    shared
        .run(
            Request::new("MSET")
                .arg("snap:lease")
                .arg("active")
                .arg("snap:meta")
                .arg("v1")
                .arg("snap:row:a")
                .arg("alpha")
                .arg("snap:row:b")
                .arg("beta"),
            deadline(),
        )
        .await
        .unwrap();

    let iso = Isolation {
        scope: b"tenant-1".to_vec(),
        connection: 1,
        db: 0,
        layout: 1,
        semantics: 1,
    };
    let reads = [
        SnapshotRead {
            isolation: iso.clone(),
            common_keys: vec![b"snap:lease".to_vec(), b"snap:meta".to_vec()],
            row_keys: vec![b"snap:row:a".to_vec()],
            reply_budget: 256,
            cancelled: false,
        },
        SnapshotRead {
            isolation: iso,
            common_keys: vec![b"snap:lease".to_vec(), b"snap:meta".to_vec()],
            row_keys: vec![b"snap:row:b".to_vec()],
            reply_budget: 256,
            cancelled: false,
        },
    ];
    let planned = redis_transport::plan(&reads, SnapshotLimits::default());
    assert_eq!(shared_cost(&planned), (1, 4));
    assert_eq!(unshared_cost(&reads), (2, 6));

    let first = execute_snapshot(&shared, &reads, SnapshotLimits::default(), deadline()).await;
    assert_eq!(first.len(), 2);
    let r0 = first[0].as_ref().unwrap();
    let r1 = first[1].as_ref().unwrap();
    assert_eq!(r0.values[0].as_deref(), Some(b"active".as_slice()));
    assert_eq!(r0.values[2].as_deref(), Some(b"alpha".as_slice()));
    assert_eq!(r1.values[2].as_deref(), Some(b"beta".as_slice()));

    shared
        .run(Request::new("DEL").arg("snap:lease"), deadline())
        .await
        .unwrap();

    let second = execute_snapshot(&shared, &reads, SnapshotLimits::default(), deadline()).await;
    assert_eq!(second[0].as_ref().unwrap().values[0], None);
    assert_eq!(second[1].as_ref().unwrap().values[0], None);
    shared.drain(deadline()).await.unwrap();
    redis.close().unwrap();
}

/// Issue #329: Owner::script rejects mismatched source/hash before sending and
/// preserves one absolute deadline across slow connect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires redis-server"]
async fn issue_329_script_pair_check_and_single_deadline() {
    let redis = Arc::new(Redis::launch(&[], None).await);
    let (owner, dials) =
        make_owner_delayed(&redis, OwnerConfig::default(), Duration::from_millis(200));
    let bad = Script {
        source: "return 1",
        hash: "0000000000000000000000000000000000000000",
    };
    let err = owner
        .script(bad, &[] as &[&str], &[] as &[&str], deadline())
        .await
        .unwrap_err();
    assert_eq!(err.sent(), Sent::No);
    assert_eq!(dials.load(Ordering::SeqCst), 0);

    let err = owner
        .run(
            Request::new("PING"),
            Instant::now() + Duration::from_millis(50),
        )
        .await
        .unwrap_err();
    assert!(err.timed_out());
    assert_eq!(err.sent(), Sent::No);
    owner.shutdown(deadline()).await.unwrap();
    close(redis);
}

/// Issue #330: cancelling Owner::run_with mid-wait MUST release waiting slots
/// (WaitingGuard regression test).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires redis-server"]
async fn issue_330_cancelled_owner_caller_releases_waiting_slot() {
    let redis = Arc::new(Redis::launch(&[], None).await);
    let (owner, dials) = make_owner_delayed(
        &redis,
        OwnerConfig {
            waiting: 1,
            ..OwnerConfig::default()
        },
        Duration::from_secs(10),
    );
    let cancelled = {
        let owner = owner.clone();
        // Shutdown joins the delayed dial even after this caller leaves.
        let end = Instant::now() + Duration::from_secs(1);
        tokio::spawn(async move { owner.run(Request::new("PING"), end).await })
    };
    timeout_at(deadline(), async {
        while dials.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("first caller never reached the delayed dial");
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());

    // If WaitingGuard leaked, this would immediately fail with "too many callers".
    let err = owner
        .run(
            Request::new("PING"),
            Instant::now() + Duration::from_millis(40),
        )
        .await
        .unwrap_err();
    assert!(err.timed_out(), "expected timeout, got {err:?}");
    assert!(owner.diagnostics().snapshot().reasons.cancellation >= 1);
    owner.shutdown(deadline()).await.unwrap();
    close(redis);
}

// A single in-memory hop to an already verified TCP socket. No address to
// race, no redial on behalf of a cancelled caller and no detached task.
struct LossDial {
    relay: mpsc::Sender<DuplexStream>,
    dials: Arc<AtomicUsize>,
}

impl Dial for LossDial {
    type Stream = DuplexStream;

    async fn dial(&self, deadline: Instant) -> Result<DuplexStream, Error> {
        if Instant::now() >= deadline {
            return Err(Error::refused("dial timed out"));
        }
        if self.dials.fetch_add(1, Ordering::SeqCst) != 0 {
            return Err(Error::refused("unexpected retry"));
        }
        let (client, relay) = duplex(4096);
        self.relay
            .try_send(relay)
            .map_err(|_| Error::refused("reply-loss relay gone"))?;
        Ok(client)
    }
}

struct ReplyLoss {
    server: TcpStream,
    relay: mpsc::Receiver<DuplexStream>,
    dials: Arc<AtomicUsize>,
    evalsha_seen: usize,
    eval_seen: usize,
}

impl ReplyLoss {
    async fn attach(redis: &Redis) -> (Owner, Self) {
        let server = redis.checked_stream(deadline()).await.unwrap();
        let (tx, relay) = mpsc::channel(1);
        let dials = Arc::new(AtomicUsize::new(0));
        let dial = LossDial {
            relay: tx,
            dials: dials.clone(),
        };
        let proxy = Self {
            server,
            relay,
            dials,
            evalsha_seen: 0,
            eval_seen: 0,
        };
        (owner_for(dial, OwnerConfig::default()), proxy)
    }

    // Only these two tests' sequential requests and single-line replies.
    // Check whole frames even if a request or reply was split across reads.
    async fn exchange(&mut self, client: &mut DuplexStream, fields: &[&[u8]]) -> Vec<u8> {
        let expected = redis_transport::encode_command(fields, 4096).unwrap();
        let mut command = vec![0; expected.len()];
        client.read_exact(&mut command).await.unwrap();
        assert_eq!(command, expected);
        if command.starts_with(b"*4\r\n$7\r\nEVALSHA\r\n") {
            self.evalsha_seen += 1;
        }
        if command.starts_with(b"*4\r\n$4\r\nEVAL\r\n") {
            self.eval_seen += 1;
        }
        self.server.write_all(&command).await.unwrap();
        let mut reply = Vec::new();
        for _ in 0..4096 {
            reply.push(self.server.read_u8().await.unwrap());
            if reply.ends_with(b"\r\n") {
                return reply;
            }
        }
        panic!("reply-loss fixture exceeded the line limit");
    }

    async fn drop_after(&mut self, script: Option<&PreparedScript>) {
        let mut client = self.relay.recv().await.unwrap();
        let pong = self.exchange(&mut client, &[b"PING"]).await;
        assert_eq!(pong, b"+PONG\r\n");
        client.write_all(&pong).await.unwrap();

        let reply = if let Some(script) = script {
            let key = b"script:lost:counter";
            let miss = self
                .exchange(
                    &mut client,
                    &[b"EVALSHA", script.hash().as_bytes(), b"1", key],
                )
                .await;
            assert!(miss.starts_with(b"-NOSCRIPT "));
            client.write_all(&miss).await.unwrap();
            self.exchange(
                &mut client,
                &[b"EVAL", script.source().as_bytes(), b"1", key],
            )
            .await
        } else {
            self.exchange(&mut client, &[b"INCR", b"once:counter"])
                .await
        };
        assert_eq!(reply, b":1\r\n");
        // Deliver EOF only after Redis confirmed the mutation. Fail on even
        // one byte of a second write queued behind the expected command.
        client.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }
}

/// Issue #331: drop the reply after a real INCR hits `redis-server`; assert
/// mutation ran exactly once, caller sees `Sent::Unknown`, and a subsequent
/// `GET` reconciles the exact value `"1"`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires redis-server"]
async fn issue_331_dropped_reply_after_real_incr_runs_once() {
    let redis = Redis::launch(&[], None).await;
    let (owner, mut proxy) = ReplyLoss::attach(&redis).await;
    let end = deadline();
    let (result, ()) = timeout_at(end, async {
        tokio::join!(
            owner.run_op(
                Request::new("INCR").arg("once:counter"),
                OpKind::Write,
                end,
                RetryPolicy::Never,
            ),
            proxy.drop_after(None),
        )
    })
    .await
    .expect("reply loss did not complete before the deadline");
    let err = result.unwrap_err();
    assert_eq!(err.sent(), Sent::Unknown);
    assert!(!err.timed_out());
    owner.shutdown(deadline()).await.unwrap();
    assert_eq!(proxy.dials.load(Ordering::SeqCst), 1);
    drop(proxy);

    let direct = redis.checked_stream(deadline()).await.unwrap();
    let shared = redis_transport::share_verified(direct, SharedConfig::default());
    let val = shared
        .run(Request::new("GET").arg("once:counter"), deadline())
        .await
        .unwrap();
    assert_eq!(bulk_string(&val).as_deref(), Some("1"));
    shared.drain(deadline()).await.unwrap();
    redis.close().unwrap();
}

/// Issue #332: cold (`EVALSHA` -> `NOSCRIPT` -> `EVAL`), warm (`EVALSHA`),
/// and post-`SCRIPT FLUSH` recovery on real `redis-server`, proving the
/// mutating effect runs once per call and warm wire bytes are smaller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires redis-server"]
async fn issue_332_prepared_script_cold_warm_and_flush_on_real_redis() {
    let redis = Redis::launch(&[], None).await;
    let stream = redis.checked_stream(deadline()).await.unwrap();
    let shared = redis_transport::share_verified(stream, SharedConfig::default());
    let prepared = PreparedScript::new(
        "-- padding so warm EVALSHA is measurably smaller than full EVAL source\n\
         return redis.call('INCR', KEYS[1])",
    );
    let key = "script:counter";

    // Cold call
    let r1 = shared
        .script(prepared.as_script(), &[key], &[] as &[&str], deadline())
        .await
        .unwrap();
    assert!(matches!(r1.value(), Value::Integer(1)));

    // Warm call
    let r2 = shared
        .script(prepared.as_script(), &[key], &[] as &[&str], deadline())
        .await
        .unwrap();
    assert!(matches!(r2.value(), Value::Integer(2)));

    // Flush script cache and call again
    shared
        .run(Request::new("SCRIPT").arg("FLUSH"), deadline())
        .await
        .unwrap();
    let r3 = shared
        .script(prepared.as_script(), &[key], &[] as &[&str], deadline())
        .await
        .unwrap();
    assert!(matches!(r3.value(), Value::Integer(3)));

    // Warm EVALSHA bytes < full EVAL bytes
    let warm_len = Request::new("EVALSHA")
        .arg(prepared.hash())
        .number(1)
        .arg(key);
    let eval_len = Request::new("EVAL")
        .arg(prepared.source())
        .number(1)
        .arg(key);
    let warm_bytes = redis_transport::command_len(
        [
            b"EVALSHA".as_slice(),
            prepared.hash().as_bytes(),
            b"1",
            key.as_bytes(),
        ],
        4096,
    )
    .unwrap();
    let eval_bytes = redis_transport::command_len(
        [
            b"EVAL".as_slice(),
            prepared.source().as_bytes(),
            b"1",
            key.as_bytes(),
        ],
        4096,
    )
    .unwrap();
    assert!(warm_bytes < eval_bytes, "{warm_bytes} < {eval_bytes}");
    drop(warm_len);
    drop(eval_len);
    shared.drain(deadline()).await.unwrap();
    redis.close().unwrap();
}

/// Issue #332: drop the reply after a cold mutating `PreparedScript` (`EVALSHA`
/// -> `-NOSCRIPT` -> `EVAL`) hits real `redis-server`; assert the script ran
/// once, no fallback/retry ran, and the caller sees `Sent::Unknown`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires redis-server"]
async fn issue_332_lost_reply_mutating_script_runs_once() {
    let redis = Redis::launch(&[], None).await;
    let (owner, mut proxy) = ReplyLoss::attach(&redis).await;
    let prepared = PreparedScript::new("return redis.call('INCR', KEYS[1])");
    let end = deadline();
    let (result, ()) = timeout_at(end, async {
        tokio::join!(
            owner.script(
                prepared.as_script(),
                &["script:lost:counter"],
                &[] as &[&str],
                end,
            ),
            proxy.drop_after(Some(&prepared)),
        )
    })
    .await
    .expect("reply loss did not complete before the deadline");
    let err = result.unwrap_err();
    assert_eq!(err.sent(), Sent::Unknown);
    assert!(!err.timed_out());
    owner.shutdown(deadline()).await.unwrap();
    assert_eq!(proxy.dials.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.evalsha_seen, 1);
    assert_eq!(proxy.eval_seen, 1);
    drop(proxy);

    let direct = redis.checked_stream(deadline()).await.unwrap();
    let shared = redis_transport::share_verified(direct, SharedConfig::default());
    let val = shared
        .run(Request::new("GET").arg("script:lost:counter"), deadline())
        .await
        .unwrap();
    assert_eq!(bulk_string(&val).as_deref(), Some("1"));
    shared.drain(deadline()).await.unwrap();
    redis.close().unwrap();
}
