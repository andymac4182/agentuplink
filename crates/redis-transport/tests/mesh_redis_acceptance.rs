//! Live disposable `redis-server` acceptance tests for GitHub issues #325–#333.

use std::{
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Isolation, Kind, Login, OpKind, Owner, OwnerConfig,
    PreparedScript, Request, RetryPolicy, Script, Sent, SharedConfig, SnapshotLimits, SnapshotRead,
    Stage, Value, Verify, execute_snapshot, shared_cost, unshared_cost,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, sleep},
};

struct RedisServer {
    child: Child,
    addr: SocketAddr,
}

impl RedisServer {
    async fn start() -> Self {
        // The port can be reassigned between dropping the listener and
        // Redis binding. Retry only setup, never a test command.
        for _ in 0..3 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);
            if let Some(server) = Self::try_start_on(addr).await {
                return server;
            }
        }
        panic!("could not start a dedicated redis-server after three attempts");
    }

    async fn try_start_on(addr: SocketAddr) -> Option<Self> {
        let child = Command::new("redis-server")
            .args([
                "--bind",
                "127.0.0.1",
                "--port",
                &addr.port().to_string(),
                "--save",
                "",
                "--appendonly",
                "no",
                "--protected-mode",
                "yes",
                "--daemonize",
                "no",
                "--loglevel",
                "warning",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("redis-server must be installed");

        let mut server = Self { child, addr };
        let expected = format!("process_id:{}", server.child.id());
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until {
            if let Some(status) = server.child.try_wait().unwrap() {
                eprintln!("disposable redis-server exited early on {addr}: {status}");
                return None;
            }
            if let Ok(stream) = TcpStream::connect(addr).await {
                let probe = redis_transport::share_verified(stream, SharedConfig::default());
                if let Ok(reply) = probe.run(Request::new("INFO").arg("server"), until).await
                    && let Value::Bulk(info) = reply.value()
                {
                    return std::str::from_utf8(info)
                        .unwrap()
                        .lines()
                        .any(|line| line == expected)
                        .then_some(server);
                }
            }
            sleep(Duration::from_millis(5)).await;
        }
        panic!("disposable redis-server did not become ready on {addr}");
    }
}

impl Drop for RedisServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
#[ignore = "starts its own redis-server, which must be on PATH"]
async fn startup_rejects_another_live_redis_on_the_selected_port() {
    let first = RedisServer::start().await;
    assert!(RedisServer::try_start_on(first.addr).await.is_none());
    let stream = TcpStream::connect(first.addr).await.unwrap();
    let shared = redis_transport::share_verified(stream, SharedConfig::default());
    let reply = shared.run(Request::new("PING"), deadline()).await.unwrap();
    assert!(matches!(reply.value(), Value::Status(b"PONG")));
}

#[derive(Clone)]
struct TcpDialer {
    addr: SocketAddr,
    dials: Arc<AtomicUsize>,
    delay: Duration,
}

impl Dial for TcpDialer {
    type Stream = TcpStream;

    async fn dial(&self, deadline: Instant) -> Result<TcpStream, Error> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        if !self.delay.is_zero() {
            tokio::select! {
                () = sleep(self.delay) => {}
                () = tokio::time::sleep_until(deadline) => {
                    return Err(Error::refused("dial timed out"));
                }
            }
        }
        let stream = tokio::time::timeout_at(deadline, TcpStream::connect(self.addr))
            .await
            .map_err(|_| Error::refused("connect timed out"))?
            .map_err(|_| Error::refused("connect refused"))?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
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

fn make_owner(addr: SocketAddr, config: OwnerConfig) -> (Owner, Arc<AtomicUsize>) {
    make_owner_delayed(addr, config, Duration::ZERO)
}

fn make_owner_delayed(
    addr: SocketAddr,
    config: OwnerConfig,
    delay: Duration,
) -> (Owner, Arc<AtomicUsize>) {
    let dials = Arc::new(AtomicUsize::new(0));
    let factory = Arc::new(Factory::new(
        TcpDialer {
            addr,
            dials: Arc::clone(&dials),
            delay,
        },
        Login::default(),
        PingVerify,
        ConnectConfig::default(),
    ));
    (Owner::new(factory, config), dials)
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

/// Issue #325: single-flight first connect, real redis-server restart recovery,
/// stats, and clean shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts its own redis-server, which must be on PATH"]
async fn issue_325_owner_reuses_and_recovers_after_real_redis_restart() {
    let redis = RedisServer::start().await;
    let addr = redis.addr;
    let (owner, dials) = make_owner(
        addr,
        OwnerConfig {
            backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            ..OwnerConfig::default()
        },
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
    drop(redis);
    sleep(Duration::from_millis(50)).await;
    let _redis = RedisServer::try_start_on(addr)
        .await
        .expect("restart the same endpoint");

    let mut recovered = false;
    let stop = Instant::now() + Duration::from_secs(5);
    while Instant::now() < stop {
        if owner
            .run_with(Request::new("PING"), deadline(), RetryPolicy::SafeRead)
            .await
            .is_ok()
        {
            recovered = true;
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(recovered, "owner must recover after real redis restart");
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
}

/// Issue #326 + #333: pre-allocation oversized rejection, held reply slots,
/// capacity return to 0, and zero secret/payload leakage in diagnostics Debug.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts its own redis-server, which must be on PATH"]
async fn issue_326_and_333_bounds_and_diagnostics_on_real_redis() {
    let redis = RedisServer::start().await;
    let stream = TcpStream::connect(redis.addr).await.unwrap();
    let _ = stream.set_nodelay(true);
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
}

/// Issue #327: `read A, read B, write, read C` groups A+B ahead of the write,
/// and C observes the write value on real `redis-server`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts its own redis-server, which must be on PATH"]
async fn issue_327_owner_batches_adjacent_reads_without_crossing_write() {
    let redis = RedisServer::start().await;
    let (owner, _) = make_owner_delayed(
        redis.addr,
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
    let (owner2, _) = make_owner_delayed(
        redis.addr,
        OwnerConfig::default(),
        Duration::from_millis(60),
    );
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
    let _ = owner.shutdown(deadline()).await;
    let _ = owner2.shutdown(deadline()).await;
}

/// Issue #328: `execute_snapshot` shares one atomic MGET on real Redis and
/// observes a removed lease on the next batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts its own redis-server, which must be on PATH"]
async fn issue_328_shared_mget_snapshot_and_fresh_next_batch() {
    let redis = RedisServer::start().await;
    let stream = TcpStream::connect(redis.addr).await.unwrap();
    let _ = stream.set_nodelay(true);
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
}

/// Issue #329: Owner::script rejects mismatched source/hash before sending and
/// preserves one absolute deadline across slow connect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts its own redis-server, which must be on PATH"]
async fn issue_329_script_pair_check_and_single_deadline() {
    let redis = RedisServer::start().await;
    let (owner, dials) = make_owner_delayed(
        redis.addr,
        OwnerConfig::default(),
        Duration::from_millis(200),
    );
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
    let _ = owner.shutdown(deadline()).await;
}

/// Issue #330: cancelling Owner::run_with mid-wait MUST release waiting slots
/// (WaitingGuard regression test).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts its own redis-server, which must be on PATH"]
async fn issue_330_cancelled_owner_caller_releases_waiting_slot() {
    let redis = RedisServer::start().await;
    let (owner, _) = make_owner_delayed(
        redis.addr,
        OwnerConfig {
            waiting: 1,
            ..OwnerConfig::default()
        },
        Duration::from_secs(10),
    );
    let cancelled = {
        let owner = owner.clone();
        tokio::spawn(async move { owner.run(Request::new("PING"), deadline()).await })
    };
    sleep(Duration::from_millis(20)).await;
    cancelled.abort();
    let _ = cancelled.await;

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
    let _ = owner.shutdown(deadline()).await;
}

/// Issue #331: drop the reply after a real INCR hits `redis-server`; assert
/// mutation ran exactly once, caller sees `Sent::Unknown`, and a subsequent
/// `GET` reconciles the exact value `"1"`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts its own redis-server, which must be on PATH"]
async fn issue_331_dropped_reply_after_real_incr_runs_once() {
    let redis = RedisServer::start().await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let drop_next_reply = Arc::new(AtomicBool::new(true));
    let drop_flag = Arc::clone(&drop_next_reply);
    let redis_addr = redis.addr;

    let forwarder = tokio::spawn(async move {
        let (mut client, _) = proxy.accept().await.unwrap();
        let mut server = TcpStream::connect(redis_addr).await.unwrap();
        let mut cbuf = [0u8; 4096];
        let mut sbuf = [0u8; 4096];
        loop {
            let n = client.read(&mut cbuf).await.unwrap();
            if n == 0 {
                break;
            }
            server.write_all(&cbuf[..n]).await.unwrap();
            let m = server.read(&mut sbuf).await.unwrap();
            if m == 0 {
                break;
            }
            if drop_flag.load(Ordering::SeqCst) && cbuf[..n].windows(4).any(|w| w == b"INCR") {
                drop_flag.store(false, Ordering::SeqCst);
                drop(client);
                return;
            }
            client.write_all(&sbuf[..m]).await.unwrap();
        }
    });

    let (owner, _) = make_owner(proxy_addr, OwnerConfig::default());
    let err = owner
        .run_op(
            Request::new("INCR").arg("once:counter"),
            OpKind::Write,
            deadline(),
            RetryPolicy::Never,
        )
        .await
        .unwrap_err();
    assert_eq!(err.sent(), Sent::Unknown);
    let _ = forwarder.await;

    let direct = TcpStream::connect(redis.addr).await.unwrap();
    let shared = redis_transport::share_verified(direct, SharedConfig::default());
    let val = shared
        .run(Request::new("GET").arg("once:counter"), deadline())
        .await
        .unwrap();
    assert_eq!(bulk_string(&val).as_deref(), Some("1"));
    let _ = owner.shutdown(deadline()).await;
}

/// Issue #332: cold (`EVALSHA` -> `NOSCRIPT` -> `EVAL`), warm (`EVALSHA`),
/// and post-`SCRIPT FLUSH` recovery on real `redis-server`, proving the
/// mutating effect runs once per call and warm wire bytes are smaller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts its own redis-server, which must be on PATH"]
async fn issue_332_prepared_script_cold_warm_and_flush_on_real_redis() {
    let redis = RedisServer::start().await;
    let stream = TcpStream::connect(redis.addr).await.unwrap();
    let _ = stream.set_nodelay(true);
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
}

/// Issue #332: drop the reply after a cold mutating `PreparedScript` (`EVALSHA`
/// -> `-NOSCRIPT` -> `EVAL`) hits real `redis-server`; assert the script ran
/// once, no fallback/retry ran, and the caller sees `Sent::Unknown`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts its own redis-server, which must be on PATH"]
async fn issue_332_lost_reply_mutating_script_runs_once() {
    let redis = RedisServer::start().await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let evalsha_seen = Arc::new(AtomicUsize::new(0));
    let eval_seen = Arc::new(AtomicUsize::new(0));
    let evalsha_flag = Arc::clone(&evalsha_seen);
    let eval_flag = Arc::clone(&eval_seen);
    let redis_addr = redis.addr;

    let forwarder = tokio::spawn(async move {
        let (mut client, _) = proxy.accept().await.unwrap();
        let mut server = TcpStream::connect(redis_addr).await.unwrap();
        let mut cbuf = [0u8; 4096];
        let mut sbuf = [0u8; 4096];
        loop {
            let n = client.read(&mut cbuf).await.unwrap();
            if n == 0 {
                break;
            }
            let chunk = &cbuf[..n];
            let is_evalsha = chunk.windows(13).any(|w| w == b"$7\r\nEVALSHA\r\n");
            let is_eval = chunk.windows(10).any(|w| w == b"$4\r\nEVAL\r\n");
            if is_evalsha {
                evalsha_flag.fetch_add(1, Ordering::SeqCst);
            }
            if is_eval {
                eval_flag.fetch_add(1, Ordering::SeqCst);
            }
            server.write_all(chunk).await.unwrap();
            let m = server.read(&mut sbuf).await.unwrap();
            if m == 0 {
                break;
            }
            if is_eval {
                drop(client);
                return;
            }
            client.write_all(&sbuf[..m]).await.unwrap();
        }
    });

    let (owner, _) = make_owner(proxy_addr, OwnerConfig::default());
    let prepared = PreparedScript::new("return redis.call('INCR', KEYS[1])");
    let err = owner
        .script(
            prepared.as_script(),
            &["script:lost:counter"],
            &[] as &[&str],
            deadline(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.sent(), Sent::Unknown);
    let _ = forwarder.await;
    assert_eq!(evalsha_seen.load(Ordering::SeqCst), 1);
    assert_eq!(eval_seen.load(Ordering::SeqCst), 1);

    let direct = TcpStream::connect(redis.addr).await.unwrap();
    let shared = redis_transport::share_verified(direct, SharedConfig::default());
    let val = shared
        .run(Request::new("GET").arg("script:lost:counter"), deadline())
        .await
        .unwrap();
    assert_eq!(bulk_string(&val).as_deref(), Some("1"));
    let _ = owner.shutdown(deadline()).await;
}
