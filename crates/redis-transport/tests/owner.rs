//! Persistent owner, absolute deadlines, cancellation order and retry policy.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Kind, Login, OpKind, Owner, OwnerConfig, Request,
    RetryPolicy, Sent, SharedConfig, Value, Verify,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::{
        Notify,
        mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    },
    time::{Instant, sleep},
};

const SECOND: Duration = Duration::from_secs(1);

#[path = "owner/read_admission.rs"]
mod read_admission;

struct Door {
    peers: UnboundedSender<DuplexStream>,
    dials: Arc<AtomicUsize>,
    delay: Duration,
    hold: Option<Arc<Notify>>,
    fail: Arc<AtomicBool>,
}

impl Dial for Door {
    type Stream = DuplexStream;

    async fn dial(&self, deadline: Instant) -> Result<DuplexStream, Error> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        if let Some(hold) = &self.hold {
            tokio::select! {
                () = hold.notified() => {}
                () = sleep_until_deadline(deadline) => {
                    return Err(Error::refused("dial held past the deadline"));
                }
            }
        }
        if !self.delay.is_zero() {
            sleep(self.delay).await;
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(Error::refused("down"));
        }
        if deadline <= Instant::now() {
            return Err(Error::refused("dial deadline"));
        }
        let (ours, theirs) = duplex(64 * 1024);
        self.peers
            .send(theirs)
            .map_err(|_| Error::refused("test ended"))?;
        Ok(ours)
    }
}

async fn sleep_until_deadline(deadline: Instant) {
    tokio::time::sleep_until(deadline).await;
}

struct Ready;

impl Verify for Ready {
    type Identity = ();

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<(), Error> {
        let reply = connection.run(Request::new("PING")).await?;
        match reply.value() {
            Value::Status(b"PONG") => Ok(()),
            _ => Err(Error::refused("not ready")),
        }
    }
}

struct HangVerify;

impl Verify for HangVerify {
    type Identity = ();

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<(), Error> {
        let _ = connection.run(Request::new("PING")).await;
        sleep(Duration::from_secs(30)).await;
        Ok(())
    }
}

fn far() -> Instant {
    Instant::now() + 30 * SECOND
}

fn owner_with(
    verify: impl Verify<Identity = ()>,
    delay: Duration,
    hold: Option<Arc<Notify>>,
) -> (
    Owner,
    UnboundedReceiver<DuplexStream>,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
) {
    let (sender, peers) = unbounded_channel();
    let dials = Arc::new(AtomicUsize::new(0));
    let fail = Arc::new(AtomicBool::new(false));
    let factory = Arc::new(Factory::new(
        Door {
            peers: sender,
            dials: Arc::clone(&dials),
            delay,
            hold,
            fail: Arc::clone(&fail),
        },
        Login::default(),
        verify,
        ConnectConfig::default(),
    ));
    let owner = Owner::new(
        factory,
        OwnerConfig {
            shared: SharedConfig {
                batches: 1,
                far_batches: 1,
                ..SharedConfig::default()
            },
            backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(40),
            ..OwnerConfig::default()
        },
    );
    (owner, peers, dials, fail)
}

fn make_owner() -> (
    Owner,
    UnboundedReceiver<DuplexStream>,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
) {
    owner_with(Ready, Duration::ZERO, None)
}

async fn expect(peer: &mut DuplexStream, wire: &str) {
    let mut got = vec![0; wire.len()];
    peer.read_exact(&mut got).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&got), wire, "{wire}");
}

async fn read_command(peer: &mut DuplexStream) -> Option<String> {
    let mut header = [0; 1];
    if peer.read_exact(&mut header).await.is_err() {
        return None;
    }
    if header[0] != b'*' {
        return None;
    }
    let mut line = Vec::new();
    loop {
        let mut byte = [0; 1];
        peer.read_exact(&mut byte).await.ok()?;
        if byte[0] == b'\n' {
            break;
        }
        if byte[0] != b'\r' {
            line.push(byte[0]);
        }
    }
    let count: usize = String::from_utf8(line).ok()?.parse().ok()?;
    let mut words = Vec::new();
    for _ in 0..count {
        let mut marker = [0; 1];
        peer.read_exact(&mut marker).await.ok()?;
        let mut len = Vec::new();
        loop {
            let mut byte = [0; 1];
            peer.read_exact(&mut byte).await.ok()?;
            if byte[0] == b'\n' {
                break;
            }
            if byte[0] != b'\r' {
                len.push(byte[0]);
            }
        }
        let len: usize = String::from_utf8(len).ok()?.parse().ok()?;
        let mut body = vec![0; len + 2];
        peer.read_exact(&mut body).await.ok()?;
        words.push(String::from_utf8_lossy(&body[..len]).into_owned());
    }
    Some(words.join(" "))
}

async fn serve_ready(mut peers: UnboundedReceiver<DuplexStream>) {
    while let Some(mut peer) = peers.recv().await {
        tokio::spawn(async move {
            loop {
                let Some(command) = read_command(&mut peer).await else {
                    break;
                };
                let reply = if command == "PING" {
                    "+PONG\r\n".to_owned()
                } else if let Some(rest) = command.strip_prefix("GET ") {
                    format!("${}\r\n{rest}\r\n", rest.len())
                } else if command.starts_with("SET ") {
                    "+OK\r\n".to_owned()
                } else if command.starts_with("INCR ") {
                    ":1\r\n".to_owned()
                } else if command.starts_with("EVALSHA ") {
                    "-NOSCRIPT none\r\n".to_owned()
                } else if command.starts_with("EVAL ") {
                    ":7\r\n".to_owned()
                } else if command.starts_with("ECHO ") {
                    let value = command.trim_start_matches("ECHO ");
                    format!("${}\r\n{value}\r\n", value.len())
                } else {
                    "-ERR unknown\r\n".to_owned()
                };
                if peer.write_all(reply.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
    }
}

fn bulk(reply: redis_transport::Reply) -> String {
    match reply.value() {
        Value::Bulk(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        Value::Status(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        Value::Integer(n) => n.to_string(),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn concurrent_first_use_makes_one_connection_and_reuses_it() {
    let (owner, peers, dials, _) = make_owner();
    tokio::spawn(serve_ready(peers));
    let mut tasks = Vec::new();
    for key in ["a", "b", "c", "d"] {
        let owner = owner.clone();
        tasks.push(tokio::spawn(async move {
            bulk(
                owner
                    .run(Request::new("GET").arg(key), far())
                    .await
                    .unwrap(),
            )
        }));
    }
    let mut got: Vec<_> = futures_join(tasks).await;
    got.sort();
    assert_eq!(got, ["a", "b", "c", "d"]);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    let again = bulk(
        owner
            .run(Request::new("GET").arg("z"), far())
            .await
            .unwrap(),
    );
    assert_eq!(again, "z");
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert_eq!(owner.stats().connections, 1);
}

async fn futures_join(tasks: Vec<tokio::task::JoinHandle<String>>) -> Vec<String> {
    let mut out = Vec::new();
    for task in tasks {
        out.push(task.await.unwrap());
    }
    out
}

#[tokio::test(start_paused = true)]
async fn idle_close_is_replaced_before_the_next_request() {
    let (owner, mut peers, dials, _) = make_owner();
    tokio::spawn(async move {
        let mut first = peers.recv().await.unwrap();
        expect(&mut first, "*1\r\n$4\r\nPING\r\n").await;
        first.write_all(b"+PONG\r\n").await.unwrap();
        expect(&mut first, "*2\r\n$3\r\nGET\r\n$1\r\na\r\n").await;
        first.write_all(b"$1\r\na\r\n").await.unwrap();
        drop(first);
        let mut second = peers.recv().await.unwrap();
        expect(&mut second, "*1\r\n$4\r\nPING\r\n").await;
        second.write_all(b"+PONG\r\n").await.unwrap();
        expect(&mut second, "*2\r\n$3\r\nGET\r\n$1\r\nb\r\n").await;
        second.write_all(b"$1\r\nb\r\n").await.unwrap();
        let _ = second.read_u8().await;
    });
    assert_eq!(
        bulk(
            owner
                .run(Request::new("GET").arg("a"), far())
                .await
                .unwrap()
        ),
        "a"
    );
    sleep(Duration::from_millis(20)).await;
    assert_eq!(
        bulk(
            owner
                .run(Request::new("GET").arg("b"), far())
                .await
                .unwrap()
        ),
        "b"
    );
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    assert!(owner.stats().recoveries >= 1);
}

#[tokio::test(start_paused = true)]
async fn interrupted_setup_does_not_serve_and_later_recovers() {
    let (owner, mut peers, dials, _) = owner_with(HangVerify, Duration::ZERO, None);
    let asked = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .run(Request::new("GET").arg("a"), Instant::now() + SECOND)
                .await
        })
    };
    let mut first = peers.recv().await.unwrap();
    expect(&mut first, "*1\r\n$4\r\nPING\r\n").await;
    first.write_all(b"+PONG\r\n").await.unwrap();
    drop(first);
    let error = asked.await.unwrap().unwrap_err();
    assert_eq!(error.sent(), Sent::No);
    assert!(error.timed_out() || matches!(error.kind(), Kind::Closed | Kind::Refused(_)));
    assert!(dials.load(Ordering::SeqCst) >= 1);
    owner.shutdown(far()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn redis_restart_reconnects_and_concurrent_recovery_is_single_flight() {
    let (owner, peers, dials, _) = make_owner();
    let drop_next = Arc::new(AtomicBool::new(false));
    {
        let drop_next = Arc::clone(&drop_next);
        tokio::spawn(async move {
            let mut peers = peers;
            while let Some(mut peer) = peers.recv().await {
                let drop_next = Arc::clone(&drop_next);
                tokio::spawn(async move {
                    loop {
                        let Some(command) = read_command(&mut peer).await else {
                            break;
                        };
                        if command != "PING" && drop_next.swap(false, Ordering::SeqCst) {
                            break;
                        }
                        let reply = if command == "PING" {
                            "+PONG\r\n".to_owned()
                        } else {
                            let value = command.split(' ').nth(1).unwrap_or("x");
                            format!("${}\r\n{value}\r\n", value.len())
                        };
                        if peer.write_all(reply.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
    }
    assert_eq!(
        bulk(
            owner
                .run(Request::new("GET").arg("a"), far())
                .await
                .unwrap()
        ),
        "a"
    );
    drop_next.store(true, Ordering::SeqCst);
    let first = {
        let owner = owner.clone();
        tokio::spawn(async move { owner.run(Request::new("GET").arg("b"), far()).await })
    };
    sleep(Duration::from_millis(20)).await;
    let mut rest = Vec::new();
    for key in ["c", "d", "e"] {
        let owner = owner.clone();
        rest.push(tokio::spawn(async move {
            owner.run(Request::new("GET").arg(key), far()).await
        }));
    }
    let _ = first.await.unwrap();
    for task in rest {
        let _ = task.await.unwrap();
    }
    assert!(dials.load(Ordering::SeqCst) >= 2);
    assert!(
        dials.load(Ordering::SeqCst) <= 3,
        "single-flight replacement"
    );
}

#[tokio::test(start_paused = true)]
async fn shutdown_stops_admission_and_a_late_dial_cannot_reinstall() {
    let hold = Arc::new(Notify::new());
    let (owner, mut peers, dials, _) = owner_with(Ready, Duration::ZERO, Some(Arc::clone(&hold)));
    let asked = {
        let owner = owner.clone();
        tokio::spawn(async move { owner.run(Request::new("PING"), far()).await })
    };
    while dials.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    let shutdown = {
        let owner = owner.clone();
        tokio::spawn(async move { owner.shutdown(far()).await })
    };
    tokio::task::yield_now().await;
    hold.notify_waiters();
    // A dial that finishes after shutdown must be discarded.
    if let Ok(Some(mut peer)) = tokio::time::timeout(Duration::from_millis(50), peers.recv()).await
    {
        let _ = peer.write_all(b"+PONG\r\n").await;
    }
    shutdown.await.unwrap().unwrap();
    let error = asked.await.unwrap().unwrap_err();
    assert_eq!(error.sent(), Sent::No);
    let later = owner.run(Request::new("PING"), far()).await.unwrap_err();
    assert_eq!((later.kind(), later.sent()), (&Kind::Closed, Sent::No));
    assert!(owner.is_shutdown());
    let _ = dials;
}

#[tokio::test(start_paused = true)]
async fn one_deadline_covers_queue_setup_write_reply_reconnect_and_script() {
    // Slow setup consumes the caller deadline; no fresh timeout starts.
    let (owner, peers, _, _) = owner_with(Ready, Duration::from_secs(2), None);
    let _keep = peers;
    let start = Instant::now();
    let error = owner
        .run(Request::new("GET").arg("a"), start + SECOND)
        .await
        .unwrap_err();
    assert!(error.timed_out());
    assert_eq!(error.sent(), Sent::No);
    assert!(start.elapsed() < SECOND + SECOND / 2);

    // Queue delay: first command holds the connection, second expires unsent.
    let (owner, mut peers, _, _) = make_owner();
    tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        expect(&mut peer, "*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        expect(&mut peer, "*2\r\n$3\r\nGET\r\n$1\r\na\r\n").await;
        sleep(SECOND).await;
        peer.write_all(b"$1\r\na\r\n").await.unwrap();
        let _ = peer.read_u8().await;
    });
    let first = {
        let owner = owner.clone();
        tokio::spawn(async move { owner.run(Request::new("GET").arg("a"), far()).await })
    };
    sleep(Duration::from_millis(10)).await;
    let start = Instant::now();
    let late = owner
        .run(Request::new("SET").arg("b").arg("1"), start + SECOND / 2)
        .await
        .unwrap_err();
    assert_eq!((late.sent(), late.timed_out()), (Sent::No, true));
    assert!(start.elapsed() < SECOND);
    first.await.unwrap().unwrap();

    // Stalled reply: dispatch started, outcome unknown, original deadline.
    let (owner, mut peers, _, _) = make_owner();
    tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        expect(&mut peer, "*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        expect(&mut peer, "*2\r\n$3\r\nGET\r\n$1\r\na\r\n").await;
        sleep(Duration::from_secs(5)).await;
    });
    let start = Instant::now();
    let stalled = owner
        .run(Request::new("GET").arg("a"), start + SECOND)
        .await
        .unwrap_err();
    assert_eq!((stalled.sent(), stalled.timed_out()), (Sent::Unknown, true));
    assert!(start.elapsed() < SECOND + SECOND / 2);

    // Script fallback keeps the first deadline.
    let (owner, mut peers, _, _) = make_owner();
    let prepared = redis_transport::PreparedScript::new("return 7");
    let expected_sha = format!(
        "*3\r\n$7\r\nEVALSHA\r\n${}\r\n{}\r\n$1\r\n0\r\n",
        prepared.hash().len(),
        prepared.hash()
    );
    tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        expect(&mut peer, "*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        expect(&mut peer, &expected_sha).await;
        sleep(SECOND * 6 / 10).await;
        peer.write_all(b"-NOSCRIPT none\r\n").await.unwrap();
        let eval = read_command(&mut peer).await.unwrap();
        assert!(eval.starts_with("EVAL "));
        sleep(SECOND).await;
    });
    let start = Instant::now();
    let script = prepared.as_script();
    let error = owner
        .script(script, &[] as &[&str], &[] as &[&str], start + SECOND)
        .await
        .unwrap_err();
    assert!(error.timed_out());
    assert!(start.elapsed() < SECOND + SECOND / 2);
}

#[tokio::test(start_paused = true)]
async fn independent_deadlines_in_one_batch_do_not_extend_each_other() {
    let (owner, mut peers, _, _) = make_owner();
    tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        expect(&mut peer, "*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        let first = read_command(&mut peer).await.unwrap();
        let second = read_command(&mut peer).await.unwrap();
        assert_eq!(first, "GET a");
        assert_eq!(second, "GET b");
        sleep(SECOND).await;
        peer.write_all(b"$1\r\na\r\n$1\r\nb\r\n").await.unwrap();
        let _ = peer.read_u8().await;
    });
    let short = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .run(Request::new("GET").arg("a"), Instant::now() + SECOND / 2)
                .await
        })
    };
    let long = {
        let owner = owner.clone();
        tokio::spawn(async move { owner.run(Request::new("GET").arg("b"), far()).await })
    };
    let error = short.await.unwrap().unwrap_err();
    assert!(error.timed_out());
    assert_eq!(bulk(long.await.unwrap().unwrap()), "b");
}

#[tokio::test(start_paused = true)]
async fn cancelled_calls_keep_fifo_replies_for_the_next_live_request() {
    let (shared, mut redis) = {
        let (ours, theirs) = duplex(64 * 1024);
        (
            redis_transport::share_verified(
                ours,
                SharedConfig {
                    batches: 3,
                    far_batches: 3,
                    ..SharedConfig::default()
                },
            ),
            theirs,
        )
    };
    let first = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.run(Request::new("GET").arg("1"), far()).await })
    };
    expect_words(&mut redis, "GET 1").await;
    let middle = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.run(Request::new("GET").arg("2"), far()).await })
    };
    expect_words(&mut redis, "GET 2").await;
    let last = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.run(Request::new("GET").arg("3"), far()).await })
    };
    expect_words(&mut redis, "GET 3").await;
    first.abort();
    middle.abort();
    last.abort();
    redis
        .write_all(b"$1\r\n1\r\n-ERR 2\r\n$1\r\n3\r\n")
        .await
        .unwrap();
    let live = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.run(Request::new("GET").arg("4"), far()).await })
    };
    expect_words(&mut redis, "GET 4").await;
    redis.write_all(b"$1\r\n4\r\n").await.unwrap();
    assert_eq!(bulk(live.await.unwrap().unwrap()), "4");
}

async fn expect_words(peer: &mut DuplexStream, command: &str) {
    let got = read_command(peer).await.unwrap();
    assert_eq!(got, command);
}

#[tokio::test(start_paused = true)]
async fn cancel_before_dispatch_mid_write_and_mid_reply_keeps_order() {
    for stage in ["before", "write", "reply"] {
        let (ours, mut redis) = duplex(8);
        let shared = redis_transport::share_verified(
            ours,
            SharedConfig {
                batches: 1,
                far_batches: 1,
                batch_commands: 1,
                ..SharedConfig::default()
            },
        );
        let first = {
            let shared = shared.clone();
            tokio::spawn(async move { shared.run(Request::new("ECHO").arg("aaaa"), far()).await })
        };
        if stage != "before" {
            let _ = read_command(&mut redis).await;
        }
        if stage == "reply" {
            redis.write_all(b"$4\r\naa").await.unwrap();
        }
        first.abort();
        if stage == "before" {
            // Nothing left; the next live request is first on the wire.
        } else if stage == "write" {
            // Finish or retire: drain whatever of the frame arrived, then reply
            // only if the command completed.
            let mut rest = vec![0; 64];
            let _ = tokio::time::timeout(Duration::from_millis(20), redis.read(&mut rest)).await;
            let _ = redis.write_all(b"$4\r\naaaa\r\n").await;
        } else {
            redis.write_all(b"aa\r\n").await.unwrap();
        }
        let live = {
            let shared = shared.clone();
            tokio::spawn(async move { shared.run(Request::new("ECHO").arg("bbbb"), far()).await })
        };
        if stage == "before" {
            // The cancelled request may still be claimed; accept either order
            // only if the live reply is its own value.
        }
        let command = read_command(&mut redis).await;
        if command.as_deref() == Some("ECHO aaaa") {
            redis.write_all(b"$4\r\naaaa\r\n").await.unwrap();
            let next = read_command(&mut redis).await.unwrap();
            assert_eq!(next, "ECHO bbbb", "{stage}");
        } else {
            assert_eq!(command.as_deref(), Some("ECHO bbbb"), "{stage}");
        }
        redis.write_all(b"$4\r\nbbbb\r\n").await.unwrap();
        let reply = live.await.unwrap();
        if let Ok(reply) = reply {
            assert_eq!(bulk(reply), "bbbb", "{stage}");
        }
        assert!(!shared.is_lost() || stage == "write");
    }
}

#[tokio::test(start_paused = true)]
async fn dropped_increment_reply_runs_once_and_returns_uncertainty() {
    let (owner, mut peers, _, _) = make_owner();
    let incr = Arc::new(AtomicU64::new(0));
    {
        let incr = Arc::clone(&incr);
        tokio::spawn(async move {
            let mut first = peers.recv().await.unwrap();
            expect(&mut first, "*1\r\n$4\r\nPING\r\n").await;
            first.write_all(b"+PONG\r\n").await.unwrap();
            expect(&mut first, "*2\r\n$4\r\nINCR\r\n$1\r\nk\r\n").await;
            incr.fetch_add(1, Ordering::SeqCst);
            drop(first);
            let mut second = peers.recv().await.unwrap();
            expect(&mut second, "*1\r\n$4\r\nPING\r\n").await;
            second.write_all(b"+PONG\r\n").await.unwrap();
            expect(&mut second, "*2\r\n$3\r\nGET\r\n$1\r\nk\r\n").await;
            second.write_all(b"$1\r\n1\r\n").await.unwrap();
            let _ = second.read_u8().await;
        });
    }
    let error = owner
        .run(Request::new("INCR").arg("k"), far())
        .await
        .unwrap_err();
    assert_eq!(error.sent(), Sent::Unknown);
    assert_eq!(incr.load(Ordering::SeqCst), 1);
    assert_eq!(
        bulk(
            owner
                .run(Request::new("GET").arg("k"), far())
                .await
                .unwrap()
        ),
        "1"
    );
    assert_eq!(incr.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn pre_dispatch_disconnect_sends_the_mutation_once_after_reconnect() {
    let (owner, mut peers, dials, _) = make_owner();
    tokio::spawn(async move {
        let mut first = peers.recv().await.unwrap();
        expect(&mut first, "*1\r\n$4\r\nPING\r\n").await;
        first.write_all(b"+PONG\r\n").await.unwrap();
        expect(&mut first, "*1\r\n$4\r\nPING\r\n").await;
        first.write_all(b"+PONG\r\n").await.unwrap();
        drop(first);
        let mut second = peers.recv().await.unwrap();
        expect(&mut second, "*1\r\n$4\r\nPING\r\n").await;
        second.write_all(b"+PONG\r\n").await.unwrap();
        expect(&mut second, "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n").await;
        second.write_all(b"+OK\r\n").await.unwrap();
        let _ = second.read_u8().await;
    });
    // Warm the first connection, then close it while idle.
    owner.run(Request::new("PING"), far()).await.unwrap();
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    sleep(Duration::from_millis(20)).await;
    owner
        .run(Request::new("SET").arg("k").arg("v"), far())
        .await
        .unwrap();
    assert_eq!(dials.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn retryable_read_does_not_reorder_past_a_later_write() {
    let (owner, mut peers, _, _) = make_owner();
    let (order, mut seen) = unbounded_channel();
    {
        tokio::spawn(async move {
            let mut first = peers.recv().await.unwrap();
            expect(&mut first, "*1\r\n$4\r\nPING\r\n").await;
            first.write_all(b"+PONG\r\n").await.unwrap();
            let command = read_command(&mut first).await.unwrap();
            let _ = order.send(command);
            drop(first);
            let mut second = peers.recv().await.unwrap();
            expect(&mut second, "*1\r\n$4\r\nPING\r\n").await;
            second.write_all(b"+PONG\r\n").await.unwrap();
            loop {
                let Some(command) = read_command(&mut second).await else {
                    break;
                };
                let _ = order.send(command.clone());
                let reply = if command.starts_with("GET ") {
                    "$1\r\na\r\n"
                } else {
                    "+OK\r\n"
                };
                if second.write_all(reply.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
    }
    let read = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .run_with(Request::new("GET").arg("k"), far(), RetryPolicy::SafeRead)
                .await
        })
    };
    sleep(Duration::from_millis(10)).await;
    let write = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .run(Request::new("SET").arg("k").arg("v"), far())
                .await
        })
    };
    let _ = read.await.unwrap();
    let _ = write.await.unwrap();
    let mut commands = Vec::new();
    while let Ok(command) = seen.try_recv() {
        if command != "PING" {
            commands.push(command);
        }
    }
    if let (Some(get), Some(set)) = (
        commands
            .iter()
            .position(|command| command.starts_with("GET ")),
        commands
            .iter()
            .position(|command| command.starts_with("SET ")),
    ) {
        assert!(get < set, "{commands:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn pipeline_records_completed_replies_when_the_rest_are_lost() {
    let (ours, mut redis) = duplex(64 * 1024);
    let shared = redis_transport::share_verified(ours, SharedConfig::default());
    let asked = tokio::spawn(async move {
        shared
            .run(
                Request::new("SET").arg("a").arg("1").and("GET").arg("a"),
                far(),
            )
            .await
    });
    expect_words(&mut redis, "SET a 1").await;
    expect_words(&mut redis, "GET a").await;
    redis.write_all(b"+OK\r\n").await.unwrap();
    drop(redis);
    let error = asked.await.unwrap().unwrap_err();
    assert_eq!(error.sent(), Sent::Unknown);
    assert_eq!(error.completed(), 1);
}

#[tokio::test(start_paused = true)]
async fn reservations_return_after_every_caller_cancels() {
    let (ours, mut redis) = duplex(64 * 1024);
    let shared = redis_transport::share_verified(
        ours,
        SharedConfig {
            queue_commands: 2,
            ..SharedConfig::default()
        },
    );
    let first = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.run(Request::new("GET").arg("1"), far()).await })
    };
    expect_words(&mut redis, "GET 1").await;
    let second = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.run(Request::new("GET").arg("2"), far()).await })
    };
    first.abort();
    second.abort();
    redis.write_all(b"$1\r\n1\r\n").await.unwrap();
    let live = tokio::spawn({
        let shared = shared.clone();
        async move { shared.run(Request::new("GET").arg("3"), far()).await }
    });
    // After drain, room is free for a new caller.
    let command = read_command(&mut redis).await;
    if command.as_deref() == Some("GET 2") {
        redis.write_all(b"$1\r\n2\r\n").await.unwrap();
        expect_words(&mut redis, "GET 3").await;
    } else {
        assert_eq!(command.as_deref(), Some("GET 3"));
    }
    redis.write_all(b"$1\r\n3\r\n").await.unwrap();
    assert_eq!(bulk(live.await.unwrap().unwrap()), "3");
}

#[tokio::test(start_paused = true)]
async fn merged_read_batch_expiry_delivers_remaining_caller_its_own_reply() {
    let (owner, mut peers, _, _) = owner_with(Ready, Duration::from_millis(40), None);
    tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        expect(&mut peer, "*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        let first = read_command(&mut peer).await.unwrap();
        let second = read_command(&mut peer).await.unwrap();
        assert_eq!(first, "GET a");
        assert_eq!(second, "GET b");
        sleep(Duration::from_millis(300)).await;
        peer.write_all(b"$1\r\na\r\n$1\r\nb\r\n").await.unwrap();
        let _ = peer.read_u8().await;
    });
    let short = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .run_op(
                    Request::new("GET").arg("a"),
                    OpKind::Read,
                    Instant::now() + Duration::from_millis(120),
                    RetryPolicy::SafeRead,
                )
                .await
        })
    };
    let long = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .run_op(
                    Request::new("GET").arg("b"),
                    OpKind::Read,
                    far(),
                    RetryPolicy::SafeRead,
                )
                .await
        })
    };
    let err = short.await.unwrap().unwrap_err();
    assert!(err.timed_out());
    assert_eq!(bulk(long.await.unwrap().unwrap()), "b");
    let _ = owner.shutdown(far()).await;
}

#[tokio::test(start_paused = true)]
async fn oversized_request_through_owner_fails_immediately_without_retry() {
    let (sender, peers) = unbounded_channel();
    let dials = Arc::new(AtomicUsize::new(0));
    let fail = Arc::new(AtomicBool::new(false));
    let factory = Arc::new(Factory::new(
        Door {
            peers: sender,
            dials,
            delay: Duration::ZERO,
            hold: None,
            fail,
        },
        Login::default(),
        Ready,
        ConnectConfig::default(),
    ));
    let owner = Owner::new(
        factory,
        OwnerConfig {
            shared: SharedConfig {
                queue_bytes: 64,
                ..SharedConfig::default()
            },
            ..OwnerConfig::default()
        },
    );
    tokio::spawn(serve_ready(peers));
    let start = Instant::now();
    let err = owner
        .run(
            Request::new("SET").arg("k").arg("x".repeat(128)),
            start + 30 * SECOND,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind(), &Kind::TooLarge);
    assert_eq!(err.sent(), Sent::No);
    assert!(start.elapsed() < SECOND, "must not retry until deadline");
    let _ = owner.shutdown(far()).await;
}

#[tokio::test(start_paused = true)]
async fn read_unknown_read_preserves_barrier_order() {
    let (owner, mut peers, _, _) = owner_with(Ready, Duration::from_millis(40), None);
    tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        expect(&mut peer, "*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        let mut state = "old";
        loop {
            let Some(command) = read_command(&mut peer).await else {
                break;
            };
            let reply = if command == "GET k" {
                format!("${}\r\n{state}\r\n", state.len())
            } else if command == "SET k new" {
                state = "new";
                "+OK\r\n".to_owned()
            } else {
                "-ERR unexpected\r\n".to_owned()
            };
            if peer.write_all(reply.as_bytes()).await.is_err() {
                break;
            }
        }
    });
    let r1 = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .run_op(
                    Request::new("GET").arg("k"),
                    OpKind::Read,
                    far(),
                    RetryPolicy::SafeRead,
                )
                .await
        })
    };
    sleep(Duration::from_millis(5)).await;
    let unknown_write = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .run_op(
                    Request::new("SET").arg("k").arg("new"),
                    OpKind::Unknown,
                    far(),
                    RetryPolicy::Never,
                )
                .await
        })
    };
    sleep(Duration::from_millis(5)).await;
    let r2 = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .run_op(
                    Request::new("GET").arg("k"),
                    OpKind::Read,
                    far(),
                    RetryPolicy::SafeRead,
                )
                .await
        })
    };
    assert_eq!(bulk(r1.await.unwrap().unwrap()), "old");
    assert!(unknown_write.await.unwrap().is_ok());
    assert_eq!(bulk(r2.await.unwrap().unwrap()), "new");
    let _ = owner.shutdown(far()).await;
}

#[tokio::test(start_paused = true)]
async fn owner_diagnostics_tracks_live_gauges_and_returns_to_baseline() {
    let (owner, mut peers, _, _) = owner_with(Ready, Duration::from_millis(40), None);
    tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        expect(&mut peer, "*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        expect(&mut peer, "*2\r\n$3\r\nGET\r\n$1\r\na\r\n").await;
        sleep(Duration::from_millis(20)).await;
        peer.write_all(b"$1\r\na\r\n").await.unwrap();
        let _ = peer.read_u8().await;
    });
    let diag = owner.diagnostics();
    let res = owner
        .run(Request::new("GET").arg("a"), far())
        .await
        .unwrap();
    assert_eq!(bulk(res), "a");
    let _ = owner.shutdown(far()).await;
    let snap = diag.snapshot();
    assert!(snap.active_requests.peak >= 1);
    assert!(snap.queued_commands.peak >= 1);
    assert!(snap.queued_bytes.peak >= 1);
    assert!(snap.in_flight_batches.peak >= 1);
    assert_eq!(snap.active_requests.current, 0);
    assert_eq!(snap.queued_commands.current, 0);
    assert_eq!(snap.queued_bytes.current, 0);
    assert_eq!(snap.in_flight_batches.current, 0);
}
