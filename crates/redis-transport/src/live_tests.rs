//! Library tests for prepared scripts and diagnostics against a duplex peer.

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    time::{Instant, sleep},
};

use crate::{
    Kind, PreparedScript, Request, Script, Sent, Shared, SharedConfig, Stage, share_verified,
};

const SECOND: Duration = Duration::from_secs(1);

struct Peer(DuplexStream);

impl Peer {
    async fn read_command(&mut self) -> Vec<u8> {
        let mut header = [0; 1];
        self.0.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], b'*');
        let mut line = Vec::new();
        loop {
            let mut byte = [0; 1];
            self.0.read_exact(&mut byte).await.unwrap();
            line.push(byte[0]);
            if line.ends_with(b"\r\n") {
                break;
            }
        }
        let count: usize = std::str::from_utf8(&line[..line.len() - 2])
            .unwrap()
            .parse()
            .unwrap();
        let mut wire = Vec::from(b"*");
        wire.extend_from_slice(&line);
        for _ in 0..count {
            let mut prefix = [0; 1];
            self.0.read_exact(&mut prefix).await.unwrap();
            assert_eq!(prefix[0], b'$');
            let mut len_line = Vec::new();
            loop {
                let mut byte = [0; 1];
                self.0.read_exact(&mut byte).await.unwrap();
                len_line.push(byte[0]);
                if len_line.ends_with(b"\r\n") {
                    break;
                }
            }
            let len: usize = std::str::from_utf8(&len_line[..len_line.len() - 2])
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0; len + 2];
            self.0.read_exact(&mut body).await.unwrap();
            wire.push(b'$');
            wire.extend_from_slice(&len_line);
            wire.extend_from_slice(&body);
        }
        wire
    }

    async fn say(&mut self, bytes: &[u8]) {
        self.0.write_all(bytes).await.unwrap();
    }
}

fn connect_with(config: SharedConfig) -> (Shared, Peer) {
    let (ours, theirs) = duplex(64 * 1024);
    (share_verified(ours, config), Peer(theirs))
}

fn words(wire: &[u8]) -> Vec<Vec<u8>> {
    let text = wire;
    let mut at = 0;
    assert_eq!(text[at], b'*');
    at += 1;
    let end = text[at..]
        .windows(2)
        .position(|pair| pair == b"\r\n")
        .unwrap()
        + at;
    let count: usize = std::str::from_utf8(&text[at..end])
        .unwrap()
        .parse()
        .unwrap();
    at = end + 2;
    let mut out = Vec::new();
    for _ in 0..count {
        assert_eq!(text[at], b'$');
        at += 1;
        let end = text[at..]
            .windows(2)
            .position(|pair| pair == b"\r\n")
            .unwrap()
            + at;
        let len: usize = std::str::from_utf8(&text[at..end])
            .unwrap()
            .parse()
            .unwrap();
        at = end + 2;
        out.push(text[at..at + len].to_vec());
        at += len + 2;
    }
    out
}

#[tokio::test]
async fn prepared_script_cold_warm_and_flush_fallback() {
    let prepared = PreparedScript::new(
        "local n = 0 for i = 1, 8 do n = n + i end return n -- warm path is smaller than EVAL",
    );
    let (shared, mut peer) = connect_with(SharedConfig::default());
    let deadline = Instant::now() + SECOND;

    let cold = {
        let shared = shared.clone();
        let prepared = prepared.clone();
        tokio::spawn(async move {
            shared
                .script(
                    prepared.as_script(),
                    &[] as &[&str],
                    &[] as &[&str],
                    deadline,
                )
                .await
        })
    };
    let first = peer.read_command().await;
    let first_words = words(&first);
    assert_eq!(first_words[0], b"EVALSHA");
    assert_eq!(first_words[1], prepared.hash().as_bytes());
    peer.say(b"-NOSCRIPT missing\r\n").await;
    let source = peer.read_command().await;
    let source_words = words(&source);
    assert_eq!(source_words[0], b"EVAL");
    assert_eq!(source_words[1], prepared.source().as_bytes());
    peer.say(b":1\r\n").await;
    assert!(cold.await.unwrap().is_ok());

    let warm = {
        let shared = shared.clone();
        let prepared = prepared.clone();
        tokio::spawn(async move {
            shared
                .script(
                    prepared.as_script(),
                    &[] as &[&str],
                    &[] as &[&str],
                    deadline,
                )
                .await
        })
    };
    let warm_wire = peer.read_command().await;
    assert_eq!(words(&warm_wire)[0], b"EVALSHA");
    peer.say(b":1\r\n").await;
    assert!(warm.await.unwrap().is_ok());
    assert!(warm_wire.len() < source.len());

    let flushed = {
        let shared = shared.clone();
        let prepared = prepared.clone();
        tokio::spawn(async move {
            shared
                .script(
                    prepared.as_script(),
                    &[] as &[&str],
                    &[] as &[&str],
                    deadline,
                )
                .await
        })
    };
    assert_eq!(words(&peer.read_command().await)[0], b"EVALSHA");
    peer.say(b"-NOSCRIPT flushed\r\n").await;
    assert_eq!(words(&peer.read_command().await)[0], b"EVAL");
    peer.say(b":1\r\n").await;
    assert!(flushed.await.unwrap().is_ok());
}

#[tokio::test]
async fn nested_and_non_noscript_errors_do_not_fall_back() {
    let prepared = PreparedScript::new("return 1");
    for answer in [
        b"-NOPERM no\r\n".as_slice(),
        b"-ERR NOSCRIPT\r\n".as_slice(),
        b"*1\r\n-NOSCRIPT nested\r\n".as_slice(),
    ] {
        let (shared, mut peer) = connect_with(SharedConfig::default());
        let run = {
            let shared = shared.clone();
            let prepared = prepared.clone();
            tokio::spawn(async move {
                shared
                    .script(
                        prepared.as_script(),
                        &[] as &[&str],
                        &[] as &[&str],
                        Instant::now() + SECOND,
                    )
                    .await
            })
        };
        assert_eq!(words(&peer.read_command().await)[0], b"EVALSHA");
        peer.say(answer).await;
        let result = run.await.unwrap();
        if answer.starts_with(b"*") {
            let reply = result.unwrap();
            let crate::Value::Array(mut items) = reply.value() else {
                panic!("nested reply");
            };
            assert!(matches!(items.next(), Some(crate::Value::Error(_))));
        } else {
            assert!(result.unwrap_err().server().is_some());
        }
        let quiet = tokio::time::timeout(Duration::from_millis(30), peer.0.read_u8()).await;
        assert!(quiet.is_err(), "unexpected fallback {quiet:?}");
    }
}

#[tokio::test]
async fn lost_evalsha_reply_never_runs_the_mutating_script_twice() {
    let prepared = PreparedScript::new("return redis.call('INCR', KEYS[1])");
    let (shared, mut peer) = connect_with(SharedConfig::default());
    let run = {
        let shared = shared.clone();
        tokio::spawn(async move {
            shared
                .script(
                    prepared.as_script(),
                    &["count"],
                    &[] as &[&str],
                    Instant::now() + SECOND,
                )
                .await
        })
    };
    let command = words(&peer.read_command().await);
    assert_eq!(command[0], b"EVALSHA");
    drop(peer);
    let error = run.await.unwrap().unwrap_err();
    assert_eq!(error.sent(), Sent::Unknown);
}

#[tokio::test]
async fn oversized_eval_fallback_is_definitely_unsent() {
    let source = format!("return '{}'", "x".repeat(200));
    let prepared = PreparedScript::new(source);
    let hash_cmd = format!(
        "*3\r\n$7\r\nEVALSHA\r\n$40\r\n{}\r\n$1\r\n0\r\n",
        prepared.hash()
    );
    let (shared, mut peer) = connect_with(SharedConfig {
        queue_bytes: hash_cmd.len() + 8,
        ..SharedConfig::default()
    });
    let run = {
        let shared = shared.clone();
        tokio::spawn(async move {
            shared
                .script(
                    prepared.as_script(),
                    &[] as &[&str],
                    &[] as &[&str],
                    Instant::now() + SECOND,
                )
                .await
        })
    };
    assert_eq!(words(&peer.read_command().await)[0], b"EVALSHA");
    peer.say(b"-NOSCRIPT missing\r\n").await;
    let error = run.await.unwrap().unwrap_err();
    assert_eq!((error.kind(), error.sent()), (&Kind::TooLarge, Sent::No));
}

#[tokio::test]
async fn mismatched_script_pair_is_refused_before_send() {
    let (shared, mut peer) = connect_with(SharedConfig::default());
    let error = shared
        .script(
            Script {
                source: "return 1",
                hash: "abc",
            },
            &[] as &[&str],
            &[] as &[&str],
            Instant::now() + SECOND,
        )
        .await
        .unwrap_err();
    assert_eq!((error.sent(), error.stage()), (Sent::No, Stage::Check));
    let quiet = tokio::time::timeout(Duration::from_millis(30), peer.0.read_u8()).await;
    assert!(quiet.is_err());
}

#[tokio::test]
async fn diagnostics_saturate_limits_and_return_to_baseline() {
    let (shared, mut peer) = connect_with(SharedConfig {
        batches: 1,
        far_batches: 1,
        batch_commands: 1,
        queue_commands: 2,
        queue_bytes: 4096,
        retained_replies: 4,
        silence: Duration::from_millis(200),
        ..SharedConfig::default()
    });
    let diagnostics = shared.diagnostics();
    let deadline = Instant::now() + SECOND;

    let first = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.run(Request::new("GET").arg("a"), deadline).await })
    };
    assert_eq!(words(&peer.read_command().await)[0], b"GET");
    let second = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.run(Request::new("GET").arg("b"), deadline).await })
    };
    let third = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.run(Request::new("GET").arg("c"), deadline).await })
    };
    sleep(Duration::from_millis(20)).await;
    let busy = diagnostics.snapshot();
    assert!(busy.queued_commands.current >= 1 || busy.active_requests.current >= 2);
    assert!(busy.in_flight_batches.current <= busy.in_flight_batches.limit);
    assert!(busy.queued_commands.peak >= busy.queued_commands.current);

    peer.say(b"$1\r\na\r\n").await;
    let held = first.await.unwrap().unwrap();
    sleep(Duration::from_millis(10)).await;
    assert!(diagnostics.snapshot().retained_reply_slots.current >= 1);
    drop(held);

    peer.say(b"$1\r\nb\r\n").await;
    let _ = second.await.unwrap();
    let _ = peer.read_command().await;
    peer.say(b"$1\r\nc\r\n").await;
    let _ = third.await.unwrap();
    sleep(Duration::from_millis(20)).await;
    let idle = diagnostics.snapshot();
    assert_eq!(idle.queued_commands.current, 0);
    assert_eq!(idle.queued_bytes.current, 0);
    assert_eq!(idle.active_requests.current, 0);
    assert_eq!(idle.in_flight_batches.current, 0);
    assert_eq!(idle.retained_reply_slots.current, 0);
    assert!(idle.admission_wait.count >= 3);
    assert!(idle.redis_wait.count >= 3);
}

#[tokio::test]
async fn diagnostics_count_oversized_timeout_cancel_stall_and_disconnect() {
    let (shared, mut peer) = connect_with(SharedConfig {
        batches: 1,
        far_batches: 1,
        queue_commands: 1,
        queue_bytes: 64,
        silence: Duration::from_millis(80),
        handover: Duration::from_millis(10),
        ..SharedConfig::default()
    });
    let diagnostics = shared.diagnostics();

    let oversized = shared
        .run(
            Request::new("GET").arg("x".repeat(200)),
            Instant::now() + SECOND,
        )
        .await
        .unwrap_err();
    assert_eq!(oversized.kind(), &Kind::TooLarge);

    let first = {
        let shared = shared.clone();
        tokio::spawn(async move {
            shared
                .run(Request::new("GET").arg("a"), Instant::now() + SECOND)
                .await
        })
    };
    let _ = peer.read_command().await;
    let queued = {
        let shared = shared.clone();
        tokio::spawn(async move {
            shared
                .run(Request::new("GET").arg("b"), Instant::now() + SECOND)
                .await
        })
    };
    sleep(Duration::from_millis(10)).await;
    let late = shared
        .run(
            Request::new("GET").arg("c"),
            Instant::now() + Duration::from_millis(20),
        )
        .await
        .unwrap_err();
    assert_eq!((late.sent(), late.stage()), (Sent::No, Stage::Queue));
    queued.abort();
    let _ = queued.await;
    drop(peer);
    let lost = first.await.unwrap().unwrap_err();
    assert_eq!(lost.sent(), Sent::Unknown);
    shared.ended().await;
    sleep(Duration::from_millis(20)).await;
    let snap = diagnostics.snapshot();
    assert!(snap.reasons.oversized >= 1);
    assert!(snap.reasons.admission_timeout >= 1);
    assert!(snap.reasons.cancellation >= 1);
    assert!(snap.reasons.uncertain >= 1);
    assert!(snap.reasons.reconnects >= 1);
    assert_eq!(snap.queued_commands.current, 0);
    assert_eq!(snap.active_requests.current, 0);
    assert_eq!(snap.retained_reply_slots.current, 0);

    let (shared, mut peer) = connect_with(SharedConfig {
        silence: Duration::from_millis(60),
        handover: Duration::from_millis(10),
        ..SharedConfig::default()
    });
    let diagnostics = shared.diagnostics();
    let stalled = {
        let shared = shared.clone();
        tokio::spawn(async move {
            shared
                .run(Request::new("PING"), Instant::now() + SECOND)
                .await
        })
    };
    let _ = peer.read_command().await;
    let error = stalled.await.unwrap().unwrap_err();
    assert!(error.timed_out());
    shared.ended().await;
    assert!(diagnostics.snapshot().reasons.stalled_replies >= 1);
}

#[tokio::test]
async fn diagnostics_count_capacity_refusal_after_close() {
    let (shared, peer) = connect_with(SharedConfig::default());
    let diagnostics = shared.diagnostics();
    drop(peer);
    shared.ended().await;
    let error = shared
        .run(Request::new("PING"), Instant::now() + SECOND)
        .await
        .unwrap_err();
    assert_eq!(error.sent(), Sent::No);
    assert!(diagnostics.snapshot().reasons.capacity_refusal >= 1);
}

#[tokio::test]
async fn queue_bytes_limit_is_visible_in_diagnostics() {
    let (shared, mut peer) = connect_with(SharedConfig {
        batches: 1,
        far_batches: 1,
        queue_commands: 8,
        queue_bytes: 80,
        ..SharedConfig::default()
    });
    let diagnostics = shared.diagnostics();
    let first = {
        let shared = shared.clone();
        tokio::spawn(async move {
            shared
                .run(
                    Request::new("GET").arg("k".repeat(20)),
                    Instant::now() + SECOND,
                )
                .await
        })
    };
    let _ = peer.read_command().await;
    let second = {
        let shared = shared.clone();
        tokio::spawn(async move {
            shared
                .run(
                    Request::new("GET").arg("k".repeat(20)),
                    Instant::now() + SECOND,
                )
                .await
        })
    };
    sleep(Duration::from_millis(20)).await;
    let snap = diagnostics.snapshot();
    assert!(snap.queued_bytes.peak > 0);
    assert!(snap.queued_bytes.peak <= snap.queued_bytes.limit);
    peer.say(b"$1\r\na\r\n").await;
    let _ = first.await.unwrap();
    let _ = peer.read_command().await;
    peer.say(b"$1\r\nb\r\n").await;
    let _ = second.await.unwrap();
}
