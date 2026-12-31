//! Exercise the real shared connection and count commands on its socket, without a server.
use bytes::BytesMut;
use mesh_cache::store::Store;
use meshmallow_cache_distributed::redis::{MAX_REQUEST, RedisError, RedisStore, TransportError};
use redis_transport::{Shared, SharedConfig, share_verified};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    time::{Instant, advance, timeout},
};

struct Peer {
    io: DuplexStream,
    pending: BytesMut,
}

fn fixture() -> (Shared, Peer) {
    let (client, io) = duplex(2 << 20);
    let shared = share_verified(
        client,
        SharedConfig {
            queue_bytes: MAX_REQUEST,
            ..SharedConfig::default()
        },
    );
    (
        shared,
        Peer {
            io,
            pending: BytesMut::new(),
        },
    )
}

fn parse_command(pending: &mut BytesMut) -> Option<Vec<Vec<u8>>> {
    let bytes = pending.as_ref();
    if bytes.first() != Some(&b'*') {
        return None;
    }
    let header = bytes.windows(2).position(|pair| pair == b"\r\n")?;
    let count: usize = std::str::from_utf8(&bytes[1..header]).ok()?.parse().ok()?;
    let mut at = header + 2;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        if bytes.get(at) != Some(&b'$') {
            return None;
        }
        let line = bytes[at + 1..]
            .windows(2)
            .position(|pair| pair == b"\r\n")?;
        let len: usize = std::str::from_utf8(&bytes[at + 1..at + 1 + line])
            .ok()?
            .parse()
            .ok()?;
        let start = at + 1 + line + 2;
        let end = start.checked_add(len)?;
        if bytes.len() < end + 2 {
            return None;
        }
        args.push(bytes[start..end].to_vec());
        at = end + 2;
    }
    let _ = pending.split_to(at);
    Some(args)
}

impl Peer {
    async fn command(&mut self) -> Vec<Vec<u8>> {
        loop {
            if let Some(args) = parse_command(&mut self.pending) {
                return args;
            }
            let read = timeout(Duration::from_secs(4), self.io.read_buf(&mut self.pending))
                .await
                .expect("missing command")
                .unwrap();
            assert_ne!(read, 0, "connection closed before the expected command");
        }
    }

    async fn reply(&mut self, data: &[u8]) {
        self.io.write_all(data).await.unwrap();
    }

    async fn finished(mut self) {
        assert!(self.pending.is_empty(), "extra buffered command");
        let mut rest = Vec::new();
        let n = timeout(Duration::from_secs(4), self.io.read_to_end(&mut rest))
            .await
            .expect("lane did not close")
            .unwrap();
        assert_eq!(n, 0, "extra command on the socket");
    }
}

#[tokio::test(start_paused = true)]
async fn one_command_per_operation_and_round_trip_reduces_remaining_lifetime() {
    let (shared, mut peer) = fixture();
    let store = RedisStore::new(shared, b"test", 16, 10).unwrap();
    let key = b"mesh-cache\x01\0\0\0\x04test\0k".as_slice();
    tokio::join!(
        async move {
            store
                .put(b"\0k", b"\xff\0", Duration::from_micros(123_999))
                .await
                .unwrap();
            let start = Instant::now();
            let hit = store.get(b"\0k").await.unwrap().unwrap();
            assert_eq!(hit.value.as_ref(), b"\xff\0");
            assert_eq!(hit.expires_at, start + Duration::from_millis(100));
            assert_eq!(hit.expires_at - Instant::now(), Duration::from_millis(60));
            assert!(store.get(b"\0k").await.unwrap().is_none());
            store.invalidate(b"\0k").await.unwrap();
            store.put(b"\0k", b"", Duration::ZERO).await.unwrap();
            store
                .put(b"\0k", b"", Duration::from_nanos(999_999))
                .await
                .unwrap();
        },
        async move {
            let set = peer.command().await;
            assert_eq!(set, [b"SET".as_slice(), key, b"\xff\0", b"PX", b"123"]);
            peer.reply(b"+OK\r\n").await;
            for ttl in [100, 40] {
                let eval = peer.command().await;
                assert_eq!(eval.len(), 5);
                assert_eq!(eval[0].as_slice(), b"EVAL");
                assert_eq!(eval[2..], [b"1".as_slice(), key, b"10"]);
                let source = std::str::from_utf8(&eval[1]).unwrap();
                assert!(source.contains("PTTL") && source.contains("GETRANGE"));
                advance(Duration::from_millis(40)).await;
                let mut response = format!("*2\r\n:{ttl}\r\n$2\r\n").into_bytes();
                response.extend_from_slice(b"\xff\0\r\n");
                peer.reply(&response).await;
            }
            for n in [1, 0, 0] {
                assert_eq!(peer.command().await, [b"DEL".as_slice(), key]);
                peer.reply(format!(":{n}\r\n").as_bytes()).await;
            }
            peer.finished().await;
        }
    );
}

#[tokio::test]
async fn invalid_limits_and_inputs_send_nothing() {
    let (shared, peer) = fixture();
    for (namespace, keys, values) in [
        (b"".as_slice(), 1, 1),
        (b"ns", 0, 1),
        (b"ns", 1, 0),
        (b"ns", usize::MAX, 1),
        (b"ns", 1, usize::MAX),
    ] {
        assert!(matches!(
            RedisStore::new(shared.clone(), namespace, keys, values),
            Err(RedisError::InvalidConfiguration)
        ));
    }
    let store = RedisStore::new(shared, b"ns", 1, 1).unwrap();
    assert!(matches!(
        store.get(b"xx").await,
        Err(RedisError::KeyTooLarge)
    ));
    assert_eq!(store.invalidate(b"xx").await, Err(RedisError::KeyTooLarge));
    assert_eq!(
        store.put(b"xx", b"v", Duration::from_secs(1)).await,
        Err(RedisError::KeyTooLarge)
    );
    assert_eq!(
        store.put(b"k", b"vv", Duration::from_secs(1)).await,
        Err(RedisError::ValueTooLarge)
    );
    assert_eq!(
        store.put(b"k", b"v", Duration::MAX).await,
        Err(RedisError::TtlOutOfRange)
    );
    drop(store);
    peer.finished().await;
}

#[tokio::test]
async fn lost_write_reply_remains_ambiguous() {
    let (shared, mut peer) = fixture();
    let store = RedisStore::new(shared, b"ns", 8, 8).unwrap();
    let (written, ()) = tokio::join!(store.put(b"k", b"v", Duration::from_secs(1)), async move {
        let command = peer.command().await;
        assert_eq!(command[0].as_slice(), b"SET");
        drop(peer);
    });
    assert_eq!(
        written,
        Err(RedisError::Transport(TransportError::OutcomeUnknown))
    );
    assert_eq!(
        store.invalidate(b"k").await,
        Err(RedisError::Transport(TransportError::NotDispatched))
    );
}

#[tokio::test]
async fn errors_and_unexpected_responses_are_not_replayed() {
    let (shared, mut peer) = fixture();
    let store = RedisStore::new(shared, b"ns", 8, 2).unwrap();
    tokio::join!(
        async move {
            let result = store.put(b"k", b"v", Duration::from_secs(1)).await;
            assert_eq!(
                result,
                Err(RedisError::Transport(TransportError::Server("ERR".into())))
            );
            assert!(matches!(
                store.get(b"k").await,
                Err(RedisError::UnexpectedReply)
            ));
            assert!(matches!(
                store.get(b"k").await,
                Err(RedisError::ValueTooLarge)
            ));
            assert_eq!(
                store.invalidate(b"k").await,
                Err(RedisError::UnexpectedReply)
            );
        },
        async move {
            for (cmd, response) in [
                (b"SET".as_slice(), b"-ERR refused\r\n".as_slice()),
                (b"EVAL", b"*1\r\n:1\r\n"),
                (b"EVAL", b"*2\r\n:1000\r\n$3\r\nabc\r\n"),
                (b"DEL", b":2\r\n"),
            ] {
                assert_eq!(peer.command().await[0].as_slice(), cmd);
                peer.reply(response).await;
            }
            peer.finished().await;
        }
    );
}

#[tokio::test(start_paused = true)]
async fn overlapping_long_binary_namespaces_keep_distinct_physical_keys_and_results() {
    let (shared, mut peer) = fixture();
    let mut a = vec![0xff; 160];
    a.extend_from_slice(b"\0\r\n");
    let mut b = a.clone();
    b.push(b'/');
    let left = RedisStore::new(shared.clone(), &a, 2, 8).unwrap();
    let right = RedisStore::new(shared, &b, 2, 8).unwrap();
    // Both namespace+key concatenations are identical without the length.
    // Require both commands on the wire before sending either reply.
    let (first, second, ()) = tokio::join!(
        biased;
        left.get(b"/k"),
        right.get(b"k"),
        async {
            for (namespace, key) in [(&a, b"/k".as_slice()), (&b, b"k".as_slice())] {
                let mut physical = b"mesh-cache\x01".to_vec();
                physical.extend_from_slice(&(namespace.len() as u32).to_be_bytes());
                physical.extend_from_slice(namespace);
                physical.extend_from_slice(key);
                let eval = peer.command().await;
                assert_eq!(eval[0].as_slice(), b"EVAL");
                assert_eq!(eval[2..], [b"1".as_slice(), &physical, b"8"]);
            }
            peer.reply(b"*2\r\n:1000\r\n$1\r\nA\r\n*2\r\n:1000\r\n$1\r\nB\r\n").await;
        }
    );
    assert_eq!(first.unwrap().unwrap().value.as_ref(), b"A");
    assert_eq!(second.unwrap().unwrap().value.as_ref(), b"B");
    drop((left, right));
    peer.finished().await;
}

#[tokio::test(start_paused = true)]
async fn a_seven_digit_physical_key_can_just_fill_the_lane_request_limit() {
    let (shared, mut peer) = fixture();
    // A 64 KiB namespace needs more than two length bytes. Six decimal
    // digits become seven after namespacing, including one more RESP byte.
    let namespace = vec![0xa5; 65_536];
    let key = vec![0xff; 983_001];
    let store = RedisStore::new(shared, &namespace, key.len(), 1).unwrap();
    let fits = &key[..983_000];
    let mut expected = b"*2\r\n$3\r\nDEL\r\n$1048551\r\nmesh-cache\x01\0\x01\0\0".to_vec();
    expected.extend_from_slice(&namespace);
    expected.extend_from_slice(fits);
    expected.extend_from_slice(b"\r\n");
    assert_eq!(expected.len(), MAX_REQUEST);

    // All pass the store's key check. Only the final DEL fits on the wire.
    let over = RedisError::Transport(TransportError::NotDispatched);
    assert_eq!(store.invalidate(&key).await, Err(over.clone()));
    assert_eq!(store.get(fits).await.unwrap_err(), over);
    assert_eq!(
        store.put(fits, b"v", Duration::from_millis(1)).await,
        Err(over)
    );

    let (result, ()) = tokio::join!(store.invalidate(fits), async {
        let mut wire = vec![0; expected.len()];
        timeout(Duration::from_secs(4), peer.io.read_exact(&mut wire))
            .await
            .expect("missing full-size DEL")
            .unwrap();
        assert!(wire == expected, "full-size DEL bytes differ");
        peer.reply(b":1\r\n").await;
    });
    result.unwrap();
    drop(store);
    peer.finished().await;
}

#[tokio::test(start_paused = true)]
async fn unpromoted_redis_hits_move_only_after_the_last_reader() {
    use meshmallow_cache_distributed::{
        MemoryStore,
        layers::{Layered, Limits},
    };
    let (shared, mut peer) = fixture();
    let store = RedisStore::new(shared, b"test", 16, 128).unwrap();
    let physical = b"mesh-cache\x01\0\0\0\x04test\0k".as_slice();
    let local = MemoryStore::new(1, 1, 4).unwrap();
    let cache = Layered::new(local, store, Limits::default()).unwrap();
    // The value plus key cannot fit L1. Two simultaneous reads still
    // share one server command and one observation. The next read must
    // reach Redis again and may take ownership of the new observation.
    let started = Instant::now();
    let (one, two, ()) = tokio::join!(
        biased;
        cache.get(b"\0k"),
        cache.get(b"\0k"),
        async {
            let command = peer.command().await;
            assert_eq!(command[0], b"EVAL");
            assert_eq!(command[2..], [b"1".as_slice(), physical, b"128"]);
            advance(Duration::from_millis(9)).await;
            peer.reply(b"*2\r\n:2000\r\n$4\r\n\xff\0\r\n\r\n").await;
        }
    );
    let first = one.unwrap().unwrap();
    let second = two.unwrap().unwrap();
    assert_eq!(first, second);
    assert_eq!(first.value.as_ref(), b"\xff\0\r\n");
    assert_eq!(first.value.as_ptr(), second.value.as_ptr());
    assert_eq!(first.expires_at, started + Duration::from_secs(2));

    let (fresh, ()) = tokio::join!(cache.get(b"\0k"), async {
        let command = peer.command().await;
        assert_eq!(command[0], b"EVAL");
        assert_eq!(command[2..], [b"1".as_slice(), physical, b"128"]);
        peer.reply(b"*2\r\n:1000\r\n$4\r\nnext\r\n").await;
    });
    let fresh = fresh.unwrap().unwrap();
    assert_eq!(fresh.value.as_ref(), b"next");
    assert_ne!(fresh.value.as_ptr(), first.value.as_ptr());
    assert_eq!(first.value.as_ref(), b"\xff\0\r\n");
    drop(cache);
    peer.finished().await;
}
