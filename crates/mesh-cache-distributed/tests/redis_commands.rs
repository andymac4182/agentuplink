//! Exercise the real lane and count commands on its socket, without a server.
use bytes::BytesMut;
use mesh_cache::store::Store;
use mesh_cache_distributed::redis::{RedisError, RedisStore};
use redis_twin::{Error, Lane, Session, Value, wire::Decoder};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    time::{Instant, advance, timeout},
};

struct Peer {
    io: DuplexStream,
    pending: BytesMut,
}

fn fixture() -> (Lane, Peer) {
    let (client, io) = duplex(4096);
    let lane = Session::new(client).into_lane().unwrap();
    (
        lane,
        Peer {
            io,
            pending: BytesMut::new(),
        },
    )
}

impl Peer {
    async fn command(&mut self) -> Vec<Vec<u8>> {
        let mut decoder = Decoder::default();
        let args = loop {
            if let Some(request) = decoder.decode(&mut self.pending).unwrap() {
                let Value::Array(args) = request else {
                    panic!("expected command")
                };
                break args;
            }
            let read = timeout(Duration::from_secs(4), self.io.read_buf(&mut self.pending))
                .await
                .expect("missing command")
                .unwrap();
            assert_ne!(read, 0, "lane closed before the expected command");
        };
        args.into_iter()
            .map(|arg| match arg {
                Value::Bulk(Some(data)) => data,
                _ => panic!("expected bulk command argument"),
            })
            .collect()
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
    let (lane, mut peer) = fixture();
    let store = RedisStore::new(lane, b"test", 16, 10).unwrap();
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
    let (lane, peer) = fixture();
    for (namespace, keys, values) in [
        (b"".as_slice(), 1, 1),
        (b"ns", 0, 1),
        (b"ns", 1, 0),
        (b"ns", usize::MAX, 1),
        (b"ns", 1, usize::MAX),
    ] {
        assert!(matches!(
            RedisStore::new(lane.clone(), namespace, keys, values),
            Err(RedisError::InvalidConfiguration)
        ));
    }
    let store = RedisStore::new(lane, b"ns", 1, 1).unwrap();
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
    let (lane, mut peer) = fixture();
    let store = RedisStore::new(lane, b"ns", 8, 8).unwrap();
    let (written, ()) = tokio::join!(store.put(b"k", b"v", Duration::from_secs(1)), async move {
        let command = peer.command().await;
        assert_eq!(command[0].as_slice(), b"SET");
        drop(peer);
    });
    assert_eq!(written, Err(RedisError::Transport(Error::OutcomeUnknown)));
    assert_eq!(
        store.invalidate(b"k").await,
        Err(RedisError::Transport(Error::NotDispatched))
    );
}

#[tokio::test]
async fn errors_and_unexpected_responses_are_not_replayed() {
    let (lane, mut peer) = fixture();
    let store = RedisStore::new(lane, b"ns", 8, 2).unwrap();
    tokio::join!(
        async move {
            let result = store.put(b"k", b"v", Duration::from_secs(1)).await;
            assert_eq!(
                result,
                Err(RedisError::Transport(Error::Server("ERR".into())))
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
