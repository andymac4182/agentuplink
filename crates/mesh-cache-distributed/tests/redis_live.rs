//! Run against a disposable Redis using an established redis-transport connection.
use mesh_cache::store::Store;
use meshmallow_cache_distributed::redis::{MAX_REQUEST, RedisError, RedisStore, TransportError};
use redis_transport::{ReplyLimits, Request, Shared, SharedConfig, Value, share_verified};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    net::TcpStream,
    time::{Instant, sleep},
};

const TTL: Duration = Duration::from_secs(10);

async fn lane() -> Shared {
    configured(SharedConfig::default()).await
}

async fn configured(config: SharedConfig) -> Shared {
    let addr: SocketAddr = std::env::var("REDIS_TWIN_TEST_ADDRESS")
        .expect("address of a disposable Redis fixture")
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    let stream = TcpStream::connect(addr).await.unwrap();
    share_verified(stream, config)
}

async fn query(
    shared: &Shared,
    request: Request,
) -> Result<redis_transport::Reply, redis_transport::Error> {
    shared
        .run(request, Instant::now() + Duration::from_secs(2))
        .await
}

#[tokio::test]
#[ignore = "requires a disposable loopback Redis"]
async fn binary_namespaces_and_keys_are_independent_and_expire() {
    let shared = lane().await;
    let left = RedisStore::new(shared.clone(), b"left\0", 256, 32).unwrap();
    let right = RedisStore::new(shared, b"left", 256, 32).unwrap();
    // Both would encode to the same Redis key under simple concatenation.
    let a = b"\xff\r\n";
    let b = b"\0\xff\r\n";
    let data = b"\0\xff\r\n$-1\r\n";
    left.put(a, data, TTL).await.unwrap();
    right.put(b, b"", TTL).await.unwrap();
    let hit = left.get(a).await.unwrap().unwrap();
    assert_eq!(hit.value.as_ref(), data);
    assert!(hit.expires_at > Instant::now());
    assert!(hit.expires_at <= Instant::now() + TTL);
    left.invalidate(a).await.unwrap();
    left.invalidate(a).await.unwrap();
    assert!(left.get(a).await.unwrap().is_none());
    assert!(right.get(b).await.unwrap().unwrap().value.is_empty());
    for ttl in [Duration::ZERO, Duration::from_micros(999)] {
        right.put(b, data, TTL).await.unwrap();
        right.put(b, b"uncacheable", ttl).await.unwrap();
        assert!(right.get(b).await.unwrap().is_none());
    }
    let key = [0x99; 256];
    left.put(&key, data, TTL).await.unwrap();
    assert_eq!(left.get(&key).await.unwrap().unwrap().value.as_ref(), data);
    left.put(&key, b"brief", Duration::from_millis(10))
        .await
        .unwrap();
    sleep(Duration::from_millis(30)).await;
    assert!(left.get(&key).await.unwrap().is_none());
}

#[tokio::test]
#[ignore = "requires a disposable loopback Redis"]
async fn exact_limits_and_an_oversized_existing_value_do_not_damage_the_lane() {
    // A full-sized response would close this connection before the projection.
    let tiny = configured(SharedConfig {
        queue_bytes: MAX_REQUEST,
        reply: ReplyLimits {
            bytes: 128,
            line: 64,
            ..ReplyLimits::default()
        },
        ..SharedConfig::default()
    })
    .await;
    let small = RedisStore::new(tiny, b"limits", 2, 4).unwrap();
    let big = RedisStore::new(lane().await, b"limits", 2, 128 * 1024).unwrap();
    small.put(b"ab", b"1234", TTL).await.unwrap();
    assert_eq!(
        small.put(b"ab", b"12345", TTL).await,
        Err(RedisError::ValueTooLarge)
    );
    assert_eq!(small.invalidate(b"abc").await, Err(RedisError::KeyTooLarge));
    assert_eq!(
        small.get(b"ab").await.unwrap().unwrap().value.as_ref(),
        b"1234"
    );
    big.put(b"ab", &vec![0xee; 128 * 1024], TTL).await.unwrap();
    assert!(matches!(
        small.get(b"ab").await,
        Err(RedisError::ValueTooLarge)
    ));
    assert_eq!(
        big.get(b"ab").await.unwrap().unwrap().value.len(),
        128 * 1024
    );
    small.invalidate(b"ab").await.unwrap();
    assert!(big.get(b"ab").await.unwrap().is_none());
}

#[tokio::test]
#[ignore = "requires a disposable loopback Redis"]
async fn persistent_keys_are_not_promoted_and_wrong_type_is_an_error() {
    let shared = lane().await;
    let store = RedisStore::new(shared.clone(), b"type", 2, 4).unwrap();
    // Seed records that a correctly configured store cannot create itself.
    let physical = b"mesh-cache\x01\0\0\0\x04typek".as_slice();
    query(&shared, Request::new("SET").arg(physical).arg(b"old"))
        .await
        .unwrap();
    assert!(store.get(b"k").await.unwrap().is_none());
    store.invalidate(b"k").await.unwrap();
    query(
        &shared,
        Request::new("HSET").arg(physical).arg(b"k").arg(b"v"),
    )
    .await
    .unwrap();
    assert!(matches!(
        query(&shared, Request::new("PEXPIRE").arg(physical).arg(b"10000"))
            .await
            .unwrap()
            .value(),
        Value::Integer(1)
    ));
    assert!(matches!(
        store.get(b"k").await,
        Err(RedisError::Transport(TransportError::Server(_)))
    ));
    store.invalidate(b"k").await.unwrap();
    assert!(store.get(b"k").await.unwrap().is_none());
}
