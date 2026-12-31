//! Every backing store must pass the same byte and mutation contract.
use meshmallow_cache_distributed::{
    MemoryStore, Store,
    layers::{Layered, Limits},
};
use std::{sync::Arc, time::Duration};
use tokio::time::{Instant, sleep};

async fn contract(cache: impl Store) {
    let key = b"asset\0\xff";
    let ttl = Duration::from_secs(10);
    let other = b"asset";
    cache.invalidate(key).await.unwrap();
    assert_eq!(cache.get(key).await.unwrap(), None);
    cache.put(key, b"", ttl).await.unwrap();
    cache.put(other, b"unchanged", ttl).await.unwrap();
    let hit = cache.get(key).await.unwrap().unwrap();
    assert!(hit.value.is_empty());
    assert!(hit.expires_at > Instant::now() && hit.expires_at <= Instant::now() + ttl);
    cache.put(key, b"\r\n\0\xfe", ttl).await.unwrap();
    assert_eq!(
        cache.get(key).await.unwrap().unwrap().value.as_ref(),
        b"\r\n\0\xfe"
    );
    for lifetime in [Duration::ZERO, Duration::from_micros(999)] {
        cache.put(key, b"old", ttl).await.unwrap();
        cache.put(key, b"ignored", lifetime).await.unwrap();
        assert!(cache.get(key).await.unwrap().is_none());
    }
    cache
        .put(key, b"brief", Duration::from_millis(10))
        .await
        .unwrap();
    sleep(Duration::from_millis(40)).await;
    assert!(cache.get(key).await.unwrap().is_none());
    cache.invalidate(key).await.unwrap();
    cache.invalidate(key).await.unwrap();
    assert_eq!(
        cache.get(other).await.unwrap().unwrap().value.as_ref(),
        b"unchanged"
    );
    cache.invalidate(other).await.unwrap();
    assert!(cache.get(other).await.unwrap().is_none());
}

fn memory() -> MemoryStore {
    MemoryStore::new(8, 16, 8192).unwrap()
}

#[cfg(feature = "redis")]
struct RedisReady;

#[cfg(feature = "redis")]
impl redis_transport::Verify for RedisReady {
    type Identity = ();

    async fn verify(
        &self,
        connection: &mut redis_transport::Fresh<'_>,
    ) -> Result<(), redis_transport::Error> {
        let reply = connection
            .run(redis_transport::Request::new("PING"))
            .await?;
        match reply.value() {
            redis_transport::Value::Status(b"PONG") => Ok(()),
            _ => Err(redis_transport::Error::refused("Redis did not answer PONG")),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn memory_and_layered_memory_follow_the_same_contract() {
    contract(memory()).await;
    contract(Layered::new(memory(), memory(), Limits::default()).unwrap()).await;
}

#[cfg(feature = "redis")]
#[tokio::test]
#[ignore = "requires a disposable loopback Redis"]
async fn shared_managed_and_layered_redis_follow_the_same_contract() {
    use meshmallow_cache_distributed::redis::RedisStore;
    use redis_transport::{ConnectConfig, Endpoint, Factory, Login, Owner, OwnerConfig};
    let addr: std::net::SocketAddr = std::env::var("REDIS_TWIN_TEST_ADDRESS")
        .unwrap()
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let shared = redis_transport::share_verified(stream, redis_transport::SharedConfig::default());
    let redis = RedisStore::new(shared, b"shared-contract", 256, 1024).unwrap();
    contract(redis.clone()).await;
    contract(redis.clone().with_prepared_scripts()).await;
    contract(Layered::new(memory(), redis, Limits::default()).unwrap()).await;

    let host = addr.ip().to_string();
    let endpoint = Endpoint::new(&host, addr.port(), None).unwrap();
    let factory = Arc::new(Factory::new(
        endpoint,
        Login::default(),
        RedisReady,
        ConnectConfig::default(),
    ));
    let owner = Owner::new(factory, OwnerConfig::default());
    let managed = RedisStore::with_owner(owner, b"managed-contract", 256, 1024).unwrap();
    contract(managed.clone()).await;
    contract(managed.clone().with_prepared_scripts()).await;
    contract(Layered::new(memory(), managed, Limits::default()).unwrap()).await;
}

#[tokio::test(start_paused = true)]
async fn independent_fronts_expire_locally_or_consume_an_explicit_invalidation() {
    let origin = Arc::new(memory());
    let left = Layered::new(memory(), origin.clone(), Limits::default()).unwrap();
    let right = Layered::new(memory(), origin.clone(), Limits::default()).unwrap();
    let key = b"a";
    let ttl = Duration::from_secs(8);
    left.put(key, b"first", ttl).await.unwrap();
    assert_eq!(
        right.get(key).await.unwrap().unwrap().value.as_ref(),
        b"first"
    );
    left.put(key, b"second", ttl).await.unwrap();
    right.invalidate_local(key);
    assert_eq!(
        right.get(key).await.unwrap().unwrap().value.as_ref(),
        b"second"
    );
    left.invalidate(key).await.unwrap();
    assert_eq!(
        right.get(key).await.unwrap().unwrap().value.as_ref(),
        b"second"
    );
    tokio::time::advance(Limits::default().max_age).await;
    assert!(right.get(key).await.unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn max_age_spent_in_transit_is_not_restored_after_return() {
    let store = memory();
    let before = Instant::now();
    let _ = store
        .read_through(b"x", Duration::from_millis(10), async {
            tokio::time::advance(Duration::from_millis(9)).await;
            Ok::<_, ()>(Some(meshmallow_cache_distributed::Hit {
                value: bytes::Bytes::from_static(b"value"),
                expires_at: before + Duration::from_secs(2),
            }))
        })
        .await
        .unwrap()
        .unwrap();
    assert!(store.lookup(b"x").is_some());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(store.lookup(b"x").is_none());
}

#[tokio::test(start_paused = true)]
async fn readers_do_not_outlive_a_shorter_store_expiry() {
    let origin = Arc::new(memory());
    let limits = Limits {
        max_age: Duration::from_secs(1),
        ..Limits::default()
    };
    let cache = Layered::new(memory(), origin.clone(), limits).unwrap();
    origin
        .put(b"x", b"v", Duration::from_millis(20))
        .await
        .unwrap();
    tokio::time::advance(Duration::from_millis(18)).await;
    let first = cache.get(b"x").await.unwrap().unwrap();
    assert_eq!(
        first.expires_at.duration_since(Instant::now()),
        Duration::from_millis(2)
    );
    tokio::time::advance(Duration::from_millis(2)).await;
    assert!(cache.get(b"x").await.unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn the_front_must_be_fresh_and_compact_values_are_shared_across_tiers() {
    let previous = memory();
    let origin = Arc::new(memory());
    let ttl = Duration::from_secs(5);
    previous.put(b"x", b"old", ttl).await.unwrap();
    origin.put(b"x", b"current", ttl).await.unwrap();
    assert!(matches!(
        Layered::new(previous, origin.clone(), Limits::default()),
        Err(meshmallow_cache_distributed::layers::Error::LocalNotEmpty)
    ));
    let cache = Layered::new(memory(), origin.clone(), Limits::default()).unwrap();
    let value = origin.get(b"x").await.unwrap().unwrap().value;
    for _ in 0..2 {
        let observed = cache.get(b"x").await.unwrap().unwrap();
        assert_eq!(observed.value.as_ptr(), value.as_ptr());
    }
}
