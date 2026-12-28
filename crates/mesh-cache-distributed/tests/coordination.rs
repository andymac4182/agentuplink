#![cfg(feature = "coordination")]

use bytes::Bytes;
use mesh_cache_distributed::{
    Hit, MemoryStore, Store,
    coordination::CacheCoordinator,
    engine::{Acquire, Engine, EngineConfig, FillCoordinator, PeerBackend, PublishStatus},
};
use mesh_coordination::InMemoryBackend;
use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::Barrier,
    task::JoinSet,
    time::{Instant, sleep},
};

const KEY: &[u8] = b"object/v1\0\xff";
const VALUE: &[u8] = b"origin";
const TTL: Duration = Duration::from_secs(5);

fn hit() -> Hit {
    Hit {
        value: Bytes::from_static(VALUE),
        expires_at: Instant::now() + TTL,
    }
}

#[tokio::test(start_paused = true)]
async fn expired_owner_cannot_publish_or_clear_newer_work() {
    let backend = Arc::new(InMemoryBackend::new(256).unwrap());
    let coordinator = CacheCoordinator::new(backend.clone(), "tenant-a");
    let other = CacheCoordinator::new(backend, "tenant-b");
    let deadline = Instant::now() + Duration::from_secs(15);
    let Acquire::Leader(stale) = coordinator.acquire(KEY, TTL, deadline).await.unwrap() else {
        panic!("expected the first lease")
    };
    sleep(TTL + Duration::from_millis(1)).await;
    let Acquire::Leader(current) = coordinator.acquire(KEY, TTL, deadline).await.unwrap() else {
        panic!("expected a replacement lease")
    };
    assert!(matches!(
        coordinator
            .publish(&stale, KEY, hit(), deadline)
            .await
            .unwrap(),
        PublishStatus::Lost
    ));
    coordinator.release(&stale, deadline).await.unwrap();
    assert!(other.renew(&current, deadline).await.is_err());
    assert!(other.release(&current, deadline).await.is_err());
    assert!(matches!(
        coordinator.acquire(KEY, TTL, deadline).await.unwrap(),
        Acquire::Follower
    ));
    let value = hit();
    let expiry = value.expires_at;
    assert!(
        coordinator
            .publish(&current, b"wrong", value.clone(), deadline)
            .await
            .is_err()
    );
    assert!(matches!(
        coordinator
            .publish(&current, KEY, value, deadline)
            .await
            .unwrap(),
        PublishStatus::Published
    ));
    assert!(matches!(
        other.acquire(KEY, TTL, deadline).await.unwrap(),
        Acquire::Leader(_)
    ));
    let Acquire::Published(observed) = coordinator.acquire(KEY, TTL, deadline).await.unwrap()
    else {
        panic!("expected a committed value")
    };
    assert_eq!(observed.value, VALUE);
    assert!(observed.expires_at <= expiry);
}

#[derive(Default)]
struct Origin(AtomicUsize);

impl Store for Origin {
    type Error = Infallible;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        assert_eq!(key, KEY);
        self.0.fetch_add(1, Ordering::SeqCst);
        sleep(Duration::from_millis(40)).await;
        Ok(Some(hit()))
    }
    async fn put(&self, _: &[u8], _: &[u8], _: Duration) -> Result<(), Self::Error> {
        panic!("read through must never write to origin");
    }
    async fn invalidate(&self, _: &[u8]) -> Result<(), Self::Error> {
        panic!("read through must never invalidate the origin");
    }
}

struct NoPeers;
impl PeerBackend for NoPeers {
    type Peer = Bytes;
    type Error = Infallible;

    async fn candidates(&self, _: &[u8]) -> Result<Vec<Self::Peer>, Self::Error> {
        Ok(Vec::new())
    }
    async fn get(&self, _: Self::Peer, _: Bytes) -> Result<Option<Hit>, Self::Error> {
        unreachable!()
    }
    async fn put(&self, _: &Self::Peer, _: &[u8], _: Hit) -> Result<(), Self::Error> {
        unreachable!()
    }
    async fn advertise(&self, _: &Self::Peer, _: &[u8], _: Instant) -> Result<(), Self::Error> {
        unreachable!()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hundred_cold_callers_across_independent_engines_do_one_origin_read() {
    let backend = Arc::new(InMemoryBackend::new(256).unwrap());
    cold_read(vec![backend; 10]).await;
}

#[cfg(feature = "redis")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a disposable loopback Redis"]
async fn independent_redis_connections_share_a_single_origin_read() {
    use mesh_coordination::redis::RedisBackend;
    use redis_twin::Session;
    use tokio::net::TcpStream;
    let address: std::net::SocketAddr = std::env::var("REDIS_TWIN_TEST_ADDRESS")
        .unwrap()
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let mut connections = Vec::new();
    for _ in 0..10 {
        let stream = TcpStream::connect(address).await.unwrap();
        let lane = Session::with_config(stream, redis_twin::Config::default())
            .unwrap()
            .into_lane()
            .unwrap();
        connections.push(Arc::new(RedisBackend::new(lane)));
    }
    cold_read(connections).await;
}

async fn cold_read<B: mesh_coordination::LeaseBackend + 'static>(backends: Vec<Arc<B>>) {
    let namespace = mesh_coordination::LeaseToken::new().as_uuid().to_string();
    let origin = Arc::new(Origin::default());
    let ready = Arc::new(Barrier::new(100));
    let mut calls = JoinSet::new();
    assert_eq!(backends.len(), 10);
    for backend in backends {
        let store = || MemoryStore::new(8, 8, 4096).unwrap();
        let (engine, _maintenance) = Engine::new(
            EngineConfig::default(),
            store(),
            store(),
            origin.clone(),
            NoPeers,
        )
        .unwrap();
        let engine =
            Arc::new(engine.with_coordinator(CacheCoordinator::new(backend, namespace.clone())));
        for _ in 0..10 {
            let engine = engine.clone();
            let ready = ready.clone();
            calls.spawn(async move {
                ready.wait().await;
                engine
                    .get_verified(KEY, |bytes| bytes == VALUE)
                    .await
                    .unwrap()
                    .unwrap()
                    .value
            });
        }
    }
    while let Some(result) = calls.join_next().await {
        assert_eq!(result.unwrap(), VALUE);
    }
    assert_eq!(origin.0.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "disk")]
#[tokio::test]
async fn a_reopened_disk_tier_serves_a_new_engine_without_coordination_or_origin() {
    use mesh_cache::admission::TierBudget;
    use mesh_cache_distributed::disk::{DiskStore, DiskStoreConfig};

    let dir = tempfile::tempdir().unwrap();
    let memory = Arc::new(TierBudget::new(64 * 1024, 32));
    let origin = Arc::new(Origin::default());
    for _ in 0..2 {
        let config = DiskStoreConfig::new(
            dir.path(),
            Arc::new(TierBudget::new(64 * 1024, 32)),
            memory.clone(),
        );
        let disk = Arc::new(DiskStore::open(config).await.unwrap());
        let local = MemoryStore::with_admission(8, 8, 4096, memory.clone()).unwrap();
        let (engine, _maintenance) = Engine::new(
            EngineConfig::default(),
            local,
            disk.clone(),
            origin.clone(),
            NoPeers,
        )
        .unwrap();
        let observed = engine
            .get_verified(KEY, |bytes| bytes == VALUE)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed.value, VALUE);
        drop(observed);
        drop(engine);
        Arc::try_unwrap(disk).unwrap().close().await.unwrap();
    }
    assert_eq!(origin.0.load(Ordering::SeqCst), 1);
    assert_eq!(memory.available_entries(), 32);
    assert_eq!(memory.available_bytes(), 64 * 1024);
}
