#![cfg(feature = "coordination")]

use bytes::Bytes;
use mesh_coordination::{
    AcquireOutcome, BackendFuture, HolderAdvertisement, InMemoryBackend, Lease, LeaseBackend,
    LeaseKey, LeaseToken, MAX_TTL, MutationOutcome, PublishedOutcome, PublishedValue,
};
use mesh_test_support::qualification::{
    Counts, FixtureState, Load, RunMetadata, Scenario, ScenarioContext, ScenarioDescriptor,
    ScenarioRecord, Verdict, run_scenario,
};
use meshmallow_cache_distributed::{
    Hit, MemoryStore, Store,
    coordination::{CacheCoordinator, ReplicaAdvertisementCoordinator},
    engine::{
        Acquire, AdvertisementLeaseState, AdvertisementRegistration, CoordinatorError, Engine,
        EngineConfig, EngineError, FillCoordinator, HolderDiscoveryRequest, LeaseStatus,
        PeerBackend, PublishStatus, ReplicaObjectMetadata,
    },
};
use sha2::{Digest, Sha256};
#[cfg(feature = "redis")]
use std::net::SocketAddr;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    fmt::Write as _,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant as StdInstant},
};
use tokio::{
    sync::Barrier,
    task::JoinSet,
    time::{Instant, advance, sleep},
};

const KEY: &[u8] = b"object/v1\0\xff";
const VALUE: &[u8] = b"origin";
const TTL: Duration = Duration::from_secs(5);
const QUALIFICATION_READERS: usize = 100;
const QUALIFICATION_DEADLINE: Duration = Duration::from_secs(5);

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

#[tokio::test(start_paused = true)]
async fn replica_advertisements_are_scoped_to_boundary_version_and_holder() {
    let backend = Arc::new(InMemoryBackend::new(64).unwrap());
    let left = ReplicaAdvertisementCoordinator::new(backend.clone(), "tenant-left").unwrap();
    let right = ReplicaAdvertisementCoordinator::new(backend, "tenant-right").unwrap();
    let holder = LeaseToken::new();
    let other_holder = LeaseToken::new();
    let expiry = Instant::now() + Duration::from_secs(5);
    let version_one = Hit {
        value: Bytes::from_static(b"replica v1"),
        expires_at: expiry,
    };
    let version_two = Hit {
        value: Bytes::from_static(b"replica v2"),
        expires_at: expiry,
    };

    assert!(matches!(
        left.advertise(b"asset/v1", &version_one, holder)
            .await
            .unwrap(),
        AdvertisementRegistration::ExactLease(_)
    ));
    assert!(matches!(
        left.advertise(b"asset/v1", &version_one, holder)
            .await
            .unwrap(),
        AdvertisementRegistration::ExpiryOnly
    ));
    assert!(
        left.read(b"asset/v1", &version_one.value, holder)
            .await
            .unwrap()
            .is_some()
    );

    assert!(matches!(
        left.advertise(b"asset/v1", &version_two, holder)
            .await
            .unwrap(),
        AdvertisementRegistration::ExactLease(_)
    ));
    assert!(
        left.read(b"asset/v1", &version_two.value, holder)
            .await
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        left.advertise(b"asset/v1", &version_one, other_holder)
            .await
            .unwrap(),
        AdvertisementRegistration::ExactLease(_)
    ));
    assert!(
        left.read(b"asset/v1", &version_one.value, other_holder)
            .await
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        right
            .advertise(b"asset/v1", &version_one, holder)
            .await
            .unwrap(),
        AdvertisementRegistration::ExactLease(_)
    ));
    assert!(
        right
            .read(b"asset/v1", &version_one.value, holder)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        left.read(b"asset/v1", &version_one.value, holder)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test(start_paused = true)]
async fn replica_advertisement_renewal_is_fenced_and_capped_by_object_expiry() {
    let backend = Arc::new(InMemoryBackend::new(32).unwrap());
    let advertisements = ReplicaAdvertisementCoordinator::new(backend, "tenant-a").unwrap();
    let holder = LeaseToken::new();
    let expires_at = Instant::now() + Duration::from_secs(45);
    let hit = Hit {
        value: Bytes::from_static(b"immutable bytes"),
        expires_at,
    };
    let first = match advertisements
        .advertise(b"object/v7", &hit, holder)
        .await
        .unwrap()
    {
        AdvertisementRegistration::ExactLease(lease) => lease,
        _ => panic!("first advertisement should own a lease"),
    };
    assert!(
        advertisements
            .read(b"object/v7", &hit.value, holder)
            .await
            .unwrap()
            .unwrap()
            .expires_in
            <= MAX_TTL
    );

    // The initial lease is capped at MAX_TTL. Its replacement can only use
    // the object's original remaining lifetime, not a fresh MAX_TTL window.
    advance(Duration::from_secs(31)).await;
    let replacement = match advertisements
        .advertise(b"object/v7", &hit, holder)
        .await
        .unwrap()
    {
        AdvertisementRegistration::ExactLease(lease) => lease,
        _ => panic!("expired advertisement should be replaced"),
    };
    assert_eq!(first.renew().await.unwrap(), AdvertisementLeaseState::Lost);
    first.withdraw().await.unwrap();
    let current = advertisements
        .read(b"object/v7", &hit.value, holder)
        .await
        .unwrap()
        .expect("stale cleanup leaves the replacement intact");
    assert!(current.expires_in <= expires_at.saturating_duration_since(Instant::now()));
    assert_eq!(
        replacement.renew().await.unwrap(),
        AdvertisementLeaseState::Current
    );

    advance(Duration::from_secs(15)).await;
    assert_eq!(
        replacement.renew().await.unwrap(),
        AdvertisementLeaseState::Lost
    );
    assert!(
        advertisements
            .read(b"object/v7", &hit.value, holder)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn replica_advertisement_lookup_is_scoped_to_exact_object_metadata() {
    let backend = Arc::new(InMemoryBackend::new(32).unwrap());
    let advertisements =
        ReplicaAdvertisementCoordinator::new(backend, "tenant-exact-read").unwrap();
    let holder = LeaseToken::new();
    let expected = Hit {
        value: Bytes::from_static(b"immutable bytes v2"),
        expires_at: Instant::now() + Duration::from_secs(20),
    };
    advertisements
        .advertise(b"asset/v2", &expected, holder)
        .await
        .unwrap();

    let metadata = ReplicaObjectMetadata::from_value(&expected.value);
    assert!(
        advertisements
            .read_metadata(b"asset/v2", metadata, holder)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        advertisements
            .read_metadata(b"asset/v3", metadata, holder)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        advertisements
            .read_metadata(
                b"asset/v2",
                ReplicaObjectMetadata::from_value(b"mutated bytes v2"),
                holder,
            )
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn engine_uses_exact_holder_metadata_before_reading_a_replica() {
    let backend = Arc::new(InMemoryBackend::new(32).unwrap());
    let advertisements =
        ReplicaAdvertisementCoordinator::new(backend, "tenant-engine-holder-read").unwrap();
    let holder = LeaseToken::new();
    let expected = hit();
    advertisements
        .advertise(KEY, &expected, holder)
        .await
        .unwrap();
    let peers = AdvertisementPeers {
        advertisements,
        holder,
        replica: Some(expected.clone()),
        discovery_seen: Arc::new(AtomicBool::new(false)),
        failed_puts: None,
    };
    let (engine, _maintenance) = Engine::new(
        EngineConfig::default(),
        MemoryStore::new(8, 8, 16 * 1024).unwrap(),
        MemoryStore::new(8, 8, 16 * 1024).unwrap(),
        MemoryStore::new(8, 8, 16 * 1024).unwrap(),
        peers.clone(),
    )
    .unwrap();

    let found = engine
        .get_verified_with_metadata(KEY, ReplicaObjectMetadata::from_value(VALUE), |value| {
            value == VALUE
        })
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.value, expected.value);
    assert!(peers.discovery_seen.load(Ordering::Acquire));
}

#[tokio::test]
async fn holder_adapter_caps_work_candidates_and_reply_bytes_before_returning_ids() {
    let backend = Arc::new(InMemoryBackend::new(32).unwrap());
    let advertisements =
        ReplicaAdvertisementCoordinator::new(backend, "tenant-holder-reply-bounds").unwrap();
    let holder = LeaseToken::new();
    let expected = hit();
    advertisements
        .advertise(KEY, &expected, holder)
        .await
        .unwrap();
    let peers = AdvertisementPeers {
        advertisements,
        holder,
        replica: Some(expected.clone()),
        discovery_seen: Arc::new(AtomicBool::new(false)),
        failed_puts: None,
    };
    let approved = vec![Bytes::from_static(b"peer-a"), Bytes::from_static(b"peer-b")];
    let response = peers
        .discover_holders(HolderDiscoveryRequest {
            key: KEY,
            metadata: ReplicaObjectMetadata::from_value(&expected.value),
            approved_peers: &approved,
            max_lookups: 2,
            max_candidates: 2,
            max_reply_bytes: 10,
            deadline: Instant::now() + Duration::from_secs(1),
        })
        .await
        .unwrap();

    assert_eq!(response, vec![Bytes::from_static(b"peer-a")]);
}

#[derive(Clone)]
struct AdvertisementPeers<B: LeaseBackend> {
    advertisements: ReplicaAdvertisementCoordinator<B>,
    holder: LeaseToken,
    failed_puts: Option<Arc<AtomicUsize>>,
    replica: Option<Hit>,
    discovery_seen: Arc<AtomicBool>,
}

impl<B: LeaseBackend + 'static> PeerBackend for AdvertisementPeers<B> {
    type Peer = Bytes;
    type Error = io::Error;

    async fn candidates(&self, _: &[u8]) -> Result<Vec<Self::Peer>, Self::Error> {
        Ok(vec![Bytes::from_static(b"peer-a")])
    }

    async fn discover_holders(
        &self,
        request: HolderDiscoveryRequest<'_, Self::Peer>,
    ) -> Result<Vec<Self::Peer>, Self::Error> {
        let mut holders = Vec::with_capacity(request.max_candidates.min(request.max_lookups));
        let mut reply_bytes = 0usize;
        for peer in request.approved_peers.iter().take(request.max_lookups) {
            let found = self
                .advertisements
                .read_metadata(request.key, request.metadata, self.holder)
                .await
                .map_err(io::Error::other)?
                .is_some();
            let encoded = peer.as_ref().len().saturating_add(4);
            if found
                && holders.len() < request.max_candidates
                && reply_bytes.saturating_add(encoded) <= request.max_reply_bytes
            {
                holders.push(peer.clone());
                reply_bytes += encoded;
                self.discovery_seen.store(true, Ordering::Release);
            }
        }
        Ok(holders)
    }

    async fn get(&self, _: Self::Peer, key: Bytes) -> Result<Option<Hit>, Self::Error> {
        let Some(replica) = &self.replica else {
            return Ok(None);
        };
        let advertised = self
            .advertisements
            .read(&key, &replica.value, self.holder)
            .await
            .map_err(io::Error::other)?;
        Ok(advertised
            .filter(|_| self.discovery_seen.load(Ordering::Acquire))
            .map(|_| replica.clone()))
    }

    async fn put(&self, _: &Self::Peer, _: &[u8], _: Hit) -> Result<(), Self::Error> {
        if let Some(failed_puts) = &self.failed_puts {
            failed_puts.fetch_add(1, Ordering::SeqCst);
            return Err(io::Error::other("synthetic replica write refusal"));
        }
        Ok(())
    }

    async fn advertise(&self, _: &Self::Peer, _: &[u8], _: Instant) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn advertise_committed(
        &self,
        _: &Self::Peer,
        key: &[u8],
        hit: &Hit,
    ) -> Result<AdvertisementRegistration, Self::Error> {
        self.advertisements
            .advertise(key, hit, self.holder)
            .await
            .map_err(io::Error::other)
    }
}

struct StalledAcquireBackend {
    inner: Arc<InMemoryBackend>,
    acquires: Arc<AtomicUsize>,
}

impl LeaseBackend for StalledAcquireBackend {
    fn acquire<'a>(
        &'a self,
        _: &'a LeaseKey,
        _: LeaseToken,
        _: Duration,
    ) -> BackendFuture<'a, AcquireOutcome> {
        self.acquires.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }

    fn renew<'a>(&'a self, lease: &'a Lease, ttl: Duration) -> BackendFuture<'a, MutationOutcome> {
        self.inner.renew(lease, ttl)
    }

    fn publish<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.inner.publish(lease, outcome, ttl)
    }

    fn complete<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.inner.complete(lease, outcome, ttl)
    }

    fn holder_advertisement<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<HolderAdvertisement>> {
        self.inner.holder_advertisement(key)
    }

    fn read_published<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<PublishedValue>> {
        self.inner.read_published(key)
    }

    fn release<'a>(&'a self, lease: &'a Lease) -> BackendFuture<'a, MutationOutcome> {
        self.inner.release(lease)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maintenance_shutdown_conditionally_withdraws_its_exact_advertisement() {
    assert_maintenance_shutdown_withdraws_exact_advertisement(
        Arc::new(InMemoryBackend::new(32).unwrap()),
        "tenant-maintenance",
    )
    .await;
}

async fn assert_maintenance_shutdown_withdraws_exact_advertisement<B: LeaseBackend + 'static>(
    backend: Arc<B>,
    namespace: &'static str,
) {
    let advertisements = ReplicaAdvertisementCoordinator::new(backend, namespace).unwrap();
    let holder = LeaseToken::new();
    let origin = MemoryStore::new(8, 8, 16 * 1024).unwrap();
    origin.put(KEY, VALUE, TTL).await.unwrap();
    let peers = AdvertisementPeers {
        advertisements: advertisements.clone(),
        holder,
        failed_puts: None,
        replica: None,
        discovery_seen: Arc::new(AtomicBool::new(false)),
    };
    let (engine, maintenance) = Engine::new(
        EngineConfig::default(),
        MemoryStore::new(8, 8, 16 * 1024).unwrap(),
        MemoryStore::new(8, 8, 16 * 1024).unwrap(),
        origin,
        peers,
    )
    .unwrap();
    let worker = tokio::spawn(maintenance.run());
    assert!(engine.get_verified(KEY, |_| true).await.unwrap().is_some());
    tokio::time::timeout(Duration::from_millis(200), async {
        while advertisements
            .read(KEY, VALUE, holder)
            .await
            .unwrap()
            .is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    drop(engine);
    worker.await.unwrap();
    assert!(
        advertisements
            .read(KEY, VALUE, holder)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_advertisement_backend_does_not_hold_reads_or_worker_shutdown() {
    let acquires = Arc::new(AtomicUsize::new(0));
    let backend = Arc::new(StalledAcquireBackend {
        inner: Arc::new(InMemoryBackend::new(32).unwrap()),
        acquires: Arc::clone(&acquires),
    });
    let advertisements = ReplicaAdvertisementCoordinator::new(backend, "tenant-stalled").unwrap();
    let origin = MemoryStore::new(8, 8, 16 * 1024).unwrap();
    origin.put(KEY, VALUE, TTL).await.unwrap();
    let peers = AdvertisementPeers {
        advertisements,
        holder: LeaseToken::new(),
        failed_puts: None,
        replica: None,
        discovery_seen: Arc::new(AtomicBool::new(false)),
    };
    let config = EngineConfig {
        operation_timeout: Duration::from_millis(5),
        ..EngineConfig::default()
    };
    let (engine, maintenance) = Engine::new(
        config,
        MemoryStore::new(8, 8, 16 * 1024).unwrap(),
        MemoryStore::new(8, 8, 16 * 1024).unwrap(),
        origin,
        peers,
    )
    .unwrap();
    let worker = tokio::spawn(maintenance.run());
    assert!(engine.get_verified(KEY, |_| true).await.unwrap().is_some());
    tokio::time::timeout(Duration::from_millis(100), async {
        while acquires.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the maintenance task reached the stalled backend");
    sleep(Duration::from_millis(10)).await;
    drop(engine);
    tokio::time::timeout(Duration::from_millis(100), worker)
        .await
        .expect("stalled coordination is bounded by the operation timeout")
        .unwrap();
}

#[cfg(feature = "redis")]
#[tokio::test]
#[ignore = "requires a local redis-server binary"]
async fn redis_replica_advertisements_fence_stale_renewal_and_cleanup() {
    let (_redis, owner, _) = start_managed_advertisement_redis().await;
    let backend = Arc::new(mesh_coordination::redis::RedisBackend::with_managed_owner(
        owner.clone(),
    ));
    let advertisements =
        ReplicaAdvertisementCoordinator::new(Arc::clone(&backend), "tenant-redis-advertisement")
            .unwrap();
    let holder = LeaseToken::new();
    let first_hit = Hit {
        value: Bytes::from_static(b"redis replica v1"),
        expires_at: Instant::now() + Duration::from_millis(120),
    };
    let first = match advertisements
        .advertise(b"object/v1", &first_hit, holder)
        .await
        .unwrap()
    {
        AdvertisementRegistration::ExactLease(lease) => lease,
        _ => panic!("first Redis advertisement should own a lease"),
    };
    tokio::time::sleep(Duration::from_millis(150)).await;

    let replacement_hit = Hit {
        value: first_hit.value.clone(),
        expires_at: Instant::now() + Duration::from_millis(500),
    };
    let replacement = match advertisements
        .advertise(b"object/v1", &replacement_hit, holder)
        .await
        .unwrap()
    {
        AdvertisementRegistration::ExactLease(lease) => lease,
        _ => panic!("expired Redis advertisement should be replaced"),
    };
    assert_eq!(first.renew().await.unwrap(), AdvertisementLeaseState::Lost);
    first.withdraw().await.unwrap();
    let current = advertisements
        .read(b"object/v1", &replacement_hit.value, holder)
        .await
        .unwrap()
        .expect("stale Redis cleanup leaves the replacement intact");
    assert!(current.expires_in <= Duration::from_millis(500));
    assert_eq!(
        replacement.renew().await.unwrap(),
        AdvertisementLeaseState::Current
    );

    assert_maintenance_shutdown_withdraws_exact_advertisement(
        Arc::clone(&backend),
        "tenant-redis-maintenance",
    )
    .await;
    assert_failed_write_does_not_advertise(backend).await;
    assert_eq!(owner.stats().connections, 1);
    owner
        .shutdown(tokio::time::Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
}

#[cfg(feature = "redis")]
async fn assert_failed_write_does_not_advertise<B: LeaseBackend + 'static>(backend: Arc<B>) {
    let advertisements =
        ReplicaAdvertisementCoordinator::new(backend, "tenant-redis-write-failure").unwrap();
    let failed_puts = Arc::new(AtomicUsize::new(0));
    let holder = LeaseToken::new();
    let origin = MemoryStore::new(8, 8, 16 * 1024).unwrap();
    origin.put(KEY, VALUE, TTL).await.unwrap();
    let peers = AdvertisementPeers {
        advertisements: advertisements.clone(),
        holder,
        failed_puts: Some(Arc::clone(&failed_puts)),
        replica: None,
        discovery_seen: Arc::new(AtomicBool::new(false)),
    };
    let (engine, maintenance) = Engine::new(
        EngineConfig::default(),
        MemoryStore::new(8, 8, 16 * 1024).unwrap(),
        MemoryStore::new(8, 8, 16 * 1024).unwrap(),
        origin,
        peers,
    )
    .unwrap();
    let worker = tokio::spawn(maintenance.run());
    assert!(engine.get_verified(KEY, |_| true).await.unwrap().is_some());
    tokio::time::timeout(Duration::from_secs(1), async {
        while failed_puts.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the writer exercised the failure path");
    // A forbidden advertisement could be withdrawn at shutdown. Observe the
    // active worker's state before stopping it.
    assert!(
        advertisements
            .read(KEY, VALUE, holder)
            .await
            .unwrap()
            .is_none()
    );
    drop(engine);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(failed_puts.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "redis")]
async fn start_managed_advertisement_redis() -> (
    mesh_test_support::redis_process::RedisProcess,
    redis_transport::Owner,
    redis_transport::Shared,
) {
    use mesh_test_support::redis_process::RedisProcess;
    use redis_transport::{
        ConnectConfig, Endpoint, Error, Factory, Fresh, Login, Owner, OwnerConfig, Request,
        SharedConfig, Value, Verify, share_verified,
    };

    struct AuthorityMarker(String);

    impl Verify for AuthorityMarker {
        type Identity = ();

        async fn verify(&self, connection: &mut Fresh<'_>) -> Result<(), Error> {
            let reply = connection
                .run(Request::new("GET").arg("test-authority"))
                .await?;
            match reply.value() {
                Value::Bulk(marker) if marker == self.0.as_bytes() => Ok(()),
                _ => Err(Error::refused("disposable Redis authority marker changed")),
            }
        }
    }

    let redis = RedisProcess::start_ephemeral().expect("start disposable loopback Redis");
    let address = redis.address();
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let control = share_verified(stream, SharedConfig::default());
    let marker = LeaseToken::new().as_uuid().to_string();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let reply = control
        .run(
            Request::new("SET").arg("test-authority").arg(&marker),
            deadline,
        )
        .await
        .unwrap();
    assert!(matches!(reply.value(), Value::Status(b"OK")));
    let factory = Arc::new(Factory::new(
        Endpoint::new("127.0.0.1", address.port(), None).unwrap(),
        Login::default(),
        AuthorityMarker(marker),
        ConnectConfig::default(),
    ));
    (redis, Owner::new(factory, OwnerConfig::default()), control)
}

#[cfg(feature = "redis")]
#[tokio::test]
#[ignore = "requires a local redis-server binary"]
async fn paused_redis_advertisement_does_not_block_reads_or_worker_shutdown() {
    use mesh_coordination::redis::RedisBackend;
    use redis_transport::{Request, Value};

    let (_redis, owner, control) = start_managed_advertisement_redis().await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    owner.run(Request::new("PING"), deadline).await.unwrap();
    let paused = control
        .run(
            Request::new("CLIENT").arg("PAUSE").arg("1500").arg("WRITE"),
            deadline,
        )
        .await
        .unwrap();
    assert!(matches!(paused.value(), Value::Status(b"OK")));

    let backend = Arc::new(RedisBackend::with_managed_owner(owner.clone()));
    let advertisements =
        ReplicaAdvertisementCoordinator::new(backend, "tenant-redis-paused").unwrap();
    let origin = MemoryStore::new(8, 8, 16 * 1024).unwrap();
    origin.put(KEY, VALUE, TTL).await.unwrap();
    let peers = AdvertisementPeers {
        advertisements,
        holder: LeaseToken::new(),
        failed_puts: None,
        replica: None,
        discovery_seen: Arc::new(AtomicBool::new(false)),
    };
    let config = EngineConfig {
        operation_timeout: Duration::from_millis(100),
        ..EngineConfig::default()
    };
    let (engine, maintenance) = Engine::new(
        config,
        MemoryStore::new(8, 8, 16 * 1024).unwrap(),
        MemoryStore::new(8, 8, 16 * 1024).unwrap(),
        origin,
        peers,
    )
    .unwrap();
    let worker = tokio::spawn(maintenance.run());
    let diagnostics = owner.diagnostics();
    assert_eq!(
        engine
            .get_verified(KEY, |_| true)
            .await
            .unwrap()
            .unwrap()
            .value,
        VALUE
    );
    tokio::time::timeout(Duration::from_millis(250), async {
        while diagnostics.snapshot().in_flight_batches.current == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the advertisement reached Redis while writes were paused");

    assert_eq!(
        tokio::time::timeout(
            Duration::from_millis(100),
            engine.get_verified(KEY, |_| true)
        )
        .await
        .expect("paused Redis writes left foreground reads available")
        .unwrap()
        .unwrap()
        .value,
        VALUE
    );
    drop(engine);
    tokio::time::timeout(Duration::from_millis(300), worker)
        .await
        .expect("the worker exits before the Redis pause ends")
        .unwrap();
    owner.shutdown(deadline).await.unwrap();
}

#[derive(Default)]
#[cfg(feature = "disk")]
struct Origin(AtomicUsize);

#[cfg(feature = "disk")]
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

#[derive(Clone, Copy)]
enum BackendKind {
    Memory,
    #[cfg(feature = "redis")]
    Redis,
}

impl BackendKind {
    fn name(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            #[cfg(feature = "redis")]
            Self::Redis => "redis",
        }
    }

    fn feature_names(self) -> Vec<String> {
        #[cfg(feature = "redis")]
        if matches!(self, Self::Redis) {
            return vec!["coordination".to_owned(), "redis".to_owned()];
        }
        vec!["coordination".to_owned()]
    }

    fn fixture_name(self) -> &'static str {
        match self {
            Self::Memory => "in_process_coordination",
            #[cfg(feature = "redis")]
            Self::Redis => "disposable_loopback_redis",
        }
    }
}

struct OriginAmplificationScenario {
    backend: BackendKind,
    #[cfg(feature = "redis")]
    redis_address: Option<SocketAddr>,
    measurements: Option<Vec<CacheMeasurement>>,
}

impl OriginAmplificationScenario {
    fn new(backend: BackendKind) -> Self {
        Self {
            backend,
            #[cfg(feature = "redis")]
            redis_address: None,
            measurements: None,
        }
    }

    fn fixture_states(&self) -> Vec<FixtureState> {
        let mut fixtures = vec![FixtureState::available("counted_synthetic_origin")];
        match self.backend {
            BackendKind::Memory => {
                fixtures.push(FixtureState::available("in_process_coordination"));
            }
            #[cfg(feature = "redis")]
            BackendKind::Redis => match redis_test_address() {
                Ok(_) => fixtures.push(FixtureState::available("disposable_loopback_redis")),
                Err(error) => fixtures.push(FixtureState::unavailable(
                    "disposable_loopback_redis",
                    error,
                )),
            },
        }
        fixtures
    }

    fn report_line(&self, record: &ScenarioRecord) -> String {
        let measurements = self
            .measurements
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(CacheMeasurement::to_json)
            .collect::<Vec<_>>()
            .join(",");
        let mut line = record.to_json_line();
        line.pop();
        write!(
            &mut line,
            ",\"cache_qualification\":{{\"backend\":\"{}\",\"amplification_formula\":\"origin_attempts/unique_cache_identities\",\"measurements\":[{measurements}]}}}}",
            self.backend.name(),
        )
        .unwrap();
        line
    }
}

impl Scenario for OriginAmplificationScenario {
    fn descriptor(&self) -> ScenarioDescriptor {
        ScenarioDescriptor::new(
            format!("cache-origin-amplification-{}", self.backend.name()),
            Duration::from_secs(30),
            "logical reads",
        )
        .requires("counted_synthetic_origin")
        .requires(self.backend.fixture_name())
    }

    fn setup(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        #[cfg(feature = "redis")]
        if matches!(self.backend, BackendKind::Redis) {
            let address = redis_test_address()?;
            std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1))
                .map_err(|error| format!("could not connect to disposable Redis: {error}"))?;
            self.redis_address = Some(address);
        }
        Ok(())
    }

    fn run(&mut self, context: &ScenarioContext) -> Result<Load, String> {
        if context.remaining().is_zero() {
            return Err("scenario deadline elapsed before the cache workload started".to_owned());
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .map_err(|error| format!("could not start Tokio runtime: {error}"))?;
        let started = StdInstant::now();
        let measurements = match self.backend {
            BackendKind::Memory => runtime.block_on(async {
                let backend =
                    Arc::new(InMemoryBackend::new(1024).map_err(|error| error.to_string())?);
                let backends = (0..QUALIFICATION_READERS)
                    .map(|_| Arc::clone(&backend))
                    .collect();
                Ok::<_, String>(qualify_origin_amplification(backends).await)
            })?,
            #[cfg(feature = "redis")]
            BackendKind::Redis => {
                let address = self
                    .redis_address
                    .ok_or_else(|| "loopback Redis address was not configured".to_owned())?;
                let backends = runtime.block_on(redis_backends(address))?;
                runtime.block_on(qualify_origin_amplification(backends))
            }
        };
        let offered = measurements
            .iter()
            .map(|measurement| measurement.logical_reads as u64)
            .sum();
        self.measurements = Some(measurements);
        Ok(Load {
            offered,
            completed: offered,
            concurrency: QUALIFICATION_READERS as u64,
            duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        })
    }

    fn check(&mut self, _context: &ScenarioContext, load: &Load) -> Result<Counts, String> {
        let measurements = self
            .measurements
            .as_ref()
            .ok_or_else(|| "cache measurements were not recorded".to_owned())?;
        if measurements.len() != 5 {
            return Err(format!(
                "expected five controls, saw {}",
                measurements.len()
            ));
        }
        let failures = measurements
            .iter()
            .map(|measurement| {
                measurement.timeouts as u64 + measurement.active_owners_remaining as u64
            })
            .sum();
        Ok(Counts {
            successes: load.completed.saturating_sub(failures),
            failures,
        })
    }

    fn teardown(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        #[cfg(feature = "redis")]
        {
            self.redis_address = None;
        }
        Ok(())
    }

    fn cleanup_checks(&self) -> BTreeMap<String, bool> {
        BTreeMap::from([(
            "all_coordination_owners_released".to_owned(),
            self.measurements.as_ref().is_some_and(|measurements| {
                measurements
                    .iter()
                    .all(|measurement| measurement.active_owners_remaining == 0)
            }),
        )])
    }
}

fn run_origin_amplification_scenario(backend: BackendKind) {
    let mut scenario = OriginAmplificationScenario::new(backend);
    let fixture_states = scenario.fixture_states();
    let metadata = RunMetadata {
        seed: 353,
        revision: std::env::var("AGENT_UPLINK_REVISION")
            .unwrap_or_else(|_| "unreported".to_owned()),
        toolchain: std::env::var("AGENT_UPLINK_TOOLCHAIN")
            .unwrap_or_else(|_| "unreported".to_owned()),
        features: backend.feature_names(),
        environment: BTreeMap::from([
            ("os".to_owned(), std::env::consts::OS.to_owned()),
            ("arch".to_owned(), std::env::consts::ARCH.to_owned()),
            (
                "redis_address".to_owned(),
                std::env::var("REDIS_TWIN_TEST_ADDRESS").unwrap_or_else(|_| "not-used".to_owned()),
            ),
        ]),
    };
    let scratch_root = tempfile::tempdir().unwrap();
    let scratch_dir = scratch_root.path().join(backend.name());
    let record = run_scenario(&mut scenario, &metadata, &fixture_states, &scratch_dir);
    println!("{}", scenario.report_line(&record));
    assert_eq!(record.verdict, Verdict::Passed, "{:?}", record.failure);
    assert!(record.cleanup.scratch_removed);
}

#[cfg(feature = "redis")]
fn redis_test_address() -> Result<SocketAddr, String> {
    let address = std::env::var("REDIS_TWIN_TEST_ADDRESS")
        .map_err(|_| "REDIS_TWIN_TEST_ADDRESS is required for the Redis scenario".to_owned())?
        .parse::<SocketAddr>()
        .map_err(|error| format!("invalid REDIS_TWIN_TEST_ADDRESS: {error}"))?;
    if !address.ip().is_loopback() {
        return Err("REDIS_TWIN_TEST_ADDRESS must point to loopback".to_owned());
    }
    Ok(address)
}

#[cfg(feature = "redis")]
async fn redis_backends(
    address: SocketAddr,
) -> Result<Vec<Arc<mesh_coordination::redis::RedisBackend>>, String> {
    use mesh_coordination::redis::RedisBackend;
    use redis_transport::{SharedConfig, share_verified};
    use tokio::net::TcpStream;

    let mut backends = Vec::with_capacity(QUALIFICATION_READERS);
    for _ in 0..QUALIFICATION_READERS {
        let stream = TcpStream::connect(address)
            .await
            .map_err(|error| format!("could not connect to disposable Redis: {error}"))?;
        backends.push(Arc::new(RedisBackend::new(share_verified(
            stream,
            SharedConfig::default(),
        ))));
    }
    Ok(backends)
}

#[test]
fn origin_amplification_qualification_reports_memory_controls() {
    run_origin_amplification_scenario(BackendKind::Memory);
}

#[cfg(feature = "redis")]
#[test]
#[ignore = "requires a disposable loopback Redis"]
fn origin_amplification_qualification_reports_redis_controls() {
    run_origin_amplification_scenario(BackendKind::Redis);
}

#[derive(Default)]
struct OriginCounts {
    attempts: AtomicUsize,
    successful_fills: AtomicUsize,
}

#[derive(Clone)]
struct CountedOrigin {
    counts: Arc<OriginCounts>,
    delay: Duration,
    gate: Option<Arc<Barrier>>,
}

impl CountedOrigin {
    fn new(delay: Duration, gate: Option<Arc<Barrier>>) -> Self {
        Self {
            counts: Arc::new(OriginCounts::default()),
            delay,
            gate,
        }
    }
}

impl Store for CountedOrigin {
    type Error = Infallible;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        self.counts.attempts.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = &self.gate {
            gate.wait().await;
        }
        if !self.delay.is_zero() {
            sleep(self.delay).await;
        }
        self.counts.successful_fills.fetch_add(1, Ordering::SeqCst);
        Ok(Some(Hit {
            value: bytes::Bytes::copy_from_slice(key),
            expires_at: Instant::now() + TTL,
        }))
    }

    async fn put(&self, _: &[u8], _: &[u8], _: Duration) -> Result<(), Self::Error> {
        panic!("read through must never write to origin");
    }

    async fn invalidate(&self, _: &[u8]) -> Result<(), Self::Error> {
        panic!("read through must never invalidate the origin");
    }
}

#[derive(Default)]
struct CoordinationCounts {
    leaders: AtomicUsize,
    followers: AtomicUsize,
    follower_acquire_attempts: AtomicUsize,
    successful_publications: AtomicUsize,
}

struct CountedCoordinator<C> {
    inner: C,
    counts: Arc<CoordinationCounts>,
    acquire_barrier: Arc<Barrier>,
    first_acquire_seen: AtomicBool,
    follower_seen: AtomicBool,
}

impl<C> CountedCoordinator<C> {
    fn new(inner: C, counts: Arc<CoordinationCounts>, acquire_barrier: Arc<Barrier>) -> Self {
        Self {
            inner,
            counts,
            acquire_barrier,
            first_acquire_seen: AtomicBool::new(false),
            follower_seen: AtomicBool::new(false),
        }
    }
}

impl<C: FillCoordinator> FillCoordinator for CountedCoordinator<C> {
    type Lease = C::Lease;

    async fn acquire(
        &self,
        key: &[u8],
        ttl: Duration,
        deadline: Instant,
    ) -> Result<Acquire<Self::Lease>, CoordinatorError> {
        let first_acquire = !self.first_acquire_seen.swap(true, Ordering::SeqCst);
        let acquired = self.inner.acquire(key, ttl, deadline).await?;
        // Hold the first result for each cache instance until every cold
        // reader has contested the same identity. Followers may retry while
        // they wait for publication, so later acquisitions must not re-enter
        // the qualification barrier.
        match acquired {
            Acquire::Leader(lease) => {
                self.counts.leaders.fetch_add(1, Ordering::SeqCst);
                if first_acquire {
                    self.acquire_barrier.wait().await;
                }
                Ok(Acquire::Leader(lease))
            }
            Acquire::Follower => {
                self.counts
                    .follower_acquire_attempts
                    .fetch_add(1, Ordering::SeqCst);
                if !self.follower_seen.swap(true, Ordering::SeqCst) {
                    self.counts.followers.fetch_add(1, Ordering::SeqCst);
                }
                if first_acquire {
                    self.acquire_barrier.wait().await;
                }
                Ok(Acquire::Follower)
            }
            Acquire::Published(hit) => {
                if first_acquire {
                    self.acquire_barrier.wait().await;
                }
                Ok(Acquire::Published(hit))
            }
            Acquire::Uncoordinated => {
                if first_acquire {
                    self.acquire_barrier.wait().await;
                }
                Ok(Acquire::Uncoordinated)
            }
        }
    }

    async fn renew(
        &self,
        lease: &Self::Lease,
        deadline: Instant,
    ) -> Result<LeaseStatus, CoordinatorError> {
        self.inner.renew(lease, deadline).await
    }

    async fn publish(
        &self,
        lease: &Self::Lease,
        key: &[u8],
        hit: Hit,
        deadline: Instant,
    ) -> Result<PublishStatus, CoordinatorError> {
        let status = self.inner.publish(lease, key, hit, deadline).await?;
        if status == PublishStatus::Published {
            self.counts
                .successful_publications
                .fetch_add(1, Ordering::SeqCst);
        }
        Ok(status)
    }

    async fn wait(&self, key: &[u8], deadline: Instant) -> Result<Option<Hit>, CoordinatorError> {
        self.inner.wait(key, deadline).await
    }

    async fn release(
        &self,
        lease: &Self::Lease,
        deadline: Instant,
    ) -> Result<(), CoordinatorError> {
        self.inner.release(lease, deadline).await
    }
}

type QualificationEngine<B> = Engine<
    MemoryStore,
    MemoryStore,
    CountedOrigin,
    NoPeers,
    CountedCoordinator<CacheCoordinator<B>>,
>;
type UncoordinatedEngine = Engine<MemoryStore, MemoryStore, CountedOrigin, NoPeers>;
type ReadInput<E> = (Arc<E>, Vec<u8>);

struct CallOutcome {
    expected: Vec<u8>,
    elapsed: Duration,
    result: Result<Option<Hit>, EngineError>,
}

struct CallMetrics {
    latencies: Vec<Duration>,
    timeouts: usize,
}

fn is_timeout(error: &EngineError) -> bool {
    match error {
        EngineError::Timeout { .. } => true,
        EngineError::Coordination(error) => std::error::Error::source(error)
            .is_some_and(|source| source.is::<tokio::time::error::Elapsed>()),
        _ => false,
    }
}

fn fresh_namespace() -> String {
    format!("origin-amplification/{}", LeaseToken::new().as_uuid())
}

fn engine_config() -> EngineConfig {
    EngineConfig {
        read_timeout: QUALIFICATION_DEADLINE,
        ..EngineConfig::default()
    }
}

fn coordinated_engine<B: LeaseBackend + 'static>(
    origin: CountedOrigin,
    backend: Arc<B>,
    namespace: String,
    counts: Arc<CoordinationCounts>,
    acquire_barrier: Arc<Barrier>,
) -> Arc<QualificationEngine<B>> {
    let (engine, maintenance) = Engine::new(
        engine_config(),
        MemoryStore::new(8, 8, 4096).unwrap(),
        MemoryStore::new(8, 8, 4096).unwrap(),
        origin,
        NoPeers,
    )
    .unwrap();
    drop(maintenance);
    Arc::new(engine.with_coordinator(CountedCoordinator::new(
        CacheCoordinator::new(backend, namespace),
        counts,
        acquire_barrier,
    )))
}

fn uncoordinated_engine(origin: CountedOrigin) -> Arc<UncoordinatedEngine> {
    let (engine, maintenance) = Engine::new(
        engine_config(),
        MemoryStore::new(8, 8, 4096).unwrap(),
        MemoryStore::new(8, 8, 4096).unwrap(),
        origin,
        NoPeers,
    )
    .unwrap();
    drop(maintenance);
    Arc::new(engine)
}

async fn collect_calls(mut calls: JoinSet<CallOutcome>, expected_reads: usize) -> CallMetrics {
    let mut metrics = CallMetrics {
        latencies: Vec::with_capacity(expected_reads),
        timeouts: 0,
    };
    while let Some(result) = calls.join_next().await {
        let outcome = result.unwrap();
        metrics.latencies.push(outcome.elapsed);
        match outcome.result {
            Ok(Some(hit)) => assert_eq!(hit.value.as_ref(), outcome.expected),
            Err(error) if is_timeout(&error) => metrics.timeouts += 1,
            Ok(None) => panic!("synthetic origin unexpectedly returned a miss"),
            Err(error) => panic!("qualified read failed: {error}"),
        }
    }
    assert_eq!(metrics.latencies.len(), expected_reads);
    metrics
}

async fn run_coordinated_reads<B: LeaseBackend + 'static>(
    engines: Vec<ReadInput<QualificationEngine<B>>>,
) -> (CallMetrics, Duration) {
    let expected_reads = engines.len();
    let start_barrier = Arc::new(Barrier::new(engines.len() + 1));
    let mut calls = JoinSet::new();
    for (engine, expected) in engines {
        let start_barrier = Arc::clone(&start_barrier);
        calls.spawn(async move {
            start_barrier.wait().await;
            let started = StdInstant::now();
            let result = engine
                .get_verified(&expected, |value| value == expected.as_slice())
                .await;
            CallOutcome {
                expected,
                elapsed: started.elapsed(),
                result,
            }
        });
    }
    let batch_started = StdInstant::now();
    start_barrier.wait().await;
    let metrics = collect_calls(calls, expected_reads).await;
    (metrics, batch_started.elapsed())
}

async fn run_uncoordinated_reads(
    engines: Vec<ReadInput<UncoordinatedEngine>>,
) -> (CallMetrics, Duration) {
    let expected_reads = engines.len();
    let start_barrier = Arc::new(Barrier::new(engines.len() + 1));
    let mut calls = JoinSet::new();
    for (engine, expected) in engines {
        let start_barrier = Arc::clone(&start_barrier);
        calls.spawn(async move {
            start_barrier.wait().await;
            let started = StdInstant::now();
            let result = engine
                .get_verified(&expected, |value| value == expected.as_slice())
                .await;
            CallOutcome {
                expected,
                elapsed: started.elapsed(),
                result,
            }
        });
    }
    let batch_started = StdInstant::now();
    start_barrier.wait().await;
    let metrics = collect_calls(calls, expected_reads).await;
    (metrics, batch_started.elapsed())
}

fn percentile(latencies: &[Duration], percentile: usize) -> Duration {
    if latencies.is_empty() {
        return Duration::ZERO;
    }
    let mut ordered = latencies.to_vec();
    ordered.sort_unstable();
    let rank = ordered
        .len()
        .saturating_mul(percentile)
        .div_ceil(100)
        .max(1);
    ordered[rank.saturating_sub(1).min(ordered.len() - 1)]
}

fn milliseconds(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

struct ScenarioReport<'a> {
    scenario: &'static str,
    logical_reads: usize,
    unique_cache_identities: usize,
    origin_attempts_before: usize,
    origin_attempts: usize,
    successful_origin_fills: usize,
    shared_publications: usize,
    leaders: usize,
    followers: usize,
    follower_acquire_attempts: usize,
    timeouts: usize,
    active_owners_remaining: usize,
    latencies: &'a [Duration],
    batch_latency: Duration,
}

struct CacheMeasurement {
    scenario: &'static str,
    logical_reads: usize,
    unique_cache_identities: usize,
    origin_attempts_before: usize,
    origin_attempts: usize,
    successful_origin_fills: usize,
    shared_publications: usize,
    leaders: usize,
    followers: usize,
    follower_acquire_attempts: usize,
    timeouts: usize,
    active_owners_remaining: usize,
    batch_latency_ms: f64,
    p50_latency_ms: f64,
    p95_latency_ms: f64,
    max_latency_ms: f64,
}

impl CacheMeasurement {
    fn from_report(report: ScenarioReport<'_>) -> Self {
        Self {
            scenario: report.scenario,
            logical_reads: report.logical_reads,
            unique_cache_identities: report.unique_cache_identities,
            origin_attempts_before: report.origin_attempts_before,
            origin_attempts: report.origin_attempts,
            successful_origin_fills: report.successful_origin_fills,
            shared_publications: report.shared_publications,
            leaders: report.leaders,
            followers: report.followers,
            follower_acquire_attempts: report.follower_acquire_attempts,
            timeouts: report.timeouts,
            active_owners_remaining: report.active_owners_remaining,
            batch_latency_ms: milliseconds(report.batch_latency),
            p50_latency_ms: milliseconds(percentile(report.latencies, 50)),
            p95_latency_ms: milliseconds(percentile(report.latencies, 95)),
            max_latency_ms: milliseconds(
                report.latencies.iter().copied().max().unwrap_or_default(),
            ),
        }
    }

    fn origin_attempts_after(&self) -> usize {
        self.origin_attempts_before + self.origin_attempts
    }

    fn to_json(&self) -> String {
        format!(
            "{{\"scenario\":\"{}\",\"logical_reads\":{},\"unique_cache_identities\":{},\"origin_attempts_before\":{},\"origin_attempts_after\":{},\"origin_attempts\":{},\"successful_origin_fills\":{},\"shared_publications\":{},\"leaders\":{},\"followers\":{},\"follower_acquire_attempts\":{},\"timeouts\":{},\"active_owners_remaining\":{},\"read_deadline_ms\":{},\"amplification_formula\":\"origin_attempts/unique_cache_identities\",\"origin_amplification_x\":{:.3},\"batch_latency_ms\":{:.3},\"p50_latency_ms\":{:.3},\"p95_latency_ms\":{:.3},\"max_latency_ms\":{:.3}}}",
            self.scenario,
            self.logical_reads,
            self.unique_cache_identities,
            self.origin_attempts_before,
            self.origin_attempts_after(),
            self.origin_attempts,
            self.successful_origin_fills,
            self.shared_publications,
            self.leaders,
            self.followers,
            self.follower_acquire_attempts,
            self.timeouts,
            self.active_owners_remaining,
            QUALIFICATION_DEADLINE.as_millis(),
            self.origin_attempts as f64 / self.unique_cache_identities as f64,
            self.batch_latency_ms,
            self.p50_latency_ms,
            self.p95_latency_ms,
            self.max_latency_ms,
        )
    }
}

fn report_scenario(report: ScenarioReport<'_>) -> CacheMeasurement {
    CacheMeasurement::from_report(report)
}

async fn active_owner_count<B: LeaseBackend>(backend: &B, namespace: &str, key: &[u8]) -> usize {
    let mut name = String::from("cache-v1/");
    for byte in Sha256::digest(key) {
        write!(&mut name, "{byte:02x}").unwrap();
    }
    let coordination_key = LeaseKey::new(namespace, name).unwrap();
    backend
        .holder_advertisement(&coordination_key)
        .await
        .unwrap()
        .is_some() as usize
}

async fn qualify_origin_amplification<B: LeaseBackend + 'static>(
    backends: Vec<Arc<B>>,
) -> Vec<CacheMeasurement> {
    assert_eq!(backends.len(), QUALIFICATION_READERS);
    let namespace = fresh_namespace();
    let origin = CountedOrigin::new(Duration::from_millis(20), None);
    let counts = Arc::new(CoordinationCounts::default());
    let acquire_barrier = Arc::new(Barrier::new(QUALIFICATION_READERS));
    let engines: Vec<_> = backends
        .iter()
        .map(|backend| {
            (
                coordinated_engine(
                    origin.clone(),
                    Arc::clone(backend),
                    namespace.clone(),
                    Arc::clone(&counts),
                    Arc::clone(&acquire_barrier),
                ),
                KEY.to_vec(),
            )
        })
        .collect();
    let (calls, batch_latency) = run_coordinated_reads(engines.clone()).await;
    let origin_attempts = origin.counts.attempts.load(Ordering::SeqCst);
    let successful_origin_fills = origin.counts.successful_fills.load(Ordering::SeqCst);
    let leaders = counts.leaders.load(Ordering::SeqCst);
    let followers = counts.followers.load(Ordering::SeqCst);
    let follower_acquire_attempts = counts.follower_acquire_attempts.load(Ordering::SeqCst);
    let shared_publications = counts.successful_publications.load(Ordering::SeqCst);
    assert_eq!(origin_attempts, 1);
    assert_eq!(successful_origin_fills, 1);
    assert_eq!(leaders, 1);
    assert_eq!(followers, QUALIFICATION_READERS - 1);
    assert_eq!(shared_publications, 1);
    assert_eq!(calls.timeouts, 0);
    let owners_remaining = active_owner_count(backends[0].as_ref(), &namespace, KEY).await;
    let mut measurements = vec![report_scenario(ScenarioReport {
        scenario: "same-key-cold",
        logical_reads: QUALIFICATION_READERS,
        unique_cache_identities: 1,
        origin_attempts_before: 0,
        origin_attempts,
        successful_origin_fills,
        shared_publications,
        leaders,
        followers,
        follower_acquire_attempts,
        timeouts: calls.timeouts,
        active_owners_remaining: owners_remaining,
        latencies: &calls.latencies,
        batch_latency,
    })];

    let before_warm_read = origin.counts.attempts.load(Ordering::SeqCst);
    let warm_started = StdInstant::now();
    let warm = engines[0]
        .0
        .get_verified(KEY, |value| value == KEY)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(warm.value.as_ref(), KEY);
    let warm_latency = warm_started.elapsed();
    let after_warm_read = origin.counts.attempts.load(Ordering::SeqCst);
    assert_eq!(after_warm_read, before_warm_read);
    measurements.push(report_scenario(ScenarioReport {
        scenario: "warm-control",
        logical_reads: 1,
        unique_cache_identities: 1,
        origin_attempts_before: before_warm_read,
        origin_attempts: after_warm_read - before_warm_read,
        successful_origin_fills: 0,
        shared_publications: 0,
        leaders: 0,
        followers: 0,
        follower_acquire_attempts: 0,
        timeouts: 0,
        active_owners_remaining: 0,
        latencies: std::slice::from_ref(&warm_latency),
        batch_latency: warm_latency,
    }));

    measurements.push(run_uncoordinated_control().await);
    measurements.push(
        run_parallel_identity_control(
            "distinct-key-control",
            backends[0..2].to_vec(),
            vec![namespace.clone(), namespace.clone()],
            vec![b"object/a-v1".to_vec(), b"object/b-v1".to_vec()],
        )
        .await,
    );
    let isolated_key = b"object/isolated-v1".to_vec();
    measurements.push(
        run_parallel_identity_control(
            "isolated-namespace-control",
            backends[0..2].to_vec(),
            vec![format!("{namespace}/left"), format!("{namespace}/right")],
            vec![isolated_key.clone(), isolated_key],
        )
        .await,
    );
    measurements
}

async fn run_uncoordinated_control() -> CacheMeasurement {
    let origin = CountedOrigin::new(
        Duration::ZERO,
        Some(Arc::new(Barrier::new(QUALIFICATION_READERS))),
    );
    let engines: Vec<_> = (0..QUALIFICATION_READERS)
        .map(|_| (uncoordinated_engine(origin.clone()), KEY.to_vec()))
        .collect();
    let (calls, batch_latency) = run_uncoordinated_reads(engines).await;
    let attempts = origin.counts.attempts.load(Ordering::SeqCst);
    let fills = origin.counts.successful_fills.load(Ordering::SeqCst);
    assert_eq!(attempts, QUALIFICATION_READERS);
    assert_eq!(fills, QUALIFICATION_READERS);
    assert_eq!(calls.timeouts, 0);
    report_scenario(ScenarioReport {
        scenario: "uncoordinated-control",
        logical_reads: QUALIFICATION_READERS,
        unique_cache_identities: 1,
        origin_attempts_before: 0,
        origin_attempts: attempts,
        successful_origin_fills: fills,
        shared_publications: 0,
        leaders: 0,
        followers: 0,
        follower_acquire_attempts: 0,
        timeouts: calls.timeouts,
        active_owners_remaining: 0,
        latencies: &calls.latencies,
        batch_latency,
    })
}

async fn run_parallel_identity_control<B: LeaseBackend + 'static>(
    scenario: &'static str,
    backends: Vec<Arc<B>>,
    namespaces: Vec<String>,
    keys: Vec<Vec<u8>>,
) -> CacheMeasurement {
    assert_eq!(backends.len(), 2);
    assert_eq!(namespaces.len(), 2);
    assert_eq!(keys.len(), 2);
    let origin = CountedOrigin::new(Duration::ZERO, Some(Arc::new(Barrier::new(2))));
    let counts = Arc::new(CoordinationCounts::default());
    let acquire_barrier = Arc::new(Barrier::new(2));
    let engines: Vec<_> = backends
        .iter()
        .zip(namespaces.iter())
        .zip(keys.iter())
        .map(|((backend, namespace), key)| {
            (
                coordinated_engine(
                    origin.clone(),
                    Arc::clone(backend),
                    namespace.clone(),
                    Arc::clone(&counts),
                    Arc::clone(&acquire_barrier),
                ),
                key.clone(),
            )
        })
        .collect();
    let (calls, batch_latency) = run_coordinated_reads(engines).await;
    let attempts = origin.counts.attempts.load(Ordering::SeqCst);
    let fills = origin.counts.successful_fills.load(Ordering::SeqCst);
    let leaders = counts.leaders.load(Ordering::SeqCst);
    let followers = counts.followers.load(Ordering::SeqCst);
    let follower_acquire_attempts = counts.follower_acquire_attempts.load(Ordering::SeqCst);
    let publications = counts.successful_publications.load(Ordering::SeqCst);
    assert_eq!(attempts, 2);
    assert_eq!(fills, 2);
    assert_eq!(leaders, 2);
    assert_eq!(followers, 0);
    assert_eq!(publications, 2);
    assert_eq!(calls.timeouts, 0);
    let mut active_owners_remaining = 0;
    for ((backend, namespace), key) in backends.iter().zip(namespaces).zip(keys) {
        active_owners_remaining += active_owner_count(backend.as_ref(), &namespace, &key).await;
    }
    report_scenario(ScenarioReport {
        scenario,
        logical_reads: 2,
        unique_cache_identities: 2,
        origin_attempts_before: 0,
        origin_attempts: attempts,
        successful_origin_fills: fills,
        shared_publications: publications,
        leaders,
        followers,
        follower_acquire_attempts,
        timeouts: calls.timeouts,
        active_owners_remaining,
        latencies: &calls.latencies,
        batch_latency,
    })
}

#[cfg(feature = "disk")]
#[tokio::test]
async fn a_reopened_disk_tier_serves_a_new_engine_without_coordination_or_origin() {
    use mesh_cache::admission::TierBudget;
    use meshmallow_cache_distributed::disk::{DiskStore, DiskStoreConfig};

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
