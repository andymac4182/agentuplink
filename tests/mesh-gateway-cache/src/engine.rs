//! Independent peer stores, a counted coordinator, and cache engine wiring.
use crate::{
    gateway::{GatewayAuthority, GatewayStore},
    observations::Counters,
};
use bytes::Bytes;
use mesh_cache_distributed::{
    Hit, MemoryStore, Store,
    coordination::CacheCoordinator,
    engine::{
        Acquire, CoordinatorError, Engine, EngineConfig, FillCoordinator, LeaseStatus,
        NoCoordination, PeerBackend, PublishStatus,
    },
};
use mesh_coordination::InMemoryBackend;
use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;
pub(super) const PEER_A: &[u8] = b"peer-a";
pub(super) const PEER_B: &[u8] = b"peer-b";
const PEER_OLD: &[u8] = b"peer-old-incarnation";
pub(super) struct CountedCoordinator<C> {
    inner: C,
    followers: Arc<AtomicU64>,
}

impl<C: FillCoordinator> FillCoordinator for CountedCoordinator<C> {
    type Lease = C::Lease;

    async fn acquire(
        &self,
        key: &[u8],
        ttl: Duration,
        deadline: Instant,
    ) -> Result<Acquire<Self::Lease>, CoordinatorError> {
        let result = self.inner.acquire(key, ttl, deadline).await?;
        if matches!(&result, Acquire::Follower) {
            self.followers.fetch_add(1, Ordering::Relaxed);
        }
        Ok(result)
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
        self.inner.publish(lease, key, hit, deadline).await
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

const PEER_NORMAL: u8 = 0;
pub(super) const PEER_STALE: u8 = 1;
pub(super) const PEER_CORRUPT: u8 = 2;
const PEER_DOWN: u8 = 3;

pub(super) struct PeerFabric {
    pub(super) stores: BTreeMap<Bytes, Arc<MemoryStore>>,
    pub(super) fault: AtomicU8,
    counters: Arc<Counters>,
}

impl PeerFabric {
    pub(super) fn empty(counters: Arc<Counters>) -> Arc<Self> {
        Arc::new(Self {
            stores: BTreeMap::new(),
            fault: AtomicU8::new(PEER_NORMAL),
            counters,
        })
    }

    pub(super) fn two_stores(counters: Arc<Counters>) -> Result<Arc<Self>, ()> {
        let a = Arc::new(MemoryStore::new(8, 128, 1 << 20).map_err(|_| ())?);
        let b = Arc::new(MemoryStore::new(8, 128, 1 << 20).map_err(|_| ())?);
        Ok(Arc::new(Self {
            stores: BTreeMap::from([
                (Bytes::from_static(PEER_A), a),
                (Bytes::from_static(PEER_B), b),
            ]),
            fault: AtomicU8::new(PEER_NORMAL),
            counters,
        }))
    }
}

#[derive(Clone)]
pub(super) struct MemoryPeers {
    local: Bytes,
    fabric: Arc<PeerFabric>,
}

impl MemoryPeers {
    pub(super) fn new(local: &[u8], fabric: Arc<PeerFabric>) -> Self {
        Self {
            local: Bytes::copy_from_slice(local),
            fabric,
        }
    }
}

impl PeerBackend for MemoryPeers {
    type Peer = Bytes;
    type Error = io::Error;

    async fn candidates(&self, _key: &[u8]) -> Result<Vec<Self::Peer>, Self::Error> {
        if self.fabric.fault.load(Ordering::Acquire) == PEER_STALE {
            return Ok(vec![Bytes::from_static(PEER_OLD)]);
        }
        Ok(self
            .fabric
            .stores
            .keys()
            .filter(|peer| (*peer).as_ref() != self.local.as_ref())
            .cloned()
            .collect())
    }

    async fn get(&self, peer: Self::Peer, key: Bytes) -> Result<Option<Hit>, Self::Error> {
        self.fabric
            .counters
            .peer_reads
            .fetch_add(1, Ordering::Relaxed);
        let fault = self.fabric.fault.load(Ordering::Acquire);
        if fault == PEER_DOWN {
            self.fabric
                .counters
                .peer_errors
                .fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::other("synthetic peer unavailable"));
        }
        let Some(store) = self.fabric.stores.get(&peer) else {
            self.fabric
                .counters
                .peer_errors
                .fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::other("synthetic peer incarnation is stale"));
        };
        let Some(hit) = store.get(&key).await.map_err(io::Error::other)? else {
            return Ok(None);
        };
        self.fabric
            .counters
            .peer_hits
            .fetch_add(1, Ordering::Relaxed);
        if fault == PEER_CORRUPT {
            self.fabric
                .counters
                .corrupt_peer_replies
                .fetch_add(1, Ordering::Relaxed);
            return Ok(Some(Hit {
                value: Bytes::from_static(b"corrupt synthetic peer reply"),
                expires_at: hit.expires_at,
            }));
        }
        Ok(Some(hit))
    }

    async fn put(&self, peer: &Self::Peer, key: &[u8], hit: Hit) -> Result<(), Self::Error> {
        let Some(store) = self.fabric.stores.get(peer) else {
            return Err(io::Error::other("synthetic peer incarnation is stale"));
        };
        let ttl = hit.expires_at.saturating_duration_since(Instant::now());
        if ttl.is_zero() {
            return Ok(());
        }
        store
            .put(key, &hit.value, ttl)
            .await
            .map_err(io::Error::other)?;
        self.fabric
            .counters
            .peer_writes
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn advertise(
        &self,
        _peer: &Self::Peer,
        _key: &[u8],
        _expires_at: Instant,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

type PlainEngine = Engine<MemoryStore, MemoryStore, Arc<GatewayStore>, MemoryPeers, NoCoordination>;

type LocalCoordinator = CountedCoordinator<CacheCoordinator<InMemoryBackend>>;
type CoordinatedEngine =
    Engine<MemoryStore, MemoryStore, Arc<GatewayStore>, MemoryPeers, LocalCoordinator>;

fn engine_config() -> EngineConfig {
    EngineConfig {
        read_timeout: Duration::from_secs(2),
        peer_timeout: Duration::from_millis(100),
        replication_factor: 1,
        replication_queue_capacity: 4,
        max_replication_value_bytes: 64 * 1024,
        replication_concurrency: 1,
        lease_ttl: Duration::from_secs(1),
        renew_every: Duration::from_millis(100),
        max_follower_rounds: 128,
        ..EngineConfig::default()
    }
}

pub(super) fn memory_store(
    buckets: usize,
    entries: usize,
    bytes: usize,
) -> Result<MemoryStore, ()> {
    MemoryStore::new(buckets, entries, bytes).map_err(|_| ())
}

pub(super) fn plain_engine(
    authority: &GatewayAuthority,
    peers: MemoryPeers,
    buckets: usize,
    entries: usize,
    bytes: usize,
) -> Result<PlainEngine, ()> {
    let (engine, maintenance) = Engine::new(
        engine_config(),
        memory_store(buckets, entries, bytes)?,
        memory_store(buckets, entries, bytes)?,
        Arc::clone(&authority.origin),
        peers,
    )
    .map_err(|_| ())?;
    drop(maintenance);
    Ok(engine)
}

pub(super) fn coordinated_engine(
    authority: &GatewayAuthority,
    peers: MemoryPeers,
    backend: Arc<InMemoryBackend>,
    followers: Arc<AtomicU64>,
) -> Result<CoordinatedEngine, ()> {
    let (engine, maintenance) = Engine::new(
        engine_config(),
        memory_store(16, 64, 1 << 16)?,
        memory_store(16, 64, 1 << 16)?,
        Arc::clone(&authority.origin),
        peers,
    )
    .map_err(|_| ())?;
    drop(maintenance);
    let coordinator = CountedCoordinator {
        inner: CacheCoordinator::new(backend, "gateway-fixture/tenant-a")
            .with_poll_interval(Duration::from_millis(1)),
        followers,
    };
    Ok(engine.with_coordinator(coordinator))
}
