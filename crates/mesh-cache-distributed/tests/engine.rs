use bytes::Bytes;
use mesh_cache::memory::MemoryError;
#[cfg(feature = "coordination")]
use meshmallow_cache_distributed::engine::{
    HolderDiscoveryConfig, HolderDiscoveryRequest, ReplicaObjectMetadata,
};
use meshmallow_cache_distributed::{
    Hit, MemoryStore, Observation, Store,
    engine::{
        Acquire, CoordinatorError, Engine, EngineConfig, EngineError, FailureCertainty,
        FillCoordinator, LeaseStatus, PeerBackend, PublishStatus,
    },
    peers::{Placement, SchedulerConfig},
};
use std::{
    collections::BTreeMap,
    future::pending,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;

#[cfg(feature = "disk")]
#[path = "engine/corruption.rs"]
mod corruption;

fn memory() -> MemoryStore {
    MemoryStore::new(8, 8, 16 * 1024).unwrap()
}

async fn put(store: &impl Store<Error = MemoryError>, key: &[u8], value: &[u8]) {
    store
        .put(key, value, Duration::from_secs(30))
        .await
        .unwrap();
}

#[derive(Clone)]
struct CountingStore {
    inner: Arc<MemoryStore>,
    reads: Arc<AtomicUsize>,
    delay: Duration,
}

impl CountingStore {
    fn new(inner: MemoryStore) -> Self {
        Self {
            inner: Arc::new(inner),
            reads: Arc::new(AtomicUsize::new(0)),
            delay: Duration::ZERO,
        }
    }

    fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }
}

impl Store for CountingStore {
    type Error = MemoryError;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.inner.get(key).await
    }

    async fn put(&self, key: &[u8], value: &[u8], ttl: Duration) -> Result<(), Self::Error> {
        self.inner.put(key, value, ttl).await
    }

    async fn invalidate(&self, key: &[u8]) -> Result<(), Self::Error> {
        self.inner.invalidate(key).await
    }
}

// Reproduce a writer replacing the row after a read has obtained its snapshot.
struct ReplacingStore {
    inner: Arc<MemoryStore>,
    remaining_replacement: AtomicBool,
    replacement: &'static [u8],
}

impl Store for ReplacingStore {
    type Error = MemoryError;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        let old = self.inner.get(key).await?;
        if self.remaining_replacement.swap(false, Ordering::AcqRel) {
            self.inner
                .put(key, self.replacement, Duration::from_secs(60))
                .await?;
        }
        Ok(old)
    }

    async fn put(&self, key: &[u8], value: &[u8], ttl: Duration) -> Result<(), Self::Error> {
        self.inner.put(key, value, ttl).await
    }

    async fn invalidate(&self, key: &[u8]) -> Result<(), Self::Error> {
        self.inner.invalidate(key).await
    }

    async fn invalidate_observed(
        &self,
        key: &[u8],
        observed: &Observation,
    ) -> Result<(), Self::Error> {
        self.inner.invalidate_observed(key, observed).await
    }
}

struct CancelOnDrop {
    count: Arc<AtomicUsize>,
    armed: bool,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct PeerState {
    candidates: Vec<String>,
    values: BTreeMap<String, Hit>,
    expected_get: Option<Bytes>,
    rejected_gets: AtomicUsize,
    #[cfg(feature = "coordination")]
    holder_hints: Vec<String>,
    #[cfg(feature = "coordination")]
    stall_discovery: bool,
    stall_get: bool,
    slow_peer: Option<String>,
    delayed_peer: Option<(String, Duration)>,
    stall_put: bool,
    fail_put: bool,
    gets: AtomicUsize,
    #[cfg(feature = "coordination")]
    get_mask: AtomicUsize,
    #[cfg(feature = "coordination")]
    unauthorized_gets: AtomicUsize,
    get_started: AtomicBool,
    get_cancelled: Arc<AtomicUsize>,
    put_started: AtomicBool,
    puts: AtomicUsize,
    expected_put: Option<Bytes>,
    rejected_puts: AtomicUsize,
    put_cancelled: Arc<AtomicUsize>,
    #[cfg(feature = "coordination")]
    put_mask: AtomicUsize,
    adverts: AtomicUsize,
    #[cfg(feature = "coordination")]
    discovery_calls: AtomicUsize,
    #[cfg(feature = "coordination")]
    discovery_approved_count: AtomicUsize,
    #[cfg(feature = "coordination")]
    discovery_lookup_limit: AtomicUsize,
    #[cfg(feature = "coordination")]
    discovery_candidate_limit: AtomicUsize,
    #[cfg(feature = "coordination")]
    discovery_reply_limit: AtomicUsize,
    #[cfg(feature = "coordination")]
    candidate_limit: AtomicUsize,
}

impl PeerState {
    fn new(candidates: Vec<String>, values: BTreeMap<String, Hit>) -> Self {
        Self {
            candidates,
            values,
            expected_get: None,
            rejected_gets: AtomicUsize::new(0),
            #[cfg(feature = "coordination")]
            holder_hints: Vec::new(),
            #[cfg(feature = "coordination")]
            stall_discovery: false,
            stall_get: false,
            slow_peer: None,
            delayed_peer: None,
            stall_put: false,
            fail_put: false,
            gets: AtomicUsize::new(0),
            #[cfg(feature = "coordination")]
            get_mask: AtomicUsize::new(0),
            #[cfg(feature = "coordination")]
            unauthorized_gets: AtomicUsize::new(0),
            get_started: AtomicBool::new(false),
            get_cancelled: Arc::new(AtomicUsize::new(0)),
            put_started: AtomicBool::new(false),
            puts: AtomicUsize::new(0),
            expected_put: None,
            rejected_puts: AtomicUsize::new(0),
            put_cancelled: Arc::new(AtomicUsize::new(0)),
            #[cfg(feature = "coordination")]
            put_mask: AtomicUsize::new(0),
            adverts: AtomicUsize::new(0),
            #[cfg(feature = "coordination")]
            discovery_calls: AtomicUsize::new(0),
            #[cfg(feature = "coordination")]
            discovery_approved_count: AtomicUsize::new(0),
            #[cfg(feature = "coordination")]
            discovery_lookup_limit: AtomicUsize::new(0),
            #[cfg(feature = "coordination")]
            discovery_candidate_limit: AtomicUsize::new(0),
            #[cfg(feature = "coordination")]
            discovery_reply_limit: AtomicUsize::new(0),
            #[cfg(feature = "coordination")]
            candidate_limit: AtomicUsize::new(0),
        }
    }

    #[cfg(feature = "disk")]
    fn expecting_get(mut self, value: &[u8]) -> Self {
        self.expected_get = Some(Bytes::copy_from_slice(value));
        self
    }

    #[cfg(feature = "disk")]
    fn expecting_put(mut self, value: &[u8]) -> Self {
        self.expected_put = Some(Bytes::copy_from_slice(value));
        self
    }
}

#[derive(Clone)]
struct TestPeers(Arc<PeerState>);

impl PeerBackend for TestPeers {
    type Peer = String;
    type Error = io::Error;

    async fn candidates(&self, _key: &[u8]) -> Result<Vec<Self::Peer>, Self::Error> {
        Ok(self.0.candidates.clone())
    }

    async fn candidates_bounded(
        &self,
        _key: &[u8],
        limit: usize,
    ) -> Result<Vec<Self::Peer>, Self::Error> {
        #[cfg(feature = "coordination")]
        self.0.candidate_limit.store(limit, Ordering::Relaxed);
        Ok(self.0.candidates.iter().take(limit).cloned().collect())
    }

    #[cfg(feature = "coordination")]
    async fn discover_holders(
        &self,
        request: HolderDiscoveryRequest<'_, Self::Peer>,
    ) -> Result<Vec<Self::Peer>, Self::Error> {
        self.0.discovery_calls.fetch_add(1, Ordering::Relaxed);
        self.0
            .discovery_approved_count
            .store(request.approved_peers.len(), Ordering::Relaxed);
        self.0
            .discovery_lookup_limit
            .store(request.max_lookups, Ordering::Relaxed);
        self.0
            .discovery_candidate_limit
            .store(request.max_candidates, Ordering::Relaxed);
        self.0
            .discovery_reply_limit
            .store(request.max_reply_bytes, Ordering::Relaxed);
        if self.0.stall_discovery {
            pending::<()>().await;
        }
        Ok(self.0.holder_hints.clone())
    }

    async fn get(&self, peer: Self::Peer, _key: Bytes) -> Result<Option<Hit>, Self::Error> {
        self.0.gets.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "coordination")]
        if let Some(index) = self
            .0
            .candidates
            .iter()
            .position(|candidate| candidate == &peer)
        {
            self.0.get_mask.fetch_or(1usize << index, Ordering::Release);
        } else if !self.0.candidates.iter().any(|candidate| candidate == &peer) {
            self.0.unauthorized_gets.fetch_add(1, Ordering::Relaxed);
        }
        self.0.get_started.store(true, Ordering::Release);
        let stalled = self.0.stall_get || self.0.slow_peer.as_ref() == Some(&peer);
        let mut guard = CancelOnDrop {
            count: Arc::clone(&self.0.get_cancelled),
            armed: stalled,
        };
        if stalled {
            pending::<()>().await;
        }
        if let Some((delayed, duration)) = &self.0.delayed_peer
            && delayed == &peer
        {
            tokio::time::sleep(*duration).await;
        }
        guard.armed = false;
        let hit = self.0.values.get(&peer).cloned();
        if let (Some(expected), Some(hit)) = (&self.0.expected_get, &hit)
            && expected.as_ref() != hit.value.as_ref()
        {
            self.0.rejected_gets.fetch_add(1, Ordering::Relaxed);
        }
        Ok(hit)
    }

    async fn put(&self, _peer: &Self::Peer, _key: &[u8], hit: Hit) -> Result<(), Self::Error> {
        #[cfg(feature = "coordination")]
        if let Some(index) = self
            .0
            .candidates
            .iter()
            .position(|candidate| candidate == _peer)
        {
            self.0.put_mask.fetch_or(1usize << index, Ordering::Relaxed);
        }
        self.0.puts.fetch_add(1, Ordering::Release);
        if let Some(expected) = &self.0.expected_put
            && expected.as_ref() != hit.value.as_ref()
        {
            self.0.rejected_puts.fetch_add(1, Ordering::Relaxed);
        }
        let mut guard = CancelOnDrop {
            count: Arc::clone(&self.0.put_cancelled),
            armed: self.0.stall_put,
        };
        self.0.put_started.store(true, Ordering::Release);
        if self.0.stall_put {
            pending::<()>().await;
        }
        guard.armed = false;
        if self.0.fail_put {
            Err(io::Error::other("replica write rejected"))
        } else {
            Ok(())
        }
    }

    async fn advertise(
        &self,
        _peer: &Self::Peer,
        _key: &[u8],
        _expires_at: Instant,
    ) -> Result<(), Self::Error> {
        self.0.adverts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

struct TestCoordinator {
    publish_unknown: bool,
    lose_lease: bool,
    expected_publication: Option<Bytes>,
    rejected_publications: Arc<AtomicUsize>,
    publishes: Arc<AtomicUsize>,
    renewals: Arc<AtomicUsize>,
}

impl TestCoordinator {
    fn new(publish_unknown: bool) -> Self {
        Self {
            publish_unknown,
            lose_lease: false,
            expected_publication: None,
            rejected_publications: Arc::new(AtomicUsize::new(0)),
            publishes: Arc::new(AtomicUsize::new(0)),
            renewals: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn losing(mut self) -> Self {
        self.lose_lease = true;
        self
    }

    #[cfg(feature = "disk")]
    fn expecting_publication(mut self, value: &[u8]) -> Self {
        self.expected_publication = Some(Bytes::copy_from_slice(value));
        self
    }
}

impl FillCoordinator for TestCoordinator {
    type Lease = ();

    async fn acquire(
        &self,
        _key: &[u8],
        _ttl: Duration,
        _deadline: Instant,
    ) -> Result<Acquire<Self::Lease>, CoordinatorError> {
        Ok(Acquire::Leader(()))
    }

    async fn renew(
        &self,
        _lease: &Self::Lease,
        _deadline: Instant,
    ) -> Result<LeaseStatus, CoordinatorError> {
        self.renewals.fetch_add(1, Ordering::Relaxed);
        Ok(if self.lose_lease {
            LeaseStatus::Lost
        } else {
            LeaseStatus::Owned
        })
    }

    async fn publish(
        &self,
        _lease: &Self::Lease,
        _key: &[u8],
        hit: Hit,
        _deadline: Instant,
    ) -> Result<PublishStatus, CoordinatorError> {
        self.publishes.fetch_add(1, Ordering::Relaxed);
        if let Some(expected) = &self.expected_publication
            && expected.as_ref() != hit.value.as_ref()
        {
            self.rejected_publications.fetch_add(1, Ordering::Relaxed);
        }
        if self.renewals.load(Ordering::Relaxed) == 0 {
            return Err(CoordinatorError::new(
                FailureCertainty::NotApplied,
                io::Error::other("test coordinator requires an ownership check before publish"),
            ));
        }
        if self.publish_unknown {
            Err(CoordinatorError::new(
                FailureCertainty::Unknown,
                io::Error::other("reply lost after dispatch"),
            ))
        } else {
            Ok(PublishStatus::Published)
        }
    }

    async fn wait(&self, _key: &[u8], _deadline: Instant) -> Result<Option<Hit>, CoordinatorError> {
        Ok(None)
    }

    async fn release(
        &self,
        _lease: &Self::Lease,
        _deadline: Instant,
    ) -> Result<(), CoordinatorError> {
        Ok(())
    }
}

fn config() -> EngineConfig {
    EngineConfig {
        scheduler: SchedulerConfig {
            max_attempts: 2,
            max_concurrency: 2,
            max_candidates: 4,
            hedge_min: Duration::from_millis(1),
            hedge_max: Duration::from_millis(5),
            ..SchedulerConfig::default()
        },
        peer_timeout: Duration::from_millis(100),
        ..EngineConfig::default()
    }
}

fn hit(value: &[u8]) -> Hit {
    Hit {
        value: Bytes::copy_from_slice(value),
        expires_at: Instant::now() + Duration::from_secs(10),
    }
}

#[tokio::test(start_paused = true)]
async fn rejects_fast_corrupt_replica_and_promotes_a_slower_verified_hit() {
    use sha2::{Digest, Sha256};

    let key = b"object/key";
    let good = b"verified payload";
    let expected = Sha256::digest(good);
    let names = vec![
        "peer-a".to_owned(),
        "peer-b".to_owned(),
        "peer-c".to_owned(),
    ];
    let placement = Placement::new(1, config().placement_seed).unwrap();
    let read_order = placement.select_count(key, names.clone(), 2);
    let values = BTreeMap::from([
        (read_order[0].clone(), hit(b"verifieD payload")),
        (read_order[1].clone(), hit(good)),
    ]);
    let mut state = PeerState::new(names, values);
    state.delayed_peer = Some((read_order[1].clone(), Duration::from_millis(15)));
    let peers = TestPeers(Arc::new(state));
    let origin = CountingStore::new(memory());
    let (engine, _maintenance) =
        Engine::new(config(), memory(), memory(), origin.clone(), peers.clone()).unwrap();

    let verify = |value: &[u8]| value.len() == good.len() && Sha256::digest(value) == expected;
    for _ in 0..2 {
        let found = engine.get_verified(key, verify).await.unwrap().unwrap();
        assert_eq!(found.value.as_ref(), good);
        assert_eq!(peers.0.gets.load(Ordering::Relaxed), 2);
        assert_eq!(origin.reads.load(Ordering::Relaxed), 0);
    }
}

#[cfg(feature = "disk")]
#[tokio::test]
async fn verified_replica_repairs_an_immutable_disk_row_and_survives_restart() {
    use mesh_cache::{
        admission::TierBudget,
        disk::{DiskStore, DiskStoreConfig},
    };
    use sha2::{Digest, Sha256};

    let key = b"disk repair";
    let good = b"valid object";
    let expected = Sha256::digest(good);
    let root = tempfile::tempdir().unwrap();
    let disk_config = || {
        DiskStoreConfig::new(
            root.path(),
            Arc::new(TierBudget::new(64 * 1024, 8)),
            Arc::new(TierBudget::new(64 * 1024, 8)),
        )
    };
    let disk = Arc::new(DiskStore::open(disk_config()).await.unwrap());
    disk.put(key, b"xalid object", Duration::from_secs(30))
        .await
        .unwrap();

    let peers = TestPeers(Arc::new(PeerState::new(
        vec!["replica".to_owned()],
        BTreeMap::from([("replica".to_owned(), hit(good))]),
    )));
    let origin = CountingStore::new(memory());
    let (engine, _maintenance) = Engine::new(
        config(),
        memory(),
        disk.clone(),
        origin.clone(),
        peers.clone(),
    )
    .unwrap();
    let verify = |value: &[u8]| value.len() == good.len() && Sha256::digest(value) == expected;
    let verified = engine.get_verified(key, verify).await.unwrap().unwrap();
    assert_eq!(verified.value.as_ref(), good);
    assert_eq!(peers.0.gets.load(Ordering::Relaxed), 1);
    assert_eq!(origin.reads.load(Ordering::Relaxed), 0);
    let repaired = disk.get(key).await.unwrap().unwrap();
    assert!(verify(&repaired.value));
    assert!(disk.data_dir().read_dir().unwrap().all(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("entry-")
    }));
    drop((engine, repaired));

    Arc::try_unwrap(disk).unwrap().close().await.unwrap();
    let reopened = DiskStore::open(disk_config()).await.unwrap();
    let verified = reopened.get(key).await.unwrap().unwrap();
    assert!(verify(&verified.value));
    drop(verified);
    reopened.close().await.unwrap();
}

#[tokio::test]
async fn all_invalid_tiers_leave_no_promoted_or_coordinated_value() {
    use sha2::{Digest, Sha256};

    let key = b"rejected everywhere";
    let good = b"valid object";
    let expected = Sha256::digest(good);
    let local = Arc::new(memory());
    let disk_tier = Arc::new(memory());
    let origin = CountingStore::new(memory());
    put(&local, key, b"xalid object").await;
    put(&disk_tier, key, b"valid obje").await;
    put(&origin, key, b"invalid byte").await;
    let a = "peer-a".to_owned();
    let b = "peer-b".to_owned();
    let c = "peer-c".to_owned();
    let peers = TestPeers(Arc::new(PeerState::new(
        vec![a.clone(), b.clone(), c.clone()],
        BTreeMap::from([
            (a, hit(b"valid object with trailing bytes")),
            (b, hit(b"valid obje")),
            (c, hit(b"xalid object")),
        ]),
    )));
    let coordinator = TestCoordinator::new(false);
    let publishes = Arc::clone(&coordinator.publishes);
    let (engine, _maintenance) = Engine::new(
        config(),
        local.clone(),
        disk_tier.clone(),
        origin.clone(),
        peers.clone(),
    )
    .unwrap();
    let engine = engine.with_coordinator(coordinator);
    let verify = |value: &[u8]| value.len() == good.len() && Sha256::digest(value) == expected;
    assert!(matches!(
        engine.get_verified(key, verify).await,
        Err(EngineError::RejectedValue)
    ));
    assert!(local.get(key).await.unwrap().is_none());
    assert!(disk_tier.get(key).await.unwrap().is_none());
    assert_eq!(peers.0.gets.load(Ordering::Relaxed), 2);
    assert_eq!(origin.reads.load(Ordering::Relaxed), 1);
    assert_eq!(publishes.load(Ordering::Relaxed), 0);
    assert_eq!(peers.0.puts.load(Ordering::Relaxed), 0);
    assert_eq!(peers.0.adverts.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn rejecting_a_snapshot_keeps_the_newer_verified_replacement() {
    use sha2::{Digest, Sha256};

    let key = b"replaced";
    let good = b"valid payload";
    let expected = Sha256::digest(good);
    let local = Arc::new(memory());
    put(&local, key, b"wrong payload").await;
    let views = ReplacingStore {
        inner: Arc::clone(&local),
        remaining_replacement: AtomicBool::new(true),
        replacement: good,
    };
    let origin = CountingStore::new(memory());
    let peers = TestPeers(Arc::new(PeerState::new(Vec::new(), BTreeMap::new())));
    let (engine, _maintenance) =
        Engine::new(config(), views, memory(), origin.clone(), peers).unwrap();

    let verify = |value: &[u8]| value.len() == good.len() && Sha256::digest(value) == expected;
    assert!(engine.get_verified(key, verify).await.unwrap().is_none());
    let next = engine.get_verified(key, verify).await.unwrap().unwrap();
    assert_eq!(next.value.as_ref(), good);
    assert_eq!(origin.reads.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn removing_the_still_current_bad_observation_leaves_a_miss() {
    let key = b"invalid observation";
    let memory = Arc::new(memory());
    put(&memory, key, b"bad value").await;
    let observed = memory.observe(key).await.unwrap().unwrap();
    memory.invalidate_observed(key, &observed).await.unwrap();
    assert!(memory.get(key).await.unwrap().is_none());
}

#[tokio::test]
async fn slow_replica_is_hedged_and_cancelled_after_a_valid_hit() {
    let key = b"slow/key";
    let names = vec![
        "peer-a".to_owned(),
        "peer-b".to_owned(),
        "peer-c".to_owned(),
    ];
    let placement = Placement::new(1, config().placement_seed).unwrap();
    let read_order = placement.select_count(key, names.clone(), 2);
    let mut state = PeerState::new(
        names,
        BTreeMap::from([(read_order[1].clone(), hit(b"verified payload"))]),
    );
    state.slow_peer = Some(read_order[0].clone());
    let peers = TestPeers(Arc::new(state));
    let (engine, _maintenance) =
        Engine::new(config(), memory(), memory(), memory(), peers.clone()).unwrap();

    let found = tokio::time::timeout(
        Duration::from_millis(100),
        engine.get_verified(key, |value| value == b"verified payload"),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(found.value, b"verified payload".as_slice());
    tokio::time::timeout(Duration::from_millis(100), async {
        while peers.0.get_cancelled.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn uncertain_publish_is_reported_without_an_origin_retry() {
    let origin = CountingStore::new(memory());
    put(&origin, b"key", b"source bytes").await;
    let peers = TestPeers(Arc::new(PeerState::new(Vec::new(), BTreeMap::new())));
    let coordinator = TestCoordinator::new(true);
    let publishes = Arc::clone(&coordinator.publishes);
    let (engine, _maintenance) =
        Engine::new(config(), memory(), memory(), origin.clone(), peers).unwrap();
    let engine = engine.with_coordinator(coordinator);

    let error = engine.get(b"key").await.unwrap_err();
    match error {
        EngineError::Coordination(error) => {
            assert_eq!(error.certainty(), FailureCertainty::Unknown);
        }
        other => panic!("expected uncertain coordination failure, got {other:?}"),
    }
    assert_eq!(origin.reads.load(Ordering::Relaxed), 1);
    assert_eq!(publishes.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn renews_a_fill_lease_while_origin_read_is_pending() {
    let origin = CountingStore::new(memory()).with_delay(Duration::from_millis(20));
    put(&origin, b"key", b"source bytes").await;
    let peers = TestPeers(Arc::new(PeerState::new(Vec::new(), BTreeMap::new())));
    let coordinator = TestCoordinator::new(false);
    let renewals = Arc::clone(&coordinator.renewals);
    let mut engine_config = config();
    engine_config.lease_ttl = Duration::from_millis(50);
    engine_config.renew_every = Duration::from_millis(2);
    let (engine, _maintenance) =
        Engine::new(engine_config, memory(), memory(), origin, peers).unwrap();
    let engine = engine.with_coordinator(coordinator);

    assert!(engine.get(b"key").await.unwrap().is_some());
    assert!(renewals.load(Ordering::Relaxed) >= 2);
}

#[tokio::test]
async fn lost_lease_prevents_fenced_publication() {
    let origin = CountingStore::new(memory()).with_delay(Duration::from_millis(5));
    put(&origin, b"key", b"source bytes").await;
    let peers = TestPeers(Arc::new(PeerState::new(Vec::new(), BTreeMap::new())));
    let coordinator = TestCoordinator::new(false).losing();
    let publishes = Arc::clone(&coordinator.publishes);
    let (engine, _maintenance) = Engine::new(config(), memory(), memory(), origin, peers).unwrap();
    let engine = engine.with_coordinator(coordinator);

    assert!(matches!(
        engine.get(b"key").await,
        Err(EngineError::LostOwnership)
    ));
    assert_eq!(publishes.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_maintenance_does_not_block_reads_and_cancellation_releases_put() {
    let origin = CountingStore::new(memory());
    put(&origin, b"key", b"source bytes").await;
    let mut state = PeerState::new(vec!["peer-a".to_owned()], BTreeMap::new());
    state.stall_put = true;
    let peers = TestPeers(Arc::new(state));
    let (engine, maintenance) =
        Engine::new(config(), memory(), memory(), origin, peers.clone()).unwrap();
    let task = tokio::spawn(maintenance.run());

    assert_eq!(
        engine.get(b"key").await.unwrap().unwrap().value,
        b"source bytes".as_slice()
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while !peers.0.put_started.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let cached = tokio::time::timeout(Duration::from_millis(50), engine.get(b"key"))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(cached.value, b"source bytes".as_slice());

    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    // Dropping maintenance aborts its placement tasks. Tokio can drop a
    // child future after the parent has already completed cancellation.
    tokio::time::timeout(Duration::from_secs(1), async {
        while peers.0.put_cancelled.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the stalled replica write must be cancelled");
    assert_eq!(peers.0.put_cancelled.load(Ordering::Relaxed), 1);
    assert_eq!(peers.0.adverts.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_replica_write_never_advertises() {
    let origin = memory();
    origin
        .put(b"key", b"source bytes", Duration::from_secs(5))
        .await
        .unwrap();
    let mut state = PeerState::new(vec!["peer-a".to_owned()], BTreeMap::new());
    state.fail_put = true;
    let peers = TestPeers(Arc::new(state));
    let (engine, maintenance) =
        Engine::new(config(), memory(), memory(), origin, peers.clone()).unwrap();
    let task = tokio::spawn(maintenance.run());

    assert!(engine.get(b"key").await.unwrap().is_some());
    tokio::time::timeout(Duration::from_millis(100), async {
        while peers.0.puts.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(engine);
    task.await.unwrap();
    assert_eq!(peers.0.adverts.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maintenance_refreshes_advertisements_until_replica_expiry() {
    let origin = memory();
    origin
        .put(b"key", b"source bytes", Duration::from_secs(5))
        .await
        .unwrap();
    let peers = TestPeers(Arc::new(PeerState::new(
        vec!["peer-a".to_owned()],
        BTreeMap::new(),
    )));
    let mut engine_config = config();
    engine_config.advertisement_period = Duration::from_millis(2);
    let (engine, maintenance) =
        Engine::new(engine_config, memory(), memory(), origin, peers.clone()).unwrap();
    let task = tokio::spawn(maintenance.run());

    assert!(engine.get(b"key").await.unwrap().is_some());
    tokio::time::timeout(Duration::from_millis(100), async {
        while peers.0.adverts.load(Ordering::Relaxed) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    task.abort();
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn origin_fill_queues_only_the_configured_replica_count() {
    let origin = memory();
    origin
        .put(b"key", b"source bytes", Duration::from_secs(5))
        .await
        .unwrap();
    let peers = TestPeers(Arc::new(PeerState::new(
        vec![
            "peer-a".to_owned(),
            "peer-b".to_owned(),
            "peer-c".to_owned(),
        ],
        BTreeMap::new(),
    )));
    let mut engine_config = config();
    engine_config.replication_factor = 1;
    engine_config.scheduler.max_candidates = 3;
    let (engine, maintenance) =
        Engine::new(engine_config, memory(), memory(), origin, peers.clone()).unwrap();
    let task = tokio::spawn(maintenance.run());

    assert!(engine.get(b"key").await.unwrap().is_some());
    tokio::time::timeout(Duration::from_millis(100), async {
        while peers.0.puts.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(peers.0.puts.load(Ordering::Relaxed), 1);
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn prefetch_is_key_aware_and_stops_at_its_limit() {
    let origin = CountingStore::new(memory());
    put(&origin, b"first", b"one").await;
    put(&origin, b"second", b"two").await;
    put(&origin, b"third", b"three").await;
    let peers = TestPeers(Arc::new(PeerState::new(Vec::new(), BTreeMap::new())));
    let mut engine_config = config();
    engine_config.prefetch_limit = 2;
    let (engine, _maintenance) =
        Engine::new(engine_config, memory(), memory(), origin.clone(), peers).unwrap();

    let count = engine
        .prefetch_verified(
            [
                Bytes::from_static(b"first"),
                Bytes::from_static(b"second"),
                Bytes::from_static(b"third"),
            ],
            |key, value| match key {
                b"first" => value == b"one",
                b"second" => value == b"two",
                _ => false,
            },
        )
        .await
        .unwrap();
    assert_eq!(count, 2);
    assert_eq!(origin.reads.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn cancelling_peer_read_aborts_the_pending_transport() {
    let mut state = PeerState::new(vec!["peer-a".to_owned()], BTreeMap::new());
    state.stall_get = true;
    let peers = TestPeers(Arc::new(state));
    let (engine, _maintenance) =
        Engine::new(config(), memory(), memory(), memory(), peers.clone()).unwrap();
    let engine = Arc::new(engine);
    let lookup = {
        let engine = Arc::clone(&engine);
        tokio::spawn(async move { engine.get(b"missing").await })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while !peers.0.get_started.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    lookup.abort();
    let _ = lookup.await;
    assert_eq!(peers.0.get_cancelled.load(Ordering::Relaxed), 1);
}

#[cfg(feature = "coordination")]
#[tokio::test]
async fn live_holder_is_read_before_approved_fallback() {
    let key = b"object/live-holder";
    let good = b"verified live holder";
    let mut state = PeerState::new(
        vec!["fallback-peer".into(), "holder-peer".into()],
        BTreeMap::from([
            ("fallback-peer".into(), hit(good)),
            ("holder-peer".into(), hit(good)),
        ]),
    );
    state.holder_hints = vec!["holder-peer".into()];
    let peers = TestPeers(Arc::new(state));
    let mut engine_config = config();
    engine_config.scheduler.max_attempts = 1;
    engine_config.scheduler.max_concurrency = 1;
    let (engine, _maintenance) =
        Engine::new(engine_config, memory(), memory(), memory(), peers.clone()).unwrap();

    let found = engine
        .get_verified_with_metadata(key, ReplicaObjectMetadata::from_value(good), |value| {
            value == good
        })
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.value.as_ref(), good);
    assert_eq!(peers.0.get_mask.load(Ordering::Acquire), 0b10);
}

#[cfg(feature = "coordination")]
#[tokio::test]
async fn empty_holder_directory_falls_back_to_approved_peer() {
    let key = b"object/v2";
    let good = b"immutable bytes";
    let origin = CountingStore::new(memory());
    let peers = TestPeers(Arc::new(PeerState::new(
        vec!["peer-a".into(), "peer-b".into()],
        BTreeMap::from([("peer-b".into(), hit(good))]),
    )));
    let (engine, _maintenance) =
        Engine::new(config(), memory(), memory(), origin.clone(), peers.clone()).unwrap();

    let found = engine
        .get_verified_with_metadata(key, ReplicaObjectMetadata::from_value(good), |value| {
            value == good
        })
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.value.as_ref(), good);
    assert_eq!(origin.reads.load(Ordering::Relaxed), 0);
    assert_eq!(peers.0.discovery_calls.load(Ordering::Relaxed), 1);
    assert_eq!(peers.0.discovery_approved_count.load(Ordering::Relaxed), 2);
}

#[cfg(feature = "coordination")]
#[tokio::test]
async fn stale_and_unauthorized_hints_keep_the_approved_fallback() {
    let key = b"object/v3";
    let good = b"healthy replica";
    let origin = CountingStore::new(memory());
    let mut state = PeerState::new(
        vec!["stale-peer".into(), "healthy-peer".into()],
        BTreeMap::from([("healthy-peer".into(), hit(good))]),
    );
    state.holder_hints = vec!["outside-approved-set".into(), "stale-peer".into()];
    let peers = TestPeers(Arc::new(state));
    let (engine, _maintenance) =
        Engine::new(config(), memory(), memory(), origin.clone(), peers.clone()).unwrap();

    let found = engine
        .get_verified_with_metadata(key, ReplicaObjectMetadata::from_value(good), |value| {
            value == good
        })
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.value.as_ref(), good);
    assert_eq!(peers.0.unauthorized_gets.load(Ordering::Relaxed), 0);
    assert_eq!(peers.0.gets.load(Ordering::Relaxed), 2);
    assert_eq!(origin.reads.load(Ordering::Relaxed), 0);
}

#[cfg(feature = "coordination")]
#[tokio::test]
async fn holder_work_candidates_and_reply_bytes_are_independently_bounded() {
    let key = b"object/v4";
    let good = b"bounded fallback";
    let names = vec!["a".into(), "b".into(), "c".into(), "d".into()];
    let mut state = PeerState::new(
        names,
        BTreeMap::from([("a".into(), hit(good)), ("b".into(), hit(good))]),
    );
    // The fake backend deliberately returns beyond its request. The first two
    // observations are approved, so the engine must still enforce its one
    // holder-candidate and eight-byte reply caps before scheduling peer reads.
    state.holder_hints = vec!["b".into(), "a".into(), "d".into(), "c".into()];
    let peers = TestPeers(Arc::new(state));
    let mut engine_config = config();
    engine_config.scheduler.max_candidates = 2;
    let (engine, _maintenance) =
        Engine::new(engine_config, memory(), memory(), memory(), peers.clone()).unwrap();
    let engine = engine
        .with_holder_discovery(HolderDiscoveryConfig {
            max_lookups: 2,
            max_candidates: 1,
            max_reply_bytes: 8,
            ..HolderDiscoveryConfig::default()
        })
        .unwrap();

    let found = engine
        .get_verified_with_metadata(key, ReplicaObjectMetadata::from_value(good), |value| {
            value == good
        })
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.value.as_ref(), good);
    assert_eq!(peers.0.discovery_approved_count.load(Ordering::Relaxed), 2);
    assert_eq!(peers.0.discovery_lookup_limit.load(Ordering::Relaxed), 2);
    assert_eq!(peers.0.discovery_candidate_limit.load(Ordering::Relaxed), 1);
    assert_eq!(peers.0.discovery_reply_limit.load(Ordering::Relaxed), 8);
    assert_eq!(peers.0.candidate_limit.load(Ordering::Relaxed), 2);
    assert!(peers.0.gets.load(Ordering::Relaxed) <= 2);
}

#[cfg(feature = "coordination")]
#[tokio::test]
async fn corrupt_preferred_replica_is_rejected_before_healthy_fallback() {
    let key = b"object/v5";
    let good = b"exact object contents";
    let mut state = PeerState::new(
        vec!["corrupt-peer".into(), "healthy-peer".into()],
        BTreeMap::from([
            ("corrupt-peer".into(), hit(b"mutated object contents")),
            ("healthy-peer".into(), hit(good)),
        ]),
    );
    state.holder_hints = vec!["corrupt-peer".into()];
    let peers = TestPeers(Arc::new(state));
    let origin = CountingStore::new(memory());
    let (engine, _maintenance) =
        Engine::new(config(), memory(), memory(), origin.clone(), peers.clone()).unwrap();

    let found = engine
        .get_verified_with_metadata(key, ReplicaObjectMetadata::from_value(good), |value| {
            value == good
        })
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.value.as_ref(), good);
    assert_eq!(peers.0.gets.load(Ordering::Relaxed), 2);
    assert_eq!(origin.reads.load(Ordering::Relaxed), 0);
}

#[cfg(feature = "coordination")]
#[tokio::test]
async fn unavailable_holder_discovery_falls_through_with_its_own_budget() {
    let key = b"object/v6";
    let good = b"live approved replica";
    let mut state = PeerState::new(
        vec!["peer-a".into()],
        BTreeMap::from([("peer-a".into(), hit(good))]),
    );
    state.stall_discovery = true;
    let peers = TestPeers(Arc::new(state));
    let mut engine_config = config();
    engine_config.peer_timeout = Duration::from_millis(100);
    let (engine, _maintenance) =
        Engine::new(engine_config, memory(), memory(), memory(), peers.clone()).unwrap();
    let engine = engine
        .with_holder_discovery(HolderDiscoveryConfig {
            timeout: Duration::from_millis(5),
            ..HolderDiscoveryConfig::default()
        })
        .unwrap();

    let found = tokio::time::timeout(
        Duration::from_millis(50),
        engine.get_verified_with_metadata(key, ReplicaObjectMetadata::from_value(good), |value| {
            value == good
        }),
    )
    .await
    .expect("holder discovery is independently bounded")
    .unwrap()
    .unwrap();

    assert_eq!(found.value.as_ref(), good);
    assert_eq!(peers.0.gets.load(Ordering::Relaxed), 1);
}

#[cfg(feature = "coordination")]
#[tokio::test]
async fn holder_hints_do_not_change_deterministic_write_placement_or_count() {
    async fn placements(holder_hints: Vec<String>) -> (usize, usize) {
        let key = b"object/write-placement";
        let good = b"placement source";
        let origin = memory();
        origin
            .put(key, good, Duration::from_secs(10))
            .await
            .unwrap();
        let names = vec![
            "peer-a".to_owned(),
            "peer-b".to_owned(),
            "peer-c".to_owned(),
            "peer-d".to_owned(),
        ];
        let mut state = PeerState::new(names, BTreeMap::new());
        state.holder_hints = holder_hints;
        let peers = TestPeers(Arc::new(state));
        let mut engine_config = config();
        engine_config.replication_factor = 2;
        engine_config.scheduler.max_candidates = 4;
        let (engine, maintenance) =
            Engine::new(engine_config, memory(), memory(), origin, peers.clone()).unwrap();
        let worker = tokio::spawn(maintenance.run());
        assert!(
            engine
                .get_verified_with_metadata(key, ReplicaObjectMetadata::from_value(good), |value| {
                    value == good
                },)
                .await
                .unwrap()
                .is_some()
        );
        tokio::time::timeout(Duration::from_millis(100), async {
            while peers.0.puts.load(Ordering::Acquire) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let result = (
            peers.0.put_mask.load(Ordering::Acquire),
            peers.0.puts.load(Ordering::Acquire),
        );
        drop(engine);
        worker.await.unwrap();
        result
    }

    let no_hints = placements(Vec::new()).await;
    let hints = placements(vec!["peer-d".into(), "peer-b".into()]).await;
    let names = vec![
        "peer-a".to_owned(),
        "peer-b".to_owned(),
        "peer-c".to_owned(),
        "peer-d".to_owned(),
    ];
    let expected_peers = Placement::new(2, config().placement_seed)
        .unwrap()
        .select_count(b"object/write-placement", names.clone(), 4);
    let expected_mask = expected_peers.iter().take(2).fold(0usize, |mask, peer| {
        let index = names
            .iter()
            .position(|candidate| candidate == peer)
            .unwrap();
        mask | (1usize << index)
    });

    assert_eq!(no_hints, hints);
    assert_eq!(no_hints.0, expected_mask);
    assert_eq!(no_hints.1, 2);
}
