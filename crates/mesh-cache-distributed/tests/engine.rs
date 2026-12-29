use bytes::Bytes;
use mesh_cache::memory::MemoryError;
#[cfg(feature = "disk")]
use mesh_cache::{
    admission::TierBudget,
    disk::{DiskStore, DiskStoreConfig, IntegrityProvider},
};
use mesh_cache_distributed::{
    Hit, MemoryStore, Observation, Store,
    engine::{
        Acquire, CoordinatorError, Engine, EngineConfig, EngineError, FailureCertainty,
        FillCoordinator, LeaseStatus, PeerBackend, PublishStatus,
    },
    peers::{Placement, SchedulerConfig},
};
#[cfg(feature = "disk")]
use sha2::{Digest, Sha256};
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
#[cfg(feature = "disk")]
use std::{
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    thread,
};
use tokio::time::Instant;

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
    stall_get: bool,
    slow_peer: Option<String>,
    delayed_peer: Option<(String, Duration)>,
    stall_put: bool,
    fail_put: bool,
    gets: AtomicUsize,
    get_started: AtomicBool,
    get_cancelled: Arc<AtomicUsize>,
    put_started: AtomicBool,
    puts: AtomicUsize,
    expected_put: Option<Bytes>,
    rejected_puts: AtomicUsize,
    put_cancelled: Arc<AtomicUsize>,
    adverts: AtomicUsize,
}

impl PeerState {
    fn new(candidates: Vec<String>, values: BTreeMap<String, Hit>) -> Self {
        Self {
            candidates,
            values,
            expected_get: None,
            rejected_gets: AtomicUsize::new(0),
            stall_get: false,
            slow_peer: None,
            delayed_peer: None,
            stall_put: false,
            fail_put: false,
            gets: AtomicUsize::new(0),
            get_started: AtomicBool::new(false),
            get_cancelled: Arc::new(AtomicUsize::new(0)),
            put_started: AtomicBool::new(false),
            puts: AtomicUsize::new(0),
            expected_put: None,
            rejected_puts: AtomicUsize::new(0),
            put_cancelled: Arc::new(AtomicUsize::new(0)),
            adverts: AtomicUsize::new(0),
        }
    }

    fn expecting_get(mut self, value: &[u8]) -> Self {
        self.expected_get = Some(Bytes::copy_from_slice(value));
        self
    }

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

    async fn get(&self, peer: Self::Peer, _key: Bytes) -> Result<Option<Hit>, Self::Error> {
        self.0.gets.fetch_add(1, Ordering::Relaxed);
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
        self.0.puts.fetch_add(1, Ordering::Relaxed);
        self.0.put_started.store(true, Ordering::Release);
        if let Some(expected) = &self.0.expected_put
            && expected.as_ref() != hit.value.as_ref()
        {
            self.0.rejected_puts.fetch_add(1, Ordering::Relaxed);
        }
        let mut guard = CancelOnDrop {
            count: Arc::clone(&self.0.put_cancelled),
            armed: self.0.stall_put,
        };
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
    let _ = task.await;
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

#[cfg(feature = "disk")]
struct TrustedContent {
    length: u64,
    digest: [u8; 32],
}

#[cfg(feature = "disk")]
impl TrustedContent {
    fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            length: bytes.len() as u64,
            digest: Sha256::digest(bytes).into(),
        }
    }

    fn matches(&self, bytes: &[u8]) -> bool {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        bytes.len() as u64 == self.length && digest == self.digest
    }
}

#[cfg(feature = "disk")]
struct DigestVerifier {
    hash: Sha256,
    expected: [u8; 32],
}

#[cfg(feature = "disk")]
impl DigestVerifier {
    fn new(expected: [u8; 32]) -> Self {
        Self {
            hash: Sha256::new(),
            expected,
        }
    }
}

#[cfg(feature = "disk")]
impl mesh_cache_distributed::stream::Verifier for DigestVerifier {
    fn update(&mut self, chunk: &[u8]) {
        self.hash.update(chunk);
    }

    fn finish(self) -> bool {
        let digest: [u8; 32] = self.hash.finalize().into();
        digest == self.expected
    }
}

#[cfg(feature = "disk")]
struct GateIntegrity {
    entered: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
}

#[cfg(feature = "disk")]
impl IntegrityProvider for GateIntegrity {
    fn digest(
        &self,
        key: &[u8],
        value: &[u8],
        expires_unix_ms: u64,
        created_unix_ms: u64,
    ) -> [u8; 32] {
        self.entered.store(true, Ordering::Release);
        while !self.release.load(Ordering::Acquire) {
            thread::yield_now();
        }
        let mut hash = Sha256::new();
        hash.update(b"mesh-cache-record-v1\0");
        hash.update((key.len() as u64).to_le_bytes());
        hash.update(key);
        hash.update((value.len() as u64).to_le_bytes());
        hash.update(value);
        hash.update(expires_unix_ms.to_le_bytes());
        hash.update(created_unix_ms.to_le_bytes());
        hash.finalize().into()
    }
}

#[cfg(feature = "disk")]
fn qualification_disk_config(
    root: &Path,
    disk_budget: Arc<TierBudget>,
    memory_budget: Arc<TierBudget>,
) -> DiskStoreConfig {
    let mut config = DiskStoreConfig::new(root, disk_budget, memory_budget);
    config.max_key_bytes = 256;
    config.max_value_bytes = 4096;
    config.max_reconcile_files = 64;
    config.max_reconcile_bytes = 1024 * 1024;
    config
}

#[cfg(feature = "disk")]
fn qualification_record_path(data_dir: &Path, key: &[u8]) -> PathBuf {
    let digest: [u8; 32] = Sha256::digest(key).into();
    let prefix = format!("entry-{}-", hex(&digest));
    fs::read_dir(data_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix))
        })
        .unwrap()
}

#[cfg(feature = "disk")]
fn qualification_record_exists(data_dir: &Path, key: &[u8]) -> bool {
    let digest: [u8; 32] = Sha256::digest(key).into();
    let prefix = format!("entry-{}-", hex(&digest));
    fs::read_dir(data_dir).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(&prefix)
    })
}

#[cfg(feature = "disk")]
fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from_digit(u32::from(byte >> 4), 16).unwrap());
        output.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap());
    }
    output
}

#[cfg(feature = "disk")]
fn damage_last_byte(path: &Path) {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let end = file.seek(SeekFrom::End(-1)).unwrap();
    let mut byte = [0];
    file.read_exact(&mut byte).unwrap();
    file.seek(SeekFrom::Start(end)).unwrap();
    byte[0] ^= 0x80;
    file.write_all(&byte).unwrap();
    file.sync_all().unwrap();
}

#[cfg(feature = "disk")]
fn truncate_record(path: &Path) {
    OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_len(fs::metadata(path).unwrap().len() - 1)
        .unwrap();
}

#[cfg(feature = "disk")]
fn oversize_record(path: &Path) {
    OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_len(8192)
        .unwrap();
}

#[cfg(feature = "disk")]
fn damage_expiry_metadata(path: &Path) {
    // The v1 header stores the expiry after magic, key length and value length.
    const EXPIRY_OFFSET: u64 = 8 + 4 + 8;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.seek(SeekFrom::Start(EXPIRY_OFFSET)).unwrap();
    let mut byte = [0];
    file.read_exact(&mut byte).unwrap();
    file.seek(SeekFrom::Start(EXPIRY_OFFSET)).unwrap();
    byte[0] ^= 1;
    file.write_all(&byte).unwrap();
    file.sync_all().unwrap();
}

#[cfg(feature = "disk")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corruption_qualification_joins_faults_fallback_cleanup_and_restart() {
    use mesh_cache_distributed::stream::{VerifyError, verify_to_stage};

    let small_good = b"verified payload";
    let expected_small = TrustedContent::from_bytes(small_good);
    let large_good = vec![0x5a; 128 * 1024];
    let expected_large = TrustedContent::from_bytes(&large_good);
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut wrong_stream = large_good.clone();
    wrong_stream[17] ^= 1;
    let wrong_result = verify_to_stage(
        &wrong_stream[..],
        Vec::new(),
        DigestVerifier::new(expected_large.digest),
        expected_large.length,
        expected_large.length,
        deadline,
    )
    .await;
    assert!(matches!(wrong_result, Err(VerifyError::Rejected)));
    let truncated_result = verify_to_stage(
        &large_good[..large_good.len() - 1],
        Vec::new(),
        DigestVerifier::new(expected_large.digest),
        expected_large.length,
        expected_large.length,
        deadline,
    )
    .await;
    assert!(matches!(truncated_result, Err(VerifyError::Truncated)));
    let mut oversized_stream = large_good.clone();
    oversized_stream.push(0x33);
    let oversized_result = verify_to_stage(
        &oversized_stream[..],
        Vec::new(),
        DigestVerifier::new(expected_large.digest),
        expected_large.length,
        expected_large.length,
        deadline,
    )
    .await;
    assert!(matches!(oversized_result, Err(VerifyError::TooLarge)));
    let verified_stage = verify_to_stage(
        &large_good[..],
        Vec::new(),
        DigestVerifier::new(expected_large.digest),
        expected_large.length,
        expected_large.length,
        deadline,
    )
    .await
    .unwrap();
    assert_eq!(verified_stage.into_inner(), large_good);

    let root = tempfile::tempdir().unwrap();
    let disk_config = || {
        qualification_disk_config(
            root.path(),
            Arc::new(TierBudget::new(1024 * 1024, 16)),
            Arc::new(TierBudget::new(1024 * 1024, 16)),
        )
    };
    let initial = DiskStore::open(disk_config()).await.unwrap();
    for (key, value) in [
        (b"wrong-byte".as_slice(), b"persisted bytes".as_slice()),
        (b"truncated".as_slice(), b"persisted bytes".as_slice()),
        (b"oversized".as_slice(), b"persisted bytes".as_slice()),
        (b"bad-metadata".as_slice(), b"persisted bytes".as_slice()),
        (b"healthy".as_slice(), b"healthy persisted bytes".as_slice()),
        (b"fallback".as_slice(), b"verifieD payload".as_slice()),
        (b"all-invalid".as_slice(), b"bad cache row".as_slice()),
    ] {
        initial
            .put(key, value, Duration::from_secs(60))
            .await
            .unwrap();
    }
    let data_dir = initial.data_dir().to_path_buf();
    initial.close().await.unwrap();

    damage_last_byte(&qualification_record_path(&data_dir, b"wrong-byte"));
    truncate_record(&qualification_record_path(&data_dir, b"truncated"));
    oversize_record(&qualification_record_path(&data_dir, b"oversized"));
    damage_expiry_metadata(&qualification_record_path(&data_dir, b"bad-metadata"));
    let stale_stage = data_dir.join("stage-42-100-999.tmp");
    fs::write(&stale_stage, b"incomplete private stage").unwrap();

    let disk = Arc::new(DiskStore::open(disk_config()).await.unwrap());
    for key in [
        b"wrong-byte".as_slice(),
        b"truncated",
        b"oversized",
        b"bad-metadata",
    ] {
        assert!(disk.get(key).await.unwrap().is_none());
        assert!(!qualification_record_exists(&data_dir, key));
    }
    assert!(!stale_stage.exists());
    assert_eq!(disk.stats().await.unwrap().entries, 3);
    assert_eq!(
        disk.get(b"healthy").await.unwrap().unwrap().value.as_ref(),
        b"healthy persisted bytes"
    );

    let fallback_key = b"fallback";
    let fallback_peers = vec!["peer-a".to_owned(), "peer-b".to_owned()];
    let fallback_config = config();
    let read_order = Placement::new(
        fallback_config.replication_factor,
        fallback_config.placement_seed,
    )
    .unwrap()
    .select_count(fallback_key, fallback_peers.clone(), 2);
    let fallback_values = BTreeMap::from([
        (read_order[0].clone(), hit(b"verifieD payload")),
        (read_order[1].clone(), hit(small_good)),
    ]);
    let mut fallback_state =
        PeerState::new(fallback_peers, fallback_values).expecting_get(small_good);
    fallback_state.delayed_peer = Some((read_order[1].clone(), Duration::from_millis(15)));
    let fallback_peers = TestPeers(Arc::new(fallback_state));
    let fallback_origin = CountingStore::new(memory());
    let fallback_local = Arc::new(memory());
    let (fallback_engine, _fallback_maintenance) = Engine::new(
        fallback_config,
        Arc::clone(&fallback_local),
        Arc::clone(&disk),
        fallback_origin.clone(),
        fallback_peers.clone(),
    )
    .unwrap();
    let fallback = fallback_engine
        .get_verified(fallback_key, |value| expected_small.matches(value))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fallback.value.as_ref(), small_good);
    assert_eq!(fallback_peers.0.gets.load(Ordering::Relaxed), 2);
    assert_eq!(fallback_peers.0.rejected_gets.load(Ordering::Relaxed), 1);
    assert_eq!(fallback_origin.reads.load(Ordering::Relaxed), 0);
    assert_eq!(
        fallback_local
            .get(fallback_key)
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    assert_eq!(
        disk.get(fallback_key)
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    let next_fallback = fallback_engine
        .get_verified(fallback_key, |value| expected_small.matches(value))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(next_fallback.value.as_ref(), small_good);
    assert_eq!(fallback_peers.0.gets.load(Ordering::Relaxed), 2);
    assert_eq!(fallback_origin.reads.load(Ordering::Relaxed), 0);
    drop(next_fallback);
    drop(fallback);
    drop(fallback_engine);

    let replacement_key = b"replacement";
    let replacement_inner = Arc::new(memory());
    put(&replacement_inner, replacement_key, b"wrong payload").await;
    let replacement_store = ReplacingStore {
        inner: Arc::clone(&replacement_inner),
        remaining_replacement: AtomicBool::new(true),
        replacement: small_good,
    };
    let replacement_origin = CountingStore::new(memory());
    let replacement_peers = TestPeers(Arc::new(PeerState::new(Vec::new(), BTreeMap::new())));
    let (replacement_engine, _replacement_maintenance) = Engine::new(
        config(),
        replacement_store,
        memory(),
        replacement_origin.clone(),
        replacement_peers,
    )
    .unwrap();
    assert!(
        replacement_engine
            .get_verified(replacement_key, |value| expected_small.matches(value))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        replacement_inner
            .get(replacement_key)
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    let replacement_read = replacement_engine
        .get_verified(replacement_key, |value| expected_small.matches(value))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replacement_read.value.as_ref(), small_good);
    assert_eq!(replacement_origin.reads.load(Ordering::Relaxed), 1);
    drop(replacement_read);
    drop(replacement_engine);

    let all_invalid_key = b"all-invalid";
    let invalid_local = Arc::new(memory());
    put(&invalid_local, all_invalid_key, b"xalid local row").await;
    let invalid_origin = CountingStore::new(memory());
    put(&invalid_origin, all_invalid_key, b"wrong origin bytes").await;
    let invalid_names = vec!["bad-peer-a".to_owned(), "bad-peer-b".to_owned()];
    let invalid_values = BTreeMap::from([
        (invalid_names[0].clone(), hit(b"wrong peer bytes")),
        (
            invalid_names[1].clone(),
            hit(b"verified payload with suffix"),
        ),
    ]);
    let invalid_peers = TestPeers(Arc::new(
        PeerState::new(invalid_names, invalid_values).expecting_get(small_good),
    ));
    let invalid_coordinator = TestCoordinator::new(false).expecting_publication(small_good);
    let invalid_publications = Arc::clone(&invalid_coordinator.publishes);
    let invalid_publish_values = Arc::clone(&invalid_coordinator.rejected_publications);
    let (invalid_engine, _invalid_maintenance) = Engine::new(
        config(),
        Arc::clone(&invalid_local),
        Arc::clone(&disk),
        invalid_origin.clone(),
        invalid_peers.clone(),
    )
    .unwrap();
    let invalid_engine = invalid_engine.with_coordinator(invalid_coordinator);
    assert!(matches!(
        invalid_engine
            .get_verified(all_invalid_key, |value| expected_small.matches(value))
            .await,
        Err(EngineError::RejectedValue)
    ));
    assert!(invalid_local.get(all_invalid_key).await.unwrap().is_none());
    assert!(disk.get(all_invalid_key).await.unwrap().is_none());
    assert_eq!(invalid_peers.0.rejected_gets.load(Ordering::Relaxed), 2);
    assert_eq!(invalid_origin.reads.load(Ordering::Relaxed), 1);
    assert_eq!(invalid_publications.load(Ordering::Relaxed), 0);
    assert_eq!(invalid_publish_values.load(Ordering::Relaxed), 0);
    assert_eq!(invalid_peers.0.puts.load(Ordering::Relaxed), 0);
    assert_eq!(invalid_peers.0.adverts.load(Ordering::Relaxed), 0);
    drop(invalid_engine);

    let coordinated_key = b"coordinated";
    let coordinated_origin = CountingStore::new(memory());
    put(&coordinated_origin, coordinated_key, small_good).await;
    let coordinated_peer_state = PeerState::new(vec!["replica".to_owned()], BTreeMap::new())
        .expecting_get(small_good)
        .expecting_put(small_good);
    let coordinated_peers = TestPeers(Arc::new(coordinated_peer_state));
    let coordinated = TestCoordinator::new(false).expecting_publication(small_good);
    let publications = Arc::clone(&coordinated.publishes);
    let rejected_publications = Arc::clone(&coordinated.rejected_publications);
    let (coordinated_engine, maintenance) = Engine::new(
        config(),
        memory(),
        Arc::clone(&disk),
        coordinated_origin.clone(),
        coordinated_peers.clone(),
    )
    .unwrap();
    let coordinated_engine = coordinated_engine.with_coordinator(coordinated);
    let maintenance_task = tokio::spawn(maintenance.run());
    let coordinated_hit = coordinated_engine
        .get_verified(coordinated_key, |value| expected_small.matches(value))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(coordinated_hit.value.as_ref(), small_good);
    tokio::time::timeout(Duration::from_secs(2), async {
        while coordinated_peers.0.adverts.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(publications.load(Ordering::Relaxed), 1);
    assert_eq!(rejected_publications.load(Ordering::Relaxed), 0);
    assert_eq!(coordinated_peers.0.puts.load(Ordering::Relaxed), 1);
    assert_eq!(coordinated_peers.0.rejected_puts.load(Ordering::Relaxed), 0);
    assert_eq!(coordinated_peers.0.adverts.load(Ordering::Relaxed), 1);
    assert_eq!(coordinated_origin.reads.load(Ordering::Relaxed), 1);
    assert_eq!(
        coordinated_engine
            .get_verified(coordinated_key, |value| expected_small.matches(value))
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    drop(coordinated_hit);
    drop(coordinated_engine);
    maintenance_task.abort();
    let _ = maintenance_task.await;

    let disk = Arc::try_unwrap(disk).ok().unwrap();
    disk.close().await.unwrap();
    let reopened = DiskStore::open(disk_config()).await.unwrap();
    for key in [
        b"wrong-byte".as_slice(),
        b"truncated",
        b"oversized",
        b"bad-metadata",
        b"all-invalid",
    ] {
        assert!(reopened.get(key).await.unwrap().is_none());
    }
    assert_eq!(
        reopened
            .get(fallback_key)
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    assert_eq!(
        reopened
            .get(coordinated_key)
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    reopened.close().await.unwrap();

    let stage_root = tempfile::tempdir().unwrap();
    let stage_disk_budget = Arc::new(TierBudget::new(64 * 1024, 4));
    let stage_memory_budget = Arc::new(TierBudget::new(64 * 1024, 4));
    let stage_entered = Arc::new(AtomicBool::new(false));
    let stage_release = Arc::new(AtomicBool::new(false));
    let mut stage_config = qualification_disk_config(
        stage_root.path(),
        Arc::clone(&stage_disk_budget),
        Arc::clone(&stage_memory_budget),
    );
    stage_config.integrity = Arc::new(GateIntegrity {
        entered: Arc::clone(&stage_entered),
        release: Arc::clone(&stage_release),
    });
    let stage_store = Arc::new(DiskStore::open(stage_config).await.unwrap());
    let stage_budget_before = stage_disk_budget.available_bytes();
    let stage_writer_store = Arc::clone(&stage_store);
    let stage_writer = tokio::spawn(async move {
        stage_writer_store
            .put(b"staged", small_good, Duration::from_secs(60))
            .await
    });
    let stage_entered_result = tokio::time::timeout(Duration::from_secs(2), async {
        while !stage_entered.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let stage_budget_during = stage_disk_budget.available_bytes();
    let stage_reserved_bytes = stage_budget_before.saturating_sub(stage_budget_during);
    let staging_names = fs::read_dir(stage_store.data_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let private_stage_only = staging_names.len() == 1
        && staging_names[0].starts_with("stage-")
        && stage_reserved_bytes > 0;
    stage_release.store(true, Ordering::Release);
    let stage_write_result = stage_writer.await.unwrap();
    assert!(stage_entered_result.is_ok());
    assert!(private_stage_only);
    stage_write_result.unwrap();
    assert_eq!(stage_store.stats().await.unwrap().entries, 1);
    Arc::try_unwrap(stage_store)
        .ok()
        .unwrap()
        .close()
        .await
        .unwrap();

    let stage_reopened = DiskStore::open(qualification_disk_config(
        stage_root.path(),
        Arc::new(TierBudget::new(64 * 1024, 4)),
        Arc::new(TierBudget::new(64 * 1024, 4)),
    ))
    .await
    .unwrap();
    assert_eq!(
        stage_reopened
            .get(b"staged")
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    stage_reopened.close().await.unwrap();

    println!(
        "mesh-corruption-qualification-v1 stream_faults=3 persisted_faults=4 stale_stage_removed=1 peer_rejections=1 fallback=healthy_peer origin_reads_after_fallback=0 next_read_repaired=1 all_invalid_refused=1 exact_cleanup_preserved=1 valid_publications=1 invalid_publications=0 verified_replica_writes=1 advertisements=1 private_stage_reservation_bytes={stage_reserved_bytes} rejected_rows_absent_after_restart=1 repaired_rows_survive_restart=1 large_reference_integration=not_exercised coordinator=synthetic"
    );
}
