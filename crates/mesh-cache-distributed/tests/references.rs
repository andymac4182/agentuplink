use bytes::Bytes;
use mesh_cache::admission::TierBudget;
use mesh_coordination::{
    AcquireOutcome, BackendError, BackendErrorKind, BackendFuture, BackendOperation,
    InMemoryBackend, Lease, LeaseBackend, LeaseKey, LeaseToken, MutationOutcome,
    OperationCertainty, PublishedOutcome,
};
use meshmallow_cache_distributed::{
    reference::{
        AdmittedStage, ReferenceConfig, ReferenceCoordinator, ReferenceMutationError,
        ReferenceStore, VerifiedObject,
    },
    stream::{Verified, Verifier},
};
use sha2::{Digest, Sha256};
use std::{
    fmt, io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::Notify,
    time::Instant,
};

const KEY: &[u8] = b"artifact";
const VERSION: &[u8] = b"sha256-v1";
const OBJECT_LEN: usize = 128 * 1024;

#[derive(Debug)]
struct TestError(&'static str);

impl fmt::Display for TestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for TestError {}

struct TestVerifier(Sha256, [u8; 32]);

impl TestVerifier {
    fn new(expected: &[u8]) -> Self {
        Self(Sha256::new(), Sha256::digest(expected).into())
    }
}

impl Verifier for TestVerifier {
    fn update(&mut self, chunk: &[u8]) {
        self.0.update(chunk);
    }

    fn finish(self) -> bool {
        self.0.finalize()[..] == self.1
    }
}

struct TestReader {
    data: Bytes,
    cursor: usize,
    pending_after: Option<usize>,
    stalled_event: Option<Arc<Notify>>,
}

impl TestReader {
    fn new(data: impl Into<Bytes>) -> Self {
        Self {
            data: data.into(),
            cursor: 0,
            pending_after: None,
            stalled_event: None,
        }
    }

    fn stalls_after(data: impl Into<Bytes>, bytes: usize, stalled_event: Arc<Notify>) -> Self {
        Self {
            data: data.into(),
            cursor: 0,
            pending_after: Some(bytes),
            stalled_event: Some(stalled_event),
        }
    }
}

impl AsyncRead for TestReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self
            .pending_after
            .is_some_and(|pending_after| self.cursor >= pending_after)
        {
            if let Some(event) = &self.stalled_event {
                event.notify_one();
            }
            return Poll::Pending;
        }
        let mut end = self.data.len();
        if let Some(pending_after) = self.pending_after {
            end = end.min(pending_after);
        }
        let count = (end - self.cursor).min(buffer.remaining());
        buffer.put_slice(&self.data[self.cursor..self.cursor + count]);
        self.cursor += count;
        Poll::Ready(Ok(()))
    }
}

struct TestStage {
    data: Vec<u8>,
    cursor: usize,
    active: Arc<AtomicUsize>,
}

impl TestStage {
    fn new(active: Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::AcqRel);
        Self {
            data: Vec::new(),
            cursor: 0,
            active,
        }
    }
}

impl AsyncRead for TestStage {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = (self.data.len() - self.cursor).min(buffer.remaining());
        buffer.put_slice(&self.data[self.cursor..self.cursor + count]);
        self.cursor += count;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TestStage {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.data.extend_from_slice(buffer);
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for TestStage {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct TestStore {
    expected: Bytes,
    corrupt_reads: bool,
    open_delay_ms: AtomicU64,
    commit_delay_ms: AtomicU64,
    reference_padding: AtomicUsize,
    active_stages: Arc<AtomicUsize>,
    commits: AtomicUsize,
    opens: AtomicUsize,
}

impl TestStore {
    fn new(expected: impl Into<Bytes>) -> Self {
        Self {
            expected: expected.into(),
            corrupt_reads: false,
            open_delay_ms: AtomicU64::new(0),
            commit_delay_ms: AtomicU64::new(0),
            reference_padding: AtomicUsize::new(0),
            active_stages: Arc::new(AtomicUsize::new(0)),
            commits: AtomicUsize::new(0),
            opens: AtomicUsize::new(0),
        }
    }

    fn corrupt_reads(expected: impl Into<Bytes>) -> Self {
        Self {
            corrupt_reads: true,
            ..Self::new(expected)
        }
    }
}

impl ReferenceStore for TestStore {
    type Reference = String;
    type Stage = TestStage;
    type Reader = TestReader;
    type Error = TestError;

    fn reference_for(&self, key: &[u8], version: &[u8]) -> Result<Self::Reference, Self::Error> {
        Ok(format!("{key:x?}/{version:x?}"))
    }

    fn encode_reference(&self, reference: &Self::Reference) -> Result<Bytes, Self::Error> {
        let mut encoded = reference.as_bytes().to_vec();
        let padding = self.reference_padding.load(Ordering::Acquire);
        encoded.resize(encoded.len() + padding, 0);
        Ok(Bytes::from(encoded))
    }

    fn decode_reference(&self, encoded: &[u8]) -> Result<Self::Reference, Self::Error> {
        String::from_utf8(encoded.to_vec()).map_err(|_| TestError("invalid reference encoding"))
    }

    fn validate_reference(
        &self,
        reference: &Self::Reference,
        key: &[u8],
        version: &[u8],
    ) -> Result<bool, Self::Error> {
        Ok(reference == &format!("{key:x?}/{version:x?}"))
    }

    async fn create_stage(
        &self,
        _key: &[u8],
        _version: &[u8],
        _expected_len: u64,
        _deadline: Instant,
    ) -> Result<Self::Stage, Self::Error> {
        Ok(TestStage::new(Arc::clone(&self.active_stages)))
    }

    async fn open_reference(
        &self,
        _reference: &Self::Reference,
        _deadline: Instant,
    ) -> Result<Self::Reader, Self::Error> {
        self.opens.fetch_add(1, Ordering::AcqRel);
        let delay = self.open_delay_ms.load(Ordering::Acquire);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let mut bytes = self.expected.to_vec();
        if self.corrupt_reads && !bytes.is_empty() {
            let midpoint = bytes.len() / 2;
            bytes[midpoint] ^= 0xff;
        }
        Ok(TestReader::new(Bytes::from(bytes)))
    }

    async fn commit_verified(
        &self,
        _reference: &Self::Reference,
        stage: &mut Verified<AdmittedStage<Self::Stage>>,
        _expires_at: Instant,
        _deadline: Instant,
    ) -> Result<(), ReferenceMutationError<Self::Error>> {
        let delay = self.commit_delay_ms.load(Ordering::Acquire);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        if stage.as_inner().as_inner().data.as_slice() != &self.expected[..] {
            return Err(ReferenceMutationError::new(
                meshmallow_cache_distributed::engine::FailureCertainty::NotApplied,
                TestError("stage differs from trusted test object"),
            ));
        }
        self.commits.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

fn data() -> Bytes {
    Bytes::from(vec![0x5a; OBJECT_LEN])
}

fn config() -> ReferenceConfig {
    ReferenceConfig {
        max_object_bytes: 1024 * 1024,
        lease_ttl: Duration::from_secs(1),
        renew_every: Duration::from_millis(100),
        poll_interval: Duration::from_millis(1),
        ..ReferenceConfig::default()
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn coordinator<B: LeaseBackend>(
    backend: Arc<B>,
    budget: Arc<TierBudget>,
) -> ReferenceCoordinator<B> {
    ReferenceCoordinator::new(backend, "tenant-a", budget, config()).unwrap()
}

async fn bytes_from(stage: VerifiedObject<TestStage>) -> Vec<u8> {
    let mut stage = stage.into_stage();
    let mut output = Vec::new();
    stage.read_to_end(&mut output).await.unwrap();
    output
}

#[tokio::test]
async fn a_large_winner_publishes_a_small_reference_and_follower_reverifies_it() {
    let backend = Arc::new(InMemoryBackend::new(64).unwrap());
    check_large_reference(Arc::clone(&backend), backend).await;
}

#[cfg(feature = "redis")]
#[tokio::test]
#[ignore = "requires a local redis-server binary"]
async fn independent_redis_connections_publish_and_verify_a_large_reference() {
    use mesh_coordination::redis::RedisBackend;
    use mesh_test_support::redis_process::RedisProcess;
    use redis_transport::{SharedConfig, share_verified};
    use tokio::net::TcpStream;

    let redis = RedisProcess::start_ephemeral().expect("start disposable loopback Redis");
    let connect = || async {
        let stream = TcpStream::connect(redis.address()).await.unwrap();
        Arc::new(RedisBackend::new(share_verified(
            stream,
            SharedConfig::default(),
        )))
    };
    check_large_reference(connect().await, connect().await).await;
}

async fn check_large_reference<B: LeaseBackend>(first: Arc<B>, second: Arc<B>) {
    let expected = data();
    let first_budget = Arc::new(TierBudget::new(2 * OBJECT_LEN, 8));
    let second_budget = Arc::new(TierBudget::new(2 * OBJECT_LEN, 8));
    let first = coordinator(first, Arc::clone(&first_budget));
    let store = TestStore::new(expected.clone());
    let mut origin_reads = 0;
    let winner = first
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || {
                origin_reads += 1;
                async { Ok(Some(TestReader::new(expected.clone()))) }
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(winner.bytes_written(), OBJECT_LEN as u64);
    assert_eq!(origin_reads, 1);
    assert_eq!(store.commits.load(Ordering::Acquire), 1);
    assert_eq!(bytes_from(winner).await, expected);
    assert_eq!(first_budget.available_bytes(), 2 * OBJECT_LEN);

    let follower = coordinator(second, Arc::clone(&second_budget));
    let observed = follower
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || async { panic!("published reference must avoid origin") },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes_from(observed).await, expected);
    assert_eq!(store.opens.load(Ordering::Acquire), 1);
    assert_eq!(second_budget.available_bytes(), 2 * OBJECT_LEN);

    let version_two = b"sha256-v2";
    let second_version = follower
        .get_or_fill(
            &store,
            KEY,
            version_two,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || {
                origin_reads += 1;
                async { Ok(Some(TestReader::new(expected.clone()))) }
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes_from(second_version).await, expected);
    assert_eq!(origin_reads, 2);
    assert_eq!(store.commits.load(Ordering::Acquire), 2);
    assert_eq!(store.active_stages.load(Ordering::Acquire), 0);
    assert_eq!(second_budget.available_bytes(), 2 * OBJECT_LEN);
}

#[tokio::test]
async fn corrupt_source_is_never_committed_and_releases_its_stage_reservation() {
    let expected = data();
    let mut corrupt = expected.to_vec();
    corrupt[17] ^= 0xff;
    let store = TestStore::new(expected.clone());
    let backend = Arc::new(InMemoryBackend::new(64).unwrap());
    let budget = Arc::new(TierBudget::new(OBJECT_LEN, 2));
    let coordinator = coordinator(backend, budget.clone());

    let result = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || async { Ok(Some(TestReader::new(Bytes::from(corrupt)))) },
        )
        .await;
    assert!(matches!(
        &result,
        Err(
            meshmallow_cache_distributed::reference::ReferenceError::Verify(
                meshmallow_cache_distributed::stream::VerifyError::Rejected
            )
        )
    ));
    assert_eq!(store.commits.load(Ordering::Acquire), 0);
    assert_eq!(store.active_stages.load(Ordering::Acquire), 0);
    assert_eq!(budget.available_bytes(), OBJECT_LEN);
}

#[tokio::test]
async fn stage_admission_rejects_an_object_larger_than_available_budget() {
    let expected = data();
    let store = TestStore::new(expected.clone());
    let backend = Arc::new(InMemoryBackend::new(64).unwrap());
    let budget = Arc::new(TierBudget::new(OBJECT_LEN - 1, 2));
    let coordinator = coordinator(backend, budget.clone());

    let result = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || async { Ok(Some(TestReader::new(expected.clone()))) },
        )
        .await;

    assert!(matches!(
        result,
        Err(meshmallow_cache_distributed::reference::ReferenceError::StageCapacity)
    ));
    assert_eq!(store.active_stages.load(Ordering::Acquire), 0);
    assert_eq!(store.commits.load(Ordering::Acquire), 0);
    assert_eq!(budget.available_bytes(), OBJECT_LEN - 1);
}

#[tokio::test]
async fn corrupt_follower_reference_is_never_returned_or_repaired_as_valid() {
    let expected = data();
    let store = TestStore::corrupt_reads(expected.clone());
    let backend = Arc::new(InMemoryBackend::new(64).unwrap());
    let budget = Arc::new(TierBudget::new(2 * OBJECT_LEN, 4));
    let coordinator = coordinator(backend, budget.clone());

    coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || async { Ok(Some(TestReader::new(expected.clone()))) },
        )
        .await
        .unwrap();
    let result = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || async { panic!("corrupt reference must fail closed") },
        )
        .await;
    assert!(matches!(
        result,
        Err(
            meshmallow_cache_distributed::reference::ReferenceError::Verify(
                meshmallow_cache_distributed::stream::VerifyError::Rejected
            )
        )
    ));
    assert_eq!(store.commits.load(Ordering::Acquire), 1);
    assert_eq!(store.active_stages.load(Ordering::Acquire), 0);
    assert_eq!(budget.available_bytes(), 2 * OBJECT_LEN);
}

struct LoseRenew {
    inner: InMemoryBackend,
    renewals_remaining: AtomicUsize,
}

impl LeaseBackend for LoseRenew {
    fn acquire<'a>(
        &'a self,
        key: &'a LeaseKey,
        token: LeaseToken,
        ttl: Duration,
    ) -> BackendFuture<'a, AcquireOutcome> {
        self.inner.acquire(key, token, ttl)
    }

    fn renew<'a>(&'a self, lease: &'a Lease, ttl: Duration) -> BackendFuture<'a, MutationOutcome> {
        if self
            .renewals_remaining
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                count.checked_sub(1)
            })
            .is_ok()
        {
            self.inner.renew(lease, ttl)
        } else {
            Box::pin(async { Ok(MutationOutcome::NotOwner) })
        }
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
    ) -> BackendFuture<'a, Option<mesh_coordination::HolderAdvertisement>> {
        self.inner.holder_advertisement(key)
    }

    fn read_published<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<mesh_coordination::PublishedValue>> {
        self.inner.read_published(key)
    }

    fn release<'a>(&'a self, lease: &'a Lease) -> BackendFuture<'a, MutationOutcome> {
        self.inner.release(lease)
    }
}

#[tokio::test]
async fn a_fenced_out_leader_drops_its_verified_stage_without_committing() {
    let expected = data();
    let store = TestStore::new(expected.clone());
    let backend = Arc::new(LoseRenew {
        inner: InMemoryBackend::new(64).unwrap(),
        renewals_remaining: AtomicUsize::new(0),
    });
    let budget = Arc::new(TierBudget::new(OBJECT_LEN, 2));
    let coordinator = coordinator(backend, budget.clone());

    let result = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || async { Ok(Some(TestReader::new(expected.clone()))) },
        )
        .await;
    assert!(matches!(
        result,
        Err(meshmallow_cache_distributed::reference::ReferenceError::LostOwnership)
    ));
    assert_eq!(store.commits.load(Ordering::Acquire), 0);
    assert_eq!(store.active_stages.load(Ordering::Acquire), 0);
    assert_eq!(budget.available_bytes(), OBJECT_LEN);
}

#[tokio::test(start_paused = true)]
async fn the_winner_renews_its_exact_lease_during_a_slow_backing_commit() {
    let expected = data();
    let store = TestStore::new(expected.clone());
    store.commit_delay_ms.store(1_250, Ordering::Release);
    let backend = Arc::new(InMemoryBackend::new(64).unwrap());
    let budget = Arc::new(TierBudget::new(OBJECT_LEN, 2));
    let coordinator = coordinator(backend, budget);

    let winner = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || async { Ok(Some(TestReader::new(expected.clone()))) },
        )
        .await
        .unwrap()
        .unwrap();

    assert_eq!(store.commits.load(Ordering::Acquire), 1);
    assert_eq!(bytes_from(winner).await, expected);
}

#[tokio::test(start_paused = true)]
async fn losing_the_lease_during_backing_commit_stops_the_commit_future() {
    use meshmallow_cache_distributed::reference::ReferenceError;

    let expected = data();
    let store = TestStore::new(expected.clone());
    store.commit_delay_ms.store(600, Ordering::Release);
    let backend = Arc::new(LoseRenew {
        inner: InMemoryBackend::new(64).unwrap(),
        renewals_remaining: AtomicUsize::new(1),
    });
    let budget = Arc::new(TierBudget::new(OBJECT_LEN, 2));
    let coordinator = coordinator(backend, Arc::clone(&budget));

    let result = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || async { Ok(Some(TestReader::new(expected.clone()))) },
        )
        .await;
    assert!(matches!(result, Err(ReferenceError::CommitUnknown)));
    assert_eq!(store.commits.load(Ordering::Acquire), 0);
    assert_eq!(store.active_stages.load(Ordering::Acquire), 0);
    assert_eq!(budget.available_bytes(), OBJECT_LEN);
}

struct LoseComplete {
    inner: InMemoryBackend,
}

impl LeaseBackend for LoseComplete {
    fn acquire<'a>(
        &'a self,
        key: &'a LeaseKey,
        token: LeaseToken,
        ttl: Duration,
    ) -> BackendFuture<'a, AcquireOutcome> {
        self.inner.acquire(key, token, ttl)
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
        let result = self.inner.complete(lease, outcome, ttl);
        Box::pin(async move {
            result.await?;
            Err(BackendError::new(
                BackendOperation::Complete,
                OperationCertainty::Unknown,
                BackendErrorKind::Unavailable,
            ))
        })
    }

    fn holder_advertisement<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<mesh_coordination::HolderAdvertisement>> {
        self.inner.holder_advertisement(key)
    }

    fn read_published<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<mesh_coordination::PublishedValue>> {
        self.inner.read_published(key)
    }

    fn release<'a>(&'a self, lease: &'a Lease) -> BackendFuture<'a, MutationOutcome> {
        self.inner.release(lease)
    }
}

#[tokio::test]
async fn a_lost_publish_reply_is_unknown_and_retry_reconciles_the_reference() {
    let expected = data();
    let store = TestStore::new(expected.clone());
    let backend = Arc::new(LoseComplete {
        inner: InMemoryBackend::new(64).unwrap(),
    });
    let budget = Arc::new(TierBudget::new(2 * OBJECT_LEN, 4));
    let coordinator = coordinator(backend, budget.clone());
    let mut origin_reads = 0;
    let result = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || {
                origin_reads += 1;
                async { Ok(Some(TestReader::new(expected.clone()))) }
            },
        )
        .await;
    assert!(matches!(
        result,
        Err(meshmallow_cache_distributed::reference::ReferenceError::Coordination(ref error))
            if error.certainty() == meshmallow_cache_distributed::engine::FailureCertainty::Unknown
    ));

    let retry = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || async { panic!("unknown completion must be reconciled first") },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes_from(retry).await, expected);
    assert_eq!(origin_reads, 1);
    assert_eq!(store.commits.load(Ordering::Acquire), 1);
    assert_eq!(budget.available_bytes(), 2 * OBJECT_LEN);
}

#[tokio::test(start_paused = true)]
async fn an_expired_reference_is_not_served_after_a_slow_follower_read() {
    let expected = data();
    let store = TestStore::new(expected.clone());
    let backend = Arc::new(InMemoryBackend::new(64).unwrap());
    let budget = Arc::new(TierBudget::new(2 * OBJECT_LEN, 4));
    let coordinator = coordinator(backend, budget.clone());
    coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_millis(50),
            deadline(),
            || TestVerifier::new(&expected),
            || async { Ok(Some(TestReader::new(expected.clone()))) },
        )
        .await
        .unwrap();
    store.open_delay_ms.store(60, Ordering::Release);

    let result = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(1),
            deadline(),
            || TestVerifier::new(&expected),
            || async { panic!("existing publication must be checked first") },
        )
        .await;
    assert!(matches!(
        result,
        Err(meshmallow_cache_distributed::reference::ReferenceError::Expired)
    ));
    assert_eq!(store.active_stages.load(Ordering::Acquire), 0);
    assert_eq!(budget.available_bytes(), 2 * OBJECT_LEN);
}

#[tokio::test(start_paused = true)]
async fn commit_deadline_reports_unknown_and_drops_the_private_stage() {
    let expected = data();
    let store = TestStore::new(expected.clone());
    store.commit_delay_ms.store(600, Ordering::Release);
    let backend = Arc::new(InMemoryBackend::new(64).unwrap());
    let budget = Arc::new(TierBudget::new(OBJECT_LEN, 2));
    let coordinator = coordinator(backend, budget.clone());
    let cutoff = Instant::now() + Duration::from_millis(500);

    let result = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            cutoff,
            || TestVerifier::new(&expected),
            || async { Ok(Some(TestReader::new(expected.clone()))) },
        )
        .await;
    assert!(matches!(
        &result,
        Err(meshmallow_cache_distributed::reference::ReferenceError::CommitUnknown)
    ));
    assert_eq!(
        result.as_ref().err().map(|error| error.certainty()),
        Some(Some(
            meshmallow_cache_distributed::engine::FailureCertainty::Unknown
        ))
    );
    assert_eq!(store.commits.load(Ordering::Acquire), 0);
    assert_eq!(store.active_stages.load(Ordering::Acquire), 0);
    assert_eq!(budget.available_bytes(), OBJECT_LEN);
}

#[tokio::test]
async fn cancelling_mid_transfer_drops_the_stage_and_releases_full_admission() {
    let expected = data();
    let store = Arc::new(TestStore::new(expected.clone()));
    let backend = Arc::new(InMemoryBackend::new(64).unwrap());
    let budget = Arc::new(TierBudget::new(OBJECT_LEN, 2));
    let coordinator = Arc::new(coordinator(backend, budget.clone()));
    let task_store = Arc::clone(&store);
    let task_coordinator = Arc::clone(&coordinator);
    let task_expected = expected.clone();
    let stalled_event = Arc::new(Notify::new());
    let task_stalled_event = Arc::clone(&stalled_event);
    let stalled = stalled_event.notified();
    tokio::pin!(stalled);
    let task = tokio::spawn(async move {
        task_coordinator
            .get_or_fill(
                task_store.as_ref(),
                KEY,
                VERSION,
                task_expected.len() as u64,
                Duration::from_secs(4),
                deadline(),
                || TestVerifier::new(&task_expected),
                || async {
                    Ok(Some(TestReader::stalls_after(
                        task_expected.clone(),
                        32 * 1024,
                        task_stalled_event,
                    )))
                },
            )
            .await
    });
    stalled.await;
    assert_eq!(store.active_stages.load(Ordering::Acquire), 1);
    assert_eq!(budget.available_bytes(), 0);
    task.abort();
    assert!(matches!(task.await, Err(error) if error.is_cancelled()));
    assert_eq!(store.active_stages.load(Ordering::Acquire), 0);
    assert_eq!(store.commits.load(Ordering::Acquire), 0);
    assert_eq!(budget.available_bytes(), OBJECT_LEN);
}

#[tokio::test]
async fn inline_objects_are_refused_before_source_or_stage_admission() {
    let store = TestStore::new(data());
    let backend = Arc::new(InMemoryBackend::new(64).unwrap());
    let budget = Arc::new(TierBudget::new(OBJECT_LEN, 2));
    let coordinator = coordinator(backend, budget.clone());
    let result = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            64 * 1024,
            Duration::from_secs(1),
            deadline(),
            || TestVerifier::new(b"unused"),
            || async { panic!("inline objects stay on the existing path") },
        )
        .await;
    assert!(matches!(
        result,
        Err(meshmallow_cache_distributed::reference::ReferenceError::InlineValue)
    ));
    assert_eq!(budget.available_bytes(), OBJECT_LEN);
    assert_eq!(store.active_stages.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn encoded_references_cannot_cross_the_existing_64k_limit() {
    let expected = data();
    let store = TestStore::new(expected.clone());
    store.reference_padding.store(64 * 1024, Ordering::Release);
    let backend = Arc::new(InMemoryBackend::new(64).unwrap());
    let budget = Arc::new(TierBudget::new(OBJECT_LEN, 2));
    let coordinator = coordinator(backend, budget.clone());

    let result = coordinator
        .get_or_fill(
            &store,
            KEY,
            VERSION,
            expected.len() as u64,
            Duration::from_secs(4),
            deadline(),
            || TestVerifier::new(&expected),
            || async { Ok(Some(TestReader::new(expected.clone()))) },
        )
        .await;
    assert!(matches!(
        &result,
        Err(meshmallow_cache_distributed::reference::ReferenceError::ReferenceTooLarge)
    ));
    assert_eq!(store.commits.load(Ordering::Acquire), 0);
    assert_eq!(store.active_stages.load(Ordering::Acquire), 0);
    assert_eq!(budget.available_bytes(), OBJECT_LEN);
}
