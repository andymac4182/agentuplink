//! A bounded read-through engine with local stores, peers, and an origin.
//!
//! The local and disk tiers are ordinary [`Store`] implementations. A peer
//! hit keeps its original expiry when it is promoted. Coordinated misses use
//! a fenced publication as their commit point; placement happens afterwards
//! on a bounded maintenance queue.

use crate::{
    Hit, Store,
    peers::{PeerScheduler, Placement, SchedulerConfig},
};
use bytes::Bytes;
#[cfg(feature = "coordination")]
use sha2::{Digest, Sha256};
use std::{error::Error, fmt, future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    task::JoinSet,
    time::{self, Instant},
};

type BoxError = Box<dyn Error + Send + Sync + 'static>;

const MAX_ENGINE_KEY_BYTES: usize = 64 * 1024;
const MAX_PEER_ID_BYTES: usize = 4096;
const MAX_REPLICATION_QUEUE_ITEMS: usize = 4096;
const MAX_REPLICATION_CONCURRENCY: usize = 256;
const MAX_ADVERTISEMENT_CONCURRENCY: usize = 4096;
const MAX_REPLICATION_BYTES: usize = 64 * 1024 * 1024;
const MAX_PREFETCH_KEYS: usize = 4096;
const MAX_FOLLOWER_ROUNDS: usize = 65_536;
#[cfg(feature = "coordination")]
const MAX_HOLDER_LOOKUPS: usize = 256;
#[cfg(feature = "coordination")]
const MAX_HOLDER_CANDIDATES: usize = 256;
#[cfg(feature = "coordination")]
const MAX_HOLDER_REPLY_BYTES: usize = 1024 * 1024;

/// Whether an operation is known to have had no effect or may have committed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureCertainty {
    /// The operation was rejected before it could have changed shared state.
    NotApplied,
    /// The request may have committed even though its result was not observed.
    Unknown,
}

/// A coordination failure with the backend's commit certainty preserved.
#[derive(Debug)]
pub struct CoordinatorError {
    certainty: FailureCertainty,
    source: BoxError,
}

impl CoordinatorError {
    /// Wrap a backend error without losing whether a mutation may have applied.
    pub fn new(certainty: FailureCertainty, source: impl Error + Send + Sync + 'static) -> Self {
        Self {
            certainty,
            source: Box::new(source),
        }
    }

    /// Return the operation's commit certainty.
    pub fn certainty(&self) -> FailureCertainty {
        self.certainty
    }
}

impl fmt::Display for CoordinatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "coordination operation failed ({:?}): {}",
            self.certainty, self.source
        )
    }
}

impl Error for CoordinatorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.source)
    }
}

/// The result of the initial coordination lookup.
#[derive(Debug)]
pub enum Acquire<L> {
    /// This caller owns the fill lease.
    Leader(L),
    /// Another caller owns the fill lease.
    Follower,
    /// A publication raced with the cache and peer misses.
    Published(Hit),
    /// Coordination is intentionally bypassed for this lookup.
    Uncoordinated,
}

/// Whether a renewal confirmed current ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseStatus {
    /// The token still owns the lease.
    Owned,
    /// A newer owner fenced this token out.
    Lost,
}

/// Whether a fenced publication was accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishStatus {
    /// The verified value is now the shared publication.
    Published,
    /// The lease was lost before the publication could commit.
    Lost,
}

/// Fenced singleflight for a cache fill.
///
/// Implementations should translate backend timeouts on mutations to
/// [`FailureCertainty::Unknown`]. The engine never starts an origin fallback
/// after a coordinated operation reports an unknown result.
pub trait FillCoordinator: Send + Sync {
    /// Opaque token returned to the owner and passed to renew, publish, release.
    type Lease: Send + Sync + 'static;

    /// Check for a shared publication or acquire a lease for a fill.
    fn acquire(
        &self,
        key: &[u8],
        ttl: Duration,
        deadline: Instant,
    ) -> impl Future<Output = Result<Acquire<Self::Lease>, CoordinatorError>> + Send;

    /// Confirm ownership before the lease expires.
    fn renew(
        &self,
        lease: &Self::Lease,
        deadline: Instant,
    ) -> impl Future<Output = Result<LeaseStatus, CoordinatorError>> + Send;

    /// Publish verified bytes while the lease token still owns the key.
    fn publish(
        &self,
        lease: &Self::Lease,
        key: &[u8],
        hit: Hit,
        deadline: Instant,
    ) -> impl Future<Output = Result<PublishStatus, CoordinatorError>> + Send;

    /// Wait briefly for the current owner to publish bytes.
    fn wait(
        &self,
        key: &[u8],
        deadline: Instant,
    ) -> impl Future<Output = Result<Option<Hit>, CoordinatorError>> + Send;

    /// Release the lease after a successful or failed fill.
    fn release(
        &self,
        lease: &Self::Lease,
        deadline: Instant,
    ) -> impl Future<Output = Result<(), CoordinatorError>> + Send;
}

#[derive(Debug)]
struct CoordinationDisabled;

impl fmt::Display for CoordinationDisabled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("coordination is disabled")
    }
}

impl Error for CoordinationDisabled {}

/// Marker used by [`Engine`] when no coordinator was configured.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCoordination;

impl FillCoordinator for NoCoordination {
    type Lease = ();

    async fn acquire(
        &self,
        _key: &[u8],
        _ttl: Duration,
        _deadline: Instant,
    ) -> Result<Acquire<Self::Lease>, CoordinatorError> {
        Err(CoordinatorError::new(
            FailureCertainty::NotApplied,
            CoordinationDisabled,
        ))
    }

    async fn renew(
        &self,
        _lease: &Self::Lease,
        _deadline: Instant,
    ) -> Result<LeaseStatus, CoordinatorError> {
        Err(CoordinatorError::new(
            FailureCertainty::NotApplied,
            CoordinationDisabled,
        ))
    }

    async fn publish(
        &self,
        _lease: &Self::Lease,
        _key: &[u8],
        _hit: Hit,
        _deadline: Instant,
    ) -> Result<PublishStatus, CoordinatorError> {
        Err(CoordinatorError::new(
            FailureCertainty::NotApplied,
            CoordinationDisabled,
        ))
    }

    async fn wait(&self, _key: &[u8], _deadline: Instant) -> Result<Option<Hit>, CoordinatorError> {
        Err(CoordinatorError::new(
            FailureCertainty::NotApplied,
            CoordinationDisabled,
        ))
    }

    async fn release(
        &self,
        _lease: &Self::Lease,
        _deadline: Instant,
    ) -> Result<(), CoordinatorError> {
        Err(CoordinatorError::new(
            FailureCertainty::NotApplied,
            CoordinationDisabled,
        ))
    }
}

/// A transport adapter for discovering and using cache replicas.
///
/// `candidates` should return a bounded list. The engine applies its own scan
/// and replication limits before handing candidates to the peer scheduler.
pub trait PeerBackend: Send + Sync + 'static {
    /// Stable peer identity used for deterministic placement and health.
    type Peer: Clone + Ord + AsRef<[u8]> + Send + Sync + 'static;
    /// Transport and discovery error.
    type Error: Error + Send + Sync + 'static;

    /// Return peers currently eligible for reads or placement.
    fn candidates(
        &self,
        key: &[u8],
    ) -> impl Future<Output = Result<Vec<Self::Peer>, Self::Error>> + Send;

    /// Return at most `limit` currently approved peers.
    ///
    /// Implementations backed by an enumerable remote directory should apply
    /// the limit there, before decoding or allocating the reply. This default
    /// keeps existing custom peer implementations source compatible.
    fn candidates_bounded<'a>(
        &'a self,
        key: &'a [u8],
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Self::Peer>, Self::Error>> + Send + 'a {
        async move {
            Ok(self
                .candidates(key)
                .await?
                .into_iter()
                .take(limit)
                .collect())
        }
    }

    /// Discover exact-object holder hints among a bounded approved peer set.
    ///
    /// Implementations must stop after `max_lookups`, return at most
    /// `max_candidates` identities, and reject a response before materializing
    /// more than `max_reply_bytes`. These hints are untrusted ordering input;
    /// the engine intersects every returned identity with `approved_peers`.
    /// The default keeps existing peer backends on their approved fallback.
    #[cfg(feature = "coordination")]
    fn discover_holders<'a>(
        &'a self,
        request: HolderDiscoveryRequest<'a, Self::Peer>,
    ) -> impl Future<Output = Result<Vec<Self::Peer>, Self::Error>> + Send + 'a {
        async move {
            let _ = request;
            Ok(Vec::new())
        }
    }

    /// Read a value from one peer.
    fn get(
        &self,
        peer: Self::Peer,
        key: Bytes,
    ) -> impl Future<Output = Result<Option<Hit>, Self::Error>> + Send;

    /// Insert the immutable value on a peer and return only after the value
    /// and its expiry have committed.
    fn put(
        &self,
        peer: &Self::Peer,
        key: &[u8],
        hit: Hit,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Advertise a peer's replica until the supplied absolute expiry.
    fn advertise(
        &self,
        peer: &Self::Peer,
        key: &[u8],
        expires_at: Instant,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Advertise the exact value after `put` succeeds.
    ///
    /// Backends that can retain a fenced advertisement lease should override
    /// this method and return it. The default preserves the existing callback
    /// behavior for backends that manage expiry themselves.
    fn advertise_committed(
        &self,
        peer: &Self::Peer,
        key: &[u8],
        hit: &Hit,
    ) -> impl Future<Output = Result<AdvertisementRegistration, Self::Error>> + Send {
        async move {
            self.advertise(peer, key, hit.expires_at).await?;
            Ok(AdvertisementRegistration::BackendCallback)
        }
    }
}

/// Time and work limits for the optional exact-object holder lookup.
#[cfg(feature = "coordination")]
#[derive(Clone, Copy, Debug)]
pub struct HolderDiscoveryConfig {
    /// Discovery budget, capped by the peer read deadline.
    pub timeout: Duration,
    /// Maximum number of peer-specific holder checks for one read.
    pub max_lookups: usize,
    /// Maximum number of holder identities returned for one read.
    pub max_candidates: usize,
    /// Maximum encoded holder reply size.
    pub max_reply_bytes: usize,
}

#[cfg(feature = "coordination")]
impl Default for HolderDiscoveryConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(20),
            max_lookups: 32,
            max_candidates: 16,
            max_reply_bytes: 16 * 1024,
        }
    }
}

/// Bounded exact-object holder discovery inputs.
#[cfg(feature = "coordination")]
pub struct HolderDiscoveryRequest<'a, P> {
    /// Immutable cache key requested by the caller.
    pub key: &'a [u8],
    /// Exact committed content length and SHA-256 digest.
    pub metadata: ReplicaObjectMetadata,
    /// Peers the caller currently approves for this read.
    pub approved_peers: &'a [P],
    /// Maximum peer-specific holder checks the adapter may perform.
    pub max_lookups: usize,
    /// Maximum holder identities the adapter may return.
    pub max_candidates: usize,
    /// Maximum encoded reply bytes the adapter may materialize.
    pub max_reply_bytes: usize,
    /// Absolute deadline for holder discovery.
    pub deadline: Instant,
}

/// Immutable metadata used to address one committed replica advertisement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplicaObjectMetadata {
    content_len: u64,
    sha256: [u8; 32],
}

impl ReplicaObjectMetadata {
    /// Construct metadata from a trusted immutable-object manifest.
    pub const fn new(content_len: u64, sha256: [u8; 32]) -> Self {
        Self {
            content_len,
            sha256,
        }
    }

    /// Derive exact metadata from bytes already trusted by the caller.
    #[cfg(feature = "coordination")]
    pub fn from_value(value: &[u8]) -> Self {
        Self {
            content_len: u64::try_from(value.len()).unwrap_or(u64::MAX),
            sha256: Sha256::digest(value).into(),
        }
    }

    /// The immutable object's exact byte length.
    pub const fn content_len(self) -> u64 {
        self.content_len
    }

    /// The immutable object's exact SHA-256 digest.
    pub const fn sha256(self) -> [u8; 32] {
        self.sha256
    }

    /// Check a returned peer or origin value against this exact metadata.
    #[cfg(feature = "coordination")]
    pub fn matches(self, value: &[u8]) -> bool {
        let digest: [u8; 32] = Sha256::digest(value).into();
        u64::try_from(value.len()).ok() == Some(self.content_len) && digest == self.sha256
    }
}

/// Whether an exact replica advertisement lease still owns its record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdvertisementLeaseState {
    /// The same token and generation still own the advertisement.
    Current,
    /// The advertisement expired or a replacement fenced it out.
    Lost,
}

/// Renewal behavior for a successfully committed replica advertisement.
#[derive(Clone)]
pub enum AdvertisementRegistration {
    /// Keep using the existing `PeerBackend::advertise` callback for renewal.
    BackendCallback,
    /// Retain this exact fenced lease for renewal and conditional withdrawal.
    ExactLease(Arc<dyn PeerAdvertisementLease>),
    /// An advertisement is already owned elsewhere, or the object is too
    /// close to expiry for useful renewal. Let its current TTL expire.
    ExpiryOnly,
}

/// Error returned by an exact advertisement lease operation.
pub type AdvertisementError = Box<dyn Error + Send + Sync + 'static>;

/// A renewable, conditionally withdrawable advertisement for one committed
/// replica. Implementations must retain and use the exact token and generation
/// returned by the initial advertisement.
pub trait PeerAdvertisementLease: Send + Sync + 'static {
    /// Renew the exact lease without extending beyond its object expiry.
    fn renew(
        &self,
    ) -> Pin<
        Box<dyn Future<Output = Result<AdvertisementLeaseState, AdvertisementError>> + Send + '_>,
    >;

    /// Withdraw only the exact lease. A stale lease must leave a replacement
    /// untouched.
    fn withdraw(&self)
    -> Pin<Box<dyn Future<Output = Result<(), AdvertisementError>> + Send + '_>>;
}

/// Limits for the engine and its bounded maintenance queue.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// Shared read/fill deadline, including discovery and follower waits.
    pub read_timeout: Duration,
    /// Maximum time spent discovering and reading peers before using origin.
    pub peer_timeout: Duration,
    /// Maximum key length admitted by the engine.
    pub max_key_bytes: usize,
    /// Maximum byte length of one peer identity.
    pub max_peer_id_bytes: usize,
    /// Number of peers selected for each replica placement.
    pub replication_factor: usize,
    /// Stable seed for rendezvous placement.
    pub placement_seed: u64,
    /// Bounded adaptive peer-read policy.
    pub scheduler: SchedulerConfig,
    /// Lease lifetime requested from coordination.
    pub lease_ttl: Duration,
    /// Renewal cadence while the leader reads the origin.
    pub renew_every: Duration,
    /// Maximum queued replica writes.
    pub replication_queue_capacity: usize,
    /// Maximum retained bytes in one queued replica value.
    pub max_replication_value_bytes: usize,
    /// Maximum concurrent replica writes in the maintenance worker.
    pub replication_concurrency: usize,
    /// Maximum concurrent advertisement renewal loops.
    pub advertisement_concurrency: usize,
    /// How often a live replica advertisement is refreshed.
    pub advertisement_period: Duration,
    /// Per-operation budget for background writes and advertisements.
    pub operation_timeout: Duration,
    /// Maximum keys read by one `prefetch_verified` call.
    pub prefetch_limit: usize,
    /// Maximum acquire/wait rounds for a follower.
    pub max_follower_rounds: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            read_timeout: Duration::from_secs(2),
            peer_timeout: Duration::from_millis(250),
            max_key_bytes: 4096,
            max_peer_id_bytes: 512,
            replication_factor: 2,
            placement_seed: 0x6d65_7368_6361_6368,
            scheduler: SchedulerConfig::default(),
            lease_ttl: Duration::from_secs(10),
            renew_every: Duration::from_secs(3),
            replication_queue_capacity: 128,
            max_replication_value_bytes: 256 * 1024,
            replication_concurrency: 8,
            advertisement_concurrency: 128,
            advertisement_period: Duration::from_secs(1),
            operation_timeout: Duration::from_secs(2),
            prefetch_limit: 64,
            max_follower_rounds: 1024,
        }
    }
}

/// The stage at which an engine operation timed out or a store failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngineStage {
    /// Local memory tier.
    Local,
    /// Disk or shared store tier.
    Disk,
    /// Peer discovery.
    Discovery,
    /// Peer reads.
    PeerRead,
    /// Authoritative origin read.
    Origin,
    /// Lease acquisition.
    Acquire,
    /// Lease renewal.
    Renew,
    /// Fenced publication.
    Publish,
    /// Waiting for another fill.
    Wait,
    /// Cache promotion after a verified read.
    Promote,
    /// Replica placement or advertisement.
    Maintenance,
}

/// Engine failures retain tier and coordination certainty.
#[derive(Debug)]
pub enum EngineError {
    /// Invalid limits or an unavailable monotonic deadline.
    InvalidConfig(&'static str),
    /// The caller supplied a key over `max_key_bytes`.
    KeyTooLarge,
    /// A value failed the caller's verifier.
    RejectedValue,
    /// All bounded follower rounds ended without a value.
    Busy,
    /// A newer lease fenced this leader out.
    LostOwnership,
    /// A timed operation exceeded its absolute deadline.
    Timeout {
        /// Stage that reached its deadline.
        stage: EngineStage,
        /// Whether the operation could have committed.
        certainty: FailureCertainty,
    },
    /// A local, disk, or origin store returned an error.
    Store {
        /// Store tier that failed.
        tier: EngineStage,
        /// Original backend error.
        source: BoxError,
    },
    /// A peer discovery or transport operation failed.
    Peer(BoxError),
    /// A coordination operation failed, including mutation certainty.
    Coordination(CoordinatorError),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => write!(f, "invalid cache engine config: {message}"),
            Self::KeyTooLarge => f.write_str("cache key exceeds the engine limit"),
            Self::RejectedValue => f.write_str("cache value failed verification"),
            Self::Busy => f.write_str("cache fill coordination is busy"),
            Self::LostOwnership => f.write_str("cache fill lease was lost"),
            Self::Timeout { stage, certainty } => {
                write!(f, "cache operation timed out at {stage:?} ({certainty:?})")
            }
            Self::Store { tier, source } => write!(f, "{tier:?} store failed: {source}"),
            Self::Peer(source) => write!(f, "peer cache failed: {source}"),
            Self::Coordination(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl Error for EngineError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Store { source, .. } | Self::Peer(source) => Some(&**source),
            Self::Coordination(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoordinatorError> for EngineError {
    fn from(error: CoordinatorError) -> Self {
        Self::Coordination(error)
    }
}

#[cfg(feature = "coordination")]
fn approved_holder<'a, P: AsRef<[u8]>>(
    approved: &'a [P],
    observation: &[u8],
    max_peer_id_bytes: usize,
) -> Option<&'a P> {
    if observation.len() > max_peer_id_bytes {
        return None;
    }
    approved.iter().find(|peer| peer.as_ref() == observation)
}

fn timeout(stage: EngineStage, certainty: FailureCertainty) -> EngineError {
    EngineError::Timeout { stage, certainty }
}

fn remaining(hit: &Hit) -> Option<Duration> {
    let ttl = hit.expires_at.saturating_duration_since(Instant::now());
    (!ttl.is_zero()).then_some(ttl)
}

fn deadline_after(duration: Duration) -> Result<Instant, EngineError> {
    Instant::now()
        .checked_add(duration)
        .ok_or(EngineError::InvalidConfig("deadline is out of range"))
}

struct ReplicaWork<P> {
    peer: P,
    key: Bytes,
    hit: Hit,
}

struct AdvertisementWork<P> {
    peer: P,
    key: Bytes,
    expires_at: Instant,
    registration: AdvertisementRegistration,
    _permit: OwnedSemaphorePermit,
}

/// The background replica writer and advertisement renewer.
///
/// Run it as a Tokio task. Dropping its future aborts active maintenance
/// operations. Both its input queue and every class of active task are
/// bounded; cache reads never wait for this worker.
pub struct Maintenance<P: PeerBackend> {
    receiver: mpsc::Receiver<ReplicaWork<P::Peer>>,
    peers: Arc<P>,
    config: EngineConfig,
}

impl<P: PeerBackend> Maintenance<P> {
    /// Process replicas until every engine sender is dropped.
    pub async fn run(mut self) {
        let mut placements = JoinSet::new();
        let mut renewals = JoinSet::new();
        let renewal_slots = Arc::new(Semaphore::new(self.config.advertisement_concurrency));
        let (stop_tx, stop_rx) = watch::channel(false);
        let (renew_tx, mut renew_rx) =
            mpsc::channel::<AdvertisementWork<P::Peer>>(self.config.advertisement_concurrency);

        loop {
            tokio::select! {
                biased;
                _ = placements.join_next(), if !placements.is_empty() => {}
                _ = renewals.join_next(), if !renewals.is_empty() => {}
                work = renew_rx.recv(), if renewals.len() < self.config.advertisement_concurrency => {
                    if let Some(work) = work {
                        let peers = Arc::clone(&self.peers);
                        let period = self.config.advertisement_period;
                        let operation_timeout = self.config.operation_timeout;
                        let mut stop = stop_rx.clone();
                        renewals.spawn(async move {
                            let _permit = work._permit;
                            loop {
                                let next = Instant::now()
                                    .checked_add(period)
                                    .unwrap_or(work.expires_at)
                                    .min(work.expires_at);
                                let stopped = tokio::select! {
                                    _ = time::sleep_until(next) => false,
                                    changed = stop.changed() => changed.is_err() || *stop.borrow(),
                                };
                                if stopped {
                                    break;
                                }
                                if Instant::now() >= work.expires_at {
                                    break;
                                }
                                let renewed = match &work.registration {
                                    AdvertisementRegistration::ExactLease(lease) => matches!(
                                        time::timeout(operation_timeout, lease.renew()).await,
                                        Ok(Ok(AdvertisementLeaseState::Current))
                                    ),
                                    AdvertisementRegistration::BackendCallback => matches!(
                                        time::timeout(
                                            operation_timeout,
                                            peers.advertise(
                                                &work.peer,
                                                &work.key,
                                                work.expires_at,
                                            ),
                                        )
                                        .await,
                                        Ok(Ok(()))
                                    ),
                                    AdvertisementRegistration::ExpiryOnly => false,
                                };
                                if !renewed {
                                    break;
                                }
                            }
                            if let AdvertisementRegistration::ExactLease(lease) =
                                work.registration
                            {
                                let _ = time::timeout(operation_timeout, lease.withdraw()).await;
                            }
                        });
                    }
                }
                work = self.receiver.recv(), if placements.len() < self.config.replication_concurrency => {
                    let Some(work) = work else { break };
                    let peers = Arc::clone(&self.peers);
                    let slots = Arc::clone(&renewal_slots);
                    let renew_tx = renew_tx.clone();
                    let config = self.config.clone();
                    placements.spawn(async move {
                        let ReplicaWork { peer, key, hit } = work;
                        let expires_at = hit.expires_at;
                        if remaining(&hit).is_none()
                            || hit.value.len() > config.max_replication_value_bytes
                        {
                            return;
                        }
                        let advertisement_hit = hit.clone();
                        let put = time::timeout(
                            config.operation_timeout,
                            peers.put(&peer, &key, hit),
                        )
                        .await;
                        if !matches!(put, Ok(Ok(()))) || Instant::now() >= expires_at {
                            return;
                        }
                        let needs_renewal =
                            expires_at.saturating_duration_since(Instant::now())
                                > config.advertisement_period;
                        let permit = if needs_renewal {
                            match slots.try_acquire_owned() {
                                Ok(permit) => Some(permit),
                                Err(_) => return,
                            }
                        } else {
                            None
                        };
                        let advertise = time::timeout(
                            config.operation_timeout,
                            peers.advertise_committed(&peer, &key, &advertisement_hit),
                        ).await;
                        let Ok(Ok(registration)) = advertise else { return };
                        if matches!(
                            &registration,
                            AdvertisementRegistration::ExpiryOnly
                        ) {
                            return;
                        }
                        let Some(permit) = permit else { return };
                        let renewal = AdvertisementWork {
                            peer,
                            key,
                            expires_at,
                            registration,
                            _permit: permit,
                        };
                        if let Err(error) = renew_tx.try_send(renewal) {
                            let work = error.into_inner();
                            if let AdvertisementRegistration::ExactLease(lease) =
                                work.registration
                            {
                                let _ = time::timeout(
                                    config.operation_timeout,
                                    lease.withdraw(),
                                )
                                .await;
                            }
                        }
                    });
                }
            }
        }

        placements.shutdown().await;
        stop_tx.send_replace(true);
        while let Ok(work) = renew_rx.try_recv() {
            if let AdvertisementRegistration::ExactLease(lease) = work.registration {
                let operation_timeout = self.config.operation_timeout;
                renewals.spawn(async move {
                    let _ = time::timeout(operation_timeout, lease.withdraw()).await;
                });
            }
        }
        while renewals.join_next().await.is_some() {}
    }
}

/// Read-through cache engine with memory, disk, peer, and origin tiers.
pub struct Engine<M: Store, D: Store, O: Store, P: PeerBackend, C: FillCoordinator = NoCoordination>
{
    local: M,
    disk: D,
    origin: O,
    peers: Arc<P>,
    coordinator: Option<C>,
    config: EngineConfig,
    #[cfg(feature = "coordination")]
    holder_discovery: HolderDiscoveryConfig,
    placement: Placement,
    scheduler: PeerScheduler,
    replications: mpsc::Sender<ReplicaWork<P::Peer>>,
}

impl<M: Store, D: Store, O: Store, P: PeerBackend> Engine<M, D, O, P, NoCoordination> {
    /// Build the engine and its bounded maintenance worker.
    pub fn new(
        config: EngineConfig,
        local: M,
        disk: D,
        origin: O,
        peers: P,
    ) -> Result<(Self, Maintenance<P>), EngineError> {
        if config.max_key_bytes == 0
            || config.max_key_bytes > MAX_ENGINE_KEY_BYTES
            || config.max_peer_id_bytes == 0
            || config.max_peer_id_bytes > MAX_PEER_ID_BYTES
            || config.read_timeout.is_zero()
            || config.peer_timeout.is_zero()
            || config.lease_ttl.is_zero()
            || config.renew_every.is_zero()
            || config.renew_every >= config.lease_ttl
            || config.replication_queue_capacity == 0
            || config.replication_queue_capacity > MAX_REPLICATION_QUEUE_ITEMS
            || config.max_replication_value_bytes == 0
            || config.max_replication_value_bytes > MAX_REPLICATION_BYTES
            || config.replication_concurrency == 0
            || config.replication_concurrency > MAX_REPLICATION_CONCURRENCY
            || config.advertisement_concurrency == 0
            || config.advertisement_concurrency > MAX_ADVERTISEMENT_CONCURRENCY
            || config.advertisement_period.is_zero()
            || config.operation_timeout.is_zero()
            || config.prefetch_limit == 0
            || config.prefetch_limit > MAX_PREFETCH_KEYS
            || config.max_follower_rounds == 0
            || config.max_follower_rounds > MAX_FOLLOWER_ROUNDS
        {
            return Err(EngineError::InvalidConfig(
                "limits must be nonzero and renew_every must be less than lease_ttl",
            ));
        }
        Instant::now()
            .checked_add(config.read_timeout)
            .ok_or(EngineError::InvalidConfig("read deadline is out of range"))?;
        let max_replication_work = config
            .replication_queue_capacity
            .saturating_add(config.replication_concurrency)
            .saturating_mul(config.max_replication_value_bytes);
        if max_replication_work > MAX_REPLICATION_BYTES {
            return Err(EngineError::InvalidConfig(
                "replication queue and in-flight byte budget exceeds the engine cap",
            ));
        }
        let placement = Placement::new(config.replication_factor, config.placement_seed)
            .map_err(|_| EngineError::InvalidConfig("replication placement is invalid"))?;
        let scheduler = PeerScheduler::new(config.scheduler)
            .map_err(|_| EngineError::InvalidConfig("peer scheduler config is invalid"))?;
        let peers = Arc::new(peers);
        let (replications, receiver) = mpsc::channel(config.replication_queue_capacity);
        let maintenance = Maintenance {
            receiver,
            peers: Arc::clone(&peers),
            config: config.clone(),
        };
        let engine = Self {
            local,
            disk,
            origin,
            peers,
            coordinator: None,
            config,
            #[cfg(feature = "coordination")]
            holder_discovery: HolderDiscoveryConfig::default(),
            placement,
            scheduler,
            replications,
        };
        Ok((engine, maintenance))
    }

    /// Enable fenced fill coordination for this engine.
    pub fn with_coordinator<C: FillCoordinator>(self, coordinator: C) -> Engine<M, D, O, P, C> {
        Engine {
            local: self.local,
            disk: self.disk,
            origin: self.origin,
            peers: self.peers,
            coordinator: Some(coordinator),
            config: self.config,
            #[cfg(feature = "coordination")]
            holder_discovery: self.holder_discovery,
            placement: self.placement,
            scheduler: self.scheduler,
            replications: self.replications,
        }
    }
}

impl<M: Store, D: Store, O: Store, P: PeerBackend, C: FillCoordinator> Engine<M, D, O, P, C> {
    /// Set the independent work limits for metadata-aware holder lookups.
    #[cfg(feature = "coordination")]
    pub fn with_holder_discovery(
        mut self,
        config: HolderDiscoveryConfig,
    ) -> Result<Self, EngineError> {
        if config.timeout.is_zero()
            || config.max_lookups == 0
            || config.max_lookups > MAX_HOLDER_LOOKUPS
            || config.max_candidates == 0
            || config.max_candidates > MAX_HOLDER_CANDIDATES
            || config.max_reply_bytes == 0
            || config.max_reply_bytes > MAX_HOLDER_REPLY_BYTES
        {
            return Err(EngineError::InvalidConfig(
                "holder discovery bounds are invalid",
            ));
        }
        self.holder_discovery = config;
        Ok(self)
    }

    fn key_check(&self, key: &[u8]) -> Result<(), EngineError> {
        if key.len() > self.config.max_key_bytes {
            Err(EngineError::KeyTooLarge)
        } else {
            Ok(())
        }
    }

    fn read_deadline(&self) -> Result<Instant, EngineError> {
        deadline_after(self.config.read_timeout)
    }

    async fn store_put<S: Store>(
        store: &S,
        key: &[u8],
        hit: &Hit,
        deadline: Instant,
        stage: EngineStage,
    ) -> Result<(), EngineError> {
        let Some(ttl) = remaining(hit) else {
            return Ok(());
        };
        match time::timeout_at(deadline, store.put(key, &hit.value, ttl)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(source)) => Err(EngineError::Store {
                tier: stage,
                source: Box::new(source),
            }),
            Err(_) => Err(timeout(stage, FailureCertainty::Unknown)),
        }
    }

    async fn promote(&self, key: &[u8], hit: &Hit, deadline: Instant) -> Result<(), EngineError> {
        if remaining(hit).is_none() {
            return Ok(());
        }
        let disk = Self::store_put(&self.disk, key, hit, deadline, EngineStage::Disk).await;
        let local = Self::store_put(&self.local, key, hit, deadline, EngineStage::Local).await;
        disk.and(local)
    }

    fn valid<V: FnMut(&[u8]) -> bool>(hit: &Hit, verify: &mut V) -> bool {
        hit.expires_at > Instant::now() && verify(&hit.value)
    }

    async fn cache_hit<S: Store, V: FnMut(&[u8]) -> bool>(
        store: &S,
        key: &[u8],
        deadline: Instant,
        stage: EngineStage,
        verify: &mut V,
    ) -> Result<Option<Hit>, EngineError> {
        match time::timeout_at(deadline, store.observe(key)).await {
            Ok(Ok(Some(observed))) if Self::valid(observed.hit(), verify) => {
                Ok(Some(observed.into_hit()))
            }
            Ok(Ok(Some(rejected))) => {
                let _ = time::timeout_at(deadline, store.invalidate_observed(key, &rejected)).await;
                Ok(None)
            }
            Ok(Ok(None) | Err(_)) => Ok(None),
            Err(_) => Err(timeout(stage, FailureCertainty::NotApplied)),
        }
    }

    async fn cached<V: FnMut(&[u8]) -> bool>(
        &self,
        key: &[u8],
        deadline: Instant,
        verify: &mut V,
    ) -> Result<Option<Hit>, EngineError> {
        if let Some(hit) = self.local_hit(key, deadline, verify).await? {
            return Ok(Some(hit));
        }
        let disk = Self::cache_hit(&self.disk, key, deadline, EngineStage::Disk, verify).await?;
        if let Some(hit) = &disk {
            let _ = Self::store_put(&self.local, key, hit, deadline, EngineStage::Local).await;
        }
        Ok(disk)
    }

    async fn local_hit<V: FnMut(&[u8]) -> bool>(
        &self,
        key: &[u8],
        deadline: Instant,
        verify: &mut V,
    ) -> Result<Option<Hit>, EngineError> {
        Self::cache_hit(&self.local, key, deadline, EngineStage::Local, verify).await
    }

    async fn selected_peers(
        &self,
        key: &[u8],
        deadline: Instant,
    ) -> Result<Vec<P::Peer>, EngineError> {
        let candidates = match time::timeout_at(
            deadline,
            self.peers
                .candidates_bounded(key, self.config.scheduler.max_candidates),
        )
        .await
        {
            Ok(Ok(candidates)) => candidates,
            Ok(Err(_)) => return Ok(Vec::new()),
            Err(_) => {
                return Err(timeout(
                    EngineStage::Discovery,
                    FailureCertainty::NotApplied,
                ));
            }
        };
        Ok(self.placement.select_count(
            key,
            candidates
                .into_iter()
                .take(self.config.scheduler.max_candidates)
                .filter(|peer| peer.as_ref().len() <= self.config.max_peer_id_bytes),
            self.config.scheduler.max_candidates,
        ))
    }

    #[cfg(feature = "coordination")]
    async fn discover_preferred_holders(
        &self,
        key: &[u8],
        metadata: ReplicaObjectMetadata,
        approved: &[P::Peer],
        peer_deadline: Instant,
    ) -> Vec<P::Peer> {
        let discovery_deadline = Instant::now()
            .checked_add(self.holder_discovery.timeout)
            .unwrap_or(peer_deadline)
            .min(peer_deadline);
        if discovery_deadline <= Instant::now() {
            return Vec::new();
        }

        let request = HolderDiscoveryRequest {
            key,
            metadata,
            approved_peers: approved,
            max_lookups: self.holder_discovery.max_lookups.min(approved.len()),
            max_candidates: self.holder_discovery.max_candidates.min(approved.len()),
            max_reply_bytes: self.holder_discovery.max_reply_bytes,
            deadline: discovery_deadline,
        };
        let Ok(Ok(observations)) =
            time::timeout_at(discovery_deadline, self.peers.discover_holders(request)).await
        else {
            return Vec::new();
        };

        let mut holders =
            Vec::with_capacity(self.holder_discovery.max_candidates.min(approved.len()));
        let mut reply_bytes = 0usize;
        for peer in observations
            .into_iter()
            .take(self.holder_discovery.max_lookups)
        {
            let peer_id = peer.as_ref();
            let Some(approved_peer) =
                approved_holder(approved, peer_id, self.config.max_peer_id_bytes)
            else {
                continue;
            };
            if holders
                .iter()
                .any(|candidate: &P::Peer| candidate.as_ref() == peer_id)
            {
                continue;
            }
            if holders.len() >= self.holder_discovery.max_candidates {
                break;
            }
            let encoded_peer_bytes = peer_id.len().saturating_add(4);
            if reply_bytes.saturating_add(encoded_peer_bytes)
                > self.holder_discovery.max_reply_bytes
            {
                break;
            }
            reply_bytes += encoded_peer_bytes;
            holders.push(approved_peer.clone());
        }

        holders
    }

    async fn peer_read<V: FnMut(&[u8]) -> bool>(
        &self,
        key: &[u8],
        deadline: Instant,
        metadata: Option<&ReplicaObjectMetadata>,
        verify: &mut V,
    ) -> Result<(Option<Hit>, Vec<P::Peer>), EngineError> {
        let peer_deadline = Instant::now()
            .checked_add(self.config.peer_timeout)
            .unwrap_or(deadline)
            .min(deadline);
        let peers = match self.selected_peers(key, peer_deadline).await {
            Ok(peers) => peers,
            Err(_) if Instant::now() < deadline => return Ok((None, Vec::new())),
            Err(error) => return Err(error),
        };
        if peers.is_empty() {
            return Ok((None, peers));
        }
        let replication_peers = peers.clone();
        #[cfg(feature = "coordination")]
        let preferred = match metadata {
            Some(metadata) => {
                self.discover_preferred_holders(key, *metadata, &peers, peer_deadline)
                    .await
            }
            None => Vec::new(),
        };
        #[cfg(not(feature = "coordination"))]
        let preferred = {
            let _ = metadata;
            Vec::new()
        };
        let backend = Arc::clone(&self.peers);
        let key_bytes = Bytes::copy_from_slice(key);
        let fetch = move |peer| {
            let backend = Arc::clone(&backend);
            let key = key_bytes.clone();
            async move { backend.get(peer, key).await }
        };
        let verify_hit = |hit: &Hit| hit.expires_at > Instant::now() && verify(&hit.value);
        let on_error = |_peer: &P::Peer, _error| {};
        let result = if !preferred.is_empty() {
            self.scheduler
                .read_prioritized(
                    peers,
                    &preferred,
                    peer_deadline,
                    fetch,
                    verify_hit,
                    on_error,
                )
                .await
        } else {
            self.scheduler
                .read(peers, peer_deadline, fetch, verify_hit, on_error)
                .await
        };
        let hit = match result {
            Ok(hit) => hit,
            Err(_) if Instant::now() < deadline => return Ok((None, replication_peers)),
            Err(_) => return Err(timeout(EngineStage::PeerRead, FailureCertainty::NotApplied)),
        };
        Ok((hit, replication_peers))
    }

    async fn recheck<V: FnMut(&[u8]) -> bool>(
        &self,
        key: &[u8],
        deadline: Instant,
        metadata: Option<&ReplicaObjectMetadata>,
        verify: &mut V,
    ) -> Result<Option<Hit>, EngineError> {
        if let Some(hit) = self.cached(key, deadline, verify).await? {
            return Ok(Some(hit));
        }
        let (hit, _) = self.peer_read(key, deadline, metadata, verify).await?;
        if let Some(hit) = hit {
            let _ = self.promote(key, &hit, deadline).await;
            return Ok(Some(hit));
        }
        Ok(None)
    }

    async fn origin_read(&self, key: &[u8], deadline: Instant) -> Result<Option<Hit>, EngineError> {
        match time::timeout_at(deadline, self.origin.get(key)).await {
            Ok(Ok(hit)) => Ok(hit),
            Ok(Err(source)) => Err(EngineError::Store {
                tier: EngineStage::Origin,
                source: Box::new(source),
            }),
            Err(_) => Err(timeout(EngineStage::Origin, FailureCertainty::NotApplied)),
        }
    }

    async fn release_best_effort(&self, coordinator: &C, lease: &C::Lease, deadline: Instant) {
        let _ = time::timeout_at(deadline, coordinator.release(lease, deadline)).await;
    }

    async fn coordinated_origin_read(
        &self,
        coordinator: &C,
        lease: &C::Lease,
        key: &[u8],
        deadline: Instant,
    ) -> Result<Option<Hit>, EngineError> {
        let operation = self.origin.get(key);
        tokio::pin!(operation);
        let mut renew_at = Instant::now()
            .checked_add(self.config.renew_every)
            .ok_or(EngineError::InvalidConfig("renew deadline is out of range"))?;
        loop {
            tokio::select! {
                biased;
                _ = time::sleep_until(deadline) => {
                    return Err(timeout(EngineStage::Origin, FailureCertainty::NotApplied));
                }
                result = &mut operation => {
                    return result.map_err(|source| EngineError::Store {
                        tier: EngineStage::Origin,
                        source: Box::new(source),
                    });
                }
                _ = time::sleep_until(renew_at) => {
                    let result = time::timeout_at(deadline, coordinator.renew(lease, deadline)).await
                        .map_err(|_| timeout(EngineStage::Renew, FailureCertainty::Unknown))??;
                    if result == LeaseStatus::Lost {
                        return Err(EngineError::LostOwnership);
                    }
                    renew_at = Instant::now()
                        .checked_add(self.config.renew_every)
                        .unwrap_or(deadline);
                }
            }
        }
    }

    async fn renew_once(
        &self,
        coordinator: &C,
        lease: &C::Lease,
        deadline: Instant,
    ) -> Result<(), EngineError> {
        let status = time::timeout_at(deadline, coordinator.renew(lease, deadline))
            .await
            .map_err(|_| timeout(EngineStage::Renew, FailureCertainty::Unknown))??;
        if status == LeaseStatus::Lost {
            Err(EngineError::LostOwnership)
        } else {
            Ok(())
        }
    }

    async fn publish(
        &self,
        coordinator: &C,
        lease: &C::Lease,
        key: &[u8],
        hit: Hit,
        deadline: Instant,
    ) -> Result<(), EngineError> {
        let status = time::timeout_at(deadline, coordinator.publish(lease, key, hit, deadline))
            .await
            .map_err(|_| timeout(EngineStage::Publish, FailureCertainty::Unknown))??;
        if status == PublishStatus::Lost {
            Err(EngineError::LostOwnership)
        } else {
            Ok(())
        }
    }

    fn enqueue_replication(&self, key: &[u8], hit: &Hit, peers: Vec<P::Peer>) {
        if hit.value.len() > self.config.max_replication_value_bytes {
            return;
        }
        // Reads can try extra holders. Only place on the highest-ranked
        // configured replicas, and avoid copying when no slot is available.
        let mut compact = None;
        for peer in peers.into_iter().take(self.placement.replication_factor()) {
            let Ok(slot) = self.replications.try_reserve() else {
                break;
            };
            let (key, value) = compact.get_or_insert_with(|| {
                (
                    Bytes::copy_from_slice(key),
                    Bytes::copy_from_slice(&hit.value),
                )
            });
            slot.send(ReplicaWork {
                peer,
                key: key.clone(),
                hit: Hit {
                    value: value.clone(),
                    expires_at: hit.expires_at,
                },
            });
        }
    }

    /// Look up a key and validate every tier before returning a hit.
    pub async fn get_verified<V: FnMut(&[u8]) -> bool>(
        &self,
        key: &[u8],
        verify: V,
    ) -> Result<Option<Hit>, EngineError> {
        self.get_verified_inner(key, None, verify).await
    }

    /// Look up a key using exact immutable metadata for holder discovery and
    /// content verification. Holder hints only reorder currently approved
    /// peers; misses and unavailable hints continue through the approved peers
    /// and then the origin.
    #[cfg(feature = "coordination")]
    pub async fn get_verified_with_metadata<V: FnMut(&[u8]) -> bool>(
        &self,
        key: &[u8],
        metadata: ReplicaObjectMetadata,
        mut verify: V,
    ) -> Result<Option<Hit>, EngineError> {
        self.get_verified_inner(key, Some(metadata), move |value| {
            metadata.matches(value) && verify(value)
        })
        .await
    }

    async fn get_verified_inner<V: FnMut(&[u8]) -> bool>(
        &self,
        key: &[u8],
        metadata: Option<ReplicaObjectMetadata>,
        mut verify: V,
    ) -> Result<Option<Hit>, EngineError> {
        self.key_check(key)?;
        let deadline = self.read_deadline()?;
        if let Some(hit) = self.cached(key, deadline, &mut verify).await? {
            return Ok(Some(hit));
        }

        let (peer_hit, replication_peers) = self
            .peer_read(key, deadline, metadata.as_ref(), &mut verify)
            .await?;
        if let Some(hit) = peer_hit {
            let _ = self.promote(key, &hit, deadline).await;
            return Ok(Some(hit));
        }

        let Some(coordinator) = &self.coordinator else {
            let Some(hit) = self.origin_read(key, deadline).await? else {
                return Ok(None);
            };
            if !Self::valid(&hit, &mut verify) {
                return Err(EngineError::RejectedValue);
            }
            let _ = self.promote(key, &hit, deadline).await;
            self.enqueue_replication(key, &hit, replication_peers);
            return Ok(Some(hit));
        };

        for _ in 0..self.config.max_follower_rounds {
            let acquired = time::timeout_at(
                deadline,
                coordinator.acquire(key, self.config.lease_ttl, deadline),
            )
            .await
            .map_err(|_| timeout(EngineStage::Acquire, FailureCertainty::Unknown))??;
            match acquired {
                Acquire::Uncoordinated => {
                    let Some(hit) = self.origin_read(key, deadline).await? else {
                        return Ok(None);
                    };
                    if !Self::valid(&hit, &mut verify) {
                        return Err(EngineError::RejectedValue);
                    }
                    let _ = self.promote(key, &hit, deadline).await;
                    self.enqueue_replication(key, &hit, replication_peers);
                    return Ok(Some(hit));
                }
                Acquire::Published(published) => {
                    if let Some(hit) = self.local_hit(key, deadline, &mut verify).await? {
                        return Ok(Some(hit));
                    }
                    if Self::valid(&published, &mut verify) {
                        let _ = self.promote(key, &published, deadline).await;
                        return Ok(Some(published));
                    }
                }
                Acquire::Follower => {
                    if let Some(hit) = self
                        .recheck(key, deadline, metadata.as_ref(), &mut verify)
                        .await?
                    {
                        return Ok(Some(hit));
                    }
                    let published = time::timeout_at(deadline, coordinator.wait(key, deadline))
                        .await
                        .map_err(|_| timeout(EngineStage::Wait, FailureCertainty::NotApplied))??;
                    if let Some(published) = published {
                        if let Some(hit) = self.local_hit(key, deadline, &mut verify).await? {
                            return Ok(Some(hit));
                        }
                        if Self::valid(&published, &mut verify) {
                            let _ = self.promote(key, &published, deadline).await;
                            return Ok(Some(published));
                        }
                    }
                }
                Acquire::Leader(lease) => {
                    let origin = self
                        .coordinated_origin_read(coordinator, &lease, key, deadline)
                        .await;
                    let hit = match origin {
                        Ok(Some(hit)) => hit,
                        Ok(None) => {
                            self.release_best_effort(coordinator, &lease, deadline)
                                .await;
                            return Ok(None);
                        }
                        Err(error) => {
                            self.release_best_effort(coordinator, &lease, deadline)
                                .await;
                            return Err(error);
                        }
                    };
                    if !Self::valid(&hit, &mut verify) {
                        self.release_best_effort(coordinator, &lease, deadline)
                            .await;
                        return Err(EngineError::RejectedValue);
                    }
                    if let Err(error) = self.renew_once(coordinator, &lease, deadline).await {
                        self.release_best_effort(coordinator, &lease, deadline)
                            .await;
                        return Err(error);
                    }
                    if let Err(error) = self
                        .publish(coordinator, &lease, key, hit.clone(), deadline)
                        .await
                    {
                        self.release_best_effort(coordinator, &lease, deadline)
                            .await;
                        return Err(error);
                    }
                    self.release_best_effort(coordinator, &lease, deadline)
                        .await;
                    let _ = self.promote(key, &hit, deadline).await;
                    self.enqueue_replication(key, &hit, replication_peers);
                    return Ok(Some(hit));
                }
            }
        }
        Err(EngineError::Busy)
    }

    /// Look up a key with a verifier that can also inspect the key bytes.
    pub async fn get_verified_by_key<V: FnMut(&[u8], &[u8]) -> bool>(
        &self,
        key: &[u8],
        mut verify: V,
    ) -> Result<Option<Hit>, EngineError> {
        self.get_verified(key, |value| verify(key, value)).await
    }

    /// Look up a key without content verification.
    pub async fn get(&self, key: &[u8]) -> Result<Option<Hit>, EngineError> {
        self.get_verified(key, |_| true).await
    }

    /// Sequentially prefetch at most the configured number of keys.
    ///
    /// The verifier receives both the key and value so it can validate a
    /// content-addressed object or another key-bound integrity rule.
    pub async fn prefetch_verified<I, V>(
        &self,
        keys: I,
        mut verify: V,
    ) -> Result<usize, EngineError>
    where
        I: IntoIterator<Item = Bytes>,
        V: FnMut(&[u8], &[u8]) -> bool,
    {
        let mut warmed = 0;
        for key in keys.into_iter().take(self.config.prefetch_limit) {
            warmed += usize::from(self.get_verified_by_key(&key, &mut verify).await?.is_some());
        }
        Ok(warmed)
    }

    /// Warm both local tiers with already verified bytes and queue replicas.
    pub async fn warm_verified<V: FnMut(&[u8]) -> bool>(
        &self,
        key: &[u8],
        hit: Hit,
        mut verify: V,
    ) -> Result<(), EngineError> {
        self.key_check(key)?;
        if !Self::valid(&hit, &mut verify) {
            return Err(EngineError::RejectedValue);
        }
        let deadline = self.read_deadline()?;
        self.promote(key, &hit, deadline).await?;
        let peers = self.selected_peers(key, deadline).await?;
        self.enqueue_replication(key, &hit, peers);
        Ok(())
    }

    /// Warm both local tiers using a key-aware content verifier.
    pub async fn warm_verified_by_key<V: FnMut(&[u8], &[u8]) -> bool>(
        &self,
        key: &[u8],
        hit: Hit,
        mut verify: V,
    ) -> Result<(), EngineError> {
        self.warm_verified(key, hit, |value| verify(key, value))
            .await
    }
}
