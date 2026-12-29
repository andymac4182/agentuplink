//! Optional adapter from the cache engine to fenced, shared publications.
//!
//! Use a dedicated namespace per trust boundary and immutable, versioned
//! keys. The backend carries the verified bytes themselves. Choose this mode
//! for small objects that fit its publication limit. Use a coordinated
//! manifest or reference and [crate::stream] for large, staged objects.
//!
//! Failure to observe a mutation reply never implies that it was rejected.
//! Expiry recovers abandoned leases without a background task per request.

use crate::{
    Hit,
    engine::{
        Acquire, AdvertisementError, AdvertisementLeaseState, AdvertisementRegistration,
        CoordinatorError, FailureCertainty, FillCoordinator, LeaseStatus, PeerAdvertisementLease,
        PublishStatus, ReplicaObjectMetadata,
    },
};
use mesh_coordination::{
    AcquireOutcome, AdvertisementAcquireOutcome, BackendError, BackendErrorKind, BackendFuture,
    BackendOperation, HolderAdvertisement, HolderAdvertisements, Lease, LeaseBackend, LeaseKey,
    LeaseToken, MAX_TTL, MIN_TTL, MutationOutcome, OperationCertainty, PublishedOutcome,
};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::time::{Instant, sleep, timeout_at};

/// Share a backend across independently configured cache engines.
pub struct CacheCoordinator<B> {
    backend: Arc<B>,
    namespace: String,
    poll_interval: Duration,
}

/// The renewal interval is controlled by the engine. Renew the original TTL.
pub struct FillLease {
    lease: Lease,
    ttl: Duration,
    completed: AtomicBool,
}

fn rejected(message: &'static str) -> CoordinatorError {
    CoordinatorError::new(FailureCertainty::NotApplied, io::Error::other(message))
}

async fn run<T>(
    deadline: Instant,
    mutating: bool,
    request: BackendFuture<'_, T>,
) -> Result<T, CoordinatorError> {
    if Instant::now() >= deadline {
        return Err(rejected("coordination deadline elapsed before dispatch"));
    }
    timeout_at(deadline, request)
        .await
        .map_err(|error| {
            CoordinatorError::new(
                if mutating {
                    FailureCertainty::Unknown
                } else {
                    FailureCertainty::NotApplied
                },
                error,
            )
        })?
        .map_err(|error| {
            let certainty = match error.certainty {
                OperationCertainty::NotApplied => FailureCertainty::NotApplied,
                OperationCertainty::Unknown => FailureCertainty::Unknown,
            };
            CoordinatorError::new(certainty, error)
        })
}

impl<B: LeaseBackend> CacheCoordinator<B> {
    pub fn new(backend: Arc<B>, namespace: impl Into<String>) -> Self {
        Self {
            backend,
            namespace: namespace.into(),
            poll_interval: Duration::from_millis(10),
        }
    }

    /// The minimum interval is one millisecond to avoid a busy retry loop.
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(Duration::from_millis(1));
        self
    }

    fn check_namespace(&self, lease: &FillLease) -> Result<(), CoordinatorError> {
        if lease.lease.key.namespace() == self.namespace {
            Ok(())
        } else {
            Err(rejected("lease belongs to a different cache namespace"))
        }
    }

    fn key(&self, key: &[u8]) -> Result<LeaseKey, CoordinatorError> {
        // The cache accepts binary keys. A fixed-width digest fits the
        // coordination backend's restricted key alphabet and length.
        let mut name = String::with_capacity(73);
        name.push_str("cache-v1/");
        for byte in Sha256::digest(key) {
            write!(&mut name, "{byte:02x}").expect("writing to String cannot fail");
        }
        LeaseKey::new(&self.namespace, name)
            .map_err(|e| CoordinatorError::new(FailureCertainty::NotApplied, e))
    }

    async fn published(
        &self,
        key: &LeaseKey,
        deadline: Instant,
    ) -> Result<Option<Hit>, CoordinatorError> {
        let started = Instant::now();
        let Some(record) = run(deadline, false, self.backend.read_published(key)).await? else {
            return Ok(None);
        };
        // Deduct transit time instead of extending the server's observation.
        let expires_at = started
            .checked_add(record.expires_in)
            .ok_or_else(|| rejected("publication expiry out of range"))?;
        if expires_at <= Instant::now() {
            return Ok(None);
        }
        match record.outcome {
            PublishedOutcome::Success(value) => Ok(Some(Hit { value, expires_at })),
            PublishedOutcome::Failure(_) => Err(rejected("previous fill failed")),
        }
    }
}

/// Adapter from a cache replica commit to a renewable holder advertisement.
///
/// The namespace is the trust boundary. The coordination object is derived
/// from both the cache key and committed bytes, so a changed version cannot
/// renew an older version's advertisement. The caller supplies a stable holder
/// token for the peer identity and the original object expiry from the commit.
pub struct ReplicaAdvertisementCoordinator<B: LeaseBackend> {
    advertisements: Arc<HolderAdvertisements<B>>,
    namespace: String,
}

impl<B: LeaseBackend> Clone for ReplicaAdvertisementCoordinator<B> {
    fn clone(&self) -> Self {
        Self {
            advertisements: Arc::clone(&self.advertisements),
            namespace: self.namespace.clone(),
        }
    }
}

impl<B: LeaseBackend + 'static> ReplicaAdvertisementCoordinator<B> {
    /// Validate the trust-boundary namespace and bind a backend.
    pub fn new(
        backend: Arc<B>,
        namespace: impl Into<String>,
    ) -> Result<Self, mesh_coordination::LeaseKeyError> {
        let namespace = namespace.into();
        // Validate the namespace once; all generated object names are fixed-
        // width ASCII digests under this namespace.
        LeaseKey::new(&namespace, "replica-v2/probe")?;
        Ok(Self {
            advertisements: Arc::new(HolderAdvertisements::new(backend)),
            namespace,
        })
    }

    fn object_key(&self, key: &[u8], value: &[u8]) -> Result<LeaseKey, BackendError> {
        self.object_key_for_metadata(key, ReplicaObjectMetadata::from_value(value))
    }

    fn object_key_for_metadata(
        &self,
        key: &[u8],
        metadata: ReplicaObjectMetadata,
    ) -> Result<LeaseKey, BackendError> {
        let mut digest = Sha256::new();
        digest.update(b"mesh-cache-replica-v2\0");
        digest.update((key.len() as u64).to_be_bytes());
        digest.update(key);
        digest.update(metadata.content_len().to_be_bytes());
        digest.update(metadata.sha256());

        let mut name = String::with_capacity(75);
        name.push_str("replica-v2/");
        for byte in digest.finalize() {
            write!(&mut name, "{byte:02x}").expect("writing to String cannot fail");
        }
        LeaseKey::new(&self.namespace, name).map_err(|_| {
            BackendError::new(
                BackendOperation::Acquire,
                OperationCertainty::NotApplied,
                BackendErrorKind::InvalidKey,
            )
        })
    }

    /// Advertise a replica after its peer write has committed.
    ///
    /// `ExpiryOnly` means an existing owner holds this object-holder pair, or
    /// the object has too little lifetime remaining to advertise. The method
    /// never adopts or renews another operation's lease.
    pub async fn advertise(
        &self,
        key: &[u8],
        hit: &Hit,
        holder: LeaseToken,
    ) -> Result<AdvertisementRegistration, BackendError> {
        let ttl = hit
            .expires_at
            .saturating_duration_since(Instant::now())
            .min(MAX_TTL);
        if ttl < MIN_TTL {
            return Ok(AdvertisementRegistration::ExpiryOnly);
        }
        let object = self.object_key(key, &hit.value)?;
        match self.advertisements.advertise(&object, holder, ttl).await? {
            AdvertisementAcquireOutcome::Created(lease) => Ok(
                AdvertisementRegistration::ExactLease(Arc::new(ReplicaAdvertisementLease {
                    advertisements: Arc::clone(&self.advertisements),
                    lease,
                    expires_at: hit.expires_at,
                })),
            ),
            AdvertisementAcquireOutcome::AlreadyActive(_) => {
                Ok(AdvertisementRegistration::ExpiryOnly)
            }
        }
    }

    /// Read one exact object-version and holder advertisement.
    pub async fn read(
        &self,
        key: &[u8],
        value: &[u8],
        holder: LeaseToken,
    ) -> Result<Option<HolderAdvertisement>, BackendError> {
        let object = self.object_key(key, value)?;
        self.advertisements.read(&object, holder).await
    }

    /// Read one exact immutable object advertisement from a known holder.
    pub async fn read_metadata(
        &self,
        key: &[u8],
        metadata: ReplicaObjectMetadata,
        holder: LeaseToken,
    ) -> Result<Option<HolderAdvertisement>, BackendError> {
        let object = self.object_key_for_metadata(key, metadata)?;
        self.advertisements.read(&object, holder).await
    }
}

struct ReplicaAdvertisementLease<B: LeaseBackend> {
    advertisements: Arc<HolderAdvertisements<B>>,
    lease: Lease,
    expires_at: Instant,
}

impl<B: LeaseBackend + 'static> PeerAdvertisementLease for ReplicaAdvertisementLease<B> {
    fn renew(
        &self,
    ) -> Pin<
        Box<dyn Future<Output = Result<AdvertisementLeaseState, AdvertisementError>> + Send + '_>,
    > {
        Box::pin(async move {
            let ttl = self
                .expires_at
                .saturating_duration_since(Instant::now())
                .min(MAX_TTL);
            if ttl < MIN_TTL {
                return Ok(AdvertisementLeaseState::Lost);
            }
            Ok(match self.advertisements.renew(&self.lease, ttl).await? {
                MutationOutcome::Applied => AdvertisementLeaseState::Current,
                MutationOutcome::NotOwner => AdvertisementLeaseState::Lost,
            })
        })
    }

    fn withdraw(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<(), AdvertisementError>> + Send + '_>> {
        Box::pin(async move {
            let _ = self.advertisements.withdraw(&self.lease).await?;
            Ok(())
        })
    }
}

impl<B: LeaseBackend> FillCoordinator for CacheCoordinator<B> {
    type Lease = FillLease;

    async fn acquire(
        &self,
        key: &[u8],
        ttl: Duration,
        deadline: Instant,
    ) -> Result<Acquire<FillLease>, CoordinatorError> {
        let key = self.key(key)?;
        if let Some(hit) = self.published(&key, deadline).await? {
            return Ok(Acquire::Published(hit));
        }
        let result = run(
            deadline,
            true,
            self.backend.acquire(&key, LeaseToken::new(), ttl),
        )
        .await?;
        let AcquireOutcome::Acquired(lease) = result else {
            return Ok(Acquire::Follower);
        };
        // A different owner may have published and released between our
        // first observation and acquisition. Never start a second fill then.
        match self.published(&key, deadline).await {
            Ok(None) => Ok(Acquire::Leader(FillLease {
                lease,
                ttl,
                completed: AtomicBool::new(false),
            })),
            Ok(Some(hit)) => {
                run(deadline, true, self.backend.release(&lease)).await?;
                Ok(Acquire::Published(hit))
            }
            Err(error) => {
                run(deadline, true, self.backend.release(&lease)).await?;
                Err(error)
            }
        }
    }

    async fn renew(
        &self,
        lease: &FillLease,
        deadline: Instant,
    ) -> Result<LeaseStatus, CoordinatorError> {
        self.check_namespace(lease)?;
        Ok(
            match run(deadline, true, self.backend.renew(&lease.lease, lease.ttl)).await? {
                MutationOutcome::Applied => LeaseStatus::Owned,
                MutationOutcome::NotOwner => LeaseStatus::Lost,
            },
        )
    }

    async fn publish(
        &self,
        lease: &FillLease,
        key: &[u8],
        hit: Hit,
        deadline: Instant,
    ) -> Result<PublishStatus, CoordinatorError> {
        if lease.lease.key != self.key(key)? {
            return Err(rejected("lease belongs to a different cache key"));
        }
        let ttl = hit
            .expires_at
            .saturating_duration_since(Instant::now())
            .min(MAX_TTL);
        if ttl < MIN_TTL {
            return Err(rejected("fill expired before publication"));
        }
        let outcome = PublishedOutcome::Success(hit.value);
        Ok(
            match run(
                deadline,
                true,
                self.backend.complete(&lease.lease, outcome, ttl),
            )
            .await?
            {
                MutationOutcome::Applied => {
                    // Complete already removed the matching owner. A later
                    // cleanup need not wait on a redundant Redis request.
                    lease.completed.store(true, Ordering::Release);
                    PublishStatus::Published
                }
                MutationOutcome::NotOwner => PublishStatus::Lost,
            },
        )
    }

    async fn wait(&self, key: &[u8], deadline: Instant) -> Result<Option<Hit>, CoordinatorError> {
        let delay = self
            .poll_interval
            .min(deadline.saturating_duration_since(Instant::now()));
        sleep(delay).await;
        self.published(&self.key(key)?, deadline).await
    }

    async fn release(&self, lease: &FillLease, deadline: Instant) -> Result<(), CoordinatorError> {
        self.check_namespace(lease)?;
        if lease.completed.load(Ordering::Acquire) {
            return Ok(());
        }
        run(deadline, true, self.backend.release(&lease.lease))
            .await
            .map(|_| ())
    }
}
