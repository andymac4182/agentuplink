//! Opt-in coordination for large immutable objects stored by the caller.
//!
//! The existing cache engine keeps its inline-byte publication path. This
//! adapter publishes only a small, caller-defined reference for objects larger
//! than the coordination backend's 64 KiB value limit. It reuses
//! CacheCoordinator for lease acquisition, renewal, publication and certainty
//! reporting, and stream::verify_to_stage for every source and follower
//! transfer.
//!
//! A ReferenceStore owns the backing format and storage policy. It must return
//! private RAII stages, commit only a Verified stage, bind planned references
//! to both object key and version, and make committed objects immutable through
//! their expiry. Stage admission is charged before the store creates a stage
//! and is released on every return path, including cancellation.

use crate::{
    coordination::CacheCoordinator,
    engine::{
        Acquire, CoordinatorError, FailureCertainty, FillCoordinator, LeaseStatus, PublishStatus,
    },
    stream::{Verified, Verifier, VerifyError, verify_to_stage},
};
use bytes::Bytes;
use mesh_cache::admission::{Reservation, TierBudget};
use mesh_coordination::{LeaseBackend, LeaseKey, MAX_TTL, MAX_VALUE_BYTES, MIN_TTL};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, sleep_until, timeout_at},
};

const INLINE_LIMIT: u64 = MAX_VALUE_BYTES as u64;
const REFERENCE_TAG: &[u8] = b"mesh-reference-v1\0";
const MAX_REFERENCE_KEY_BYTES: usize = 64 * 1024;
const MAX_FOLLOWER_ROUNDS: usize = 65_536;

/// Admission, transfer, lease and follower bounds for reference fills.
#[derive(Clone, Debug)]
pub struct ReferenceConfig {
    /// Largest object length admitted by this reference path.
    pub max_object_bytes: u64,
    /// Largest object-key length included in the coordination identity.
    pub max_key_bytes: usize,
    /// Largest version length included in the coordination identity.
    pub max_version_bytes: usize,
    /// Fenced lease lifetime while one source or reference is being verified.
    pub lease_ttl: Duration,
    /// Renewal cadence while a stage transfer or backing-store commit runs.
    pub renew_every: Duration,
    /// Delay before a follower checks the shared reference again.
    pub poll_interval: Duration,
    /// Maximum acquire/wait rounds for one caller.
    pub max_follower_rounds: usize,
}

impl Default for ReferenceConfig {
    fn default() -> Self {
        Self {
            max_object_bytes: 64 * 1024 * 1024,
            max_key_bytes: 16 * 1024,
            max_version_bytes: 4096,
            lease_ttl: Duration::from_secs(10),
            renew_every: Duration::from_secs(3),
            poll_interval: Duration::from_millis(10),
            max_follower_rounds: 1024,
        }
    }
}

/// Invalid fixed limits supplied to ReferenceCoordinator::new.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceConfigError {
    /// The object limit must exceed the existing inline publication limit.
    ObjectLimit,
    /// Key and version bounds must be nonzero and fit the local identity cap.
    IdentityLimit,
    /// The lease must be accepted by the backend and outlive one renewal step.
    LeaseInterval,
    /// Polling and follower rounds must be bounded and nonzero.
    FollowerLimit,
    /// The caller's trust-boundary namespace is invalid.
    Namespace,
}

impl fmt::Display for ReferenceConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ObjectLimit => "reference object limit must exceed 64 KiB",
            Self::IdentityLimit => "reference identity limits are invalid",
            Self::LeaseInterval => "reference lease timing is outside backend limits",
            Self::FollowerLimit => "reference follower limits must be nonzero and bounded",
            Self::Namespace => "reference trust-boundary namespace is invalid",
        })
    }
}

impl Error for ReferenceConfigError {}

/// A private, caller-owned stage and immutable reference format.
///
/// reference_for, encode_reference, decode_reference and validate_reference
/// must be synchronous and bounded. The encoded value is additionally capped
/// at MAX_VALUE_BYTES including the adapter's type tag. create_stage must
/// clean up a stage if its future is cancelled before returning it. Store
/// futures must honor the supplied deadline. A returned stage must remove
/// uncommitted bytes on drop.
/// commit_verified is called only with a fully verified stage while the fill
/// lease is renewed; implementations must commit an immutable object and
/// preserve uncertainty in ReferenceMutationError. If cancellation or a
/// deadline follows dispatch, the store must let its caller reconcile the
/// exact version before retrying the mutation.
pub trait ReferenceStore: Send + Sync {
    /// Caller-defined immutable reference type.
    type Reference: Send + Sync;
    /// Private read/write stage. Dropping an uncommitted stage removes it.
    type Stage: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    /// Reader returned by the caller's backing store.
    type Reader: AsyncRead + Unpin + Send + 'static;
    /// Store error used for reads, stage creation and reference encoding.
    type Error: Error + Send + Sync + 'static;

    /// Plan a reference scoped to this exact object key and version.
    fn reference_for(&self, key: &[u8], version: &[u8]) -> Result<Self::Reference, Self::Error>;

    /// Encode a small immutable reference; this adapter enforces the 64 KiB
    /// coordination limit on the encoded bytes plus its type tag.
    fn encode_reference(&self, reference: &Self::Reference) -> Result<Bytes, Self::Error>;

    /// Decode one reference after the adapter has checked its type tag.
    fn decode_reference(&self, encoded: &[u8]) -> Result<Self::Reference, Self::Error>;

    /// Confirm that a decoded reference names this exact object key/version.
    fn validate_reference(
        &self,
        reference: &Self::Reference,
        key: &[u8],
        version: &[u8],
    ) -> Result<bool, Self::Error>;

    /// Create an empty private stage after the adapter has reserved its full
    /// expected length from the shared stage budget.
    fn create_stage(
        &self,
        key: &[u8],
        version: &[u8],
        expected_len: u64,
        deadline: Instant,
    ) -> impl Future<Output = Result<Self::Stage, Self::Error>> + Send;

    /// Open a previously committed immutable reference.
    fn open_reference(
        &self,
        reference: &Self::Reference,
        deadline: Instant,
    ) -> impl Future<Output = Result<Self::Reader, Self::Error>> + Send;

    /// Commit a fully verified private stage under its planned immutable
    /// reference. The adapter retains the verified stage for the caller.
    fn commit_verified(
        &self,
        reference: &Self::Reference,
        stage: &mut Verified<AdmittedStage<Self::Stage>>,
        expires_at: Instant,
        deadline: Instant,
    ) -> impl Future<Output = Result<(), ReferenceMutationError<Self::Error>>> + Send;
}

/// A caller-store mutation failure with its commit certainty intact.
#[derive(Debug)]
pub struct ReferenceMutationError<E> {
    certainty: FailureCertainty,
    source: E,
}

impl<E> ReferenceMutationError<E> {
    /// Preserve the backing store's knowledge of whether the commit applied.
    pub fn new(certainty: FailureCertainty, source: E) -> Self {
        Self { certainty, source }
    }

    /// Whether the backing-store commit may have applied.
    pub fn certainty(&self) -> FailureCertainty {
        self.certainty
    }
}

impl<E: fmt::Display> fmt::Display for ReferenceMutationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "reference commit failed ({:?}): {}",
            self.certainty, self.source
        )
    }
}

impl<E: Error + 'static> Error for ReferenceMutationError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

/// A stage admitted against the shared temporary-byte budget.
///
/// The reservation stays live until this wrapper is dropped, including when
/// the verified stage is returned to the caller.
pub struct AdmittedStage<W> {
    inner: W,
    _reservation: Reservation,
}

impl<W> AdmittedStage<W> {
    fn new(inner: W, reservation: Reservation) -> Self {
        Self {
            inner,
            _reservation: reservation,
        }
    }

    /// Borrow the caller-owned stage while keeping its admission charge live.
    pub fn as_inner(&self) -> &W {
        &self.inner
    }
}

impl<W: fmt::Debug> fmt::Debug for AdmittedStage<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdmittedStage")
            .field("reserved_bytes", &self._reservation.bytes())
            .finish_non_exhaustive()
    }
}

impl<W: AsyncRead + Unpin> AsyncRead for AdmittedStage<W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for AdmittedStage<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A verified object stage and its original shared publication expiry.
#[derive(Debug)]
pub struct VerifiedObject<W> {
    verified: Verified<AdmittedStage<W>>,
    expires_at: Instant,
}

impl<W> VerifiedObject<W> {
    /// Exact trusted length accepted by the verifier.
    pub fn bytes_written(&self) -> u64 {
        self.verified.bytes_written()
    }

    /// Original shared publication expiry, shortened by transit time.
    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }

    /// Borrow the verified stage while its temporary admission remains held.
    pub fn stage(&self) -> &AdmittedStage<W> {
        self.verified.as_inner()
    }

    /// Take the verified stage while keeping its temporary admission charge.
    pub fn into_stage(self) -> AdmittedStage<W> {
        self.verified.into_inner()
    }
}

/// Errors from staged reference fills and verified reference reads.
#[derive(Debug)]
pub enum ReferenceError<E> {
    /// The object fits the existing inline publication path.
    InlineValue,
    /// The trusted length exceeds this adapter's configured object limit.
    ObjectTooLarge,
    /// A stage did not fit the configured temporary byte budget.
    StageCapacity,
    /// The adapter could not allocate its bounded coordination identity.
    Capacity,
    /// The requested publication lifetime is outside backend limits.
    PublicationTtl,
    /// Key/version identity exceeded the adapter's configured bound.
    IdentityTooLarge,
    /// The trusted version must be nonempty to scope an immutable object.
    EmptyVersion,
    /// The bounded follower loop ended without a publication or lease.
    Busy,
    /// Coordination returned an opaque value without this adapter's tag.
    InvalidReference,
    /// The encoded reference plus type tag exceeds the existing 64 KiB limit.
    ReferenceTooLarge,
    /// A current publication expired while its referenced bytes were read.
    Expired,
    /// A newer lease fenced the fill out before commit or publication.
    LostOwnership,
    /// A read or source open reached its absolute deadline.
    Deadline,
    /// A commit future was dropped at its deadline after possible dispatch.
    CommitUnknown,
    /// The configured coordinator unexpectedly bypassed coordination.
    Uncoordinated,
    /// A stage, reference encoding or reference read failed.
    Store(E),
    /// A backing-store commit may or may not have applied.
    Commit(ReferenceMutationError<E>),
    /// The existing coordinator failed, with mutation certainty preserved.
    Coordination(CoordinatorError),
    /// Trusted-length or integrity verification failed before promotion.
    Verify(VerifyError),
}

impl<E: fmt::Display> fmt::Display for ReferenceError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InlineValue => f.write_str("object belongs on the inline cache path"),
            Self::ObjectTooLarge => f.write_str("object exceeds the reference stage limit"),
            Self::StageCapacity => f.write_str("reference stage admission is full"),
            Self::Capacity => f.write_str("reference adapter could not allocate bounded metadata"),
            Self::PublicationTtl => f.write_str("publication TTL is outside backend limits"),
            Self::IdentityTooLarge => f.write_str("object key or version exceeds its limit"),
            Self::EmptyVersion => f.write_str("immutable reference version cannot be empty"),
            Self::Busy => f.write_str("reference fill reached its follower-round limit"),
            Self::InvalidReference => f.write_str("shared publication is not a reference"),
            Self::ReferenceTooLarge => f.write_str("encoded reference exceeds 64 KiB"),
            Self::Expired => f.write_str("reference expired before verification completed"),
            Self::LostOwnership => f.write_str("reference fill lease was fenced out"),
            Self::Deadline => f.write_str("reference fill deadline elapsed"),
            Self::CommitUnknown => {
                f.write_str("reference commit reached its deadline with unknown outcome")
            }
            Self::Uncoordinated => f.write_str("reference fill requires coordination"),
            Self::Store(error) => write!(f, "reference store failed: {error}"),
            Self::Commit(error) => write!(f, "{error}"),
            Self::Coordination(error) => write!(f, "{error}"),
            Self::Verify(error) => write!(f, "{error}"),
        }
    }
}

impl<E: Error + 'static> Error for ReferenceError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Commit(error) => Some(error),
            Self::Coordination(error) => Some(error),
            Self::Verify(error) => Some(error),
            _ => None,
        }
    }
}

impl<E> ReferenceError<E> {
    /// Return mutation certainty when a commit or coordination reply is
    /// uncertain. Callers can reconcile the versioned reference before retry.
    pub fn certainty(&self) -> Option<FailureCertainty> {
        match self {
            Self::Commit(error) => Some(error.certainty()),
            Self::CommitUnknown => Some(FailureCertainty::Unknown),
            Self::Coordination(error) => Some(error.certainty()),
            _ => None,
        }
    }
}

/// Large-object singleflight using the existing cache lease coordinator.
pub struct ReferenceCoordinator<B: LeaseBackend> {
    coordinator: CacheCoordinator<B>,
    stage_budget: Arc<TierBudget>,
    config: ReferenceConfig,
}

impl<B: LeaseBackend> ReferenceCoordinator<B> {
    /// Construct an opt-in reference path under one tenant/trust namespace.
    pub fn new(
        backend: Arc<B>,
        namespace: impl Into<String>,
        stage_budget: Arc<TierBudget>,
        config: ReferenceConfig,
    ) -> Result<Self, ReferenceConfigError> {
        if config.max_object_bytes <= INLINE_LIMIT {
            return Err(ReferenceConfigError::ObjectLimit);
        }
        if config.max_key_bytes == 0
            || config.max_key_bytes > MAX_REFERENCE_KEY_BYTES
            || config.max_version_bytes == 0
            || config.max_version_bytes > MAX_REFERENCE_KEY_BYTES
        {
            return Err(ReferenceConfigError::IdentityLimit);
        }
        if config.lease_ttl < MIN_TTL
            || config.lease_ttl > MAX_TTL
            || config.renew_every.is_zero()
            || config.renew_every >= config.lease_ttl
        {
            return Err(ReferenceConfigError::LeaseInterval);
        }
        if config.poll_interval.is_zero()
            || config.max_follower_rounds == 0
            || config.max_follower_rounds > MAX_FOLLOWER_ROUNDS
        {
            return Err(ReferenceConfigError::FollowerLimit);
        }
        let namespace = namespace.into();
        LeaseKey::new(&namespace, "reference-v1/probe")
            .map_err(|_| ReferenceConfigError::Namespace)?;
        let coordinator = CacheCoordinator::new(backend, reference_namespace(&namespace))
            .with_poll_interval(config.poll_interval);
        Ok(Self {
            coordinator,
            stage_budget,
            config,
        })
    }

    /// Verify a published reference or coordinate one source fill.
    ///
    /// expected_len and each verifier are supplied by the caller's trusted
    /// manifest. source is opened only by the current lease owner. The
    /// returned stage is private until the complete length and verifier pass;
    /// callers can serve bytes only through the returned VerifiedObject.
    /// Objects at or below 64 KiB must keep using the existing inline path.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_or_fill<S, V, F, Fut>(
        &self,
        store: &S,
        key: &[u8],
        version: &[u8],
        expected_len: u64,
        publication_ttl: Duration,
        deadline: Instant,
        mut verifier: impl FnMut() -> V,
        source: F,
    ) -> Result<Option<VerifiedObject<S::Stage>>, ReferenceError<S::Error>>
    where
        S: ReferenceStore,
        V: Verifier,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Option<S::Reader>, S::Error>>,
    {
        let stage_bytes = reference_stage_bytes(expected_len, self.config.max_object_bytes).ok_or(
            if expected_len <= INLINE_LIMIT {
                ReferenceError::InlineValue
            } else {
                ReferenceError::ObjectTooLarge
            },
        )?;
        if publication_ttl < MIN_TTL || publication_ttl > MAX_TTL {
            return Err(ReferenceError::PublicationTtl);
        }
        if key.len() > self.config.max_key_bytes || version.len() > self.config.max_version_bytes {
            return Err(ReferenceError::IdentityTooLarge);
        }
        if version.is_empty() {
            return Err(ReferenceError::EmptyVersion);
        }
        let coordination_key = reference_key(key, version)?;
        let mut source = Some(source);

        for _ in 0..self.config.max_follower_rounds {
            match self
                .coordinator
                .acquire(&coordination_key, self.config.lease_ttl, deadline)
                .await
                .map_err(ReferenceError::Coordination)?
            {
                Acquire::Published(hit) => {
                    return self
                        .read_published(
                            store,
                            key,
                            version,
                            stage_bytes,
                            expected_len,
                            hit.value,
                            hit.expires_at,
                            deadline,
                            &mut verifier,
                        )
                        .await
                        .map(Some);
                }
                Acquire::Follower => {
                    let Some(hit) = self
                        .coordinator
                        .wait(&coordination_key, deadline)
                        .await
                        .map_err(ReferenceError::Coordination)?
                    else {
                        continue;
                    };
                    return self
                        .read_published(
                            store,
                            key,
                            version,
                            stage_bytes,
                            expected_len,
                            hit.value,
                            hit.expires_at,
                            deadline,
                            &mut verifier,
                        )
                        .await
                        .map(Some);
                }
                Acquire::Leader(lease) => {
                    let acquired_at = Instant::now();
                    let Some(expires_at) = acquired_at.checked_add(publication_ttl) else {
                        self.release(&lease, deadline).await;
                        return Err(ReferenceError::PublicationTtl);
                    };
                    let Some(open_source) = source.take() else {
                        self.release(&lease, deadline).await;
                        return Err(ReferenceError::Busy);
                    };
                    let source_future = open_source();
                    tokio::pin!(source_future);
                    let mut source_renew_at = Instant::now()
                        .checked_add(self.config.renew_every)
                        .unwrap_or(deadline);
                    let source_result = loop {
                        tokio::select! {
                            biased;
                            result = &mut source_future => break result,
                            _ = sleep_until(deadline) => {
                                self.release(&lease, deadline).await;
                                return Err(ReferenceError::Deadline);
                            }
                            _ = sleep_until(source_renew_at) => {
                                match self.coordinator.renew(&lease, deadline).await {
                                    Ok(LeaseStatus::Owned) => {
                                        source_renew_at = Instant::now()
                                            .checked_add(self.config.renew_every)
                                            .unwrap_or(deadline);
                                    }
                                    Ok(LeaseStatus::Lost) => {
                                        self.release(&lease, deadline).await;
                                        return Err(ReferenceError::LostOwnership);
                                    }
                                    Err(error) => {
                                        self.release(&lease, deadline).await;
                                        return Err(ReferenceError::Coordination(error));
                                    }
                                }
                            }
                        }
                    };
                    let reader = match source_result {
                        Ok(Some(reader)) => reader,
                        Ok(None) => {
                            self.release(&lease, deadline).await;
                            return Ok(None);
                        }
                        Err(error) => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::Store(error));
                        }
                    };
                    let verified = match self
                        .verify_transfer(
                            store,
                            key,
                            version,
                            stage_bytes,
                            expected_len,
                            reader,
                            verifier(),
                            &lease,
                            deadline,
                        )
                        .await
                    {
                        Ok(verified) => verified,
                        Err(error) => {
                            self.release(&lease, deadline).await;
                            return Err(error);
                        }
                    };
                    if expires_at <= Instant::now() {
                        self.release(&lease, deadline).await;
                        return Err(ReferenceError::Expired);
                    }
                    if let Err(error) = self.renew_owned::<S::Error>(&lease, deadline).await {
                        self.release(&lease, deadline).await;
                        return Err(error);
                    }
                    let reference = match store.reference_for(key, version) {
                        Ok(reference) => reference,
                        Err(error) => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::Store(error));
                        }
                    };
                    match store.validate_reference(&reference, key, version) {
                        Ok(true) => {}
                        Ok(false) => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::InvalidReference);
                        }
                        Err(error) => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::Store(error));
                        }
                    }
                    let encoded = match store.encode_reference(&reference) {
                        Ok(encoded) => encoded,
                        Err(error) => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::Store(error));
                        }
                    };
                    if !reference_payload_fits(encoded.len()) {
                        self.release(&lease, deadline).await;
                        return Err(ReferenceError::ReferenceTooLarge);
                    }
                    let decoded = match store.decode_reference(&encoded) {
                        Ok(decoded) => decoded,
                        Err(error) => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::Store(error));
                        }
                    };
                    match store.validate_reference(&decoded, key, version) {
                        Ok(true) => {}
                        Ok(false) => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::InvalidReference);
                        }
                        Err(error) => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::Store(error));
                        }
                    }
                    let mut payload = Vec::new();
                    if payload
                        .try_reserve_exact(REFERENCE_TAG.len() + encoded.len())
                        .is_err()
                    {
                        self.release(&lease, deadline).await;
                        return Err(ReferenceError::Capacity);
                    }
                    payload.extend_from_slice(REFERENCE_TAG);
                    payload.extend_from_slice(&encoded);
                    if Instant::now() >= deadline {
                        self.release(&lease, deadline).await;
                        return Err(ReferenceError::Deadline);
                    }
                    let mut verified = verified;
                    let (commit_result, lease_failure) = {
                        let commit =
                            store.commit_verified(&reference, &mut verified, expires_at, deadline);
                        tokio::pin!(commit);
                        let mut commit_renew_at = Instant::now()
                            .checked_add(self.config.renew_every)
                            .unwrap_or(deadline);
                        let mut renew_enabled = true;
                        let mut lease_failure = None;
                        let commit_result = loop {
                            tokio::select! {
                                biased;
                                result = &mut commit => break Some(result),
                                _ = sleep_until(deadline) => break None,
                                _ = sleep_until(commit_renew_at), if renew_enabled => {
                                    if let Err(error) = self.renew_owned::<S::Error>(&lease, deadline).await {
                                        lease_failure = Some(error);
                                        renew_enabled = false;
                                    } else {
                                        commit_renew_at = Instant::now()
                                            .checked_add(self.config.renew_every)
                                            .unwrap_or(deadline);
                                    }
                                }
                            }
                        };
                        (commit_result, lease_failure)
                    };
                    match commit_result {
                        None => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::CommitUnknown);
                        }
                        Some(Err(error)) => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::Commit(error));
                        }
                        Some(Ok(())) => {
                            if let Some(error) = lease_failure {
                                self.release(&lease, deadline).await;
                                return Err(error);
                            }
                        }
                    }
                    if let Err(error) = self.renew_owned::<S::Error>(&lease, deadline).await {
                        self.release(&lease, deadline).await;
                        return Err(error);
                    }
                    match self
                        .coordinator
                        .publish(
                            &lease,
                            &coordination_key,
                            crate::Hit {
                                value: Bytes::from(payload),
                                expires_at,
                            },
                            deadline,
                        )
                        .await
                    {
                        Ok(PublishStatus::Published) => {
                            return Ok(Some(VerifiedObject {
                                verified,
                                expires_at,
                            }));
                        }
                        Ok(PublishStatus::Lost) => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::LostOwnership);
                        }
                        Err(error) => {
                            self.release(&lease, deadline).await;
                            return Err(ReferenceError::Coordination(error));
                        }
                    }
                }
                Acquire::Uncoordinated => return Err(ReferenceError::Uncoordinated),
            }
        }
        Err(ReferenceError::Busy)
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_transfer<S, V>(
        &self,
        store: &S,
        key: &[u8],
        version: &[u8],
        stage_bytes: usize,
        expected_len: u64,
        reader: S::Reader,
        verifier: V,
        lease: &<CacheCoordinator<B> as FillCoordinator>::Lease,
        deadline: Instant,
    ) -> Result<Verified<AdmittedStage<S::Stage>>, ReferenceError<S::Error>>
    where
        S: ReferenceStore,
        V: Verifier,
    {
        let reservation = self
            .stage_budget
            .try_admit_bytes(stage_bytes)
            .ok_or(ReferenceError::StageCapacity)?;
        let stage = timeout_at(
            deadline,
            store.create_stage(key, version, expected_len, deadline),
        )
        .await
        .map_err(|_| ReferenceError::Deadline)?
        .map_err(ReferenceError::Store)?;
        let admitted = AdmittedStage::new(stage, reservation);
        let transfer = verify_to_stage(
            reader,
            admitted,
            verifier,
            expected_len,
            self.config.max_object_bytes,
            deadline,
        );
        tokio::pin!(transfer);
        let mut renew_at = Instant::now()
            .checked_add(self.config.renew_every)
            .unwrap_or(deadline);
        loop {
            tokio::select! {
                biased;
                result = &mut transfer => return result.map_err(ReferenceError::Verify),
                _ = sleep_until(deadline) => return Err(ReferenceError::Verify(VerifyError::Deadline)),
                _ = sleep_until(renew_at) => {
                    match self.renew_owned(lease, deadline).await {
                        Ok(()) => {
                            renew_at = Instant::now()
                                .checked_add(self.config.renew_every)
                                .unwrap_or(deadline);
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_published<S, V>(
        &self,
        store: &S,
        key: &[u8],
        version: &[u8],
        stage_bytes: usize,
        expected_len: u64,
        payload: Bytes,
        expires_at: Instant,
        deadline: Instant,
        verifier: &mut impl FnMut() -> V,
    ) -> Result<VerifiedObject<S::Stage>, ReferenceError<S::Error>>
    where
        S: ReferenceStore,
        V: Verifier,
    {
        let encoded = payload
            .strip_prefix(REFERENCE_TAG)
            .ok_or(ReferenceError::InvalidReference)?;
        let reference = store
            .decode_reference(encoded)
            .map_err(ReferenceError::Store)?;
        if !store
            .validate_reference(&reference, key, version)
            .map_err(ReferenceError::Store)?
        {
            return Err(ReferenceError::InvalidReference);
        }
        let reservation = self
            .stage_budget
            .try_admit_bytes(stage_bytes)
            .ok_or(ReferenceError::StageCapacity)?;
        let stage = timeout_at(
            deadline,
            store.create_stage(key, version, expected_len, deadline),
        )
        .await
        .map_err(|_| ReferenceError::Deadline)?
        .map_err(ReferenceError::Store)?;
        let admitted = AdmittedStage::new(stage, reservation);
        let reader = timeout_at(deadline, store.open_reference(&reference, deadline))
            .await
            .map_err(|_| ReferenceError::Deadline)?
            .map_err(ReferenceError::Store)?;
        let verified = verify_to_stage(
            reader,
            admitted,
            verifier(),
            expected_len,
            self.config.max_object_bytes,
            deadline,
        )
        .await
        .map_err(ReferenceError::Verify)?;
        if expires_at <= Instant::now() {
            return Err(ReferenceError::Expired);
        }
        Ok(VerifiedObject {
            verified,
            expires_at,
        })
    }

    async fn release(
        &self,
        lease: &<CacheCoordinator<B> as FillCoordinator>::Lease,
        deadline: Instant,
    ) {
        let _ = self.coordinator.release(lease, deadline).await;
    }

    async fn renew_owned<E>(
        &self,
        lease: &<CacheCoordinator<B> as FillCoordinator>::Lease,
        deadline: Instant,
    ) -> Result<(), ReferenceError<E>> {
        match self
            .coordinator
            .renew(lease, deadline)
            .await
            .map_err(ReferenceError::Coordination)?
        {
            LeaseStatus::Owned => Ok(()),
            LeaseStatus::Lost => Err(ReferenceError::LostOwnership),
        }
    }
}

fn reference_stage_bytes(expected: u64, maximum: u64) -> Option<usize> {
    if expected <= INLINE_LIMIT || expected > maximum {
        return None;
    }
    usize::try_from(expected).ok()
}

fn reference_payload_fits(encoded_len: usize) -> bool {
    encoded_len <= MAX_VALUE_BYTES - REFERENCE_TAG.len()
}

fn reference_namespace(namespace: &str) -> String {
    let digest = Sha256::digest(namespace.as_bytes());
    let mut result = String::with_capacity("mesh-reference-v1/".len() + digest.len() * 2);
    result.push_str("mesh-reference-v1/");
    for byte in digest {
        use fmt::Write as _;
        write!(&mut result, "{byte:02x}").expect("writing to String cannot fail");
    }
    result
}

fn reference_key<E>(key: &[u8], version: &[u8]) -> Result<Vec<u8>, ReferenceError<E>> {
    let capacity = 1usize
        .checked_add(8)
        .and_then(|size| size.checked_add(key.len()))
        .and_then(|size| size.checked_add(8))
        .and_then(|size| size.checked_add(version.len()))
        .ok_or(ReferenceError::IdentityTooLarge)?;
    let mut result = Vec::new();
    result
        .try_reserve_exact(capacity)
        .map_err(|_| ReferenceError::Capacity)?;
    result.extend_from_slice(b"\x01");
    result.extend_from_slice(&(key.len() as u64).to_be_bytes());
    result.extend_from_slice(key);
    result.extend_from_slice(&(version.len() as u64).to_be_bytes());
    result.extend_from_slice(version);
    Ok(result)
}
