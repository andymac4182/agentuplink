#![doc = include_str!("../README.md")]

//! Bounded, namespaced coordination primitives for cross-process work.
//!
//! [`LeaseBackend`] implementations must apply every owner mutation atomically
//! against both the token and the generation. Backends return an explicit
//! certainty for failures so callers can distinguish a request that did not
//! apply from one whose outcome is unknown.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use uuid::Uuid;

pub mod memory;
pub mod singleflight;

pub use memory::{InMemoryBackend, InMemoryBackendInitError};
pub use singleflight::{
    Singleflight, SingleflightConfig, SingleflightConfigError, SingleflightError,
    SingleflightResult,
};

/// Smallest accepted lease or publication lifetime.
pub const MIN_TTL: Duration = Duration::from_millis(1);
/// Largest accepted lease or publication lifetime.
pub const MAX_TTL: Duration = Duration::from_secs(30);
/// Largest publication payload accepted by implementations.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;
/// Maximum byte length of a public namespace.
pub const MAX_NAMESPACE_BYTES: usize = 128;
/// Maximum byte length of a public name.
pub const MAX_NAME_BYTES: usize = 512;

const INTERNAL_NAMESPACE: &str = "__mesh_coordination_internal_v1";

/// An asynchronous backend operation. The future owns any command data that
/// must outlive the call and reports uncertain transport outcomes explicitly.
pub type BackendFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, BackendError>> + Send + 'a>>;

/// A tenant-scoped name. The namespace is part of the storage identity, so
/// callers must include their tenant or other isolation boundary in it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct LeaseKey {
    namespace: Arc<str>,
    name: Arc<str>,
    internal: bool,
}

impl LeaseKey {
    /// Creates a public key after checking its size, characters, and reserved
    /// internal namespace.
    pub fn new(namespace: impl AsRef<str>, name: impl AsRef<str>) -> Result<Self, LeaseKeyError> {
        let namespace = namespace.as_ref();
        let name = name.as_ref();

        if namespace.is_empty() {
            return Err(LeaseKeyError::EmptyNamespace);
        }
        if name.is_empty() {
            return Err(LeaseKeyError::EmptyName);
        }
        if namespace.len() > MAX_NAMESPACE_BYTES {
            return Err(LeaseKeyError::NamespaceTooLong);
        }
        if name.len() > MAX_NAME_BYTES {
            return Err(LeaseKeyError::NameTooLong);
        }
        if namespace.starts_with(INTERNAL_NAMESPACE) {
            return Err(LeaseKeyError::ReservedNamespace);
        }
        if !valid_segment(namespace) {
            return Err(LeaseKeyError::InvalidNamespaceCharacter);
        }
        if !valid_segment(name) {
            return Err(LeaseKeyError::InvalidNameCharacter);
        }

        Ok(Self {
            namespace: Arc::from(namespace),
            name: Arc::from(name),
            internal: false,
        })
    }

    /// Returns the tenant or isolation namespace.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Returns the application-defined object name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns true only for crate-generated coordination keys.
    ///
    /// Redis backends use this to allow the longer, length-prefixed
    /// advertisement name without making that namespace available to callers.
    pub fn is_internal(&self) -> bool {
        self.internal
    }

    fn for_holder_advertisement(object: &Self, holder: LeaseToken) -> Self {
        let name = format!(
            "{}:{}:{}:{}:{}",
            object.namespace.len(),
            object.namespace,
            object.name.len(),
            object.name,
            holder.as_uuid()
        );
        // Public key bounds keep this internal encoding below 700 bytes. The
        // reserved namespace prevents caller collisions.
        Self {
            namespace: Arc::from(INTERNAL_NAMESPACE),
            name: Arc::from(name),
            internal: true,
        }
    }
}

fn valid_segment(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/'))
}

/// Failure while constructing a public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseKeyError {
    EmptyNamespace,
    EmptyName,
    NamespaceTooLong,
    NameTooLong,
    ReservedNamespace,
    InvalidNamespaceCharacter,
    InvalidNameCharacter,
}

impl fmt::Display for LeaseKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::EmptyNamespace => "lease key namespace is empty",
            Self::EmptyName => "lease key name is empty",
            Self::NamespaceTooLong => "lease key namespace exceeds its byte limit",
            Self::NameTooLong => "lease key name exceeds its byte limit",
            Self::ReservedNamespace => "lease key namespace is reserved",
            Self::InvalidNamespaceCharacter => "lease key namespace contains an invalid character",
            Self::InvalidNameCharacter => "lease key name contains an invalid character",
        })
    }
}

impl Error for LeaseKeyError {}

/// Random per-acquisition owner identity.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(transparent)]
pub struct LeaseToken(Uuid);

impl LeaseToken {
    /// Creates a new UUID v4 owner token.
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Creates a token from a UUID value read from trusted backend state.
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Returns the underlying UUID.
    pub const fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl Default for LeaseToken {
    fn default() -> Self {
        Self::new()
    }
}

/// A successfully acquired fenced lease.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lease {
    /// Namespaced object protected by this lease.
    pub key: LeaseKey,
    /// Random identity of this acquisition.
    pub token: LeaseToken,
    /// Monotonic fencing generation, greater than zero.
    pub generation: u64,
}

impl Lease {
    /// Returns the leased key.
    pub fn key(&self) -> &LeaseKey {
        &self.key
    }

    /// Returns the owner token.
    pub const fn token(&self) -> LeaseToken {
        self.token
    }

    /// Returns the fencing generation.
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

/// Result of an atomic lease acquisition attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcquireOutcome {
    /// This caller owns the lease until its expiry or an explicit release.
    Acquired(Lease),
    /// Another owner currently holds the lease.
    Busy(HolderAdvertisement),
}

/// A mutation was applied, or the supplied fencing identity is no longer the
/// current owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MutationOutcome {
    Applied,
    NotOwner,
}

/// Current owner information with its remaining expiry interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HolderAdvertisement {
    pub token: LeaseToken,
    pub generation: u64,
    pub expires_in: Duration,
}

/// Result bytes published by a completed cross-process operation.
#[derive(Clone, Eq, PartialEq)]
pub enum PublishedOutcome {
    Success(Bytes),
    Failure(Bytes),
}

impl PublishedOutcome {
    /// Returns the payload regardless of whether the origin succeeded.
    pub fn payload(&self) -> &Bytes {
        match self {
            Self::Success(payload) | Self::Failure(payload) => payload,
        }
    }
}

impl fmt::Debug for PublishedOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success(payload) => formatter
                .debug_struct("Success")
                .field("payload_len", &payload.len())
                .finish(),
            Self::Failure(payload) => formatter
                .debug_struct("Failure")
                .field("payload_len", &payload.len())
                .finish(),
        }
    }
}

/// Published operation result with its independent expiry interval.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedValue {
    pub token: LeaseToken,
    pub generation: u64,
    pub outcome: PublishedOutcome,
    pub expires_in: Duration,
}

/// Backend operation associated with a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendOperation {
    Acquire,
    Renew,
    Publish,
    Complete,
    ReadHolder,
    ReadPublished,
    Release,
}

/// Whether a failed request definitely did not apply or may have applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationCertainty {
    NotApplied,
    Unknown,
}

/// Stable category of backend failure, with no payload or credential text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendErrorKind {
    InvalidTtl,
    InvalidKey,
    Capacity,
    GenerationExhausted,
    Unavailable,
    CorruptRecord,
    OversizedValue,
}

/// Explicit backend failure and its application certainty.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackendError {
    pub operation: BackendOperation,
    pub certainty: OperationCertainty,
    pub kind: BackendErrorKind,
}

impl BackendError {
    pub const fn new(
        operation: BackendOperation,
        certainty: OperationCertainty,
        kind: BackendErrorKind,
    ) -> Self {
        Self {
            operation,
            certainty,
            kind,
        }
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "coordination backend {:?} failed ({:?}, {:?})",
            self.operation, self.kind, self.certainty
        )
    }
}

impl Error for BackendError {}

/// Atomic storage operations needed by renewable leases and singleflight.
///
/// Implementations must compare both token and generation for renew, publish,
/// complete, and release. A `Complete` operation publishes its result and
/// removes the active holder in one atomic backend operation. Publications
/// outlive owner release until their independent TTL expires.
pub trait LeaseBackend: Send + Sync {
    fn acquire<'a>(
        &'a self,
        key: &'a LeaseKey,
        token: LeaseToken,
        ttl: Duration,
    ) -> BackendFuture<'a, AcquireOutcome>;

    fn renew<'a>(&'a self, lease: &'a Lease, ttl: Duration) -> BackendFuture<'a, MutationOutcome>;

    fn publish<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome>;

    fn complete<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome>;

    fn holder_advertisement<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<HolderAdvertisement>>;

    fn read_published<'a>(&'a self, key: &'a LeaseKey)
    -> BackendFuture<'a, Option<PublishedValue>>;

    fn release<'a>(&'a self, lease: &'a Lease) -> BackendFuture<'a, MutationOutcome>;
}

/// A holder's renewable advertisement for one object. Each `(object, holder)`
/// pair maps to a private backend key, separate from the singleflight fill key.
pub struct HolderAdvertisements<B: LeaseBackend + ?Sized> {
    backend: Arc<B>,
}

// Cloning the handle shares one backend, including a dynamic backend.
impl<B: LeaseBackend + ?Sized> Clone for HolderAdvertisements<B> {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.backend))
    }
}

impl<B: LeaseBackend + ?Sized> HolderAdvertisements<B> {
    pub fn new(backend: Arc<B>) -> Self {
        Self { backend }
    }

    /// Creates an expiring advertisement for this holder, or reports the
    /// holder's already-active advertisement.
    pub async fn advertise(
        &self,
        object: &LeaseKey,
        holder: LeaseToken,
        ttl: Duration,
    ) -> Result<AdvertisementAcquireOutcome, BackendError> {
        if object.internal {
            return Err(invalid_key_error(BackendOperation::Acquire));
        }
        let key = LeaseKey::for_holder_advertisement(object, holder);
        match self.backend.acquire(&key, LeaseToken::new(), ttl).await? {
            AcquireOutcome::Acquired(lease) => Ok(AdvertisementAcquireOutcome::Created(lease)),
            AcquireOutcome::Busy(advertisement) => {
                Ok(AdvertisementAcquireOutcome::AlreadyActive(advertisement))
            }
        }
    }

    /// Reads one holder's current advertisement.
    pub async fn read(
        &self,
        object: &LeaseKey,
        holder: LeaseToken,
    ) -> Result<Option<HolderAdvertisement>, BackendError> {
        if object.internal {
            return Err(invalid_key_error(BackendOperation::ReadHolder));
        }
        let key = LeaseKey::for_holder_advertisement(object, holder);
        self.backend.holder_advertisement(&key).await
    }

    /// Renews an advertisement only while its token and generation still own
    /// the holder key.
    pub async fn renew(
        &self,
        lease: &Lease,
        ttl: Duration,
    ) -> Result<MutationOutcome, BackendError> {
        if !lease.key.internal {
            return Err(invalid_key_error(BackendOperation::Renew));
        }
        self.backend.renew(lease, ttl).await
    }

    /// Withdraws only this exact advertisement, preserving any replacement.
    pub async fn withdraw(&self, lease: &Lease) -> Result<MutationOutcome, BackendError> {
        if !lease.key.internal {
            return Err(invalid_key_error(BackendOperation::Release));
        }
        self.backend.release(lease).await
    }
}

fn invalid_key_error(operation: BackendOperation) -> BackendError {
    BackendError::new(
        operation,
        OperationCertainty::NotApplied,
        BackendErrorKind::InvalidKey,
    )
}

/// Result of trying to create an advertisement for an object-holder pair.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdvertisementAcquireOutcome {
    Created(Lease),
    AlreadyActive(HolderAdvertisement),
}

#[cfg(feature = "redis")]
pub mod redis;
