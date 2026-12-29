//! Contracts shared by memory, Redis, and application-provided byte stores.
use bytes::Bytes;
use std::{future::Future, time::Duration};
use tokio::time::Instant;

/// A point-in-time observation. The expiry is an absolute local deadline.
/// An upper tier can shorten it, but must never restart its original TTL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub value: Bytes,
    pub expires_at: Instant,
}

/// A cache hit with any store-owned identity needed for conditional cleanup.
pub struct Observation {
    hit: Hit,
    #[cfg(feature = "disk")]
    pub(crate) identity: Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>,
}

impl Observation {
    /// The bytes and expiry visible to the reader.
    pub fn hit(&self) -> &Hit {
        &self.hit
    }

    /// Return the original hit to the caller.
    pub fn into_hit(self) -> Hit {
        self.hit
    }
}

impl From<Hit> for Observation {
    fn from(hit: Hit) -> Self {
        Self {
            hit,
            #[cfg(feature = "disk")]
            identity: None,
        }
    }
}

/// Storage for opaque, versioned binary keys. The caller owns the namespace
/// and the source of truth. Eviction may occur before the TTL.
///
/// A miss is distinct from an empty value and from a failed read. A zero
/// TTL or a TTL below one millisecond invalidates any previous value.
/// An error may follow a committed operation. Never retry a mutation solely
/// because its reply was lost. Implementations must bound retained bytes
/// and avoid returning a positive TTL for an already expired entry.
pub trait Store: Send + Sync {
    /// True only when every successful read owns a compact value that
    /// can be retained by another tier at its visible byte cost. Leave the
    /// default for sliced, pooled or otherwise oversized storage.
    const COMPACT_HITS: bool = false;
    type Error: std::error::Error + Send + Sync + 'static;
    fn get(&self, key: &[u8]) -> impl Future<Output = Result<Option<Hit>, Self::Error>> + Send;
    fn put(
        &self,
        key: &[u8],
        value: &[u8],
        ttl: Duration,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn invalidate(&self, key: &[u8]) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Read a value with the identity required for conditional cleanup.
    fn observe(
        &self,
        key: &[u8],
    ) -> impl Future<Output = Result<Option<Observation>, Self::Error>> + Send {
        async move { Ok(self.get(key).await?.map(Observation::from)) }
    }

    /// Remove a rejected read only if it still identifies the current row.
    ///
    /// Implementations must compare and remove atomically. Stores that cannot
    /// do so leave the row for normal eviction or a verified replacement.
    fn invalidate_observed(
        &self,
        _key: &[u8],
        _observed: &Observation,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }
}

impl<S: Store> Store for std::sync::Arc<S> {
    type Error = S::Error;
    const COMPACT_HITS: bool = S::COMPACT_HITS;
    fn get(&self, key: &[u8]) -> impl Future<Output = Result<Option<Hit>, Self::Error>> + Send {
        (**self).get(key)
    }
    fn put(
        &self,
        key: &[u8],
        value: &[u8],
        ttl: Duration,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        (**self).put(key, value, ttl)
    }
    fn invalidate(&self, key: &[u8]) -> impl Future<Output = Result<(), Self::Error>> + Send {
        (**self).invalidate(key)
    }
    fn observe(
        &self,
        key: &[u8],
    ) -> impl Future<Output = Result<Option<Observation>, Self::Error>> + Send {
        (**self).observe(key)
    }
    fn invalidate_observed(
        &self,
        key: &[u8],
        observed: &Observation,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        (**self).invalidate_observed(key, observed)
    }
}
