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
}
