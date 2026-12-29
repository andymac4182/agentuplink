//! A bounded byte store with independent, immutable bucket snapshots.
//!
//! Choose a modest number of entries per bucket. Reads search one bucket,
//! most recent insert first. A write only copies pointers in its bucket.
//! Eviction is FIFO within the bucket. Hits never reorder the table.
use crate::admission::{Reservation, TierBudget};
use crate::store::{Hit, Observation, Store};
use arc_swap::ArcSwap;
use bytes::Bytes;
use std::{
    collections::hash_map::RandomState, fmt, future::Future, hash::BuildHasher, sync::Arc,
    time::Duration,
};
use tokio::time::Instant;

struct Row<C> {
    key: crate::key::ByteKey,
    hit: Hit,
    // This is zero-sized for the default store, keeping its row layout and
    // allocation cost unchanged. Admitted stores retain the owned charge for
    // as long as any snapshot still references the row.
    _charge: C,
}

impl<C> Row<C> {
    fn len(&self) -> usize {
        self.key.len() + self.hit.value.len()
    }
}

type Rows<C> = Vec<Arc<Row<C>>>;
struct Snapshot<C> {
    // Explicit mutations and removal of a row fence previous fills.
    // Promotions that only add rows can merge with other pending reads.
    version: u64,
    rows: Rows<C>,
}
impl<C> Default for Snapshot<C> {
    fn default() -> Self {
        Self {
            version: 0,
            rows: Vec::new(),
        }
    }
}
type Bucket<C> = ArcSwap<Snapshot<C>>;

/// Controls whether a memory store reserves shared tier capacity for rows.
///
/// This trait is public so the generic store type remains nameable, but it is
/// intended for the built-in [`NoAdmission`] and [`BudgetAdmission`] modes.
#[doc(hidden)]
pub trait AdmissionMode: Send + Sync {
    type Held: Send + Sync;
    type Error: std::error::Error + From<MemoryError> + Send + Sync + 'static;

    fn try_charge(&self, bytes: usize) -> Result<Self::Held, Self::Error>;
}

/// The default mode. Its row charge is zero-sized and performs no accounting.
#[derive(Clone, Copy, Debug, Default)]
#[doc(hidden)]
pub struct NoAdmission;

impl AdmissionMode for NoAdmission {
    type Held = ();
    type Error = MemoryError;

    fn try_charge(&self, _bytes: usize) -> Result<Self::Held, Self::Error> {
        Ok(())
    }
}

/// Opt-in shared tier accounting for [`MemoryStore`].
#[derive(Clone, Debug)]
pub struct BudgetAdmission(Arc<TierBudget>);

impl AdmissionMode for BudgetAdmission {
    type Held = Reservation;
    type Error = AdmittedMemoryError;

    fn try_charge(&self, bytes: usize) -> Result<Self::Held, Self::Error> {
        self.0.try_admit(bytes).ok_or(AdmittedMemoryError::Full)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryError {
    InvalidCapacity,
    TooLarge,
    InvalidExpiry,
}
impl fmt::Display for MemoryError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidCapacity => "cache capacities must be nonzero and fit in memory",
            Self::TooLarge => "cache key and value exceed the bucket byte limit",
            Self::InvalidExpiry => "cache TTL exceeds the monotonic clock range",
        })
    }
}
impl std::error::Error for MemoryError {}

/// A store using shared admission can reject a write even when its bucket
/// would have room. Keep this distinction out of the original store API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmittedMemoryError {
    Store(MemoryError),
    Full,
}

impl From<MemoryError> for AdmittedMemoryError {
    fn from(error: MemoryError) -> Self {
        Self::Store(error)
    }
}

impl fmt::Display for AdmittedMemoryError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => fmt::Display::fmt(error, out),
            Self::Full => out.write_str("shared cache admission capacity is exhausted"),
        }
    }
}

impl std::error::Error for AdmittedMemoryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Full => None,
        }
    }
}

/// Limits apply to published keys and values, independently of the entry
/// limit. Caller-held values, overlapping writes and metadata are additional.
/// Expired rows never match. They are reclaimed at the next write in that
/// bucket, with no background task or per-hit expiry queue.
pub struct MemoryStore<A: AdmissionMode = NoAdmission> {
    buckets: Box<[Bucket<A::Held>]>,
    hash: RandomState,
    entries: usize,
    bytes: usize,
    admission: A,
}

impl MemoryStore<NoAdmission> {
    /// The total payload limit is buckets times bytes_per_bucket.
    /// A key competes only with other keys hashing to the same bucket.
    pub fn new(
        buckets: usize,
        entries_per_bucket: usize,
        bytes_per_bucket: usize,
    ) -> Result<Self, MemoryError> {
        Self::with_mode(buckets, entries_per_bucket, bytes_per_bucket, NoAdmission)
    }
}

impl MemoryStore<BudgetAdmission> {
    /// Construct a memory store that shares global byte and entry admission
    /// with other stores using the same budget. Rows keep their reservation
    /// until the last immutable snapshot reference is dropped.
    pub fn with_admission(
        buckets: usize,
        entries_per_bucket: usize,
        bytes_per_bucket: usize,
        budget: Arc<TierBudget>,
    ) -> Result<Self, MemoryError> {
        Self::with_mode(
            buckets,
            entries_per_bucket,
            bytes_per_bucket,
            BudgetAdmission(budget),
        )
    }
}

impl<A: AdmissionMode> MemoryStore<A> {
    fn with_mode(
        buckets: usize,
        entries_per_bucket: usize,
        bytes_per_bucket: usize,
        admission: A,
    ) -> Result<Self, MemoryError> {
        if buckets == 0
            || entries_per_bucket == 0
            || bytes_per_bucket == 0
            || buckets.checked_mul(entries_per_bucket).is_none()
            || buckets.checked_mul(bytes_per_bucket).is_none()
        {
            return Err(MemoryError::InvalidCapacity);
        }
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(buckets)
            .map_err(|_| MemoryError::InvalidCapacity)?;
        let empty = Arc::new(Snapshot::default());
        slots.resize_with(buckets, || ArcSwap::from(empty.clone()));
        Ok(Self {
            buckets: slots.into_boxed_slice(),
            hash: RandomState::new(),
            entries: entries_per_bucket,
            bytes: bytes_per_bucket,
            admission,
        })
    }

    #[inline]
    fn bucket(&self, key: &[u8]) -> &Bucket<A::Held> {
        &self.buckets[self.hash.hash_one(key) as usize % self.buckets.len()]
    }

    fn find(rows: &Rows<A::Held>, key: &[u8]) -> Option<Hit> {
        let row = rows.iter().rev().find(|row| &*row.key == key)?;
        (row.hit.expires_at > Instant::now()).then(|| row.hit.clone())
    }

    /// A warmed hit clones only the immutable byte handle.
    #[inline]
    pub fn lookup(&self, key: &[u8]) -> Option<Hit> {
        Self::find(&self.bucket(key).load().rows, key)
    }

    /// Whether the store holds any records, including expired entries.
    /// Check only before sharing the store. Concurrent changes can race a scan.
    pub fn is_empty(&self) -> bool {
        self.buckets.iter().all(|b| b.load().rows.is_empty())
    }

    fn fits(&self, key: &[u8], value: &[u8]) -> bool {
        key.len()
            .checked_add(value.len())
            .is_some_and(|n| n <= self.bytes)
    }

    fn reserve_row(&self, key: &[u8], value_bytes: usize) -> Result<A::Held, A::Error> {
        let bytes = key
            .len()
            .checked_add(value_bytes)
            .ok_or(MemoryError::TooLarge)?;
        if let Ok(charge) = self.admission.try_charge(bytes) {
            return Ok(charge);
        }
        // Expired rows are lazily reclaimed on a write. Under a shared budget,
        // reclaim them before giving up so one stale row cannot permanently
        // block a later fill in this bucket.
        self.reclaim_expired(key);
        self.admission.try_charge(bytes)
    }

    fn reclaim_expired(&self, key: &[u8]) {
        self.bucket(key).rcu(|old| {
            let now = Instant::now();
            if old.rows.iter().all(|row| row.hit.expires_at > now) {
                return Arc::clone(old);
            }
            Arc::new(Snapshot {
                version: old.version.saturating_add(1),
                rows: old
                    .rows
                    .iter()
                    .filter(|row| row.hit.expires_at > now)
                    .cloned()
                    .collect(),
            })
        });
    }

    fn next(
        &self,
        old: &Snapshot<A::Held>,
        key: &[u8],
        add: Option<&Arc<Row<A::Held>>>,
        version: u64,
    ) -> Arc<Snapshot<A::Held>> {
        let prior_version = old.version;
        let old = &old.rows;
        // Select the newest suffix that fits. Share existing records across
        // the snapshot swap without retaining the old table in the new one.
        let now = Instant::now();
        let keep = self.entries - usize::from(add.is_some());
        let mut space = self.bytes - add.map_or(0, |r| r.len());
        // Removing the only row needs an empty snapshot, no pointer array.
        if add.is_none() && matches!(old.as_slice(), [row] if &*row.key == key) {
            return Arc::new(Snapshot {
                version,
                rows: Vec::new(),
            });
        }
        let mut rows = Vec::with_capacity(self.entries.min(old.len() + usize::from(add.is_some())));
        for row in old.iter().rev() {
            if rows.len() == keep {
                break;
            }
            if row.hit.expires_at <= now || &*row.key == key {
                continue;
            }
            let Some(left) = space.checked_sub(row.len()) else {
                break;
            };
            space = left;
            rows.push(Arc::clone(row));
        }
        // Dropping a row also drops the evidence that a concurrent fill
        // installed it. Fence older fills before that evidence disappears.
        let version = if version == prior_version && rows.len() != old.len() {
            version.saturating_add(1)
        } else {
            version
        };
        rows.reverse();
        if let Some(row) = add {
            rows.push(Arc::clone(row));
        }
        Arc::new(Snapshot { version, rows })
    }

    /// Invalidate even a missing key. Replacing the snapshot also retires
    /// the right of an earlier outstanding read to populate this bucket.
    pub fn remove(&self, key: &[u8]) {
        self.bucket(key)
            .rcu(|old| self.next(old, key, None, old.version.saturating_add(1)));
    }

    /// Read through a caller-supplied future. The future is polled only on
    /// a miss. Charge its elapsed time against the local maximum age.
    /// A concurrent update in this bucket can skip the fill. A read that
    /// started before an invalidation may return its observation to that
    /// caller, but cannot install it over the newer snapshot.
    pub async fn read_through<E>(
        &self,
        key: &[u8],
        max_age: Duration,
        load: impl Future<Output = Result<Option<Hit>, E>>,
    ) -> Result<Option<Hit>, E> {
        self.read_with(key, max_age, load, false).await
    }

    /// Like [Self::read_through], allowing a store to share already compact
    /// values. A store that may return views into bigger buffers is copied.
    pub async fn read_from<S: Store>(
        &self,
        key: &[u8],
        max_age: Duration,
        store: &S,
    ) -> Result<Option<Hit>, S::Error> {
        self.read_with(
            key,
            max_age,
            async { store.get(key).await },
            S::COMPACT_HITS,
        )
        .await
    }

    async fn read_with<E>(
        &self,
        key: &[u8],
        max_age: Duration,
        load: impl Future<Output = Result<Option<Hit>, E>>,
        compact: bool,
    ) -> Result<Option<Hit>, E> {
        let bucket = self.bucket(key);
        let (version, expired_row_present, started) = {
            let old = bucket.load();
            let started = Instant::now();
            let found = old.rows.iter().rev().find(|row| &*row.key == key);
            if let Some(row) = found
                && row.hit.expires_at > started
            {
                return Ok(Some(row.hit.clone()));
            }
            // The network wait must not pin the old bucket's payloads.
            (old.version, found.is_some(), started)
        };
        let Some(hit) = load.await? else {
            return Ok(None);
        };
        let now = Instant::now();
        if hit.expires_at <= now {
            return Ok(None);
        }
        let expires_at = started
            .checked_add(max_age)
            .map_or(hit.expires_at, |end| end.min(hit.expires_at));
        // On counter exhaustion keep serving reads without repopulating.
        // No snapshot or byte buffer survives the await on behalf of a miss.
        if expires_at > now && version != u64::MAX && self.fits(key, &hit.value) {
            // A miss still returns its observation when optional caching is
            // full. Admission is attempted before allocating the cached row.
            let Ok(charge) = self.reserve_row(key, hit.value.len()) else {
                return Ok(Some(hit));
            };
            // A row added during the wait supersedes the old observation,
            // even if its own TTL elapsed. A previously expired row may be
            // replaced here since removing or replacing it changes version.
            let superseded = |snapshot: &Snapshot<A::Held>| {
                snapshot.version != version
                    || (!expired_row_present
                        && snapshot.rows.iter().rev().any(|row| &*row.key == key))
            };
            let mut old = bucket.load();
            if superseded(&old) {
                return Ok(Some(hit));
            }
            let row = Arc::new(Row {
                key: key.into(),
                hit: Hit {
                    value: if compact {
                        hit.value.clone()
                    } else {
                        Bytes::copy_from_slice(&hit.value)
                    },
                    expires_at,
                },
                _charge: charge,
            });
            // A new value for this key takes precedence. If the bucket stays
            // busy, return the observation without spending unbounded CPU on
            // optional cache maintenance.
            for _ in 0..4 {
                let next = self.next(&old, key, Some(&row), version);
                let previous = bucket.compare_and_swap(&*old, next);
                if Arc::ptr_eq(&old, &previous) || superseded(&previous) {
                    break;
                }
                old = previous;
            }
        }
        Ok(Some(hit))
    }
}

impl<A: AdmissionMode> Store for MemoryStore<A> {
    type Error = A::Error;
    const COMPACT_HITS: bool = true;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        Ok(self.lookup(key))
    }
    async fn put(&self, key: &[u8], value: &[u8], ttl: Duration) -> Result<(), Self::Error> {
        if ttl < Duration::from_millis(1) {
            self.remove(key);
            return Ok(());
        }
        if !self.fits(key, value) {
            return Err(MemoryError::TooLarge.into());
        }
        let expires_at = Instant::now()
            .checked_add(ttl)
            .ok_or(MemoryError::InvalidExpiry)?;
        let charge = self.reserve_row(key, value.len())?;
        let row = Arc::new(Row {
            key: key.into(),
            hit: Hit {
                value: Bytes::copy_from_slice(value),
                expires_at,
            },
            _charge: charge,
        });
        self.bucket(key)
            .rcu(|old| self.next(old, key, Some(&row), old.version.saturating_add(1)));
        Ok(())
    }
    async fn invalidate(&self, key: &[u8]) -> Result<(), Self::Error> {
        self.remove(key);
        Ok(())
    }

    async fn invalidate_observed(
        &self,
        key: &[u8],
        observed: &Observation,
    ) -> Result<(), Self::Error> {
        let bucket = self.bucket(key);
        let old = bucket.load();
        let current = old.rows.iter().rev().find(|row| &*row.key == key);
        if current.is_some_and(|row| &row.hit == observed.hit()) {
            let next = self.next(&old, key, None, old.version.saturating_add(1));
            // Cleanup is optional. A conflicting write takes precedence.
            let _ = bucket.compare_and_swap(&*old, next);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::advance;

    const AGE: Duration = Duration::from_secs(5);

    #[test]
    fn default_row_charge_does_not_change_row_size() {
        #[allow(dead_code)]
        struct BeforeAdmission {
            key: crate::key::ByteKey,
            hit: Hit,
        }

        assert_eq!(
            std::mem::size_of::<Row<()>>(),
            std::mem::size_of::<BeforeAdmission>()
        );
    }

    fn observation(value: &'static [u8]) -> Result<Option<Hit>, ()> {
        Ok(Some(Hit {
            value: Bytes::from_static(value),
            expires_at: Instant::now() + AGE,
        }))
    }

    #[tokio::test(start_paused = true)]
    async fn empty_invalid_and_overflow_limits_reject_early() {
        for (b, n, sz) in [
            (0, 1, 1),
            (1, 0, 1),
            (1, 1, 0),
            (usize::MAX, 2, 1),
            (2, 1, usize::MAX),
            (usize::MAX, 1, 1),
        ] {
            assert!(matches!(
                MemoryStore::new(b, n, sz),
                Err(MemoryError::InvalidCapacity)
            ));
        }
        let store = MemoryStore::new(1, 2, 4).unwrap();
        store.put(b"key", b"x", AGE).await.unwrap();
        assert_eq!(
            store.put(b"key", b"xx", AGE).await,
            Err(MemoryError::TooLarge)
        );
        assert_eq!(
            store.put(b"key", b"y", Duration::MAX).await,
            Err(MemoryError::InvalidExpiry)
        );
        assert_eq!(store.lookup(b"key").unwrap().value.as_ref(), b"x");
        store
            .put(b"key", b"oversize", Duration::ZERO)
            .await
            .unwrap();
        assert!(store.lookup(b"key").is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn entry_and_byte_pressure_reclaim_expiry_and_keep_fifo_order() {
        let store = MemoryStore::new(1, 2, 6).unwrap();
        store.put(b"a", b"1", AGE).await.unwrap();
        store.put(b"b", b"2", AGE).await.unwrap();
        let held = store.lookup(b"a").unwrap();
        store.put(b"c", b"3", AGE).await.unwrap();
        assert!(store.lookup(b"a").is_none());
        assert_eq!(held.value.as_ref(), b"1");
        assert!(store.lookup(b"b").is_some());
        store.put(b"c", b"12345", AGE).await.unwrap();
        assert!(store.lookup(b"b").is_none());
        store.put(b"c", b"4", AGE).await.unwrap();
        store
            .put(b"d", b"5", Duration::from_millis(1))
            .await
            .unwrap();
        advance(Duration::from_millis(1)).await;
        store.put(b"e", b"678", AGE).await.unwrap();
        assert!(store.lookup(b"d").is_none());
        assert_eq!(store.lookup(b"c").unwrap().value.as_ref(), b"4");
        assert_eq!(store.lookup(b"e").unwrap().value.as_ref(), b"678");
    }

    #[tokio::test(start_paused = true)]
    async fn unrelated_promotions_do_not_cancel_one_another_in_one_bucket() {
        let local = MemoryStore::new(1, 4, 32).unwrap();
        local
            .read_through(b"a", AGE, async {
                local
                    .read_through(b"b", AGE, async { observation(b"2") })
                    .await?;
                observation(b"1")
            })
            .await
            .unwrap();
        assert_eq!(local.lookup(b"b").unwrap().value.as_ref(), b"2");
        assert_eq!(local.lookup(b"a").unwrap().value.as_ref(), b"1");
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_reads_cannot_replace_a_new_fill_write_or_invalidation() {
        let local = MemoryStore::new(1, 4, 32).unwrap();
        local
            .read_through(b"x", AGE, async {
                local
                    .read_through(b"x", AGE, async { observation(b"new") })
                    .await?;
                observation(b"late")
            })
            .await
            .unwrap();
        assert_eq!(local.lookup(b"x").unwrap().value.as_ref(), b"new");
        for remove in [true, false] {
            local.remove(b"x");
            local
                .read_through(b"x", AGE, async {
                    if remove {
                        local.remove(b"x");
                    } else {
                        local.put(b"x", b"written", AGE).await.unwrap();
                    }
                    observation(b"late")
                })
                .await
                .unwrap();
            assert_eq!(
                local.lookup(b"x").map(|h| h.value),
                (!remove).then_some(Bytes::from_static(b"written"))
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn late_fill_cannot_revive_a_superseded_value_after_expiry_or_eviction() {
        for evict in [false, true] {
            let local = MemoryStore::new(1, 1, 32).unwrap();
            let older = observation(b"old");
            let age = Duration::from_millis(1);
            let own = local
                .read_through(b"x", AGE, async {
                    local
                        .read_through(b"x", age, async { observation(b"new") })
                        .await?;
                    assert_eq!(local.lookup(b"x").unwrap().value.as_ref(), b"new");
                    if evict {
                        local
                            .read_through(b"y", AGE, async { observation(b"y") })
                            .await?;
                    } else {
                        advance(age).await;
                    }
                    assert!(local.lookup(b"x").is_none());
                    older
                })
                .await
                .unwrap()
                .unwrap();
            assert_eq!(own.value.as_ref(), b"old");
            assert!(local.lookup(b"x").is_none(), "late fill revived x");
            assert_eq!(local.lookup(b"y").is_some(), evict);
            // Unrelated fresh readers can still replace an expired row.
            local
                .read_through(b"x", AGE, async { observation(b"fresh") })
                .await
                .unwrap();
            assert_eq!(local.lookup(b"x").unwrap().value.as_ref(), b"fresh");
        }
    }

    #[tokio::test]
    async fn a_small_view_cannot_pin_the_original_slab() {
        let local = MemoryStore::new(1, 1, 8).unwrap();
        let large = Bytes::from(vec![0u8; 1024 * 1024]);
        let tiny = large.slice(500..501);
        let hit = local
            .read_through(b"k", AGE, async {
                Ok::<_, ()>(Some(Hit {
                    value: tiny,
                    expires_at: Instant::now() + AGE,
                }))
            })
            .await
            .unwrap()
            .unwrap();
        let kept = local.lookup(b"k").unwrap();
        assert_eq!(kept.value, hit.value);
        assert_ne!(kept.value.as_ptr(), hit.value.as_ptr());
    }
}
