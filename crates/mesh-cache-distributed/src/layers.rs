//! Bounded local reads over any backing store.
//!
//! Writes go to the backing store first and evict the local observation
//! even on failure or cancellation. This is a local invalidation boundary.
//! Other processes may serve their old observation up to its capped age.
//! Use versioned keys or broadcast invalidations for mutable data. Never use
//! this cache as proof of current ownership or of a successful operation.
use crate::{Hit, MemoryStore, Store};
use mesh_cache::{
    budget,
    flights::{Flights, start_index},
    memory::{AdmissionMode, NoAdmission},
    turn::KeyTurn,
};
use std::{
    fmt,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::time::{Instant, timeout_at};

/// Fixed limits for a cache instance. Each key contributes at most one
/// backend read for callers that joined the same current observation.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Power of two, at least eight. Each key probes at most eight slots.
    pub slots: usize,
    /// Bound key copies made on misses.
    pub max_key_bytes: usize,
    /// Bound all readers that have missed L1, including followers.
    pub max_readers: usize,
    /// Upper bound for a key across all generations, including cancelled
    /// or invalidated reads still held by a caller. Hash collisions share
    /// a counter, so unrelated keys can occasionally encounter Busy too.
    pub max_per_key: usize,
    /// Local lifetime measured from the beginning of a successful read.
    pub max_age: Duration,
    /// Includes the wait behind an in-flight request.
    pub timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            slots: 1024,
            max_key_bytes: 4096,
            max_readers: 2048,
            max_per_key: 128,
            max_age: Duration::from_millis(100),
            timeout: Duration::from_secs(2),
        }
    }
}

#[derive(Debug)]
pub enum Error<E> {
    InvalidLimits,
    LocalNotEmpty,
    KeyTooLarge,
    Busy,
    /// A timed-out write may have reached the store.
    Timeout,
    Backend(Arc<E>),
}
impl<E: fmt::Display> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalNotEmpty => f.write_str("local cache already contains records"),
            Self::InvalidLimits => f.write_str("invalid layered cache limits"),
            Self::KeyTooLarge => f.write_str("cache key exceeds the admission limit"),
            Self::Busy => f.write_str("cache miss capacity exhausted"),
            Self::Timeout => f.write_str("cache deadline elapsed"),
            Self::Backend(e) => fmt::Display::fmt(e, f),
        }
    }
}
impl<E: std::error::Error + 'static> std::error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Self::Backend(e) = self {
            Some(&**e)
        } else {
            None
        }
    }
}

// Only the per-key turn can publish. A solitary leader does not have
// to queue, allocate a wait list or wake itself when it completes.
struct InFlight<E> {
    turn: KeyTurn,
    result: OnceLock<Result<Option<Hit>, Arc<E>>>,
}
impl<E> Default for InFlight<E> {
    fn default() -> Self {
        Self {
            turn: KeyTurn::default(),
            result: OnceLock::new(),
        }
    }
}

struct Admission<'a>(&'a AtomicUsize);
impl<'a> Admission<'a> {
    fn try_take(counter: &'a AtomicUsize, limit: usize) -> Option<Self> {
        budget::try_reserve(counter, 1, limit).ok()?;
        Some(Self(counter))
    }
}
impl Drop for Admission<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// One memory tier over a pluggable second tier. The per-key turn
/// parks followers only during a miss. Hot reads do not enter that path.
/// Coalescing is best effort during invalidation and flight retirement.
pub struct Layered<S: Store, A: AdmissionMode = NoAdmission> {
    local: MemoryStore<A>,
    backing: S,
    limits: Limits,
    readers: AtomicUsize,
    by_key: Box<[AtomicUsize]>,
    flights: Flights<mesh_cache::key::ByteKey, InFlight<S::Error>>,
}

struct Evict<'a, S: Store, A: AdmissionMode>(&'a Layered<S, A>, &'a [u8]);
impl<S: Store, A: AdmissionMode> Drop for Evict<'_, S, A> {
    fn drop(&mut self) {
        self.0.invalidate_local(self.1);
    }
}

impl<S: Store, A: AdmissionMode> Layered<S, A> {
    /// Start with an empty local store dedicated to this backing namespace.
    pub fn new(local: MemoryStore<A>, backing: S, limits: Limits) -> Result<Self, Error<S::Error>> {
        if !limits.slots.is_power_of_two()
            || !(8..=1 << 20).contains(&limits.slots)
            || limits.max_key_bytes == 0
            || limits.max_readers == 0
            || limits.max_per_key == 0
            || limits.timeout.is_zero()
            || Instant::now().checked_add(limits.timeout).is_none()
        {
            return Err(Error::InvalidLimits);
        }
        if !local.is_empty() {
            return Err(Error::LocalNotEmpty);
        }
        Ok(Self {
            local,
            backing,
            limits,
            readers: AtomicUsize::new(0),
            by_key: (0..limits.slots).map(|_| AtomicUsize::new(0)).collect(),
            flights: Flights::new(limits.slots),
        })
    }

    /// Consume an application-provided invalidation for just this process.
    /// Old observations can finish for their existing callers but cannot
    /// serve a later caller or install over this invalidation.
    pub fn invalidate_local(&self, key: &[u8]) {
        self.local.remove(key);
        self.flights.forget(key);
    }

    fn deadline(&self, key: &[u8]) -> Result<Instant, Error<S::Error>> {
        if key.len() > self.limits.max_key_bytes {
            return Err(Error::KeyTooLarge);
        }
        Instant::now()
            .checked_add(self.limits.timeout)
            .ok_or(Error::InvalidLimits)
    }

    async fn mutate(
        &self,
        key: &[u8],
        op: impl Future<Output = Result<(), S::Error>> + Send,
    ) -> Result<(), Error<S::Error>> {
        let deadline = self.deadline(key)?;
        let _evict = Evict(self, key);
        timeout_at(deadline, op)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|e| Error::Backend(Arc::new(e)))
    }
}

impl<S: Store, A: AdmissionMode> Store for Layered<S, A> {
    type Error = Error<S::Error>;
    const COMPACT_HITS: bool = S::COMPACT_HITS;
    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        if key.len() > self.limits.max_key_bytes {
            return Err(Error::KeyTooLarge);
        }
        if let Some(hit) = self.local.lookup(key) {
            return Ok(Some(hit));
        }
        let deadline = self.deadline(key)?;
        let start = start_index(key);
        // Charge the key before global admission. Invalidation, turnover of
        // the result cell, and probe collisions must not reset its budget.
        let _reader = Admission::try_take(
            &self.by_key[start & (self.by_key.len() - 1)],
            self.limits.max_per_key,
        )
        .ok_or(Error::Busy)?;
        let _global =
            Admission::try_take(&self.readers, self.limits.max_readers).ok_or(Error::Busy)?;
        let mut flight = self.flights.join_bytes_at(key, start).ok_or(Error::Busy)?;
        let state = flight.state();
        let observed = timeout_at(deadline, async {
            if let Some(result) = state.result.get() {
                return Ok(result);
            }
            let held = match state.turn.try_lock() {
                Some(held) => Some(held),
                None => state.turn.lock().await,
            };
            // A predecessor can finish after our first check but before
            // queue registration. A closed turn always has a result.
            if let Some(result) = state.result.get() {
                // We may have taken a free turn after another reader
                // published. Release everyone who queued in that interval.
                if let Some(held) = held {
                    held.finish(|| true, || {});
                }
                return Ok(result);
            }
            let held = held.expect("a retired turn always published its result");
            // Tokio polls the inner future before the timer. A delayed
            // follower can take over when a leader is cancelled.
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let mut result = self
                .local
                .read_from(key, self.limits.max_age, &self.backing)
                .await
                .map_err(Arc::new);
            // Detach before publication. A parked follower can retain its
            // own observation but cannot admit later readers to that result.
            flight.retire();
            if !S::COMPACT_HITS
                && let Ok(Some(hit)) = &mut result
                && flight.has_other_holders()
            {
                // A parked follower can outlive the local row. Do not keep
                // the entire backing slab in its result. Share the compact
                // local bytes if still available, keeping the source expiry.
                hit.value = match self.local.lookup(key) {
                    Some(local) if local.value == hit.value => local.value,
                    _ => hit.value.to_vec().into(),
                };
            }
            let observed = state.result.get_or_init(|| result);
            held.finish(|| true, || {});
            Ok(observed)
        })
        .await
        .map_err(|_| Error::Timeout)??;
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::Timeout);
        }
        match observed {
            Ok(Some(hit)) if hit.expires_at <= now => Ok(None),
            // A Redis value that could not be promoted may have just one
            // owner. Its first Bytes clone allocates a sharing header.
            // The byte handle is only a hint. Require exclusive access to
            // the retired flight before moving out its completed result.
            Ok(Some(hit)) if hit.value.is_unique() => {
                let result = match flight.try_state_mut() {
                    Some(state) => state.result.take(),
                    None => flight.state().result.get().cloned(),
                };
                result
                    .expect("already observed a published hit")
                    .map_err(Error::Backend)
            }
            Ok(hit) => Ok(hit.clone()),
            Err(error) => Err(Error::Backend(error.clone())),
        }
    }

    async fn put(&self, key: &[u8], value: &[u8], ttl: Duration) -> Result<(), Self::Error> {
        self.mutate(key, async { self.backing.put(key, value, ttl).await })
            .await
    }
    async fn invalidate(&self, key: &[u8]) -> Result<(), Self::Error> {
        self.mutate(key, async { self.backing.invalidate(key).await })
            .await
    }
}
