//! Bounded peer-wide and global admission budgets.
//!
//! A caller owns one [`AdmissionBudgetDirectory`] for one trust domain. Each
//! live peer gets a fixed set of counters; the directory only retains weak
//! peer references and reclaims dead entries before refusing a new one. The
//! directory limit bounds that index. Reservations are RAII values, so a
//! dropped setup future rolls back any partial reservation synchronously.

use std::{
    collections::HashMap,
    fmt,
    hash::{BuildHasher, Hash, RandomState},
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicUsize, Ordering},
    },
};

use arc_swap::ArcSwap;
use mesh_http::{BodyBudget, BodyDirection, LimitExceeded, SharedByteBudget, SharedByteLimit};
use thiserror::Error;
use tokio::{
    sync::Notify,
    time::{Instant, sleep_until},
};

use crate::admission_model::{next_used, try_reserve_pair};

/// A bounded resource accounted at both peer and global scope.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AdmissionResource {
    /// A connection, including its handshake, live period, drain and replacement.
    Connections,
    /// A dispatched or opening request stream.
    ActiveStreams,
    /// Work waiting for a connection or stream admission decision.
    QueuedWork,
    /// Bytes retained by transport body buffers.
    ChargedBytes,
}

impl AdmissionResource {
    const ALL: [Self; 4] = [
        Self::Connections,
        Self::ActiveStreams,
        Self::QueuedWork,
        Self::ChargedBytes,
    ];

    const fn index(self) -> usize {
        match self {
            Self::Connections => 0,
            Self::ActiveStreams => 1,
            Self::QueuedWork => 2,
            Self::ChargedBytes => 3,
        }
    }
}

/// The configured scope that refused a resource reservation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AdmissionScope {
    /// The budget for one caller-selected peer identity.
    Peer,
    /// The budget shared by every peer in one directory.
    Global,
}

/// Fixed limits for the four resource classes in one scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionLimits {
    /// Maximum handshaking, live, draining and replacement connections.
    pub connections: usize,
    /// Maximum active or opening request streams.
    pub active_streams: usize,
    /// Maximum admitted operations waiting for connection or stream capacity.
    pub queued_work: usize,
    /// Maximum bytes retained by shared peer body buffers.
    pub charged_bytes: usize,
}

impl AdmissionLimits {
    /// Construct all four limits.
    #[must_use]
    pub const fn new(
        connections: usize,
        active_streams: usize,
        queued_work: usize,
        charged_bytes: usize,
    ) -> Self {
        Self {
            connections,
            active_streams,
            queued_work,
            charged_bytes,
        }
    }

    const fn for_resource(self, resource: AdmissionResource) -> usize {
        match resource {
            AdmissionResource::Connections => self.connections,
            AdmissionResource::ActiveStreams => self.active_streams,
            AdmissionResource::QueuedWork => self.queued_work,
            AdmissionResource::ChargedBytes => self.charged_bytes,
        }
    }

    const fn is_valid(self) -> bool {
        self.connections != 0
            && self.active_streams != 0
            && self.queued_work != 0
            && self.charged_bytes != 0
    }
}

/// One current or high-water usage sample for a resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceUsage {
    /// Resource units currently reserved.
    pub used: usize,
    /// Greatest scoped counter use observed since this scope was created. A
    /// first-scope step rolled back after the other scope refuses may still
    /// contribute to peer high-water.
    pub high_water: usize,
    /// Times this counter refused a reservation, including bounded wait attempts.
    pub limit_hits: usize,
    /// Configured hard limit.
    pub maximum: usize,
}

/// The four usage samples for one admission scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScopeUsage {
    /// Connection usage.
    pub connections: ResourceUsage,
    /// Active stream usage.
    pub active_streams: ResourceUsage,
    /// Queued work usage.
    pub queued_work: ResourceUsage,
    /// Retained body bytes.
    pub charged_bytes: ResourceUsage,
}

/// Peer and global usage sampled independently.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionUsage {
    /// Usage for this peer key.
    pub peer: ScopeUsage,
    /// Usage shared by the directory.
    pub global: ScopeUsage,
}

/// A caller-visible admission failure.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum AdmissionError {
    /// At least one configured limit was zero or the peer index had no slots.
    #[error("peer admission limits are invalid")]
    InvalidLimits,
    /// A zero-sized reservation is not meaningful.
    #[error("zero-sized {resource:?} admission reservation")]
    InvalidAmount {
        /// Resource requested.
        resource: AdmissionResource,
    },
    /// A peer or global capacity was already exhausted on an immediate path.
    #[error("{scope:?} {resource:?} admission exhausted: requested {observed}, maximum {maximum}")]
    BudgetExceeded {
        /// Resource requested.
        resource: AdmissionResource,
        /// Scope that refused the request.
        scope: AdmissionScope,
        /// Current use plus the requested amount, saturated on overflow.
        observed: usize,
        /// Configured limit at the refusing scope.
        maximum: usize,
    },
    /// The resource remained unavailable until the supplied absolute deadline.
    #[error("{scope:?} {resource:?} admission remained exhausted until the caller deadline")]
    Deadline {
        /// Resource requested.
        resource: AdmissionResource,
        /// Scope that remained exhausted.
        scope: AdmissionScope,
    },
    /// The caller's absolute deadline had already elapsed before admission.
    #[error("caller deadline elapsed before {resource:?} admission")]
    DeadlinePassed {
        /// Resource requested.
        resource: AdmissionResource,
    },
    /// Every retained peer entry is live and the bounded directory is full.
    #[error("peer admission directory is full: maximum {maximum} live peers")]
    DirectoryFull {
        /// Maximum number of live peer identities indexed by the directory.
        maximum: usize,
    },
    /// A pre-authentication global reservation came from another directory.
    #[error("global admission reservation does not belong to this peer budget")]
    ReservationMismatch {
        /// Resource represented by the reservation.
        resource: AdmissionResource,
    },
}

struct Counter {
    used: AtomicUsize,
    high_water: AtomicUsize,
    limit_hits: AtomicUsize,
    maximum: usize,
    // Most peers never block. Allocate the wait list only on contention,
    // then retain it until this scope is dropped.
    changed: OnceLock<Box<Notify>>,
}

impl Counter {
    fn new(maximum: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            limit_hits: AtomicUsize::new(0),
            maximum,
            changed: OnceLock::new(),
        }
    }

    fn exceeded(
        &self,
        resource: AdmissionResource,
        scope: AdmissionScope,
        observed: usize,
    ) -> AdmissionError {
        let _ = self
            .limit_hits
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                count.checked_add(1)
            });
        AdmissionError::BudgetExceeded {
            resource,
            scope,
            observed,
            maximum: self.maximum,
        }
    }

    fn reserve(
        &self,
        amount: usize,
        resource: AdmissionResource,
        scope: AdmissionScope,
    ) -> Result<(), AdmissionError> {
        let mut current = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = next_used(current, amount, self.maximum) else {
                return Err(self.exceeded(resource, scope, current.saturating_add(amount)));
            };
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    // A peak only grows. A stale sample can cause an extra
                    // fetch_max, but cannot hide a new peak.
                    if next > self.high_water.load(Ordering::Relaxed) {
                        self.high_water.fetch_max(next, Ordering::AcqRel);
                    }
                    return Ok(());
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self, amount: usize) {
        self.used.fetch_sub(amount, Ordering::AcqRel);
        if let Some(changed) = self.changed.get() {
            changed.notify_waiters();
        }
    }

    async fn wait_for_capacity(
        &self,
        amount: usize,
        resource: AdmissionResource,
        scope: AdmissionScope,
        deadline: Instant,
    ) -> Result<(), AdmissionError> {
        if Instant::now() >= deadline {
            return Err(AdmissionError::Deadline { resource, scope });
        }
        // Take the broadcast generation before rechecking capacity. The
        // zero-add is a synchronization point, not a charge: every write
        // to used is an AcqRel RMW. An earlier release is reflected in
        // this read. A later release acquires publication of the wait list
        // and notifies us even if we have not yet polled the future.
        let notice = self.changed.get_or_init(Box::default).notified();
        let used = self.used.fetch_add(0, Ordering::AcqRel);
        if next_used(used, amount, self.maximum).is_some() {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = sleep_until(deadline) => Err(AdmissionError::Deadline { resource, scope }),
            _ = notice => Ok(()),
        }
    }

    fn usage(&self) -> ResourceUsage {
        ResourceUsage {
            used: self.used.load(Ordering::Acquire),
            high_water: self.high_water.load(Ordering::Acquire),
            limit_hits: self.limit_hits.load(Ordering::Relaxed),
            maximum: self.maximum,
        }
    }
}

struct ScopeCounters {
    counters: [Counter; 4],
}

impl ScopeCounters {
    fn new(limits: AdmissionLimits) -> Self {
        Self {
            counters: std::array::from_fn(|index| {
                Counter::new(limits.for_resource(AdmissionResource::ALL[index]))
            }),
        }
    }

    fn counter(&self, resource: AdmissionResource) -> &Counter {
        &self.counters[resource.index()]
    }

    fn usage(&self) -> ScopeUsage {
        ScopeUsage {
            connections: self.counter(AdmissionResource::Connections).usage(),
            active_streams: self.counter(AdmissionResource::ActiveStreams).usage(),
            queued_work: self.counter(AdmissionResource::QueuedWork).usage(),
            charged_bytes: self.counter(AdmissionResource::ChargedBytes).usage(),
        }
    }
}

// Publish one immutable index so simultaneous first lookups agree on both
// the winning weak reference and the directory-wide entry count. Only the
// touched bucket copies keys. A bucket never has its own admission quota.
type PeerBucket<K> = HashMap<K, Weak<PeerScope>>;

#[derive(Clone)]
struct PeerIndex<K> {
    buckets: Box<[Arc<PeerBucket<K>>]>,
    entries: usize,
}

impl<K: Clone + Eq + Hash> PeerIndex<K> {
    fn new(max_peers: usize) -> Self {
        // Small relay directories need no extra partitioning. Balance the
        // root pointer copies against the keys in each bucket on larger
        // hosts. An untrusted configuration cannot force a huge allocation.
        let count = if max_peers <= 64 {
            1
        } else {
            max_peers.isqrt().min(256)
        };
        // The empty buckets can share one map until the first write.
        let empty = Arc::new(HashMap::new());
        Self {
            buckets: vec![empty; count].into_boxed_slice(),
            entries: 0,
        }
    }

    fn live(&self, bucket: usize, key: &K) -> Option<Arc<PeerScope>> {
        self.buckets[bucket].get(key).and_then(Weak::upgrade)
    }

    fn prune(&mut self, bucket: usize) {
        let entries = Arc::make_mut(&mut self.buckets[bucket]);
        let old = entries.len();
        entries.retain(|_, peer| peer.strong_count() != 0);
        self.entries -= old - entries.len();
    }

    fn inserting(
        &self,
        bucket: usize,
        key: &K,
        peer: &Arc<PeerScope>,
        maximum: usize,
    ) -> Option<Self> {
        let mut next = self.clone();
        next.prune(bucket);
        if next.entries == maximum {
            // Reclaim an expired entry anywhere before declaring the
            // directory full, even when the new key hashes elsewhere.
            let expired = next
                .buckets
                .iter()
                .position(|entries| entries.values().any(|peer| peer.strong_count() == 0))?;
            next.prune(expired);
        }
        let old =
            Arc::make_mut(&mut next.buckets[bucket]).insert(key.clone(), Arc::downgrade(peer));
        debug_assert!(old.is_none());
        next.entries += 1;
        Some(next)
    }
}

/// A bounded peer index and the global limits shared by its entries.
///
/// Keep a directory per authorization/trust domain. Keys are caller-selected;
/// the relay adapter uses the canonical peer ID when supplied by authenticated
/// membership and its TLS server name for standalone destinations.
/// Insertion prunes the affected bucket and reclaims dead entries from
/// other buckets as needed. Live connection, stream, queue and buffer
/// reservations keep their peer scope alive.
pub struct AdmissionBudgetDirectory<K> {
    peers: ArcSwap<PeerIndex<K>>,
    hash: RandomState,
    peer_limits: AdmissionLimits,
    global: Arc<ScopeCounters>,
    max_peers: usize,
}

impl<K> fmt::Debug for AdmissionBudgetDirectory<K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdmissionBudgetDirectory")
            .field("peer_limits", &self.peer_limits)
            .field("global", &self.global.usage())
            .field("max_peers", &self.max_peers)
            .finish_non_exhaustive()
    }
}

impl<K> AdmissionBudgetDirectory<K>
where
    K: Clone + Eq + Hash,
{
    /// Create a bounded directory with independent peer caps and one shared
    /// global cap.
    pub fn new(
        peer_limits: AdmissionLimits,
        global_limits: AdmissionLimits,
        max_peers: usize,
    ) -> Result<Self, AdmissionError> {
        if !peer_limits.is_valid() || !global_limits.is_valid() || max_peers == 0 {
            return Err(AdmissionError::InvalidLimits);
        }
        Ok(Self {
            peers: ArcSwap::from_pointee(PeerIndex::new(max_peers)),
            hash: RandomState::new(),
            peer_limits,
            global: Arc::new(ScopeCounters::new(global_limits)),
            max_peers,
        })
    }

    /// Get or create the shared budget for `key`. The map never retains more
    /// than `max_peers` live entries and does not hold a strong reference to an
    /// idle peer.
    pub fn budget_for(&self, key: K) -> Result<AdmissionBudget, AdmissionError> {
        let index = self.peers.load();
        // The number of buckets and the keyed hash stay fixed for this
        // directory, including across RCU retries.
        let bucket = self.hash.hash_one(&key) as usize % index.buckets.len();
        if let Some(scope) = index.live(bucket, &key) {
            return Ok(AdmissionBudget { scope });
        }
        drop(index);

        let candidate = Arc::new(PeerScope {
            peer: ScopeCounters::new(self.peer_limits),
            global: Arc::clone(&self.global),
        });
        let maximum = self.max_peers;
        // Hold the winning scope across the RCU publication. Reloading its
        // weak entry afterwards can race the last other owner dropping it.
        let mut selected = None;
        self.peers.rcu(|current| {
            selected = current.live(bucket, &key);
            if selected.is_some() {
                return Arc::clone(current);
            }
            let Some(next) = current.inserting(bucket, &key, &candidate, maximum) else {
                return Arc::clone(current);
            };
            selected = Some(Arc::clone(&candidate));
            Arc::new(next)
        });
        let scope = selected.ok_or(AdmissionError::DirectoryFull { maximum })?;
        Ok(AdmissionBudget { scope })
    }

    /// Reserve a resource against the global scope before its peer key is
    /// known. Inbound TLS handshakes use this to keep unauthenticated sockets
    /// inside the same global connection ceiling as authenticated peers.
    pub fn try_reserve_global(
        &self,
        resource: AdmissionResource,
        amount: usize,
    ) -> Result<GlobalAdmissionReservation, AdmissionError> {
        if amount == 0 {
            return Err(AdmissionError::InvalidAmount { resource });
        }
        self.global
            .counter(resource)
            .reserve(amount, resource, AdmissionScope::Global)?;
        Ok(GlobalAdmissionReservation {
            global: Some(Arc::clone(&self.global)),
            resource,
            amount,
        })
    }

    /// Wait for a global-only resource reservation under one caller-supplied
    /// absolute deadline. No peer identity is retained or guessed while the
    /// caller is still authenticating.
    pub async fn reserve_global_until(
        &self,
        resource: AdmissionResource,
        amount: usize,
        deadline: Instant,
    ) -> Result<GlobalAdmissionReservation, AdmissionError> {
        if amount == 0 {
            return Err(AdmissionError::InvalidAmount { resource });
        }
        if Instant::now() >= deadline {
            return Err(AdmissionError::DeadlinePassed { resource });
        }
        let counter = self.global.counter(resource);
        if amount > counter.maximum {
            return Err(counter.exceeded(resource, AdmissionScope::Global, amount));
        }

        loop {
            match counter.reserve(amount, resource, AdmissionScope::Global) {
                Ok(()) => {
                    if Instant::now() >= deadline {
                        counter.release(amount);
                        return Err(AdmissionError::DeadlinePassed { resource });
                    }
                    return Ok(GlobalAdmissionReservation {
                        global: Some(Arc::clone(&self.global)),
                        resource,
                        amount,
                    });
                }
                Err(AdmissionError::BudgetExceeded { .. }) => {
                    counter
                        .wait_for_capacity(amount, resource, AdmissionScope::Global, deadline)
                        .await?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// The configured peer-entry ceiling.
    #[must_use]
    pub const fn max_peers(&self) -> usize {
        self.max_peers
    }

    /// Sample global capacity. Loads are independent and may observe progress
    /// between fields.
    #[must_use]
    pub fn global_usage(&self) -> ScopeUsage {
        self.global.usage()
    }

    /// Count currently live peer scopes, pruning nothing and making no
    /// admission decision from this observational sample.
    #[must_use]
    pub fn live_peer_count(&self) -> usize {
        self.peers
            .load()
            .buckets
            .iter()
            .flat_map(|bucket| bucket.values())
            .filter(|peer| peer.strong_count() != 0)
            .count()
    }
}

/// Shared per-peer and global resource budgets.
#[derive(Clone, Debug)]
pub struct AdmissionBudget {
    scope: Arc<PeerScope>,
}

// Stream reservations and retained byte charges share this allocation.
// Only the directory holds a weak reference. The scope keeps its exact
// global counters alive even if the directory itself has been dropped.
struct PeerScope {
    peer: ScopeCounters,
    global: Arc<ScopeCounters>,
}

impl PeerScope {
    fn reserve_pair(
        &self,
        resource: AdmissionResource,
        amount: usize,
    ) -> Result<(), AdmissionError> {
        if amount == 0 {
            return Err(AdmissionError::InvalidAmount { resource });
        }
        let peer_counter = self.peer.counter(resource);
        let global_counter = self.global.counter(resource);
        try_reserve_pair(
            amount,
            |n| peer_counter.reserve(n, resource, AdmissionScope::Peer),
            |n| global_counter.reserve(n, resource, AdmissionScope::Global),
            |n| peer_counter.release(n),
        )
    }

    fn release_pair(&self, resource: AdmissionResource, amount: usize) {
        self.peer.counter(resource).release(amount);
        self.global.counter(resource).release(amount);
    }
}

impl fmt::Debug for PeerScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerScope")
            .field("peer", &self.peer.usage())
            .field("global", &self.global.usage())
            .finish()
    }
}

impl AdmissionBudget {
    /// Reserve immediately at both scopes. A partial first-scope reservation
    /// is rolled back before returning if the other scope refuses.
    pub fn try_reserve(
        &self,
        resource: AdmissionResource,
        amount: usize,
    ) -> Result<AdmissionReservation, AdmissionError> {
        self.scope.reserve_pair(resource, amount)?;
        Ok(AdmissionReservation {
            budget: Some(self.clone()),
            resource,
            amount,
        })
    }

    /// Bind a pre-authentication global reservation to this authenticated
    /// peer without releasing and reacquiring global capacity. If this peer
    /// is full, dropping the consumed reservation rolls back the global
    /// handshake charge.
    pub fn bind_global_reservation(
        &self,
        mut reservation: GlobalAdmissionReservation,
    ) -> Result<AdmissionReservation, AdmissionError> {
        let Some(global) = reservation.global.as_ref() else {
            return Err(AdmissionError::ReservationMismatch {
                resource: reservation.resource,
            });
        };
        if !Arc::ptr_eq(global, &self.scope.global) {
            return Err(AdmissionError::ReservationMismatch {
                resource: reservation.resource,
            });
        }
        self.scope.peer.counter(reservation.resource).reserve(
            reservation.amount,
            reservation.resource,
            AdmissionScope::Peer,
        )?;
        // The peer scope owns this same global counter. Transfer the
        // charge without decrementing it between handshake and binding.
        reservation.global = None;
        Ok(AdmissionReservation {
            budget: Some(self.clone()),
            resource: reservation.resource,
            amount: reservation.amount,
        })
    }

    /// Wait for one resource at both scopes under the caller's absolute
    /// deadline. No partial reservation is retained while waiting.
    pub async fn reserve_until(
        &self,
        resource: AdmissionResource,
        amount: usize,
        deadline: Instant,
    ) -> Result<AdmissionReservation, AdmissionError> {
        if amount == 0 {
            return Err(AdmissionError::InvalidAmount { resource });
        }
        if Instant::now() >= deadline {
            return Err(AdmissionError::DeadlinePassed { resource });
        }
        for (scope, counter) in [
            (AdmissionScope::Peer, self.scope.peer.counter(resource)),
            (AdmissionScope::Global, self.scope.global.counter(resource)),
        ] {
            if amount > counter.maximum {
                return Err(counter.exceeded(resource, scope, amount));
            }
        }

        loop {
            match self.try_reserve(resource, amount) {
                Ok(reservation) => {
                    if Instant::now() >= deadline {
                        drop(reservation);
                        return Err(AdmissionError::DeadlinePassed { resource });
                    }
                    return Ok(reservation);
                }
                Err(AdmissionError::BudgetExceeded { scope, .. }) => {
                    let counter = match scope {
                        AdmissionScope::Peer => self.scope.peer.counter(resource),
                        AdmissionScope::Global => self.scope.global.counter(resource),
                    };
                    counter
                        .wait_for_capacity(amount, resource, scope, deadline)
                        .await?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Current and high-water samples for this peer and the shared global
    /// scope. Fields are independent observations.
    #[must_use]
    pub fn usage(&self) -> AdmissionUsage {
        AdmissionUsage {
            peer: self.scope.peer.usage(),
            global: self.scope.global.usage(),
        }
    }

    /// Apply this peer and its directory's global byte limits to a body.
    /// Retained chunks keep the counters alive without retaining stream slots.
    #[must_use]
    pub fn shared_byte_budget(&self) -> SharedByteBudget {
        SharedByteBudget::from_arc(self.scope.clone())
    }
}

impl SharedByteLimit for PeerScope {
    fn reserve(&self, bytes: usize) -> Result<(), LimitExceeded> {
        match self.reserve_pair(AdmissionResource::ChargedBytes, bytes) {
            Ok(()) => Ok(()),
            Err(AdmissionError::BudgetExceeded {
                observed, maximum, ..
            }) => Err(LimitExceeded::Body { observed, maximum }),
            Err(_) => unreachable!("body admission only requests positive byte counts"),
        }
    }

    fn release(&self, bytes: usize) {
        self.release_pair(AdmissionResource::ChargedBytes, bytes);
    }
}

/// One successfully reserved resource. Dropping it returns peer and global
/// capacity exactly once.
#[must_use]
pub struct AdmissionReservation {
    // Only empty during transfer into the two non-cloneable directions.
    budget: Option<AdmissionBudget>,
    resource: AdmissionResource,
    amount: usize,
}

/// A global-only reservation held before a peer identity is available.
///
/// Dropping this value releases its global charge. Once a verified identity
/// is available, [`AdmissionBudget::bind_global_reservation`] transfers the
/// charge into an ordinary peer-and-global reservation without a capacity
/// gap.
#[must_use]
pub struct GlobalAdmissionReservation {
    global: Option<Arc<ScopeCounters>>,
    resource: AdmissionResource,
    amount: usize,
}

impl GlobalAdmissionReservation {
    /// Resource represented by this pre-authentication reservation.
    #[must_use]
    pub const fn resource(&self) -> AdmissionResource {
        self.resource
    }

    /// Number of resource units represented by this reservation.
    #[must_use]
    pub const fn amount(&self) -> usize {
        self.amount
    }
}

impl fmt::Debug for GlobalAdmissionReservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GlobalAdmissionReservation")
            .field("resource", &self.resource)
            .field("amount", &self.amount)
            .finish_non_exhaustive()
    }
}

impl Drop for GlobalAdmissionReservation {
    fn drop(&mut self) {
        if let Some(global) = self.global.take() {
            global.counter(self.resource).release(self.amount);
        }
    }
}

impl AdmissionReservation {
    /// The peer and global counters that own this charge. Use them for
    /// sub-resources so a stream cannot drift to a different peer budget.
    #[must_use]
    pub const fn budget(&self) -> &AdmissionBudget {
        self.budget.as_ref().expect("live admission reservation")
    }

    pub(crate) fn shared_byte_budget(&self) -> SharedByteBudget {
        self.budget().shared_byte_budget()
    }

    /// Resource represented by this reservation.
    #[must_use]
    pub const fn resource(&self) -> AdmissionResource {
        self.resource
    }

    /// Number of resource units represented by this reservation.
    #[must_use]
    pub const fn amount(&self) -> usize {
        self.amount
    }
}

impl fmt::Debug for AdmissionReservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdmissionReservation")
            .field("resource", &self.resource)
            .field("amount", &self.amount)
            .finish_non_exhaustive()
    }
}

impl Drop for AdmissionReservation {
    fn drop(&mut self) {
        if let Some(budget) = &self.budget {
            budget.scope.release_pair(self.resource, self.amount);
        }
    }
}

/// Only the second body direction to finish returns the active stream
/// charge. Retained body bytes have their own independent charge.
#[must_use]
pub(crate) struct StreamDirection {
    body: BodyDirection,
    stream: Option<AdmissionBudget>,
}

impl StreamDirection {
    pub(crate) fn pair(
        connection: Arc<AtomicUsize>,
        max_stream: usize,
        max_connection: usize,
        max_chunk: usize,
        mut admission: Option<AdmissionReservation>,
    ) -> (Self, Self) {
        if let Some(reservation) = &admission {
            assert_eq!(reservation.resource, AdmissionResource::ActiveStreams);
            assert_eq!(reservation.amount, 1);
        }
        let (send, recv) = BodyDirection::pair_with_shared_bytes(
            connection,
            max_stream,
            max_connection,
            max_chunk,
            admission
                .as_ref()
                .map(AdmissionReservation::shared_byte_budget),
        );
        // Complete all fallible work before taking over the charge. Only
        // these two directions can consume this body's shared finish flag.
        let first = admission.as_ref().map(|r| r.budget().clone());
        let second = admission.as_mut().and_then(|r| r.budget.take());
        (
            Self {
                body: send,
                stream: first,
            },
            Self {
                body: recv,
                stream: second,
            },
        )
    }

    pub(crate) fn budget(&self) -> &Arc<BodyBudget> {
        self.body.budget()
    }

    pub(crate) fn finish(self) -> bool {
        if !self.body.finish() {
            return false;
        }
        if let Some(stream) = self.stream {
            stream
                .scope
                .release_pair(AdmissionResource::ActiveStreams, 1);
        }
        true
    }
}

#[cfg(test)]
mod tests;
