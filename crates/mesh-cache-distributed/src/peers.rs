//! Deterministic replica placement and bounded, adaptive peer reads.
//!
//! Placement has no process-random hash state, so every process given the
//! same key, seed and peer IDs chooses the same replicas. Read scheduling
//! keeps only a fixed number of atomic health slots; concurrent readers share
//! latency and failure observations without a lock or a growing map.

use std::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::Poll,
    time::Duration,
};

use tokio::{
    task::{JoinError, JoinHandle},
    time::{self, Instant},
};

use crate::read::{ReadError, ReadTimeout};

const MAX_REPLICAS: usize = 64;
const MAX_CONCURRENCY: usize = 16;
const MAX_ATTEMPTS: usize = 128;
const MAX_CANDIDATES: usize = 1_024;
const MAX_HEALTH_SLOTS: usize = 4_096;
const CLAIMED: u64 = u64::MAX;

/// Invalid placement replication factor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlacementError {
    /// Replication must be between one and 64.
    ReplicationOutOfRange,
}

impl std::fmt::Display for PlacementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReplicationOutOfRange => {
                write!(f, "replication factor must be between 1 and {MAX_REPLICAS}")
            }
        }
    }
}

impl std::error::Error for PlacementError {}

/// Stable rendezvous placement policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Placement {
    replication_factor: usize,
    seed: u64,
}

impl Placement {
    /// Construct a placement policy with a fixed replication factor and seed.
    pub fn new(replication_factor: usize, seed: u64) -> Result<Self, PlacementError> {
        if replication_factor == 0 || replication_factor > MAX_REPLICAS {
            return Err(PlacementError::ReplicationOutOfRange);
        }
        Ok(Self {
            replication_factor,
            seed,
        })
    }

    /// Return up to the configured number of distinct peers in rendezvous
    /// score order. Ties break by the peer's byte ID, independent of input
    /// order. The first 1,024 input peers are visited; only the top replica
    /// count is kept.
    pub fn select<P: AsRef<[u8]>>(&self, key: &[u8], peers: impl IntoIterator<Item = P>) -> Vec<P> {
        self.select_count(key, peers, self.replication_factor)
    }

    /// Return up to `count` distinct peers in rendezvous score order. This
    /// allows a read to try more holders than the configured write replication
    /// factor while keeping both the input scan and returned vector bounded.
    /// At most 1,024 input peers are inspected and retained.
    pub fn select_count<P: AsRef<[u8]>>(
        &self,
        key: &[u8],
        peers: impl IntoIterator<Item = P>,
        count: usize,
    ) -> Vec<P> {
        let limit = count.min(MAX_CANDIDATES);
        if limit == 0 {
            return Vec::new();
        }
        let mut best: Vec<(u64, P)> = Vec::with_capacity(limit);
        for peer in peers.into_iter().take(MAX_CANDIDATES) {
            let id = peer.as_ref();
            if best.iter().any(|(_, known)| known.as_ref() == id) {
                continue;
            }
            let score = placement_score(self.seed, key, id);
            let index = best
                .iter()
                .position(|(known_score, known)| {
                    score > *known_score || (score == *known_score && id < known.as_ref())
                })
                .unwrap_or(best.len());
            if index >= limit {
                continue;
            }
            best.insert(index, (score, peer));
            if best.len() > limit {
                best.pop();
            }
        }
        best.into_iter().map(|(_, peer)| peer).collect()
    }

    /// Configured number of replicas returned by [`Self::select`].
    pub fn replication_factor(self) -> usize {
        self.replication_factor
    }
}

/// Put discovered holders first while keeping every read candidate inside the
/// caller-approved list. The approved prefix and result are both bounded by
/// `limit`; observations can only reorder peers from that prefix.
pub fn prefer_discovered_peers<P: Clone + Eq>(
    approved: &[P],
    observations: &[P],
    limit: usize,
) -> Vec<P> {
    let approved_len = approved.len().min(limit);
    let approved = &approved[..approved_len];
    let mut ordered = Vec::with_capacity(approved_len);

    for observed in observations.iter().take(limit) {
        if let Some(peer) = approved.iter().find(|peer| *peer == observed)
            && !ordered.contains(peer)
        {
            ordered.push(peer.clone());
        }
    }

    for peer in approved {
        if !ordered.contains(peer) {
            ordered.push(peer.clone());
        }
    }

    ordered
}

fn placement_score(seed: u64, key: &[u8], peer: &[u8]) -> u64 {
    let mut state = seed ^ 0x6a09_e667_f3bc_c909;
    hash_bytes(&mut state, key);
    hash_bytes(&mut state, &[0xff]);
    hash_bytes(&mut state, peer);
    // SplitMix64 finalizer gives a stable, well-distributed rendezvous score.
    state ^= state >> 30;
    state = state.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    state ^= state >> 27;
    state = state.wrapping_mul(0x94d0_49bb_1331_11eb);
    state ^ (state >> 31)
}

fn hash_bytes(state: &mut u64, bytes: &[u8]) {
    *state ^= u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    *state = state.wrapping_mul(0x100_0000_01b3);
    for byte in bytes {
        *state ^= u64::from(*byte);
        *state = state.wrapping_mul(0x100_0000_01b3);
    }
}

/// Bounds for speculative peer reads and retained health observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchedulerConfig {
    /// Maximum peer requests started by one lookup.
    pub max_attempts: usize,
    /// Maximum simultaneous peer requests for one lookup.
    pub max_concurrency: usize,
    /// Maximum peer IDs inspected by one lookup, including peers in backoff.
    pub max_candidates: usize,
    /// Minimum adaptive hedge delay.
    pub hedge_min: Duration,
    /// Maximum adaptive hedge delay.
    pub hedge_max: Duration,
    /// Initial backoff after a failed or rejected peer response.
    pub backoff_base: Duration,
    /// Maximum exponential backoff after repeated peer failures.
    pub backoff_max: Duration,
    /// Fixed number of lock-free peer health slots shared by readers.
    pub health_slots: usize,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            max_attempts: 2,
            max_concurrency: 2,
            max_candidates: 32,
            hedge_min: Duration::from_millis(2),
            hedge_max: Duration::from_millis(100),
            backoff_base: Duration::from_millis(50),
            backoff_max: Duration::from_secs(5),
            health_slots: 64,
        }
    }
}

/// Invalid scheduler bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedulerConfigError {
    /// Attempt count must be between one and 128.
    AttemptsOutOfRange,
    /// Concurrency must be between one and 16, and cannot exceed the attempt
    /// count.
    ConcurrencyOutOfRange,
    /// Candidate scan count must cover attempts and stay at or below 1,024.
    CandidatesOutOfRange,
    /// Health storage must be between one and 4,096 slots.
    HealthSlotsOutOfRange,
    /// Hedge and backoff durations must be nonzero and ordered.
    InvalidDurations,
}

impl std::fmt::Display for SchedulerConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::AttemptsOutOfRange => "peer attempt count is out of range",
            Self::ConcurrencyOutOfRange => "peer concurrency is out of range",
            Self::CandidatesOutOfRange => "peer candidate scan count is out of range",
            Self::HealthSlotsOutOfRange => "peer health slot count is out of range",
            Self::InvalidDurations => "peer hedge or backoff durations are invalid",
        };
        f.write_str(message)
    }
}

impl std::error::Error for SchedulerConfigError {}

/// One peer's bounded health view at the time of inspection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerHealthSnapshot {
    /// Consecutive observed failures, saturated at `u64::MAX`.
    pub failures: u64,
    /// Remaining time before this peer may be selected again.
    pub backoff_remaining: Duration,
    /// Smoothed latency from completed requests, if observed.
    pub latency: Option<Duration>,
}

struct PeerSlot {
    key: AtomicU64,
    guard: AtomicU64,
    failures: AtomicU64,
    backoff_until_ms: AtomicU64,
    latency_micros: AtomicU64,
}

impl PeerSlot {
    fn new() -> Self {
        Self {
            key: AtomicU64::new(0),
            guard: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            backoff_until_ms: AtomicU64::new(0),
            latency_micros: AtomicU64::new(0),
        }
    }
}

/// A shared scheduler for bounded, deadline-aware peer reads.
///
/// Clones are unnecessary: concurrent readers can share one scheduler through
/// `&self`. Health entries never grow after construction. If every fixed slot
/// is occupied, unseen peer IDs still serve reads but do not gain health
/// history until the scheduler is reconstructed with more slots.
pub struct PeerScheduler {
    config: SchedulerConfig,
    slots: Box<[PeerSlot]>,
    epoch: Instant,
    rotation: AtomicU64,
    latency_micros: AtomicU64,
}

impl PeerScheduler {
    /// Construct a scheduler with validated, fixed resource bounds.
    pub fn new(config: SchedulerConfig) -> Result<Self, SchedulerConfigError> {
        if config.max_attempts == 0 || config.max_attempts > MAX_ATTEMPTS {
            return Err(SchedulerConfigError::AttemptsOutOfRange);
        }
        if config.max_concurrency == 0
            || config.max_concurrency > MAX_CONCURRENCY
            || config.max_concurrency > config.max_attempts
        {
            return Err(SchedulerConfigError::ConcurrencyOutOfRange);
        }
        if config.max_candidates < config.max_attempts || config.max_candidates > MAX_CANDIDATES {
            return Err(SchedulerConfigError::CandidatesOutOfRange);
        }
        if config.health_slots == 0 || config.health_slots > MAX_HEALTH_SLOTS {
            return Err(SchedulerConfigError::HealthSlotsOutOfRange);
        }
        if config.hedge_min.is_zero()
            || config.hedge_min > config.hedge_max
            || config.backoff_base.is_zero()
            || config.backoff_base > config.backoff_max
            || config.hedge_max > Duration::from_secs(86_400)
            || config.backoff_max > Duration::from_secs(86_400)
        {
            return Err(SchedulerConfigError::InvalidDurations);
        }
        let slots = (0..config.health_slots)
            .map(|_| PeerSlot::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Ok(Self {
            config,
            slots,
            epoch: Instant::now(),
            rotation: AtomicU64::new(0),
            latency_micros: AtomicU64::new(0),
        })
    }

    /// The scheduler's validated bounds.
    pub fn config(&self) -> SchedulerConfig {
        self.config
    }

    /// Current adaptive hedge delay, bounded by the configured minimum and
    /// maximum. Completed read latency updates the shared estimate.
    pub fn hedge_after(&self) -> Duration {
        let observed = self.latency_micros.load(Ordering::Relaxed);
        let estimated = if observed == 0 {
            self.config.hedge_min
        } else {
            Duration::from_micros(observed.saturating_mul(3) / 4)
        };
        estimated.clamp(self.config.hedge_min, self.config.hedge_max)
    }

    /// Snapshot the failure backoff and latency for one byte peer ID.
    pub fn health_snapshot(&self, peer_id: &[u8]) -> Option<PeerHealthSnapshot> {
        let slot = self.find_slot(peer_id, false)?;
        let now = Instant::now();
        let now_ms = self.elapsed_ms(now);
        let backoff_until = slot.backoff_until_ms.load(Ordering::Relaxed);
        let latency = slot.latency_micros.load(Ordering::Relaxed);
        Some(PeerHealthSnapshot {
            failures: slot.failures.load(Ordering::Relaxed),
            backoff_remaining: Duration::from_millis(backoff_until.saturating_sub(now_ms)),
            latency: (latency != 0).then(|| Duration::from_micros(latency)),
        })
    }

    /// Clear the recorded failure and latency state for one peer.
    pub fn clear_health(&self, peer_id: &[u8]) -> bool {
        let Some(slot) = self.find_slot(peer_id, false) else {
            return false;
        };
        slot.failures.store(0, Ordering::Relaxed);
        slot.backoff_until_ms.store(0, Ordering::Relaxed);
        slot.latency_micros.store(0, Ordering::Relaxed);
        true
    }

    /// Return the number of peer IDs with retained health state.
    pub fn tracked_peers(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| {
                let key = slot.key.load(Ordering::Acquire);
                key != 0 && key != CLAIMED
            })
            .count()
    }

    /// Fetch peers until a verified hit, an exhaustive miss, or the original
    /// deadline. The first candidate starts immediately. Further candidates
    /// start after the adaptive hedge delay while request slots remain; a
    /// miss, error or rejected value immediately frees a slot for replacement.
    ///
    /// Peer IDs must be stable byte strings. Requests run in Tokio tasks and
    /// must cooperate with cancellation. A hit is checked again against the
    /// deadline after verification. All losing task handles are aborted when
    /// the lookup returns or is cancelled.
    pub async fn read<I, P, F, Fut, V, E>(
        &self,
        peers: I,
        deadline: Instant,
        fetch: F,
        verify: impl FnMut(&V) -> bool,
        on_error: impl FnMut(&P, ReadError<E>),
    ) -> Result<Option<V>, ReadTimeout>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]> + Clone + Send + 'static,
        F: FnMut(P) -> Fut,
        Fut: Future<Output = Result<Option<V>, E>> + Send + 'static,
        V: Send + 'static,
        E: Send + 'static,
    {
        self.read_with_rotation(peers, deadline, fetch, verify, on_error, None)
            .await
    }

    /// Prefer discovered holders, then rotate holders and approved fallbacks
    /// within their groups so repeated reads keep the existing load spread.
    pub async fn read_prioritized<I, P, F, Fut, V, E>(
        &self,
        peers: I,
        preferred: &[P],
        deadline: Instant,
        fetch: F,
        verify: impl FnMut(&V) -> bool,
        on_error: impl FnMut(&P, ReadError<E>),
    ) -> Result<Option<V>, ReadTimeout>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]> + Clone + Send + 'static,
        F: FnMut(P) -> Fut,
        Fut: Future<Output = Result<Option<V>, E>> + Send + 'static,
        V: Send + 'static,
        E: Send + 'static,
    {
        self.read_with_rotation(peers, deadline, fetch, verify, on_error, Some(preferred))
            .await
    }

    async fn read_with_rotation<I, P, F, Fut, V, E>(
        &self,
        peers: I,
        deadline: Instant,
        mut fetch: F,
        mut verify: impl FnMut(&V) -> bool,
        mut on_error: impl FnMut(&P, ReadError<E>),
        preferred: Option<&[P]>,
    ) -> Result<Option<V>, ReadTimeout>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]> + Clone + Send + 'static,
        F: FnMut(P) -> Fut,
        Fut: Future<Output = Result<Option<V>, E>> + Send + 'static,
        V: Send + 'static,
        E: Send + 'static,
    {
        if Instant::now() >= deadline {
            return Err(ReadTimeout);
        }
        let now = Instant::now();
        let mut candidates = Vec::with_capacity(self.config.max_candidates);
        for peer in peers.into_iter().take(self.config.max_candidates) {
            if self.peer_is_eligible(peer.as_ref(), now)
                && !candidates
                    .iter()
                    .any(|known: &P| known.as_ref() == peer.as_ref())
            {
                candidates.push(peer);
            }
        }
        if Instant::now() >= deadline {
            return Err(ReadTimeout);
        }
        if candidates.is_empty() {
            return Ok(None);
        }
        if let Some(preferred) = preferred {
            let mut preferred_candidates = Vec::with_capacity(candidates.len());
            let mut fallback_candidates = Vec::with_capacity(candidates.len());
            for peer in candidates {
                if preferred
                    .iter()
                    .any(|holder| holder.as_ref() == peer.as_ref())
                {
                    preferred_candidates.push(peer);
                } else {
                    fallback_candidates.push(peer);
                }
            }
            let offset = self.rotation.fetch_add(1, Ordering::Relaxed);
            if !preferred_candidates.is_empty() {
                let count = u64::try_from(preferred_candidates.len()).unwrap_or(u64::MAX);
                let offset = usize::try_from(offset % count).unwrap_or_default();
                preferred_candidates.rotate_left(offset);
            }
            if !fallback_candidates.is_empty() {
                let count = u64::try_from(fallback_candidates.len()).unwrap_or(u64::MAX);
                let offset = usize::try_from(offset % count).unwrap_or_default();
                fallback_candidates.rotate_left(offset);
            }
            preferred_candidates.extend(fallback_candidates);
            candidates = preferred_candidates;
        } else {
            let candidate_count = u64::try_from(candidates.len()).unwrap_or(u64::MAX);
            let offset =
                usize::try_from(self.rotation.fetch_add(1, Ordering::Relaxed) % candidate_count)
                    .unwrap_or_default();
            candidates.rotate_left(offset);
        }
        candidates.truncate(self.config.max_attempts);
        let hedge_after = self.hedge_after();
        let mut next_candidate = 0;
        let started = Instant::now();
        let mut active = Active::new(self.config.max_concurrency);
        self.launch(
            &mut active,
            &mut next_candidate,
            &candidates,
            &mut fetch,
            deadline,
        )?;
        let expiry = time::sleep_until(deadline);
        tokio::pin!(expiry);
        let mut next_hedge = started + hedge_after;

        while !active.is_empty() {
            let can_hedge =
                active.len() < self.config.max_concurrency && next_candidate < candidates.len();
            let completed = tokio::select! {
                _ = &mut expiry => {
                    let now = Instant::now();
                    for running in &active.tasks {
                        if !running.task.is_finished() {
                            self.record_failure(running.peer.as_ref(), now);
                        }
                    }
                    return Err(ReadTimeout);
                }
                _ = time::sleep_until(next_hedge), if can_hedge => {
                    self.launch(
                        &mut active,
                        &mut next_candidate,
                        &candidates,
                        &mut fetch,
                        deadline,
                    )?;
                    next_hedge = Instant::now() + hedge_after;
                    continue;
                }
                completed = active.join_next() => completed,
            };
            if Instant::now() >= deadline {
                return Err(ReadTimeout);
            }
            let Some((peer, peer_started, result)) = completed else {
                return Ok(None);
            };
            let elapsed = Instant::now().saturating_duration_since(peer_started);
            match result {
                Ok(Ok(Some(value))) => {
                    self.record_latency(peer.as_ref(), elapsed);
                    if verify(&value) {
                        if Instant::now() >= deadline {
                            return Err(ReadTimeout);
                        }
                        self.record_success(peer.as_ref());
                        let now = Instant::now();
                        for running in &active.tasks {
                            if !running.task.is_finished()
                                && now.saturating_duration_since(running.started) >= hedge_after
                            {
                                self.record_failure(running.peer.as_ref(), now);
                            }
                        }
                        active.abort_all();
                        return Ok(Some(value));
                    }
                    self.record_failure(peer.as_ref(), Instant::now());
                    on_error(&peer, ReadError::Rejected);
                }
                Ok(Ok(None)) => {
                    self.record_latency(peer.as_ref(), elapsed);
                    self.record_success(peer.as_ref());
                }
                Ok(Err(error)) => {
                    self.record_latency(peer.as_ref(), elapsed);
                    self.record_failure(peer.as_ref(), Instant::now());
                    on_error(&peer, ReadError::Peer(error));
                }
                Err(error) => {
                    self.record_failure(peer.as_ref(), Instant::now());
                    on_error(&peer, ReadError::Task(error));
                }
            }
            if Instant::now() >= deadline {
                return Err(ReadTimeout);
            }
            if active.len() < self.config.max_concurrency && next_candidate < candidates.len() {
                self.launch(
                    &mut active,
                    &mut next_candidate,
                    &candidates,
                    &mut fetch,
                    deadline,
                )?;
                next_hedge = Instant::now() + hedge_after;
            }
        }
        Ok(None)
    }

    fn launch<P, F, Fut, V, E>(
        &self,
        active: &mut Active<P, Result<Option<V>, E>>,
        next_candidate: &mut usize,
        candidates: &[P],
        fetch: &mut F,
        deadline: Instant,
    ) -> Result<(), ReadTimeout>
    where
        P: Clone + Send + 'static,
        F: FnMut(P) -> Fut,
        Fut: Future<Output = Result<Option<V>, E>> + Send + 'static,
        V: Send + 'static,
        E: Send + 'static,
    {
        if Instant::now() >= deadline {
            return Err(ReadTimeout);
        }
        let Some(peer) = candidates.get(*next_candidate) else {
            return Ok(());
        };
        *next_candidate += 1;
        let request = fetch(peer.clone());
        if Instant::now() >= deadline {
            return Err(ReadTimeout);
        }
        active.push(
            peer.clone(),
            Instant::now(),
            tokio::spawn(async move {
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                request.await
            }),
        );
        Ok(())
    }

    fn peer_is_eligible(&self, peer_id: &[u8], now: Instant) -> bool {
        let Some(slot) = self.find_slot(peer_id, false) else {
            return true;
        };
        slot.backoff_until_ms.load(Ordering::Relaxed) <= self.elapsed_ms(now)
    }

    fn record_success(&self, peer_id: &[u8]) {
        if let Some(slot) = self.find_slot(peer_id, true) {
            slot.failures.store(0, Ordering::Relaxed);
            slot.backoff_until_ms.store(0, Ordering::Relaxed);
        }
    }

    fn record_failure(&self, peer_id: &[u8], now: Instant) {
        let Some(slot) = self.find_slot(peer_id, true) else {
            return;
        };
        let mut previous = slot.failures.load(Ordering::Relaxed);
        let failures = loop {
            let next = previous.saturating_add(1);
            match slot.failures.compare_exchange_weak(
                previous,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break next,
                Err(current) => previous = current,
            }
        };
        let shift = u32::try_from(failures.saturating_sub(1).min(63)).unwrap_or(63);
        let base = duration_millis(self.config.backoff_base).max(1);
        let cap = duration_millis(self.config.backoff_max).max(base);
        let delay = base.saturating_mul(1u64 << shift).min(cap);
        let until = self.elapsed_ms(now).saturating_add(delay);
        let mut previous = slot.backoff_until_ms.load(Ordering::Relaxed);
        while previous < until {
            match slot.backoff_until_ms.compare_exchange_weak(
                previous,
                until,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(current) => previous = current,
            }
        }
    }

    fn record_latency(&self, peer_id: &[u8], latency: Duration) {
        let sample = duration_micros(latency).max(1);
        if let Some(slot) = self.find_slot(peer_id, true) {
            update_ewma(&slot.latency_micros, sample);
        }
        update_ewma(&self.latency_micros, sample);
    }

    fn elapsed_ms(&self, now: Instant) -> u64 {
        duration_millis(now.saturating_duration_since(self.epoch))
    }

    fn find_slot(&self, peer_id: &[u8], create: bool) -> Option<&PeerSlot> {
        let (key, guard) = peer_hashes(peer_id);
        let slot_count = u64::try_from(self.slots.len()).unwrap_or(u64::MAX);
        let first = usize::try_from(key % slot_count).unwrap_or_default();
        for offset in 0..self.slots.len() {
            let slot = &self.slots[(first + offset) % self.slots.len()];
            let mut existing = slot.key.load(Ordering::Acquire);
            if existing == CLAIMED {
                for _ in 0..64 {
                    std::hint::spin_loop();
                    existing = slot.key.load(Ordering::Acquire);
                    if existing != CLAIMED {
                        break;
                    }
                }
            }
            match existing {
                existing if existing == key && slot.guard.load(Ordering::Acquire) == guard => {
                    return Some(slot);
                }
                0 if create
                    && slot
                        .key
                        .compare_exchange(0, CLAIMED, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok() =>
                {
                    slot.guard.store(guard, Ordering::Relaxed);
                    slot.key.store(key, Ordering::Release);
                    return Some(slot);
                }
                _ => {}
            }
        }
        None
    }
}

fn peer_hashes(peer_id: &[u8]) -> (u64, u64) {
    let mut primary = placement_score(0x243f_6a88_85a3_08d3, b"peer-health", peer_id);
    let guard = placement_score(0x1319_8a2e_0370_7344, b"peer-health-guard", peer_id);
    if primary == 0 || primary == CLAIMED {
        primary ^= 0x9e37_79b9_7f4a_7c15;
    }
    (primary, guard)
}

fn update_ewma(value: &AtomicU64, sample: u64) {
    let mut previous = value.load(Ordering::Relaxed);
    loop {
        let next = if previous == 0 {
            sample
        } else {
            previous
                .saturating_sub(previous / 8)
                .saturating_add(sample / 8)
        };
        match value.compare_exchange_weak(
            previous,
            next.max(1),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(current) => previous = current,
        }
    }
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn duration_micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

struct Running<P, T> {
    peer: P,
    started: Instant,
    task: JoinHandle<T>,
}

struct Active<P, T> {
    tasks: Vec<Running<P, T>>,
}

impl<P, T> Active<P, T> {
    fn new(capacity: usize) -> Self {
        Self {
            tasks: Vec::with_capacity(capacity),
        }
    }

    fn push(&mut self, peer: P, started: Instant, task: JoinHandle<T>) {
        self.tasks.push(Running {
            peer,
            started,
            task,
        });
    }

    fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    fn len(&self) -> usize {
        self.tasks.len()
    }

    fn abort_all(&self) {
        for running in &self.tasks {
            running.task.abort();
        }
    }

    async fn join_next(&mut self) -> Option<(P, Instant, Result<T, JoinError>)> {
        std::future::poll_fn(|cx| {
            for index in 0..self.tasks.len() {
                if let Poll::Ready(result) = Pin::new(&mut self.tasks[index].task).poll(cx) {
                    let running = self.tasks.swap_remove(index);
                    return Poll::Ready(Some((running.peer, running.started, result)));
                }
            }
            Poll::Pending
        })
        .await
    }
}

impl<P, T> Drop for Active<P, T> {
    fn drop(&mut self) {
        self.abort_all();
    }
}
