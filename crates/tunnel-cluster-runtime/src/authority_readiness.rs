//! Readiness of a single relay's Redis authority (task row M6-C67).
//!
//! A relay without `[cluster]` has no membership readiness, so before M6-C67
//! its `/readyz` answered `200` once it was serving -- also while every
//! request failed closed with `AUTHORIZATION_UNAVAILABLE` because Redis was
//! down, restarted under a run nothing re-attested, or came back empty.
//!
//! One background task checks the authority with
//! [`tunnel_catalog::Catalog::check_authority`] every [`PROBE_INTERVAL`],
//! each check bounded by [`PROBE_DEADLINE`], and publishes the outcome as a
//! deadline.  `/readyz` only reads that deadline, so a probe never reaches
//! Redis and a burst of probes adds no Redis traffic.  The state fails
//! closed three ways: a failed check withdraws readiness at once, a check
//! that exceeds its deadline counts as failed, and a task that stopped (a
//! panic, cancellation) lets the deadline lapse within [`READY_FOR`].
//!
//! Recovery is the check succeeding again.  The check runs on the catalog's
//! ordinary lane, so after a Redis restart it is the same reconnect that
//! re-binds a run the namespace allows (M6-C65) or refuses one it does not
//! (`run_changed`, `unbound`, `continuity`, `persistence`): a refused
//! namespace stays not ready until an operator re-attests it, and a relay
//! whose continuity witness re-bound it is ready again without anyone.
//!
//! The state carries no payload, identifier or error text: only a deadline
//! and, on transitions, one log line with the fixed failure class of
//! [`CatalogConnectionFailure`] (or `timeout`).

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio_util::sync::CancellationToken;
use tunnel_catalog::{CatalogConnectionFailure, SharedCatalog};

/// How often the authority is checked.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(1);

/// The bound on one check: the lane's own verification deadline (2 s) plus
/// its reply deadline (2 s), and one second of margin.  A check still
/// pending at this bound counts as failed.
pub const PROBE_DEADLINE: Duration = Duration::from_secs(5);

/// How long one successful check keeps the relay ready.  It covers the next
/// check's interval and deadline, so a healthy authority never flaps, and it
/// is the longest a stopped probe task can leave a stale `ready`.
pub const READY_FOR: Duration = PROBE_INTERVAL
    .saturating_add(PROBE_DEADLINE)
    .saturating_add(Duration::from_secs(1));

/// The published authority state of one single relay.
pub struct AuthorityReadiness {
    origin: Instant,
    /// Milliseconds since `origin` until which the relay is ready; `0` is
    /// never ready.
    ready_until_ms: AtomicU64,
    /// Checks run, for the private metrics listener (M6-C24).
    checks: AtomicU64,
    /// Failed checks by fixed failure class, indexed by
    /// [`failure_slot`]; the class set is closed, so each class has its own
    /// independent counter.
    failures: [AtomicU64; FAILURE_CLASSES.len()],
}

/// Every failure class a check can report, in [`failure_slot`] order.  A
/// check that exceeds [`PROBE_DEADLINE`] is counted as
/// [`CatalogConnectionFailure::Timeout`], whose label is `timeout`.
const FAILURE_CLASSES: [CatalogConnectionFailure; 19] = [
    CatalogConnectionFailure::Timeout,
    CatalogConnectionFailure::Dns,
    CatalogConnectionFailure::Refused,
    CatalogConnectionFailure::Io,
    CatalogConnectionFailure::TlsCertificate,
    CatalogConnectionFailure::TlsAlert,
    CatalogConnectionFailure::Tls,
    CatalogConnectionFailure::Auth,
    CatalogConnectionFailure::NoPerm,
    CatalogConnectionFailure::Reply,
    CatalogConnectionFailure::InvalidReply,
    CatalogConnectionFailure::RunIdConflict,
    CatalogConnectionFailure::Unbound,
    CatalogConnectionFailure::RunChanged,
    CatalogConnectionFailure::Unprovisioned,
    CatalogConnectionFailure::Continuity,
    CatalogConnectionFailure::Persistence,
    CatalogConnectionFailure::Config,
    CatalogConnectionFailure::Catalog,
];

/// The counter slot of a failure class.  The match is exhaustive, so a new
/// class cannot be added without a slot.
const fn failure_slot(class: CatalogConnectionFailure) -> usize {
    match class {
        CatalogConnectionFailure::Timeout => 0,
        CatalogConnectionFailure::Dns => 1,
        CatalogConnectionFailure::Refused => 2,
        CatalogConnectionFailure::Io => 3,
        CatalogConnectionFailure::TlsCertificate => 4,
        CatalogConnectionFailure::TlsAlert => 5,
        CatalogConnectionFailure::Tls => 6,
        CatalogConnectionFailure::Auth => 7,
        CatalogConnectionFailure::NoPerm => 8,
        CatalogConnectionFailure::Reply => 9,
        CatalogConnectionFailure::InvalidReply => 10,
        CatalogConnectionFailure::RunIdConflict => 11,
        CatalogConnectionFailure::Unbound => 12,
        CatalogConnectionFailure::RunChanged => 13,
        CatalogConnectionFailure::Unprovisioned => 14,
        CatalogConnectionFailure::Continuity => 15,
        CatalogConnectionFailure::Persistence => 16,
        CatalogConnectionFailure::Config => 17,
        CatalogConnectionFailure::Catalog => 18,
    }
}

impl AuthorityReadiness {
    /// A relay starts ready: `serve` verified the authority (connection,
    /// incarnation and run) just before it listened, and the first check
    /// runs at once.
    fn new() -> Self {
        let readiness = Self {
            origin: Instant::now(),
            ready_until_ms: AtomicU64::new(0),
            checks: AtomicU64::new(0),
            failures: std::array::from_fn(|_| AtomicU64::new(0)),
        };
        readiness.mark_ready();
        readiness
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn mark_ready(&self) {
        let until = self
            .now_ms()
            .saturating_add(u64::try_from(READY_FOR.as_millis()).unwrap_or(u64::MAX));
        self.ready_until_ms.store(until, Ordering::Release);
    }

    fn mark_unready(&self) {
        self.ready_until_ms.store(0, Ordering::Release);
    }

    /// Whether the last check succeeded recently enough.  Reads one atomic.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.now_ms() < self.ready_until_ms.load(Ordering::Acquire)
    }

    /// Checks run so far.
    #[must_use]
    pub fn checks(&self) -> u64 {
        self.checks.load(Ordering::Relaxed)
    }

    /// Failed checks by fixed failure class; a class that never failed is
    /// absent.
    #[must_use]
    pub fn failures(&self) -> BTreeMap<&'static str, u64> {
        FAILURE_CLASSES
            .iter()
            .zip(&self.failures)
            .filter_map(|(class, count)| {
                let count = count.load(Ordering::Relaxed);
                (count > 0).then_some((class.as_str(), count))
            })
            .collect()
    }

    /// Only the check loop counts failures, so a plain saturating update of
    /// the one class counter loses nothing.
    fn count_failure(&self, class: CatalogConnectionFailure) {
        let count = &self.failures[failure_slot(class)];
        count.store(
            count.load(Ordering::Relaxed).saturating_add(1),
            Ordering::Relaxed,
        );
    }

    /// Start the check loop for `catalog`; it stops when `cancel` fires.
    pub fn spawn(catalog: SharedCatalog, cancel: CancellationToken) -> Arc<Self> {
        let readiness = Arc::new(Self::new());
        let state = readiness.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = cancel.cancelled() => {}
                () = check_loop(catalog, state) => {}
            }
        });
        readiness
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_test() -> Self {
        Self::new()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn mark_ready_for_test(&self) {
        self.mark_ready();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn mark_unready_for_test(&self) {
        self.mark_unready();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_ready_until_ms_for_test(&self, ms: u64) {
        self.ready_until_ms.store(ms, Ordering::Release);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn count_failure_for_test(&self, class: CatalogConnectionFailure) {
        self.count_failure(class);
    }
}

/// One bounded check; `Err` carries only the fixed failure class.
async fn check_once(catalog: &SharedCatalog) -> Result<(), CatalogConnectionFailure> {
    match tokio::time::timeout(PROBE_DEADLINE, catalog.check_authority()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(CatalogConnectionFailure::classify(&error)),
        Err(_) => Err(CatalogConnectionFailure::Timeout),
    }
}

async fn check_loop(catalog: SharedCatalog, state: Arc<AuthorityReadiness>) {
    let mut ticker = tokio::time::interval(PROBE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut failing: Option<CatalogConnectionFailure> = None;
    loop {
        ticker.tick().await;
        state.checks.fetch_add(1, Ordering::Relaxed);
        match check_once(&catalog).await {
            Ok(()) => {
                state.mark_ready();
                if failing.take().is_some() {
                    tracing::info!("relay Redis authority available; readiness restored");
                }
            }
            Err(class) => {
                state.mark_unready();
                state.count_failure(class);
                if failing != Some(class) {
                    tracing::warn!(
                        class = class.as_str(),
                        "relay Redis authority unavailable; not ready"
                    );
                    failing = Some(class);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_failure_class_has_its_own_counter_slot() {
        for (slot, class) in FAILURE_CLASSES.iter().enumerate() {
            assert_eq!(failure_slot(*class), slot, "{}", class.as_str());
        }
        let readiness = AuthorityReadiness::new();
        assert!(readiness.failures().is_empty());
        readiness.count_failure(CatalogConnectionFailure::RunChanged);
        readiness.count_failure(CatalogConnectionFailure::RunChanged);
        readiness.count_failure(CatalogConnectionFailure::Timeout);
        assert_eq!(
            readiness.failures(),
            BTreeMap::from([("run_changed", 2), ("timeout", 1)])
        );
    }
}
