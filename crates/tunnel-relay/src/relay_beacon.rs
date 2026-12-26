//! Relay liveness beacons (task row E1-14).
//!
//! Every membership node is a required peer route, so before this module one
//! dead relay left every surviving relay unready until it returned or an
//! operator removed it from the reviewed inventory.  The membership authority,
//! the signed inventory and what is trusted are deliberately unchanged.  What
//! changes is the availability gate, and only for a peer that *shared*
//! evidence says is gone:
//!
//! - Each cluster relay process keeps a short-lived beacon key in Redis for
//!   its `(deployment incarnation, node)`, holding its boot identifier, from
//!   the moment its private peer listener is bound for as long as its Redis
//!   connection works.  The beacon does not follow the relay's own readiness:
//!   a relay that is alive but unready still looks alive, so its peers never
//!   excuse it.
//! - When a peer's authenticated probe fails without any answer, the refresh
//!   pass reads that peer's beacon.  A **successful** read that finds no
//!   beacon, on [`ABSENT_PEER_CONFIRMATIONS`] consecutive passes, excuses the
//!   route ([`PeerProbeState::Absent`]).  A present beacon, a failed or
//!   timed-out read, or any probe outcome in which the peer answered keeps the
//!   route unready exactly as before.
//!
//! - A relay that stops **gracefully** also announces it (task row E1-33):
//!   after it has stopped its sessions and released what it owned (its
//!   peer listener has usually stopped by then; docs/cluster.md records
//!   that gap), it writes a
//!   departure marker beside its beacon (same key family and scope, the
//!   beacon's lifetime, never permanent) and deletes its beacon in the same
//!   step.  A pass whose probe got no answer and whose one read finds the
//!   marker present **and** the beacon absent excuses the route at once,
//!   without the second confirmation, provided the marker names the boot
//!   whose beacon this relay last read while that peer answered its probes
//!   (a marker from a boot this relay never saw is plain absence).  Every other combination keeps the
//!   rule above: a live beacon always wins over a marker, so a stale marker
//!   can never excuse a running relay, and a relay that starts deletes its
//!   node's marker before it binds its peer endpoint and again with its
//!   first beacon write.  A killed relay writes no
//!   marker and is excused only by the confirmations.
//!
//! The beacon grants nothing.  It is never read for authorization, ownership,
//! routing or trust: an absent peer is not routable, and a present beacon
//! admits no one.  A partition still fails closed, because a partitioned but
//! running peer keeps its beacon.  A false excuse needs two independent
//! faults at once: the peer unable to write Redis for a whole beacon lifetime
//! (in which case it cannot renew its owner leases either and is itself
//! unready) *and* unreachable from this relay.
//!
//! [`ABSENT_PEER_CONFIRMATIONS`]: crate::peer_runtime::peer_readiness::ABSENT_PEER_CONFIRMATIONS
//! [`PeerProbeState::Absent`]: crate::PeerProbeState::Absent

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{MAX_RELAY_BEACON_TTL, MIN_RELAY_BEACON_TTL, RelayBeacon, SharedCatalog};

/// Default lifetime of one beacon write.  A hard-stopped relay's beacon is
/// gone at most this long after its last refresh.
pub const DEFAULT_RELAY_BEACON_TTL: Duration = Duration::from_secs(15);

/// Default period between beacon refreshes.  With the default lifetime one
/// failed refresh is tolerated before the beacon can lapse.
pub const DEFAULT_RELAY_BEACON_REFRESH: Duration = Duration::from_secs(5);

/// Shortest refresh period accepted.
pub const MIN_RELAY_BEACON_REFRESH: Duration = Duration::from_millis(100);

/// The lifetime must cover at least this many refresh periods, so a single
/// late or failed refresh never lets a running relay's beacon lapse.
pub const RELAY_BEACON_TTL_REFRESH_PERIODS: u32 = 2;

/// Deadline for one beacon write, read or delete: the registry RPC deadline.
/// A read that exceeds it is a failed read, never an absent beacon.
pub const RELAY_BEACON_OPERATION_DEADLINE: Duration = Duration::from_secs(2);

const _: () = assert!(
    DEFAULT_RELAY_BEACON_TTL.as_millis()
        >= DEFAULT_RELAY_BEACON_REFRESH.as_millis() * RELAY_BEACON_TTL_REFRESH_PERIODS as u128
);

/// Validated beacon timing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayBeaconTiming {
    ttl: Duration,
    refresh: Duration,
}

/// A refused beacon timing or identity.  Payload-free.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayBeaconError {
    /// The lifetime is outside the catalog's accepted bound.
    InvalidTtl,
    /// The refresh period is below [`MIN_RELAY_BEACON_REFRESH`].
    InvalidRefresh,
    /// The lifetime covers fewer than
    /// [`RELAY_BEACON_TTL_REFRESH_PERIODS`] refresh periods.
    TtlShorterThanRefreshPeriods,
    /// The deployment incarnation, node or boot identifier is empty.
    InvalidIdentity,
    /// A starting relay could not delete its node's departure marker; it
    /// must not serve.  Carries why, and how many attempts were made.
    DepartureMarkerNotCleared {
        cause: DepartureClearFailure,
        attempts: u8,
    },
}

/// Why a starting relay's delete of its node's departure marker failed.
/// The kind only: no key, address, credential or authority message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DepartureClearFailure {
    /// The authority did not answer within
    /// [`RELAY_BEACON_OPERATION_DEADLINE`].  Retried.
    Deadline,
    /// The authority connection or command failed.  Retried.
    Database,
    /// The delete was dispatched and its reply was lost.  Retried: the
    /// delete is idempotent.
    OutcomeUnknown,
    /// The authority, or the catalog in front of it, refused the delete.
    /// Never retried: the same call gets the same answer.
    Refused(&'static str),
}

impl DepartureClearFailure {
    fn classify(error: &tunnel_catalog::CatalogError) -> Self {
        use tunnel_catalog::CatalogError;
        match error {
            CatalogError::Database(_) => Self::Database,
            CatalogError::WriteOutcomeUnknown(_) => Self::OutcomeUnknown,
            CatalogError::InvalidInput(_) => Self::Refused("invalid_input"),
            CatalogError::NotFound => Self::Refused("not_found"),
            CatalogError::Unauthorized => Self::Refused("unauthorized"),
            CatalogError::Conflict(_) => Self::Refused("conflict"),
            CatalogError::OwnerBusy
            | CatalogError::StaleOwner
            | CatalogError::InvalidOwner
            | CatalogError::RevisionOverflow => Self::Refused("unexpected"),
            CatalogError::Serialization(_) => Self::Refused("serialization"),
        }
    }

    /// Whether another attempt can get a different answer.
    #[must_use]
    pub const fn transient(self) -> bool {
        !matches!(self, Self::Refused(_))
    }

    /// A fixed, payload-free label for logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deadline => "deadline",
            Self::Database => "database",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::Refused(kind) => kind,
        }
    }
}

impl fmt::Display for RelayBeaconError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::DepartureMarkerNotCleared { cause, attempts } = self {
            return write!(
                formatter,
                "relay departure marker could not be cleared before startup \
                 (cause={}, attempts={attempts})",
                cause.as_str()
            );
        }
        formatter.write_str(match self {
            Self::InvalidTtl => "relay beacon lifetime is out of bounds",
            Self::InvalidRefresh => "relay beacon refresh period is too short",
            Self::TtlShorterThanRefreshPeriods => {
                "relay beacon lifetime is shorter than two refresh periods"
            }
            Self::InvalidIdentity => "relay beacon identity is invalid",
            Self::DepartureMarkerNotCleared { .. } => {
                "relay departure marker could not be cleared before startup"
            }
        })
    }
}

impl std::error::Error for RelayBeaconError {}

impl RelayBeaconTiming {
    /// Validate a lifetime and refresh period.
    ///
    /// # Errors
    /// A lifetime outside `MIN_RELAY_BEACON_TTL..=MAX_RELAY_BEACON_TTL`, a
    /// refresh period below [`MIN_RELAY_BEACON_REFRESH`], or a lifetime
    /// shorter than [`RELAY_BEACON_TTL_REFRESH_PERIODS`] refresh periods.
    pub fn new(ttl: Duration, refresh: Duration) -> Result<Self, RelayBeaconError> {
        if !(MIN_RELAY_BEACON_TTL..=MAX_RELAY_BEACON_TTL).contains(&ttl) {
            return Err(RelayBeaconError::InvalidTtl);
        }
        if refresh < MIN_RELAY_BEACON_REFRESH {
            return Err(RelayBeaconError::InvalidRefresh);
        }
        if ttl < refresh.saturating_mul(RELAY_BEACON_TTL_REFRESH_PERIODS) {
            return Err(RelayBeaconError::TtlShorterThanRefreshPeriods);
        }
        Ok(Self { ttl, refresh })
    }

    /// The lifetime of one beacon write.
    #[must_use]
    pub const fn ttl(self) -> Duration {
        self.ttl
    }

    /// The period between refreshes.
    #[must_use]
    pub const fn refresh(self) -> Duration {
        self.refresh
    }
}

impl Default for RelayBeaconTiming {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_RELAY_BEACON_TTL,
            refresh: DEFAULT_RELAY_BEACON_REFRESH,
        }
    }
}

/// What one bounded beacon read said about a peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerBeaconObservation {
    /// The authority answered and holds no unexpired beacon for the peer.
    Absent,
    /// The authority answered and the peer's beacon is live: the peer is
    /// running, so its unreachability is this relay's or the path's fault.
    Present,
    /// The authority answered: no beacon, and the peer's graceful-departure
    /// marker is present (task row E1-33).  The peer said it was leaving
    /// before it closed its listener.
    Departed,
    /// The read failed or exceeded its deadline.  Never evidence of absence.
    ReadFailed,
}

/// One successful or failed read of a peer's beacon and marker, with the
/// boot identifiers the route table compares.  Never logged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PeerPresenceObservation {
    pub(crate) state: PeerBeaconObservation,
    /// The live beacon's boot identifier.
    pub(crate) beacon_boot: Option<String>,
    /// The marker's boot identifier, only when `state` is `Departed`.
    pub(crate) departed_boot: Option<String>,
}

/// Attempts a starting relay makes to delete its node's departure marker
/// before it refuses to start.
pub const DEPARTURE_CLEAR_ATTEMPTS: u8 = 3;

/// The wait before the second attempt; it doubles before each later one.
pub const DEPARTURE_CLEAR_BACKOFF: Duration = Duration::from_millis(250);

/// Delete `node_id`'s departure marker before a starting relay binds its
/// private peer endpoint or serves any listener (task row E1-33), so a marker
/// its previous boot left can never be read beside this process.
///
/// Bounded: at most [`DEPARTURE_CLEAR_ATTEMPTS`] attempts of
/// [`RELAY_BEACON_OPERATION_DEADLINE`] each, with a doubling wait from
/// [`DEPARTURE_CLEAR_BACKOFF`] between them.  Only a failure that another
/// attempt can change is retried (no answer, a connection or command
/// failure, a lost reply); a refusal ends the attempts at once.
///
/// # Errors
/// [`RelayBeaconError::DepartureMarkerNotCleared`] with the last failure's
/// kind when no attempt was acknowledged; the relay then fails closed and
/// does not start.
pub async fn clear_departure_marker_before_start(
    catalog: &SharedCatalog,
    deployment_incarnation: &str,
    node_id: &str,
) -> Result<bool, RelayBeaconError> {
    let mut backoff = DEPARTURE_CLEAR_BACKOFF;
    let mut attempts = 0;
    loop {
        attempts += 1;
        let cause = match tokio::time::timeout(
            RELAY_BEACON_OPERATION_DEADLINE,
            catalog.clear_relay_departure(deployment_incarnation, node_id),
        )
        .await
        {
            Ok(Ok(cleared)) => return Ok(cleared),
            Ok(Err(error)) => DepartureClearFailure::classify(&error),
            Err(_) => DepartureClearFailure::Deadline,
        };
        if !cause.transient() || attempts >= DEPARTURE_CLEAR_ATTEMPTS {
            return Err(RelayBeaconError::DepartureMarkerNotCleared { cause, attempts });
        }
        tokio::time::sleep(backoff).await;
        backoff = backoff.saturating_mul(2);
    }
}

impl PeerBeaconObservation {
    /// The decision table over one successful read of a peer's beacon and
    /// departure marker.  A live beacon wins whatever else is there.
    pub(crate) fn from_presence(presence: &tunnel_catalog::RelayPresence) -> Self {
        match (&presence.beacon, &presence.departed) {
            (Some(_), _) => Self::Present,
            (None, Some(_)) => Self::Departed,
            (None, None) => Self::Absent,
        }
    }
}

/// Payload-free counters of this relay's beacon activity.  No key, boot
/// identifier or peer identity is exposed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RelayLivenessDiagnostics {
    /// Beacon writes the authority acknowledged.
    pub beacon_writes: u64,
    /// Beacon writes that failed or exceeded their deadline.  Each is
    /// retried on the next refresh period and never changes readiness.
    pub beacon_write_failures: u64,
    /// Reads of a peer's beacon that failed or exceeded their deadline.  A
    /// failed read never excuses the peer.
    pub beacon_read_failures: u64,
    /// Whether the last beacon write was acknowledged.
    pub last_write_ok: bool,
    /// Graceful departures this process published (0 or 1).
    pub departures_published: u64,
    /// Departure publications that failed or exceeded their deadline; the
    /// peers then fall back to the absence confirmations.
    pub departure_failures: u64,
    /// Passes on which a peer's departure marker excused it at once.
    pub peer_departures_observed: u64,
}

/// How long a fixture may hold a published departure before the relay goes
/// on with its shutdown regardless.
#[cfg(feature = "test-hooks")]
pub const DEPARTURE_BARRIER_BOUND: Duration = Duration::from_secs(5);

/// A fixture-only hold inside [`RelayLiveness::publish_departure`], after the
/// authority acknowledged the marker and before the publication returns to
/// the stopping relay.  A gate arms it to sample what is true at exactly that
/// point (task row E1-33).
///
/// It exists only in a build with the `test-hooks` feature, which no shipped
/// build enables, so a production relay can neither construct nor install
/// one.  The hold is further compiled only with `debug_assertions`: a release
/// build that does get the feature (a `--workspace --release` build unifies
/// it from the harness) has the type and an installer that does nothing.  Each [`Self::arm`] holds exactly one publication and starts a new
/// round: it clears what an earlier round left in [`Self::reached`] and
/// [`Self::release`].  A process publishes its departure at most once, so a
/// second round is only ever observed on a barrier shared between relays.
/// The hold is bounded by [`DEPARTURE_BARRIER_BOUND`].
#[cfg(feature = "test-hooks")]
#[derive(Debug)]
pub struct DepartureBarrier {
    armed: AtomicBool,
    reached: tokio::sync::watch::Sender<bool>,
    released: tokio::sync::watch::Sender<bool>,
}

#[cfg(feature = "test-hooks")]
impl DepartureBarrier {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            armed: AtomicBool::new(false),
            reached: tokio::sync::watch::Sender::new(false),
            released: tokio::sync::watch::Sender::new(false),
        })
    }

    /// Hold the next published departure until [`Self::release`], starting a
    /// new round.
    pub fn arm(&self) {
        self.reached.send_replace(false);
        self.released.send_replace(false);
        self.armed.store(true, Ordering::Release);
    }

    /// Resolves once a departure published since the last [`Self::arm`] is
    /// being, or has been, held.
    pub async fn reached(&self) {
        let mut reached = self.reached.subscribe();
        let _ = reached.wait_for(|reached| *reached).await;
    }

    /// Let the held relay go on with its shutdown.
    pub fn release(&self) {
        self.released.send_replace(true);
    }

    #[cfg(debug_assertions)]
    async fn hold(&self) {
        if !self.armed.swap(false, Ordering::AcqRel) {
            return;
        }
        let mut released = self.released.subscribe();
        self.reached.send_replace(true);
        let _ = tokio::time::timeout(DEPARTURE_BARRIER_BOUND, released.wait_for(|go| *go)).await;
    }
}

/// This relay process's liveness beacon and its view of its peers' beacons.
pub struct RelayLiveness {
    catalog: SharedCatalog,
    beacon: RelayBeacon,
    timing: RelayBeaconTiming,
    writes: AtomicU64,
    write_failures: AtomicU64,
    read_failures: AtomicU64,
    last_write_ok: AtomicBool,
    /// Set before the departure is published and never cleared: from then
    /// on this process writes no beacon.
    departing: AtomicBool,
    /// A failed request has started the one look for a departure marker.
    departure_look: AtomicBool,
    departures_published: AtomicU64,
    departure_failures: AtomicU64,
    peer_departures_observed: AtomicU64,
    /// Fixture-only; never installed by `tunnel-relay serve`.
    #[cfg(feature = "test-hooks")]
    departure_barrier: std::sync::OnceLock<Arc<DepartureBarrier>>,
}

impl fmt::Debug for RelayLiveness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayLiveness")
            .field("node_id", &self.beacon.node_id)
            .field("timing", &self.timing)
            .field("diagnostics", &self.diagnostics())
            .finish_non_exhaustive()
    }
}

impl RelayLiveness {
    /// Build the liveness state for one relay process.  Nothing is written
    /// until [`Self::spawn_refresh`].
    ///
    /// # Errors
    /// An empty deployment incarnation, node or boot identifier.
    pub fn new(
        catalog: SharedCatalog,
        deployment_incarnation: impl Into<String>,
        node_id: impl Into<String>,
        boot_id: impl Into<String>,
        timing: RelayBeaconTiming,
    ) -> Result<Arc<Self>, RelayBeaconError> {
        let beacon = RelayBeacon {
            deployment_incarnation: deployment_incarnation.into(),
            node_id: node_id.into(),
            boot_id: boot_id.into(),
        };
        if beacon.deployment_incarnation.trim().is_empty()
            || beacon.node_id.trim().is_empty()
            || beacon.boot_id.trim().is_empty()
        {
            return Err(RelayBeaconError::InvalidIdentity);
        }
        Ok(Arc::new(Self {
            catalog,
            beacon,
            timing,
            writes: AtomicU64::new(0),
            write_failures: AtomicU64::new(0),
            read_failures: AtomicU64::new(0),
            last_write_ok: AtomicBool::new(false),
            departing: AtomicBool::new(false),
            departure_look: AtomicBool::new(false),
            departures_published: AtomicU64::new(0),
            departure_failures: AtomicU64::new(0),
            peer_departures_observed: AtomicU64::new(0),
            #[cfg(feature = "test-hooks")]
            departure_barrier: std::sync::OnceLock::new(),
        }))
    }

    /// Install the fixture-only hold (see [`DepartureBarrier`]).  The first
    /// installation wins.
    #[cfg(feature = "test-hooks")]
    pub fn install_departure_barrier(&self, barrier: Arc<DepartureBarrier>) {
        let _ = self.departure_barrier.set(barrier);
    }

    /// The validated timing this beacon is written with.
    #[must_use]
    pub fn timing(&self) -> RelayBeaconTiming {
        self.timing
    }

    /// The current counters.
    #[must_use]
    pub fn diagnostics(&self) -> RelayLivenessDiagnostics {
        RelayLivenessDiagnostics {
            beacon_writes: self.writes.load(Ordering::Relaxed),
            beacon_write_failures: self.write_failures.load(Ordering::Relaxed),
            beacon_read_failures: self.read_failures.load(Ordering::Relaxed),
            last_write_ok: self.last_write_ok.load(Ordering::Relaxed),
            departures_published: self.departures_published.load(Ordering::Relaxed),
            departure_failures: self.departure_failures.load(Ordering::Relaxed),
            peer_departures_observed: self.peer_departures_observed.load(Ordering::Relaxed),
        }
    }

    /// Write the beacon once, bounded by
    /// [`RELAY_BEACON_OPERATION_DEADLINE`].  A failure is counted and left
    /// to the next refresh; it never changes this relay's readiness.
    pub async fn refresh_once(&self) -> bool {
        // A process that has announced its departure writes no beacon.  A
        // write already in flight is refused by the authority while the
        // marker lives.
        if self.departing.load(Ordering::Acquire) {
            return false;
        }
        let written = matches!(
            tokio::time::timeout(
                RELAY_BEACON_OPERATION_DEADLINE,
                self.catalog
                    .refresh_relay_beacon(&self.beacon, self.timing.ttl),
            )
            .await,
            Ok(Ok(()))
        );
        if written {
            self.writes.fetch_add(1, Ordering::Relaxed);
        } else {
            self.write_failures.fetch_add(1, Ordering::Relaxed);
        }
        let previous = self.last_write_ok.swap(written, Ordering::Relaxed);
        if previous && !written {
            tracing::warn!(
                node_id = %self.beacon.node_id,
                "relay liveness beacon write failed; retrying on the next refresh period"
            );
        } else if !previous && written && self.writes.load(Ordering::Relaxed) > 1 {
            tracing::info!(
                node_id = %self.beacon.node_id,
                "relay liveness beacon write recovered"
            );
        }
        written
    }

    /// Start the one task that keeps this process's beacon alive.  It writes
    /// at once and then every refresh period until `cancel` fires.  It does
    /// not delete the beacon: a graceful shutdown calls [`Self::clear`] after
    /// the relay has drained and released ownership.
    pub fn spawn_refresh(self: &Arc<Self>, cancel: CancellationToken) -> JoinHandle<()> {
        let liveness = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(liveness.timing.refresh);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => break,
                            _ = liveness.refresh_once() => {}
                        }
                    }
                }
            }
        })
    }

    /// Best-effort delete of this process's own beacon, so a planned restart
    /// is excused by its peers without waiting out the lifetime.  Only this
    /// exact boot's beacon is removed; a failure leaves it to lapse.
    pub async fn clear(&self) -> bool {
        matches!(
            tokio::time::timeout(
                RELAY_BEACON_OPERATION_DEADLINE,
                self.catalog.clear_relay_beacon(&self.beacon),
            )
            .await,
            Ok(Ok(true))
        )
    }

    /// Announce a graceful stop (task row E1-33): stop writing the beacon,
    /// then write the departure marker and delete this boot's beacon in one
    /// bounded step.  The caller must already have stopped every session and
    /// released what this relay owned, and must not yet have closed its peer
    /// listener.  Best effort: a failure is counted and the peers fall back
    /// to the absence confirmations.  Idempotent.
    pub async fn publish_departure(&self) -> bool {
        self.departing.store(true, Ordering::Release);
        let published = matches!(
            tokio::time::timeout(
                RELAY_BEACON_OPERATION_DEADLINE,
                self.catalog
                    .publish_relay_departure(&self.beacon, self.timing.ttl),
            )
            .await,
            Ok(Ok(()))
        );
        if published {
            self.departures_published.fetch_add(1, Ordering::Relaxed);
            tracing::info!(
                node_id = %self.beacon.node_id,
                "relay published its graceful departure; peers excuse it without confirmations"
            );
            // The hold itself is compiled only into a debug build.  The
            // harness turns `test-hooks` on as a dependency feature, so a
            // `--workspace --release` build unifies it into the relay
            // binary; a `compile_error!` here would break those builds
            // (`scripts/m7-local-source-parity-build.sh --profile release`),
            // so instead no release build can contain the hold at all.
            #[cfg(all(feature = "test-hooks", debug_assertions))]
            if let Some(barrier) = self.departure_barrier.get() {
                barrier.hold().await;
            }
        } else {
            self.departure_failures.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                node_id = %self.beacon.node_id,
                "relay departure publication failed; peers fall back to absence confirmations"
            );
        }
        published
    }

    /// Whether this process has begun announcing its departure.
    #[must_use]
    pub fn departing(&self) -> bool {
        self.departing.load(Ordering::Acquire)
    }

    /// The verdict alone of [`Self::observe_peer_presence`].
    #[cfg(test)]
    pub(crate) async fn observe_peer(&self, node_id: &str) -> PeerBeaconObservation {
        self.observe_peer_presence(node_id).await.state
    }

    /// [`Self::observe_peer`] with the boot identifiers read.
    pub(crate) async fn observe_peer_presence(&self, node_id: &str) -> PeerPresenceObservation {
        match tokio::time::timeout(
            RELAY_BEACON_OPERATION_DEADLINE,
            self.catalog
                .read_relay_presence(&self.beacon.deployment_incarnation, node_id),
        )
        .await
        {
            Ok(Ok(presence)) => {
                let state = PeerBeaconObservation::from_presence(&presence);
                PeerPresenceObservation {
                    departed_boot: presence
                        .departed
                        .filter(|_| state == PeerBeaconObservation::Departed),
                    beacon_boot: presence.beacon,
                    state,
                }
            }
            Ok(Err(_)) | Err(_) => {
                self.read_failures.fetch_add(1, Ordering::Relaxed);
                PeerPresenceObservation {
                    state: PeerBeaconObservation::ReadFailed,
                    beacon_boot: None,
                    departed_boot: None,
                }
            }
        }
    }

    /// Begin one look for a departure marker outside a refresh pass, unless
    /// one is under way (task row MPATH-07).
    pub(crate) fn look_for_departure(self: &Arc<Self>) -> Option<DepartureLook> {
        self.departure_look
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| DepartureLook(Arc::clone(self)))
    }

    /// Count one route excused by its peer's departure marker.
    pub(crate) fn note_peer_departure_excuse(&self) {
        self.peer_departures_observed
            .fetch_add(1, Ordering::Relaxed);
    }
}

/// The one look for a departure marker that a failed request may start.
pub(crate) struct DepartureLook(Arc<RelayLiveness>);

impl DepartureLook {
    pub(crate) async fn observe(&self, node_id: &str) -> PeerPresenceObservation {
        self.0.observe_peer_presence(node_id).await
    }

    pub(crate) fn found(&self) {
        self.0.note_peer_departure_excuse();
    }
}

impl Drop for DepartureLook {
    fn drop(&mut self) {
        self.0.departure_look.store(false, Ordering::Release);
    }
}

#[cfg(test)]
#[path = "relay_beacon_tests.rs"]
pub(crate) mod tests;
