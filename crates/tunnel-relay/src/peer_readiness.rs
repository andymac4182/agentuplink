//! Bounded readiness state for the private relay-to-relay routes.
//!
//! Membership readiness is necessary but not sufficient for a cluster relay.
//! This module keeps the additional process-local facts which must be true
//! before public work is admitted: the private listener is bound, every
//! verified route required by the current membership snapshot has completed a
//! bounded authenticated probe, and a non-zero amount of peer capacity is
//! available.  It deliberately stores only bounded state and never exposes
//! endpoint or certificate details through its status snapshot.
//!
//! One required route may be satisfied without a successful probe (task row
//! E1-14): a route whose authenticated probe failed as unreachable **and**
//! whose relay liveness beacon the shared authority reported absent on
//! [`ABSENT_PEER_CONFIRMATIONS`] consecutive refresh passes is
//! [`PeerProbeState::Absent`].  An absent peer is excused from the readiness
//! gate while that observation is fresh; it is never routable, carries no
//! reachability proof and no capacity, and any other observation -- a beacon
//! that is present, a beacon read that failed, a capacity or identity
//! failure -- leaves or keeps the route unready exactly as before.  The
//! excuse changes availability only: signed membership, the pin set and what
//! is trusted are untouched.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering::SeqCst},
    },
    time::{Duration, Instant},
};

use crate::even_out::{LoadSample, PeerLoads, usable};
use chrono::{DateTime, Utc};
use tokio::sync::{mpsc, oneshot, watch};
use tunnel_cluster::membership::VerifiedMembership;

/// The signed membership policy caps an authorized deployment at 32 nodes.
/// Keep the readiness state no larger than that policy even if a caller is
/// handed an invalid or unbounded route iterator.
pub const MAX_REQUIRED_PEER_ROUTES: usize = 32;

/// The smallest amount of peer capacity that can support a ready relay.
pub const MIN_REQUIRED_PEER_CAPACITY: usize = 1;

/// The maximum number of authenticated probes allowed to be in flight during
/// one refresh pass.  This bounds bootstrap and recovery work independently
/// of the number of signed membership records.
pub const MAX_CONCURRENT_PEER_PROBES: usize = 4;

/// Default monotonic freshness bound for a successful route probe.
pub const DEFAULT_PEER_PROBE_TTL: Duration = Duration::from_secs(15);

/// Absolute deadline for one complete authenticated route probe.
///
/// This covers connection checkout or setup, request-stream reservation,
/// response headers, and the terminating empty-body read.  It is deliberately
/// independent of the transport's per-operation idle timeout so a peer which
/// sends periodic unrelated bytes cannot keep readiness admission alive.
pub const PEER_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the second question of a pass may take, to a peer whose new
/// process announced itself while the first one went unanswered.
pub(super) const RETURNED_PEER_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Consecutive refresh passes that must each find a required route's probe
/// unreachable and its relay liveness beacon absent before the route is
/// excused as [`PeerProbeState::Absent`] (task row E1-14).  One pass is never
/// enough, so a single read cannot excuse a peer; the passes are independent
/// reads of the shared authority.
pub const ABSENT_PEER_CONFIRMATIONS: u8 = 2;

/// Revision of the currently installed verified route and pin set.
pub type PeerReadinessRevision = u64;

/// The state of the private listener relevant to public readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerListenerState {
    /// The private listener has not completed its bind.
    Unbound,
    /// The private listener is accepting authenticated peer connections.
    Bound,
    /// Shutdown or drain has begun; new public work must fail closed.
    Draining,
}

/// The result of one bounded, authenticated route probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerProbeState {
    /// A route is in the required set but has not completed a current probe.
    Pending,
    /// The route completed mTLS, role, pin, and endpoint checks.
    Reachable,
    /// The route could not be reached or failed identity validation.
    Unreachable,
    /// The route could not obtain bounded transport capacity.
    CapacityExhausted,
    /// The route's probe failed as unreachable and the shared authority
    /// reported the peer's liveness beacon absent on
    /// [`ABSENT_PEER_CONFIRMATIONS`] consecutive passes (task row E1-14).
    /// The peer process is gone as far as shared evidence can tell.  The
    /// route is excused from the readiness gate while the observation is
    /// fresh; it is not reachable, not routable, and holds no proof.
    Absent,
}

/// Redacted state for one uniquely identified signed peer route.
///
/// The accessor intentionally returns only the signed node identifier and the
/// bounded probe state.  Endpoint, server-name, and SPKI values remain
/// private so diagnostics cannot turn route evidence into trust material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerRouteReadiness {
    pub node_id: String,
    pub state: PeerProbeState,
}

/// A route target derived from one verified signed membership record.
///
/// A signed membership record does not contain a boot ID.  The boot ID is
/// therefore intentionally absent here and is checked later when an owner
/// binding is selected.  The authenticated probe still verifies the relay
/// node role and one of the currently approved SPKI keys from this record.
#[derive(Clone, Eq, PartialEq)]
pub struct PeerRouteTarget {
    node_id: String,
    peer_endpoint: String,
    server_name: String,
    approved_spki_sha256: Vec<String>,
}

impl fmt::Debug for PeerRouteTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerRouteTarget")
            .field("node_id", &self.node_id)
            .field("approved_key_count", &self.approved_spki_sha256.len())
            .finish_non_exhaustive()
    }
}

impl PeerRouteTarget {
    #[cfg(test)]
    pub(crate) fn for_test(
        node_id: impl Into<String>,
        peer_endpoint: impl Into<String>,
        server_name: impl Into<String>,
        approved_spki_sha256: Vec<String>,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            peer_endpoint: peer_endpoint.into(),
            server_name: server_name.into(),
            approved_spki_sha256,
        }
    }

    /// Build a target from a membership record which has already passed the
    /// signed verifier.  Expired, revoked, and not-yet-active keys are
    /// excluded from the bounded probe pin set.  Activation honours the
    /// verifier's clock-skew allowance exactly as `bind_peer` does (M7-C171,
    /// option (a)); expiry is strict.
    #[must_use]
    pub fn from_verified_membership(
        membership: &VerifiedMembership,
        now: DateTime<Utc>,
    ) -> Option<Self> {
        if !membership.activated(membership.record().not_before, now)
            || membership.record().expires_at <= now
        {
            return None;
        }
        let mut approved_spki_sha256 = membership
            .keys()
            .iter()
            .filter(|key| {
                !key.revoked && membership.activated(key.not_before, now) && key.expires_at > now
            })
            .map(|key| key.spki_sha256.clone())
            .collect::<Vec<_>>();
        approved_spki_sha256.sort_unstable();
        approved_spki_sha256.dedup();
        if approved_spki_sha256.is_empty() {
            return None;
        }
        Some(Self {
            node_id: membership.node_id().to_owned(),
            peer_endpoint: membership.peer_endpoint().to_owned(),
            server_name: membership.server_name().to_owned(),
            approved_spki_sha256,
        })
    }

    /// The same with another relay's name, for tests with one real peer.
    #[cfg(test)]
    pub(crate) fn named(mut self, node_id: &str) -> Self {
        node_id.clone_into(&mut self.node_id);
        self
    }

    /// Build a one-pin route identity from an already verified binding.  This
    /// is used to mark an established route unavailable after a failed owner
    /// open without accepting caller-provided endpoint or pin strings.
    #[must_use]
    pub fn from_verified_binding(
        binding: &tunnel_cluster::membership::VerifiedPeerBinding,
    ) -> Self {
        Self {
            node_id: binding.node_id().to_owned(),
            peer_endpoint: binding.peer_endpoint().to_owned(),
            server_name: binding.server_name().to_owned(),
            approved_spki_sha256: vec![binding.spki_sha256().to_owned()],
        }
    }

    /// Return the signed node identifier used by the peer certificate role.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Return the signed private endpoint for the transport adapter.
    #[must_use]
    pub fn peer_endpoint(&self) -> &str {
        &self.peer_endpoint
    }

    /// Return the signed TLS server name for the transport adapter.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Return the currently approved SPKI digests for this target.
    #[must_use]
    pub fn approved_spki_sha256(&self) -> &[String] {
        &self.approved_spki_sha256
    }

    fn key(&self) -> PeerRouteKey {
        PeerRouteKey {
            node_id: self.node_id.clone(),
            peer_endpoint: self.peer_endpoint.clone(),
            server_name: self.server_name.clone(),
        }
    }

    fn same_pins(&self, other: &Self) -> bool {
        self.approved_spki_sha256 == other.approved_spki_sha256
    }

    /// Match an observation derived from one authenticated binding to the
    /// signed route target.  Endpoint and node identity must match exactly;
    /// the observed binding pin only needs to be a member of the signed pin
    /// overlap set.
    fn matches_route_observation(&self, observation: &Self) -> bool {
        self.key() == observation.key()
            && observation.approved_spki_sha256.iter().any(|pin| {
                self.approved_spki_sha256
                    .iter()
                    .any(|approved| approved == pin)
            })
    }
}

/// A redacted readiness snapshot suitable for bounded in-process checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerReadinessSnapshot {
    /// Current listener state.
    pub listener: PeerListenerState,
    /// Whether the current verified route set has been installed.
    pub routes_known: bool,
    /// Number of routes required by that set.
    pub required_routes: usize,
    /// Number of routes with a successful current probe.
    pub reachable_routes: usize,
    /// Number of routes with a current successful probe and capacity floor.
    pub capacity_ready_routes: usize,
    /// Current observed/configured available peer capacity.
    pub available_capacity: Option<usize>,
    /// Minimum capacity required for readiness.
    pub required_capacity: usize,
    /// Monotonic revision of the installed route and pin set.  It moves on
    /// every route-set install and also on a trust withdrawal and on a probe
    /// reset, so it does not count refresh passes.
    pub revision: PeerReadinessRevision,
    /// Non-empty route sets installed so far: one for each refresh pass that
    /// had peers to require (task row E1-34).  A pass installs its set
    /// before it probes.  Diagnostic only; nothing is fenced by it.
    pub route_installs: u64,
    /// Number of required routes currently excused as absent: state
    /// [`PeerProbeState::Absent`] with a fresh absence observation.  These
    /// are counted in `required_routes` and never in `reachable_routes` or
    /// `capacity_ready_routes`.
    pub excused_routes: usize,
    /// Of `excused_routes`, those excused by the peer's graceful-departure
    /// marker instead of by absence confirmations (task row E1-33).
    pub excused_by_departure_routes: usize,
}

/// Bounded readiness errors.  They do not include endpoints, pins, payloads,
/// or backend error text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerReadinessError {
    /// The required capacity floor is zero or otherwise invalid.
    InvalidCapacity,
    /// A zero probe freshness bound would immediately make every route stale.
    InvalidProbeTtl,
    /// A route set exceeded the signed deployment bound.
    TooManyRoutes { observed: usize, maximum: usize },
    /// A probe result referred to a route which is not currently required.
    UnknownRoute,
    /// The task owning the route table is gone, so the change was not
    /// applied.  Readiness reads not ready from then on.
    OwnerUnavailable,
}

impl fmt::Display for PeerReadinessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCapacity => formatter.write_str("peer readiness capacity is invalid"),
            Self::InvalidProbeTtl => {
                formatter.write_str("peer readiness probe freshness is invalid")
            }
            Self::TooManyRoutes { observed, maximum } => write!(
                formatter,
                "peer readiness route count exceeds bound: {observed} > {maximum}"
            ),
            Self::UnknownRoute => formatter.write_str("peer readiness route is not required"),
            Self::OwnerUnavailable => formatter.write_str("peer readiness owner is unavailable"),
        }
    }
}

impl std::error::Error for PeerReadinessError {}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct PeerRouteKey {
    node_id: String,
    peer_endpoint: String,
    server_name: String,
}

/// One required route and its probe evidence.
#[derive(Clone, Debug)]
struct RequiredRoute {
    target: PeerRouteTarget,
    state: PeerProbeState,
    /// When the last probe found the peer there, with room or without.
    last_probe: Option<Instant>,
    /// The same, and a later failure does not end it.
    answered: Option<Instant>,
    available_capacity: Option<usize>,
    /// The approved SPKI digest the last successful probe authenticated, when
    /// the prober reported it.
    proven_spki: Option<String>,
    /// An optional load from the very same authenticated, empty probe.
    load: Option<LoadSample>,
    /// Unreachable marks issued against this route.  A failed open raises
    /// it synchronously, before it awaits anything, so the mark stands
    /// however the caller is cancelled and however full the owner's queue
    /// is.  The cell follows the route key across route-set replacements.
    marks: Arc<AtomicU64>,
    /// How many of those marks this table already reflects.  A route whose
    /// two counts differ reads unreachable until the owner folds the rest.
    marks_folded: u64,
    /// Consecutive passes that found the probe unreachable and the liveness
    /// beacon absent, capped at [`ABSENT_PEER_CONFIRMATIONS`].  Any other
    /// published probe outcome resets it.
    absence_confirmations: u8,
    /// When the route was last confirmed absent.  Set only in
    /// [`PeerProbeState::Absent`]; its freshness is measured at read time
    /// against the probe freshness bound.
    last_absence: Option<Instant>,
    /// Whether this run of absence was begun by the peer's
    /// graceful-departure marker instead of by confirmations (E1-33).
    /// Diagnostic only; cleared with the absence.
    excused_by_departure: bool,
    /// The boot identifier of the beacon last read while this route's probe
    /// was answered (E1-33).  Compared with a departure marker's boot;
    /// never exposed.  Kept across absence: it is what the marker must name.
    beacon_boot: Option<String>,
    /// [`RouteTable::news`] when something was last learned about the peer
    /// that a departure marker read before cannot answer: a pass published
    /// an outcome other than a confirmed absence, another boot was seen, all
    /// probes were withdrawn, or the route became required.
    heard: u64,
    /// The look for this peer's departure marker that is under way outside
    /// the refresh passes: one more than the `heard` it last read under, or
    /// 0.  Follows the route key as `marks` does.
    looking: Arc<AtomicU64>,
}

impl RequiredRoute {
    /// Drop every absence observation.  Called whenever the route leaves, or
    /// fails to reach, [`PeerProbeState::Absent`] by any observation other
    /// than another confirmed absence.
    fn clear_absence(&mut self) {
        self.absence_confirmations = 0;
        self.last_absence = None;
        self.excused_by_departure = false;
    }

    /// Whether this route's evidence survives the signed target `target`
    /// for the same route key: the pin set is unchanged, or the key the last
    /// successful probe authenticated is still approved (M8-C30).  When it
    /// does not, installing `target` resets the route to
    /// [`PeerProbeState::Pending`].  The one rule serves the install
    /// ([`RouteTable::replace_routes`]) and the read
    /// ([`RouteTable::evidence_covers`]), so they cannot disagree (E1-43).
    fn survives(&self, target: &PeerRouteTarget) -> bool {
        self.target.same_pins(target)
            || self.proven_spki.as_ref().is_some_and(|proven| {
                target
                    .approved_spki_sha256()
                    .iter()
                    .any(|pin| pin == proven)
            })
    }

    /// Whether this route is excused as absent right now.
    fn excused(&self, freshness: Duration) -> bool {
        self.excused_at(freshness, Instant::now)
    }

    // A scan can supply one time for every route. Other readers need
    // the clock only when there is an absence to check.
    fn excused_at(&self, freshness: Duration, now: impl FnOnce() -> Instant) -> bool {
        self.state == PeerProbeState::Absent
            && self
                .last_absence
                .is_some_and(|last| now().saturating_duration_since(last) <= freshness)
    }
}

/// The one look for a withdrawn route's departure marker that is under way
/// outside the refresh passes.  Another can begin once this is dropped, or
/// once there is news of the peer: what a read of this one still brings is
/// older than that, and does not count.
#[derive(Debug)]
pub(super) struct DepartureLook {
    target: PeerRouteTarget,
    heard: u64,
    looking: Arc<AtomicU64>,
}

impl DepartureLook {
    /// What `looking` holds while a look reads under `heard`.
    const fn ticket(heard: u64) -> u64 {
        heard.saturating_add(1)
    }

    pub(super) fn node_id(&self) -> &str {
        self.target.node_id()
    }
}

impl Drop for DepartureLook {
    fn drop(&mut self) {
        // A later look may have taken over.
        let _ = self
            .looking
            .compare_exchange(Self::ticket(self.heard), 0, SeqCst, SeqCst);
    }
}

/// How one change moved its route into or out of
/// [`PeerProbeState::Absent`].  Decided by the owner of the table, so two
/// observers of one absence do not both see it begin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AbsenceChange {
    Began { by_departure: bool },
    Ended,
}

/// What a refresh pass found out about a peer that did not answer its probe
/// as it should.
#[derive(Clone, Copy, Debug)]
pub(super) enum ProbeFailure<'a> {
    /// No answer, no beacon, and the departure marker of this boot.
    Departed(&'a str),
    /// No answer and no beacon.
    Absent,
    /// Anything else, as this state.
    Other(PeerProbeState),
}

/// Table-wide withdrawals issued so far.  Each is raised synchronously by
/// the withdrawing caller; the table records how many it reflects.
#[derive(Debug, Default)]
struct WithdrawalCounters {
    /// The required route set was replaced by the empty set.
    trust: AtomicU64,
    /// Every probe and capacity observation was withdrawn.
    probe_resets: AtomicU64,
    /// The available peer capacity was withdrawn.
    capacity_clears: AtomicU64,
    /// Local settling time for opt-in rebalancing only. Zero until the
    /// first load observation. This never fences a route-table command.
    ready_period: AtomicU64,
}

/// One reading of [`WithdrawalCounters`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Withdrawals {
    trust: u64,
    probe_resets: u64,
    capacity_clears: u64,
}

impl WithdrawalCounters {
    fn interrupt_settling(&self) {
        if self.ready_period.load(SeqCst) != 0 {
            self.ready_period.fetch_add(1, SeqCst);
        }
    }

    fn issued(&self) -> Withdrawals {
        Withdrawals {
            trust: self.trust.load(SeqCst),
            probe_resets: self.probe_resets.load(SeqCst),
            capacity_clears: self.capacity_clears.load(SeqCst),
        }
    }
}

/// Every withdrawal issued against one table at one reading: the
/// table-wide counts and each route's mark count, in route order.
#[derive(Debug, Eq, PartialEq)]
struct Issued {
    withdrawals: Withdrawals,
    marks: Vec<u64>,
}

/// The withdrawals a change had seen when it was issued.  The owner applies
/// a change that would make readiness *more* ready only if no withdrawal it
/// could undo was issued after it, so a queued older observation never
/// erases a newer withdrawal.
#[derive(Clone, Copy, Debug)]
struct Stamp {
    withdrawals: Withdrawals,
    /// The mark count of the change's route, when it names an installed one.
    route_marks: Option<u64>,
}

/// The route, probe and capacity table.  Exactly one task owns the mutable
/// copy; every reader samples an immutable published snapshot of it.
#[derive(Clone, Debug)]
struct RouteTable {
    routes_known: bool,
    routes: BTreeMap<PeerRouteKey, RequiredRoute>,
    available_capacity: Option<usize>,
    required_capacity: usize,
    /// See [`PeerReadiness::tolerating`].
    tolerated_unreachable: usize,
    probe_ttl: Duration,
    revision: PeerReadinessRevision,
    /// See [`PeerReadinessSnapshot::route_installs`].
    route_installs: u64,
    /// The table-wide withdrawals this table reflects.
    folded: Withdrawals,
    /// Counts what [`RequiredRoute::heard`] dates.  One count for all routes
    /// and never reset, so a route that comes back cannot repeat a number.
    news: u64,
    /// The most recent `news` at which a peer began reporting a load,
    /// including after a lapse shorter than the rebalancer's poll interval.
    load_generation: u64,
}

/// One change to the route table.  A change is applied whole by the owning
/// task and published before the caller is answered.
#[derive(Debug)]
enum RouteTableChange {
    /// Nothing but the withdrawals issued so far.  Every withdrawal is
    /// issued synchronously and then asks for this, so losing the request
    /// loses nothing: readers already see the withdrawal, and the owner
    /// folds it in before whatever change it applies next.
    Fold,
    SetAvailableCapacity(usize),
    /// A non-empty, deduplicated route set already checked against the
    /// route bound.
    ReplaceRoutes(Vec<PeerRouteTarget>),
    /// `revision: None` means "whatever revision is installed when the
    /// owner applies this".
    RecordProbe {
        revision: Option<PeerReadinessRevision>,
        target: PeerRouteTarget,
        probe: PeerProbeState,
        proven_spki: Option<String>,
        load: Option<LoadSample>,
    },
    /// One refresh pass found the route's probe unreachable and its relay
    /// liveness beacon absent.  `revision` as for `RecordProbe`.
    /// `departed_boot`: the same read found the peer's graceful-departure
    /// marker, written by this boot.  It excuses the route on this pass only
    /// when it names the boot whose beacon this table last recorded for the
    /// route (task row E1-33); otherwise the pass counts as plain absence.
    RecordAbsence {
        revision: Option<PeerReadinessRevision>,
        target: PeerRouteTarget,
        departed_boot: Option<String>,
    },
    /// A failed request, not a refresh pass, read the marker of
    /// `departed_boot`.  It excuses the route under the rule of
    /// `RecordAbsence`, and only while the route is withdrawn.  Otherwise it
    /// changes nothing, not even the confirmations.
    RecordDepartureOfWithdrawn {
        target: PeerRouteTarget,
        /// [`RequiredRoute::heard`] before the marker was read.
        heard: u64,
        departed_boot: String,
    },
    /// The boot identifier of the beacon read while the route's probe was
    /// answered.  Fenced as a probe result is.
    RecordBeaconBoot {
        revision: Option<PeerReadinessRevision>,
        target: PeerRouteTarget,
        boot_id: String,
    },
    SetRouteCapacity {
        revision: Option<PeerReadinessRevision>,
        target: PeerRouteTarget,
        available_capacity: usize,
    },
}

/// What one applied change did.
#[derive(Clone, Copy, Debug)]
struct Applied {
    /// The route-set revision after the change.
    revision: PeerReadinessRevision,
    /// `false` when the change was stale -- fenced by its revision, or
    /// issued before a withdrawal it would have undone -- and was ignored.
    published: bool,
    /// What it did to its route's absence, if anything.
    absence: Option<AbsenceChange>,
}

impl RouteTableChange {
    /// The one route this change is about.
    fn route(&self) -> Option<PeerRouteKey> {
        match self {
            Self::Fold | Self::SetAvailableCapacity(_) | Self::ReplaceRoutes(_) => None,
            Self::RecordProbe { target, .. }
            | Self::RecordAbsence { target, .. }
            | Self::RecordDepartureOfWithdrawn { target, .. }
            | Self::RecordBeaconBoot { target, .. }
            | Self::SetRouteCapacity { target, .. } => Some(target.key()),
        }
    }
}

impl RouteTable {
    /// Read every withdrawal issued against this table.
    fn issued(&self, counters: &WithdrawalCounters) -> Issued {
        Issued {
            withdrawals: counters.issued(),
            marks: self
                .routes
                .values()
                .map(|route| route.marks.load(SeqCst))
                .collect(),
        }
    }

    /// Whether `issued` holds a withdrawal this table does not reflect.
    fn lags(&self, issued: &Issued) -> bool {
        issued.withdrawals != self.folded
            || self
                .routes
                .values()
                .zip(&issued.marks)
                .any(|(route, marks)| route.marks_folded != *marks)
    }

    /// Bring the table up to the withdrawals in `issued`.  The owner does
    /// this before every change; a reader that samples a lagging table does
    /// the same to its own copy, so both see exactly the same result.
    fn fold(&mut self, issued: &Issued) {
        for (route, marks) in self.routes.values_mut().zip(&issued.marks) {
            if route.marks_folded != *marks {
                route.marks_folded = *marks;
                // A failed open is exactly what an absent peer produces, so
                // it is no evidence against the absence and does not end the
                // excuse: the route already holds no proof and no capacity,
                // and only the refresh pass -- which re-reads the beacon --
                // decides whether it stays excused.  Every other state reads
                // unreachable, as before.
                if route.state != PeerProbeState::Absent {
                    route.state = PeerProbeState::Unreachable;
                }
                route.available_capacity = None;
                route.proven_spki = None;
                route.load = None;
            }
        }
        if issued.withdrawals.trust != self.folded.trust {
            self.replace_routes(Vec::new());
        }
        if issued.withdrawals.probe_resets != self.folded.probe_resets {
            self.revision = self.revision.saturating_add(1);
            self.available_capacity = None;
            // Counted one by one: a reader may have folded some of them.
            self.news = self
                .news
                .saturating_add(issued.withdrawals.probe_resets - self.folded.probe_resets);
            for route in self.routes.values_mut() {
                route.heard = self.news;
                route.state = PeerProbeState::Pending;
                route.last_probe = None;
                route.available_capacity = None;
                route.proven_spki = None;
                route.load = None;
                route.clear_absence();
            }
        }
        if issued.withdrawals.capacity_clears != self.folded.capacity_clears {
            self.available_capacity = None;
            for route in self.routes.values_mut() {
                route.load = None;
            }
        }
        self.folded = issued.withdrawals;
    }

    /// The only place the route table changes, besides [`Self::fold`], which
    /// the owner always runs first.
    fn apply(
        &mut self,
        change: RouteTableChange,
        stamp: Stamp,
    ) -> Result<Applied, PeerReadinessError> {
        let seen = stamp.withdrawals;
        let route = change.route();
        let was_absent = self.is_absent(route.as_ref());
        let news = self.news.saturating_add(1);
        let mut published = true;
        match change {
            RouteTableChange::Fold => {}
            RouteTableChange::SetAvailableCapacity(available_capacity) => {
                if seen.probe_resets == self.folded.probe_resets
                    && seen.capacity_clears == self.folded.capacity_clears
                {
                    self.available_capacity = Some(available_capacity);
                } else {
                    published = false;
                }
            }
            RouteTableChange::ReplaceRoutes(targets) => {
                if seen.trust == self.folded.trust {
                    self.replace_routes(targets);
                } else {
                    published = false;
                }
            }
            RouteTableChange::RecordProbe {
                revision,
                target,
                probe,
                proven_spki,
                load,
            } => {
                // The outcome and its proof, if any, change together, so no
                // interleaved unreachable mark or reset can leave an
                // `Unreachable` route carrying a proof.
                if revision.is_some_and(|revision| revision != self.revision)
                    || seen.trust != self.folded.trust
                    || seen.probe_resets != self.folded.probe_resets
                {
                    published = false;
                } else {
                    let ttl = self.probe_ttl;
                    let required = self.required_route_mut(&target)?;
                    if probe == PeerProbeState::Reachable
                        && stamp
                            .route_marks
                            .is_some_and(|marks| marks != required.marks_folded)
                    {
                        // The route was marked unreachable after this
                        // success was issued; the mark stands.
                        published = false;
                    } else {
                        // `Absent` is reached only through `RecordAbsence`,
                        // which counts confirmations; a caller that names it
                        // here has no beacon evidence and records the plain
                        // failure instead.
                        let probe = if probe == PeerProbeState::Absent {
                            PeerProbeState::Unreachable
                        } else {
                            probe
                        };
                        // A normal successful refresh extends the same
                        // evidence. A new load after a failure, a missing
                        // header, stale proof or a peer restart cannot.
                        let now = Instant::now();
                        let continuing = required.load.zip(load).is_some_and(|(old, new)| {
                            usable(old, now)
                                && new.0.ready_for >= old.0.ready_for
                                && required
                                    .last_probe
                                    .is_some_and(|at| now.saturating_duration_since(at) <= ttl)
                        });
                        required.heard = news;
                        required.state = probe;
                        required.proven_spki =
                            proven_spki.filter(|_| probe == PeerProbeState::Reachable);
                        required.load = load.filter(|_| required.proven_spki.is_some());
                        required.last_probe = matches!(
                            probe,
                            PeerProbeState::Reachable | PeerProbeState::CapacityExhausted
                        )
                        .then(Instant::now);
                        required.answered = required.last_probe.or(required.answered);
                        required.available_capacity = match probe {
                            PeerProbeState::Reachable => Some(1),
                            PeerProbeState::CapacityExhausted => Some(0),
                            PeerProbeState::Pending
                            | PeerProbeState::Unreachable
                            | PeerProbeState::Absent => None,
                        };
                        // Any published outcome other than another confirmed
                        // absence restarts the confirmation run: a beacon
                        // that is present again, a failed beacon read and a
                        // successful probe all arrive here.
                        required.clear_absence();
                        if required.load.is_some() && !continuing {
                            self.load_generation = news;
                        }
                        self.news = news;
                    }
                }
            }
            RouteTableChange::RecordBeaconBoot {
                revision,
                target,
                boot_id,
            } => {
                if revision.is_some_and(|revision| revision != self.revision)
                    || seen.trust != self.folded.trust
                    || seen.probe_resets != self.folded.probe_resets
                {
                    published = false;
                } else {
                    let required = self.required_route_mut(&target)?;
                    if required.beacon_boot.as_ref() != Some(&boot_id) {
                        if required.beacon_boot.is_some() {
                            required.load = None;
                        }
                        required.heard = news;
                        required.beacon_boot = Some(boot_id);
                        self.news = news;
                    }
                }
            }
            RouteTableChange::RecordAbsence {
                revision,
                target,
                departed_boot,
            } => {
                // Fenced by revision, trust and probe resets exactly as a
                // probe result is.  It is not fenced by the route's failure
                // marks: a failed open agrees with an absence, so a mark
                // issued after this observation does not contradict it.
                if revision.is_some_and(|revision| revision != self.revision)
                    || seen.trust != self.folded.trust
                    || seen.probe_resets != self.folded.probe_resets
                {
                    published = false;
                } else {
                    let required = self.required_route_mut(&target)?;
                    // Only the boot this relay itself saw running can
                    // announce its own stop to it.  A marker from any other
                    // boot (an earlier one, or one never observed) proves
                    // nothing about the process that is not answering now.
                    let departed = departed_boot.is_some() && departed_boot == required.beacon_boot;
                    // A departure marker stands in for the remaining
                    // confirmations: the peer announced its stop itself.
                    required.absence_confirmations = if departed {
                        ABSENT_PEER_CONFIRMATIONS
                    } else {
                        required
                            .absence_confirmations
                            .saturating_add(1)
                            .min(ABSENT_PEER_CONFIRMATIONS)
                    };
                    if departed {
                        required.excused_by_departure = true;
                    }
                    // An absent or unreachable route carries no proof, no
                    // successful probe and no capacity.
                    required.proven_spki = None;
                    required.load = None;
                    required.last_probe = None;
                    required.available_capacity = None;
                    if required.absence_confirmations >= ABSENT_PEER_CONFIRMATIONS {
                        required.state = PeerProbeState::Absent;
                        required.last_absence = Some(Instant::now());
                    } else {
                        required.state = PeerProbeState::Unreachable;
                        required.last_absence = None;
                    }
                }
            }
            RouteTableChange::RecordDepartureOfWithdrawn {
                target,
                heard,
                departed_boot,
            } => {
                published = false;
                if seen.trust == self.folded.trust && seen.probe_resets == self.folded.probe_resets
                {
                    let required = self.required_route_mut(&target)?;
                    // Checked here, where every earlier change is applied:
                    // what was learned after the marker was read is newer
                    // than the marker, also if the route was withdrawn again.
                    if required.heard == heard
                        && required.state == PeerProbeState::Unreachable
                        && required.beacon_boot.as_deref() == Some(departed_boot.as_str())
                    {
                        required.state = PeerProbeState::Absent;
                        required.proven_spki = None;
                        required.load = None;
                        required.last_probe = None;
                        required.available_capacity = None;
                        required.absence_confirmations = ABSENT_PEER_CONFIRMATIONS;
                        required.excused_by_departure = true;
                        required.last_absence = Some(Instant::now());
                        published = true;
                    }
                }
            }
            RouteTableChange::SetRouteCapacity {
                revision,
                target,
                available_capacity,
            } => {
                if revision.is_some_and(|revision| revision != self.revision)
                    || seen.trust != self.folded.trust
                    || seen.probe_resets != self.folded.probe_resets
                {
                    published = false;
                } else {
                    let required_capacity = self.required_capacity;
                    let required = self.required_route_mut(&target)?;
                    if available_capacity >= required_capacity
                        && stamp
                            .route_marks
                            .is_some_and(|marks| marks != required.marks_folded)
                    {
                        published = false;
                    } else {
                        required.available_capacity = Some(available_capacity);
                        if available_capacity < required_capacity {
                            required.state = PeerProbeState::CapacityExhausted;
                            required.load = None;
                            required.clear_absence();
                        }
                    }
                }
            }
        }
        let absence = match (was_absent, self.is_absent(route.as_ref())) {
            (false, true) => Some(AbsenceChange::Began {
                by_departure: route
                    .and_then(|key| self.routes.get(&key))
                    .is_some_and(|route| route.excused_by_departure),
            }),
            (true, false) => Some(AbsenceChange::Ended),
            _ => None,
        };
        Ok(Applied {
            revision: self.revision,
            published,
            absence,
        })
    }

    fn is_absent(&self, route: Option<&PeerRouteKey>) -> bool {
        route
            .and_then(|key| self.routes.get(key))
            .is_some_and(|route| route.state == PeerProbeState::Absent)
    }

    fn required_route_mut(
        &mut self,
        target: &PeerRouteTarget,
    ) -> Result<&mut RequiredRoute, PeerReadinessError> {
        self.routes
            .get_mut(&target.key())
            .filter(|required| required.target.same_pins(target))
            .ok_or(PeerReadinessError::UnknownRoute)
    }

    fn replace_routes(&mut self, targets: Vec<PeerRouteTarget>) {
        // A relay that is starting tries every peer before it serves.  One
        // that serves already and tolerates a lost peer goes on when a peer
        // gets another key or address or a new one joins: it refuses requests
        // for that peer until a probe has reached it, as for a lost one.
        let untried = if self.tolerated_unreachable > 0 && !self.routes.is_empty() {
            PeerProbeState::Unreachable
        } else {
            PeerProbeState::Pending
        };
        self.news = self.news.saturating_add(1);
        let mut next = BTreeMap::new();
        for target in targets {
            let key = target.key();
            let installed = self.routes.get(&key);
            // Marks follow the route key, whatever happens to its pins: a
            // failed open that resolved the route just before this
            // replacement still marks the route it meant.
            let (marks, marks_folded) = installed.map_or_else(
                || (Arc::new(AtomicU64::new(0)), 0),
                |installed| (Arc::clone(&installed.marks), installed.marks_folded),
            );
            let (looking, heard) = installed.map_or_else(
                || (Arc::new(AtomicU64::new(0)), self.news),
                |installed| (Arc::clone(&installed.looking), installed.heard),
            );
            // Keep a route's probe evidence when the new signed target still
            // approves the key that evidence was proven with. A record that
            // only adds a key -- a staged rotation overlap -- or retires a
            // key the peer is not presenting does not make the proven route
            // any less reachable, and resetting it to `Pending` withdrew
            // public readiness until the next probe pass completed (M8-C30).
            // With no recorded proof, any pin change still resets, as before.
            let previous = installed.filter(|previous| previous.survives(&target));
            let route_state = previous.map_or(untried, |previous| previous.state);
            let last_probe = previous.and_then(|previous| previous.last_probe);
            let answered = previous.and_then(|previous| previous.answered);
            let available_capacity = previous.and_then(|previous| previous.available_capacity);
            let proven_spki = previous.and_then(|previous| previous.proven_spki.clone());
            // Absence evidence follows the same rule as probe evidence: it
            // is kept only while the pin set is unchanged (an absent route
            // holds no proof, so any pin change restarts its confirmations).
            let absence_confirmations =
                previous.map_or(0, |previous| previous.absence_confirmations);
            let last_absence = previous.and_then(|previous| previous.last_absence);
            let excused_by_departure =
                previous.is_some_and(|previous| previous.excused_by_departure);
            let beacon_boot = previous.and_then(|previous| previous.beacon_boot.clone());
            next.entry(key).or_insert(RequiredRoute {
                load: previous
                    .filter(|route| route.target == target)
                    .and_then(|route| route.load),
                target,
                state: route_state,
                last_probe,
                answered,
                available_capacity,
                proven_spki,
                marks,
                marks_folded,
                absence_confirmations,
                last_absence,
                excused_by_departure,
                beacon_boot,
                heard,
                looking,
            });
        }
        if !next.is_empty() {
            self.route_installs = self.route_installs.saturating_add(1);
        }
        self.routes = next;
        self.routes_known = true;
        self.revision = self.revision.saturating_add(1);
    }

    /// Whether the installed evidence still stands for every route in
    /// `targets`, the route set current signed membership requires now
    /// (task row E1-43).  `false` exactly when installing `targets` would
    /// leave a route [`PeerProbeState::Pending`]: a route not installed yet,
    /// or one whose pins changed so that the key its probe proved is no
    /// longer approved (a withdrawal, a retirement, a re-sign).  A route that
    /// is installed and no longer required is not judged here; the next
    /// install drops it.
    fn evidence_covers(&self, targets: &[PeerRouteTarget]) -> bool {
        self.routes_known
            && targets.iter().all(|target| {
                self.routes
                    .get(&target.key())
                    .is_some_and(|installed| installed.survives(target))
            })
    }

    fn load_for(&self, target: &PeerRouteTarget) -> Option<LoadSample> {
        let route = self.routes.get(&target.key())?;
        route
            .load
            .filter(|_| route.target == *target && self.proves(route))
    }

    /// Whether a fresh probe proves this route and its capacity.
    fn proves(&self, route: &RequiredRoute) -> bool {
        route.state == PeerProbeState::Reachable
            && route
                .last_probe
                .is_some_and(|last_probe| last_probe.elapsed() <= self.probe_ttl)
            && route
                .available_capacity
                .is_some_and(|available| available >= self.required_capacity)
    }

    /// Why this relay, if it tolerates unreachable peers, sends no request to
    /// this one until a probe reaches it again.
    fn refuses(&self, route: &RequiredRoute) -> Option<RouteRefusal> {
        if self.tolerated_unreachable == 0 {
            return None;
        }
        match route.state {
            PeerProbeState::Unreachable | PeerProbeState::Absent => Some(RouteRefusal::Gone),
            PeerProbeState::CapacityExhausted => Some(RouteRefusal::Full),
            _ => None,
        }
    }

    /// Evaluate this exact route on the same table and clock as its peers.
    fn way_at(&self, route: &RequiredRoute, now: Instant) -> WayTo {
        if route.excused_at(self.probe_ttl, || now) {
            WayTo::Gone
        } else if self.refuses(route) != Some(RouteRefusal::Gone) {
            WayTo::Open
        } else if route
            .answered
            .is_some_and(|answered| now.saturating_duration_since(answered) < WAY_LOST_LATELY)
        {
            WayTo::LostLately
        } else {
            WayTo::Lost
        }
    }

    /// Whether every route and capacity prerequisite holds right now.  Probe
    /// freshness is measured here, at read time, against the stored
    /// monotonic instants, so a stale probe withdraws readiness without any
    /// owner-task tick.
    ///
    /// A route excused as absent (task row E1-14) satisfies the gate without
    /// a probe or per-route capacity, under the same freshness rule: a stale
    /// absence observation withdraws readiness just as a stale probe does.
    /// This relay's own capacity floor below is required either way.
    ///
    /// Up to `tolerated_unreachable` other routes may fail the gate, as long
    /// as this relay proves at least as many as fail: one that is cut off
    /// from most of the cluster stays unready.  Only a route that requests are
    /// refused for ([`Self::refuses`]) is tolerated.  One that was not probed
    /// yet or whose proof is old still gets requests, so it withdraws
    /// readiness as it does without tolerance.  A peer whose link has no
    /// stream left is there, so it counts as neither missing nor cut off; the
    /// observation must be fresh.
    ///
    /// With only one other relay left there is no larger side to leave the
    /// work to, so losing that one stops nothing here.
    fn routes_ready(&self) -> bool {
        let (mut there, mut missing) = (0_usize, 0_usize);
        for route in self.routes.values() {
            if route.excused(self.probe_ttl) {
                continue;
            }
            let fresh = route
                .last_probe
                .is_some_and(|last_probe| last_probe.elapsed() <= self.probe_ttl);
            match self.refuses(route) {
                _ if self.proves(route) => there += 1,
                Some(RouteRefusal::Full) if fresh => there += 1,
                Some(RouteRefusal::Gone) => missing += 1,
                // Not probed yet, or with an old proof: a request would
                // still be sent there.
                _ => return false,
            }
        }
        self.routes_known
            && (missing == 0
                || (missing <= self.tolerated_unreachable
                    && (missing <= there || missing + there == 1)))
            && self
                .available_capacity
                .is_some_and(|available| available >= self.required_capacity)
    }
}

/// How long after a peer last answered a probe a request waits for the way to
/// it to come back.  Most breaks of a link are over by then, and a request for
/// a peer that stays away longer is refused at once again.
const WAY_LOST_LATELY: Duration = Duration::from_secs(12);

/// What this relay knows of the way to a peer that it refuses requests for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WayTo {
    /// Nothing speaks against another try.
    Open,
    /// The peer answered a moment ago and may do so again.
    LostLately,
    /// The peer has not answered for a while.
    Lost,
    /// The peer has stopped, or its beacon has lapsed.
    Gone,
}

/// Why requests for a peer are refused without a dial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteRefusal {
    /// Nobody answers there.
    Gone,
    /// The peer is there, and this relay's link to it has no stream left.
    Full,
}

/// Bound of the route-table owner's command queue.  A full queue makes the
/// next writer wait for the owner.  A writer cancelled while it waits loses
/// its queued request, which costs nothing fail-open: every withdrawal is
/// already issued in the shared counters by then, and what is lost is at
/// most an observation that would have made readiness more ready.  The
/// bound covers one concurrent probe pass (`MAX_CONCURRENT_PEER_PROBES`)
/// plus one failure mark per required route.
const ROUTE_TABLE_QUEUE: usize = 64;

/// How often a reader re-samples when the route table or a withdrawal moves
/// while it reads the listener state.  Each retry needs a whole owner
/// publication or a fresh withdrawal to land inside a few instructions; an
/// admission reader that exhausts the bound reports not ready.
const MAX_READ_RETRIES: usize = 8;

const LISTENER_UNBOUND: u8 = 0;
const LISTENER_BOUND: u8 = 1;
const LISTENER_DRAINING: u8 = 2;

const fn encode_listener(listener: PeerListenerState) -> u8 {
    match listener {
        PeerListenerState::Unbound => LISTENER_UNBOUND,
        PeerListenerState::Bound => LISTENER_BOUND,
        PeerListenerState::Draining => LISTENER_DRAINING,
    }
}

/// Decode fails closed: anything that is not a known live state is draining.
const fn decode_listener(listener: u8) -> PeerListenerState {
    match listener {
        LISTENER_UNBOUND => PeerListenerState::Unbound,
        LISTENER_BOUND => PeerListenerState::Bound,
        _ => PeerListenerState::Draining,
    }
}

type RouteTableCommand = (
    RouteTableChange,
    Stamp,
    oneshot::Sender<Result<Applied, PeerReadinessError>>,
);

struct ReadinessShared {
    /// The private listener state.  Its one logical writer is the listener
    /// lifecycle (bind, planned drain, shutdown, the serving guard's drop),
    /// which stores it synchronously; it is deliberately not routed through
    /// the route-table owner so a drain can never be queued or lost.
    listener: AtomicU8,
    /// The published route table.  Only the owning task sends on it; this
    /// handle exists so readers can sample it and so the owner can be
    /// started lazily with the table as it stands.
    table: watch::Sender<Arc<RouteTable>>,
    /// Table-wide withdrawals, raised synchronously by their callers.
    withdrawals: Arc<WithdrawalCounters>,
    /// Command channel of the owning task, started by the first writer.
    owner: OnceLock<mpsc::Sender<RouteTableCommand>>,
    /// Latched when a change could not reach the owner (its runtime is
    /// gone).  A table that can no longer be withdrawn must not read ready.
    owner_lost: AtomicBool,
    /// Latched by an ordered stop (task row E1-39): the listener is
    /// `Draining`, so this relay is unready and admits no public work, but
    /// it goes on answering its peers' probes for as long as the listener
    /// itself serves.  See [`PeerReadiness::begin_ordered_stop`].
    stopping_in_order: AtomicBool,
}

impl fmt::Debug for ReadinessShared {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReadinessShared")
            .field("listener", &decode_listener(self.listener.load(SeqCst)))
            .field("owner_started", &self.owner.get().is_some())
            .field("owner_lost", &self.owner_lost.load(SeqCst))
            .field("stopping_in_order", &self.stopping_in_order.load(SeqCst))
            .finish_non_exhaustive()
    }
}

/// The task that owns the mutable route table.  For each change it folds in
/// every withdrawal issued so far, applies the change, publishes the
/// resulting snapshot, and only then answers, so a caller that has been
/// answered reads its own write.  It ends when the last readiness handle is
/// dropped.
async fn own_route_table(
    mut table: RouteTable,
    published: watch::Sender<Arc<RouteTable>>,
    withdrawals: Arc<WithdrawalCounters>,
    mut commands: mpsc::Receiver<RouteTableCommand>,
) {
    while let Some((change, stamp, reply)) = commands.recv().await {
        let issued = table.issued(&withdrawals);
        // A successful refresh can restore a stale proof or undo a
        // synchronous withdrawal in this very command. Inspect readiness
        // before the repair, using exactly the admission tolerance rule.
        let tracking = withdrawals.ready_period.load(SeqCst) != 0;
        let interrupted = tracking && table.lags(&issued) && !table.routes_ready();
        table.fold(&issued);
        if tracking && (interrupted || !table.routes_ready()) {
            withdrawals.interrupt_settling();
        }
        let outcome = table.apply(change, stamp);
        published.send_replace(Arc::new(table.clone()));
        let _ = reply.send(outcome);
    }
}

/// Thread-safe process-local peer route readiness.
#[derive(Clone, Debug)]
pub struct PeerReadiness {
    shared: Arc<ReadinessShared>,
}

impl PeerReadiness {
    /// Construct a readiness state with a positive capacity floor.
    pub fn new(required_capacity: usize) -> Result<Self, PeerReadinessError> {
        Self::new_with_probe_ttl(required_capacity, DEFAULT_PEER_PROBE_TTL)
    }

    /// Stay ready while up to `unreachable` peers do not answer their
    /// probes (task row M7-C225).  With 0 one peer that does not answer makes
    /// this relay refuse all public work until the peer is back or excused.
    /// Otherwise only requests for that peer's devices are
    /// refused, and at once ([`Self::route_refusal`]).
    ///
    /// Call this before the first change to the routes: from then on the
    /// owning task has its own copy of the table.
    #[must_use]
    pub fn tolerating(self, unreachable: usize) -> Self {
        self.shared.table.send_modify(|table| {
            Arc::make_mut(table).tolerated_unreachable = unreachable;
        });
        self
    }

    /// Construct readiness with an explicit monotonic probe freshness bound.
    pub fn new_with_probe_ttl(
        required_capacity: usize,
        probe_ttl: Duration,
    ) -> Result<Self, PeerReadinessError> {
        if required_capacity < MIN_REQUIRED_PEER_CAPACITY {
            return Err(PeerReadinessError::InvalidCapacity);
        }
        if probe_ttl.is_zero() {
            return Err(PeerReadinessError::InvalidProbeTtl);
        }
        let (table, _) = watch::channel(Arc::new(RouteTable {
            routes_known: false,
            routes: BTreeMap::new(),
            available_capacity: None,
            required_capacity,
            tolerated_unreachable: 0,
            probe_ttl,
            revision: 0,
            route_installs: 0,
            folded: Withdrawals::default(),
            news: 0,
            load_generation: 0,
        }));
        Ok(Self {
            shared: Arc::new(ReadinessShared {
                listener: AtomicU8::new(LISTENER_UNBOUND),
                table,
                withdrawals: Arc::new(WithdrawalCounters::default()),
                owner: OnceLock::new(),
                owner_lost: AtomicBool::new(false),
                stopping_in_order: AtomicBool::new(false),
            }),
        })
    }

    /// The withdrawals issued so far, as a change issued now has seen them.
    fn stamp(&self, target: Option<&PeerRouteTarget>) -> Stamp {
        let route_marks = target.and_then(|target| {
            self.shared
                .table
                .borrow()
                .routes
                .get(&target.key())
                .map(|route| route.marks.load(SeqCst))
        });
        Stamp {
            withdrawals: self.shared.withdrawals.issued(),
            route_marks,
        }
    }

    /// Ask the owner to fold in the withdrawal the caller has just issued,
    /// and wait until it is published.
    async fn fold(&self) -> Result<Applied, PeerReadinessError> {
        self.change(RouteTableChange::Fold, None).await
    }

    /// Hand one change to the owning task and wait until it is published.
    ///
    /// The change is stamped and queued before this future first yields
    /// whenever the queue has room.  Must be called inside a Tokio runtime.
    async fn change(
        &self,
        change: RouteTableChange,
        target: Option<&PeerRouteTarget>,
    ) -> Result<Applied, PeerReadinessError> {
        let stamp = self.stamp(target);
        let owner = self.shared.owner.get_or_init(|| {
            let (sender, commands) = mpsc::channel(ROUTE_TABLE_QUEUE);
            let table = RouteTable::clone(&self.shared.table.borrow());
            tokio::spawn(own_route_table(
                table,
                self.shared.table.clone(),
                Arc::clone(&self.shared.withdrawals),
                commands,
            ));
            sender
        });
        let (reply, answer) = oneshot::channel();
        let queued = match owner.try_send((change, stamp, reply)) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(command)) => owner.send(command).await.is_ok(),
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        };
        if queued && let Ok(outcome) = answer.await {
            return outcome;
        }
        self.shared.owner_lost.store(true, SeqCst);
        Err(PeerReadinessError::OwnerUnavailable)
    }

    /// `table` with every withdrawal in `issued` folded in.
    fn folded(table: Arc<RouteTable>, issued: &Issued) -> Arc<RouteTable> {
        if !table.lags(issued) {
            return table;
        }
        let mut folded = RouteTable::clone(&table);
        folded.fold(issued);
        Arc::new(folded)
    }

    /// The published table with every withdrawal issued so far folded in.
    fn current_table(&self) -> Arc<RouteTable> {
        let table = Arc::clone(&self.shared.table.borrow());
        let issued = table.issued(&self.shared.withdrawals);
        Self::folded(table, &issued)
    }

    /// Sample a listener state, a route table and the issued withdrawals
    /// that all coexisted, and return the listener with the table as those
    /// withdrawals leave it.  `None` means the retry bound was exhausted.
    ///
    /// The table and the withdrawals are read, then the listener, then the
    /// withdrawals and the table again.  The owner publishes a fresh
    /// allocation for every change and the withdrawal counts only grow, so
    /// an unchanged pointer and unchanged counts prove that the sampled
    /// table and withdrawals were the current ones at the instant the
    /// listener was read.  The listener is always read after the table it
    /// is paired with, so a drain stored before a read begins is never
    /// paired with an older "ready" table.
    fn sample(&self) -> Option<(PeerListenerState, Arc<RouteTable>)> {
        let mut table = Arc::clone(&self.shared.table.borrow());
        for _ in 0..MAX_READ_RETRIES {
            let issued = table.issued(&self.shared.withdrawals);
            let listener = decode_listener(self.shared.listener.load(SeqCst));
            let unchanged = issued == table.issued(&self.shared.withdrawals);
            let current = Arc::clone(&self.shared.table.borrow());
            if unchanged && Arc::ptr_eq(&table, &current) {
                return Some((listener, Self::folded(table, &issued)));
            }
            table = current;
        }
        None
    }

    /// [`Self::sample`] for an admission decision: an unstable sample, or a
    /// lost owner, is no evidence of readiness.
    fn admission_sample(&self) -> Option<(PeerListenerState, Arc<RouteTable>)> {
        self.sample()
            .filter(|_| !self.shared.owner_lost.load(SeqCst))
    }

    /// Mark the private listener bound or draining.  A draining listener can
    /// never make readiness true again until a new state is installed.
    ///
    /// This is synchronous, immediate and cannot be lost: it is one atomic
    /// store, usable from `Drop` and from non-async drain paths.
    pub fn set_listener_state(&self, listener: PeerListenerState) {
        self.shared
            .listener
            .store(encode_listener(listener), SeqCst);
        if listener != PeerListenerState::Bound {
            self.interrupt_settling();
        }
    }

    /// Begin an ordered stop of this relay (task row E1-39): the listener
    /// is `Draining` from here on, exactly as [`Self::set_listener_state`]
    /// makes it, so this relay reads unready and admits no public work; and
    /// an authenticated peer's probe is still answered until the private
    /// listener itself stops.
    ///
    /// A relay that stops in order keeps its private listener serving until
    /// its ownership release has completed and its departure marker is
    /// written.  A probe refused in that interval would reach the prober
    /// with this relay's beacon still present, which is the evidence of a
    /// running relay that cannot be reached: the prober would be unready
    /// until its next pass.  Answering says only what is true, that this
    /// process is alive and reachable; it grants nothing, and every request
    /// forwarded here is still judged by the owner checks of its own route.
    ///
    /// One-way, synchronous and usable from any path: two atomic stores.
    /// A planned listener drain and a dropped relay do not call it and
    /// refuse probes as before.
    pub fn begin_ordered_stop(&self) {
        self.shared.stopping_in_order.store(true, SeqCst);
        self.set_listener_state(PeerListenerState::Draining);
    }

    /// Record the currently available bounded peer capacity.  Zero is valid
    /// input and deliberately makes readiness fail closed.
    ///
    /// A value below the capacity floor is a withdrawal: the capacity is
    /// withdrawn synchronously first, so it stands even if this call is
    /// cancelled before the value itself is recorded.
    pub async fn set_available_capacity(&self, available_capacity: usize) {
        if available_capacity < self.shared.table.borrow().required_capacity {
            self.shared.withdrawals.capacity_clears.fetch_add(1, SeqCst);
        }
        let _ = self
            .change(
                RouteTableChange::SetAvailableCapacity(available_capacity),
                None,
            )
            .await;
    }

    /// Forget capacity evidence until the next transport/configuration
    /// observation.  This is used when the pool is shut down or revoked.
    ///
    /// The withdrawal takes effect before this first awaits; it cannot be
    /// lost to cancellation or a full owner queue.
    pub async fn clear_available_capacity(&self) {
        self.shared.withdrawals.capacity_clears.fetch_add(1, SeqCst);
        let _ = self.fold().await;
    }

    /// Withdraw capacity evidence and every approved peer in one step, for
    /// when no signed peer key material could be published at all.
    ///
    /// Both withdrawals take effect before this first awaits, so a caller
    /// cancelled at any point leaves neither half behind.  Issued as two
    /// calls ([`Self::clear_available_capacity`], then an empty
    /// [`Self::replace_required_routes`]), a cancellation between them left
    /// capacity cleared with the route and pin set still installed, so
    /// authenticated probes were still admitted without trust evidence
    /// (task row M6-C278 item 13).
    pub async fn withdraw_trust(&self) {
        self.shared.withdrawals.capacity_clears.fetch_add(1, SeqCst);
        self.shared.withdrawals.trust.fetch_add(1, SeqCst);
        let _ = self.fold().await;
    }

    /// Replace the required route set from current verified membership.
    /// Existing successful state is retained only when the endpoint, server
    /// name, and approved pin set are unchanged.  An explicitly empty set is
    /// valid for a verified one-node deployment; an uninstalled set is not.
    pub async fn replace_required_routes<I>(&self, targets: I) -> Result<(), PeerReadinessError>
    where
        I: IntoIterator<Item = PeerRouteTarget>,
    {
        self.replace_required_routes_with_revision(targets)
            .await
            .map(|_| ())
    }

    /// Replace the required route set and return its new revision.
    ///
    /// Every refresh pass gets a distinct revision, even when the signed
    /// endpoint and pin set is unchanged.  An in-flight result from an older
    /// pass therefore cannot publish into a newer pass merely because it has
    /// the same route key.
    ///
    /// Installing the empty set withdraws every approved peer, so it takes
    /// effect before this first awaits and cannot be lost to cancellation
    /// or a full owner queue.
    pub async fn replace_required_routes_with_revision<I>(
        &self,
        targets: I,
    ) -> Result<PeerReadinessRevision, PeerReadinessError>
    where
        I: IntoIterator<Item = PeerRouteTarget>,
    {
        // Bound and deduplicate before anything is queued, so an unbounded
        // iterator can neither grow the command nor change the table.
        let mut keys = BTreeSet::new();
        let mut bounded = Vec::new();
        for target in targets {
            let key = target.key();
            if keys.len() >= MAX_REQUIRED_PEER_ROUTES && !keys.contains(&key) {
                return Err(PeerReadinessError::TooManyRoutes {
                    observed: keys.len().saturating_add(1),
                    maximum: MAX_REQUIRED_PEER_ROUTES,
                });
            }
            if keys.insert(key) {
                bounded.push(target);
            }
        }
        let applied = if bounded.is_empty() {
            self.shared.withdrawals.trust.fetch_add(1, SeqCst);
            self.fold().await
        } else {
            self.change(RouteTableChange::ReplaceRoutes(bounded), None)
                .await
        };
        applied.map(|applied| applied.revision)
    }

    /// Withdraw every reachability and capacity observation while keeping the
    /// currently installed verified route and pin set.
    ///
    /// This is the readiness withdrawal used when the relay's *own* cluster
    /// prerequisites are lost: readiness becomes false and no stale probe can
    /// keep it true, but the verified route set stays installed so the relay
    /// can still answer an authenticated peer's bounded reachability probe.
    /// Dropping the route set instead would make two relays wait on each
    /// other: each side's probe admission would require the other to already
    /// be ready, and neither readiness could ever converge.
    ///
    /// The revision is bumped so an in-flight probe result from before the
    /// withdrawal cannot publish into the withdrawn state.  The withdrawal
    /// takes effect before this first awaits; it cannot be lost to
    /// cancellation or a full owner queue.
    pub async fn reset_route_probes(&self) {
        self.shared.withdrawals.probe_resets.fetch_add(1, SeqCst);
        let _ = self.fold().await;
    }

    /// Record a bounded probe result for one required route.
    pub async fn record_probe(
        &self,
        target: &PeerRouteTarget,
        probe: PeerProbeState,
    ) -> Result<(), PeerReadinessError> {
        self.change(
            RouteTableChange::RecordProbe {
                revision: None,
                target: target.clone(),
                probe,
                proven_spki: None,
                load: None,
            },
            Some(target),
        )
        .await
        .map(|_| ())
    }

    /// Record a probe only if it belongs to the currently installed route
    /// revision.  `false` means the refresh result was stale and was ignored.
    pub async fn record_probe_at(
        &self,
        revision: PeerReadinessRevision,
        target: &PeerRouteTarget,
        probe: PeerProbeState,
    ) -> Result<bool, PeerReadinessError> {
        self.change(
            RouteTableChange::RecordProbe {
                revision: Some(revision),
                target: target.clone(),
                probe,
                proven_spki: None,
                load: None,
            },
            Some(target),
        )
        .await
        .map(|applied| applied.published)
    }

    /// Record a successful probe together with the approved SPKI digest it
    /// authenticated. The digest must be one of the route's approved pins.
    pub async fn record_probe_proven_at(
        &self,
        revision: PeerReadinessRevision,
        target: &PeerRouteTarget,
        observed_spki: &str,
    ) -> Result<bool, PeerReadinessError> {
        self.record_probe_with_load_at(revision, target, observed_spki, None)
            .await
    }

    /// Publish the optional load with the route evidence, behind the same
    /// revision, pin and withdrawal checks. A discarded probe changes neither.
    pub(crate) async fn record_probe_with_load_at(
        &self,
        revision: PeerReadinessRevision,
        target: &PeerRouteTarget,
        observed_spki: &str,
        load: Option<LoadSample>,
    ) -> Result<bool, PeerReadinessError> {
        if !target
            .approved_spki_sha256()
            .iter()
            .any(|pin| pin == observed_spki)
        {
            return Err(PeerReadinessError::UnknownRoute);
        }
        self.change(
            RouteTableChange::RecordProbe {
                revision: Some(revision),
                target: target.clone(),
                probe: PeerProbeState::Reachable,
                proven_spki: Some(observed_spki.to_owned()),
                load,
            },
            Some(target),
        )
        .await
        .map(|applied| applied.published)
    }

    /// Record that one refresh pass found `target`'s probe unreachable and
    /// its relay liveness beacon absent (task row E1-14).
    ///
    /// The caller must have completed an authenticated probe that failed
    /// without any answer from the peer, and then a **successful** read of
    /// the shared authority that found no beacon.  After
    /// [`ABSENT_PEER_CONFIRMATIONS`] consecutive such passes the route is
    /// [`PeerProbeState::Absent`]; before that it reads unreachable.  Any
    /// other observation is recorded with [`Self::record_probe_at`], which
    /// restarts the count.  `false` means the result was stale and ignored.
    pub async fn record_absence_at(
        &self,
        revision: PeerReadinessRevision,
        target: &PeerRouteTarget,
    ) -> Result<bool, PeerReadinessError> {
        self.record_failure(revision, target, ProbeFailure::Absent)
            .await
            .map(|applied| applied.published)
    }

    /// Record what a refresh pass found, and learn whether that began or
    /// ended the route's absence.
    pub(super) async fn record_probe_failure(
        &self,
        revision: PeerReadinessRevision,
        target: &PeerRouteTarget,
        failure: ProbeFailure<'_>,
    ) -> Result<Option<AbsenceChange>, PeerReadinessError> {
        self.record_failure(revision, target, failure)
            .await
            .map(|applied| applied.absence)
    }

    async fn record_failure(
        &self,
        revision: PeerReadinessRevision,
        target: &PeerRouteTarget,
        failure: ProbeFailure<'_>,
    ) -> Result<Applied, PeerReadinessError> {
        let (revision, named) = (Some(revision), target.clone());
        let change = match failure {
            ProbeFailure::Departed(boot) => RouteTableChange::RecordAbsence {
                revision,
                target: named,
                departed_boot: Some(boot.to_owned()),
            },
            ProbeFailure::Absent => RouteTableChange::RecordAbsence {
                revision,
                target: named,
                departed_boot: None,
            },
            ProbeFailure::Other(probe) => RouteTableChange::RecordProbe {
                revision,
                target: named,
                probe,
                proven_spki: None,
                load: None,
            },
        };
        self.change(change, Some(target)).await
    }

    /// Record that one refresh pass found the route's probe unreachable, its
    /// beacon absent **and** its graceful-departure marker present, all in
    /// one successful read (task row E1-33).  `marker_boot` is the boot the
    /// marker names.  The route is [`PeerProbeState::Absent`] at once only
    /// when that is the boot recorded by [`Self::record_beacon_boot_at`];
    /// otherwise the pass counts exactly as [`Self::record_absence_at`].
    pub async fn record_departure_at(
        &self,
        revision: PeerReadinessRevision,
        target: &PeerRouteTarget,
        marker_boot: &str,
    ) -> Result<bool, PeerReadinessError> {
        self.record_failure(revision, target, ProbeFailure::Departed(marker_boot))
            .await
            .map(|applied| applied.published)
    }

    /// Record that `look` read, without a beacon beside it, the departure
    /// marker of `marker_boot`.  `true` when that excused the route: there is
    /// no news of the peer since the read began, the route is still withdrawn,
    /// and that boot is the one recorded by [`Self::record_beacon_boot_at`].
    /// Nothing changes otherwise.
    pub(super) async fn record_departure_of_withdrawn(
        &self,
        look: &DepartureLook,
        marker_boot: &str,
    ) -> Result<bool, PeerReadinessError> {
        self.change(
            RouteTableChange::RecordDepartureOfWithdrawn {
                target: look.target.clone(),
                heard: look.heard,
                departed_boot: marker_boot.to_owned(),
            },
            Some(&look.target),
        )
        .await
        .map(|applied| applied.published)
    }

    /// Record the boot identifier of the beacon read while the route's
    /// probe was answered: the only boot whose departure marker can excuse
    /// the route without confirmations.
    pub async fn record_beacon_boot_at(
        &self,
        revision: PeerReadinessRevision,
        target: &PeerRouteTarget,
        boot_id: &str,
    ) -> Result<bool, PeerReadinessError> {
        self.change(
            RouteTableChange::RecordBeaconBoot {
                revision: Some(revision),
                target: target.clone(),
                boot_id: boot_id.to_owned(),
            },
            Some(target),
        )
        .await
        .map(|applied| applied.published)
    }

    /// Whether `boot_id` follows a process that answered a probe of this
    /// route, as [`Self::record_beacon_boot_at`] recorded it.  Of a peer that
    /// never answered this says no.
    pub(super) fn is_successor_boot(&self, target: &PeerRouteTarget, boot_id: &str) -> bool {
        let table = self.current_table();
        let route = table.routes.get(&target.key());
        route
            .and_then(|route| route.beacon_boot.as_deref())
            .is_some_and(|heard| heard != boot_id)
    }

    /// Whether the route is excused right now and that excuse was begun by
    /// its peer's departure marker.  Diagnostics only.
    #[must_use]
    pub fn route_excused_by_departure(&self, target: &PeerRouteTarget) -> bool {
        let table = self.current_table();
        table.routes.get(&target.key()).is_some_and(|required| {
            required.excused(table.probe_ttl) && required.excused_by_departure
        })
    }

    /// Return the current route-set revision.
    #[must_use]
    pub fn current_revision(&self) -> PeerReadinessRevision {
        self.current_table().revision
    }

    /// The routes whose last probe or request failed, with the revision to
    /// record what a new probe of them finds.
    pub(crate) fn lost_routes(&self) -> (PeerReadinessRevision, Vec<PeerRouteTarget>) {
        let table = self.current_table();
        let lost = table.routes.values().filter(|route| {
            matches!(
                route.state,
                PeerProbeState::Unreachable | PeerProbeState::Absent
            )
        });
        (
            table.revision,
            lost.map(|route| route.target.clone()).collect(),
        )
    }

    /// Tells of every published change to the routes.
    pub(crate) fn route_changes(&self) -> watch::Receiver<impl Sized + use<>> {
        self.shared.table.subscribe()
    }

    /// Whether this relay serves and a peer that it misses answered a moment
    /// ago.
    pub(crate) fn lost_a_way_lately(&self) -> bool {
        let Some((PeerListenerState::Bound, table)) = self.admission_sample() else {
            return false;
        };
        let now = Instant::now();
        table
            .routes
            .values()
            .any(|route| table.way_at(route, now) == WayTo::LostLately)
    }

    /// The way to `node_id`, for a request that was refused for want of one.
    pub(crate) fn way_to(&self, node_id: &str) -> WayTo {
        let table = self.current_table();
        table
            .routes
            .values()
            .find(|route| route.target.node_id == node_id)
            .map_or(WayTo::Open, |route| table.way_at(route, Instant::now()))
    }

    /// Publish a bounded route-specific capacity observation.
    ///
    /// Route capacity is independent: updating one route never clears a
    /// capacity failure recorded for another route.
    pub async fn set_route_capacity(
        &self,
        target: &PeerRouteTarget,
        available_capacity: usize,
    ) -> Result<(), PeerReadinessError> {
        self.change(
            RouteTableChange::SetRouteCapacity {
                revision: None,
                target: target.clone(),
                available_capacity,
            },
            Some(target),
        )
        .await
        .map(|_| ())
    }

    /// Mark a currently required route unavailable after a failed admitted
    /// open.  Unknown routes are ignored because membership may have already
    /// removed them during the same reconciliation pass.
    ///
    /// The mark is one atomic step taken before this first awaits, exactly
    /// as it was when the caller applied it directly: it cannot be lost to
    /// the caller's cancellation or to a full owner queue, and every reader
    /// sees the route unreachable from that step on.  What is awaited is
    /// only the owner writing it into the published table.
    ///
    /// Answers whether the route was reachable until now, so that one caller
    /// says so and not each request that failed.
    pub async fn mark_route_unreachable(&self, target: &PeerRouteTarget) -> bool {
        let was_reachable = self.issue_unreachable_mark(target);
        if was_reachable.is_some() {
            let _ = self.fold().await;
        }
        was_reachable.unwrap_or(false)
    }

    /// The atomic step of [`Self::mark_route_unreachable`]: whether the route
    /// was reachable until now, or `None` if it is not installed.
    fn issue_unreachable_mark(&self, target: &PeerRouteTarget) -> Option<bool> {
        self.shared
            .table
            .borrow()
            .routes
            .get(&target.key())
            .filter(|required| required.target.matches_route_observation(target))
            .map(|required| {
                required.marks.fetch_add(1, SeqCst) == required.marks_folded
                    && required.state == PeerProbeState::Reachable
            })
    }

    /// Withdraw a route as [`Self::mark_route_unreachable`] does, and begin
    /// the one look for its peer's departure marker, unless one is under way
    /// (task row MPATH-07).  Both happen before this first awaits, so a
    /// caller that is cancelled in the middle loses neither.
    pub(super) async fn withdraw_and_look<F>(
        &self,
        target: &PeerRouteTarget,
        look: impl FnOnce(DepartureLook) -> F,
    ) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let Some(was_reachable) = self.issue_unreachable_mark(target) else {
            return false;
        };
        if let Some(begun) = self.begin_departure_look(target) {
            tokio::spawn(look(begun));
        }
        let _ = self.fold().await;
        was_reachable
    }

    fn begin_departure_look(&self, observation: &PeerRouteTarget) -> Option<DepartureLook> {
        let table = self.shared.table.borrow();
        let required = table
            .routes
            .get(&observation.key())
            .filter(|required| required.target.matches_route_observation(observation))?;
        let ticket = DepartureLook::ticket(required.heard);
        if required.looking.fetch_max(ticket, SeqCst) >= ticket {
            return None;
        }
        Some(DepartureLook {
            // The signed target.  The request's own names only the one key
            // that its binding was chosen by.
            target: required.target.clone(),
            heard: required.heard,
            looking: Arc::clone(&required.looking),
        })
    }

    /// Have `look` read under everything known of its peer by now.  `false`
    /// ends it: the route is no longer withdrawn or no longer the same, or a
    /// later look took over.
    ///
    /// A pass that finds the stopping peer's beacon still live is news, and
    /// no request may follow to begin another look, so this one goes on.
    pub(super) fn renew_departure_look(&self, look: &mut DepartureLook) -> bool {
        let table = self.current_table();
        let Some(required) = table.routes.get(&look.target.key()).filter(|required| {
            Arc::ptr_eq(&required.looking, &look.looking)
                && required.state == PeerProbeState::Unreachable
        }) else {
            return false;
        };
        let ticket = DepartureLook::ticket;
        if look
            .looking
            .compare_exchange(ticket(look.heard), ticket(required.heard), SeqCst, SeqCst)
            .is_err()
        {
            return false;
        }
        look.heard = required.heard;
        look.target = required.target.clone();
        true
    }

    /// Whether the route this verified binding names is excused as absent
    /// right now (E1-14): the state cluster readiness accepts in place of a
    /// reachable route, with the same freshness bound measured at this read.
    /// An unknown route, a route whose signed pins do not cover the binding,
    /// and every state other than a fresh `Absent` answer `false`.
    #[must_use]
    pub fn route_excused(&self, target: &PeerRouteTarget) -> bool {
        let table = self.current_table();
        table
            .routes
            .get(&target.key())
            .filter(|required| required.target.matches_route_observation(target))
            .is_some_and(|required| required.excused(table.probe_ttl))
    }

    /// Whether requests for peers found unreachable are refused, and this
    /// relay may stay ready without them.
    #[must_use]
    pub fn tolerates_unreachable(&self) -> bool {
        self.current_table().tolerated_unreachable > 0
    }

    /// Why a request for the route's relay is refused without a dial, if it
    /// is: the route is excused, or this relay tolerates unreachable peers and
    /// the last probe or request found this one unreachable, or its link
    /// without a stream for the whole of the probe's deadline.  A tolerated
    /// peer would otherwise hold each request for the handshake deadline,
    /// and with them the places other requests need.  The next refresh pass
    /// that reaches the peer ends the refusal.  That also holds between the
    /// publication of another key or address for a lost peer and the pass that
    /// installs it.
    #[must_use]
    pub fn route_refusal(&self, target: &PeerRouteTarget) -> Option<RouteRefusal> {
        let table = self.current_table();
        let installed = table
            .routes
            .get(&target.key())
            .filter(|required| required.target.matches_route_observation(target));
        let Some(required) = installed else {
            let of_node = |route: &&RequiredRoute| route.target.node_id == target.node_id;
            return (table.routes.values().filter(of_node))
                .any(|route| table.refuses(route) == Some(RouteRefusal::Gone))
                .then_some(RouteRefusal::Gone);
        };
        if required.excused(table.probe_ttl) {
            return Some(RouteRefusal::Gone);
        }
        table.refuses(required)
    }

    /// Check whether an authenticated peer certificate belongs to one of the
    /// currently verified route targets.  Probe admission intentionally does
    /// not require the route to have completed its outbound probe: requiring
    /// that would make two relays wait on each other during bootstrap.
    #[must_use]
    pub fn accepts_probe(&self, node_id: &str, spki_sha256: &str) -> bool {
        self.admission_sample().is_some_and(|(listener, table)| {
            // E1-39: a relay stopping in order is `Draining` and still
            // answers; see [`Self::begin_ordered_stop`].
            (listener == PeerListenerState::Bound
                || (listener == PeerListenerState::Draining
                    && self.shared.stopping_in_order.load(SeqCst)))
                && table.routes_known
                && table.routes.values().any(|route| {
                    route.target.node_id() == node_id
                        && route
                            .target
                            .approved_spki_sha256()
                            .iter()
                            .any(|pin| pin == spki_sha256)
                })
        })
    }

    /// Return a redacted bounded snapshot.
    ///
    /// The listener state and the table are sampled exactly as the
    /// admission readers sample them, and re-sampled until they are a pair
    /// that coexisted; a diagnostic never joins two unrelated readings.
    #[must_use]
    pub fn snapshot(&self) -> PeerReadinessSnapshot {
        let (listener, table) = loop {
            if let Some(sample) = self.sample() {
                break sample;
            }
        };
        PeerReadinessSnapshot {
            listener,
            routes_known: table.routes_known,
            required_routes: table.routes.len(),
            reachable_routes: table
                .routes
                .values()
                .filter(|route| route.state == PeerProbeState::Reachable)
                .count(),
            capacity_ready_routes: table
                .routes
                .values()
                .filter(|route| {
                    route
                        .available_capacity
                        .is_some_and(|available| available >= table.required_capacity)
                })
                .count(),
            available_capacity: table.available_capacity,
            required_capacity: table.required_capacity,
            revision: table.revision,
            route_installs: table.route_installs,
            excused_routes: table
                .routes
                .values()
                .filter(|route| route.excused(table.probe_ttl))
                .count(),
            excused_by_departure_routes: table
                .routes
                .values()
                .filter(|route| route.excused(table.probe_ttl) && route.excused_by_departure)
                .count(),
        }
    }

    /// Return the redacted probe state for one uniquely identified route.
    ///
    /// A duplicate node identifier is treated as ambiguous and returns
    /// `None`; callers must never infer a route result from an arbitrary
    /// endpoint when the verified route set is malformed.
    #[must_use]
    pub fn route_readiness(&self, node_id: &str) -> Option<PeerRouteReadiness> {
        let table = self.current_table();
        let mut matches = table
            .routes
            .values()
            .filter(|route| route.target.node_id() == node_id);
        let route = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(PeerRouteReadiness {
            node_id: route.target.node_id().to_owned(),
            state: route.state,
        })
    }

    /// Arm interruption tracking only for a relay sampling its load.
    pub(super) fn ready_period(&self) -> u64 {
        let period = &self.shared.withdrawals.ready_period;
        match period.load(SeqCst) {
            0 => period.fetch_max(1, SeqCst).max(1),
            current => current,
        }
    }

    pub(crate) fn interrupt_settling(&self) {
        self.shared.withdrawals.interrupt_settling();
    }

    /// One snapshot for the entire decision. Missing, changed or withdrawn
    /// routes withhold their loads, including those tolerated for admission.
    pub(crate) fn peer_loads(&self, targets: Vec<PeerRouteTarget>) -> PeerLoads {
        let ready_period = self.ready_period();
        let table = self.current_table();
        let samples = targets
            .iter()
            .map(|target| table.load_for(target))
            .collect();
        PeerLoads {
            ready_period,
            generation: table.load_generation,
            targets,
            samples,
        }
    }

    /// Check an earlier observation at the point of release. Include
    /// withdrawals still waiting for the route-table owner to fold them in.
    pub(crate) fn confirms_loads(&self, expected: &PeerLoads) -> bool {
        let Some((listener, table)) = self.admission_sample() else {
            return false;
        };
        let now = Instant::now();
        listener == PeerListenerState::Bound
            && table.load_generation == expected.generation
            && table.routes_ready()
            && !expected.targets.is_empty()
            && table.routes.len() == expected.targets.len()
            && expected.samples.len() == expected.targets.len()
            && expected
                .targets
                .iter()
                .zip(&expected.samples)
                .all(|(target, sample)| {
                    sample.is_some_and(|it| usable(it, now)) && table.load_for(target) == *sample
                })
            && self.ready_period() == expected.ready_period
    }

    /// Return whether all current bounded peer prerequisites hold.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.admission_sample().is_some_and(|(listener, table)| {
            listener == PeerListenerState::Bound && table.routes_ready()
        })
    }

    /// [`Self::is_ready`], and the installed evidence still stands for the
    /// route set signed membership requires at this instant (task row
    /// E1-43).  The installed set is replaced only by a refresh pass, while
    /// membership moves on its own task; between the two, `is_ready` alone
    /// answers from evidence the next pass is about to discard, so a relay
    /// read ready and then refused public work at that pass.  Both are judged
    /// against one sample of the table.  Where lost peers are tolerated, a
    /// peer whose evidence is about to be discarded counts as lost.  This is
    /// what `/readyz` reports;
    /// admission stays on `is_ready` (see `PeerRuntime::reports_ready`).
    #[must_use]
    pub fn is_ready_for(&self, targets: &[PeerRouteTarget]) -> bool {
        self.admission_sample().is_some_and(|(listener, table)| {
            listener == PeerListenerState::Bound
                && table.routes_ready()
                && (table.evidence_covers(targets) || {
                    let mut next = RouteTable::clone(&table);
                    next.replace_routes(targets.to_vec());
                    next.routes_ready()
                })
        })
    }

    /// Whether the installed evidence still stands for `targets`; see
    /// [`Self::is_ready_for`].  Says nothing about reachability: it is what
    /// tells the refresh loop that a pass is due now and not at its next
    /// tick.
    #[must_use]
    pub fn evidence_covers(&self, targets: &[PeerRouteTarget]) -> bool {
        self.current_table().evidence_covers(targets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target_with_pins(name: &str, pins: &[&str]) -> PeerRouteTarget {
        PeerRouteTarget {
            node_id: name.to_owned(),
            peer_endpoint: format!("10.0.0.{}:8443", name.len()),
            server_name: format!("10.0.0.{}", name.len()),
            approved_spki_sha256: pins.iter().map(|pin| (*pin).to_owned()).collect(),
        }
    }

    async fn ready_with_one_route(proven: bool) -> (PeerReadiness, PeerRouteTarget) {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        let old = target_with_pins("relay-a", &["aa"]);
        let revision = readiness
            .replace_required_routes_with_revision([old.clone()])
            .await
            .expect("route set");
        if proven {
            readiness
                .record_probe_proven_at(revision, &old, "aa")
                .await
                .expect("proven probe");
        } else {
            readiness
                .record_probe_at(revision, &old, PeerProbeState::Reachable)
                .await
                .expect("probe");
        }
        assert!(
            readiness.is_ready(),
            "control: ready after a successful probe"
        );
        (readiness, old)
    }

    /// A failed probe or admitted request can recover in 100 ms. The
    /// one-second rebalancer must still see that it lost a count (M7-C269).
    #[tokio::test]
    async fn even_out_observes_a_probe_lapse_between_ticks() {
        use crate::even_out::{EvenOut, LOOK, RelayLoad};

        for tolerance in [0, 1] {
            let readiness = PeerReadiness::new(1)
                .expect("capacity floor")
                .tolerating(tolerance);
            readiness.set_listener_state(PeerListenerState::Bound);
            readiness.set_available_capacity(1).await;
            let first = target_with_pins("relay-a", &["aa"]);
            let second = target_with_pins("relay-b", &["aa"]);
            let revision = readiness
                .replace_required_routes_with_revision([first.clone(), second.clone()])
                .await
                .expect("two routes");
            let loads = || readiness.peer_loads(vec![first.clone(), second.clone()]);
            let report = async |route: &PeerRouteTarget, held, at| {
                let count = RelayLoad {
                    held,
                    ready_for: 60,
                };
                assert!(
                    readiness
                        .record_probe_with_load_at(revision, route, "aa", Some((count, at)))
                        .await
                        .expect("probe result")
                );
            };
            for failure in ["probe", "open", "cancelled open"] {
                let mut even = EvenOut::new(10);
                even.went(100, 0);
                let now = Instant::now();
                let start = now.checked_sub(Duration::from_secs(31)).expect("settled");
                report(&first, 100, now).await;
                report(&second, 0, now).await;
                let original = loads();
                assert_eq!(even.may_go_for(start, true, &original), 0);
                assert_eq!(even.may_go_for(now, true, &loads()), 10);
                even.went(90, 10);

                match failure {
                    "probe" => readiness
                        .record_probe(&second, PeerProbeState::Unreachable)
                        .await
                        .expect("failed probe"),
                    "open" => assert!(readiness.mark_route_unreachable(&second).await),
                    _ => {
                        // The recovery command itself folds the mark.
                        assert_eq!(readiness.issue_unreachable_mark(&second), Some(true));
                    }
                }
                let tolerated = tolerance == 1;
                assert_eq!(readiness.is_ready(), tolerated, "{failure}");
                report(&second, 100, now + Duration::from_millis(100)).await;
                assert!(readiness.is_ready());
                let recovered = loads();
                assert_ne!(recovered.generation, original.generation);
                assert_eq!(recovered.ready_period == original.ready_period, tolerated);
                assert_eq!(even.may_go_for(now + LOOK, true, &recovered), 0);
                assert_eq!(
                    even.load(now + LOOK).expect("ready").ready_for,
                    if tolerated { 32 } else { 0 }
                );
                assert_eq!(even.keep(), 90, "the old allowance is gone");

                // An ordinary refresh keeps the new generation. Until the
                // first peer also answers again, the old 100 must not count.
                let restored = loads().generation;
                report(&second, 0, now + LOOK * 2).await;
                assert_eq!(even.may_go_for(now + LOOK * 2, true, &loads()), 0);
                report(&first, 100, now + LOOK * 3).await;
                assert_eq!(loads().generation, restored);
                let allowed = even.may_go_for(now + LOOK * 3, true, &loads());
                if tolerated {
                    assert_eq!(allowed, 10);
                    continue;
                }
                assert_eq!(allowed, 0);
                for seconds in [29, 30] {
                    let at = now + LOOK * (1 + seconds);
                    report(&first, 100, at).await;
                    report(&second, 0, at).await;
                    assert_eq!(
                        even.may_go_for(at, true, &loads()),
                        if seconds == 30 { 10 } else { 0 }
                    );
                    assert_eq!(even.load(at).expect("ready").ready_for, seconds);
                }
            }
        }
    }

    #[tokio::test]
    async fn even_out_rejects_a_cached_decision_after_a_listener_interruption() {
        let (readiness, route) = ready_with_one_route(true).await;
        assert_eq!(readiness.shared.withdrawals.ready_period.load(SeqCst), 0);
        let sample = (
            crate::even_out::RelayLoad {
                held: 3,
                ready_for: 30,
            },
            Instant::now(),
        );
        readiness
            .record_probe_with_load_at(readiness.current_revision(), &route, "aa", Some(sample))
            .await
            .expect("probe");
        let before = readiness.peer_loads(vec![route.clone()]);
        assert!(readiness.confirms_loads(&before));
        readiness.set_listener_state(PeerListenerState::Unbound);
        readiness.set_listener_state(PeerListenerState::Bound);
        let after = readiness.peer_loads(vec![route]);
        assert_eq!(before.generation, after.generation);
        assert_eq!(before.samples, after.samples);
        assert!(!readiness.confirms_loads(&before));
        assert!(readiness.confirms_loads(&after));
    }

    #[tokio::test]
    async fn a_load_is_published_and_invalidated_with_its_exact_route_proof() {
        let (readiness, route) = ready_with_one_route(true).await;
        let revision = readiness.current_revision();
        let sample = (
            crate::even_out::RelayLoad {
                held: 14,
                ready_for: 63,
            },
            Instant::now(),
        );
        let loads = || readiness.peer_loads(vec![route.clone()]).samples;
        assert!(
            readiness
                .record_probe_with_load_at(revision, &route, "aa", Some(sample))
                .await
                .expect("current")
        );
        assert_eq!(loads(), [Some(sample)]);
        let overlap = target_with_pins("relay-a", &["aa", "bb"]);
        assert_eq!(
            readiness.peer_loads(vec![overlap.clone()]).samples,
            [None],
            "signed target changed"
        );
        readiness
            .replace_required_routes([overlap.clone()])
            .await
            .expect("key added");
        assert!(
            readiness.is_ready(),
            "the approved proof remains valid for routing"
        );
        assert_eq!(
            readiness.peer_loads(vec![overlap]).samples,
            [None],
            "wait for a fresh count"
        );
        assert!(
            !readiness
                .record_probe_with_load_at(revision, &route, "aa", Some(sample))
                .await
                .expect("stale")
        );
        assert_eq!(loads(), [None], "stale probe cannot republish the load");
    }

    /// **M8-C30.** A signed record that only *adds* a key to a peer -- a
    /// staged rotation overlap -- must not withdraw the route's proven
    /// reachability: the key the probe authenticated is still approved.
    #[tokio::test]
    async fn a_pin_addition_keeps_a_route_proven_with_a_still_approved_key() {
        let (readiness, _) = ready_with_one_route(true).await;
        readiness
            .replace_required_routes([target_with_pins("relay-a", &["aa", "bb"])])
            .await
            .expect("overlap route set");
        assert!(
            readiness.is_ready(),
            "M8-C30: staging an overlap key reset a proven route to Pending and \
             withdrew public readiness until the next probe pass"
        );
        // Retiring a key the peer was not presenting keeps it too.
        readiness
            .replace_required_routes([target_with_pins("relay-a", &["aa"])])
            .await
            .expect("restored route set");
        assert!(readiness.is_ready());
    }

    /// The fail-closed side: once the proven key is no longer approved, the
    /// route's evidence is gone and it must be re-probed.
    #[tokio::test]
    async fn retiring_the_proven_key_resets_the_route() {
        let (readiness, _) = ready_with_one_route(true).await;
        readiness
            .replace_required_routes([target_with_pins("relay-a", &["bb"])])
            .await
            .expect("replacement route set");
        assert!(!readiness.is_ready(), "the proven key was retired");
    }

    /// **E1-43.** Readiness judged against the route set signed membership
    /// requires *now* is false wherever installing that set would reset a
    /// route to `Pending`, and true wherever it would keep the proof.  The
    /// table is never touched: no refresh pass has run.
    #[tokio::test]
    async fn readiness_is_withheld_where_the_next_install_would_reset_a_route() {
        let (readiness, old) = ready_with_one_route(true).await;
        let cases: [(&str, Vec<PeerRouteTarget>, bool); 6] = [
            ("the installed set", vec![old.clone()], true),
            (
                "a key added beside the proven one",
                vec![target_with_pins("relay-a", &["aa", "bb"])],
                true,
            ),
            (
                "the proven key withdrawn",
                vec![target_with_pins("relay-a", &["bb"])],
                false,
            ),
            (
                "a route not installed yet",
                vec![old.clone(), target_with_pins("relay-bb", &["cc"])],
                false,
            ),
            (
                "the same node at another endpoint",
                vec![PeerRouteTarget {
                    peer_endpoint: "10.0.0.99:8443".to_owned(),
                    ..old.clone()
                }],
                false,
            ),
            ("an installed route no longer required", Vec::new(), true),
        ];
        for (case, targets, expected) in cases {
            assert_eq!(
                readiness.is_ready_for(&targets),
                expected,
                "E1-43: ready against {case}"
            );
            assert_eq!(
                readiness.evidence_covers(&targets),
                expected,
                "E1-43: evidence current against {case}"
            );
            // The decision is the install's own: installing the set on a
            // copy of this table leaves it ready exactly when it was covered.
            let copy = ready_with_one_route(true).await.0;
            copy.replace_required_routes(targets.clone())
                .await
                .expect("route set");
            let reset = copy
                .current_table()
                .routes
                .values()
                .any(|route| route.state == PeerProbeState::Pending);
            assert_eq!(!reset, expected, "E1-43: install of {case}");
        }
        assert!(readiness.is_ready(), "the table itself was never changed");

        // Without a recorded proof any pin change resets, as the install does.
        let (unproven, _) = ready_with_one_route(false).await;
        assert!(!unproven.is_ready_for(&[target_with_pins("relay-a", &["aa", "bb"])]));

        // Coverage never makes an unready table ready.
        readiness.mark_route_unreachable(&old).await;
        assert!(!readiness.is_ready_for(&[old]));
    }

    /// **M7-C243.** Where lost peers are tolerated, one that gets another key
    /// or address, or joins, costs only its own devices until it is reached:
    /// neither readiness nor `/readyz` waits for its probe.  A relay that is
    /// starting still tries every peer first.
    #[tokio::test]
    async fn a_replaced_peer_costs_only_its_own_devices() {
        for tolerated in [0, 1] {
            for (case, replaced) in [
                ("another key", target_with_pins("peer-bb", &["other"])),
                (
                    "another address",
                    PeerRouteTarget {
                        peer_endpoint: "10.0.0.99:8443".to_owned(),
                        ..target("peer-bb", "b")
                    },
                ),
            ] {
                let (readiness, alive, dead) =
                    ready_with_two_routes_tolerating(DEFAULT_PEER_PROBE_TTL, tolerated).await;
                let next = [alive.clone(), replaced.clone()];
                assert_eq!(readiness.is_ready_for(&next), tolerated == 1, "{case}");
                assert_eq!(readiness.route_refusal(&replaced), None, "{case}");
                readiness.mark_route_unreachable(&dead).await;
                let gone = (tolerated == 1).then_some(RouteRefusal::Gone);
                assert_eq!(readiness.route_refusal(&replaced), gone, "{case}");
                let revision = readiness
                    .replace_required_routes_with_revision(next.clone())
                    .await
                    .expect("route set");
                assert_eq!(readiness.is_ready(), tolerated == 1, "{case}");
                assert_eq!(readiness.is_ready_for(&next), tolerated == 1, "{case}");
                assert_eq!(readiness.route_refusal(&replaced), gone, "{case}");
                assert_eq!(readiness.route_refusal(&alive), None, "{case}");
                readiness
                    .record_probe_at(revision, &replaced, PeerProbeState::Reachable)
                    .await
                    .expect("probe");
                assert!(readiness.is_ready() && readiness.route_refusal(&replaced).is_none());
            }
        }
    }

    /// Whether any installed route still carries a probe proof. The proof is
    /// internal state, deliberately absent from every public snapshot.
    fn route_carries_proof(readiness: &PeerReadiness) -> bool {
        readiness
            .current_table()
            .routes
            .values()
            .any(|route| route.proven_spki.is_some())
    }

    /// An unreachable mark withdraws the proof with the reachability: a
    /// later overlap record must not resurrect the route.
    #[tokio::test]
    async fn an_unreachable_route_is_not_revived_by_an_overlap_record() {
        let (readiness, old) = ready_with_one_route(true).await;
        readiness.mark_route_unreachable(&old).await;
        assert!(!readiness.is_ready());
        readiness
            .replace_required_routes([target_with_pins("relay-a", &["aa", "bb"])])
            .await
            .expect("overlap route set");
        assert!(
            !readiness.is_ready(),
            "M8-C30: an overlap record revived a route marked unreachable"
        );
        assert!(
            !route_carries_proof(&readiness),
            "M8-C30: an unreachable route kept its probe proof"
        );
    }

    /// A probe reset withdraws the proof too.
    #[tokio::test]
    async fn a_reset_route_is_not_revived_by_an_overlap_record() {
        let (readiness, _) = ready_with_one_route(true).await;
        readiness.reset_route_probes().await;
        readiness.set_available_capacity(1).await;
        readiness
            .replace_required_routes([target_with_pins("relay-a", &["aa", "bb"])])
            .await
            .expect("overlap route set");
        assert!(!readiness.is_ready(), "a reset route is not ready");
        assert!(
            !route_carries_proof(&readiness),
            "M8-C30: a reset route kept its probe proof"
        );
    }

    /// A proof binds to one route: a record that moves the peer's endpoint is
    /// a different route and must be probed afresh.
    #[tokio::test]
    async fn an_endpoint_change_resets_a_proven_route() {
        let (readiness, _) = ready_with_one_route(true).await;
        let mut moved = target_with_pins("relay-a", &["aa"]);
        moved.peer_endpoint = "10.0.0.99:8443".to_owned();
        readiness
            .replace_required_routes([moved])
            .await
            .expect("moved route set");
        assert!(!readiness.is_ready(), "a moved endpoint kept the old proof");
    }

    /// Without a recorded proof the old rule stands: any pin change resets.
    #[tokio::test]
    async fn a_route_without_a_recorded_proof_still_resets_on_any_pin_change() {
        let (readiness, _) = ready_with_one_route(false).await;
        readiness
            .replace_required_routes([target_with_pins("relay-a", &["aa", "bb"])])
            .await
            .expect("overlap route set");
        assert!(!readiness.is_ready());
    }

    /// A proof must name one of the route's approved pins.
    #[tokio::test]
    async fn a_proof_for_an_unapproved_key_is_refused() {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        let route = target_with_pins("relay-a", &["aa"]);
        let revision = readiness
            .replace_required_routes_with_revision([route.clone()])
            .await
            .expect("route set");
        assert!(
            readiness
                .record_probe_proven_at(revision, &route, "cc")
                .await
                .is_err()
        );
    }

    fn target(name: &str, pin: &str) -> PeerRouteTarget {
        PeerRouteTarget {
            node_id: name.to_owned(),
            peer_endpoint: format!("10.0.0.{}:8443", name.len()),
            server_name: format!("10.0.0.{}", name.len()),
            approved_spki_sha256: vec![pin.to_owned()],
        }
    }

    #[tokio::test]
    async fn bootstrap_requires_listener_routes_probes_and_capacity() {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        let route = target("peer-a", "a");
        readiness
            .replace_required_routes([route.clone()])
            .await
            .expect("bounded route set");
        readiness.set_available_capacity(1).await;
        assert!(!readiness.is_ready(), "unbound listener must fail closed");
        readiness.set_listener_state(PeerListenerState::Bound);
        assert!(!readiness.is_ready(), "unprobed route must fail closed");
        readiness
            .record_probe(&route, PeerProbeState::Reachable)
            .await
            .expect("required route");
        assert!(readiness.is_ready());
    }

    #[tokio::test]
    async fn route_readiness_reports_node_state_without_route_identity_material() {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        let first = target("peer-a", "a");
        let second = target("peer-b", "b");
        readiness
            .replace_required_routes([first.clone(), second.clone()])
            .await
            .expect("bounded route set");
        readiness
            .record_probe(&first, PeerProbeState::Unreachable)
            .await
            .expect("first route");
        readiness
            .record_probe(&second, PeerProbeState::Reachable)
            .await
            .expect("second route");

        assert_eq!(
            readiness.route_readiness("peer-a"),
            Some(PeerRouteReadiness {
                node_id: "peer-a".to_owned(),
                state: PeerProbeState::Unreachable,
            })
        );
        assert_eq!(
            readiness.route_readiness("peer-b"),
            Some(PeerRouteReadiness {
                node_id: "peer-b".to_owned(),
                state: PeerProbeState::Reachable,
            })
        );
        assert_eq!(readiness.route_readiness("unknown"), None);
    }

    #[tokio::test]
    async fn route_loss_and_capacity_exhaustion_withdraw_readiness_until_recovery() {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        let route = target("peer-a", "a");
        readiness
            .replace_required_routes([route.clone()])
            .await
            .expect("bounded route set");
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        readiness
            .record_probe(&route, PeerProbeState::Reachable)
            .await
            .expect("required route");
        assert!(readiness.is_ready());

        readiness
            .record_probe(&route, PeerProbeState::CapacityExhausted)
            .await
            .expect("required route");
        assert!(!readiness.is_ready());
        readiness.set_available_capacity(0).await;
        assert!(!readiness.is_ready());

        readiness.set_available_capacity(1).await;
        readiness
            .record_probe(&route, PeerProbeState::Reachable)
            .await
            .expect("fresh probe");
        assert!(readiness.is_ready());
    }

    #[tokio::test]
    async fn explicit_empty_route_set_is_ready_only_after_installation() {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        assert!(!readiness.is_ready(), "route set is not yet known");
        readiness
            .replace_required_routes([])
            .await
            .expect("empty one-node route set");
        assert!(readiness.is_ready());
    }

    #[tokio::test]
    async fn route_refresh_resets_state_when_signed_pin_set_changes() {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        let old = target("peer-a", "a");
        let new = target("peer-a", "b");
        readiness
            .replace_required_routes([old.clone()])
            .await
            .expect("old route");
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        readiness
            .record_probe(&old, PeerProbeState::Reachable)
            .await
            .expect("old probe");
        assert!(readiness.is_ready());

        readiness
            .replace_required_routes([new.clone()])
            .await
            .expect("new route");
        assert!(
            !readiness.is_ready(),
            "key replacement requires a fresh probe"
        );
        readiness
            .record_probe(&new, PeerProbeState::Reachable)
            .await
            .expect("new probe");
        assert!(readiness.is_ready());
    }

    #[tokio::test]
    async fn stale_probe_withdraws_readiness_without_a_refresh_task_tick() {
        // The probe is recorded by the owning task, so the control reading
        // below is a task hand-off after the probe instant: the freshness
        // bound has to outlast a hand-off on a loaded machine.
        let readiness = PeerReadiness::new_with_probe_ttl(1, Duration::from_millis(250))
            .expect("short probe freshness");
        let route = target("peer-a", "a");
        readiness
            .replace_required_routes([route.clone()])
            .await
            .expect("bounded route set");
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        readiness
            .record_probe(&route, PeerProbeState::Reachable)
            .await
            .expect("route probe");
        assert!(readiness.is_ready());
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            !readiness.is_ready(),
            "freshness must be monotonic and fail closed"
        );
    }

    #[tokio::test]
    async fn route_bound_is_capped_without_growing_state() {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        let routes = (0..=MAX_REQUIRED_PEER_ROUTES)
            .map(|index| target(&format!("peer-{index}"), "a"))
            .collect::<Vec<_>>();
        let error = readiness
            .replace_required_routes(routes)
            .await
            .expect_err("route bound");
        assert_eq!(
            error,
            PeerReadinessError::TooManyRoutes {
                observed: MAX_REQUIRED_PEER_ROUTES + 1,
                maximum: MAX_REQUIRED_PEER_ROUTES,
            }
        );
        assert!(!readiness.snapshot().routes_known);
    }

    #[tokio::test]
    async fn stale_probe_revision_cannot_republish_after_same_target_refresh() {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        let route = target("peer-a", "a");
        let first = readiness
            .replace_required_routes_with_revision([route.clone()])
            .await
            .expect("first route revision");
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        let second = readiness
            .replace_required_routes_with_revision([route.clone()])
            .await
            .expect("second route revision");
        assert!(second > first);
        assert!(
            !readiness
                .record_probe_at(first, &route, PeerProbeState::Reachable)
                .await
                .expect("stale result is handled")
        );
        assert!(!readiness.is_ready(), "stale success must not publish");
        assert!(
            readiness
                .record_probe_at(second, &route, PeerProbeState::Reachable)
                .await
                .expect("current result is handled")
        );
        assert!(readiness.is_ready());
    }

    #[tokio::test]
    async fn route_capacity_failures_are_independent() {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        let first = target("peer-a", "a");
        let second = target("peer-b", "b");
        readiness
            .replace_required_routes([first.clone(), second.clone()])
            .await
            .expect("routes");
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        readiness
            .record_probe(&first, PeerProbeState::Reachable)
            .await
            .expect("first route");
        readiness
            .record_probe(&second, PeerProbeState::Reachable)
            .await
            .expect("second route");
        assert!(readiness.is_ready());

        readiness
            .record_probe(&second, PeerProbeState::CapacityExhausted)
            .await
            .expect("second capacity failure");
        readiness
            .record_probe(&first, PeerProbeState::Reachable)
            .await
            .expect("first route remains healthy");
        assert!(
            !readiness.is_ready(),
            "one route capacity failure must gate all"
        );
        assert_eq!(readiness.snapshot().capacity_ready_routes, 1);

        readiness
            .record_probe(&second, PeerProbeState::Reachable)
            .await
            .expect("second route recovers");
        assert!(readiness.is_ready());
    }

    #[tokio::test]
    async fn rotating_pin_set_fences_old_probe_even_when_route_key_is_same() {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        let old = target("peer-a", "old");
        let new = target("peer-a", "new");
        let old_revision = readiness
            .replace_required_routes_with_revision([old.clone()])
            .await
            .expect("old route");
        let new_revision = readiness
            .replace_required_routes_with_revision([new.clone()])
            .await
            .expect("rotated route");
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        assert!(
            !readiness
                .record_probe_at(old_revision, &old, PeerProbeState::Reachable)
                .await
                .expect("old result is handled")
        );
        assert!(!readiness.is_ready());
        assert!(
            readiness
                .record_probe_at(new_revision, &new, PeerProbeState::Reachable)
                .await
                .expect("new result is handled")
        );
        assert!(readiness.is_ready());
    }

    #[tokio::test]
    async fn binding_failure_matches_one_pin_inside_signed_overlap_without_accepting_wrong_pin() {
        let readiness = PeerReadiness::new(1).expect("capacity floor");
        let signed = PeerRouteTarget::for_test(
            "peer-a",
            "10.0.0.1:8443",
            "peer-a.internal",
            vec!["old-pin".to_owned(), "next-pin".to_owned()],
        );
        let observed_old = PeerRouteTarget::for_test(
            "peer-a",
            "10.0.0.1:8443",
            "peer-a.internal",
            vec!["old-pin".to_owned()],
        );
        let observed_wrong = PeerRouteTarget::for_test(
            "peer-a",
            "10.0.0.1:8443",
            "peer-a.internal",
            vec!["unapproved-pin".to_owned()],
        );
        readiness
            .replace_required_routes([signed.clone()])
            .await
            .expect("signed route");
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        readiness
            .record_probe(&signed, PeerProbeState::Reachable)
            .await
            .expect("signed route probe");
        assert!(readiness.is_ready());

        readiness.mark_route_unreachable(&observed_wrong).await;
        assert!(readiness.is_ready(), "wrong pin must not mark the route");
        readiness.mark_route_unreachable(&observed_old).await;
        assert!(
            !readiness.is_ready(),
            "overlap binding must mark route loss"
        );
    }

    /// Fill the owner's queue without letting the owner run: each change is
    /// queued on its first poll, and nothing here yields to the runtime.
    macro_rules! fill_owner_queue {
        ($readiness:expr) => {{
            let mut queued = Vec::new();
            for _ in 0..ROUTE_TABLE_QUEUE {
                let mut change = Box::pin($readiness.set_available_capacity(1));
                assert!(futures_util::poll!(change.as_mut()).is_pending());
                queued.push(change);
            }
            queued
        }};
    }

    /// A node lookup would find only the first endpoint and miss the mark
    /// on the other. Scanning the installed routes grants no route identity.
    #[tokio::test]
    async fn recovery_scan_checks_each_endpoint_and_pending_withdrawals() {
        let readiness = PeerReadiness::new(1).expect("capacity").tolerating(1);
        readiness.set_listener_state(PeerListenerState::Bound);
        let first = target("peer", "a");
        let mut second = first.clone();
        second.peer_endpoint = "10.0.0.4:8444".to_owned();
        readiness
            .replace_required_routes([first.clone(), second.clone()])
            .await
            .expect("routes");
        for route in [&first, &second] {
            readiness
                .record_probe(route, PeerProbeState::Reachable)
                .await
                .expect("probe");
        }
        assert!(
            readiness.route_readiness(first.node_id()).is_none(),
            "ambiguous identity"
        );
        assert!(!readiness.lost_a_way_lately());
        let queued = fill_owner_queue!(readiness);
        assert_eq!(readiness.issue_unreachable_mark(&second), Some(true));
        assert!(readiness.lost_a_way_lately(), "second route is lost");
        assert_eq!(readiness.route_refusal(&first), None);
        assert_eq!(readiness.route_refusal(&second), Some(RouteRefusal::Gone));
        {
            let mut withdraw = Box::pin(readiness.withdraw_trust());
            assert!(futures_util::poll!(withdraw.as_mut()).is_pending());
        }
        assert!(
            !readiness.lost_a_way_lately(),
            "trust withdrawal applies immediately"
        );
        for change in queued {
            change.await;
        }
        assert!(!readiness.lost_a_way_lately());
    }

    #[tokio::test]
    async fn recovery_scan_obeys_listener_tolerance_and_exact_expiry() {
        let ttl = Duration::from_secs(2);
        for tolerated in [0, 1] {
            let (readiness, _, peer) = ready_with_two_routes_tolerating(ttl, tolerated).await;
            assert!(readiness.mark_route_unreachable(&peer).await);
            assert_eq!(readiness.lost_a_way_lately(), tolerated == 1);
            if tolerated == 1 {
                assert_eq!(readiness.way_to(peer.node_id()), WayTo::LostLately);
                let table = readiness.current_table();
                let mut route = table.routes[&peer.key()].clone();
                let answered = route.answered.expect("answered");
                let expires = answered + WAY_LOST_LATELY;
                assert_eq!(
                    table.way_at(&route, expires - Duration::from_nanos(1)),
                    WayTo::LostLately
                );
                assert_eq!(table.way_at(&route, expires), WayTo::Lost);
                route.state = PeerProbeState::Absent;
                route.last_absence = Some(answered);
                assert_eq!(table.way_at(&route, answered + ttl), WayTo::Gone);
                assert_eq!(
                    table.way_at(&route, answered + ttl + Duration::from_nanos(1)),
                    WayTo::LostLately
                );
            }
            readiness.begin_ordered_stop();
            assert!(!readiness.lost_a_way_lately());
        }
    }

    /// The reviewed interleaving: the owner's queue is full, a failed open
    /// marks its route, and the caller is cancelled while it waits for
    /// room.  The mark must stand at once and after the queue drains.
    #[tokio::test]
    async fn a_mark_cancelled_behind_a_full_queue_still_withdraws_the_route() {
        let (readiness, route) = ready_with_one_route(true).await;
        let queued = fill_owner_queue!(readiness);
        {
            let mut mark = Box::pin(readiness.mark_route_unreachable(&route));
            assert!(
                futures_util::poll!(mark.as_mut()).is_pending(),
                "control: the mark is waiting for room in the full queue"
            );
            // The caller's request future is cancelled here.
        }
        assert!(
            !readiness.is_ready(),
            "a cancelled mark behind a full queue left the route ready"
        );
        assert_eq!(
            readiness
                .route_readiness("relay-a")
                .map(|route| route.state),
            Some(PeerProbeState::Unreachable)
        );
        assert_eq!(readiness.snapshot().reachable_routes, 0);
        for change in queued {
            change.await;
        }
        assert!(
            !readiness.is_ready(),
            "the queued changes issued before the mark erased it"
        );
        assert_eq!(readiness.snapshot().reachable_routes, 0);
        // A probe issued after the mark recovers the route as before.
        let revision = readiness.current_revision();
        assert!(
            readiness
                .record_probe_proven_at(revision, &route, "aa")
                .await
                .expect("fresh probe")
        );
        assert!(readiness.is_ready());
    }

    /// Task row E1-39: a relay stopping in order is unready, exactly as a
    /// draining one is, and still answers an approved peer's probe; a plain
    /// drain (a planned listener drain, a dropped relay) refuses probes as
    /// before.  Trust is unchanged by either: an unapproved key is refused,
    /// and a trust withdrawal still closes probe admission.
    #[tokio::test]
    async fn e1_39_an_ordered_stop_is_unready_and_still_answers_approved_probes() {
        let (draining, _) = ready_with_one_route(true).await;
        draining.set_listener_state(PeerListenerState::Draining);
        assert!(!draining.is_ready());
        assert!(
            !draining.accepts_probe("relay-a", "aa"),
            "a plain drain answered a probe"
        );

        let (stopping, _) = ready_with_one_route(true).await;
        assert!(stopping.is_ready(), "control: ready before the stop");
        stopping.begin_ordered_stop();
        assert_eq!(stopping.snapshot().listener, PeerListenerState::Draining);
        assert!(!stopping.is_ready(), "a stopping relay stayed ready");
        assert!(
            stopping.accepts_probe("relay-a", "aa"),
            "a relay stopping in order refused an approved peer's probe"
        );
        assert!(!stopping.accepts_probe("relay-a", "unapproved"));
        assert!(!stopping.accepts_probe("relay-b", "aa"));
        stopping.withdraw_trust().await;
        assert!(
            !stopping.accepts_probe("relay-a", "aa"),
            "an ordered stop answered a probe after its trust was withdrawn"
        );
    }

    /// Task row M6-C278 item 13: the combined trust withdrawal is one step.
    /// Cancelled at its first await, it has already withdrawn both the
    /// capacity evidence and the approved route and pin set.
    #[tokio::test]
    async fn a_cancelled_trust_withdrawal_leaves_neither_half_behind() {
        let (readiness, _) = ready_with_one_route(true).await;
        assert!(readiness.accepts_probe("relay-a", "aa"));
        let queued = fill_owner_queue!(readiness);
        drop({
            let mut withdraw = Box::pin(readiness.withdraw_trust());
            assert!(futures_util::poll!(withdraw.as_mut()).is_pending());
            withdraw
        });
        assert!(!readiness.is_ready(), "capacity withdrawal was lost");
        assert!(
            !readiness.accepts_probe("relay-a", "aa"),
            "a cancelled trust withdrawal left the route and pin set installed"
        );
        for change in queued {
            change.await;
        }
        assert!(!readiness.is_ready());
        assert!(!readiness.accepts_probe("relay-a", "aa"));
        let snapshot = readiness.snapshot();
        assert_eq!(snapshot.required_routes, 0);
        assert_eq!(snapshot.available_capacity, None);
    }

    /// Every other withdrawal survives the same cancellation: capacity,
    /// the probe reset, and the trust (empty route set) withdrawal.
    #[tokio::test]
    async fn withdrawals_cancelled_behind_a_full_queue_still_withdraw() {
        let (readiness, _) = ready_with_one_route(true).await;
        let queued = fill_owner_queue!(readiness);
        drop({
            let mut clear = Box::pin(readiness.clear_available_capacity());
            assert!(futures_util::poll!(clear.as_mut()).is_pending());
            clear
        });
        assert!(!readiness.is_ready(), "capacity withdrawal was lost");
        for change in queued {
            change.await;
        }
        assert!(
            !readiness.is_ready(),
            "an older capacity observation erased a newer withdrawal"
        );
        assert_eq!(readiness.snapshot().available_capacity, None);

        let (readiness, _) = ready_with_one_route(true).await;
        let before = readiness.current_revision();
        let queued = fill_owner_queue!(readiness);
        drop({
            let mut reset = Box::pin(readiness.reset_route_probes());
            assert!(futures_util::poll!(reset.as_mut()).is_pending());
            reset
        });
        assert!(!readiness.is_ready(), "probe reset was lost");
        assert!(readiness.current_revision() > before);
        for change in queued {
            change.await;
        }
        assert!(!readiness.is_ready());
        assert!(!route_carries_proof(&readiness));

        let (readiness, _) = ready_with_one_route(true).await;
        assert!(readiness.accepts_probe("relay-a", "aa"));
        let queued = fill_owner_queue!(readiness);
        drop({
            let mut withdraw = Box::pin(readiness.replace_required_routes([]));
            assert!(futures_util::poll!(withdraw.as_mut()).is_pending());
            withdraw
        });
        assert!(
            !readiness.accepts_probe("relay-a", "aa"),
            "trust withdrawal was lost"
        );
        for change in queued {
            change.await;
        }
        assert!(!readiness.accepts_probe("relay-a", "aa"));
        assert_eq!(readiness.snapshot().required_routes, 0);
    }

    /// A success issued before a mark cannot clear it, and a mark issued
    /// before a success cannot erase it, whatever order the owner gets to
    /// them in.
    #[tokio::test]
    async fn marks_and_probes_keep_their_issue_order() {
        let (readiness, route) = ready_with_one_route(true).await;
        let revision = readiness.current_revision();
        let mut older_probe = Box::pin(readiness.record_probe_proven_at(revision, &route, "aa"));
        assert!(futures_util::poll!(older_probe.as_mut()).is_pending());
        readiness.mark_route_unreachable(&route).await;
        assert!(
            !older_probe.await.expect("older probe is handled"),
            "a success issued before the mark was published over it"
        );
        assert!(!readiness.is_ready());

        let mut older_mark = Box::pin(readiness.mark_route_unreachable(&route));
        assert!(futures_util::poll!(older_mark.as_mut()).is_pending());
        assert!(
            readiness
                .record_probe_proven_at(revision, &route, "aa")
                .await
                .expect("newer probe")
        );
        older_mark.await;
        assert!(
            readiness.is_ready(),
            "a mark issued before the success erased it"
        );
    }

    // ---- E1-33: a departure marker excuses on the pass that reads it ----

    /// The route table's side of the decision table.  A departure marker
    /// excuses at once only when it names the boot whose beacon this table
    /// recorded while the route answered; a marker from any other boot, or
    /// with no boot recorded, counts as one plain absence pass.  Plain
    /// absence still needs every confirmation, and any other outcome ends
    /// either.
    #[tokio::test]
    async fn e1_33_a_departure_excuses_at_once_only_for_the_boot_last_seen() {
        let (readiness, alive, dead) = ready_with_two_routes(Duration::from_secs(60)).await;
        let revision = readiness
            .replace_required_routes_with_revision([alive.clone(), dead.clone()])
            .await
            .expect("pass revision");
        readiness
            .record_probe_at(revision, &alive, PeerProbeState::Reachable)
            .await
            .expect("live probe");
        let restart = |readiness: &PeerReadiness| {
            let readiness = readiness.clone();
            let dead = dead.clone();
            async move {
                readiness
                    .record_probe_at(revision, &dead, PeerProbeState::Unreachable)
                    .await
                    .unwrap();
            }
        };
        // No boot was ever recorded for the route: a marker is plain absence.
        assert!(
            readiness
                .record_departure_at(revision, &dead, "boot-1")
                .await
                .unwrap()
        );
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        assert!(
            !readiness.is_ready(),
            "a marker from a boot never seen excused the peer on one pass"
        );
        assert!(!readiness.route_excused_by_departure(&dead));
        restart(&readiness).await;
        // The boot this relay saw running is boot-2; boot-1's marker is an
        // earlier boot's and proves nothing about boot-2.
        assert!(
            readiness
                .record_beacon_boot_at(revision, &dead, "boot-2")
                .await
                .unwrap()
        );
        readiness
            .record_departure_at(revision, &dead, "boot-1")
            .await
            .unwrap();
        assert!(
            !readiness.is_ready(),
            "an earlier boot's marker excused the boot last seen"
        );
        restart(&readiness).await;
        // An empty marker boot never matches.
        readiness
            .record_departure_at(revision, &dead, "")
            .await
            .unwrap();
        assert!(!readiness.is_ready());
        restart(&readiness).await;
        // No marker: one pass is not enough.
        assert!(readiness.record_absence_at(revision, &dead).await.unwrap());
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        assert!(!readiness.is_ready(), "one unmarked pass excused the peer");
        restart(&readiness).await;
        // boot-2's own marker: excused on this pass.
        assert!(
            readiness
                .record_departure_at(revision, &dead, "boot-2")
                .await
                .unwrap()
        );
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
        assert!(readiness.is_ready(), "a departure did not excuse at once");
        assert!(readiness.route_excused_by_departure(&dead));
        let snapshot = readiness.snapshot();
        assert_eq!(snapshot.excused_routes, 1);
        assert_eq!(snapshot.excused_by_departure_routes, 1);
        assert_eq!(snapshot.reachable_routes, 1);
        // The marker lapses; plain absence keeps the same run excused.
        assert!(readiness.record_absence_at(revision, &dead).await.unwrap());
        assert_eq!(readiness.snapshot().excused_by_departure_routes, 1);
        assert!(readiness.is_ready());
        // A live beacon (recorded as the plain failure) ends the excuse, and
        // the next excuse by confirmations is not counted as a departure.
        restart(&readiness).await;
        assert!(!readiness.is_ready(), "a live beacon left the peer excused");
        assert_eq!(readiness.snapshot().excused_by_departure_routes, 0);
        // A mismatching marker counts as one confirmation, no more.
        readiness
            .record_departure_at(revision, &dead, "boot-9")
            .await
            .unwrap();
        assert!(!readiness.is_ready());
        readiness.record_absence_at(revision, &dead).await.unwrap();
        let snapshot = readiness.snapshot();
        assert_eq!(snapshot.excused_routes, 1);
        assert_eq!(snapshot.excused_by_departure_routes, 0);
        // A stale revision's departure or boot record is ignored.
        let (stale, alive, dead) = ready_with_two_routes(Duration::from_secs(60)).await;
        let old = stale.current_revision();
        stale
            .replace_required_routes_with_revision([alive, target("peer-bb", "c")])
            .await
            .expect("pin change");
        assert!(
            !stale
                .record_beacon_boot_at(old, &dead, "boot-2")
                .await
                .unwrap_or(false)
        );
        assert!(
            !stale
                .record_departure_at(old, &dead, "boot-2")
                .await
                .unwrap_or(false)
        );
        assert_ne!(state_of(&stale, "peer-bb"), PeerProbeState::Absent);
    }

    // ---- E1-14: a peer that shared evidence says is gone is excused ----

    /// A relay with two required routes, both proven reachable.
    async fn ready_with_two_routes(
        probe_ttl: Duration,
    ) -> (PeerReadiness, PeerRouteTarget, PeerRouteTarget) {
        ready_with_two_routes_tolerating(probe_ttl, 0).await
    }

    async fn ready_with_two_routes_tolerating(
        probe_ttl: Duration,
        tolerated: usize,
    ) -> (PeerReadiness, PeerRouteTarget, PeerRouteTarget) {
        let readiness = PeerReadiness::new_with_probe_ttl(1, probe_ttl)
            .expect("capacity floor")
            .tolerating(tolerated);
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        let alive = target("peer-a", "a");
        let dead = target("peer-bb", "b");
        let revision = readiness
            .replace_required_routes_with_revision([alive.clone(), dead.clone()])
            .await
            .expect("route set");
        for route in [&alive, &dead] {
            readiness
                .record_probe_at(revision, route, PeerProbeState::Reachable)
                .await
                .expect("probe");
        }
        assert!(readiness.is_ready(), "control: ready with both reachable");
        assert_eq!(readiness.snapshot().excused_routes, 0);
        (readiness, alive, dead)
    }

    /// **M7-C225.** With a tolerance, one unreachable peer leaves the relay
    /// ready and is itself refused at once; without one, neither holds.
    #[tokio::test]
    async fn a_tolerated_unreachable_peer_costs_only_its_own_devices() {
        for tolerated in [0, 1] {
            let (readiness, alive, dead) =
                ready_with_two_routes_tolerating(DEFAULT_PEER_PROBE_TTL, tolerated).await;
            readiness.mark_route_unreachable(&dead).await;
            assert_eq!(readiness.is_ready(), tolerated == 1);
            let gone = (tolerated == 1).then_some(RouteRefusal::Gone);
            assert_eq!(readiness.route_refusal(&dead), gone);
            assert_eq!(readiness.route_refusal(&alive), None);

            // Reached again: nothing is refused.
            let revision = readiness.current_revision();
            readiness
                .record_probe_at(revision, &dead, PeerProbeState::Reachable)
                .await
                .expect("probe");
            assert!(readiness.is_ready() && readiness.route_refusal(&dead).is_none());

            // A relay that reaches fewer peers than it misses is the one cut
            // off, whatever it tolerates.
            for route in [&alive, &dead] {
                readiness.mark_route_unreachable(route).await;
            }
            assert!(!readiness.is_ready());
        }
    }

    /// **M7-C243.** Of two relays, the one that is left serves on, also when
    /// a third one is excused, unless nothing is tolerated.
    #[tokio::test]
    async fn the_last_of_two_relays_serves_on() {
        for tolerated in [0, 1] {
            let readiness = PeerReadiness::new_with_probe_ttl(1, DEFAULT_PEER_PROBE_TTL)
                .expect("capacity floor")
                .tolerating(tolerated);
            readiness.set_listener_state(PeerListenerState::Bound);
            readiness.set_available_capacity(1).await;
            let other = target("peer-a", "a");
            let revision = readiness
                .replace_required_routes_with_revision([other.clone()])
                .await
                .expect("route set");
            assert!(!readiness.is_ready(), "not tried yet");
            readiness
                .record_probe_at(revision, &other, PeerProbeState::Reachable)
                .await
                .expect("probe");
            readiness.mark_route_unreachable(&other).await;
            assert_eq!(readiness.is_ready(), tolerated == 1);

            let (readiness, alive, dead) =
                ready_with_two_routes_tolerating(DEFAULT_PEER_PROBE_TTL, tolerated).await;
            for _ in 0..ABSENT_PEER_CONFIRMATIONS {
                pass_with_absent_beacon(&readiness, &alive, &dead).await;
            }
            assert_eq!(readiness.snapshot().excused_routes, 1);
            readiness.mark_route_unreachable(&alive).await;
            assert_eq!(readiness.is_ready(), tolerated == 1);
        }
    }

    /// **M7-C225.** A relay that starts is ready only once it tried every
    /// peer.  One that serves already refuses requests for a newcomer until
    /// it reached that one (M7-C243).
    #[tokio::test]
    async fn a_relay_that_starts_tries_every_peer_before_it_is_ready() {
        let readiness = PeerReadiness::new_with_probe_ttl(1, DEFAULT_PEER_PROBE_TTL)
            .expect("capacity floor")
            .tolerating(1);
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        let (alive, dead) = (target("peer-a", "a"), target("peer-bb", "b"));
        let revision = readiness
            .replace_required_routes_with_revision([alive.clone(), dead.clone()])
            .await
            .expect("route set");
        assert!(!readiness.is_ready(), "nobody was tried");
        readiness
            .record_probe_at(revision, &alive, PeerProbeState::Reachable)
            .await
            .expect("probe");
        assert!(!readiness.is_ready(), "one is untried");
        readiness
            .record_probe_at(revision, &dead, PeerProbeState::Unreachable)
            .await
            .expect("probe");
        assert!(readiness.is_ready(), "tried, and one of two is missing");

        let (readiness, alive, other) =
            ready_with_two_routes_tolerating(DEFAULT_PEER_PROBE_TTL, 1).await;
        let newcomer = target("peer-ccc", "c");
        readiness
            .replace_required_routes([alive, other, newcomer.clone()])
            .await
            .expect("route set");
        assert!(readiness.is_ready());
        assert_eq!(readiness.route_refusal(&newcomer), Some(RouteRefusal::Gone));
    }

    /// **M7-C225.** A full link stops requests to that peer alone where
    /// unreachable peers are tolerated, and the whole relay where they are not.
    /// It is no missing peer: any number of them may be full.
    #[tokio::test]
    async fn a_full_link_costs_only_the_requests_for_that_peer() {
        for tolerated in [0, 1] {
            let (readiness, first, second) =
                ready_with_two_routes_tolerating(DEFAULT_PEER_PROBE_TTL, tolerated).await;
            let revision = readiness.current_revision();
            for full in [&first, &second] {
                readiness
                    .record_probe_at(revision, full, PeerProbeState::CapacityExhausted)
                    .await
                    .expect("probe");
                let refusal = (tolerated == 1).then_some(RouteRefusal::Full);
                assert_eq!(readiness.route_refusal(full), refusal);
                assert_eq!(readiness.is_ready(), tolerated == 1);
            }
            // The full one shows that this relay is not the one cut off.
            readiness.mark_route_unreachable(&second).await;
            assert_eq!(readiness.is_ready(), tolerated == 1);
        }
    }

    /// **M7-C225.** A peer that still gets requests is never tolerated.
    #[tokio::test]
    async fn an_old_proof_is_never_tolerated() {
        let ttl = Duration::from_millis(40);
        let (readiness, alive, old) = ready_with_two_routes_tolerating(ttl, 1).await;
        tokio::time::sleep(ttl).await;
        let revision = readiness.current_revision();
        readiness
            .record_probe_at(revision, &alive, PeerProbeState::Reachable)
            .await
            .expect("probe");
        assert!(readiness.route_refusal(&old).is_none() && !readiness.is_ready());
        // Nor is an old look at a full link.
        for route in [&alive, &old] {
            readiness
                .record_probe_at(revision, route, PeerProbeState::CapacityExhausted)
                .await
                .expect("probe");
        }
        tokio::time::sleep(2 * ttl).await;
        assert!(!readiness.is_ready());
    }

    fn state_of(readiness: &PeerReadiness, node_id: &str) -> PeerProbeState {
        readiness
            .route_readiness(node_id)
            .map(|route| route.state)
            .expect("route state")
    }

    /// One refresh pass as the runtime performs it: a fresh revision, the
    /// live peer proven again, and `dead` recorded by `record`.
    async fn pass_with_absent_beacon(
        readiness: &PeerReadiness,
        alive: &PeerRouteTarget,
        dead: &PeerRouteTarget,
    ) {
        let revision = readiness
            .replace_required_routes_with_revision([alive.clone(), dead.clone()])
            .await
            .expect("pass revision");
        readiness
            .record_probe_at(revision, alive, PeerProbeState::Reachable)
            .await
            .expect("live probe");
        assert!(
            readiness
                .record_absence_at(revision, dead)
                .await
                .expect("absence"),
            "control: the absence observation was published"
        );
    }

    async fn pass_with_probe(
        readiness: &PeerReadiness,
        alive: &PeerRouteTarget,
        dead: &PeerRouteTarget,
        probe: PeerProbeState,
    ) {
        let revision = readiness
            .replace_required_routes_with_revision([alive.clone(), dead.clone()])
            .await
            .expect("pass revision");
        readiness
            .record_probe_at(revision, alive, PeerProbeState::Reachable)
            .await
            .expect("live probe");
        readiness
            .record_probe_at(revision, dead, probe)
            .await
            .expect("dead probe");
    }

    /// One confirmation is never enough; the second consecutive one excuses
    /// the route, and the relay is ready again with the peer still gone.
    #[tokio::test]
    async fn e1_14_one_absent_confirmation_is_not_enough_and_two_excuse_the_route() {
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        // The dead peer's probe fails with its beacon still present.
        pass_with_probe(&readiness, &alive, &dead, PeerProbeState::Unreachable).await;
        assert!(!readiness.is_ready(), "control: an unreachable route gates");

        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        assert!(
            !readiness.is_ready(),
            "a single absent-beacon pass excused the peer"
        );
        assert_eq!(readiness.snapshot().excused_routes, 0);

        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
        assert!(
            readiness.is_ready(),
            "two consecutive absent-beacon passes did not excuse the peer"
        );
        let snapshot = readiness.snapshot();
        assert_eq!(snapshot.required_routes, 2);
        assert_eq!(
            snapshot.reachable_routes, 1,
            "an absent route is not reachable"
        );
        assert_eq!(snapshot.capacity_ready_routes, 1, "nor capacity-ready");
        assert_eq!(snapshot.excused_routes, 1);
        assert!(!route_carries_any_proof(&readiness, "peer-bb"));
        // A third pass keeps it excused and refreshes the observation.
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(readiness.is_ready());
    }

    fn route_carries_any_proof(readiness: &PeerReadiness, node_id: &str) -> bool {
        readiness
            .current_table()
            .routes
            .values()
            .filter(|route| route.target.node_id() == node_id)
            .any(|route| {
                route.proven_spki.is_some()
                    || route.last_probe.is_some()
                    || route.available_capacity.is_some()
            })
    }

    /// The two confirmations must be consecutive: a present beacon or a
    /// failed read between them (both arrive as a plain unreachable result)
    /// restarts the count.
    #[tokio::test]
    async fn e1_14_a_present_beacon_or_failed_read_restarts_the_confirmations() {
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        // Beacon present, or the beacon read failed: not excused, count reset.
        pass_with_probe(&readiness, &alive, &dead, PeerProbeState::Unreachable).await;
        assert!(!readiness.is_ready());
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        assert!(
            !readiness.is_ready(),
            "non-consecutive absent passes excused the peer"
        );
        // Any number of passes with the beacon present never excuses.
        for _ in 0..4 {
            pass_with_probe(&readiness, &alive, &dead, PeerProbeState::Unreachable).await;
            assert!(!readiness.is_ready(), "a live beacon excused the peer");
            assert_eq!(readiness.snapshot().excused_routes, 0);
        }
    }

    /// A beacon that reappears while the probe still fails withdraws the
    /// excuse at once: the peer is alive, so the fault is here or on the path.
    #[tokio::test]
    async fn e1_14_a_reappearing_beacon_withdraws_the_excuse_at_once() {
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(readiness.is_ready(), "control: excused");

        pass_with_probe(&readiness, &alive, &dead, PeerProbeState::Unreachable).await;
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        assert!(
            !readiness.is_ready(),
            "a present beacon left an unreachable peer excused"
        );
        // And the excuse needs two fresh confirmations again.
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(!readiness.is_ready());
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(readiness.is_ready());
    }

    /// A successful probe makes an excused route reachable again in the
    /// ordinary way, with its proof.
    #[tokio::test]
    async fn e1_14_a_successful_probe_restores_an_absent_route_to_reachable() {
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);

        let revision = readiness
            .replace_required_routes_with_revision([alive.clone(), dead.clone()])
            .await
            .expect("pass revision");
        readiness
            .record_probe_at(revision, &alive, PeerProbeState::Reachable)
            .await
            .expect("live probe");
        assert!(
            readiness
                .record_probe_proven_at(revision, &dead, "b")
                .await
                .expect("returned peer probe")
        );
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Reachable);
        assert!(readiness.is_ready());
        let snapshot = readiness.snapshot();
        assert_eq!(snapshot.reachable_routes, 2);
        assert_eq!(snapshot.excused_routes, 0);
        // If it fails again the confirmations start from zero.
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(!readiness.is_ready());
    }

    /// A stale absence observation withdraws readiness at read time, with no
    /// owner-task tick, exactly as a stale probe does.
    #[tokio::test]
    async fn e1_14_a_stale_absence_withdraws_readiness_without_a_tick() {
        // The bound is wide so the "still inside" control has 1.7 s of slack
        // on a slow runner (a 250 ms bound with a 120 ms sleep failed on a
        // hosted macOS job); the lapse itself needs no slack.
        let (readiness, alive, dead) = ready_with_two_routes(Duration::from_secs(2)).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(readiness.is_ready(), "control: excused while fresh");
        std::thread::sleep(Duration::from_millis(300));
        // Keep the live route fresh so only the absence can be what lapses.
        readiness
            .record_probe(&alive, PeerProbeState::Reachable)
            .await
            .expect("live probe stays fresh");
        assert!(readiness.is_ready(), "control: still inside the bound");
        std::thread::sleep(Duration::from_millis(1_900));
        readiness
            .record_probe(&alive, PeerProbeState::Reachable)
            .await
            .expect("live probe stays fresh");
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
        assert!(
            !readiness.is_ready(),
            "a stale absence observation kept the relay ready"
        );
        assert_eq!(
            readiness.snapshot().excused_routes,
            0,
            "a stale absence is not counted as excused"
        );
    }

    /// Capacity exhaustion and a pending probe are never excused, whatever
    /// came before: they are recorded as probe results and restart the count.
    #[tokio::test]
    async fn e1_14_capacity_exhaustion_and_pending_are_never_excused() {
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        pass_with_probe(&readiness, &alive, &dead, PeerProbeState::CapacityExhausted).await;
        assert_eq!(
            state_of(&readiness, "peer-bb"),
            PeerProbeState::CapacityExhausted
        );
        assert!(!readiness.is_ready());
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(
            !readiness.is_ready(),
            "capacity exhaustion did not restart the confirmations"
        );

        // A route-capacity failure on an excused route ends the excuse.
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(readiness.is_ready(), "control: excused");
        readiness
            .set_route_capacity(&dead, 0)
            .await
            .expect("route capacity");
        assert_eq!(
            state_of(&readiness, "peer-bb"),
            PeerProbeState::CapacityExhausted
        );
        assert!(!readiness.is_ready());

        // A probe reset (this relay's own prerequisites were lost) returns an
        // excused route to pending and forgets every confirmation.
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(readiness.is_ready(), "control: excused");
        readiness.reset_route_probes().await;
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Pending);
        assert!(!readiness.is_ready());
        readiness.set_available_capacity(1).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        assert!(
            !readiness.is_ready(),
            "a probe reset kept an earlier absence confirmation"
        );

        // A caller cannot name `Absent` as a probe result to skip the count.
        let (readiness, _alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        readiness
            .record_probe(&dead, PeerProbeState::Absent)
            .await
            .expect("probe");
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        assert!(!readiness.is_ready());
    }

    /// The excuse never replaces this relay's own prerequisites: listener,
    /// its own capacity floor, an installed route set and every other route.
    #[tokio::test]
    async fn e1_14_an_excused_route_does_not_replace_local_prerequisites() {
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(readiness.is_ready(), "control: excused");

        readiness.set_listener_state(PeerListenerState::Draining);
        assert!(!readiness.is_ready(), "a draining listener stayed ready");
        readiness.set_listener_state(PeerListenerState::Bound);
        assert!(readiness.is_ready());

        readiness.clear_available_capacity().await;
        assert!(!readiness.is_ready(), "no local capacity stayed ready");
        readiness.set_available_capacity(1).await;
        assert!(readiness.is_ready());

        // The other route failing is not excused by this one.
        readiness.mark_route_unreachable(&alive).await;
        assert!(
            !readiness.is_ready(),
            "an unrelated failed route was excused"
        );

        // An absent peer is not an approved-probe exemption either: the pin
        // set is untouched, so its certificate is still what admits a probe.
        assert!(readiness.accepts_probe("peer-bb", "b"));
        assert!(!readiness.accepts_probe("peer-bb", "unapproved"));
    }

    /// A failed open toward an excused peer is what its absence predicts.  It
    /// neither ends the excuse nor gives the route any proof, in either order
    /// of issue, and the withdrawal bookkeeping stays consistent.
    fn begin_look(readiness: &PeerReadiness, route: &PeerRouteTarget) -> DepartureLook {
        readiness
            .begin_departure_look(route)
            .expect("no look is under way")
    }

    /// Whether a marker that `look` reads now could still excuse the route.
    fn still_withdrawn(readiness: &PeerReadiness, look: &DepartureLook) -> bool {
        let table = readiness.current_table();
        table
            .routes
            .get(&look.target.key())
            .is_some_and(|required| {
                required.heard == look.heard && required.state == PeerProbeState::Unreachable
            })
    }

    /// MPATH-07: what a failed request read about its peer is older than what
    /// a pass has found since, as when the peer restarts meanwhile.
    #[tokio::test]
    async fn mpath07_a_marker_read_before_the_peer_came_back_changes_nothing() {
        let (readiness, _alive, peer) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        let revision = readiness.current_revision();
        readiness
            .record_beacon_boot_at(revision, &peer, "boot-1")
            .await
            .expect("boot");
        // Reachable: a marker says nothing about it.
        let look = begin_look(&readiness, &peer);
        assert!(!still_withdrawn(&readiness, &look));
        assert!(
            !readiness
                .record_departure_of_withdrawn(&look, "boot-1")
                .await
                .expect("reachable")
        );
        assert!(readiness.is_ready());

        readiness.mark_route_unreachable(&peer).await;
        assert!(still_withdrawn(&readiness, &look));
        // Another boot's marker neither excuses nor counts.
        for _ in 0..3 {
            let excused = readiness.record_departure_of_withdrawn(&look, "boot-0");
            assert!(!excused.await.expect("another boot"));
        }
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        assert!(!readiness.is_ready());

        // The peer is back.  Its answer waits in the owner's queue when the
        // older marker is recorded, and is applied first.
        let mut answer = Box::pin(readiness.record_probe_proven_at(revision, &peer, "b"));
        assert!(futures_util::poll!(answer.as_mut()).is_pending());
        assert!(
            still_withdrawn(&readiness, &look),
            "control: not applied yet"
        );
        let mut older = Box::pin(readiness.record_departure_of_withdrawn(&look, "boot-1"));
        assert!(futures_util::poll!(older.as_mut()).is_pending());
        assert!(answer.await.expect("the peer is back"));
        assert!(!older.await.expect("older than the answer"));
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Reachable);
        assert!(readiness.is_ready());

        // Withdrawn again, before a pass has read the new boot: the marker is
        // still older than the answer.
        readiness.mark_route_unreachable(&peer).await;
        assert!(!still_withdrawn(&readiness, &look));
        assert!(
            !readiness
                .record_departure_of_withdrawn(&look, "boot-1")
                .await
                .expect("older than the answer")
        );
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        drop(look);

        // The same with the boot of the new process queued before it.
        let look = begin_look(&readiness, &peer);
        let mut boot = Box::pin(readiness.record_beacon_boot_at(revision, &peer, "boot-2"));
        assert!(futures_util::poll!(boot.as_mut()).is_pending());
        for marker in ["boot-1", "boot-2"] {
            let excused = readiness.record_departure_of_withdrawn(&look, marker);
            assert!(!excused.await.expect("older than the boot"), "{marker}");
        }
        boot.await.expect("boot");
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        drop(look);

        // Then that one stops, and nothing contradicts its marker.
        let look = begin_look(&readiness, &peer);
        assert!(
            readiness
                .record_departure_of_withdrawn(&look, "boot-2")
                .await
                .expect("departed")
        );
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
        assert!(readiness.is_ready());
        assert!(!route_carries_any_proof(&readiness, "peer-bb"));

        // An answer ends the excuse as it does after a pass.
        readiness
            .record_probe_proven_at(revision, &peer, "b")
            .await
            .expect("answered");
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Reachable);
        assert!(!readiness.route_excused_by_departure(&peer));
    }

    /// MPATH-07: a marker read before anything newer was learned about the
    /// peer excuses nothing: a reset of all probes, a live beacon beside a
    /// failed probe, or a route that left the required set and came back.
    #[tokio::test]
    async fn mpath07_a_marker_read_before_newer_news_of_the_peer_excuses_nothing() {
        for news in ["none", "reset", "live beacon", "removed", "trust"] {
            let (readiness, alive, peer) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
            let revision = readiness.current_revision();
            let boot = readiness.record_beacon_boot_at(revision, &peer, "boot-1");
            boot.await.expect("boot");
            readiness.mark_route_unreachable(&peer).await;
            let look = begin_look(&readiness, &peer);
            assert!(still_withdrawn(&readiness, &look));

            let both = [alive.clone(), peer.clone()];
            match news {
                "reset" => readiness.reset_route_probes().await,
                "live beacon" => {
                    let probe = PeerProbeState::Unreachable;
                    let failed = readiness.record_probe_at(revision, &peer, probe).await;
                    assert!(failed.expect("failed beside a live beacon"));
                }
                "removed" | "trust" => {
                    if news == "trust" {
                        readiness.withdraw_trust().await;
                    } else {
                        let one = readiness.replace_required_routes([alive.clone()]);
                        one.await.expect("without the peer");
                    }
                    let again = readiness.replace_required_routes_with_revision(both);
                    let revision = again.await.expect("with the peer");
                    // As often as before the look began.
                    let answered = readiness.record_probe_proven_at(revision, &peer, "b");
                    assert!(answered.await.expect("answered"));
                    let boot = readiness.record_beacon_boot_at(revision, &peer, "boot-1");
                    boot.await.expect("boot");
                }
                _ => {}
            }
            readiness.mark_route_unreachable(&peer).await;
            let excused = readiness.record_departure_of_withdrawn(&look, "boot-1");
            assert_eq!(excused.await.expect("known"), news == "none", "{news}");
            assert_eq!(
                readiness.route_excused_by_departure(&peer),
                news == "none",
                "{news}"
            );
        }
    }

    /// MPATH-07: a pass and a failed request can find the same departure
    /// together.  The excuse begins once, for whichever comes first.
    #[tokio::test]
    async fn mpath07_one_departure_found_twice_begins_one_excuse() {
        for request_first in [true, false] {
            let (readiness, _alive, peer) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
            let revision = readiness.current_revision();
            let boot = readiness.record_beacon_boot_at(revision, &peer, "boot-1");
            boot.await.expect("boot");
            readiness.mark_route_unreachable(&peer).await;
            let look = begin_look(&readiness, &peer);

            // Neither is answered before both are queued.
            let departed = ProbeFailure::Departed("boot-1");
            let mut pass = Box::pin(readiness.record_probe_failure(revision, &peer, departed));
            let mut request = Box::pin(readiness.record_departure_of_withdrawn(&look, "boot-1"));
            if request_first {
                assert!(futures_util::poll!(request.as_mut()).is_pending());
                assert!(futures_util::poll!(pass.as_mut()).is_pending());
            } else {
                assert!(futures_util::poll!(pass.as_mut()).is_pending());
                assert!(futures_util::poll!(request.as_mut()).is_pending());
            }
            let by_pass = pass.await.expect("pass");
            let began = AbsenceChange::Began { by_departure: true };
            assert_eq!(by_pass, (!request_first).then_some(began));
            assert_eq!(request.await.expect("request"), request_first);
            assert!(readiness.is_ready());

            // A live beacon ends it, once.
            let live = ProbeFailure::Other(PeerProbeState::Unreachable);
            for ended in [Some(AbsenceChange::Ended), None] {
                let change = readiness.record_probe_failure(revision, &peer, live).await;
                assert_eq!(change.expect("pass"), ended);
            }
            assert!(!readiness.is_ready());
        }
    }

    /// MPATH-07: a pass that still finds the beacon of a stopping peer makes
    /// what a look has read so far too old, and the look reads on: with this
    /// relay unready, no request would follow to begin another.
    #[tokio::test(start_paused = true)]
    async fn mpath07_a_look_reads_on_after_a_pass_found_the_peer_live() {
        use crate::{
            peer_runtime::{PeerRuntimeError, withdraw_failed_route},
            relay_beacon::tests::{SwitchableBeacons, liveness_for},
        };

        let (readiness, _one, peer) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        let readiness = Arc::new(readiness);
        let revision = readiness.current_revision();
        let boot = readiness.record_beacon_boot_at(revision, &peer, "boot-1");
        boot.await.expect("boot");
        let beacons = SwitchableBeacons::new();
        let ttl = Duration::from_secs(60);
        beacons.publish(peer.node_id(), "boot-1", ttl).await;
        let liveness = liveness_for(&beacons, "survivor");
        let error = PeerRuntimeError::Transport(tunnel_transport::PeerTransportError::Timeout);

        beacons.gate_reads(true);
        withdraw_failed_route(&readiness, Some(&liveness), &peer, &error).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(beacons.reads_now_peak_and_all(), (1, 1, 1));
        // The pass read before the stop and is applied after it.
        beacons.depart(peer.node_id(), "boot-1", ttl).await;
        let live = ProbeFailure::Other(PeerProbeState::Unreachable);
        let pass = readiness.record_probe_failure(revision, &peer, live);
        assert_eq!(pass.await.expect("pass"), None);
        beacons.gate_reads(false);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!readiness.is_ready(), "that read is older than the pass");
        // The second read comes 50 ms after the first.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(readiness.route_excused_by_departure(&peer));
        assert!(readiness.is_ready());
        assert_eq!(beacons.reads_now_peak_and_all(), (0, 1, 2));
        assert_eq!(liveness.diagnostics().peer_departures_observed, 1);
    }

    /// MPATH-07: while a peer changes its key the signed route names two, and
    /// the binding of a request one of them.
    #[tokio::test]
    async fn mpath07_a_request_that_knows_one_of_two_keys_settles_the_route() {
        let (readiness, alive, old) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        let mut both = old.clone();
        both.approved_spki_sha256
            .extend(target("peer-bb", "c").approved_spki_sha256);
        both.approved_spki_sha256.sort();
        let revision = readiness
            .replace_required_routes_with_revision([alive, both.clone()])
            .await
            .expect("two keys");
        readiness
            .record_probe_proven_at(revision, &both, "b")
            .await
            .expect("probe");
        readiness
            .record_beacon_boot_at(revision, &both, "boot-1")
            .await
            .expect("boot");
        assert!(readiness.is_ready());

        readiness.mark_route_unreachable(&old).await;
        assert!(!readiness.is_ready());
        let look = begin_look(&readiness, &old);
        assert!(
            readiness
                .record_departure_of_withdrawn(&look, "boot-1")
                .await
                .expect("known by one key")
        );
        assert!(readiness.is_ready());
        assert!(readiness.route_excused_by_departure(&old));
    }

    /// MPATH-07: many requests that fail together at two peers start one look
    /// for each, also when their callers have left, and a look that finds
    /// nothing reads six times.
    #[tokio::test(start_paused = true)]
    async fn mpath07_each_peer_has_one_look_at_a_time_and_few_reads() {
        use crate::{
            peer_runtime::{PeerRuntimeError, withdraw_failed_route},
            relay_beacon::tests::{BeaconFault, SwitchableBeacons, liveness_for},
        };

        let (readiness, one, two) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        let readiness = Arc::new(readiness);
        let revision = readiness.current_revision();
        let beacons = SwitchableBeacons::new();
        for route in [&one, &two] {
            let boot = format!("{}-boot-1", route.node_id());
            readiness
                .record_beacon_boot_at(revision, route, &boot)
                .await
                .expect("boot");
            beacons
                .publish(route.node_id(), &boot, Duration::from_secs(60))
                .await;
        }
        let liveness = liveness_for(&beacons, "survivor");
        let error = PeerRuntimeError::Transport(tunnel_transport::PeerTransportError::Timeout);
        let fail = |route: PeerRouteTarget| {
            let (readiness, liveness, error) = (&readiness, &liveness, &error);
            async move {
                withdraw_failed_route(readiness, Some(liveness), &route, error).await;
            }
        };

        // Their callers all leave while the withdrawal waits for the owner.
        beacons.gate_reads(true);
        for route in [&one, &two].repeat(50) {
            let mut caller = Box::pin(fail(route.clone()));
            assert!(futures_util::poll!(caller.as_mut()).is_pending());
        }
        assert!(!readiness.is_ready(), "withdrawn before anything waited");
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(beacons.reads_now_peak_and_all(), (2, 2, 2));
        // Both stop.  The reads that wait see it.
        for route in [&one, &two] {
            let boot = format!("{}-boot-1", route.node_id());
            beacons
                .depart(route.node_id(), &boot, Duration::from_secs(60))
                .await;
        }
        beacons.gate_reads(false);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(readiness.is_ready(), "both are excused");
        assert_eq!(readiness.snapshot().excused_by_departure_routes, 2);
        assert_eq!(beacons.reads_now_peak_and_all(), (0, 2, 2));

        // They come back, and then one of them fails without a word, for a
        // minute in which a request dials it every 0.6 s.
        for route in [&one, &two] {
            readiness
                .record_probe_at(revision, route, PeerProbeState::Reachable)
                .await
                .expect("back");
            let boot = format!("{}-boot-2", route.node_id());
            beacons
                .publish(route.node_id(), &boot, Duration::from_secs(60))
                .await;
        }
        for fault in [BeaconFault::None, BeaconFault::Fail] {
            beacons.set_reads(fault);
            // The last look has ended, with the pause after it.
            tokio::time::sleep(Duration::from_secs(5)).await;
            let (_, _, before) = beacons.reads_now_peak_and_all();
            for _ in 0..100 {
                fail(one.clone()).await;
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
            let (now, peak, after) = beacons.reads_now_peak_and_all();
            // A look and the pause after it take 1.75 s, so every third
            // request begins one.
            assert_eq!((now, peak, after - before), (0, 2, 34 * 6), "{fault:?}");
            assert!(!readiness.is_ready());
        }
    }

    /// MPATH-07: a look whose read is slow does not stand in the way of the
    /// next one, once the peer has answered with a new boot and fails again.
    #[tokio::test(start_paused = true)]
    async fn mpath07_a_slow_look_does_not_hide_the_stop_of_the_next_boot() {
        use crate::{
            peer_runtime::{PeerRuntimeError, withdraw_failed_route},
            relay_beacon::tests::{SwitchableBeacons, liveness_for},
        };

        let (readiness, _one, peer) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        let readiness = Arc::new(readiness);
        let revision = readiness.current_revision();
        let beacons = SwitchableBeacons::new();
        let liveness = liveness_for(&beacons, "survivor");
        let error = PeerRuntimeError::Transport(tunnel_transport::PeerTransportError::Timeout);
        let ttl = Duration::from_secs(60);
        let boot = |boot| readiness.record_beacon_boot_at(revision, &peer, boot);
        boot("boot-1").await.expect("boot");

        beacons.gate_reads(true);
        let fail = || withdraw_failed_route(&readiness, Some(&liveness), &peer, &error);
        fail().await;
        fail().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(beacons.reads_now_peak_and_all(), (1, 1, 1));

        // The next boot answers, and stops while that read still waits.
        boot("boot-2").await.expect("boot");
        readiness
            .record_probe_proven_at(revision, &peer, "b")
            .await
            .expect("back");
        assert!(readiness.is_ready());
        beacons.publish(peer.node_id(), "boot-2", ttl).await;
        beacons.depart(peer.node_id(), "boot-2", ttl).await;
        for _ in 0..3 {
            fail().await;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(beacons.reads_now_peak_and_all(), (2, 2, 2), "one new look");
        assert!(!readiness.is_ready());

        beacons.gate_reads(false);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(readiness.route_excused_by_departure(&peer));
        assert!(readiness.is_ready());
        // The slow look ended with that read.
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(beacons.reads_now_peak_and_all(), (0, 2, 2));
    }

    #[tokio::test]
    async fn e1_14_marks_and_absence_keep_the_withdrawal_ordering() {
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(readiness.is_ready(), "control: excused");

        // A mark on the excused route: still absent, still no proof.
        readiness.mark_route_unreachable(&dead).await;
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
        assert!(readiness.is_ready(), "a failed open ended the excuse");
        assert!(!route_carries_any_proof(&readiness, "peer-bb"));
        assert_eq!(readiness.snapshot().reachable_routes, 1);

        // A success issued *before* that mark still cannot publish over it:
        // the mark fences an older reachable result exactly as before.
        let revision = readiness.current_revision();
        let mut older_success = Box::pin(readiness.record_probe_proven_at(revision, &dead, "b"));
        assert!(futures_util::poll!(older_success.as_mut()).is_pending());
        readiness.mark_route_unreachable(&dead).await;
        assert!(
            !older_success.await.expect("older success is handled"),
            "a success issued before a mark was published over it"
        );
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
        assert!(!route_carries_any_proof(&readiness, "peer-bb"));

        // A mark issued before an absence observation does not erase it.
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        let revision = readiness.current_revision();
        let mut older_mark = Box::pin(readiness.mark_route_unreachable(&dead));
        assert!(futures_util::poll!(older_mark.as_mut()).is_pending());
        assert!(
            readiness
                .record_absence_at(revision, &dead)
                .await
                .expect("absence")
        );
        older_mark.await;
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
        assert!(readiness.is_ready());

        // A mark on a merely unreachable route (one confirmation) keeps it
        // unreachable and keeps the confirmation it already has.
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        readiness.mark_route_unreachable(&dead).await;
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        assert!(!readiness.is_ready());
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(readiness.is_ready());
    }

    /// Absence is fenced by revision, by the probe reset and by the trust
    /// withdrawal exactly as a probe result is, and survives a full queue.
    #[tokio::test]
    async fn e1_14_absence_is_fenced_by_revision_and_table_withdrawals() {
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        let stale = readiness.current_revision();
        let current = readiness
            .replace_required_routes_with_revision([alive.clone(), dead.clone()])
            .await
            .expect("newer pass");
        assert!(current > stale);
        assert!(
            !readiness
                .record_absence_at(stale, &dead)
                .await
                .expect("stale absence is handled"),
            "an absence from an older pass was published"
        );
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
        assert!(!readiness.is_ready());

        // An absence issued before a probe reset must not undo the reset.
        let mut older_absence = Box::pin(readiness.record_absence_at(current, &dead));
        let queued = fill_owner_queue!(readiness);
        assert!(futures_util::poll!(older_absence.as_mut()).is_pending());
        drop({
            let mut reset = Box::pin(readiness.reset_route_probes());
            assert!(futures_util::poll!(reset.as_mut()).is_pending());
            reset
        });
        for change in queued {
            change.await;
        }
        assert!(
            !older_absence.await.expect("older absence is handled"),
            "an absence issued before a probe reset was published after it"
        );
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Pending);
        assert!(!readiness.is_ready());

        // A pin change on an excused route restarts it: an absent route
        // holds no proof that could carry across a changed pin set.
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(readiness.is_ready(), "control: excused");
        let repinned = target("peer-bb", "c");
        readiness
            .replace_required_routes([alive.clone(), repinned.clone()])
            .await
            .expect("re-pinned route set");
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Pending);
        assert!(!readiness.is_ready());

        // The trust withdrawal removes excused routes with every other.
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        readiness
            .replace_required_routes([])
            .await
            .expect("trust withdrawal");
        assert_eq!(readiness.snapshot().required_routes, 0);
        assert_eq!(readiness.snapshot().excused_routes, 0);
        assert!(readiness.route_readiness("peer-bb").is_none());
    }

    /// Every peer absent leaves a lone survivor ready; nothing about the
    /// excuse needs a reachable peer.
    #[tokio::test]
    async fn e1_14_a_lone_survivor_is_ready_when_every_peer_is_absent() {
        let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        for _ in 0..2 {
            let revision = readiness
                .replace_required_routes_with_revision([alive.clone(), dead.clone()])
                .await
                .expect("pass revision");
            for route in [&alive, &dead] {
                readiness
                    .record_absence_at(revision, route)
                    .await
                    .expect("absence");
            }
        }
        assert!(readiness.is_ready());
        let snapshot = readiness.snapshot();
        assert_eq!(snapshot.reachable_routes, 0);
        assert_eq!(snapshot.excused_routes, 2);
    }

    /// The open path's check is the readiness check: only a fresh `Absent`
    /// route that the binding's key belongs to is refused without a dial.
    #[tokio::test]
    async fn e1_14_only_a_fresh_absent_route_is_refused_without_a_dial() {
        let (readiness, alive, dead) = ready_with_two_routes(Duration::from_secs(1)).await;
        assert!(!readiness.route_excused(&dead), "a reachable route");
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(!readiness.route_excused(&dead), "one confirmation");
        pass_with_absent_beacon(&readiness, &alive, &dead).await;
        assert!(readiness.route_excused(&dead), "a fresh absent route");
        assert!(
            !readiness.route_excused(&alive),
            "the other, reachable route"
        );
        // A binding for the same node under a key the signed route does not
        // approve, and an unknown node, are not this route.
        assert!(!readiness.route_excused(&target("peer-bb", "unapproved")));
        assert!(!readiness.route_excused(&target("peer-zz", "b")));
        // The same freshness bound as readiness, measured at this read.
        std::thread::sleep(Duration::from_millis(1_100));
        assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
        assert!(!readiness.route_excused(&dead), "a stale absence");
        assert!(!readiness.is_ready(), "and readiness agrees");
        // Pending, unreachable and capacity-exhausted routes are dialled.
        for probe in [
            PeerProbeState::Unreachable,
            PeerProbeState::CapacityExhausted,
        ] {
            pass_with_probe(&readiness, &alive, &dead, probe).await;
            assert!(!readiness.route_excused(&dead), "{probe:?}");
        }
        readiness.reset_route_probes().await;
        assert!(!readiness.route_excused(&dead), "pending");
    }
}
