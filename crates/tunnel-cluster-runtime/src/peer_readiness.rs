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
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(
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
    #[cfg(any(test, feature = "test-support"))]
    pub fn named(mut self, node_id: &str) -> Self {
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
    /// First installation on a previously ready table. A hint to wait for
    /// the first probe only. Never evidence for admission or forwarding.
    joined: Option<Instant>,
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
    fn joining_at(&self, now: Instant) -> bool {
        self.state == PeerProbeState::Unreachable
            && self.answered.is_none()
            && self
                .joined
                .is_some_and(|at| now.saturating_duration_since(at) < WAY_LOST_LATELY)
    }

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

/// A burst of additive membership changes shares one deadline. A route
/// change or removal ends the exception for the entire burst.
#[derive(Clone, Copy, Debug)]
enum JoinGrace {
    Disabled,
    Idle,
    Started(Instant),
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
    join_grace: JoinGrace,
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
            if matches!(self.join_grace, JoinGrace::Started(_)) {
                self.join_grace = JoinGrace::Idle;
            }
            self.available_capacity = None;
            // Counted one by one: a reader may have folded some of them.
            self.news = self
                .news
                .saturating_add(issued.withdrawals.probe_resets - self.folded.probe_resets);
            for route in self.routes.values_mut() {
                route.heard = self.news;
                route.state = PeerProbeState::Pending;
                route.joined = None;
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
        let serving = self.tolerated_unreachable > 0 && !self.routes.is_empty();
        let joined = (serving && self.routes_ready()).then(Instant::now);
        let untried = if serving {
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
                // Neither a refresh nor a pin change restarts the clock.
                joined: if installed.is_none() {
                    joined
                } else {
                    previous.and_then(|r| r.joined)
                },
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
        if !matches!(self.join_grace, JoinGrace::Disabled) {
            let preserved = self.routes.iter().all(|(key, old)| {
                next.get(key)
                    .is_some_and(|route| old.survives(&route.target))
            });
            if !preserved || !serving {
                self.join_grace = JoinGrace::Idle;
            } else if let Some(now) = joined
                && next.len() > self.routes.len()
                && self.routes.values().all(|route| self.proves(route))
            {
                self.join_grace = JoinGrace::Started(now);
            }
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
        let mut joining_only = matches!(self.join_grace, JoinGrace::Started(since)
            if since.elapsed() < WAY_LOST_LATELY);
        for route in self.routes.values() {
            if route.excused(self.probe_ttl) {
                joining_only = false;
                continue;
            }
            let fresh = route
                .last_probe
                .is_some_and(|last_probe| last_probe.elapsed() <= self.probe_ttl);
            match self.refuses(route) {
                _ if self.proves(route) => there += 1,
                Some(RouteRefusal::Full) if fresh => {
                    joining_only = false;
                    there += 1;
                }
                Some(RouteRefusal::Gone) => {
                    // Every established route must still be proven. A loss
                    // or exhausted peer uses the normal policy on the full set.
                    joining_only = joining_only && route.joining_at(Instant::now());
                    missing += 1;
                }
                // Not probed yet, or with an old proof: a request would
                // still be sent there.
                _ => return false,
            }
        }
        self.routes_known
            && (missing == 0
                || (joining_only && there > 0)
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
pub enum WayTo {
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

    /// Keep serving proven routes during an additive join for at most
    /// twelve seconds. Requires positive loss tolerance and a previously
    /// ready table of fresh, usable peers. Until a newcomer answers it is
    /// still refused. The first addition sets the deadline for the burst.
    /// Configure before installing routes. Strict mode is unchanged.
    #[must_use]
    pub fn with_join_grace(self) -> Self {
        self.shared.table.send_modify(|table| {
            Arc::make_mut(table).join_grace = JoinGrace::Idle;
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
            join_grace: JoinGrace::Disabled,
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
    pub async fn record_probe_with_load_at(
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
    pub fn lost_routes(&self) -> (PeerReadinessRevision, Vec<PeerRouteTarget>) {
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
    pub fn route_changes(&self) -> watch::Receiver<impl Sized + use<>> {
        self.shared.table.subscribe()
    }

    /// Whether this relay serves and a peer that it misses answered a moment
    /// ago.
    pub fn lost_a_way_lately(&self) -> bool {
        self.recovering(false)
    }

    /// A batch of new peers can temporarily exceed the loss tolerance
    /// before any has answered. The same bounded ingress wait applies,
    /// but a request for an unproven owner still sees a lost route.
    pub(crate) fn can_wait_for_routes(&self) -> bool {
        self.recovering(true)
    }

    /// Whether a previously ready route table is awaiting first proof
    /// from a recently added peer. This is a scheduling hint only. It
    /// never authorizes a route, nor does it make a relay ready.
    pub fn has_joining_routes(&self) -> bool {
        let Some((PeerListenerState::Bound, table)) = self.admission_sample() else {
            return false;
        };
        let now = Instant::now();
        table.routes.values().any(|route| route.joining_at(now))
    }

    fn recovering(&self, include_joins: bool) -> bool {
        let Some((PeerListenerState::Bound, table)) = self.admission_sample() else {
            return false;
        };
        let now = Instant::now();
        table.routes.values().any(|route| {
            table.way_at(route, now) == WayTo::LostLately
                || (include_joins && route.joining_at(now))
        })
    }

    /// The way to `node_id`, for a request that was refused for want of one.
    pub fn way_to(&self, node_id: &str) -> WayTo {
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
    pub fn ready_period(&self) -> u64 {
        let period = &self.shared.withdrawals.ready_period;
        match period.load(SeqCst) {
            0 => period.fetch_max(1, SeqCst).max(1),
            current => current,
        }
    }

    pub fn interrupt_settling(&self) {
        self.shared.withdrawals.interrupt_settling();
    }

    /// One snapshot for the entire decision. Missing, changed or withdrawn
    /// routes withhold their loads, including those tolerated for admission.
    pub fn peer_loads(&self, targets: Vec<PeerRouteTarget>) -> PeerLoads {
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
    pub fn confirms_loads(&self, expected: &PeerLoads) -> bool {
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
#[path = "peer_readiness/tests.rs"]
mod tests;
