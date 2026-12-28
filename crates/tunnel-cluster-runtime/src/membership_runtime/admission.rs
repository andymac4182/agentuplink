use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tunnel_cluster::membership::VerifiedPeerBinding;

/// Peer identity extracted from the completed mTLS handshake.  The runtime
/// never accepts this as authority by itself; it must match a verified record.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PeerIdentity {
    pub node_id: String,
    pub boot_id: String,
    pub spki_sha256: String,
}

impl PeerIdentity {
    pub fn new(
        node_id: impl Into<String>,
        boot_id: impl Into<String>,
        spki_sha256: impl Into<String>,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            boot_id: boot_id.into(),
            spki_sha256: spki_sha256.into(),
        }
    }
}

/// Why an already admitted peer was invalidated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerInvalidationReason {
    TrustExpired,
    MembershipRevoked,
    MembershipChanged,
    AuthorityUnknown,
    PersistenceUnavailable,
    RuntimeCancelled,
}

impl PeerInvalidationReason {
    /// Every reason, for the conversion tests.
    #[cfg(test)]
    pub(super) const ALL: [Self; 6] = [
        Self::TrustExpired,
        Self::MembershipRevoked,
        Self::MembershipChanged,
        Self::AuthorityUnknown,
        Self::PersistenceUnavailable,
        Self::RuntimeCancelled,
    ];

    /// The one encoding of a latched reason into the edge's atomic byte;
    /// `None` (nothing latched) is [`UNCLASSIFIED_REASON`].
    pub(super) const fn encode(reason: Option<Self>) -> u8 {
        match reason {
            None => UNCLASSIFIED_REASON,
            Some(Self::TrustExpired) => 1,
            Some(Self::MembershipRevoked) => 2,
            Some(Self::MembershipChanged) => 3,
            Some(Self::AuthorityUnknown) => 4,
            Some(Self::PersistenceUnavailable) => 5,
            Some(Self::RuntimeCancelled) => 6,
        }
    }

    /// The inverse of [`Self::encode`]; a byte no reason encodes to cannot
    /// be stored and reads as unclassified.
    pub(super) const fn decode(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::TrustExpired),
            2 => Some(Self::MembershipRevoked),
            3 => Some(Self::MembershipChanged),
            4 => Some(Self::AuthorityUnknown),
            5 => Some(Self::PersistenceUnavailable),
            6 => Some(Self::RuntimeCancelled),
            _ => None,
        }
    }
}

/// The byte of an edge on which no reason has been latched.
pub(super) const UNCLASSIFIED_REASON: u8 = 0;

/// The state of one admission's invalidation edge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionEdgeState {
    /// Admitted: no reason latched, token live.
    Live,
    /// The dispatcher latched its reason and has not cancelled the token
    /// yet.  The reason is already final.
    Invalidating(PeerInvalidationReason),
    /// The token is cancelled.  `None` is an unclassified cancellation: the
    /// peer was removed, or a holder of the bare token cancelled it.
    Cancelled(Option<PeerInvalidationReason>),
}

/// One admission's invalidation edge: the transport-compatible token and the
/// first reason latched for it, shared by the runtime's active-admission
/// table and every stream riding the admission.
#[derive(Clone)]
pub(super) struct AdmissionEdge {
    pub(super) token: CancellationToken,
    reason: Arc<AtomicU8>,
}

impl AdmissionEdge {
    /// A live edge over `token`.
    pub(super) fn live(token: CancellationToken) -> Self {
        Self {
            token,
            reason: Arc::new(AtomicU8::new(UNCLASSIFIED_REASON)),
        }
    }

    fn reason(&self) -> Option<PeerInvalidationReason> {
        PeerInvalidationReason::decode(self.reason.load(Ordering::Acquire))
    }

    pub(super) fn state(&self) -> AdmissionEdgeState {
        // The token is read first: a reason is latched before its token is
        // cancelled, so a cancelled token read here already has its reason.
        let cancelled = self.token.is_cancelled();
        match (cancelled, self.reason()) {
            (true, reason) => AdmissionEdgeState::Cancelled(reason),
            (false, Some(reason)) => AdmissionEdgeState::Invalidating(reason),
            (false, None) => AdmissionEdgeState::Live,
        }
    }

    /// Latch `reason` unless one is latched already; the first reason wins
    /// and is never replaced.
    pub(super) fn latch(&self, reason: PeerInvalidationReason) -> bool {
        self.reason
            .compare_exchange(
                UNCLASSIFIED_REASON,
                PeerInvalidationReason::encode(Some(reason)),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// The classified transition, `Live -> Invalidating -> Cancelled`: latch
    /// the reason, then cancel the token, so no observer of the cancelled
    /// token misses its reason.  On an edge that already has a reason the
    /// earlier reason stands.
    pub(super) fn invalidate(&self, reason: PeerInvalidationReason) -> AdmissionEdgeState {
        self.latch(reason);
        self.token.cancel();
        self.state()
    }

    /// The unclassified transition, `Live -> Cancelled(None)`: cancel the
    /// token and latch nothing.
    pub(super) fn close(&self) -> AdmissionEdgeState {
        self.token.cancel();
        self.state()
    }
}

/// Cancellation state for one authenticated peer admission.  The token
/// remains compatible with transport cancellation while the bounded reason
/// lets a caller distinguish signed trust expiry from an unrelated close.
/// The optional monotonic deadline is the admission's own signed trust
/// boundary; it lets a stream observer attribute a failure that arrives after
/// that boundary to expiry even when this process's invalidation dispatcher
/// has not run yet.
#[derive(Clone)]
pub struct PeerAdmissionCancellation {
    pub(super) edge: AdmissionEdge,
    pub(super) expires_at: Option<SharedAdmissionExpiry>,
}

/// The monotonic trust deadline of one admission, shared between the
/// runtime's active-admission table and every stream riding the admission.
///
/// It only ever moves when a successful reconcile re-binds an unchanged
/// admission to freshly verified signed evidence (M7-C80); it is never moved
/// earlier than a boundary already observed and never extended by a cache hit,
/// a late response or a clock correction.
///
/// The runtime's reconcile is its only writer: it publishes the monotonic
/// deadline and the signed boundary as one value, and every stream samples
/// the latest pair whole.
#[derive(Clone, Debug)]
pub(super) struct SharedAdmissionExpiry(Arc<watch::Sender<(Instant, Option<DateTime<Utc>>)>>);

impl SharedAdmissionExpiry {
    pub(super) fn new(expires_at: Instant, trust_expires_at: Option<DateTime<Utc>>) -> Self {
        Self(Arc::new(watch::Sender::new((expires_at, trust_expires_at))))
    }

    fn load(&self) -> (Instant, Option<DateTime<Utc>>) {
        *self.0.borrow()
    }

    fn get(&self) -> Instant {
        self.load().0
    }

    pub(super) fn set(&self, expires_at: Instant, trust_expires_at: DateTime<Utc>) {
        self.0.send_replace((expires_at, Some(trust_expires_at)));
    }
}

/// Whether a peer admission has been cancelled, invalidated, or expired.
#[must_use]
pub fn peer_admission_lost(admission: &PeerAdmissionCancellation) -> bool {
    admission.is_cancelled() || admission.reason().is_some() || admission.trust_expired()
}

impl PeerAdmissionCancellation {
    /// Construct an unclassified cancellation edge for providers that only
    /// expose the legacy token. MembershipRuntime uses the private reason
    /// cell populated by its invalidation dispatcher.  No deadline is known,
    /// so only an explicit trust-expiry invalidation counts as expiry.
    #[must_use]
    pub fn from_token(token: CancellationToken) -> Self {
        Self {
            edge: AdmissionEdge::live(token),
            expires_at: None,
        }
    }

    /// Construct an unclassified cancellation edge bound to one monotonic
    /// trust deadline.  Providers without an invalidation dispatcher can use
    /// this so a failure observed after the deadline is still attributed to
    /// trust expiry.
    #[must_use]
    pub fn from_token_with_deadline(token: CancellationToken, expires_at: Instant) -> Self {
        Self {
            edge: AdmissionEdge::live(token),
            expires_at: Some(SharedAdmissionExpiry::new(expires_at, None)),
        }
    }

    /// Model the reason-CAS-before-token-cancel interval without dispatching
    /// cancellation. Only receive-path tests may construct this intermediate state.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_reason_for_test(self, reason: PeerInvalidationReason) -> Self {
        assert!(
            self.edge.latch(reason),
            "test admission reason is not already latched"
        );
        self
    }

    #[must_use]
    pub fn token(&self) -> CancellationToken {
        self.edge.token.clone()
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.edge.token.is_cancelled()
    }

    pub fn cancelled(&self) -> impl Future<Output = ()> + '_ {
        self.edge.token.cancelled()
    }

    /// The reason latched for this edge, if any.  It may be read before the
    /// token is cancelled (see `AdmissionEdgeState::Invalidating`).
    #[must_use]
    pub fn reason(&self) -> Option<PeerInvalidationReason> {
        self.edge.reason()
    }

    /// The edge's state: live, invalidating, or cancelled with its reason.
    #[must_use]
    pub fn state(&self) -> AdmissionEdgeState {
        self.edge.state()
    }

    /// Return the admission's monotonic trust deadline when the provider
    /// exposed one.  It is shared with the runtime's active-admission table,
    /// so it reads the current value: a successful reconcile that re-binds an
    /// unchanged admission to fresh signed evidence moves it later (M7-C80),
    /// and nothing else ever moves it.
    #[must_use]
    pub fn expires_at(&self) -> Option<Instant> {
        self.expires_at.as_ref().map(SharedAdmissionExpiry::get)
    }

    /// Return whether signed trust for this admission has ended.
    ///
    /// This is positive evidence, not absence: either the invalidation
    /// dispatcher recorded `TrustExpired` for this edge, or the admission's
    /// own monotonic deadline has passed before the dispatcher ran.  The peer
    /// relay enforces the same signed boundary and may reset or end a pooled
    /// stream first; the observer of that failure must still attribute it to
    /// the earlier trust deadline rather than to a generic transport close.
    /// An explicit different invalidation reason is never reinterpreted as
    /// expiry.
    #[must_use]
    pub fn trust_expired(&self) -> bool {
        match self.state() {
            AdmissionEdgeState::Invalidating(reason)
            | AdmissionEdgeState::Cancelled(Some(reason)) => {
                reason == PeerInvalidationReason::TrustExpired
            }
            AdmissionEdgeState::Live | AdmissionEdgeState::Cancelled(None) => self
                .expires_at()
                .is_some_and(|deadline| Instant::now() >= deadline),
        }
    }
}

/// Callback invoked after the peer token has been cancelled.  Callback input
/// is limited to the handshake identity and a bounded reason.
pub type PeerInvalidationCallback = Arc<dyn Fn(PeerIdentity, PeerInvalidationReason) + Send + Sync>;

/// A monotonic deadline attached to one admission.  It is never extended by a
/// Redis cache hit, a late HTTP response or a wall-clock correction; only a
/// successful reconcile re-binding the admission to freshly verified signed
/// evidence for the same key moves it, and never earlier (M7-C80).
#[derive(Clone, Copy, Debug)]
pub struct AdmissionDeadline {
    pub(super) started_at: Instant,
    pub(super) expires_at: Instant,
    pub(super) trust_expires_at: DateTime<Utc>,
}

impl AdmissionDeadline {
    #[must_use]
    pub fn started_at(&self) -> Instant {
        self.started_at
    }

    #[must_use]
    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }

    #[must_use]
    pub fn trust_expires_at(&self) -> DateTime<Utc> {
        self.trust_expires_at
    }

    #[must_use]
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.expires_at.saturating_duration_since(Instant::now())
    }
}

/// Evidence returned after an mTLS peer identity is matched to the current
/// signed directory.  The cancellation token is cancelled on expiry,
/// revocation, record replacement or runtime shutdown.
#[derive(Clone)]
pub struct PeerAdmission {
    pub(super) identity: PeerIdentity,
    pub(super) binding: VerifiedPeerBinding,
    pub(super) deadline: AdmissionDeadline,
    pub(super) invalidation: AdmissionEdge,
    pub(super) expiry: SharedAdmissionExpiry,
}

impl fmt::Debug for PeerAdmission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerAdmission")
            .field("identity", &self.identity)
            .field("deadline", &self.deadline)
            .field("cancelled", &self.invalidation.token.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl PeerAdmission {
    #[must_use]
    pub fn identity(&self) -> &PeerIdentity {
        &self.identity
    }

    /// Opaque verified binding for the peer transport policy.
    #[must_use]
    pub fn binding(&self) -> &VerifiedPeerBinding {
        &self.binding
    }

    /// The admission's current deadline, read through the same shared cell
    /// its streams read, so a clone never reports a boundary the runtime has
    /// since re-bound (M7-C80).
    #[must_use]
    pub fn deadline(&self) -> AdmissionDeadline {
        let (expires_at, trust_expires_at) = self.expiry.load();
        AdmissionDeadline {
            started_at: self.deadline.started_at,
            expires_at,
            trust_expires_at: trust_expires_at.unwrap_or(self.deadline.trust_expires_at),
        }
    }

    /// Return the token, its live invalidation cause, and the admission's
    /// monotonic trust deadline as one bounded value.
    #[must_use]
    pub fn cancellation(&self) -> PeerAdmissionCancellation {
        PeerAdmissionCancellation {
            edge: self.invalidation.clone(),
            expires_at: Some(self.expiry.clone()),
        }
    }

    #[must_use]
    pub fn is_invalidated(&self) -> bool {
        self.invalidation.token.is_cancelled()
    }
}

/// Whether admitting a peer changed the set of active peers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Admitted {
    Newly,
    /// The peer was active under the same record and binding.
    Again,
}

pub(super) struct ActivePeer {
    pub(super) admission: PeerAdmission,
    pub(super) record_version: u64,
}
