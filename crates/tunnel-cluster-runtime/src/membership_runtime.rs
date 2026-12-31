//! Runtime ownership of the signed M7 membership directory.
//!
//! The cluster crate contains the pure signature and version verifier.  This
//! module supplies the missing process boundary around it: a fresh checkpoint
//! is obtained from an operator-provisioned HTTPS authority, the opaque Redis
//! record is read through the catalog, and only then is a peer admitted.  The
//! default runtime keeps no private signing material and never treats Redis
//! as a trust anchor. See [`crate::redis_membership_runtime`] for the separate,
//! opt-in authority model for a trusted lease directory.

mod admission;
mod authority;
mod owner;
mod types;

use std::{
    collections::BTreeMap,
    fmt,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use tokio::{
    sync::{Notify, oneshot, watch},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::SharedCatalog;
use tunnel_cluster::membership::{
    MembershipError, MembershipVerifier, MembershipVersionState, TrustedPublisherKey,
    VerifiedMembership, VerifiedPeerBinding,
};

use crate::{
    membership_version_state::MembershipVersionStateStore,
    owner_task::OwnerTask,
    peer_runtime::peer_readiness::{PeerReadiness, PeerRouteTarget},
};

pub use admission::{
    AdmissionDeadline, AdmissionEdgeState, PeerAdmission, PeerAdmissionCancellation, PeerIdentity,
    PeerInvalidationCallback, PeerInvalidationReason, peer_admission_lost,
};
pub use authority::HttpsCheckpointAuthority;
pub use types::{
    CatalogMembershipSource, CheckpointAuthority, CheckpointAuthorityError, CheckpointRequest,
    CheckpointResponse, LocalKeyApproval, LocalServingSwitchError, MAX_AUTHORITY_ENDPOINT_BYTES,
    MAX_CHECKPOINT_BYTES, MAX_CHECKPOINT_REQUEST_TIMEOUT, MAX_MEMBERSHIP_PERSISTENCE_TIMEOUT,
    MAX_MEMBERSHIP_RECORDS, MembershipFuture, MembershipReadiness, MembershipRecordSource,
    MembershipRuntimeConfig, MembershipRuntimeError, MembershipSnapshot, MembershipSourceError,
    MembershipUnreadyReason, OWN_KEY_SURRENDER_CONFIRMATIONS, OwnershipSurrenderCause,
    RedactedMembershipSnapshot, StaticMembershipSource, SurrenderBounds,
};

#[cfg(test)]
use admission::UNCLASSIFIED_REASON;
use admission::{ActivePeer, AdmissionEdge, Admitted, SharedAdmissionExpiry};
#[cfg(test)]
use owner::{
    InFlightPass, PassConclusion, PassNotes, PassOutput, PassStage, dispatch_invalidations,
};
use owner::{Invalidation, MembershipOwner, ReadyInstall, UnreadyInstall};
#[cfg(test)]
use tunnel_catalog::SignedMembershipRecord as CatalogMembershipRecord;
use types::{LocalMembershipGap, is_spki_digest};

/// What a pass that verified a checkpoint records about it, as one value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct VerifiedCheckpoint {
    version: u64,
    expires_at: DateTime<Utc>,
    verified_at: DateTime<Utc>,
}

/// The signed trust boundary of a `Ready` pass and its monotonic deadline,
/// as one value: neither exists without the other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TrustWindow {
    expires_at: DateTime<Utc>,
    deadline: Instant,
}

/// What the passes so far have verified.  A trust window exists only with
/// the checkpoint evidence of some pass, so it lives in the variant that has
/// both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VerifiedEvidence {
    /// No pass has verified a checkpoint.
    Unverified,
    /// A pass verified a checkpoint; none has concluded `Ready`.
    Checkpoint(VerifiedCheckpoint),
    /// Some pass concluded `Ready`.  `checkpoint` is the last one verified,
    /// by that pass or by a later one that concluded unready; `trust` is the
    /// window of the last `Ready` pass.
    Trusted {
        checkpoint: VerifiedCheckpoint,
        trust: TrustWindow,
    },
}

impl VerifiedEvidence {
    /// A pass verified `checkpoint` and concluded unready: the checkpoint
    /// evidence is replaced and an existing trust window is left as it was.
    fn checkpoint_verified(self, checkpoint: VerifiedCheckpoint) -> Self {
        match self {
            Self::Unverified | Self::Checkpoint(_) => Self::Checkpoint(checkpoint),
            Self::Trusted { trust, .. } => Self::Trusted { checkpoint, trust },
        }
    }

    /// A pass verified `checkpoint` and concluded `Ready` with `trust`.
    fn ready(self, checkpoint: VerifiedCheckpoint, trust: TrustWindow) -> Self {
        match self {
            Self::Unverified | Self::Checkpoint(_) | Self::Trusted { .. } => {
                Self::Trusted { checkpoint, trust }
            }
        }
    }

    fn checkpoint(self) -> Option<VerifiedCheckpoint> {
        match self {
            Self::Unverified => None,
            Self::Checkpoint(checkpoint) | Self::Trusted { checkpoint, .. } => Some(checkpoint),
        }
    }

    fn trust(self) -> Option<TrustWindow> {
        match self {
            Self::Unverified | Self::Checkpoint(_) => None,
            Self::Trusted { trust, .. } => Some(trust),
        }
    }
}

/// The membership state, owned by the one membership task.
struct RuntimeState {
    /// Only lease-backed membership binds each relay key to one boot.
    boot_bound: bool,
    /// Shared with the published snapshots; replaced, never mutated in
    /// place, while a snapshot still holds it.
    verifier: Arc<MembershipVerifier>,
    readiness: MembershipReadiness,
    generation: u64,
    /// The checkpoint and trust-window evidence of the passes so far.
    evidence: VerifiedEvidence,
    active_peers: BTreeMap<PeerIdentity, ActivePeer>,
    callback: Option<PeerInvalidationCallback>,
    last_persisted_version_state: Option<MembershipVersionState>,
    /// Consecutive completed reconcile passes that each concluded this
    /// relay's served key is not approved by its own verified record
    /// (`MissingLocalKey`). Reset by any pass that concludes otherwise
    /// (M7-C181).
    own_key_missing_passes: u32,
    /// Consecutive completed passes whose fresh checkpoint did not name this
    /// node (M7-C182, case (a)). Reset by any pass that concludes otherwise.
    node_omitted_passes: u32,
    /// When the current run of consecutive passes that each found this
    /// node's record below the checkpoint's minimum began, and how long that
    /// run has been confirmed for: from its first pass to its latest pass
    /// (M7-C182, case (b)). Measured between completed passes, so it grows
    /// only on evidence, never on the absence of a pass.
    below_minimum_since: Option<Instant>,
    below_minimum_persisted: Duration,
    /// Unready time confirmed by consecutive passes that each concluded an
    /// unready reason other than an unreachable catalog (M7-C184). Reset by
    /// a `Ready` pass. An interval with an unreachable-catalog pass at either
    /// end adds nothing.
    prolonged_unready: Duration,
    /// When the most recent completed pass concluded, if it concluded an
    /// unready reason that counts toward [`Self::prolonged_unready`].
    last_counted_unready_pass: Option<Instant>,
    /// The time-based surrender bounds (M7-C182, M7-C184).
    surrender_bounds: SurrenderBounds,
}

/// A cancellable, joined membership reconciliation task.
pub struct MembershipRuntimeHandle {
    cancellation: CancellationToken,
    task: JoinHandle<Result<(), MembershipRuntimeError>>,
}

impl fmt::Debug for MembershipRuntimeHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MembershipRuntimeHandle")
            .field("cancelled", &self.cancellation.is_cancelled())
            .field("finished", &self.task.is_finished())
            .finish()
    }
}

impl MembershipRuntimeHandle {
    /// Request cancellation and await the supervisor task to completion.
    ///
    /// This is intentionally an unbounded, joined final shutdown.  A
    /// reconciliation pass can be awaiting the local version-fence
    /// `spawn_blocking` write; Tokio cannot cancel that blocking task, and
    /// dropping this handle would detach the supervisor while the write still
    /// owns the store.  Callers that have a wall-clock cleanup deadline must
    /// retain this handle and report a deadline overrun after this join rather
    /// than wrapping this consuming method in an abortable timeout.
    pub async fn shutdown(self) -> Result<(), MembershipRuntimeError> {
        self.cancellation.cancel();
        self.task.await.map_err(|_| MembershipRuntimeError::Join)?
    }

    /// Request cancellation without waiting.  Call [`Self::shutdown`] when a
    /// joined task is required by the embedding supervisor.
    pub fn cancel(&self) {
        self.cancellation.cancel();
    }

    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

/// How many commands may wait for the membership owner task.  A caller waits
/// while the queue is full.
const MEMBERSHIP_COMMAND_QUEUE: usize = 64;

/// How many reconcile and identity-switch requests the owner holds behind the
/// reconciliation pass in flight.  At this bound the owner stops taking
/// commands until that pass completes, so further callers wait in the bounded
/// command queue instead.
const MAX_GATED_COMMANDS: usize = 16;

/// Process-local M7 membership state and reconciliation supervisor.
///
/// One owning task holds the mutable membership state.  Every mutation is a
/// command on a bounded queue and is answered only after the owner has
/// published the immutable snapshot that reflects it, so a caller reads its
/// own write.  Reads never reach the owner: they sample the latest published
/// snapshot and compute trust expiry themselves from its deadlines, at the
/// instant of the read.
pub struct MembershipRuntime {
    shared: Arc<Shared>,
    owner: OwnerTask<Command>,
    started: AtomicBool,
}

/// What the runtime handle, its owning task and a reconciliation pass share.
/// The owning task alone writes the two published values. An opt-in relay
/// can also register one weak readiness observer before startup.
struct Shared {
    leases: Option<Arc<crate::redis_membership::LeaseDirectory>>,
    config: MembershipRuntimeConfig,
    catalog: Arc<dyn MembershipRecordSource>,
    authority: Arc<dyn CheckpointAuthority>,
    cancellation: CancellationToken,
    wake: Notify,
    version_store: Option<Arc<MembershipVersionStateStore>>,
    /// The SPKI digest this process currently presents on new peer
    /// handshakes, and therefore the one its readiness is bound to.  Starts
    /// at `config.local_spki_sha256`; only
    /// [`MembershipRuntime::switch_local_serving_spki`] changes it, as a
    /// command of the owning task that no reconciliation pass overlaps, and
    /// only to a key the verified record approves now (task rows M8-C28,
    /// M8-C45).  The owning task is the only writer; readers sample the
    /// latest published digest.
    local_serving_spki: watch::Sender<Option<String>>,
    /// The latest membership state, published by the owning task after every
    /// change.
    published: watch::Sender<Arc<PublishedState>>,
    /// Only for rebalancing. A watch receiver can miss a complete
    /// unready/ready pair, so the publisher marks the interruption.
    settling: OnceLock<Weak<PeerReadiness>>,
    /// A reader saw, at its own read instant, an expiry the owning task has
    /// not applied yet.  The owner applies it and dispatches the
    /// invalidations; the reader has already answered from the deadline.
    expiry_observed: Arc<Notify>,
    /// The version fences read from the durable store at construction, which
    /// the owning task starts from.
    persisted_at_start: Option<MembershipVersionState>,
}

/// Whether the task that owns the membership state can still change it.
///
/// Carries no payload.  Once it leaves `Live` it never returns: the owning
/// task is started once per runtime, so a runtime whose owner has ended
/// answers every later admit, reconcile and identity switch `Cancelled` and
/// reads not-ready for the rest of the process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipOwnerState {
    /// The owning task is running, or no caller has started it yet.
    Live,
    /// The owning task was dropped without a panic: its Tokio runtime shut
    /// down underneath a runtime handle that is still held.
    Stopped,
    /// The owning task panicked (an invalidation callback that panics).
    Failed,
}

impl MembershipOwnerState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }
}

/// The immutable membership state readers sample.
struct PublishedState {
    /// Whether the owning task can still change this state.  Anything but
    /// `Live` is published together with `Unready(Cancelled)` and no
    /// admission, and is the last value ever published.
    owner: MembershipOwnerState,
    verifier: Arc<MembershipVerifier>,
    /// The readiness the owning task last installed.  A reader that must
    /// honour trust expiry uses [`Self::view_at`] instead.
    readiness: MembershipReadiness,
    generation: u64,
    evidence: VerifiedEvidence,
    /// The version fences in force: the verifier's, raised to whatever the
    /// durable store already holds beyond them (M6-C276).
    version_fences: MembershipVersionState,
    /// The monotonic deadline of every active admission.
    active_peer_deadlines: Vec<Instant>,
    own_key_missing_passes: u32,
    node_omitted_passes: u32,
    below_minimum_since: Option<Instant>,
    below_minimum_persisted: Duration,
    prolonged_unready: Duration,
    last_counted_unready_pass: Option<Instant>,
    surrender_bounds: SurrenderBounds,
}

/// A published state as it reads at one instant, with trust expiry applied.
struct ExpiryView {
    readiness: MembershipReadiness,
    active_peer_count: usize,
    /// Whether the owning task still has to apply what this read saw.
    owner_must_expire: bool,
}

impl PublishedState {
    /// The membership and signed-route parts of PeerRuntime::reports_ready.
    /// A renewed record with the same usable evidence leaves time intact.
    fn permits_settling(
        &self,
        readiness: &PeerReadiness,
        local: &str,
        now: DateTime<Utc>,
        monotonic_now: Instant,
        change: &mut Option<DateTime<Utc>>,
    ) -> bool {
        if self.readiness != MembershipReadiness::Ready
            || trust_window_expired(self.evidence, &self.verifier, now, monotonic_now)
        {
            return false;
        }
        let mut targets = route_targets_observing(&self.verifier, now, |membership| {
            if membership.node_id() == local {
                return;
            }
            // PeerRouteTarget uses early activation with skew and strict
            // expiry. Remember only the next possible change to the set.
            let record = membership.record();
            let keys = membership
                .keys()
                .iter()
                .filter(|key| !key.revoked)
                .map(|key| (key.not_before, key.expires_at));
            for (from, until) in std::iter::once((record.not_before, record.expires_at)).chain(keys)
            {
                let start = from.checked_sub_signed(membership.activation_skew());
                for at in [start, Some(until)].into_iter().flatten() {
                    if at > now && change.is_none_or(|next| at < next) {
                        *change = Some(at);
                    }
                }
            }
        });
        if targets.is_empty() {
            // Even a single-relay directory must supply its own key.
            return false;
        }
        targets.retain(|target| target.node_id() != local);
        readiness.is_ready_for(&targets)
    }

    /// Read this state at `now`, exactly as the owning task's expiry sweep
    /// would leave it: a passed trust window reads as
    /// [`readiness_after_trust_expiry`] gives (`CheckpointExpired`, unless a
    /// later pass concluded something about this relay's own record) with no
    /// admission, and an admission past its own deadline is not counted.
    /// The read never waits for the owning task.
    fn view_at(&self, now: DateTime<Utc>, monotonic_now: Instant) -> ExpiryView {
        if trust_window_expired(self.evidence, &self.verifier, now, monotonic_now) {
            let readiness = readiness_after_trust_expiry(&self.readiness);
            return ExpiryView {
                owner_must_expire: self.readiness != readiness
                    || !self.active_peer_deadlines.is_empty(),
                readiness,
                active_peer_count: 0,
            };
        }
        let live = self
            .active_peer_deadlines
            .iter()
            .filter(|deadline| **deadline > monotonic_now)
            .count();
        ExpiryView {
            readiness: self.readiness.clone(),
            active_peer_count: live,
            owner_must_expire: live != self.active_peer_deadlines.len(),
        }
    }
}

/// Whether the trust window of the last `Ready` pass has ended at this
/// instant.  Before the first `Ready` pass there is no window to expire.
/// The owning task's sweep and every reader use this one predicate.
fn trust_window_expired(
    evidence: VerifiedEvidence,
    verifier: &MembershipVerifier,
    now: DateTime<Utc>,
    monotonic_now: Instant,
) -> bool {
    evidence.trust().is_some_and(|trust| {
        monotonic_now >= trust.deadline
            || now >= trust.expires_at
            || verifier.fresh_checkpoint(now).is_err()
    })
}

/// The readiness a passed trust window leaves behind.
///
/// The window belongs to the last `Ready` pass.  `MissingLocalKey` and
/// `MissingLocalMembership` are installed only by a later pass that verified
/// a fresh checkpoint and every record and then concluded something about
/// this relay's own record; that pass already withdrew every admission.  The
/// older window lapsing afterwards says nothing newer, so it must not replace
/// that conclusion with `CheckpointExpired`: the ownership surrender
/// (M7-C181, M7-C182) and the staged-key switch (M8-C65) are read from it and
/// would otherwise flap until the next pass re-installed it (M6-C276).  The
/// kept reasons are unready and admit nothing, and the approval read still
/// checks the retained checkpoint, record and key windows against the clock.
///
/// Every other readiness becomes `CheckpointExpired`, as before: `Ready`,
/// and the reasons a pass installs without fresh verified evidence of this
/// relay's own record, some of which leave admissions standing.
fn readiness_after_trust_expiry(current: &MembershipReadiness) -> MembershipReadiness {
    let reason = match current {
        MembershipReadiness::Unready(
            reason @ (MembershipUnreadyReason::MissingLocalKey
            | MembershipUnreadyReason::MissingLocalMembership),
        ) => *reason,
        MembershipReadiness::Starting
        | MembershipReadiness::Ready
        | MembershipReadiness::Unready(
            MembershipUnreadyReason::UnknownAuthority
            | MembershipUnreadyReason::CheckpointExpired
            | MembershipUnreadyReason::CatalogUnavailable
            | MembershipUnreadyReason::MembershipRejected
            | MembershipUnreadyReason::PersistenceUnavailable
            | MembershipUnreadyReason::Cancelled,
        ) => MembershipUnreadyReason::CheckpointExpired,
    };
    MembershipReadiness::Unready(reason)
}

/// The verifier's version fences, each raised to the durable store's where
/// the store holds a higher one.  Never lower than either.
fn fences_in_force(
    mut fences: MembershipVersionState,
    persisted: Option<&MembershipVersionState>,
) -> MembershipVersionState {
    let Some(persisted) = persisted else {
        return fences;
    };
    fences.checkpoint_version = fences.checkpoint_version.max(persisted.checkpoint_version);
    for (node_id, version) in &persisted.node_versions {
        let fence = fences
            .node_versions
            .entry(node_id.clone())
            .or_insert(*version);
        *fence = (*fence).max(*version);
    }
    fences
}

/// The transport's identity installation, type-erased for the owner's
/// command queue.  It answers whether the installation succeeded and hands
/// its typed outcome back to the caller itself.
type InstallIdentity = Box<dyn FnOnce() -> bool + Send>;

/// The owner's answer to an identity switch.
enum SwitchAnswer {
    NotApproved(LocalKeyApproval),
    InstallFailed,
    Installed,
}

type ReconcileReply = oneshot::Sender<Result<MembershipSnapshot, MembershipRuntimeError>>;

/// One request to the membership owner task.
enum Command {
    Reconcile {
        reply: ReconcileReply,
    },
    SwitchLocalServingSpki {
        spki: String,
        install: InstallIdentity,
        reply: oneshot::Sender<SwitchAnswer>,
    },
    AdmitPeer {
        identity: PeerIdentity,
        reply: oneshot::Sender<Result<PeerAdmission, MembershipRuntimeError>>,
    },
    RemovePeer {
        identity: PeerIdentity,
        reply: oneshot::Sender<()>,
    },
    SetInvalidationCallback {
        callback: Option<PeerInvalidationCallback>,
        reply: oneshot::Sender<()>,
    },
    RestoreVersionState {
        version_state: MembershipVersionState,
        reply: oneshot::Sender<Result<(), MembershipRuntimeError>>,
    },
    SetSurrenderBounds {
        bounds: SurrenderBounds,
        reply: oneshot::Sender<()>,
    },
    Cancel {
        reply: oneshot::Sender<()>,
    },
}

/// A command that must not overlap a reconciliation pass, held until the
/// pass in flight completes.
enum GatedCommand {
    Reconcile {
        reply: ReconcileReply,
    },
    SwitchLocalServingSpki {
        spki: String,
        install: InstallIdentity,
        reply: oneshot::Sender<SwitchAnswer>,
    },
    /// A pass in flight verifies against a copy of the verifier and installs
    /// that copy when it concludes.  A restore applied meanwhile would be
    /// overwritten by it, lowering the fence, so it waits for the pass.
    RestoreVersionState {
        version_state: MembershipVersionState,
        reply: oneshot::Sender<Result<(), MembershipRuntimeError>>,
    },
}

impl fmt::Debug for MembershipRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MembershipRuntime")
            .field("node_id", &self.shared.config.node_id)
            .field("boot_id", &"<redacted>")
            .field("started", &self.started.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl MembershipRuntime {
    /// Construct a runtime using the authoritative bounded catalog directory.
    /// Catalog implementations retain a compatibility fallback for the
    /// legacy single-record namespace, but production Redis reads all nodes.
    pub fn new(
        catalog: SharedCatalog,
        authority: Arc<dyn CheckpointAuthority>,
        config: MembershipRuntimeConfig,
        trusted_publishers: impl IntoIterator<Item = TrustedPublisherKey>,
    ) -> Result<Arc<Self>, MembershipRuntimeError> {
        Self::with_source(
            Arc::new(CatalogMembershipSource::new(catalog)),
            authority,
            config,
            trusted_publishers,
        )
    }

    /// Construct a runtime with the required durable high-water fence.
    ///
    /// The store is opened by the caller in a bounded blocking context.  This
    /// constructor performs the already-open store read and restores only its
    /// version fences before any checkpoint or catalog operation is allowed.
    pub fn new_with_store(
        catalog: SharedCatalog,
        authority: Arc<dyn CheckpointAuthority>,
        config: MembershipRuntimeConfig,
        trusted_publishers: impl IntoIterator<Item = TrustedPublisherKey>,
        store: Arc<MembershipVersionStateStore>,
    ) -> Result<Arc<Self>, MembershipRuntimeError> {
        Self::with_source_and_store(
            Arc::new(CatalogMembershipSource::new(catalog)),
            authority,
            config,
            trusted_publishers,
            store,
        )
    }

    /// Construct a runtime around an injected bounded membership source.
    pub fn with_source(
        catalog: Arc<dyn MembershipRecordSource>,
        authority: Arc<dyn CheckpointAuthority>,
        config: MembershipRuntimeConfig,
        trusted_publishers: impl IntoIterator<Item = TrustedPublisherKey>,
    ) -> Result<Arc<Self>, MembershipRuntimeError> {
        Self::with_source_and_optional_store(
            catalog,
            authority,
            config,
            trusted_publishers,
            None,
            None,
        )
    }

    /// Construct a runtime around an injected source and an already-open,
    /// identity-bound durable version store.
    pub fn with_source_and_store(
        catalog: Arc<dyn MembershipRecordSource>,
        authority: Arc<dyn CheckpointAuthority>,
        config: MembershipRuntimeConfig,
        trusted_publishers: impl IntoIterator<Item = TrustedPublisherKey>,
        store: Arc<MembershipVersionStateStore>,
    ) -> Result<Arc<Self>, MembershipRuntimeError> {
        Self::with_source_and_optional_store(
            catalog,
            authority,
            config,
            trusted_publishers,
            Some(store),
            None,
        )
    }

    pub(crate) fn with_source_and_optional_store(
        catalog: Arc<dyn MembershipRecordSource>,
        authority: Arc<dyn CheckpointAuthority>,
        config: MembershipRuntimeConfig,
        trusted_publishers: impl IntoIterator<Item = TrustedPublisherKey>,
        version_store: Option<Arc<MembershipVersionStateStore>>,
        leases: Option<Arc<crate::redis_membership::LeaseDirectory>>,
    ) -> Result<Arc<Self>, MembershipRuntimeError> {
        config.validate()?;
        let policy = config.verifier_policy()?;
        let mut verifier = MembershipVerifier::new(policy, trusted_publishers)
            .map_err(MembershipRuntimeError::Membership)?;
        let persisted_version_state = version_store
            .as_ref()
            .map(|store| store.load().map_err(MembershipRuntimeError::Persistence))
            .transpose()?;
        if let Some(version_state) = persisted_version_state.as_ref() {
            verifier
                .restore_version_state(version_state.clone())
                .map_err(MembershipRuntimeError::Membership)?;
        }
        if crate::relay_beacon::ROLLING_UPDATE
            && let Some(store) = version_store.as_ref()
        {
            verifier.restore_record_digests(store.load_record_digests());
        }
        // The state the owning task starts from, published before that task
        // exists: nothing can change it until the first command starts the
        // task, so the two never disagree.
        let initial = PublishedState {
            owner: MembershipOwnerState::Live,
            version_fences: verifier.version_state(),
            verifier: Arc::new(verifier),
            readiness: MembershipReadiness::Starting,
            generation: 0,
            evidence: VerifiedEvidence::Unverified,
            active_peer_deadlines: Vec::new(),
            own_key_missing_passes: 0,
            node_omitted_passes: 0,
            below_minimum_since: None,
            below_minimum_persisted: Duration::ZERO,
            prolonged_unready: Duration::ZERO,
            last_counted_unready_pass: None,
            surrender_bounds: SurrenderBounds::derive(
                config.membership_record_lifetime,
                config.max_clock_skew,
            ),
        };
        Ok(Arc::new(Self {
            shared: Arc::new(Shared {
                leases,
                catalog,
                authority,
                cancellation: CancellationToken::new(),
                wake: Notify::new(),
                local_serving_spki: watch::Sender::new(config.local_spki_sha256.clone()),
                published: watch::Sender::new(Arc::new(initial)),
                settling: OnceLock::new(),
                expiry_observed: Arc::new(Notify::new()),
                persisted_at_start: persisted_version_state,
                config,
                version_store,
            }),
            owner: OwnerTask::new(),
            started: AtomicBool::new(false),
        }))
    }

    /// The latest state the owning task published.
    fn published(&self) -> Arc<PublishedState> {
        Arc::clone(&self.shared.published.borrow())
    }

    /// Send one command to the owning task, starting it on first use, and
    /// wait for its answer.  `None` means the owning task is gone.
    async fn request<R>(&self, command: impl FnOnce(oneshot::Sender<R>) -> Command) -> Option<R> {
        let shared = Arc::clone(&self.shared);
        self.owner
            .request(
                MEMBERSHIP_COMMAND_QUEUE,
                move |commands| MembershipOwner::new(&shared).run(commands),
                command,
            )
            .await
    }

    /// The SPKI digest this process's readiness is currently bound to.
    #[must_use]
    pub fn local_serving_spki(&self) -> Option<String> {
        self.shared.local_serving_spki()
    }

    /// How the current verified record for this node treats `spki` now.
    ///
    /// Reads retained verified state only; it never fetches or verifies
    /// anything and grants nothing.  It answers from the readiness the
    /// owning task last installed, as it always has: the trust-expiry sweep
    /// is driven by the readiness, snapshot and binding reads, not by this
    /// one, and the record, key and checkpoint windows are still checked
    /// against the clock here.
    #[must_use]
    pub fn local_key_approval(&self, spki: &str) -> LocalKeyApproval {
        let published = self.published();
        local_key_approval_at(
            &published.readiness,
            &published.verifier,
            &self.shared.config.node_id,
            spki,
            Utc::now(),
        )
    }

    /// Bind readiness to `spki` and run `install` -- which makes the transport
    /// present that identity on new handshakes -- as one step.
    ///
    /// The step is one command of the owning task and is never taken while a
    /// reconciliation pass is in flight, so no pass reads the local digest
    /// half-way through; it is refused unless the current verified record
    /// approves `spki` at this instant.  `install` runs on the owning task,
    /// only after that check; if it fails, readiness stays bound to the
    /// previous digest.  Readiness is never satisfied by a *staged* key: only
    /// by the one being served (task row M8-C45).
    pub async fn switch_local_serving_spki<T, E>(
        &self,
        spki: &str,
        install: impl FnOnce() -> Result<T, E> + Send + 'static,
    ) -> Result<T, LocalServingSwitchError<E>>
    where
        T: Send + 'static,
        E: Send + 'static,
    {
        if !is_spki_digest(spki) {
            return Err(LocalServingSwitchError::InvalidDigest);
        }
        let (outcome, mut installed) = oneshot::channel();
        let install: InstallIdentity = Box::new(move || {
            let result = install();
            let succeeded = result.is_ok();
            // The receiver is held by the caller across the whole request.
            let _ = outcome.send(result);
            succeeded
        });
        let answer = self
            .request(|reply| Command::SwitchLocalServingSpki {
                spki: spki.to_owned(),
                install,
                reply,
            })
            .await;
        match answer {
            Some(SwitchAnswer::NotApproved(approval)) => {
                Err(LocalServingSwitchError::NotApproved(approval))
            }
            Some(SwitchAnswer::Installed | SwitchAnswer::InstallFailed) => {
                match installed.try_recv() {
                    Ok(Ok(value)) => Ok(value),
                    Ok(Err(error)) => Err(LocalServingSwitchError::Install(error)),
                    // Unreachable: the owner answers these only after running
                    // `install`.  Fail closed rather than claim a switch.
                    Err(_) => Err(LocalServingSwitchError::NotApproved(
                        LocalKeyApproval::NotReady,
                    )),
                }
            }
            // The owning task is gone: nothing was installed or bound.
            None => Err(LocalServingSwitchError::NotApproved(
                LocalKeyApproval::NotReady,
            )),
        }
    }

    /// Install or replace the process-local invalidation callback.
    pub async fn set_invalidation_callback(&self, callback: Option<PeerInvalidationCallback>) {
        let _ = self
            .request(|reply| Command::SetInvalidationCallback { callback, reply })
            .await;
    }

    /// Trigger a best-effort immediate reconcile.  Periodic reconciliation
    /// remains enabled, so lost pub/sub notifications cannot preserve stale
    /// trust indefinitely.
    pub fn notify_membership_changed(&self) {
        self.shared.wake.notify_one();
    }

    /// Run one startup/reconciliation pass synchronously.  A caller that
    /// needs a long-lived supervisor should call [`Self::start`] afterwards.
    pub async fn bootstrap(&self) -> Result<MembershipSnapshot, MembershipRuntimeError> {
        self.reconcile_once().await
    }

    /// Start the bounded five-second-or-faster reconciliation supervisor.
    /// Initial authority/catalog failure leaves the runtime unready but does
    /// not detach the supervisor; it will retry on the configured interval.
    pub async fn start(
        self: &Arc<Self>,
    ) -> Result<MembershipRuntimeHandle, MembershipRuntimeError> {
        if self.started.swap(true, Ordering::AcqRel) {
            return Err(MembershipRuntimeError::InvalidConfiguration);
        }
        // A failed bootstrap leaves the process unready, and a process that
        // then refuses to start reports only the readiness code.  Name the
        // typed cause once, as a reconcile does (M7-C83, E1-10): it carries
        // signed-membership evidence only.
        if let Err(error) = self.bootstrap().await {
            tracing::warn!(
                ?error,
                "membership bootstrap failed; the relay is unready until a later pass succeeds"
            );
        }
        let runtime = Arc::clone(self);
        let cancellation = self.shared.cancellation.clone();
        let task = tokio::spawn(async move { runtime.run_loop().await });
        Ok(MembershipRuntimeHandle { cancellation, task })
    }

    /// Run the supervisor until the runtime cancellation token is set.
    async fn run_loop(self: Arc<Self>) -> Result<(), MembershipRuntimeError> {
        let mut interval = tokio::time::interval(self.shared.config.membership_reconcile);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = self.shared.cancellation.cancelled() => {
                    let _ = self.request(|reply| Command::Cancel { reply }).await;
                    return Ok(());
                }
                _ = interval.tick() => {
                    Self::observe_reconcile(self.reconcile_once().await);
                }
                _ = self.shared.wake.notified() => {
                    Self::observe_reconcile(self.reconcile_once().await);
                }
            }
        }
    }

    /// Name a failed periodic reconcile once, at warning level.
    ///
    /// A reconcile that fails takes this runtime out of `Ready` and
    /// invalidates every peer admission, which withdraws the transport pin
    /// set with it. Discarding the result left that transition with no
    /// operator-visible cause at all, so a peer path that failed closed for a
    /// few seconds could not be attributed (M7-C83). The typed error names
    /// signed-membership evidence only: no consumer request, body or
    /// credential passes through it.
    fn observe_reconcile(result: Result<MembershipSnapshot, MembershipRuntimeError>) {
        if let Err(error) = result {
            tracing::warn!(
                ?error,
                "membership reconcile failed; peer admissions and pins fail closed until it recovers"
            );
        }
    }

    /// A synchronous reader can see the trust deadline while an owner is
    /// preparing a fresh publication. The eventual notification can then
    /// find only renewed evidence. Expiry of an individual peer admission
    /// alone keeps the relay ready.
    fn observed_view(
        &self,
        published: &PublishedState,
        now: DateTime<Utc>,
        monotonic_now: Instant,
    ) -> ExpiryView {
        let view = published.view_at(now, monotonic_now);
        if published.readiness == MembershipReadiness::Ready
            && view.readiness != MembershipReadiness::Ready
        {
            self.interrupt_settling();
        }
        view
    }

    /// Read the published state at this instant with trust expiry applied,
    /// and tell the owning task if it still has that expiry to apply.
    ///
    /// The answer never waits for the owning task: a state past its deadline
    /// reads as expired here whether or not the owner has run.  The owner
    /// then makes the same transition in its own state and dispatches the
    /// invalidations.
    fn expiry_view(
        &self,
        published: &PublishedState,
        now: DateTime<Utc>,
        monotonic_now: Instant,
    ) -> ExpiryView {
        let view = self.observed_view(published, now, monotonic_now);
        if view.owner_must_expire {
            self.shared.expiry_observed.notify_one();
        }
        view
    }

    /// Readiness and status are calculated from retained signed evidence.  A
    /// monotonic expiry check runs on every read, even when no task has
    /// applied the expiry yet.
    #[must_use]
    pub fn snapshot(&self) -> MembershipSnapshot {
        let published = self.published();
        let view = self.expiry_view(&published, Utc::now(), Instant::now());
        membership_snapshot(
            &published.verifier,
            view.readiness,
            published.generation,
            published.evidence,
            view.active_peer_count,
        )
    }

    /// One node of [`Self::snapshot`], without copying the others.
    #[must_use]
    pub fn membership_snapshot_of(&self, node_id: &str) -> Option<RedactedMembershipSnapshot> {
        let published = self.published();
        // As for a whole snapshot: tell the owner of an expiry seen here.
        let _ = self.expiry_view(&published, Utc::now(), Instant::now());
        let membership = published.verifier.retained_membership(node_id)?;
        redacted_membership(&published.verifier, membership.clone())
    }

    /// Only a fresh, ready checkpoint can prove absence. Inspect one publication:
    /// a missing record, lapsed key or mismatched boot for a listed node must
    /// still fail the normal binding check.
    pub(crate) fn directory_excludes(&self, node_id: &str) -> bool {
        let published = self.published();
        let now = Utc::now();
        let view = self.expiry_view(&published, now, Instant::now());
        let Ok(checkpoint) = published.verifier.fresh_checkpoint(now) else {
            return false;
        };
        let directory = &checkpoint.checkpoint().minimum_versions;
        view.readiness == MembershipReadiness::Ready && !directory.contains_key(node_id)
    }

    /// Whether the task that owns this runtime's state is still able to
    /// change it.  `Stopped` and `Failed` are latched: the runtime then reads
    /// `Unready(Cancelled)`, holds no admission, and answers every later
    /// admit, reconcile and identity switch `Cancelled`.
    #[must_use]
    pub fn owner_state(&self) -> MembershipOwnerState {
        self.published().owner
    }

    #[must_use]
    pub fn readiness(&self) -> MembershipReadiness {
        let published = self.published();
        self.expiry_view(&published, Utc::now(), Instant::now())
            .readiness
    }

    /// Observe membership interruptions without changing admissions or
    /// keeping the peer listener alive. Installed once before startup.
    pub fn track_settling(&self, readiness: &Arc<PeerReadiness>) {
        let _ = self.shared.settling.set(Arc::downgrade(readiness));
    }

    /// A failed pin publication also prevents serving, even if no
    /// membership admission was invalidated.
    pub fn interrupt_settling(&self) {
        if let Some(readiness) = self.shared.settling.get().and_then(Weak::upgrade) {
            readiness.interrupt_settling();
        }
    }

    /// Subscribe to this runtime's publications (task row E1-43): every
    /// installed record set, readiness change and admission change.  The
    /// peer refresh loop waits on it so a signed route set that no longer
    /// matches the installed route evidence is installed and probed at once
    /// and not at the loop's next tick.  It carries no state to the caller.
    #[must_use]
    pub fn changes(&self) -> MembershipChanges {
        MembershipChanges(self.shared.published.subscribe())
    }

    /// Return bounded peer route targets from the current verified signed
    /// directory.  The target contains only the private endpoint, TLS name,
    /// and currently valid public SPKI pins needed for an authenticated
    /// readiness probe; it is never included in the public health snapshot.
    ///
    /// Ordinary signed membership does not bind a boot ID. The probe uses
    /// the authenticated certificate's node/SPKI identity, while owner
    /// routing continues to bind the catalog-selected boot ID before any
    /// request body is admitted.
    #[must_use]
    pub fn verified_peer_route_targets(&self) -> Vec<PeerRouteTarget> {
        let now = Utc::now();
        let published = self.published();
        // A trust window that has passed leaves nothing routable, whether or
        // not the owning task has applied the expiry yet.
        let view = self.observed_view(&published, now, Instant::now());
        if !matches!(view.readiness, MembershipReadiness::Ready) {
            return Vec::new();
        }
        route_targets_at(&published.verifier, now)
    }

    /// Return the process's fresh node/boot/SPKI tuple when the caller has
    /// supplied the observed local peer certificate pin.  This tuple is useful
    /// to the peer transport policy and does not itself grant admission.
    #[must_use]
    pub fn local_peer_identity(&self) -> Option<PeerIdentity> {
        self.local_serving_spki().map(|spki_sha256| {
            PeerIdentity::new(
                &self.shared.config.node_id,
                &self.shared.config.boot_id,
                spki_sha256,
            )
        })
    }

    /// Return the highest accepted version fences for restricted local
    /// persistence.  Restoring these fences never accepts record bytes.
    #[must_use]
    pub fn version_state(&self) -> MembershipVersionState {
        self.published().version_fences.clone()
    }

    pub async fn restore_version_state(
        &self,
        version_state: MembershipVersionState,
    ) -> Result<(), MembershipRuntimeError> {
        // This mode's checkpoint sequence and issuer belong to one process.
        // Its global lease fence is owned by the directory itself.
        if self.shared.leases.is_some() {
            return Err(MembershipRuntimeError::InvalidConfiguration);
        }
        self.request(|reply| Command::RestoreVersionState {
            version_state,
            reply,
        })
        .await
        .unwrap_or(Err(MembershipRuntimeError::Cancelled))
    }

    /// Admit an mTLS-authenticated peer and return a cancellation-bound,
    /// monotonic trust deadline.  The caller must still check the deadline
    /// immediately before each request/dispatch.
    pub async fn admit_peer(
        &self,
        identity: PeerIdentity,
    ) -> Result<PeerAdmission, MembershipRuntimeError> {
        self.request(|reply| Command::AdmitPeer { identity, reply })
            .await
            // The owning task is gone, so nothing can be admitted.
            .unwrap_or(Err(MembershipRuntimeError::Cancelled))
    }

    /// Remove an active peer after its transport has closed.
    pub async fn remove_peer(&self, identity: &PeerIdentity) {
        let identity = identity.clone();
        let _ = self
            .request(|reply| Command::RemovePeer { identity, reply })
            .await;
    }

    /// Match a peer identity against current verifier state without retaining
    /// an active connection token.  Transport policy adapters can use this for
    /// route selection before opening a stream.
    pub fn verified_peer_binding(
        &self,
        identity: &PeerIdentity,
    ) -> Result<VerifiedPeerBinding, MembershipRuntimeError> {
        let now_wall = Utc::now();
        let published = self.published();
        let view = self.expiry_view(&published, now_wall, Instant::now());
        if !matches!(view.readiness, MembershipReadiness::Ready) {
            return Err(MembershipRuntimeError::NotReady);
        }
        bind_peer(
            &published.verifier,
            identity,
            now_wall,
            self.shared.leases.is_some(),
        )
    }

    /// Perform one full nonce/checkpoint/catalog reconciliation pass.
    ///
    /// Pub/sub wakeups, the periodic timer, and an operator-triggered
    /// bootstrap may all race.  The owning task keeps one complete pass in
    /// flight and starts the next request only when it has concluded, so a
    /// slower persistence result cannot be overtaken by a later pass.
    pub async fn reconcile_once(&self) -> Result<MembershipSnapshot, MembershipRuntimeError> {
        self.request(|reply| Command::Reconcile { reply })
            .await
            .unwrap_or(Err(MembershipRuntimeError::Cancelled))
    }

    /// Why this relay must surrender the device ownership it holds now, if
    /// it must (M7-C181, M7-C182, M7-C184). Reads retained in-process state
    /// only; it never fetches anything.
    ///
    /// The more specific causes are checked first. Deliberately narrower
    /// than "not ready": a single failed pass, an unreachable catalog, or
    /// clock-offset health (which is not membership state at all) never
    /// answers `Some` here.
    #[must_use]
    pub fn ownership_surrender_cause(&self) -> Option<OwnershipSurrenderCause> {
        let state = self.published();
        let MembershipReadiness::Unready(reason) = state.readiness else {
            return None;
        };
        let bounds = state.surrender_bounds;
        match reason {
            MembershipUnreadyReason::MissingLocalKey
                if state.own_key_missing_passes >= OWN_KEY_SURRENDER_CONFIRMATIONS =>
            {
                Some(OwnershipSurrenderCause::OwnKeyRetired)
            }
            MembershipUnreadyReason::MissingLocalMembership
                if state.node_omitted_passes >= OWN_KEY_SURRENDER_CONFIRMATIONS =>
            {
                Some(OwnershipSurrenderCause::NodeRemoved)
            }
            MembershipUnreadyReason::MissingLocalMembership
                if state.below_minimum_since.is_some()
                    && state.below_minimum_persisted >= bounds.local_record_below_minimum =>
            {
                Some(OwnershipSurrenderCause::LocalRecordBelowMinimum)
            }
            // Only while the latest pass itself counted: a relay whose
            // catalog is unreachable now, or that is inside a shared outage
            // now, keeps what it accrued but does not surrender on it.
            _ if state.last_counted_unready_pass.is_some()
                && state.prolonged_unready >= bounds.prolonged_unready =>
            {
                Some(OwnershipSurrenderCause::ProlongedUnready)
            }
            _ => None,
        }
    }

    /// The time-based surrender bounds in effect.
    #[must_use]
    pub fn surrender_bounds(&self) -> SurrenderBounds {
        self.published().surrender_bounds
    }

    /// Replace the time-based surrender bounds. A test seam: the relay
    /// itself always runs with [`SurrenderBounds::derive`].
    #[doc(hidden)]
    pub async fn set_surrender_bounds(&self, bounds: SurrenderBounds) {
        let _ = self
            .request(|reply| Command::SetSurrenderBounds { bounds, reply })
            .await;
    }

    /// Consecutive completed reconcile passes that concluded this relay's
    /// served key is not approved by its own verified record.
    #[must_use]
    pub fn own_key_missing_passes(&self) -> u32 {
        self.published().own_key_missing_passes
    }

    /// Whether this relay must surrender the device ownership it holds
    /// because its own served key is missing or revoked in its own verified
    /// membership record, confirmed by [`OWN_KEY_SURRENDER_CONFIRMATIONS`]
    /// consecutive reconcile passes (task row M7-C181).
    ///
    /// Deliberately narrower than "not ready": a checkpoint authority or
    /// catalog read failure, a rejected record, an expired checkpoint or key
    /// window, or clock-offset health never answers `true` here. Those only
    /// withdraw readiness and admission (M7-C86, M7-C90, M7-C91); the owner
    /// lease rules still bound what an unready owner may dispatch.
    #[must_use]
    pub fn own_key_surrender_required(&self) -> bool {
        self.ownership_surrender_cause() == Some(OwnershipSurrenderCause::OwnKeyRetired)
    }
}

fn local_key_approval_at(
    readiness: &MembershipReadiness,
    verifier: &MembershipVerifier,
    node_id: &str,
    spki: &str,
    now: DateTime<Utc>,
) -> LocalKeyApproval {
    // `MissingLocalKey` is the one unready state whose retained evidence
    // is fully verified and current: the pass verified a fresh checkpoint
    // and every record, and concluded only that the *served* key is not
    // approved by this node's record. Answering from that evidence lets
    // a staged successor the same record approves be switched to, which
    // is the only way out of that state during a rotation whose
    // predecessor was withdrawn early (M8-C65). Every other unready
    // reason means the evidence itself is missing, failed or expired.
    if !matches!(
        readiness,
        MembershipReadiness::Ready
            | MembershipReadiness::Unready(MembershipUnreadyReason::MissingLocalKey)
    ) {
        return LocalKeyApproval::NotReady;
    }
    let Ok(checkpoint) = verifier.fresh_checkpoint(now) else {
        return LocalKeyApproval::NotReady;
    };
    let Some(minimum) = checkpoint
        .checkpoint()
        .minimum_versions
        .get(node_id)
        .copied()
    else {
        return LocalKeyApproval::Absent;
    };
    let Some(membership) = verifier
        .retained_membership(node_id)
        .filter(|membership| membership.record().record_version >= minimum)
    else {
        return LocalKeyApproval::Absent;
    };
    let mut listed = LocalKeyApproval::Absent;
    for key in membership
        .keys()
        .iter()
        .filter(|key| key.spki_sha256 == spki)
    {
        if key.revoked {
            return LocalKeyApproval::Revoked;
        }
        // M7-C171, option (a): activation within the skew, expiry strict.
        if membership.key_window_open(key, now) && membership.record().expires_at >= now {
            return LocalKeyApproval::Approved {
                record_version: membership.record().record_version,
            };
        }
        listed = LocalKeyApproval::OutsideWindow;
    }
    listed
}

/// A subscription to a [`MembershipRuntime`]'s publications; see
/// [`MembershipRuntime::changes`].
pub struct MembershipChanges(watch::Receiver<Arc<PublishedState>>);

impl MembershipChanges {
    /// Wait for the next publication.  `false` when the runtime is gone and
    /// nothing will be published again.
    pub async fn changed(&mut self) -> bool {
        self.0.changed().await.is_ok()
    }
}

fn route_targets_at(verifier: &MembershipVerifier, now: DateTime<Utc>) -> Vec<PeerRouteTarget> {
    route_targets_observing(verifier, now, |_| {})
}

fn route_targets_observing(
    verifier: &MembershipVerifier,
    now: DateTime<Utc>,
    observe: impl FnMut(&VerifiedMembership),
) -> Vec<PeerRouteTarget> {
    let Ok(checkpoint) = verifier.fresh_checkpoint(now) else {
        return Vec::new();
    };
    let minimum_versions = checkpoint.checkpoint().minimum_versions.clone();
    verifier
        .retained_memberships()
        .into_iter()
        .filter(|membership| {
            minimum_versions
                .get(membership.node_id())
                .is_some_and(|minimum| membership.record().record_version >= *minimum)
        })
        .inspect(observe)
        .filter_map(|membership| PeerRouteTarget::from_verified_membership(&membership, now))
        .take(MAX_MEMBERSHIP_RECORDS)
        .collect()
}

/// Lease keys are issued for one specific boot. Apply the same comparison to
/// lookups, new admissions and already open streams on every refresh.
fn bind_peer(
    verifier: &MembershipVerifier,
    identity: &PeerIdentity,
    now: DateTime<Utc>,
    boot_bound: bool,
) -> Result<VerifiedPeerBinding, MembershipRuntimeError> {
    let binding = verifier
        .bind_peer(
            &identity.node_id,
            &identity.boot_id,
            &identity.spki_sha256,
            now,
        )
        .map_err(|_| MembershipRuntimeError::PeerRejected)?;
    if boot_bound && binding.key_id() != identity.boot_id {
        return Err(MembershipRuntimeError::PeerRejected);
    }
    Ok(binding)
}

impl RuntimeState {
    /// The signed wall-clock trust boundary of the last `Ready` pass.
    fn trust_expires_at(&self) -> Option<DateTime<Utc>> {
        self.evidence.trust().map(|trust| trust.expires_at)
    }

    /// The monotonic deadline of the last `Ready` pass.
    fn trust_deadline(&self) -> Option<Instant> {
        self.evidence.trust().map(|trust| trust.deadline)
    }

    fn snapshot(&self) -> MembershipSnapshot {
        membership_snapshot(
            &self.verifier,
            self.readiness.clone(),
            self.generation,
            self.evidence,
            self.active_peers.len(),
        )
    }

    /// The immutable copy of this state that readers sample.
    fn published(&self, owner: MembershipOwnerState) -> PublishedState {
        PublishedState {
            owner,
            verifier: Arc::clone(&self.verifier),
            readiness: self.readiness.clone(),
            generation: self.generation,
            evidence: self.evidence,
            version_fences: fences_in_force(
                self.verifier.version_state(),
                self.last_persisted_version_state.as_ref(),
            ),
            active_peer_deadlines: self
                .active_peers
                .values()
                .map(|peer| peer.admission.deadline.expires_at)
                .collect(),
            own_key_missing_passes: self.own_key_missing_passes,
            node_omitted_passes: self.node_omitted_passes,
            below_minimum_since: self.below_minimum_since,
            below_minimum_persisted: self.below_minimum_persisted,
            prolonged_unready: self.prolonged_unready,
            last_counted_unready_pass: self.last_counted_unready_pass,
            surrender_bounds: self.surrender_bounds,
        }
    }

    /// Admit an mTLS-authenticated peer against the live verified state.
    fn admit_peer(
        &mut self,
        identity: PeerIdentity,
        now_wall: DateTime<Utc>,
        now_mono: Instant,
    ) -> (
        Result<(PeerAdmission, Admitted), MembershipRuntimeError>,
        Vec<Invalidation>,
    ) {
        let state = self;
        let mut invalidations = state.expire_if_needed(now_wall, now_mono);
        let result = (|| {
            if !matches!(state.readiness, MembershipReadiness::Ready) {
                return Err(MembershipRuntimeError::NotReady);
            }
            let binding = bind_peer(&state.verifier, &identity, now_wall, state.boot_bound)?;
            let trust_deadline = state
                .trust_deadline()
                .ok_or(MembershipRuntimeError::CheckpointExpired)?;
            if trust_deadline <= now_mono {
                state.readiness =
                    MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired);
                invalidations.extend(
                    state.invalidate_active(now_wall, PeerInvalidationReason::TrustExpired),
                );
                return Err(MembershipRuntimeError::CheckpointExpired);
            }
            let record_version = state
                .verifier
                .retained_membership(&identity.node_id)
                .map(|membership| membership.record().record_version)
                .ok_or(MembershipRuntimeError::PeerRejected)?;
            let peer_deadline = monotonic_deadline(now_wall, now_mono, binding.valid_until());
            if peer_deadline <= now_mono {
                return Err(MembershipRuntimeError::PeerRejected);
            }
            // The wall-clock expiry is the signed trust boundary. Keep
            // the original monotonic admission deadline on a refresh:
            // independently converting the same signed expiry from a
            // later receipt instant can move the resulting Instant
            // backwards by transport/clock-conversion drift.
            let admission_trust_expires_at = state
                .trust_expires_at()
                .ok_or(MembershipRuntimeError::CheckpointExpired)?
                .min(binding.valid_until());
            // Forwarded streams on one authenticated peer share one
            // process-local admission edge. Reusing the active admission
            // is essential: replacing it for every pooled H3 stream
            // would cancel the previous stream as a false membership
            // change. Never reuse after invalidation, expiry, a binding
            // revision, or a genuinely shortened signed trust boundary.
            if let Some(previous) = state.active_peers.get(&identity)
                && previous.record_version == record_version
                && previous.admission.binding() == &binding
                && !previous.admission.is_invalidated()
                && !previous.admission.deadline.is_expired()
                && admission_trust_expires_at >= previous.admission.deadline.trust_expires_at()
            {
                return Ok((previous.admission.clone(), Admitted::Again));
            }
            if !state.active_peers.contains_key(&identity)
                && state.active_peers.len() >= MAX_MEMBERSHIP_RECORDS
            {
                return Err(MembershipRuntimeError::PeerRejected);
            }
            let deadline = AdmissionDeadline {
                started_at: now_mono,
                expires_at: trust_deadline.min(peer_deadline),
                // Retain the wall-clock signed boundary used for reuse
                // and revalidation. The monotonic deadline above remains
                // anchored to this admission and is never extended by a
                // later checkpoint receipt.
                trust_expires_at: admission_trust_expires_at,
            };
            let admission = PeerAdmission {
                identity: identity.clone(),
                binding,
                deadline,
                invalidation: AdmissionEdge::live(CancellationToken::new()),
                expiry: SharedAdmissionExpiry::new(
                    deadline.expires_at,
                    Some(deadline.trust_expires_at),
                ),
            };
            if let Some(previous) = state.active_peers.insert(
                identity.clone(),
                ActivePeer {
                    admission: admission.clone(),
                    record_version,
                },
            ) {
                invalidations.push(Invalidation {
                    identity: identity.clone(),
                    edge: previous.admission.invalidation,
                    callback: state.callback.clone(),
                    reason: PeerInvalidationReason::MembershipChanged,
                });
            }
            Ok((admission, Admitted::Newly))
        })();
        (result, invalidations)
    }

    /// Install a candidate that verified a checkpoint and concluded unready.
    fn install_unready(&mut self, install: UnreadyInstall) -> Vec<Invalidation> {
        self.verifier = Arc::new(install.verifier);
        self.readiness = MembershipReadiness::Unready(install.reason);
        self.evidence = self.evidence.checkpoint_verified(install.checkpoint);
        self.invalidate_active(install.checkpoint.verified_at, install.invalidation_reason)
    }

    /// Install a candidate that concluded `Ready` and re-check every active
    /// admission against it.
    fn install_ready(&mut self, install: ReadyInstall) -> (MembershipSnapshot, Vec<Invalidation>) {
        self.verifier = Arc::new(install.verifier);
        self.readiness = MembershipReadiness::Ready;
        self.generation = self.generation.saturating_add(1);
        self.evidence = self.evidence.ready(install.checkpoint, install.trust);
        let invalidations = self.revalidate_active(
            install.records_received_wall,
            install.records_received_mono,
            PeerInvalidationReason::MembershipChanged,
        );
        (self.snapshot(), invalidations)
    }

    /// Install the unready reason a failed pass maps to, and invalidate the
    /// active admissions where that reason withdraws them.
    fn mark_error(&mut self, error: &MembershipRuntimeError) -> Vec<Invalidation> {
        if matches!(
            error,
            MembershipRuntimeError::NotReady | MembershipRuntimeError::PeerRejected
        ) {
            return Vec::new();
        }
        let reason = match error {
            MembershipRuntimeError::Authority(_) => MembershipUnreadyReason::UnknownAuthority,
            MembershipRuntimeError::Source(MembershipSourceError::Catalog) => {
                MembershipUnreadyReason::CatalogUnavailable
            }
            MembershipRuntimeError::Source(MembershipSourceError::Cancelled) => {
                MembershipUnreadyReason::Cancelled
            }
            MembershipRuntimeError::Source(
                MembershipSourceError::TooManyRecords
                | MembershipSourceError::InvalidRecordEnvelope,
            ) => MembershipUnreadyReason::MembershipRejected,
            MembershipRuntimeError::Membership(MembershipError::UnknownPublisherKey(_)) => {
                MembershipUnreadyReason::UnknownAuthority
            }
            MembershipRuntimeError::Membership(_) => MembershipUnreadyReason::MembershipRejected,
            MembershipRuntimeError::Persistence(_) | MembershipRuntimeError::PersistenceTimeout => {
                MembershipUnreadyReason::PersistenceUnavailable
            }
            MembershipRuntimeError::CheckpointExpired => MembershipUnreadyReason::CheckpointExpired,
            MembershipRuntimeError::Cancelled => MembershipUnreadyReason::Cancelled,
            MembershipRuntimeError::NotReady | MembershipRuntimeError::PeerRejected => {
                unreachable!("handled before readiness mapping")
            }
            MembershipRuntimeError::InvalidConfiguration | MembershipRuntimeError::Join => {
                MembershipUnreadyReason::UnknownAuthority
            }
        };
        self.readiness = MembershipReadiness::Unready(reason);
        match reason {
            MembershipUnreadyReason::UnknownAuthority => {
                self.invalidate_active(Utc::now(), PeerInvalidationReason::AuthorityUnknown)
            }
            MembershipUnreadyReason::MembershipRejected => {
                self.invalidate_active(Utc::now(), PeerInvalidationReason::MembershipRevoked)
            }
            MembershipUnreadyReason::CheckpointExpired => {
                self.invalidate_active(Utc::now(), PeerInvalidationReason::TrustExpired)
            }
            MembershipUnreadyReason::PersistenceUnavailable => {
                self.invalidate_active(Utc::now(), PeerInvalidationReason::PersistenceUnavailable)
            }
            MembershipUnreadyReason::Cancelled => {
                self.invalidate_active(Utc::now(), PeerInvalidationReason::RuntimeCancelled)
            }
            _ => Vec::new(),
        }
    }

    /// Count this completed pass toward the own-key surrender (M7-C181).
    ///
    /// Only a pass that itself reached the `MissingLocalKey` conclusion counts:
    /// that branch is the one that installs `Unready(MissingLocalKey)` and
    /// returns `PeerRejected`, and `mark_error` leaves readiness alone for
    /// `PeerRejected`. Every other outcome -- `Ready`, a checkpoint fetch or
    /// catalog read failure, a rejected or expired record, a missing local
    /// record -- resets the count. The owning task counts each pass as it
    /// concludes, so passes are counted in the order they completed.
    fn count_own_key_missing_pass(
        &mut self,
        result: &Result<MembershipSnapshot, MembershipRuntimeError>,
    ) {
        let concluded_missing_key = matches!(result, Err(MembershipRuntimeError::PeerRejected))
            && self.readiness
                == MembershipReadiness::Unready(MembershipUnreadyReason::MissingLocalKey);
        self.own_key_missing_passes = if concluded_missing_key {
            self.own_key_missing_passes.saturating_add(1)
        } else {
            0
        };
    }

    /// Count this completed pass toward the local-membership (M7-C182) and
    /// prolonged-unready (M7-C184) surrenders. The owning task counts each
    /// pass after installing its readiness, so passes are counted in the
    /// order they completed.
    fn count_surrender_evidence(
        &mut self,
        result: &Result<MembershipSnapshot, MembershipRuntimeError>,
        gap: Option<LocalMembershipGap>,
        publisher_outage: bool,
        now: Instant,
    ) {
        let state = self;
        // M7-C186: a shared control-plane outage -- the checkpoint authority
        // unreachable, or the publisher no longer re-signing any record --
        // makes every relay unready alike. Surrendering devices then only
        // moves them to relays that are just as unready, so such a pass
        // neither advances the publish-race run nor accrues unready time.
        let shared_outage = publisher_outage
            || matches!(
                result,
                Err(MembershipRuntimeError::Authority(error)) if error.is_shared_outage()
            );
        let missing_local_membership = state.readiness
            == MembershipReadiness::Unready(MembershipUnreadyReason::MissingLocalMembership);

        // Case (a): a checkpoint that omits this node, pass-confirmed.
        state.node_omitted_passes =
            if missing_local_membership && gap == Some(LocalMembershipGap::NodeOmitted) {
                state.node_omitted_passes.saturating_add(1)
            } else {
                0
            };

        // Case (b): a record below the checkpoint's minimum, time-confirmed
        // between the first and the latest pass that each observed it.
        if missing_local_membership
            && gap == Some(LocalMembershipGap::BelowMinimum)
            && !shared_outage
        {
            let since = *state.below_minimum_since.get_or_insert(now);
            state.below_minimum_persisted = now.saturating_duration_since(since);
        } else {
            state.below_minimum_since = None;
            state.below_minimum_persisted = Duration::ZERO;
        }

        // M7-C184: unready while the catalog is reachable.
        match state.readiness {
            MembershipReadiness::Ready | MembershipReadiness::Starting => {
                state.prolonged_unready = Duration::ZERO;
                state.last_counted_unready_pass = None;
            }
            MembershipReadiness::Unready(reason) => {
                let counted = reason.counts_toward_prolonged_unready() && !shared_outage;
                if counted && let Some(previous) = state.last_counted_unready_pass {
                    state.prolonged_unready = state
                        .prolonged_unready
                        .saturating_add(now.saturating_duration_since(previous));
                }
                state.last_counted_unready_pass = counted.then_some(now);
            }
        }
    }

    /// Apply trust expiry to the owned state: a passed trust window makes
    /// the runtime read as [`readiness_after_trust_expiry`] gives and
    /// invalidates every admission, and otherwise each admission past its
    /// own deadline is invalidated.
    /// Readers compute the same transition for themselves from the published
    /// deadlines ([`PublishedState::view_at`]); this is where it becomes
    /// state and where its invalidations are produced.
    fn expire_if_needed(
        &mut self,
        now: DateTime<Utc>,
        monotonic_now: Instant,
    ) -> Vec<Invalidation> {
        if trust_window_expired(self.evidence, &self.verifier, now, monotonic_now) {
            self.readiness = readiness_after_trust_expiry(&self.readiness);
            return self.invalidate_active(now, PeerInvalidationReason::TrustExpired);
        }
        let expired = self
            .active_peers
            .iter()
            .filter(|(_, peer)| peer.admission.deadline.expires_at <= monotonic_now)
            .map(|(identity, _)| identity.clone())
            .collect::<Vec<_>>();
        expired
            .into_iter()
            .filter_map(|identity| {
                self.active_peers
                    .remove(&identity)
                    .map(|peer| (identity, peer))
            })
            .map(|(identity, peer)| Invalidation {
                identity,
                edge: peer.admission.invalidation,
                callback: self.callback.clone(),
                reason: PeerInvalidationReason::TrustExpired,
            })
            .collect()
    }

    fn invalidate_active(
        &mut self,
        _now: DateTime<Utc>,
        reason: PeerInvalidationReason,
    ) -> Vec<Invalidation> {
        let active = std::mem::take(&mut self.active_peers);
        active
            .into_iter()
            .map(|(identity, peer)| Invalidation {
                identity,
                edge: peer.admission.invalidation,
                callback: self.callback.clone(),
                reason,
            })
            .collect()
    }

    /// Re-check every active admission against a freshly installed verified
    /// directory.
    ///
    /// **M7-C80.** A re-signed record for an unchanged node, boot, key,
    /// endpoint and server name, at a higher record version and with a trust
    /// boundary that did not shrink, is the publisher renewing the authority
    /// the admission already rests on. Invalidating it there killed every
    /// in-flight peer stream at every routine re-sign. Such an admission is
    /// now *re-bound*: it keeps its cancellation token, so the streams riding
    /// it survive, and takes the new record version, the new binding and the
    /// new deadline -- exactly what a fresh admission would get from the same
    /// evidence, but never earlier than the deadline it already had.
    ///
    /// Anything else still invalidates: a binding that no longer verifies
    /// (revoked or removed key), a changed key, endpoint or server name, a
    /// shrunk signed boundary, or a passed deadline.
    fn revalidate_active(
        &mut self,
        now: DateTime<Utc>,
        now_mono: Instant,
        default_reason: PeerInvalidationReason,
    ) -> Vec<Invalidation> {
        let mut invalidations = Vec::new();
        let peers = std::mem::take(&mut self.active_peers);
        for (identity, mut peer) in peers {
            let current = bind_peer(&self.verifier, &identity, now, self.boot_bound);
            let current_version = self
                .verifier
                .retained_membership(&identity.node_id)
                .map(|membership| membership.record().record_version);
            let binding_changed = match current.as_ref() {
                Ok(binding) => !same_peer_binding(binding, peer.admission.binding()),
                Err(_) => true,
            };
            // Compare the signed wall-clock trust boundary. Recomputing a
            // monotonic deadline from each refresh receipt is not a valid
            // shrink test and can spuriously revoke an unchanged admission.
            let trust_deadline_shrank = self
                .trust_expires_at()
                .zip(current.as_ref().ok())
                .is_none_or(|(expires_at, binding)| {
                    expires_at.min(binding.valid_until())
                        < peer.admission.deadline.trust_expires_at()
                });
            // Reconcile may observe the old deadline before an expiry sweep
            // does. Keep that positive evidence for both the re-bind refusal
            // and its cause: the new candidate cannot turn an expired
            // admission into a membership change or revocation (M6-C232).
            let deadline_expired = peer.admission.deadline.is_expired();
            let permitted = rebind_permitted(RebindCheck {
                previous_version: peer.record_version,
                current_version,
                binding_changed,
                trust_deadline_shrank,
                deadline_expired,
            });
            match current {
                Ok(binding) if permitted => {
                    let signed_boundary = self
                        .trust_expires_at()
                        .map_or(binding.valid_until(), |expires_at| {
                            expires_at.min(binding.valid_until())
                        });
                    // Re-convert only when the signed boundary actually
                    // moved later. An unchanged boundary keeps the monotonic
                    // deadline it was first converted to: re-converting the
                    // same wall-clock instant from each reconcile's receipt
                    // and keeping the latest would ratchet it later by
                    // clock-conversion drift, past the peer's own conversion
                    // of the same boundary (the M7-C86 trust-expiry race).
                    let renewed = renewed_deadline(
                        peer.admission.deadline.expires_at,
                        signed_boundary > peer.admission.deadline.trust_expires_at(),
                        self.trust_deadline(),
                        monotonic_deadline(now, now_mono, binding.valid_until()),
                    );
                    peer.admission.deadline = AdmissionDeadline {
                        started_at: peer.admission.deadline.started_at,
                        expires_at: renewed,
                        trust_expires_at: signed_boundary,
                    };
                    peer.admission.expiry.set(renewed, signed_boundary);
                    peer.admission.binding = binding;
                    if let Some(version) = current_version {
                        peer.record_version = version;
                    }
                    self.active_peers.insert(identity, peer);
                }
                current => {
                    invalidations.push(Invalidation {
                        identity,
                        edge: peer.admission.invalidation,
                        callback: self.callback.clone(),
                        reason: if deadline_expired {
                            PeerInvalidationReason::TrustExpired
                        } else if current.is_err() {
                            PeerInvalidationReason::MembershipRevoked
                        } else {
                            default_reason
                        },
                    });
                }
            }
        }
        invalidations
    }
}

fn membership_snapshot(
    verifier: &MembershipVerifier,
    readiness: MembershipReadiness,
    generation: u64,
    evidence: VerifiedEvidence,
    active_peer_count: usize,
) -> MembershipSnapshot {
    let mut memberships = verifier
        .retained_memberships()
        .into_iter()
        .filter_map(|membership| redacted_membership(verifier, membership))
        .collect::<Vec<_>>();
    memberships.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    memberships.truncate(MAX_MEMBERSHIP_RECORDS);
    let checkpoint = evidence.checkpoint();
    let trust = evidence.trust();
    MembershipSnapshot {
        readiness,
        generation,
        checkpoint_version: checkpoint.map(|checkpoint| checkpoint.version),
        checkpoint_expires_at: checkpoint.map(|checkpoint| checkpoint.expires_at),
        trust_expires_at: trust.map(|trust| trust.expires_at),
        trust_deadline_ms: trust.map(|trust| crate::clock::monotonic_millis_at(trust.deadline)),
        last_verified_at: checkpoint.map(|checkpoint| checkpoint.verified_at),
        membership_count: memberships.len(),
        active_peer_count,
        memberships,
    }
}

fn redacted_membership(
    verifier: &MembershipVerifier,
    membership: VerifiedMembership,
) -> Option<RedactedMembershipSnapshot> {
    let checkpoint = verifier.fresh_checkpoint(Utc::now()).ok()?;
    let minimum = checkpoint
        .checkpoint()
        .minimum_versions
        .get(membership.node_id())
        .copied()?;
    if membership.record().record_version < minimum {
        return None;
    }
    Some(RedactedMembershipSnapshot {
        node_id: membership.node_id().to_owned(),
        record_version: membership.record().record_version,
        publisher_key_id: membership.publisher_key_id().to_owned(),
        key_ids: membership
            .keys()
            .iter()
            .map(|key| key.key_id.clone())
            .collect(),
        spki_sha256: membership
            .keys()
            .iter()
            .map(|key| key.spki_sha256.clone())
            .collect(),
        valid_until: membership.record().expires_at,
    })
}

/// The facts one re-bind decision rests on (M7-C80).
#[derive(Clone, Copy, Debug)]
struct RebindCheck {
    previous_version: u64,
    current_version: Option<u64>,
    binding_changed: bool,
    trust_deadline_shrank: bool,
    deadline_expired: bool,
}

/// Whether an active admission may be re-bound to freshly verified evidence
/// instead of invalidated. Every clause fails closed: a missing or lower
/// record version, a changed binding identity, a shrunk signed boundary or
/// an already-passed deadline each forbid the re-bind. The verifier already
/// refuses a lower or equal-version record, so the version clause is defence
/// in depth and is witnessed by a unit test rather than through a record.
const fn rebind_permitted(check: RebindCheck) -> bool {
    let version_ok = match check.current_version {
        Some(version) => version >= check.previous_version,
        None => false,
    };
    let deadline_ok = !check.deadline_expired;
    version_ok && !check.binding_changed && !check.trust_deadline_shrank && deadline_ok
}

/// The monotonic deadline of a re-bound admission. It is re-converted only
/// when the signed boundary moved later -- re-converting an unchanged
/// boundary on every reconcile would ratchet it later by clock-conversion
/// drift -- and it is never moved earlier than the deadline it already had.
fn renewed_deadline(
    previous: Instant,
    boundary_moved_later: bool,
    local_trust_deadline: Option<Instant>,
    peer_deadline: Instant,
) -> Instant {
    if !boundary_moved_later {
        return previous;
    }
    let bounded =
        local_trust_deadline.map_or(peer_deadline, |deadline| deadline.min(peer_deadline));
    bounded.max(previous)
}

/// Whether two verified bindings name the same peer authority: node, boot,
/// key, SPKI, endpoint and server name. The signed validity window is
/// deliberately excluded; a re-sign renewing it is compared separately as a
/// trust boundary that must not shrink (M7-C80).
fn same_peer_binding(left: &VerifiedPeerBinding, right: &VerifiedPeerBinding) -> bool {
    left.node_id() == right.node_id()
        && left.boot_id() == right.boot_id()
        && left.key_id() == right.key_id()
        && left.spki_sha256() == right.spki_sha256()
        && left.peer_endpoint() == right.peer_endpoint()
        && left.server_name() == right.server_name()
}

fn monotonic_deadline(
    request_started_wall: DateTime<Utc>,
    request_started_mono: Instant,
    expires_at: DateTime<Utc>,
) -> Instant {
    match (expires_at - request_started_wall).to_std() {
        Ok(remaining) => request_started_mono
            .checked_add(remaining)
            .unwrap_or(request_started_mono),
        Err(_) => request_started_mono,
    }
}

fn map_checkpoint_error(error: MembershipError) -> MembershipRuntimeError {
    if matches!(
        error,
        MembershipError::InvalidTime
            | MembershipError::InvalidTimeWindow
            | MembershipError::LifetimeExceeded
            | MembershipError::IssuedInFuture
            | MembershipError::NotYetValid
            | MembershipError::Expired
    ) {
        MembershipRuntimeError::CheckpointExpired
    } else {
        MembershipRuntimeError::Membership(error)
    }
}

#[cfg(test)]
mod tests;
