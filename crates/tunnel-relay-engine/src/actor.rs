use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque},
    future::Future,
    panic::AssertUnwindSafe,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::Router;
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::FutureExt;
use tokio::{
    net::TcpListener,
    sync::{Notify, mpsc, oneshot, watch},
    task::{AbortHandle, JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{
    AttachmentTicket, AttachmentTicketBinding, AttachmentTicketConsumeRequest,
    AttachmentTicketIssueRequest, AuthenticatedConsumer, CatalogError, ConsumedAttachmentTicket,
    DeviceIdentity, GrantSnapshot, OwnerClaim, OwnerClaimRequest, OwnerToken, SharedCatalog,
    UnknownWriteCause,
};
use tunnel_protocol::control_journal::{
    CanonicalRequest, ControlJournal, JournalError, Observation as JournalObservation,
};
use tunnel_protocol::replay::{CARRIER_FEEDBACK_SLOTS, REPLAY_BATCH, ReplayBuilder, ReplayCursor};
use tunnel_protocol::rotation::{
    ClosureEvidence, RecoveryReadiness, RecoveryReason, RotationPhase, RotationSide, RotationState,
    RotationStatus, recovery_retry_delay_ms,
};
use tunnel_protocol::rotation_control::{
    DataAttachmentPurpose, DrainProof, DrainProofRef, FenceSnapshot, RecoverySide,
    ResumeDirectionState, ResumeStage, RotationAttemptIdentity, StreamFence, StreamRoster,
};
use tunnel_protocol::sequence::HeldFrame;
use tunnel_protocol::{
    AuthorizationChallenge, ControlMessage, Direction, Frame, FrameKind, Hello, OwnerFence,
    OwnerFenced, ReceiveDisposition, RecoveryClosed, StreamSnapshot, StreamState, Terminal,
};
use tunnel_transport::{
    CertificateRole, PeerServer, PeerServerDiagnostics, PeerTcpListener, PeerTransportError,
    PeerTransportLimits, SharedPeerPins, TlsIdentity,
};
use uuid::Uuid;

use crate::silence::SilenceCheck;
use crate::{
    config::{RelayLimits, RelayOptions},
    consumer_write_diagnostics::{ConsumerWriteDiagnostics, ConsumerWriteScope},
    http,
    http_forward_diagnostics::{HttpForwardDiagnostics, OwnerRecords},
    membership_runtime::PeerAdmissionCancellation,
    peer_consumer_transport_diagnostics::{
        PeerConsumerDiagnosticContext, PeerConsumerDiagnosticH3Code, PeerConsumerDiagnosticRole,
        PeerConsumerDiagnostics,
    },
    peer_fault_diagnostics::{
        DiagnosticStamp, PeerFaultCause, PeerFaultDiagnostics, PeerFaultObserver, TaskClosureCause,
        TaskClosureScope, TaskClosureStage,
    },
    peer_runtime::{PeerOpenDiagnosticStage, PeerRuntimeError, peer_readiness::PeerListenerState},
    peer_transport_diagnostics::{
        PeerTransportDiagnosticOutcome, PeerTransportDiagnosticRole, PeerTransportDiagnostics,
    },
    runtime::{
        self, CarrierContext, OwnerUnregisterEvent, OwnerUnregisterKind, RelayRotationSnapshot,
        RelaySessionSnapshot, RelaySnapshot, RelayStatusSessionSnapshot, RelayStatusSnapshot,
        RelayStatusStreamCursorSnapshot, RelayStreamSnapshot, RotationDeadlineEvent,
        RuntimeProfile, SessionTerminalEvent, StreamTerminalCause, StreamTerminalEvent,
        StreamTerminalReceiptEvent,
    },
    wire::{self, WireError},
};
use admission_turns::AdmissionTurns;

#[path = "actor_admission_turns.rs"]
mod admission_turns;
#[path = "actor_candidate_failure.rs"]
mod candidate_failure;
pub use candidate_failure::CandidateFailureReports;
#[path = "actor_warm.rs"]
mod warm;
pub use warm::WarmCandidateCounters;
#[path = "actor_freeze_timing.rs"]
mod freeze_timing;
#[cfg(test)]
pub(crate) use freeze_timing::FreezePartTotal;
pub use freeze_timing::RotationFreezeTimes;
use freeze_timing::{DataWay, FreezeEvent, FreezeOutcome, FreezeTiming, Step as FreezeStep};
pub(crate) use warm::{DataPath, WarmCandidate, WarmLink};
#[path = "actor_deadline_wake.rs"]
mod deadline_wake;
#[path = "actor_device_changes.rs"]
mod device_changes;
#[path = "actor_fleet_rotation.rs"]
mod fleet_rotation;
#[path = "actor_freeze_hold.rs"]
mod freeze_hold;
#[path = "actor_grant_digests.rs"]
mod grant_digests;
#[path = "actor_idle_identity.rs"]
mod idle_identity;
#[path = "actor_idle_park.rs"]
mod idle_park;
#[cfg(test)]
#[path = "actor_idle_park_tests.rs"]
mod idle_park_tests;

#[path = "actor_late_resets.rs"]
mod late_resets;
#[path = "actor_leaving.rs"]
mod leaving;
#[path = "actor_pause.rs"]
mod pause;
#[path = "actor_renewal_repeat.rs"]
mod renewal_repeat;
use freeze_hold::sleep_until_hold_deadline;
pub(crate) use freeze_hold::{ROTATION_FREEZE_ECHO_CODE, ROTATION_FREEZE_RETRY_AFTER_MS};
pub(crate) use leaving::DrainState;
pub use leaving::{ExitDrainProgress, ExitDrainReport, ExitsLetGo};

#[path = "actor_connector_rejected.rs"]
mod connector_rejected;
#[cfg(test)]
pub(crate) use connector_rejected::Captured as CapturedLog;

#[path = "actor_unary_exchange_state.rs"]
mod unary_exchange;
use unary_exchange::{UnaryConnector, UnaryConnectorEvent, UnaryEvent, UnaryExchange};

#[path = "actor_stream_admission_state.rs"]
mod stream_admission;
use stream_admission::{AdmissionEvent, StreamAdmission};

#[path = "actor_clean_close_state.rs"]
mod clean_close;
pub(crate) use clean_close::PeerAdmissionAtClose;
use clean_close::{CleanCloseEvent, CleanCloseFacts, CleanCloseRefresh};

#[cfg(feature = "test-hooks")]
#[path = "actor_shard_samples.rs"]
mod shard_samples;

#[path = "actor_session_state.rs"]
mod session_state;
use session_state::{FailClosedDeadline, LeaseEvent, LeaseMaintenance};

#[path = "actor_recovery_state.rs"]
mod recovery_state;
use recovery_state::{
    RecoveryEvent, RecoveryProgress, RecoveryRetry, UnattachedCandidate, UnattachedCandidateClock,
    unattached_candidate,
};

#[path = "actor_rotation_attempt_state.rs"]
mod rotation_attempt_state;
use rotation_attempt_state::{AbortEvent, AbortExchange, PeerPhasePins, RotationFences};

#[path = "actor_http_open.rs"]
mod reserved_open;
pub(crate) use reserved_open::{HttpDispatch, HttpOpening, HttpRoute};
use reserved_open::{ReclaimWindow, RenewedOffer, Reservations, WarmExits};

#[path = "actor_http_stream.rs"]
mod http_stream;
pub(crate) use http_stream::{
    FS_STREAM_OPERATION, HTTP_FORWARD_STREAM_OPERATION, HttpPeerReset, HttpRead,
    HttpStreamRegistration, StreamTeardownCause,
};
use http_stream::{
    HttpAdmission, HttpAdmissionWait, HttpMaintenance, HttpStreamState, HttpWrite, LegacyBlock,
    StreamWriteReply,
};

const AUTHORIZATION_LIFETIME: Duration = Duration::from_secs(5);
/// Reason recorded when a device answers with a challenge whose frozen
/// identity does not match the in-flight authorization.  It is outside the
/// narrower reasons mapped in `authorization_failure_code`, so it carries the
/// existing `AUTHORIZATION_INVALIDATED` code rather than adding a new one.
const CHALLENGE_MISMATCH_REASON: &str = "challenge mismatch";
/// How long after a stream's permission ran out the relay ends it, while Redis
/// is silent: a new permission may be on its way.
const PERMISSION_GRACE: Duration = Duration::from_millis(500);
/// Reason returned for a device authorization request whose stream reached a
/// terminal state while the request was outstanding.  The stream is already
/// terminal here, so this answer changes no relay stream state; it exists so
/// the connector learns the outcome of its own challenge immediately instead
/// of holding the stream — and its admission slot — until its independent
/// grant deadline expires.  It carries the existing `AUTHORIZATION_INVALIDATED`
/// code like every other reason outside `authorization_failure_code`.
/// The connector reads this exact reason: with it, a refused refresh waits
/// for the relay's terminal frame instead of resetting the stream.
/// A record stream the relay ended with its own clean FIN is not answered
/// with it while its refresh is still evaluated; see [`CleanCloseRefresh`].
const TERMINAL_STREAM_CHALLENGE_REASON: &str =
    tunnel_protocol::control::AUTHORIZATION_INVALIDATED_STREAM_CLOSED;
/// How long before its Redis lease expiry an owner stops relying on it.
///
/// Owner leases are stamped with this relay's wall clock and expired by the
/// Redis server clock, so up to [`MAX_CLUSTER_CLOCK_SKEW`] of the margin can
/// be consumed by skew alone (Opus review of #225, B2). The margin is
/// therefore derived from the one cluster skew bound plus 4 s: at the full
/// 5 s skew it still keeps at least 4 s of real safety for the relay's own
/// wall-clock guards, which are the ones that protect the data plane --
/// ticket issuance, data attachment and dispatch authorization.
///
/// The device-side owner fence is not such a guard. Its relative budget
/// (`remaining_ms`) bounds only the one-time `OWNER_FENCE` ->
/// `OWNER_FENCED` ownership handshake (`tunnel-protocol`'s
/// `owner_fencing`); ongoing dispatch freshness is the lease and
/// authorization contract these checks enforce.
///
/// [`MAX_CLUSTER_CLOCK_SKEW`]: tunnel_catalog::clock::MAX_CLUSTER_CLOCK_SKEW
pub(crate) const OWNER_LEASE_SAFETY_MARGIN: Duration =
    tunnel_catalog::clock::MAX_CLUSTER_CLOCK_SKEW.saturating_add(Duration::from_secs(4));
/// The relay maintenance tick, which renews owner leases.
pub(crate) const MAINTENANCE_TICK: Duration = Duration::from_millis(500);

/// Only the ticker can enqueue a policy tick. Keep its place in the
/// bounded command queue under load and skip intervals while the actor is
/// still processing the previous tick. A cancelled reservation has no effect.
async fn queue_maintenance_tick(tx: &mpsc::Sender<Command>, pending: &AtomicBool) -> bool {
    if pending.load(Ordering::Acquire) {
        return true;
    }
    let Ok(permit) = tx.reserve().await else {
        return false;
    };
    pending.store(true, Ordering::Release);
    permit.send(Command::Tick);
    true
}

mod caller_context;
mod completion;
mod dispatch;
mod echo;
mod handle;
mod inbound;
mod maintenance;
mod recovery;
mod rotation;
mod serve;
mod session;
mod status;
mod supervisor;
mod teardown;
mod ticket_header;

use self::completion::*;
pub(crate) use self::handle::*;
use self::maintenance::*;
pub(crate) use self::serve::*;
pub(crate) use self::session::*;
pub(crate) use self::supervisor::*;
use self::teardown::*;

pub use self::handle::RelayHandle;
pub use self::serve::{
    EmbeddedIngress, EmbeddedOptions, EmbeddedRequest, EmbeddedServeError,
    EmbeddedViewerCertificateError, ListenerSocketOptions, PeerListenerConfig, PublicListeners,
    Relay, RunningRelay,
};
pub use self::session::{RelayError, scheduled_rotations_preparing};

/// [`OWNER_LEASE_SAFETY_MARGIN`] as a wall-clock delta.
#[allow(clippy::cast_possible_wrap)]
const OWNER_LEASE_SAFETY_MARGIN_WALL: ChronoDuration =
    ChronoDuration::seconds(OWNER_LEASE_SAFETY_MARGIN.as_secs() as i64);
const _: () = assert!(
    OWNER_LEASE_SAFETY_MARGIN.as_secs()
        == tunnel_catalog::clock::MAX_CLUSTER_CLOCK_SKEW_SECONDS + 4
);
const MAX_ECHO_RESPONSE_EXTRA_BYTES: usize = 256;
const INITIAL_ATTACHMENT_PURPOSE: &str = "initial";
const CLEANUP_QUEUE_CAPACITY: usize = 64;
const CLEANUP_OPERATION_TIMEOUT: Duration = Duration::from_secs(2);
const CLEANUP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Owner tokens released at once by a direct (post-worker) release: about
/// 1024 tokens at 20 ms each against a remote Redis fit the 5 s shutdown
/// budget only when released concurrently (task row M6-C187).
const OWNER_RELEASE_CONCURRENCY: usize = 8;
/// Claims that the cleanup worker releases together.  When thousands of
/// devices come at once, many lose their session again, and each is refused
/// `OWNER_BUSY` until its claim is gone.  One after the other they waited for
/// it until the lease ended (M6-C927).
const RELEASED_TOGETHER: usize = CLEANUP_QUEUE_CAPACITY;
const RUNNING_RELAY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
/// How many ended sockets the actor looks at before its other work.
const TERMINAL_CLEANUP_BATCH: usize = 64;

/// The most sockets and streams that may be admitted or asked for at once,
/// ended ones included until the actor has heard of them.  Each has a
/// [`CleanupPlace`] in the actor's queue from before it is asked for, so
/// nothing waits outside this bound, and an event always finds its place.
///
/// A session has one control socket, at most three data sockets, and
/// `max_streams_per_device` streams, whoever admits them: a caller here, a
/// public address or another relay.  Tasks can outlast their stream or session
/// for a moment, so there is room for twice the streams and four sockets, and
/// for the calls that have yet to be answered.  Past it a new one is refused.
/// Only an event in the queue takes memory: 104 bytes and the text of its
/// identifiers, which its guard had already.
fn terminal_cleanup_capacity(limits: &crate::config::RelayLimits) -> usize {
    limits
        .max_devices
        .saturating_mul(
            limits
                .max_streams_per_device
                .saturating_mul(2)
                .saturating_add(4),
        )
        .saturating_add(limits.max_pending_operations)
        .clamp(TERMINAL_CLEANUP_BATCH, tokio::sync::Semaphore::MAX_PERMITS)
}
const MAX_ROTATION_DEADLINE_EVENTS: usize = 8;
const MAX_SESSION_TERMINAL_EVENTS: usize = 16;
/// Bound on retained owner-unregister tombstones.  Each entry is four small
/// identifiers plus two integers, so the ring is fixed-size regardless of how
/// many devices, sessions or carriers churn through the relay.
const MAX_OWNER_UNREGISTER_EVENTS: usize = 32;
const MAX_STREAM_TERMINAL_EVENTS: usize = 32;
const MAX_STREAM_TERMINAL_RECEIPT_EVENTS: usize = 32;
const OWNER_FORGET_FAILURE_TIMEOUT: Duration = Duration::from_secs(5);
// Terminal stream state is retained until the connector proves its final
// cursors with STREAM_FORGET.  A failed/closed writer cannot deliver that
// proof, so bound the retained table without evicting an identity that could
// still arrive late.  The active stream ceiling is separately enforced
// below, making this an explicit total-entry bound of at most 2 * N.
const RETAINED_ECHO_STREAM_FACTOR: usize = 2;
/// Places of an exit that has not agreed on more.
const STANDARD_STREAMS_PER_EXIT: usize = 64;
const AUTHORITY_UNAVAILABLE: &str = "AUTHORITY_UNAVAILABLE";
/// Typed session close reason when this relay surrenders the device ownership
/// it holds because its own served peer key is no longer approved by its own
/// signed membership record (task row M7-C181). The name matches the QUIC
/// close reason (`local identity retired`) its outbound peer connections use
/// for the same event.
pub(crate) const LOCAL_IDENTITY_RETIRED: &str = "LOCAL_IDENTITY_RETIRED";
/// Typed session close reason when this relay surrenders the device ownership
/// it holds because its signed membership no longer includes it: a fresh
/// checkpoint omits this node, or its record has stayed below the
/// checkpoint's minimum version past the publish-race bound (M7-C182).
pub(crate) const LOCAL_MEMBERSHIP_WITHDRAWN: &str = "LOCAL_MEMBERSHIP_WITHDRAWN";
/// Typed session close reason when this relay surrenders the device ownership
/// it holds because its membership has stayed unready, with the catalog
/// reachable, past the prolonged-unready bound (M7-C184).
pub(crate) const MEMBERSHIP_UNREADY_PROLONGED: &str = "MEMBERSHIP_UNREADY_PROLONGED";

/// The typed session close reason for one ownership surrender cause.
pub(crate) const fn surrender_close_reason(
    cause: crate::membership_runtime::OwnershipSurrenderCause,
) -> &'static str {
    use crate::membership_runtime::OwnershipSurrenderCause as Cause;
    match cause {
        Cause::OwnKeyRetired => LOCAL_IDENTITY_RETIRED,
        Cause::NodeRemoved | Cause::LocalRecordBelowMinimum => LOCAL_MEMBERSHIP_WITHDRAWN,
        Cause::ProlongedUnready => MEMBERSHIP_UNREADY_PROLONGED,
    }
}

pub use tunnel_cluster_runtime::ownership_surrender::OwnershipSurrenderCheck;
/// Typed session close reason when the **device's own control socket closed**.
///
/// Named rather than spelled inline because it is one of the two teardowns
/// that mean "the device went away": `close_session` matches on it to publish
/// [`StreamTeardownCause::DeviceGone`], and an ingress may report a backend
/// that went away only for those. Every other reason reaching `close_session`
/// — shutdown, an authority outage, an owner fence, a rotation or recovery
/// failure, a device framing fault — publishes nothing.
const CONTROL_CLOSED_REASON: &str = "CONTROL_CLOSED";
/// Typed session close reason when a frame could not be put on the device's
/// data carrier.
///
/// Named for the same reason as `CONTROL_CLOSED_REASON` and used with more
/// care, because **this string does not by itself mean the device went away**.
/// `queue_data` used to return the same failure for two unrelated events: the
/// session's own queue budget refused the bytes, which is the *relay*
/// declining to buffer more while the device is perfectly healthy; and the
/// carrier's receiver is gone, which is the device's data socket having
/// ended. Since M4-37 it says which (`QueueRefusal`), and the flow-control
/// sites close with this reason only for `QueueRefusal::Closed`; a
/// backpressure refusal closes as `FLOW_CONTROL_UNDELIVERABLE`. Only the
/// second event is a backend that went away, and `close_session`
/// separates them by asking the sender directly rather than by reading this
/// string. See M4-35.
const REVERSE_CHANNEL_UNAVAILABLE_REASON: &str = "REVERSE_CHANNEL_UNAVAILABLE";

/// Whether an echo record has to wait for slots in a live data writer.  One
/// that is closed, or could never hold the record, refuses it as before.
fn echo_waits_for_writer(writer: &mpsc::Sender<DataOutbound>, record_len: usize) -> bool {
    let slots = record_len.div_ceil(tunnel_protocol::MAX_PAYLOAD_LEN);
    !writer.is_closed() && writer.capacity() < slots && slots <= writer.max_capacity()
}
/// Typed session close reason when a relay flow-control frame (`ACK`,
/// `WINDOW_UPDATE`, or the `RESET` answering a connector `RESET`) cannot enter
/// a **live** data carrier's queue even from the reserved capacity: the relay's
/// own backpressure, not a lost device.  Distinct from
/// `REVERSE_CHANNEL_UNAVAILABLE`, which at those sites now means only that the
/// carrier's receiver is gone (task row M4-37).
const FLOW_CONTROL_UNDELIVERABLE: &str = "FLOW_CONTROL_UNDELIVERABLE";
/// Typed session close reason when a CANCEL for a pending operation cannot
/// enter the bounded control queue.  docs/protocol.md: failure to deliver a
/// cancellation fences the session (EC-038).
const CANCEL_UNDELIVERABLE: &str = "CANCEL_UNDELIVERABLE";
/// Typed session close reason when the pure rotation machine has claimed its
/// bounded connection-ID history.  Identifiers are never reused within a
/// session, so the connector must establish a fresh session/epoch.
const CONNECTION_HISTORY_EXHAUSTED: &str = "CONNECTION_HISTORY_EXHAUSTED";

/// Upper bound on sessions whose maintenance authority work (owner renewal
/// and device identity re-check) is in flight at once.  Each 500 ms epoch
/// contributes due work and a bounded round-robin recheck backlog; result
/// callbacks refill this cap immediately without rescanning the session map.
/// Renewals that are due are dispatched before identity re-checks, oldest
/// lease first, while the cursor advances only when a recheck is dispatched.
///
/// After a gap in Redis every lease that fell due is in line, and how soon the
/// last is renewed says how soon a second gap may come. Renewals go 32 in a
/// script, so these are eight scripts at once.
const MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT: usize = 256;

/// Once no renewal is in line, identity re-checks use this much of the window.
/// They are reads that can wait, and must not crowd out joins and calls.
const MAX_RECHECKS_IN_FLIGHT: usize = 64;

/// Nothing has been claimed for such a device, so it finds no owner in its way
/// when it comes back.
const DEVICE_LEFT: RelayError = RelayError::Overloaded("the device left while it waited");

/// A device's turn to be admitted, or an error if it leaves or the relay stops
/// before that. A relay that stops claims no owner for those still in line.
async fn admission_turn<T>(
    turns: Arc<AdmissionTurns>,
    response: &mut oneshot::Sender<T>,
    shutdown: &CancellationToken,
) -> Result<admission_turns::Turn, RelayError> {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => Err(RelayError::Shutdown),
        () = response.closed() => Err(DEVICE_LEFT),
        turn = turns.take() => Ok(turn),
    }
}

/// Why the actor stopped running.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StopCause {
    /// A `Shutdown` command, the relay-wide shutdown token, or a direct
    /// close.
    Requested,
    /// Every command sender is gone.
    CommandChannelClosed,
    /// A background task panicked.
    BackgroundPanic,
    /// The terminal cleanup queue overflowed: a terminal transport event
    /// could not be delivered, so no session's state can be trusted.
    CleanupOverflow,
}

impl StopCause {
    fn label(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::CommandChannelClosed => "command_channel_closed",
            Self::BackgroundPanic => "background_panic",
            Self::CleanupOverflow => "cleanup_overflow",
        }
    }
}

/// The relay actor's lifecycle.  It only moves forward, and the cause that
/// stopped it is kept to the end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ActorLifecycle {
    /// Serving commands.
    Running,
    /// Leaving the command loop; `close_all` has not begun.
    Stopping(StopCause),
    /// `close_all` is closing every session and releasing owner claims.
    Closing(StopCause),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LifecycleEvent {
    Stop(StopCause),
    Close,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IllegalLifecycleTransition {
    from: ActorLifecycle,
    event: LifecycleEvent,
}

impl ActorLifecycle {
    fn on_event(self, event: LifecycleEvent) -> Result<Self, IllegalLifecycleTransition> {
        match (self, event) {
            (Self::Running, LifecycleEvent::Stop(cause)) => Ok(Self::Stopping(cause)),
            (Self::Stopping(cause), LifecycleEvent::Close) => Ok(Self::Closing(cause)),
            (from, event) => Err(IllegalLifecycleTransition { from, event }),
        }
    }

    fn is_running(self) -> bool {
        self == Self::Running
    }
}

/// The dispatcher of the owner cleanup worker the actor holds, if it still
/// holds one.  A free function so a caller can keep borrowing other fields.
fn owner_cleanup_dispatcher(cleanup: &Option<CleanupWorker>) -> Option<&CleanupDispatcher> {
    cleanup
        .as_ref()
        .and_then(|worker| worker.dispatcher.as_ref())
}

const TICKET_CHECK_PAUSE: Duration = Duration::from_millis(100);

struct RelayActor {
    // Fixed for the actor's lifetime. Cluster owner fencing is independent.
    local_tickets: bool,
    options: RelayOptions,
    catalog: SharedCatalog,
    command_tx: mpsc::Sender<Command>,
    rx: mpsc::Receiver<Command>,
    terminal_cleanup_rx: mpsc::Receiver<TerminalCleanup>,
    terminal_cleanup_overflowed: Arc<AtomicBool>,
    /// Sessions that a planned stop has closed and whose sockets still write
    /// what was queued. Dropping an entry ends that.
    draining: Vec<SessionEnd>,
    /// A fault anywhere in this relay. Whoever stops the relay because of one
    /// cancels this before the shared token, which looks the same for every
    /// stop. It ends `draining` too.
    fault: CancellationToken,
    terminal_cleanup_notify: Arc<Notify>,
    /// Boxed: a session takes about 3 KiB, and the table keeps up to twice as
    /// many places as it has entries and copies them all when it grows.
    sessions: IssuedMap<DeviceScope, Box<DeviceSession>>,
    /// Exact active-session counts keyed by tenant and device owner user.
    /// This is actor-owned admission state; it avoids scanning `sessions` for
    /// every registration while preserving the existing per-user limit.
    active_sessions_by_user: HashMap<UserSessionScope, usize>,
    /// M7-C160: each tenant's budget of `connector rejected` lines.
    connector_rejected_tenants: connector_rejected::TenantRejectedLogs,
    /// Registrations that have already resolved a catalog tenant and are
    /// being admitted through the peer path.
    registering: IssuedSet<DeviceScope>,
    /// Local TLS registration starts with only a device role and SPKI.  The
    /// tenant is learned from the catalog asynchronously, so this bounded
    /// pre-resolution set is keyed by the complete observed credential rather
    /// than collapsing distinct tenant/device pairs onto a UUID.
    pending_registering: BTreeSet<PendingRegistrationKey>,
    tickets: HashMap<String, Ticket>,
    /// Owner-originated STREAM_FORGETs waiting for bounded control-queue
    /// capacity. The complete SessionKey fences a retry from a successor
    /// owner, and the per-session map is bounded by the retained stream table.
    owner_forgets: IssuedMap<SessionKey, BTreeMap<u64, PendingOwnerForget>>,
    /// M3-16: consumers whose authorization this owner re-checks so it can
    /// end their protocol sessions on the device when it is revoked, by
    /// device session and then by `(service, principal)`.  Bounded per
    /// session by [`MAX_PRINCIPAL_WATCHES_PER_SESSION`].
    principal_watches: IssuedMap<SessionKey, BTreeMap<(Uuid, Uuid), PrincipalWatch>>,
    /// Monotonic actor lifetime count of application records accepted for
    /// outbound data dispatch.  It intentionally survives session cleanup;
    /// control frames and replay bookkeeping are not counted.
    lifetime_application_dispatches: u64,
    /// Monotonic count of authoritative duplicate-control/owner-busy
    /// rejections.  This is deliberately global and payload-free so bounded
    /// diagnostics can prove a real conflict without retaining identities.
    control_registration_conflicts: u64,
    /// The last session scope whose identity re-check was started by the
    /// bounded maintenance tick; the next tick resumes after it so identity
    /// re-checks rotate fairly when sessions exceed the per-tick bound.
    maintenance_cursor: Option<DeviceScope>,
    /// Whether the relay stood still between two ticks.
    pause_watch: pause::PauseWatch,
    /// Whether any known device changed (M6-C900).
    device_watch: device_changes::DeviceWatch,
    /// Exact keys waiting for a maintenance round.  The entry set is bounded
    /// by the configured session ceiling and contains no payload or authority
    /// strings; those are cloned only at dispatch time.
    maintenance_backlog: MaintenanceBacklog,
    /// Authority rounds occupying the global 64-slot maintenance budget.  It
    /// includes a round whose session was closed or replaced before its stale
    /// result arrives, so the hard cap cannot be exceeded during churn.
    maintenance_in_flight: usize,
    held_checks: idle_identity::HeldChecks,
    /// [`renewal_repeat::REPEATS_IN_FLIGHT`] turns.
    renewal_repeat_turns: Arc<tokio::sync::Semaphore>,
    /// The line of devices that wait to ask Redis.
    admission_turns: Arc<AdmissionTurns>,
    /// Bounded relay-local latches for rotation deadlines that caused a
    /// fail-closed session removal.  These survive owner/session cleanup so a
    /// diagnostic reader cannot confuse an absent session with an unobserved
    /// deadline, while the bounded FIFO keeps retention independent of load.
    rotation_deadline_events: VecDeque<RotationDeadlineEvent>,
    /// Bounded relay-local latches captured immediately before fail-closed
    /// session removal. These are diagnostics-only and never keep a session
    /// alive or change the close decision.
    owner_unregister_events: VecDeque<OwnerUnregisterEvent>,
    session_terminal_events: VecDeque<SessionTerminalEvent>,
    /// Bounded stream terminal latches captured at the actual first terminal
    /// transition. They survive STREAM_FORGET/session removal so a snapshot
    /// can prove the transition without treating generic session shutdown as
    /// stream expiry.
    stream_terminal_events: VecDeque<StreamTerminalEvent>,
    /// Bounded receipts for the actual connector FIN/RESET cursor. These are
    /// separate from the immutable first-terminal latches above because a
    /// connector terminal frame may arrive after the logical stream's first
    /// terminal transition, and a fast STREAM_FORGET could otherwise remove
    /// the only live evidence of that receipt.
    stream_terminal_receipt_events: VecDeque<StreamTerminalReceiptEvent>,
    consumer_chunk_reads: Arc<AtomicU64>,
    consumer_write_diagnostics: ConsumerWriteDiagnostics,
    peer_transport_diagnostics: PeerTransportDiagnostics,
    peer_consumer_diagnostics: PeerConsumerDiagnostics,
    peer_fault_diagnostics: PeerFaultDiagnostics,
    http_forward_diagnostics: HttpForwardDiagnostics,
    http_owner_records: OwnerRecords,
    /// Digests of the grants that calls came with last.
    grant_digests: grant_digests::GrantDigests,
    /// What may still be promised to HTTP streams above the ordinary window.
    wide_credit: http_stream::WideCredit,
    http_maintenance: HttpMaintenance,
    due_readers: http_stream::DueReaders,
    /// The owner cleanup worker and its dispatcher, as one value: present
    /// until `close_all` takes the worker to shut it down, absent after.
    cleanup: Option<CleanupWorker>,
    /// Owner cleanup the worker's bounded queue had no room for, offered back
    /// to it as room frees up and released by `close_all` at shutdown (task
    /// rows M6-C185 and M6-C186).  This is the keeping half, shared with the
    /// dispatcher; the draining half is in `cleanup_state`.
    owner_backlog: OwnerBacklog,
    /// Signalled when something is kept and after each worker release while
    /// something is kept.
    owner_backlog_notify: Arc<Notify>,
    /// Owner-claim guards in transit to this actor (task row M6-C170) and
    /// the owner backlog's draining half, inherited by the supervisor when
    /// this actor is dropped (task row M6-C187).
    cleanup_state: ActorCleanupBequest,
    background_tasks: JoinSet<()>,
    /// Published to every [`RelayHandle`]: a background task panicked or
    /// could not be joined, or the cleanup worker failed to shut down.
    background_failure: Arc<AtomicBool>,
    /// Published to every [`RelayHandle`] at the end of `close_all`: no
    /// owner or claim release was abandoned, refused or left unjoined, so
    /// this relay may announce its departure (task row E1-33).  An owner
    /// cleanup worker that leaves an error or timeout unsettled marks the
    /// shutdown as failed before this flag can be set.
    owner_release_complete: Arc<AtomicBool>,
    /// Set while the maintenance ticker's one coalesced Tick is queued or
    /// being handled. The actor clears it after the command's maintenance
    /// work, so a slow tick does not accumulate catch-up ticks.
    maintenance_tick_pending: Arc<AtomicBool>,
    /// Changed only by [`RelayActor::lifecycle_event`].
    lifecycle: ActorLifecycle,
    /// Set once this relay lets its exits go before a planned stop.
    leaving: Option<leaving::Leaving>,
    /// The admission fence is visible before the queued drain command.
    drain: Arc<DrainState>,
    /// New OPENs held across a data-rotation freeze (task row M3-15).
    freeze_hold: freeze_hold::FreezeHold,
    /// Rotation attempt deadlines polled when they pass, not at the next
    /// maintenance tick; see [`deadline_wake`].
    deadline_wakes: deadline_wake::DeadlineWakes,
    /// Temporary, paced refill of scheduled rotation slots released before
    /// the next 500 ms policy tick. The backlog is replaced on each tick.
    scheduled_rotation_refill: fleet_rotation::ScheduledRotationRefill,
    /// Bounded initial phase assignments for the default production rotation
    /// policy. The allocator uses six sparse slots and never scans sessions.
    rotation_phase_allocator: fleet_rotation::InitialRotationPhaseAllocator,
    /// E1-34: whether this relay's own device data route admits a rotation
    /// candidate.  `None` (no peer runtime) is always ready.
    candidate_attach_readiness: watch::Sender<Option<CandidateAttachReadiness>>,
    /// This process's view of its node's boot fence (task row M6-C40).
    /// While fenced, the actor ends every session, refuses registrations
    /// and claims nothing.
    node_fence: Arc<crate::node_fence::NodeFence>,
    /// E1-34: sessions whose due scheduled rotation the policy timer held
    /// back at least once, counted once for each such episode.
    scheduled_rotations_deferred: u64,
    /// E1-41/E1-51: what became of the `ROTATE_CANDIDATE_FAILED` reports
    /// received on sessions that negotiated them.
    candidate_failure_reports: CandidateFailureReports,
    /// Permits and counters for warming rotation candidates.
    warm_fleet: warm::WarmFleet,
    /// Time spent in each part of the rotation freezes that have ended.
    freeze_times: RotationFreezeTimes,
    /// Sessions visited by [`RelayActor::rotations_preparing`], so a test
    /// can show the count is taken once a tick and not once a due session.
    #[cfg(test)]
    preparing_scan_sessions: usize,
    actor_load: Arc<ActorLoad>,
    /// Test hook (task row M6-C214): block this long after a unary
    /// challenge's dispatch deadline is fixed, so a test can make the
    /// deadline pass between the checks and the send.
    #[cfg(test)]
    dispatch_race_delay: Option<Duration>,
}

impl RelayActor {
    /// A relay may be configured with the 256-stream profile, but only a
    /// session that negotiated both HTTP-opening capabilities receives the
    /// larger active/retained admission bound. Legacy and forwarded ordinary
    /// sessions therefore keep the historical 64-stream ceiling and do not
    /// inherit larger per-session tables merely because the process serves a
    /// busy exit.
    fn stream_limit_for_session(
        configured: usize,
        session: &DeviceSession,
        dedicated_http: bool,
    ) -> usize {
        if dedicated_http && session.http_openings.large_profile() {
            configured.min(crate::HTTP_OPEN_SMALL_256_STREAMS)
        } else {
            configured.min(STANDARD_STREAMS_PER_EXIT)
        }
    }

    fn encode_control_for_session(
        session: &DeviceSession,
        message: &ControlMessage,
    ) -> Result<String, tunnel_protocol::ControlError> {
        wire::encode_control_message_with_roster_limit(message, session.max_roster_entries)
    }

    fn encode_rotation_control(
        rotation: &RotationRuntime,
        message: &ControlMessage,
    ) -> Result<String, tunnel_protocol::ControlError> {
        wire::encode_control_message_with_roster_limit(message, rotation.max_roster_entries)
    }

    async fn run(mut self) {
        // Keep waiters registered across ordinary commands. Otherwise every
        // frame would remove and reinsert three waiters, including one on the
        // cancellation token shared by the whole relay. Only a consumed
        // notification needs rearming. The shutdown signal is terminal.
        let cleanup = self.terminal_cleanup_notify.clone();
        let backlog = self.owner_backlog_notify.clone();
        let cleanup_ready = cleanup.notified();
        let backlog_ready = backlog.notified();
        let shutdown_requested = self.options.shutdown.clone().cancelled_owned();
        tokio::pin!(cleanup_ready, backlog_ready, shutdown_requested);
        // How many other events go before the next batch of cleanups.  After a
        // full batch it is as many: ended sockets come first, and still at most
        // one batch goes before a command, and one more for every 64 commands
        // that were there before it.
        let mut others = 0_usize;
        loop {
            others = others.saturating_sub(1);
            tokio::select! {
                biased;
                _ = &mut cleanup_ready, if others == 0 => {
                    cleanup_ready.set(cleanup.notified());
                    if self.terminal_cleanup_overflowed.load(Ordering::Acquire) {
                        self.stop(StopCause::CleanupOverflow);
                    } else if self.drain_terminal_cleanup().await {
                        others = TERMINAL_CLEANUP_BATCH + 1;
                    }
                }
                _ = &mut shutdown_requested => {
                    self.stop(StopCause::Requested);
                }
                () = &mut backlog_ready => {
                    backlog_ready.set(backlog.notified());
                    self.offer_owner_backlog();
                }
                background = self.background_tasks.join_next(), if !self.background_tasks.is_empty() => {
                    match background {
                        Some(Ok(())) => {}
                        Some(Err(error)) => {
                            tracing::error!(
                                panic = error.is_panic(),
                                cancelled = error.is_cancelled(),
                                "relay background task terminated unexpectedly"
                            );
                            if error.is_panic() {
                                // JoinSet completion is the wakeup path for a
                                // task that panics while the actor is idle.
                                // Marking shutdown here propagates through the
                                // actor supervisor without waiting for a new
                                // customer command.
                                self.options.shutdown.cancel();
                                self.background_failure.store(true, Ordering::Release);
                                self.stop(StopCause::BackgroundPanic);
                            }
                        }
                        None => {}
                    }
                }
                () = sleep_until_hold_deadline(self.http_maintenance.status_wakes.next_deadline()),
                    if !self.http_maintenance.status_wakes.is_empty() =>
                {
                    self.service_http_status_wakes(tokio::time::Instant::now());
                }
                () = fleet_rotation::sleep_until_refill_deadline(
                    self.scheduled_rotation_refill.next_deadline()
                ),
                    if self.scheduled_rotation_refill.next_deadline().is_some() =>
                {
                    self.refill_scheduled_rotations().await;
                }
                // A continuously nonempty command queue cannot starve the
                // pacing step or the final cuts of an opted-in departure.
                () = sleep_until_hold_deadline(leaving::next_step(&self.leaving)), if self.leaving.is_some() => {
                    self.let_exits_go(tokio::time::Instant::now()).await;
                    self.service_held_opens(tokio::time::Instant::now());
                }
                command = self.rx.recv() => {
                    let Some(command) = command else {
                        self.stop(StopCause::CommandChannelClosed);
                        break;
                    };
                    let shutdown = matches!(command, Command::Shutdown(_));
                    let maintenance_tick = matches!(&command, Command::Tick);
                    let scope = command.http_maintenance_scope();
                    let started = Instant::now();
                    self.handle(command).await;
                    if !shutdown {
                        self.after_command_http_maintenance(scope).await;
                        // A command can end a freeze, end a session or pass a
                        // hold deadline; settle held OPENs against it.
                        self.service_held_opens(tokio::time::Instant::now());
                    }
                    if maintenance_tick {
                        self.maintenance_tick_pending.store(false, Ordering::Release);
                    }
                    self.actor_load.record(started.elapsed());
                    if shutdown || !self.lifecycle.is_running() {
                        break;
                    }
                }
                () = sleep_until_hold_deadline(self.freeze_hold.next_deadline()),
                    if !self.freeze_hold.is_empty() =>
                {
                    self.service_held_opens(tokio::time::Instant::now());
                }
                () = sleep_until_hold_deadline(self.deadline_wakes.next_deadline()),
                    if !self.deadline_wakes.is_empty() =>
                {
                    self.service_deadline_wakes(tokio::time::Instant::now(), monotonic_millis())
                        .await;
                }
                // Nothing else is ready.  It yields, so that whoever would
                // send a command can run too.
                () = tokio::task::yield_now(), if others > 0 => {
                    others = 0;
                }
            }
            if !self.lifecycle.is_running() {
                break;
            }
            // Owner tokens a burst of closes left kept go back to the cleanup
            // worker as its queue frees up (task row M6-C186).  The actor
            // wakes at least every maintenance tick.
            self.offer_owner_backlog();
        }
        self.close_all().await;
    }

    /// The relay is closing because it was asked to, and no fault showed up
    /// meanwhile that its loop had not come to yet.
    fn stops_as_planned(&self) -> bool {
        self.lifecycle == ActorLifecycle::Closing(StopCause::Requested) && !self.has_met_a_fault()
    }

    fn has_met_a_fault(&self) -> bool {
        self.fault.is_cancelled()
            || self.terminal_cleanup_overflowed.load(Ordering::Acquire)
            || self.background_failure.load(Ordering::Acquire)
    }

    /// A stop that began as planned may meet a fault later. What the closed
    /// sessions still have queued is not to be trusted then either.
    fn end_draining_at_fault(&self) {
        if !self.stops_as_planned() {
            self.fault.cancel();
        }
    }

    /// The only place the actor's lifecycle changes.
    fn lifecycle_event(
        &mut self,
        event: LifecycleEvent,
    ) -> Result<ActorLifecycle, IllegalLifecycleTransition> {
        self.lifecycle = self.lifecycle.on_event(event)?;
        Ok(self.lifecycle)
    }

    /// Stop running for `cause`.  The first cause recorded is the one kept:
    /// an actor that is already stopping or closing refuses a second.
    fn stop(&mut self, cause: StopCause) {
        let _ = self.lifecycle_event(LifecycleEvent::Stop(cause));
    }

    /// The owner cleanup dispatcher, while the worker is still held.
    #[cfg(test)]
    fn owner_cleanup_dispatcher(&self) -> Option<CleanupDispatcher> {
        owner_cleanup_dispatcher(&self.cleanup).cloned()
    }

    /// Hand kept owner tokens to the cleanup worker, oldest first, while its
    /// bounded queue has room.  Never waits.
    fn offer_owner_backlog(&mut self) {
        if self.owner_backlog.is_empty() {
            return;
        }
        if let Some(dispatcher) = owner_cleanup_dispatcher(&self.cleanup) {
            let backlog = &mut self.cleanup_state.backlog;
            while dispatcher.enqueue_if_room(|| backlog.pop_front()) {}
        }
    }

    fn spawn_background<F>(&mut self, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.background_tasks.spawn(task);
    }

    async fn shutdown_background_tasks(
        &mut self,
        graceful_deadline: tokio::time::Instant,
        abort_deadline: tokio::time::Instant,
    ) -> bool {
        let mut joined = true;
        while !self.background_tasks.is_empty() {
            match tokio::time::timeout_at(graceful_deadline, self.background_tasks.join_next())
                .await
            {
                Ok(Some(Ok(()))) => {}
                Ok(Some(Err(error))) => {
                    tracing::warn!(
                        panic = error.is_panic(),
                        cancelled = error.is_cancelled(),
                        "relay background task failed during shutdown"
                    );
                    if error.is_panic() {
                        self.background_failure.store(true, Ordering::Release);
                        self.end_draining_at_fault();
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    joined = false;
                    self.background_tasks.abort_all();
                    // Reserve the remainder of the one relay deadline for an
                    // actual abort/join.  A task that still cannot be joined
                    // is reported as a shutdown failure; its JoinSet is
                    // dropped only after owner guards have been given this
                    // bounded chance to enqueue cleanup.
                    if tokio::time::timeout_at(abort_deadline, self.background_tasks.shutdown())
                        .await
                        .is_ok()
                    {
                        joined = true;
                    }
                    break;
                }
            }
        }
        if !joined {
            self.background_failure.store(true, Ordering::Release);
            self.end_draining_at_fault();
        }
        joined
    }

    /// Whether there may be more.
    async fn drain_terminal_cleanup(&mut self) -> bool {
        for _ in 0..TERMINAL_CLEANUP_BATCH {
            if self.terminal_cleanup_overflowed.load(Ordering::Acquire) {
                self.stop(StopCause::CleanupOverflow);
                return false;
            }
            let Ok(cleanup) = self.terminal_cleanup_rx.try_recv() else {
                return false;
            };
            self.handle_terminal_cleanup(cleanup).await;
            // The cleanup lane runs outside the command hook. A refused
            // CANCEL must fence this session before another admission, even
            // if no ordinary command or tick follows the dropped handler.
            self.refresh_http_session_state(HttpMaintenanceScope::None)
                .await;
            if !self.lifecycle.is_running() {
                return false;
            }
        }
        // The notification was for all of them.
        self.terminal_cleanup_notify.notify_one();
        true
    }

    async fn handle_terminal_cleanup(&mut self, cleanup: TerminalCleanup) {
        match cleanup {
            TerminalCleanup::Control(key) => self.disconnect_control(key).await,
            TerminalCleanup::Data(carrier) => self.disconnect_data(carrier).await,
            TerminalCleanup::EchoStream {
                key,
                stream_id,
                operation_id,
                cause,
                peer_admission,
            } => {
                let _ = self.close_echo_stream_from(
                    &key,
                    stream_id,
                    &operation_id,
                    cause,
                    peer_admission,
                );
            }
        }
    }

    async fn handle(&mut self, command: Command) {
        match command {
            Command::RegisterControl {
                identity,
                hello,
                response,
            } => {
                if self.refuse_registration_when_node_fenced() {
                    let _ = response.send(Err(RelayError::Catalog(
                        crate::node_fence::NODE_FENCED_REFUSAL.to_owned(),
                    )));
                } else {
                    self.begin_register_control(*identity, *hello, response);
                }
            }
            Command::RegisterResolved {
                device_id,
                tenant_id,
                spki,
                hello,
                data_connection_id,
                response,
                mut owner_cleanup,
                result,
            } => {
                let owner_cleanup = self.cleanup_state.claims.take(&mut owner_cleanup);
                self.finish_register_control(
                    RegistrationTarget {
                        device_id,
                        tenant_id,
                        spki,
                    },
                    *hello,
                    data_connection_id,
                    response,
                    owner_cleanup,
                    *result,
                )
                .await;
            }
            Command::RegisterForwardedControl {
                device,
                spki,
                hello,
                response,
            } => {
                if self.refuse_registration_when_node_fenced() {
                    let _ = response.send(Err(RelayError::Catalog(
                        crate::node_fence::NODE_FENCED_REFUSAL.to_owned(),
                    )));
                } else {
                    self.begin_register_forwarded_control(*device, spki, *hello, response);
                }
            }
            Command::AttachData {
                identity,
                ticket,
                path,
                response,
            } => {
                let refused = self.begin_attach_data(*identity, ticket, path, response);
                self.end_session_left_without_data(refused).await;
            }
            Command::AttachResolved {
                spki,
                ticket,
                path,
                response,
                result,
            } => {
                let refused = Ticket::clone(&ticket);
                if !self
                    .finish_attach_data(spki, *ticket, path, response, *result)
                    .await
                {
                    self.end_session_left_without_data(Some(refused)).await;
                }
            }
            Command::AttachForwardedData {
                device,
                spki,
                ticket,
                response,
            } => {
                let refused = self.begin_attach_forwarded_data(*device, spki, ticket, response);
                self.end_session_left_without_data(refused).await;
            }
            Command::CatalogTicketResolved {
                key,
                attempt,
                result,
            } => {
                self.finish_catalog_ticket(&key, &attempt, *result).await;
            }
            Command::InboundControl { key, message } => self.inbound_control(key, *message).await,
            Command::InboundData { carrier, prepared } => {
                self.inbound_frames(&carrier, [prepared]).await;
            }
            Command::InboundFrames { carrier, frames } => {
                self.inbound_frames(&carrier, frames).await;
            }
            Command::PollWriterBarrier(carrier) => {
                self.writer_barrier_wake_at(&carrier, monotonic_millis())
                    .await
            }
            Command::WarmReady(carrier) => self.warm_ready(&carrier),
            Command::DisconnectControl(key) => self.disconnect_control(key).await,
            Command::DisconnectData(carrier) => self.disconnect_data(carrier).await,
            Command::DispatchEcho {
                consumer,
                device_id,
                service_id,
                grant,
                consumer_expires_at,
                body,
                response,
            } => {
                self.dispatch_echo(DispatchRequest {
                    consumer,
                    device_id,
                    service_id,
                    grant: *grant,
                    body,
                    consumer_expires_at,
                    response,
                })
                .await;
            }
            Command::Tick => {
                self.check_principal_watches();
                self.tick().await;
            }
            #[cfg(test)]
            Command::TestMutate(mutate) => mutate(self),
            Command::WatchPrincipalSessions {
                key,
                consumer,
                service_id,
                tenant_id,
            } => self.watch_principal(key, consumer, service_id, tenant_id),
            Command::PrincipalWatchChecked {
                key,
                service_id,
                principal_id,
                authorized,
            } => self.finish_principal_watch(&key, service_id, principal_id, authorized),
            Command::RetryRecovery { key } => self.handle_recovery_retry(key).await,
            Command::ChallengeAuthorized {
                key,
                challenge,
                result,
            } => {
                self.finish_device_challenge(key, *challenge, *result);
            }
            Command::MaintenanceResult {
                key,
                renewed,
                identity,
            } => {
                self.finish_maintenance_round(key, renewed, identity.map(|read| *read))
                    .await;
            }
            Command::DeviceChanges { asked, answer } => {
                self.finish_device_changes(asked, *answer);
            }
            Command::HeldDevicesRead { group, read } => {
                self.finish_held_devices_read(group, *read).await;
            }
            Command::OwnerWriteReconciled { key, read } => {
                self.finish_owner_write_reconciliation(key, *read).await;
            }
            Command::OpenEchoStream {
                consumer,
                device_id,
                service_id,
                context,
                consumer_expires_at,
                request_id,
                response,
            } => {
                if response.is_closed() {
                    return;
                }
                self.open_echo_stream_with_request_id(
                    consumer,
                    device_id,
                    service_id,
                    *context,
                    consumer_expires_at,
                    request_id,
                    response,
                );
            }
            Command::WriteEchoStream {
                target,
                body,
                response,
            } => {
                self.write_echo_stream_inner(target, body, response);
            }
            Command::CloseEchoStream {
                key,
                stream_id,
                operation_id,
                cause,
                peer_admission,
                response,
            } => {
                let closed = self.close_echo_stream_from(
                    &key,
                    stream_id,
                    &operation_id,
                    cause,
                    peer_admission,
                );
                // M3-31: the close is often the event that makes the stream's
                // STREAM_FORGET provable (its FIN and ACK proofs arrived while
                // the exchange task was still finishing).  Publish it now
                // rather than at the session's next inbound frame or the
                // maintenance tick, so the connector's OPEN journal does not
                // hold the entry for a later request's round trip.  The
                // flush keeps every rule it already has, including the
                // rotation-freeze serialization.
                let _ = self.flush_owner_stream_forgets(&key);
                let _ = response.send(closed);
            }
            Command::OpenHttpStream {
                consumer,
                device_id,
                service_id,
                context,
                consumer_expires_at,
                request_id,
                expected,
                opening,
                allow_body_zstd,
                response,
            } => {
                if response.is_closed() {
                    return;
                }
                if expected.is_some_and(|key| self.session_for(&key).is_none()) {
                    let _ = response.send(Err(RelayError::OwnerNotReady));
                    return;
                }
                self.open_consumer_stream(
                    consumer,
                    device_id,
                    service_id,
                    *context,
                    consumer_expires_at,
                    request_id,
                    StreamAdmissionReply::Http {
                        response,
                        opening,
                        allow_body_zstd,
                    },
                );
            }
            Command::OpenFsStream {
                consumer,
                device_id,
                service_id,
                context,
                consumer_expires_at,
                request_id,
                capabilities,
                response,
            } => {
                if response.is_closed() {
                    return;
                }
                self.open_consumer_stream(
                    consumer,
                    device_id,
                    service_id,
                    *context,
                    consumer_expires_at,
                    request_id,
                    StreamAdmissionReply::Fs {
                        response,
                        capabilities,
                    },
                );
            }
            Command::ReadHttpStream {
                key,
                stream_id,
                operation_id,
                response,
            } => {
                self.read_http_stream(&key, stream_id, &operation_id, response);
            }
            Command::FinishHttpStream {
                key,
                stream_id,
                operation_id,
                response,
            } => {
                let _ = response.send(self.finish_http_stream(&key, stream_id, &operation_id));
            }
            Command::GrowHttpResponse {
                key,
                stream_id,
                operation_id,
                declared,
            } => self.grow_http_response(&key, stream_id, &operation_id, declared),
            Command::ResetHttpStream {
                key,
                stream_id,
                operation_id,
                reason,
                response,
            } => {
                let outcome = self.reset_http_stream(&key, stream_id, &operation_id, reason);
                let _ = response.send(outcome.accepted);
                let _ = self.flush_owner_stream_forgets(&key);
            }
            Command::RecordConsumerResponseTimeout { scope } => {
                self.consumer_write_diagnostics.record_timeout(scope);
            }
            Command::HttpGroupMemberAvailability { owner, response } => {
                let _ = response.send(self.http_group_availability(&owner));
            }
            Command::HoldsSession { owner, response } => {
                let scope = DeviceScope::new(owner.tenant_id, owner.device_id);
                let session = self.sessions.get(&scope);
                let held = if session.is_some_and(|it| !it.closed && it.owner == owner) {
                    Custody::Held
                } else if self.registering.contains(&scope)
                    || self.pending_registration(owner.device_id)
                {
                    Custody::Coming
                } else {
                    Custody::Gone
                };
                let _ = response.send(held);
            }
            Command::HttpOpenReady { scope, response } => {
                let _ = response.send(self.freeze_hold.when_ready(scope));
            }
            Command::MetricsSnapshot { response } => {
                let _ = response.send(self.metrics_snapshot());
            }
            Command::Snapshot { response } => {
                let _ = response.send(self.snapshot());
            }
            Command::RelayStatusSnapshot { response } => {
                let _ = response.send(self.relay_status_snapshot());
            }
            Command::SurrenderOwnership { check, response } => {
                // Re-check here, not only in the watcher: a re-sign may have
                // restored membership while this command was queued, and
                // nothing else can register or close a session between this
                // check and the collection below.
                let surrendered = match check() {
                    Some(cause) => Some((cause, self.surrender_ownership(cause).await)),
                    None => None,
                };
                let _ = response.send(surrendered);
            }
            Command::LetExitsGo {
                began,
                window,
                done,
            } => self.begin_leaving(began, window, done),
            Command::LetSomeGo {
                only,
                most,
                keep,
                check,
                response,
            } => {
                // Drops and new registrations can race the last count. Never
                // shed below the calculated share or act on an expired tick.
                if !response.is_closed() {
                    let most = crate::even_out::release_count(self.sessions.len(), most, keep);
                    let valid = || !response.is_closed() && check();
                    let gone = self.release_idle(most, only.as_deref(), valid).await;
                    let _ = response.send((self.sessions.len(), gone));
                }
            }
            Command::Shutdown(response) => {
                self.stop(StopCause::Requested);
                let _ = response.send(());
            }
        }
    }
}

#[cfg(test)]
#[path = "actor/tests/lifecycle_state.rs"]
mod actor_lifecycle_state_tests;
#[cfg(test)]
#[path = "actor/tests/cleanup.rs"]
mod cleanup_tests;
#[cfg(test)]
#[path = "actor/tests/completion_phase.rs"]
mod completion_phase_tests;
#[cfg(test)]
#[path = "actor/tests/maintenance_tick.rs"]
mod maintenance_tick_tests;
#[cfg(test)]
#[path = "actor/tests/owner_fencing.rs"]
mod owner_fencing_tests;
#[cfg(test)]
#[path = "actor/tests/stream_identity.rs"]
mod stream_identity_tests;
#[cfg(test)]
#[path = "actor/tests/ticket_phase.rs"]
mod ticket_phase_tests;

#[cfg(test)]
#[path = "actor_fleet_users_tests.rs"]
mod fleet_users_tests;

#[cfg(test)]
#[path = "actor_fleet_maintenance_tests.rs"]
mod fleet_maintenance_tests;

#[cfg(test)]
#[path = "actor_lifecycle_tests.rs"]
mod lifecycle_tests;

#[cfg(all(test, feature = "http3"))]
#[path = "actor_own_key_surrender_tests.rs"]
mod own_key_surrender_tests;

#[cfg(test)]
#[path = "actor_admission_race_tests.rs"]
mod admission_race_tests;

#[cfg(test)]
#[path = "actor_challenge_mismatch_tests.rs"]
mod challenge_mismatch_tests;

#[cfg(test)]
#[path = "actor_clean_close_refresh_tests.rs"]
mod clean_close_refresh_tests;

#[cfg(test)]
#[path = "actor_renewal_repeat_tests.rs"]
mod renewal_repeat_tests;

#[cfg(test)]
#[path = "actor_unary_challenge_freshness_tests.rs"]
mod unary_challenge_freshness_tests;

#[cfg(test)]
#[path = "actor_stream_authorization_stale_tests.rs"]
mod stream_authorization_stale_tests;

#[cfg(test)]
#[path = "actor_rotation_freeze_tests.rs"]
mod rotation_freeze_tests;

#[cfg(test)]
#[path = "actor_data_budget_boundary_tests.rs"]
mod data_budget_boundary_tests;

#[cfg(test)]
#[path = "actor_candidate_failure_tests.rs"]
mod candidate_failure_tests;

#[cfg(test)]
#[path = "actor_ticket_abort_tests.rs"]
mod ticket_abort_tests;

#[cfg(test)]
#[path = "actor_ordered_loss_tests.rs"]
mod ordered_loss_tests;

#[cfg(test)]
#[path = "actor_late_frame_tests.rs"]
mod late_frame_tests;

#[cfg(test)]
#[path = "actor_cancel_tests.rs"]
mod cancel_tests;

#[cfg(test)]
#[path = "actor_owner_write_tests.rs"]
mod owner_write_tests;

#[cfg(test)]
#[path = "actor_http_group_tests.rs"]
mod http_group_tests;

#[cfg(test)]
#[path = "actor_stranded_reply_tests.rs"]
mod stranded_reply_tests;

#[cfg(test)]
#[path = "actor_stranded_claim_tests.rs"]
mod stranded_claim_tests;
