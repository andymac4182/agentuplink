//! Runtime-only M2 identities and bounded diagnostics.
//!
//! The transport actor remains the owner of mutable session state.  This
//! module contains the small immutable values shared by socket events and the
//! redacted snapshots consumed by an in-process harness.  It deliberately has
//! no public HTTP endpoint and never stores payloads or credentials.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::Instant;
use tunnel_protocol::rotation::{RecoveryReason, RotationPhase};
use tunnel_protocol::rotation_control::RotationAttemptIdentity;

use crate::{
    consumer_write_diagnostics::ConsumerWriteDiagnosticSnapshot,
    peer_consumer_transport_diagnostics::PeerConsumerDiagnosticSnapshot,
    peer_fault_diagnostics::PeerFaultDiagnosticSnapshot,
    peer_transport_diagnostics::PeerTransportDiagnosticSnapshot, wire,
};

/// Maximum relay sessions included in one opt-in local operator snapshot.
pub const MAX_RELAY_STATUS_SESSIONS: usize = 16;
/// Maximum stream cursor rows included for each operator status session.
pub const MAX_RELAY_STATUS_STREAM_CURSORS_PER_SESSION: usize = 16;

/// Bounded actor-owned projection used by the relay's local status socket.
/// Unlike [`RelaySnapshot`], it never copies full diagnostic histories or
/// materializes every session and stream. It scans keys for deterministic
/// bounded selection, then copies only the selected rows.
#[derive(Clone, Debug, Default)]
pub struct RelayStatusSnapshot {
    pub monotonic_now_ms: u64,
    pub sessions_total: usize,
    pub sessions: Vec<RelayStatusSessionSnapshot>,
}

/// One bounded session row for [`RelayStatusSnapshot`].
#[derive(Clone, Debug, Default)]
pub struct RelayStatusSessionSnapshot {
    pub tenant_id: String,
    pub device_id: String,
    pub session_id: String,
    pub epoch: u64,
    pub phase: &'static str,
    pub owner_lease_deadline_ms: Option<u64>,
    pub owner_write_unknown: Option<&'static str>,
    /// Bytes currently charged to this session's queue budget: retained
    /// request/response payloads, waiting HTTP chunks, encoded outbound
    /// control/data records, and borrowed replay copies. This is not only the
    /// bytes presently sitting in a channel.
    pub session_budget_bytes_in_use: usize,
    /// Live unary echoes plus live M2 streams (`pending + streams`). Finished
    /// unary tombstones awaiting owner `STREAM_FORGET` are not included.
    pub retained_streams: usize,
    /// Configured per-session byte budget (`limits.max_queue_bytes`).
    pub session_budget_bytes_limit: usize,
    /// Channel slots unavailable to new sends. This includes queued records
    /// and any outstanding sender permits.
    pub control_queue_in_use: usize,
    pub control_queue_capacity: usize,
    /// Active data channel slots unavailable to new sends, including held
    /// sender permits. Absent when there is no active data carrier.
    pub active_data_queue_in_use: Option<usize>,
    pub active_data_queue_capacity: Option<usize>,
    /// Candidate data channel slots unavailable to new sends, including held
    /// sender permits. Absent when there is no attached rotation candidate.
    pub candidate_data_queue_in_use: Option<usize>,
    pub candidate_data_queue_capacity: Option<usize>,
    pub streams_total: usize,
    pub stream_cursors: Vec<RelayStatusStreamCursorSnapshot>,
}

/// The four useful sequence cursors for one retained stream.
#[derive(Clone, Debug, Default)]
pub struct RelayStatusStreamCursorSnapshot {
    pub stream_id: u64,
    pub relay_to_connector_emitted: u64,
    pub relay_to_connector_acked: u64,
    pub connector_to_relay_received: u64,
    pub connector_to_relay_delivered: u64,
}

/// Negotiated runtime profile for one connector session.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RuntimeProfile {
    M1,
    M2,
}

impl RuntimeProfile {
    pub(crate) const fn supports_rotation(self) -> bool {
        matches!(self, Self::M2)
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::M1 => "m1",
            Self::M2 => "m2",
        }
    }
}

/// A physical carrier identity.  Every data event carries this complete
/// context; a session key alone cannot route bytes from an old generation.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize)]
pub(crate) struct CarrierContext {
    pub(crate) session_id: String,
    pub(crate) epoch: u64,
    pub(crate) generation: u64,
    pub(crate) connection_id: String,
}

impl CarrierContext {
    pub(crate) fn new(
        session_id: impl Into<String>,
        epoch: u64,
        generation: u64,
        connection_id: impl Into<String>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            epoch,
            generation,
            connection_id: connection_id.into(),
        }
    }
}

/// Redacted carrier counters in a relay diagnostic snapshot.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RelayCarrierSnapshot {
    pub generation: u64,
    pub connection_id: String,
    pub active: bool,
    pub allocated: bool,
    pub queued_bytes: usize,
}

/// Redacted logical stream counters.  Sequence values are transport
/// metadata, never application payload or operation arguments.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RelayStreamSnapshot {
    pub stream_id: u64,
    /// Stable logical operation identity.  It remains unchanged across
    /// carrier generations and is safe for an internal harness to correlate.
    pub operation_id: String,
    pub last_emitted_relay_to_connector: u64,
    pub peer_acked_relay_to_connector: u64,
    pub recv_contiguous_connector_to_relay: u64,
    pub delivered_contiguous_connector_to_relay: u64,
    pub replay_frames_relay_to_connector: usize,
    pub replay_bytes_relay_to_connector: usize,
    pub queue_bytes: usize,
    pub terminal: bool,
    /// Whether Axum entered the public WebSocket upgrade callback and claimed
    /// the registration lease. A false value at the fixture barrier proves
    /// that the public callback has not claimed the local registration yet.
    pub admission_claimed: bool,
    /// Whether the relay is waiting for the connector's current
    /// challenge-bound authority result.  This is a live state bit, never a
    /// history of challenges.
    pub authorization_in_flight: bool,
    /// Monotonic receive time of the current challenge, when in flight.
    pub authorization_started_at_ms: Option<u64>,
    /// Monotonic challenge deadline, when in flight.
    pub authorization_deadline_ms: Option<u64>,
    /// Monotonic admission deadline for the previously confirmed grant.
    /// This remains visible while a refresh challenge is in flight so a
    /// harness can wait for the old grant to expire before sending a probe.
    pub authorization_admission_deadline_ms: Option<u64>,
    /// Fixed authorization failure code, when this stream hit the relay's
    /// authoritative admission check.  This is deliberately a closed,
    /// payload-free code rather than the internal reason string.
    pub authorization_failure_code: Option<&'static str>,
    /// Live record-position and holding counters for an `http-forward/1`
    /// stream; absent for every other stream.
    pub http: Option<crate::http_forward_diagnostics::RelayHttpStreamSnapshot>,
}

/// Payload-free transient rotation evidence for bounded acceptance probes.
/// Fence digests, sequence cursors and lifecycle bits are retained without
/// payloads or adapter events.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RelayRotationSnapshot {
    pub snapshot_id: Option<String>,
    pub attempt: Option<RotationAttemptIdentity>,
    pub attempt_active: bool,
    pub relay_fence_digest: Option<String>,
    pub connector_fence_digest: Option<String>,
    pub relay_fence_sequences: Vec<(u64, u64)>,
    pub connector_fence_sequences: Vec<(u64, u64)>,
    pub relay_ack_sequences: Vec<(u64, u64)>,
    pub connector_ack_sequences: Vec<(u64, u64)>,
    pub writer_barrier_flushed: [bool; 2],
    pub candidate_ready: bool,
    pub commit_sent: bool,
    pub commit_accepted: bool,
    pub old_socket_closed: [bool; 2],
}

/// Redacted per-device runtime view.  Identifiers are retained because the
/// in-process harness needs to correlate events; credentials and payloads are
/// absent by construction.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RelaySessionSnapshot {
    pub tenant_id: String,
    pub device_id: String,
    pub session_id: String,
    pub epoch: u64,
    pub profile: &'static str,
    /// The rotation protocol's opaque owner identity, without its fencing token.
    pub owner_id: String,
    /// Actor-local cutoff for the last confirmed owner lease, on the same
    /// monotonic clock as [`RelaySnapshot::monotonic_now_ms`]. An unknown
    /// renewal outcome hides the deadline until the owner is read back.
    /// This diagnostic never authorizes dispatch.
    pub owner_lease_deadline_ms: Option<u64>,
    /// Payload-free cause (`reply_timeout`, `connection_lost`, `invalid_reply` or `unknown`)
    /// while the session's last owner-lease renewal has an unknown outcome
    /// and the session is unready pending an authoritative owner read.
    pub owner_write_unknown: Option<&'static str>,
    pub phase: String,
    pub active_generation: u64,
    pub active_connection_id: String,
    pub candidate_generation: Option<u64>,
    pub candidate_connection_id: Option<String>,
    /// Live or reserved slots in the rotation protocol, including pending
    /// preparation and retirement. Preserved for transition diagnostics.
    pub sockets: u8,
    /// Control plus active and candidate data carriers attached to this actor.
    pub attached_sockets: u8,
    pub queue_bytes: usize,
    pub queue_messages: usize,
    /// Configured session byte budget (`limits.max_queue_bytes`).  Exposing the
    /// bound alongside its use lets a gate prove saturation and headroom
    /// without re-deriving the operator configuration.
    pub queue_bytes_limit: usize,
    /// Highest session byte charge ever reserved.  Sampling `queue_bytes` can
    /// miss the peak between two observations; this saturating latch cannot.
    pub queue_bytes_high_water: usize,
    /// Bytes of `queue_bytes_limit` reserved for control messages (rotation,
    /// cancellation, revocation and control replies).  Data-lane reservations
    /// are refused above `data_bytes_limit = queue_bytes_limit -
    /// control_reserved_bytes`, so data can never consume these bytes.
    pub control_reserved_bytes: usize,
    pub data_bytes_limit: usize,
    /// Highest total session charge at which a data-lane reservation was
    /// admitted.  `queue_bytes_limit - data_bytes_high_water` is the least
    /// control byte capacity that remained available at the data-byte peak.
    pub data_bytes_high_water: usize,
    /// Items the bounded outbound **control** channel is physically holding,
    /// and its configured bound.  `queue_messages` above is a logical
    /// admission count (`pending + streams`) and cannot express occupancy.
    pub control_queue_depth: usize,
    pub control_queue_capacity: usize,
    /// Highest physical control-channel occupancy ever latched.
    pub control_queue_depth_high_water: usize,
    /// Items the bounded outbound **data** channel is physically holding, and
    /// its configured bound.  Absent while no data carrier is attached.
    pub data_queue_depth: Option<usize>,
    pub data_queue_capacity: Option<usize>,
    /// Highest physical data-channel occupancy ever latched.  This is the
    /// physical-occupancy proof a bounded observation window can rely on.
    pub data_queue_depth_high_water: usize,
    /// Saturating count of outbound enqueues refused for want of session byte
    /// budget or a free channel slot, split by channel.  Payload-free.
    pub control_queue_refusals: u64,
    pub data_queue_refusals: u64,
    /// Saturating count of outbound enqueues the relay accepted on each
    /// channel.  An increase while the data channel is physically occupied is
    /// positive evidence that control traffic kept flowing rather than merely
    /// not being refused.  Payload-free.
    pub control_queue_enqueued: u64,
    pub data_queue_enqueued: u64,
    pub drain_fences: usize,
    pub drain_proofs: usize,
    pub replay_frames: usize,
    pub replay_bytes: usize,
    /// Number of successfully completed clean rotations for this session.
    pub rotations_completed: u64,
    /// Monotonic replay count.  A clean rotation leaves this at zero; a
    /// recovery replay increments it without exposing frame payloads.
    pub total_replayed_frames: u64,
    /// Monotonic protocol time at which the current rotation attempt began.
    pub rotation_started_at_ms: Option<u64>,
    /// Monotonic protocol deadline for the current rotation attempt.
    pub rotation_deadline_ms: Option<u64>,
    /// Closed recovery reason retained by the rotation state machine.
    pub rotation_recovery_reason: Option<&'static str>,
    /// Why the most recent retained recovery was entered, latched when it
    /// activated its successor carrier and kept after the episode closes.
    /// `rotation_recovery_reason` above is live and clears with the episode.
    pub last_activated_recovery_reason: Option<&'static str>,
    /// Whether the old carrier was retired after the configured overlap
    /// deadline and therefore forced the state machine into recovery.
    pub rotation_deadline_forced_retirement: bool,
    /// Whether the most recent attempt completed on the owner's forced
    /// closure alone because the connector's `ROTATE_RETIRED` never arrived
    /// within the bounded post-deadline grace.  Recorded distinctly from a
    /// forced retirement whose connector attestation was present.
    pub rotation_connector_retirement_missing: bool,
    pub rotation_diagnostics: Option<RelayRotationSnapshot>,
    /// How long this session's due scheduled rotation has been held back,
    /// when it is (task row E1-34).  `None` when nothing is deferred.
    pub scheduled_rotation_deferred_ms: Option<u64>,
    pub streams: Vec<RelayStreamSnapshot>,
}

/// A bounded, payload-free record of a relay rotation deadline firing.
///
/// The actor latches this record before fail-closed session removal so an
/// in-process harness can correlate a deadline even when the live session is
/// no longer present in the ordinary snapshot.  All identity and timing
/// fields come from the authenticated rotation attempt and relay monotonic
/// clock; no frame body, credential, or transport error text is retained.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RotationDeadlineEvent {
    pub tenant_id: String,
    pub device_id: String,
    pub session_id: String,
    pub epoch: u64,
    pub old_generation: u64,
    pub old_connection_id: String,
    pub candidate_generation: u64,
    pub candidate_connection_id: String,
    pub started_at_ms: u64,
    pub deadline_ms: u64,
    pub fired_at_ms: u64,
    pub reason: &'static str,
}

/// Which piece of owner state a relay unregister removed.
///
/// The vocabulary is closed and structural.  It names the owner registration
/// being dropped, never the request, route or peer that caused the drop.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerUnregisterKind {
    /// The session's active forwarded data carrier was released.
    DataCarrier,
    /// A rotation candidate carrier was released.
    RotationCandidate,
    /// The authenticated device session was removed from the owner map.
    Session,
    /// One consumer stream's owner-side registration was released: its
    /// closure token cancelled, its parked records drained and its terminal
    /// flag latched.  The bounded tombstone entry survives in the retained
    /// stream table until the connector's STREAM_FORGET proof removes it, so
    /// this names the release of the live registration, not the map removal.
    ConsumerStream,
}

impl OwnerUnregisterKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DataCarrier => "data_carrier",
            Self::RotationCandidate => "rotation_candidate",
            Self::Session => "session",
            Self::ConsumerStream => "consumer_stream",
        }
    }
}

/// A bounded, payload-free tombstone marking the instant owner state was
/// unregistered.
///
/// EC-061 requires every closure to report its stage and cause *before* the
/// owner state it refers to is unregistered.  The fault tuple and the
/// unregister are microseconds apart, so co-existence in a snapshot proves
/// nothing.  This tombstone marks the second of the two events on the same
/// diagnostic clock the fault tuple uses, which makes the clause decidable
/// from outside: a tuple whose `sequence` is below a matching tombstone's
/// `sequence` was recorded strictly before that unregister.
///
/// The stamp is drawn immediately *before* the state is removed and after
/// every guard that decides the removal will happen, so a lower fault
/// sequence cannot have been produced after the removal.  It is attribution
/// only: nothing about when a close or unregister happens depends on it, and
/// the correlation fields are the same bounded identifiers the fault tuple
/// already carries.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OwnerUnregisterEvent {
    /// Position on the shared peer-fault diagnostic clock, taken just before
    /// the owner state was removed.
    pub sequence: u64,
    /// Milliseconds from the same monotonic diagnostic origin the fault
    /// tuples use.
    pub unregistered_at_ms: u64,
    /// Which owner registration was dropped.
    pub kind: OwnerUnregisterKind,
    pub tenant_id: String,
    pub device_id: String,
    pub session_id: String,
    pub epoch: u64,
}

/// A bounded, payload-free record of a session terminal path.
///
/// This is captured before the actor removes the live session so diagnostics
/// can distinguish an ordinary close path from a deadline event.  It is
/// observational only: it does not keep the session alive or change the
/// state-machine decision that caused the close.  `reason` is always mapped
/// through the closed vocabulary below; internal error text never crosses the
/// runtime snapshot boundary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SessionTerminalEvent {
    pub tenant_id: String,
    pub device_id: String,
    pub session_id: String,
    pub epoch: u64,
    pub active_generation: u64,
    pub active_connection_id: String,
    pub candidate_generation: Option<u64>,
    pub candidate_connection_id: Option<String>,
    pub rotation_id: Option<String>,
    pub rotation_started_at_ms: Option<u64>,
    pub rotation_deadline_ms: Option<u64>,
    pub closed_at_ms: u64,
    pub reason: &'static str,
}

/// Typed causes that can be attached to a logical stream terminal latch.
///
/// The cause is deliberately closed and payload-free. A generic terminal
/// close remains unclassified; callers must prove the corresponding
/// membership/route transition separately before attributing expiry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamTerminalCause {
    /// The forwarded stream's peer membership admission reached its signed
    /// trust deadline or was invalidated for trust expiry.  The cause is
    /// resolved from the admission edge itself, never from later absence of
    /// the stream or session.
    PeerMembershipExpired,
    /// The relay could not hand this stream's own terminal frame to the
    /// bounded carrier queue at the close site: the writer slots or the
    /// session byte budget were exhausted.  It is read from the failed
    /// enqueue itself, never inferred from a full queue observed elsewhere,
    /// and always coincides with a retained terminal-FIN failure marker.
    QueueExhausted,
    /// The head of this stream's bounded relay-to-connector FIFO was still
    /// held for the connector's cumulative send credit when the stream
    /// reached its terminal transition.  It is read from the credit
    /// admission decision that parked the record, never from queue depth.
    DelayedCredit,
    /// A physical public response write did not complete before the relay's
    /// own bounded write deadline.  Only that deadline produces this cause:
    /// a transport failure and the consumer's absolute authorization expiry
    /// are different outcomes and stay unclassified here.
    PhysicalWriteTimeout,
    /// The stream's unclaimed admission lease reached its absolute admission
    /// deadline before the public consumer claimed it, so the actor tick
    /// expired the registration.  This is the stream's own admission lease,
    /// not the owner's catalog lease, whose loss fences the whole session and
    /// publishes no stream terminal latch.
    AdmissionLeaseExpired,
    /// The close was completed by the actor's planned shutdown drain, which
    /// finishes already-queued terminal transitions after the command queue
    /// is closed.  It is read from the drain path itself, never from a
    /// session that merely happens to be shutting down.
    PlannedDrain,
    /// Redis gave this relay no answer, and the permission that the stream had
    /// from its last answer ran out (M6-C906).
    PermissionRanOut,
}

/// A bounded, payload-free latch for one logical consumer stream's terminal
/// transition. It is captured before STREAM_FORGET removes the stream, so a
/// diagnostic observer cannot turn a fast reclamation into an absence-as-pass
/// result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StreamTerminalEvent {
    pub tenant_id: String,
    pub device_id: String,
    pub session_id: String,
    pub epoch: u64,
    /// Full owner fencing identity. These are bounded catalog IDs, not
    /// credentials or payloads, and all are required for exact correlation.
    pub deployment_incarnation: String,
    pub node_id: String,
    pub boot_id: String,
    pub owner_id: String,
    pub stream_id: u64,
    pub operation_id: String,
    /// The authenticated peer envelope request, when routed consumer ingress
    /// supplied one. Local public streams leave this absent.
    pub request_id: Option<String>,
    pub active_generation: u64,
    pub active_connection_id: String,
    pub rotations_completed: u64,
    pub total_replayed_frames: u64,
    pub last_emitted_relay_to_connector: u64,
    pub peer_acked_relay_to_connector: u64,
    pub recv_contiguous_connector_to_relay: u64,
    pub delivered_contiguous_connector_to_relay: u64,
    pub closed_at_ms: u64,
    pub authorization_failure_code: Option<&'static str>,
    pub reason: &'static str,
    pub cause: Option<StreamTerminalCause>,
}

/// A bounded, payload-free receipt for one actual connector `FIN`/`RESET`.
///
/// This is deliberately separate from [`StreamTerminalEvent`]: the latter
/// records the first logical terminal transition and stays immutable for
/// lifecycle and authorization diagnostics, so it may predate the connector's
/// terminal frame (for example when the public side closed first). A late
/// DATA/FIN receipt therefore needs its own record that proves the exact
/// connector-to-relay final receive cursor, the terminal sequence and the
/// physical carrier that accepted the frame. It survives STREAM_FORGET and
/// session removal so an observer cannot read a fast reclamation as an absence
/// of receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StreamTerminalReceiptEvent {
    pub tenant_id: String,
    pub device_id: String,
    pub session_id: String,
    pub epoch: u64,
    /// Full owner fencing identity. These are bounded catalog IDs, not
    /// credentials or payloads, and all are required for exact correlation.
    pub deployment_incarnation: String,
    pub node_id: String,
    pub boot_id: String,
    pub owner_id: String,
    pub stream_id: u64,
    pub operation_id: String,
    /// The authenticated peer envelope request, when routed consumer ingress
    /// supplied one. Local public streams leave this absent.
    pub request_id: Option<String>,
    /// The exact physical carrier that authenticated and processed the
    /// terminal frame, captured from the `CarrierKey` rather than inferred
    /// from mutable rotation state.
    pub active_generation: u64,
    pub active_connection_id: String,
    pub recv_contiguous_connector_to_relay: u64,
    pub delivered_contiguous_connector_to_relay: u64,
    /// The connector-to-relay terminal sequence, which must equal the final
    /// contiguous receive cursor for a complete, gap-free FIN/RESET.
    pub receive_terminal_sequence: u64,
    pub last_emitted_relay_to_connector: u64,
    pub peer_acked_relay_to_connector: u64,
    pub replay_bytes_relay_to_connector: usize,
    pub queue_bytes: usize,
    pub observed_at_ms: u64,
}

/// Keep terminal diagnostics stable and bounded even when a future caller
/// passes a new internal close string.  Known protocol and lifecycle paths
/// retain their exact allowlisted labels; everything else is deliberately
/// redacted to one fixed category.
pub(crate) fn terminal_close_reason(reason: &str) -> &'static str {
    const ALLOWED: &[&str] = &[
        "ATTACHMENT_TICKET_UNAVAILABLE",
        "ATTACHMENT_TICKET_EXPIRED",
        "ROTATION_PREPARE_INVALID",
        "ROTATION_PREPARE_QUEUE",
        "CONNECTION_HISTORY_EXHAUSTED",
        "RECOVERY_READY_CONFLICT",
        "RECOVERY_READY_FAILED",
        "RECOVERY_STATE_LOST",
        "ROTATION_JOURNAL_RESPONSE",
        "ROTATION_JOURNAL_REPLAY",
        "ROTATION_JOURNAL_INVALID",
        "STALE_CONTROL",
        "ROTATION_START_FAILED",
        "ROTATION_DUPLICATE_STATE",
        "UNEXPECTED_ROTATE_ABORT",
        "UNEXPECTED_ROTATE_CANDIDATE_FAILED",
        "UNEXPECTED_ROTATE_WARM",
        "UNEXPECTED_RECOVERY_BEGIN",
        "FRAME_LIMIT",
        "INVALID_FRAME",
        "STALE_DATA",
        "UNKNOWN_STREAM",
        "INVALID_SEQUENCE",
        "FENCE_VIOLATION",
        "DEVICE_OFFLINE",
        "REVERSE_CHANNEL_UNAVAILABLE",
        "STALE_ACK",
        "INVALID_RESET",
        "RECOVERY_QUEUE_LIMIT",
        "OWNER_FENCE_TIMEOUT",
        "OPEN_ADMISSION_TIMEOUT",
        "OWNER_FORGET_TIMEOUT",
        "TERMINAL_FIN_TIMEOUT",
        "UNEXPECTED_STREAM_FORGET",
        "ROTATION_DEADLINE_EXPIRED",
        "OWNER_FENCED",
        "AUTHORITY_UNAVAILABLE",
        "AUTHORIZATION_REVOKED",
        "AUTHORIZATION_STALE",
        "CONTROL_CLOSED",
        "ROTATION_CANDIDATE_FAILED",
        "RECOVERY_START_FAILED",
        "RECOVERY_CANDIDATE_FAILED",
        "SHUTDOWN",
        "LET_GO",
        "UNEXPECTED_OWNER_FENCED",
        "OWNER_FENCE_CONTEXT",
        "OWNER_FENCE_DUPLICATE",
        "OWNER_FENCE_DEADLINE",
        "OWNER_FENCE_MISSING",
        "STREAM_CLOSED",
        "CANCEL_UNDELIVERABLE",
        "FLOW_CONTROL_UNDELIVERABLE",
        // A session asked to owe more relay ACKs than its bound (review of
        // #199, task row M6-C160).
        "FLOW_CONTROL_OWED_LIMIT",
        // An abandoned unary echo outlived its bound (task row M7-C94).
        "UNARY_ABANDON_TIMEOUT",
    ];
    ALLOWED
        .iter()
        .copied()
        .find(|allowed| *allowed == reason)
        .unwrap_or("OTHER")
}

/// Fixed order of the refusal counters on the private diagnostics surface.
pub(crate) const HTTP_CANCEL_REFUSALS: [&str; 4] =
    ["encoding", "byte_budget", "writer_full", "writer_closed"];

/// Fixed order of the HTTP OPEN refusal counters on the private diagnostics
/// surface. These labels describe only bounded refusal classes.
pub(crate) const HTTP_OPEN_REFUSALS: [&str; 5] = [
    "authorization_window_expired",
    "stream_limit",
    "admission_full",
    "retention_full",
    "other",
];

/// Redacted relay diagnostic payload returned only through the typed handle.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RelaySnapshot {
    /// Relay-local monotonic sample time for the redacted timestamp fields.
    pub monotonic_now_ms: u64,
    /// Monotonic count of application records accepted for outbound relay
    /// dispatch by this actor.  Control frames and session cleanup do not
    /// affect the value, so a harness can compare it across reconnects.
    pub lifetime_application_dispatches: u64,
    /// Monotonic count of authenticated owner-side `ConsumerChunk` records
    /// actually consumed from peer streams.  This is payload-free and is
    /// distinct from public HTTP request-body consumption or dispatch count.
    pub lifetime_consumer_chunk_reads: u64,
    /// Monotonic count of authoritative duplicate-control/owner-busy
    /// admission rejections.  It contains no identity or error payload.
    pub control_registration_conflicts: u64,
    /// Sessions whose due scheduled rotation the policy timer held back at
    /// least once (task row E1-34), counted once for each such episode: the
    /// relay would have refused the candidate, or the cap on scheduled
    /// rotations still preparing was reached.
    pub scheduled_rotations_deferred: u64,
    /// What became of the connectors' `ROTATE_CANDIDATE_FAILED` reports
    /// (task rows E1-41, E1-51): how many brought a `ROTATE_ABORT` forward
    /// and how many changed nothing.
    pub candidate_failure_reports: crate::actor::CandidateFailureReports,
    /// How often rotation candidates were warmed, and why not.
    pub warm_candidates: crate::actor::WarmCandidateCounters,
    /// Time spent in each part of the rotation freezes that have ended.
    pub rotation_freeze_times: crate::actor::RotationFreezeTimes,
    /// Monotonic count of `http-forward/1` and `fs_9p` chunks a momentarily
    /// full device writer queue parked instead of refusing (M6-C190).  Each
    /// chunk is counted once, however many retries it waited for.
    pub http_writer_parks: u64,
    /// Monotonic count of retries that found the writer still full after
    /// popping a parked chunk and parked it again (M6-C190 review).
    pub http_writer_reparks: u64,
    /// Required HTTP CANCELs refused by encoding, byte budget, a full
    /// writer or a closed writer, in that order. Each forces a session fence.
    pub http_cancel_refusals: [u64; 4],
    /// HTTP OPENs by initial response credit, in disjoint KiB buckets
    /// of up to 128, 256, 512 and 1,024. Excludes filesystem streams.
    pub http_initial_response_windows: [u64; 4],
    /// Queued ordinary and reserved HTTP OPENs, followed by the subset
    /// of reserved OPENs with a first DATA frame queued before OPENED.
    /// These counters give no evidence of dispatch at the origin.
    pub http_openings: [u64; 3],
    /// First matched HTTP OPEN refusals, ordered by authorization expiry,
    /// stream limit, admission full, retention full, then all other pairs.
    /// Excludes filesystem, echo, late and unmatched REJECTED messages.
    pub http_open_refusals: [u64; 5],
    /// Released HTTP journal slots, batches releasing at least one slot,
    /// and waits for remote capacity. Waits count repeated admission checks.
    pub http_reclamation: [u64; 3],
    /// Delayed HTTP and 9P response credit first published on a later
    /// read, an early command retry, or a maintenance or activation sweep.
    pub http_delayed_credit_bytes: [u64; 3],
    /// Bounded public consumer response-write timeout diagnostics.  The
    /// scope contains only device/service identifiers and ingress kind.
    pub consumer_write_diagnostics: ConsumerWriteDiagnosticSnapshot,
    /// Bounded terminal observations for one forwarded device carrier.  The
    /// identity is physical-carrier metadata; no transport text or payload is
    /// retained.
    pub peer_transport_diagnostics: PeerTransportDiagnosticSnapshot,
    /// Bounded terminal observations for forwarded consumer HTTP/3 streams.
    /// This is separate from device-carrier diagnostics so a data-carrier
    /// failure cannot be misread as a public response-writer timeout.
    pub peer_consumer_diagnostics: PeerConsumerDiagnosticSnapshot,
    /// Bounded `(role, stage, cause)` tuples for every peer fault this relay
    /// observed as ingress or owner, with correlation identifiers only.  The
    /// tuple is recorded before the owner state it refers to is removed; the
    /// `owner_unregister_events` below make that ordering checkable rather
    /// than asserted, because both sides draw from one diagnostic clock.
    pub peer_fault_diagnostics: PeerFaultDiagnosticSnapshot,
    /// Bounded deadline events retained after the corresponding owner session
    /// is removed.  The list is diagnostics-only and does not alter deadline
    /// or cleanup behavior.
    pub rotation_deadline_events: Vec<RotationDeadlineEvent>,
    /// Bounded tombstones stamped from the peer-fault diagnostic clock at the
    /// instant owner state was unregistered.  They exist so the EC-061
    /// ordering clause is decidable: a peer fault tuple whose `sequence` is
    /// below a matching tombstone's `sequence` was recorded strictly before
    /// that unregister.
    pub owner_unregister_events: Vec<OwnerUnregisterEvent>,
    /// Bounded terminal close events captured immediately before session
    /// removal.  These are diagnostics-only and do not imply a deadline.
    pub session_terminal_events: Vec<SessionTerminalEvent>,
    /// Bounded per-stream terminal latches captured before STREAM_FORGET.
    pub stream_terminal_events: Vec<StreamTerminalEvent>,
    /// Bounded `http-forward/1` hop high-water records (payload-free).
    pub http_forward: crate::http_forward_diagnostics::HttpForwardDiagnosticSnapshot,
    /// Bounded receipts for an actual connector FIN/RESET. These are separate
    /// from the immutable first-terminal latches above because a connector
    /// terminal frame may arrive after the first logical terminal transition.
    pub stream_terminal_receipt_events: Vec<StreamTerminalReceiptEvent>,
    /// Payload-free counters for new OPENs held across a data-rotation
    /// freeze (task row M3-15).
    pub rotation_freeze_hold: RotationFreezeHoldSnapshot,
    pub sessions: Vec<RelaySessionSnapshot>,
}

/// Counters for the owner's bounded admission hold across a data-rotation
/// freeze (docs/protocol.md, "Quiesce admission"; task row M3-15).
///
/// A new consumer stream OPEN that lands between `ROTATE_QUIESCE` and the
/// connector's `ROTATE_COMMITTED` (or the attempt's end without a commit) is
/// held at the owner instead of refused. Every held OPEN leaves the hold
/// exactly once, through one of the `released_*`, `refused_after_bound` or
/// `cancelled` counters, so
/// `held == currently_held + released_on_commit + released_on_abort +
/// released_on_recovery + refused_after_bound + cancelled +
/// released_on_session_loss`.
/// `refused_hold_full` counts OPENs that were never held because the cap was
/// full. Every field is a count or a duration: no identity, route or payload.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct RotationFreezeHoldSnapshot {
    /// OPENs admitted into the hold.
    pub held: u64,
    /// OPENs in the hold at the time of the snapshot.
    pub currently_held: u64,
    /// Held OPENs that were admitted once the hold ended, whatever ended it.
    pub admitted_after_hold: u64,
    /// Held OPENs released because the attempt committed.
    pub released_on_commit: u64,
    /// Held requests released because a coordinated abort completed and the
    /// old carrier resumed. Each then ran ordinary admission on it.
    pub released_on_abort: u64,
    /// Held requests released because the attempt entered recovery. Each then
    /// ran ordinary admission, which gives the existing fault refusal.
    pub released_on_recovery: u64,
    /// Releases (commit or abort) that found deferred writes still queued on
    /// the session, frozen or credit-parked. The hold is settled after the
    /// frozen writes are flushed, so a frozen write left here means a
    /// transiently full writer queue; zero in the deterministic tests.
    pub released_with_deferred_writes: u64,
    /// Held OPENs refused with `ROTATION_FREEZE` because the freeze outlasted
    /// the hold bound.
    pub refused_after_bound: u64,
    /// OPENs refused with `ROTATION_FREEZE` without being held, because the
    /// per-device or relay-wide hold cap was full.
    pub refused_hold_full: u64,
    /// Held OPENs whose consumer went away during the hold. Nothing was
    /// dispatched for them and no OPEN reached the device.
    pub cancelled: u64,
    /// Held OPENs released because their device session ended (including
    /// relay shutdown). Each was refused with the owner-not-ready fault
    /// refusal, `not_dispatched`.
    pub released_on_session_loss: u64,
    /// Held OPENs refused because the owner learned, while they were held,
    /// that their consumer's grant for that service was revoked (M3-16,
    /// review of #173). Refused `not_dispatched`; no OPEN reached the device.
    pub refused_on_revocation: u64,
    /// The longest time any OPEN spent in the hold, in milliseconds.
    pub max_hold_wait_ms: u64,
}

/// Convert the protocol phase to a stable diagnostics string without exposing
/// internal enum layout to consumers.
pub(crate) const fn phase_name(phase: RotationPhase) -> &'static str {
    match phase {
        RotationPhase::Active => "active",
        RotationPhase::Preparing => "preparing",
        RotationPhase::Quiescing => "quiescing",
        RotationPhase::Draining => "draining",
        RotationPhase::Committing => "committing",
        RotationPhase::Retiring => "retiring",
        RotationPhase::Aborting => "aborting",
        RotationPhase::Recovering => "recovering",
        RotationPhase::Closed => "closed",
    }
}

/// Map the protocol's closed recovery enum to a bounded diagnostic label.
/// Keep the mapping here so no internal error text or unbounded reason can
/// cross the runtime snapshot boundary.
///
/// It is `pub` because it is the *only* way a caller can name the label the
/// snapshot publishes without writing the string out again: an acceptance gate
/// that must distinguish a lost **data** transport from a lost control socket
/// derives the value here rather than pinning `"old_transport_lost"`.
pub const fn recovery_reason_name(reason: RecoveryReason) -> &'static str {
    match reason {
        RecoveryReason::Deadline => "deadline",
        RecoveryReason::OldTransportLost => "old_transport_lost",
        RecoveryReason::CandidateTransportLost => "candidate_transport_lost",
        RecoveryReason::ControlLost => "control_lost",
        RecoveryReason::CommitUncertain => "commit_uncertain",
        RecoveryReason::ReconciliationConflict => "reconciliation_conflict",
        RecoveryReason::MissingRetainedBytes => "missing_retained_bytes",
    }
}

pub(crate) fn protocol_rotation_config_ms(
    interval_ms: u64,
    handshake_ms: u64,
    overlap_ms: u64,
) -> Result<tunnel_protocol::rotation::RotationConfig, &'static str> {
    tunnel_protocol::rotation::RotationConfig::new(interval_ms, handshake_ms, overlap_ms)
        .map_err(|_| "invalid rotation policy")
}

pub(crate) fn monotonic_millis() -> u64 {
    tunnel_cluster_runtime::monotonic_millis()
}

pub(crate) fn monotonic_millis_at(instant: Instant) -> u64 {
    tunnel_cluster_runtime::monotonic_millis_at(instant)
}

/// Keep the digest implementation centralized for callers that need to bind
/// an attempt identity to the exact owner token.
pub(crate) fn owner_id(owner: &tunnel_catalog::OwnerToken) -> String {
    wire::owner_id(owner)
}

/// Build the bounded digest carried in the catalog's attachment-ticket
/// binding.  The opaque ticket itself never enters diagnostics or Redis
/// routing metadata; this digest commits the complete physical attachment
/// context that the owner will present again at consume time.
pub(crate) fn attachment_binding_digest(
    owner: &tunnel_catalog::OwnerToken,
    generation: u64,
    connection_id: &str,
    purpose: &str,
) -> String {
    let mut digest = Sha256::new();
    digest.update(serde_json::to_vec(owner).expect("OwnerToken is serializable"));
    digest.update(generation.to_be_bytes());
    digest.update(connection_id.as_bytes());
    digest.update([0]);
    digest.update(purpose.as_bytes());
    tunnel_protocol::encode_hex_32(digest.finalize().as_ref())
}

/// Compute the catalog locator digest for an opaque attachment ticket.  Only
/// the digest is retained for routing/diagnostics; callers must still present
/// the opaque value to the catalog's atomic consume operation.
#[cfg(test)]
pub(crate) fn attachment_ticket_digest(ticket: &str) -> String {
    tunnel_catalog::ticket_digest(ticket)
}

pub(crate) fn attachment_locator_matches(ticket: &str, locator_digest: &str) -> bool {
    tunnel_catalog::attachment_locator_matches(ticket, locator_digest)
}

#[cfg(test)]
mod tests {
    use super::{attachment_locator_matches, attachment_ticket_digest};

    #[test]
    fn attachment_ticket_helpers_delegate_to_catalog() {
        let ticket = "relay-runtime-ticket";
        let digest = attachment_ticket_digest(ticket);
        assert_eq!(digest, tunnel_catalog::ticket_digest(ticket));
        assert!(attachment_locator_matches(ticket, &digest));
        assert!(!attachment_locator_matches(ticket, &digest.to_uppercase()));
        assert!(!attachment_locator_matches("different-ticket", &digest));
    }
}
