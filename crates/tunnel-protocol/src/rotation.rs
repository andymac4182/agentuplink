//! Pure data-socket rotation state machine.
//!
//! The machine in this module owns no sockets and performs no I/O.  A runtime
//! supplies monotonic millisecond ticks and translates the returned phase and
//! actions into control messages and socket operations.  Logical stream
//! sequence counters live in [`crate::sequence`]; this module only freezes and
//! validates their immutable handover fences.
//!
//! A rotation attempt consumes a generation as soon as it is prepared.  The
//! generation is never reused, including after an abort.  The overlap deadline
//! is absolute and is measured from the candidate dial start; no phase or
//! acknowledgement can extend it.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::rotation_attempt::{AttemptProgress, RecoverySocket, Retirement};
use crate::rotation_control::{
    DrainProof, DrainSet, FenceSnapshot, RotationAttemptIdentity, StreamRoster,
};
use crate::sequence::Direction;

/// Monotonic clock unit used by the pure machine.
pub type RotationTime = u64;

/// Default interval between scheduled rotations (five minutes).
pub const DEFAULT_ROTATION_INTERVAL_MS: RotationTime = 300_000;
/// Default candidate attachment deadline.
pub const DEFAULT_HANDSHAKE_TIMEOUT_MS: RotationTime = 10_000;
/// Default total overlap deadline.
pub const DEFAULT_OVERLAP_TIMEOUT_MS: RotationTime = 30_000;
/// Default absolute budget for one retained-state recovery episode.
pub const DEFAULT_RECOVERY_TIMEOUT_MS: RotationTime = 30_000;
/// Maximum negotiated absolute budget for one retained-state recovery episode.
pub const MAX_RECOVERY_TIMEOUT_MS: RotationTime = DEFAULT_RECOVERY_TIMEOUT_MS;
/// Hard maximum for a drain roster.
pub const MAX_ROSTER_ENTRIES: usize = 128;
/// Maximum roster available to a mutually negotiated HTTP rotation profile.
///
/// `MAX_ROSTER_ENTRIES` remains the legacy/default limit.  This larger value
/// is intentionally separate from `control::MAX_LIST_ENTRIES`, which bounds
/// unrelated control collections and must not grow with this profile.
pub const MAX_NEGOTIATED_ROSTER_ENTRIES: usize = 256;
/// One control socket plus two data sockets is the maximum transition shape.
pub const MAX_DATA_SOCKETS: u8 = 2;
/// The control socket is present in every non-closed state.
pub const CONTROL_SOCKETS: u8 = 1;
/// Maximum total connector sockets during a transition.
pub const MAX_TOTAL_SOCKETS: u8 = CONTROL_SOCKETS + MAX_DATA_SOCKETS;
/// Bounded connection-ID tombstones retained for this authenticated session.
///
/// A physical connection ID is single-use for the lifetime of the session so
/// delayed close evidence can never target a later carrier.  Once this bound
/// is exhausted the caller must establish a fresh session/epoch rather than
/// evicting tombstones and risking ID reuse.  The machine enforces that: the
/// claim that would exceed the bound closes it with
/// [`RotationTerminalReason::ConnectionHistoryExhausted`] instead of leaving a
/// never-rotating carrier `Active`.
pub const MAX_CONNECTION_ID_HISTORY: usize = 256;
/// Maximum number of replacement candidates in one retained-state episode.
pub const MAX_RECOVERY_ATTEMPTS: u8 = 3;

/// The longest an attachment ticket is redeemable after it is issued, in
/// milliseconds.  The relay issues every candidate ticket with this lifetime
/// and the connector stops redialling a refused candidate when it has run
/// out, measured from the `ROTATE_PREPARE` that carried the ticket: that is
/// later than the issue, so the connector's bound can only be the looser one
/// and a presentation past the real expiry is refused by the relay.
pub const ATTACHMENT_TICKET_TTL_MS: RotationTime = 10_000;
/// Fixed gaps between successive physical candidates after an unexpected
/// candidate loss.  The first recovery attempt starts immediately; only the
/// second and third attempts are delayed.  These are protocol policy values,
/// rather than client-side timers, so both peers observe one coordinator-owned
/// schedule and the episode's absolute deadline remains authoritative.
pub const RECOVERY_RETRY_DELAYS_MS: [RotationTime; 2] = [100, 200];

/// Return the retry delay after a failed recovery attempt.
///
/// `completed_attempt_no` is the attempt that just lost its candidate.  A
/// completed first attempt gates attempt two by 100 ms and a completed second
/// attempt gates attempt three by 200 ms.  There is no delay after the final
/// bounded attempt because the caller must fail closed.
#[must_use]
pub const fn recovery_retry_delay_ms(completed_attempt_no: u64) -> Option<RotationTime> {
    match completed_attempt_no {
        1 => Some(RECOVERY_RETRY_DELAYS_MS[0]),
        2 => Some(RECOVERY_RETRY_DELAYS_MS[1]),
        _ => None,
    }
}

/// How long the coordinator waits for one recovery candidate that has not
/// attached before it abandons that candidate and starts the next attempt.
///
/// A candidate the coordinator never saw attach produces no loss event on the
/// coordinator: the connector's dial was refused or is still held somewhere
/// short of the owner.  Only a clock can end such an attempt, and it must end
/// early enough to leave room for the attempts that remain, so the episode
/// budget is divided evenly between the [`MAX_RECOVERY_ATTEMPTS`] candidates:
/// with the 30 second default that is 10 seconds each, attempts starting at
/// 0, 10 and 20 seconds.  This wait is the pacing between unattached
/// attempts; [`RECOVERY_RETRY_DELAYS_MS`] still paces the retry after a
/// candidate that attached and was then lost.  The final attempt has no
/// window: it runs until its own attempt deadline or the episode deadline.
/// The window never extends the episode deadline and is at least one
/// millisecond.
#[must_use]
pub const fn unattached_recovery_window_ms(recovery_timeout_ms: RotationTime) -> RotationTime {
    let window = recovery_timeout_ms / MAX_RECOVERY_ATTEMPTS as RotationTime;
    if window == 0 { 1 } else { window }
}

/// Configurable timing and roster policy for a rotation machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RotationConfig {
    /// The normal timer interval.  Explicit operator requests may occur sooner.
    pub rotation_interval_ms: RotationTime,
    /// Maximum time from candidate dial start to candidate readiness.
    pub handshake_timeout_ms: RotationTime,
    /// Absolute overlap budget from candidate dial start through retirement.
    pub overlap_timeout_ms: RotationTime,
    /// Absolute budget for one recovery episode, shared by all candidates.
    pub recovery_timeout_ms: RotationTime,
    /// Maximum number of stream IDs in one immutable snapshot.
    pub max_roster_entries: usize,
}

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            rotation_interval_ms: DEFAULT_ROTATION_INTERVAL_MS,
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            overlap_timeout_ms: DEFAULT_OVERLAP_TIMEOUT_MS,
            recovery_timeout_ms: DEFAULT_RECOVERY_TIMEOUT_MS,
            max_roster_entries: MAX_ROSTER_ENTRIES,
        }
    }
}

impl RotationConfig {
    /// Construct a policy with the protocol defaults for roster size.
    pub fn new(
        rotation_interval_ms: RotationTime,
        handshake_timeout_ms: RotationTime,
        overlap_timeout_ms: RotationTime,
    ) -> Result<Self, RotationError> {
        let config = Self {
            rotation_interval_ms,
            handshake_timeout_ms,
            overlap_timeout_ms,
            ..Self::default()
        };
        config.validate()?;
        Ok(config)
    }

    /// Validate timing and hard-bound invariants.
    pub fn validate(&self) -> Result<(), RotationError> {
        if self.handshake_timeout_ms == 0
            || self.overlap_timeout_ms == 0
            || self.recovery_timeout_ms == 0
            || self.rotation_interval_ms == 0
        {
            return Err(RotationError::InvalidConfig(
                "rotation, handshake, overlap, and recovery durations must be nonzero",
            ));
        }
        if self.handshake_timeout_ms >= self.overlap_timeout_ms {
            return Err(RotationError::InvalidConfig(
                "handshake timeout must be shorter than overlap timeout",
            ));
        }
        if self.overlap_timeout_ms >= self.rotation_interval_ms {
            return Err(RotationError::InvalidConfig(
                "overlap timeout must be shorter than rotation interval",
            ));
        }
        if self.recovery_timeout_ms > MAX_RECOVERY_TIMEOUT_MS {
            return Err(RotationError::InvalidConfig(
                "recovery timeout exceeds the 30-second protocol bound",
            ));
        }
        if self.max_roster_entries == 0
            || (self.max_roster_entries > MAX_ROSTER_ENTRIES
                && self.max_roster_entries != MAX_NEGOTIATED_ROSTER_ENTRIES)
        {
            return Err(RotationError::InvalidConfig(
                "roster size must be within the legacy 128-entry limit or exactly the negotiated 256-entry limit",
            ));
        }
        Ok(())
    }
}

/// Explicit lifecycle phase.  There is no implicit transition from a timeout
/// back to the old generation after a commit decision has been sent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotationPhase {
    Active,
    Preparing,
    Quiescing,
    Draining,
    Committing,
    Retiring,
    Aborting,
    Recovering,
    Closed,
}

enum AbortSource {
    Local,
    OwnerDecision,
}

/// Which endpoint supplied a closure acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotationSide {
    Owner,
    Connector,
}

/// Reason retained in diagnostics when the machine enters recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryReason {
    Deadline,
    OldTransportLost,
    CandidateTransportLost,
    ControlLost,
    CommitUncertain,
    ReconciliationConflict,
    MissingRetainedBytes,
}

/// Why the pure machine closed itself.  A runtime-initiated
/// [`RotationState::close`] records no reason; only a bounded-resource
/// exhaustion detected inside the machine does, so diagnostics can
/// distinguish a required fresh session from an ordinary teardown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotationTerminalReason {
    /// [`MAX_CONNECTION_ID_HISTORY`] physical connection IDs have been claimed
    /// in this session.  Identifiers are never evicted or reused, so no further
    /// candidate can be allocated and a fresh session/epoch is required.
    ConnectionHistoryExhausted,
}

/// A bounded closure evidence record for one physical data connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClosureEvidence {
    /// The connection whose closure is being attested.
    pub connection_id: String,
    /// Local close/transport teardown was observed.
    pub local_closed: bool,
    /// The peer's close acknowledgement or equivalent teardown was observed.
    pub peer_closed: bool,
}

impl ClosureEvidence {
    /// Construct positive closure evidence.
    #[must_use]
    pub fn closed(connection_id: impl Into<String>) -> Self {
        Self {
            connection_id: connection_id.into(),
            local_closed: true,
            peer_closed: true,
        }
    }

    /// Return whether this record proves this endpoint released its local
    /// transport resources.  `peer_closed` is diagnostic evidence for the
    /// WebSocket close handshake; a failed peer may never send that handshake.
    /// Callers that need bilateral retirement still submit one local record
    /// for each [`RotationSide`].
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.local_closed
    }
}

/// One bounded logical replay range.  Ranges carry original sequence numbers;
/// replay does not allocate new logical credit or dispatch a second operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayRange {
    pub stream_id: u64,
    pub direction: Direction,
    pub first_sequence: u64,
    pub last_sequence: u64,
}

/// A stream-specific recovery failure.  Side-effecting operations can be
/// surfaced as unknown by the runtime when the retained transport prefix is
/// not sufficient to reconcile them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryFailure {
    pub stream_id: u64,
    pub direction: Direction,
    pub outcome_unknown: bool,
    pub reason: RecoveryReason,
}

/// Bounded result of retained-state reconciliation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryReport {
    pub replay: Vec<ReplayRange>,
    pub failures: Vec<RecoveryFailure>,
}

impl RecoveryReport {}

/// A recovery verdict produced after the sequence agent reconciles one
/// stream's two [`crate::sequence::DirectionSnapshot`] values.  Rotation does
/// not re-derive cursor, terminal, credit, or retained-history rules from
/// this value; it only verifies the bounded roster/direction shape before
/// activating the replacement carrier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedRecovery(RecoveryVerdict);

/// A stream has at most one range in each direction. The normal sender
/// replays one direction. Only a bidirectional replay needs a separate
/// allocation. A scoped failure always covers both directions.
#[derive(Clone, Debug, Eq, PartialEq)]
enum RecoveryVerdict {
    Ready(u64),
    WaitingForPeer(u64),
    Replay(ReplayRange),
    ReplayBoth(Box<[ReplayRange; 2]>),
    Failed {
        stream_id: u64,
        reason: RecoveryReason,
        outcome_unknown: bool,
    },
}

/// Ordered check of a fresh READY pair. The attempt owns the immutable
/// roster. Keeping that exact allocation ties the result to this attempt,
/// even across retries with identical stream IDs. No per-stream verdicts
/// survive the check.
#[derive(Debug)]
pub struct RecoveryReadiness {
    roster: Arc<StreamRoster>,
    checked: usize,
    pending: bool,
}

impl RecoveryReadiness {
    /// Accept the next stream exactly once. A later ready entry cannot
    /// override an earlier stream that still needs replay in either direction.
    pub fn push(&mut self, ranges: &crate::sequence::RecoveryRanges) -> Result<(), RotationError> {
        if self.roster.stream_ids.get(self.checked) != Some(&ranges.stream_id()) {
            return Err(RotationError::RecoveryRosterMismatch);
        }
        let local = ValidatedRecovery::checked_ranges(ranges)?;
        self.pending |= local.iter().any(Option::is_some) || peer_replay_pending(ranges);
        self.checked += 1;
        Ok(())
    }

    /// Require a complete pair even if there is no local work to replay.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.checked == self.roster.stream_ids.len() && !self.pending
    }
}

fn peer_replay_pending(ranges: &crate::sequence::RecoveryRanges) -> bool {
    [Direction::RelayToConnector, Direction::ConnectorToRelay]
        .into_iter()
        .any(|direction| ranges.peer_missing(direction).is_some())
}

impl ValidatedRecovery {
    fn from_ranges(
        stream_id: u64,
        replay: [Option<ReplayRange>; 2],
        peer_replay_pending: bool,
    ) -> Self {
        let state = match replay {
            [Some(a), Some(b)] => RecoveryVerdict::ReplayBoth(Box::new([a, b])),
            [Some(range), None] | [None, Some(range)] => RecoveryVerdict::Replay(range),
            [None, None] if peer_replay_pending => RecoveryVerdict::WaitingForPeer(stream_id),
            [None, None] => RecoveryVerdict::Ready(stream_id),
        };
        Self(state)
    }

    #[cfg(test)]
    pub(crate) fn test_with_replay(range: ReplayRange) -> Self {
        Self(RecoveryVerdict::Replay(range))
    }

    /// Convert a successful sequence-agent plan into a payload-free verdict.
    /// The sequence module has already checked terminal, credit, ACK and
    /// retained-history invariants before this conversion.
    pub fn from_sequence_plan(plan: &crate::sequence::RecoveryPlan) -> Result<Self, RotationError> {
        let stream_id = plan.stream_id();
        if stream_id == 0 {
            return Err(RotationError::InvalidStreamId);
        }
        let mut replay = [None, None];
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let frames = plan.replay(direction);
            let Some(first) = frames.first() else {
                continue;
            };
            let Some(last) = frames.last() else {
                continue;
            };
            let first_sequence = first.sequence;
            let last_sequence = last.sequence;
            if first_sequence == 0 || first_sequence > last_sequence {
                return Err(RotationError::InvalidRecoveryVerdict);
            }
            let expected_len = last_sequence
                .checked_sub(first_sequence)
                .and_then(|span| span.checked_add(1))
                .ok_or(RotationError::InvalidRecoveryVerdict)?;
            if expected_len != frames.len() as u64
                || frames
                    .windows(2)
                    .any(|pair| pair[1].sequence != pair[0].sequence.saturating_add(1))
            {
                return Err(RotationError::InvalidRecoveryVerdict);
            }
            replay[direction.index()] = Some(ReplayRange {
                stream_id,
                direction,
                first_sequence,
                last_sequence,
            });
        }
        let peer_replay_pending = [Direction::RelayToConnector, Direction::ConnectorToRelay]
            .into_iter()
            .any(|direction| plan.peer_missing(direction).is_some());
        Ok(Self::from_ranges(stream_id, replay, peer_replay_pending))
    }

    /// Convert a payload-free sequence-agent range result into the same
    /// immutable recovery verdict as [`Self::from_sequence_plan`]. The
    /// sequence module has already validated every retained sequence; this
    /// adapter only preserves the bounded range shape.
    pub fn from_sequence_ranges(
        ranges: &crate::sequence::RecoveryRanges,
    ) -> Result<Self, RotationError> {
        let stream_id = ranges.stream_id();
        let replay = Self::checked_ranges(ranges)?;
        let peer_replay_pending = peer_replay_pending(ranges);
        Ok(Self::from_ranges(stream_id, replay, peer_replay_pending))
    }

    // The initial snapshot can build its cursor and wire announcements
    // directly. Use the same shape checks as the final recovery verdict.
    pub(crate) fn checked_ranges(
        ranges: &crate::sequence::RecoveryRanges,
    ) -> Result<[Option<ReplayRange>; 2], RotationError> {
        let stream_id = ranges.stream_id();
        if stream_id == 0 {
            return Err(RotationError::InvalidStreamId);
        }
        let mut replay = [None, None];
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let Some(range) = ranges.replay(direction) else {
                continue;
            };
            if range.from() == 0 || range.from() > range.through() {
                return Err(RotationError::InvalidRecoveryVerdict);
            }
            replay[direction.index()] = Some(ReplayRange {
                stream_id,
                direction,
                first_sequence: range.from(),
                last_sequence: range.through(),
            });
        }
        Ok(replay)
    }

    /// Stream ID covered by this validated verdict.
    #[must_use]
    pub const fn stream_id(&self) -> u64 {
        match &self.0 {
            RecoveryVerdict::Ready(id)
            | RecoveryVerdict::WaitingForPeer(id)
            | RecoveryVerdict::Failed { stream_id: id, .. } => *id,
            RecoveryVerdict::Replay(range) => range.stream_id,
            RecoveryVerdict::ReplayBoth(ranges) => ranges[0].stream_id,
        }
    }

    /// Replay ranges that must be sent before this stream is resume-ready.
    #[must_use]
    pub fn replay_ranges(&self) -> &[ReplayRange] {
        match &self.0 {
            RecoveryVerdict::Replay(range) => std::slice::from_ref(range),
            RecoveryVerdict::ReplayBoth(ranges) => ranges.as_slice(),
            _ => &[],
        }
    }

    /// Whether both sequence agents have completed their replay exchange.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(
            self.0,
            RecoveryVerdict::Ready(_) | RecoveryVerdict::Failed { .. }
        )
    }

    /// Construct a terminal stream failure after the sequence agent cannot
    /// reconcile one stream without making an unsafe replay decision. A
    /// stream is failed in both directions together.
    #[must_use]
    pub fn failed(stream_id: u64, reason: RecoveryReason, outcome_unknown: bool) -> Self {
        Self(RecoveryVerdict::Failed {
            stream_id,
            reason,
            outcome_unknown,
        })
    }

    fn failures(&self) -> Option<[RecoveryFailure; 2]> {
        let RecoveryVerdict::Failed {
            stream_id,
            reason,
            outcome_unknown,
        } = self.0
        else {
            return None;
        };
        Some(
            [Direction::RelayToConnector, Direction::ConnectorToRelay].map(|direction| {
                RecoveryFailure {
                    stream_id,
                    direction,
                    outcome_unknown,
                    reason,
                }
            }),
        )
    }
}

/// Borrow the current attempt while inspecting the drain and deadline
/// counters. No connection or rotation identifier is copied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RotationAttemptStatus<'a> {
    pub identity: &'a RotationAttemptIdentity,
    pub started_at_ms: RotationTime,
    pub deadline_ms: RotationTime,
    pub writers_frozen: [bool; 2],
    pub drain_proofs: [bool; 2],
    pub commit_sent: bool,
}

/// A read-only view useful to runtime diagnostics and deterministic tests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RotationStatus {
    pub phase: RotationPhase,
    pub active_generation: u64,
    pub active_connection_id: String,
    pub attempt: Option<RotationAttemptIdentity>,
    pub started_at_ms: Option<RotationTime>,
    pub deadline_ms: Option<RotationTime>,
    pub candidate_ready: bool,
    pub writers_frozen: [bool; 2],
    pub drain_proofs: [bool; 2],
    pub commit_sent: bool,
    pub commit_accepted: bool,
    pub old_socket_closed: [bool; 2],
    pub candidate_socket_closed: [bool; 2],
    pub recovery_reason: Option<RecoveryReason>,
    pub deadline_forced_retirement: bool,
    /// The most recent attempt completed on the owner's deadline-forced
    /// closure alone because the connector's `ROTATE_RETIRED` never arrived
    /// within the bounded post-deadline grace.  Recorded distinctly from a
    /// forced retirement whose connector attestation was present.
    pub connector_retirement_missing: bool,
    pub socket_count: u8,
    /// Physical connection IDs claimed so far, including the active carrier.
    /// The bound is [`MAX_CONNECTION_ID_HISTORY`]; reaching it ends the
    /// session's ability to rotate.
    pub connection_history_used: usize,
    /// Set only when the machine closed itself for a typed reason.
    pub terminal_reason: Option<RotationTerminalReason>,
}

/// Results for repeated rotation requests.  Requests for the active attempt
/// coalesce; no second candidate is allocated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrepareResult {
    Started,
    Coalesced,
}

/// How the most recent attempt's old carrier was retired.  A fresh scheduled
/// attempt starts `Ordinary`.  A missing connector attestation is recorded
/// only together with the deadline-forced closure it completes on, so
/// "missing but not forced" has no representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetirementRecord {
    Ordinary,
    DeadlineForced,
    DeadlineForcedConnectorMissing,
}

impl RetirementRecord {
    /// Record a deadline-forced closure.  It never clears a recorded missing
    /// connector attestation.
    const fn deadline_forced(self) -> Self {
        match self {
            Self::Ordinary | Self::DeadlineForced => Self::DeadlineForced,
            Self::DeadlineForcedConnectorMissing => Self::DeadlineForcedConnectorMissing,
        }
    }
}

#[derive(Clone, Debug)]
struct AttemptState {
    identity: RotationAttemptIdentity,
    started_at_ms: RotationTime,
    handshake_deadline_ms: RotationTime,
    overlap_deadline_ms: RotationTime,
    /// Attempt kind and sub-phase progress.  Its fields are private to
    /// [`crate::rotation_attempt`], whose transition methods are the only
    /// writers.
    progress: AttemptProgress,
    recovery_reason: Option<RecoveryReason>,
}

impl AttemptState {
    fn new(
        identity: RotationAttemptIdentity,
        started_at_ms: RotationTime,
        config: RotationConfig,
    ) -> Result<Self, RotationError> {
        Self::new_with_deadline(
            identity,
            started_at_ms,
            config,
            None,
            AttemptProgress::scheduled(),
        )
    }

    fn new_with_deadline(
        identity: RotationAttemptIdentity,
        started_at_ms: RotationTime,
        config: RotationConfig,
        deadline_cap_ms: Option<RotationTime>,
        progress: AttemptProgress,
    ) -> Result<Self, RotationError> {
        let handshake_deadline_ms = started_at_ms
            .checked_add(config.handshake_timeout_ms)
            .ok_or(RotationError::DeadlineOverflow)?;
        let proposed_overlap_deadline_ms = started_at_ms
            .checked_add(config.overlap_timeout_ms)
            .ok_or(RotationError::DeadlineOverflow)?;
        let (handshake_deadline_ms, overlap_deadline_ms) = deadline_cap_ms.map_or(
            (handshake_deadline_ms, proposed_overlap_deadline_ms),
            |cap| {
                (
                    handshake_deadline_ms.min(cap),
                    proposed_overlap_deadline_ms.min(cap),
                )
            },
        );
        if overlap_deadline_ms <= started_at_ms {
            return Err(RotationError::DeadlineExpired {
                now: started_at_ms,
                deadline: overlap_deadline_ms,
            });
        }
        Ok(Self {
            identity,
            started_at_ms,
            handshake_deadline_ms,
            overlap_deadline_ms,
            progress,
            recovery_reason: None,
        })
    }
}

/// The active and, during handover, candidate data sockets. Keep the two
/// slots inline. Their lifetime is much shorter than the ID reuse history.
#[derive(Clone, Debug, Default)]
struct DataConnections([Option<String>; MAX_DATA_SOCKETS as usize]);

impl DataConnections {
    fn len(&self) -> usize {
        self.0.iter().flatten().count()
    }

    fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }

    fn contains(&self, id: &str) -> bool {
        self.0.iter().flatten().any(|active| active == id)
    }

    fn insert(&mut self, id: String) -> bool {
        if self.contains(&id) {
            return false;
        }
        let Some(slot) = self.0.iter_mut().find(|slot| slot.is_none()) else {
            return false;
        };
        *slot = Some(id);
        true
    }

    fn remove(&mut self, id: &str) -> bool {
        let Some(slot) = self.0.iter_mut().find(|slot| slot.as_deref() == Some(id)) else {
            return false;
        };
        *slot = None;
        true
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Pure state machine for one authenticated logical session's data carrier.
#[derive(Clone, Debug)]
pub struct RotationState {
    config: RotationConfig,
    phase: RotationPhase,
    session_id: String,
    owner_id: String,
    epoch: u64,
    active_generation: u64,
    active_connection_id: String,
    /// Highest generation ever allocated by this machine.  It is retained
    /// across aborts and recovery so generation reuse is impossible.
    generation_high_watermark: u64,
    /// Boxed: a quiet session has none, and there can be very many of them.
    attempt: Option<Box<AttemptState>>,
    allocated_connections: DataConnections,
    /// Staging QUIESCE, DRAINED and COMMIT only reads the history. Share it
    /// across those speculative states and detach before a new ID is claimed.
    used_connection_ids: Arc<BTreeSet<String>>,
    /// Absolute deadline supplied by RECOVERY_BEGIN and shared by all
    /// candidates in one recovery episode.  It survives candidate closure and
    /// is cleared only after a replacement becomes active or the session is
    /// closed.
    recovery_episode_deadline: Option<RotationTime>,
    /// Number of candidate attempts consumed in the current recovery episode.
    recovery_attempts: u8,
    /// How the most recent attempt's old carrier was retired.
    retirement_record: RetirementRecord,
    last_time_ms: Option<RotationTime>,
    /// Typed reason when the machine closed itself; `None` after a
    /// runtime-initiated close.
    terminal_reason: Option<RotationTerminalReason>,
}

impl RotationState {
    /// Start in the steady-state `Active` phase.
    pub fn new(
        session_id: impl Into<String>,
        owner_id: impl Into<String>,
        epoch: u64,
        active_generation: u64,
        active_connection_id: impl Into<String>,
        config: RotationConfig,
    ) -> Result<Self, RotationError> {
        config.validate()?;
        let session_id = session_id.into();
        let owner_id = owner_id.into();
        let active_connection_id = active_connection_id.into();
        validate_identifier("session_id", &session_id)?;
        validate_identifier("owner_id", &owner_id)?;
        validate_identifier("connection_id", &active_connection_id)?;
        if epoch == 0 {
            return Err(RotationError::InvalidEpoch);
        }
        if active_generation == 0 {
            return Err(RotationError::InvalidGeneration(active_generation));
        }
        let mut allocated_connections = DataConnections::default();
        allocated_connections.insert(active_connection_id.clone());
        Ok(Self {
            config,
            phase: RotationPhase::Active,
            session_id,
            owner_id,
            epoch,
            active_generation,
            active_connection_id: active_connection_id.clone(),
            generation_high_watermark: active_generation,
            attempt: None,
            allocated_connections,
            used_connection_ids: Arc::new(BTreeSet::from([active_connection_id])),
            recovery_episode_deadline: None,
            recovery_attempts: 0,
            retirement_record: RetirementRecord::Ordinary,
            last_time_ms: None,
            terminal_reason: None,
        })
    }

    #[must_use]
    pub const fn phase(&self) -> RotationPhase {
        self.phase
    }

    /// Number of physical connection IDs claimed for this session, including
    /// the active carrier.  Bounded by [`MAX_CONNECTION_ID_HISTORY`].
    #[must_use]
    pub fn connection_history_used(&self) -> usize {
        self.used_connection_ids.len()
    }

    /// Typed reason when the machine closed itself.
    #[must_use]
    pub const fn terminal_reason(&self) -> Option<RotationTerminalReason> {
        self.terminal_reason
    }

    #[must_use]
    pub const fn active_generation(&self) -> u64 {
        self.active_generation
    }

    #[must_use]
    pub fn active_connection_id(&self) -> &str {
        &self.active_connection_id
    }

    #[must_use]
    pub const fn generation_high_watermark(&self) -> u64 {
        self.generation_high_watermark
    }

    /// Physical connection IDs this session has already claimed.
    #[must_use]
    pub fn used_connection_ids(&self) -> &BTreeSet<String> {
        &self.used_connection_ids
    }

    /// Restore watermark and connection-id history after an idle park dropped
    /// the live runtime. The machine must still be `Active` with no attempt.
    pub fn restore_parked_idle(
        &mut self,
        generation_high_watermark: u64,
        mut used_connection_ids: BTreeSet<String>,
    ) -> Result<(), RotationError> {
        if self.phase != RotationPhase::Active || self.attempt.is_some() {
            return Err(RotationError::InvalidPhase {
                expected: RotationPhase::Active,
                actual: self.phase,
            });
        }
        if generation_high_watermark < self.active_generation {
            return Err(RotationError::GenerationNotMonotonic {
                previous: generation_high_watermark,
                proposed: self.active_generation,
            });
        }
        self.generation_high_watermark = generation_high_watermark;
        if !used_connection_ids.contains(&self.active_connection_id) {
            used_connection_ids.insert(self.active_connection_id.clone());
        }
        self.used_connection_ids = Arc::new(used_connection_ids);
        Ok(())
    }

    #[must_use]
    pub const fn config(&self) -> RotationConfig {
        self.config
    }

    /// The candidate handshake deadline of the attempt, while it is still
    /// `Preparing`: the instant at which [`Self::tick`] moves it to
    /// `Aborting`.  `None` in every other phase.
    #[must_use]
    pub fn handshake_deadline_ms(&self) -> Option<RotationTime> {
        if self.phase != RotationPhase::Preparing {
            return None;
        }
        self.attempt
            .as_ref()
            .map(|attempt| attempt.handshake_deadline_ms)
    }

    /// The immutable overlap deadline, without copying connection identities.
    #[must_use]
    pub fn overlap_deadline_ms(&self) -> Option<RotationTime> {
        self.attempt
            .as_ref()
            .map(|attempt| attempt.overlap_deadline_ms)
    }

    /// Inspect an attempt without building an owned snapshot on each frame.
    #[must_use]
    pub fn attempt_status(&self) -> Option<RotationAttemptStatus<'_>> {
        let attempt = self.attempt.as_ref()?;
        Some(RotationAttemptStatus {
            identity: &attempt.identity,
            started_at_ms: attempt.started_at_ms,
            deadline_ms: attempt.overlap_deadline_ms,
            writers_frozen: attempt.progress.writers_frozen(),
            drain_proofs: attempt.progress.drain_proofs(),
            commit_sent: attempt.progress.commit_sent(),
        })
    }

    /// Return the current bounded status snapshot.
    #[must_use]
    pub fn status(&self) -> RotationStatus {
        let status = self.attempt_status();
        let attempt = self.attempt.as_ref();
        RotationStatus {
            phase: self.phase,
            active_generation: self.active_generation,
            active_connection_id: self.active_connection_id.clone(),
            attempt: status.map(|s| s.identity.clone()),
            started_at_ms: status.map(|s| s.started_at_ms),
            deadline_ms: status.map(|s| s.deadline_ms),
            candidate_ready: attempt.is_some_and(|a| a.progress.candidate_ready()),
            writers_frozen: status.map_or([false; 2], |s| s.writers_frozen),
            drain_proofs: status.map_or([false; 2], |s| s.drain_proofs),
            commit_sent: status.is_some_and(|s| s.commit_sent),
            commit_accepted: attempt.is_some_and(|a| a.progress.commit_accepted()),
            old_socket_closed: attempt.map_or([false; 2], |a| a.progress.old_socket().flags()),
            candidate_socket_closed: attempt
                .map_or([false; 2], |a| a.progress.candidate_socket().flags()),
            recovery_reason: attempt.and_then(|a| a.recovery_reason),
            deadline_forced_retirement: self.retirement_record != RetirementRecord::Ordinary,
            connector_retirement_missing: self.retirement_record
                == RetirementRecord::DeadlineForcedConnectorMissing,
            socket_count: self.socket_count(),
            connection_history_used: self.used_connection_ids.len(),
            terminal_reason: self.terminal_reason,
        }
    }

    /// Number of live or reserved connector sockets represented by the state.
    #[must_use]
    pub fn socket_count(&self) -> u8 {
        match self.phase {
            RotationPhase::Closed => 0,
            RotationPhase::Active => CONTROL_SOCKETS + 1,
            RotationPhase::Preparing
            | RotationPhase::Quiescing
            | RotationPhase::Draining
            | RotationPhase::Committing
            | RotationPhase::Retiring
            | RotationPhase::Aborting => CONTROL_SOCKETS + 2,
            RotationPhase::Recovering => CONTROL_SOCKETS + self.allocated_connections.len() as u8,
        }
    }

    /// Begin one candidate attempt.  A repeated request for the exact active
    /// attempt returns `Coalesced`; a different request cannot allocate a
    /// second candidate.
    pub fn prepare(
        &mut self,
        identity: RotationAttemptIdentity,
        now_ms: RotationTime,
    ) -> Result<PrepareResult, RotationError> {
        self.observe_time(now_ms)?;
        self.prepare_after_observed(identity, now_ms, None)
    }

    /// Begin a normal candidate attempt with an absolute monotonic deadline
    /// cap received from the peer's PREPARE message.  The cap applies to both
    /// the handshake and overlap deadlines, and can only shorten the local
    /// policy.  A repeated request is coalesced without changing the original
    /// attempt's deadlines.
    pub fn prepare_with_deadline_cap(
        &mut self,
        identity: RotationAttemptIdentity,
        now_ms: RotationTime,
        deadline_cap_ms: RotationTime,
    ) -> Result<PrepareResult, RotationError> {
        self.observe_time(now_ms)?;
        if deadline_cap_ms <= now_ms {
            return Err(RotationError::DeadlineExpired {
                now: now_ms,
                deadline: deadline_cap_ms,
            });
        }
        self.prepare_after_observed(identity, now_ms, Some(deadline_cap_ms))
    }

    fn prepare_after_observed(
        &mut self,
        identity: RotationAttemptIdentity,
        now_ms: RotationTime,
        deadline_cap_ms: Option<RotationTime>,
    ) -> Result<PrepareResult, RotationError> {
        if self.phase == RotationPhase::Closed {
            return Err(RotationError::Closed);
        }
        if self.phase != RotationPhase::Active {
            let matching_deadline = self.attempt.as_ref().and_then(|attempt| {
                (attempt.identity == identity).then_some(attempt.overlap_deadline_ms)
            });
            if let Some(deadline) = matching_deadline {
                if now_ms >= deadline {
                    self.enter_recovery_in_place(RecoveryReason::Deadline);
                    return Err(RotationError::DeadlineExpired {
                        now: now_ms,
                        deadline,
                    });
                }
                if self.phase != RotationPhase::Recovering {
                    return Ok(PrepareResult::Coalesced);
                }
            }
            return Err(RotationError::InvalidPhase {
                expected: RotationPhase::Active,
                actual: self.phase,
            });
        }
        self.validate_attempt_identity(
            &identity,
            self.active_generation,
            &self.active_connection_id,
        )?;
        if identity.new_generation <= self.generation_high_watermark {
            return Err(RotationError::GenerationNotMonotonic {
                previous: self.generation_high_watermark,
                proposed: identity.new_generation,
            });
        }
        if self.allocated_connections.len() != 1 {
            return Err(RotationError::SocketBoundExceeded);
        }
        let new_connection_id = identity.new_connection_id.clone();
        let attempt = if let Some(cap) = deadline_cap_ms {
            AttemptState::new_with_deadline(
                identity,
                now_ms,
                self.config,
                Some(cap),
                AttemptProgress::scheduled(),
            )?
        } else {
            AttemptState::new(identity, now_ms, self.config)?
        };
        self.claim_connection_id(&new_connection_id)?;
        if !self.allocated_connections.insert(new_connection_id) {
            return Err(RotationError::ConnectionReuse);
        }
        self.generation_high_watermark = attempt.identity.new_generation;
        // The forced-retirement markers describe the most recent attempt.  A
        // fresh scheduled attempt starts clean so its own COMPLETE is not
        // misreported as forced; the earlier forced closure stays recorded in
        // the runtime's bounded deadline-event history.
        self.retirement_record = RetirementRecord::Ordinary;
        self.attempt = Some(Box::new(attempt));
        self.phase = RotationPhase::Preparing;
        self.assert_socket_bound();
        Ok(PrepareResult::Started)
    }

    /// Candidate DATA_READY.  Readiness reserves the candidate but cannot
    /// activate it or admit payloads before commit.
    pub fn candidate_ready(
        &mut self,
        identity: &RotationAttemptIdentity,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        self.ensure_attempt(identity, RotationPhase::Preparing)?;
        let (overlap_deadline_ms, handshake_deadline_ms) = {
            let attempt = self.attempt.as_ref().expect("phase checked above");
            (attempt.overlap_deadline_ms, attempt.handshake_deadline_ms)
        };
        if now_ms >= overlap_deadline_ms {
            self.enter_recovery_in_place(RecoveryReason::Deadline);
            return Err(RotationError::DeadlineExpired {
                now: now_ms,
                deadline: overlap_deadline_ms,
            });
        }
        if now_ms >= handshake_deadline_ms {
            self.phase = RotationPhase::Aborting;
            return Err(RotationError::HandshakeDeadlineExpired {
                now: now_ms,
                deadline: handshake_deadline_ms,
            });
        }
        let attempt = self.attempt.as_mut().expect("phase checked above");
        attempt
            .progress
            .mark_candidate_ready()
            .map_err(|_| RotationError::CandidateNotReady)
    }

    /// Freeze admission and install the immutable stream roster.  The roster
    /// has no sequence fences yet; each endpoint supplies one direction's
    /// immutable fences with [`Self::frozen`].
    pub fn quiesce(
        &mut self,
        identity: &RotationAttemptIdentity,
        roster: StreamRoster,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        self.ensure_attempt(identity, RotationPhase::Preparing)?;
        let overlap_deadline_ms = self
            .attempt
            .as_ref()
            .expect("phase checked above")
            .overlap_deadline_ms;
        if now_ms >= overlap_deadline_ms {
            self.enter_recovery_in_place(RecoveryReason::Deadline);
            return Err(RotationError::DeadlineExpired {
                now: now_ms,
                deadline: overlap_deadline_ms,
            });
        }
        let maximum = self.config.max_roster_entries;
        let attempt = self.attempt.as_mut().expect("phase checked above");
        if !attempt.progress.candidate_ready() {
            return Err(RotationError::CandidateNotReady);
        }
        validate_roster(&roster, maximum)?;
        validate_identifier("snapshot_id", &roster.snapshot_id)?;
        attempt
            .progress
            .quiesce(roster)
            .map_err(|_| RotationError::CandidateNotReady)?;
        self.phase = RotationPhase::Quiescing;
        Ok(())
    }

    /// Record one endpoint's frozen per-stream fences.  The second call must
    /// provide the opposite direction and exactly the same roster.  Once both
    /// immutable fence sets are present, the machine enters `Draining`.
    pub fn frozen(
        &mut self,
        identity: &RotationAttemptIdentity,
        fences: FenceSnapshot,
        direction: Direction,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.frozen_shared(identity, Arc::new(fences), direction, now_ms)
    }

    /// Record the same immutable snapshot used by a runtime to check
    /// old-carrier input. The usual attempt, deadline and roster checks
    /// still run before the fence becomes visible.
    pub fn frozen_shared(
        &mut self,
        identity: &RotationAttemptIdentity,
        fences: Arc<FenceSnapshot>,
        direction: Direction,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        self.ensure_attempt(identity, RotationPhase::Quiescing)?;
        self.check_deadline(now_ms)?;
        validate_fence_snapshot(&fences, direction, self.config.max_roster_entries)?;
        let attempt = self.attempt.as_mut().expect("phase checked above");
        let Some(roster) = attempt.progress.fencing_roster() else {
            return Err(RotationError::MissingRoster);
        };
        if fences.snapshot_id != roster.snapshot_id {
            return Err(RotationError::SnapshotMismatch);
        }
        if fences
            .entries
            .iter()
            .any(|entry| entry.direction != direction)
        {
            return Err(RotationError::MixedFenceDirections);
        }
        if !fence_roster_matches(&fences, roster) {
            return Err(RotationError::RosterMismatch);
        }
        if let Some(old) = attempt.progress.frozen_fence(direction) {
            if old == fences.as_ref() {
                return Ok(());
            }
            return Err(RotationError::ConflictingFrozenFence { direction });
        }
        if let Some(other) = attempt.progress.frozen_fence(opposite(direction))
            && !same_fence_roster(other, &fences)
        {
            return Err(RotationError::RosterMismatch);
        }
        let both_frozen = attempt
            .progress
            .freeze(direction, fences)
            .map_err(|_| RotationError::ConflictingFrozenFence { direction })?;
        if both_frozen {
            self.phase = RotationPhase::Draining;
        }
        Ok(())
    }

    /// Record a complete drain proof for one direction.  The proof must
    /// acknowledge every sequence through that direction's immutable fence;
    /// a control FROZEN marker alone can never advance this phase.
    pub fn drained(
        &mut self,
        identity: &RotationAttemptIdentity,
        proof: DrainProof,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        self.ensure_attempt(identity, RotationPhase::Draining)?;
        self.check_deadline(now_ms)?;
        let maximum = self.config.max_roster_entries;
        let attempt = self.attempt.as_mut().expect("phase checked above");
        let Some(roster) = attempt.progress.fencing_roster() else {
            return Err(RotationError::MissingRoster);
        };
        if proof.snapshot_id != roster.snapshot_id {
            return Err(RotationError::SnapshotMismatch);
        }
        validate_identifier("snapshot_id", &proof.snapshot_id)?;
        validate_identifier("fence_digest", &proof.fence_digest)?;
        let direction = proof.direction;
        let Some(fences) = attempt.progress.frozen_fence(direction) else {
            return Err(RotationError::MissingFrozenFence { direction });
        };
        if proof.fence_digest != digest_for_snapshot_with_limit(fences, maximum)? {
            return Err(RotationError::FenceDigestMismatch);
        }
        if proof.ack_cursors.len() > maximum {
            return Err(RotationError::RosterTooLarge {
                count: proof.ack_cursors.len(),
                maximum,
            });
        }
        validate_ack_cursors(fences, &proof)?;
        if let Some(old) = attempt
            .progress
            .side_fence(direction)
            .and_then(|side| side.proof())
        {
            if old == &proof {
                return Ok(());
            }
            return Err(RotationError::ConflictingDrainProof { direction });
        }
        let both_drained = attempt
            .progress
            .drain(proof)
            .map_err(|_| RotationError::MissingFrozenFence { direction })?;
        if both_drained {
            self.phase = RotationPhase::Committing;
        }
        Ok(())
    }

    /// Return the paired drain proofs once both directions have been accepted.
    /// The shared wire type is intentionally compact and contains no local
    /// timestamp or payload state.
    pub fn drain_set(&self, identity: &RotationAttemptIdentity) -> Result<DrainSet, RotationError> {
        self.drain_set_ref(identity).cloned()
    }

    /// Read both immutable proofs while staging a COMMIT or taking diagnostics.
    /// Keep the same attempt and phase checks as the owned snapshot.
    pub fn drain_set_ref(
        &self,
        identity: &RotationAttemptIdentity,
    ) -> Result<&DrainSet, RotationError> {
        self.ensure_attempt(identity, RotationPhase::Committing)?;
        let attempt = self.attempt.as_ref().expect("phase checked above");
        attempt
            .progress
            .drain_set()
            .ok_or(RotationError::MissingFrozenFence {
                direction: Direction::RelayToConnector,
            })
    }

    /// Send the owner commit decision.  This is deliberately separate from
    /// the connector's activation acknowledgement.
    pub fn commit(
        &mut self,
        identity: &RotationAttemptIdentity,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        self.ensure_attempt(identity, RotationPhase::Committing)?;
        self.check_deadline(now_ms)?;
        let attempt = self.attempt.as_mut().expect("phase checked above");
        attempt
            .progress
            .send_commit()
            .map_err(|_| RotationError::DrainIncomplete)
    }

    /// Acknowledge candidate activation.  Once this succeeds, abort is
    /// permanently forbidden and a timeout enters recovery instead of
    /// restoring the old carrier.
    pub fn committed(
        &mut self,
        identity: &RotationAttemptIdentity,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        self.ensure_attempt(identity, RotationPhase::Committing)?;
        self.check_deadline(now_ms)?;
        let attempt = self.attempt.as_mut().expect("phase checked above");
        attempt
            .progress
            .accept_commit()
            .map_err(|_| RotationError::CommitNotSent)?;
        self.phase = RotationPhase::Retiring;
        Ok(())
    }

    /// Send RETIRE after the replacement has been activated.
    pub fn retire(
        &mut self,
        identity: &RotationAttemptIdentity,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        self.ensure_attempt(identity, RotationPhase::Retiring)?;
        self.check_deadline(now_ms)?;
        let attempt = self.attempt.as_mut().expect("phase checked above");
        attempt
            .progress
            .send_retire()
            .map_err(|_| RotationError::CommitNotAccepted)
    }

    /// Record one side's close evidence for the old carrier.  Active
    /// transition is possible only after both endpoint attestations are
    /// present.  Evidence after the deadline is accepted as a forced
    /// retirement and remains visible in diagnostics.
    pub fn old_socket_closed(
        &mut self,
        identity: &RotationAttemptIdentity,
        side: RotationSide,
        evidence: ClosureEvidence,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        self.ensure_attempt(identity, RotationPhase::Retiring)?;
        let (old_connection_id, overlap_deadline_ms, retire_sent) = {
            let attempt = self.attempt.as_ref().expect("phase checked above");
            (
                attempt.identity.old_connection_id.clone(),
                attempt.overlap_deadline_ms,
                matches!(attempt.progress.retirement(), Some(Retirement::Sent { .. })),
            )
        };
        if !retire_sent {
            return Err(RotationError::RetireNotSent);
        }
        validate_identifier("connection_id", &evidence.connection_id)?;
        if evidence.connection_id != old_connection_id {
            return Err(RotationError::ConnectionMismatch);
        }
        if !evidence.is_complete() {
            return Err(RotationError::IncompleteClosureEvidence);
        }
        let complete = {
            let attempt = self.attempt.as_mut().expect("phase checked above");
            attempt
                .progress
                .close_old_socket(side)
                .map_err(|_| RotationError::RetireNotSent)?
                .is_closed()
        };
        if now_ms >= overlap_deadline_ms {
            self.retirement_record = self.retirement_record.deadline_forced();
        }
        if complete {
            self.allocated_connections.remove(&old_connection_id);
            // Closure evidence at or after the absolute overlap deadline is a
            // deadline-forced retirement, not a demotion: protocol.md retires
            // the lingering old transport after commit ("Absolute overlap
            // deadline: after commit, forcibly close any old transport still
            // lingering") and ends the attempt on the committed candidate
            // ("`ROTATE_COMPLETE` ends the attempt after retirement evidence;
            // deadline-forced closure is recorded distinctly").  The state
            // diagram has no `Retiring --> Recovering` edge, and payload
            // admission already resumed on the new generation at COMMIT, so a
            // fresh generation would protect nothing here.  The forced flag
            // above keeps the distinction visible in diagnostics; the strict
            // recover-or-fail rule still governs every pre-commit phase.
            let (new_generation, new_connection_id) = {
                let attempt = self.attempt.as_ref().expect("phase checked above");
                (
                    attempt.identity.new_generation,
                    attempt.identity.new_connection_id.clone(),
                )
            };
            self.active_generation = new_generation;
            self.active_connection_id = new_connection_id;
            self.attempt = None;
            self.phase = RotationPhase::Active;
            self.recovery_episode_deadline = None;
            self.recovery_attempts = 0;
        }
        Ok(())
    }

    /// Alias matching the `ROTATE_RETIRED` control acknowledgement.
    pub fn retired(
        &mut self,
        identity: &RotationAttemptIdentity,
        side: RotationSide,
        evidence: ClosureEvidence,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.old_socket_closed(identity, side, evidence, now_ms)
    }

    /// Absolute time after which a committed handover in `Retiring` completes
    /// on the owner's deadline-forced closure alone.  The old transport itself
    /// is force-closed at the overlap deadline; this bounds only how long the
    /// owner keeps waiting for the connector's `ROTATE_RETIRED` attestation,
    /// by one handshake budget, before recording it as missing.  `None`
    /// outside `Retiring`.
    #[must_use]
    pub fn missing_retirement_deadline_ms(&self) -> Option<RotationTime> {
        if self.phase != RotationPhase::Retiring {
            return None;
        }
        let attempt = self.attempt.as_ref()?;
        attempt
            .overlap_deadline_ms
            .checked_add(self.config.handshake_timeout_ms)
    }

    /// Complete a committed handover whose connector never sent
    /// `ROTATE_RETIRED`.
    ///
    /// protocol.md: "Absolute overlap deadline: after commit, forcibly close
    /// any old transport still lingering" and "`ROTATE_COMPLETE` ends the
    /// attempt after retirement evidence; deadline-forced closure is recorded
    /// distinctly."  After the overlap deadline the owner has force-closed the
    /// old transport; once the bounded post-deadline grace of
    /// [`Self::missing_retirement_deadline_ms`] has also elapsed with no
    /// connector attestation, that forced closure is the only retirement
    /// evidence there will ever be.  The attempt then completes on the
    /// committed candidate with `connector_retirement_missing` recorded
    /// distinctly, the old identifier stays fenced in the immutable history,
    /// and a later `ROTATE_RETIRED` for this attempt is stale.  This is never
    /// a demotion: the old generation is not promoted again and no budget is
    /// extended.  It is refused while the connector attestation is present
    /// (the ordinary [`Self::old_socket_closed`] path completes those) or
    /// before the grace has elapsed.
    pub fn force_retire_without_connector_evidence(
        &mut self,
        identity: &RotationAttemptIdentity,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        self.ensure_attempt(identity, RotationPhase::Retiring)?;
        let (old_connection_id, overlap_deadline_ms, retire_sent, connector_closed) = {
            let attempt = self.attempt.as_ref().expect("phase checked above");
            (
                attempt.identity.old_connection_id.clone(),
                attempt.overlap_deadline_ms,
                matches!(attempt.progress.retirement(), Some(Retirement::Sent { .. })),
                attempt
                    .progress
                    .old_socket()
                    .is_closed_by(RotationSide::Connector),
            )
        };
        if !retire_sent {
            return Err(RotationError::RetireNotSent);
        }
        if connector_closed {
            return Err(RotationError::ConnectorRetirementPresent);
        }
        let grace_deadline_ms = overlap_deadline_ms
            .checked_add(self.config.handshake_timeout_ms)
            .ok_or(RotationError::DeadlineOverflow)?;
        if now_ms < grace_deadline_ms {
            return Err(RotationError::RetirementGraceNotElapsed {
                now: now_ms,
                deadline: grace_deadline_ms,
            });
        }
        let (new_generation, new_connection_id) = {
            let attempt = self.attempt.as_mut().expect("phase checked above");
            attempt
                .progress
                .close_old_socket(RotationSide::Owner)
                .map_err(|_| RotationError::RetireNotSent)?;
            (
                attempt.identity.new_generation,
                attempt.identity.new_connection_id.clone(),
            )
        };
        self.retirement_record = RetirementRecord::DeadlineForcedConnectorMissing;
        self.allocated_connections.remove(&old_connection_id);
        self.active_generation = new_generation;
        self.active_connection_id = new_connection_id;
        self.attempt = None;
        self.phase = RotationPhase::Active;
        self.recovery_episode_deadline = None;
        self.recovery_attempts = 0;
        self.assert_socket_bound();
        Ok(())
    }

    /// Begin a coordinated abort while the old socket is still authoritative.
    /// A commit decision, even if its acknowledgement is uncertain, cannot be
    /// aborted or rolled back.
    pub fn abort(
        &mut self,
        identity: &RotationAttemptIdentity,
        now_ms: RotationTime,
        reason: RecoveryReason,
    ) -> Result<(), RotationError> {
        self.start_abort(identity, now_ms, reason, AbortSource::Local)
    }

    /// Apply a matching ROTATE_ABORT from the owner on the ordered control
    /// connection. Both proofs can be present here while the connector's last
    /// proof is still in flight. Only the owner decides whether to commit.
    /// A timeout, a socket close or an uncertain decision is never this event.
    pub fn receive_owner_abort(
        &mut self,
        identity: &RotationAttemptIdentity,
        now_ms: RotationTime,
        reason: RecoveryReason,
    ) -> Result<(), RotationError> {
        self.start_abort(identity, now_ms, reason, AbortSource::OwnerDecision)
    }

    fn start_abort(
        &mut self,
        identity: &RotationAttemptIdentity,
        now_ms: RotationTime,
        reason: RecoveryReason,
        source: AbortSource,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        match (self.phase, source) {
            (RotationPhase::Preparing | RotationPhase::Quiescing | RotationPhase::Draining, _)
            | (RotationPhase::Committing, AbortSource::OwnerDecision) => {}
            _ => {
                return Err(RotationError::InvalidPhase {
                    expected: RotationPhase::Draining,
                    actual: self.phase,
                });
            }
        }
        self.ensure_attempt(identity, self.phase)?;
        self.check_deadline(now_ms)?;
        let attempt = self.attempt.as_mut().expect("phase checked above");
        if attempt.progress.commit_sent() || attempt.progress.commit_accepted() {
            return Err(RotationError::CommitCannotRollback);
        }
        attempt.recovery_reason = Some(reason);
        self.phase = RotationPhase::Aborting;
        Ok(())
    }

    /// Retire a `Preparing` attempt that was never published to the peer.
    ///
    /// The coordinator reserves an attempt before it can send
    /// `ROTATE_PREPARE` (its attachment ticket is issued first).  Until that
    /// message is queued the peer has never heard of the attempt and holds
    /// no candidate for it, so there is nothing to abort bilaterally: no
    /// `ROTATE_ABORT` is sent and no closure evidence is recorded for either
    /// side.  The reservation is simply released.  The generation and the
    /// connection identifier stay consumed, exactly as after an abort.
    ///
    /// Only the caller knows whether `ROTATE_PREPARE` left; it must not call
    /// this for an attempt whose `ROTATE_PREPARE` was queued or sent.  The
    /// machine refuses what it can see: any phase but `Preparing`, another
    /// attempt, and an attempt whose candidate is already ready.  No deadline
    /// is checked, because no peer state depends on this attempt.
    pub fn retire_unpublished(
        &mut self,
        identity: &RotationAttemptIdentity,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        self.ensure_attempt(identity, RotationPhase::Preparing)?;
        let attempt = self.attempt.as_ref().expect("phase checked above");
        if attempt.progress.candidate_ready() {
            return Err(RotationError::AttemptMismatch);
        }
        let new_connection_id = attempt.identity.new_connection_id.clone();
        self.allocated_connections.remove(&new_connection_id);
        self.attempt = None;
        self.phase = RotationPhase::Active;
        self.recovery_episode_deadline = None;
        self.recovery_attempts = 0;
        self.assert_socket_bound();
        Ok(())
    }

    /// Record one side's candidate close evidence during a known abort.  Both
    /// sides must release the candidate before old writers resume.
    pub fn candidate_closed(
        &mut self,
        identity: &RotationAttemptIdentity,
        side: RotationSide,
        evidence: ClosureEvidence,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        if self.phase != RotationPhase::Aborting && self.phase != RotationPhase::Recovering {
            return Err(RotationError::InvalidPhase {
                expected: RotationPhase::Aborting,
                actual: self.phase,
            });
        }
        self.ensure_attempt(identity, self.phase)?;
        let (new_connection_id, overlap_deadline_ms, is_recovery_attempt, recovery_socket_reserved) = {
            let attempt = self.attempt.as_ref().expect("phase checked above");
            (
                attempt.identity.new_connection_id.clone(),
                attempt.overlap_deadline_ms,
                attempt.progress.is_recovery(),
                attempt.progress.recovery_socket() == Some(RecoverySocket::Reserved),
            )
        };
        validate_identifier("connection_id", &evidence.connection_id)?;
        if evidence.connection_id != new_connection_id {
            return Err(RotationError::ConnectionMismatch);
        }
        if !evidence.is_complete() {
            return Err(RotationError::IncompleteClosureEvidence);
        }
        let was_recovering = self.phase == RotationPhase::Recovering;
        if was_recovering && is_recovery_attempt && !recovery_socket_reserved {
            return Err(RotationError::RecoverySocketNotReserved);
        }
        let complete = {
            let attempt = self.attempt.as_mut().expect("phase checked above");
            attempt.progress.close_candidate_socket(side).is_closed()
        };
        if complete {
            let removed = self.allocated_connections.remove(&new_connection_id);
            if was_recovering && is_recovery_attempt {
                if !removed {
                    return Err(RotationError::ConnectionNotAllocated);
                }
                // `recovery_socket_reserved` was checked above, so the
                // reservation is `Reserved` and this release cannot refuse.
                if let Some(attempt) = self.attempt.as_mut() {
                    attempt
                        .progress
                        .release_recovery_socket()
                        .map_err(|_| RotationError::RecoverySocketNotReserved)?;
                }
            }
            if !was_recovering {
                if now_ms >= overlap_deadline_ms {
                    self.enter_recovery_in_place(RecoveryReason::Deadline);
                } else {
                    self.attempt = None;
                    self.phase = RotationPhase::Active;
                    self.recovery_episode_deadline = None;
                    self.recovery_attempts = 0;
                }
            }
        } else if now_ms >= overlap_deadline_ms {
            self.enter_recovery_in_place(RecoveryReason::Deadline);
        }
        Ok(())
    }

    /// Alias matching the `ROTATE_ABORTED` control acknowledgement.
    pub fn aborted(
        &mut self,
        identity: &RotationAttemptIdentity,
        side: RotationSide,
        evidence: ClosureEvidence,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.candidate_closed(identity, side, evidence, now_ms)
    }

    /// Enter retained-state recovery immediately when an authenticated data
    /// transport is lost.  This is separate from [`Self::tick`]: a carrier
    /// failure in `Committing` or `Retiring` cannot wait for the overlap timer
    /// and cannot restore an old generation after an accepted commit.
    pub fn transport_lost(
        &mut self,
        identity: &RotationAttemptIdentity,
        now_ms: RotationTime,
        reason: RecoveryReason,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        if self.phase == RotationPhase::Closed {
            return Err(RotationError::Closed);
        }
        if self.phase == RotationPhase::Active {
            self.validate_attempt_identity(
                identity,
                self.active_generation,
                &self.active_connection_id,
            )?;
        } else if let Some(attempt) = self.attempt.as_ref() {
            if &attempt.identity != identity {
                return Err(RotationError::AttemptMismatch);
            }
        } else if self.phase != RotationPhase::Recovering {
            return Err(RotationError::MissingAttempt);
        } else {
            self.validate_attempt_identity(
                identity,
                self.active_generation,
                &self.active_connection_id,
            )?;
        }
        self.enter_recovery_in_place(reason);
        Ok(())
    }

    /// Start one bounded recovery attempt after its abandoned carriers have
    /// been released.  `episode_deadline_ms` is the local monotonic deadline
    /// retained from RECOVERY_BEGIN; it is immutable for every retry and its
    /// budget includes closure, attachment, replay and readiness.
    pub fn begin_recovery(
        &mut self,
        identity: RotationAttemptIdentity,
        roster: StreamRoster,
        now_ms: RotationTime,
        reason: RecoveryReason,
        episode_deadline_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        if self.phase == RotationPhase::Closed {
            return Err(RotationError::Closed);
        }
        if self.phase != RotationPhase::Active && self.phase != RotationPhase::Recovering {
            return Err(RotationError::InvalidPhase {
                expected: RotationPhase::Recovering,
                actual: self.phase,
            });
        }
        let (expected_old_generation, expected_old_connection_id) = self.recovery_anchor();
        self.validate_recovery_identity(
            &identity,
            expected_old_generation,
            &expected_old_connection_id,
        )?;
        validate_roster(&roster, self.config.max_roster_entries)?;
        validate_identifier("snapshot_id", &roster.snapshot_id)?;
        // A recovery retry must keep its episode's immutable roster.  The
        // roster a *scheduled* attempt fixed at QUIESCE is a different object
        // with its own snapshot identity: a handover abandoned by old-carrier
        // loss starts a fresh episode, so its QUIESCE snapshot must not be
        // mistaken for an episode roster this attempt has to match.
        if let Some(attempt) = self.attempt.as_ref()
            && let Some(previous_roster) = attempt.progress.recovery_roster()
            && previous_roster.as_ref() != &roster
        {
            return Err(RotationError::RecoveryRosterMismatch);
        }
        let recovery_deadline = self.validate_recovery_deadline(now_ms, episode_deadline_ms)?;
        if !self.allocated_connections.is_empty() {
            return Err(RotationError::RecoveryResourcesNotReleased);
        }
        if self.recovery_attempts >= MAX_RECOVERY_ATTEMPTS {
            return Err(RotationError::RecoveryAttemptLimitExceeded {
                maximum: MAX_RECOVERY_ATTEMPTS,
            });
        }
        if identity.new_generation <= self.generation_high_watermark {
            return Err(RotationError::GenerationNotMonotonic {
                previous: self.generation_high_watermark,
                proposed: identity.new_generation,
            });
        }
        let attempt = AttemptState::new_with_deadline(
            identity,
            now_ms,
            self.config,
            Some(recovery_deadline),
            AttemptProgress::recovery(roster),
        )?;
        let mut attempt = attempt;
        attempt.recovery_reason = Some(reason);
        let recovery_attempts = self.recovery_attempts.checked_add(1).ok_or(
            RotationError::RecoveryAttemptLimitExceeded {
                maximum: MAX_RECOVERY_ATTEMPTS,
            },
        )?;
        self.claim_connection_id(&attempt.identity.new_connection_id)?;
        self.generation_high_watermark = attempt.identity.new_generation;
        self.recovery_episode_deadline = Some(recovery_deadline);
        self.recovery_attempts = recovery_attempts;
        self.attempt = Some(Box::new(attempt));
        self.phase = RotationPhase::Recovering;
        self.assert_socket_bound();
        Ok(())
    }

    /// Alias for callers that treat recovery as a phase transition event.
    pub fn recover(
        &mut self,
        identity: RotationAttemptIdentity,
        roster: StreamRoster,
        now_ms: RotationTime,
        reason: RecoveryReason,
        episode_deadline_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.begin_recovery(identity, roster, now_ms, reason, episode_deadline_ms)
    }

    /// Allocate the single replacement recovery transport.  This helper makes
    /// the two-data-socket bound explicit even when a failed old transport is
    /// still awaiting close evidence.
    pub fn reserve_recovery_socket(&mut self, now_ms: RotationTime) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        if self.phase != RotationPhase::Recovering {
            return Err(RotationError::InvalidPhase {
                expected: RotationPhase::Recovering,
                actual: self.phase,
            });
        }
        self.check_deadline(now_ms)?;
        if !self.allocated_connections.is_empty() {
            return Err(RotationError::RecoveryResourcesNotReleased);
        }
        if self.allocated_connections.len() >= MAX_DATA_SOCKETS as usize {
            return Err(RotationError::SocketBoundExceeded);
        }
        let Some(attempt) = self.attempt.as_ref() else {
            return Err(RotationError::MissingAttempt);
        };
        let Some(recovery_socket) = attempt.progress.recovery_socket() else {
            return Err(RotationError::RecoveryBeginRequired);
        };
        if self.recovery_episode_deadline.is_none() {
            return Err(RotationError::RecoveryBeginRequired);
        }
        if recovery_socket != RecoverySocket::NeverReserved {
            return Err(RotationError::RecoverySocketAlreadyReserved);
        }
        let connection_id = attempt.identity.new_connection_id.clone();
        if !self.allocated_connections.insert(connection_id) {
            return Err(RotationError::ConnectionReuse);
        }
        let attempt = self.attempt.as_mut().ok_or(RotationError::MissingAttempt)?;
        attempt
            .progress
            .reserve_recovery_socket()
            .map_err(|_| RotationError::RecoverySocketAlreadyReserved)
    }

    /// Release one failed/retired recovery transport after explicit close
    /// evidence.  The connection ID is required so a stale close cannot free a
    /// different carrier.
    pub fn release_recovery_socket(
        &mut self,
        connection_id: impl Into<String>,
        evidence: ClosureEvidence,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.close_for_recovery(connection_id, evidence, now_ms)
    }

    /// Record explicit physical close evidence while recovering.  A new
    /// recovery candidate cannot be reserved while any prior carrier remains
    /// allocated, even if the phase has already changed to `Recovering`.
    pub fn close_for_recovery(
        &mut self,
        connection_id: impl Into<String>,
        evidence: ClosureEvidence,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        if self.phase != RotationPhase::Recovering {
            return Err(RotationError::InvalidPhase {
                expected: RotationPhase::Recovering,
                actual: self.phase,
            });
        }
        let connection_id = connection_id.into();
        validate_identifier("connection_id", &connection_id)?;
        validate_identifier("connection_id", &evidence.connection_id)?;
        if evidence.connection_id != connection_id || !evidence.is_complete() {
            return Err(RotationError::IncompleteClosureEvidence);
        }
        let known_to_attempt = self
            .attempt
            .as_ref()
            .map(|attempt| {
                connection_id == attempt.identity.old_connection_id
                    || connection_id == attempt.identity.new_connection_id
            })
            .unwrap_or(connection_id == self.active_connection_id);
        if !known_to_attempt {
            return Err(RotationError::ConnectionMismatch);
        }
        if !self.allocated_connections.remove(&connection_id) {
            return Err(RotationError::ConnectionNotAllocated);
        }
        if let Some(attempt) = self.attempt.as_mut()
            && connection_id == attempt.identity.new_connection_id
            && attempt.progress.recovery_socket() == Some(RecoverySocket::Reserved)
        {
            // A reservation that was never made or is already released has
            // nothing to release; only `Reserved` moves to `Released`.
            attempt
                .progress
                .release_recovery_socket()
                .map_err(|_| RotationError::RecoverySocketNotReserved)?;
        }
        Ok(())
    }

    /// Apply per-stream verdicts produced by the sequence agent's
    /// `StreamState::reconcile` operation and activate the fresh carrier.
    /// Rotation validates only bounded shape and the immutable roster; it does
    /// not duplicate sequence, terminal, credit, or retained-history logic.
    pub fn reconcile_validated(
        &mut self,
        identity: &RotationAttemptIdentity,
        verdicts: impl IntoIterator<Item = ValidatedRecovery>,
        now_ms: RotationTime,
    ) -> Result<RecoveryReport, RotationError> {
        self.check_reconciliation(identity, now_ms)?;
        let maximum = self.config.max_roster_entries;
        let mut verdict_iter = verdicts.into_iter();
        let verdicts: Vec<ValidatedRecovery> = verdict_iter
            .by_ref()
            .take(maximum.saturating_add(1))
            .collect();
        if verdicts.len() > maximum || verdict_iter.next().is_some() {
            return Err(RotationError::RosterTooLarge {
                count: verdicts.len(),
                maximum,
            });
        }
        let roster = self.activation_roster()?;
        // Keep accepting arbitrary iterator order and distinguishing duplicate
        // IDs from missing streams for other callers.
        let ordered = verdicts
            .iter()
            .map(ValidatedRecovery::stream_id)
            .eq(roster.stream_ids.iter().copied());
        let mut seen = (!ordered).then(BTreeSet::new);
        let mut failures = Vec::new();
        for verdict in &verdicts {
            let id = verdict.stream_id();
            if id == 0 || seen.as_mut().is_some_and(|ids| !ids.insert(id)) {
                return Err(RotationError::InvalidRecoveryVerdict);
            }
            if !verdict.is_ready() {
                return Err(RotationError::RecoveryReplayPending);
            }
            if let Some(pair) = verdict.failures() {
                failures.extend(pair);
            }
        }
        if seen.is_some_and(|ids| !ids.into_iter().eq(roster.stream_ids.iter().copied())) {
            return Err(RotationError::RecoveryRosterMismatch);
        }
        failures.sort_unstable_by_key(|failure| {
            (failure.stream_id, direction_index(failure.direction))
        });

        Ok(self.finish_recovery(identity, failures))
    }

    /// Start checking the fresh READY pair in the attempt's stream order.
    /// This does not reserve a socket, advance the clock or activate anything.
    pub fn recovery_readiness(
        &self,
        identity: &RotationAttemptIdentity,
        expected: &StreamRoster,
    ) -> Result<RecoveryReadiness, RotationError> {
        self.ensure_attempt(identity, RotationPhase::Recovering)?;
        let roster = self
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.progress.recovery_roster())
            .ok_or(RotationError::RecoveryBeginRequired)?;
        if roster.as_ref() != expected {
            return Err(RotationError::RecoveryRosterMismatch);
        }
        Ok(RecoveryReadiness {
            roster: Arc::clone(roster),
            checked: 0,
            pending: false,
        })
    }

    /// Activate a successful, complete READY pair. Use `reconcile_validated`
    /// when reporting per-stream failures or unordered results.
    pub fn reconcile_ready(
        &mut self,
        identity: &RotationAttemptIdentity,
        check: &RecoveryReadiness,
        now_ms: RotationTime,
    ) -> Result<RecoveryReport, RotationError> {
        self.check_reconciliation(identity, now_ms)?;
        let roster = self.activation_roster()?;
        if !Arc::ptr_eq(roster, &check.roster) || check.checked != roster.stream_ids.len() {
            return Err(RotationError::RecoveryRosterMismatch);
        }
        if check.pending {
            return Err(RotationError::RecoveryReplayPending);
        }
        Ok(self.finish_recovery(identity, Vec::new()))
    }

    fn check_reconciliation(
        &mut self,
        identity: &RotationAttemptIdentity,
        now_ms: RotationTime,
    ) -> Result<(), RotationError> {
        self.observe_time(now_ms)?;
        self.ensure_attempt(identity, RotationPhase::Recovering)?;
        self.check_deadline(now_ms)?;
        Ok(())
    }

    fn activation_roster(&self) -> Result<&Arc<StreamRoster>, RotationError> {
        let Some(attempt) = self.attempt.as_ref() else {
            return Err(RotationError::MissingAttempt);
        };
        let Some(recovery_socket) = attempt.progress.recovery_socket() else {
            return Err(RotationError::RecoveryBeginRequired);
        };
        if self.recovery_episode_deadline.is_none() {
            return Err(RotationError::RecoveryBeginRequired);
        }
        if recovery_socket != RecoverySocket::Reserved {
            return Err(RotationError::RecoverySocketNotReserved);
        }
        if self.allocated_connections.len() != 1
            || !self
                .allocated_connections
                .contains(&attempt.identity.new_connection_id)
        {
            return Err(RotationError::RecoveryResourcesNotReleased);
        }
        if attempt.progress.candidate_socket().any_closed() {
            // A one-sided close record means the candidate is already in
            // teardown.  It may remain allocated until the second local side
            // releases it, but it can never become the active carrier.
            return Err(RotationError::RecoveryResourcesNotReleased);
        }
        attempt
            .progress
            .recovery_roster()
            .ok_or(RotationError::MissingRoster)
    }

    fn finish_recovery(
        &mut self,
        identity: &RotationAttemptIdentity,
        failures: Vec<RecoveryFailure>,
    ) -> RecoveryReport {
        // The replacement generation is authoritative even when one scoped
        // stream failed.  The runtime can fail those streams while preserving
        // other unaffected streams; it must never reactivate the old carrier.
        self.active_generation = identity.new_generation;
        self.active_connection_id = identity.new_connection_id.clone();
        self.attempt = None;
        self.phase = RotationPhase::Active;
        self.recovery_episode_deadline = None;
        self.recovery_attempts = 0;
        RecoveryReport {
            replay: Vec::new(),
            failures,
        }
    }

    /// Adopt a data socket attached after an idle park.
    ///
    /// The session stayed `Active` with no data carrier. The wake generation
    /// must be strictly greater than every generation this session has used,
    /// and the connection ID must be unused. The machine stays `Active`.
    pub fn adopt_parked_wake(
        &mut self,
        generation: u64,
        connection_id: impl Into<String>,
    ) -> Result<(), RotationError> {
        if self.phase != RotationPhase::Active || self.attempt.is_some() {
            return Err(RotationError::InvalidPhase {
                expected: RotationPhase::Active,
                actual: self.phase,
            });
        }
        let connection_id = connection_id.into();
        validate_identifier("connection_id", &connection_id)?;
        if generation <= self.generation_high_watermark {
            return Err(RotationError::GenerationNotMonotonic {
                previous: self.generation_high_watermark,
                proposed: generation,
            });
        }
        if !Arc::make_mut(&mut self.used_connection_ids).insert(connection_id.clone()) {
            return Err(RotationError::ConnectionReuse);
        }
        if self.used_connection_ids.len() > MAX_CONNECTION_ID_HISTORY {
            self.close();
            self.terminal_reason = Some(RotationTerminalReason::ConnectionHistoryExhausted);
            return Err(RotationError::ConnectionHistoryExhausted {
                maximum: MAX_CONNECTION_ID_HISTORY,
            });
        }
        self.allocated_connections.clear();
        self.allocated_connections.insert(connection_id.clone());
        self.active_generation = generation;
        self.active_connection_id = connection_id;
        self.generation_high_watermark = generation;
        Ok(())
    }

    /// Force the state machine closed.  No transport remains allocated.
    pub fn close(&mut self) {
        self.attempt = None;
        self.phase = RotationPhase::Closed;
        self.allocated_connections.clear();
        self.recovery_episode_deadline = None;
        self.recovery_attempts = 0;
    }

    /// Advance deadline handling.  Returns the resulting phase.  At the exact
    /// deadline, successful transition evidence is rejected and recovery is
    /// entered; no phase can extend the original overlap budget.
    pub fn tick(&mut self, now_ms: RotationTime) -> RotationPhase {
        if self.observe_time(now_ms).is_err() {
            return self.phase;
        }
        let Some((handshake_deadline_ms, overlap_deadline_ms)) = self
            .attempt
            .as_ref()
            .map(|attempt| (attempt.handshake_deadline_ms, attempt.overlap_deadline_ms))
        else {
            return self.phase;
        };
        if now_ms < overlap_deadline_ms {
            if self.phase == RotationPhase::Preparing && now_ms >= handshake_deadline_ms {
                self.phase = RotationPhase::Aborting;
            }
            return self.phase;
        }
        if self.phase == RotationPhase::Retiring {
            // After commit the candidate is already activated and serving the
            // retained streams.  protocol.md forces closure of the lingering
            // old transport instead of demoting a committed handover, and its
            // recover-or-fail rule at this deadline is scoped to "an unfinished
            // abort or drain".  Record the forced retirement and leave the
            // phase so the runtime can release the old carrier; the budget is
            // not extended and the old generation is never promoted again.
            self.retirement_record = self.retirement_record.deadline_forced();
            return self.phase;
        }
        self.enter_recovery_in_place(RecoveryReason::Deadline);
        self.phase
    }

    fn ensure_attempt(
        &self,
        identity: &RotationAttemptIdentity,
        expected: RotationPhase,
    ) -> Result<(), RotationError> {
        if self.phase != expected {
            return Err(RotationError::InvalidPhase {
                expected,
                actual: self.phase,
            });
        }
        let Some(attempt) = self.attempt.as_ref() else {
            return Err(RotationError::MissingAttempt);
        };
        if &attempt.identity != identity {
            return Err(RotationError::AttemptMismatch);
        }
        Ok(())
    }

    fn recovery_anchor(&self) -> (u64, String) {
        if let Some(attempt) = self.attempt.as_ref() {
            if attempt.progress.commit_accepted() {
                return (
                    attempt.identity.new_generation,
                    attempt.identity.new_connection_id.clone(),
                );
            }
            return (
                attempt.identity.old_generation,
                attempt.identity.old_connection_id.clone(),
            );
        }
        (self.active_generation, self.active_connection_id.clone())
    }

    fn claim_connection_id(&mut self, connection_id: &str) -> Result<(), RotationError> {
        if self.used_connection_ids.contains(connection_id) {
            return Err(RotationError::ConnectionReuse);
        }
        if self.used_connection_ids.len() >= MAX_CONNECTION_ID_HISTORY {
            // Identifiers are never evicted or reused within a session, so
            // the session can no longer replace its carrier.  Fail closed
            // with a typed fresh-session reason rather than staying `Active`
            // on a socket that will never rotate again.
            self.close();
            self.terminal_reason = Some(RotationTerminalReason::ConnectionHistoryExhausted);
            return Err(RotationError::ConnectionHistoryExhausted {
                maximum: MAX_CONNECTION_ID_HISTORY,
            });
        }
        Arc::make_mut(&mut self.used_connection_ids).insert(connection_id.to_owned());
        Ok(())
    }

    fn check_deadline(&mut self, now_ms: RotationTime) -> Result<(), RotationError> {
        let Some(attempt) = self.attempt.as_ref() else {
            return Err(RotationError::MissingAttempt);
        };
        let deadline = attempt.overlap_deadline_ms;
        if now_ms >= deadline {
            self.enter_recovery_in_place(RecoveryReason::Deadline);
            return Err(RotationError::DeadlineExpired {
                now: now_ms,
                deadline,
            });
        }
        Ok(())
    }

    fn validate_recovery_deadline(
        &self,
        now_ms: RotationTime,
        proposed_deadline_ms: RotationTime,
    ) -> Result<RotationTime, RotationError> {
        if let Some(existing_deadline_ms) = self.recovery_episode_deadline {
            if proposed_deadline_ms != existing_deadline_ms {
                return Err(RotationError::RecoveryDeadlineMismatch {
                    expected: existing_deadline_ms,
                    proposed: proposed_deadline_ms,
                });
            }
            if now_ms >= existing_deadline_ms {
                return Err(RotationError::RecoveryDeadlineExpired {
                    now: now_ms,
                    deadline: existing_deadline_ms,
                });
            }
            return Ok(existing_deadline_ms);
        }
        if now_ms >= proposed_deadline_ms {
            return Err(RotationError::RecoveryDeadlineExpired {
                now: now_ms,
                deadline: proposed_deadline_ms,
            });
        }
        let maximum = now_ms
            .checked_add(self.config.recovery_timeout_ms)
            .ok_or(RotationError::DeadlineOverflow)?;
        if proposed_deadline_ms > maximum {
            return Err(RotationError::RecoveryDeadlineTooFar {
                now: now_ms,
                deadline: proposed_deadline_ms,
                maximum,
            });
        }
        Ok(proposed_deadline_ms)
    }

    fn enter_recovery_in_place(&mut self, reason: RecoveryReason) {
        if let Some(attempt) = self.attempt.as_mut() {
            attempt.recovery_reason = Some(reason);
        }
        self.phase = RotationPhase::Recovering;
        debug_assert!(self.allocated_connections.len() <= MAX_DATA_SOCKETS as usize);
    }

    fn observe_time(&mut self, now_ms: RotationTime) -> Result<(), RotationError> {
        if self.last_time_ms.is_some_and(|last| now_ms < last) {
            return Err(RotationError::ClockWentBackwards {
                previous: self.last_time_ms.expect("checked above"),
                now: now_ms,
            });
        }
        self.last_time_ms = Some(now_ms);
        Ok(())
    }

    fn validate_attempt_identity(
        &self,
        identity: &RotationAttemptIdentity,
        old_generation: u64,
        old_connection_id: &str,
    ) -> Result<(), RotationError> {
        validate_identifier("session_id", &identity.session_id)?;
        validate_identifier("owner_id", &identity.owner_id)?;
        validate_identifier("rotation_id", &identity.rotation_id)?;
        validate_identifier("old_connection_id", &identity.old_connection_id)?;
        validate_identifier("new_connection_id", &identity.new_connection_id)?;
        if identity.session_id != self.session_id
            || identity.owner_id != self.owner_id
            || identity.epoch != self.epoch
        {
            return Err(RotationError::AttemptMismatch);
        }
        if identity.old_generation != old_generation
            || identity.old_connection_id != old_connection_id
        {
            return Err(RotationError::StaleCarrier);
        }
        if identity.new_generation <= identity.old_generation {
            return Err(RotationError::GenerationNotMonotonic {
                previous: identity.old_generation,
                proposed: identity.new_generation,
            });
        }
        if identity.new_generation <= self.generation_high_watermark {
            return Err(RotationError::GenerationNotMonotonic {
                previous: self.generation_high_watermark,
                proposed: identity.new_generation,
            });
        }
        if identity.new_connection_id == identity.old_connection_id {
            return Err(RotationError::ConnectionReuse);
        }
        Ok(())
    }

    fn validate_recovery_identity(
        &self,
        identity: &RotationAttemptIdentity,
        old_generation: u64,
        old_connection_id: &str,
    ) -> Result<(), RotationError> {
        self.validate_attempt_identity(identity, old_generation, old_connection_id)
    }

    fn assert_socket_bound(&self) {
        debug_assert!(self.socket_count() <= MAX_TOTAL_SOCKETS);
    }
}

fn validate_identifier(field: &'static str, value: &str) -> Result<(), RotationError> {
    if value.is_empty() || value.len() > 256 {
        return Err(RotationError::InvalidIdentifier {
            field,
            length: value.len(),
        });
    }
    Ok(())
}

fn direction_index(direction: Direction) -> usize {
    match direction {
        Direction::RelayToConnector => 0,
        Direction::ConnectorToRelay => 1,
    }
}

fn opposite(direction: Direction) -> Direction {
    match direction {
        Direction::RelayToConnector => Direction::ConnectorToRelay,
        Direction::ConnectorToRelay => Direction::RelayToConnector,
    }
}

fn validate_roster(roster: &StreamRoster, maximum: usize) -> Result<(), RotationError> {
    if roster.stream_ids.len() > maximum {
        return Err(RotationError::RosterTooLarge {
            count: roster.stream_ids.len(),
            maximum,
        });
    }
    let mut previous = 0;
    for (index, &stream_id) in roster.stream_ids.iter().enumerate() {
        if stream_id == 0 {
            return Err(RotationError::InvalidStreamId);
        }
        if stream_id <= previous {
            // The accepted prefix is strictly ordered. Only a malformed
            // entry needs a lookup to preserve the precise duplicate error.
            if roster.stream_ids[..index].binary_search(&stream_id).is_ok() {
                return Err(RotationError::DuplicateRosterStream(stream_id));
            }
            return Err(RotationError::RosterNotSorted);
        }
        previous = stream_id;
    }
    Ok(())
}

fn validate_fence_snapshot(
    snapshot: &FenceSnapshot,
    direction: Direction,
    maximum: usize,
) -> Result<(), RotationError> {
    if snapshot.entries.len() > maximum {
        return Err(RotationError::RosterTooLarge {
            count: snapshot.entries.len(),
            maximum,
        });
    }
    let mut previous = 0;
    for (index, entry) in snapshot.entries.iter().enumerate() {
        if entry.stream_id == 0 {
            return Err(RotationError::InvalidStreamId);
        }
        if entry.direction != direction {
            return Err(RotationError::MixedFenceDirections);
        }
        if entry.stream_id <= previous {
            if snapshot.entries[..index]
                .binary_search_by_key(&entry.stream_id, |e| e.stream_id)
                .is_ok()
            {
                return Err(RotationError::DuplicateFenceStream(entry.stream_id));
            }
            return Err(RotationError::FenceRosterNotSorted);
        }
        previous = entry.stream_id;
    }
    // Validate the same wire constraints as digest_with_limit. The digest
    // itself is only needed when checking or sending the proof.
    snapshot
        .validate_with_limit(maximum)
        .map_err(|_| RotationError::FenceDigestUnavailable)?;
    Ok(())
}

fn fence_roster_matches(snapshot: &FenceSnapshot, roster: &StreamRoster) -> bool {
    snapshot
        .entries
        .iter()
        .map(|entry| entry.stream_id)
        .eq(roster.stream_ids.iter().copied())
}

fn same_fence_roster(left: &FenceSnapshot, right: &FenceSnapshot) -> bool {
    // Both snapshots have passed validate_fence_snapshot.
    left.entries
        .iter()
        .map(|e| e.stream_id)
        .eq(right.entries.iter().map(|e| e.stream_id))
}

#[cfg(test)]
fn digest_for_snapshot(snapshot: &FenceSnapshot) -> Result<String, RotationError> {
    digest_for_snapshot_with_limit(snapshot, MAX_ROSTER_ENTRIES)
}

fn digest_for_snapshot_with_limit(
    snapshot: &FenceSnapshot,
    maximum: usize,
) -> Result<String, RotationError> {
    snapshot
        .digest_with_limit(maximum)
        .map_err(|_| RotationError::FenceDigestUnavailable)
}

fn validate_ack_cursors(fences: &FenceSnapshot, proof: &DrainProof) -> Result<(), RotationError> {
    // Wire ACKs normally have exactly the strictly ordered fence roster.
    // Pure callers may supply a permutation. Keep the indexed fallback for
    // those and for the established error precedence on malformed input.
    if proof
        .ack_cursors
        .iter()
        .map(|a| a.stream_id)
        .eq(fences.entries.iter().map(|e| e.stream_id))
    {
        for (ack, fence) in proof.ack_cursors.iter().zip(&fences.entries) {
            check_ack(fence.stream_id, fence.last_emitted, ack.acknowledged)?;
        }
        return Ok(());
    }
    let mut acks = BTreeMap::new();
    for ack in &proof.ack_cursors {
        if ack.stream_id == 0 {
            return Err(RotationError::InvalidStreamId);
        }
        if acks.insert(ack.stream_id, ack.acknowledged).is_some() {
            return Err(RotationError::DuplicateAckStream(ack.stream_id));
        }
    }
    for fence in &fences.entries {
        let Some(ack) = acks.get(&fence.stream_id) else {
            return Err(RotationError::MissingAck(fence.stream_id));
        };
        check_ack(fence.stream_id, fence.last_emitted, *ack)?;
    }
    if acks.len() != fences.entries.len() {
        return Err(RotationError::AckRosterMismatch);
    }
    Ok(())
}

fn check_ack(stream_id: u64, fence: u64, acknowledged: u64) -> Result<(), RotationError> {
    use std::cmp::Ordering;
    match acknowledged.cmp(&fence) {
        Ordering::Less => Err(RotationError::AckBelowFence {
            stream_id,
            fence,
            acknowledged,
        }),
        Ordering::Greater => Err(RotationError::AckAboveFence {
            stream_id,
            fence,
            acknowledged,
        }),
        Ordering::Equal => Ok(()),
    }
}

/// Errors returned by the pure machine.  The variants intentionally preserve
/// phase, identity, deadline, fence, and socket-bound failures for diagnostics
/// without exposing payloads or credentials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RotationError {
    InvalidConfig(&'static str),
    InvalidIdentifier {
        field: &'static str,
        length: usize,
    },
    InvalidEpoch,
    InvalidGeneration(u64),
    DeadlineOverflow,
    InvalidPhase {
        expected: RotationPhase,
        actual: RotationPhase,
    },
    AttemptMismatch,
    StaleCarrier,
    ConnectionReuse,
    ConnectionHistoryExhausted {
        maximum: usize,
    },
    GenerationNotMonotonic {
        previous: u64,
        proposed: u64,
    },
    CandidateNotReady,
    HandshakeDeadlineExpired {
        now: u64,
        deadline: u64,
    },
    DeadlineExpired {
        now: u64,
        deadline: u64,
    },
    RecoveryDeadlineExpired {
        now: u64,
        deadline: u64,
    },
    RecoveryDeadlineTooFar {
        now: u64,
        deadline: u64,
        maximum: u64,
    },
    RecoveryDeadlineMismatch {
        expected: u64,
        proposed: u64,
    },
    MissingRoster,
    SnapshotMismatch,
    RosterMismatch,
    MixedFenceDirections,
    RosterTooLarge {
        count: usize,
        maximum: usize,
    },
    InvalidStreamId,
    DuplicateFenceStream(u64),
    DuplicateRosterStream(u64),
    RosterNotSorted,
    FenceRosterNotSorted,
    FenceDigestUnavailable,
    ConflictingFrozenFence {
        direction: Direction,
    },
    MissingFrozenFence {
        direction: Direction,
    },
    FenceDigestMismatch,
    MissingAck(u64),
    DuplicateAckStream(u64),
    AckBelowFence {
        stream_id: u64,
        fence: u64,
        acknowledged: u64,
    },
    AckAboveFence {
        stream_id: u64,
        fence: u64,
        acknowledged: u64,
    },
    AckRosterMismatch,
    ConflictingDrainProof {
        direction: Direction,
    },
    DrainIncomplete,
    CommitNotSent,
    CommitCannotRollback,
    CommitNotAccepted,
    RetireNotSent,
    /// The connector's `ROTATE_RETIRED` is present, so the ordinary bilateral
    /// closure path completes the attempt; forced completion is not needed.
    ConnectorRetirementPresent,
    /// The bounded post-deadline grace for the connector's retirement
    /// attestation has not elapsed yet.
    RetirementGraceNotElapsed {
        now: u64,
        deadline: u64,
    },
    IncompleteClosureEvidence,
    ConnectionMismatch,
    SocketBoundExceeded,
    SocketUnderflow,
    RecoveryResourcesNotReleased,
    RecoveryBeginRequired,
    RecoverySocketNotReserved,
    RecoverySocketAlreadyReserved,
    ConnectionNotAllocated,
    RecoveryRosterMismatch,
    InvalidRecoveryVerdict,
    RecoveryReplayPending,
    RecoveryAttemptLimitExceeded {
        maximum: u8,
    },
    ClockWentBackwards {
        previous: u64,
        now: u64,
    },
    MissingAttempt,
    Closed,
}

impl fmt::Display for RotationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(formatter, "invalid rotation config: {reason}"),
            Self::InvalidIdentifier { field, length } => {
                write!(formatter, "invalid {field} identifier length {length}")
            }
            Self::InvalidEpoch => formatter.write_str("rotation epoch must be nonzero"),
            Self::InvalidGeneration(generation) => {
                write!(formatter, "invalid generation {generation}")
            }
            Self::DeadlineOverflow => formatter.write_str("rotation deadline overflows the clock"),
            Self::InvalidPhase { expected, actual } => {
                write!(
                    formatter,
                    "rotation phase is {actual:?}, expected {expected:?}"
                )
            }
            Self::AttemptMismatch => formatter.write_str("rotation attempt identity mismatch"),
            Self::StaleCarrier => {
                formatter.write_str("rotation attempt references a stale carrier")
            }
            Self::ConnectionReuse => {
                formatter.write_str("rotation reuses a physical connection ID")
            }
            Self::ConnectionHistoryExhausted { maximum } => write!(
                formatter,
                "connection ID history reached its session bound of {maximum}; start a fresh session"
            ),
            Self::GenerationNotMonotonic { previous, proposed } => {
                write!(
                    formatter,
                    "generation {proposed} is not greater than {previous}"
                )
            }
            Self::CandidateNotReady => formatter.write_str("candidate is not ready"),
            Self::HandshakeDeadlineExpired { now, deadline } => {
                write!(
                    formatter,
                    "candidate handshake deadline {deadline} expired at {now}"
                )
            }
            Self::DeadlineExpired { now, deadline } => {
                write!(formatter, "rotation deadline {deadline} expired at {now}")
            }
            Self::RecoveryDeadlineExpired { now, deadline } => write!(
                formatter,
                "recovery episode deadline {deadline} expired at {now}"
            ),
            Self::RecoveryDeadlineTooFar {
                now,
                deadline,
                maximum,
            } => write!(
                formatter,
                "recovery episode deadline {deadline} at {now} exceeds maximum {maximum}"
            ),
            Self::RecoveryDeadlineMismatch { expected, proposed } => write!(
                formatter,
                "recovery episode deadline {proposed} does not match immutable {expected}"
            ),
            Self::MissingRoster => formatter.write_str("rotation has no stream roster"),
            Self::SnapshotMismatch => formatter.write_str("rotation snapshot mismatch"),
            Self::RosterMismatch => formatter.write_str("rotation fence rosters differ"),
            Self::MixedFenceDirections => formatter.write_str("fence snapshot mixes directions"),
            Self::RosterTooLarge { count, maximum } => {
                write!(
                    formatter,
                    "rotation roster has {count} entries, maximum {maximum}"
                )
            }
            Self::InvalidStreamId => formatter.write_str("stream ID must be nonzero"),
            Self::DuplicateFenceStream(stream_id) => {
                write!(formatter, "duplicate fence for stream {stream_id}")
            }
            Self::DuplicateRosterStream(stream_id) => {
                write!(formatter, "duplicate roster stream {stream_id}")
            }
            Self::RosterNotSorted => formatter.write_str("roster stream IDs are not sorted"),
            Self::FenceRosterNotSorted => formatter.write_str("fence stream IDs are not sorted"),
            Self::FenceDigestUnavailable => formatter.write_str("fence snapshot failed validation"),
            Self::ConflictingFrozenFence { direction } => {
                write!(formatter, "conflicting frozen fence for {direction:?}")
            }
            Self::MissingFrozenFence { direction } => {
                write!(formatter, "missing frozen fence for {direction:?}")
            }
            Self::FenceDigestMismatch => formatter.write_str("drain proof fence digest mismatch"),
            Self::MissingAck(stream_id) => write!(
                formatter,
                "missing drain acknowledgement for stream {stream_id}"
            ),
            Self::DuplicateAckStream(stream_id) => write!(
                formatter,
                "duplicate drain acknowledgement for stream {stream_id}"
            ),
            Self::AckBelowFence {
                stream_id,
                fence,
                acknowledged,
            } => write!(
                formatter,
                "stream {stream_id} acknowledgement {acknowledged} is below fence {fence}"
            ),
            Self::AckAboveFence {
                stream_id,
                fence,
                acknowledged,
            } => write!(
                formatter,
                "stream {stream_id} acknowledgement {acknowledged} is above fence {fence}"
            ),
            Self::AckRosterMismatch => formatter.write_str("drain acknowledgement roster mismatch"),
            Self::ConflictingDrainProof { direction } => {
                write!(formatter, "conflicting drain proof for {direction:?}")
            }
            Self::DrainIncomplete => formatter.write_str("both complete drain proofs are required"),
            Self::CommitNotSent => {
                formatter.write_str("commit acknowledgement arrived before commit")
            }
            Self::CommitCannotRollback => {
                formatter.write_str("accepted or uncertain commit cannot roll back")
            }
            Self::CommitNotAccepted => formatter.write_str("retire requires an accepted commit"),
            Self::RetireNotSent => formatter.write_str("old close evidence arrived before retire"),
            Self::ConnectorRetirementPresent => formatter.write_str(
                "connector retirement evidence is present; bilateral closure completes the attempt",
            ),
            Self::RetirementGraceNotElapsed { now, deadline } => write!(
                formatter,
                "missing-retirement grace has not elapsed at {now} (deadline {deadline})"
            ),
            Self::IncompleteClosureEvidence => {
                formatter.write_str("incomplete physical closure evidence")
            }
            Self::ConnectionMismatch => {
                formatter.write_str("closure evidence references another connection")
            }
            Self::SocketBoundExceeded => formatter.write_str("rotation socket bound exceeded"),
            Self::SocketUnderflow => formatter.write_str("rotation socket count underflow"),
            Self::RecoveryResourcesNotReleased => {
                formatter.write_str("recovery resources still have close evidence outstanding")
            }
            Self::RecoveryBeginRequired => {
                formatter.write_str("recovery candidate requires a validated recovery begin")
            }
            Self::RecoverySocketNotReserved => {
                formatter.write_str("recovery candidate socket is not reserved")
            }
            Self::RecoverySocketAlreadyReserved => {
                formatter.write_str("recovery candidate reservation is single-use for this attempt")
            }
            Self::ConnectionNotAllocated => formatter.write_str("connection is not allocated"),
            Self::RecoveryRosterMismatch => {
                formatter.write_str("recovery requires both directions for every stream")
            }
            Self::InvalidRecoveryVerdict => {
                formatter.write_str("sequence-agent recovery verdict is malformed")
            }
            Self::RecoveryReplayPending => {
                formatter.write_str("recovery replay or peer replay is still pending")
            }
            Self::RecoveryAttemptLimitExceeded { maximum } => write!(
                formatter,
                "recovery attempt limit of {maximum} reached; establish a fresh session"
            ),
            Self::ClockWentBackwards { previous, now } => {
                write!(
                    formatter,
                    "monotonic clock moved backwards from {previous} to {now}"
                )
            }
            Self::MissingAttempt => formatter.write_str("rotation attempt is missing"),
            Self::Closed => formatter.write_str("rotation state is closed"),
        }
    }
}

impl std::error::Error for RotationError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rotation_control::{StreamAck, StreamFence};

    fn state() -> RotationState {
        RotationState::new(
            "session",
            "owner",
            7,
            3,
            "data-old",
            RotationConfig::new(100, 10, 30).expect("valid config"),
        )
        .expect("valid active state")
    }

    fn attempt(new_generation: u64) -> RotationAttemptIdentity {
        RotationAttemptIdentity {
            session_id: "session".to_owned(),
            epoch: 7,
            owner_id: "owner".to_owned(),
            rotation_id: format!("rotation-{new_generation}"),
            old_generation: 3,
            new_generation,
            old_connection_id: "data-old".to_owned(),
            new_connection_id: format!("data-{new_generation}"),
        }
    }

    #[test]
    fn connection_slots_enforce_the_bound_and_reuse_only_vacant_places() {
        let mut sockets = DataConnections::default();
        assert!(sockets.is_empty());
        assert!(sockets.insert("original".into()));
        assert!(!sockets.insert("original".into()));
        assert!(sockets.insert("candidate".into()));
        assert!(!sockets.insert("third".into()));
        assert_eq!(sockets.len(), MAX_DATA_SOCKETS as usize);
        assert!(sockets.remove("original"));
        assert!(!sockets.remove("original"));
        assert!(sockets.contains("candidate"));
        assert!(sockets.insert("next".into()));
        sockets.clear();
        assert!(sockets.is_empty());
    }

    #[test]
    fn staging_a_rotation_shares_history_but_claims_are_independent() {
        let machine = state();
        let mut staged = machine.clone();
        assert!(Arc::ptr_eq(
            &machine.used_connection_ids,
            &staged.used_connection_ids
        ));
        let identity = attempt(4);
        staged.prepare(identity.clone(), 1).unwrap();
        assert!(
            !machine
                .used_connection_ids()
                .contains(&identity.new_connection_id)
        );
        assert!(
            staged
                .used_connection_ids()
                .contains(&identity.new_connection_id)
        );
        assert_eq!(machine.socket_count(), 2);
        assert_eq!(staged.socket_count(), 3);
        assert_eq!(machine.overlap_deadline_ms(), None);
        assert_eq!(staged.overlap_deadline_ms(), staged.status().deadline_ms);
    }

    #[test]
    fn borrowed_attempt_matches_the_owned_rotation_snapshot() {
        fn check(machine: &RotationState) {
            let owned = machine.status();
            let view = machine.attempt_status();
            assert_eq!(view.map(|s| s.identity), owned.attempt.as_ref());
            assert_eq!(view.map(|s| s.started_at_ms), owned.started_at_ms);
            assert_eq!(view.map(|s| s.deadline_ms), owned.deadline_ms);
            assert_eq!(
                view.map_or([false; 2], |s| s.writers_frozen),
                owned.writers_frozen
            );
            assert_eq!(
                view.map_or([false; 2], |s| s.drain_proofs),
                owned.drain_proofs
            );
            assert_eq!(view.is_some_and(|s| s.commit_sent), owned.commit_sent);
        }
        let mut machine = state();
        let identity = attempt(4);
        check(&machine);
        assert!(machine.attempt_status().is_none());
        drain_to_committing(&mut machine, &identity);
        check(&machine);
        let set = machine.drain_set_ref(&identity).unwrap();
        assert_eq!(*set, machine.drain_set(&identity).unwrap());
        assert!(machine.drain_set_ref(&attempt(5)).is_err());
        let view = machine.attempt_status().unwrap();
        assert!(std::ptr::eq(
            view.identity,
            &machine.attempt.as_ref().unwrap().identity
        ));
        assert_eq!(view.writers_frozen, [true; 2]);
        assert_eq!(view.drain_proofs, [true; 2]);
        assert!(!view.commit_sent);
        machine.commit(&identity, 7).unwrap();
        assert!(machine.attempt_status().unwrap().commit_sent);
        check(&machine);
    }

    fn snapshot(snapshot_id: &str, direction: Direction, last_emitted: u64) -> FenceSnapshot {
        FenceSnapshot {
            snapshot_id: snapshot_id.to_owned(),
            entries: vec![
                StreamFence {
                    stream_id: 11,
                    direction,
                    last_emitted,
                },
                StreamFence {
                    stream_id: 12,
                    direction,
                    last_emitted: last_emitted.saturating_add(1),
                },
            ],
        }
    }

    fn proof(snapshot_id: &str, direction: Direction, digest: String) -> DrainProof {
        DrainProof {
            snapshot_id: snapshot_id.to_owned(),
            fence_digest: digest,
            direction,
            ack_cursors: vec![
                crate::rotation_control::StreamAck {
                    stream_id: 11,
                    acknowledged: 2,
                },
                crate::rotation_control::StreamAck {
                    stream_id: 12,
                    acknowledged: 3,
                },
            ],
        }
    }

    fn prepare_to_quiesce(machine: &mut RotationState, identity: &RotationAttemptIdentity) {
        machine.prepare(identity.clone(), 0).expect("prepare");
        machine
            .candidate_ready(identity, 1)
            .expect("candidate ready");
        machine
            .quiesce(identity, StreamRoster::new("snap", vec![11, 12]), 2)
            .expect("quiesce");
    }

    fn recovery_roster() -> StreamRoster {
        StreamRoster::new("recovery", vec![11, 12])
    }

    fn ready_verdict(stream_id: u64) -> ValidatedRecovery {
        ValidatedRecovery(RecoveryVerdict::Ready(stream_id))
    }

    #[test]
    fn recovery_verdict_matches_owned_plan_for_every_direction_and_peer_obligation() {
        let directions = [Direction::RelayToConnector, Direction::ConnectorToRelay];
        for mask in 0..4 {
            let mut sender = crate::StreamState::new(9, 256).unwrap();
            let peer = crate::StreamState::new(9, 256).unwrap();
            let mut expected = Vec::new();
            for direction in directions {
                if mask & (1 << direction.index()) != 0 {
                    sender
                        .send_owned_frame(direction, crate::Frame::data(1, 2, 9, 1, 0, vec![0x55]))
                        .unwrap();
                    expected.push(ReplayRange {
                        stream_id: 9,
                        direction,
                        first_sequence: 1,
                        last_sequence: 1,
                    });
                }
            }
            for (local, remote, replay) in [
                (&sender, &peer, expected.as_slice()),
                (&peer, &sender, &[][..]),
            ] {
                let snapshot = remote.snapshot();
                let ranges = local.reconcile_ranges(&snapshot).unwrap();
                let verdict = ValidatedRecovery::from_sequence_ranges(&ranges).unwrap();
                let owned = local.reconcile(&snapshot).unwrap();
                assert_eq!(
                    verdict,
                    ValidatedRecovery::from_sequence_plan(&owned).unwrap()
                );
                assert_eq!(verdict.stream_id(), 9);
                assert_eq!(verdict.replay_ranges(), replay);
                assert_eq!(verdict.is_ready(), mask == 0);
            }
        }
    }

    #[test]
    fn sequence_ranges_make_the_same_recovery_verdict_as_frame_plan() {
        let mut stream = crate::sequence::StreamState::new(7, 16).expect("stream");
        stream
            .send_frame(
                Direction::RelayToConnector,
                &crate::Frame::data(1, 2, 7, 1, 0, vec![0xaa]),
            )
            .expect("retained frame");
        let peer = crate::sequence::StreamState::new(7, 16)
            .expect("peer")
            .snapshot();

        let plan = stream.reconcile(&peer).expect("frame plan");
        let ranges = stream.reconcile_ranges(&peer).expect("range plan");
        assert_eq!(
            ValidatedRecovery::from_sequence_ranges(&ranges).expect("range verdict"),
            ValidatedRecovery::from_sequence_plan(&plan).expect("frame verdict")
        );
    }

    fn drain_to_committing(machine: &mut RotationState, identity: &RotationAttemptIdentity) {
        prepare_to_quiesce(machine, identity);
        machine
            .frozen(
                identity,
                snapshot("snap", Direction::RelayToConnector, 2),
                Direction::RelayToConnector,
                3,
            )
            .expect("relay frozen");
        machine
            .frozen(
                identity,
                snapshot("snap", Direction::ConnectorToRelay, 2),
                Direction::ConnectorToRelay,
                4,
            )
            .expect("connector frozen");
        let d0 = digest_for_snapshot(
            machine
                .attempt
                .as_ref()
                .expect("attempt")
                .progress
                .frozen_fence(Direction::RelayToConnector)
                .expect("relay fence"),
        )
        .expect("relay digest");
        let d1 = digest_for_snapshot(
            machine
                .attempt
                .as_ref()
                .expect("attempt")
                .progress
                .frozen_fence(Direction::ConnectorToRelay)
                .expect("connector fence"),
        )
        .expect("connector digest");
        machine
            .drained(identity, proof("snap", Direction::RelayToConnector, d0), 5)
            .expect("relay drained");
        machine
            .drained(identity, proof("snap", Direction::ConnectorToRelay, d1), 6)
            .expect("connector drained");
    }

    fn commit_to_retiring(machine: &mut RotationState, identity: &RotationAttemptIdentity) {
        drain_to_committing(machine, identity);
        machine.commit(identity, 7).expect("commit sent");
        machine.committed(identity, 8).expect("commit accepted");
        machine.retire(identity, 9).expect("retire sent");
    }

    #[test]
    fn successful_handover_requires_both_directions_and_close_evidence() {
        let mut machine = state();
        let identity = attempt(4);
        prepare_to_quiesce(&mut machine, &identity);
        machine
            .frozen(
                &identity,
                snapshot("snap", Direction::RelayToConnector, 2),
                Direction::RelayToConnector,
                3,
            )
            .expect("relay frozen");
        machine
            .frozen(
                &identity,
                snapshot("snap", Direction::ConnectorToRelay, 2),
                Direction::ConnectorToRelay,
                4,
            )
            .expect("connector frozen");
        assert_eq!(machine.phase(), RotationPhase::Draining);
        let d0 = digest_for_snapshot(
            machine
                .attempt
                .as_ref()
                .expect("attempt")
                .progress
                .frozen_fence(Direction::RelayToConnector)
                .expect("relay fence"),
        )
        .expect("relay digest");
        let d1 = digest_for_snapshot(
            machine
                .attempt
                .as_ref()
                .expect("attempt")
                .progress
                .frozen_fence(Direction::ConnectorToRelay)
                .expect("connector fence"),
        )
        .expect("connector digest");
        machine
            .drained(&identity, proof("snap", Direction::RelayToConnector, d0), 5)
            .expect("relay drained");
        machine
            .drained(&identity, proof("snap", Direction::ConnectorToRelay, d1), 6)
            .expect("connector drained");
        machine.commit(&identity, 7).expect("commit sent");
        machine.committed(&identity, 8).expect("committed");
        machine.retire(&identity, 9).expect("retire");
        machine
            .old_socket_closed(
                &identity,
                RotationSide::Owner,
                ClosureEvidence::closed("data-old"),
                10,
            )
            .expect("owner close");
        assert_eq!(machine.phase(), RotationPhase::Retiring);
        machine
            .old_socket_closed(
                &identity,
                RotationSide::Connector,
                ClosureEvidence::closed("data-old"),
                11,
            )
            .expect("connector close");
        assert_eq!(machine.phase(), RotationPhase::Active);
        assert_eq!(machine.active_generation(), 4);
        assert_eq!(machine.socket_count(), 2);
    }

    #[test]
    fn forced_local_close_does_not_require_peer_handshake_but_requires_both_sides() {
        let identity = attempt(4);
        let local_only = || ClosureEvidence {
            connection_id: "data-old".to_owned(),
            local_closed: true,
            peer_closed: false,
        };

        let mut machine = state();
        commit_to_retiring(&mut machine, &identity);
        machine
            .old_socket_closed(&identity, RotationSide::Owner, local_only(), 10)
            .expect("owner task joined after forced local close");
        assert_eq!(machine.phase(), RotationPhase::Retiring);
        machine
            .old_socket_closed(&identity, RotationSide::Connector, local_only(), 11)
            .expect("connector task joined after forced local close");
        assert_eq!(machine.phase(), RotationPhase::Active);

        let mut rejected = state();
        commit_to_retiring(&mut rejected, &identity);
        let local_not_closed = ClosureEvidence {
            connection_id: "data-old".to_owned(),
            local_closed: false,
            peer_closed: true,
        };
        assert!(matches!(
            rejected.old_socket_closed(&identity, RotationSide::Owner, local_not_closed, 10,),
            Err(RotationError::IncompleteClosureEvidence)
        ));
        assert_eq!(rejected.phase(), RotationPhase::Retiring);
    }

    #[test]
    fn owner_abort_after_drain_requires_a_current_undecided_attempt() {
        let identity = attempt(4);
        let reason = RecoveryReason::CandidateTransportLost;
        let mut machine = state();
        drain_to_committing(&mut machine, &identity);

        // The local transport event alone cannot authorize an abort.
        assert!(matches!(
            machine.abort(&identity, 7, reason),
            Err(RotationError::InvalidPhase { .. })
        ));
        let mut stale = identity.clone();
        stale.rotation_id = "stale".to_owned();
        assert!(matches!(
            machine.receive_owner_abort(&stale, 8, reason),
            Err(RotationError::AttemptMismatch)
        ));
        assert_eq!(machine.phase(), RotationPhase::Committing);
        machine
            .receive_owner_abort(&identity, 9, reason)
            .expect("the owner's decision crosses the last proof");
        assert_eq!(machine.phase(), RotationPhase::Aborting);
        assert!(machine.commit(&identity, 10).is_err());
        for side in [RotationSide::Connector, RotationSide::Owner] {
            assert_eq!(machine.phase(), RotationPhase::Aborting);
            machine
                .aborted(&identity, side, ClosureEvidence::closed("data-4"), 11)
                .expect("candidate closure");
        }
        assert_eq!(machine.phase(), RotationPhase::Active);
        assert_eq!(machine.active_generation(), 3);
        assert_eq!(machine.generation_high_watermark(), 4);
    }

    #[test]
    fn owner_abort_after_drain_cannot_roll_back_commit_or_extend_the_deadline() {
        let identity = attempt(4);
        let reason = RecoveryReason::CandidateTransportLost;
        let mut machine = state();
        drain_to_committing(&mut machine, &identity);
        machine.commit(&identity, 7).expect("commit sent");
        assert!(matches!(
            machine.receive_owner_abort(&identity, 8, reason),
            Err(RotationError::CommitCannotRollback)
        ));
        machine.committed(&identity, 9).expect("commit still valid");
        assert!(machine.receive_owner_abort(&identity, 10, reason).is_err());
        assert_eq!(machine.phase(), RotationPhase::Retiring);
        let mut expired = state();
        drain_to_committing(&mut expired, &identity);
        assert!(matches!(
            expired.receive_owner_abort(&identity, 30, reason),
            Err(RotationError::DeadlineExpired { .. })
        ));
        assert_eq!(expired.phase(), RotationPhase::Recovering);
    }

    #[test]
    fn abort_releases_candidate_only_after_both_sides_and_consumes_generation() {
        let mut machine = state();
        let identity = attempt(4);
        machine.prepare(identity.clone(), 0).expect("prepare");
        machine
            .candidate_ready(&identity, 1)
            .expect("candidate ready");
        machine
            .abort(&identity, 2, RecoveryReason::CandidateTransportLost)
            .expect("abort");
        assert_eq!(machine.phase(), RotationPhase::Aborting);
        machine
            .candidate_closed(
                &identity,
                RotationSide::Owner,
                ClosureEvidence::closed("data-4"),
                3,
            )
            .expect("owner candidate close");
        assert_eq!(machine.phase(), RotationPhase::Aborting);
        machine
            .candidate_closed(
                &identity,
                RotationSide::Connector,
                ClosureEvidence::closed("data-4"),
                4,
            )
            .expect("connector candidate close");
        assert_eq!(machine.phase(), RotationPhase::Active);
        assert_eq!(machine.generation_high_watermark(), 4);
        assert!(matches!(
            machine.prepare(identity, 5),
            Err(RotationError::GenerationNotMonotonic { .. })
        ));
    }

    /// M6-C275: an attempt the peer never heard of is released without the
    /// bilateral abort.  Its generation and connection identifier stay
    /// consumed, and the machine prepares again at once.
    #[test]
    fn an_unpublished_attempt_is_retired_without_the_bilateral_abort() {
        let mut machine = state();
        let identity = attempt(4);
        machine.prepare(identity.clone(), 0).expect("prepare");
        assert!(matches!(
            machine.retire_unpublished(&attempt(5), 1),
            Err(RotationError::AttemptMismatch)
        ));
        // Past both of its deadlines: nothing at the peer depends on it.
        machine
            .retire_unpublished(&identity, 1_000_000)
            .expect("retire the unpublished attempt");
        assert_eq!(machine.phase(), RotationPhase::Active);
        let status = machine.status();
        assert!(status.attempt.is_none());
        assert_eq!(status.socket_count, 2, "control and the old data socket");
        assert_eq!(machine.generation_high_watermark(), 4);
        assert!(matches!(
            machine.prepare(identity.clone(), 1_000_001),
            Err(RotationError::GenerationNotMonotonic { .. })
        ));
        machine
            .prepare(attempt(5), 1_000_002)
            .expect("the next attempt prepares");
        assert!(matches!(
            machine.retire_unpublished(&identity, 1_000_003),
            Err(RotationError::AttemptMismatch)
        ));
    }

    /// Only a `Preparing` attempt with no ready candidate can be retired
    /// this way; everything later keeps the coordinated abort.
    #[test]
    fn a_ready_or_aborting_attempt_is_not_retired_as_unpublished() {
        let mut ready = state();
        let identity = attempt(4);
        ready.prepare(identity.clone(), 0).expect("prepare");
        ready
            .candidate_ready(&identity, 1)
            .expect("candidate ready");
        assert!(ready.retire_unpublished(&identity, 2).is_err());
        assert_eq!(ready.phase(), RotationPhase::Preparing);

        let mut aborting = state();
        aborting.prepare(identity.clone(), 0).expect("prepare");
        aborting
            .abort(&identity, 1, RecoveryReason::CandidateTransportLost)
            .expect("abort");
        assert!(matches!(
            aborting.retire_unpublished(&identity, 2),
            Err(RotationError::InvalidPhase { .. })
        ));
        assert_eq!(aborting.phase(), RotationPhase::Aborting);
    }

    #[test]
    fn connection_ids_are_single_use_across_aborts_and_recovery() {
        let mut machine = state();
        let first = attempt(4);
        machine.prepare(first.clone(), 0).expect("first prepare");
        machine.candidate_ready(&first, 1).expect("first candidate");
        machine
            .abort(&first, 2, RecoveryReason::CandidateTransportLost)
            .expect("abort");
        machine
            .candidate_closed(
                &first,
                RotationSide::Owner,
                ClosureEvidence::closed("data-4"),
                3,
            )
            .expect("owner close");
        machine
            .candidate_closed(
                &first,
                RotationSide::Connector,
                ClosureEvidence::closed("data-4"),
                4,
            )
            .expect("connector close");

        let mut reused = attempt(5);
        reused.new_connection_id = "data-4".to_owned();
        assert!(matches!(
            machine.prepare(reused, 5),
            Err(RotationError::ConnectionReuse)
        ));
    }

    #[test]
    fn stale_identity_and_cross_session_fences_are_rejected() {
        let mut machine = state();
        let mut stale = attempt(4);
        stale.old_generation = 2;
        assert!(matches!(
            machine.prepare(stale, 0),
            Err(RotationError::StaleCarrier)
        ));
        let identity = attempt(4);
        prepare_to_quiesce(&mut machine, &identity);
        let mut wrong = identity.clone();
        wrong.rotation_id = "other".to_owned();
        assert!(matches!(
            machine.frozen(
                &wrong,
                snapshot("snap", Direction::RelayToConnector, 2),
                Direction::RelayToConnector,
                3,
            ),
            Err(RotationError::AttemptMismatch)
        ));
        assert_eq!(machine.phase(), RotationPhase::Quiescing);
    }

    #[test]
    fn ordered_roster_fast_paths_preserve_duplicate_and_permutation_rules() {
        let dir = Direction::RelayToConnector;
        for (last, roster_error, fence_error) in [
            (
                0,
                RotationError::InvalidStreamId,
                RotationError::InvalidStreamId,
            ),
            (
                2,
                RotationError::DuplicateRosterStream(2),
                RotationError::DuplicateFenceStream(2),
            ),
            (
                4,
                RotationError::DuplicateRosterStream(4),
                RotationError::DuplicateFenceStream(4),
            ),
            (
                3,
                RotationError::RosterNotSorted,
                RotationError::FenceRosterNotSorted,
            ),
        ] {
            let roster = StreamRoster::new("snap", vec![2, 4, last]);
            let entries = roster
                .stream_ids
                .iter()
                .map(|&id| StreamFence::new(id, dir, 1))
                .collect();
            assert_eq!(validate_roster(&roster, 128), Err(roster_error));
            assert_eq!(
                validate_fence_snapshot(&FenceSnapshot::new("snap", entries), dir, 128),
                Err(fence_error)
            );
        }
        let fences = FenceSnapshot::new(
            "snap",
            vec![StreamFence::new(2, dir, 4), StreamFence::new(4, dir, 8)],
        );
        for reversed in [false, true] {
            for (ack, expected) in [
                (
                    3,
                    Err(RotationError::AckBelowFence {
                        stream_id: 2,
                        fence: 4,
                        acknowledged: 3,
                    }),
                ),
                (4, Ok(())),
                (
                    5,
                    Err(RotationError::AckAboveFence {
                        stream_id: 2,
                        fence: 4,
                        acknowledged: 5,
                    }),
                ),
            ] {
                let mut acks = vec![StreamAck::new(2, ack), StreamAck::new(4, 8)];
                if reversed {
                    acks.reverse();
                }
                let proof = DrainProof::new("snap", "digest", dir, acks);
                assert_eq!(validate_ack_cursors(&fences, &proof), expected);
            }
        }
        let proof = DrainProof::new(
            "snap",
            "digest",
            dir,
            vec![StreamAck::new(2, 3), StreamAck::new(2, 4)],
        );
        assert_eq!(
            validate_ack_cursors(&fences, &proof),
            Err(RotationError::DuplicateAckStream(2))
        );
    }

    #[test]
    fn digest_and_ack_fences_block_gaps_and_duplicates() {
        let mut machine = state();
        let identity = attempt(4);
        prepare_to_quiesce(&mut machine, &identity);
        let relay = snapshot("snap", Direction::RelayToConnector, 2);
        let connector = snapshot("snap", Direction::ConnectorToRelay, 2);
        machine
            .frozen(&identity, relay, Direction::RelayToConnector, 3)
            .expect("relay frozen");
        machine
            .frozen(&identity, connector, Direction::ConnectorToRelay, 4)
            .expect("connector frozen");
        let digest = digest_for_snapshot(
            machine
                .attempt
                .as_ref()
                .expect("attempt")
                .progress
                .frozen_fence(Direction::RelayToConnector)
                .expect("relay fence"),
        )
        .expect("digest");
        let mut bad = proof("snap", Direction::RelayToConnector, digest.clone());
        bad.ack_cursors[0].acknowledged = 1;
        assert!(matches!(
            machine.drained(&identity, bad, 5),
            Err(RotationError::AckBelowFence { .. })
        ));
        let mut above = proof("snap", Direction::RelayToConnector, digest.clone());
        above.ack_cursors[0].acknowledged = 3;
        assert!(matches!(
            machine.drained(&identity, above, 5),
            Err(RotationError::AckAboveFence { .. })
        ));
        let good = proof("snap", Direction::RelayToConnector, digest.clone());
        machine
            .drained(&identity, good.clone(), 6)
            .expect("good proof");
        machine
            .drained(&identity, good, 7)
            .expect("duplicate proof is idempotent");
        assert_eq!(machine.phase(), RotationPhase::Draining);
    }

    #[test]
    fn commit_decision_cannot_roll_back_on_uncertain_timeout() {
        let mut machine = state();
        let identity = attempt(4);
        prepare_to_quiesce(&mut machine, &identity);
        machine
            .frozen(
                &identity,
                snapshot("snap", Direction::RelayToConnector, 2),
                Direction::RelayToConnector,
                3,
            )
            .expect("relay frozen");
        machine
            .frozen(
                &identity,
                snapshot("snap", Direction::ConnectorToRelay, 2),
                Direction::ConnectorToRelay,
                4,
            )
            .expect("connector frozen");
        let d0 = digest_for_snapshot(
            machine
                .attempt
                .as_ref()
                .expect("attempt")
                .progress
                .frozen_fence(Direction::RelayToConnector)
                .expect("relay fence"),
        )
        .expect("relay digest");
        let d1 = digest_for_snapshot(
            machine
                .attempt
                .as_ref()
                .expect("attempt")
                .progress
                .frozen_fence(Direction::ConnectorToRelay)
                .expect("connector fence"),
        )
        .expect("connector digest");
        machine
            .drained(&identity, proof("snap", Direction::RelayToConnector, d0), 5)
            .expect("drain relay");
        machine
            .drained(&identity, proof("snap", Direction::ConnectorToRelay, d1), 6)
            .expect("drain connector");
        machine.commit(&identity, 7).expect("commit sent");
        assert!(matches!(
            machine.abort(&identity, 8, RecoveryReason::CommitUncertain),
            Err(RotationError::InvalidPhase { .. })
        ));
        assert_eq!(machine.phase(), RotationPhase::Committing);
        assert_eq!(machine.tick(30), RotationPhase::Recovering);
        assert_ne!(machine.active_generation(), 4);
    }

    #[test]
    fn transport_loss_enters_recovery_immediately_in_committing_and_retiring() {
        let identity = attempt(4);

        let mut committing = state();
        drain_to_committing(&mut committing, &identity);
        let mut stale = identity.clone();
        stale.rotation_id = "stale".to_owned();
        assert!(matches!(
            committing.transport_lost(&stale, 7, RecoveryReason::ControlLost),
            Err(RotationError::AttemptMismatch)
        ));
        assert_eq!(committing.phase(), RotationPhase::Committing);
        committing
            .transport_lost(&identity, 8, RecoveryReason::CandidateTransportLost)
            .expect("committing loss");
        assert_eq!(committing.phase(), RotationPhase::Recovering);

        let mut retiring = state();
        commit_to_retiring(&mut retiring, &identity);
        retiring
            .transport_lost(&identity, 10, RecoveryReason::OldTransportLost)
            .expect("retiring loss");
        assert_eq!(retiring.phase(), RotationPhase::Recovering);
        assert_ne!(retiring.active_generation(), 4);
    }

    /// M7-C44.  protocol.md: only a "Known uncommitted attempt, old healthy"
    /// may coordinate an abort, and the state diagram's `Aborting -->
    /// Recovering: deadline or decision uncertain` edge covers the old
    /// transport disappearing while that abort is in flight.  Recovery must
    /// release both abandoned carriers, anchor on the retained old
    /// generation, and fence the abandoned attempt so a late connector
    /// ABORTED can neither complete the abort nor touch the episode.
    #[test]
    fn old_transport_loss_while_aborting_enters_recovery_and_fences_the_abort() {
        let mut machine = state();
        let identity = attempt(4);
        prepare_to_quiesce(&mut machine, &identity);
        machine
            .abort(&identity, 5, RecoveryReason::CandidateTransportLost)
            .expect("known uncommitted attempt aborts");
        assert_eq!(machine.phase(), RotationPhase::Aborting);
        // The connector has already released its candidate; the owner's own
        // closure is still outstanding when the old transport is lost.
        machine
            .aborted(
                &identity,
                RotationSide::Connector,
                ClosureEvidence::closed("data-4"),
                6,
            )
            .expect("connector closure while aborting");
        assert_eq!(machine.phase(), RotationPhase::Aborting);
        machine
            .transport_lost(&identity, 7, RecoveryReason::OldTransportLost)
            .expect("old loss while aborting enters recovery");
        assert_eq!(machine.phase(), RotationPhase::Recovering);
        assert_eq!(
            machine.status().recovery_reason,
            Some(RecoveryReason::OldTransportLost)
        );
        // Both abandoned carriers are released with explicit closure evidence
        // and the episode anchors on the retained old generation.
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 8)
            .expect("old carrier released");
        machine
            .close_for_recovery("data-4", ClosureEvidence::closed("data-4"), 8)
            .expect("abandoned candidate released");
        assert_eq!(machine.active_generation(), 3);
        assert_eq!(machine.active_connection_id(), "data-old");
        let mut recovery = attempt(5);
        recovery.new_connection_id = "data-recovery".to_owned();
        machine
            .begin_recovery(
                recovery.clone(),
                StreamRoster::new("episode", vec![11, 12]),
                9,
                RecoveryReason::OldTransportLost,
                30,
            )
            .expect("fresh greater generation begins recovery");
        assert_eq!(machine.phase(), RotationPhase::Recovering);
        assert!(machine.socket_count() <= MAX_TOTAL_SOCKETS);
        // A late connector ABORTED for the abandoned attempt is rejected
        // deterministically: it names an attempt the machine no longer owns.
        assert!(matches!(
            machine.aborted(
                &identity,
                RotationSide::Owner,
                ClosureEvidence::closed("data-4"),
                10,
            ),
            Err(RotationError::AttemptMismatch)
        ));
        assert_eq!(machine.phase(), RotationPhase::Recovering);
        assert_eq!(machine.status().attempt.as_ref(), Some(&recovery));
        // Neither abandoned identifier can be reattached.
        let mut reuses_candidate = attempt(6);
        reuses_candidate.new_connection_id = "data-4".to_owned();
        assert!(matches!(
            machine.begin_recovery(
                reuses_candidate,
                StreamRoster::new("episode", vec![11, 12]),
                11,
                RecoveryReason::OldTransportLost,
                30,
            ),
            Err(RotationError::InvalidPhase { .. }) | Err(RotationError::ConnectionReuse)
        ));
    }

    /// M7-C45.  protocol.md: "Absolute overlap deadline: after commit,
    /// forcibly close any old transport still lingering" and "`ROTATE_COMPLETE`
    /// ends the attempt after retirement evidence; deadline-forced closure is
    /// recorded distinctly."  When the connector never sends RETIRED, the
    /// forced closure becomes the only retirement evidence after one bounded
    /// handshake budget past the deadline: the attempt then completes on the
    /// committed candidate, the missing attestation is recorded distinctly,
    /// a later RETIRED is stale, and the session can rotate again.
    #[test]
    fn missing_connector_retirement_completes_after_the_bounded_grace() {
        let mut machine = state();
        let identity = attempt(4);
        commit_to_retiring(&mut machine, &identity);
        // overlap deadline 30 plus the 10 ms handshake budget of `state()`.
        assert_eq!(machine.missing_retirement_deadline_ms(), Some(40));
        // Before the deadline nothing is forced.
        assert!(matches!(
            machine.force_retire_without_connector_evidence(&identity, 29),
            Err(RotationError::RetirementGraceNotElapsed {
                now: 29,
                deadline: 40
            })
        ));
        assert_eq!(machine.tick(30), RotationPhase::Retiring);
        assert!(machine.status().deadline_forced_retirement);
        machine
            .old_socket_closed(
                &identity,
                RotationSide::Owner,
                ClosureEvidence::closed("data-old"),
                30,
            )
            .expect("forced owner close");
        // The grace is exact: one millisecond early is still refused, the
        // phase stays Retiring and the committed candidate keeps serving.
        assert!(matches!(
            machine.force_retire_without_connector_evidence(&identity, 39),
            Err(RotationError::RetirementGraceNotElapsed { .. })
        ));
        assert_eq!(machine.phase(), RotationPhase::Retiring);
        assert!(!machine.status().connector_retirement_missing);
        machine
            .force_retire_without_connector_evidence(&identity, 40)
            .expect("forced completion after the grace");
        assert_eq!(machine.phase(), RotationPhase::Active);
        assert_eq!(machine.active_generation(), 4);
        assert_eq!(machine.active_connection_id(), "data-4");
        assert!(machine.status().deadline_forced_retirement);
        assert!(machine.status().connector_retirement_missing);
        assert_eq!(machine.socket_count(), CONTROL_SOCKETS + 1);
        assert!(machine.missing_retirement_deadline_ms().is_none());
        // A later RETIRED for the completed attempt is stale.
        assert!(matches!(
            machine.retired(
                &identity,
                RotationSide::Connector,
                ClosureEvidence::closed("data-old"),
                41,
            ),
            Err(RotationError::InvalidPhase { .. })
        ));
        assert_eq!(machine.phase(), RotationPhase::Active);
        // The session rotates again on a fresh greater generation; the next
        // attempt starts without the previous attempt's forced markers, and the
        // force-retired identifier is never reused.
        let mut next = attempt(5);
        next.old_generation = 4;
        next.old_connection_id = "data-4".to_owned();
        assert_eq!(
            machine.prepare(next, 42).expect("next scheduled attempt"),
            PrepareResult::Started
        );
        assert_eq!(machine.phase(), RotationPhase::Preparing);
        assert!(!machine.status().deadline_forced_retirement);
        assert!(!machine.status().connector_retirement_missing);
        let mut reuses_retired = attempt(6);
        reuses_retired.old_generation = 4;
        reuses_retired.old_connection_id = "data-4".to_owned();
        reuses_retired.new_connection_id = "data-old".to_owned();
        assert!(matches!(
            machine.prepare(reuses_retired, 43),
            Err(RotationError::InvalidPhase { .. })
        ));
    }

    /// The forced-completion path never bypasses a present attestation or a
    /// pre-commit phase.
    #[test]
    fn forced_completion_without_connector_evidence_is_refused_outside_its_contract() {
        let mut machine = state();
        let identity = attempt(4);
        drain_to_committing(&mut machine, &identity);
        assert!(matches!(
            machine.force_retire_without_connector_evidence(&identity, 40),
            Err(RotationError::InvalidPhase { .. })
        ));
        assert_eq!(machine.phase(), RotationPhase::Committing);
        let mut machine = state();
        let identity = attempt(4);
        commit_to_retiring(&mut machine, &identity);
        machine
            .retired(
                &identity,
                RotationSide::Connector,
                ClosureEvidence::closed("data-old"),
                31,
            )
            .expect("connector attestation");
        assert!(matches!(
            machine.force_retire_without_connector_evidence(&identity, 40),
            Err(RotationError::ConnectorRetirementPresent)
        ));
        assert_eq!(machine.phase(), RotationPhase::Retiring);
        assert!(!machine.status().connector_retirement_missing);
    }

    /// protocol.md, "Abort, deadline and loss during handover": "Absolute
    /// overlap deadline: after commit, forcibly close any old transport still
    /// lingering", with the retire step's "`ROTATE_COMPLETE` ends the attempt
    /// after retirement evidence; deadline-forced closure is recorded
    /// distinctly."  The recover-or-fail half of that bullet is scoped to "an
    /// unfinished abort or drain", and the state diagram has no
    /// `Retiring --> Recovering` edge, so a committed candidate is not demoted
    /// by the deadline.  The pre-commit phases keep the strict rule: see
    /// `overlap_deadline_is_strict_and_socket_bound_is_bounded` and
    /// `commit_decision_cannot_roll_back_on_uncertain_timeout`.
    #[test]
    fn old_close_at_the_exact_overlap_deadline_forces_retirement_of_the_old_transport() {
        let mut machine = state();
        let identity = attempt(4);
        commit_to_retiring(&mut machine, &identity);
        // The deadline itself neither demotes the committed handover nor
        // extends the budget; it records the forced retirement.
        assert_eq!(machine.tick(30), RotationPhase::Retiring);
        assert!(machine.status().deadline_forced_retirement);
        machine
            .old_socket_closed(
                &identity,
                RotationSide::Owner,
                ClosureEvidence::closed("data-old"),
                30,
            )
            .expect("forced owner close");
        assert_eq!(
            machine.phase(),
            RotationPhase::Retiring,
            "one endpoint's forced closure is not retirement evidence on its own"
        );
        assert_eq!(machine.active_generation(), 3);
        machine
            .old_socket_closed(
                &identity,
                RotationSide::Connector,
                ClosureEvidence::closed("data-old"),
                31,
            )
            .expect("forced connector close");
        // The attempt completes on the committed candidate with the forced
        // closure still visible in diagnostics.
        assert_eq!(machine.phase(), RotationPhase::Active);
        assert_eq!(machine.active_generation(), 4);
        assert_eq!(machine.active_connection_id(), "data-4");
        assert!(machine.status().deadline_forced_retirement);
        assert_eq!(machine.socket_count(), CONTROL_SOCKETS + 1);
        // The old carrier is never promoted again: its identifier stays fenced
        // in the immutable connection history.
        let mut reuses_old_carrier = attempt(5);
        reuses_old_carrier.old_generation = 4;
        reuses_old_carrier.old_connection_id = "data-4".to_owned();
        reuses_old_carrier.new_connection_id = "data-old".to_owned();
        assert!(matches!(
            machine.prepare(reuses_old_carrier, 32),
            Err(RotationError::ConnectionReuse)
        ));
    }

    #[test]
    fn recovery_binds_old_carrier_and_never_panics_without_an_attempt() {
        let mut machine = state();
        let mut wrong = attempt(5);
        wrong.old_generation = 2;
        assert!(matches!(
            machine.begin_recovery(
                wrong,
                StreamRoster::new("empty", vec![]),
                0,
                RecoveryReason::OldTransportLost,
                30
            ),
            Err(RotationError::StaleCarrier)
        ));
        assert_eq!(machine.phase(), RotationPhase::Active);
        let correct = attempt(5);
        machine
            .transport_lost(&correct, 0, RecoveryReason::OldTransportLost)
            .expect("enter recovery");
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 0)
            .expect("old transport close");
        assert!(matches!(
            machine.reserve_recovery_socket(0),
            Err(RotationError::MissingAttempt)
        ));
        machine
            .begin_recovery(
                attempt(5),
                StreamRoster::new("empty", vec![]),
                1,
                RecoveryReason::OldTransportLost,
                30,
            )
            .expect("bound recovery");
    }

    #[test]
    fn recovery_after_accepted_commit_is_bound_to_the_new_carrier() {
        let mut machine = state();
        let committed = attempt(4);
        commit_to_retiring(&mut machine, &committed);
        machine
            .transport_lost(&committed, 10, RecoveryReason::OldTransportLost)
            .expect("loss after accepted commit");
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 11)
            .expect("old close");
        machine
            .close_for_recovery("data-4", ClosureEvidence::closed("data-4"), 12)
            .expect("candidate close");

        assert!(matches!(
            machine.begin_recovery(
                attempt(5),
                StreamRoster::new("snap", vec![11, 12]),
                13,
                RecoveryReason::OldTransportLost,
                40
            ),
            Err(RotationError::StaleCarrier)
        ));
        let mut next = attempt(5);
        next.old_generation = 4;
        next.old_connection_id = "data-4".to_owned();
        machine
            .begin_recovery(
                next,
                StreamRoster::new("snap", vec![11, 12]),
                13,
                RecoveryReason::OldTransportLost,
                40,
            )
            .expect("new-carrier recovery");
        assert_eq!(machine.phase(), RotationPhase::Recovering);
    }

    #[test]
    fn recovery_rejects_backwards_clock_before_reconciling_input() {
        let mut machine = state();
        let identity = attempt(5);
        assert!(matches!(
            machine.begin_recovery(
                identity.clone(),
                recovery_roster(),
                0,
                RecoveryReason::OldTransportLost,
                30
            ),
            Err(RotationError::RecoveryResourcesNotReleased)
        ));
        machine
            .transport_lost(&identity, 0, RecoveryReason::OldTransportLost)
            .expect("enter recovery");
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 0)
            .expect("old transport close");
        machine
            .begin_recovery(
                identity.clone(),
                recovery_roster(),
                1,
                RecoveryReason::OldTransportLost,
                30,
            )
            .expect("begin recovery");
        machine.reserve_recovery_socket(1).expect("candidate");
        assert!(matches!(
            machine.reconcile_validated(&identity, [], 0),
            Err(RotationError::ClockWentBackwards { .. })
        ));
    }

    #[test]
    fn recovery_candidate_failure_does_not_resurrect_closed_old_carrier() {
        let mut machine = state();
        let first = attempt(4);
        assert!(matches!(
            machine.begin_recovery(
                first.clone(),
                recovery_roster(),
                0,
                RecoveryReason::OldTransportLost,
                30,
            ),
            Err(RotationError::RecoveryResourcesNotReleased)
        ));
        machine
            .transport_lost(&first, 0, RecoveryReason::OldTransportLost)
            .expect("enter recovery");
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 0)
            .expect("old transport close");
        machine
            .begin_recovery(
                first.clone(),
                recovery_roster(),
                1,
                RecoveryReason::OldTransportLost,
                30,
            )
            .expect("begin recovery");
        machine.reserve_recovery_socket(1).expect("candidate");
        machine
            .candidate_closed(
                &first,
                RotationSide::Owner,
                ClosureEvidence::closed("data-4"),
                2,
            )
            .expect("owner candidate close");
        machine
            .candidate_closed(
                &first,
                RotationSide::Connector,
                ClosureEvidence::closed("data-4"),
                3,
            )
            .expect("connector candidate close");
        assert_eq!(machine.phase(), RotationPhase::Recovering);
        assert_eq!(machine.socket_count(), CONTROL_SOCKETS);
        machine
            .begin_recovery(
                attempt(5),
                recovery_roster(),
                4,
                RecoveryReason::CandidateTransportLost,
                30,
            )
            .expect("fresh recovery");
    }

    #[test]
    fn abandoned_scheduled_attempt_cannot_reconcile_without_fresh_recovery_begin() {
        let mut machine = state();
        let scheduled = attempt(4);
        machine
            .prepare(scheduled.clone(), 0)
            .expect("scheduled prepare");
        machine
            .transport_lost(&scheduled, 1, RecoveryReason::CandidateTransportLost)
            .expect("scheduled transport loss");
        assert_eq!(machine.phase(), RotationPhase::Recovering);
        assert_eq!(machine.socket_count(), MAX_TOTAL_SOCKETS);
        assert!(matches!(
            machine.reconcile_validated(&scheduled, [ready_verdict(11)], 1),
            Err(RotationError::RecoveryBeginRequired)
        ));
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 2)
            .expect("old scheduled carrier close");
        machine
            .close_for_recovery("data-4", ClosureEvidence::closed("data-4"), 2)
            .expect("scheduled candidate close");

        let mut recovery = attempt(5);
        recovery.old_connection_id = "data-old".to_owned();
        machine
            .begin_recovery(
                recovery,
                recovery_roster(),
                3,
                RecoveryReason::CandidateTransportLost,
                30,
            )
            .expect("fresh recovery begin");
        machine
            .reserve_recovery_socket(3)
            .expect("fresh recovery reservation");
        assert_eq!(machine.socket_count(), CONTROL_SOCKETS + 1);
    }

    #[test]
    fn recovery_candidate_reservation_is_single_use_and_stale_close_cannot_release_next() {
        let mut machine = state();
        let first = attempt(5);
        machine
            .transport_lost(&first, 0, RecoveryReason::OldTransportLost)
            .expect("old transport loss");
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 0)
            .expect("old carrier close");
        machine
            .begin_recovery(
                first.clone(),
                recovery_roster(),
                1,
                RecoveryReason::OldTransportLost,
                30,
            )
            .expect("first recovery begin");
        assert!(matches!(
            machine.candidate_closed(
                &first,
                RotationSide::Owner,
                ClosureEvidence::closed("data-5"),
                2,
            ),
            Err(RotationError::RecoverySocketNotReserved)
        ));
        machine
            .reserve_recovery_socket(2)
            .expect("single candidate reservation");
        machine
            .candidate_closed(
                &first,
                RotationSide::Owner,
                ClosureEvidence::closed("data-5"),
                3,
            )
            .expect("first local candidate close");
        machine
            .candidate_closed(
                &first,
                RotationSide::Connector,
                ClosureEvidence::closed("data-5"),
                3,
            )
            .expect("second local candidate close");
        assert!(matches!(
            machine.reserve_recovery_socket(3),
            Err(RotationError::RecoverySocketAlreadyReserved)
        ));

        let second = attempt(6);
        machine
            .begin_recovery(
                second.clone(),
                recovery_roster(),
                4,
                RecoveryReason::CandidateTransportLost,
                30,
            )
            .expect("second recovery begin");
        machine
            .reserve_recovery_socket(4)
            .expect("second candidate reservation");
        assert!(matches!(
            machine.close_for_recovery("data-5", ClosureEvidence::closed("data-5"), 5),
            Err(RotationError::ConnectionMismatch)
        ));
        assert_eq!(machine.socket_count(), CONTROL_SOCKETS + 1);
        assert!(machine.allocated_connections.contains("data-6"));
    }

    #[test]
    fn recovery_cannot_activate_after_either_candidate_side_starts_closing() {
        for side in [RotationSide::Owner, RotationSide::Connector] {
            let mut machine = state();
            let identity = attempt(5);
            machine
                .transport_lost(&identity, 0, RecoveryReason::OldTransportLost)
                .expect("old transport loss");
            machine
                .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 0)
                .expect("old carrier close");
            machine
                .begin_recovery(
                    identity.clone(),
                    recovery_roster(),
                    1,
                    RecoveryReason::OldTransportLost,
                    30,
                )
                .expect("recovery begin");
            machine
                .reserve_recovery_socket(1)
                .expect("candidate reservation");
            machine
                .candidate_closed(&identity, side, ClosureEvidence::closed("data-5"), 2)
                .expect("one candidate side close");
            assert!(matches!(
                machine.reconcile_validated(&identity, [ready_verdict(11), ready_verdict(12)], 3,),
                Err(RotationError::RecoveryResourcesNotReleased)
            ));
            assert_eq!(machine.phase(), RotationPhase::Recovering);
            assert_eq!(machine.active_generation(), 3);
        }
    }

    #[test]
    fn failed_recovery_verdict_covers_both_stream_directions() {
        let verdict = ValidatedRecovery::failed(11, RecoveryReason::MissingRetainedBytes, true);
        assert!(verdict.is_ready());
        assert_eq!(verdict.replay_ranges(), &[]);
        let failures = verdict.failures().expect("a scoped failure");
        assert_eq!(
            failures
                .iter()
                .map(|failure| failure.direction)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([Direction::RelayToConnector, Direction::ConnectorToRelay])
        );
    }

    #[test]
    fn recovery_begin_validates_without_mutating_a_healthy_active_state() {
        let mut machine = state();
        let identity = attempt(5);
        let before = machine.status();
        assert!(matches!(
            machine.begin_recovery(
                identity.clone(),
                StreamRoster::new("bad", vec![11, 11]),
                0,
                RecoveryReason::OldTransportLost,
                30,
            ),
            Err(RotationError::DuplicateRosterStream(11))
        ));
        assert_eq!(machine.phase(), RotationPhase::Active);
        assert_eq!(machine.status(), before);
        assert!(matches!(
            machine.begin_recovery(
                identity,
                StreamRoster::new("ok", vec![]),
                0,
                RecoveryReason::OldTransportLost,
                31,
            ),
            Err(RotationError::RecoveryResourcesNotReleased)
        ));
        assert_eq!(machine.phase(), RotationPhase::Active);
        assert_eq!(machine.active_generation(), 3);
        assert_eq!(machine.socket_count(), CONTROL_SOCKETS + 1);
    }

    #[test]
    fn recovery_timeout_is_capped_at_the_protocol_budget() {
        let config = RotationConfig {
            recovery_timeout_ms: MAX_RECOVERY_TIMEOUT_MS + 1,
            ..RotationConfig::default()
        };
        assert!(matches!(
            RotationState::new("session", "owner", 7, 3, "data-old", config),
            Err(RotationError::InvalidConfig(_))
        ));
    }

    #[test]
    fn rotation_config_accepts_only_the_legacy_or_negotiated_roster_limits() {
        let config = RotationConfig {
            max_roster_entries: MAX_NEGOTIATED_ROSTER_ENTRIES,
            ..RotationConfig::default()
        };
        assert!(config.validate().is_ok());
        let config = RotationConfig {
            max_roster_entries: MAX_NEGOTIATED_ROSTER_ENTRIES + 1,
            ..RotationConfig::default()
        };
        assert!(matches!(
            config.validate(),
            Err(RotationError::InvalidConfig(_))
        ));
        let config = RotationConfig {
            max_roster_entries: 129,
            ..RotationConfig::default()
        };
        assert!(matches!(
            config.validate(),
            Err(RotationError::InvalidConfig(_))
        ));
    }

    #[test]
    fn negotiated_256_rotation_preserves_ordered_direction_fences_and_drain_proofs() {
        let config = RotationConfig {
            max_roster_entries: MAX_NEGOTIATED_ROSTER_ENTRIES,
            ..RotationConfig::new(100, 10, 30).expect("valid timings")
        };
        let mut machine = RotationState::new("session", "owner", 7, 3, "data-old", config)
            .expect("valid 256-entry state");
        let identity = attempt(4);
        let stream_ids = (1_u64..=MAX_NEGOTIATED_ROSTER_ENTRIES as u64).collect::<Vec<_>>();
        machine.prepare(identity.clone(), 0).expect("prepare");
        machine
            .candidate_ready(&identity, 1)
            .expect("candidate ready");
        machine
            .quiesce(
                &identity,
                StreamRoster::new("snapshot", stream_ids.clone()),
                2,
            )
            .expect("quiesce");
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            machine
                .frozen(
                    &identity,
                    FenceSnapshot::new(
                        "snapshot",
                        stream_ids
                            .iter()
                            .map(|stream_id| StreamFence::new(*stream_id, direction, 1))
                            .collect(),
                    ),
                    direction,
                    3,
                )
                .expect("ordered fence");
        }
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            machine
                .drained(
                    &identity,
                    DrainProof::new(
                        "snapshot",
                        digest_for_snapshot_with_limit(
                            machine
                                .attempt
                                .as_ref()
                                .expect("attempt")
                                .progress
                                .frozen_fence(direction)
                                .expect("fence"),
                            MAX_NEGOTIATED_ROSTER_ENTRIES,
                        )
                        .expect("fence digest"),
                        direction,
                        stream_ids
                            .iter()
                            .map(|stream_id| StreamAck::new(*stream_id, 1))
                            .collect(),
                    ),
                    4,
                )
                .expect("complete drain proof");
        }
        assert_eq!(machine.phase(), RotationPhase::Committing);
    }

    #[test]
    fn recovery_episode_has_one_absolute_budget_and_three_candidates() {
        let mut config = RotationConfig::new(100, 10, 30).expect("valid config");
        config.recovery_timeout_ms = 10;
        let mut machine = RotationState::new("session", "owner", 7, 3, "data-old", config)
            .expect("valid active state");
        let first = attempt(5);
        assert!(matches!(
            machine.begin_recovery(
                first.clone(),
                recovery_roster(),
                0,
                RecoveryReason::OldTransportLost,
                10,
            ),
            Err(RotationError::RecoveryResourcesNotReleased)
        ));
        machine
            .transport_lost(&first, 0, RecoveryReason::OldTransportLost)
            .expect("enter recovery");
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 0)
            .expect("old close");
        machine
            .begin_recovery(
                first.clone(),
                recovery_roster(),
                1,
                RecoveryReason::OldTransportLost,
                10,
            )
            .expect("first candidate");
        machine.reserve_recovery_socket(1).expect("first socket");
        machine
            .candidate_closed(
                &first,
                RotationSide::Owner,
                ClosureEvidence::closed("data-5"),
                2,
            )
            .expect("first owner close");
        machine
            .candidate_closed(
                &first,
                RotationSide::Connector,
                ClosureEvidence::closed("data-5"),
                3,
            )
            .expect("first connector close");

        let second = attempt(6);
        machine
            .begin_recovery(
                second.clone(),
                recovery_roster(),
                4,
                RecoveryReason::CandidateTransportLost,
                10,
            )
            .expect("second candidate shares episode");
        machine.reserve_recovery_socket(4).expect("second socket");
        machine
            .candidate_closed(
                &second,
                RotationSide::Owner,
                ClosureEvidence::closed("data-6"),
                5,
            )
            .expect("second owner close");
        machine
            .candidate_closed(
                &second,
                RotationSide::Connector,
                ClosureEvidence::closed("data-6"),
                6,
            )
            .expect("second connector close");

        let third = attempt(7);
        machine
            .begin_recovery(
                third.clone(),
                recovery_roster(),
                7,
                RecoveryReason::CandidateTransportLost,
                10,
            )
            .expect("third candidate shares episode");
        machine.reserve_recovery_socket(7).expect("third socket");
        machine
            .candidate_closed(
                &third,
                RotationSide::Owner,
                ClosureEvidence::closed("data-7"),
                8,
            )
            .expect("third owner close");
        machine
            .candidate_closed(
                &third,
                RotationSide::Connector,
                ClosureEvidence::closed("data-7"),
                9,
            )
            .expect("third connector close");

        assert!(matches!(
            machine.begin_recovery(
                attempt(8),
                recovery_roster(),
                9,
                RecoveryReason::CandidateTransportLost,
                11,
            ),
            Err(RotationError::RecoveryDeadlineMismatch {
                expected: 10,
                proposed: 11,
            })
        ));
        assert!(matches!(
            machine.begin_recovery(
                attempt(8),
                recovery_roster(),
                9,
                RecoveryReason::CandidateTransportLost,
                10,
            ),
            Err(RotationError::RecoveryAttemptLimitExceeded { .. })
        ));
        assert!(matches!(
            machine.begin_recovery(
                attempt(8),
                recovery_roster(),
                10,
                RecoveryReason::CandidateTransportLost,
                10,
            ),
            Err(RotationError::RecoveryDeadlineExpired { .. })
        ));
        assert_eq!(machine.phase(), RotationPhase::Recovering);
    }

    #[test]
    fn recovery_reservation_rejects_the_episode_deadline() {
        let mut config = RotationConfig::new(100, 10, 30).expect("valid config");
        config.recovery_timeout_ms = 10;
        let mut machine = RotationState::new("session", "owner", 7, 3, "data-old", config)
            .expect("valid active state");
        let identity = attempt(5);
        assert!(matches!(
            machine.begin_recovery(
                identity.clone(),
                recovery_roster(),
                0,
                RecoveryReason::OldTransportLost,
                10,
            ),
            Err(RotationError::RecoveryResourcesNotReleased)
        ));
        machine
            .transport_lost(&identity, 0, RecoveryReason::OldTransportLost)
            .expect("enter recovery");
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 0)
            .expect("old close");
        machine
            .begin_recovery(
                identity,
                recovery_roster(),
                1,
                RecoveryReason::OldTransportLost,
                10,
            )
            .expect("begin recovery");
        assert!(matches!(
            machine.reserve_recovery_socket(10),
            Err(RotationError::DeadlineExpired {
                now: 10,
                deadline: 10
            })
        ));
        assert_eq!(machine.socket_count(), CONTROL_SOCKETS);
    }

    #[test]
    fn recovery_requires_sequence_verdicts_for_the_exact_immutable_roster() {
        let mut machine = state();
        let identity = RotationAttemptIdentity {
            session_id: "session".to_owned(),
            epoch: 7,
            owner_id: "owner".to_owned(),
            rotation_id: "recovery-5".to_owned(),
            old_generation: 3,
            new_generation: 5,
            old_connection_id: "data-old".to_owned(),
            new_connection_id: "data-5".to_owned(),
        };
        assert!(matches!(
            machine.begin_recovery(
                identity.clone(),
                recovery_roster(),
                0,
                RecoveryReason::OldTransportLost,
                30,
            ),
            Err(RotationError::RecoveryResourcesNotReleased)
        ));
        machine
            .transport_lost(&identity, 0, RecoveryReason::OldTransportLost)
            .expect("enter recovery");
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 0)
            .expect("old transport close");
        machine
            .begin_recovery(
                identity.clone(),
                recovery_roster(),
                0,
                RecoveryReason::OldTransportLost,
                30,
            )
            .expect("begin recovery");
        machine
            .reserve_recovery_socket(0)
            .expect("recovery candidate");
        assert!(matches!(
            machine.reconcile_validated(&identity, [ready_verdict(11)], 1),
            Err(RotationError::RecoveryRosterMismatch)
        ));
        let report = machine
            .reconcile_validated(&identity, [ready_verdict(11), ready_verdict(12)], 2)
            .expect("reconcile exact roster");
        assert!(report.replay.is_empty());
        assert!(report.failures.is_empty());
        assert_eq!(machine.phase(), RotationPhase::Active);
        assert_eq!(machine.active_generation(), 5);
    }

    #[test]
    fn readiness_is_complete_ordered_and_bound_to_the_recovery_attempt() {
        let identity = attempt(5);
        let begin = || {
            let mut machine = state();
            let cause = RecoveryReason::OldTransportLost;
            machine.transport_lost(&identity, 0, cause).unwrap();
            machine
                .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 0)
                .unwrap();
            machine
                .begin_recovery(identity.clone(), recovery_roster(), 0, cause, 30)
                .unwrap();
            machine
        };
        let mut machine = begin();
        let mut mismatched = recovery_roster();
        mismatched.snapshot_id.push('x');
        assert!(matches!(
            machine.recovery_readiness(&identity, &mismatched),
            Err(RotationError::RecoveryRosterMismatch)
        ));
        let mut check = machine
            .recovery_readiness(&identity, &recovery_roster())
            .unwrap();
        let a = crate::StreamState::new(11, 128).unwrap();
        let b = crate::StreamState::new(12, 128).unwrap();
        let first = a.reconcile_ranges(&a.snapshot()).unwrap();
        let last = b.reconcile_ranges(&b.snapshot()).unwrap();
        assert_eq!(
            check.push(&last),
            Err(RotationError::RecoveryRosterMismatch)
        );
        check.push(&first).unwrap();
        assert!(check.push(&first).is_err());
        assert!(!check.is_ready());
        assert_eq!(
            machine.reconcile_ready(&identity, &check, 1),
            Err(RotationError::RecoverySocketNotReserved)
        );
        machine.reserve_recovery_socket(1).unwrap();
        assert_eq!(
            machine.reconcile_ready(&identity, &check, 2),
            Err(RotationError::RecoveryRosterMismatch)
        );
        check.push(&last).unwrap();
        assert!(check.is_ready());
        assert!(check.push(&last).is_err());
        let mut other = begin();
        other.reserve_recovery_socket(1).unwrap();
        assert_eq!(
            other.reconcile_ready(&identity, &check, 2),
            Err(RotationError::RecoveryRosterMismatch)
        );
        assert_eq!(other.phase(), RotationPhase::Recovering);

        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let mut sender = crate::StreamState::new(11, 128).unwrap();
            sender
                .send_owned_frame(direction, crate::Frame::data(1, 2, 11, 1, 0, vec![1]))
                .unwrap();
            for (local, peer) in [(&a, &sender), (&sender, &a)] {
                let mut pending = machine
                    .recovery_readiness(&identity, &recovery_roster())
                    .unwrap();
                pending
                    .push(&local.reconcile_ranges(&peer.snapshot()).unwrap())
                    .unwrap();
                pending.push(&last).unwrap();
                assert!(!pending.is_ready());
                assert_eq!(
                    machine.reconcile_ready(&identity, &pending, 2),
                    Err(RotationError::RecoveryReplayPending)
                );
                assert_eq!(machine.phase(), RotationPhase::Recovering);
            }
        }
        assert!(
            machine
                .clone()
                .reconcile_ready(&identity, &check, 30)
                .is_err()
        );
        let mut wrong = identity.clone();
        wrong.new_generation += 1;
        assert_eq!(
            machine.reconcile_ready(&wrong, &check, 2),
            Err(RotationError::AttemptMismatch)
        );
        let result = machine.reconcile_ready(&identity, &check, 2).unwrap();
        assert!(result.replay.is_empty() && result.failures.is_empty());
        assert_eq!(machine.phase(), RotationPhase::Active);
        assert!(machine.reconcile_ready(&identity, &check, 2).is_err());
    }

    #[test]
    fn recovery_checks_the_whole_roster_and_returns_both_scoped_failures() {
        let identity = attempt(5);
        let mut start = state();
        let cause = RecoveryReason::OldTransportLost;
        start.transport_lost(&identity, 0, cause).unwrap();
        start
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 0)
            .unwrap();
        start
            .begin_recovery(identity.clone(), recovery_roster(), 0, cause, 30)
            .unwrap();
        start.reserve_recovery_socket(1).unwrap();
        let failed = ValidatedRecovery::failed(11, RecoveryReason::MissingRetainedBytes, true);
        let pending = ValidatedRecovery::from_ranges(12, [None, None], true);
        for (plans, error) in [
            (
                vec![ready_verdict(11)],
                RotationError::RecoveryRosterMismatch,
            ),
            (
                vec![failed.clone(), ready_verdict(13)],
                RotationError::RecoveryRosterMismatch,
            ),
            (
                vec![ready_verdict(12), ready_verdict(12)],
                RotationError::InvalidRecoveryVerdict,
            ),
            (
                vec![failed.clone(), pending],
                RotationError::RecoveryReplayPending,
            ),
            (
                vec![ready_verdict(11); 129],
                RotationError::RosterTooLarge {
                    count: 129,
                    maximum: 128,
                },
            ),
        ] {
            assert_eq!(
                start.clone().reconcile_validated(&identity, plans, 2),
                Err(error)
            );
        }
        let ordered = [failed.clone(), ready_verdict(12)];
        let reversed = [ready_verdict(12), failed];
        let report = start
            .clone()
            .reconcile_validated(&identity, ordered, 2)
            .unwrap();
        assert_eq!(
            report,
            start.reconcile_validated(&identity, reversed, 2).unwrap()
        );
        assert_eq!(start.phase(), RotationPhase::Active);
        assert_eq!(report.failures.len(), 2);
        assert!(report.failures.iter().all(|f| f.stream_id == 11
            && f.outcome_unknown
            && f.reason == RecoveryReason::MissingRetainedBytes));
        assert!(report.replay.is_empty());
    }

    #[test]
    fn recovery_replay_pending_cannot_activate_a_carrier() {
        let mut machine = state();
        let identity = attempt(5);
        assert!(matches!(
            machine.begin_recovery(
                identity.clone(),
                recovery_roster(),
                0,
                RecoveryReason::OldTransportLost,
                30,
            ),
            Err(RotationError::RecoveryResourcesNotReleased)
        ));
        machine
            .transport_lost(&identity, 0, RecoveryReason::OldTransportLost)
            .expect("enter recovery");
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), 0)
            .expect("old close");
        machine
            .begin_recovery(
                identity.clone(),
                recovery_roster(),
                1,
                RecoveryReason::OldTransportLost,
                30,
            )
            .expect("begin recovery");
        machine.reserve_recovery_socket(1).expect("candidate");
        let pending = ValidatedRecovery::test_with_replay(ReplayRange {
            stream_id: 11,
            direction: Direction::RelayToConnector,
            first_sequence: 1,
            last_sequence: 2,
        });
        assert!(matches!(
            machine.reconcile_validated(&identity, [pending, ready_verdict(12)], 2),
            Err(RotationError::RecoveryReplayPending)
        ));
        assert_eq!(machine.phase(), RotationPhase::Recovering);
    }

    #[test]
    fn overlap_deadline_is_strict_and_socket_bound_is_bounded() {
        let mut machine = state();
        let identity = attempt(4);
        machine.prepare(identity.clone(), 0).expect("prepare");
        assert_eq!(machine.socket_count(), MAX_TOTAL_SOCKETS);
        assert!(matches!(
            machine.candidate_ready(&identity, 30),
            Err(RotationError::DeadlineExpired { .. })
        ));
        assert_eq!(machine.phase(), RotationPhase::Recovering);
        assert_eq!(machine.socket_count(), MAX_TOTAL_SOCKETS);
        assert!(matches!(
            machine.reserve_recovery_socket(30),
            Err(RotationError::DeadlineExpired { .. })
        ));
    }

    #[test]
    fn prepare_deadline_cap_clamps_both_deadlines_and_never_extends_duplicates() {
        let mut machine = state();
        let identity = attempt(4);
        assert!(matches!(
            machine.prepare_with_deadline_cap(identity.clone(), 0, 0),
            Err(RotationError::DeadlineExpired {
                now: 0,
                deadline: 0
            })
        ));
        machine
            .prepare_with_deadline_cap(identity.clone(), 0, 5)
            .expect("short peer deadline starts attempt");
        let attempt_state = machine.attempt.as_ref().expect("attempt state");
        assert_eq!(attempt_state.handshake_deadline_ms, 5);
        assert_eq!(attempt_state.overlap_deadline_ms, 5);
        assert_eq!(machine.status().deadline_ms, Some(5));

        assert_eq!(
            machine
                .prepare_with_deadline_cap(identity.clone(), 1, 99)
                .expect("duplicate prepare coalesces"),
            PrepareResult::Coalesced
        );
        assert_eq!(machine.status().deadline_ms, Some(5));
        assert!(matches!(
            machine.candidate_ready(&identity, 5),
            Err(RotationError::DeadlineExpired {
                now: 5,
                deadline: 5
            })
        ));
    }

    #[test]
    fn recovery_retry_policy_delays_only_bounded_followup_attempts() {
        assert_eq!(RECOVERY_RETRY_DELAYS_MS, [100, 200]);
        assert_eq!(recovery_retry_delay_ms(1), Some(100));
        assert_eq!(recovery_retry_delay_ms(2), Some(200));
        assert_eq!(recovery_retry_delay_ms(3), None);
        assert_eq!(recovery_retry_delay_ms(0), None);
    }

    /// Consume one connection-ID history slot with a coordinated abort.  The
    /// candidate is never reused, so the machine returns to `Active` on the
    /// same old carrier with one fewer identifier available.
    fn abort_attempt_consuming_history(
        machine: &mut RotationState,
        identity: &RotationAttemptIdentity,
        now: RotationTime,
    ) {
        assert_eq!(
            machine.prepare(identity.clone(), now),
            Ok(PrepareResult::Started),
            "attempt {} must still be admitted",
            identity.new_generation
        );
        machine
            .abort(identity, now + 1, RecoveryReason::CandidateTransportLost)
            .expect("abort uncommitted attempt");
        machine
            .candidate_closed(
                identity,
                RotationSide::Owner,
                ClosureEvidence::closed(identity.new_connection_id.clone()),
                now + 2,
            )
            .expect("owner candidate closure");
        machine
            .candidate_closed(
                identity,
                RotationSide::Connector,
                ClosureEvidence::closed(identity.new_connection_id.clone()),
                now + 3,
            )
            .expect("connector candidate closure");
        assert_eq!(machine.phase(), RotationPhase::Active);
    }

    #[test]
    fn connection_history_exhaustion_closes_the_session_explicitly() {
        let mut machine = state();
        // The active carrier already occupies one slot; every aborted attempt
        // tombstones its candidate ID for the session lifetime.
        let attempts_until_full = MAX_CONNECTION_ID_HISTORY - 1;
        let mut now = 0;
        for index in 0..attempts_until_full {
            let identity = attempt(4 + index as u64);
            abort_attempt_consuming_history(&mut machine, &identity, now);
            now += 10;
        }

        assert_eq!(machine.connection_history_used(), MAX_CONNECTION_ID_HISTORY);
        assert_eq!(machine.status().terminal_reason, None);

        let exhausted = attempt(4 + attempts_until_full as u64);
        assert_eq!(
            machine.prepare(exhausted.clone(), now),
            Err(RotationError::ConnectionHistoryExhausted {
                maximum: MAX_CONNECTION_ID_HISTORY,
            })
        );
        // Exhaustion is a typed fresh-session outcome, never silent inaction
        // on a carrier that can no longer rotate.
        assert_eq!(machine.phase(), RotationPhase::Closed);
        let status = machine.status();
        assert_eq!(
            status.terminal_reason,
            Some(RotationTerminalReason::ConnectionHistoryExhausted)
        );
        assert_eq!(status.connection_history_used, MAX_CONNECTION_ID_HISTORY);
        assert_eq!(status.socket_count, 0);
        assert!(status.attempt.is_none());
        assert_eq!(
            machine.prepare(exhausted, now + 1),
            Err(RotationError::Closed)
        );
    }

    #[test]
    fn connection_history_exhaustion_during_recovery_closes_explicitly() {
        let mut machine = state();
        let mut now = 0;
        for index in 0..(MAX_CONNECTION_ID_HISTORY - 1) {
            abort_attempt_consuming_history(&mut machine, &attempt(4 + index as u64), now);
            now += 10;
        }
        assert_eq!(machine.connection_history_used(), MAX_CONNECTION_ID_HISTORY);

        // Losing the old carrier with a full history: the abandoned transport
        // is released, but no recovery candidate can ever be identified.
        let recovery = attempt(4 + (MAX_CONNECTION_ID_HISTORY - 1) as u64);
        machine
            .transport_lost(&recovery, now, RecoveryReason::OldTransportLost)
            .expect("enter retained-state recovery");
        machine
            .close_for_recovery("data-old", ClosureEvidence::closed("data-old"), now + 1)
            .expect("release the lost carrier");
        assert_eq!(
            machine.begin_recovery(
                recovery.clone(),
                recovery_roster(),
                now + 2,
                RecoveryReason::OldTransportLost,
                now + 2 + 20_000,
            ),
            Err(RotationError::ConnectionHistoryExhausted {
                maximum: MAX_CONNECTION_ID_HISTORY,
            })
        );
        assert_eq!(machine.phase(), RotationPhase::Closed);
        assert_eq!(
            machine.status().terminal_reason,
            Some(RotationTerminalReason::ConnectionHistoryExhausted)
        );
        assert_eq!(
            machine.begin_recovery(
                recovery,
                recovery_roster(),
                now + 3,
                RecoveryReason::OldTransportLost,
                now + 2 + 20_000,
            ),
            Err(RotationError::Closed)
        );
    }

    #[test]
    fn runtime_close_records_no_terminal_reason() {
        let mut machine = state();
        machine.close();
        assert_eq!(machine.phase(), RotationPhase::Closed);
        assert_eq!(machine.terminal_reason(), None);
        assert_eq!(machine.status().connection_history_used, 1);
    }

    #[test]
    fn retirement_record_transition_table() {
        use RetirementRecord::{DeadlineForced, DeadlineForcedConnectorMissing, Ordinary};
        assert_eq!(Ordinary.deadline_forced(), DeadlineForced);
        assert_eq!(DeadlineForced.deadline_forced(), DeadlineForced);
        // A forced closure never clears a recorded missing attestation.
        assert_eq!(
            DeadlineForcedConnectorMissing.deadline_forced(),
            DeadlineForcedConnectorMissing
        );
    }

    #[test]
    fn parked_wake_adopts_a_greater_generation_and_stays_active() {
        let mut machine = state();
        machine
            .adopt_parked_wake(4, "data-wake")
            .expect("wake generation");
        assert_eq!(machine.phase(), RotationPhase::Active);
        assert_eq!(machine.active_generation(), 4);
        assert_eq!(machine.active_connection_id(), "data-wake");
        assert_eq!(machine.generation_high_watermark(), 4);
        assert!(matches!(
            machine.adopt_parked_wake(4, "data-again"),
            Err(RotationError::GenerationNotMonotonic { .. })
        ));
        assert!(matches!(
            machine.adopt_parked_wake(5, "data-old"),
            Err(RotationError::ConnectionReuse)
        ));
    }

    #[test]
    fn restore_parked_idle_keeps_the_generation_watermark() {
        let mut machine = state();
        machine
            .adopt_parked_wake(4, "data-wake")
            .expect("wake generation");
        let used = machine.used_connection_ids().clone();
        let mut restored = state();
        restored
            .restore_parked_idle(4, used)
            .expect("restore parked idle");
        assert_eq!(restored.generation_high_watermark(), 4);
        restored
            .adopt_parked_wake(5, "data-wake-2")
            .expect("next wake");
        assert_eq!(restored.generation_high_watermark(), 5);
        assert!(matches!(
            restored.adopt_parked_wake(6, "data-wake"),
            Err(RotationError::ConnectionReuse)
        ));
    }
}
