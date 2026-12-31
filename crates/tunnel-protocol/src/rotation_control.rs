//! Bounded M2 rotation and recovery control contracts.
//!
//! The types in this module are wire values only.  They do not make a
//! decision about a rotation and they do not contain a monotonic timestamp.
//! A caller owns the state machine and supplies a fresh
//! [`RotationAttemptIdentity`] for every attempt.  In particular, the
//! `old_generation` and `new_generation` values fence physical data carriers
//! while the stream sequence space remains logical and unchanged.
//!
//! All 64-bit counters use the decimal-string serde helpers from `control`.
//! Roster and proof collections are deliberately bounded here so a decoded
//! value cannot ask a runtime to allocate an unbounded amount of state.

use core::fmt;

use base64::{Engine as _, display::Base64Display, engine::general_purpose::STANDARD};
use serde::de::{Error as _, SeqAccess};
use serde::ser::{Error as _, SerializeStruct, SerializeTuple};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::control::{
    ControlError, DecimalU64, MAX_IDENTIFIER_BYTES, MAX_LIST_ENTRIES, MAX_REASON_BYTES,
    MAX_ROTATION_INTERVAL_MS, MAX_ROTATION_OVERLAP_TIMEOUT_MS, MAX_ROTATION_RECOVERY_TIMEOUT_MS,
    decimal_u64,
};
use crate::sequence::{Direction, DirectionSnapshot};

/// Maximum number of logical streams represented by one rotation roster,
/// fence snapshot, proof or resume state.
pub const MAX_ROTATION_ROSTER_ENTRIES: usize = MAX_LIST_ENTRIES;
/// Maximum number of logical streams represented by the opt-in delayed-link
/// rotation profile.  This is deliberately separate from
/// [`MAX_LIST_ENTRIES`], which remains the generic legacy control bound.
pub const MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES: usize = 256;
/// HELLO/WELCOME capability for the compact 256-entry rotation profile.
pub const ROTATION_ROSTER_256_FEATURE: &str = "rotation-roster-256-v1";
/// Maximum number of proof references in a commit (one per direction).
pub const MAX_DRAIN_PROOF_REFERENCES: usize = 2;
/// Maximum number of replay ranges carried by one resume acknowledgement.
pub const MAX_REPLAY_RANGES: usize = MAX_LIST_ENTRIES;
/// Maximum replay ranges under the negotiated 256-entry profile.
pub const MAX_NEGOTIATED_REPLAY_RANGES: usize = MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES;

/// Select the rotation roster limit after both authenticated endpoints have
/// compared their feature lists.  A capability is accepted only once on each
/// side, so duplicate or otherwise ambiguous advertisements stay on the
/// legacy 128-entry profile.
#[must_use]
pub fn negotiated_rotation_roster_limit(local: &[String], peer: &[String]) -> usize {
    let once = |features: &[String]| {
        features
            .iter()
            .filter(|feature| feature.as_str() == ROTATION_ROSTER_256_FEATURE)
            .count()
            == 1
    };
    if once(local) && once(peer) {
        MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES
    } else {
        MAX_ROTATION_ROSTER_ENTRIES
    }
}

pub(crate) fn validate_roster_limit(maximum: usize) -> Result<(), ControlError> {
    if (1..=MAX_ROTATION_ROSTER_ENTRIES).contains(&maximum)
        || maximum == MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES
    {
        Ok(())
    } else {
        Err(ControlError::InvalidRotationPolicy {
            field: "max_roster_entries",
            reason: "must be within the legacy 128-entry limit or exactly the negotiated 256-entry profile",
        })
    }
}
/// Maximum number of physical connections whose closure is attested by one
/// recovery record.
pub const MAX_RECOVERY_CLOSED_CONNECTIONS: usize = 2;
/// Maximum recovery episode attempt number accepted on the wire.
pub const MAX_RECOVERY_ATTEMPT_NO: u64 = 3;

/// Keep the existing sequence direction type on the wire as a stable string.
///
/// This implementation lives next to the rotation contracts so callers can
/// use [`Direction`] directly without a second, wire-only direction enum.
impl Serialize for Direction {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(match self {
            Self::RelayToConnector => "relay_to_connector",
            Self::ConnectorToRelay => "connector_to_relay",
        })
    }
}

/// Short wire labels can borrow the input. Escaped JSON and readers that
/// cannot lend a string still have the owned path.
#[derive(Deserialize)]
#[serde(transparent)]
struct WireText<'a>(#[serde(borrow)] std::borrow::Cow<'a, str>);

impl<'de> Deserialize<'de> for Direction {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match WireText::deserialize(deserializer)?.0.as_ref() {
            "relay_to_connector" => Ok(Self::RelayToConnector),
            "connector_to_relay" => Ok(Self::ConnectorToRelay),
            value => Err(serde::de::Error::custom(format!(
                "unknown sequence direction {value:?}"
            ))),
        }
    }
}

/// The authenticated endpoint role used when deriving a recovery closure
/// digest.  The role is supplied by the authenticated channel rather than
/// trusted from the recovery message itself.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RecoverySide {
    Relay,
    Connector,
}

/// A terminal state retained for resume and stream-forget evidence.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum TerminalState {
    Fin,
    Reset { reason: u16 },
}

impl From<crate::sequence::Terminal> for TerminalState {
    fn from(value: crate::sequence::Terminal) -> Self {
        match value {
            crate::sequence::Terminal::Fin => Self::Fin,
            crate::sequence::Terminal::Reset(reason) => Self::Reset { reason },
        }
    }
}

impl From<TerminalState> for crate::sequence::Terminal {
    fn from(value: TerminalState) -> Self {
        match value {
            TerminalState::Fin => Self::Fin,
            TerminalState::Reset { reason } => Self::Reset(reason),
        }
    }
}

/// The immutable identity shared by every message in one rotation attempt.
///
/// This is intentionally separate from a message ID, reply-to ID, deadline,
/// roster, or proof.  A new attempt must use a new rotation ID and a greater
/// candidate generation; an old message cannot be applied to the new attempt
/// merely because its session is still live.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotationAttemptIdentity {
    pub session_id: String,
    #[serde(with = "decimal_u64")]
    pub epoch: u64,
    pub owner_id: String,
    pub rotation_id: String,
    #[serde(with = "decimal_u64")]
    pub old_generation: u64,
    #[serde(with = "decimal_u64")]
    pub new_generation: u64,
    pub old_connection_id: String,
    pub new_connection_id: String,
}

impl RotationAttemptIdentity {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: impl Into<String>,
        epoch: u64,
        owner_id: impl Into<String>,
        rotation_id: impl Into<String>,
        old_generation: u64,
        new_generation: u64,
        old_connection_id: impl Into<String>,
        new_connection_id: impl Into<String>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            epoch,
            owner_id: owner_id.into(),
            rotation_id: rotation_id.into(),
            old_generation,
            new_generation,
            old_connection_id: old_connection_id.into(),
            new_connection_id: new_connection_id.into(),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), ControlError> {
        validate_id("session_id", &self.session_id)?;
        validate_id("owner_id", &self.owner_id)?;
        validate_id("rotation_id", &self.rotation_id)?;
        validate_id("old_connection_id", &self.old_connection_id)?;
        validate_id("new_connection_id", &self.new_connection_id)?;
        validate_nonzero("epoch", self.epoch)?;
        validate_nonzero("old_generation", self.old_generation)?;
        validate_nonzero("new_generation", self.new_generation)?;
        if self.old_connection_id == self.new_connection_id {
            return Err(ControlError::SameConnection {
                field: "old_connection_id/new_connection_id",
            });
        }
        if self.new_generation <= self.old_generation {
            return Err(ControlError::GenerationNotAdvanced {
                old: self.old_generation,
                new: self.new_generation,
            });
        }
        Ok(())
    }
}

/// One immutable per-stream/per-direction emitted fence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamFence {
    #[serde(with = "decimal_u64")]
    pub stream_id: u64,
    pub direction: Direction,
    #[serde(with = "decimal_u64")]
    pub last_emitted: u64,
}

impl StreamFence {
    #[must_use]
    pub const fn new(stream_id: u64, direction: Direction, last_emitted: u64) -> Self {
        Self {
            stream_id,
            direction,
            last_emitted,
        }
    }

    fn validate(&self) -> Result<(), ControlError> {
        validate_nonzero("stream_id", self.stream_id)
    }
}

/// A bounded immutable fence snapshot for one endpoint direction.
///
/// `entries` contains at most one fence for each stream.  The endpoint sends
/// one snapshot for each local direction; a pure state machine may pair two
/// snapshots under the same `snapshot_id` without putting 256 entries into a
/// single wire value.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FenceSnapshot {
    pub snapshot_id: String,
    #[serde(with = "compact_fences")]
    pub entries: Vec<StreamFence>,
}

impl FenceSnapshot {
    #[must_use]
    pub fn new(snapshot_id: impl Into<String>, entries: Vec<StreamFence>) -> Self {
        Self {
            snapshot_id: snapshot_id.into(),
            entries,
        }
    }

    /// Return a stable digest for a validated snapshot without retaining any
    /// payload bytes.  The digest is used by [`DrainProof`] as a compact
    /// reference to the immutable fence set.
    pub fn digest(&self) -> Result<String, ControlError> {
        self.digest_with_limit(MAX_ROTATION_ROSTER_ENTRIES)
    }

    /// Return a digest using an explicitly negotiated roster limit.  The
    /// default [`Self::digest`] deliberately keeps legacy validation at 128.
    pub fn digest_with_limit(&self, maximum: usize) -> Result<String, ControlError> {
        validate_roster_limit(maximum)?;
        self.validate_with_limit(maximum)?;
        json_digest(self)
    }

    pub fn validate_with_limit(&self, maximum: usize) -> Result<(), ControlError> {
        validate_roster_limit(maximum)?;
        validate_id("snapshot_id", &self.snapshot_id)?;
        if self.entries.len() > maximum {
            return Err(ControlError::TooManyEntries {
                field: "fence_snapshot.entries",
                maximum,
            });
        }
        let mut direction = None;
        let mut previous = 0;
        for entry in &self.entries {
            entry.validate()?;
            if let Some(expected) = direction {
                if entry.direction != expected {
                    return Err(ControlError::MixedFenceDirections);
                }
            } else {
                direction = Some(entry.direction);
            }
            if entry.stream_id <= previous {
                return Err(ControlError::UnorderedEntries {
                    field: "fence_snapshot.entries",
                });
            }
            previous = entry.stream_id;
        }
        Ok(())
    }
}

/// One cumulative receiver acknowledgement in a drain proof.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamAck {
    #[serde(with = "decimal_u64")]
    pub stream_id: u64,
    #[serde(with = "decimal_u64")]
    pub acknowledged: u64,
}

impl StreamAck {
    #[must_use]
    pub const fn new(stream_id: u64, acknowledged: u64) -> Self {
        Self {
            stream_id,
            acknowledged,
        }
    }

    fn validate(&self) -> Result<(), ControlError> {
        validate_nonzero("stream_id", self.stream_id)
    }
}

/// A compact proof that one direction reached every sequence in a fence set.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrainProof {
    pub snapshot_id: String,
    pub fence_digest: String,
    pub direction: Direction,
    #[serde(with = "compact_acks")]
    pub ack_cursors: Vec<StreamAck>,
}

impl DrainProof {
    #[must_use]
    pub fn new(
        snapshot_id: impl Into<String>,
        fence_digest: impl Into<String>,
        direction: Direction,
        ack_cursors: Vec<StreamAck>,
    ) -> Self {
        Self {
            snapshot_id: snapshot_id.into(),
            fence_digest: fence_digest.into(),
            direction,
            ack_cursors,
        }
    }

    /// Validate both directional proofs under the selected authenticated
    /// roster profile. The legacy `validate` entry point remains fixed at
    /// 128; callers may select 256 only after capability negotiation.
    pub fn validate_with_limit(&self, maximum: usize) -> Result<(), ControlError> {
        validate_roster_limit(maximum)?;
        validate_id("snapshot_id", &self.snapshot_id)?;
        validate_id("fence_digest", &self.fence_digest)?;
        validate_acks(&self.ack_cursors, "drain_proof.ack_cursors", maximum)
    }
}

/// Both endpoint proofs, held together by the state machine after decode.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrainSet {
    pub relay_to_connector: DrainProof,
    pub connector_to_relay: DrainProof,
}

impl DrainSet {
    pub fn validate(&self) -> Result<(), ControlError> {
        self.validate_with_limit(MAX_ROTATION_ROSTER_ENTRIES)
    }

    /// Validate both directions against the roster bound selected at handshake.
    pub fn validate_with_limit(&self, maximum: usize) -> Result<(), ControlError> {
        self.relay_to_connector.validate_with_limit(maximum)?;
        self.connector_to_relay.validate_with_limit(maximum)?;
        if self.relay_to_connector.snapshot_id != self.connector_to_relay.snapshot_id {
            return Err(ControlError::MismatchedSnapshot);
        }
        if self.relay_to_connector.direction != Direction::RelayToConnector
            || self.connector_to_relay.direction != Direction::ConnectorToRelay
        {
            return Err(ControlError::MixedFenceDirections);
        }
        Ok(())
    }
}

/// Compact proof reference carried by COMMIT.  The full fence roster is not
/// repeated after each DRAINED message.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrainProofRef {
    pub snapshot_id: String,
    pub fence_digest: String,
    pub direction: Direction,
}

impl DrainProofRef {
    pub(crate) fn validate(&self) -> Result<(), ControlError> {
        validate_id("snapshot_id", &self.snapshot_id)?;
        validate_id("fence_digest", &self.fence_digest)
    }
}

/// The bounded stream roster fixed during QUIESCE.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamRoster {
    pub snapshot_id: String,
    #[serde(with = "compact_stream_ids")]
    pub stream_ids: Vec<u64>,
}

impl StreamRoster {
    #[must_use]
    pub fn new(snapshot_id: impl Into<String>, stream_ids: Vec<u64>) -> Self {
        Self {
            snapshot_id: snapshot_id.into(),
            stream_ids,
        }
    }

    pub(crate) fn validate_with_limit(&self, maximum: usize) -> Result<(), ControlError> {
        validate_roster_limit(maximum)?;
        validate_id("snapshot_id", &self.snapshot_id)?;
        if self.stream_ids.len() > maximum {
            return Err(ControlError::TooManyEntries {
                field: "stream_roster.stream_ids",
                maximum,
            });
        }
        let mut previous = 0;
        for stream_id in &self.stream_ids {
            validate_nonzero("stream_id", *stream_id)?;
            if *stream_id <= previous {
                return Err(ControlError::UnorderedEntries {
                    field: "stream_roster.stream_ids",
                });
            }
            previous = *stream_id;
        }
        Ok(())
    }
}

/// One endpoint's complete replay state for one stream direction.
///
/// Resume state is sent per endpoint direction: at most 128 entries are
/// carried by a legacy message.  The negotiated 256-entry profile uses a
/// fixed-width base64 record for the larger form.  Short wire names keep the
/// worst case (all counters at `u64::MAX`, with terminal evidence) below the
/// 32 KiB control bound.
/// `recv_contiguous` is the replay cursor.  The other counters are retained
/// so a reconnect cannot silently reduce an observed fence or credit limit.
/// The wire form is a compact 11-item tuple; terminal sequence numbers and
/// the replay floor are losslessly derived from their corresponding cursors.
/// The replay invariant is deliberately strict: while any emitted sequence
/// remains unacknowledged, the retained replay floor is exactly
/// `peer_acked + 1`; after all emitted sequences are acknowledged it is
/// absent.  This avoids an extra wire counter without hiding a missing
/// retained prefix.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResumeDirectionState {
    pub stream_id: u64,
    pub last_emitted: u64,
    pub peer_acked: u64,
    pub recv_contiguous: u64,
    pub delivered_contiguous: u64,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    pub send_credit: u64,
    pub receive_credit: u64,
    pub send_terminal: Option<TerminalState>,
    pub receive_terminal: Option<TerminalState>,
    pub replay_floor: Option<u64>,
}

impl ResumeDirectionState {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        stream_id: u64,
        last_emitted: u64,
        peer_acked: u64,
        recv_contiguous: u64,
        delivered_contiguous: u64,
        sent_bytes: u64,
        received_bytes: u64,
        send_credit: u64,
        receive_credit: u64,
        send_terminal: Option<TerminalState>,
        receive_terminal: Option<TerminalState>,
        replay_floor: Option<u64>,
    ) -> Self {
        Self {
            stream_id,
            last_emitted,
            peer_acked,
            recv_contiguous,
            delivered_contiguous,
            sent_bytes,
            received_bytes,
            send_credit,
            receive_credit,
            send_terminal,
            receive_terminal,
            replay_floor,
        }
    }

    /// Replay floor is derived from the immutable sender ACK: a valid
    /// no-eviction snapshot retains the first unacknowledged sequence.
    #[must_use]
    pub const fn derived_replay_floor(&self) -> Option<u64> {
        if self.last_emitted > self.peer_acked {
            self.peer_acked.checked_add(1)
        } else {
            None
        }
    }

    /// Terminal sequence is derived from the immutable cursor: a valid
    /// terminal is always the last emitted/received sequence in its direction.
    #[must_use]
    pub const fn send_terminal_sequence(&self) -> Option<u64> {
        if self.send_terminal.is_some() {
            Some(self.last_emitted)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn receive_terminal_sequence(&self) -> Option<u64> {
        if self.receive_terminal.is_some() {
            Some(self.recv_contiguous)
        } else {
            None
        }
    }

    /// Reconstruct the sequence module's directional snapshot from this wire
    /// representation. Terminal sequence numbers are derived from their
    /// corresponding cursors, and local replay/reorder buffer counters are
    /// zeroed.
    #[must_use]
    pub fn to_direction_snapshot(&self) -> DirectionSnapshot {
        DirectionSnapshot {
            last_emitted: self.last_emitted,
            peer_acked: self.peer_acked,
            recv_contiguous: self.recv_contiguous,
            delivered_contiguous: self.delivered_contiguous,
            send_credit: self.send_credit,
            sent_bytes: self.sent_bytes,
            receive_credit: self.receive_credit,
            received_bytes: self.received_bytes,
            send_terminal: self.send_terminal.map(Into::into),
            send_terminal_sequence: self.send_terminal_sequence(),
            receive_terminal: self.receive_terminal.map(Into::into),
            receive_terminal_sequence: self.receive_terminal_sequence(),
            replay_floor: self.replay_floor,
            replay_bytes: 0,
            reorder_frames: 0,
            reorder_bytes: 0,
        }
    }

    /// Convert the sequence module's lossless recovery snapshot into its
    /// bounded wire representation.  Terminal sequence numbers are checked
    /// rather than guessed: the protocol's terminal invariant requires them
    /// to equal the corresponding cursor and derives them on decode.
    pub fn from_sequence_snapshot(
        stream_id: u64,
        snapshot: &crate::sequence::DirectionSnapshot,
    ) -> Result<Self, ControlError> {
        if snapshot.send_terminal.is_some()
            && snapshot.send_terminal_sequence != Some(snapshot.last_emitted)
        {
            return Err(ControlError::TerminalSequenceMismatch {
                field: "send_terminal_sequence",
            });
        }
        if snapshot.receive_terminal.is_some()
            && snapshot.receive_terminal_sequence != Some(snapshot.recv_contiguous)
        {
            return Err(ControlError::TerminalSequenceMismatch {
                field: "receive_terminal_sequence",
            });
        }
        if snapshot.send_terminal.is_none() && snapshot.send_terminal_sequence.is_some() {
            return Err(ControlError::TerminalSequenceMismatch {
                field: "send_terminal_sequence",
            });
        }
        if snapshot.receive_terminal.is_none() && snapshot.receive_terminal_sequence.is_some() {
            return Err(ControlError::TerminalSequenceMismatch {
                field: "receive_terminal_sequence",
            });
        }
        let state = Self::new(
            stream_id,
            snapshot.last_emitted,
            snapshot.peer_acked,
            snapshot.recv_contiguous,
            snapshot.delivered_contiguous,
            snapshot.sent_bytes,
            snapshot.received_bytes,
            snapshot.send_credit,
            snapshot.receive_credit,
            snapshot.send_terminal.map(TerminalState::from),
            snapshot.receive_terminal.map(TerminalState::from),
            snapshot.replay_floor,
        );
        state.validate()?;
        Ok(state)
    }

    fn validate(&self) -> Result<(), ControlError> {
        validate_nonzero("stream_id", self.stream_id)?;
        if self.peer_acked > self.last_emitted {
            return Err(ControlError::CursorBeyondFence {
                field: "peer_acked",
            });
        }
        if self.delivered_contiguous > self.recv_contiguous {
            return Err(ControlError::CursorBeyondFence {
                field: "delivered_contiguous",
            });
        }
        if self.sent_bytes > self.send_credit {
            return Err(ControlError::CreditExceeded {
                field: "sent_bytes",
            });
        }
        if self.received_bytes > self.receive_credit {
            return Err(ControlError::CreditExceeded {
                field: "received_bytes",
            });
        }
        if self.send_terminal.is_some() && self.last_emitted == 0 {
            return Err(ControlError::TerminalWithoutSequence {
                field: "send_terminal",
            });
        }
        if self.receive_terminal.is_some() && self.recv_contiguous == 0 {
            return Err(ControlError::TerminalWithoutSequence {
                field: "receive_terminal",
            });
        }
        if self.replay_floor != self.derived_replay_floor() {
            return Err(ControlError::CursorBeyondFence {
                field: "replay_floor",
            });
        }
        Ok(())
    }
}

impl Serialize for ResumeDirectionState {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut tuple = serializer.serialize_tuple(11)?;
        tuple.serialize_element(&DecimalU64(self.stream_id))?;
        tuple.serialize_element(&DecimalU64(self.last_emitted))?;
        tuple.serialize_element(&DecimalU64(self.peer_acked))?;
        tuple.serialize_element(&DecimalU64(self.recv_contiguous))?;
        tuple.serialize_element(&DecimalU64(self.delivered_contiguous))?;
        tuple.serialize_element(&DecimalU64(self.sent_bytes))?;
        tuple.serialize_element(&DecimalU64(self.received_bytes))?;
        tuple.serialize_element(&DecimalU64(self.send_credit))?;
        tuple.serialize_element(&DecimalU64(self.receive_credit))?;
        tuple.serialize_element(&self.send_terminal.map(TerminalMarker))?;
        tuple.serialize_element(&self.receive_terminal.map(TerminalMarker))?;
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for ResumeDirectionState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StateVisitor;

        impl<'de> serde::de::Visitor<'de> for StateVisitor {
            type Value = ResumeDirectionState;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an 11-element compact resume direction tuple")
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let stream_id = next_counter(&mut sequence, "stream_id")?;
                let last_emitted = next_counter(&mut sequence, "last_emitted")?;
                let peer_acked = next_counter(&mut sequence, "peer_acked")?;
                let recv_contiguous = next_counter(&mut sequence, "recv_contiguous")?;
                let delivered_contiguous = next_counter(&mut sequence, "delivered_contiguous")?;
                let sent_bytes = next_counter(&mut sequence, "sent_bytes")?;
                let received_bytes = next_counter(&mut sequence, "received_bytes")?;
                let send_credit = next_counter(&mut sequence, "send_credit")?;
                let receive_credit = next_counter(&mut sequence, "receive_credit")?;
                let send_terminal = next_terminal(&mut sequence, "send_terminal")?;
                let receive_terminal = next_terminal(&mut sequence, "receive_terminal")?;
                if sequence.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom(
                        "resume direction tuple has more than 11 elements",
                    ));
                }
                Ok(ResumeDirectionState {
                    stream_id,
                    last_emitted,
                    peer_acked,
                    recv_contiguous,
                    delivered_contiguous,
                    sent_bytes,
                    received_bytes,
                    send_credit,
                    receive_credit,
                    send_terminal,
                    receive_terminal,
                    replay_floor: if last_emitted > peer_acked {
                        peer_acked.checked_add(1)
                    } else {
                        None
                    },
                })
            }
        }

        deserializer.deserialize_seq(StateVisitor)
    }
}

struct TerminalMarker(TerminalState);

impl fmt::Display for TerminalMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            TerminalState::Fin => f.write_str("F"),
            TerminalState::Reset { reason } => write!(f, "R:{reason}"),
        }
    }
}

impl Serialize for TerminalMarker {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

fn next_counter<'de, A>(sequence: &mut A, field: &'static str) -> Result<u64, A::Error>
where
    A: SeqAccess<'de>,
{
    sequence
        .next_element::<DecimalU64>()?
        .map(|value| value.0)
        .ok_or_else(|| serde::de::Error::custom(format!("missing {field} in resume tuple")))
}

fn next_terminal<'de, A>(
    sequence: &mut A,
    field: &'static str,
) -> Result<Option<TerminalState>, A::Error>
where
    A: SeqAccess<'de>,
{
    let Some(value) = sequence.next_element::<Option<WireText<'_>>>()? else {
        return Err(serde::de::Error::custom(format!(
            "missing {field} in resume tuple"
        )));
    };
    let Some(WireText(value)) = value else {
        return Ok(None);
    };
    if value == "F" {
        return Ok(Some(TerminalState::Fin));
    }
    let Some(reason) = value.strip_prefix("R:") else {
        return Err(serde::de::Error::custom(format!(
            "invalid {field} terminal marker"
        )));
    };
    let bytes = reason.as_bytes();
    if reason.is_empty()
        || (bytes.len() > 1 && bytes[0] == b'0')
        || bytes.iter().any(|byte| !byte.is_ascii_digit())
    {
        return Err(serde::de::Error::custom(format!(
            "invalid {field} reset reason"
        )));
    }
    let reason = reason
        .parse::<u16>()
        .map_err(|_| serde::de::Error::custom(format!("invalid {field} reset reason")))?;
    Ok(Some(TerminalState::Reset { reason }))
}

/// A bounded range that was replayed after resume.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayRange {
    #[serde(with = "decimal_u64")]
    pub stream_id: u64,
    pub direction: Direction,
    #[serde(with = "decimal_u64")]
    pub from: u64,
    #[serde(with = "decimal_u64")]
    pub through: u64,
}

impl ReplayRange {
    fn validate(&self) -> Result<(), ControlError> {
        validate_nonzero("stream_id", self.stream_id)?;
        validate_nonzero("replay.from", self.from)?;
        validate_nonzero("replay.through", self.through)?;
        if self.from > self.through {
            return Err(ControlError::InvalidReplayRange {
                from: self.from,
                through: self.through,
            });
        }
        Ok(())
    }
}

/// The purpose bound to a data attachment ticket.  A recovery attachment is
/// accepted only for the explicitly identified episode and closure evidence;
/// it cannot be replayed as an ordinary rotation candidate.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum DataAttachmentPurpose {
    #[default]
    RotationCandidate,
    Recovery {
        episode_id: String,
        #[serde(with = "crate::control::decimal_u64")]
        attempt_no: u64,
        closure_digest: String,
    },
}

impl DataAttachmentPurpose {
    pub(crate) fn validate(&self) -> Result<(), ControlError> {
        match self {
            Self::RotationCandidate => Ok(()),
            Self::Recovery {
                episode_id,
                attempt_no,
                closure_digest,
            } => {
                validate_id("episode_id", episode_id)?;
                validate_recovery_attempt_no(*attempt_no)?;
                validate_digest("closure_digest", closure_digest)
            }
        }
    }
}

/// RECOVERY_BEGIN starts a bounded recovery episode after explicit closure
/// evidence for the previous data carriers is collected.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryBegin {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub episode_id: String,
    #[serde(with = "crate::control::decimal_u64")]
    pub attempt_no: u64,
    pub roster: StreamRoster,
    #[serde(with = "crate::control::decimal_u64")]
    pub remaining_ms: u64,
}

/// RECOVERY_CLOSED attests closure of the old physical carriers.  Its digest
/// is checked against the authenticated endpoint role with
/// [`RecoveryClosed::verify_closure_digest`].
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryClosed {
    pub message_id: String,
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub episode_id: String,
    #[serde(with = "crate::control::decimal_u64")]
    pub attempt_no: u64,
    pub closed_connection_ids: Vec<String>,
    pub closure_digest: String,
}

#[derive(Serialize)]
struct RecoveryClosureDigestInput<'a> {
    attempt: &'a RotationAttemptIdentity,
    episode_id: &'a str,
    #[serde(with = "crate::control::decimal_u64")]
    attempt_no: u64,
    side: RecoverySide,
    closed_connection_ids: &'a [String],
}

impl RecoveryClosed {
    /// Derive the role-bound digest without including the stored digest field
    /// in the input.  This lets callers verify an untrusted record without a
    /// self-referential digest computation.
    pub fn closure_digest_for(&self, side: RecoverySide) -> Result<String, ControlError> {
        self.validate_fields()?;
        let canonical = RecoveryClosureDigestInput {
            attempt: &self.attempt,
            episode_id: &self.episode_id,
            attempt_no: self.attempt_no,
            side,
            closed_connection_ids: &self.closed_connection_ids,
        };
        json_digest(&canonical)
    }

    /// Verify this record's digest against the authenticated endpoint role.
    pub fn verify_closure_digest(&self, side: RecoverySide) -> Result<(), ControlError> {
        let expected = self.closure_digest_for(side)?;
        if self.closure_digest != expected {
            return Err(ControlError::InvalidDigest {
                field: "closure_digest",
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ControlError> {
        self.attempt.validate()?;
        validate_id("episode_id", &self.episode_id)?;
        validate_recovery_attempt_no(self.attempt_no)?;
        validate_closed_connection_ids(&self.closed_connection_ids)
    }
}

/// Verify both role-specific closure records and derive the combined digest
/// carried by a recovery attachment purpose.  The array order is fixed as
/// relay first, connector second.
pub fn combined_closure_digest(
    relay: &RecoveryClosed,
    connector: &RecoveryClosed,
) -> Result<String, ControlError> {
    relay.verify_closure_digest(RecoverySide::Relay)?;
    connector.verify_closure_digest(RecoverySide::Connector)?;
    if relay.attempt != connector.attempt {
        return Err(ControlError::MismatchedRecoveryContext { field: "attempt" });
    }
    if relay.episode_id != connector.episode_id {
        return Err(ControlError::MismatchedRecoveryContext {
            field: "episode_id",
        });
    }
    if relay.attempt_no != connector.attempt_no {
        return Err(ControlError::MismatchedRecoveryContext {
            field: "attempt_no",
        });
    }
    let canonical = [&relay.closure_digest, &connector.closure_digest];
    json_digest(&canonical)
}

/// Feed exactly the compact JSON representation to the same digest without
/// materializing a second copy of the roster or recovery evidence.
fn json_digest(value: &impl Serialize) -> Result<String, ControlError> {
    let (digest, _) = crate::control_journal::fingerprint_json(value)?;
    Ok(crate::encode_hex_32(&digest))
}

/// ROTATE_REQUEST asks the owner to enter the same serialized rotation
/// state-machine path used by the timer.  It identifies the currently active
/// carrier; the owner allocates the candidate generation and full attempt
/// identity in its response.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateRequest {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    pub session_id: String,
    #[serde(with = "decimal_u64")]
    pub epoch: u64,
    pub owner_id: String,
    #[serde(with = "decimal_u64")]
    pub generation: u64,
    pub connection_id: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::control::optional_decimal_u64"
    )]
    pub desired_interval_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// ROTATE_PREPARE authorizes one candidate attachment.  Ticket and reconnect
/// credentials are opaque and are never exposed by Debug.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotatePrepare {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub attachment_purpose: DataAttachmentPurpose,
    pub attachment_ticket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnect_credential: Option<String>,
    #[serde(with = "decimal_u64")]
    pub remaining_ms: u64,
}

impl fmt::Debug for RotatePrepare {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RotatePrepare")
            .field("message_id", &self.message_id)
            .field("reply_to", &self.reply_to)
            .field("attempt", &self.attempt)
            .field("attachment_purpose", &self.attachment_purpose)
            .field("attachment_ticket", &"<redacted>")
            .field(
                "reconnect_credential",
                &self.reconnect_credential.as_ref().map(|_| "<redacted>"),
            )
            .field("remaining_ms", &self.remaining_ms)
            .finish()
    }
}

/// ROTATE_QUIESCE fixes the bounded roster and pauses new admission.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateQuiesce {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub roster: StreamRoster,
    #[serde(with = "decimal_u64")]
    pub remaining_ms: u64,
}

/// ROTATE_FROZEN carries one endpoint's immutable fence snapshot.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateFrozen {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub snapshot: FenceSnapshot,
}

/// ROTATE_DRAINED proves receipt through the corresponding immutable fence.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateDrained {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub proof: DrainProof,
}

/// ROTATE_COMMIT carries only compact references to the two drain proofs.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateCommit {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub snapshot_id: String,
    pub drain_proofs: Vec<DrainProofRef>,
}

/// ROTATE_COMMITTED acknowledges activation of the already-drained candidate.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateCommitted {
    pub message_id: String,
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub snapshot_id: String,
}

/// ROTATE_RETIRE asks both endpoints to close the old physical transport.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateRetire {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub snapshot_id: String,
}

/// ROTATE_RETIRED reports closure of the old connection only.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateRetired {
    pub message_id: String,
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub snapshot_id: String,
    pub closed_connection_id: String,
}

/// ROTATE_COMPLETE ends an attempt after retirement evidence.  `forced` is
/// explicit so a deadline-forced close is not confused with a clean close.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateComplete {
    pub message_id: String,
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub snapshot_id: String,
    pub forced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// ROTATE_ABORT cancels a known-uncommitted candidate.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateAbort {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub reason: String,
    #[serde(with = "decimal_u64")]
    pub remaining_ms: u64,
}

/// ROTATE_ABORTED acknowledges candidate release; old writes may resume only
/// after this acknowledgement is processed.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateAborted {
    pub message_id: String,
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub reason: String,
    pub closed_connection_id: String,
}

/// The feature a connector names in `HELLO` and an owner echoes in `WELCOME`
/// when both handle [`RotateCandidateFailed`].  A connector sends the message
/// only on a session whose `WELCOME` lists it (task rows E1-41, E1-51).
pub const ROTATE_CANDIDATE_FAILED_FEATURE: &str = "rotate-candidate-failed-v1";

/// The only reasons a [`RotateCandidateFailed`] may carry.  They are codes,
/// not text: nothing a relay, proxy or operating system said is copied.
///
/// * `refused_before_upgrade`: every dial was answered `429` or `503` before
///   the WebSocket upgrade and the redials gave up;
/// * `dial_failed`: a dial failed any other way (connect, TLS, another
///   status, a dial cut at its bound);
/// * `closed`: the candidate's socket closed after it opened, before
///   `ROTATE_QUIESCE`.
pub const ROTATE_CANDIDATE_FAILED_REASONS: [&str; 3] =
    ["refused_before_upgrade", "dial_failed", "closed"];

/// ROTATE_CANDIDATE_FAILED tells the owner that the connector has closed its
/// candidate for this attempt and will not attach it (task rows E1-41,
/// E1-51).
///
/// Connector to owner only, and only where
/// [`ROTATE_CANDIDATE_FAILED_FEATURE`] was negotiated.  It is a report, not a
/// decision: the owner alone decides `ROTATE_ABORT`, and decides it now
/// instead of at its candidate handshake deadline when the report names its
/// current attempt, that attempt is still preparing and no candidate has
/// attached.  Anything else is ignored.  The message is not journaled, has
/// no reply and is never retransmitted; one that is lost leaves the attempt
/// to the handshake deadline exactly as before.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateCandidateFailed {
    pub message_id: String,
    pub attempt: RotationAttemptIdentity,
    /// One of [`ROTATE_CANDIDATE_FAILED_REASONS`].
    pub reason: String,
}

/// The feature a connector names in `HELLO` and an owner echoes in `WELCOME`
/// when both handle [`RotateWarm`] and the filler in [`crate::warm`].
pub const ROTATE_WARM_CANDIDATE_FEATURE: &str = "rotate-warm-candidate-v1";

/// ROTATE_WARM asks the connector to send filler on this attempt's candidate
/// before the rotation goes on, so that the new socket is already fast.
///
/// Owner to connector only, queued straight after `DATA_READY`, and only
/// where [`ROTATE_WARM_CANDIDATE_FEATURE`] was negotiated.  It is not
/// journaled and has no reply.  A connector ignores an exact repeat, and one
/// that arrives after the candidate closed or its filler was stopped.
/// Another attempt's identity is a protocol error.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateWarm {
    pub message_id: String,
    pub attempt: RotationAttemptIdentity,
    /// The recent rate from the connector to the owner.  Zero is valid.
    #[serde(with = "decimal_u64")]
    pub bytes_per_second: u64,
}

/// STREAM_FORGET releases one terminal stream after final cursor evidence.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamForget {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    pub session_id: String,
    #[serde(with = "decimal_u64")]
    pub epoch: u64,
    #[serde(with = "decimal_u64")]
    pub stream_id: u64,
    pub operation_id: String,
    pub direction: Direction,
    pub final_state: ResumeDirectionState,
}

/// The fixed two-step recovery handshake stage.  The stage is mandatory on
/// both RESUME and RESUMED so a peer cannot infer readiness from an omitted
/// field or from an empty replay list.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ResumeStage {
    #[default]
    Snapshot,
    Ready,
}

/// RESUME reconciles retained cursor, terminal and credit state after a
/// replacement or control reconnect.  The credential is opaque and redacted
/// from Debug.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Resume {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub snapshot_id: String,
    pub stage: ResumeStage,
    pub direction: Direction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnect_credential: Option<String>,
    #[serde(with = "compact_resume_entries")]
    pub entries: Vec<ResumeDirectionState>,
    #[serde(with = "decimal_u64")]
    pub remaining_ms: u64,
}

impl fmt::Debug for Resume {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Resume")
            .field("message_id", &self.message_id)
            .field("reply_to", &self.reply_to)
            .field("attempt", &self.attempt)
            .field("snapshot_id", &self.snapshot_id)
            .field("stage", &self.stage)
            .field(
                "reconnect_credential",
                &self.reconnect_credential.as_ref().map(|_| "<redacted>"),
            )
            .field("entries", &self.entries)
            .field("remaining_ms", &self.remaining_ms)
            .finish()
    }
}

/// RESUMED acknowledges bounded reconciliation and reports replay ranges.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Resumed {
    pub message_id: String,
    pub reply_to: String,
    pub attempt: RotationAttemptIdentity,
    pub snapshot_id: String,
    pub stage: ResumeStage,
    pub direction: Direction,
    pub entries: Vec<ResumeDirectionState>,
    pub replay: Vec<ReplayRange>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumedWire<'a> {
    #[serde(alias = "m")]
    message_id: String,
    #[serde(alias = "r")]
    reply_to: String,
    // The compact tuple follows the struct's field order. Serde accepts
    // that sequence and the named object through the same typed reader.
    #[serde(alias = "a")]
    attempt: RotationAttemptIdentity,
    #[serde(alias = "s")]
    snapshot_id: String,
    #[serde(alias = "g")]
    stage: ResumeStage,
    #[serde(alias = "d", borrow)]
    direction: WireText<'a>,
    #[serde(alias = "e", deserialize_with = "compact_resume_entries::deserialize")]
    entries: Vec<ResumeDirectionState>,
    #[serde(default, alias = "p", borrow)]
    replay: WireReplay<'a>,
}

/// Replay may come before the entries it indexes. Borrow the encoded
/// text until the other fields are available when possible. A legacy array
/// already carries its stream IDs and can be decoded directly.
#[derive(Default)]
enum WireReplay<'a> {
    #[default]
    Absent,
    Ranges(Vec<ReplayRange>),
    Compact(std::borrow::Cow<'a, str>),
}

impl<'de: 'a, 'a> Deserialize<'de> for WireReplay<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = WireReplay<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a replay array or compact replay base64")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, sequence: A) -> Result<Self::Value, A::Error> {
                legacy_entries(sequence, MAX_REPLAY_RANGES, "replay range list")
                    .map(WireReplay::Ranges)
            }

            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                value: &'de str,
            ) -> Result<Self::Value, E> {
                Ok(WireReplay::Compact(std::borrow::Cow::Borrowed(value)))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.len() > crate::control::MAX_CONTROL_MESSAGE_BYTES {
                    return Err(E::custom("replay compact base64 is too long"));
                }
                Ok(WireReplay::Compact(std::borrow::Cow::Owned(
                    value.to_owned(),
                )))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

struct CompactAttemptRef<'a>(&'a RotationAttemptIdentity);

impl Serialize for CompactAttemptRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut tuple = serializer.serialize_tuple(8)?;
        tuple.serialize_element(&self.0.session_id)?;
        tuple.serialize_element(&DecimalU64(self.0.epoch))?;
        tuple.serialize_element(&self.0.owner_id)?;
        tuple.serialize_element(&self.0.rotation_id)?;
        tuple.serialize_element(&DecimalU64(self.0.old_generation))?;
        tuple.serialize_element(&DecimalU64(self.0.new_generation))?;
        tuple.serialize_element(&self.0.old_connection_id)?;
        tuple.serialize_element(&self.0.new_connection_id)?;
        tuple.end()
    }
}

/// A RESUMED can refer to entries by index whenever each range has a
/// corresponding entry in the same direction. Otherwise preserve the
/// full-width fallback for serde callers.
struct CompactReplay<'a>(&'a Resumed);

impl Serialize for CompactReplay<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let message = self.0;
        if !(MAX_REPLAY_RANGES + 1..=MAX_NEGOTIATED_REPLAY_RANGES).contains(&message.replay.len()) {
            return Err(S::Error::custom(
                "replay range list is not in compact range",
            ));
        }
        let mut indices = [0_u8; MAX_NEGOTIATED_REPLAY_RANGES];
        let indexed = message
            .replay
            .iter()
            .zip(&mut indices)
            .all(|(range, slot)| {
                if range.direction != message.direction {
                    return false;
                }
                let Some(index) = message
                    .entries
                    .binary_search_by_key(&range.stream_id, |entry| entry.stream_id)
                    .ok()
                    .and_then(|index| u8::try_from(index).ok())
                else {
                    return false;
                };
                *slot = index;
                true
            });
        if indexed {
            let rows = message.replay.iter().zip(&indices).map(|(value, &index)| {
                let mut record = [0; 17];
                record[0] = index;
                record[1..9].copy_from_slice(&value.from.to_be_bytes());
                record[9..].copy_from_slice(&value.through.to_be_bytes());
                record
            });
            CompactRecords(COMPACT_RESUMED_REPLAY_MARKER, rows).serialize(serializer)
        } else {
            let rows = message.replay.iter().map(|value| {
                let mut record = [0; 25];
                record[..8].copy_from_slice(&value.stream_id.to_be_bytes());
                record[8] = direction_byte(value.direction);
                record[9..17].copy_from_slice(&value.from.to_be_bytes());
                record[17..].copy_from_slice(&value.through.to_be_bytes());
                record
            });
            CompactRecords(COMPACT_REPLAY_MARKER, rows).serialize(serializer)
        }
    }
}

fn decode_replay<E: serde::de::Error>(
    value: &str,
    entries: &[ResumeDirectionState],
    direction: Direction,
) -> Result<Vec<ReplayRange>, E> {
    // Peek at the first quartet to select the record width. The decoder
    // below still checks the marker and the entire canonical string.
    let head = value
        .as_bytes()
        .get(..4)
        .ok_or_else(|| E::custom("replay compact base64 is too short"))?;
    let mut first = [0; 3];
    STANDARD
        .decode_slice(head, &mut first)
        .map_err(|_| E::custom("replay compact marker is invalid"))?;
    match first[0] {
        COMPACT_RESUMED_REPLAY_MARKER => {
            decode_compact::<17, _, _>(value, first[0], "resumed replay", |record| {
                let entry = entries
                    .get(usize::from(record[0]))
                    .ok_or_else(|| E::custom("resumed replay stream index is out of range"))?;
                Ok(ReplayRange {
                    stream_id: entry.stream_id,
                    direction,
                    from: read_u64(&record[1..9]),
                    through: read_u64(&record[9..]),
                })
            })
        }
        COMPACT_REPLAY_MARKER => decode_compact::<25, _, _>(value, first[0], "replay", |record| {
            let direction = parse_direction(record[8])
                .ok_or_else(|| E::custom("replay range direction is invalid"))?;
            Ok(ReplayRange {
                stream_id: read_u64(&record[..8]),
                direction,
                from: read_u64(&record[9..17]),
                through: read_u64(&record[17..]),
            })
        }),
        _ => Err(E::custom("replay compact marker is invalid")),
    }
}

impl Serialize for Resumed {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let compact = self.entries.len() > MAX_ROTATION_ROSTER_ENTRIES
            || self.replay.len() > MAX_REPLAY_RANGES;
        let mut state = serializer.serialize_struct("Resumed", 8)?;
        if compact {
            state.serialize_field("m", &self.message_id)?;
            state.serialize_field("r", &self.reply_to)?;
            state.serialize_field("a", &CompactAttemptRef(&self.attempt))?;
            state.serialize_field("s", &self.snapshot_id)?;
            state.serialize_field("g", &self.stage)?;
            let direction = match self.direction {
                Direction::RelayToConnector => "r",
                Direction::ConnectorToRelay => "c",
            };
            state.serialize_field("d", &direction)?;
        } else {
            state.serialize_field("message_id", &self.message_id)?;
            state.serialize_field("reply_to", &self.reply_to)?;
            state.serialize_field("attempt", &self.attempt)?;
            state.serialize_field("snapshot_id", &self.snapshot_id)?;
            state.serialize_field("stage", &self.stage)?;
            state.serialize_field("direction", &self.direction)?;
        }
        if self.entries.len() <= MAX_ROTATION_ROSTER_ENTRIES {
            state.serialize_field(if compact { "e" } else { "entries" }, &self.entries)?;
        } else {
            state.serialize_field("e", &CompactResumeEntries(&self.entries))?;
        }
        if !self.replay.is_empty() {
            if self.replay.len() <= MAX_REPLAY_RANGES {
                state.serialize_field(if compact { "p" } else { "replay" }, &self.replay)?;
            } else {
                state.serialize_field("p", &CompactReplay(self))?;
            }
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for Resumed {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ResumedWire::deserialize(deserializer)?;
        let direction = match wire.direction.0.as_ref() {
            "r" | "relay_to_connector" => Direction::RelayToConnector,
            "c" | "connector_to_relay" => Direction::ConnectorToRelay,
            _ => return Err(D::Error::custom("resumed direction is invalid")),
        };
        let entries = wire.entries;
        let replay = match wire.replay {
            WireReplay::Absent => Vec::new(),
            WireReplay::Ranges(ranges) => ranges,
            WireReplay::Compact(text) => decode_replay(&text, &entries, direction)?,
        };
        Ok(Self {
            message_id: wire.message_id,
            reply_to: wire.reply_to,
            attempt: wire.attempt,
            snapshot_id: wire.snapshot_id,
            stage: wire.stage,
            direction,
            entries,
            replay,
        })
    }
}

/// Validate a decoded M2 message's structural fields and bounds.
pub(crate) fn validate_rotate_request(message: &RotateRequest) -> Result<(), ControlError> {
    validate_id("message_id", &message.message_id)?;
    if !message.reply_to.is_empty() {
        validate_id("reply_to", &message.reply_to)?;
    }
    validate_id("session_id", &message.session_id)?;
    validate_id("owner_id", &message.owner_id)?;
    validate_id("connection_id", &message.connection_id)?;
    validate_nonzero("epoch", message.epoch)?;
    validate_nonzero("generation", message.generation)?;
    if let Some(interval) = message.desired_interval_ms {
        validate_nonzero("desired_interval_ms", interval)?;
        if interval > MAX_ROTATION_INTERVAL_MS {
            return Err(ControlError::InvalidRotationPolicy {
                field: "desired_interval_ms",
                reason: "value exceeds the negotiated hard bound",
            });
        }
    }
    if let Some(reason) = &message.reason {
        validate_reason("reason", reason)?;
    }
    Ok(())
}

pub(crate) fn validate_rotate_prepare(message: &RotatePrepare) -> Result<(), ControlError> {
    validate_header(&message.message_id, &message.reply_to, &message.attempt)?;
    message.attachment_purpose.validate()?;
    validate_credential("attachment_ticket", &message.attachment_ticket)?;
    if let Some(credential) = &message.reconnect_credential {
        validate_credential("reconnect_credential", credential)?;
    }
    validate_remaining_ms(message.remaining_ms)
}

pub(crate) fn validate_recovery_begin_with_limit(
    message: &RecoveryBegin,
    maximum: usize,
) -> Result<(), ControlError> {
    validate_header(&message.message_id, &message.reply_to, &message.attempt)?;
    validate_id("episode_id", &message.episode_id)?;
    validate_recovery_attempt_no(message.attempt_no)?;
    message.roster.validate_with_limit(maximum)?;
    validate_recovery_remaining_ms(message.remaining_ms)
}

pub(crate) fn validate_recovery_closed(message: &RecoveryClosed) -> Result<(), ControlError> {
    validate_id("message_id", &message.message_id)?;
    validate_id("reply_to", &message.reply_to)?;
    message.validate_fields()?;
    validate_digest("closure_digest", &message.closure_digest)
}

pub(crate) fn validate_rotate_quiesce_with_limit(
    message: &RotateQuiesce,
    maximum: usize,
) -> Result<(), ControlError> {
    validate_header(&message.message_id, &message.reply_to, &message.attempt)?;
    message.roster.validate_with_limit(maximum)?;
    validate_remaining_ms(message.remaining_ms)
}

pub(crate) fn validate_rotate_frozen_with_limit(
    message: &RotateFrozen,
    maximum: usize,
) -> Result<(), ControlError> {
    validate_reply_header(&message.message_id, &message.reply_to, &message.attempt)?;
    message.snapshot.validate_with_limit(maximum)
}

pub(crate) fn validate_rotate_drained_with_limit(
    message: &RotateDrained,
    maximum: usize,
) -> Result<(), ControlError> {
    validate_reply_header(&message.message_id, &message.reply_to, &message.attempt)?;
    message.proof.validate_with_limit(maximum)
}

pub(crate) fn validate_rotate_commit(message: &RotateCommit) -> Result<(), ControlError> {
    validate_header(&message.message_id, &message.reply_to, &message.attempt)?;
    validate_id("snapshot_id", &message.snapshot_id)?;
    if message.drain_proofs.len() != MAX_DRAIN_PROOF_REFERENCES {
        return Err(ControlError::InvalidProofCount {
            expected: MAX_DRAIN_PROOF_REFERENCES,
            actual: message.drain_proofs.len(),
        });
    }
    let mut directions = None;
    for proof in &message.drain_proofs {
        proof.validate()?;
        if proof.snapshot_id != message.snapshot_id {
            return Err(ControlError::MismatchedSnapshot);
        }
        if let Some(previous) = directions {
            if previous == proof.direction {
                return Err(ControlError::MixedFenceDirections);
            }
        } else {
            directions = Some(proof.direction);
        }
    }
    Ok(())
}

pub(crate) fn validate_rotate_committed(message: &RotateCommitted) -> Result<(), ControlError> {
    validate_reply_header(&message.message_id, &message.reply_to, &message.attempt)?;
    validate_id("snapshot_id", &message.snapshot_id)
}

pub(crate) fn validate_rotate_retire(message: &RotateRetire) -> Result<(), ControlError> {
    validate_header(&message.message_id, &message.reply_to, &message.attempt)?;
    validate_id("snapshot_id", &message.snapshot_id)
}

pub(crate) fn validate_rotate_retired(message: &RotateRetired) -> Result<(), ControlError> {
    validate_reply_header(&message.message_id, &message.reply_to, &message.attempt)?;
    validate_id("snapshot_id", &message.snapshot_id)?;
    if message.closed_connection_id != message.attempt.old_connection_id {
        return Err(ControlError::WrongConnection {
            field: "closed_connection_id",
        });
    }
    Ok(())
}

pub(crate) fn validate_rotate_complete(message: &RotateComplete) -> Result<(), ControlError> {
    // COMPLETE replies to the connector's RETIRED.  A deadline-forced
    // completion whose connector attestation never arrived has nothing to
    // correlate to and, like the owner's unsolicited ABORT, carries an empty
    // reply target; every other COMPLETE keeps the strict reply header.
    if message.forced {
        validate_header(&message.message_id, &message.reply_to, &message.attempt)?;
    } else {
        validate_reply_header(&message.message_id, &message.reply_to, &message.attempt)?;
    }
    validate_id("snapshot_id", &message.snapshot_id)?;
    if let Some(reason) = &message.reason {
        validate_reason("reason", reason)?;
    }
    Ok(())
}

pub(crate) fn validate_rotate_abort(message: &RotateAbort) -> Result<(), ControlError> {
    validate_header(&message.message_id, &message.reply_to, &message.attempt)?;
    validate_reason("reason", &message.reason)?;
    validate_remaining_ms(message.remaining_ms)
}

pub(crate) fn validate_rotate_aborted(message: &RotateAborted) -> Result<(), ControlError> {
    validate_reply_header(&message.message_id, &message.reply_to, &message.attempt)?;
    validate_reason("reason", &message.reason)?;
    validate_id("closed_connection_id", &message.closed_connection_id)?;
    if message.closed_connection_id != message.attempt.new_connection_id {
        return Err(ControlError::WrongConnection {
            field: "closed_connection_id",
        });
    }
    Ok(())
}

pub(crate) fn validate_rotate_candidate_failed(
    message: &RotateCandidateFailed,
) -> Result<(), ControlError> {
    validate_id("message_id", &message.message_id)?;
    message.attempt.validate()?;
    if !ROTATE_CANDIDATE_FAILED_REASONS.contains(&message.reason.as_str()) {
        return Err(ControlError::InvalidIdentifier {
            field: "reason",
            length: message.reason.len(),
            maximum: MAX_REASON_BYTES,
        });
    }
    Ok(())
}

pub(crate) fn validate_rotate_warm(message: &RotateWarm) -> Result<(), ControlError> {
    validate_id("message_id", &message.message_id)?;
    message.attempt.validate()
}

pub(crate) fn validate_stream_forget(message: &StreamForget) -> Result<(), ControlError> {
    validate_id("message_id", &message.message_id)?;
    if !message.reply_to.is_empty() {
        validate_id("reply_to", &message.reply_to)?;
    }
    validate_id("session_id", &message.session_id)?;
    validate_nonzero("epoch", message.epoch)?;
    validate_nonzero("stream_id", message.stream_id)?;
    validate_id("operation_id", &message.operation_id)?;
    message.final_state.validate()?;
    if message.final_state.stream_id != message.stream_id {
        return Err(ControlError::MismatchedStream);
    }
    Ok(())
}

pub(crate) fn validate_resume_with_limit(
    message: &Resume,
    maximum: usize,
) -> Result<(), ControlError> {
    validate_header(&message.message_id, &message.reply_to, &message.attempt)?;
    validate_id("snapshot_id", &message.snapshot_id)?;
    if let Some(credential) = &message.reconnect_credential {
        validate_credential("reconnect_credential", credential)?;
    }
    validate_recovery_remaining_ms(message.remaining_ms)?;
    validate_resume_entries(&message.entries, message.direction, maximum)
}

pub(crate) fn validate_resumed_with_limit(
    message: &Resumed,
    maximum: usize,
) -> Result<(), ControlError> {
    validate_reply_header(&message.message_id, &message.reply_to, &message.attempt)?;
    validate_id("snapshot_id", &message.snapshot_id)?;
    validate_resume_entries(&message.entries, message.direction, maximum)?;
    if message.replay.len() > maximum {
        return Err(ControlError::TooManyEntries {
            field: "resumed.replay",
            maximum,
        });
    }
    let mut previous = 0;
    for range in &message.replay {
        range.validate()?;
        if range.direction != message.direction {
            return Err(ControlError::MixedFenceDirections);
        }
        if range.stream_id <= previous {
            return Err(ControlError::UnorderedEntries {
                field: "resumed.replay",
            });
        }
        previous = range.stream_id;
    }
    if message.stage == ResumeStage::Ready && !message.replay.is_empty() {
        return Err(ControlError::InvalidRecoveryStage { field: "replay" });
    }
    Ok(())
}

fn validate_header(
    message_id: &str,
    reply_to: &str,
    attempt: &RotationAttemptIdentity,
) -> Result<(), ControlError> {
    validate_id("message_id", message_id)?;
    if !reply_to.is_empty() {
        validate_id("reply_to", reply_to)?;
    }
    attempt.validate()
}

fn validate_reply_header(
    message_id: &str,
    reply_to: &str,
    attempt: &RotationAttemptIdentity,
) -> Result<(), ControlError> {
    validate_id("message_id", message_id)?;
    validate_id("reply_to", reply_to)?;
    attempt.validate()
}

fn validate_resume_entries(
    entries: &[ResumeDirectionState],
    _direction: Direction,
    maximum: usize,
) -> Result<(), ControlError> {
    validate_roster_limit(maximum)?;
    if entries.len() > maximum {
        return Err(ControlError::TooManyEntries {
            field: "resume.entries",
            maximum,
        });
    }
    let mut previous = 0;
    for entry in entries {
        entry.validate()?;
        if entry.stream_id <= previous {
            return Err(ControlError::UnorderedEntries {
                field: "resume.entries",
            });
        }
        previous = entry.stream_id;
    }
    Ok(())
}

fn validate_acks(
    acks: &[StreamAck],
    field: &'static str,
    maximum: usize,
) -> Result<(), ControlError> {
    validate_roster_limit(maximum)?;
    if acks.len() > maximum {
        return Err(ControlError::TooManyEntries { field, maximum });
    }
    let mut previous = 0;
    for ack in acks {
        ack.validate()?;
        if ack.stream_id <= previous {
            return Err(ControlError::UnorderedEntries { field });
        }
        previous = ack.stream_id;
    }
    Ok(())
}

fn validate_id(field: &'static str, value: &str) -> Result<(), ControlError> {
    if value.is_empty() || value.len() > MAX_IDENTIFIER_BYTES || value.chars().any(char::is_control)
    {
        return Err(ControlError::InvalidIdentifier {
            field,
            length: value.len(),
            maximum: MAX_IDENTIFIER_BYTES,
        });
    }
    Ok(())
}

fn validate_credential(field: &'static str, value: &str) -> Result<(), ControlError> {
    if value.is_empty()
        || value.len() > crate::control::MAX_CREDENTIAL_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(ControlError::InvalidCredential {
            field,
            length: value.len(),
            maximum: crate::control::MAX_CREDENTIAL_BYTES,
        });
    }
    Ok(())
}

fn validate_reason(field: &'static str, value: &str) -> Result<(), ControlError> {
    if value.is_empty() || value.len() > MAX_REASON_BYTES || value.chars().any(char::is_control) {
        return Err(ControlError::ValueTooLong {
            field,
            length: value.len(),
            maximum: MAX_REASON_BYTES,
        });
    }
    Ok(())
}

fn validate_nonzero(field: &'static str, value: u64) -> Result<(), ControlError> {
    if value == 0 {
        return Err(ControlError::ZeroCounter { field });
    }
    Ok(())
}

fn validate_remaining_ms(value: u64) -> Result<(), ControlError> {
    validate_bounded_duration("remaining_ms", value, MAX_ROTATION_OVERLAP_TIMEOUT_MS)
}

fn validate_recovery_remaining_ms(value: u64) -> Result<(), ControlError> {
    validate_bounded_duration("remaining_ms", value, MAX_ROTATION_RECOVERY_TIMEOUT_MS)
}

fn validate_bounded_duration(
    field: &'static str,
    value: u64,
    maximum: u64,
) -> Result<(), ControlError> {
    validate_nonzero(field, value)?;
    if value > maximum {
        return Err(ControlError::InvalidRotationPolicy {
            field,
            reason: "duration exceeds the negotiated hard bound",
        });
    }
    Ok(())
}

fn validate_recovery_attempt_no(value: u64) -> Result<(), ControlError> {
    if !(1..=MAX_RECOVERY_ATTEMPT_NO).contains(&value) {
        return Err(ControlError::InvalidRotationPolicy {
            field: "attempt_no",
            reason: "must be between 1 and 3",
        });
    }
    Ok(())
}

fn validate_digest(field: &'static str, value: &str) -> Result<(), ControlError> {
    if value.len() != 64
        || value
            .bytes()
            .any(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ControlError::InvalidDigest { field });
    }
    Ok(())
}

fn validate_closed_connection_ids(values: &[String]) -> Result<(), ControlError> {
    if values.len() > MAX_RECOVERY_CLOSED_CONNECTIONS {
        return Err(ControlError::TooManyEntries {
            field: "recovery.closed_connection_ids",
            maximum: MAX_RECOVERY_CLOSED_CONNECTIONS,
        });
    }
    let mut previous = None;
    for value in values {
        validate_id("closed_connection_id", value)?;
        if let Some(previous) = previous
            && value.as_str() <= previous
        {
            return Err(ControlError::UnorderedEntries {
                field: "recovery.closed_connection_ids",
            });
        }
        previous = Some(value.as_str());
    }
    Ok(())
}

const COMPACT_STREAM_IDS_MARKER: u8 = 0x49;
const COMPACT_FENCES_MARKER: u8 = 0x46;
const COMPACT_ACKS_MARKER: u8 = 0x41;
const COMPACT_RESUME_MARKER: u8 = 0x55;
const COMPACT_REPLAY_MARKER: u8 = 0x52;
const COMPACT_RESUMED_REPLAY_MARKER: u8 = 0x53;

/// 768 bytes encode as 1024 characters without padding. This accommodates
/// every record width and bounds scratch independently of the roster size.
const RAW_BLOCK: usize = 768;
const BASE64_BLOCK: usize = RAW_BLOCK / 3 * 4;
const MAX_RECORD_WIDTH: usize = 77;

/// Decode an exact roster into its final vector. Validate the length and
/// declared count before reserving space. Each nonfinal block must be
/// unpadded, and only a partial record carries over to the next block.
fn decode_compact<const WIDTH: usize, T, E: serde::de::Error>(
    value: &str,
    marker: u8,
    field: &'static str,
    parse: impl Fn(&[u8; WIDTH]) -> Result<T, E>,
) -> Result<Vec<T>, E> {
    const { assert!(WIDTH != 0 && WIDTH <= MAX_RECORD_WIDTH) };
    if value.is_empty()
        || value.len() > crate::control::MAX_CONTROL_MESSAGE_BYTES
        || !value.len().is_multiple_of(4)
    {
        return Err(E::custom(format!(
            "{field} compact base64 has an invalid length"
        )));
    }
    let padding = usize::from(value.ends_with('=')) + usize::from(value.ends_with("=="));
    let payload = value.len() / 4 * 3 - padding - 1;
    let count = payload / WIDTH;
    if !payload.is_multiple_of(WIDTH)
        || !(MAX_ROTATION_ROSTER_ENTRIES + 1..=MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES)
            .contains(&count)
    {
        return Err(E::custom(format!(
            "{field} compact record count or width is invalid"
        )));
    }
    let mut entries = Vec::with_capacity(count);
    let mut raw = [0; RAW_BLOCK + MAX_RECORD_WIDTH];
    let mut canonical = [0; BASE64_BLOCK];
    let mut carry = 0;
    for (index, chunk) in value.as_bytes().chunks(BASE64_BLOCK).enumerate() {
        let n = STANDARD
            .decode_slice(chunk, &mut raw[carry..])
            .map_err(|_| E::custom(format!("{field} compact base64 is malformed")))?;
        let len = STANDARD
            .encode_slice(&raw[carry..carry + n], &mut canonical)
            .map_err(|_| E::custom("compact base64 block overflow"))?;
        let last = (index + 1) * BASE64_BLOCK >= value.len();
        if &canonical[..len] != chunk || (!last && n != RAW_BLOCK) {
            return Err(E::custom(format!(
                "{field} compact base64 is not canonical"
            )));
        }
        let first = index == 0;
        if first && raw[0] != marker {
            return Err(E::custom(format!("{field} compact marker is invalid")));
        }
        let end = carry + n;
        let (records, remainder) = raw[usize::from(first)..end].as_chunks::<WIDTH>();
        for record in records {
            entries.push(parse(record)?);
        }
        carry = remainder.len();
        raw.copy_within(end - carry..end, 0);
    }
    debug_assert_eq!(entries.len(), count);
    debug_assert_eq!(carry, 0);
    Ok(entries)
}

/// Emit a marker and fixed-width records as one canonical base64 string.
/// Only the last block may be padded, including when a record straddles
/// blocks. The journal's digest writer consumes the same chunks as JSON.
struct CompactRecords<I>(u8, I);

impl<const WIDTH: usize, I: Iterator<Item = [u8; WIDTH]> + Clone> fmt::Display
    for CompactRecords<I>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const { assert!(WIDTH != 0 && WIDTH <= MAX_RECORD_WIDTH) };
        let mut buf = [0_u8; RAW_BLOCK];
        buf[0] = self.0;
        let mut used = 1;
        for record in self.1.clone() {
            let (head, tail) = record.split_at((RAW_BLOCK - used).min(WIDTH));
            buf[used..used + head.len()].copy_from_slice(head);
            used += head.len();
            if used == RAW_BLOCK {
                fmt::Display::fmt(&Base64Display::new(&buf, &STANDARD), f)?;
                used = tail.len();
                buf[..used].copy_from_slice(tail);
            }
        }
        fmt::Display::fmt(&Base64Display::new(&buf[..used], &STANDARD), f)
    }
}

impl<I> Serialize for CompactRecords<I>
where
    Self: fmt::Display,
{
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// A legacy message can have an empty or very short roster. Allocate
/// according to the received entries, never an unbounded size hint.
fn legacy_entries<'de, A: SeqAccess<'de>, T: Deserialize<'de>>(
    mut sequence: A,
    limit: usize,
    field: &str,
) -> Result<Vec<T>, A::Error> {
    let mut values = Vec::with_capacity(sequence.size_hint().unwrap_or(0).min(limit));
    while let Some(value) = sequence.next_element()? {
        if values.len() == limit {
            return Err(serde::de::Error::custom(format!(
                "legacy {field} exceeds {limit} entries"
            )));
        }
        values.push(value);
    }
    Ok(values)
}

fn parse_direction(byte: u8) -> Option<Direction> {
    match byte {
        0 => Some(Direction::RelayToConnector),
        1 => Some(Direction::ConnectorToRelay),
        _ => None,
    }
}

fn direction_byte(direction: Direction) -> u8 {
    match direction {
        Direction::RelayToConnector => 0,
        Direction::ConnectorToRelay => 1,
    }
}

fn read_u64(bytes: &[u8]) -> u64 {
    let mut value = [0_u8; 8];
    value.copy_from_slice(bytes);
    u64::from_be_bytes(value)
}

fn terminal_code(value: Option<TerminalState>) -> u32 {
    match value {
        None => 0,
        Some(TerminalState::Fin) => 1,
        Some(TerminalState::Reset { reason }) => 2 + u32::from(reason),
    }
}

fn terminal_from_code<E: serde::de::Error>(
    code: u32,
    field: &'static str,
) -> Result<Option<TerminalState>, E> {
    match code {
        0 => Ok(None),
        1 => Ok(Some(TerminalState::Fin)),
        2..=65_537 => Ok(Some(TerminalState::Reset {
            reason: u16::try_from(code - 2).expect("compact reset code fits u16"),
        })),
        _ => Err(E::custom(format!("{field} terminal code is invalid"))),
    }
}

fn resume_record(state: &ResumeDirectionState) -> [u8; 77] {
    let mut record = [0; 77];
    for (slot, value) in record.as_chunks_mut::<8>().0.iter_mut().zip([
        state.stream_id,
        state.last_emitted,
        state.peer_acked,
        state.recv_contiguous,
        state.delivered_contiguous,
        state.sent_bytes,
        state.received_bytes,
        state.send_credit,
        state.receive_credit,
    ]) {
        slot.copy_from_slice(&value.to_be_bytes());
    }
    let packed = u64::from(terminal_code(state.send_terminal))
        | (u64::from(terminal_code(state.receive_terminal)) << 17);
    record[72..].copy_from_slice(&packed.to_be_bytes()[3..]);
    record
}

fn decode_resume_state<E: serde::de::Error>(
    bytes: &[u8],
    field: &'static str,
) -> Result<ResumeDirectionState, E> {
    let mut values = [0_u64; 9];
    for (index, value) in values.iter_mut().enumerate() {
        let start = index * 8;
        *value = read_u64(&bytes[start..start + 8]);
    }
    let packed = u64::from_be_bytes([
        0, 0, 0, bytes[72], bytes[73], bytes[74], bytes[75], bytes[76],
    ]);
    if packed >> 34 != 0 {
        return Err(E::custom(format!("{field} terminal padding is nonzero")));
    }
    let send_terminal = terminal_from_code(packed as u32 & ((1 << 17) - 1), field)?;
    let receive_terminal = terminal_from_code((packed >> 17) as u32, field)?;
    let state = ResumeDirectionState::new(
        values[0],
        values[1],
        values[2],
        values[3],
        values[4],
        values[5],
        values[6],
        values[7],
        values[8],
        send_terminal,
        receive_terminal,
        if values[1] > values[2] {
            values[2].checked_add(1)
        } else {
            None
        },
    );
    state
        .validate()
        .map_err(|error| E::custom(format!("{field} is invalid: {error}")))?;
    Ok(state)
}

mod compact_stream_ids {
    use super::*;

    pub fn serialize<S>(values: &[u64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if values.len() <= MAX_ROTATION_ROSTER_ENTRIES {
            return serializer.collect_seq(values.iter().copied().map(DecimalU64));
        }
        if values.len() > MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES {
            return Err(S::Error::custom("stream roster exceeds negotiated bound"));
        }
        let rows = values.iter().map(|value| value.to_be_bytes());
        CompactRecords(COMPACT_STREAM_IDS_MARKER, rows).serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Vec<u64>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a legacy stream-ID array or compact roster base64")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, sequence: A) -> Result<Self::Value, A::Error> {
                let mut sequence = sequence;
                let mut values = Vec::with_capacity(
                    sequence
                        .size_hint()
                        .unwrap_or(0)
                        .min(MAX_ROTATION_ROSTER_ENTRIES),
                );
                while let Some(DecimalU64(value)) = sequence.next_element()? {
                    if values.len() == MAX_ROTATION_ROSTER_ENTRIES {
                        return Err(serde::de::Error::custom(
                            "legacy stream roster exceeds 128 entries",
                        ));
                    }
                    values.push(value);
                }
                Ok(values)
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                decode_compact::<8, _, _>(
                    value,
                    COMPACT_STREAM_IDS_MARKER,
                    "stream roster",
                    |row| Ok(read_u64(row)),
                )
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

mod compact_fences {
    use super::*;

    pub fn serialize<S>(values: &[StreamFence], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if values.len() <= MAX_ROTATION_ROSTER_ENTRIES {
            return values.serialize(serializer);
        }
        if values.len() > MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES {
            return Err(S::Error::custom("fence roster exceeds negotiated bound"));
        }
        let rows = values.iter().map(|value| {
            let mut record = [0; 17];
            record[..8].copy_from_slice(&value.stream_id.to_be_bytes());
            record[8] = direction_byte(value.direction);
            record[9..].copy_from_slice(&value.last_emitted.to_be_bytes());
            record
        });
        CompactRecords(COMPACT_FENCES_MARKER, rows).serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<StreamFence>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Vec<StreamFence>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a legacy fence array or compact fence base64")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, sequence: A) -> Result<Self::Value, A::Error> {
                legacy_entries(sequence, MAX_ROTATION_ROSTER_ENTRIES, "fence roster")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                decode_compact::<17, _, _>(value, COMPACT_FENCES_MARKER, "fence roster", |record| {
                    let direction = parse_direction(record[8])
                        .ok_or_else(|| E::custom("fence roster contains an invalid direction"))?;
                    Ok(StreamFence::new(
                        read_u64(&record[..8]),
                        direction,
                        read_u64(&record[9..]),
                    ))
                })
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

mod compact_acks {
    use super::*;

    pub fn serialize<S>(values: &[StreamAck], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if values.len() <= MAX_ROTATION_ROSTER_ENTRIES {
            return values.serialize(serializer);
        }
        if values.len() > MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES {
            return Err(S::Error::custom("ack roster exceeds negotiated bound"));
        }
        let rows = values.iter().map(|value| {
            let mut record = [0; 16];
            record[..8].copy_from_slice(&value.stream_id.to_be_bytes());
            record[8..].copy_from_slice(&value.acknowledged.to_be_bytes());
            record
        });
        CompactRecords(COMPACT_ACKS_MARKER, rows).serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<StreamAck>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Vec<StreamAck>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a legacy ACK array or compact ACK base64")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, sequence: A) -> Result<Self::Value, A::Error> {
                legacy_entries(sequence, MAX_ROTATION_ROSTER_ENTRIES, "ACK roster")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                decode_compact::<16, _, _>(value, COMPACT_ACKS_MARKER, "ACK roster", |row| {
                    Ok(StreamAck::new(read_u64(&row[..8]), read_u64(&row[8..])))
                })
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

mod compact_resume_entries {
    use super::*;

    pub fn serialize<S>(values: &[ResumeDirectionState], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if values.len() <= MAX_ROTATION_ROSTER_ENTRIES {
            return values.serialize(serializer);
        }
        CompactResumeEntries(values).serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<ResumeDirectionState>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Vec<ResumeDirectionState>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a legacy resume array or compact resume base64")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, sequence: A) -> Result<Self::Value, A::Error> {
                legacy_entries(sequence, MAX_ROTATION_ROSTER_ENTRIES, "resume roster")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                decode_compact::<77, _, _>(
                    value,
                    COMPACT_RESUME_MARKER,
                    "resume roster",
                    |record| decode_resume_state(record, "resume entry"),
                )
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

struct CompactResumeEntries<'a>(&'a [ResumeDirectionState]);

impl Serialize for CompactResumeEntries<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !(MAX_ROTATION_ROSTER_ENTRIES + 1..=MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES)
            .contains(&self.0.len())
        {
            return Err(S::Error::custom("resume roster is not in compact range"));
        }
        for entry in self.0 {
            entry.validate().map_err(S::Error::custom)?;
        }
        CompactRecords(COMPACT_RESUME_MARKER, self.0.iter().map(resume_record))
            .serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{
        ControlMessage, MAX_CONTROL_MESSAGE_BYTES, decode_control, encode_control,
    };
    use sha2::{Digest, Sha256};

    fn attempt() -> RotationAttemptIdentity {
        RotationAttemptIdentity::new("session", 7, "owner", "rotation", 3, 4, "old", "new")
    }

    fn worst_attempt() -> RotationAttemptIdentity {
        RotationAttemptIdentity::new(
            "s".repeat(64),
            u64::MAX,
            "o".repeat(64),
            "r".repeat(64),
            u64::MAX - 1,
            u64::MAX,
            "a".repeat(64),
            "b".repeat(64),
        )
    }

    fn direction_state(_direction: Direction, stream_id: u64) -> ResumeDirectionState {
        ResumeDirectionState::new(
            stream_id,
            11,
            8,
            7,
            7,
            1024,
            768,
            4096 + stream_id,
            4096 + stream_id,
            Some(TerminalState::Fin),
            Some(TerminalState::Fin),
            Some(9),
        )
    }

    fn worst_direction_state(stream_id: u64) -> ResumeDirectionState {
        ResumeDirectionState::new(
            stream_id,
            u64::MAX,
            u64::MAX - 1,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            Some(TerminalState::Reset { reason: u16::MAX }),
            Some(TerminalState::Reset { reason: u16::MAX }),
            Some(u64::MAX),
        )
    }

    fn worst_resume_entries() -> Vec<ResumeDirectionState> {
        let first_stream = u64::MAX - (MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES as u64 - 1);
        (0..MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES)
            .map(|offset| worst_direction_state(first_stream + offset as u64))
            .collect()
    }

    /// E1-41/E1-51.  The report carries the attempt and one of a closed set
    /// of reason codes, and nothing else.
    #[test]
    fn rotate_candidate_failed_round_trips_with_each_reason_code_only() {
        for reason in ROTATE_CANDIDATE_FAILED_REASONS {
            let report = ControlMessage::RotateCandidateFailed(RotateCandidateFailed {
                message_id: "report".to_owned(),
                attempt: attempt(),
                reason: reason.to_owned(),
            });
            let encoded = encode_control(&report).expect("a known reason encodes");
            let text = std::str::from_utf8(&encoded).expect("UTF-8");
            assert!(
                text.starts_with(r#"{"type":"ROTATE_CANDIDATE_FAILED","#),
                "{text}"
            );
            assert_eq!(decode_control(&encoded).expect("decodes"), report);
            assert_eq!(report.reply_to(), None, "the report is never a reply");
        }
        for reason in ["", "connect refused by 10.0.0.1", "REFUSED_BEFORE_UPGRADE"] {
            let report = ControlMessage::RotateCandidateFailed(RotateCandidateFailed {
                message_id: "report".to_owned(),
                attempt: attempt(),
                reason: reason.to_owned(),
            });
            assert!(
                encode_control(&report).is_err(),
                "free text {reason:?} must not be a reason"
            );
        }
        let worst = ControlMessage::RotateCandidateFailed(RotateCandidateFailed {
            message_id: "m".repeat(64),
            attempt: worst_attempt(),
            reason: "refused_before_upgrade".to_owned(),
        });
        assert!(encode_control(&worst).expect("worst case encodes").len() < 1024);
    }

    /// The report has exactly three fields.  A field a later version might
    /// add is refused, so the message cannot quietly grow a payload.
    #[test]
    fn rotate_candidate_failed_refuses_unknown_fields_and_a_reply_target() {
        let report = ControlMessage::RotateCandidateFailed(RotateCandidateFailed {
            message_id: "report".to_owned(),
            attempt: attempt(),
            reason: "closed".to_owned(),
        });
        let encoded = String::from_utf8(encode_control(&report).expect("encodes")).expect("UTF-8");
        for extra in [r#","detail":"x"}"#, r#","reply_to":"prepare"}"#] {
            let grown = format!("{}{extra}", encoded.strip_suffix('}').expect("an object"));
            assert!(decode_control(grown.as_bytes()).is_err(), "{grown}");
        }
    }

    #[test]
    fn rotate_warm_round_trips_and_is_never_a_reply() {
        for bytes_per_second in [0, 67_000_000, u64::MAX] {
            let warm = ControlMessage::RotateWarm(RotateWarm {
                message_id: "warm".to_owned(),
                attempt: attempt(),
                bytes_per_second,
            });
            let encoded = encode_control(&warm).expect("encodes");
            let text = std::str::from_utf8(&encoded).expect("UTF-8");
            assert!(text.starts_with(r#"{"type":"ROTATE_WARM","#), "{text}");
            assert!(
                text.ends_with(&format!(r#","bytes_per_second":"{bytes_per_second}"}}"#)),
                "{text}"
            );
            assert_eq!(decode_control(&encoded).expect("decodes"), warm);
            assert_eq!(warm.reply_to(), None);
            assert_eq!(warm.message_id(), "warm");
            assert_eq!(warm.kind_name(), "ROTATE_WARM");
        }
        let worst = ControlMessage::RotateWarm(RotateWarm {
            message_id: "m".repeat(64),
            attempt: worst_attempt(),
            bytes_per_second: u64::MAX,
        });
        assert!(encode_control(&worst).expect("worst case encodes").len() < 1024);
    }

    #[test]
    fn rotate_warm_refuses_bad_ids_and_fields() {
        let good = RotateWarm {
            message_id: "warm".to_owned(),
            attempt: attempt(),
            bytes_per_second: 1,
        };
        let no_id = RotateWarm {
            message_id: String::new(),
            ..good.clone()
        };
        let no_attempt = RotateWarm {
            attempt: RotationAttemptIdentity::default(),
            ..good.clone()
        };
        for bad in [no_id, no_attempt] {
            assert!(encode_control(&ControlMessage::RotateWarm(bad)).is_err());
        }
        let encoded = encode_control(&ControlMessage::RotateWarm(good)).expect("encodes");
        let encoded = String::from_utf8(encoded).expect("UTF-8");
        let rate = r#""bytes_per_second":"1""#;
        assert!(encoded.contains(rate), "{encoded}");
        for bad in [
            r#""bytes_per_second":"1","reply_to":"ready""#,
            r#""bytes_per_second":"1","detail":"x""#,
            r#""bytes_per_second":1"#,
            r#""bytes_per_second":"-1""#,
            r#""other":"1""#,
        ] {
            let text = encoded.replace(rate, bad);
            assert!(decode_control(text.as_bytes()).is_err(), "{text}");
        }
    }

    /// M7-C45.  COMPLETE replies to the connector's RETIRED; only a forced
    /// completion whose connector attestation never arrived may carry an
    /// empty reply target, mirroring the owner's unsolicited ABORT.  The
    /// ordinary COMPLETE keeps the strict reply header.
    #[test]
    fn forced_complete_without_connector_evidence_may_omit_reply_target() {
        let forced = ControlMessage::RotateComplete(RotateComplete {
            message_id: "complete".to_owned(),
            reply_to: String::new(),
            attempt: attempt(),
            snapshot_id: "snap".to_owned(),
            forced: true,
            reason: Some(
                "overlap deadline forced retirement without connector retirement evidence"
                    .to_owned(),
            ),
        });
        let encoded = encode_control(&forced).expect("forced COMPLETE encodes");
        assert_eq!(
            decode_control(&encoded).expect("forced COMPLETE decodes"),
            forced
        );
        let unforced = ControlMessage::RotateComplete(RotateComplete {
            message_id: "complete".to_owned(),
            reply_to: String::new(),
            attempt: attempt(),
            snapshot_id: "snap".to_owned(),
            forced: false,
            reason: None,
        });
        assert!(
            encode_control(&unforced).is_err(),
            "an ordinary COMPLETE must correlate to the connector RETIRED"
        );
    }

    #[test]
    fn rotation_identity_and_fence_round_trip() {
        let message = ControlMessage::RotateFrozen(RotateFrozen {
            message_id: "m-frozen".to_owned(),
            reply_to: "m-quiesce".to_owned(),
            attempt: attempt(),
            snapshot: FenceSnapshot::new(
                "snapshot",
                vec![
                    StreamFence::new(1, Direction::RelayToConnector, u64::MAX),
                    StreamFence::new(2, Direction::RelayToConnector, 8),
                ],
            ),
        });
        let encoded = encode_control(&message).expect("valid frozen");
        let json = String::from_utf8(encoded.clone()).expect("utf8");
        assert!(json.contains("\"old_generation\":\"3\""));
        assert!(json.contains("\"last_emitted\":\"18446744073709551615\""));
        assert!(json.contains("\"direction\":\"relay_to_connector\""));
        assert_eq!(decode_control(&encoded).expect("round trip"), message);
    }

    #[test]
    fn resume_uses_decimal_counters_and_redacts_credentials() {
        let message = ControlMessage::Resume(Resume {
            message_id: "m-resume".to_owned(),
            reply_to: String::new(),
            attempt: attempt(),
            snapshot_id: "snapshot".to_owned(),
            stage: ResumeStage::Snapshot,
            direction: Direction::RelayToConnector,
            reconnect_credential: Some("secret-reconnect".to_owned()),
            entries: (1..=2)
                .map(|stream_id| direction_state(Direction::RelayToConnector, stream_id))
                .collect(),
            remaining_ms: 30_000,
        });
        let encoded = encode_control(&message).expect("valid resume");
        let json = String::from_utf8(encoded.clone()).expect("utf8");
        assert!(json.contains("\"11\""));
        assert_eq!(decode_control(&encoded).expect("round trip"), message);
        assert!(format!("{message:?}").contains("<redacted>"));
        assert!(!format!("{message:?}").contains("secret-reconnect"));
    }

    fn resumed_with_replay(count: u64) -> Resumed {
        let direction = Direction::RelayToConnector;
        Resumed {
            message_id: "m".into(),
            reply_to: "reply".into(),
            attempt: attempt(),
            snapshot_id: "snap".into(),
            stage: ResumeStage::Snapshot,
            direction,
            entries: (1..=count)
                .map(|id| direction_state(direction, id))
                .collect(),
            replay: (1..=count)
                .map(|stream_id| ReplayRange {
                    stream_id,
                    direction,
                    from: 9,
                    through: 11,
                })
                .collect(),
        }
    }

    #[test]
    fn journaled_requests_match_wire_bytes_and_respect_limits() {
        use crate::control::encode_control_with_roster_limit;
        use crate::control_journal::{CanonicalRequest, ControlJournal, JournalError, Observation};
        for count in [0, 1, 128, 129, 256] {
            let mut row = resumed_with_replay(count);
            row.snapshot_id = "quotes\" and \\ are escaped".into();
            let message = ControlMessage::Resumed(row.clone());
            let bytes = encode_control_with_roster_limit(&message, 256).unwrap();
            let (digest, length) = crate::control_journal::fingerprint_json(&message).unwrap();
            assert_eq!(length, bytes.len());
            assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&bytes)));
            if count > 128 {
                assert!(CanonicalRequest::new(&message, 128).is_err());
            }
            let mut journal = ControlJournal::new(1, 4096, 0, 10).unwrap();
            let observe = |journal: &mut ControlJournal, now| {
                journal.observe_request(CanonicalRequest::new(&message, 256).unwrap(), now)
            };
            assert_eq!(observe(&mut journal, 1), Ok(Observation::New));
            let charge = journal.used_bytes();
            assert_eq!(
                journal.observe(message.message_id(), &bytes, 2),
                Ok(Observation::PendingDuplicate)
            );
            assert_eq!(journal.used_bytes(), charge);
            journal.complete(message.message_id(), b"reply", 3).unwrap();
            assert_eq!(
                observe(&mut journal, 4),
                Ok(Observation::CompletedDuplicate)
            );
            row.snapshot_id.push('x');
            let changed = ControlMessage::Resumed(row);
            assert_eq!(
                journal.observe_request(CanonicalRequest::new(&changed, 256).unwrap(), 5),
                Err(JournalError::ConflictingMessage)
            );
            assert_eq!(observe(&mut journal, 4), Err(JournalError::ClockReversed));
            assert_eq!(observe(&mut journal, 10), Err(JournalError::Expired));
        }
        let mut large = resumed_with_replay(128);
        large.entries = (1..=128).map(worst_direction_state).collect();
        let message = ControlMessage::Resumed(large);
        assert!(matches!(
            encode_control(&message),
            Err(ControlError::MessageTooLarge { .. })
        ));
        assert!(matches!(
            CanonicalRequest::new(&message, 128),
            Err(ControlError::MessageTooLarge { .. })
        ));
    }

    #[test]
    fn resumed_reads_both_formats_even_when_replay_precedes_entries() {
        use crate::control::{decode_control_with_roster_limit, encode_control_with_roster_limit};
        for count in [0, 1, 128, 129, 256] {
            let expected = resumed_with_replay(count);
            let message = ControlMessage::Resumed(expected.clone());
            let wire = encode_control_with_roster_limit(&message, 256).unwrap();
            assert_eq!(
                decode_control_with_roster_limit(&wire, 256).unwrap(),
                message
            );
            if count > 128 {
                assert!(decode_control(&wire).is_err());
            }
            let mut value = serde_json::to_value(&expected).unwrap();
            let fields = value.as_object_mut().unwrap();
            let replay = fields.remove(if count > 128 { "p" } else { "replay" });
            let encoded = serde_json::to_string(&fields).unwrap();
            let reordered = match replay {
                Some(ranges) => {
                    format!(r#"{{"replay":{ranges},"type":"RESUMED",{}"#, &encoded[1..])
                }
                None => format!(r#"{{"replay":[],"type":"RESUMED",{}"#, &encoded[1..]),
            };
            assert_eq!(
                decode_control_with_roster_limit(reordered.as_bytes(), 256).unwrap(),
                message
            );
        }
    }

    #[test]
    fn resumed_rejects_malformed_tuples_counters_and_ranges() {
        use serde_json::{Value, json};
        let active = serde_json::to_value(resumed_with_replay(1)).unwrap();
        for (key, replacement) in [
            ("entries", json!(null)),
            ("entries", json!(vec![active["entries"][0].clone(); 129])),
            ("replay", json!(null)),
            ("replay", json!(vec![active["replay"][0].clone(); 129])),
            ("replay", json!(["short"])),
            (
                "attempt",
                json!(["session", "7", "owner", "rotation", "3", "4", "old"]),
            ),
            (
                "attempt",
                json!([
                    "session", "7", "owner", "rotation", "3", "4", "old", "new", "extra"
                ]),
            ),
            (
                "attempt",
                json!(["session", 7, "owner", "rotation", "3", "4", "old", "new"]),
            ),
            ("direction", json!({"r":null})),
        ] {
            let mut row = active.clone();
            row[key] = replacement;
            assert!(serde_json::from_value::<Resumed>(row).is_err(), "{key}");
        }
        for col in 0..9 {
            for invalid in [
                json!(3),
                json!(""),
                json!("03"),
                json!("+1"),
                json!("18446744073709551616"),
            ] {
                let mut row = active.clone();
                row["entries"][0][col] = invalid;
                assert!(serde_json::from_value::<Resumed>(row).is_err());
            }
        }
        for invalid in ["R:", "R:00", "R:65536", "F:1", "-"] {
            let mut row = active.clone();
            row["entries"][0][9] = Value::from(invalid);
            assert!(serde_json::from_value::<Resumed>(row).is_err());
        }
        let mut entry = direction_state(Direction::RelayToConnector, 1);
        entry.send_terminal = Some(TerminalState::Reset { reason: u16::MAX });
        entry.receive_terminal = None;
        let wire = serde_json::to_string(&entry).unwrap();
        assert!(wire.ends_with(r#","R:65535",null]"#));
        let escaped = wire.replace("R:", r#"R\u003a"#);
        assert_eq!(
            serde_json::from_str::<ResumeDirectionState>(&escaped).unwrap(),
            entry
        );
    }

    #[test]
    fn direction_accepts_escaped_names_and_rejects_compact_aliases_outside_resumed() {
        for input in [r#""relay_to_connector""#, r#""relay_to_\u0063onnector""#] {
            assert_eq!(
                serde_json::from_str::<Direction>(input).unwrap(),
                Direction::RelayToConnector
            );
        }
        for input in [r#""r""#, r#""c""#, r#"{"connector_to_relay":null}"#] {
            assert!(serde_json::from_str::<Direction>(input).is_err());
        }
        let row = resumed_with_replay(1);
        let encoded = serde_json::to_string(&row)
            .unwrap()
            .replace("relay_to_connector", r#"relay_to_\u0063onnector"#);
        assert_eq!(
            serde_json::from_reader::<_, Resumed>(encoded.as_bytes()).unwrap(),
            row
        );
    }

    #[test]
    fn compact_rosters_keep_canonical_block_boundaries() {
        // Every tail length modulo three, through all raw block boundaries.
        // Compare the serializer with a single base64 operation on an
        // independent marker and payload. Decode also covers non-borrowing IO.
        for count in 129..=256 {
            let roster = StreamRoster::new("s", (1..=count).collect());
            let mut expected = vec![COMPACT_STREAM_IDS_MARKER];
            for &id in &roster.stream_ids {
                expected.extend_from_slice(&id.to_be_bytes());
            }
            let json = serde_json::to_value(&roster).unwrap();
            assert_eq!(json["stream_ids"], STANDARD.encode(&expected));
            assert_eq!(
                serde_json::from_value::<StreamRoster>(json).unwrap(),
                roster
            );

            let msg = resumed_with_replay(count);
            let wire = serde_json::to_vec(&msg).unwrap();
            assert_eq!(serde_json::from_slice::<Resumed>(&wire).unwrap(), msg);
            assert_eq!(
                serde_json::from_reader::<_, Resumed>(&wire[..]).unwrap(),
                msg
            );
        }
    }

    #[test]
    fn internal_base64_padding_cannot_terminate_a_record_block_early() {
        let roster = StreamRoster::new("s", (1..=256).collect());
        let mut json = serde_json::to_value(&roster).unwrap();
        let mut encoded = json["stream_ids"].as_str().unwrap().to_string();
        // 'AA==' is canonical in isolation but padding can appear only in
        // the last quartet of the entire field.
        encoded.replace_range(BASE64_BLOCK - 4..BASE64_BLOCK, "AA==");
        json["stream_ids"] = encoded.into();
        assert!(serde_json::from_value::<StreamRoster>(json).is_err());
    }

    #[test]
    fn compact_replay_fallback_keeps_explicit_stream_ids() {
        let mut message = resumed_with_replay(129);
        message.replay.last_mut().unwrap().stream_id = 512;
        let json = serde_json::to_value(&message).unwrap();
        let bytes = STANDARD.decode(json["p"].as_str().unwrap()).unwrap();
        assert_eq!(bytes[0], COMPACT_REPLAY_MARKER);
        assert_eq!(serde_json::from_value::<Resumed>(json).unwrap(), message);
    }

    #[test]
    fn compact_replay_requires_a_valid_marker_width_count_and_index() {
        let message = resumed_with_replay(129);
        let mut row = serde_json::to_value(&message).unwrap();
        // Construct independent full and indexed records, including the
        // records that cross a base64 chunk boundary.
        let mut expected = vec![COMPACT_RESUMED_REPLAY_MARKER];
        let mut full = vec![COMPACT_REPLAY_MARKER];
        for (position, value) in message.replay.iter().enumerate() {
            expected.push(position as u8);
            full.extend_from_slice(&value.stream_id.to_be_bytes());
            full.push(direction_byte(value.direction));
            for field in [value.from, value.through] {
                expected.extend_from_slice(&field.to_be_bytes());
                full.extend_from_slice(&field.to_be_bytes());
            }
        }
        assert_eq!(row["p"], STANDARD.encode(&expected));
        row["p"] = STANDARD.encode(&full).into();
        assert_eq!(
            serde_json::from_value::<Resumed>(row.clone()).unwrap(),
            message
        );
        let mut bad_marker = expected.clone();
        bad_marker[0] = 0;
        let mut bad_index = expected.clone();
        bad_index[1] = 129;
        for bad in [
            STANDARD.encode(bad_marker),
            STANDARD.encode(bad_index),
            STANDARD.encode(&expected[..expected.len() - 1]),
            STANDARD.encode(&expected[..1 + 128 * 17]),
            format!("{}=", STANDARD.encode(&expected)),
            String::new(),
            "A".repeat(32 * 1024 + 1),
        ] {
            row["p"] = bad.into();
            assert!(serde_json::from_value::<Resumed>(row.clone()).is_err());
        }
    }

    #[test]
    fn full_roster_stays_within_control_bound() {
        let first_stream = u64::MAX - 127;
        let streams = (0..128)
            .map(|offset| worst_direction_state(first_stream + offset))
            .collect();
        let message = ControlMessage::Resume(Resume {
            message_id: "m".repeat(64),
            reply_to: String::new(),
            attempt: worst_attempt(),
            snapshot_id: "x".repeat(64),
            stage: ResumeStage::Snapshot,
            direction: Direction::RelayToConnector,
            reconnect_credential: None,
            entries: streams,
            remaining_ms: 30_000,
        });
        let encoded = encode_control(&message).expect("128 streams fit bound");
        assert!(encoded.len() <= MAX_CONTROL_MESSAGE_BYTES);
        assert_eq!(
            decode_control(&encoded).expect("worst-case round trip"),
            message
        );
    }

    #[test]
    fn negotiated_256_resume_uses_canonical_compact_records_under_32k() {
        let entries = worst_resume_entries();
        let message = Resume {
            message_id: "m".repeat(64),
            reply_to: String::new(),
            attempt: worst_attempt(),
            snapshot_id: "x".repeat(64),
            stage: ResumeStage::Snapshot,
            direction: Direction::RelayToConnector,
            reconnect_credential: None,
            entries: entries.clone(),
            remaining_ms: 30_000,
        };
        let encoded = serde_json::to_vec(&message).expect("compact resume encodes");
        assert!(
            encoded.len() <= MAX_CONTROL_MESSAGE_BYTES,
            "{}",
            encoded.len()
        );
        let text = String::from_utf8(encoded.clone()).expect("UTF-8");
        assert!(text.contains("\"entries\":\""), "{text}");
        let decoded: Resume = serde_json::from_slice(&encoded).expect("compact resume decodes");
        assert_eq!(decoded, message);
        assert!(
            validate_resume_with_limit(&decoded, MAX_ROTATION_ROSTER_ENTRIES).is_err(),
            "legacy validation must stay at 128"
        );
        validate_resume_with_limit(&decoded, MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES)
            .expect("negotiated resume validates");

        let mut malformed = text;
        let marker = malformed.find("\"entries\":\"").expect("entries marker") + 11;
        malformed.replace_range(marker..marker + 1, "!");
        assert!(serde_json::from_str::<Resume>(&malformed).is_err());
    }

    #[test]
    fn negotiated_256_fences_acks_and_resumed_replay_stay_under_32k() {
        let first_stream = u64::MAX - (MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES as u64 - 1);
        let stream_ids = (0..MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES)
            .map(|offset| first_stream + offset as u64)
            .collect::<Vec<_>>();
        let fences = FenceSnapshot::new(
            "snapshot",
            stream_ids
                .iter()
                .map(|stream_id| {
                    StreamFence::new(*stream_id, Direction::RelayToConnector, u64::MAX)
                })
                .collect(),
        );
        let fence_json = serde_json::to_vec(&fences).expect("compact fences encode");
        assert!(fence_json.len() <= MAX_CONTROL_MESSAGE_BYTES);
        assert!(
            String::from_utf8(fence_json)
                .expect("UTF-8")
                .contains("\"entries\":\"")
        );
        let fence_json = serde_json::to_vec(&fences).expect("compact fences encode");
        let decoded_fences: FenceSnapshot =
            serde_json::from_slice(&fence_json).expect("compact fences decode");
        assert_eq!(decoded_fences, fences);
        assert!(
            decoded_fences
                .validate_with_limit(MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES)
                .is_ok()
        );

        let proof = DrainProof::new(
            "snapshot",
            "a".repeat(64),
            Direction::RelayToConnector,
            stream_ids
                .iter()
                .map(|stream_id| StreamAck::new(*stream_id, u64::MAX))
                .collect(),
        );
        let proof_json = serde_json::to_vec(&proof).expect("compact ACKs encode");
        assert!(proof_json.len() <= MAX_CONTROL_MESSAGE_BYTES);
        let decoded_proof: DrainProof =
            serde_json::from_slice(&proof_json).expect("compact ACKs decode");
        assert_eq!(decoded_proof, proof);

        let entries = worst_resume_entries();
        let replay = entries
            .iter()
            .map(|entry| ReplayRange {
                stream_id: entry.stream_id,
                direction: Direction::RelayToConnector,
                from: u64::MAX - 1,
                through: u64::MAX,
            })
            .collect::<Vec<_>>();
        let resumed = Resumed {
            message_id: "m".repeat(64),
            reply_to: "r".repeat(64),
            attempt: worst_attempt(),
            snapshot_id: "x".repeat(64),
            stage: ResumeStage::Snapshot,
            direction: Direction::RelayToConnector,
            entries,
            replay,
        };
        let encoded = serde_json::to_vec(&ControlMessage::Resumed(resumed.clone()))
            .expect("compact resumed encodes");
        assert!(
            encoded.len() <= MAX_CONTROL_MESSAGE_BYTES,
            "{}",
            encoded.len()
        );
        let decoded: ControlMessage = serde_json::from_slice(&encoded).expect("resumed decodes");
        assert_eq!(decoded, ControlMessage::Resumed(resumed.clone()));
        validate_resumed_with_limit(&resumed, MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES)
            .expect("negotiated resumed validates");
    }

    #[test]
    fn identity_drain_and_resume_invariants_reject_false_evidence() {
        let mut same_connection = attempt();
        same_connection.new_connection_id = same_connection.old_connection_id.clone();
        let same_connection_message = ControlMessage::RotateFrozen(RotateFrozen {
            message_id: "m".to_owned(),
            reply_to: "quiesce".to_owned(),
            attempt: same_connection,
            snapshot: FenceSnapshot::new("snapshot", Vec::new()),
        });
        assert!(matches!(
            encode_control(&same_connection_message),
            Err(ControlError::SameConnection { .. })
        ));

        let wrong_direction = DrainSet {
            relay_to_connector: DrainProof::new(
                "snapshot",
                "digest",
                Direction::ConnectorToRelay,
                Vec::new(),
            ),
            connector_to_relay: DrainProof::new(
                "snapshot",
                "digest",
                Direction::ConnectorToRelay,
                Vec::new(),
            ),
        };
        assert!(matches!(
            wrong_direction.validate(),
            Err(ControlError::MixedFenceDirections)
        ));

        let over_credit = ResumeDirectionState::new(1, 2, 0, 0, 0, 2, 0, 1, 1, None, None, Some(1));
        assert!(matches!(
            over_credit.validate(),
            Err(ControlError::CreditExceeded {
                field: "sent_bytes"
            })
        ));
    }

    #[test]
    fn rotate_request_desired_interval_is_bounded() {
        let request = ControlMessage::RotateRequest(RotateRequest {
            message_id: "request".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 7,
            owner_id: "owner".to_owned(),
            generation: 3,
            connection_id: "old".to_owned(),
            desired_interval_ms: Some(MAX_ROTATION_INTERVAL_MS + 1),
            reason: None,
        });
        assert!(matches!(
            encode_control(&request),
            Err(ControlError::InvalidRotationPolicy {
                field: "desired_interval_ms",
                ..
            })
        ));
    }

    #[test]
    fn malformed_and_unbounded_rotation_values_are_rejected() {
        let too_many = FenceSnapshot::new(
            "snapshot",
            (1..=129)
                .map(|stream_id| StreamFence::new(stream_id, Direction::RelayToConnector, 1))
                .collect(),
        );
        let message = ControlMessage::RotateFrozen(RotateFrozen {
            message_id: "m".to_owned(),
            reply_to: "quiesce".to_owned(),
            attempt: attempt(),
            snapshot: too_many,
        });
        assert!(matches!(
            encode_control(&message),
            Err(ControlError::TooManyEntries { .. })
        ));

        let malformed = br#"{"type":"ROTATE_ABORT","message_id":"m","attempt":{"session_id":"s","epoch":"1","owner_id":"o","rotation_id":"r","old_generation":"2","new_generation":"3","old_connection_id":"old","new_connection_id":"new"},"reason":"x","remaining_ms":1}"#;
        assert!(matches!(
            decode_control(malformed),
            Err(ControlError::Json(_))
        ));
    }

    #[test]
    fn credentials_are_redacted_from_prepare_debug() {
        let message = RotatePrepare {
            message_id: "m".to_owned(),
            reply_to: String::new(),
            attempt: attempt(),
            attachment_purpose: DataAttachmentPurpose::RotationCandidate,
            attachment_ticket: "secret-ticket".to_owned(),
            reconnect_credential: Some("secret-credential".to_owned()),
            remaining_ms: 1,
        };
        let debug = format!("{message:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("secret-ticket"));
        assert!(!debug.contains("secret-credential"));
    }

    fn recovery_closed(side: RecoverySide, ids: Vec<String>) -> RecoveryClosed {
        let mut message = RecoveryClosed {
            message_id: format!("closed-{side:?}"),
            reply_to: "begin".to_owned(),
            attempt: attempt(),
            episode_id: "episode".to_owned(),
            attempt_no: 1,
            closed_connection_ids: ids,
            closure_digest: String::new(),
        };
        let digest = message
            .closure_digest_for(side)
            .expect("valid closure digest input");
        message.closure_digest = digest;
        message
    }

    #[test]
    fn streamed_digests_match_contiguous_canonical_json() {
        fn contiguous<T: Serialize>(value: &T) -> String {
            let bytes = serde_json::to_vec(value).unwrap();
            crate::encode_hex_32(Sha256::digest(bytes).as_ref())
        }
        for size in [0, 1, 128, 256] {
            for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
                let entries = (1..=size)
                    .map(|id| StreamFence::new(id, direction, u64::MAX - id))
                    .collect();
                let fence = FenceSnapshot::new("snapshot", entries);
                assert_eq!(fence.digest_with_limit(256).unwrap(), contiguous(&fence));
            }
        }
        let closures = [RecoverySide::Relay, RecoverySide::Connector].map(|side| {
            let closed = recovery_closed(side, vec!["connection".to_owned()]);
            let canonical = RecoveryClosureDigestInput {
                attempt: &closed.attempt,
                episode_id: &closed.episode_id,
                attempt_no: closed.attempt_no,
                side,
                closed_connection_ids: &closed.closed_connection_ids,
            };
            assert_eq!(closed.closure_digest, contiguous(&canonical));
            closed
        });
        assert_eq!(
            combined_closure_digest(&closures[0], &closures[1]).unwrap(),
            contiguous(&[&closures[0].closure_digest, &closures[1].closure_digest])
        );
    }

    #[test]
    fn recovery_closure_digest_is_role_bound_and_combined() {
        let relay = recovery_closed(
            RecoverySide::Relay,
            vec!["old-control".to_owned(), "old-data".to_owned()],
        );
        let connector = recovery_closed(RecoverySide::Connector, vec!["old-data".to_owned()]);
        assert!(relay.verify_closure_digest(RecoverySide::Relay).is_ok());
        assert!(
            relay
                .verify_closure_digest(RecoverySide::Connector)
                .is_err()
        );
        let combined = combined_closure_digest(&relay, &connector).expect("matching closure proof");

        let message = ControlMessage::RotatePrepare(RotatePrepare {
            message_id: "prepare-recovery".to_owned(),
            reply_to: "begin".to_owned(),
            attempt: attempt(),
            attachment_purpose: DataAttachmentPurpose::Recovery {
                episode_id: "episode".to_owned(),
                attempt_no: 1,
                closure_digest: combined,
            },
            attachment_ticket: "ticket".to_owned(),
            reconnect_credential: None,
            remaining_ms: 1,
        });
        let encoded = encode_control(&message).expect("valid recovery purpose");
        assert_eq!(decode_control(&encoded).expect("round trip"), message);
    }

    #[test]
    fn recovery_messages_and_resume_stages_are_bounded_and_typed() {
        let begin = ControlMessage::RecoveryBegin(RecoveryBegin {
            message_id: "recovery-begin".to_owned(),
            reply_to: String::new(),
            attempt: attempt(),
            episode_id: "episode".to_owned(),
            attempt_no: 2,
            roster: StreamRoster::new("snapshot", vec![1, 2]),
            remaining_ms: 30_000,
        });
        let encoded = encode_control(&begin).expect("valid recovery begin");
        let json = String::from_utf8(encoded.clone()).expect("utf8");
        assert!(json.contains("\"attempt_no\":\"2\""));
        assert_eq!(decode_control(&encoded).expect("round trip"), begin);

        let relay = recovery_closed(RecoverySide::Relay, vec!["old".to_owned()]);
        let closed = ControlMessage::RecoveryClosed(relay.clone());
        let encoded = encode_control(&closed).expect("valid recovery closed");
        assert_eq!(decode_control(&encoded).expect("round trip"), closed);

        let resumed = ControlMessage::Resumed(Resumed {
            message_id: "resumed".to_owned(),
            reply_to: "resume".to_owned(),
            attempt: attempt(),
            snapshot_id: "snapshot".to_owned(),
            stage: ResumeStage::Ready,
            direction: Direction::RelayToConnector,
            entries: Vec::new(),
            replay: Vec::new(),
        });
        assert_eq!(
            decode_control(&encode_control(&resumed).expect("ready resumed"))
                .expect("ready round trip"),
            resumed
        );
    }

    #[test]
    fn ready_resumed_replay_and_recovery_bounds_are_rejected() {
        let replay = ControlMessage::Resumed(Resumed {
            message_id: "resumed".to_owned(),
            reply_to: "resume".to_owned(),
            attempt: attempt(),
            snapshot_id: "snapshot".to_owned(),
            stage: ResumeStage::Ready,
            direction: Direction::RelayToConnector,
            entries: Vec::new(),
            replay: vec![ReplayRange {
                stream_id: 1,
                direction: Direction::RelayToConnector,
                from: 1,
                through: 1,
            }],
        });
        assert!(matches!(
            encode_control(&replay),
            Err(ControlError::InvalidRecoveryStage { field: "replay" })
        ));

        let mut closed = recovery_closed(RecoverySide::Relay, vec!["a".to_owned(), "b".to_owned()]);
        closed.closed_connection_ids.reverse();
        closed.closure_digest = "0".repeat(64);
        assert!(matches!(
            encode_control(&ControlMessage::RecoveryClosed(closed)),
            Err(ControlError::UnorderedEntries { .. })
        ));

        let begin = ControlMessage::RecoveryBegin(RecoveryBegin {
            message_id: "begin".to_owned(),
            reply_to: String::new(),
            attempt: attempt(),
            episode_id: "episode".to_owned(),
            attempt_no: 4,
            roster: StreamRoster::new("snapshot", Vec::new()),
            remaining_ms: 1,
        });
        assert!(matches!(
            encode_control(&begin),
            Err(ControlError::InvalidRotationPolicy {
                field: "attempt_no",
                ..
            })
        ));
    }

    #[test]
    fn to_direction_snapshot_derives_terminal_sequences_and_zeros_local_buffers() {
        let open_state =
            ResumeDirectionState::new(7, 5, 3, 4, 2, 512, 256, 4096, 2048, None, None, Some(4));
        assert_eq!(
            open_state.to_direction_snapshot(),
            DirectionSnapshot {
                last_emitted: 5,
                peer_acked: 3,
                recv_contiguous: 4,
                delivered_contiguous: 2,
                send_credit: 4096,
                sent_bytes: 512,
                receive_credit: 2048,
                received_bytes: 256,
                send_terminal: None,
                send_terminal_sequence: None,
                receive_terminal: None,
                receive_terminal_sequence: None,
                replay_floor: Some(4),
                replay_bytes: 0,
                reorder_frames: 0,
                reorder_bytes: 0,
            }
        );

        let local_with_buffers = DirectionSnapshot {
            last_emitted: 9,
            peer_acked: 9,
            recv_contiguous: 6,
            delivered_contiguous: 6,
            send_credit: 8192,
            sent_bytes: 1024,
            receive_credit: 4096,
            received_bytes: 768,
            send_terminal: Some(crate::sequence::Terminal::Fin),
            send_terminal_sequence: Some(9),
            receive_terminal: Some(crate::sequence::Terminal::Reset(42)),
            receive_terminal_sequence: Some(6),
            replay_floor: None,
            replay_bytes: 333,
            reorder_frames: 4,
            reorder_bytes: 999,
        };
        let wire_state =
            ResumeDirectionState::from_sequence_snapshot(11, &local_with_buffers).unwrap();
        assert_eq!(
            wire_state.to_direction_snapshot(),
            DirectionSnapshot {
                replay_bytes: 0,
                reorder_frames: 0,
                reorder_bytes: 0,
                ..local_with_buffers
            }
        );
    }
}
