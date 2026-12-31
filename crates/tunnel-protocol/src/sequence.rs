//! Pure per-stream, per-direction sequence, replay, and credit accounting.
//!
//! This module deliberately knows nothing about sockets, rotations, epochs,
//! or adapter execution. A caller validates the decoded frame's authenticated
//! [`crate::frame::DataContext`] first, then passes it to [`StreamState`].
//!
//! Sequence numbers are logical stream state. The epoch and generation on a
//! [`Frame`] identify its carrier, but never reset a logical counter. The
//! state below is therefore suitable for both scheduled handover and bounded
//! retained-state recovery without allowing either operation to replay an
//! application effect automatically.

use bytes::Bytes;
use core::fmt;
use std::{
    borrow::Cow,
    collections::VecDeque,
    hash::{BuildHasher, RandomState},
    sync::LazyLock,
};

use xxhash_rust::xxh3::xxh3_128_with_seed;

use crate::frame::{Frame, FrameError, FrameKind};

/// The two independent logical sequence spaces in a stream.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Direction {
    #[default]
    RelayToConnector,
    ConnectorToRelay,
}

impl Direction {
    /// Return the opposite logical direction.
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::RelayToConnector => Self::ConnectorToRelay,
            Self::ConnectorToRelay => Self::RelayToConnector,
        }
    }

    /// Return the zero-based directional array index (`0` for
    /// [`Self::RelayToConnector`], `1` for [`Self::ConnectorToRelay`]).
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::RelayToConnector => 0,
            Self::ConnectorToRelay => 1,
        }
    }
}

/// Terminal state for one logical direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Terminal {
    Fin,
    Reset(u16),
}

/// Bounds applied independently to each direction of a logical stream.
///
/// Replay retains unacknowledged sequenced frames. Reorder bounds include
/// both frames waiting for a gap to close and contiguous frames waiting for
/// the adapter to accept them. Two terminal slots (FIN plus one RESET) have
/// reserved capacity in each bound so exhausted DATA capacity cannot prevent
/// a bounded FIN/RESET transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SequenceLimits {
    pub max_replay_frames: usize,
    pub max_replay_bytes: usize,
    pub max_reorder_frames: usize,
    pub max_reorder_bytes: usize,
}

/// Default retained frame count for one direction.
pub const DEFAULT_MAX_REPLAY_FRAMES: usize = 128;
/// Default retained replay payload budget for one direction.
pub const DEFAULT_MAX_REPLAY_BYTES: usize = 1024 * 1024;
/// Default number of receive-side frames held for reordering or delivery.
pub const DEFAULT_MAX_REORDER_FRAMES: usize = 128;
/// Default receive-side reorder/delivery payload budget for one direction.
pub const DEFAULT_MAX_REORDER_BYTES: usize = 1024 * 1024;
/// Hard maximum negotiated replay frame count per direction.
pub const MAX_REPLAY_FRAMES: usize = 128;
/// Hard maximum negotiated replay payload bytes per direction.
pub const MAX_REPLAY_BYTES: usize = crate::HttpWindow::GROWN_BYTES;
/// Hard maximum negotiated receive-side frame count per direction.
pub const MAX_REORDER_FRAMES: usize = 128;
/// Hard maximum negotiated receive-side payload bytes per direction.
pub const MAX_REORDER_BYTES: usize = crate::HttpWindow::GROWN_BYTES;

impl Default for SequenceLimits {
    fn default() -> Self {
        Self {
            max_replay_frames: DEFAULT_MAX_REPLAY_FRAMES,
            max_replay_bytes: DEFAULT_MAX_REPLAY_BYTES,
            max_reorder_frames: DEFAULT_MAX_REORDER_FRAMES,
            max_reorder_bytes: DEFAULT_MAX_REORDER_BYTES,
        }
    }
}

/// Store only validated limits in each direction. The public inputs
/// remain usize so oversized values are rejected before narrowing.
#[derive(Clone, Copy, Debug)]
struct CheckedLimits {
    max_replay_frames: u8,
    max_reorder_frames: u8,
    max_replay_bytes: u32,
    max_reorder_bytes: u32,
}

const _: () = {
    assert!(MAX_REPLAY_FRAMES <= u8::MAX as usize);
    assert!(MAX_REORDER_FRAMES <= u8::MAX as usize);
    // Validated occupancy includes two reserved terminal bytes. Compute
    // projections in usize and narrow only after enforcing those bounds.
    assert!(MAX_REPLAY_BYTES <= u32::MAX as usize - 2);
    assert!(MAX_REORDER_BYTES <= u32::MAX as usize - 2);
};

impl SequenceLimits {
    /// Construct explicit bounds for replay and receive-side buffering.
    #[must_use]
    pub const fn new(
        max_replay_frames: usize,
        max_replay_bytes: usize,
        max_reorder_frames: usize,
        max_reorder_bytes: usize,
    ) -> Self {
        Self {
            max_replay_frames,
            max_replay_bytes,
            max_reorder_frames,
            max_reorder_bytes,
        }
    }

    fn validate(self) -> Result<CheckedLimits, SequenceError> {
        for (field, requested, maximum) in [
            (
                "max_replay_frames",
                self.max_replay_frames,
                MAX_REPLAY_FRAMES,
            ),
            ("max_replay_bytes", self.max_replay_bytes, MAX_REPLAY_BYTES),
            (
                "max_reorder_frames",
                self.max_reorder_frames,
                MAX_REORDER_FRAMES,
            ),
            (
                "max_reorder_bytes",
                self.max_reorder_bytes,
                MAX_REORDER_BYTES,
            ),
        ] {
            if requested > maximum {
                return Err(SequenceError::LimitsExceeded {
                    field,
                    requested,
                    maximum,
                });
            }
        }
        Ok(CheckedLimits {
            max_replay_frames: self.max_replay_frames as u8,
            max_reorder_frames: self.max_reorder_frames as u8,
            max_replay_bytes: self.max_replay_bytes as u32,
            max_reorder_bytes: self.max_reorder_bytes as u32,
        })
    }
}

/// Result of receiving a sequenced frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveDisposition {
    /// The frame advanced the contiguous receive cursor. Unless the receiver
    /// abandoned DATA, it is available for one adapter delivery.
    Accepted,
    /// The frame was accepted into the bounded gap buffer. It is not ready
    /// for adapter delivery until all preceding sequences arrive.
    Buffered,
    /// The sequence was already received. It must not be delivered a second
    /// time and consumes no credit. If the bounded fingerprint retention
    /// window has expired, this is a transport-level duplicate decision and
    /// does not claim that the newly presented payload bytes are identical.
    Duplicate,
}

/// A closed inclusive logical sequence range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SequenceRange {
    from: u64,
    through: u64,
}

impl SequenceRange {
    /// Construct a nonempty sequence range.
    pub fn new(from: u64, through: u64) -> Result<Self, SequenceError> {
        if from == 0 || through == 0 || from > through {
            return Err(SequenceError::InvalidReplayRange { from, through });
        }
        Ok(Self { from, through })
    }

    #[must_use]
    pub const fn from(self) -> u64 {
        self.from
    }

    #[must_use]
    pub const fn through(self) -> u64 {
        self.through
    }

    #[must_use]
    pub const fn len(self) -> u64 {
        self.through.saturating_sub(self.from).saturating_add(1)
    }

    /// A successfully constructed inclusive range is always nonempty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }
}

/// An immutable frame in transit from a carrier reader or waiting for a
/// recovery fence. When a queue cannot retain DATA, preserve its original
/// length and duplicate fingerprint. Defer sequence, credit, ACK and
/// delivery decisions until classification.
/// The caller bounds the number of held frames even with no payload.
pub struct HeldFrame {
    frame: Frame,
    fingerprint: HeldFrameFingerprint,
}

/// Fingerprint lifecycle for a held frame.
///
/// Readers can hash large DATA frames before sending them to the actor.
/// Only omission changes how DATA is accounted for on receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HeldFrameFingerprint {
    Lazy,
    Precomputed(FrameFingerprint),
    Omitted(FrameFingerprint),
}

const PRECOMPUTE_FINGERPRINT_BYTES: usize = 16 * 1024;

impl HeldFrameFingerprint {
    fn resolve(self, frame: &Frame) -> FrameFingerprint {
        match self {
            Self::Lazy => FrameFingerprint::of(frame),
            Self::Precomputed(fingerprint) | Self::Omitted(fingerprint) => fingerprint,
        }
    }

    const fn is_omitted(self) -> bool {
        matches!(self, Self::Omitted(_))
    }
}

impl From<Frame> for HeldFrame {
    fn from(frame: Frame) -> Self {
        Self {
            frame,
            fingerprint: HeldFrameFingerprint::Lazy,
        }
    }
}

impl fmt::Debug for HeldFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeldFrame")
            .field("kind", &self.frame.kind)
            .field("payload_len", &self.frame.payload.len())
            .finish()
    }
}

impl HeldFrame {
    /// Decode and validate one complete frame. Precompute the fingerprint for
    /// a large DATA payload. The frame remains owned and immutable to callers
    /// while it is held. Only [`Self::omit_data`] can release its payload.
    pub fn decode(encoded: &[u8]) -> Result<Self, FrameError> {
        // Frame::decode already validates the complete frame. Do not repeat
        // that work here before preparing the immutable handoff.
        let frame = Frame::decode(encoded)?;
        Ok(Self::from_decoded(frame))
    }

    /// Decode an owned carrier message, reusing its bounded backing
    /// allocation when possible. The borrowed decoder remains available for
    /// transient callers that do not transfer ownership.
    pub fn decode_owned(encoded: Bytes) -> Result<Self, FrameError> {
        let frame = Frame::decode_owned(encoded)?;
        Ok(Self::from_decoded(frame))
    }

    fn from_decoded(frame: Frame) -> Self {
        let fingerprint = if frame.kind == FrameKind::Data
            && frame.payload.len() >= PRECOMPUTE_FINGERPRINT_BYTES
        {
            HeldFrameFingerprint::Precomputed(FrameFingerprint::of(&frame))
        } else {
            HeldFrameFingerprint::Lazy
        };
        Self { frame, fingerprint }
    }

    /// Carrier metadata and any retained payload. To apply the original
    /// frame always use [`StreamState::receive_held_frame`].
    #[must_use]
    pub fn frame(&self) -> &Frame {
        &self.frame
    }

    /// Consume a decoded frame for a receiver that performs its own
    /// sequence checks. Omitted DATA must never look like an empty payload.
    /// Reordering and replay still require the original held frame.
    #[must_use]
    pub fn into_complete_frame(self) -> Option<Frame> {
        (!self.data_omitted()).then_some(self.frame)
    }

    #[must_use]
    pub fn data_omitted(&self) -> bool {
        self.fingerprint.is_omitted()
    }

    /// Release only DATA. Validate before stripping so the original framing
    /// and payload size cannot be hidden by the memory-pressure path.
    pub fn omit_data(&mut self) -> Result<(), FrameError> {
        if self.frame.kind == FrameKind::Data && !self.data_omitted() {
            self.frame.validate()?;
            let fingerprint = self.fingerprint.resolve(&self.frame);
            self.fingerprint = HeldFrameFingerprint::Omitted(fingerprint);
            self.frame.payload = Vec::new();
        }
        Ok(())
    }
}

/// A successful preflight describes the exact mutation. No more checks
/// can fail after accepting credit or releasing abandoned DATA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReceivePlan {
    Buffer {
        position: usize,
    },
    Advance {
        through: u64,
        terminal: Option<Terminal>,
    },
}

/// A gap still needs its original identity after a local stream failure
/// releases the DATA payload. Never hash an emptied frame as a duplicate.
/// All buffered frames have the stream's ID and a validated version, zero
/// flags and zero window. Keep the original carrier across a handover.
/// The fingerprint already holds the kind and both halves of the ACK.
#[derive(Clone)]
struct ReorderedFrame {
    epoch: u64,
    generation: u64,
    sequence: u64,
    payload: Vec<u8>,
    fingerprint: FrameFingerprint,
}

impl ReorderedFrame {
    fn from_validated(frame: Cow<'_, Frame>, fingerprint: FrameFingerprint, discard: bool) -> Self {
        Self {
            epoch: frame.epoch,
            generation: frame.generation,
            sequence: frame.sequence,
            payload: if discard && frame.kind == FrameKind::Data {
                Vec::new()
            } else {
                frame.into_owned().payload
            },
            fingerprint,
        }
    }

    fn into_frame(self, stream_id: u64) -> Frame {
        let fp = self.fingerprint;
        Frame::new(
            fp.recent.kind,
            self.epoch,
            self.generation,
            stream_id,
            self.sequence,
            u64::from(fp.upper_ack) << 32 | u64::from(fp.recent.lower_ack),
            0,
            self.payload,
        )
    }
}

impl fmt::Debug for ReorderedFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReorderedFrame")
            .field("sequence", &self.sequence)
            .field("kind", &self.fingerprint.recent.kind)
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

// Replay and delivery both append contiguous frames and drain a prefix.
// Retain room for ordinary one/two-frame exchanges without keeping a burst's
// entire backing allocation. Shrink geometrically to avoid copying on each ACK.
fn trim_drained<T>(frames: &mut VecDeque<T>) {
    if frames.capacity() > 4 && frames.len() <= frames.capacity() / 4 {
        frames.shrink_to((2 * frames.len()).max(2));
    }
}

/// A bounded view of one direction's sequence, credit, and retained-frame
/// state.
#[derive(Clone, Debug)]
pub struct DirectionState {
    limits: CheckedLimits,
    last_emitted: u64,
    peer_acked: u64,
    recv_contiguous: u64,
    delivered_contiguous: u64,
    send_credit: u64,
    sent_bytes: u64,
    receive_credit: u64,
    received_bytes: u64,
    // A terminal is always at the corresponding cursor. FIN can
    // advance only to a RESET, which replaces it. Snapshot fields stay
    // explicit so a peer must still prove both sequence numbers.
    send_terminal: Option<Terminal>,
    receive_terminal: Option<Terminal>,
    /// Fingerprints of the recent contiguous receive suffix. Payload bytes
    /// are never retained here.
    fingerprints: RecentFrames,
    upper_acks: Option<Box<[u32; Self::MAX_RETAINED_FINGERPRINTS]>>,
    /// Unacknowledged frames retained for recovery replay.
    replay: VecDeque<Frame>,
    replay_bytes: u32,
    /// Frames received above the contiguous cursor.
    // Sorted by sequence. Reserve a single frame on the first gap. A
    // deque also handles runs arriving at either end without moving the
    // rest. Middle insertions are bounded by MAX_REORDER_FRAMES + 2.
    reorder: VecDeque<ReorderedFrame>,
    reorder_bytes: u32,
    /// The adapter has irrevocably abandoned this direction. Sequence,
    /// terminal, credit and duplicate checks still apply until FORGET.
    discarding_data: bool,
    /// Contiguous frames retained until the adapter confirms handoff.
    ready: VecDeque<Frame>,
    ready_bytes: u32,
}

impl DirectionState {
    /// Maximum duplicate metadata retained per direction. Retaining a bounded
    /// digest history detects changed immediate/recent duplicates without
    /// retaining application payloads.
    pub const MAX_RETAINED_FINGERPRINTS: usize = 128;

    fn new(send_credit: u64, receive_credit: u64, limits: CheckedLimits) -> Self {
        Self {
            limits,
            last_emitted: 0,
            peer_acked: 0,
            recv_contiguous: 0,
            delivered_contiguous: 0,
            send_credit,
            sent_bytes: 0,
            receive_credit,
            received_bytes: 0,
            send_terminal: None,
            receive_terminal: None,
            fingerprints: RecentFrames::new(),
            upper_acks: None,
            replay: VecDeque::new(),
            replay_bytes: 0,
            reorder: VecDeque::new(),
            reorder_bytes: 0,
            discarding_data: false,
            ready: VecDeque::new(),
            ready_bytes: 0,
        }
    }

    #[must_use]
    pub const fn limits(&self) -> SequenceLimits {
        SequenceLimits::new(
            self.limits.max_replay_frames as usize,
            self.limits.max_replay_bytes as usize,
            self.limits.max_reorder_frames as usize,
            self.limits.max_reorder_bytes as usize,
        )
    }

    #[must_use]
    pub const fn last_emitted(&self) -> u64 {
        self.last_emitted
    }

    #[must_use]
    pub const fn peer_acked(&self) -> u64 {
        self.peer_acked
    }

    #[must_use]
    pub const fn recv_contiguous(&self) -> u64 {
        self.recv_contiguous
    }

    #[must_use]
    pub const fn delivered_contiguous(&self) -> u64 {
        self.delivered_contiguous
    }

    #[must_use]
    pub const fn send_credit(&self) -> u64 {
        self.send_credit
    }

    #[must_use]
    pub const fn sent_bytes(&self) -> u64 {
        self.sent_bytes
    }

    #[must_use]
    pub const fn receive_credit(&self) -> u64 {
        self.receive_credit
    }

    #[must_use]
    pub const fn received_bytes(&self) -> u64 {
        self.received_bytes
    }

    #[must_use]
    pub const fn send_terminal(&self) -> Option<Terminal> {
        self.send_terminal
    }

    #[must_use]
    pub const fn send_terminal_sequence(&self) -> Option<u64> {
        if self.send_terminal.is_some() {
            Some(self.last_emitted)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn receive_terminal(&self) -> Option<Terminal> {
        self.receive_terminal
    }

    #[must_use]
    pub const fn receive_terminal_sequence(&self) -> Option<u64> {
        if self.receive_terminal.is_some() {
            Some(self.recv_contiguous)
        } else {
            None
        }
    }

    #[must_use]
    pub fn replay_len(&self) -> usize {
        self.replay.len()
    }

    #[must_use]
    pub const fn replay_bytes(&self) -> usize {
        self.replay_bytes as usize
    }

    /// Return the oldest retained replay sequence, if any.
    #[must_use]
    pub fn replay_floor(&self) -> Option<u64> {
        self.replay.front().map(|frame| frame.sequence)
    }

    #[must_use]
    pub fn reorder_len(&self) -> usize {
        self.reorder.len()
    }

    /// Whether this exact sequence already occupies a reorder slot.
    /// Adapters use this before charging for new out-of-order payloads.
    /// A repeat must still pass the usual identity and ACK checks.
    #[must_use]
    pub fn is_buffered(&self, sequence: u64) -> bool {
        self.gap_position(sequence).is_ok()
    }

    fn gap_position(&self, sequence: u64) -> Result<usize, usize> {
        // Both duplicates and runs appended on either end are common
        // across a carrier replacement. No search for an empty queue.
        let Some(last) = self.reorder.back() else {
            return Err(0);
        };
        if sequence > last.sequence {
            return Err(self.reorder.len());
        }
        self.reorder
            .binary_search_by_key(&sequence, |pending| pending.sequence)
    }

    #[must_use]
    pub const fn reorder_bytes(&self) -> usize {
        self.reorder_bytes as usize
    }

    /// Whether the adapter has abandoned all further DATA in this direction.
    #[must_use]
    pub const fn discarding_data(&self) -> bool {
        self.discarding_data
    }

    fn abandon_data(&mut self) -> usize {
        self.discarding_data = true;
        let mut discarded = 0;
        self.ready.retain(|frame| {
            if frame.kind == FrameKind::Data {
                discarded += frame.payload.len();
                false
            } else {
                true
            }
        });
        self.ready.shrink_to_fit();
        self.ready_bytes -= discarded as u32;
        for pending in &mut self.reorder {
            if pending.fingerprint.recent.kind == FrameKind::Data {
                let len = std::mem::take(&mut pending.payload).len();
                self.reorder_bytes -= len as u32;
                discarded += len;
            }
        }
        discarded
    }

    /// Number of contiguous frames retained for adapter handoff.
    #[must_use]
    pub fn ready_len(&self) -> usize {
        self.ready.len()
    }

    #[must_use]
    pub const fn ready_bytes(&self) -> usize {
        self.ready_bytes as usize
    }

    /// Return a bounded, sequence-ordered copy of frames ready for delivery.
    /// Calling this method does not mark the frames delivered.
    #[must_use]
    pub fn ready_frames(&self) -> Vec<Frame> {
        self.ready.iter().cloned().collect()
    }

    /// Borrow ready records in sequence order without cloning payloads.
    pub fn ready_iter(&self) -> impl Iterator<Item = &Frame> {
        self.ready.iter()
    }

    fn apply_ack(&mut self, ack: u64) -> Result<(), SequenceError> {
        if ack > self.last_emitted {
            return Err(SequenceError::AcknowledgementBeyondSent {
                acknowledged: ack,
                last_emitted: self.last_emitted,
            });
        }
        if ack > self.peer_acked {
            self.peer_acked = ack;
            self.prune_replay();
        }
        Ok(())
    }

    fn apply_send_credit(&mut self, limit: u64) -> Result<(), SequenceError> {
        // Absolute updates are idempotent. A delayed lower update cannot
        // revoke already granted logical credit.
        if limit > self.send_credit {
            self.send_credit = limit;
        }
        Ok(())
    }

    fn advertise_receive_credit(&mut self, limit: u64) -> Result<(), SequenceError> {
        if limit > self.receive_credit {
            self.receive_credit = limit;
        }
        Ok(())
    }

    fn send_projection(&self) -> SendProjection {
        SendProjection {
            last_emitted: self.last_emitted,
            sent_bytes: self.sent_bytes,
            replay_frames: self.replay.len(),
            replay_bytes: self.replay_bytes(),
        }
    }

    /// Validate against the counters after earlier frames in this same
    /// transaction, without copying any replay, delivery or gap payloads.
    /// Only DATA can precede another frame in a transaction.
    fn project_emit(
        &self,
        projection: &mut SendProjection,
        frame: &Frame,
    ) -> Result<(), SequenceError> {
        self.validate_send_terminal(frame.kind)?;
        let expected =
            projection
                .last_emitted
                .checked_add(1)
                .ok_or(SequenceError::CounterExhausted {
                    counter: "last_emitted",
                })?;
        if frame.sequence != expected {
            return Err(SequenceError::SequenceNotNext {
                expected,
                actual: frame.sequence,
            });
        }
        if frame.kind == FrameKind::Data {
            let attempted = projection
                .sent_bytes
                .checked_add(frame.payload.len() as u64)
                .ok_or(SequenceError::CounterExhausted {
                    counter: "sent_bytes",
                })?;
            if attempted > self.send_credit {
                return Err(SequenceError::CreditExceeded {
                    limit: self.send_credit,
                    attempted,
                });
            }
            projection.sent_bytes = attempted;
        }
        let extra = if matches!(frame.kind, FrameKind::Fin | FrameKind::Reset) {
            2
        } else {
            0
        };
        let count =
            projection
                .replay_frames
                .checked_add(1)
                .ok_or(SequenceError::CounterExhausted {
                    counter: "replay_frames",
                })?;
        let bytes = projection
            .replay_bytes
            .checked_add(frame.payload.len())
            .ok_or(SequenceError::CounterExhausted {
                counter: "replay_bytes",
            })?;
        let limits = self.limits();
        if count > limits.max_replay_frames.saturating_add(extra)
            || bytes > limits.max_replay_bytes.saturating_add(extra)
        {
            return Err(SequenceError::ReplayBufferFull {
                frames: projection.replay_frames,
                bytes: projection.replay_bytes,
            });
        }
        projection.last_emitted = frame.sequence;
        projection.replay_frames = count;
        projection.replay_bytes = bytes;
        Ok(())
    }

    fn commit_emit(&mut self, projected: SendProjection, first: Frame, second: Option<Frame>) {
        if self.replay.capacity() == 0 {
            self.replay.reserve_exact(projected.replay_frames);
        }
        self.last_emitted = projected.last_emitted;
        self.sent_bytes = projected.sent_bytes;
        self.replay_bytes = projected.replay_bytes as u32;
        self.replay.push_back(first);
        if let Some(frame) = second {
            self.replay.push_back(frame);
        }
    }

    fn validate_send_terminal(&self, kind: FrameKind) -> Result<(), SequenceError> {
        match self.send_terminal {
            None => Ok(()),
            Some(Terminal::Fin) if kind == FrameKind::Reset => Ok(()),
            Some(terminal) => Err(SequenceError::AfterTerminal { kind, terminal }),
        }
    }

    fn prune_replay(&mut self) {
        while self
            .replay
            .front()
            .is_some_and(|frame| frame.sequence <= self.peer_acked)
        {
            let frame = self
                .replay
                .pop_front()
                .expect("first replay sequence exists");
            self.replay_bytes -= frame.payload.len() as u32;
        }
        trim_drained(&mut self.replay);
    }

    fn receive(
        &mut self,
        frame: Cow<'_, Frame>,
        held: HeldFrameFingerprint,
    ) -> Result<(ReceiveDisposition, usize), SequenceError> {
        if matches!(frame.kind, FrameKind::Ack | FrameKind::WindowUpdate) {
            return Ok((ReceiveDisposition::Accepted, 0));
        }
        let fingerprint = held.resolve(&frame);
        let Some(plan) = self.preflight_receive(&frame, &fingerprint, held.is_omitted())? else {
            return Ok((ReceiveDisposition::Duplicate, 0));
        };

        // Charge the original wire length exactly once, including a gap
        // whose payload has already been dropped. Duplicate, framing, ACK,
        // terminal and credit checks all precede irreversible abandonment.
        self.received_bytes = self.checked_received_bytes(&fingerprint)?;
        let discarded = if held.is_omitted() {
            self.abandon_data()
        } else {
            0
        };
        let disposition = match plan {
            ReceivePlan::Buffer { position } => {
                let pending =
                    ReorderedFrame::from_validated(frame, fingerprint, self.discarding_data);
                self.reorder_bytes += pending.payload.len() as u32;
                if self.reorder.capacity() == 0 {
                    self.reorder.reserve_exact(1);
                }
                self.reorder.insert(position, pending);
                ReceiveDisposition::Buffered
            }
            ReceivePlan::Advance { through, terminal } => {
                self.receive_terminal = terminal;
                self.advance(frame, fingerprint, through);
                ReceiveDisposition::Accepted
            }
        };
        Ok((disposition, discarded))
    }

    /// Validate the complete contiguous promotion before mutating any
    /// metadata or retaining payload bytes. This keeps receive atomic without
    /// cloning the bounded history on every frame. A verified duplicate
    /// needs no mutation here, so it returns no plan.
    fn preflight_receive(
        &self,
        frame: &Frame,
        digest: &FrameFingerprint,
        omitted: bool,
    ) -> Result<Option<ReceivePlan>, SequenceError> {
        if frame.sequence <= self.recv_contiguous {
            let previous = self.fingerprints.get(self.recv_contiguous, frame.sequence);
            if let Some(previous) = previous
                && (previous != digest.recent || self.upper_ack(frame.sequence) != digest.upper_ack)
            {
                return Err(SequenceError::DuplicateConflict {
                    sequence: frame.sequence,
                });
            }
            return Ok(None);
        }
        let position = match self.gap_position(frame.sequence) {
            Ok(index) if &self.reorder[index].fingerprint == digest => {
                return Ok(None);
            }
            Ok(_) => {
                return Err(SequenceError::DuplicateConflict {
                    sequence: frame.sequence,
                });
            }
            Err(position) => position,
        };

        let expected =
            self.recv_contiguous
                .checked_add(1)
                .ok_or(SequenceError::CounterExhausted {
                    counter: "recv_contiguous",
                })?;
        if frame.sequence != expected {
            if self.receive_terminal == Some(Terminal::Fin) && frame.kind == FrameKind::Reset {
                return Err(SequenceError::SequenceGap {
                    expected,
                    actual: frame.sequence,
                });
            }
            Self::project_receive_terminal(self.receive_terminal, frame.kind, &frame.payload)?;
            self.ensure_receive_capacity(frame, omitted)?;
            return Ok(Some(ReceivePlan::Buffer { position }));
        }

        // A contiguous discarded frame uses no slot. Gaps still need
        // bounded metadata until their missing prefixes arrive. Promotion
        // moves previously charged frames and never increases occupancy.
        if !(frame.kind == FrameKind::Data && (self.discarding_data || omitted)) {
            self.ensure_receive_capacity(frame, false)?;
        }
        let mut cursor = frame.sequence;
        let mut terminal =
            Self::project_receive_terminal(self.receive_terminal, frame.kind, &frame.payload)?;
        for next in &self.reorder {
            if cursor.checked_add(1) != Some(next.sequence) {
                break;
            }
            terminal = Self::project_receive_terminal(
                terminal,
                next.fingerprint.recent.kind,
                &next.payload,
            )?;
            cursor = next.sequence;
        }
        Ok(Some(ReceivePlan::Advance {
            through: cursor,
            terminal,
        }))
    }

    /// Preflight and promotion must apply the same terminal transitions.
    /// A discarded DATA payload never changes the kind or a RESET reason.
    fn project_receive_terminal(
        previous: Option<Terminal>,
        kind: FrameKind,
        payload: &[u8],
    ) -> Result<Option<Terminal>, SequenceError> {
        if let Some(terminal) = previous
            && !(terminal == Terminal::Fin && kind == FrameKind::Reset)
        {
            return Err(SequenceError::AfterTerminal { kind, terminal });
        }
        Ok(match kind {
            FrameKind::Fin => Some(Terminal::Fin),
            FrameKind::Reset => {
                let reason = payload
                    .try_into()
                    .map_err(|_| FrameError::InvalidPayloadLength {
                        kind,
                        expected: 2,
                        actual: payload.len(),
                    })?;
                Some(Terminal::Reset(u16::from_be_bytes(reason)))
            }
            FrameKind::Data | FrameKind::Ack | FrameKind::WindowUpdate => None,
        })
    }

    fn advance(&mut self, frame: Cow<'_, Frame>, fingerprint: FrameFingerprint, through: u64) {
        let stream_id = frame.stream_id;
        let closes_gap = through != frame.sequence
            && self
                .reorder
                .back()
                .is_some_and(|last| last.sequence == through);
        if closes_gap
            && self.ready.is_empty()
            && !self.discarding_data
            && self.ready.capacity() <= self.reorder.len()
        {
            // All parked frames can move directly to delivery. The two
            // element types have the same layout size on 64-bit targets, so
            // Vec's in-place collection can reuse the gap storage. Correctness
            // does not depend on that optimization.
            self.ready_bytes = self.reorder_bytes + frame.payload.len() as u32;
            self.reorder_bytes = 0;
            self.reorder.reserve_exact(1);
            self.reorder
                .push_front(ReorderedFrame::from_validated(frame, fingerprint, false));
            let waiting = std::mem::take(&mut self.reorder);
            // Reserve the exact growth class a series of pushes would reach.
            // Growing from an odd length could otherwise keep more than 128
            // slots once this stream reaches a full fingerprint history.
            let needed = (self.fingerprints.len() + waiting.len())
                .min(Self::MAX_RETAINED_FINGERPRINTS)
                .next_power_of_two()
                .max(4);
            self.fingerprints
                .reserve_exact(needed - self.fingerprints.len());
            self.ready = Vec::from(waiting)
                .into_iter()
                .map(|next| {
                    self.record_received(next.sequence, next.fingerprint);
                    next.into_frame(stream_id)
                })
                .collect::<Vec<_>>()
                .into();
            return;
        }
        self.accept_contiguous(frame, fingerprint);
        while self.recv_contiguous < through {
            let pending = self
                .reorder
                .pop_front()
                .expect("preflight checked the contiguous prefix");
            self.reorder_bytes -= pending.payload.len() as u32;
            let fingerprint = pending.fingerprint;
            self.accept_contiguous(Cow::Owned(pending.into_frame(stream_id)), fingerprint);
        }
        // A gap is exceptional. Drop its last allocation when it closes.
        if self.reorder.is_empty() && self.reorder.capacity() != 0 {
            self.reorder = VecDeque::new();
        } else {
            trim_drained(&mut self.reorder);
        }
    }

    fn record_received(&mut self, sequence: u64, fingerprint: FrameFingerprint) {
        debug_assert_eq!(self.recv_contiguous.checked_add(1), Some(sequence));
        self.recv_contiguous = sequence;
        self.retain_fingerprint(sequence, fingerprint);
    }

    fn accept_contiguous(&mut self, frame: Cow<'_, Frame>, fingerprint: FrameFingerprint) {
        self.record_received(frame.sequence, fingerprint);
        if !self.discarding_data || frame.kind != FrameKind::Data {
            self.ready_bytes += frame.payload.len() as u32;
            if self.ready.capacity() == 0 {
                self.ready.reserve_exact(1);
            }
            self.ready.push_back(frame.into_owned());
        }
    }

    fn ensure_receive_capacity(&self, frame: &Frame, omitted: bool) -> Result<(), SequenceError> {
        let current_frames = self.reorder.len() + self.ready.len();
        let current_bytes = self.reorder_bytes().checked_add(self.ready_bytes()).ok_or(
            SequenceError::CounterExhausted {
                counter: "reorder_bytes",
            },
        )?;
        let limits = self.limits();
        let retained_len = if frame.kind == FrameKind::Data && (self.discarding_data || omitted) {
            0
        } else {
            frame.payload.len()
        };
        let is_terminal = matches!(frame.kind, FrameKind::Fin | FrameKind::Reset);
        let frame_limit = limits
            .max_reorder_frames
            .saturating_add(if is_terminal { 2 } else { 0 });
        let byte_limit = limits
            .max_reorder_bytes
            .saturating_add(if is_terminal { 2 } else { 0 });
        let projected_frames =
            current_frames
                .checked_add(1)
                .ok_or(SequenceError::CounterExhausted {
                    counter: "reorder_frames",
                })?;
        let projected_bytes =
            current_bytes
                .checked_add(retained_len)
                .ok_or(SequenceError::CounterExhausted {
                    counter: "reorder_bytes",
                })?;
        if projected_frames > frame_limit || projected_bytes > byte_limit {
            return Err(SequenceError::ReorderBufferFull {
                frames: current_frames,
                bytes: current_bytes,
            });
        }
        Ok(())
    }

    fn checked_received_bytes(&self, fingerprint: &FrameFingerprint) -> Result<u64, SequenceError> {
        if fingerprint.recent.kind != FrameKind::Data {
            return Ok(self.received_bytes);
        }
        let attempted = self
            .received_bytes
            .checked_add(fingerprint.payload_len())
            .ok_or(SequenceError::CounterExhausted {
                counter: "received_bytes",
            })?;
        if attempted > self.receive_credit {
            return Err(SequenceError::CreditExceeded {
                limit: self.receive_credit,
                attempted,
            });
        }
        Ok(attempted)
    }

    fn retain_fingerprint(&mut self, sequence: u64, fingerprint: FrameFingerprint) {
        debug_assert_eq!(sequence, self.recv_contiguous);
        // Only a stream acknowledging more than 2^32-1 frames needs
        // the upper word. Each sequence in the 128-entry suffix maps to
        // a distinct slot, even when the deque wraps. Overwrite zeros too.
        if fingerprint.upper_ack != 0 || self.upper_acks.is_some() {
            let upper = self
                .upper_acks
                .get_or_insert_with(|| Box::new([0; Self::MAX_RETAINED_FINGERPRINTS]));
            upper[sequence as usize % Self::MAX_RETAINED_FINGERPRINTS] = fingerprint.upper_ack;
        }
        self.fingerprints.push(sequence, fingerprint.recent);
    }

    fn upper_ack(&self, sequence: u64) -> u32 {
        self.upper_acks.as_ref().map_or(0, |upper| {
            upper[sequence as usize % Self::MAX_RETAINED_FINGERPRINTS]
        })
    }

    fn mark_delivered(&mut self, through: u64) -> Result<(), SequenceError> {
        if through > self.recv_contiguous {
            return Err(SequenceError::DeliveredBeyondReceived {
                requested: through,
                received: self.recv_contiguous,
            });
        }
        if through <= self.delivered_contiguous {
            return Ok(());
        }
        while self
            .ready
            .front()
            .is_some_and(|frame| frame.sequence <= through)
        {
            let frame = self.ready.pop_front().expect("first ready sequence exists");
            self.ready_bytes -= frame.payload.len() as u32;
        }
        trim_drained(&mut self.ready);
        self.delivered_contiguous = through;
        Ok(())
    }

    /// Return an immutable snapshot suitable for a recovery handshake.
    #[must_use]
    pub fn snapshot(&self) -> DirectionSnapshot {
        DirectionSnapshot {
            last_emitted: self.last_emitted,
            peer_acked: self.peer_acked,
            recv_contiguous: self.recv_contiguous,
            delivered_contiguous: self.delivered_contiguous,
            send_credit: self.send_credit,
            sent_bytes: self.sent_bytes,
            receive_credit: self.receive_credit,
            received_bytes: self.received_bytes,
            send_terminal: self.send_terminal,
            send_terminal_sequence: self.send_terminal_sequence(),
            receive_terminal: self.receive_terminal,
            receive_terminal_sequence: self.receive_terminal_sequence(),
            replay_floor: self.replay_floor(),
            replay_bytes: self.replay_bytes(),
            reorder_frames: self.reorder.len(),
            reorder_bytes: self.reorder_bytes(),
        }
    }

    /// Return retained logical frames in an inclusive range. Frames already
    /// covered by the peer's cumulative ACK are omitted because they do not
    /// need replay. Every still-required sequence must be retained or this
    /// method returns [`SequenceError::MissingHistory`].
    pub fn retained_replay(&self, from: u64, through: u64) -> Result<Vec<Frame>, SequenceError> {
        let mut replay = Vec::new();
        self.visit_retained_range(from, through, |frame| replay.push(frame.clone()))?;
        Ok(replay)
    }

    fn visit_retained_range<F>(
        &self,
        from: u64,
        through: u64,
        mut visit: F,
    ) -> Result<(), SequenceError>
    where
        F: FnMut(&Frame),
    {
        if from == 0 || through == 0 || from > through {
            return Err(SequenceError::InvalidReplayRange { from, through });
        }
        if through > self.last_emitted {
            return Err(SequenceError::ReplayBeyondEmitted {
                requested: through,
                last_emitted: self.last_emitted,
            });
        }
        let Some(start) = self.peer_acked.checked_add(1) else {
            return Ok(());
        };
        let start = from.max(start);
        if start > through {
            return Ok(());
        }

        let mut expected = start;
        for frame in &self.replay {
            let sequence = frame.sequence;
            if sequence < start {
                continue;
            }
            if sequence > through {
                break;
            }
            if sequence != expected {
                return Err(SequenceError::MissingHistory {
                    from: expected,
                    through: sequence.saturating_sub(1),
                });
            }
            visit(frame);
            if sequence == through {
                return Ok(());
            }
            expected = expected
                .checked_add(1)
                .ok_or(SequenceError::CounterExhausted {
                    counter: "replay_sequence",
                })?;
        }
        Err(SequenceError::MissingHistory {
            from: expected,
            through,
        })
    }

    /// Return one retained frame without cloning its payload. A frame that is
    /// already covered by the cumulative peer ACK is no longer retained and
    /// returns `Ok(None)`; every other valid emitted sequence must still have
    /// bounded replay history.
    pub fn retained_frame(&self, sequence: u64) -> Result<Option<&Frame>, SequenceError> {
        if sequence == 0 {
            return Err(SequenceError::InvalidReplayRange {
                from: sequence,
                through: sequence,
            });
        }
        if sequence > self.last_emitted {
            return Err(SequenceError::ReplayBeyondEmitted {
                requested: sequence,
                last_emitted: self.last_emitted,
            });
        }
        if sequence <= self.peer_acked {
            return Ok(None);
        }
        self.replay
            .binary_search_by_key(&sequence, |frame| frame.sequence)
            .ok()
            .map(|index| Some(&self.replay[index]))
            .ok_or(SequenceError::MissingHistory {
                from: sequence,
                through: sequence,
            })
    }

    /// Return retained frames with the carrier epoch and generation replaced
    /// for a new authenticated data attachment. Logical sequence and stream
    /// identity remain unchanged. This operation does not charge credit or
    /// advance any cursor.
    pub fn retained_replay_for_carrier(
        &self,
        from: u64,
        through: u64,
        epoch: u64,
        generation: u64,
    ) -> Result<Vec<Frame>, SequenceError> {
        self.retained_replay(from, through).map(|frames| {
            frames
                .into_iter()
                .map(|mut frame| {
                    frame.epoch = epoch;
                    frame.generation = generation;
                    frame
                })
                .collect()
        })
    }
}

/// Immutable direction state exchanged during retained-state recovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectionSnapshot {
    pub last_emitted: u64,
    pub peer_acked: u64,
    pub recv_contiguous: u64,
    pub delivered_contiguous: u64,
    pub send_credit: u64,
    pub sent_bytes: u64,
    pub receive_credit: u64,
    pub received_bytes: u64,
    pub send_terminal: Option<Terminal>,
    pub send_terminal_sequence: Option<u64>,
    pub receive_terminal: Option<Terminal>,
    pub receive_terminal_sequence: Option<u64>,
    pub replay_floor: Option<u64>,
    pub replay_bytes: usize,
    pub reorder_frames: usize,
    pub reorder_bytes: usize,
}

impl DirectionSnapshot {
    #[must_use]
    pub const fn last_emitted(&self) -> u64 {
        self.last_emitted
    }

    #[must_use]
    pub const fn peer_acked(&self) -> u64 {
        self.peer_acked
    }

    #[must_use]
    pub const fn recv_contiguous(&self) -> u64 {
        self.recv_contiguous
    }

    #[must_use]
    pub const fn delivered_contiguous(&self) -> u64 {
        self.delivered_contiguous
    }

    #[must_use]
    pub const fn send_credit(&self) -> u64 {
        self.send_credit
    }

    #[must_use]
    pub const fn receive_credit(&self) -> u64 {
        self.receive_credit
    }
}

/// Immutable stream state exchanged during retained-state recovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamSnapshot {
    pub stream_id: u64,
    pub directions: [DirectionSnapshot; 2],
}

impl StreamSnapshot {
    #[must_use]
    pub const fn stream_id(&self) -> u64 {
        self.stream_id
    }

    #[must_use]
    pub const fn direction(&self, direction: Direction) -> &DirectionSnapshot {
        &self.directions[direction.index()]
    }
}

/// Payload-free result of retained-state reconciliation. `replay` contains
/// the ranges this endpoint must resend; `peer_missing` contains ranges the
/// peer must resend to this endpoint. Every sequence in a replay range has
/// been checked against this endpoint's retained history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryRanges {
    stream_id: u64,
    replay: [Option<SequenceRange>; 2],
    peer_missing: [Option<SequenceRange>; 2],
}

impl RecoveryRanges {
    #[must_use]
    pub const fn stream_id(&self) -> u64 {
        self.stream_id
    }

    /// Range this endpoint must replay in one direction, if any.
    #[must_use]
    pub const fn replay(&self, direction: Direction) -> Option<SequenceRange> {
        self.replay[direction.index()]
    }

    /// Range the peer must replay in one direction, if any.
    #[must_use]
    pub const fn peer_missing(&self, direction: Direction) -> Option<SequenceRange> {
        self.peer_missing[direction.index()]
    }
}

/// A pure recovery result. `replay` contains frames this side must resend;
/// `peer_missing` tells the caller which frames the peer must resend to this
/// side. The plan itself does not mutate the stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryPlan {
    stream_id: u64,
    replay: [Vec<Frame>; 2],
    peer_missing: [Option<SequenceRange>; 2],
}

impl RecoveryPlan {
    #[must_use]
    pub const fn stream_id(&self) -> u64 {
        self.stream_id
    }

    /// Frames this endpoint must replay in one direction.
    #[must_use]
    pub fn replay(&self, direction: Direction) -> &[Frame] {
        &self.replay[direction.index()]
    }

    /// Range the peer must replay in one direction, if its sender is ahead.
    #[must_use]
    pub const fn peer_missing(&self, direction: Direction) -> Option<SequenceRange> {
        self.peer_missing[direction.index()]
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.replay.iter().all(Vec::is_empty) && self.peer_missing.iter().all(Option::is_none)
    }

    /// Consume the plan and return this endpoint's replay frames.
    #[must_use]
    pub fn into_replay(self, direction: Direction) -> Vec<Frame> {
        let RecoveryPlan {
            replay: [relay, connector],
            stream_id: _,
            peer_missing: _,
        } = self;
        match direction {
            Direction::RelayToConnector => relay,
            Direction::ConnectorToRelay => connector,
        }
    }
}

/// Logical stream state with independent sequence and credit state for both
/// directions.
#[derive(Clone, Debug)]
pub struct StreamState {
    stream_id: u64,
    directions: [DirectionState; 2],
}

#[derive(Clone, Copy)]
struct SendProjection {
    last_emitted: u64,
    sent_bytes: u64,
    replay_frames: usize,
    replay_bytes: usize,
}

impl StreamState {
    /// Construct a stream with the same initial absolute byte limit in both
    /// directions and default bounded replay/reorder limits.
    pub fn new(stream_id: u64, initial_credit: u64) -> Result<Self, SequenceError> {
        Self::with_credits(stream_id, initial_credit, initial_credit)
    }

    /// Construct a stream with independent local send and receive limits.
    pub fn with_credits(
        stream_id: u64,
        send_credit: u64,
        receive_credit: u64,
    ) -> Result<Self, SequenceError> {
        Self::with_credits_and_limits(
            stream_id,
            send_credit,
            receive_credit,
            SequenceLimits::default(),
        )
    }

    /// Construct a stream with explicit replay and receive-side bounds.
    pub fn with_credits_and_limits(
        stream_id: u64,
        send_credit: u64,
        receive_credit: u64,
        limits: SequenceLimits,
    ) -> Result<Self, SequenceError> {
        if stream_id == 0 {
            return Err(SequenceError::ZeroStreamId);
        }
        let limits = limits.validate()?;
        Ok(Self {
            stream_id,
            directions: [
                DirectionState::new(send_credit, receive_credit, limits),
                DirectionState::new(send_credit, receive_credit, limits),
            ],
        })
    }

    /// Construct a stream with one credit limit and explicit bounds.
    pub fn with_limits(
        stream_id: u64,
        initial_credit: u64,
        limits: SequenceLimits,
    ) -> Result<Self, SequenceError> {
        Self::with_credits_and_limits(stream_id, initial_credit, initial_credit, limits)
    }

    #[must_use]
    pub const fn stream_id(&self) -> u64 {
        self.stream_id
    }

    #[must_use]
    pub const fn direction(&self, direction: Direction) -> &DirectionState {
        &self.directions[direction.index()]
    }

    /// Validate and account for a locally emitted frame.
    pub fn send_frame(&mut self, direction: Direction, frame: &Frame) -> Result<(), SequenceError> {
        self.send_frame_inner(direction, Cow::Borrowed(frame))
    }

    /// Transfer a frame into replay storage without cloning its payload.
    /// This has the same validation and accounting as [`Self::send_frame`].
    pub fn send_owned_frame(
        &mut self,
        direction: Direction,
        frame: Frame,
    ) -> Result<(), SequenceError> {
        self.send_frame_inner(direction, Cow::Owned(frame))
    }

    /// Atomically commit one or two owned DATA frames in sequence order.
    /// Both frames pass the same stream, ACK, sequence, credit and replay
    /// checks as individual [`Self::send_frame`] calls. Validation completes
    /// before either frame or any accounting state is changed.
    pub fn send_data_batch(
        &mut self,
        direction: Direction,
        first: Frame,
        second: Option<Frame>,
    ) -> Result<(), SequenceError> {
        let state = self.direction(direction);
        let mut projection = state.send_projection();
        for (index, frame) in std::iter::once(&first).chain(second.as_ref()).enumerate() {
            if frame.kind != FrameKind::Data {
                return Err(SequenceError::NonDataBatchFrame {
                    index,
                    kind: frame.kind,
                });
            }
            self.validate_send(direction, frame)?;
            state.project_emit(&mut projection, frame)?;
        }
        self.directions[direction.index()].commit_emit(projection, first, second);
        Ok(())
    }

    fn validate_send(&self, direction: Direction, frame: &Frame) -> Result<(), SequenceError> {
        frame.validate()?;
        self.check_stream(frame)?;
        let received = self.direction(direction.opposite()).recv_contiguous;
        if frame.ack > received {
            return Err(SequenceError::AcknowledgementBeyondReceived {
                acknowledged: frame.ack,
                received,
            });
        }
        Ok(())
    }

    fn send_frame_inner(
        &mut self,
        direction: Direction,
        frame: Cow<'_, Frame>,
    ) -> Result<(), SequenceError> {
        self.validate_send(direction, &frame)?;
        match frame.kind {
            FrameKind::WindowUpdate => {
                return self.directions[direction.opposite().index()]
                    .advertise_receive_credit(frame.window);
            }
            FrameKind::Ack => return Ok(()),
            FrameKind::Data | FrameKind::Fin | FrameKind::Reset => {}
        }
        let state = &mut self.directions[direction.index()];
        let mut projected = state.send_projection();
        state.project_emit(&mut projected, &frame)?;
        let terminal = match frame.kind {
            FrameKind::Fin => Some(Terminal::Fin),
            FrameKind::Reset => Some(Terminal::Reset(frame.reset_reason()?.unwrap_or(0))),
            _ => None,
        };
        if let Some(terminal) = terminal {
            state.send_terminal = Some(terminal);
        }
        state.commit_emit(projected, frame.into_owned(), None);
        Ok(())
    }

    /// Validate and account for a received frame. ACKs and window updates are
    /// applied to the opposite sequence/credit direction.
    pub fn receive_frame(
        &mut self,
        direction: Direction,
        frame: &Frame,
    ) -> Result<ReceiveDisposition, SequenceError> {
        self.receive_frame_inner(direction, Cow::Borrowed(frame), HeldFrameFingerprint::Lazy)
            .map(|(disposition, _)| disposition)
    }

    /// Receive a frame by value, transferring its payload to the bounded
    /// reorder or ready set after the normal sequence and credit checks.
    pub fn receive_owned_frame(
        &mut self,
        direction: Direction,
        frame: Frame,
    ) -> Result<ReceiveDisposition, SequenceError> {
        self.receive_frame_inner(direction, Cow::Owned(frame), HeldFrameFingerprint::Lazy)
            .map(|(disposition, _)| disposition)
    }

    /// Process a classified hold against the current cursors. An omitted
    /// non-duplicate abandons DATA only in this direction. The second return
    /// value counts previously retained DATA bytes to uncharge. Omitted
    /// bytes were never reserved and are excluded from the return value.
    pub fn receive_held_frame(
        &mut self,
        direction: Direction,
        held: &HeldFrame,
    ) -> Result<(ReceiveDisposition, usize), SequenceError> {
        self.receive_frame_inner(direction, Cow::Borrowed(&held.frame), held.fingerprint)
    }

    /// Consume a one-shot hold, including the original fingerprint and
    /// wire length when the receiver could not retain the payload.
    pub fn receive_owned_held_frame(
        &mut self,
        direction: Direction,
        held: HeldFrame,
    ) -> Result<(ReceiveDisposition, usize), SequenceError> {
        let HeldFrame { frame, fingerprint } = held;
        self.receive_frame_inner(direction, Cow::Owned(frame), fingerprint)
    }

    fn receive_frame_inner(
        &mut self,
        direction: Direction,
        frame: Cow<'_, Frame>,
        held: HeldFrameFingerprint,
    ) -> Result<(ReceiveDisposition, usize), SequenceError> {
        frame.validate()?;
        self.check_stream(&frame)?;
        let opposite = direction.opposite().index();
        if frame.ack > self.directions[opposite].last_emitted {
            return Err(SequenceError::AcknowledgementBeyondSent {
                acknowledged: frame.ack,
                last_emitted: self.directions[opposite].last_emitted,
            });
        }
        let ack = frame.ack;
        let window = (frame.kind == FrameKind::WindowUpdate).then_some(frame.window);
        let disposition = self.directions[direction.index()].receive(frame, held)?;
        self.directions[opposite].apply_ack(ack)?;
        if let Some(window) = window {
            self.directions[opposite].apply_send_credit(window)?;
        }
        Ok(disposition)
    }

    /// Apply a cumulative acknowledgement received outside a data frame.
    pub fn apply_ack(&mut self, direction: Direction, ack: u64) -> Result<(), SequenceError> {
        self.directions[direction.index()].apply_ack(ack)
    }

    /// Apply an absolute send-credit update received outside a data frame.
    pub fn apply_window_update(
        &mut self,
        direction: Direction,
        limit: u64,
    ) -> Result<(), SequenceError> {
        self.directions[direction.index()].apply_send_credit(limit)
    }

    /// Irrevocably abandon DATA delivery on an adapter failure. Returns the
    /// number of retained DATA bytes released, including gaps. FIN and RESET
    /// still require ordered delivery. This neither advances cursors nor
    /// grants credit. After settling the failed adapter, the caller must
    /// still mark each contiguous prefix consumed, even if it has no DATA.
    #[must_use]
    pub fn abandon_receive_data(&mut self, direction: Direction) -> usize {
        self.directions[direction.index()].abandon_data()
    }

    /// Mark contiguous received records as handed to the adapter. This is
    /// separate from transport receipt and never increases credit by itself.
    pub fn mark_delivered(
        &mut self,
        direction: Direction,
        through: u64,
    ) -> Result<(), SequenceError> {
        self.directions[direction.index()].mark_delivered(through)
    }

    /// Return contiguous records that have been received but not yet marked
    /// delivered. The returned frames are bounded by `SequenceLimits`.
    #[must_use]
    pub fn ready_frames(&self, direction: Direction) -> Vec<Frame> {
        self.directions[direction.index()].ready_frames()
    }

    /// Borrow ready records in sequence order without cloning payloads.
    pub fn ready_iter(&self, direction: Direction) -> impl Iterator<Item = &Frame> {
        self.directions[direction.index()].ready_iter()
    }

    /// Hand one ordered frame to an adapter that has accepted responsibility
    /// for it. Advances the delivery cursor exactly as `mark_delivered` would.
    /// The adapter is still responsible for releasing receive credit only
    /// when space is available. This does not acknowledge application effects.
    #[must_use]
    pub fn take_next_ready(&mut self, direction: Direction) -> Option<Frame> {
        let state = &mut self.directions[direction.index()];
        let frame = state.ready.pop_front()?;
        state.ready_bytes -= frame.payload.len() as u32;
        trim_drained(&mut state.ready);
        state.delivered_contiguous = frame.sequence;
        Some(frame)
    }

    /// Return retained unacknowledged frames in an inclusive range.
    pub fn retained_replay(
        &self,
        direction: Direction,
        from: u64,
        through: u64,
    ) -> Result<Vec<Frame>, SequenceError> {
        self.directions[direction.index()].retained_replay(from, through)
    }

    /// Return retained frames bound to a replacement carrier. No logical
    /// credit or sequence cursor is changed.
    pub fn replay_frames(
        &self,
        direction: Direction,
        from: u64,
        through: u64,
        epoch: u64,
        generation: u64,
    ) -> Result<Vec<Frame>, SequenceError> {
        self.directions[direction.index()]
            .retained_replay_for_carrier(from, through, epoch, generation)
    }

    /// Produce a recovery snapshot with all per-direction cursors, terminal
    /// state, and absolute credit counters.
    #[must_use]
    pub fn snapshot(&self) -> StreamSnapshot {
        StreamSnapshot {
            stream_id: self.stream_id,
            directions: [self.directions[0].snapshot(), self.directions[1].snapshot()],
        }
    }

    /// Reconcile a peer snapshot into payload-free replay ranges without
    /// cloning retained frame payloads. Every sequence in a local replay range
    /// is checked against the bounded retained history before this succeeds.
    pub fn reconcile_ranges(&self, peer: &StreamSnapshot) -> Result<RecoveryRanges, SequenceError> {
        self.reconcile_ranges_with(peer, |_, _| {})
    }

    /// Reconcile a peer snapshot without mutating this stream. The result
    /// contains only missing retained ranges; it never recharges replay.
    pub fn reconcile(&self, peer: &StreamSnapshot) -> Result<RecoveryPlan, SequenceError> {
        let mut replay: [Vec<Frame>; 2] = [Vec::new(), Vec::new()];
        let ranges = self.reconcile_ranges_with(peer, |direction, frame| {
            replay[direction.index()].push(frame.clone());
        })?;

        Ok(RecoveryPlan {
            stream_id: ranges.stream_id,
            replay,
            peer_missing: ranges.peer_missing,
        })
    }

    /// Reconcile and bind this endpoint's replay frames to a replacement
    /// carrier. The stream itself remains unchanged.
    pub fn reconcile_for_carrier(
        &self,
        peer: &StreamSnapshot,
        epoch: u64,
        generation: u64,
    ) -> Result<RecoveryPlan, SequenceError> {
        let mut plan = self.reconcile(peer)?;
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            for frame in &mut plan.replay[direction.index()] {
                frame.epoch = epoch;
                frame.generation = generation;
            }
        }
        Ok(plan)
    }

    /// Reconcile a peer snapshot and advance local peer ACK cursors without
    /// cloning retained frame payloads.
    pub fn reconcile_ranges_and_apply(
        &mut self,
        peer: &StreamSnapshot,
    ) -> Result<RecoveryRanges, SequenceError> {
        let ranges = self.reconcile_ranges(peer)?;
        self.apply_reconciled_peer_acks(peer)?;
        Ok(ranges)
    }

    fn apply_reconciled_peer_acks(&mut self, peer: &StreamSnapshot) -> Result<(), SequenceError> {
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            self.directions[direction.index()]
                .apply_ack(peer.directions[direction.index()].recv_contiguous)?;
        }
        Ok(())
    }

    fn reconcile_ranges_with<F>(
        &self,
        peer: &StreamSnapshot,
        mut on_replay: F,
    ) -> Result<RecoveryRanges, SequenceError>
    where
        F: FnMut(Direction, &Frame),
    {
        if peer.stream_id != self.stream_id {
            return Err(SequenceError::WrongStream {
                expected: self.stream_id,
                actual: peer.stream_id,
            });
        }

        let mut replay = [None, None];
        let mut peer_missing = [None, None];
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let index = direction.index();
            let local = &self.directions[index];
            let remote = &peer.directions[index];
            Self::validate_recovery_pair(direction, local, remote)?;

            if remote.recv_contiguous < local.last_emitted {
                let from = remote.recv_contiguous.checked_add(1).ok_or(
                    SequenceError::CounterExhausted {
                        counter: "recovery_cursor",
                    },
                )?;
                let range = SequenceRange::new(from, local.last_emitted)?;
                local.visit_retained_range(range.from(), range.through(), |frame| {
                    on_replay(direction, frame);
                })?;
                replay[index] = Some(range);
            }
            if local.recv_contiguous < remote.last_emitted {
                let from = local.recv_contiguous.checked_add(1).ok_or(
                    SequenceError::CounterExhausted {
                        counter: "recovery_cursor",
                    },
                )?;
                peer_missing[index] = Some(SequenceRange::new(from, remote.last_emitted)?);
            }
        }

        Ok(RecoveryRanges {
            stream_id: self.stream_id,
            replay,
            peer_missing,
        })
    }

    fn validate_recovery_pair(
        direction: Direction,
        local: &DirectionState,
        remote: &DirectionSnapshot,
    ) -> Result<(), SequenceError> {
        validate_snapshot_invariants(direction, remote)?;
        if remote.recv_contiguous > local.last_emitted {
            return Err(SequenceError::RecoveryPeerAhead {
                direction,
                peer_cursor: remote.recv_contiguous,
                local_last_emitted: local.last_emitted,
            });
        }
        if local.recv_contiguous > remote.last_emitted {
            return Err(SequenceError::RecoveryPeerBehind {
                direction,
                local_cursor: local.recv_contiguous,
                peer_last_emitted: remote.last_emitted,
            });
        }
        if remote.recv_contiguous < local.peer_acked {
            return Err(SequenceError::RecoveryAckRegression {
                direction,
                acknowledged: local.peer_acked,
                received: remote.recv_contiguous,
            });
        }
        if local.recv_contiguous < remote.peer_acked {
            return Err(SequenceError::RecoveryAckRegression {
                direction,
                acknowledged: remote.peer_acked,
                received: local.recv_contiguous,
            });
        }
        // A peer snapshot whose advertised receive credit trails the send
        // credit this side already holds is **not** a conflict (task row
        // M4-50, review follow-up). Send credit only ever comes from the
        // peer's own WINDOW_UPDATEs, which are absolute and monotonic, and an
        // update rides the data socket while the snapshot rides control, so an
        // update the peer issued after taking its snapshot can arrive first.
        // The snapshot is then merely older than credit the peer really
        // granted; nothing here adopts the lower figure. What the monotonic
        // rules do forbid is refused below: a peer claiming more send credit
        // than this side ever granted, and (in `validate_snapshot_invariants`)
        // a snapshot that sent or received beyond its own credit.
        if local.receive_credit < remote.send_credit {
            return Err(SequenceError::RecoveryCreditConflict {
                direction,
                local: local.receive_credit,
                peer: remote.send_credit,
            });
        }
        if let Some(error) = terminal_conflict(
            local.receive_terminal,
            local.receive_terminal_sequence(),
            local.recv_contiguous,
            remote.send_terminal,
            remote.send_terminal_sequence,
            remote.recv_contiguous,
            false,
        ) {
            return Err(SequenceError::TerminalConflict {
                direction,
                local: error.0,
                peer: error.1,
            });
        }
        if let Some((local_sequence, peer_sequence)) = terminal_sequence_conflict(
            local.receive_terminal,
            local.receive_terminal_sequence(),
            remote.send_terminal,
            remote.send_terminal_sequence,
            false,
        ) {
            return Err(SequenceError::TerminalSequenceConflict {
                direction,
                local: local_sequence,
                peer: peer_sequence,
            });
        }
        if let Some(error) = terminal_conflict(
            local.send_terminal,
            local.send_terminal_sequence(),
            local.last_emitted,
            remote.receive_terminal,
            remote.receive_terminal_sequence,
            remote.recv_contiguous,
            true,
        ) {
            return Err(SequenceError::TerminalConflict {
                direction,
                local: error.0,
                peer: error.1,
            });
        }
        if let Some((local_sequence, peer_sequence)) = terminal_sequence_conflict(
            local.send_terminal,
            local.send_terminal_sequence(),
            remote.receive_terminal,
            remote.receive_terminal_sequence,
            true,
        ) {
            return Err(SequenceError::TerminalSequenceConflict {
                direction,
                local: local_sequence,
                peer: peer_sequence,
            });
        }
        Ok(())
    }

    fn check_stream(&self, frame: &Frame) -> Result<(), SequenceError> {
        if frame.stream_id != self.stream_id {
            return Err(SequenceError::WrongStream {
                expected: self.stream_id,
                actual: frame.stream_id,
            });
        }
        Ok(())
    }
}

/// Return a terminal mismatch that cannot be explained by one side being
/// one replay step behind. `sender_side` selects the symmetric comparison.
fn terminal_conflict(
    local: Option<Terminal>,
    local_sequence: Option<u64>,
    local_cursor: u64,
    peer: Option<Terminal>,
    peer_sequence: Option<u64>,
    peer_cursor: u64,
    sender_side: bool,
) -> Option<(Option<Terminal>, Option<Terminal>)> {
    match (local, peer) {
        (None, None) | (Some(Terminal::Fin), Some(Terminal::Fin)) => None,
        (Some(Terminal::Reset(a)), Some(Terminal::Reset(b))) if a == b => None,
        (Some(Terminal::Fin), Some(Terminal::Reset(_)))
        | (Some(Terminal::Reset(_)), Some(Terminal::Fin)) => None,
        // On a receiver comparison, a peer terminal that we have not yet
        // received is replayable only while the receiver cursor is below the
        // peer's terminal sequence. At or beyond that sequence, terminal
        // evidence was lost and cannot safely resume.
        (None, Some(_)) if !sender_side => {
            (peer_sequence.is_none_or(|sequence| local_cursor >= sequence)).then_some((local, peer))
        }
        // On a sender comparison, our terminal may still be missing at the
        // peer only while its receive cursor is below our terminal sequence.
        // At or beyond that sequence, the peer has observed a terminal that
        // this side can no longer account for.
        (Some(_), None) if sender_side => {
            (local_sequence.is_none_or(|sequence| peer_cursor >= sequence)).then_some((local, peer))
        }
        mismatch => Some(mismatch),
    }
}

fn terminal_sequence_conflict(
    local: Option<Terminal>,
    local_sequence: Option<u64>,
    peer: Option<Terminal>,
    peer_sequence: Option<u64>,
    sender_side: bool,
) -> Option<(u64, u64)> {
    let (Some(local), Some(local_sequence), Some(peer), Some(peer_sequence)) =
        (local, local_sequence, peer, peer_sequence)
    else {
        return None;
    };
    match (local, peer) {
        (Terminal::Fin, Terminal::Fin) | (Terminal::Reset(_), Terminal::Reset(_)) => {
            (local_sequence != peer_sequence).then_some((local_sequence, peer_sequence))
        }
        (Terminal::Fin, Terminal::Reset(_)) => {
            if sender_side || peer_sequence <= local_sequence {
                Some((local_sequence, peer_sequence))
            } else {
                None
            }
        }
        (Terminal::Reset(_), Terminal::Fin) => {
            if !sender_side || local_sequence <= peer_sequence {
                Some((local_sequence, peer_sequence))
            } else {
                None
            }
        }
    }
}

fn validate_snapshot_invariants(
    direction: Direction,
    snapshot: &DirectionSnapshot,
) -> Result<(), SequenceError> {
    if snapshot.peer_acked > snapshot.last_emitted {
        return Err(SequenceError::InvalidRecoverySnapshot {
            direction,
            field: "peer_acked",
        });
    }
    if snapshot.delivered_contiguous > snapshot.recv_contiguous {
        return Err(SequenceError::InvalidRecoverySnapshot {
            direction,
            field: "delivered_contiguous",
        });
    }
    if snapshot.sent_bytes > snapshot.send_credit {
        return Err(SequenceError::InvalidRecoverySnapshot {
            direction,
            field: "sent_bytes",
        });
    }
    if snapshot.received_bytes > snapshot.receive_credit {
        return Err(SequenceError::InvalidRecoverySnapshot {
            direction,
            field: "received_bytes",
        });
    }
    let expected_replay_floor = if snapshot.last_emitted > snapshot.peer_acked {
        Some(
            snapshot
                .peer_acked
                .checked_add(1)
                .ok_or(SequenceError::CounterExhausted {
                    counter: "replay_floor",
                })?,
        )
    } else {
        None
    };
    if snapshot.replay_floor != expected_replay_floor {
        return Err(SequenceError::InvalidRecoverySnapshot {
            direction,
            field: "replay_floor",
        });
    }
    validate_terminal_evidence(
        direction,
        snapshot.send_terminal,
        snapshot.send_terminal_sequence,
        snapshot.last_emitted,
        "send_terminal",
    )?;
    validate_terminal_evidence(
        direction,
        snapshot.receive_terminal,
        snapshot.receive_terminal_sequence,
        snapshot.recv_contiguous,
        "receive_terminal",
    )?;
    Ok(())
}

fn validate_terminal_evidence(
    direction: Direction,
    terminal: Option<Terminal>,
    sequence: Option<u64>,
    cursor: u64,
    field: &'static str,
) -> Result<(), SequenceError> {
    match (terminal, sequence) {
        (None, None) => Ok(()),
        (Some(_), Some(sequence)) if sequence != 0 && sequence == cursor => Ok(()),
        _ => Err(SequenceError::InvalidRecoverySnapshot { direction, field }),
    }
}

/// Errors from the pure sequence, replay, and credit state machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SequenceError {
    Frame(FrameError),
    ZeroStreamId,
    /// A frame at this zero-based batch index is not DATA.
    NonDataBatchFrame {
        index: usize,
        kind: FrameKind,
    },
    WrongStream {
        expected: u64,
        actual: u64,
    },
    SequenceNotNext {
        expected: u64,
        actual: u64,
    },
    SequenceGap {
        expected: u64,
        actual: u64,
    },
    DuplicateConflict {
        sequence: u64,
    },
    AfterTerminal {
        kind: FrameKind,
        terminal: Terminal,
    },
    CreditExceeded {
        limit: u64,
        attempted: u64,
    },
    CreditDecreased {
        previous: u64,
        proposed: u64,
    },
    AcknowledgementBeyondSent {
        acknowledged: u64,
        last_emitted: u64,
    },
    AcknowledgementBeyondReceived {
        acknowledged: u64,
        received: u64,
    },
    DeliveredBeyondReceived {
        requested: u64,
        received: u64,
    },
    CounterExhausted {
        counter: &'static str,
    },
    LimitsExceeded {
        field: &'static str,
        requested: usize,
        maximum: usize,
    },
    ReplayBufferFull {
        frames: usize,
        bytes: usize,
    },
    ReorderBufferFull {
        frames: usize,
        bytes: usize,
    },
    MissingHistory {
        from: u64,
        through: u64,
    },
    InvalidReplayRange {
        from: u64,
        through: u64,
    },
    ReplayBeyondEmitted {
        requested: u64,
        last_emitted: u64,
    },
    RecoveryPeerAhead {
        direction: Direction,
        peer_cursor: u64,
        local_last_emitted: u64,
    },
    RecoveryPeerBehind {
        direction: Direction,
        local_cursor: u64,
        peer_last_emitted: u64,
    },
    RecoveryAckRegression {
        direction: Direction,
        acknowledged: u64,
        received: u64,
    },
    RecoveryCreditConflict {
        direction: Direction,
        local: u64,
        peer: u64,
    },
    TerminalConflict {
        direction: Direction,
        local: Option<Terminal>,
        peer: Option<Terminal>,
    },
    TerminalSequenceConflict {
        direction: Direction,
        local: u64,
        peer: u64,
    },
    InvalidRecoverySnapshot {
        direction: Direction,
        field: &'static str,
    },
}

impl From<FrameError> for SequenceError {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}

impl fmt::Display for SequenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => error.fmt(f),
            Self::ZeroStreamId => write!(f, "stream ID must be nonzero"),
            Self::NonDataBatchFrame { index, kind } => write!(
                f,
                "DATA batch frame {index} has kind {kind:?}, expected DATA"
            ),
            Self::WrongStream { expected, actual } => {
                write!(f, "frame addresses stream {actual}, expected {expected}")
            }
            Self::SequenceNotNext { expected, actual } => {
                write!(f, "next emitted sequence must be {expected}, got {actual}")
            }
            Self::SequenceGap { expected, actual } => {
                write!(
                    f,
                    "received sequence gap: expected {expected}, got {actual}"
                )
            }
            Self::DuplicateConflict { sequence } => {
                write!(
                    f,
                    "duplicate sequence {sequence} changed its frame contents"
                )
            }
            Self::AfterTerminal { kind, terminal } => {
                write!(
                    f,
                    "cannot process {kind:?} after terminal state {terminal:?}"
                )
            }
            Self::CreditExceeded { limit, attempted } => {
                write!(
                    f,
                    "byte credit exceeded: limit {limit}, attempted {attempted}"
                )
            }
            Self::CreditDecreased { previous, proposed } => {
                write!(f, "byte credit decreased from {previous} to {proposed}")
            }
            Self::AcknowledgementBeyondSent {
                acknowledged,
                last_emitted,
            } => write!(
                f,
                "acknowledgement {acknowledged} exceeds last emitted {last_emitted}"
            ),
            Self::AcknowledgementBeyondReceived {
                acknowledged,
                received,
            } => write!(
                f,
                "acknowledgement {acknowledged} exceeds received {received}"
            ),
            Self::DeliveredBeyondReceived {
                requested,
                received,
            } => write!(f, "delivery cursor {requested} exceeds received {received}"),
            Self::CounterExhausted { counter } => write!(f, "counter {counter} is exhausted"),
            Self::LimitsExceeded {
                field,
                requested,
                maximum,
            } => write!(
                f,
                "sequence limit {field}={requested} exceeds hard maximum {maximum}"
            ),
            Self::ReplayBufferFull { frames, bytes } => {
                write!(
                    f,
                    "replay buffer is full at {frames} frames and {bytes} bytes"
                )
            }
            Self::ReorderBufferFull { frames, bytes } => {
                write!(
                    f,
                    "reorder buffer is full at {frames} frames and {bytes} bytes"
                )
            }
            Self::MissingHistory { from, through } => {
                write!(
                    f,
                    "retained history is missing sequence range {from}..={through}"
                )
            }
            Self::InvalidReplayRange { from, through } => {
                write!(f, "invalid replay range {from}..={through}")
            }
            Self::ReplayBeyondEmitted {
                requested,
                last_emitted,
            } => write!(
                f,
                "replay sequence {requested} exceeds last emitted {last_emitted}"
            ),
            Self::RecoveryPeerAhead {
                direction,
                peer_cursor,
                local_last_emitted,
            } => write!(
                f,
                "recovery peer cursor {peer_cursor} in {direction:?} exceeds local emitted {local_last_emitted}"
            ),
            Self::RecoveryPeerBehind {
                direction,
                local_cursor,
                peer_last_emitted,
            } => write!(
                f,
                "recovery local cursor {local_cursor} in {direction:?} exceeds peer emitted {peer_last_emitted}"
            ),
            Self::RecoveryAckRegression {
                direction,
                acknowledged,
                received,
            } => write!(
                f,
                "recovery receiver cursor {received} in {direction:?} is below observed ACK {acknowledged}"
            ),
            Self::RecoveryCreditConflict {
                direction,
                local,
                peer,
            } => write!(
                f,
                "recovery credit conflict in {direction:?}: local {local}, peer {peer}"
            ),
            Self::TerminalConflict {
                direction,
                local,
                peer,
            } => write!(
                f,
                "recovery terminal conflict in {direction:?}: local {local:?}, peer {peer:?}"
            ),
            Self::TerminalSequenceConflict {
                direction,
                local,
                peer,
            } => write!(
                f,
                "recovery terminal sequence conflict in {direction:?}: local {local}, peer {peer}"
            ),
            Self::InvalidRecoverySnapshot { direction, field } => write!(
                f,
                "invalid recovery snapshot field {field} in {direction:?}"
            ),
        }
    }
}

impl std::error::Error for SequenceError {}

/// Fingerprints never leave this process, so each process picks its own seed.
/// A peer then can't prepare two payloads that this process takes for one.
static FINGERPRINT_SEED: LazyLock<u64> = LazyLock::new(|| RandomState::new().hash_one(0_u8));

// Every sequenced frame validates zero flags and window before
// fingerprinting. Revisit this representation if the wire format changes.
// Three length bytes cover a maximum DATA frame of 65,536 bytes.
const _: () = assert!(crate::frame::KNOWN_FLAGS == 0 && crate::frame::MAX_PAYLOAD_LEN <= 0xff_ffff);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FrameFingerprint {
    recent: RecentFrame,
    upper_ack: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecentFrame {
    kind: FrameKind,
    payload_len: [u8; 3],
    lower_ack: u32,
    payload_hash: [u8; 16],
}

/// A regular DATA suffix keeps only its 128-bit hashes per slot and stores
/// the invariant header and low-ACK offset once. Mixed traffic promotes the
/// bounded suffix to explicit fingerprints and remains mixed thereafter.
#[derive(Clone, Debug)]
enum RecentFrames {
    Data {
        payload_hashes: VecDeque<[u8; 16]>,
        payload_len: [u8; 3],
        ack_offset: u32,
    },
    Mixed(VecDeque<RecentFrame>),
}

impl RecentFrames {
    fn new() -> Self {
        Self::Data {
            payload_hashes: VecDeque::new(),
            payload_len: [0; 3],
            ack_offset: 0,
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Data { payload_hashes, .. } => payload_hashes.len(),
            Self::Mixed(frames) => frames.len(),
        }
    }

    fn reserve_exact(&mut self, additional: usize) {
        match self {
            Self::Data { payload_hashes, .. } => payload_hashes.reserve_exact(additional),
            Self::Mixed(frames) => frames.reserve_exact(additional),
        }
    }

    fn get(&self, latest: u64, sequence: u64) -> Option<RecentFrame> {
        let age = usize::try_from(latest.checked_sub(sequence)?).ok()?;
        if age >= self.len() {
            return None;
        }
        match self {
            Self::Data {
                payload_hashes,
                payload_len,
                ack_offset,
            } => Some(RecentFrame {
                kind: FrameKind::Data,
                lower_ack: (sequence as u32).wrapping_add(*ack_offset),
                payload_len: *payload_len,
                payload_hash: payload_hashes[payload_hashes.len() - 1 - age],
            }),
            Self::Mixed(frames) => frames.get(frames.len() - 1 - age).copied(),
        }
    }

    fn push(&mut self, sequence: u64, frame: RecentFrame) {
        const LIMIT: usize = DirectionState::MAX_RETAINED_FINGERPRINTS;
        if let Self::Data {
            payload_hashes,
            payload_len,
            ack_offset,
        } = self
        {
            let delta = frame.lower_ack.wrapping_sub(sequence as u32);
            if payload_hashes.is_empty() && frame.kind == FrameKind::Data {
                *payload_len = frame.payload_len;
                *ack_offset = delta;
            }
            if frame.kind == FrameKind::Data
                && frame.payload_len == *payload_len
                && delta == *ack_offset
            {
                if payload_hashes.len() < LIMIT {
                    if payload_hashes.len() == payload_hashes.capacity()
                        && payload_hashes.len() > LIMIT / 2
                    {
                        payload_hashes.reserve_exact(LIMIT - payload_hashes.len());
                    }
                    payload_hashes.push_back(frame.payload_hash);
                } else {
                    payload_hashes.pop_front();
                    payload_hashes.push_back(frame.payload_hash);
                }
                return;
            }

            // Keep the prior suffix that survives this push, oldest first.
            let keep = payload_hashes.len().min(LIMIT - 1);
            let mut mixed = VecDeque::with_capacity((keep + 1).next_power_of_two().max(4));
            for retained in sequence - keep as u64..sequence {
                mixed.push_back(
                    self.get(sequence - 1, retained)
                        .expect("retained receive fingerprint exists"),
                );
            }
            *self = Self::Mixed(mixed);
        }

        let Self::Mixed(frames) = self else {
            unreachable!("history is mixed after a non-regular frame")
        };
        if frames.len() == LIMIT {
            frames.pop_front();
        } else if frames.len() == frames.capacity() && frames.len() > LIMIT / 2 {
            frames.reserve_exact(LIMIT - frames.len());
        }
        frames.push_back(frame);
    }
}

impl FrameFingerprint {
    fn payload_len(&self) -> u64 {
        let [a, b, c] = self.recent.payload_len;
        u64::from(u32::from_le_bytes([a, b, c, 0]))
    }

    fn of(frame: &Frame) -> Self {
        // The hash only spares keeping application bytes to tell a repeated
        // frame from a changed one.  It authenticates nothing: whichever
        // way the comparison goes, a repeat is never delivered.
        let payload_hash = xxh3_128_with_seed(&frame.payload, *FINGERPRINT_SEED).to_ne_bytes();
        let [a, b, c, _] = (frame.payload.len() as u32).to_le_bytes();
        Self {
            recent: RecentFrame {
                kind: frame.kind,
                payload_len: [a, b, c],
                lower_ack: frame.ack as u32,
                payload_hash,
            },
            upper_ack: (frame.ack >> 32) as u32,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPOCH: u64 = 1;
    const GENERATION: u64 = 2;

    fn data(sequence: u64, byte: u8) -> Frame {
        Frame::data(EPOCH, GENERATION, 7, sequence, 0, vec![byte])
    }

    #[test]
    fn shuffled_gaps_preserve_exact_duplicates_and_release_all_slots_after_promotion() {
        let dir = Direction::RelayToConnector;
        let mut state = StreamState::new(7, u64::MAX).unwrap();
        // Multiplication by 53 permutes the 127 slots behind sequence 1.
        for step in 0..127 {
            let sequence = 2 + 53 * step % 127;
            let mut frame = data(sequence, 1);
            frame.payload[0] = sequence as u8;
            assert_eq!(
                state.receive_frame(dir, &frame),
                Ok(ReceiveDisposition::Buffered)
            );
            assert!(state.direction(dir).is_buffered(sequence));
            assert_eq!(
                state.receive_frame(dir, &frame),
                Ok(ReceiveDisposition::Duplicate)
            );
            frame.payload[0] ^= 1;
            assert_eq!(
                state.receive_frame(dir, &frame),
                Err(SequenceError::DuplicateConflict { sequence })
            );
        }
        assert_eq!(state.direction(dir).reorder_bytes(), 127);
        assert_eq!(
            state.receive_frame(dir, &data(1, 1)),
            Ok(ReceiveDisposition::Accepted)
        );
        assert_eq!(state.direction(dir).reorder.capacity(), 0);
        assert_eq!(state.direction(dir).reorder_bytes(), 0);
        assert_eq!(state.direction(dir).ready_bytes(), 128);
        for sequence in 1..=128 {
            let frame = state.take_next_ready(dir).unwrap();
            assert_eq!(frame.sequence, sequence);
            if sequence != 1 {
                assert_eq!(frame.payload, [sequence as u8]);
            }
        }
        assert_eq!(state.direction(dir).ready_bytes(), 0);
    }

    #[test]
    fn gap_promotion_keeps_the_original_carrier_and_full_ack_through_fin_and_reset() {
        let dir = Direction::ConnectorToRelay;
        let stream_id = u64::MAX - 10;
        let mut state = StreamState::new(stream_id, u64::MAX).unwrap();
        state.directions[dir.opposite().index()].last_emitted = u64::MAX;
        let ack = 0xabcd_1234_5678_ef90;
        let frames = [
            Frame::data(99, 11, stream_id, 1, 0, vec![1]),
            Frame::data(98, 77, stream_id, 2, ack, vec![8, 9, 10]),
            Frame::fin(98, 78, stream_id, 3, ack + 1),
            Frame::reset(98, 79, stream_id, 4, u64::MAX, 0xface),
        ];
        for frame in frames[1..].iter().rev() {
            assert_eq!(
                state.receive_frame(dir, frame),
                Ok(ReceiveDisposition::Buffered)
            );
        }
        let mut conflicting = frames[1].clone();
        conflicting.ack ^= 1 << 60;
        assert_eq!(
            state.receive_frame(dir, &conflicting),
            Err(SequenceError::DuplicateConflict { sequence: 2 })
        );
        assert!(!format!("{:?}", state.direction(dir).reorder).contains("[8, 9, 10]"));
        assert_eq!(
            state.receive_frame(dir, &frames[0]),
            Ok(ReceiveDisposition::Accepted)
        );
        assert_eq!(
            state.direction(dir).receive_terminal(),
            Some(Terminal::Reset(0xface))
        );
        for frame in frames {
            assert_eq!(state.take_next_ready(dir).unwrap(), frame);
        }
    }

    #[test]
    fn a_buffered_reset_rejects_its_successor_before_promoting_the_prefix() {
        let dir = Direction::RelayToConnector;
        let mut state = StreamState::new(7, u64::MAX).unwrap();
        for frame in [Frame::reset(1, 2, 7, 2, 0, 0xface), data(3, 5)] {
            assert_eq!(
                state.receive_owned_frame(dir, frame),
                Ok(ReceiveDisposition::Buffered)
            );
        }
        let before = state.direction(dir).snapshot();
        assert_eq!(
            state.receive_frame(dir, &data(1, 3)),
            Err(SequenceError::AfterTerminal {
                kind: FrameKind::Data,
                terminal: Terminal::Reset(0xface),
            })
        );
        assert_eq!(state.direction(dir).snapshot(), before);
        assert!(state.take_next_ready(dir).is_none());
    }

    #[test]
    fn closing_one_gap_preserves_the_ready_prefix_and_the_next_gap() {
        let dir = Direction::RelayToConnector;
        let frame = |sequence: u64| {
            Frame::data(
                EPOCH,
                GENERATION,
                7,
                sequence,
                0,
                vec![sequence as u8; sequence as usize],
            )
        };
        let mut state = StreamState::new(7, 128).unwrap();
        for sequence in [8, 4, 3, 6] {
            assert_eq!(
                state.receive_frame(dir, &frame(sequence)),
                Ok(ReceiveDisposition::Buffered)
            );
        }
        for sequence in [1, 2, 5] {
            assert_eq!(
                state.receive_frame(dir, &frame(sequence)),
                Ok(ReceiveDisposition::Accepted)
            );
        }
        let first = state.direction(dir);
        assert_eq!((first.ready_len(), first.ready_bytes()), (6, 21));
        assert_eq!((first.reorder_len(), first.reorder_bytes()), (1, 8));
        assert_eq!(
            state.receive_frame(dir, &frame(7)),
            Ok(ReceiveDisposition::Accepted)
        );
        for sequence in 1..=8 {
            assert_eq!(state.take_next_ready(dir), Some(frame(sequence)));
        }
        let last = state.direction(dir);
        assert_eq!((last.ready_bytes(), last.reorder_bytes()), (0, 0));
        assert_eq!(last.delivered_contiguous(), 8);
    }

    #[test]
    fn compact_history_preserves_the_high_length_and_ack_bits() {
        assert_eq!(size_of::<FrameFingerprint>(), 28);
        for length in [0, 1, 255, 256, 65_535, crate::frame::MAX_PAYLOAD_LEN] {
            let mut frame = Frame::data(1, 1, 7, 1, u64::MAX, vec![0; length]);
            let fingerprint = FrameFingerprint::of(&frame);
            assert_eq!(fingerprint.payload_len(), length as u64);
            frame.ack ^= 1 << 63;
            assert_ne!(fingerprint, FrameFingerprint::of(&frame));
        }
        let data = Frame::data(1, 1, 7, 1, 0, Vec::new());
        let fin = Frame::fin(1, 1, 7, 1, 0);
        assert_ne!(FrameFingerprint::of(&data), FrameFingerprint::of(&fin));
    }

    #[test]
    fn replay_and_delivery_keep_order_across_wraparound_and_shed_burst_capacity() {
        let mut state = StreamState::new(7, 256).unwrap();
        let send = Direction::RelayToConnector;
        let receive = Direction::ConnectorToRelay;
        for seq in 1..=192 {
            if seq == 129 {
                // Drain a prefix, then append enough to wrap both rings.
                state.apply_ack(send, 64).unwrap();
                state.mark_delivered(receive, 64).unwrap();
            }
            state.send_owned_frame(send, data(seq, seq as u8)).unwrap();
            state
                .receive_owned_frame(receive, data(seq, seq as u8))
                .unwrap();
        }
        let expected = (65..=192).map(|n| data(n, n as u8)).collect::<Vec<_>>();
        assert_eq!(state.retained_replay(send, 1, 192).unwrap(), expected);
        assert_eq!(state.ready_frames(receive), expected);
        for frame in expected {
            state.apply_ack(send, frame.sequence).unwrap();
            assert_eq!(state.take_next_ready(receive), Some(frame));
        }
        assert_eq!(state.direction(send).replay_bytes(), 0);
        assert_eq!(state.direction(receive).ready_bytes(), 0);
        assert!(state.direction(send).replay.capacity() <= 4);
        assert!(state.direction(receive).ready.capacity() <= 4);
        state
            .send_data_batch(send, data(193, 1), Some(data(194, 2)))
            .unwrap();
        assert_eq!(
            state.retained_replay(send, 1, 194).unwrap(),
            [data(193, 1), data(194, 2)]
        );
    }

    #[test]
    fn ownership_transfer_matches_borrowed_sequence_replay_and_delivery() {
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let mut borrowed = StreamState::new(7, 2).unwrap();
            let mut owned = borrowed.clone();
            for seq in [1, 2] {
                let f = data(seq, seq as u8);
                let allocation = f.payload.as_ptr();
                borrowed.send_frame(direction, &f).unwrap();
                owned.send_owned_frame(direction, f).unwrap();
                assert_eq!(
                    owned
                        .direction(direction)
                        .replay
                        .back()
                        .expect("owned DATA is retained")
                        .payload
                        .as_ptr(),
                    allocation
                );
                assert_eq!(owned.snapshot(), borrowed.snapshot());
            }
            let ack = Frame::ack(EPOCH, GENERATION, 7, 2);
            borrowed.receive_frame(direction.opposite(), &ack).unwrap();
            owned
                .receive_owned_frame(direction.opposite(), ack)
                .unwrap();
            assert_eq!(owned.snapshot(), borrowed.snapshot());
            assert_eq!(owned.direction(direction).replay_bytes(), 0);

            let second = data(2, 2);
            let allocation = second.payload.as_ptr();
            borrowed.receive_frame(direction, &second).unwrap();
            assert_eq!(
                owned.receive_owned_frame(direction, second),
                Ok(ReceiveDisposition::Buffered)
            );
            assert!(owned.take_next_ready(direction).is_none());
            let first = HeldFrame::from(data(1, 1));
            let expected = borrowed.receive_held_frame(direction, &first);
            assert_eq!(owned.receive_owned_held_frame(direction, first), expected);
            assert_eq!(owned.snapshot(), borrowed.snapshot());
            for seq in [1, 2] {
                let f = owned.take_next_ready(direction).unwrap();
                assert_eq!(f, data(seq, seq as u8));
                if seq == 2 {
                    assert_eq!(f.payload.as_ptr(), allocation);
                }
                borrowed.mark_delivered(direction, seq).unwrap();
                assert_eq!(owned.snapshot(), borrowed.snapshot());
            }
            assert!(owned.take_next_ready(direction).is_none());
            assert_eq!(
                owned.receive_owned_frame(direction, data(2, 2)),
                Ok(ReceiveDisposition::Duplicate)
            );
            assert_eq!(owned.snapshot(), borrowed.snapshot());
            assert!(owned.receive_owned_frame(direction, data(2, 3)).is_err());
            assert!(owned.receive_owned_frame(direction, data(3, 4)).is_err());
            assert_eq!(owned.snapshot(), borrowed.snapshot());
        }
    }

    #[test]
    fn owned_data_batch_matches_two_sends_and_preserves_payload_allocations() {
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let mut batched = StreamState::new(7, 8).expect("valid stream");
            batched
                .receive_owned_frame(direction.opposite(), data(1, 9))
                .expect("opposite receive establishes an ACK cursor");
            let mut individual = batched.clone();

            let first = Frame::data(EPOCH, GENERATION, 7, 1, 1, vec![1, 2]);
            let second = Frame::data(EPOCH, GENERATION, 7, 2, 1, vec![3, 4, 5]);
            let first_ptr = first.payload.as_ptr();
            let second_ptr = second.payload.as_ptr();
            let first_reference = first.clone();
            let second_reference = second.clone();

            batched
                .send_data_batch(direction, first, Some(second))
                .expect("both DATA frames commit");
            individual
                .send_frame(direction, &first_reference)
                .expect("first individual send");
            individual
                .send_frame(direction, &second_reference)
                .expect("second individual send");

            assert_eq!(batched.snapshot(), individual.snapshot());
            let sent = batched.direction(direction);
            assert_eq!(sent.last_emitted(), 2);
            assert_eq!(sent.sent_bytes(), 5);
            assert_eq!(sent.peer_acked(), 0);
            assert_eq!(sent.replay_len(), 2);
            assert_eq!(sent.replay_bytes(), 5);
            assert_eq!(
                sent.retained_frame(1)
                    .expect("first retained frame")
                    .expect("first is retained")
                    .payload
                    .as_ptr(),
                first_ptr
            );
            assert_eq!(
                sent.retained_frame(2)
                    .expect("second retained frame")
                    .expect("second is retained")
                    .payload
                    .as_ptr(),
                second_ptr
            );
            assert_eq!(
                batched
                    .retained_replay(direction, 1, 2)
                    .expect("range remains replayable"),
                [first_reference, second_reference]
            );
        }
    }

    #[test]
    fn data_batch_errors_in_either_position_roll_back_all_state() {
        let direction = Direction::RelayToConnector;
        let mut state = StreamState::new(7, 8).expect("valid stream");
        let before = state.snapshot();
        assert_eq!(
            state.send_data_batch(direction, data(2, 1), None),
            Err(SequenceError::SequenceNotNext {
                expected: 1,
                actual: 2
            })
        );
        assert_eq!(state.snapshot(), before);
        assert_eq!(state.direction(direction).replay_len(), 0);

        let before = state.snapshot();
        assert_eq!(
            state.send_data_batch(direction, data(1, 1), Some(data(3, 2))),
            Err(SequenceError::SequenceNotNext {
                expected: 2,
                actual: 3
            })
        );
        assert_eq!(state.snapshot(), before);
        assert_eq!(state.direction(direction).replay_len(), 0);

        let before = state.snapshot();
        let invalid_second = Frame {
            version: 2,
            ..data(2, 2)
        };
        assert_eq!(
            state.send_data_batch(direction, data(1, 1), Some(invalid_second)),
            Err(SequenceError::Frame(FrameError::UnsupportedVersion(2)))
        );
        assert_eq!(state.snapshot(), before);

        let before = state.snapshot();
        let non_data = Frame::fin(EPOCH, GENERATION, 7, 2, 0);
        assert_eq!(
            state.send_data_batch(direction, data(1, 1), Some(non_data)),
            Err(SequenceError::NonDataBatchFrame {
                index: 1,
                kind: FrameKind::Fin
            })
        );
        assert_eq!(state.snapshot(), before);
        assert_eq!(state.direction(direction).replay_len(), 0);

        let non_data = Frame::ack(EPOCH, GENERATION, 7, 0);
        assert_eq!(
            state.send_data_batch(direction, non_data, None),
            Err(SequenceError::NonDataBatchFrame {
                index: 0,
                kind: FrameKind::Ack
            })
        );
        assert_eq!(state.snapshot(), before);
    }

    #[test]
    fn data_batch_ack_credit_and_replay_limits_are_atomic() {
        let direction = Direction::RelayToConnector;
        let mut ack_first = StreamState::new(7, 8).expect("valid stream");
        let before = ack_first.snapshot();
        let mut unreceived_ack = data(1, 1);
        unreceived_ack.ack = 1;
        assert_eq!(
            ack_first.send_data_batch(direction, unreceived_ack, None),
            Err(SequenceError::AcknowledgementBeyondReceived {
                acknowledged: 1,
                received: 0
            })
        );
        assert_eq!(ack_first.snapshot(), before);

        let mut ack_second = StreamState::new(7, 8).expect("valid stream");
        ack_second
            .receive_frame(direction.opposite(), &data(1, 9))
            .expect("opposite receive establishes one ACK");
        let before = ack_second.snapshot();
        let first = Frame::data(EPOCH, GENERATION, 7, 1, 1, vec![1]);
        let second = Frame::data(EPOCH, GENERATION, 7, 2, 2, vec![2]);
        assert_eq!(
            ack_second.send_data_batch(direction, first, Some(second)),
            Err(SequenceError::AcknowledgementBeyondReceived {
                acknowledged: 2,
                received: 1
            })
        );
        assert_eq!(ack_second.snapshot(), before);
        assert_eq!(ack_second.direction(direction).replay_len(), 0);

        let replay_limits = SequenceLimits::new(1, 8, 8, 8);
        let mut replay_limited =
            StreamState::with_limits(7, 8, replay_limits).expect("valid limits");
        let before = replay_limited.snapshot();
        assert_eq!(
            replay_limited.send_data_batch(
                direction,
                Frame::data(EPOCH, GENERATION, 7, 1, 0, vec![1]),
                Some(Frame::data(EPOCH, GENERATION, 7, 2, 0, vec![2])),
            ),
            Err(SequenceError::ReplayBufferFull {
                frames: 1,
                bytes: 1
            })
        );
        assert_eq!(replay_limited.snapshot(), before);
        assert_eq!(replay_limited.direction(direction).replay_len(), 0);

        let replay_byte_limits = SequenceLimits::new(8, 1, 8, 8);
        let mut replay_byte_limited =
            StreamState::with_limits(7, 8, replay_byte_limits).expect("valid limits");
        let before = replay_byte_limited.snapshot();
        assert_eq!(
            replay_byte_limited.send_data_batch(
                direction,
                Frame::data(EPOCH, GENERATION, 7, 1, 0, vec![1]),
                Some(Frame::data(EPOCH, GENERATION, 7, 2, 0, vec![2])),
            ),
            Err(SequenceError::ReplayBufferFull {
                frames: 1,
                bytes: 1
            })
        );
        assert_eq!(replay_byte_limited.snapshot(), before);
        assert_eq!(replay_byte_limited.direction(direction).replay_len(), 0);

        let credit_limits = SequenceLimits::new(8, 8, 8, 8);
        let mut credit_limited =
            StreamState::with_limits(7, 1, credit_limits).expect("valid limits");
        let before = credit_limited.snapshot();
        assert_eq!(
            credit_limited.send_data_batch(
                direction,
                Frame::data(EPOCH, GENERATION, 7, 1, 0, vec![1]),
                Some(Frame::data(EPOCH, GENERATION, 7, 2, 0, vec![2])),
            ),
            Err(SequenceError::CreditExceeded {
                limit: 1,
                attempted: 2
            })
        );
        assert_eq!(credit_limited.snapshot(), before);
        assert_eq!(credit_limited.direction(direction).replay_len(), 0);
    }

    #[test]
    fn single_frame_replay_and_ready_follow_ack_and_delivery() {
        let mut state = StreamState::new(7, 4).expect("valid stream");
        state
            .send_data_batch(Direction::RelayToConnector, data(1, 1), None)
            .expect("one frame commits");
        assert_eq!(state.direction(Direction::RelayToConnector).replay_len(), 1);
        state
            .apply_ack(Direction::RelayToConnector, 1)
            .expect("ACK prunes replay");
        assert_eq!(state.direction(Direction::RelayToConnector).replay_len(), 0);

        state
            .receive_owned_frame(Direction::RelayToConnector, data(1, 2))
            .expect("one frame is ready");
        assert_eq!(state.direction(Direction::RelayToConnector).ready_len(), 1);
        assert_eq!(
            state.take_next_ready(Direction::RelayToConnector),
            Some(data(1, 2))
        );
        assert_eq!(
            state
                .direction(Direction::RelayToConnector)
                .delivered_contiguous(),
            1
        );
        assert_eq!(state.direction(Direction::RelayToConnector).ready_len(), 0);
    }

    #[test]
    fn taking_an_ordered_terminal_after_an_omitted_hold_cannot_revive_data() {
        let mut state = StreamState::new(7, 4).unwrap();
        let direction = Direction::ConnectorToRelay;
        state.receive_owned_frame(direction, data(1, 1)).unwrap();
        let mut held = HeldFrame::from(data(2, 2));
        held.omit_data().unwrap();
        assert_eq!(
            state.receive_owned_held_frame(direction, held),
            Ok((ReceiveDisposition::Accepted, 1))
        );
        assert!(state.take_next_ready(direction).is_none());
        let fin = Frame::fin(EPOCH, GENERATION, 7, 3, 0);
        state.receive_owned_frame(direction, fin.clone()).unwrap();
        assert_eq!(state.take_next_ready(direction), Some(fin));
        assert_eq!(state.direction(direction).delivered_contiguous(), 3);
        assert_eq!(state.direction(direction).received_bytes(), 2);
        assert_eq!(state.direction(direction).ready_bytes(), 0);
    }

    #[derive(Clone, Copy)]
    struct ScheduleRng(u64);

    impl ScheduleRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0
        }

        fn shuffle<T>(&mut self, items: &mut [T]) {
            for index in (1..items.len()).rev() {
                let selected = (self.next_u64() % (index as u64 + 1)) as usize;
                items.swap(index, selected);
            }
        }
    }

    #[test]
    fn directions_have_independent_sequence_spaces() {
        let mut state = StreamState::new(7, 8).expect("valid stream");
        state
            .send_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("relay sequence one");
        state
            .send_frame(Direction::ConnectorToRelay, &data(1, 2))
            .expect("connector sequence one");
        assert_eq!(
            state.direction(Direction::RelayToConnector).last_emitted(),
            1
        );
        assert_eq!(
            state.direction(Direction::ConnectorToRelay).last_emitted(),
            1
        );
    }

    #[test]
    fn prepare_validates_and_redacts_without_hashing_control_frames() {
        let large = Frame::data(
            EPOCH,
            GENERATION,
            7,
            1,
            0,
            vec![0xa5; PRECOMPUTE_FINGERPRINT_BYTES],
        );
        let mut encoded = large.encode().unwrap();
        let prepared = HeldFrame::decode(&encoded).expect("large DATA is valid");
        assert_eq!(prepared.frame(), &large);
        assert!(matches!(
            prepared.fingerprint,
            HeldFrameFingerprint::Precomputed(_)
        ));
        assert_eq!(
            format!("{prepared:?}"),
            "HeldFrame { kind: Data, payload_len: 16384 }"
        );

        let small = HeldFrame::decode(&data(1, 1).encode().unwrap()).expect("small DATA is valid");
        assert!(matches!(small.fingerprint, HeldFrameFingerprint::Lazy));

        let ack = HeldFrame::decode(&Frame::ack(EPOCH, GENERATION, 7, 0).encode().unwrap())
            .expect("ACK is valid");
        assert!(matches!(ack.fingerprint, HeldFrameFingerprint::Lazy));
        assert_eq!(
            format!("{ack:?}"),
            "HeldFrame { kind: Ack, payload_len: 0 }"
        );

        // A zero sequence is invalid even on an otherwise complete DATA record.
        encoded[36..44].fill(0);
        assert!(matches!(
            HeldFrame::decode(&encoded),
            Err(FrameError::ZeroSequence {
                kind: FrameKind::Data
            })
        ));
    }

    #[test]
    fn owned_held_decode_reuses_payload_storage_and_precomputes_fingerprint() {
        let frame = Frame::data(
            EPOCH,
            GENERATION,
            7,
            1,
            0,
            vec![0x6d; PRECOMPUTE_FINGERPRINT_BYTES],
        );
        let encoded = frame.encode().expect("frame encodes");
        let wire_allocation = encoded.as_ptr();
        let held =
            HeldFrame::decode_owned(bytes::Bytes::from(encoded)).expect("owned large DATA decodes");

        assert_eq!(held.frame().payload.as_ptr(), wire_allocation);
        assert!(matches!(
            held.fingerprint,
            HeldFrameFingerprint::Precomputed(_)
        ));
    }

    #[test]
    fn complete_frame_transfers_storage_and_rejects_omitted_data() {
        for size in [0, 1, PRECOMPUTE_FINGERPRINT_BYTES] {
            let frame = Frame::data(EPOCH, GENERATION, 7, 1, 0, vec![0x51; size]);
            let wire = frame.encode().unwrap();
            let held = HeldFrame::decode(&wire).unwrap();
            let allocation = held.frame().payload.as_ptr();
            let received = held.into_complete_frame().unwrap();
            assert_eq!(received.payload.as_ptr(), allocation);
            assert_eq!(received, frame);

            let mut omitted = HeldFrame::decode(&wire).unwrap();
            omitted.omit_data().unwrap();
            assert!(omitted.into_complete_frame().is_none());
        }
    }

    #[test]
    fn precomputed_gap_preserves_order_duplicate_identity_and_credit() {
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let size = PRECOMPUTE_FINGERPRINT_BYTES;
            let mut state = StreamState::new(7, (size + 1) as u64).unwrap();
            let frame = Frame::data(EPOCH, GENERATION, 7, 2, 0, vec![0x51; size]);
            let gap = HeldFrame::decode(&frame.encode().unwrap()).unwrap();
            assert_eq!(
                state.receive_held_frame(direction, &gap),
                Ok((ReceiveDisposition::Buffered, 0))
            );
            assert_eq!(state.direction(direction).reorder_bytes(), size);
            assert_eq!(
                state.receive_owned_held_frame(direction, gap),
                Ok((ReceiveDisposition::Duplicate, 0))
            );
            let mut changed = frame.clone();
            changed.payload[size - 1] ^= 1;
            let conflict = HeldFrame::decode(&changed.encode().unwrap()).unwrap();
            assert_eq!(
                state.receive_held_frame(direction, &conflict),
                Err(SequenceError::DuplicateConflict { sequence: 2 })
            );
            assert_eq!(state.direction(direction).received_bytes(), size as u64);
            state.receive_owned_frame(direction, data(1, 1)).unwrap();
            assert_eq!(state.take_next_ready(direction), Some(data(1, 1)));
            assert_eq!(state.take_next_ready(direction), Some(frame));
            assert_eq!(state.direction(direction).reorder_bytes(), 0);
            assert_eq!(state.direction(direction).ready_bytes(), 0);
            assert_eq!(
                state.receive_held_frame(direction, &conflict),
                Err(SequenceError::DuplicateConflict { sequence: 2 })
            );
            assert_eq!(
                state.receive_frame(direction, &data(3, 1)),
                Err(SequenceError::CreditExceeded {
                    limit: (size + 1) as u64,
                    attempted: (size + 2) as u64,
                })
            );
        }
    }

    #[test]
    fn prepared_large_data_reuses_digest_for_retained_and_omitted_paths() {
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let payload = vec![0x5a; PRECOMPUTE_FINGERPRINT_BYTES];
            let frame = Frame::data(EPOCH, GENERATION, 7, 1, 0, payload);
            let encoded = frame.encode().unwrap();
            let retained = HeldFrame::decode(&encoded).expect("valid DATA");
            let retained_ptr = retained.frame().payload.as_ptr();
            let mut state = StreamState::new(7, PRECOMPUTE_FINGERPRINT_BYTES as u64).unwrap();
            assert_eq!(
                state.receive_owned_held_frame(direction, retained),
                Ok((ReceiveDisposition::Accepted, 0))
            );
            let ready = state.take_next_ready(direction).expect("DATA is retained");
            assert_eq!(ready.payload.len(), PRECOMPUTE_FINGERPRINT_BYTES);
            assert_eq!(ready.payload.as_ptr(), retained_ptr);

            let mut omitted = HeldFrame::decode(&encoded).expect("valid DATA");
            omitted.omit_data().expect("valid DATA can be omitted");
            assert!(omitted.data_omitted());
            assert_eq!(omitted.frame().payload.capacity(), 0);
            let mut omitted_state =
                StreamState::new(7, PRECOMPUTE_FINGERPRINT_BYTES as u64).unwrap();
            assert_eq!(
                omitted_state.receive_owned_held_frame(direction, omitted),
                Ok((ReceiveDisposition::Accepted, 0))
            );
            assert_eq!(
                omitted_state.direction(direction).received_bytes(),
                PRECOMPUTE_FINGERPRINT_BYTES as u64
            );
            assert!(omitted_state.take_next_ready(direction).is_none());
            let mut changed = frame;
            changed.payload[0] ^= 1;
            assert_eq!(
                omitted_state.receive_frame(direction, &changed),
                Err(SequenceError::DuplicateConflict { sequence: 1 })
            );
        }
    }

    #[test]
    fn omitted_data_does_not_apply_until_classified_and_still_checks_wire_identity() {
        let mut state = StreamState::with_limits(7, 5, SequenceLimits::new(8, 128, 8, 2)).unwrap();
        let direction = Direction::ConnectorToRelay;
        state.receive_frame(direction, &data(1, 1)).unwrap();
        state.receive_frame(direction, &data(3, 3)).unwrap();
        let before = state.direction(direction).snapshot();
        let omit = |frame: Frame| {
            let mut held = HeldFrame::from(frame);
            held.omit_data().unwrap();
            held.omit_data().unwrap();
            assert!(held.data_omitted());
            assert_eq!(held.frame().payload.capacity(), 0);
            held
        };
        let frame = Frame::data(EPOCH, GENERATION, 7, 2, 0, vec![9, 8, 7]);
        let refused = omit(frame.clone());
        assert_eq!(
            state
                .receive_held_frame(direction, &omit(data(3, 3)))
                .unwrap(),
            (ReceiveDisposition::Duplicate, 0),
        );
        assert!(matches!(
            state.receive_held_frame(direction, &omit(data(3, 9))),
            Err(SequenceError::DuplicateConflict { .. })
        ));
        let mut bad_ack = frame.clone();
        bad_ack.ack = 1;
        assert!(matches!(
            state.receive_held_frame(direction, &omit(bad_ack)),
            Err(SequenceError::AcknowledgementBeyondSent { .. })
        ));
        let mut too_much = frame.clone();
        too_much.payload.push(1);
        assert!(matches!(
            state.receive_held_frame(direction, &omit(too_much)),
            Err(SequenceError::CreditExceeded { .. })
        ));
        assert!(!state.direction(direction).discarding_data());
        assert_eq!(state.direction(direction).snapshot(), before);
        assert_eq!(
            state.receive_held_frame(direction, &refused).unwrap(),
            (ReceiveDisposition::Accepted, 2),
        );
        assert_eq!(state.direction(direction).recv_contiguous(), 3);
        assert_eq!(state.direction(direction).received_bytes(), 5);
        assert_eq!(state.direction(direction).ready_bytes(), 0);
        assert_eq!(
            state.receive_frame(direction, &frame).unwrap(),
            ReceiveDisposition::Duplicate
        );
        assert!(matches!(
            state.receive_frame(direction, &data(2, 9)),
            Err(SequenceError::DuplicateConflict { .. })
        ));
    }

    #[test]
    fn omitted_gaps_still_use_bounded_metadata_and_keep_terminal_order() {
        let mut state = StreamState::with_limits(7, 4, SequenceLimits::new(8, 128, 1, 1)).unwrap();
        let direction = Direction::ConnectorToRelay;
        let mut malformed = HeldFrame::from(data(0, 1));
        assert!(malformed.omit_data().is_err());
        assert_eq!(malformed.frame().payload, [1]);
        let mut gap = HeldFrame::from(data(2, 2));
        gap.omit_data().unwrap();
        assert_eq!(
            state.receive_held_frame(direction, &gap).unwrap(),
            (ReceiveDisposition::Buffered, 0)
        );
        assert!(matches!(
            state.receive_frame(direction, &data(3, 3)),
            Err(SequenceError::ReorderBufferFull { .. })
        ));
        let mut reset = HeldFrame::from(Frame::reset(
            EPOCH,
            GENERATION,
            7,
            3,
            0,
            crate::reset_reason::CANCELLED,
        ));
        reset.omit_data().unwrap();
        assert!(!reset.data_omitted());
        assert_eq!(
            state.receive_held_frame(direction, &reset).unwrap(),
            (ReceiveDisposition::Buffered, 0)
        );
        assert!(state.ready_frames(direction).is_empty());
        state.receive_frame(direction, &data(1, 1)).unwrap();
        assert_eq!(state.ready_frames(direction), [reset.frame().clone()]);
        assert_eq!(state.direction(direction).received_bytes(), 2);
        assert_eq!(state.direction(direction).recv_contiguous(), 3);
    }

    #[test]
    fn abandoned_payload_uses_credit_without_using_buffer_capacity() {
        let mut state = StreamState::with_limits(7, 7, SequenceLimits::new(8, 128, 8, 1)).unwrap();
        let direction = Direction::ConnectorToRelay;
        state.receive_frame(direction, &data(1, 1)).unwrap();
        assert_eq!(state.abandon_receive_data(direction), 1);
        for sequence in [2, 4, 3] {
            let incoming = Frame::data(EPOCH, GENERATION, 7, sequence, 0, vec![1, 2]);
            state.receive_frame(direction, &incoming).unwrap();
            let receive = state.direction(direction);
            assert_eq!(receive.ready_bytes() + receive.reorder_bytes(), 0);
        }
        let receive = state.direction(direction);
        assert_eq!(
            (receive.recv_contiguous(), receive.received_bytes()),
            (4, 7)
        );
        assert_eq!(receive.reorder_len() + receive.ready_len(), 0);
        assert!(matches!(
            state.receive_frame(direction, &data(5, 3)),
            Err(SequenceError::CreditExceeded { .. })
        ));
    }

    #[test]
    fn abandoned_data_preserves_gap_identity_credit_and_ordered_terminals() {
        let mut state = StreamState::new(7, 5).expect("valid stream");
        let direction = Direction::ConnectorToRelay;
        for sequence in [1, 3] {
            state.receive_frame(direction, &data(sequence, 4)).unwrap();
        }
        let reset = Frame::reset(EPOCH, GENERATION, 7, 7, 0, crate::reset_reason::CANCELLED);
        state.receive_frame(direction, &reset).unwrap();
        assert_eq!(state.abandon_receive_data(direction), 2);
        assert_eq!(state.abandon_receive_data(direction), 0);
        let receive = state.direction(direction);
        assert!(receive.discarding_data());
        assert_eq!((receive.reorder_len(), receive.reorder_bytes()), (2, 2));
        assert_eq!((receive.ready_len(), receive.ready_bytes()), (0, 0));
        assert_eq!(
            (receive.recv_contiguous(), receive.delivered_contiguous()),
            (1, 0)
        );
        assert!(!state.direction(direction.opposite()).discarding_data());

        for sequence in [5, 2, 4] {
            state.receive_frame(direction, &data(sequence, 4)).unwrap();
            for prior in [1, 3, 5] {
                assert_eq!(
                    state.receive_frame(direction, &data(prior, 4)).unwrap(),
                    ReceiveDisposition::Duplicate
                );
                assert!(matches!(
                    state.receive_frame(direction, &data(prior, 7)),
                    Err(SequenceError::DuplicateConflict { .. })
                ));
            }
            assert_eq!(state.direction(direction).reorder_bytes(), 2);
            assert!(state.ready_frames(direction).is_empty());
        }
        let receive = state.direction(direction);
        assert_eq!((receive.received_bytes(), receive.receive_credit()), (5, 5));
        assert!(matches!(
            state.receive_frame(direction, &data(6, 4)),
            Err(SequenceError::CreditExceeded { .. })
        ));
        let fin = Frame::fin(EPOCH, GENERATION, 7, 6, 0);
        state.receive_frame(direction, &fin).unwrap();
        assert_eq!(state.ready_frames(direction), [fin, reset]);
        state.mark_delivered(direction, 7).unwrap();
        assert_eq!(state.direction(direction).ready_bytes(), 0);
        assert_eq!(state.direction(direction).recv_contiguous(), 7);
        assert!(matches!(
            state.receive_frame(direction, &data(8, 4)),
            Err(SequenceError::AfterTerminal { .. })
        ));
    }

    #[test]
    fn receive_holds_gaps_and_releases_contiguous_frames_in_order() {
        let mut state = StreamState::new(7, 8).expect("valid stream");
        assert_eq!(
            state
                .receive_frame(Direction::RelayToConnector, &data(2, 2))
                .expect("buffered gap"),
            ReceiveDisposition::Buffered
        );
        assert_eq!(
            state
                .direction(Direction::RelayToConnector)
                .recv_contiguous(),
            0
        );
        state
            .receive_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("first frame");
        assert_eq!(
            state
                .direction(Direction::RelayToConnector)
                .recv_contiguous(),
            2
        );
        let ready = state.ready_frames(Direction::RelayToConnector);
        assert_eq!(
            ready.iter().map(|frame| frame.sequence).collect::<Vec<_>>(),
            [1, 2]
        );
        state
            .mark_delivered(Direction::RelayToConnector, 2)
            .expect("deliver");
        assert!(state.ready_frames(Direction::RelayToConnector).is_empty());
        assert_eq!(
            state
                .receive_frame(Direction::RelayToConnector, &data(1, 1))
                .expect("duplicate"),
            ReceiveDisposition::Duplicate
        );
        assert!(matches!(
            state.receive_frame(Direction::RelayToConnector, &data(1, 9)),
            Err(SequenceError::DuplicateConflict { sequence: 1 })
        ));
    }

    #[test]
    fn compact_receive_history_matches_explicit_entries_across_wrap_and_expansion() {
        const LIMIT: usize = DirectionState::MAX_RETAINED_FINGERPRINTS;
        for change in [1, 3, 64, 128, 129, 194, 384] {
            for field in 0..3 {
                // The first DATA establishes the regular length and ACK offset.
                let expansion = if change == 1 && field != 2 { 2 } else { change };
                let mut history = RecentFrames::new();
                let mut reference = VecDeque::new();
                for sequence in 1..=change + 130 {
                    let mut frame = data(sequence, sequence as u8);
                    frame.ack = sequence - 1;
                    if sequence == change {
                        match field {
                            0 => frame.ack += 1,
                            1 => frame.payload.push(7),
                            _ => frame = Frame::fin(EPOCH, GENERATION, 7, sequence, frame.ack),
                        }
                    }
                    let recent = FrameFingerprint::of(&frame).recent;
                    history.push(sequence, recent);
                    if sequence == 97 {
                        history = history.clone();
                    }
                    reference.push_back(recent);
                    if reference.len() > LIMIT {
                        reference.pop_front();
                    }
                    match &history {
                        RecentFrames::Data { payload_hashes, .. } => {
                            assert!(sequence < expansion);
                            assert!(payload_hashes.capacity() <= LIMIT);
                        }
                        RecentFrames::Mixed(frames) => {
                            assert!(sequence >= expansion);
                            assert!(frames.capacity() <= LIMIT);
                        }
                    }
                    for (age, expected) in reference.iter().rev().enumerate() {
                        assert_eq!(
                            history.get(sequence, sequence - age as u64),
                            Some(*expected)
                        );
                    }
                    assert_eq!(
                        history.get(sequence, sequence - reference.len() as u64),
                        None
                    );
                }
            }
        }
    }

    #[test]
    fn recent_ack_words_stay_exact_across_promotion_and_wraparound() {
        assert_eq!(size_of::<RecentFrame>(), 24);
        let mut direction = DirectionState::new(
            u64::MAX,
            u64::MAX,
            SequenceLimits::default()
                .validate()
                .expect("default limits"),
        );
        let ack = |sequence| match sequence {
            128 | 129 | 256 => u64::MAX,
            130 | 385 => 1 << 32,
            _ => u64::from(u32::MAX),
        };
        for seq in 1..=512 {
            let mut f = data(seq, 1);
            f.ack = ack(seq);
            direction.recv_contiguous = seq;
            direction.retain_fingerprint(seq, FrameFingerprint::of(&f));
            assert_eq!(direction.upper_acks.is_some(), seq >= 128);
            for tested in [seq, seq.saturating_sub(127).max(1)] {
                f.sequence = tested;
                f.ack = ack(tested);
                assert_eq!(
                    direction.preflight_receive(&f, &FrameFingerprint::of(&f), false),
                    Ok(None)
                );
                for bit in [0, 31, 32, 63] {
                    f.ack = ack(tested) ^ (1 << bit);
                    assert_eq!(
                        direction.preflight_receive(&f, &FrameFingerprint::of(&f), false),
                        Err(SequenceError::DuplicateConflict { sequence: tested })
                    );
                }
            }
        }
    }

    #[test]
    fn evicting_a_fingerprint_only_ends_the_content_check() {
        let retained = DirectionState::MAX_RETAINED_FINGERPRINTS;
        assert_eq!(retained, 128);
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let mut state = StreamState::new(7, 129).unwrap();
            for seq in 1..=128 {
                state.receive_owned_frame(direction, data(seq, 1)).unwrap();
                state.mark_delivered(direction, seq).unwrap();
            }
            // The first payload has been delivered and released. Its
            // fingerprint still detects a different byte of the same length.
            assert_eq!(state.direction(direction).ready_bytes(), 0);
            assert_eq!(
                state.receive_frame(direction, &data(1, 2)),
                Err(SequenceError::DuplicateConflict { sequence: 1 })
            );
            state.receive_owned_frame(direction, data(129, 1)).unwrap();
            state.mark_delivered(direction, 129).unwrap();
            assert_eq!(state.direction(direction).fingerprints.len(), retained);
            assert_eq!(
                state.receive_frame(direction, &data(1, 2)),
                Ok(ReceiveDisposition::Duplicate)
            );
            assert_eq!(
                state.receive_frame(direction, &data(2, 2)),
                Err(SequenceError::DuplicateConflict { sequence: 2 })
            );
            assert_eq!(
                state.receive_frame(direction, &data(2, 1)),
                Ok(ReceiveDisposition::Duplicate)
            );
            assert_eq!(state.direction(direction).received_bytes(), 129);
            assert!(state.ready_iter(direction).next().is_none());
        }
    }

    #[test]
    fn credit_is_absolute_and_replay_does_not_charge_again() {
        let mut state = StreamState::with_limits(7, 8, SequenceLimits::new(8, 128, 8, 128))
            .expect("valid stream");
        state
            .send_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("one byte fits");
        assert_eq!(state.direction(Direction::RelayToConnector).sent_bytes(), 1);
        let replay = state
            .replay_frames(Direction::RelayToConnector, 1, 1, 4, 8)
            .expect("retained replay");
        assert_eq!(replay[0].generation, 8);
        assert_eq!(state.direction(Direction::RelayToConnector).sent_bytes(), 1);
        assert!(matches!(
            state.send_frame(Direction::RelayToConnector, &data(2, 2)),
            Ok(())
        ));
    }

    #[test]
    fn ack_is_monotonic_and_prunes_only_acknowledged_replay() {
        let mut state = StreamState::with_limits(7, 8, SequenceLimits::new(8, 128, 8, 128))
            .expect("valid stream");
        state
            .send_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("first");
        state
            .send_frame(Direction::RelayToConnector, &data(2, 2))
            .expect("second");
        state
            .apply_ack(Direction::RelayToConnector, 2)
            .expect("ack");
        state
            .apply_ack(Direction::RelayToConnector, 1)
            .expect("delayed ack");
        assert_eq!(state.direction(Direction::RelayToConnector).peer_acked(), 2);
        assert_eq!(state.direction(Direction::RelayToConnector).replay_len(), 0);
    }

    #[test]
    fn checked_limits_round_trip_and_terminal_evidence_tracks_both_cursors() {
        let limits = SequenceLimits::new(
            MAX_REPLAY_FRAMES,
            MAX_REPLAY_BYTES,
            MAX_REORDER_FRAMES,
            MAX_REORDER_BYTES,
        );
        let mut sender = StreamState::with_limits(7, 16, limits).expect("maximum limits");
        let mut receiver = sender.clone();
        let dir = Direction::RelayToConnector;
        assert_eq!(sender.direction(dir).limits(), limits);
        let oversized = SequenceLimits::new(usize::MAX, 0, 0, 0);
        assert!(matches!(
            StreamState::with_limits(7, 16, oversized),
            Err(SequenceError::LimitsExceeded {
                requested: usize::MAX,
                ..
            })
        ));
        for frame in [
            Frame::fin(EPOCH, GENERATION, 7, 1, 0),
            Frame::reset(EPOCH, GENERATION, 7, 2, 0, 9),
        ] {
            sender.send_frame(dir, &frame).expect("send terminal");
            receiver
                .receive_frame(dir, &frame)
                .expect("receive terminal");
            assert_eq!(
                sender.direction(dir).send_terminal_sequence(),
                Some(frame.sequence)
            );
            assert_eq!(
                receiver.direction(dir).receive_terminal_sequence(),
                Some(frame.sequence)
            );
            assert_eq!(sender.direction(dir).receive_terminal_sequence(), None);
            assert_eq!(receiver.direction(dir).send_terminal_sequence(), None);
        }
    }

    #[test]
    fn fin_then_one_reset_is_allowed_and_payload_after_terminal_is_not() {
        let mut state = StreamState::new(7, 16).expect("valid stream");
        state
            .send_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 1, 0),
            )
            .expect("FIN");
        state
            .send_frame(
                Direction::RelayToConnector,
                &Frame::reset(EPOCH, GENERATION, 7, 2, 0, 9),
            )
            .expect("reset after FIN");
        assert!(matches!(
            state.send_frame(Direction::RelayToConnector, &data(3, 3)),
            Err(SequenceError::AfterTerminal { .. })
        ));
        assert!(matches!(
            state.send_frame(
                Direction::RelayToConnector,
                &Frame::reset(EPOCH, GENERATION, 7, 3, 0, 9)
            ),
            Err(SequenceError::AfterTerminal { .. })
        ));
    }

    #[test]
    fn terminal_reserve_allows_fin_and_reset_when_data_bound_is_full() {
        let limits = SequenceLimits::new(1, 8, 1, 8);
        let mut sender = StreamState::with_limits(7, 8, limits).expect("valid stream");
        sender
            .send_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("bounded DATA");
        sender
            .send_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 2, 0),
            )
            .expect("reserved FIN");
        sender
            .send_frame(
                Direction::RelayToConnector,
                &Frame::reset(EPOCH, GENERATION, 7, 3, 0, 9),
            )
            .expect("reserved RESET");

        let mut receiver = StreamState::with_limits(7, 8, limits).expect("valid stream");
        receiver
            .receive_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("DATA");
        receiver
            .receive_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 2, 0),
            )
            .expect("FIN");
        receiver
            .receive_frame(
                Direction::RelayToConnector,
                &Frame::reset(EPOCH, GENERATION, 7, 3, 0, 9),
            )
            .expect("RESET");
        assert_eq!(
            receiver.direction(Direction::RelayToConnector).ready_len(),
            3
        );
    }

    #[test]
    fn negotiated_limits_cannot_remove_the_hard_bound() {
        let oversized = SequenceLimits::new(MAX_REPLAY_FRAMES + 1, 8, 1, 8);
        assert!(matches!(
            StreamState::with_limits(7, 8, oversized),
            Err(SequenceError::LimitsExceeded {
                field: "max_replay_frames",
                ..
            })
        ));
    }

    #[test]
    fn ack_and_window_update_apply_to_the_opposite_direction() {
        let mut state = StreamState::new(7, 1).expect("valid stream");
        state
            .send_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("initial data");

        let incoming = Frame::window_update(EPOCH, GENERATION, 7, 3);
        state
            .receive_frame(Direction::ConnectorToRelay, &incoming)
            .expect("window update");
        assert_eq!(
            state.direction(Direction::RelayToConnector).send_credit(),
            3
        );

        let incoming_ack = Frame::ack(EPOCH, GENERATION, 7, 1);
        state
            .receive_frame(Direction::ConnectorToRelay, &incoming_ack)
            .expect("ack");
        assert_eq!(state.direction(Direction::RelayToConnector).peer_acked(), 1);
    }

    #[test]
    fn delayed_lower_window_update_is_harmless() {
        let mut state = StreamState::new(7, 1).expect("valid stream");
        state
            .receive_frame(
                Direction::ConnectorToRelay,
                &Frame::window_update(EPOCH, GENERATION, 7, 3),
            )
            .expect("first update");
        state
            .receive_frame(
                Direction::ConnectorToRelay,
                &Frame::window_update(EPOCH, GENERATION, 7, 2),
            )
            .expect("delayed update");
        assert_eq!(
            state.direction(Direction::RelayToConnector).send_credit(),
            3
        );
    }

    #[test]
    fn fin_then_reset_can_arrive_with_a_gap_but_no_frame_can_follow_reset() {
        let mut state = StreamState::new(7, 16).expect("valid stream");
        assert_eq!(
            state
                .receive_frame(
                    Direction::RelayToConnector,
                    &Frame::reset(EPOCH, GENERATION, 7, 2, 0, 9),
                )
                .expect("buffer reset"),
            ReceiveDisposition::Buffered
        );
        state
            .receive_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 1, 0),
            )
            .expect("FIN promotes reset");
        assert_eq!(
            state
                .direction(Direction::RelayToConnector)
                .receive_terminal(),
            Some(Terminal::Reset(9))
        );
        assert!(matches!(
            state.receive_frame(Direction::RelayToConnector, &data(3, 3)),
            Err(SequenceError::AfterTerminal {
                terminal: Terminal::Reset(9),
                ..
            })
        ));

        let mut gapped = StreamState::new(7, 16).expect("valid stream");
        gapped
            .receive_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 1, 0),
            )
            .expect("FIN");
        assert!(matches!(
            gapped.receive_frame(
                Direction::RelayToConnector,
                &Frame::reset(EPOCH, GENERATION, 7, 3, 0, 9)
            ),
            Err(SequenceError::SequenceGap {
                expected: 2,
                actual: 3
            })
        ));
    }

    #[test]
    fn delivery_cursor_is_separate_from_transport_receipt() {
        let mut state = StreamState::new(7, 16).expect("valid stream");
        state
            .receive_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("receive");
        assert_eq!(
            state
                .direction(Direction::RelayToConnector)
                .delivered_contiguous(),
            0
        );
        state
            .mark_delivered(Direction::RelayToConnector, 1)
            .expect("deliver");
        assert_eq!(
            state
                .direction(Direction::RelayToConnector)
                .delivered_contiguous(),
            1
        );
    }

    #[test]
    fn bounded_replay_reports_missing_history() {
        let limits = SequenceLimits::new(1, 8, 8, 128);
        let mut state = StreamState::with_limits(7, 16, limits).expect("valid stream");
        state
            .send_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("first");
        assert!(matches!(
            state.send_frame(Direction::RelayToConnector, &data(2, 2)),
            Err(SequenceError::ReplayBufferFull { .. })
        ));
        assert!(matches!(
            state.retained_replay(Direction::RelayToConnector, 1, 2),
            Err(SequenceError::ReplayBeyondEmitted {
                requested: 2,
                last_emitted: 1
            })
        ));

        state.directions[Direction::RelayToConnector.index()]
            .replay
            .pop_front();
        assert!(matches!(
            state.retained_replay(Direction::RelayToConnector, 1, 1),
            Err(SequenceError::MissingHistory {
                from: 1,
                through: 1
            })
        ));
    }

    #[test]
    fn recovery_plan_replays_only_peer_missing_sequences() {
        let mut local = StreamState::with_limits(7, 16, SequenceLimits::new(8, 128, 8, 128))
            .expect("valid stream");
        local
            .send_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("first");
        local
            .send_frame(Direction::RelayToConnector, &data(2, 2))
            .expect("second");
        let mut peer = local.snapshot();
        peer.directions[Direction::RelayToConnector.index()].recv_contiguous = 1;
        peer.directions[Direction::RelayToConnector.index()].delivered_contiguous = 1;
        let plan = local.reconcile(&peer).expect("recovery plan");
        assert_eq!(plan.replay(Direction::RelayToConnector).len(), 1);
        assert_eq!(plan.replay(Direction::RelayToConnector)[0].sequence, 2);
        assert_eq!(
            plan.peer_missing(Direction::RelayToConnector)
                .expect("peer replay range"),
            SequenceRange::new(1, 2).expect("range")
        );
    }

    #[test]
    fn recovery_ranges_match_payload_plan_and_apply_ack_without_frames() {
        let mut local = StreamState::with_limits(7, 16, SequenceLimits::new(8, 128, 8, 128))
            .expect("valid stream");
        for sequence in 1..=3 {
            local
                .send_frame(
                    Direction::RelayToConnector,
                    &Frame::data(EPOCH, GENERATION, 7, sequence, 0, vec![sequence as u8; 3]),
                )
                .expect("retained frame");
        }
        let mut peer = local.snapshot();
        let remote = &mut peer.directions[Direction::RelayToConnector.index()];
        remote.recv_contiguous = 1;
        remote.delivered_contiguous = 1;

        let ranges = local.reconcile_ranges(&peer).expect("payload-free ranges");
        assert_eq!(ranges.stream_id(), 7);
        assert_eq!(
            ranges.replay(Direction::RelayToConnector),
            Some(SequenceRange::new(2, 3).expect("range"))
        );
        assert_eq!(
            ranges.peer_missing(Direction::RelayToConnector),
            Some(SequenceRange::new(1, 3).expect("peer range"))
        );

        let plan = local.reconcile(&peer).expect("frame plan");
        assert_eq!(
            plan.replay(Direction::RelayToConnector)
                .iter()
                .map(|frame| frame.sequence)
                .collect::<Vec<_>>(),
            [2, 3]
        );

        let applied = local
            .reconcile_ranges_and_apply(&peer)
            .expect("apply payload-free ranges");
        assert_eq!(applied, ranges);
        assert_eq!(local.direction(Direction::RelayToConnector).peer_acked(), 1);
    }

    #[test]
    fn recovery_ranges_reject_a_hole_in_retained_history() {
        let mut local = StreamState::with_limits(7, 16, SequenceLimits::new(8, 128, 8, 128))
            .expect("valid stream");
        for sequence in 1..=3 {
            local
                .send_frame(
                    Direction::RelayToConnector,
                    &Frame::data(EPOCH, GENERATION, 7, sequence, 0, vec![sequence as u8]),
                )
                .expect("retained frame");
        }
        let removed = local.directions[Direction::RelayToConnector.index()]
            .replay
            .remove(1)
            .expect("history entry");
        local.directions[Direction::RelayToConnector.index()].replay_bytes -=
            removed.payload.len() as u32;
        let mut peer = local.snapshot();
        peer.directions[Direction::RelayToConnector.index()].recv_contiguous = 0;
        peer.directions[Direction::RelayToConnector.index()].delivered_contiguous = 0;

        assert_eq!(
            local.reconcile_ranges(&peer),
            Err(SequenceError::MissingHistory {
                from: 2,
                through: 2
            })
        );
    }

    #[test]
    fn retained_range_reports_a_contiguous_multi_frame_hole() {
        let mut local = StreamState::new(7, 16).expect("valid stream");
        for sequence in 1..=4 {
            local
                .send_frame(Direction::RelayToConnector, &data(sequence, sequence as u8))
                .expect("retained frame");
        }
        let direction = Direction::RelayToConnector.index();
        for sequence in [2, 3] {
            let removed = local.directions[direction]
                .replay
                .remove(1)
                .expect("history entry");
            assert_eq!(removed.sequence, sequence);
            local.directions[direction].replay_bytes -= removed.payload.len() as u32;
        }

        assert_eq!(
            local.retained_replay(Direction::RelayToConnector, 1, 4),
            Err(SequenceError::MissingHistory {
                from: 2,
                through: 3
            })
        );
        let mut peer = local.snapshot();
        peer.directions[direction].recv_contiguous = 0;
        peer.directions[direction].delivered_contiguous = 0;
        assert_eq!(
            local.reconcile_ranges(&peer),
            Err(SequenceError::MissingHistory {
                from: 2,
                through: 3
            })
        );
    }

    #[test]
    fn recovery_ranges_report_peer_missing_and_validate_terminal_state() {
        let local = StreamState::new(7, 16).expect("valid stream");
        let mut peer = local.clone();
        peer.send_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("peer first");
        peer.send_frame(Direction::RelayToConnector, &data(2, 2))
            .expect("peer second");
        let peer_snapshot = peer.snapshot();
        let ranges = local
            .reconcile_ranges(&peer_snapshot)
            .expect("peer missing range");
        assert_eq!(
            ranges.peer_missing(Direction::RelayToConnector),
            Some(SequenceRange::new(1, 2).expect("range"))
        );

        let mut sender = StreamState::new(7, 16).expect("valid stream");
        sender
            .send_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 1, 0),
            )
            .expect("FIN");
        let mut behind = sender.snapshot();
        let receive = &mut behind.directions[Direction::RelayToConnector.index()];
        receive.recv_contiguous = 0;
        receive.delivered_contiguous = 0;
        receive.receive_terminal = None;
        receive.receive_terminal_sequence = None;
        assert_eq!(
            sender
                .reconcile_ranges(&behind)
                .expect("terminal replay")
                .replay(Direction::RelayToConnector),
            Some(SequenceRange::new(1, 1).expect("terminal range"))
        );
    }

    #[test]
    fn recovery_ranges_reject_invalid_pairs_and_retained_frame_handles_ack_prune() {
        let mut state = StreamState::new(7, 16).expect("valid stream");
        state
            .send_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("first");
        state
            .send_frame(Direction::RelayToConnector, &data(2, 2))
            .expect("second");
        state
            .apply_ack(Direction::RelayToConnector, 1)
            .expect("ack first");
        assert_eq!(
            state
                .direction(Direction::RelayToConnector)
                .retained_frame(1)
                .expect("acknowledged frame"),
            None
        );
        assert_eq!(
            state
                .direction(Direction::RelayToConnector)
                .retained_frame(2)
                .expect("retained frame")
                .map(|frame| frame.sequence),
            Some(2)
        );
        assert_eq!(
            state
                .direction(Direction::RelayToConnector)
                .retained_frame(0),
            Err(SequenceError::InvalidReplayRange {
                from: 0,
                through: 0
            })
        );
        assert_eq!(
            state
                .direction(Direction::RelayToConnector)
                .retained_frame(3),
            Err(SequenceError::ReplayBeyondEmitted {
                requested: 3,
                last_emitted: 2
            })
        );

        let mut invalid = state.snapshot();
        invalid.directions[Direction::RelayToConnector.index()].replay_floor = None;
        assert!(matches!(
            state.reconcile_ranges(&invalid),
            Err(SequenceError::InvalidRecoverySnapshot {
                direction: Direction::RelayToConnector,
                field: "replay_floor"
            })
        ));
    }

    /// M4-50 review follow-up: a WINDOW_UPDATE the peer issued after its
    /// recovery snapshot can overtake the snapshot (data socket versus
    /// control), so this side holds more send credit than the snapshot
    /// advertises. That is a stale snapshot, not a conflict; before this it
    /// failed the recovery as `RecoveryCreditConflict`
    /// (`RECOVERY_READY_CONFLICT` on the relay).
    #[test]
    fn recovery_tolerates_a_peer_snapshot_overtaken_by_its_own_credit_update() {
        let mut local = StreamState::new(7, 16).expect("valid stream");
        let stale = local.snapshot();
        local
            .apply_window_update(Direction::RelayToConnector, 32)
            .expect("the peer's later update");
        assert!(
            local.reconcile(&stale).is_ok(),
            "credit the peer granted after its snapshot is not a conflict"
        );
        // The forbidden direction is still refused: a peer claiming send
        // credit this side never granted.
        let mut greedy = local.snapshot();
        greedy.directions[Direction::RelayToConnector.index()].send_credit = 64;
        assert!(matches!(
            local.reconcile(&greedy),
            Err(SequenceError::RecoveryCreditConflict { .. })
        ));
    }

    #[test]
    fn recovery_rejects_peer_progress_below_observed_ack() {
        let mut local = StreamState::new(7, 16).expect("valid stream");
        local
            .send_frame(Direction::RelayToConnector, &data(1, 1))
            .expect("first");
        local
            .apply_ack(Direction::RelayToConnector, 1)
            .expect("ack");
        let mut peer = local.snapshot();
        peer.directions[Direction::RelayToConnector.index()].recv_contiguous = 0;
        assert!(matches!(
            local.reconcile(&peer),
            Err(SequenceError::RecoveryAckRegression { .. })
        ));
    }

    #[test]
    fn recovery_allows_missing_fin_to_be_replayed_but_rejects_lost_terminal_history() {
        let mut sender = StreamState::new(7, 16).expect("valid stream");
        sender
            .send_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 1, 0),
            )
            .expect("FIN");
        let mut peer = sender.snapshot();
        peer.directions[Direction::RelayToConnector.index()].recv_contiguous = 0;
        peer.directions[Direction::RelayToConnector.index()].delivered_contiguous = 0;
        peer.directions[Direction::RelayToConnector.index()].receive_terminal = None;
        peer.directions[Direction::RelayToConnector.index()].receive_terminal_sequence = None;
        let plan = sender.reconcile(&peer).expect("missing FIN is replayable");
        assert_eq!(
            plan.replay(Direction::RelayToConnector)[0].kind,
            FrameKind::Fin
        );

        let mut receiver = StreamState::new(7, 16).expect("valid stream");
        receiver
            .receive_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 1, 0),
            )
            .expect("received FIN");
        receiver
            .send_frame(Direction::RelayToConnector, &data(1, 8))
            .expect("local emitted sequence");
        let mut lost = receiver.snapshot();
        lost.directions[Direction::RelayToConnector.index()].last_emitted = 1;
        lost.directions[Direction::RelayToConnector.index()].replay_floor = Some(1);
        lost.directions[Direction::RelayToConnector.index()].send_terminal = None;
        lost.directions[Direction::RelayToConnector.index()].send_terminal_sequence = None;
        assert!(matches!(
            receiver.reconcile(&lost),
            Err(SequenceError::TerminalConflict {
                direction: Direction::RelayToConnector,
                ..
            })
        ));
    }

    #[test]
    fn recovery_rejects_invalid_terminal_and_replay_floor_evidence() {
        let state = StreamState::new(7, 16).expect("valid stream");
        let mut peer = state.snapshot();
        peer.directions[Direction::RelayToConnector.index()].send_terminal = Some(Terminal::Fin);
        assert!(matches!(
            state.reconcile(&peer),
            Err(SequenceError::InvalidRecoverySnapshot {
                field: "send_terminal",
                ..
            })
        ));
        let mut peer = state.snapshot();
        peer.directions[Direction::RelayToConnector.index()].last_emitted = 1;
        peer.directions[Direction::RelayToConnector.index()].replay_floor = None;
        assert!(matches!(
            state.reconcile(&peer),
            Err(SequenceError::InvalidRecoverySnapshot {
                field: "replay_floor",
                ..
            })
        ));
    }

    #[test]
    fn recovery_rejects_terminal_evidence_behind_send_or_receive_cursor() {
        let state = StreamState::new(7, 16).expect("valid stream");

        let mut send_behind = state.snapshot();
        let send = &mut send_behind.directions[Direction::RelayToConnector.index()];
        send.last_emitted = 2;
        send.send_terminal = Some(Terminal::Fin);
        send.send_terminal_sequence = Some(1);
        send.replay_floor = Some(1);
        assert!(matches!(
            state.reconcile(&send_behind),
            Err(SequenceError::InvalidRecoverySnapshot {
                field: "send_terminal",
                ..
            })
        ));

        let mut receive_behind = state.snapshot();
        let receive = &mut receive_behind.directions[Direction::RelayToConnector.index()];
        receive.recv_contiguous = 2;
        receive.receive_terminal = Some(Terminal::Fin);
        receive.receive_terminal_sequence = Some(1);
        assert!(matches!(
            state.reconcile(&receive_behind),
            Err(SequenceError::InvalidRecoverySnapshot {
                field: "receive_terminal",
                ..
            })
        ));
    }

    #[test]
    fn recovery_accepts_latest_reset_after_fin_terminal_evidence() {
        let mut sender = StreamState::new(7, 16).expect("valid stream");
        sender
            .send_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 1, 0),
            )
            .expect("FIN");
        sender
            .send_frame(
                Direction::RelayToConnector,
                &Frame::reset(EPOCH, GENERATION, 7, 2, 0, 9),
            )
            .expect("RESET after FIN");

        let mut peer = sender.snapshot();
        let receive = &mut peer.directions[Direction::RelayToConnector.index()];
        receive.recv_contiguous = 2;
        receive.receive_terminal = Some(Terminal::Reset(9));
        receive.receive_terminal_sequence = Some(2);
        assert!(sender.reconcile(&peer).is_ok());
    }

    #[test]
    fn recovery_requires_terminal_evidence_at_the_receiver_cursor() {
        let mut sender = StreamState::new(7, 16).expect("valid stream");
        sender
            .send_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 1, 0),
            )
            .expect("FIN");

        let mut behind = sender.snapshot();
        let behind_receive = &mut behind.directions[Direction::RelayToConnector.index()];
        behind_receive.recv_contiguous = 0;
        behind_receive.delivered_contiguous = 0;
        behind_receive.receive_terminal = None;
        behind_receive.receive_terminal_sequence = None;
        assert!(sender.reconcile(&behind).is_ok());

        let mut equal = sender.snapshot();
        let equal_receive = &mut equal.directions[Direction::RelayToConnector.index()];
        equal_receive.recv_contiguous = 1;
        equal_receive.delivered_contiguous = 1;
        equal_receive.receive_terminal = None;
        equal_receive.receive_terminal_sequence = None;
        assert!(matches!(
            sender.reconcile(&equal),
            Err(SequenceError::TerminalConflict {
                direction: Direction::RelayToConnector,
                ..
            })
        ));

        let mut receiver = StreamState::new(7, 16).expect("valid stream");
        receiver
            .receive_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 1, 0),
            )
            .expect("received FIN");
        let receiver_state = &mut receiver.directions[Direction::RelayToConnector.index()];
        receiver_state.receive_terminal = None;
        assert!(matches!(
            receiver.reconcile(&sender.snapshot()),
            Err(SequenceError::TerminalConflict {
                direction: Direction::RelayToConnector,
                ..
            })
        ));

        let receiver_behind = StreamState::new(7, 16).expect("valid stream");
        assert!(receiver_behind.reconcile(&sender.snapshot()).is_ok());
    }

    #[test]
    fn recovery_accepts_fin_cursor_before_reset_cursor() {
        let mut sender = StreamState::new(7, 16).expect("valid stream");
        sender
            .send_frame(
                Direction::RelayToConnector,
                &Frame::fin(EPOCH, GENERATION, 7, 1, 0),
            )
            .expect("FIN");
        sender
            .send_frame(
                Direction::RelayToConnector,
                &Frame::reset(EPOCH, GENERATION, 7, 2, 0, 9),
            )
            .expect("RESET after FIN");

        let mut after_fin = sender.snapshot();
        let receive = &mut after_fin.directions[Direction::RelayToConnector.index()];
        receive.recv_contiguous = 1;
        receive.delivered_contiguous = 1;
        receive.receive_terminal = Some(Terminal::Fin);
        receive.receive_terminal_sequence = Some(1);
        assert!(sender.reconcile(&after_fin).is_ok());

        let mut after_reset = sender.snapshot();
        let receive = &mut after_reset.directions[Direction::RelayToConnector.index()];
        receive.recv_contiguous = 2;
        receive.delivered_contiguous = 2;
        receive.receive_terminal = Some(Terminal::Reset(9));
        receive.receive_terminal_sequence = Some(2);
        assert!(sender.reconcile(&after_reset).is_ok());
    }

    #[test]
    fn generated_schedules_preserve_order_once_delivery_and_direction_bounds() {
        const SEEDS: [u64; 8] = [
            0x0123_4567_89ab_cdef,
            0x1020_3040_5060_7080,
            0xdead_beef_cafe_babe,
            0x3141_5926_5358_9793,
            0x2718_2818_2845_9045,
            0xa5a5_5a5a_33cc_cc33,
            0x0f0e_0d0c_0b0a_0908,
            0xfedc_ba98_7654_3210,
        ];
        const STREAMS_PER_SCHEDULE: usize = 4;
        let limits = SequenceLimits::new(16, 512, 16, 512);

        for (schedule_index, seed) in SEEDS.into_iter().enumerate() {
            let mut rng = ScheduleRng::new(seed);
            let mut senders = Vec::with_capacity(STREAMS_PER_SCHEDULE);
            let mut receivers = Vec::with_capacity(STREAMS_PER_SCHEDULE);
            let mut expected: Vec<[Vec<Frame>; 2]> = Vec::with_capacity(STREAMS_PER_SCHEDULE);
            let mut events: Vec<(usize, Direction, Frame)> = Vec::new();

            for stream_index in 0..STREAMS_PER_SCHEDULE {
                let stream_id = 10_000 + schedule_index as u64 * 100 + stream_index as u64;
                let mut sender = StreamState::with_limits(stream_id, 4 * 1024, limits)
                    .expect("generated sender limits");
                let receiver = StreamState::with_limits(stream_id, 4 * 1024, limits)
                    .expect("generated receiver limits");
                let mut expected_directions: [Vec<Frame>; 2] = [Vec::new(), Vec::new()];

                for (direction_index, direction) in
                    [Direction::RelayToConnector, Direction::ConnectorToRelay]
                        .into_iter()
                        .enumerate()
                {
                    let data_count =
                        2 + ((schedule_index + stream_index * 3 + direction_index) % 5) as u64;
                    let epoch = 100 + schedule_index as u64;
                    let generation = 10 + stream_index as u64 * 2 + direction_index as u64;
                    let include_reset = (schedule_index + stream_index + direction_index) % 2 == 0;
                    let mut frames = Vec::new();

                    for sequence in 1..=data_count {
                        let payload_len = 1 + (rng.next_u64() % 8) as usize;
                        let mut payload = Vec::with_capacity(payload_len);
                        for offset in 0..payload_len {
                            payload.push(
                                (rng.next_u64() as u8)
                                    .wrapping_add(stream_index as u8)
                                    .wrapping_add(direction_index as u8)
                                    .wrapping_add(offset as u8),
                            );
                        }
                        let frame = Frame::data(epoch, generation, stream_id, sequence, 0, payload);
                        sender
                            .send_frame(direction, &frame)
                            .expect("generated DATA sequence");
                        frames.push(frame);
                    }

                    let fin_sequence = data_count + 1;
                    let fin = Frame::fin(epoch, generation, stream_id, fin_sequence, 0);
                    sender
                        .send_frame(direction, &fin)
                        .expect("generated FIN sequence");
                    frames.push(fin);
                    if include_reset {
                        let reset =
                            Frame::reset(epoch, generation, stream_id, fin_sequence + 1, 0, 9);
                        sender
                            .send_frame(direction, &reset)
                            .expect("generated RESET sequence");
                        frames.push(reset);
                    }

                    for frame in &frames {
                        events.push((stream_index, direction, frame.clone()));
                        if frame.sequence == 1
                            || matches!(frame.kind, FrameKind::Fin | FrameKind::Reset)
                            || (frame.kind == FrameKind::Data && (rng.next_u64() & 3) == 0)
                        {
                            events.push((stream_index, direction, frame.clone()));
                        }
                    }
                    expected_directions[direction.index()] = frames;
                }

                senders.push(sender);
                receivers.push(receiver);
                expected.push(expected_directions);
            }

            rng.shuffle(&mut events);
            for stream_index in 0..STREAMS_PER_SCHEDULE {
                for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
                    let first_gap = events
                        .iter()
                        .position(|(index, candidate, frame)| {
                            *index == stream_index && *candidate == direction && frame.sequence > 1
                        })
                        .expect("generated direction has a gap frame");
                    let first_sequence = events
                        .iter()
                        .position(|(index, candidate, frame)| {
                            *index == stream_index && *candidate == direction && frame.sequence == 1
                        })
                        .expect("generated direction has sequence one");
                    if first_gap > first_sequence {
                        events.swap(first_gap, first_sequence);
                    }
                }
            }

            let mut buffered = 0usize;
            let mut duplicates = 0usize;
            for (stream_index, direction, frame) in events {
                let disposition = receivers[stream_index]
                    .receive_frame(direction, &frame)
                    .expect("generated schedule remains within bounds");
                match disposition {
                    ReceiveDisposition::Accepted => {}
                    ReceiveDisposition::Buffered => buffered += 1,
                    ReceiveDisposition::Duplicate => duplicates += 1,
                }
                let state = receivers[stream_index].direction(direction);
                assert!(
                    state.reorder_len().saturating_add(state.ready_len())
                        <= limits.max_reorder_frames.saturating_add(2),
                    "reorder frame bound exceeded for seed {seed:#x}"
                );
                assert!(
                    state.reorder_bytes().saturating_add(state.ready_bytes())
                        <= limits.max_reorder_bytes.saturating_add(2),
                    "reorder byte bound exceeded for seed {seed:#x}"
                );
            }
            assert!(buffered > 0, "seed {seed:#x} did not exercise a gap");
            assert!(duplicates > 0, "seed {seed:#x} did not exercise duplicates");

            for stream_index in 0..STREAMS_PER_SCHEDULE {
                assert_eq!(
                    senders[stream_index].stream_id(),
                    receivers[stream_index].stream_id()
                );
                for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
                    let direction_index = direction.index();
                    let expected_frames = &expected[stream_index][direction_index];
                    let expected_last = expected_frames
                        .last()
                        .expect("generated direction has a terminal")
                        .sequence;
                    let sender_state = senders[stream_index].direction(direction);
                    assert_eq!(sender_state.last_emitted(), expected_last);
                    assert_eq!(sender_state.peer_acked(), 0);
                    assert!(
                        sender_state.replay_len() <= limits.max_replay_frames.saturating_add(2)
                    );
                    assert!(
                        sender_state.replay_bytes() <= limits.max_replay_bytes.saturating_add(2)
                    );

                    let receiver_state = receivers[stream_index].direction(direction);
                    assert_eq!(receiver_state.recv_contiguous(), expected_last);
                    assert_eq!(receiver_state.delivered_contiguous(), 0);
                    let ready = receivers[stream_index].ready_frames(direction);
                    assert_eq!(ready.as_slice(), expected_frames.as_slice());
                    receivers[stream_index]
                        .mark_delivered(direction, expected_last)
                        .expect("ordered frames deliver once");
                    assert!(receivers[stream_index].ready_frames(direction).is_empty());
                    receivers[stream_index]
                        .mark_delivered(direction, expected_last)
                        .expect("delivery cursor is idempotent");
                    assert_eq!(
                        receivers[stream_index]
                            .direction(direction)
                            .delivered_contiguous(),
                        expected_last
                    );
                }
            }
        }
    }

    #[test]
    fn direction_index_maps_both_directions_deterministically() {
        const INDICES: [usize; 2] = [
            Direction::RelayToConnector.index(),
            Direction::ConnectorToRelay.index(),
        ];
        assert_eq!(INDICES, [0, 1]);
        assert_eq!(Direction::RelayToConnector.index(), 0);
        assert_eq!(Direction::ConnectorToRelay.index(), 1);
    }
}
