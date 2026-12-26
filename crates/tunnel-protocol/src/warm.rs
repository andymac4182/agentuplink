//! Filler that opens up a new data socket before real traffic moves to it.
//!
//! A new TCP connection starts slowly. During a rotation both sides may send
//! rounds of filler on the candidate socket, so that it is already fast when
//! the old socket's traffic arrives. The owner allows this with
//! [`RotateWarm`](crate::rotation_control::RotateWarm), and only where
//! [`ROTATE_WARM_CANDIDATE_FEATURE`](crate::rotation_control::ROTATE_WARM_CANDIDATE_FEATURE)
//! was negotiated.
//!
//! Filler has its own codec, not a new [`FrameKind`](crate::frame::FrameKind):
//! it can never become stream data, and a peer that does not expect it rejects
//! it as a malformed frame.
//!
//! This module does no I/O and reads no clock. The task that reads the socket
//! owns a [`WarmReceiver`]. The task that writes it owns a [`WarmSender`].
//! They may be the same task. The only link between them is [`WarmProgress`],
//! a small `Copy` value of running totals, so a `watch` channel can carry it
//! and a missed intermediate value does no harm.

use core::fmt;
use std::sync::OnceLock;
use std::time::Duration;

/// The first four bytes of every filler message.
pub const WARM_MAGIC: [u8; 4] = *b"ATWF";
/// The filler codec version.
pub const WARM_VERSION: u8 = 1;
/// The header size. ACK and DONE are exactly this long.
pub const WARM_HEADER_LEN: usize = 32;
/// The smallest whole FILL message: a header and one byte.
pub const MIN_WARM_FILL_LEN: usize = WARM_HEADER_LEN + 1;
/// The largest whole FILL message.
pub const MAX_WARM_FILL_LEN: usize = 16 * 1024;
/// The first round. It is meant to fit a 10-segment initial window.
pub const WARM_FIRST_ROUND: u64 = 12 * 1024;
/// The smallest round a receiver accepts, so ACKs cannot be farmed.
pub const MIN_WARM_ROUND: u64 = 4 * 1024;
/// The largest round, sent or accepted.
pub const MAX_WARM_ROUND: u64 = 4 * 1024 * 1024;
/// The most FILL bytes in one direction of one attempt, sent or accepted.
pub const MAX_WARM_ATTEMPT_BYTES: u64 = 16 * 1024 * 1024;
/// The longest that one filler write may take. The caller enforces it, and
/// drops the socket when it expires.
pub const WARM_WRITE_LIMIT: Duration = Duration::from_secs(2);

/// About what a new connection can send in its first round trip.
const COLD_WINDOW: u64 = 14 * 1024;
/// A cold ramp shorter than this is not worth avoiding.
const SHORT_RAMP_MS: u64 = 200;
/// How much later than 1.5 x the best round a round may be.
const SLOW_ROUND_MARGIN_MS: u64 = 20;
const BLOCK_LEN: usize = 64 * 1024;

/// What a filler message is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum WarmKind {
    /// Filler. `total` is the sender's FILL byte count at the end of this
    /// round, headers included, so it is the same in the whole round.
    Fill = 1,
    /// A whole round arrived. `total` is that round's `total`.
    Ack = 2,
    /// The sender's ramp has finished. `total` is all its FILL bytes.
    Done = 3,
}

/// The fixed big-endian header of a filler message.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 4 | magic `ATWF` |
/// | 4 | 1 | version |
/// | 5 | 1 | kind |
/// | 6 | 2 | reserved, 0 |
/// | 8 | 8 | epoch |
/// | 16 | 8 | generation |
/// | 24 | 8 | total |
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WarmHeader {
    pub kind: WarmKind,
    pub epoch: u64,
    pub generation: u64,
    pub total: u64,
}

impl WarmHeader {
    /// Encode the header. This is a whole ACK or DONE message.
    #[must_use]
    pub fn encode(&self) -> [u8; WARM_HEADER_LEN] {
        let mut bytes = [0; WARM_HEADER_LEN];
        bytes[0..4].copy_from_slice(&WARM_MAGIC);
        bytes[4] = WARM_VERSION;
        bytes[5] = self.kind as u8;
        bytes[8..16].copy_from_slice(&self.epoch.to_be_bytes());
        bytes[16..24].copy_from_slice(&self.generation.to_be_bytes());
        bytes[24..32].copy_from_slice(&self.total.to_be_bytes());
        bytes
    }

    /// Decode the header of one whole message and check the message length
    /// for its kind. The totals are the receiver's to check.
    pub fn decode(message: &[u8]) -> Result<Self, WarmError> {
        if !is_warm_message(message) {
            return Err(WarmError::Magic);
        }
        let Some((header, _)) = message.split_first_chunk::<WARM_HEADER_LEN>() else {
            return Err(WarmError::Length(message.len()));
        };
        if header[4] != WARM_VERSION {
            return Err(WarmError::Version(header[4]));
        }
        let kind = match header[5] {
            1 => WarmKind::Fill,
            2 => WarmKind::Ack,
            3 => WarmKind::Done,
            other => return Err(WarmError::Kind(other)),
        };
        if header[6..8] != [0, 0] {
            return Err(WarmError::Reserved);
        }
        let length_ok = match kind {
            WarmKind::Fill => (MIN_WARM_FILL_LEN..=MAX_WARM_FILL_LEN).contains(&message.len()),
            WarmKind::Ack | WarmKind::Done => message.len() == WARM_HEADER_LEN,
        };
        if !length_ok {
            return Err(WarmError::Length(message.len()));
        }
        let field = |start: usize| {
            header[start..start + 8]
                .iter()
                .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte))
        };
        Ok(Self {
            kind,
            epoch: field(8),
            generation: field(16),
            total: field(24),
        })
    }
}

/// Whether a binary message claims to be filler. It may still be invalid.
#[must_use]
pub fn is_warm_message(message: &[u8]) -> bool {
    message.starts_with(&WARM_MAGIC)
}

/// Why a filler message, or a step of the sender, was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WarmError {
    Magic,
    Version(u8),
    Kind(u8),
    Reserved,
    /// The whole message has the wrong length for its kind.
    Length(usize),
    /// The epoch or generation is not this socket's.
    Carrier,
    /// A FILL whose total is not the open round's.
    RoundTotal,
    /// A new round that is too small or too large.
    RoundSize(u64),
    /// A FILL that runs past the end of its round.
    RoundOverrun,
    /// More filler than one attempt may carry.
    AttemptBytes(u64),
    /// FILL or DONE after DONE.
    AfterDone,
    /// DONE in the middle of a round, before any, or with the wrong total.
    DoneTotal,
    /// An ACK for something other than the round that is waiting for one.
    UnexpectedAck(u64),
    /// The sender was told about a write it did not ask for.
    UnexpectedWrite,
}

impl fmt::Display for WarmError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Magic => write!(formatter, "not a filler message"),
            Self::Version(version) => write!(formatter, "unknown filler version {version}"),
            Self::Kind(kind) => write!(formatter, "unknown filler kind {kind}"),
            Self::Reserved => write!(formatter, "filler reserved bytes are not zero"),
            Self::Length(length) => write!(formatter, "invalid filler length {length}"),
            Self::Carrier => write!(formatter, "filler is for another connection"),
            Self::RoundTotal => write!(formatter, "filler does not match its round"),
            Self::RoundSize(size) => write!(formatter, "invalid filler round of {size} bytes"),
            Self::RoundOverrun => write!(formatter, "filler runs past its round"),
            Self::AttemptBytes(total) => write!(formatter, "too much filler: {total} bytes"),
            Self::AfterDone => write!(formatter, "filler after the ramp finished"),
            Self::DoneTotal => write!(formatter, "filler DONE does not match what arrived"),
            Self::UnexpectedAck(total) => write!(formatter, "unexpected filler ACK of {total}"),
            Self::UnexpectedWrite => write!(formatter, "unexpected filler write"),
        }
    }
}

impl std::error::Error for WarmError {}

/// What the reader has learned, as running totals. A later value always
/// includes an earlier one.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WarmProgress {
    /// At least one valid FILL has arrived.
    pub filling: bool,
    /// The end of the last whole round that arrived. It is to be ACKed.
    pub ack_due: u64,
    /// The newest total the peer has ACKed.
    pub peer_acked: u64,
    /// The peer's DONE has arrived.
    pub peer_done: bool,
}

/// What [`WarmReceiver::receive`] made of a message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WarmRead {
    /// Not filler. Decode it as a normal frame.
    NotWarm,
    /// Filler in the middle of a round. Drop it, there is nothing to do.
    Dropped,
    /// Filler the sender must hear about. Drop the message, and give this to
    /// [`WarmSender::observe`].
    Progress(WarmProgress),
}

/// The reading half, for one candidate socket. Keep it for as long as the
/// socket lives: late filler can still arrive after the commit.
#[derive(Clone, Debug)]
pub struct WarmReceiver {
    epoch: u64,
    generation: u64,
    received: u64,
    round_end: u64,
    progress: WarmProgress,
}

impl WarmReceiver {
    #[must_use]
    pub const fn new(epoch: u64, generation: u64) -> Self {
        Self {
            epoch,
            generation,
            received: 0,
            round_end: 0,
            progress: WarmProgress {
                filling: false,
                ack_due: 0,
                peer_acked: 0,
                peer_done: false,
            },
        }
    }

    /// Take one whole binary message, before the normal frame decode.
    ///
    /// On an error nothing has changed. Treat the message as a malformed
    /// frame; the normal decoder refuses the same bytes.
    pub fn receive(&mut self, message: &[u8]) -> Result<WarmRead, WarmError> {
        if !is_warm_message(message) {
            return Ok(WarmRead::NotWarm);
        }
        let header = WarmHeader::decode(message)?;
        if header.epoch != self.epoch || header.generation != self.generation {
            return Err(WarmError::Carrier);
        }
        match header.kind {
            WarmKind::Fill => self.fill(header.total, message.len() as u64),
            WarmKind::Ack => {
                // The sender knows which total is right. This stops repeats,
                // which running totals would hide from it, and bounds the
                // number of ACKs: no round of ours is under the first size.
                let step = header.total.saturating_sub(self.progress.peer_acked);
                if step < WARM_FIRST_ROUND || header.total > MAX_WARM_ATTEMPT_BYTES {
                    return Err(WarmError::UnexpectedAck(header.total));
                }
                self.progress.peer_acked = header.total;
                Ok(WarmRead::Progress(self.progress))
            }
            WarmKind::Done => {
                if self.progress.peer_done {
                    return Err(WarmError::AfterDone);
                }
                if self.received == 0
                    || self.received != self.round_end
                    || header.total != self.received
                {
                    return Err(WarmError::DoneTotal);
                }
                self.progress.peer_done = true;
                Ok(WarmRead::Progress(self.progress))
            }
        }
    }

    fn fill(&mut self, total: u64, length: u64) -> Result<WarmRead, WarmError> {
        if self.progress.peer_done {
            return Err(WarmError::AfterDone);
        }
        if self.received == self.round_end {
            let size = total
                .checked_sub(self.received)
                .ok_or(WarmError::RoundTotal)?;
            if !(MIN_WARM_ROUND..=MAX_WARM_ROUND).contains(&size) {
                return Err(WarmError::RoundSize(size));
            }
            if total > MAX_WARM_ATTEMPT_BYTES {
                return Err(WarmError::AttemptBytes(total));
            }
        } else if total != self.round_end {
            return Err(WarmError::RoundTotal);
        }
        // Both are at most the attempt limit plus one message.
        let received = self.received + length;
        if received > total {
            return Err(WarmError::RoundOverrun);
        }
        self.received = received;
        self.round_end = total;
        let first = !self.progress.filling;
        self.progress.filling = true;
        if received == total {
            self.progress.ack_due = total;
        }
        if first || received == total {
            Ok(WarmRead::Progress(self.progress))
        } else {
            Ok(WarmRead::Dropped)
        }
    }

    /// FILL bytes received so far, headers included.
    #[must_use]
    pub const fn received_bytes(&self) -> u64 {
        self.received
    }

    /// The current totals, as last returned in [`WarmRead::Progress`].
    #[must_use]
    pub const fn progress(&self) -> WarmProgress {
        self.progress
    }
}

/// Why a ramp finished by itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WarmFinish {
    /// A round of the wanted size was acknowledged.
    Peak,
    /// Two rounds of one size in a row took much longer than the best one:
    /// the path is filling up.
    SlowRound,
    /// A cold connection would reach the wanted speed soon enough.
    ShortRamp,
    /// The next round would pass [`MAX_WARM_ATTEMPT_BYTES`].
    ByteLimit,
}

/// Counts for diagnostics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WarmStats {
    /// FILL bytes handed out for writing, headers included.
    pub sent_bytes: u64,
    /// Rounds the peer acknowledged.
    pub rounds: u32,
    /// The largest acknowledged round.
    pub largest_round: u64,
    /// The smallest round time.
    pub rtt_ms: Option<u64>,
    /// Set once the ramp has finished by itself, also after a later stop.
    pub finish: Option<WarmFinish>,
    /// [`WarmSender::stop`] was called.
    pub stopped: bool,
}

/// What a state carries through the whole ramp.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Tally {
    sent: u64,
    rounds: u32,
    largest_round: u64,
    rtt_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Round {
    size: u64,
    /// The FILL byte count at the end of this round.
    end: u64,
    /// Bytes of this round not yet handed out.
    left: u64,
    /// When the round's last message was handed out, and then when it was
    /// written in full. Time spent waiting for room in our own send buffer
    /// says nothing about the path.
    sent_ms: u64,
    /// `sent_ms` is the time of the write.
    written: bool,
    /// The round before this one was slow, so this one repeats its size.
    after_slow: bool,
}

impl Round {
    const fn new(sent: u64, size: u64) -> Self {
        Self {
            size,
            end: sent + size,
            left: size,
            sent_ms: 0,
            written: false,
            after_slow: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Idle,
    Ramping {
        rate: u64,
        tally: Tally,
        round: Round,
    },
    Finished {
        reason: WarmFinish,
        tally: Tally,
        done_sent: bool,
    },
    Stopped {
        tally: Tally,
        finish: Option<WarmFinish>,
        /// A whole round was out when the stop came, so its ACK may follow.
        ack_expected: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Start {
        rate: u64,
    },
    FillSent {
        bytes: u64,
    },
    /// The message handed out last was written in full.
    Written,
    Acked {
        total: u64,
    },
    DoneSent,
    Stop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Next {
    Fill { total: u64, length: u64 },
    Done { total: u64 },
}

impl State {
    /// The only place the state changes. An error leaves the caller's state
    /// as it was.
    fn transition(self, event: Event, now_ms: u64) -> Result<Self, WarmError> {
        match (self, event) {
            (Self::Idle, Event::Start { rate }) => Ok(Self::Ramping {
                rate,
                tally: Tally::default(),
                round: Round::new(0, WARM_FIRST_ROUND),
            }),
            // A repeated or late start changes nothing.
            (state, Event::Start { .. }) => Ok(state),

            (
                Self::Ramping {
                    rate,
                    mut tally,
                    mut round,
                },
                Event::FillSent { bytes },
            ) if bytes > 0 && bytes <= round.left => {
                round.sent_ms = now_ms;
                round.left -= bytes;
                tally.sent += bytes;
                Ok(Self::Ramping { rate, tally, round })
            }
            (_, Event::FillSent { .. }) => Err(WarmError::UnexpectedWrite),

            // The first write that ends with nothing left of the round is its
            // last FILL. An ACK or DONE written later must not move the time.
            (
                Self::Ramping {
                    rate,
                    tally,
                    mut round,
                },
                Event::Written,
            ) if round.left == 0 && !round.written => {
                round.sent_ms = now_ms;
                round.written = true;
                Ok(Self::Ramping { rate, tally, round })
            }
            (state, Event::Written) => Ok(state),

            (Self::Ramping { rate, tally, round }, Event::Acked { total })
                if round.left == 0 && total == round.end =>
            {
                Ok(after_round(
                    rate,
                    tally,
                    round,
                    now_ms.saturating_sub(round.sent_ms),
                ))
            }
            (
                Self::Stopped {
                    tally,
                    finish,
                    ack_expected: Some(expected),
                },
                Event::Acked { total },
            ) if total == expected => Ok(Self::Stopped {
                tally,
                finish,
                ack_expected: None,
            }),
            (_, Event::Acked { total }) => Err(WarmError::UnexpectedAck(total)),

            (
                Self::Finished {
                    reason,
                    tally,
                    done_sent: false,
                },
                Event::DoneSent,
            ) => Ok(Self::Finished {
                reason,
                tally,
                done_sent: true,
            }),
            (_, Event::DoneSent) => Err(WarmError::UnexpectedWrite),

            (Self::Idle, Event::Stop) => Ok(Self::Stopped {
                tally: Tally::default(),
                finish: None,
                ack_expected: None,
            }),
            (Self::Ramping { tally, round, .. }, Event::Stop) => Ok(Self::Stopped {
                tally,
                finish: None,
                ack_expected: (round.left == 0).then_some(round.end),
            }),
            (Self::Finished { reason, tally, .. }, Event::Stop) => Ok(Self::Stopped {
                tally,
                finish: Some(reason),
                ack_expected: None,
            }),
            (state @ Self::Stopped { .. }, Event::Stop) => Ok(state),
        }
    }

    fn next(&self) -> Option<Next> {
        match self {
            Self::Ramping { round, .. } if round.left > 0 => Some(Next::Fill {
                total: round.end,
                length: fill_length(round.left),
            }),
            Self::Finished {
                tally,
                done_sent: false,
                ..
            } => Some(Next::Done { total: tally.sent }),
            Self::Idle | Self::Ramping { .. } | Self::Finished { .. } | Self::Stopped { .. } => {
                None
            }
        }
    }
}

/// Decide what follows an acknowledged round.
///
/// One slow round does not end the ramp; its size is tried once more. The
/// peer's ACK waits behind the peer's own filler when that has just filled a
/// send buffer, which then grows. A path that is filling up is slow again.
fn after_round(rate: u64, mut tally: Tally, round: Round, elapsed_ms: u64) -> State {
    let size = round.size;
    let first = tally.rounds == 0;
    let rtt = tally.rtt_ms.map_or(elapsed_ms, |best| best.min(elapsed_ms));
    tally.rtt_ms = Some(rtt);
    tally.rounds += 1;
    tally.largest_round = tally.largest_round.max(size);

    let want = wanted_window(rate, rtt);
    let peak = (want / 4).clamp(WARM_FIRST_ROUND, MAX_WARM_ROUND);
    let slow = is_slow_round(elapsed_ms, rtt);
    let next = if slow {
        size
    } else {
        size.saturating_mul(2).min(peak)
    };
    let reason = if size >= peak {
        WarmFinish::Peak
    } else if slow && round.after_slow {
        WarmFinish::SlowRound
    } else if first && is_short_ramp(want, rtt) {
        WarmFinish::ShortRamp
    } else if tally.sent + next > MAX_WARM_ATTEMPT_BYTES {
        WarmFinish::ByteLimit
    } else {
        return State::Ramping {
            rate,
            tally,
            round: Round {
                after_slow: slow,
                ..Round::new(tally.sent, next)
            },
        };
    };
    State::Finished {
        reason,
        tally,
        done_sent: false,
    }
}

/// The bytes in flight needed for `rate`, plus a quarter.
fn wanted_window(rate: u64, rtt_ms: u64) -> u64 {
    let bytes = u128::from(rate) * u128::from(rtt_ms) * 5 / 4 / 1000;
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// More than 1.5 x the best round, plus the margin.
fn is_slow_round(elapsed_ms: u64, rtt_ms: u64) -> bool {
    let limit = rtt_ms
        .saturating_add(rtt_ms / 2)
        .saturating_add(SLOW_ROUND_MARGIN_MS);
    elapsed_ms > limit
}

/// A cold window doubles once per round trip, from [`COLD_WINDOW`] to `want`.
fn is_short_ramp(want: u64, rtt_ms: u64) -> bool {
    let doublings = (want as f64 / COLD_WINDOW as f64).log2().max(0.0);
    doublings * (rtt_ms as f64) < SHORT_RAMP_MS as f64
}

/// The next FILL message's length. It never leaves a rest that is too short
/// to be a message.
fn fill_length(left: u64) -> u64 {
    let (smallest, largest) = (MIN_WARM_FILL_LEN as u64, MAX_WARM_FILL_LEN as u64);
    if left <= largest {
        left
    } else if left - largest < smallest {
        left - smallest
    } else {
        largest
    }
}

/// One pseudo-random block for the whole process. FILL bodies are slices of
/// it, so a compressor on the path cannot shrink a message by itself.
fn filler_block() -> &'static [u8] {
    static BLOCK: OnceLock<Vec<u8>> = OnceLock::new();
    BLOCK.get_or_init(|| {
        // SplitMix64 with a fixed seed. It only has to look random.
        let mut state: u64 = 0x4154_5746_0000_0001;
        let mut block = Vec::with_capacity(BLOCK_LEN);
        while block.len() < BLOCK_LEN {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut word = state;
            word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            block.extend_from_slice(&(word ^ (word >> 31)).to_be_bytes());
        }
        block
    })
}

/// The body of the FILL that starts after `sent` bytes.
fn fill_body(sent: u64, length: usize) -> &'static [u8] {
    let block = filler_block();
    let starts = (BLOCK_LEN - MAX_WARM_FILL_LEN) as u64;
    let start = (sent % starts) as usize;
    &block[start..start + length]
}

/// The writing half, for one candidate socket: it decides which filler
/// message to write next and when the ramp has finished.
///
/// `now_ms` is any monotonic millisecond clock, the same one in every call.
#[derive(Clone, Debug)]
pub struct WarmSender {
    epoch: u64,
    generation: u64,
    state: State,
    /// The rate to start with when the peer's first filler arrives.
    start_on_fill: Option<u64>,
    seen: WarmProgress,
    ack_sent: u64,
    complete_taken: bool,
}

impl WarmSender {
    /// The exit's sender. It is idle until [`Self::start`].
    #[must_use]
    pub const fn new(epoch: u64, generation: u64) -> Self {
        Self {
            epoch,
            generation,
            state: State::Idle,
            start_on_fill: None,
            seen: WarmProgress {
                filling: false,
                ack_due: 0,
                peer_acked: 0,
                peer_done: false,
            },
            ack_sent: 0,
            complete_taken: false,
        }
    }

    /// The owner's sender. It starts by itself when [`Self::observe`] first
    /// reports the peer's filler, because the exit refuses candidate data
    /// until it has handled `DATA_READY`.
    #[must_use]
    pub const fn starting_on_peer_fill(epoch: u64, generation: u64, bytes_per_second: u64) -> Self {
        let mut sender = Self::new(epoch, generation);
        sender.start_on_fill = Some(bytes_per_second);
        sender
    }

    /// Start the ramp for traffic of `bytes_per_second`; 0 is valid. It does
    /// nothing if the ramp already started or was stopped.
    pub fn start(&mut self, bytes_per_second: u64) {
        let event = Event::Start {
            rate: bytes_per_second,
        };
        // Start is accepted in every state and does not use the clock.
        if let Ok(state) = self.state.transition(event, 0) {
            self.state = state;
        }
    }

    /// Take the newest totals from the reader. Repeating a value is harmless.
    ///
    /// An error means the peer broke the protocol. Handle it like a malformed
    /// frame on this socket.
    pub fn observe(&mut self, progress: WarmProgress, now_ms: u64) -> Result<(), WarmError> {
        if progress.peer_acked > self.seen.peer_acked {
            let event = Event::Acked {
                total: progress.peer_acked,
            };
            self.state = self.state.transition(event, now_ms)?;
        }
        self.seen = progress;
        if progress.filling
            && let Some(rate) = self.start_on_fill.take()
        {
            self.start(rate);
        }
        Ok(())
    }

    /// Whether [`Self::next_message`] would return a message now. Use it as
    /// the guard of a `select!` arm. When it is false only `start` or
    /// `observe` can change it; no timer is needed.
    #[must_use]
    pub fn wants_write(&self) -> bool {
        self.owed_ack().is_some() || self.state.next().is_some()
    }

    /// Take the next whole binary message to write: an ACK first, then DONE,
    /// then one FILL.
    ///
    /// The message counts as sent from here on. Call [`Self::written`] when
    /// it is written in full; if it cannot be, drop the socket.
    pub fn next_message(&mut self, now_ms: u64) -> Option<Vec<u8>> {
        if let Some(total) = self.owed_ack() {
            self.ack_sent = total;
            return Some(self.header(WarmKind::Ack, total).encode().to_vec());
        }
        let (event, message) = match self.state.next()? {
            Next::Done { total } => (
                Event::DoneSent,
                self.header(WarmKind::Done, total).encode().to_vec(),
            ),
            Next::Fill { total, length } => {
                let mut message = Vec::with_capacity(length as usize);
                message.extend_from_slice(&self.header(WarmKind::Fill, total).encode());
                let body = length as usize - WARM_HEADER_LEN;
                message.extend_from_slice(fill_body(self.stats().sent_bytes, body));
                (Event::FillSent { bytes: length }, message)
            }
        };
        self.state = self.state.transition(event, now_ms).ok()?;
        Some(message)
    }

    /// The message from [`Self::next_message`] was written in full. This is
    /// when a round's time starts.
    pub fn written(&mut self, now_ms: u64) {
        // Written is accepted in every state.
        if let Ok(state) = self.state.transition(Event::Written, now_ms) {
            self.state = state;
        }
    }

    /// Stop for good. No message of any kind is handed out after this, not
    /// even an ACK: the peer is stopping too. Keep calling [`Self::observe`],
    /// so that a late ACK is still checked.
    pub fn stop(&mut self) {
        self.start_on_fill = None;
        // Stop is accepted in every state and does not use the clock.
        if let Ok(state) = self.state.transition(Event::Stop, 0) {
            self.state = state;
        }
    }

    /// True once: when this side's ramp has finished by itself and the peer's
    /// DONE has arrived. Never true after [`Self::stop`]. Our own DONE may
    /// still be waiting to be written.
    pub fn take_both_done(&mut self) -> bool {
        let both = matches!(self.state, State::Finished { .. }) && self.seen.peer_done;
        both && !core::mem::replace(&mut self.complete_taken, true)
    }

    /// Counts for diagnostics.
    #[must_use]
    pub fn stats(&self) -> WarmStats {
        let (tally, finish, stopped) = match self.state {
            State::Idle => (Tally::default(), None, false),
            State::Ramping { tally, .. } => (tally, None, false),
            State::Finished { reason, tally, .. } => (tally, Some(reason), false),
            State::Stopped { tally, finish, .. } => (tally, finish, true),
        };
        WarmStats {
            sent_bytes: tally.sent,
            rounds: tally.rounds,
            largest_round: tally.largest_round,
            rtt_ms: tally.rtt_ms,
            finish,
            stopped,
        }
    }

    fn owed_ack(&self) -> Option<u64> {
        let stopped = matches!(self.state, State::Stopped { .. });
        (!stopped && self.seen.ack_due > self.ack_sent).then_some(self.seen.ack_due)
    }

    const fn header(&self, kind: WarmKind, total: u64) -> WarmHeader {
        WarmHeader {
            kind,
            epoch: self.epoch,
            generation: self.generation,
            total,
        }
    }
}

#[cfg(test)]
mod tests;
