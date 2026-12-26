//! When the relay tells an exit what it has received and read (M6-C955).
//!
//! It used to confirm every DATA frame with an ACK, and every piece the
//! caller's side read with a WINDOW_UPDATE. An answer in 100 small pieces cost
//! about 120 frames back to the exit, and each was a write here, a read there,
//! and a thread woken on both sides. The exit has always joined its own.
//!
//! No timer: what still waits when a stream goes quiet leaves with the
//! session's next maintenance tick, which a session with a stream has anyway.

use tunnel_protocol::MAX_PAYLOAD_LEN;

/// An exit that said `acks-together-v1` keeps 128 unconfirmed frames of a
/// stream and as many bytes as its window, and waits when it has more. A
/// sixteenth and an eighth of that leave it room, also when a round trip is
/// long.
const FRAMES: u64 = tunnel_protocol::sequence::DEFAULT_MAX_REPLAY_FRAMES as u64 / 16;
const BYTES: u64 = tunnel_protocol::sequence::DEFAULT_MAX_REPLAY_BYTES as u64 / 16;

/// What an exit was told it need not keep any longer.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Confirmed {
    sequence: u64,
    bytes: u64,
}

impl Confirmed {
    /// Whether an ACK for `sequence` can wait for the frames behind it.
    pub(super) const fn can_wait(self, sequence: u64, bytes: u64, window: usize) -> bool {
        let waiting = bytes.saturating_sub(self.bytes);
        sequence.saturating_sub(self.sequence) < FRAMES
            && waiting < BYTES
            && waiting < window as u64 / 8
    }

    pub(super) const fn is_behind(self, sequence: u64) -> bool {
        self.sequence < sequence
    }

    /// `sequence` is on its way to the exit, in an ACK or on a frame.
    pub(super) const fn note(&mut self, sequence: u64, bytes: u64) {
        if self.is_behind(sequence) {
            *self = Self { sequence, bytes };
        }
    }
}

/// Whether credit for `owed` bytes can wait for more. A frame of the largest
/// size returns at once, so a transfer over a long distance keeps its window.
/// The exit must always have room for such a frame once everything it sent
/// has been read: it may hold a payload that it doesn't split.
pub(super) const fn credit_can_wait(owed: u64, window: usize) -> bool {
    let (window, frame) = (window as u64, MAX_PAYLOAD_LEN as u64);
    owed < window / 8 && owed < frame && window - owed >= frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ack_waits_for_some_frames_or_bytes_and_no_more() {
        let mut confirmed = Confirmed::default();
        let window = 4 << 20;
        assert!(confirmed.can_wait(FRAMES - 1, BYTES - 1, window));
        assert!(!confirmed.can_wait(FRAMES, 1, window));
        assert!(!confirmed.can_wait(1, BYTES, window));
        assert!(!confirmed.can_wait(1, 16_384, 128 << 10));
        assert!(!confirmed.can_wait(1, 1, 0));
        confirmed.note(FRAMES, 100);
        assert!(confirmed.can_wait(2 * FRAMES - 1, 100 + BYTES - 1, window));
        assert!(!confirmed.can_wait(2 * FRAMES, 101, window));
        // An older ACK that leaves late takes nothing back.
        confirmed.note(1, 1);
        assert!(!confirmed.is_behind(FRAMES));
        assert!(confirmed.is_behind(FRAMES + 1));
    }

    #[test]
    fn an_exit_never_waits_for_an_ack_or_for_room_for_one_frame() {
        assert!(FRAMES * 8 <= tunnel_protocol::sequence::DEFAULT_MAX_REPLAY_FRAMES as u64);
        assert!(BYTES * 8 <= tunnel_protocol::sequence::DEFAULT_MAX_REPLAY_BYTES as u64);
        for window in [1, 4096, 65_536, 65_541, 128 << 10, 1 << 20, 16 << 20] {
            for owed in [0, 1, 8_191, 8_192, 16_383, 16_384, 65_536, 1 << 20] {
                if credit_can_wait(owed, window) {
                    assert!(
                        window as u64 - owed >= MAX_PAYLOAD_LEN as u64,
                        "{window} {owed}"
                    );
                    assert!(owed < window as u64 / 8);
                }
            }
        }
        assert!(credit_can_wait(200, 128 << 10));
        assert!(credit_can_wait(65_535, 1 << 20));
        assert!(!credit_can_wait(65_536, 4 << 20));
        assert!(
            !credit_can_wait(200, 65_536),
            "the smallest windows go on as before"
        );
    }
}
