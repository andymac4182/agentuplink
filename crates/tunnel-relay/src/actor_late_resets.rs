//! The one RESET an exit node from before task row T3C-40 sends too late.
//!
//! When a visitor goes away after the last byte, the relay ends the exchange
//! with a RESET although the device has already sent its FIN.  Such an exit
//! node acknowledges that RESET, which lets the relay reclaim the stream, and
//! then sends a RESET of its own.  Unacknowledged, it keeps the device from
//! proving the `STREAM_FORGET`, and after five seconds the device ends its
//! whole session (docs/protocol.md, "A RESET for a reclaimed stream").
//!
//! An ACK says that everything up to its sequence was received.  So this
//! remembers, for a reclaimed stream that ended this way, the one sequence
//! that RESET can have, and nothing else is ever acknowledged.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

/// Streams remembered per session.  The RESET follows directly behind the ACK
/// that let the stream be reclaimed, so few are waited for at once.
const LIMIT: usize = 256;

/// The device gives up five seconds after the `STREAM_FORGET` reached it.
const KEPT_FOR: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LateReset {
    /// The stream was reclaimed and no RESET came.
    Expected,
    /// It came, and its ACK is not on a carrier yet.
    Owed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LateResetEvent {
    /// A RESET for the stream, with the sequence that was expected or not.
    Reset { expected: bool },
    /// A carrier took the ACK.
    Acknowledged,
}

impl LateReset {
    /// The next state, or `None` when nothing is left to do for the stream.
    fn next(self, event: LateResetEvent) -> Option<Self> {
        match (self, event) {
            (Self::Expected, LateResetEvent::Reset { expected: true }) => Some(Self::Owed),
            (Self::Owed, LateResetEvent::Acknowledged) => None,
            (state, LateResetEvent::Reset { .. } | LateResetEvent::Acknowledged) => Some(state),
        }
    }
}

struct Entry {
    stream_id: u64,
    /// The sequence after the device's FIN.
    sequence: u64,
    reclaimed_at: Instant,
    state: LateReset,
}

/// The reclaimed streams of one session that may still get such a RESET, in
/// the order they were reclaimed.
#[derive(Default)]
pub(super) struct LateResets(VecDeque<Entry>);

impl LateResets {
    /// The device's FIN was `fin`, and the relay had sent a RESET.
    pub(super) fn expect(&mut self, stream_id: u64, fin: u64, now: Instant) {
        let Some(sequence) = fin.checked_add(1) else {
            return;
        };
        self.expire(now);
        if self.0.len() >= LIMIT {
            self.0.pop_front();
        }
        self.0.push_back(Entry {
            stream_id,
            sequence,
            reclaimed_at: now,
            state: LateReset::Expected,
        });
    }

    /// A RESET arrived for a reclaimed stream.
    pub(super) fn received(&mut self, stream_id: u64, sequence: u64) {
        self.apply(stream_id, |entry| LateResetEvent::Reset {
            expected: entry.sequence == sequence,
        });
    }

    /// The oldest ACK that is owed: its stream and sequence.
    pub(super) fn owed(&self) -> Option<(u64, u64)> {
        self.0
            .iter()
            .find(|entry| entry.state == LateReset::Owed)
            .map(|entry| (entry.stream_id, entry.sequence))
    }

    pub(super) fn acknowledged(&mut self, stream_id: u64) {
        self.apply(stream_id, |_| LateResetEvent::Acknowledged);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Forget what the device has given up on.
    pub(super) fn expire(&mut self, now: Instant) {
        while self
            .0
            .front()
            .is_some_and(|entry| now.saturating_duration_since(entry.reclaimed_at) >= KEPT_FOR)
        {
            self.0.pop_front();
        }
        if self.0.is_empty() {
            // An idle session keeps no memory for this.
            self.0 = VecDeque::new();
        }
    }

    fn apply(&mut self, stream_id: u64, event: impl FnOnce(&Entry) -> LateResetEvent) {
        let Some(at) = self.0.iter().position(|entry| entry.stream_id == stream_id) else {
            return;
        };
        let event = event(&self.0[at]);
        match self.0[at].state.next(event) {
            Some(state) => self.0[at].state = state,
            None => {
                self.0.remove(at);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transitions() {
        use LateReset::{Expected, Owed};
        use LateResetEvent::{Acknowledged, Reset};
        for (state, event, next) in [
            (Expected, Reset { expected: true }, Some(Owed)),
            (Expected, Reset { expected: false }, Some(Expected)),
            (Expected, Acknowledged, Some(Expected)),
            (Owed, Reset { expected: true }, Some(Owed)),
            (Owed, Reset { expected: false }, Some(Owed)),
            (Owed, Acknowledged, None),
        ] {
            assert_eq!(state.next(event), next, "{state:?} {event:?}");
        }
    }

    #[test]
    fn only_the_expected_reset_is_owed_an_ack_and_only_once() {
        let now = Instant::now();
        let mut late = LateResets::default();
        late.expect(7, 4, now);
        for (stream_id, sequence) in [(7, 4), (7, 6), (7, u64::MAX), (8, 5)] {
            late.received(stream_id, sequence);
            assert_eq!(late.owed(), None, "{stream_id} {sequence}");
        }
        late.received(7, 5);
        late.received(7, 5);
        assert_eq!(late.owed(), Some((7, 5)));
        late.acknowledged(7);
        late.received(7, 5);
        assert_eq!(late.owed(), None);
        assert!(late.0.is_empty());
    }

    #[test]
    fn it_is_bounded_in_number_and_time() {
        let now = Instant::now();
        let mut late = LateResets::default();
        late.expect(1, u64::MAX, now);
        assert!(late.0.is_empty(), "no sequence is left for a RESET");
        for stream_id in 1..=LIMIT as u64 + 1 {
            late.expect(stream_id, 1, now);
        }
        assert_eq!(late.0.len(), LIMIT);
        late.received(1, 2);
        assert_eq!(late.owed(), None, "the oldest made room");
        late.received(2, 2);
        assert_eq!(late.owed(), Some((2, 2)));
        late.expire(now + KEPT_FOR - Duration::from_millis(1));
        assert_eq!(late.0.len(), LIMIT);
        late.expire(now + KEPT_FOR);
        assert_eq!((late.0.len(), late.0.capacity()), (0, 0));
    }
}
