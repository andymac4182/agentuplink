//! A replacement writer can be smaller than the retained replay. Keep
//! immutable snapshot verdicts separate from the physical send cursor.

use crate::rotation::{
    MAX_NEGOTIATED_ROSTER_ENTRIES, MAX_ROSTER_ENTRIES, ReplayRange, RotationError,
    ValidatedRecovery,
};
use crate::sequence::Direction;
use std::collections::{BTreeMap, VecDeque};

/// Limit work per actor turn even when the writer is draining concurrently.
pub const REPLAY_BATCH: usize = 16;

/// Leave room on a data writer for ACKs, credit and terminal frames even
/// when both ends have retained DATA to replay.
pub const CARRIER_FEEDBACK_SLOTS: usize = 4;

/// One range per stream in a single authenticated recovery attempt.
/// The stream's normal replay buffer remains the sole owner of the payload.
#[derive(Debug)]
pub struct ReplayCursor(VecDeque<ReplayRange>);

impl ReplayCursor {
    /// Build a cursor under the legacy 128-stream recovery profile.
    pub fn new(
        plans: &BTreeMap<u64, ValidatedRecovery>,
        direction: Direction,
    ) -> Result<Self, RotationError> {
        Self::new_with_limit(plans, direction, MAX_ROSTER_ENTRIES)
    }

    /// Build a cursor under an explicitly selected roster profile.  The
    /// caller chooses 256 only after the authenticated endpoints negotiated
    /// the compact rotation capability.  No payload is copied here, and the
    /// queue remains bounded by the selected roster limit.
    pub fn new_with_limit(
        plans: &BTreeMap<u64, ValidatedRecovery>,
        direction: Direction,
        maximum: usize,
    ) -> Result<Self, RotationError> {
        if (!(1..=MAX_ROSTER_ENTRIES).contains(&maximum)
            && maximum != MAX_NEGOTIATED_ROSTER_ENTRIES)
            || plans.len() > maximum
        {
            return Err(RotationError::InvalidRecoveryVerdict);
        }
        let mut ranges = VecDeque::new();
        for (&id, plan) in plans {
            if plan.stream_id() != id {
                return Err(RotationError::InvalidRecoveryVerdict);
            }
            if let Some(range) = plan
                .replay_ranges()
                .iter()
                .find(|r| r.direction == direction)
            {
                ranges.push_back(*range);
            }
        }
        Ok(Self(ranges))
    }

    /// Repeated polls return the same logical sequence while the writer is full.
    #[must_use]
    pub fn pending(&self) -> Option<(u64, u64)> {
        self.0
            .front()
            .map(|range| (range.stream_id, range.first_sequence))
    }

    /// Advance only after writer admission or proof of a cumulative peer ACK.
    /// Give the next stream a turn before revisiting an unfinished range.
    /// This records no delivery, application progress, or new logical credit.
    pub fn advance(&mut self) {
        if let Some(mut range) = self.0.pop_front()
            && range.first_sequence < range.last_sequence
        {
            range.first_sequence += 1;
            self.0.push_back(range);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(stream_id: u64, first_sequence: u64, last_sequence: u64) -> ReplayRange {
        ReplayRange {
            stream_id,
            direction: Direction::ConnectorToRelay,
            first_sequence,
            last_sequence,
        }
    }

    #[test]
    fn refusal_preserves_position_and_the_last_sequence_cannot_wrap() {
        let mut cursor = ReplayCursor(VecDeque::from([
            range(1, 4, 5),
            range(3, u64::MAX, u64::MAX),
        ]));
        for (accepted, expected) in [
            (false, Some((1, 4))),
            (true, Some((1, 4))),
            (false, Some((3, u64::MAX))),
            (true, Some((3, u64::MAX))),
            (true, Some((1, 5))),
            (false, None),
        ] {
            assert_eq!(cursor.pending(), expected);
            if accepted {
                cursor.advance();
            }
        }
    }

    #[test]
    fn short_streams_finish_in_the_first_batch_beside_a_long_replay() {
        let end = u64::try_from(2 * REPLAY_BATCH + 1).unwrap();
        let mut cursor = ReplayCursor(VecDeque::from([
            range(1, 1, end),
            range(2, 7, 8),
            range(3, 11, 11),
        ]));
        let first_turns = [(1, 1), (2, 7), (3, 11), (1, 2), (2, 8)];
        assert!(first_turns.len() <= REPLAY_BATCH);
        for expected in first_turns.into_iter().chain((3..=end).map(|seq| (1, seq))) {
            // Temporary writer pressure must neither skip nor reorder a turn.
            assert_eq!(cursor.pending(), Some(expected));
            assert_eq!(cursor.pending(), Some(expected));
            cursor.advance();
        }
        assert_eq!(cursor.pending(), None);
    }

    #[test]
    fn negotiated_cursor_accepts_256_but_legacy_stays_at_128() {
        let plans = (1_u64..=256)
            .map(|stream_id| {
                (
                    stream_id,
                    ValidatedRecovery::test_with_replay(stream_id, vec![range(stream_id, 1, 1)]),
                )
            })
            .collect::<BTreeMap<_, _>>();
        assert!(ReplayCursor::new(&plans, Direction::ConnectorToRelay).is_err());
        let cursor = ReplayCursor::new_with_limit(
            &plans,
            Direction::ConnectorToRelay,
            MAX_NEGOTIATED_ROSTER_ENTRIES,
        )
        .expect("negotiated 256-entry cursor");
        assert_eq!(cursor.0.len(), 256);
        assert_eq!(cursor.pending(), Some((1, 1)));
    }
}
