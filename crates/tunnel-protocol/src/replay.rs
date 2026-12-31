//! A replacement writer can be smaller than the retained replay. Keep
//! immutable snapshot verdicts separate from the physical send cursor.

use crate::rotation::{
    MAX_NEGOTIATED_ROSTER_ENTRIES, MAX_ROSTER_ENTRIES, ReplayRange, RotationError,
    ValidatedRecovery,
};
use crate::sequence::{Direction, RecoveryRanges};
use std::collections::{BTreeMap, VecDeque};

/// Limit work per actor turn even when the writer is draining concurrently.
pub const REPLAY_BATCH: usize = 16;

/// Leave room on a data writer for ACKs, credit and terminal frames even
/// when both ends have retained DATA to replay.
pub const CARRIER_FEEDBACK_SLOTS: usize = 4;

/// One range per stream in a single authenticated recovery attempt.
/// The stream's normal replay buffer remains the sole owner of the payload.
#[derive(Debug)]
pub struct ReplayCursor(VecDeque<Position>);

// A cursor only serves one direction. Once selected, each entry needs just
// the stream and the two ends of the remaining range.
#[derive(Debug)]
struct Position {
    stream_id: u64,
    first_sequence: u64,
    last_sequence: u64,
}

impl From<ReplayRange> for Position {
    fn from(range: ReplayRange) -> Self {
        Self {
            stream_id: range.stream_id,
            first_sequence: range.first_sequence,
            last_sequence: range.last_sequence,
        }
    }
}

fn check_limit(len: usize, maximum: usize) -> Result<(), RotationError> {
    if (!(1..=MAX_ROSTER_ENTRIES).contains(&maximum) && maximum != MAX_NEGOTIATED_ROSTER_ENTRIES)
        || len > maximum
    {
        return Err(RotationError::InvalidRecoveryVerdict);
    }
    Ok(())
}

/// Prepare an initial replay cursor in frozen roster order. Each sequence
/// result is consumed once. Only a complete roster can yield a cursor.
/// Validate every stream before applying any acknowledgements.
#[derive(Debug)]
pub struct ReplayBuilder<'a> {
    remaining: &'a [u64],
    direction: Direction,
    positions: VecDeque<Position>,
}

impl<'a> ReplayBuilder<'a> {
    /// Accept only the negotiated roster profile and strictly increasing IDs.
    pub fn new(
        ids: &'a [u64],
        direction: Direction,
        maximum: usize,
    ) -> Result<Self, RotationError> {
        check_limit(ids.len(), maximum)?;
        if ids.first() == Some(&0) || ids.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(RotationError::InvalidRecoveryVerdict);
        }
        Ok(Self {
            remaining: ids,
            direction,
            positions: VecDeque::new(),
        })
    }

    /// Check the next snapshot and retain only the local writer's position.
    /// Return both validated ranges for peers that announce them on the wire.
    pub fn push(
        &mut self,
        ranges: &RecoveryRanges,
    ) -> Result<[Option<ReplayRange>; 2], RotationError> {
        if self.remaining.first() != Some(&ranges.stream_id()) {
            return Err(RotationError::InvalidRecoveryVerdict);
        }
        let replay = ValidatedRecovery::checked_ranges(ranges)?;
        if let Some(range) = replay[self.direction.index()] {
            if self.positions.is_empty() {
                self.positions.reserve_exact(self.remaining.len());
            }
            self.positions.push_back(range.into());
        }
        self.remaining = &self.remaining[1..];
        Ok(replay)
    }

    /// Reject a partial roster. Keep a sparse replay from holding space
    /// for every stream for the duration of a blocked writer.
    pub fn finish(mut self) -> Result<ReplayCursor, RotationError> {
        if !self.remaining.is_empty() {
            return Err(RotationError::InvalidRecoveryVerdict);
        }
        if self.positions.capacity() > 2 * self.positions.len() {
            self.positions.shrink_to_fit();
        }
        Ok(ReplayCursor(self.positions))
    }
}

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
        check_limit(plans.len(), maximum)?;
        let mut count = 0;
        for (&id, plan) in plans {
            if plan.stream_id() != id || id == 0 {
                return Err(RotationError::InvalidRecoveryVerdict);
            }
            if plan
                .replay_ranges()
                .iter()
                .any(|range| range.direction == direction)
            {
                count += 1;
            }
        }
        let mut ranges = VecDeque::with_capacity(count);
        ranges.extend(
            plans
                .values()
                .flat_map(ValidatedRecovery::replay_ranges)
                .filter(|range| range.direction == direction)
                .copied()
                .map(Position::from),
        );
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
        } else if self.0.is_empty() {
            // No new positions can join a cursor after construction.
            // The READY exchange may still be waiting on a peer or writer.
            self.0 = VecDeque::new();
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
            range(1, 4, 5).into(),
            range(3, u64::MAX, u64::MAX).into(),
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
            range(1, 1, end).into(),
            range(2, 7, 8).into(),
            range(3, 11, 11).into(),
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
                    ValidatedRecovery::test_with_replay(range(stream_id, 1, 1)),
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

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use crate::{Frame, StreamState};
    use Direction::{ConnectorToRelay as Back, RelayToConnector as Out};
    fn plan(id: u64, directions: &[Direction]) -> RecoveryRanges {
        let mut stream = StreamState::new(id, 64).unwrap();
        let initial = stream.snapshot();
        for &dir in directions {
            for seq in 1..=id.min(2) {
                stream
                    .send_owned_frame(dir, Frame::data(7, 1, id, seq, 0, vec![2]))
                    .unwrap();
            }
        }
        stream.reconcile_ranges(&initial).unwrap()
    }
    #[test]
    fn snapshot_requires_a_complete_ordered_roster_and_keeps_both_directions() {
        for (ids, limit) in [
            (&[1, 1][..], 128),
            (&[0], 128),
            (&[2, 1], 128),
            (&[1], 0),
            (&[1, 2], 1),
            (&[], 129),
        ] {
            assert!(ReplayBuilder::new(ids, Out, limit).is_err());
        }
        assert!(
            ReplayBuilder::new(&[], Out, 128)
                .unwrap()
                .finish()
                .unwrap()
                .pending()
                .is_none()
        );
        let entries = [
            plan(1, &[Back]),
            plan(2, &[Out, Back]),
            plan(3, &[Out]),
            plan(4, &[]),
        ];
        let mut builder = ReplayBuilder::new(&[1, 2, 3, 4], Out, 128).unwrap();
        assert!(builder.push(&entries[1]).is_err());
        builder.push(&entries[0]).unwrap();
        assert!(builder.push(&entries[0]).is_err());
        assert!(builder.finish().is_err());
        for direction in [Out, Back] {
            let mut builder = ReplayBuilder::new(&[1, 2, 3, 4], direction, 128).unwrap();
            let mut reference = BTreeMap::new();
            for ranges in &entries {
                let returned = builder.push(ranges).unwrap();
                let plan = ValidatedRecovery::from_sequence_ranges(ranges).unwrap();
                assert!(returned.iter().flatten().eq(plan.replay_ranges()));
                reference.insert(plan.stream_id(), plan);
            }
            assert!(builder.push(&entries[3]).is_err());
            let mut cursor = builder.finish().unwrap();
            let mut other = ReplayCursor::new(&reference, direction).unwrap();
            while other.pending().is_some() {
                assert_eq!(cursor.pending(), other.pending());
                cursor.advance();
                other.advance();
            }
            assert_eq!(cursor.pending(), None);
        }
    }

    #[test]
    fn sparse_and_empty_snapshot_cursors_keep_only_their_local_work() {
        let ids: Vec<_> = (1..=256).collect();
        assert!(ReplayBuilder::new(&ids, Out, 128).is_err());
        for replay in [false, true] {
            let mut builder = ReplayBuilder::new(&ids, Out, 256).unwrap();
            for &id in &ids {
                builder
                    .push(&plan(id, if replay && id == 1 { &[Out] } else { &[Back] }))
                    .unwrap();
            }
            let mut cursor = builder.finish().unwrap();
            assert_eq!(cursor.0.capacity(), usize::from(replay));
            assert_eq!(cursor.pending(), replay.then_some((1, 1)));
            cursor.advance();
            assert_eq!(cursor.0.capacity(), 0);
        }
    }
}
