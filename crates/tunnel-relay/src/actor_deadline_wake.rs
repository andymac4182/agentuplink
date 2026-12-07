//! One bounded wake for rotation deadlines that must not wait for the
//! maintenance tick.
//!
//! The owner decides a rotation attempt whose candidate never attached only
//! at the candidate handshake deadline: no disconnect arrives to drive the
//! decision, so the deadline is polled.  Polled on the 500 ms maintenance
//! tick alone, the `ROTATE_ABORT` left up to one tick after the deadline.
//! The connector enforces the same deadline on its own clock and freezes
//! admission when it passes, so for that long every OPEN the owner forwarded
//! was refused `GOAWAY`.  Measured in `verify-m7-trust-expiry`: 4 failures in
//! 30 runs, the connector frozen from 1.0 s to 1.5 s after PREPARE.
//!
//! This is a latency aid, not a second deadline authority.  An entry only
//! says "poll this session's attempt deadline at this instant"; the poll is
//! the one the maintenance tick makes, the pure rotation clock decides, and a
//! stale entry (the attempt ended, the session closed) polls to nothing.  The
//! set is bounded: when it is full a new entry is dropped and that attempt is
//! decided on the tick as before.

use std::collections::BTreeMap;

use tokio::time::Instant;

use super::SessionKey;

/// Entries held at once.  An attempt has one handshake deadline and scheduled
/// rotations in `Preparing` are capped far below this
/// (`MAX_SCHEDULED_ROTATIONS_PREPARING`); the rest is headroom for
/// connector-requested rotations.
pub(super) const MAX_DEADLINE_WAKES: usize = 256;

/// The wake is armed this long after the deadline, so the clock the poll
/// reads has passed it when the wake fires.
pub(super) const WAKE_MARGIN: std::time::Duration = std::time::Duration::from_millis(1);

#[derive(Default)]
pub(super) struct DeadlineWakes {
    /// Ordered by wake instant; the sequence number keeps equal instants
    /// distinct.
    entries: BTreeMap<(Instant, u64), SessionKey>,
    sequence: u64,
}

impl DeadlineWakes {
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The earliest wake.
    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.entries.keys().next().map(|(at, _)| *at)
    }

    /// Ask for a poll of `key` at `at`.  Returns false, holding nothing, when
    /// the set is full.
    pub(super) fn arm(&mut self, at: Instant, key: SessionKey) -> bool {
        if self.entries.len() >= MAX_DEADLINE_WAKES {
            return false;
        }
        self.sequence = self.sequence.wrapping_add(1);
        self.entries.insert((at, self.sequence), key);
        true
    }

    /// Remove and return every session whose wake is due at `now`.
    pub(super) fn take_due(&mut self, now: Instant) -> Vec<SessionKey> {
        let mut due = Vec::new();
        while let Some(entry) = self.entries.first_entry() {
            if entry.key().0 > now {
                break;
            }
            due.push(entry.remove());
        }
        due
    }
}
