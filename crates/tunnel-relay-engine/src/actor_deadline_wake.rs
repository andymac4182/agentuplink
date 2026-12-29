//! One wake per session in each deadline index. Rotation and HTTP status
//! use separate indexes so neither can replace the other's wake.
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
//! stale entry (the attempt ended before its deadline) polls to nothing and
//! leaves at its instant.
//!
//! # Bound
//!
//! A session holds at most one entry.  Arming a session again replaces its
//! entry in place, and closing the session removes it, so the set never
//! holds more entries than there are live sessions and nothing is ever
//! refused or dropped: one session's churn, or another tenant's, cannot cost
//! a session its wake.  The actor sleeps on the single earliest instant.

use std::collections::BTreeSet;

use tokio::time::Instant;

use super::{IssuedMap, SessionKey};

/// The wake is armed this long after the deadline, so the clock the poll
/// reads has passed it when the wake fires.
pub(super) const WAKE_MARGIN: std::time::Duration = std::time::Duration::from_millis(1);

#[derive(Debug, Default)]
pub(super) struct DeadlineWakes {
    /// The one wake of each armed session, with the sequence number that
    /// orders it among equal instants.
    by_session: IssuedMap<SessionKey, (Instant, u64)>,
    /// The same wakes by instant.  Holds exactly one element for each entry
    /// of `by_session`.
    order: BTreeSet<(Instant, u64, SessionKeyOrd)>,
    sequence: u64,
}

/// A [`SessionKey`] in a total order, for the ordered index only.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct SessionKeyOrd(uuid::Uuid, uuid::Uuid, String, u64);

impl From<&SessionKey> for SessionKeyOrd {
    fn from(key: &SessionKey) -> Self {
        Self(
            key.tenant_id,
            key.device_id,
            key.session_id.clone(),
            key.epoch,
        )
    }
}

impl From<SessionKeyOrd> for SessionKey {
    fn from(key: SessionKeyOrd) -> Self {
        Self {
            tenant_id: key.0,
            device_id: key.1,
            session_id: key.2,
            epoch: key.3,
        }
    }
}

impl DeadlineWakes {
    pub(super) fn is_empty(&self) -> bool {
        self.by_session.is_empty()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        debug_assert_eq!(self.by_session.len(), self.order.len());
        self.by_session.len()
    }

    /// The wake armed for `key`, if any.
    #[cfg(test)]
    pub(super) fn armed_for(&self, key: &SessionKey) -> Option<Instant> {
        self.by_session.get(key).map(|(at, _)| *at)
    }

    /// The earliest wake.
    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.order.first().map(|(at, _, _)| *at)
    }

    /// Ask for a poll of `key` at `at`, replacing the wake it already has.
    pub(super) fn arm(&mut self, at: Instant, key: &SessionKey) {
        self.remove(key);
        self.sequence = self.sequence.wrapping_add(1);
        self.by_session.insert(key.clone(), (at, self.sequence));
        self.order.insert((at, self.sequence, key.into()));
    }

    /// Forget the wake of `key`: its session closed.
    pub(super) fn remove(&mut self, key: &SessionKey) {
        if let Some((at, sequence)) = self.by_session.remove(key) {
            self.order.remove(&(at, sequence, key.into()));
        }
    }

    /// Remove and return every session whose wake is due at `now`, earliest
    /// first.
    pub(super) fn take_due(&mut self, now: Instant) -> Vec<SessionKey> {
        let mut due = Vec::new();
        while let Some(first) = self.order.first() {
            if first.0 > now {
                break;
            }
            let Some((_, _, key)) = self.order.pop_first() else {
                break;
            };
            let key = SessionKey::from(key);
            self.by_session.remove(&key);
            due.push(key);
        }
        due
    }
}
