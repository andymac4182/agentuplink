//! Paced refill state for scheduled device rotations.
//!
//! The policy timer deliberately starts no more than
//! [`super::MAX_SCHEDULED_ROTATIONS_PREPARING`] candidates in one maintenance
//! tick.  Once a candidate attaches (or an attempt ends), the slot can be
//! reused before the next 500 ms policy tick.  This module owns the small
//! actor-local backlog and its paced wake; the actor remains the only owner of
//! sessions and still decides whether an individual entry is live, due and
//! ready at the moment it is started.
//!
//! The backlog is replaced on every policy tick.  It is therefore bounded by
//! the due sessions observed in one tick and cannot retain a stale fleet-sized
//! queue indefinitely.  A full preparing set has no timer armed: a known slot
//! release calls [`ScheduledRotationRefill::remove_preparing`] and arms the
//! next paced wake, so a relay does not spin while all eight slots are full.

use std::{
    cmp::Ordering,
    collections::{HashSet, VecDeque},
    time::{Duration, Instant as StdInstant},
};

use tokio::time::Instant;

use super::SessionKey;

/// A refill is deliberately slower than a normal local command turn but much
/// faster than the 500 ms policy tick.  It leaves room for the candidate's
/// attach and control messages without turning the actor into a tight loop.
pub(super) const SCHEDULED_ROTATION_REFILL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct DeferredRotation {
    pub(super) due_at: StdInstant,
    pub(super) key: SessionKey,
}

#[derive(Debug, Default)]
pub(super) struct ScheduledRotationRefill {
    /// Longest-due entries first. Replaced at every 500 ms policy tick.
    backlog: VecDeque<DeferredRotation>,
    /// Preparing sessions known at the last policy tick plus starts made by
    /// this scheduler. It is intentionally a set so a slot is not counted
    /// twice when the same key is observed through two actor paths.
    preparing: HashSet<SessionKey>,
    /// A wake is armed only while there is backlog and a preparing slot is
    /// available.
    wake_at: Option<Instant>,
}

impl ScheduledRotationRefill {
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.backlog.is_empty()
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.wake_at
    }

    pub(super) fn preparing_len(&self) -> usize {
        self.preparing.len()
    }

    /// Replace the previous tick's temporary backlog and snapshot the
    /// preparing keys with one actor-owned pass over the session table.
    pub(super) fn begin_tick(
        &mut self,
        preparing: impl IntoIterator<Item = SessionKey>,
        deferred: Vec<DeferredRotation>,
        capacity: usize,
    ) {
        self.preparing = preparing.into_iter().collect();
        self.backlog = deferred.into();
        self.wake_at = None;
        self.arm_if_capacity(capacity);
    }

    /// Publish the deferred entries collected after the tick's normal starts
    /// without replacing the preparing set that the same tick established.
    pub(super) fn replace_backlog(&mut self, deferred: Vec<DeferredRotation>, capacity: usize) {
        self.backlog = deferred.into();
        self.wake_at = None;
        self.arm_if_capacity(capacity);
    }

    /// A connector-requested rotation is deliberately not folded into a
    /// pending scheduled refill. It is an untracked start from the scheduler's
    /// point of view, so invalidating is conservative and preserves the hard
    /// preparing cap rather than racing the request with a refill.
    pub(super) fn invalidate(&mut self) {
        self.backlog.clear();
        self.preparing.clear();
        self.wake_at = None;
    }

    pub(super) fn record_scheduled_start(&mut self, key: &SessionKey, capacity: usize) {
        self.preparing.insert(key.clone());
        self.arm_if_capacity(capacity);
    }

    /// Forget a preparing key after it has attached and entered QUIESCING, or
    /// after its attempt/session ended. This is the slot-release edge that
    /// allows a paced refill without scanning every session.
    pub(super) fn remove_preparing(&mut self, key: &SessionKey, capacity: usize) {
        if self.preparing.remove(key) {
            self.arm_if_capacity(capacity);
        }
    }

    /// Remove a key from the temporary preparing set if an actor transition
    /// already moved it out of `Preparing`. This checks one key only; callers
    /// use it on known transition paths, while a policy tick refreshes the
    /// complete set.
    pub(super) fn reconcile_preparing(
        &mut self,
        key: &SessionKey,
        still_preparing: bool,
        capacity: usize,
    ) {
        if !still_preparing {
            self.remove_preparing(key, capacity);
        }
    }

    /// Return the next due entry while a slot is available. Entries are
    /// removed before the actor validates their live session/epoch/readiness;
    /// stale or newly-unready entries are therefore harmless and cannot be
    /// retried in a 25 ms loop.
    pub(super) fn pop_if_slot(&mut self, capacity: usize) -> Option<DeferredRotation> {
        (self.preparing.len() < capacity).then(|| self.backlog.pop_front())?
    }

    /// The timer fired. It is consumed before actor validation; `finish` below
    /// decides whether another paced wake is appropriate.
    pub(super) fn take_wake(&mut self) {
        self.wake_at = None;
    }

    /// Stop this refill episode, normally because readiness became false
    /// after the 500 ms tick. The next policy tick re-evaluates readiness and
    /// records at most one deferral episode for the session.
    pub(super) fn stop_episode(&mut self) {
        self.backlog.clear();
        self.wake_at = None;
    }

    pub(super) fn finish(&mut self, capacity: usize) {
        self.arm_if_capacity(capacity);
    }

    fn arm_if_capacity(&mut self, capacity: usize) {
        if self.backlog.is_empty() || self.preparing.len() >= capacity {
            self.wake_at = None;
        } else if self.wake_at.is_none() {
            self.wake_at = Some(Instant::now() + SCHEDULED_ROTATION_REFILL_INTERVAL);
        }
    }
}

/// Sort oldest due time first, then use the complete session identity for a
/// stable and fair tie break. This is the same order used by the policy tick;
/// keeping it here makes the temporary refill backlog's fairness explicit.
pub(super) fn sort_longest_due_first(entries: &mut [DeferredRotation]) {
    entries.sort_by(|left, right| {
        left.due_at
            .cmp(&right.due_at)
            .then_with(|| compare_session_keys(&left.key, &right.key))
    });
}

fn compare_session_keys(left: &SessionKey, right: &SessionKey) -> Ordering {
    left.tenant_id
        .cmp(&right.tenant_id)
        .then_with(|| left.device_id.cmp(&right.device_id))
        .then_with(|| left.session_id.cmp(&right.session_id))
        .then_with(|| left.epoch.cmp(&right.epoch))
}

/// Sleep until the current refill deadline, or remain pending when the actor
/// has no refill episode. Keeping this helper in the module mirrors the other
/// actor-owned deadline indexes and makes the no-busy-loop behavior testable.
pub(super) async fn sleep_until_refill_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant as StdInstant};

    use super::{
        DeferredRotation, SCHEDULED_ROTATION_REFILL_INTERVAL, ScheduledRotationRefill,
        sort_longest_due_first,
    };
    use crate::actor::SessionKey;
    use tokio::time::Instant;
    use uuid::Uuid;

    fn key(index: usize) -> SessionKey {
        SessionKey {
            tenant_id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(index as u128 + 1),
            session_id: format!("fleet-{index}"),
            epoch: 1,
        }
    }

    #[test]
    fn deferred_entries_are_longest_due_first_with_stable_ties() {
        let now = StdInstant::now();
        let mut entries = vec![
            DeferredRotation {
                due_at: now + Duration::from_secs(2),
                key: key(2),
            },
            DeferredRotation {
                due_at: now,
                key: key(2),
            },
            DeferredRotation {
                due_at: now,
                key: key(1),
            },
        ];
        sort_longest_due_first(&mut entries);
        assert_eq!(entries[0].key, key(1));
        assert_eq!(entries[1].key, key(2));
        assert_eq!(entries[2].due_at, now + Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn thirty_two_entries_refill_faster_than_the_policy_tick_after_slot_release() {
        const CAPACITY: usize = 8;
        const FLEET: usize = 32;
        let now = StdInstant::now();
        let deferred = (0..FLEET)
            .map(|index| DeferredRotation {
                due_at: now,
                key: key(index),
            })
            .collect();
        let mut refill = ScheduledRotationRefill::default();
        refill.begin_tick([], deferred, CAPACITY);
        // The first eight are the ordinary 500 ms policy-tick batch; the
        // following batches are the paced refill path.
        refill.take_wake();

        let started_at = Instant::now();
        let mut started = 0;
        for batch in 0..4 {
            for _ in 0..CAPACITY {
                let entry = refill.pop_if_slot(CAPACITY).expect("a deferred entry");
                refill.record_scheduled_start(&entry.key, CAPACITY);
                started += 1;
            }
            assert_eq!(refill.preparing_len(), CAPACITY);
            if batch == 3 {
                break;
            }
            for index in (batch * CAPACITY)..((batch + 1) * CAPACITY) {
                refill.remove_preparing(&key(index), CAPACITY);
            }
            let deadline = refill.next_deadline().expect("slot release arms refill");
            assert_eq!(
                deadline,
                Instant::now() + SCHEDULED_ROTATION_REFILL_INTERVAL
            );
            tokio::time::advance(SCHEDULED_ROTATION_REFILL_INTERVAL).await;
            refill.take_wake();
        }
        assert_eq!(started, FLEET);
        assert!(
            Instant::now() < started_at + Duration::from_millis(500),
            "all four batches must complete within one policy interval"
        );
        assert!(refill.is_empty());
    }

    #[test]
    fn invalidation_cancels_backlog_and_timer() {
        let now = StdInstant::now();
        let mut refill = ScheduledRotationRefill::default();
        refill.begin_tick(
            [],
            vec![DeferredRotation {
                due_at: now,
                key: key(0),
            }],
            8,
        );
        assert!(!refill.is_empty());
        assert!(refill.next_deadline().is_some());
        refill.invalidate();
        assert!(refill.is_empty());
        assert!(refill.next_deadline().is_none());
        assert_eq!(refill.preparing_len(), 0);
    }

    #[test]
    fn a_full_preparing_set_does_not_arm_a_busy_timer() {
        let now = StdInstant::now();
        let mut refill = ScheduledRotationRefill::default();
        refill.begin_tick(
            (0..8).map(key),
            vec![DeferredRotation {
                due_at: now,
                key: key(8),
            }],
            8,
        );
        assert!(refill.next_deadline().is_none());
        refill.remove_preparing(&key(0), 8);
        assert!(refill.next_deadline().is_some());
    }
}
