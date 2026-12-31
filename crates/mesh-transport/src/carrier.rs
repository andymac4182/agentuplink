//! Ordered carrier preference and bounded failback backoff.
//!
//! This module selects connection candidates only. It does not retry
//! application requests or decide whether a failed request was dispatched.

use std::{collections::HashMap, hash::Hash, time::Duration};

const MAX_BACKOFF_MULTIPLIER: u32 = 20;

/// A change to the carrier preferred for a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierUpdate {
    /// The carrier was already current, invalid, or could not be remembered.
    Ignored,
    /// The first working carrier was learned for this destination.
    Learned {
        /// Index in the caller's approved carrier list.
        carrier: usize,
    },
    /// A different carrier connected and became current.
    Changed {
        /// Previous index in the caller's approved carrier list.
        previous: usize,
        /// New index in the caller's approved carrier list.
        carrier: usize,
    },
}

#[derive(Clone, Copy)]
struct Choice {
    carrier: usize,
    since: Duration,
    retry_at: Duration,
    wait: Duration,
}

/// Per-destination carrier preference with bounded remembered state.
///
/// Carrier indices refer to the caller's approved list. `now` values supplied
/// to [`connected`](Self::connected) and [`try_better`](Self::try_better) must
/// come from one monotonic clock with an arbitrary common origin. The map
/// retains at most `max_destinations` entries; when full, it forgets the
/// destination with the oldest successful connection.
pub struct CarrierChoices<K> {
    carrier_count: usize,
    max_destinations: usize,
    first_wait: Duration,
    known: HashMap<K, Choice>,
}

impl<K: Eq + Hash + Clone> CarrierChoices<K> {
    /// Create preference state for one caller-ordered carrier list.
    ///
    /// A list with fewer than two carriers needs no remembered preference.
    /// A zero destination bound disables remembering. Backoff is capped at
    /// twenty times `first_wait`.
    #[must_use]
    pub fn new(carrier_count: usize, max_destinations: usize, first_wait: Duration) -> Self {
        Self {
            carrier_count,
            max_destinations,
            first_wait,
            known: HashMap::new(),
        }
    }

    /// Return the last working carrier, or the caller's first carrier.
    #[must_use]
    pub fn begin_with(&self, destination: &K) -> usize {
        self.known
            .get(destination)
            .map_or(0, |choice| choice.carrier)
    }

    /// Record a completed connection and return whether the preference changed.
    ///
    /// The caller supplies the carrier's index in its approved list and a
    /// monotonic clock reading. Indices outside that list are ignored.
    pub fn connected(&mut self, destination: &K, carrier: usize, now: Duration) -> CarrierUpdate {
        if self.carrier_count < 2 || carrier >= self.carrier_count {
            return CarrierUpdate::Ignored;
        }

        if let Some(choice) = self.known.get_mut(destination) {
            let previous = choice.carrier;
            if previous == carrier {
                return CarrierUpdate::Ignored;
            }
            // If a better carrier fails again soon, make the next return less
            // frequent. A long healthy interval resets the next failure.
            if carrier > previous {
                choice.wait = recovered_carrier_backoff(
                    choice.wait,
                    self.first_wait,
                    now.saturating_sub(choice.since),
                );
            }
            choice.carrier = carrier;
            choice.since = now;
            choice.retry_at = now.saturating_add(choice.wait);
            return CarrierUpdate::Changed { previous, carrier };
        }

        if self.max_destinations == 0 {
            return CarrierUpdate::Ignored;
        }
        if self.known.len() >= self.max_destinations {
            let oldest = self
                .known
                .iter()
                .min_by_key(|(_, choice)| choice.since)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.known.remove(&oldest);
            }
        }
        self.known.insert(
            destination.clone(),
            Choice {
                carrier,
                since: now,
                retry_at: now.saturating_add(self.first_wait),
                wait: self.first_wait,
            },
        );
        CarrierUpdate::Learned { carrier }
    }

    /// Whether a better carrier may be tried beside the current connection.
    ///
    /// If `room` is false, the backoff is not consumed. The caller owns the
    /// connection permit and the deadline for this candidate dial.
    pub fn try_better(&mut self, destination: &K, now: Duration, room: bool) -> bool {
        if !room {
            return false;
        }
        let longest_wait = self.first_wait.saturating_mul(MAX_BACKOFF_MULTIPLIER);
        match self.known.get_mut(destination) {
            Some(choice) if choice.retry_at <= now => {
                choice.wait = next_carrier_backoff(choice.wait, self.first_wait).min(longest_wait);
                choice.retry_at = now.saturating_add(choice.wait);
                true
            }
            _ => false,
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.known.len()
    }
}

/// Order candidate indices with the preferred carrier first.
///
/// The remaining indices retain caller order. An out-of-range preference
/// starts at index zero; an empty list returns an empty vector.
#[must_use]
pub fn attempt_order(carrier_count: usize, preferred: usize) -> Vec<usize> {
    if carrier_count == 0 {
        return Vec::new();
    }
    let preferred = if preferred < carrier_count {
        preferred
    } else {
        0
    };
    std::iter::once(preferred)
        .chain((0..carrier_count).filter(|carrier| *carrier != preferred))
        .collect()
}

/// Delay before the next approved carrier gets a chance to connect.
///
/// `waiting` counts candidates after the current attempt. Budget an equal
/// share of the remaining setup time for each, capped by the caller's
/// preferred head start. Round down to keep later candidates inside the
/// same deadline. An unrepresentable candidate count gets no head start.
/// The caller still owns admission and cancellation of every dial.
#[must_use]
pub fn carrier_head_start(remaining: Duration, waiting: usize, maximum: Duration) -> Duration {
    let Some(attempts) = waiting.checked_add(1).and_then(|n| u32::try_from(n).ok()) else {
        return Duration::ZERO;
    };
    (remaining / attempts).min(maximum)
}

/// Double a retry wait, capped at twenty times its initial value.
#[must_use]
pub fn next_carrier_backoff(current: Duration, initial: Duration) -> Duration {
    current
        .saturating_mul(2)
        .min(initial.saturating_mul(MAX_BACKOFF_MULTIPLIER))
}

/// Back off after a recovered carrier fails again, resetting after a long run.
#[must_use]
pub fn recovered_carrier_backoff(
    current: Duration,
    initial: Duration,
    active_for: Duration,
) -> Duration {
    let longest = initial.saturating_mul(MAX_BACKOFF_MULTIPLIER);
    if active_for > longest {
        initial
    } else {
        next_carrier_backoff(current, initial).min(longest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_head_start_never_borrows_setup_time_from_the_next_candidate() {
        let cap = Duration::from_secs(1);
        let ms = Duration::from_millis;
        assert_eq!(carrier_head_start(ms(250), 1, cap), ms(125));
        assert_eq!(carrier_head_start(ms(900), 2, cap), ms(300));
        assert_eq!(carrier_head_start(ms(4000), 1, cap), cap);
        assert_eq!(carrier_head_start(ms(25), 0, cap), ms(25));
        assert_eq!(carrier_head_start(Duration::MAX, 1, cap), cap);
        assert_eq!(
            carrier_head_start(Duration::MAX, usize::MAX, cap),
            Duration::ZERO
        );
        assert_eq!(carrier_head_start(Duration::ZERO, 1, cap), Duration::ZERO);
        assert_eq!(carrier_head_start(ms(1), 1, Duration::ZERO), Duration::ZERO);
        assert_eq!(
            carrier_head_start(Duration::from_nanos(5), 2, cap),
            Duration::from_nanos(1)
        );
    }

    const WAIT: Duration = Duration::from_secs(30);

    fn fixture_choices(max_destinations: usize) -> CarrierChoices<u16> {
        CarrierChoices::new(2, max_destinations, WAIT)
    }

    fn next_try(choices: &mut CarrierChoices<u16>, destination: &u16, from: Duration) -> Duration {
        (0..100_000)
            .map(Duration::from_secs)
            .find(|passed| choices.try_better(destination, from.saturating_add(*passed), true))
            .expect("tried again")
    }

    #[test]
    fn attempt_order_preserves_the_callers_order() {
        assert_eq!(attempt_order(3, 0), [0, 1, 2]);
        assert_eq!(attempt_order(3, 2), [2, 0, 1]);
        assert_eq!(attempt_order(1, 0), [0]);
        assert_eq!(attempt_order(3, usize::MAX), [0, 1, 2]);
        assert!(attempt_order(0, 0).is_empty());
    }

    #[test]
    fn an_away_preferred_carrier_is_tried_less_and_less_often() {
        let mut choices = fixture_choices(4);
        let destination = 1;
        let mut now = Duration::ZERO;
        assert_eq!(
            choices.connected(&destination, 1, now),
            CarrierUpdate::Learned { carrier: 1 }
        );
        assert_eq!(choices.begin_with(&destination), 1);
        for expected in [30, 60, 120, 240, 480, 600, 600] {
            let waited = next_try(&mut choices, &destination, now);
            assert_eq!(waited, Duration::from_secs(expected));
            now += waited;
        }
    }

    #[test]
    fn a_carrier_that_comes_and_goes_does_not_drag_calls_with_it() {
        let mut choices = fixture_choices(4);
        let destination = 1;
        let start = Duration::ZERO;
        let mut now = start;
        assert_eq!(
            choices.connected(&destination, 0, now),
            CarrierUpdate::Learned { carrier: 0 }
        );
        let mut changes = 0;
        while now < start + Duration::from_secs(3_600) {
            now += Duration::from_secs(1);
            assert_eq!(
                choices.connected(&destination, 1, now),
                CarrierUpdate::Changed {
                    previous: 0,
                    carrier: 1,
                }
            );
            now += next_try(&mut choices, &destination, now);
            assert_eq!(
                choices.connected(&destination, 0, now),
                CarrierUpdate::Changed {
                    previous: 1,
                    carrier: 0,
                }
            );
            changes += 1;
        }
        assert!(changes <= 10, "{changes} returns in an hour");

        now += WAIT * (MAX_BACKOFF_MULTIPLIER + 1);
        assert!(matches!(
            choices.connected(&destination, 1, now),
            CarrierUpdate::Changed {
                previous: 0,
                carrier: 1,
            }
        ));
        assert_eq!(next_try(&mut choices, &destination, now), WAIT);
    }

    #[test]
    fn remembered_destinations_are_bounded_and_bad_indices_are_ignored() {
        let mut choices = fixture_choices(4);
        let now = Duration::ZERO;
        for destination in 1..=9 {
            assert!(matches!(
                choices.connected(
                    &destination,
                    1,
                    now + Duration::from_secs(u64::from(destination))
                ),
                CarrierUpdate::Learned { carrier: 1 }
            ));
        }
        assert_eq!(choices.len(), 4);
        assert_eq!(choices.connected(&10, 2, now), CarrierUpdate::Ignored);

        let mut disabled = fixture_choices(0);
        assert_eq!(disabled.connected(&1, 1, now), CarrierUpdate::Ignored);
        assert_eq!(disabled.len(), 0);
    }

    #[test]
    fn a_full_pool_does_not_consume_the_failback_wait() {
        let mut choices = fixture_choices(4);
        let destination = 1;
        choices.connected(&destination, 1, Duration::ZERO);
        assert!(!choices.try_better(&destination, WAIT, false));
        assert!(choices.try_better(&destination, WAIT, true));
    }

    #[test]
    fn pure_backoff_transitions_are_bounded_and_reset_after_a_long_run() {
        let initial = Duration::from_secs(30);
        assert_eq!(
            next_carrier_backoff(initial, initial),
            Duration::from_secs(60)
        );
        assert_eq!(
            recovered_carrier_backoff(Duration::from_secs(600), initial, Duration::from_secs(601),),
            initial
        );
        assert_eq!(
            recovered_carrier_backoff(Duration::from_secs(600), initial, Duration::from_secs(600),),
            Duration::from_secs(600)
        );
    }
}
