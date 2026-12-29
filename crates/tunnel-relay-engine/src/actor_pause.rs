//! Notice that the relay stood still (LOSS-12).
//!
//! The policy tick is due every [`MAINTENANCE_TICK`]. When one comes far too
//! late, nothing was renewed meanwhile: the process was stopped, its computer
//! slept, or its threads waited for one another. Sessions that end soon after
//! are then explained by this and not by Redis or the exits.

use super::MAINTENANCE_TICK;
use chrono::{DateTime, Utc};
use std::time::{Duration, Instant};

/// How much later than due a tick has to come. A renewal is due after a third
/// of the lease, 6 s for the shortest one, so a shorter stop costs none.
pub(super) const NOTICED: Duration = Duration::from_secs(5);

/// How much too late a tick came, by each clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Pause {
    /// By the clock that leases are timed with here. It stands still while the
    /// computer sleeps.
    pub(super) steady: Duration,
    /// By the time of day, which Redis ends leases by. It also jumps when
    /// somebody sets it.
    pub(super) wall: Duration,
}

impl Pause {
    pub(super) fn longest(self) -> Duration {
        self.steady.max(self.wall)
    }
}

#[derive(Debug, Default)]
pub(super) struct PauseWatch {
    last: Option<(Instant, DateTime<Utc>)>,
}

impl PauseWatch {
    /// A tick begins. Says so if the relay stood still before it.
    pub(super) fn tick(&mut self, now: Instant, wall: DateTime<Utc>) -> Option<Pause> {
        let (last, last_wall) = self.last.replace((now, wall))?;
        let late = |passed: Duration| passed.saturating_sub(MAINTENANCE_TICK);
        let pause = Pause {
            steady: late(now.saturating_duration_since(last)),
            // Set back, it says nothing.
            wall: late((wall - last_wall).to_std().unwrap_or_default()),
        };
        (pause.longest() >= NOTICED).then_some(pause)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pause_shows_on_either_clock() {
        let (start, wall) = (Instant::now(), Utc::now());
        let at = |steady: f64, by_day: f64| {
            let mut watch = PauseWatch::default();
            assert_eq!(
                watch.tick(start, wall),
                None,
                "the first tick is never late"
            );
            let day = chrono::TimeDelta::milliseconds((by_day * 1_000.0) as i64);
            let first = watch.tick(start + Duration::from_secs_f64(steady), wall + day);
            // Each pause is told once.
            let next = watch.tick(
                start + Duration::from_secs_f64(steady) + MAINTENANCE_TICK,
                wall + day + chrono::TimeDelta::milliseconds(500),
            );
            assert_eq!(next, None);
            first.map(|pause| pause.longest().as_secs_f64())
        };
        assert_eq!(at(0.5, 0.5), None);
        // Late under load, and no renewal missed.
        assert_eq!(at(5.4, 5.4), None);
        assert_eq!(at(5.5, 5.5), Some(5.0));
        assert_eq!(at(40.5, 40.5), Some(40.0));
        // The computer slept.
        assert_eq!(at(0.5, 60.5), Some(60.0));
        // The time of day was set back, alone or during a pause.
        assert_eq!(at(0.5, -3_600.0), None);
        assert_eq!(at(30.5, -3_600.0), Some(30.0));
    }
}
