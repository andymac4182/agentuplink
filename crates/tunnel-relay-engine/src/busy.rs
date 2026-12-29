//! Whether this relay's processors have time to spare. Compressing a body
//! costs more of it than sending the body as it is, so a relay that has none
//! left stops for new calls (docs/compression.md).
//!
//! The signal is the part of the time in which the runtime's worker threads
//! had work. A thread that waits for a processor counts too, so this also
//! sees a container's limit, and a host that takes processor time away.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use tokio::runtime::RuntimeMetrics;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

const SAMPLE_INTERVAL: Duration = Duration::from_millis(100);
/// Shares and averages are in thousandths.
const FULL: u32 = 1_000;

/// The average share of busy time, and what it led to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Load {
    Spare(u32),
    Busy(u32),
}

impl Load {
    const START: Self = Self::Spare(0);

    /// Weighs a new sample at three tenths: a jump shows after about a third
    /// of a second. Busy at `max_percent`, and not again until the load is
    /// down to 45 of each 85 parts of that: plain bodies take up to 1.7 times
    /// less work, which alone must not start compression again.
    const fn on_sample(self, share: u32, max_percent: u8) -> Self {
        let (Self::Spare(before) | Self::Busy(before)) = self;
        let share = if share > FULL { FULL } else { share };
        let average = (before * 7 + share * 3) / 10;
        let stop = max_percent as u32 * FULL / 100;
        match self {
            Self::Spare(_) if average >= stop => Self::Busy(average),
            Self::Busy(_) if average < stop * 45 / 85 => Self::Spare(average),
            Self::Spare(_) => Self::Spare(average),
            Self::Busy(_) => Self::Busy(average),
        }
    }

    const fn is_busy(self) -> bool {
        matches!(self, Self::Busy(_))
    }
}

/// Read when a call opens. Without [`BusySwitch::watch`] it never says busy.
#[derive(Clone, Debug, Default)]
pub(crate) struct BusySwitch(Arc<AtomicBool>);

impl BusySwitch {
    pub(crate) fn is_busy(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set(&self, busy: bool) {
        self.0.store(busy, Ordering::Relaxed);
    }

    /// Follow this runtime's load until the relay stops or is dropped. At 100
    /// percent the operator wants no switch, so nothing runs.
    pub(crate) fn watch(&self, max_percent: u8, shutdown: CancellationToken) {
        if max_percent >= 100 {
            return;
        }
        let switch = Arc::downgrade(&self.0);
        tokio::spawn(shutdown.run_until_cancelled_owned(async move {
            let runtime = tokio::runtime::Handle::current().metrics();
            let mut ticks = tokio::time::interval(SAMPLE_INTERVAL);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticks.tick().await;
            let (mut load, mut before) = (Load::START, sample(&runtime));
            loop {
                ticks.tick().await;
                let Some(switch) = switch.upgrade() else {
                    return;
                };
                let now = sample(&runtime);
                let next = load.on_sample(share(before, now, runtime.num_workers()), max_percent);
                if next.is_busy() != load.is_busy() {
                    tracing::info!(
                        busy = next.is_busy(),
                        max_percent,
                        phase = "http_body_zstd_busy",
                    );
                }
                switch.store(next.is_busy(), Ordering::Relaxed);
                (load, before) = (next, now);
            }
        }));
    }
}

/// The time, and how long all workers together have been busy.
fn sample(runtime: &RuntimeMetrics) -> (Instant, Duration) {
    let busy = (0..runtime.num_workers())
        .map(|worker| runtime.worker_total_busy_duration(worker))
        .sum();
    (Instant::now(), busy)
}

fn share(before: (Instant, Duration), now: (Instant, Duration), workers: usize) -> u32 {
    let room = (now.0 - before.0).as_micros() * workers as u128;
    let busy = now.1.saturating_sub(before.1).as_micros();
    let full = u128::from(FULL);
    (busy * full)
        .checked_div(room)
        .map_or(0, |share| share.min(full) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The switch after each run of equal samples.
    fn follow(max_percent: u8, runs: &[(u32, usize)]) -> Vec<bool> {
        let mut load = Load::START;
        runs.iter()
            .map(|&(share, times)| {
                for _ in 0..times {
                    load = load.on_sample(share, max_percent);
                }
                load.is_busy()
            })
            .collect()
    }

    #[test]
    fn it_stops_at_the_limit_and_starts_again_only_far_below_it() {
        let runs = [
            (500, 100),
            (1000, 1),  // one full tenth of a second is no load
            (860, 100), // just above the limit
            (460, 100), // what plain bodies saved
            (440, 100), // the load is gone
            (840, 100),
            (5000, 10), // counted late: no more than full
            (0, 2),
            (0, 1),
        ];
        let expected = [false, false, true, true, false, false, true, true, false];
        assert_eq!(follow(85, &runs), expected);
    }

    #[test]
    fn a_full_relay_is_seen_within_a_second_and_a_low_limit_works_too() {
        assert_eq!(follow(85, &[(1000, 5), (1000, 1)]), [false, true]);
        assert_eq!(
            follow(1, &[(5, 50), (20, 50), (0, 50)]),
            [false, true, false]
        );
        assert_eq!(follow(99, &[(980, 100), (1000, 100)]), [false, true]);
    }

    #[test]
    fn a_share_counts_every_worker_and_survives_odd_clocks() {
        let start = Instant::now();
        let at = |millis, busy| {
            let time = start + Duration::from_millis(millis);
            (time, Duration::from_millis(busy))
        };
        assert_eq!(share(at(0, 0), at(100, 100), 1), 1000);
        assert_eq!(share(at(0, 50), at(100, 250), 4), 500);
        assert_eq!(share(at(0, 0), at(100, 900), 1), 1000);
        assert_eq!(share(at(0, 100), at(100, 0), 1), 0);
        assert_eq!(share(at(0, 0), at(0, 10), 1), 0);
    }

    /// With real threads: full, then idle, then stopped with the relay.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn it_follows_the_threads_of_this_runtime() {
        async fn until(switch: &BusySwitch, busy: bool) {
            let wait = async {
                while switch.is_busy() != busy {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            let limit = Duration::from_secs(20);
            tokio::time::timeout(limit, wait).await.expect("a change");
        }
        let (switch, shutdown) = (BusySwitch::default(), CancellationToken::new());
        // Far below the default, so that a slow test machine changes nothing.
        switch.watch(60, shutdown.clone());
        assert!(!switch.is_busy());
        let work = CancellationToken::new();
        for _ in 0..4 {
            let work = work.clone();
            tokio::spawn(async move {
                while !work.is_cancelled() {
                    let start = std::time::Instant::now();
                    while start.elapsed() < Duration::from_millis(1) {
                        std::hint::spin_loop();
                    }
                    tokio::task::yield_now().await;
                }
            });
        }
        until(&switch, true).await;
        work.cancel();
        until(&switch, false).await;
        shutdown.cancel();
        let held = Arc::downgrade(&switch.0);
        drop(switch);
        assert!(held.upgrade().is_none(), "the watcher keeps nothing alive");
    }
}
