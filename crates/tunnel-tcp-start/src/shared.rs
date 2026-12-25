//! Counters of one relay or exit, and the limits of the whole process.
//! Atomics only.

use std::{
    array,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use tokio::time::Instant;

use crate::state::{Handover, Refusal};

/// Routine samples per clock second, for the whole process.
const SAMPLES_PER_SECOND: u64 = 2_000;

pub(crate) static PROCESS: Process = Process::new();

#[derive(Debug)]
pub(crate) struct Process {
    /// The answer of the one check at startup.
    pub usable: OnceLock<bool>,
    /// A return to CUBIC has failed, so no new socket may leave it.
    stopped: AtomicBool,
    first_sample: OnceLock<Instant>,
    /// The second in the high half, and its number of samples in the low half.
    samples: AtomicU64,
}

impl Process {
    pub(crate) const fn new() -> Self {
        Self {
            usable: OnceLock::new(),
            stopped: AtomicBool::new(false),
            first_sample: OnceLock::new(),
            samples: AtomicU64::new(0),
        }
    }

    pub(crate) fn is_usable(&self) -> bool {
        !self.stopped.load(Relaxed) && self.usable.get() == Some(&true)
    }

    /// True for the first caller only.
    pub(crate) fn stop(&self) -> bool {
        !self.stopped.swap(true, Relaxed)
    }

    /// Take one of this second's samples, if any is left.
    pub(crate) fn take_sample(&self, now: Instant) -> bool {
        let first = *self.first_sample.get_or_init(|| now);
        let second = now.saturating_duration_since(first).as_secs() << 32;
        self.samples
            .try_update(Relaxed, Relaxed, |used| {
                // A thread with a slightly older time counts in the new second.
                if second > used & !u64::from(u32::MAX) {
                    Some(second + 1)
                } else if used & u64::from(u32::MAX) < SAMPLES_PER_SECOND {
                    Some(used + 1)
                } else {
                    None
                }
            })
            .is_ok()
    }
}

/// `reno` comes first, then one name for each `Refusal`.
const RESULTS: [&str; 8] = [
    "reno",
    "short_rtt",
    "not_cubic",
    "finite_ssthresh",
    "no_rtt",
    "unsupported",
    "lookup_failed",
    "set_failed",
];
const HANDOVERS: [&str; 4] = ["loss", "loss_slow", "sample_failed", "stale"];

impl Handover {
    pub(crate) fn name(self) -> &'static str {
        HANDOVERS[self as usize]
    }
}

#[derive(Debug)]
pub(crate) struct Shared {
    pub process: &'static Process,
    pub long_link: Duration,
    results: [AtomicU64; 8],
    handovers: [AtomicU64; 4],
    pub undos: AtomicU64,
    active: AtomicU64,
    pub lookups_failed: AtomicU64,
    pub sets_failed: AtomicU64,
}

impl Shared {
    pub(crate) fn new(process: &'static Process, long_link: Duration) -> Self {
        Self {
            process,
            long_link,
            results: Default::default(),
            handovers: Default::default(),
            undos: AtomicU64::new(0),
            active: AtomicU64::new(0),
            lookups_failed: AtomicU64::new(0),
            sets_failed: AtomicU64::new(0),
        }
    }

    pub(crate) fn count_refusal(&self, refusal: Refusal) {
        self.results[1 + refusal as usize].fetch_add(1, Relaxed);
    }

    pub(crate) fn count_handover(&self, reason: Handover) {
        self.handovers[reason as usize].fetch_add(1, Relaxed);
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        Snapshot {
            results: array::from_fn(|at| (RESULTS[at], self.results[at].load(Relaxed))),
            handovers: array::from_fn(|at| (HANDOVERS[at], self.handovers[at].load(Relaxed))),
            undos: self.undos.load(Relaxed),
            active: self.active.load(Relaxed),
            lookups_failed: self.lookups_failed.load(Relaxed),
            sets_failed: self.sets_failed.load(Relaxed),
        }
    }
}

/// One socket that this crate has put on Reno.
#[derive(Debug)]
pub(crate) struct Active(Arc<Shared>);

impl Active {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        shared.results[0].fetch_add(1, Relaxed);
        shared.active.fetch_add(1, Relaxed);
        Self(shared)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

/// Counters for metrics and status. The names are fixed label values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// What happened to each checked socket.
    pub results: [(&'static str, u64); 8],
    /// Returns to CUBIC, by reason.
    pub handovers: [(&'static str, u64); 4],
    /// Losses that the kernel took back.
    pub undos: u64,
    /// Sockets on Reno now.
    pub active: u64,
    /// Every failed lookup.
    pub lookups_failed: u64,
    /// Every failed change of the algorithm.
    pub sets_failed: u64,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            results: RESULTS.map(|name| (name, 0)),
            handovers: HANDOVERS.map(|name| (name, 0)),
            undos: 0,
            active: 0,
            lookups_failed: 0,
            sets_failed: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_their_reasons() {
        let shared = Shared::new(&PROCESS, Duration::ZERO);
        let count = |entries: &[(&'static str, u64)]| {
            entries
                .iter()
                .filter(|entry| entry.1 == 1)
                .map(|entry| entry.0)
                .collect::<Vec<_>>()
        };
        for (refusal, name) in [
            (Refusal::ShortRtt, "short_rtt"),
            (Refusal::NotCubic, "not_cubic"),
            (Refusal::FiniteSsthresh, "finite_ssthresh"),
            (Refusal::NoRtt, "no_rtt"),
            (Refusal::Unsupported, "unsupported"),
            (Refusal::LookupFailed, "lookup_failed"),
            (Refusal::SetFailed, "set_failed"),
        ] {
            shared.count_refusal(refusal);
            assert_eq!(count(&shared.snapshot().results).last(), Some(&name));
        }
        for (reason, name) in [
            (Handover::Loss, "loss"),
            (Handover::LossSlow, "loss_slow"),
            (Handover::SampleFailed, "sample_failed"),
            (Handover::Stale, "stale"),
        ] {
            shared.count_handover(reason);
            assert_eq!(reason.name(), name);
            assert_eq!(count(&shared.snapshot().handovers).last(), Some(&name));
        }
    }

    #[test]
    fn a_second_allows_two_thousand_samples() {
        let process = Process::new();
        let start = Instant::now();
        let take = |at: Duration| {
            (0..3_000)
                .filter(|_| process.take_sample(start + at))
                .count()
        };
        assert_eq!(take(Duration::ZERO), 2_000);
        assert_eq!(take(Duration::from_millis(999)), 0);
        assert_eq!(take(Duration::from_secs(1)), 2_000);
        // A late reader of the clock gets nothing extra.
        assert_eq!(take(Duration::from_millis(999)), 0);
        assert_eq!(take(Duration::from_secs(60)), 2_000);
    }

    #[test]
    fn threads_share_one_limit() {
        let process = Process::new();
        let now = Instant::now();
        let taken: usize = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| (0..1_500).filter(|_| process.take_sample(now)).count()))
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .sum()
        });
        assert_eq!(taken, 2_000);
    }
}
