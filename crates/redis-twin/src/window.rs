//! Bound simultaneous batches by observing one flushed batch at a time.
//! An observation spans the remaining replies of all older batches as well
//! as its own. Repeated high delay with spare work can indicate a long link.
//! Delay increasing with depth suggests that we are queuing at the server.
use crate::Config;
use tokio::time::Instant;

const INITIAL: usize = 2;
// Ignore sub-millisecond exchanges. A stalled command is not evidence for
// opening more slots, even if it is the first exchange on this connection.
const MIN_US: u32 = 1_000;
const MAX_US: u32 = 40_000;

pub(crate) struct Window {
    ceiling: usize,
    limit: usize,
    sample: Option<Sample>,
    baseline_us: u32,
    age: u8,
    steady: u8,
    delayed: u8,
    cooldown: u8,
}

struct Sample {
    start: Instant,
    remaining: usize,
    held: bool,
}

impl Window {
    pub fn new(ceiling: usize) -> Self {
        Self {
            ceiling,
            limit: ceiling.min(INITIAL),
            sample: None,
            baseline_us: 0,
            age: 0,
            steady: 0,
            delayed: 0,
            cooldown: 0,
        }
    }

    /// Extra batches borrow from the same pool of callers as queued work.
    /// Both the highest waiting and active cancellation indices must fit,
    /// even when every issued request is cancelled before its reply comes.
    pub fn callers(config: &Config) -> usize {
        let initial = config.max_batches.min(INITIAL) * config.batch_commands;
        (config.queue + 1 + initial).max(config.max_batches * config.batch_commands)
    }

    #[inline]
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// A batch may finish before its flush, e.g. on a buffered transport.
    /// The driver cannot stage another batch until that flush completes.
    pub fn flushed(&mut self, batches: usize, oversized: bool) {
        if self.ceiling <= INITIAL {
            return;
        }
        if oversized {
            self.conservative();
            return;
        }
        // Sample an initial baseline, then leave single-call lanes alone.
        // At raised depth, keep listening even when demand falls off.
        if batches != 0
            && self.sample.is_none()
            && (batches >= self.limit || self.limit > INITIAL || self.baseline_us == 0)
        {
            self.sample = Some(Sample {
                start: Instant::now(),
                remaining: batches,
                held: false,
            });
        }
    }

    /// Only a complete physical batch advances the sample. In particular,
    /// expiring a producer or decoding part of a pipeline changes nothing.
    #[inline]
    pub fn drained(&mut self, batches: usize, now: Instant, waiting: impl FnOnce() -> bool) {
        let Some(sample) = &mut self.sample else {
            return;
        };
        debug_assert!(sample.remaining <= batches);
        if batches >= self.limit && !sample.held {
            sample.held = waiting();
        }
        sample.remaining -= 1;
        if sample.remaining == 0 {
            let sample = self.sample.take().expect("measured batch");
            let us = now.saturating_duration_since(sample.start).as_micros();
            self.observe(us.clamp(1, u32::MAX as u128) as u32, sample.held);
        }
    }

    pub fn conservative(&mut self) {
        self.limit = self.ceiling.min(INITIAL);
        self.sample = None;
        self.steady = 0;
        self.delayed = 0;
        self.cooldown = 4;
    }

    fn observe(&mut self, us: u32, held: bool) {
        if us > MAX_US {
            self.conservative();
            return;
        }

        // Refresh the floor only at low depth. A deep queue must not
        // redefine its own increased delay as the cost of crossing the link.
        if self.baseline_us == 0
            || us <= self.baseline_us
            || (self.limit == INITIAL && self.age >= 16)
        {
            self.baseline_us = us;
            self.age = 0;
        } else if self.limit == INITIAL {
            self.age += 1;
        }
        let base = self.baseline_us;
        if us < MIN_US || base < MIN_US {
            self.limit = INITIAL;
            self.steady = 0;
            self.delayed = 0;
            return;
        }

        // Two elevated samples filter a scheduling hiccup. Wait a few more
        // rounds before retrying a depth that just caused excess delay.
        if us > base + base / 2 + 250 {
            self.steady = 0;
            self.delayed += 1;
            if self.delayed >= 2 {
                self.limit = (self.limit / 2).max(INITIAL);
                self.cooldown = 4;
                self.delayed = 0;
            }
            return;
        }
        self.delayed = 0;
        if self.cooldown != 0 {
            self.cooldown -= 1;
            return;
        }
        if !held || us > base + base / 4 + 250 {
            self.steady = 0;
            return;
        }
        self.steady += 1;
        if self.steady == 2 {
            self.limit = (2 * self.limit).min(self.ceiling);
            self.steady = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::advance;

    async fn flight(window: &mut Window, us: u64, waiting: bool) {
        let count = window.limit();
        for batches in 1..=count {
            window.flushed(batches, false);
        }
        advance(Duration::from_micros(us)).await;
        for batches in (1..=count).rev() {
            window.drained(batches, Instant::now(), || waiting);
        }
    }

    #[test]
    fn caller_budget_bounds_both_cancellation_indices() {
        assert_eq!(Window::callers(&Config::default()), 1153);
        for max_batches in 1..=16 {
            for queue in [1, 256, 65536] {
                for batch_commands in [1, 64, 1024] {
                    let cfg = Config {
                        queue,
                        max_batches,
                        batch_commands,
                        ..Config::default()
                    };
                    let callers = Window::callers(&cfg);
                    assert!(callers >= queue && callers >= max_batches * batch_commands);
                    assert!(callers <= queue + 1 + max_batches * batch_commands);
                    if max_batches <= 2 {
                        assert_eq!(callers, queue + 1 + max_batches * batch_commands);
                    }
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_backlogged_long_link_opens_only_to_its_configured_ceiling() {
        for ceiling in [1, 2, 3, 5, 8, 16] {
            for latency in [1_000, 5_000, 20_000] {
                let mut window = Window::new(ceiling);
                for _ in 0..8 {
                    flight(&mut window, latency, true).await;
                    assert!(window.limit() <= ceiling);
                }
                assert_eq!(window.limit(), ceiling);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn local_links_and_uncontended_or_stalled_batches_stay_shallow() {
        for (latency, waiting) in [(100, true), (900, true), (10_000, false), (80_000, true)] {
            let mut window = Window::new(8);
            for _ in 0..32 {
                flight(&mut window, latency, waiting).await;
                assert_eq!(window.limit(), 2);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stale_local_baseline_can_recover_after_a_path_change() {
        let mut window = Window::new(8);
        flight(&mut window, 100, true).await;
        for _ in 0..24 {
            flight(&mut window, 3_000, true).await;
        }
        assert_eq!(window.limit(), 8);
        flight(&mut window, 200, true).await;
        assert_eq!(window.limit(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn inflation_cuts_depth_and_defers_a_new_probe() {
        let mut window = Window::new(8);
        for _ in 0..4 {
            flight(&mut window, 5_000, true).await;
        }
        assert_eq!(window.limit(), 8);
        flight(&mut window, 10_000, true).await;
        flight(&mut window, 5_000, true).await;
        assert_eq!(window.limit(), 8);
        for _ in 0..2 {
            flight(&mut window, 10_000, true).await;
        }
        assert_eq!(window.limit(), 4);
        for _ in 0..4 {
            flight(&mut window, 5_000, true).await;
            assert_eq!(window.limit(), 4);
        }
        for _ in 0..2 {
            flight(&mut window, 5_000, true).await;
        }
        assert_eq!(window.limit(), 8);
        window.flushed(8, true);
        assert_eq!(window.limit(), 2);
        assert!(window.sample.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn early_reply_and_slow_flush_do_not_create_a_sample() {
        let mut window = Window::new(8);
        for _ in 0..4 {
            window.drained(1, Instant::now(), || true);
            advance(Duration::from_millis(10)).await;
            window.flushed(0, false);
        }
        assert!(window.sample.is_none());
        assert_eq!(window.baseline_us, 0);
        assert_eq!(window.limit(), 2);
    }
}
