//! How many devices ask Redis at once to be admitted.  The others wait, first
//! come first served, so a rush makes each wait longer and no command runs
//! into its deadline behind the others (M6-C893).
//!
//! There is no fixed number to choose: a fast disk is done with a device
//! before the next arrives, and a slow one saves many at once, but only of
//! those that have been sent.  So while Redis answers quickly and others wait,
//! each device that is done makes room for two, and while it is slow for none
//! (M6-C917).

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{sync::Semaphore, time::Instant};

const FIRST: usize = 256;
const LEAST: usize = 16;
const MOST: usize = 512;
/// All calls of one admission, two or more in a row.  Each has 2 s, which this
/// leaves far away.  A busy computer adds to them without Redis being slow.
const QUICK: Duration = Duration::from_millis(600);
const SLOW: Duration = Duration::from_millis(1_200);

pub(super) struct AdmissionTurns {
    turns: Semaphore,
    limit: AtomicUsize,
}

impl Default for AdmissionTurns {
    fn default() -> Self {
        Self::of(FIRST)
    }
}

impl AdmissionTurns {
    pub(super) fn of(turns: usize) -> Self {
        Self {
            turns: Semaphore::new(turns),
            limit: AtomicUsize::new(turns),
        }
    }

    pub(super) async fn take(self: Arc<Self>) -> Turn {
        // The semaphore is never closed.
        if let Ok(turn) = self.turns.acquire().await {
            turn.forget();
        }
        Turn {
            turns: self,
            since: Instant::now(),
        }
    }

    /// Give a turn back, and one more or none if that changes the limit.
    fn give_back(&self, spent: Duration) {
        let change = |from: fn(usize) -> Option<usize>| {
            self.limit
                .try_update(Ordering::Relaxed, Ordering::Relaxed, from)
                .is_ok()
        };
        let back = if spent >= SLOW {
            usize::from(!change(|limit| (limit > LEAST).then(|| limit - 1)))
        } else if spent < QUICK && self.turns.available_permits() == 0 {
            1 + usize::from(change(|limit| (limit < MOST).then(|| limit + 1)))
        } else {
            1
        };
        self.turns.add_permits(back);
    }
}

pub(super) struct Turn {
    turns: Arc<AdmissionTurns>,
    since: Instant,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.turns.give_back(self.since.elapsed());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How long it takes to let `devices` in, each for `spent`.
    async fn rush(turns: &Arc<AdmissionTurns>, devices: usize, spent: Duration) -> Duration {
        let started = Instant::now();
        let mut all = tokio::task::JoinSet::new();
        for _ in 0..devices {
            let turns = Arc::clone(turns);
            all.spawn(async move {
                let _turn = turns.take().await;
                tokio::time::sleep(spent).await;
            });
        }
        while all.join_next().await.is_some() {}
        started.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn turns_grow_while_redis_is_quick_and_shrink_while_it_is_slow() {
        let turns = Arc::new(AdmissionTurns::default());
        let took = rush(&turns, 20_000, Duration::from_millis(100)).await;
        assert_eq!(turns.limit.load(Ordering::Relaxed), MOST);
        // With the first number it would take 7.8 s.
        assert!(took < Duration::from_secs(6), "{took:?}");

        rush(&turns, 5_000, Duration::from_millis(1_500)).await;
        assert_eq!(turns.limit.load(Ordering::Relaxed), LEAST);
        assert_eq!(turns.turns.available_permits(), LEAST);

        // Neither: it stays.
        rush(&turns, 1_000, Duration::from_millis(900)).await;
        assert_eq!(turns.limit.load(Ordering::Relaxed), LEAST);
        rush(&turns, 5_000, Duration::from_millis(10)).await;
        assert_eq!(turns.limit.load(Ordering::Relaxed), MOST);
        assert_eq!(turns.turns.available_permits(), MOST);
    }

    #[tokio::test(start_paused = true)]
    async fn a_few_devices_change_nothing() {
        let turns = Arc::new(AdmissionTurns::default());
        for _ in 0..200 {
            rush(&turns, 10, Duration::from_millis(1)).await;
        }
        assert_eq!(turns.limit.load(Ordering::Relaxed), FIRST);
    }
}
