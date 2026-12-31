//! Active callers include unpolled results and retained replies. Their lifetime
//! is independent of queue reservations, which end at dispatch. An uncontended
//! checkout and return touch only the counter, even when many slots are live.
use crate::Error;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::{
    sync::{Notify, Semaphore},
    time::{Instant, timeout_at},
};

// The largest configured window is 65,536 + 1 + 16 × 1,024. Keep the waiter
// count in the same word to cover the handoff between successive FIFO turns.
const WAITER: u64 = 1 << 24;
const USED: u64 = WAITER - 1;
const CLOSED: u64 = 1 << 63;
const WAITERS: u64 = CLOSED - WAITER;

pub(crate) struct Slots {
    state: AtomicU64,
    limit: u64,
    turn: Semaphore,
    available: Notify,
}

/// Returns the credit if the call leaves before acquiring queue capacity.
/// After checkout the ticket owns that responsibility until its own drop.
pub(crate) struct Permit<'a>(Option<&'a Slots>);

impl Permit<'_> {
    pub fn transfer(mut self) {
        self.0 = None;
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Some(slots) = self.0 {
            slots.release();
        }
    }
}

struct Waiting<'a>(&'a Slots);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.state.fetch_sub(WAITER, Ordering::AcqRel);
    }
}

impl Slots {
    pub const MAX_CAPACITY: usize = USED as usize;

    /// A snapshot of unclaimed slots, discounting callers already in line.
    pub fn available(&self) -> usize {
        let state = self.state.load(Ordering::Acquire);
        if state & CLOSED != 0 {
            return 0;
        }
        let waiting = (state & WAITERS) / WAITER;
        self.limit.saturating_sub((state & USED) + waiting) as usize
    }

    #[inline]
    pub fn try_reserve(&self) -> Result<Option<Permit<'_>>, Error> {
        self.claim(false)
    }

    pub fn new(limit: usize) -> Self {
        debug_assert!((1..=USED as usize).contains(&limit));
        Self {
            state: AtomicU64::new(0),
            limit: limit as u64,
            turn: Semaphore::new(1),
            available: Notify::new(),
        }
    }

    #[inline]
    pub async fn reserve(&self, deadline: Instant) -> Result<Permit<'_>, Error> {
        // The caller checks the deadline before this operation and again
        // at queue admission. Only a blocked checkout needs a clock here.
        if let Some(permit) = self.claim(false)? {
            return Ok(permit);
        }
        self.wait(deadline).await
    }

    #[inline]
    fn claim(&self, head: bool) -> Result<Option<Permit<'_>>, Error> {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & CLOSED != 0 {
                return Err(Error::NotDispatched);
            }
            if state & USED >= self.limit || (!head && state & WAITERS != 0) {
                return Ok(None);
            }
            match self.state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Some(Permit(Some(self)))),
                Err(actual) => state = actual,
            }
        }
    }

    #[cold]
    async fn wait(&self, deadline: Instant) -> Result<Permit<'_>, Error> {
        self.state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state & CLOSED == 0 && state & WAITERS != WAITERS).then(|| state + WAITER)
            })
            .map_err(|_| Error::NotDispatched)?;
        let _waiting = Waiting(self);
        timeout_at(deadline, async {
            let _turn = self
                .turn
                .acquire()
                .await
                .map_err(|_| Error::NotDispatched)?;
            loop {
                if Instant::now() >= deadline {
                    return Err(Error::NotDispatched);
                }
                if let Some(permit) = self.claim(true)? {
                    return Ok(permit);
                }
                // Only the head sleeps here. A concurrent return either
                // precedes the claim or leaves a notification. On cancellation
                // the next head always checks occupancy before sleeping.
                self.available.notified().await;
            }
        })
        .await
        .unwrap_or(Err(Error::NotDispatched))
    }

    #[inline]
    pub fn release(&self) {
        let before = self.state.fetch_sub(1, Ordering::AcqRel);
        debug_assert_ne!(before & USED, 0);
        if before & WAITERS != 0 {
            self.available.notify_one();
        }
    }

    pub fn close(&self) {
        self.state.fetch_or(CLOSED, Ordering::AcqRel);
        self.turn.close();
        self.available.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, pin::Pin, sync::Arc, task::Poll, time::Duration};

    fn end() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    async fn pending<F: Future>(mut f: Pin<&mut F>) {
        poll_fn(|cx| {
            assert!(f.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_awakened_head_cannot_strand_or_reorder_its_successors() {
        let slots = Slots::new(1);
        let held = slots.reserve(end()).await.unwrap();
        let mut first = Box::pin(slots.reserve(end()));
        let mut second = Box::pin(slots.reserve(end()));
        pending(first.as_mut()).await;
        pending(second.as_mut()).await;

        let start = Instant::now();
        drop(held);
        // The first waiter has been signalled but has not yet been polled.
        assert!(slots.claim(false).unwrap().is_none());
        drop(first);
        let mut last = Box::pin(slots.reserve(end()));
        pending(last.as_mut()).await;
        let next = second.await.unwrap();
        pending(last.as_mut()).await;
        drop(next);
        drop(last.await.unwrap());
        assert_eq!(slots.state.load(Ordering::Acquire), 0);
        assert_eq!(Instant::now(), start);
    }

    #[tokio::test(start_paused = true)]
    async fn queued_cancellation_and_head_timeout_allow_the_next_turn() {
        let slots = Slots::new(1);
        let held = slots.reserve(end()).await.unwrap();
        let short = Instant::now() + Duration::from_millis(20);
        let mut head = Box::pin(slots.reserve(short));
        let mut middle = Box::pin(slots.reserve(end()));
        let mut last = Box::pin(slots.reserve(end()));
        pending(head.as_mut()).await;
        pending(middle.as_mut()).await;
        pending(last.as_mut()).await;
        drop(middle);
        assert!(matches!(head.await, Err(Error::NotDispatched)));
        assert!(Instant::now() >= short);
        drop(held);
        drop(last.await.unwrap());
        assert_eq!(slots.state.load(Ordering::Acquire), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn close_rejects_head_queued_and_new_callers_even_after_return() {
        let slots = Slots::new(1);
        let held = slots.reserve(end()).await.unwrap();
        let mut head = Box::pin(slots.reserve(end()));
        let mut queued = Box::pin(slots.reserve(end()));
        pending(head.as_mut()).await;
        pending(queued.as_mut()).await;
        let start = Instant::now();
        slots.close();
        assert!(matches!(head.await, Err(Error::NotDispatched)));
        assert!(matches!(queued.await, Err(Error::NotDispatched)));
        drop(held);
        assert!(matches!(
            slots.reserve(end()).await,
            Err(Error::NotDispatched)
        ));
        assert_eq!(slots.state.load(Ordering::Acquire), CLOSED);
        assert_eq!(Instant::now(), start);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_reserves_never_exceed_the_window_and_all_credits_return() {
        let slots = Arc::new(Slots::new(7));
        let mut jobs = tokio::task::JoinSet::new();
        for _ in 0..24 {
            let slots = slots.clone();
            jobs.spawn(async move {
                for _ in 0..100 {
                    let held = slots.reserve(end()).await.unwrap();
                    tokio::task::yield_now().await;
                    let used = slots.state.load(Ordering::Acquire) & USED;
                    assert!((1..=7).contains(&used));
                    drop(held);
                }
            });
        }
        while let Some(result) = jobs.join_next().await {
            result.unwrap();
        }
        assert_eq!(slots.state.load(Ordering::Acquire), 0);
    }
}
