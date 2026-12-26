//! Joint count and wire-byte admission. A reservation precedes allocation,
//! travels with its queued request and survives driver lookahead. The consumer
//! returns it only after staging or dropping that request. No other code can
//! publish into this lane's channel.
use crate::Error;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::{
    sync::{Notify, Semaphore},
    time::{Instant, timeout_at},
};

// The validated configuration fits 32 bits for bytes and 17 for count.
const BYTES: u64 = u32::MAX as u64;
const ITEM: u64 = 1 << 32;
const COUNT: u64 = ((1 << 17) - 1) << 32;
const WAITING: u64 = 1 << 62;
const CLOSED: u64 = 1 << 63;

pub(crate) struct Capacity {
    used: AtomicU64,
    bytes: u64,
    items: u64,
    turn: Semaphore,
    released: Notify,
}

pub(crate) struct Reservation {
    owner: Arc<Capacity>,
    amount: u64,
}

impl Reservation {
    // The single driver stages a batch synchronously. Hand back its count and
    // byte credit together when the batch ends. Failed commits, lookahead and
    // queued cancellations keep their normal per-request drop semantics.
    pub fn accumulate(mut self, group: &mut Option<Self>) {
        match group {
            Some(batch) => {
                debug_assert!(Arc::ptr_eq(&batch.owner, &self.owner));
                // The sum never exceeds the currently reserved credit. The
                // configured byte ceiling therefore precludes a carry.
                batch.amount += self.amount;
                self.amount = 0;
            }
            None => *group = Some(self),
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.amount == 0 {
            return;
        }
        let before = self.owner.used.fetch_sub(self.amount, Ordering::AcqRel);
        if before & WAITING != 0 {
            self.owner.released.notify_one();
        }
    }
}

// Always disarm notifications before releasing the FIFO turn, including when
// a waiter times out or is cancelled while blocked on a large request.
struct Waiting<'a>(&'a Capacity);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.used.fetch_and(!WAITING, Ordering::AcqRel);
    }
}

impl Capacity {
    pub fn new(queue: usize, bytes: usize) -> Arc<Self> {
        debug_assert!((1..=65_536).contains(&queue));
        debug_assert!((1..=u32::MAX as usize).contains(&bytes));
        Arc::new(Self {
            used: AtomicU64::new(0),
            bytes: bytes as u64,
            items: (queue as u64) * ITEM,
            turn: Semaphore::new(1),
            released: Notify::new(),
        })
    }

    pub fn close(&self) {
        self.used.fetch_or(CLOSED, Ordering::AcqRel);
        self.turn.close();
        self.released.notify_one();
    }

    // Ordinary calls do not construct the semaphore, notification or
    // timeout futures. Both paths check the same limits and FIFO turn.
    #[inline]
    pub fn try_reserve(
        self: &Arc<Self>,
        n: usize,
        deadline: Instant,
    ) -> Result<Option<Reservation>, Error> {
        let n = n as u64;
        if n == 0 || n > self.bytes || Instant::now() >= deadline {
            return Err(Error::NotDispatched);
        }
        // This is a read of the semaphore count. No acquisition, release or
        // wait-list lock on the ordinary path. Handoff to another waiter keeps
        // the count at zero until all older waiters have had a turn.
        if self.turn.available_permits() != 0 && self.claim(n, false)? {
            return Ok(Some(Reservation {
                owner: self.clone(),
                amount: ITEM + n,
            }));
        }
        Ok(None)
    }

    #[cold]
    pub async fn reserve(
        self: &Arc<Self>,
        n: usize,
        deadline: Instant,
    ) -> Result<Reservation, Error> {
        if let Some(credit) = self.try_reserve(n, deadline)? {
            return Ok(credit);
        }
        timeout_at(deadline, self.wait(n as u64, deadline))
            .await
            .unwrap_or(Err(Error::NotDispatched))
    }

    fn claim(&self, n: u64, head: bool) -> Result<bool, Error> {
        let mut seen = self.used.load(Ordering::Acquire);
        loop {
            if seen & CLOSED != 0 {
                return Err(Error::NotDispatched);
            }
            if (!head && seen & WAITING != 0)
                || seen & COUNT >= self.items
                || (seen & BYTES) + n > self.bytes
            {
                return Ok(false);
            }
            match self.used.compare_exchange_weak(
                seen,
                seen + ITEM + n,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(true),
                Err(actual) => seen = actual,
            }
        }
    }

    #[cold]
    async fn wait(self: &Arc<Self>, n: u64, deadline: Instant) -> Result<Reservation, Error> {
        let _turn = self
            .turn
            .acquire()
            .await
            .map_err(|_| Error::NotDispatched)?;
        self.used.fetch_or(WAITING, Ordering::AcqRel);
        let _waiting = Waiting(self);
        loop {
            if Instant::now() >= deadline {
                return Err(Error::NotDispatched);
            }
            if self.claim(n, true)? {
                return Ok(Reservation {
                    owner: self.clone(),
                    amount: ITEM + n,
                });
            }
            // Only the head waits here. A release either precedes our claim
            // check or observes WAITING and leaves a wakeup, even if the
            // notification occurs before this await.
            self.released.notified().await;
        }
    }

    #[cfg(test)]
    pub fn occupied(&self) -> (usize, usize) {
        let state = self.used.load(Ordering::Acquire);
        (((state & COUNT) / ITEM) as usize, (state & BYTES) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, pin::Pin, task::Poll, time::Duration};

    #[tokio::test(start_paused = true)]
    async fn one_return_releases_all_bytes_and_waiting_counts() {
        let gate = Capacity::new(3, 19);
        let mut group = None;
        let keep = gate.reserve(3, deadline()).await.unwrap();
        gate.reserve(4, deadline())
            .await
            .unwrap()
            .accumulate(&mut group);
        gate.reserve(12, deadline())
            .await
            .unwrap()
            .accumulate(&mut group);
        assert_eq!(gate.occupied(), (3, 19));
        let mut waiter = Box::pin(gate.reserve(16, deadline()));
        pending(waiter.as_mut()).await;
        drop(group);
        let claim = waiter.await.unwrap();
        assert_eq!(gate.occupied(), (2, 19));
        drop((claim, keep));
        assert_eq!(gate.occupied(), (0, 0));
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    async fn pending<F: Future>(mut f: Pin<&mut F>) {
        poll_fn(|cx| {
            assert!(f.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn joint_limits_never_admit_a_partial_reservation() {
        let gate = Capacity::new(2, 10);
        let a = gate.reserve(4, deadline()).await.unwrap();
        let b = gate.reserve(3, deadline()).await.unwrap();
        assert_eq!(gate.occupied(), (2, 7));
        assert!(matches!(
            gate.reserve(1, deadline()).await,
            Err(Error::NotDispatched)
        ));
        drop(b);
        assert!(matches!(
            gate.reserve(7, deadline()).await,
            Err(Error::NotDispatched)
        ));
        assert_eq!(gate.occupied(), (1, 4));
        let c = gate.reserve(6, deadline()).await.unwrap();
        assert_eq!(gate.occupied(), (2, 10));
        drop((a, c));
        assert_eq!(gate.occupied(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn large_waiter_cannot_be_bypassed_and_cancellation_hands_off() {
        let gate = Capacity::new(8, 20);
        let a = gate.reserve(10, deadline()).await.unwrap();
        let mut big = Box::pin(gate.reserve(20, deadline()));
        pending(big.as_mut()).await;
        let mut small = Box::pin(gate.reserve(1, deadline()));
        pending(small.as_mut()).await;
        drop(big);
        let b = small.await.unwrap();
        assert_eq!(gate.occupied(), (2, 11));
        let mut first = Box::pin(gate.reserve(20, deadline()));
        pending(first.as_mut()).await;
        let mut last = Box::pin(gate.reserve(1, deadline()));
        pending(last.as_mut()).await;
        drop((a, b));
        pending(last.as_mut()).await;
        let first = first.await.unwrap();
        assert_eq!(gate.occupied(), (1, 20));
        drop(first);
        assert!(last.await.is_ok());
        assert_eq!(gate.occupied(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn close_wakes_head_and_queued_waiters_with_existing_reservations() {
        let gate = Capacity::new(1, 16);
        let held = gate.reserve(16, deadline()).await.unwrap();
        let start = Instant::now();
        let mut first = Box::pin(gate.reserve(2, deadline()));
        let mut next = Box::pin(gate.reserve(1, deadline()));
        pending(first.as_mut()).await;
        pending(next.as_mut()).await;
        gate.close();
        assert!(matches!(first.await, Err(Error::NotDispatched)));
        assert!(matches!(next.await, Err(Error::NotDispatched)));
        assert_eq!(Instant::now(), start);
        drop(held);
        assert_eq!(gate.occupied(), (0, 0));
        assert!(matches!(
            gate.reserve(1, deadline()).await,
            Err(Error::NotDispatched)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn contention_respects_both_limits_and_makes_progress() {
        let gate = Capacity::new(7, 64);
        let mut jobs = tokio::task::JoinSet::new();
        for task in 0..24 {
            let gate = gate.clone();
            jobs.spawn(async move {
                for iteration in 0..100 {
                    let size = 1 + (task * 3 + iteration * 7) % 32;
                    let permit = gate.reserve(size, deadline()).await.unwrap();
                    tokio::task::yield_now().await;
                    let (count, bytes) = gate.occupied();
                    assert!((1..=7).contains(&count));
                    assert!((size..=64).contains(&bytes));
                    drop(permit);
                }
            });
        }
        while let Some(result) = jobs.join_next().await {
            result.unwrap();
        }
        assert_eq!(gate.occupied(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn immediate_claim_respects_clock_close_and_an_older_large_waiter() {
        let gate = Capacity::new(2, 12);
        let held = gate.try_reserve(4, deadline()).unwrap().unwrap();
        assert!(matches!(
            gate.try_reserve(1, Instant::now()),
            Err(Error::NotDispatched)
        ));
        let mut head = Box::pin(gate.reserve(12, deadline()));
        pending(head.as_mut()).await;
        assert!(gate.try_reserve(1, deadline()).unwrap().is_none());
        drop(head);
        assert!(gate.try_reserve(8, deadline()).unwrap().is_some());
        drop(held);
        assert_eq!(gate.occupied(), (0, 0));
        gate.close();
        assert!(matches!(
            gate.try_reserve(1, deadline()),
            Err(Error::NotDispatched)
        ));
    }
}
