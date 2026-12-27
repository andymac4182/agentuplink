//! Joint caller, count and wire-byte admission. A reservation precedes allocation,
//! travels with its queued request and survives driver lookahead. The consumer
//! returns it only after staging or dropping that request. No other code can
//! publish into this lane's channel.
use crate::Error;
use atomic_waker::AtomicWaker;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout_at},
};

// 32 bits of waiting bytes, 17 bits of queued requests, 12 bits of active
// callers and three signal bits. Larger configured caller windows use the
// same FIFO with an exact side counter. No configuration or limit is rounded.
const BYTES: u64 = u32::MAX as u64;
const ITEM: u64 = 1 << 32;
const COUNT: u64 = ((1 << 17) - 1) << 32;
const SLOT: u64 = 1 << 49;
const SLOTS: u64 = ((1 << 12) - 1) << 49;
const INLINE: u64 = SLOTS / SLOT;
const QUEUE_WAIT: u64 = 1 << 61;
const SLOT_WAIT: u64 = 1 << 62;
const WAITING: u64 = QUEUE_WAIT | SLOT_WAIT;
const CLOSED: u64 = 1 << 63;

pub(crate) struct Capacity {
    used: AtomicU64,
    bytes: u64,
    items: u64,
    callers: u64,
    spare: AtomicU64,
    turn: Semaphore,
    released: AtomicWaker,
}

// Checkout transfers this part of a joint claim to a ticket. Its lifetime
// includes unpolled results and retained replies, independent of staging.
pub(crate) struct Permit<'a>(Option<&'a Capacity>);

impl Permit<'_> {
    pub fn transfer(mut self) {
        self.0 = None;
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Some(gate) = self.0 {
            gate.release();
        }
    }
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
        self.owner.give_back(self.amount, QUEUE_WAIT);
    }
}

// Detach the task and disarm both return paths while still holding the turn,
// including on timeout or cancellation.
struct Waiting<'a>(&'a Capacity);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.released.take();
        self.0.used.fetch_and(!WAITING, Ordering::AcqRel);
    }
}

impl Capacity {
    pub fn lane(queue: usize, bytes: usize, callers: usize) -> Arc<Self> {
        debug_assert!((1..=65_536).contains(&queue));
        debug_assert!((1..=u32::MAX as usize).contains(&bytes));
        debug_assert_ne!(callers, 0);
        Arc::new(Self {
            used: AtomicU64::new(0),
            bytes: bytes as u64,
            items: (queue as u64) * ITEM,
            callers: callers as u64,
            spare: AtomicU64::new(callers as u64),
            turn: Semaphore::new(1),
            released: AtomicWaker::new(),
        })
    }

    pub fn callers(&self) -> usize {
        self.callers as usize
    }

    pub fn close(&self) {
        self.used.fetch_or(CLOSED, Ordering::AcqRel);
        self.turn.close();
        self.released.wake();
    }

    #[inline]
    fn give_back(&self, amount: u64, signal: u64) {
        let old = self.used.fetch_sub(amount, Ordering::AcqRel);
        if old & signal != 0 {
            self.released.wake();
        }
    }

    #[inline]
    pub fn release(&self) {
        if self.callers <= INLINE {
            self.give_back(SLOT, SLOT_WAIT);
        } else {
            self.spare.fetch_add(1, Ordering::Release);
            // Pair even an out-of-line return with arming SLOT_WAIT. A load
            // alone could miss the head's simultaneous spare-count recheck.
            self.give_back(0, SLOT_WAIT);
        }
    }

    #[inline]
    fn grant(self: &Arc<Self>, n: u64) -> (Permit<'_>, Reservation) {
        (
            Permit(Some(self)),
            Reservation {
                owner: self.clone(),
                amount: ITEM + n,
            },
        )
    }

    #[inline]
    pub fn try_admit(
        self: &Arc<Self>,
        n: usize,
        deadline: Instant,
    ) -> Result<Option<(Permit<'_>, Reservation)>, Error> {
        let n = n as u64;
        if n == 0 || n > self.bytes || Instant::now() >= deadline {
            return Err(Error::NotDispatched);
        }
        // A queued successor keeps the count at zero through the handoff.
        if self.turn.available_permits() != 0 && self.claim(n, false)? == 0 {
            return Ok(Some(self.grant(n)));
        }
        Ok(None)
    }

    // Called only after an unsuccessful validated try_admit. The single FIFO
    // owner checks the same absolute deadline before any actual grant.
    #[cold]
    pub async fn admit(
        self: &Arc<Self>,
        n: usize,
        deadline: Instant,
    ) -> Result<(Permit<'_>, Reservation), Error> {
        let n = n as u64;
        if n == 0 || n > self.bytes {
            return Err(Error::NotDispatched);
        }
        self.wait(n, deadline).await?;
        Ok(self.grant(n))
    }

    // A zero result means the entire claim succeeded. Otherwise return the
    // resource that must change before it can succeed. A zero-byte request
    // is only used by isolated slot tests and never enters the lane.
    #[inline]
    fn claim(&self, n: u64, head: bool) -> Result<u64, Error> {
        if self.callers > INLINE {
            return self.claim_wide(n, head);
        }
        self.commit(n, head, SLOT)
    }

    #[inline]
    fn commit(&self, n: u64, head: bool, slot: u64) -> Result<u64, Error> {
        let amount = if n == 0 { 0 } else { ITEM + n };
        let mut seen = self.used.load(Ordering::Acquire);
        loop {
            if seen & CLOSED != 0 {
                return Err(Error::NotDispatched);
            }
            if (!head && seen & WAITING != 0)
                || (n != 0 && (seen & COUNT >= self.items || (seen & BYTES) + n > self.bytes))
            {
                return Ok(QUEUE_WAIT);
            }
            if (seen & SLOTS) / SLOT >= self.callers {
                return Ok(SLOT_WAIT);
            }
            match self.used.compare_exchange_weak(
                seen,
                seen + amount + slot,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(0),
                Err(actual) => seen = actual,
            }
        }
    }

    #[cold]
    fn claim_wide(&self, n: u64, head: bool) -> Result<u64, Error> {
        if self
            .spare
            .try_update(Ordering::AcqRel, Ordering::Acquire, |free| {
                free.checked_sub(1)
            })
            .is_err()
        {
            return if self.used.load(Ordering::Acquire) & CLOSED != 0 {
                Err(Error::NotDispatched)
            } else {
                Ok(SLOT_WAIT)
            };
        }
        // No suspension while holding a partial credit. Only a racing fast
        // claimant can owe the head a wake when returning provisional credit.
        let result = self.commit(n, head, 0);
        if !matches!(result, Ok(0)) {
            if head {
                self.spare.fetch_add(1, Ordering::Release);
            } else {
                self.release();
            }
        }
        result
    }

    #[cold]
    async fn wait(&self, n: u64, deadline: Instant) -> Result<(), Error> {
        timeout_at(deadline, async {
            let _turn = self
                .turn
                .acquire()
                .await
                .map_err(|_| Error::NotDispatched)?;
            if Instant::now() >= deadline {
                return Err(Error::NotDispatched);
            }
            let mut armed = self.claim(n, true)?;
            if armed == 0 {
                return Ok(());
            }
            self.used.fetch_or(armed, Ordering::AcqRel);
            let _waiting = Waiting(self);
            // Only one head can park. Register, then check actual credit,
            // including the case where the missing resource changed while
            // arming. A slot return need not wake a byte-bound waiter.
            std::future::poll_fn(|cx| {
                use std::task::Poll;
                self.released.register(cx.waker());
                loop {
                    if Instant::now() >= deadline {
                        return Poll::Ready(Err(Error::NotDispatched));
                    }
                    let need = self.claim(n, true)?;
                    if need == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    if armed & need != 0 {
                        return Poll::Pending;
                    }
                    self.used.fetch_or(need, Ordering::AcqRel);
                    armed |= need;
                }
            })
            .await
        })
        .await
        .unwrap_or(Err(Error::NotDispatched))
    }

    #[cfg(test)]
    fn new(queue: usize, bytes: usize) -> Arc<Self> {
        Self::lane(queue, bytes, queue)
    }

    #[cfg(test)]
    fn try_reserve(
        self: &Arc<Self>,
        n: usize,
        deadline: Instant,
    ) -> Result<Option<Reservation>, Error> {
        Ok(self.try_admit(n, deadline)?.map(|(_slot, queue)| queue))
    }

    #[cfg(test)]
    pub async fn reserve(
        self: &Arc<Self>,
        n: usize,
        deadline: Instant,
    ) -> Result<Reservation, Error> {
        if let Some(queue) = self.try_reserve(n, deadline)? {
            return Ok(queue);
        }
        Ok(self.admit(n, deadline).await?.1)
    }

    #[cfg(test)]
    pub fn try_slot(&self) -> Result<Option<Permit<'_>>, Error> {
        Ok(
            (self.turn.available_permits() != 0 && self.claim(0, false)? == 0)
                .then(|| Permit(Some(self))),
        )
    }

    #[cfg(test)]
    pub async fn slot(&self, deadline: Instant) -> Result<Permit<'_>, Error> {
        if let Some(slot) = self.try_slot()? {
            return Ok(slot);
        }
        self.wait(0, deadline).await?;
        Ok(Permit(Some(self)))
    }

    #[cfg(test)]
    pub fn available(&self) -> usize {
        let state = self.used.load(Ordering::Acquire);
        if state & CLOSED != 0 {
            0
        } else if self.callers <= INLINE {
            (self.callers - (state & SLOTS) / SLOT) as usize
        } else {
            self.spare.load(Ordering::Acquire) as usize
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

    #[tokio::test(start_paused = true)]
    async fn joined_limits_and_staged_returns_are_exact_across_the_inline_boundary() {
        for callers in [INLINE as usize, INLINE as usize + 1, 67_585] {
            let gate = Capacity::lane(65_536, u32::MAX as usize, callers);
            let mut slots = Vec::new();
            let mut group = None;
            // Fill both queue counters to their validated maxima without
            // allocating any request payload or requiring a Redis process.
            for i in 0..65_536 {
                let size = if i == 0 {
                    u32::MAX as usize - 65_535
                } else {
                    1
                };
                let (slot, credit) = gate.try_admit(size, deadline()).unwrap().unwrap();
                if i < callers - 1 {
                    slots.push(slot);
                }
                credit.accumulate(&mut group);
            }
            assert_eq!(gate.occupied(), (65_536, u32::MAX as usize));
            assert_eq!(gate.available(), callers - slots.len());
            assert!(gate.try_admit(1, deadline()).unwrap().is_none());
            assert_eq!(gate.available(), callers - slots.len());
            drop(group);
            assert_eq!(gate.occupied(), (0, 0));
            while slots.len() < callers {
                let (slot, credit) = gate.try_admit(1, deadline()).unwrap().unwrap();
                drop(credit);
                slots.push(slot);
            }
            assert_eq!(gate.available(), 0);
            let mut first = Box::pin(gate.admit(3, deadline()));
            pending(first.as_mut()).await;
            assert_eq!(gate.occupied(), (0, 0));
            drop(slots.pop());
            assert!(gate.try_admit(1, deadline()).unwrap().is_none());
            drop(first.await.unwrap());
            drop(slots);
            assert_eq!(gate.available(), callers);
            assert_eq!(gate.occupied(), (0, 0));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn joined_credit_is_given_only_to_a_live_polled_owner() {
        for callers in [2, INLINE as usize + 1] {
            let gate = Capacity::lane(2, 8, callers);
            let now = Instant::now();
            let held: Vec<_> = (0..callers)
                .map(|_| gate.try_slot().unwrap().unwrap())
                .collect();
            let mut stale = Box::pin(gate.admit(7, now + Duration::from_millis(20)));
            let mut middle = Box::pin(gate.admit(2, deadline()));
            let mut tail = Box::pin(gate.admit(3, deadline()));
            pending(stale.as_mut()).await;
            pending(middle.as_mut()).await;
            pending(tail.as_mut()).await;
            drop(held);
            tokio::time::advance(Duration::from_millis(20)).await;
            assert!(matches!(stale.await, Err(Error::NotDispatched)));
            // The successor owns only the turn until polled. A fresh caller
            // cannot consume the newly available room in the meantime.
            assert_eq!(gate.available(), callers);
            assert_eq!(gate.occupied(), (0, 0));
            assert!(gate.try_admit(1, deadline()).unwrap().is_none());
            pending(tail.as_mut()).await;
            drop(middle);
            let pair = tail.await.unwrap();
            assert_eq!(gate.occupied(), (1, 3));
            assert_eq!(gate.available(), callers - 1);
            drop(pair);
            assert_eq!(gate.available(), callers);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn joined_head_switches_from_queue_to_slot_and_detaches_its_waker() {
        use std::sync::atomic::AtomicUsize;
        use std::task::{Context, Wake, Waker};
        struct Task(AtomicUsize);
        impl Wake for Task {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let gate = Capacity::lane(1, 8, 2);
        let (first, queue) = gate.try_admit(8, deadline()).unwrap().unwrap();
        let second = gate.try_slot().unwrap().unwrap();
        let task = Arc::new(Task(AtomicUsize::new(0)));
        let wake = Waker::from(task.clone());
        let mut context = Context::from_waker(&wake);
        let mut caller = Box::pin(gate.admit(4, deadline()));
        assert!(caller.as_mut().poll(&mut context).is_pending());
        assert_eq!(gate.used.load(Ordering::Acquire) & WAITING, QUEUE_WAIT);
        drop(queue);
        assert_eq!(task.0.swap(0, Ordering::Relaxed), 1);
        assert!(caller.as_mut().poll(&mut context).is_pending());
        assert_ne!(gate.used.load(Ordering::Acquire) & SLOT_WAIT, 0);
        assert_eq!(gate.occupied(), (0, 0));
        drop(first);
        assert_eq!(task.0.swap(0, Ordering::Relaxed), 1);
        drop(caller);
        assert_eq!(gate.used.load(Ordering::Acquire) & WAITING, 0);
        drop(second);
        assert_eq!(task.0.load(Ordering::Relaxed), 0);
        assert_eq!(gate.available(), 2);
        drop(wake);
        assert_eq!(Arc::strong_count(&task), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn joined_slot_returns_do_not_wake_a_queue_bound_head() {
        use std::sync::atomic::AtomicUsize;
        use std::task::{Context, Wake, Waker};
        struct Task(AtomicUsize);
        impl Wake for Task {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        for callers in [3, INLINE as usize + 1] {
            let gate = Capacity::lane(2, 8, callers);
            let (slot, queue) = gate.try_admit(6, deadline()).unwrap().unwrap();
            let task = Arc::new(Task(AtomicUsize::new(0)));
            let wake = Waker::from(task.clone());
            let mut caller = Box::pin(gate.admit(3, deadline()));
            assert!(
                caller
                    .as_mut()
                    .poll(&mut Context::from_waker(&wake))
                    .is_pending()
            );
            assert_eq!(gate.available(), callers - 1);
            drop(slot);
            assert_eq!(task.0.load(Ordering::Relaxed), 0);
            assert_eq!(gate.available(), callers);
            // A younger request could fit, but must not pass this head.
            assert!(gate.try_admit(1, deadline()).unwrap().is_none());
            drop(queue);
            assert_eq!(task.0.load(Ordering::Relaxed), 1);
            gate.close();
            assert!(matches!(caller.await, Err(Error::NotDispatched)));
            assert_eq!(gate.occupied(), (0, 0));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn joined_contention_recycles_the_last_slot_at_both_widths() {
        for callers in [3, INLINE as usize + 1] {
            let gate = Capacity::lane(2, 16, callers);
            let retained: Vec<_> = (0..callers - 3)
                .map(|_| gate.try_slot().unwrap().unwrap())
                .collect();
            let mut jobs = tokio::task::JoinSet::new();
            for task in 0..16 {
                let gate = gate.clone();
                jobs.spawn(async move {
                    for i in 0..100 {
                        let size = 1 + (task + i) % 16;
                        let (slot, credit) = match gate.try_admit(size, deadline()).unwrap() {
                            Some(pair) => pair,
                            None => gate.admit(size, deadline()).await.unwrap(),
                        };
                        let (used, bytes) = gate.occupied();
                        assert!((1..=2).contains(&used));
                        assert!((size..=16).contains(&bytes));
                        assert!(gate.available() <= 2);
                        if i % 2 == 0 {
                            drop(credit);
                            tokio::task::yield_now().await;
                            drop(slot);
                        } else {
                            drop(slot);
                            tokio::task::yield_now().await;
                            drop(credit);
                        }
                    }
                });
            }
            while let Some(job) = jobs.join_next().await {
                job.unwrap();
            }
            assert_eq!(gate.available(), 3);
            drop(retained);
            assert_eq!(gate.available(), callers);
            assert_eq!(gate.occupied(), (0, 0));
        }
    }
}
