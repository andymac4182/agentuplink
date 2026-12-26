//! Per-flight turn with cancellation-safe handoff and completed-fill wakeup.
use std::sync::atomic::{AtomicU8, Ordering};
use tokio::sync::{Semaphore, SemaphorePermit};

const FREE: u8 = 0;
const OWNED: u8 = 1;
const QUEUED: u8 = 2;

/// A short-lived flight starts with an uncontended atomic turn. Its first
/// waiter switches it permanently to one FIFO semaphore token. Waiters are
/// embedded in their futures and canceled registrations unlink on drop.
/// Closing the semaphore retires a completed flight without storing data.
pub struct KeyTurn {
    mode: AtomicU8,
    queue: Semaphore,
}

impl Default for KeyTurn {
    fn default() -> Self {
        Self {
            mode: AtomicU8::new(FREE),
            queue: Semaphore::new(0),
        }
    }
}

/// Exclusive admission. Dropping without completing hands off to one reader.
#[must_use]
pub struct Held<'a> {
    turn: Option<&'a KeyTurn>,
    queued: Option<SemaphorePermit<'a>>,
}

impl KeyTurn {
    /// Take an immediately available turn. A miss may be busy or retired.
    pub fn try_lock(&self) -> Option<Held<'_>> {
        match self
            .mode
            .compare_exchange(FREE, OWNED, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_) => Some(Held {
                turn: Some(self),
                queued: None,
            }),
            Err(QUEUED) => self.queue.try_acquire().ok().map(|permit| Held {
                turn: Some(self),
                queued: Some(permit),
            }),
            Err(_) => None,
        }
    }

    /// Wait for a turn. A retired flight returns None. Recheck the cache or
    /// the shared outcome on either path before beginning fresh work.
    pub async fn lock(&self) -> Option<Held<'_>> {
        loop {
            // Losing this transition to the owner means the turn may
            // already be free. Retry before joining the semaphore queue.
            match self
                .mode
                .compare_exchange(OWNED, QUEUED, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) | Err(QUEUED) => break,
                Err(_) => {
                    if let Some(held) = self.try_lock() {
                        return Some(held);
                    }
                }
            }
        }
        let permit = self.queue.acquire().await.ok()?;
        Some(Held {
            turn: Some(self),
            queued: Some(permit),
        })
    }
}

impl<'a> Held<'a> {
    /// Release an uncontended turn. A competing promotion to QUEUED means
    /// we still own the sole right to seed the semaphore or close it.
    fn contended(&mut self) -> Option<&'a KeyTurn> {
        let turn = self.turn?;
        if self.queued.is_none()
            && turn
                .mode
                .compare_exchange(OWNED, FREE, Ordering::Release, Ordering::Relaxed)
                .is_ok()
        {
            self.turn = None;
            return None;
        }
        Some(turn)
    }

    /// Only when contended, check whether the outcome is available. If so,
    /// detach this exact flight before waking every follower to recheck it.
    /// Otherwise hand off one turn. Neither callback runs without contention.
    /// Callers that must always detach should do so before calling this method.
    pub fn finish(mut self, resident: impl FnOnce() -> bool, retire: impl FnOnce()) {
        let Some(turn) = self.contended() else { return };
        if resident() {
            retire();
            turn.queue.close();
            self.turn = None;
            if let Some(permit) = self.queued.take() {
                permit.forget();
            }
        }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        // A queued owner returns its token through the permit's own drop.
        // Only the unique direct owner can seed the one-token queue.
        if self.queued.is_none()
            && let Some(turn) = self.contended()
        {
            turn.queue.add_permits(1);
        }
    }
}

#[cfg(test)]
mod queue_tests {
    use super::{FREE, KeyTurn, Ordering, QUEUED};
    use std::task::{Context, Waker};

    #[test]
    fn uncontended_turn_never_enters_the_queue() {
        let turn = KeyTurn::default();
        for _ in 0..128 {
            let held = turn.try_lock().unwrap();
            assert!(turn.try_lock().is_none());
            let delayed = turn.lock();
            drop(held);
            drop(delayed);
            assert_eq!(turn.mode.load(Ordering::Relaxed), FREE);
            assert_eq!(turn.queue.available_permits(), 0);
        }
    }

    #[test]
    fn canceled_waiters_do_not_consume_or_duplicate_the_initial_permit() {
        let turn = KeyTurn::default();
        let owner = turn.try_lock().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..2048 {
            let mut waiting = std::pin::pin!(turn.lock());
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(turn.mode.load(Ordering::Relaxed), QUEUED);
        assert_eq!(turn.queue.available_permits(), 0);
        drop(owner);
        assert_eq!(turn.queue.available_permits(), 1);
        let next = turn.try_lock().unwrap();
        assert!(turn.try_lock().is_none());
        drop(next);
        assert_eq!(turn.queue.available_permits(), 1);
    }

    #[test]
    fn waiter_queues_are_independent_and_fifo_after_cancellation() {
        let slow = KeyTurn::default();
        let other = KeyTurn::default();
        let held = slow.try_lock().unwrap();
        let second = other.try_lock().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut stalled = std::pin::pin!(slow.lock());
        assert!(stalled.as_mut().poll(&mut cx).is_pending());
        let mut pending = Box::pin(other.lock());
        let mut next = std::pin::pin!(other.lock());
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        assert!(next.as_mut().poll(&mut cx).is_pending());
        drop(second);
        assert!(next.as_mut().poll(&mut cx).is_pending());
        assert!(other.try_lock().is_none());
        drop(pending);
        assert!(next.as_mut().poll(&mut cx).is_ready());
        assert!(other.try_lock().is_some());
        assert!(stalled.as_mut().poll(&mut cx).is_pending());
        drop(held);
        assert!(stalled.as_mut().poll(&mut cx).is_ready());
        assert!(slow.try_lock().is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_first_waiter_and_release_never_lose_a_token() {
        use std::sync::{Arc, atomic::AtomicUsize};
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            for _ in 0..64 {
                let gate = Arc::new(KeyTurn::default());
                let count = Arc::new(AtomicUsize::new(0));
                let mut workers = tokio::task::JoinSet::new();
                let owner = gate.try_lock().unwrap();
                for _ in 0..8 {
                    let gate = gate.clone();
                    let count = count.clone();
                    workers.spawn(async move {
                        for _ in 0..16 {
                            let _held = match gate.try_lock() {
                                Some(held) => held,
                                None => gate.lock().await.unwrap(),
                            };
                            assert_eq!(count.fetch_add(1, Ordering::SeqCst), 0);
                            tokio::task::yield_now().await;
                            assert_eq!(count.fetch_sub(1, Ordering::SeqCst), 1);
                        }
                    });
                }
                drop(owner);
                while let Some(result) = workers.join_next().await {
                    result.unwrap();
                }
                let last = gate.try_lock().unwrap();
                assert!(gate.try_lock().is_none());
                drop(last);
            }
        })
        .await
        .unwrap();
    }
    #[test]
    fn uncontended_completion_skips_both_callbacks() {
        let turn = KeyTurn::default();
        let held = turn.try_lock().unwrap();
        held.finish(
            || panic!("unexpected check"),
            || panic!("unexpected retirement"),
        );
        assert_eq!(turn.mode.load(Ordering::Relaxed), FREE);
        assert!(turn.try_lock().is_some());
    }

    #[test]
    fn only_completed_fills_wake_every_waiter() {
        use std::task::Poll;
        for retry in [false, true] {
            let gate = KeyTurn::default();
            let mut cx = Context::from_waker(Waker::noop());
            let owner = gate.try_lock().unwrap();
            let mut promotion = std::pin::pin!(gate.lock());
            let mut stalled = std::pin::pin!(gate.lock());
            let mut other = std::pin::pin!(gate.lock());
            assert!(promotion.as_mut().poll(&mut cx).is_pending());
            assert!(stalled.as_mut().poll(&mut cx).is_pending());
            assert!(other.as_mut().poll(&mut cx).is_pending());
            let final_owner = if retry {
                owner.finish(|| false, || panic!("miss must not detach"));
                assert!(other.as_mut().poll(&mut cx).is_pending());
                let Poll::Ready(Some(next)) = promotion.as_mut().poll(&mut cx) else {
                    panic!("no reader promoted");
                };
                next
            } else {
                owner
            };
            let mut detached = false;
            final_owner.finish(|| true, || detached = true);
            assert!(detached);
            assert!(matches!(other.as_mut().poll(&mut cx), Poll::Ready(None)));
            assert!(matches!(stalled.as_mut().poll(&mut cx), Poll::Ready(None)));
            assert!(gate.try_lock().is_none());
            let mut late = std::pin::pin!(gate.lock());
            assert!(matches!(late.as_mut().poll(&mut cx), Poll::Ready(None)));
        }
    }
}
