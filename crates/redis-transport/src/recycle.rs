//! Lock-free return path for one in-flight parcel.
//!
//! A caller waits on an [`AtomicWaker`]. The driver publishes the parcel into a
//! one-slot [`ArrayQueue`] and wakes that waiter. Both sides are recycled with
//! the caller, so a warm request allocates neither a `Box` channel nor a
//! oneshot.

use std::{
    future::poll_fn,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Poll, Waker},
};

use atomic_waker::AtomicWaker;
use crossbeam_queue::ArrayQueue;

use crate::{request::Parcel, words::Gone};

/// None if the task lost the parcel before returning it.
pub(crate) type Answer = Option<Box<Parcel>>;

const LARGE_POOL_BUFFERS: usize = 128;
const LARGE_POOL_BYTES: usize = 1024 * 1024;
const LOOSE_BUFFER: usize = 8 * 1024;
const KEPT_BUFFER: usize = 128 * 1024;

struct LargeBuffers {
    large: ArrayQueue<Vec<u8>>,
    bytes: AtomicUsize,
}

static LARGE_POOL: OnceLock<LargeBuffers> = OnceLock::new();

fn large_buffers() -> &'static LargeBuffers {
    LARGE_POOL.get_or_init(|| LargeBuffers {
        large: ArrayQueue::new(LARGE_POOL_BUFFERS),
        bytes: AtomicUsize::new(0),
    })
}

/// Take a reusable large reply buffer only when its capacity can cover `want`.
pub(crate) fn take_large(want: usize) -> Option<Vec<u8>> {
    if want <= LOOSE_BUFFER || want > KEPT_BUFFER {
        return None;
    }
    let pool = large_buffers();
    let attempts = pool.large.len();
    for _ in 0..attempts {
        let Some(mut bytes) = pool.large.pop() else {
            break;
        };
        let capacity = bytes.capacity();
        if capacity >= want {
            pool.bytes.fetch_sub(capacity, Ordering::AcqRel);
            bytes.clear();
            return Some(bytes);
        }
        if pool.large.push(bytes).is_err() {
            pool.bytes.fetch_sub(capacity, Ordering::AcqRel);
        }
    }
    None
}

/// Return an unused large reply allocation under the process-wide 1 MiB cap.
pub(crate) fn keep_large(mut bytes: Vec<u8>) {
    let capacity = bytes.capacity();
    if !(LOOSE_BUFFER < capacity && capacity <= KEPT_BUFFER) {
        return;
    }
    bytes.clear();
    let pool = large_buffers();

    // A queue entry can be displaced either by the byte cap or by the slot
    // cap. Bound retries because other threads may change both at once; an
    // incoming buffer is expendable when contention persists.
    for _ in 0..LARGE_POOL_BUFFERS {
        let used = pool.bytes.load(Ordering::Relaxed);
        if let Some(after) = used
            .checked_add(capacity)
            .filter(|after| *after <= LARGE_POOL_BYTES)
            && pool
                .bytes
                .compare_exchange(used, after, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            match pool.large.push(bytes) {
                Ok(()) => return,
                Err(returned) => {
                    bytes = returned;
                    pool.bytes.fetch_sub(capacity, Ordering::AcqRel);
                }
            }
        }

        if let Some(oldest) = pool.large.pop() {
            pool.bytes.fetch_sub(oldest.capacity(), Ordering::AcqRel);
        }
    }
}

/// Release the bounded reply pool when a shared driver has been idle.
pub(crate) fn trim_large() {
    let Some(pool) = LARGE_POOL.get() else {
        return;
    };
    while let Some(bytes) = pool.large.pop() {
        pool.bytes.fetch_sub(bytes.capacity(), Ordering::AcqRel);
    }
}

pub(crate) struct Home {
    slot: ArrayQueue<Answer>,
    waker: AtomicWaker,
    pub(crate) sent: Gone,
}

impl Home {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            slot: ArrayQueue::new(1),
            waker: AtomicWaker::new(),
            sent: Gone::new(),
        })
    }

    pub(crate) fn publish(&self, answer: Answer) {
        // A capacity-1 queue holds at most one outstanding reply. A refused
        // push means the caller already collected or left; drop the parcel.
        let _ = self.slot.push(answer);
        self.waker.wake();
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.slot.is_empty()
    }

    pub(crate) async fn recv(&self) -> Answer {
        struct Release<'a> {
            home: &'a Home,
            completed: bool,
        }
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                if !self.completed {
                    // A dropped waiter must not keep the caller's waker.
                    self.home.waker.take();
                }
            }
        }
        let mut release = Release {
            home: self,
            completed: false,
        };
        let answer = poll_fn(|context| self.poll_recv(context.waker())).await;
        release.completed = true;
        answer
    }

    fn poll_recv(&self, waker: &Waker) -> Poll<Answer> {
        if let Some(answer) = self.slot.pop() {
            return Poll::Ready(answer);
        }
        self.waker.register(waker);
        if let Some(answer) = self.slot.pop() {
            self.waker.take();
            Poll::Ready(answer)
        } else {
            Poll::Pending
        }
    }
}
