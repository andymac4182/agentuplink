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

pub(crate) const FIRST_INPUT: usize = 2 * 1024;
pub(crate) const BUSY_INPUT: usize = 32 * 1024;

static FIRST_INPUT_POOL: OnceLock<ArrayQueue<Box<[u8]>>> = OnceLock::new();
static BUSY_INPUT_POOL: OnceLock<ArrayQueue<Box<[u8]>>> = OnceLock::new();

fn read_scratch_pool(size: usize) -> Option<&'static ArrayQueue<Box<[u8]>>> {
    match size {
        FIRST_INPUT => Some(FIRST_INPUT_POOL.get_or_init(|| ArrayQueue::new(4))),
        BUSY_INPUT => Some(BUSY_INPUT_POOL.get_or_init(|| ArrayQueue::new(2))),
        _ => None,
    }
}

/// Reuse a fixed-size buffer for the shared driver's socket reads.
pub(crate) fn take_read_scratch(size: usize) -> Box<[u8]> {
    read_scratch_pool(size)
        .and_then(ArrayQueue::pop)
        .unwrap_or_else(|| vec![0; size].into_boxed_slice())
}

/// Keep only the two fixed read-buffer sizes, with their small global caps.
pub(crate) fn return_read_scratch(buffer: Box<[u8]>) {
    let Some(pool) = read_scratch_pool(buffer.len()) else {
        return;
    };
    let _ = pool.push(buffer);
}

/// Drop pooled read-scratch buffers when connections go quiet.
pub(crate) fn trim_read_scratch() {
    if let Some(pool) = FIRST_INPUT_POOL.get() {
        for _ in 0..pool.len() {
            if pool.pop().is_none() {
                break;
            }
        }
    }
    if let Some(pool) = BUSY_INPUT_POOL.get() {
        for _ in 0..pool.len() {
            if pool.pop().is_none() {
                break;
            }
        }
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_scratch_pools_have_their_fixed_caps() {
        assert_eq!(read_scratch_pool(FIRST_INPUT).unwrap().capacity(), 4);
        assert_eq!(read_scratch_pool(BUSY_INPUT).unwrap().capacity(), 2);
    }

    #[test]
    fn return_read_scratch_ignores_unknown_sizes() {
        let unknown_size = FIRST_INPUT + 1;
        assert!(read_scratch_pool(unknown_size).is_none());

        return_read_scratch(vec![0; unknown_size].into_boxed_slice());

        assert!(read_scratch_pool(unknown_size).is_none());
    }

    #[test]
    fn trim_read_scratch_empties_both_pools() {
        let first = FIRST_INPUT_POOL.get_or_init(|| ArrayQueue::new(4));
        let busy = BUSY_INPUT_POOL.get_or_init(|| ArrayQueue::new(2));
        trim_read_scratch();

        assert!(first.push(vec![0; FIRST_INPUT].into_boxed_slice()).is_ok());
        assert!(busy.push(vec![0; BUSY_INPUT].into_boxed_slice()).is_ok());

        trim_read_scratch();

        assert!(first.is_empty());
        assert!(busy.is_empty());
    }
}
