//! Lock-free return path for one in-flight parcel.
//!
//! A caller waits on an [`AtomicWaker`]. The driver publishes the parcel into a
//! one-slot [`ArrayQueue`] and wakes that waiter. Both sides are recycled with
//! the caller, so a warm request allocates neither a `Box` channel nor a
//! oneshot.

use std::{
    future::poll_fn,
    sync::{Arc, OnceLock},
    task::{Poll, Waker},
};

use atomic_waker::AtomicWaker;
use crossbeam_queue::ArrayQueue;

use crate::request::Parcel;

/// None if the task lost the parcel before returning it.
pub(crate) type Answer = Option<Box<Parcel>>;

const PARCELS: usize = 1024;

fn parcels() -> &'static ArrayQueue<Box<Parcel>> {
    static POOL: OnceLock<ArrayQueue<Box<Parcel>>> = OnceLock::new();
    POOL.get_or_init(|| ArrayQueue::new(PARCELS))
}

pub(crate) fn take_parcel(sent: std::sync::Arc<crate::words::Gone>) -> Box<Parcel> {
    if let Some(mut parcel) = parcels().pop() {
        parcel.bytes.clear();
        parcel.commands = 0;
        parcel.outcome = Ok(());
        parcel.sent = sent;
        parcel.detach();
        parcel
    } else {
        Box::new(Parcel::fresh(sent))
    }
}

pub(crate) struct Home {
    slot: ArrayQueue<Answer>,
    waker: AtomicWaker,
}

impl Home {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            slot: ArrayQueue::new(1),
            waker: AtomicWaker::new(),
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
        struct Release<'a>(&'a Home);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                // A dropped waiter must not keep the caller's waker.
                self.0.waker.take();
            }
        }
        let _release = Release(self);
        poll_fn(|context| self.poll_recv(context.waker())).await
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
