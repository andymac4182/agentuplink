//! Two owners per issued command. Cancellation never returns a live handoff to
//! the cache. A successful exchange consumes exactly one notification before
//! the recipient gets exclusive access to its storage.
use crate::{
    Error, Value,
    cancel::Cancellations,
    wire::{Frame, Layout},
};
use atomic_waker::AtomicWaker;
use crossbeam_queue::ArrayQueue;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::{future::poll_fn, task::Poll};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::{Instant, timeout_at},
};

const QUEUED: usize = 0;
const SENT: usize = 1;
const CANCELLED: usize = 2;

fn position(id: usize) -> usize {
    (id + 1) << 2
}

// Keep small lanes small. A second bank only appears at the first burst
// above 32 simultaneous replies. Combined retained payload is at most 4 MiB.
const PRIMARY: usize = 32;
const MAX_CACHED: usize = 512;
const SPILL_KEEP: usize = 4096;
const KEEP: usize = 64 * 1024;

/// A complete reply. Views borrow this handle's storage. Drop the handle when
/// finished to release its slot. Holding every slot backpressures new queries.
pub struct Response {
    ticket: Ticket,
    layout: Layout,
}

impl Response {
    pub fn view(&self) -> Frame<'_> {
        let packet = self.ticket.cell().packet.get().expect("completed reply");
        self.layout.view(&packet.buffer)
    }
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.view(), f)
    }
}

pub(crate) enum Output {
    Owned(Value),
    View(Layout),
}

struct Packet {
    buffer: Vec<u8>,
    output: Option<Result<Output, Error>>,
}

// One waiter per exchange. The signal outlives the producer separately
// from the cell, so waking and consuming a reply need no exclusive guard.
struct Signal {
    posted: AtomicBool,
    waker: AtomicWaker,
}

impl Signal {
    fn new() -> Self {
        Self {
            posted: AtomicBool::new(false),
            waker: AtomicWaker::new(),
        }
    }

    async fn wait(&self) {
        poll_fn(|cx| {
            if !self.posted.load(Ordering::Acquire) {
                self.waker.register(cx.waker());
                if !self.posted.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
                // Posting may have raced with registration.
                self.waker.take();
            }
            Poll::Ready(())
        })
        .await
    }

    fn post(&self) {
        self.posted.store(true, Ordering::Release);
        self.waker.wake();
    }
}

struct Cell {
    state: AtomicUsize,
    packet: OnceLock<Packet>,
    ready: Arc<Signal>,
}

pub(crate) struct Cache {
    pub cancellations: Cancellations,
    idle: OnceLock<ArrayQueue<Arc<Cell>>>,
    burst: OnceLock<ArrayQueue<Arc<Cell>>>,
    slots: Semaphore,
    generation: AtomicUsize,
    size: usize,
}

impl Cache {
    pub fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            cancellations: Cancellations::new(cap),
            idle: OnceLock::new(),
            burst: OnceLock::new(),
            slots: Semaphore::new(cap),
            generation: AtomicUsize::new(0),
            size: cap.min(MAX_CACHED),
        })
    }

    pub fn close(&self) {
        self.cancellations.close();
        self.slots.close();
        self.trim();
    }

    pub fn trim(&self) {
        // Checkouts from before this trim must stay retired even if a new
        // caller checks out a slot and cancels without ever arming the driver.
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.drain();
    }

    fn drain(&self) {
        for idle in [self.idle.get(), self.burst.get()].into_iter().flatten() {
            for _ in 0..idle.capacity() {
                if idle.pop().is_none() {
                    break;
                }
            }
        }
    }

    #[cfg(test)]
    pub fn cached(&self) -> usize {
        self.idle.get().map_or(0, ArrayQueue::len) + self.burst.get().map_or(0, ArrayQueue::len)
    }

    pub async fn reserve(&self, deadline: Instant) -> Result<SemaphorePermit<'_>, Error> {
        match self.slots.try_acquire() {
            Ok(permit) => Ok(permit),
            Err(_) => timeout_at(deadline, self.slots.acquire())
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or(Error::NotDispatched),
        }
    }

    pub fn checkout(self: &Arc<Self>, permit: SemaphorePermit<'_>, n: usize) -> (Ticket, Producer) {
        let generation = self.generation.load(Ordering::Acquire);
        let idle = self
            .idle
            .get_or_init(|| ArrayQueue::new(self.size.min(PRIMARY)));
        let (cell, mut buffer) =
            if let Some(mut cell) = idle.pop().or_else(|| self.burst.get()?.pop()) {
                let inner = Arc::get_mut(&mut cell).expect("idle cell has no other owners");
                *inner.state.get_mut() = QUEUED;
                inner.ready.posted.store(false, Ordering::Relaxed);
                let packet = inner.packet.take().expect("previous exchange completed");
                (cell, packet.buffer)
            } else {
                (
                    Arc::new(Cell {
                        state: AtomicUsize::new(QUEUED),
                        packet: OnceLock::new(),
                        ready: Arc::new(Signal::new()),
                    }),
                    Vec::new(),
                )
            };
        buffer.clear();
        buffer.reserve_exact(n);
        let producer = Producer {
            cell: Some(cell.clone()),
            buffer,
        };
        let ticket = Ticket {
            cache: self.clone(),
            cell: Some(cell),
            generation,
            reusable: false,
        };
        permit.forget();
        (ticket, producer)
    }
}

pub(crate) struct Producer {
    cell: Option<Arc<Cell>>,
    pub buffer: Vec<u8>,
}

impl Producer {
    fn cell(&self) -> &Cell {
        self.cell.as_ref().expect("active producer")
    }

    pub fn park(&self, id: usize) -> bool {
        self.cell()
            .state
            .compare_exchange(QUEUED, position(id), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    // Publish the new location and the dispatch bit in the same atomic step.
    // A racing caller either prevents dispatch or sees its committed slot.
    pub fn commit_at(&self, waiting: Option<usize>, active: usize) -> bool {
        self.cell()
            .state
            .compare_exchange(
                waiting.map_or(QUEUED, position),
                position(active) | SENT,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub fn is_closed(&self) -> bool {
        self.cell().state.load(Ordering::Acquire) & CANCELLED != 0
    }

    pub fn stage(&mut self, out: &mut Vec<u8>) {
        if self.buffer.capacity() > KEEP && out.is_empty() {
            *out = std::mem::take(&mut self.buffer);
        } else {
            out.extend_from_slice(&self.buffer);
            self.buffer.clear();
            if self.buffer.capacity() > KEEP {
                self.buffer = Vec::new();
            }
        }
    }

    pub fn single(mut self, frame: Frame<'_>, view: bool) {
        if self.is_closed() {
            return;
        }
        let result = match frame {
            Frame::Rejected(code) => Err(Error::Server(String::from_utf8_lossy(code).into_owned())),
            frame if view => Ok(Output::View(Layout::save(frame, &mut self.buffer))),
            frame => Ok(Output::Owned(frame.into_owned())),
        };
        self.send(result);
    }

    pub fn pipeline(self, values: Vec<Value>) {
        self.send(Ok(Output::Owned(Value::Array(values))));
    }

    fn send(mut self, result: Result<Output, Error>) {
        let packet = Packet {
            buffer: std::mem::take(&mut self.buffer),
            output: Some(result),
        };
        assert!(self.cell().packet.set(packet).is_ok());
    }
}

impl Drop for Producer {
    fn drop(&mut self) {
        let cell = self.cell.take().expect("active producer");
        // The signal is separate so an immediately scheduled consumer owns the
        // last Cell reference. The driver drops the producer without a packet
        // at timeout or disconnect. The dispatch bit distinguishes both cases
        // from a command known to be unsent. No such cell is recycled.
        let signal = cell.ready.clone();
        drop(cell);
        signal.post();
    }
}

pub(crate) struct Ticket {
    cache: Arc<Cache>,
    cell: Option<Arc<Cell>>,
    generation: usize,
    reusable: bool,
}

impl Ticket {
    fn cell(&self) -> &Cell {
        self.cell.as_ref().expect("active receiver")
    }

    fn withdraw(&self) -> Error {
        let cell = self.cell();
        let before = cell.state.fetch_or(CANCELLED, Ordering::AcqRel);
        let indexed = before >> 2;
        if indexed != 0 && before & CANCELLED == 0 && !cell.ready.posted.load(Ordering::Acquire) {
            self.cache
                .cancellations
                .mark(indexed - 1, before & SENT != 0);
        }
        if before & SENT == 0 {
            Error::NotDispatched
        } else {
            Error::OutcomeUnknown
        }
    }

    pub async fn receive(&mut self) -> Result<Output, Error> {
        // Once published, the driver owns the deadline and drops the
        // producer on timeout. No per-request timer or second wakeup.
        self.cell().ready.wait().await;
        let cell = Arc::get_mut(self.cell.as_mut().expect("active receiver"))
            .expect("producer released its reference before signalling");
        let Some(packet) = cell.packet.get_mut() else {
            return Err(self.withdraw());
        };
        self.reusable = true;
        packet.output.take().expect("one receiver per packet")
    }

    pub fn response(self, layout: Layout) -> Response {
        Response {
            ticket: self,
            layout,
        }
    }

    fn recycle(&mut self) {
        let mut cell = self.cell.take().expect("active receiver");
        let inner = Arc::get_mut(&mut cell).expect("completed exchange");
        let packet = inner.packet.get_mut().expect("complete packet");
        if packet.buffer.capacity() > KEEP {
            packet.buffer = Vec::new();
        }
        if let Err(mut cell) = self.cache.idle.get().expect("checked out cache").push(cell)
            && self.cache.size > PRIMARY
        {
            let packet = Arc::get_mut(&mut cell)
                .expect("completed exchange")
                .packet
                .get_mut()
                .expect("complete packet");
            if packet.buffer.capacity() > SPILL_KEEP {
                packet.buffer = Vec::new();
            }
            let burst = self
                .cache
                .burst
                .get_or_init(|| ArrayQueue::new(self.cache.size - PRIMARY));
            let _ = burst.push(cell);
        }
        // A trim could have drained the queues between the generation check
        // and our push. In that rare case discard cached cells again. Do not
        // advance the generation or invalidate any newer live tickets.
        if self.cache.generation.load(Ordering::SeqCst) != self.generation {
            self.cache.drain();
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if self.reusable && self.cache.generation.load(Ordering::Acquire) == self.generation {
            self.recycle();
        } else if !self.reusable {
            self.withdraw();
        }
        self.cache.slots.add_permits(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recycled_slot_never_consumes_a_previous_notification() {
        let cache = Cache::new(1);
        let end = Instant::now() + Duration::from_secs(10);
        let mut pointer = None;
        for n in 0..1000 {
            let permit = cache.reserve(end).await.unwrap();
            let (mut ticket, sender) = cache.checkout(permit, 32);
            let address = sender.cell() as *const Cell as usize;
            assert_eq!(*pointer.get_or_insert(address), address);
            assert!(sender.commit_at(None, 0));
            let sender = tokio::spawn(async move { sender.single(Frame::Integer(n), false) });
            let result = ticket.receive().await.unwrap();
            assert!(matches!(result, Output::Owned(Value::Integer(v)) if v == n));
            drop(ticket);
            sender.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_checkout_cannot_rewarm_a_trimmed_cache() {
        let cache = Cache::new(2);
        let end = Instant::now() + Duration::from_secs(1);
        let (mut old, producer) = cache.checkout(cache.reserve(end).await.unwrap(), KEEP);
        assert!(producer.commit_at(None, 0));
        producer.single(Frame::Integer(1), false);
        old.receive().await.unwrap();
        cache.trim();

        let (cancelled, producer) = cache.checkout(cache.reserve(end).await.unwrap(), 16);
        drop(cancelled);
        assert!(!producer.commit_at(None, 0));
        drop(producer);
        drop(old);
        assert_eq!(cache.cached(), 0);

        let (mut next, producer) = cache.checkout(cache.reserve(end).await.unwrap(), 16);
        assert!(producer.commit_at(None, 0));
        producer.single(Frame::Integer(2), false);
        next.receive().await.unwrap();
        drop(next);
        assert_eq!(cache.cached(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn trim_between_return_check_and_push_does_not_leave_an_idle_cell() {
        let cache = Cache::new(1);
        let end = Instant::now() + Duration::from_secs(1);
        let (mut ticket, producer) = cache.checkout(cache.reserve(end).await.unwrap(), KEEP);
        assert!(producer.commit_at(None, 0));
        producer.single(Frame::Integer(1), false);
        ticket.receive().await.unwrap();
        // Pause Drop just after its first check, then resume the return.
        assert_eq!(ticket.generation, cache.generation.load(Ordering::Acquire));
        cache.trim();
        ticket.recycle();
        drop(ticket);
        assert_eq!(cache.cached(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_never_recycles_a_live_sender() {
        let cache = Cache::new(1);
        let end = Instant::now() + Duration::from_secs(1);
        let (first, sender) = cache.checkout(cache.reserve(end).await.unwrap(), 20);
        drop(first);
        let (mut second, current) = cache.checkout(cache.reserve(end).await.unwrap(), 20);
        assert!(!std::ptr::eq(sender.cell(), current.cell()));
        assert!(!sender.commit_at(None, 0));
        drop(sender);
        assert!(current.commit_at(None, 0));
        current.single(Frame::Integer(7), false);
        assert!(matches!(
            second.receive().await,
            Ok(Output::Owned(Value::Integer(7)))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn expired_producers_cannot_post_into_recycled_calls() {
        let cache = Cache::new(1);
        let end = Instant::now() + Duration::from_secs(1);
        for committed in [false, true] {
            let (mut expired, producer) = cache.checkout(cache.reserve(end).await.unwrap(), 16);
            let previous = expired.cell().ready.clone();
            let expected = if committed {
                assert!(producer.commit_at(None, 0));
                Error::OutcomeUnknown
            } else {
                Error::NotDispatched
            };
            drop(producer);
            assert!(matches!(expired.receive().await, Err(error) if error == expected));
            drop(expired);
            assert_eq!(cache.cached(), 0);
            let (mut next, current) = cache.checkout(cache.reserve(end).await.unwrap(), 16);
            assert!(!Arc::ptr_eq(&previous, &next.cell().ready));
            previous.post();
            tokio::select! {
                biased;
                _ = next.receive() => panic!("stale signal completed a later call"),
                _ = std::future::ready(()) => {}
            }
            assert!(current.commit_at(None, 0));
            current.single(Frame::Integer(8), false);
            assert!(matches!(
                next.receive().await,
                Ok(Output::Owned(Value::Integer(8)))
            ));
        }
    }
}
