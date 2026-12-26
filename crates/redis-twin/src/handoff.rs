//! Two owners per command. Validated views can be read directly from a
//! published packet. Moving an owned value requires exclusive access. The
//! cache accepts only completed exchanges whose producer has let go.
use crate::{
    Error, Value,
    cancel::Cancellations,
    slots::{Permit, Slots},
    wire::{Frame, Layout},
};
use atomic_waker::AtomicWaker;
use crossbeam_queue::ArrayQueue;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::{future::poll_fn, task::Poll};
use tokio::time::Instant;

const QUEUED: usize = 0;
const SENT: usize = 1;
const CANCELLED: usize = 2;

fn position(id: usize) -> usize {
    (id + 1) << 2
}

// Keep the common one-to-eight caller path in a small bank. Allocate
// metadata for larger bursts only when completed cells actually spill.
// The first 32 cells share the original large-payload retention policy.
const SMALL: usize = 8;
const MEDIUM: usize = 64;
const PRIMARY: usize = 32;
const MAX_CACHED: usize = 1024;
const KEEP: usize = 64 * 1024;
const PAYLOAD_BUDGET: usize = 4 * 1024 * 1024;
const BURST_BUDGET: usize = PAYLOAD_BUDGET - PRIMARY * KEEP;
const MAX_SPILL: usize = 4096;

/// A complete reply. Views borrow this handle's storage. Drop the handle when
/// finished to release its slot. Holding every slot backpressures new queries.
pub struct Response {
    ticket: Ticket,
    layout: Layout,
}

impl Response {
    #[inline]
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

// While in flight the packet owns the producer's Cell reference. The
// reference is detached before publication, so a completed packet cannot
// keep its own cell alive. The same box travels through the FIFO each time.
pub(crate) struct Packet {
    owner: Option<Arc<Cell>>,
    pub buffer: Vec<u8>,
    dispatch: Option<crate::lane::Dispatch>,
    output: Option<Result<Output, Error>>,
}

impl Packet {
    #[inline]
    fn view(&self) -> Option<Layout> {
        match &self.output {
            Some(Ok(Output::View(layout))) => Some(*layout),
            _ => None,
        }
    }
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

    #[inline]
    fn notified(&self, waker: &std::task::Waker) -> bool {
        if !self.posted.load(Ordering::Acquire) {
            self.waker.register(waker);
            if !self.posted.load(Ordering::Acquire) {
                return false;
            }
            // Posting may have raced with registration.
            self.waker.take();
        }
        true
    }

    fn post(&self) {
        self.posted.store(true, Ordering::Release);
        self.waker.wake();
    }
}

struct Cell {
    state: AtomicUsize,
    packet: OnceLock<Box<Packet>>,
    ready: Arc<Signal>,
}

type Bank = ArrayQueue<Arc<Cell>>;

pub(crate) struct Cache {
    pub cancellations: Cancellations,
    idle: Bank,
    // Box the cache-padded queue headers as well as deferring their slots.
    extra: [OnceLock<Box<Bank>>; 3],
    slots: Slots,
    generation: AtomicUsize,
    size: usize,
    spill_keep: usize,
}

impl Cache {
    pub fn new(cap: usize) -> Arc<Self> {
        let size = cap.min(MAX_CACHED);
        let secondary = size.saturating_sub(PRIMARY).max(1);
        Arc::new(Self {
            cancellations: Cancellations::new(cap),
            idle: Bank::new(size.min(SMALL)),
            extra: std::array::from_fn(|_| OnceLock::new()),
            slots: Slots::new(cap),
            generation: AtomicUsize::new(0),
            size,
            // Preserve all primary buffers. Only very large windows need a
            // smaller allowance per overflow cell.
            spill_keep: MAX_SPILL.min(BURST_BUDGET / secondary),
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

    fn banks(&self) -> impl Iterator<Item = &Bank> {
        std::iter::once(&self.idle).chain(
            self.extra
                .iter()
                .filter_map(|bank| bank.get().map(Box::as_ref)),
        )
    }

    fn drain(&self) {
        for idle in self.banks() {
            for _ in 0..idle.capacity() {
                if idle.pop().is_none() {
                    break;
                }
            }
        }
    }

    #[cfg(test)]
    pub fn cached(&self) -> usize {
        self.banks().map(Bank::len).sum()
    }

    #[inline]
    pub fn try_reserve(&self) -> Result<Option<Permit<'_>>, Error> {
        self.slots.try_reserve()
    }

    #[cold]
    pub async fn reserve(&self, deadline: Instant) -> Result<Permit<'_>, Error> {
        self.slots.reserve(deadline).await
    }

    #[inline]
    fn take(&self) -> Option<Arc<Cell>> {
        if self.extra[0].get().is_none() || !self.idle.is_empty() {
            return self.idle.pop().or_else(|| self.take_extra());
        }
        self.take_extra().or_else(|| self.idle.pop())
    }

    #[inline]
    fn take_extra(&self) -> Option<Arc<Cell>> {
        for bank in &self.extra {
            let bank = bank.get()?;
            if !bank.is_empty()
                && let Some(cell) = bank.pop()
            {
                return Some(cell);
            }
        }
        None
    }

    #[inline]
    fn store(&self, mut cell: Arc<Cell>) {
        // Never recycle a view while the producer still owns a reference.
        if Arc::strong_count(&cell) != 1 {
            return;
        }
        if self.extra[0].get().is_none() || !self.idle.is_full() {
            Self::limit(&mut cell, KEEP);
            cell = match self.idle.push(cell) {
                Ok(()) => return,
                Err(cell) => cell,
            };
        }
        self.store_extra(cell);
    }

    #[inline]
    fn store_extra(&self, mut cell: Arc<Cell>) {
        let mut start = SMALL;
        for (bank, end) in self.extra.iter().zip([PRIMARY, MEDIUM, MAX_CACHED]) {
            if start >= self.size {
                return;
            }
            let bank = bank.get_or_init(|| Box::new(Bank::new(self.size.min(end) - start)));
            start = end;
            if bank.is_full() {
                continue;
            }
            Self::limit(
                &mut cell,
                if end == PRIMARY {
                    KEEP
                } else {
                    self.spill_keep
                },
            );
            cell = match bank.push(cell) {
                Ok(()) => return,
                Err(cell) => cell,
            };
        }
    }

    #[inline]
    fn limit(cell: &mut Arc<Cell>, maximum: usize) {
        if cell
            .packet
            .get()
            .expect("completed packet")
            .buffer
            .capacity()
            > maximum
        {
            let inner = Arc::get_mut(cell).expect("only the consumer remains");
            inner.packet.get_mut().expect("complete packet").buffer = Vec::new();
        }
    }

    #[inline]
    pub fn checkout(self: &Arc<Self>, permit: Permit<'_>, n: usize) -> (Ticket, Producer) {
        let generation = self.generation.load(Ordering::Acquire);
        let (cell, mut packet) = if let Some(mut cell) = self.take() {
            let inner = Arc::get_mut(&mut cell).expect("idle cell has no other owners");
            *inner.state.get_mut() = QUEUED;
            inner.ready.posted.store(false, Ordering::Relaxed);
            let packet = inner.packet.take().expect("previous exchange completed");
            (cell, packet)
        } else {
            (
                Arc::new(Cell {
                    state: AtomicUsize::new(QUEUED),
                    packet: OnceLock::new(),
                    ready: Arc::new(Signal::new()),
                }),
                Box::new(Packet {
                    owner: None,
                    buffer: Vec::new(),
                    dispatch: None,
                    output: None,
                }),
            )
        };
        debug_assert!(packet.owner.is_none() && packet.dispatch.is_none());
        packet.output = None;
        packet.buffer.clear();
        packet.buffer.reserve_exact(n);
        packet.owner = Some(cell.clone());
        let producer = Producer(packet);
        let ticket = Ticket {
            cache: self.clone(),
            cell: Some(cell),
            generation,
            reusable: false,
        };
        permit.transfer();
        (ticket, producer)
    }
}

pub(crate) struct Producer(Box<Packet>);

impl std::ops::Deref for Producer {
    type Target = Packet;
    fn deref(&self) -> &Packet {
        &self.0
    }
}

impl std::ops::DerefMut for Producer {
    fn deref_mut(&mut self) -> &mut Packet {
        &mut self.0
    }
}

impl Producer {
    fn cell(&self) -> &Cell {
        self.owner.as_ref().expect("active producer")
    }

    #[inline]
    pub fn queue(mut self, dispatch: crate::lane::Dispatch) -> Self {
        self.dispatch = Some(dispatch);
        self
    }

    #[inline]
    pub fn dequeue(&mut self) -> crate::lane::Dispatch {
        self.dispatch.take().expect("queued producer")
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

    pub fn pipeline_view(self, layout: crate::wire::ArrayLayout) {
        self.send(Ok(Output::View(Layout::Array(layout))));
    }

    pub fn pipeline(self, values: Vec<Value>) {
        self.send(Ok(Output::Owned(Value::Array(values))));
    }

    fn send(mut self, result: Result<Output, Error>) {
        let cell = self.owner.take().expect("active producer");
        self.output = Some(result);
        assert!(cell.packet.set(self.0).is_ok());
        signal(cell);
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        // A failed send, deadline or shutdown still owes a live receiver a
        // wake. Only Ticket::drop sets CANCELLED, and it owns detaching the
        // task in that case. Avoid cloning the signal or waking it again.
        if let Some(cell) = self.owner.take()
            && cell.state.load(Ordering::Acquire) & CANCELLED == 0
        {
            signal(cell);
        }
    }
}

fn signal(cell: Arc<Cell>) {
    if cell.packet.get().and_then(|packet| packet.view()).is_some() {
        // Immutable views need no exclusive handoff. Detach the pending
        // wake before releasing the cell, so we cannot take a subsequent
        // generation's waker. A racing reader may consume the published
        // layout immediately but cannot recycle until the reference drops.
        cell.ready.posted.store(true, Ordering::Release);
        let wake = cell.ready.waker.take();
        drop(cell);
        if let Some(waker) = wake {
            waker.wake();
        }
        return;
    }
    // The signal is separate so an immediately scheduled consumer owns the
    // last Cell reference. The driver drops the producer without a packet
    // at timeout or disconnect. The dispatch bit distinguishes both cases
    // from a command known to be unsent. No such cell is recycled.
    let signal = cell.ready.clone();
    drop(cell);
    signal.post();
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

    fn withdraw(&self) {
        let cell = self.cell();
        if cell.ready.posted.load(Ordering::Acquire) {
            return;
        }
        let before = cell.state.fetch_or(CANCELLED, Ordering::AcqRel);
        // A parked packet or an outstanding wire reply may outlive this
        // caller. It must not retain its task until the driver reaches it.
        // A racing post may already have detached the waker to wake it.
        cell.ready.waker.take();
        let indexed = before >> 2;
        if indexed != 0 && !cell.ready.posted.load(Ordering::Acquire) {
            self.cache
                .cancellations
                .mark(indexed - 1, before & SENT != 0);
        }
    }

    #[inline]
    pub fn receive(&mut self) -> impl Future<Output = Result<Output, Error>> {
        debug_assert!(!self.reusable, "one result per exchange");
        // Once published, the driver owns the deadline and drops the
        // producer on timeout. No per-request timer or second wakeup.
        poll_fn(move |cx| {
            if self.cell().ready.notified(cx.waker()) {
                Poll::Ready(self.take_result())
            } else {
                Poll::Pending
            }
        })
    }

    #[inline]
    fn take_result(&mut self) -> Result<Output, Error> {
        if let Some(layout) = self.cell().packet.get().and_then(|packet| packet.view()) {
            self.reusable = true;
            return Ok(Output::View(layout));
        }
        let cell = Arc::get_mut(self.cell.as_mut().expect("active receiver"))
            .expect("producer released its reference before signalling");
        let Some(packet) = cell.packet.get_mut() else {
            // The producer is gone. The dispatch bit is final, so a
            // timeout needs neither an atomic cancellation nor a hint.
            return Err(if *cell.state.get_mut() & SENT == 0 {
                Error::NotDispatched
            } else {
                Error::OutcomeUnknown
            });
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
        self.cache.store(self.cell.take().expect("active receiver"));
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
        self.cache.slots.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn abandoning_a_suspended_caller_releases_its_waker_before_the_producer() {
        use std::task::{Context, Wake, Waker};
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let cache = Cache::new(1);
        for state in [QUEUED, position(0), position(0) | SENT] {
            let (mut ticket, producer) = cache.checkout(cache.try_reserve().unwrap().unwrap(), 16);
            if state & SENT != 0 {
                assert!(producer.commit_at(None, 0));
            } else if state != QUEUED {
                assert!(producer.park(0));
            }
            let calls = Arc::new(Count(AtomicUsize::new(0)));
            {
                let waker = Waker::from(calls.clone());
                let mut receive = std::pin::pin!(ticket.receive());
                assert!(
                    receive
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
            }
            assert_eq!(Arc::strong_count(&calls), 2);
            drop(ticket);
            assert!(producer.is_closed());
            assert_eq!(Arc::strong_count(&calls), 1);
            assert!(cache.try_reserve().unwrap().is_some());
            let signal = producer.cell().ready.clone();
            drop(producer);
            assert!(!signal.posted.load(Ordering::Relaxed));
            assert_eq!(calls.0.load(Ordering::Relaxed), 0);
        }
    }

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

    #[tokio::test(start_paused = true)]
    async fn a_retained_response_owns_its_slot_until_drop() {
        use std::future::ready;
        let cache = Cache::new(1);
        let deadline = Instant::now() + Duration::from_secs(1);
        let (mut ticket, reply) = cache.checkout(cache.reserve(deadline).await.unwrap(), 16);
        assert!(reply.commit_at(None, 0));
        reply.single(Frame::Bulk(Some(b"kept")), true);
        let Output::View(layout) = ticket.receive().await.unwrap() else {
            panic!("retained view");
        };
        let response = ticket.response(layout);
        let mut waiting = std::pin::pin!(cache.reserve(deadline));
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("slot returned early"),
            _ = ready(()) => {}
        }
        assert_eq!(response.view(), Frame::Bulk(Some(b"kept")));
        drop(response);
        let (cancelled, sender) = cache.checkout(waiting.await.unwrap(), 16);
        drop(cancelled);
        assert!(!sender.commit_at(None, 0));
        drop(sender);
        drop(cache.reserve(deadline).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn borrowed_reply_can_finish_inside_the_publish_window() {
        let cache = Cache::new(1);
        let end = Instant::now() + Duration::from_secs(1);
        let (mut ticket, producer) = cache.checkout(cache.reserve(end).await.unwrap(), 8);
        assert!(producer.commit_at(None, 0));
        let mut buffer = Vec::new();
        let layout = Layout::save(Frame::Bulk(Some(b"first")), &mut buffer);
        assert!(
            producer
                .cell()
                .packet
                .set(Box::new(Packet {
                    owner: None,
                    buffer,
                    dispatch: None,
                    output: Some(Ok(Output::View(layout))),
                }))
                .is_ok()
        );
        // The receiving thread runs after the release store but before the
        // producer drops its reference. A view can be read, never recycled.
        producer.cell().ready.posted.store(true, Ordering::Release);
        let Output::View(layout) = ticket.receive().await.unwrap() else {
            panic!("view")
        };
        let view = ticket.response(layout);
        assert_eq!(view.view(), Frame::Bulk(Some(b"first")));
        drop(view);
        assert_eq!(cache.cached(), 0);

        let (mut next, current) = cache.checkout(cache.reserve(end).await.unwrap(), 8);
        assert!(!std::ptr::eq(producer.cell(), current.cell()));
        drop(producer);
        tokio::select! {
            biased;
            _ = next.receive() => panic!("old publisher woke the replacement"),
            _ = std::future::ready(()) => {}
        }
        assert!(current.commit_at(None, 0));
        current.single(Frame::Integer(9), true);
        let Output::View(layout) = next.receive().await.unwrap() else {
            panic!("view")
        };
        assert_eq!(next.response(layout).view(), Frame::Integer(9));
        assert_eq!(cache.cached(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn alternating_reply_kinds_reuse_one_cell_without_stale_data() {
        let cache = Cache::new(1);
        let end = Instant::now() + Duration::from_secs(1);
        let mut address = None;
        for n in 0..160 {
            let (mut ticket, sender) = cache.checkout(cache.reserve(end).await.unwrap(), 32);
            let current = sender.cell() as *const Cell as usize;
            assert_eq!(*address.get_or_insert(current), current);
            assert!(sender.commit_at(None, 0));
            match n % 4 {
                0 => {
                    sender.single(Frame::Bulk(Some(b"a\0b")), true);
                    let Output::View(layout) = ticket.receive().await.unwrap() else {
                        panic!("view")
                    };
                    assert_eq!(ticket.response(layout).view(), Frame::Bulk(Some(b"a\0b")));
                }
                1 => {
                    sender.single(Frame::Integer(n), false);
                    assert!(
                        matches!(ticket.receive().await, Ok(Output::Owned(Value::Integer(value))) if value == n)
                    );
                }
                2 => {
                    sender.single(Frame::Rejected(b"ERR"), true);
                    assert!(
                        matches!(ticket.receive().await, Err(Error::Server(code)) if code == "ERR")
                    );
                }
                _ => {
                    sender.pipeline(vec![Value::Integer(n), Value::NullArray]);
                    assert!(
                        matches!(ticket.receive().await, Ok(Output::Owned(Value::Array(values))) if values == [Value::Integer(n), Value::NullArray])
                    );
                }
            }
        }
        assert_eq!(cache.cached(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn unobserved_publication_and_cancelled_call_release_their_storage() {
        let cache = Cache::new(1);
        let end = Instant::now() + Duration::from_secs(1);
        for after in [false, true] {
            let (ticket, sender) = cache.checkout(cache.reserve(end).await.unwrap(), KEEP);
            let signal = Arc::downgrade(&sender.cell().ready);
            assert!(sender.commit_at(None, 0));
            if after {
                sender.single(Frame::Integer(11), true);
                drop(ticket);
            } else {
                drop(ticket);
                sender.single(Frame::Integer(22), true);
            }
            assert!(signal.upgrade().is_none());
            assert_eq!(cache.cached(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cache_grows_only_at_completed_burst_boundaries() {
        for cap in [
            1,
            SMALL,
            SMALL + 1,
            PRIMARY,
            PRIMARY + 1,
            MEDIUM,
            MEDIUM + 1,
            512,
        ] {
            let cache = Cache::new(512);
            let end = Instant::now() + Duration::from_secs(1);
            let mut held = Vec::new();
            for i in 0..cap {
                let (mut ticket, sender) = cache.checkout(cache.reserve(end).await.unwrap(), 16);
                assert!(sender.commit_at(None, i));
                sender.single(Frame::Integer(i as i64), true);
                let Output::View(layout) = ticket.receive().await.unwrap() else {
                    panic!("view")
                };
                held.push(ticket.response(layout));
            }
            assert!(cache.extra.iter().all(|bank| bank.get().is_none()));
            drop(held);
            assert_eq!(cache.cached(), cap);
            for (bank, start) in cache.extra.iter().zip([SMALL, PRIMARY, MEDIUM]) {
                assert_eq!(bank.get().is_some(), cap > start);
            }
            cache.trim();
            assert_eq!(cache.cached(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_thousand_small_views_reuse_both_banks_and_trim_together() {
        let cache = Cache::new(MAX_CACHED);
        let end = Instant::now() + Duration::from_secs(1);
        let mut signals = Vec::new();
        let mut views = Vec::new();
        for round in 0..2 {
            for n in 0..MAX_CACHED {
                let (mut ticket, sender) = cache.checkout(cache.reserve(end).await.unwrap(), 64);
                if round == 0 {
                    signals.push(Arc::downgrade(&sender.cell().ready));
                } else {
                    let old = signals[n]
                        .upgrade()
                        .expect("a previous exchange was retained");
                    assert!(Arc::ptr_eq(&old, &sender.cell().ready));
                    assert!(sender.buffer.capacity() >= 256);
                }
                assert!(sender.commit_at(None, n));
                sender.single(Frame::Bulk(Some(&[n as u8; 256])), true);
                let Output::View(layout) = ticket.receive().await.unwrap() else {
                    panic!("view")
                };
                views.push(ticket.response(layout));
            }
            for (n, view) in views.drain(..).enumerate() {
                assert_eq!(view.view(), Frame::Bulk(Some(&[n as u8; 256])));
                drop(view);
                if round == 0 && n == PRIMARY - 1 {
                    assert!(cache.extra[1].get().is_none());
                }
            }
            assert_eq!(cache.cached(), MAX_CACHED);
        }
        cache.trim();
        assert_eq!(cache.cached(), 0);
        assert!(signals.iter().all(|weak| weak.upgrade().is_none()));
    }

    #[tokio::test(start_paused = true)]
    async fn primary_payload_survives_overflow_and_total_capacity_is_bounded() {
        let max = MAX_CACHED + 17;
        let cache = Cache::new(max);
        assert_eq!(Cache::new(385).spill_keep, MAX_SPILL);
        assert_eq!(Cache::new(512).spill_keep, MAX_SPILL);
        let end = Instant::now() + Duration::from_secs(1);
        let mut held = Vec::new();
        for n in 0..max {
            let bytes = if n < PRIMARY {
                KEEP
            } else if n == PRIMARY {
                cache.spill_keep + 1
            } else {
                cache.spill_keep
            };
            let (mut ticket, sender) = cache.checkout(cache.reserve(end).await.unwrap(), bytes);
            assert!(sender.commit_at(None, n));
            sender.single(Frame::Integer(n as i64), true);
            let Output::View(layout) = ticket.receive().await.unwrap() else {
                panic!("view")
            };
            held.push(ticket.response(layout));
        }
        for response in held {
            drop(response);
        }
        assert_eq!(cache.cached(), MAX_CACHED);
        let mut total = 0;
        for n in 0..MAX_CACHED {
            let cell = cache.take().unwrap();
            let size = cell.packet.get().unwrap().buffer.capacity();
            if n < PRIMARY {
                assert_eq!(size, KEEP);
            } else if n == PRIMARY {
                assert_eq!(size, 0);
            } else {
                assert!(size <= cache.spill_keep);
            }
            total += size;
        }
        assert_eq!(cache.cached(), 0);
        assert!(total <= PAYLOAD_BUDGET);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cross_worker_views_survive_cancellation_and_delayed_release() {
        let cache = Cache::new(64);
        let end = Instant::now() + Duration::from_secs(30);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(i64, Producer)>(16);
        let runner = tokio::spawn(async move {
            while let Some((n, reply)) = rx.recv().await {
                if reply.commit_at(None, 0) {
                    reply.single(Frame::Integer(n), true);
                }
            }
        });
        let mut held = Vec::new();
        for n in 0..2048 {
            let (mut ticket, sender) = cache.checkout(cache.reserve(end).await.unwrap(), 32);
            assert!(tx.send((n, sender)).await.is_ok());
            if n % 7 == 0 {
                drop(ticket);
                continue;
            }
            let Output::View(layout) = ticket.receive().await.unwrap() else {
                panic!("view")
            };
            let response = ticket.response(layout);
            assert_eq!(response.view(), Frame::Integer(n));
            if n % 41 == 0 {
                held.push((n, response));
            }
            if n % 103 == 0 {
                cache.trim();
            }
        }
        drop(tx);
        runner.await.unwrap();
        cache.trim();
        for (n, response) in held {
            assert_eq!(response.view(), Frame::Integer(n));
        }
        assert_eq!(cache.cached(), 0);
    }
}
