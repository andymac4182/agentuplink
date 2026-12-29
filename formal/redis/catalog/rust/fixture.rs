use std::{
    cell::Cell,
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    sync::atomic::{AtomicU8, Ordering},
    task::{Context, Poll, Waker},
};

// The projected methods use Vec-shaped interfaces. Kani's harness domains
// contain at most four items, so checked inline variants avoid allocator and
// pointer arithmetic while preserving slice, FIFO and LIFO operations. Rust
// tests retain the production Vec representation.
#[cfg(kani)]
enum VecSlots<T> {
    Empty,
    One([T; 1]),
    Two([T; 2]),
    Three([T; 3]),
    Four([T; 4]),
}
#[cfg(kani)]
impl<T> VecSlots<T> {
    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::One(_) => 1,
            Self::Two(_) => 2,
            Self::Three(_) => 3,
            Self::Four(_) => 4,
        }
    }

    fn pop_front(&mut self) -> Option<T> {
        match std::mem::replace(self, Self::Empty) {
            Self::Empty => None,
            Self::One([first]) => Some(first),
            Self::Two([first, second]) => {
                *self = Self::One([second]);
                Some(first)
            }
            Self::Three([first, second, third]) => {
                *self = Self::Two([second, third]);
                Some(first)
            }
            Self::Four([first, second, third, fourth]) => {
                *self = Self::Three([second, third, fourth]);
                Some(first)
            }
        }
    }

    fn pop_back(&mut self) -> Option<T> {
        match std::mem::replace(self, Self::Empty) {
            Self::Empty => None,
            Self::One([last]) => Some(last),
            Self::Two([first, last]) => {
                *self = Self::One([first]);
                Some(last)
            }
            Self::Three([first, second, last]) => {
                *self = Self::Two([first, second]);
                Some(last)
            }
            Self::Four([first, second, third, last]) => {
                *self = Self::Three([first, second, third]);
                Some(last)
            }
        }
    }
}
#[cfg(kani)]
struct Vec<T> {
    slots: VecSlots<T>,
}
#[cfg(kani)]
impl<T> Vec<T> {
    fn new() -> Self {
        Self {
            slots: VecSlots::Empty,
        }
    }

    fn len(&self) -> usize {
        self.slots.len()
    }

    fn push(&mut self, item: T) {
        self.slots = match std::mem::replace(&mut self.slots, VecSlots::Empty) {
            VecSlots::Empty => VecSlots::One([item]),
            VecSlots::One([first]) => VecSlots::Two([first, item]),
            VecSlots::Two([first, second]) => VecSlots::Three([first, second, item]),
            VecSlots::Three([first, second, third]) => VecSlots::Four([first, second, third, item]),
            slots @ VecSlots::Four(_) => {
                self.slots = slots;
                panic!("proof vector capacity")
            }
        };
    }

    fn pop(&mut self) -> Option<T> {
        self.slots.pop_back()
    }

    #[allow(dead_code)] // Exercised by the ordinary pipeline mutation.
    fn reverse(&mut self) {
        match &mut self.slots {
            VecSlots::Empty | VecSlots::One(_) => {}
            VecSlots::Two(items) => items.reverse(),
            VecSlots::Three(items) => items.reverse(),
            VecSlots::Four(items) => items.reverse(),
        }
    }

    fn as_slice(&self) -> &[T] {
        match &self.slots {
            VecSlots::Empty => &[],
            VecSlots::One(items) => items,
            VecSlots::Two(items) => items,
            VecSlots::Three(items) => items,
            VecSlots::Four(items) => items,
        }
    }
}
#[cfg(kani)]
impl<T> Default for Vec<T> {
    fn default() -> Self {
        Self::new()
    }
}
#[cfg(kani)]
impl<T> std::ops::Deref for Vec<T> {
    type Target = [T];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}
#[cfg(kani)]
impl<T: PartialEq> PartialEq for Vec<T> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}
#[cfg(kani)]
impl<T: Eq> Eq for Vec<T> {}
#[cfg(kani)]
struct VecIntoIter<T> {
    slots: VecSlots<T>,
}
#[cfg(kani)]
impl<T> Iterator for VecIntoIter<T> {
    type Item = T;

    fn next(&mut self) -> Option<Self::Item> {
        self.slots.pop_front()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.slots.len();
        (len, Some(len))
    }
}
#[cfg(kani)]
impl<T> DoubleEndedIterator for VecIntoIter<T> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.slots.pop_back()
    }
}
#[cfg(kani)]
impl<T> ExactSizeIterator for VecIntoIter<T> {
    fn len(&self) -> usize {
        self.slots.len()
    }
}
#[cfg(kani)]
impl<T> IntoIterator for Vec<T> {
    type Item = T;
    type IntoIter = VecIntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        VecIntoIter { slots: self.slots }
    }
}
#[cfg(kani)]
impl<T> std::iter::FromIterator<T> for Vec<T> {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Self {
        let mut result = Self::new();
        for item in items {
            result.push(item);
        }
        result
    }
}
#[cfg(kani)]
macro_rules! proof_vec {
    () => {
        Vec {
            slots: VecSlots::Empty,
        }
    };
    ($one:expr $(,)?) => {
        Vec {
            slots: VecSlots::One([$one]),
        }
    };
    ($one:expr, $two:expr $(,)?) => {
        Vec {
            slots: VecSlots::Two([$one, $two]),
        }
    };
    ($one:expr, $two:expr, $three:expr $(,)?) => {
        Vec {
            slots: VecSlots::Three([$one, $two, $three]),
        }
    };
    ($one:expr, $two:expr, $three:expr, $four:expr $(,)?) => {
        Vec {
            slots: VecSlots::Four([$one, $two, $three, $four]),
        }
    };
}
#[cfg(not(kani))]
macro_rules! proof_vec {
    ($($item:expr),* $(,)?) => {{
        let mut result = Vec::new();
        $(result.push($item);)*
        result
    }};
}
#[cfg(kani)]
macro_rules! proof_vec_std {
    ($($item:expr),* $(,)?) => {
        std::vec![$($item),*]
    };
}

// The proof crate is single-threaded. Keep the shared-ticket aliasing but
// avoid asking CBMC to model Arc's reference-count atomics; the ticket word
// itself remains the production AtomicU8.
#[cfg(kani)]
type Arc<T> = Rc<T>;
#[cfg(test)]
use std::sync::Arc;

// Kani's FIFO projection needs at most three gathered items from its
// two-entry queue. Keep that finite batch inline so allocator and pointer
// machinery do not dominate the selection proof. Each FIFO harness asserts
// that the tracked overflow flag stays clear.
#[cfg(kani)]
struct FixedBatch<T> {
    first: Option<T>,
    second: Option<T>,
    third: Option<T>,
    fourth: Option<T>,
    len: u8,
    overflow: bool,
}
#[cfg(kani)]
impl<T> FixedBatch<T> {
    fn new() -> Self {
        Self {
            first: None,
            second: None,
            third: None,
            fourth: None,
            len: 0,
            overflow: false,
        }
    }

    fn push(&mut self, item: T) {
        match self.len {
            0 => {
                self.first = Some(item);
                self.len = 1;
            }
            1 => {
                self.second = Some(item);
                self.len = 2;
            }
            2 => {
                self.third = Some(item);
                self.len = 3;
            }
            3 => {
                self.fourth = Some(item);
                self.len = 4;
            }
            _ => self.overflow = true,
        }
    }

    fn len(&self) -> usize {
        usize::from(self.len)
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn within_capacity(&self) -> bool {
        !self.overflow
    }

    fn first(&self) -> Option<&T> {
        self.get(0)
    }

    fn get(&self, index: usize) -> Option<&T> {
        match index {
            0 if self.len >= 1 => self.first.as_ref(),
            1 if self.len >= 2 => self.second.as_ref(),
            2 if self.len >= 3 => self.third.as_ref(),
            3 if self.len >= 4 => self.fourth.as_ref(),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RedisError {
    Timeout,
    Closed,
    Parse,
}

impl From<(redis::ErrorKind, &str)> for RedisError {
    fn from((redis::ErrorKind::Parse, _): (redis::ErrorKind, &str)) -> Self {
        Self::Parse
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    Tag(u8),
    #[cfg(test)]
    MultiOk,
    #[cfg(test)]
    Queued,
    // One top-level value containing the two transaction answers.
    Exec([u8; 2]),
}
type RedisResult<T> = Result<T, RedisError>;
// Only the interface used by the extracted impl. This fixture is single-threaded.
type RedisFuture<'a, T> = Pin<Box<dyn Future<Output = RedisResult<T>> + 'a>>;
trait ConnectionLike {
    fn req_packed_command<'a>(&'a mut self, command: &'a Cmd) -> RedisFuture<'a, Value>;
    fn req_packed_commands<'a>(
        &'a mut self,
        pipeline: &'a Pipeline,
        offset: usize,
        count: usize,
    ) -> RedisFuture<'a, Vec<Value>>;
    fn get_db(&self) -> i64;
}
fn redis_timeout() -> RedisError {
    RedisError::Timeout
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Instant(u8);

impl Instant {
    fn now() -> Self {
        #[cfg(kani)]
        let tick = 1;
        #[cfg(test)]
        let tick = {
            let sample = CLOCK.get();
            if ADVANCE.take() {
                CLOCK.set(sample + 1);
            }
            sample
        };
        Self(tick)
    }
}

// Selection observes only whether a due time is before, at, or after the
// fixed Kani sample. Quotient the full byte domain by that exact predicate;
// the harness still quantifies over every original due byte and checks the
// representative preserves the sampled comparison.
#[cfg(kani)]
fn sampled_deadline(due: u8) -> Instant {
    let now = Instant::now();
    let live = now < Instant(due);
    let representative = Instant(if live { now.0 + 1 } else { now.0 });
    assert!((now < representative) == live, "deadline class changed");
    representative
}

mod redis {
    #[allow(dead_code)]
    pub enum ErrorKind {
        Parse,
    }
    pub struct Bytes(pub usize);
    impl Bytes {
        pub fn len(self) -> usize {
            self.0
        }
    }
    pub enum Arg {
        Simple(Bytes),
        #[allow(dead_code)]
        Other,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Cmd(u8, usize);
impl Cmd {
    fn args_iter(&self) -> impl Iterator<Item = redis::Arg> {
        std::iter::once(redis::Arg::Simple(redis::Bytes(self.1)))
    }
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pipeline {
    cmds: Vec<Cmd>,
    atomic: bool,
}

mod mpsc {
    #[cfg(test)]
    pub struct Receiver<T>(pub std::vec::IntoIter<T>);
    #[cfg(kani)]
    pub struct Receiver<T>(pub Option<T>, pub Option<T>);
    impl<T> Receiver<T> {
        pub fn try_recv(&mut self) -> Result<T, ()> {
            #[cfg(test)]
            let next = self.0.next();
            #[cfg(kani)]
            let next = match self.0.take() {
                Some(next) => Some(next),
                None => self.1.take(),
            };
            next.ok_or(())
        }
        pub async fn recv(&mut self) -> Option<T> {
            self.try_recv().ok()
        }
    }
}

mod oneshot {
    use super::*;
    #[cfg(test)]
    pub fn channel<T>() -> (Sender<T>, impl Future<Output = Result<T, ()>>) {
        let slot = Rc::new(Cell::new(None));
        let sender = Sender {
            closed: false,
            paired: true,
            slot: Some(Rc::clone(&slot)),
        };
        let answer = poll_fn(move |_| match slot.take() {
            Some(result) => Poll::Ready(Ok(result)),
            None if Rc::strong_count(&slot) == 1 => Poll::Ready(Err(())),
            None => Poll::Pending,
        });
        (sender, answer)
    }

    // In the bounded adapter checks observe the first poll and the enqueued
    // Waiting. A later answer is exercised by the deterministic tests.
    #[cfg(kani)]
    pub fn channel<T>() -> (Sender<T>, impl Future<Output = Result<T, ()>>) {
        (
            Sender {
                closed: false,
                slot: None,
            },
            std::future::pending(),
        )
    }

    pub struct Sender<T> {
        pub closed: bool,
        #[cfg(test)]
        pub paired: bool,
        pub slot: Option<Rc<Cell<Option<T>>>>,
    }
    impl<T> Sender<T> {
        // Materialize a result cell only for checks that read it.
        pub fn observe(&mut self) -> Rc<Cell<Option<T>>> {
            Rc::clone(self.slot.get_or_insert_with(Rc::default))
        }
        pub fn is_closed(&self) -> bool {
            #[cfg(kani)]
            let dropped = false;
            #[cfg(test)]
            let dropped = self.paired && Rc::strong_count(self.slot.as_ref().unwrap()) == 1;
            self.closed || dropped
        }
        pub fn send(self, result: T) -> Result<(), T> {
            if self.is_closed() {
                Err(result)
            } else {
                if let Some(slot) = self.slot {
                    assert!(slot.replace(Some(result)).is_none());
                }
                Ok(())
            }
        }
    }
}

#[derive(Default)]
struct Mailbox {
    #[cfg(test)]
    blocked: bool,
    #[cfg(kani)]
    slot: Cell<Option<Waiting>>,
    #[cfg(test)]
    slot: Rc<Cell<Option<Waiting>>>,
}
impl Mailbox {
    async fn reserve(&self) -> Result<&Self, ()> {
        #[cfg(test)]
        if self.blocked {
            std::future::pending().await
        }
        Ok(self)
    }
    fn send(&self, w: Waiting) {
        assert!(self.slot.replace(Some(w)).is_none());
    }
}

// The mailbox cannot close and has no silence interval. The adapter
// checks require a pending caller and a queued item after the poll.
struct Silence;
impl Silence {
    fn borrow(&self) -> &Option<Instant> {
        &None
    }
}
impl Instant {
    fn elapsed(&self) -> u8 {
        Instant::now().0.saturating_sub(self.0)
    }
}
const HANDOVER: u8 = 0;
const REDIS_OPERATION_TIMEOUT: u8 = 1;

struct BatchedConnection {
    carrier: Carrier,
    database: i64,
    deadline: Option<Instant>,
}
enum Carrier {
    Batches(Batches),
    #[allow(dead_code)]
    Transport(Never),
}
enum Never {}
impl Never {
    fn may_have_run(&self) -> bool {
        match *self {}
    }
    fn forget(&self) {
        match *self {}
    }
    async fn command(&mut self, _: &Cmd, _: Option<Instant>) -> RedisResult<Vec<Value>> {
        match *self {}
    }
    async fn pipeline(
        &mut self,
        _: &Pipeline,
        _: usize,
        _: Option<Instant>,
    ) -> RedisResult<Vec<Value>> {
        match *self {}
    }
}
struct Batches {
    commands: Mailbox,
    silent: Silence,
    ticket: Arc<Ticket>,
}

fn connection(ticket: &Arc<Ticket>) -> BatchedConnection {
    BatchedConnection {
        carrier: Carrier::Batches(Batches {
            commands: Mailbox::default(),
            silent: Silence,
            ticket: Arc::clone(ticket),
        }),
        database: 7,
        deadline: None,
    }
}

fn waiting(work: Work) -> Waiting {
    Waiting {
        work,
        deadline: None,
        ticket: Arc::default(),
        reply: oneshot::Sender {
            closed: false,
            #[cfg(test)]
            paired: false,
            slot: None,
        },
    }
}

fn one(id: u8) -> Waiting {
    waiting(Work::One(Cmd(id, 0)))
}

#[cfg(test)]
fn queue(items: Vec<Waiting>) -> mpsc::Receiver<Waiting> {
    mpsc::Receiver(items.into_iter())
}

#[cfg(test)]
fn pipeline(offset: usize, count: usize) -> Waiting {
    waiting(Work::Pipeline {
        pipeline: Pipeline::with_capacity(0),
        offset,
        count,
    })
}

fn tag(w: &Waiting) -> u8 {
    match &w.work {
        Work::One(command) => command.0,
        Work::Pipeline { .. } => 0,
    }
}

fn ready<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let result = match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    };
    result.expect("fixture expected an immediately ready future")
}

fn closed() -> RedisError {
    RedisError::Closed
}
fn lane_lost(error: &RedisError) -> bool {
    matches!(error, RedisError::Closed | RedisError::Parse)
}

mod tokio {
    pub mod task {
        pub fn unconstrained<F>(future: F) -> F {
            future
        }
    }
}

#[cfg(test)]
impl Pipeline {
    fn with_capacity(n: usize) -> Self {
        Self {
            cmds: Vec::with_capacity(n),
            atomic: false,
        }
    }
    fn add_command(&mut self, cmd: Cmd) {
        self.cmds.push(cmd);
    }
    fn len(&self) -> usize {
        self.cmds.len()
    }
}

// The request checks use fixed command tags. The coalescing branch builds a
// fresh pipeline of two. No loop is needed to construct incoming pipelines.
#[cfg(kani)]
#[derive(Clone, PartialEq, Eq)]
struct Pipeline {
    cmds: [u8; 4],
    len: usize,
    atomic: bool,
    // Compare the requested capacity in the coalescing check only.
    capacity: usize,
}
#[cfg(kani)]
impl Pipeline {
    fn atomic() -> Self {
        Self {
            cmds: [21, 22, 0, 0],
            len: 2,
            atomic: true,
            capacity: 2,
        }
    }
    fn ordinary() -> Self {
        Self {
            cmds: [31, 32, 33, 34],
            len: 4,
            atomic: false,
            capacity: 4,
        }
    }
    fn with_capacity(n: usize) -> Self {
        Self {
            cmds: [0; 4],
            len: 0,
            atomic: false,
            capacity: n,
        }
    }
    fn add_command(&mut self, cmd: Cmd) {
        self.cmds[self.len] = cmd.0;
        self.len += 1;
    }
    fn len(&self) -> usize {
        self.len
    }
}

// The expected call and its answers are supplied separately by the harness.
// Check the actual arguments even if the resulting values would look right.
#[cfg(kani)]
struct MultiplexedConnection {
    expected: Pipeline,
    offset: usize,
    count: usize,
    answers: Vec<Value>,
}
#[cfg(kani)]
impl MultiplexedConnection {
    async fn send_packed_command(&mut self, _: &Cmd) -> RedisResult<Value> {
        Err(closed())
    }

    async fn send_packed_commands(
        &mut self,
        pipeline: &Pipeline,
        offset: usize,
        count: usize,
    ) -> RedisResult<Vec<Value>> {
        assert!(offset == self.offset, "request pipeline offset");
        assert!(count == self.count, "request pipeline count");
        assert!(*pipeline == self.expected, "request command order");
        Ok(std::mem::take(&mut self.answers))
    }
}
