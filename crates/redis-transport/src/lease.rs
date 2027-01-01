//! Connections that one caller at a time has alone.
//!
//! For what cannot share one: `WATCH` to `EXEC`, blocking reads, and `WAIT`
//! after the writes it is about.  A connection goes to the next caller only
//! if every answer was read and no transaction is open; any other one is
//! closed, and a new one that passes the same check takes its place.
//!
//! One task owns the idle connections and the line of those who wait.  A
//! caller reads and writes on its connection itself.

use std::{
    collections::VecDeque,
    future::poll_fn,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering, fence},
    },
    task::Poll,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, Semaphore},
    task::JoinSet,
    time::{Instant, sleep_until},
};

use atomic_waker::AtomicWaker;
use crossbeam_queue::ArrayQueue;

use crate::{
    connect::{Dial, Factory, Verified, Verify},
    error::{Error, Kind, Stage},
    inbox::{self, Inbox, Outbox},
    line::timeout_after_pending,
    reply::ReplyLimits,
    request::{Place, Reply, Request},
};

/// How many leased connections there are and how long they stay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseConfig {
    /// Idle, in use and being made, all together. Clamped to one through
    /// Tokio's maximum channel capacity.
    pub connections: usize,
    /// Maximum admitted acquisitions. The next caller is refused at once.
    /// Zero refuses all callers. Admission lasts until the acquisition
    /// future completes or is dropped, even if its answer is ready.
    ///
    /// Cancellation frees admission immediately. Published messages still
    /// occupy mailbox slots until received. There are at most `waiting`
    /// usable slots, capped at Tokio's maximum channel capacity.
    ///
    /// The owner's separate line retains up to `waiting` entries after a
    /// sweep and can receive one more before the next sweep. With
    /// `waiting = 1`, two cancelled entries can be on the line
    /// while one message occupies the mailbox.
    pub waiting: usize,
    /// How long one stays without use.
    pub idle: Duration,
    pub reply: ReplyLimits,
}

impl Default for LeaseConfig {
    fn default() -> Self {
        Self {
            connections: 8,
            waiting: 256,
            idle: Duration::from_secs(60),
            reply: ReplyLimits::default(),
        }
    }
}

type Answer<S, I> = Result<Leased<S, I>, Error>;

const OWNER_SIDE: u8 = 1;
const CALLER_SIDE: u8 = 2;
const ACTIVE: u8 = OWNER_SIDE | CALLER_SIDE;

struct HomePool<S, I> {
    free: ArrayQueue<Arc<LeaseHome<S, I>>>,
}

struct LeaseHome<S, I> {
    slot: ArrayQueue<Answer<S, I>>,
    waker: AtomicWaker,
    sides: AtomicU8,
    pool: Weak<HomePool<S, I>>,
}

struct HomeUse<S, I> {
    home: Arc<LeaseHome<S, I>>,
    side: u8,
}

impl<S, I> HomePool<S, I> {
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            free: ArrayQueue::new(capacity),
        })
    }

    fn checkout(self: &Arc<Self>) -> (HomeUse<S, I>, HomeUse<S, I>) {
        let home = if let Some(home) = self.free.pop() {
            home.sides.store(ACTIVE, Ordering::Release);
            home
        } else {
            Arc::new(LeaseHome {
                slot: ArrayQueue::new(1),
                waker: AtomicWaker::new(),
                sides: AtomicU8::new(ACTIVE),
                pool: Arc::downgrade(self),
            })
        };
        (
            HomeUse {
                home: Arc::clone(&home),
                side: OWNER_SIDE,
            },
            HomeUse {
                home,
                side: CALLER_SIDE,
            },
        )
    }
}

impl<S, I> HomeUse<S, I> {
    async fn recv(&self) -> Answer<S, I> {
        struct Release<'a, T, J> {
            home: &'a LeaseHome<T, J>,
            completed: bool,
        }
        impl<T, J> Drop for Release<'_, T, J> {
            fn drop(&mut self) {
                if !self.completed {
                    self.home.waker.take();
                }
            }
        }

        let mut release = Release {
            home: &self.home,
            completed: false,
        };
        let answer = poll_fn(|context| {
            if let Some(answer) = self.home.slot.pop() {
                return Poll::Ready(answer);
            }
            self.home.waker.register(context.waker());
            if let Some(answer) = self.home.slot.pop() {
                self.home.waker.take();
                Poll::Ready(answer)
            } else {
                Poll::Pending
            }
        })
        .await;
        release.completed = true;
        answer
    }
}

impl<S, I> Drop for HomeUse<S, I> {
    fn drop(&mut self) {
        let previous = self.home.sides.fetch_and(!self.side, Ordering::AcqRel);
        if previous == self.side {
            while self.home.slot.pop().is_some() {}
            self.home.waker.take();
            if let Some(pool) = self.home.pool.upgrade()
                && let Err(home) = pool.free.push(Arc::clone(&self.home))
            {
                drop(home);
            }
        }
    }
}

struct Want<S, I> {
    deadline: Instant,
    // A sweep can answer an expired entry in place before removing it.
    reply: Option<HomeUse<S, I>>,
}

impl<S, I> Want<S, I> {
    fn is_closed(&self) -> bool {
        self.reply
            .as_ref()
            .is_none_or(|home| (home.home.sides.load(Ordering::Acquire) & CALLER_SIDE) == 0)
    }

    fn send(&mut self, answer: Answer<S, I>) {
        if let Some(reply) = self.reply.take() {
            if let Err(answer) = reply.home.slot.push(answer) {
                drop(answer);
            }
            reply.home.waker.wake();
            drop(reply);
        }
    }

    fn waiting(&mut self, now: Instant) -> bool {
        if self.is_closed() {
            return false;
        }
        if self.deadline <= now {
            self.send(Err(Error::unsent(Kind::TimedOut, Stage::Lease)));
            return false;
        }
        true
    }
}

impl<S, I> Drop for Want<S, I> {
    fn drop(&mut self) {
        self.send(Err(Error::unsent(Kind::Closed, Stage::Lease)));
    }
}

const FAST_EMPTY: u8 = 0;
const FAST_WRITING: u8 = 1;
const FAST_READY: u8 = 2;
const FAST_TAKING: u8 = 3;
const FAST_CLOSED: u8 = 4;

struct Waiters<S, I> {
    count: AtomicUsize,
    turn: Semaphore,
    cancelled: Notify,
    fast_slot: ArrayQueue<(Instant, Box<Verified<S, I>>)>,
    fast_state: AtomicU8,
    fast_enabled: AtomicBool,
    origin: Instant,
    fast_since_ns: AtomicU64,
    returned_pending: AtomicUsize,
    fast_expiry_armed: AtomicBool,
    fast_wake: Notify,
}

/// Hands out connections of one [`Factory`], each to one caller at a time.
///
/// When the last clone is gone the idle ones are closed, and those in use
/// when their callers are done.
pub struct Leases<S, I> {
    wants: Outbox<Want<S, I>>,
    back: Outbox<Option<Box<Verified<S, I>>>>,
    waiters: Arc<Waiters<S, I>>,
    homes: Arc<HomePool<S, I>>,
    config: LeaseConfig,
    #[cfg(test)]
    pause_before_slot: bool,
}

impl<S, I> Clone for Leases<S, I> {
    fn clone(&self) -> Self {
        Self {
            wants: self.wants.clone(),
            back: self.back.clone(),
            waiters: Arc::clone(&self.waiters),
            homes: Arc::clone(&self.homes),
            config: self.config,
            #[cfg(test)]
            pause_before_slot: self.pause_before_slot,
        }
    }
}

impl<S, I> std::fmt::Debug for Leases<S, I> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Leases")
            .field("waiting", &self.waiters.count)
            .finish_non_exhaustive()
    }
}

impl<S, I> Leases<S, I>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    I: Send + Sync + 'static,
{
    /// Makes no connection before somebody wants one.  Must be called inside
    /// a Tokio runtime.
    #[must_use]
    pub fn new<V, D>(factory: Arc<Factory<V, D>>, config: LeaseConfig) -> Self
    where
        V: Verify<Identity = I>,
        D: Dial<Stream = S>,
    {
        let (leases, owner) = Self::pair(factory, config);
        tokio::spawn(owner.run());
        leases
    }

    fn pair<V, D>(factory: Arc<Factory<V, D>>, config: LeaseConfig) -> (Self, Owner<V, D>)
    where
        V: Verify<Identity = I>,
        D: Dial<Stream = S>,
    {
        let config = LeaseConfig {
            connections: config.connections.clamp(1, Semaphore::MAX_PERMITS),
            ..config
        };
        let (wants, incoming) = inbox::channel(config.waiting);
        let (back, returned) = inbox::channel(config.connections);
        let homes = HomePool::new(config.waiting.clamp(1, 8));
        let waiters = Arc::new(Waiters {
            count: AtomicUsize::new(0),
            turn: Semaphore::new(1),
            cancelled: Notify::new(),
            fast_slot: ArrayQueue::new(1),
            fast_state: AtomicU8::new(FAST_EMPTY),
            fast_enabled: AtomicBool::new(false),
            origin: Instant::now(),
            fast_since_ns: AtomicU64::new(0),
            returned_pending: AtomicUsize::new(0),
            fast_expiry_armed: AtomicBool::new(false),
            fast_wake: Notify::new(),
        });
        let owner = Owner {
            factory,
            config,
            waiters: Arc::clone(&waiters),
            incoming,
            returned,
            back,
            idle: VecDeque::new(),
            line: VecDeque::new(),
            making: JoinSet::new(),
            in_use: 0,
        };
        let leases = Self {
            wants,
            back: owner.back.clone(),
            waiters,
            homes,
            config,
            #[cfg(test)]
            pause_before_slot: false,
        };
        (leases, owner)
    }

    /// A connection of one's own, until it is dropped. Callers are served
    /// in the order they register for a publication turn. Both assignment
    /// and receipt must precede `deadline`.
    pub async fn lease(&self, deadline: Instant) -> Result<Leased<S, I>, Error> {
        struct Waits<'a, T, J> {
            waiters: &'a Waiters<T, J>,
            published: bool,
        }
        impl<T, J> Drop for Waits<'_, T, J> {
            fn drop(&mut self) {
                self.waiters.count.fetch_sub(1, Ordering::SeqCst);
                if self.published {
                    // The reply receiver has gone away. One wake suffices
                    // for all cancellations since the last owner sweep.
                    self.waiters.cancelled.notify_one();
                }
            }
        }
        let before = self.waiters.count.fetch_add(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        let mut waits = Waits {
            waiters: &self.waiters,
            published: false,
        };
        let no = |kind| Error::unsent(kind, Stage::Lease);
        if before >= self.config.waiting {
            let why = "too many callers wait for a connection of their own";
            return Err(no(Kind::Refused(why)));
        }

        if before == 0
            && self.waiters.fast_enabled.load(Ordering::Acquire)
            && self.waiters.returned_pending.load(Ordering::Acquire) == 0
            && let Ok(turn) = self.waiters.turn.try_acquire()
        {
            if self
                .waiters
                .fast_state
                .compare_exchange(FAST_READY, FAST_TAKING, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let fast = self.waiters.fast_slot.pop();
                let _transition = self.waiters.fast_state.compare_exchange(
                    FAST_TAKING,
                    FAST_EMPTY,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                if let Some((since, mut connection)) = fast {
                    let quiet = connection.line.is_quiet();
                    let now = Instant::now();
                    if quiet && now.saturating_duration_since(since) < self.config.idle {
                        if deadline <= now {
                            if let Some(connection) = self.restore_fast(since, connection) {
                                self.publish_return(Some(connection));
                            }
                            drop(turn);
                            return Err(no(Kind::TimedOut));
                        }
                        drop(turn);
                        return Ok(Leased {
                            connection: Some(connection),
                            back: self.back.clone(),
                            waiters: Arc::clone(&self.waiters),
                            #[cfg(test)]
                            before_return: None,
                        });
                    }
                    drop(connection);
                    self.publish_return(None);
                    if deadline <= now {
                        drop(turn);
                        return Err(no(Kind::TimedOut));
                    }
                }
            }
            drop(turn);
        }

        // Cancellation frees the caller's place immediately. Its message
        // still occupies a mailbox slot until the owner collects it. Wait
        // for that space and the connection under the same deadline.
        let wait = async {
            // Register even on the last poll of a Tokio turn. Observing a
            // free permit cannot grant the right to publish: a previous
            // caller can acquire it before a mailbox slot opens.
            let turn = tokio::task::unconstrained(self.waiters.turn.acquire())
                .await
                .map_err(|_| no(Kind::Closed))?;
            #[cfg(test)]
            if self.pause_before_slot {
                tokio::task::yield_now().await;
            }
            // Only the head waits for space, with the usual task budget.
            let slot = self.wants.reserve().await.ok_or_else(|| no(Kind::Closed))?;
            if deadline <= Instant::now() {
                return Err(no(Kind::TimedOut));
            }
            let (owner, caller) = self.homes.checkout();
            slot.send(Want {
                deadline,
                reply: Some(owner),
            });
            drop(turn);
            waits.published = true;
            let result = caller.recv().await;
            waits.published = false;
            // A ready answer can win the poll against the timeout. Keep
            // established errors, but return a late lease to the pool.
            let lease = result?;
            if deadline <= Instant::now() {
                return Err(no(Kind::TimedOut));
            }
            Ok(lease)
        };
        timeout_after_pending(deadline, wait)
            .await
            .unwrap_or_else(|()| Err(no(Kind::TimedOut)))
    }

    fn publish_return(&self, connection: Option<Box<Verified<S, I>>>) {
        if let Some(slot) = self.back.try_reserve() {
            self.waiters.returned_pending.fetch_add(1, Ordering::AcqRel);
            slot.send(connection);
        }
    }

    fn restore_fast(
        &self,
        since: Instant,
        connection: Box<Verified<S, I>>,
    ) -> Option<Box<Verified<S, I>>> {
        if self
            .waiters
            .fast_state
            .compare_exchange(
                FAST_EMPTY,
                FAST_WRITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return (self.waiters.fast_state.load(Ordering::Acquire) != FAST_CLOSED)
                .then_some(connection);
        }
        let connection = match self.waiters.fast_slot.push((since, connection)) {
            Ok(()) => None,
            Err((_, connection)) => Some(connection),
        };
        if let Some(connection) = connection {
            if self
                .waiters
                .fast_state
                .compare_exchange(
                    FAST_WRITING,
                    FAST_EMPTY,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return (self.waiters.fast_state.load(Ordering::Acquire) != FAST_CLOSED)
                    .then_some(connection);
            }
            return Some(connection);
        }
        if self
            .waiters
            .fast_state
            .compare_exchange(
                FAST_WRITING,
                FAST_READY,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            drop(self.waiters.fast_slot.pop());
            return None;
        }
        fence(Ordering::SeqCst);
        self.waiters
            .fast_expiry_armed
            .store(true, Ordering::Release);
        self.waiters.fast_wake.notify_one();
        None
    }
}

/// A connection that nobody else uses.
///
/// Dropped, it goes to the next caller, or is closed if a request on it was
/// given up or a transaction is still open.
pub struct Leased<S, I> {
    connection: Option<Box<Verified<S, I>>>,
    back: Outbox<Option<Box<Verified<S, I>>>>,
    waiters: Arc<Waiters<S, I>>,
    #[cfg(test)]
    before_return: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin, I> Leased<S, I> {
    /// Send `request` once and wait for its answer, until `deadline`.
    ///
    /// Several commands in one request go in one piece, `MULTI` to `EXEC` for
    /// example.  If the future is dropped or the deadline passes, the
    /// connection is of no more use, as nobody knows what comes on it next.
    pub async fn run(&mut self, request: Request, deadline: Instant) -> Result<Reply, Error> {
        match &mut self.connection {
            Some(connection) => {
                let line = &mut connection.line;
                line.run(request, Place::Leased, deadline, Stage::Reply)
                    .await
            }
            None => Err(Error::unsent(Kind::Closed, Stage::Check)),
        }
    }

    /// What the check of this connection returned.
    #[must_use]
    pub fn identity(&self) -> Option<&I> {
        self.connection.as_deref().map(Verified::identity)
    }
}

impl<S, I> Drop for Leased<S, I> {
    fn drop(&mut self) {
        let mut connection = self
            .connection
            .take()
            .filter(|connection| connection.line.is_clean());

        #[cfg(test)]
        let fast_allowed = self.before_return.is_none();
        #[cfg(not(test))]
        let fast_allowed = true;

        if fast_allowed
            && connection.is_some()
            && self.waiters.fast_enabled.load(Ordering::Acquire)
            && self.waiters.count.load(Ordering::SeqCst) == 0
            && self.waiters.returned_pending.load(Ordering::Acquire) == 0
            && let Some(returned) = connection.take()
        {
            let claimed = self
                .waiters
                .fast_state
                .compare_exchange(
                    FAST_EMPTY,
                    FAST_WRITING,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok();
            if !claimed {
                connection = Some(returned);
            } else {
                let since = Instant::now();
                let nanos = since
                    .saturating_duration_since(self.waiters.origin)
                    .as_nanos()
                    .min(u64::MAX as u128) as u64;
                self.waiters.fast_since_ns.store(nanos, Ordering::Release);
                match self.waiters.fast_slot.push((since, returned)) {
                    Ok(()) => {
                        if self
                            .waiters
                            .fast_state
                            .compare_exchange(
                                FAST_WRITING,
                                FAST_READY,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_err()
                        {
                            drop(self.waiters.fast_slot.pop());
                            return;
                        }
                        fence(Ordering::SeqCst);
                        if self.waiters.count.load(Ordering::SeqCst) > 0
                            || self.waiters.fast_state.load(Ordering::Acquire) == FAST_CLOSED
                        {
                            if self
                                .waiters
                                .fast_state
                                .compare_exchange(
                                    FAST_READY,
                                    FAST_TAKING,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                )
                                .is_ok()
                            {
                                if let Some((_, returned)) = self.waiters.fast_slot.pop() {
                                    connection = Some(returned);
                                    let _transition = self.waiters.fast_state.compare_exchange(
                                        FAST_TAKING,
                                        FAST_EMPTY,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    );
                                } else {
                                    let _transition = self.waiters.fast_state.compare_exchange(
                                        FAST_TAKING,
                                        FAST_EMPTY,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    );
                                    return;
                                }
                            } else {
                                return;
                            }
                        } else {
                            if !self.waiters.fast_expiry_armed.swap(true, Ordering::SeqCst) {
                                self.waiters.fast_wake.notify_one();
                            }
                            return;
                        }
                    }
                    Err((_, returned)) => {
                        if self
                            .waiters
                            .fast_state
                            .compare_exchange(
                                FAST_WRITING,
                                FAST_EMPTY,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_err()
                        {
                            drop(returned);
                            return;
                        }
                        connection = Some(returned);
                    }
                }
            }
        }

        if let Some(slot) = self.back.try_reserve() {
            #[cfg(test)]
            if let Some(hook) = self.before_return.take() {
                hook();
            }
            self.waiters.returned_pending.fetch_add(1, Ordering::AcqRel);
            slot.send(connection);
        }
    }
}

impl<S, I> std::fmt::Debug for Leased<S, I> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("Leased")
            .field(&self.connection)
            .finish()
    }
}

/// What a factory of these makes. Box it once, as it leaves the dial task.
type Made<V, D> = Box<Verified<<D as Dial>::Stream, <V as Verify>::Identity>>;

/// The task that owns the connections nobody uses.
struct Owner<V: Verify, D: Dial> {
    factory: Arc<Factory<V, D>>,
    config: LeaseConfig,
    waiters: Arc<Waiters<D::Stream, V::Identity>>,
    incoming: Inbox<Want<D::Stream, V::Identity>>,
    /// What callers had, or `None` for one that is closed.
    returned: Inbox<Option<Made<V, D>>>,
    back: Outbox<Option<Made<V, D>>>,
    /// The one used last is at the back and goes first.
    idle: VecDeque<(Instant, Made<V, D>)>,
    line: VecDeque<Want<D::Stream, V::Identity>>,
    making: JoinSet<Result<Made<V, D>, Error>>,
    in_use: usize,
}

impl<V: Verify, D: Dial> Drop for Owner<V, D> {
    fn drop(&mut self) {
        let previous = self.waiters.fast_state.swap(FAST_CLOSED, Ordering::AcqRel);
        if previous == FAST_READY {
            drop(self.waiters.fast_slot.pop());
        }
        // The mailbox wakes its head. Wake those behind it independently.
        self.waiters.turn.close();
    }
}

impl<V: Verify, D: Dial> Owner<V, D> {
    async fn run(mut self) {
        self.waiters.fast_enabled.store(true, Ordering::Release);
        let mut expires: Option<Instant> = None;
        loop {
            // After service there can be idle connections or a waiting
            // line, never both. The fast slot shares this timer without
            // waking the owner on each lease and return cycle.
            let fast_wake = self.fast_deadline();
            let mut wake = expires;
            if let Some(idle) = self
                .idle
                .front()
                .map(|(since, _)| *since + self.config.idle)
            {
                wake = Some(wake.map_or(idle, |at| at.min(idle)));
            }
            if let Some(fast) = fast_wake {
                wake = Some(wake.map_or(fast, |at| at.min(fast)));
            }
            tokio::select! {
                Some(connection) = self.returned.recv() => {
                    self.collect_fast();
                    self.waiters.returned_pending.fetch_sub(1, Ordering::AcqRel);
                    self.in_use -= 1;
                    self.rest(connection);
                }
                Some(made) = self.making.join_next() => {
                    self.collect_fast();
                    match made {
                        Ok(Ok(mut connection)) => {
                            connection.line.limit(self.config.reply);
                            self.rest(Some(connection));
                        }
                        Ok(Err(error)) => self.fail(&error),
                        Err(_) => self.fail(&Error::unsent(Kind::Closed, Stage::Connect)),
                    }
                },
                want = self.incoming.recv() => match want {
                    Some(want) => {
                        self.collect_fast();
                        self.line.push_back(want);
                    }
                    None => return,
                },
                () = self.waiters.cancelled.notified(), if !self.line.is_empty() => {
                    self.collect_fast();
                },
                () = self.waiters.fast_wake.notified() => {
                    if !self.line.is_empty() {
                        self.collect_fast();
                    }
                },
                () = sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() => {
                    self.collect_fast();
                    let now = Instant::now();
                    while self.idle.front().is_some_and(|(since, _)| {
                        *since + self.config.idle <= now
                    }) {
                        self.idle.pop_front();
                    }
                }
            }
            expires = self.serve();
        }
    }

    fn claim_fast(&mut self) -> Option<(Instant, Made<V, D>)> {
        if self
            .waiters
            .fast_state
            .compare_exchange(FAST_READY, FAST_TAKING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        let connection = self.waiters.fast_slot.pop();
        self.waiters.fast_state.store(FAST_EMPTY, Ordering::Release);
        connection
    }

    fn fast_deadline(&self) -> Option<Instant> {
        loop {
            self.waiters
                .fast_expiry_armed
                .store(true, Ordering::Release);
            if self.waiters.fast_state.load(Ordering::Acquire) == FAST_READY {
                let since = self.waiters.origin
                    + Duration::from_nanos(self.waiters.fast_since_ns.load(Ordering::Acquire));
                return Some(since + self.config.idle);
            }
            self.waiters
                .fast_expiry_armed
                .store(false, Ordering::Release);
            fence(Ordering::SeqCst);
            if self.waiters.fast_state.load(Ordering::Acquire) != FAST_READY {
                return None;
            }
        }
    }

    fn collect_fast(&mut self) {
        if let Some((since, connection)) = self.claim_fast() {
            self.in_use -= 1;
            if Instant::now().saturating_duration_since(since) < self.config.idle {
                self.idle.push_back((since, connection));
            }
        }
    }

    fn rest(&mut self, connection: Option<Made<V, D>>) {
        if let Some(connection) = connection {
            self.idle.push_back((Instant::now(), connection));
        }
    }

    /// Give what is there to those who wait, make what is missing and
    /// return the earliest deadline still in the line.
    fn serve(&mut self) -> Option<Instant> {
        while let Some(want) = self.line.front_mut()
            && let Some((_, connection)) = self.idle.back_mut()
        {
            if !connection.line.is_quiet() {
                // Redis closed it while nobody looked.
                self.idle.pop_back();
                continue;
            }
            // Probe the stream first, then sample time for this assignment.
            // Skipping a waiter leaves the idle lifetime unchanged.
            if want.waiting(Instant::now())
                && let Some((_, connection)) = self.idle.pop_back()
            {
                self.in_use += 1;
                // If its caller has just left, it comes back by itself.
                want.send(Ok(Leased {
                    connection: Some(connection),
                    back: self.back.clone(),
                    waiters: Arc::clone(&self.waiters),
                    #[cfg(test)]
                    before_return: None,
                }));
            }
            self.line.pop_front();
        }
        let mut earliest = None;
        if !self.line.is_empty() {
            let now = Instant::now();
            self.line.retain_mut(|want| {
                if !want.waiting(now) {
                    return false;
                }
                earliest =
                    Some(earliest.map_or(want.deadline, |at: Instant| at.min(want.deadline)));
                true
            });
        }
        while self.making.len() < self.line.len()
            && self.making.len() + self.in_use + self.idle.len() < self.config.connections
        {
            let factory = Arc::clone(&self.factory);
            self.making.spawn(async move {
                // The factory's own budget bounds it.
                let far = Instant::now() + Duration::from_secs(3600);
                factory.connect(far).await.map(Box::new)
            });
        }
        earliest
    }

    /// A connection could not be made.  While others may still come the first
    /// in line hears of it, and otherwise all: each would only try the same.
    fn fail(&mut self, error: &Error) {
        let one = self.in_use > 0 || !self.making.is_empty();
        while let Some(mut want) = self.line.pop_front() {
            if !want.waiting(Instant::now()) {
                continue;
            }
            want.send(Err(error.clone()));
            if one {
                break;
            }
        }
    }
}

#[cfg(test)]
mod schedules;
