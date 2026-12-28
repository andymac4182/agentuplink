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
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, Semaphore, oneshot},
    task::JoinSet,
    time::{Instant, sleep_until, timeout_at},
};

use crate::{
    connect::{Dial, Factory, Verified, Verify},
    error::{Error, Kind, Stage},
    inbox::{self, Inbox, Outbox},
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

struct Want<S, I> {
    deadline: Instant,
    // A sweep can answer an expired entry in place before removing it.
    reply: Option<oneshot::Sender<Answer<S, I>>>,
}

impl<S, I> Want<S, I> {
    fn is_closed(&self) -> bool {
        self.reply.as_ref().is_none_or(oneshot::Sender::is_closed)
    }

    fn send(&mut self, answer: Answer<S, I>) {
        if let Some(reply) = self.reply.take() {
            let _ = reply.send(answer);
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

struct Waiters {
    count: AtomicUsize,
    turn: Semaphore,
    cancelled: Notify,
}

/// Hands out connections of one [`Factory`], each to one caller at a time.
///
/// When the last clone is gone the idle ones are closed, and those in use
/// when their callers are done.
pub struct Leases<S, I> {
    wants: Outbox<Want<S, I>>,
    waiters: Arc<Waiters>,
    config: LeaseConfig,
    #[cfg(test)]
    pause_before_slot: bool,
}

impl<S, I> Clone for Leases<S, I> {
    fn clone(&self) -> Self {
        Self {
            wants: self.wants.clone(),
            waiters: Arc::clone(&self.waiters),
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
        let waiters = Arc::new(Waiters {
            count: AtomicUsize::new(0),
            turn: Semaphore::new(1),
            cancelled: Notify::new(),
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
            waiters,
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
        struct Waits<'a> {
            waiters: &'a Waiters,
            published: bool,
        }
        impl Drop for Waits<'_> {
            fn drop(&mut self) {
                self.waiters.count.fetch_sub(1, Ordering::Relaxed);
                if self.published {
                    // The reply receiver has gone away. One wake suffices
                    // for all cancellations since the last owner sweep.
                    self.waiters.cancelled.notify_one();
                }
            }
        }
        let before = self.waiters.count.fetch_add(1, Ordering::Relaxed);
        let mut waits = Waits {
            waiters: &self.waiters,
            published: false,
        };
        let no = |kind| Error::unsent(kind, Stage::Lease);
        if before >= self.config.waiting {
            let why = "too many callers wait for a connection of their own";
            return Err(no(Kind::Refused(why)));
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
            let (sender, answer) = oneshot::channel();
            slot.send(Want {
                deadline,
                reply: Some(sender),
            });
            drop(turn);
            waits.published = true;
            let result = answer.await;
            waits.published = false;
            // A ready answer can win the poll against the timeout. Keep
            // established errors, but return a late lease to the pool.
            let lease = result.map_err(|_| no(Kind::Closed))??;
            if deadline <= Instant::now() {
                return Err(no(Kind::TimedOut));
            }
            Ok(lease)
        };
        timeout_at(deadline, wait)
            .await
            .unwrap_or_else(|_| Err(no(Kind::TimedOut)))
    }
}

/// A connection that nobody else uses.
///
/// Dropped, it goes to the next caller, or is closed if a request on it was
/// given up or a transaction is still open.
pub struct Leased<S, I> {
    connection: Option<Verified<S, I>>,
    back: Outbox<Option<Verified<S, I>>>,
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
        self.connection.as_ref().map(Verified::identity)
    }
}

impl<S, I> Drop for Leased<S, I> {
    fn drop(&mut self) {
        let connection = self
            .connection
            .take()
            .filter(|connection| connection.line.is_clean());
        // Each lease returns once and stays counted in in_use until the
        // owner receives that return. Even a discarded connection has a
        // slot for its None. Only owner shutdown can refuse the return.
        if let Some(slot) = self.back.try_reserve() {
            #[cfg(test)]
            if let Some(hook) = self.before_return.take() {
                hook();
            }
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

/// What a factory of these makes.
type Made<V, D> = Verified<<D as Dial>::Stream, <V as Verify>::Identity>;

/// The task that owns the connections nobody uses.
struct Owner<V: Verify, D: Dial> {
    factory: Arc<Factory<V, D>>,
    config: LeaseConfig,
    waiters: Arc<Waiters>,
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
        // The mailbox wakes its head. Wake those behind it independently.
        self.waiters.turn.close();
    }
}

impl<V: Verify, D: Dial> Owner<V, D> {
    async fn run(mut self) {
        let mut expires = None;
        loop {
            // After service there can be idle connections or a waiting
            // line, never both. A single timer covers either case.
            let wake = expires.or_else(|| {
                self.idle
                    .front()
                    .map(|(since, _)| *since + self.config.idle)
            });
            tokio::select! {
                Some(connection) = self.returned.recv() => {
                    self.in_use -= 1;
                    self.rest(connection);
                }
                Some(made) = self.making.join_next() => match made {
                    Ok(Ok(mut connection)) => {
                        connection.line.limit(self.config.reply);
                        self.rest(Some(connection));
                    }
                    Ok(Err(error)) => self.fail(&error),
                    Err(_) => self.fail(&Error::unsent(Kind::Closed, Stage::Connect)),
                },
                want = self.incoming.recv() => match want {
                    Some(want) => self.line.push_back(want),
                    None => return,
                },
                () = self.waiters.cancelled.notified(), if !self.line.is_empty() => {},
                () = sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() => {
                    if expires.is_none() {
                        self.idle.pop_front();
                    }
                }
            }
            expires = self.serve();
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
                factory.connect(far).await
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
