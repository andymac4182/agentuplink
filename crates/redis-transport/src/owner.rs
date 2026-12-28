//! One persistent shared connection, replaced when it fails.
//!
//! The caller still chooses the endpoint, credentials, TLS and the check of a
//! new connection.  This owner keeps that connection, makes one replacement
//! at a time, and never installs a socket that finished after shutdown.
//! Replay is a request policy: a mutation whose outcome is unknown is never
//! sent again.

use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::oneshot,
    task::JoinSet,
    time::{Instant, sleep_until},
};

use crate::{
    connect::{Dial, Factory, Verify},
    error::{Error, Kind, Sent, Stage},
    request::{Place, Reply, Request},
    script::Script,
    shared::{Shared, SharedConfig},
};

/// Whether a failed request may be sent again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RetryPolicy {
    /// Never send the command twice.  The default, including for scripts.
    #[default]
    Never,
    /// The caller says this is a read that may run more than once.
    SafeRead,
}

/// How the owner bounds reconnects, waiting work and backoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerConfig {
    /// Independent shared connections.  Concurrent first use makes one
    /// attempt per lane.
    pub lanes: usize,
    /// Callers that may wait here, including those already on a connection.
    pub waiting: usize,
    /// First pause after a failed replacement.
    pub backoff: Duration,
    /// Longest pause between replacement attempts.
    pub max_backoff: Duration,
    /// Extra attempts for [`RetryPolicy::SafeRead`] after an unknown outcome.
    pub retries: usize,
    pub shared: SharedConfig,
}

impl Default for OwnerConfig {
    fn default() -> Self {
        Self {
            lanes: 1,
            waiting: 256,
            backoff: Duration::from_millis(50),
            max_backoff: Duration::from_secs(1),
            retries: 1,
            shared: SharedConfig::default(),
        }
    }
}

/// Counts the owner publishes without payloads or credentials.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnerStats {
    pub connections: u64,
    pub recoveries: u64,
    pub last_recovery: Option<Duration>,
}

enum Mail {
    Call(Call),
    Shutdown {
        reply: oneshot::Sender<Result<(), Error>>,
    },
}

struct Call {
    seq: u64,
    request: Request,
    deadline: Instant,
    policy: RetryPolicy,
    attempts: usize,
    reply: oneshot::Sender<Result<Reply, Error>>,
}

impl Call {
    fn gone(&self) -> bool {
        self.reply.is_closed()
    }

    fn expired(&self, now: Instant) -> bool {
        self.deadline <= now
    }

    fn finish(self, outcome: Result<Reply, Error>) {
        let _ = self.reply.send(outcome);
    }
}

struct Lane {
    shared: Option<Shared>,
    connecting: bool,
    backoff_until: Option<Instant>,
    backoff: Duration,
    lost_at: Option<Instant>,
}

impl Lane {
    fn new(backoff: Duration) -> Self {
        Self {
            shared: None,
            connecting: false,
            backoff_until: None,
            backoff,
            lost_at: None,
        }
    }

    fn live(&self) -> bool {
        self.shared.as_ref().is_some_and(|shared| !shared.is_lost())
    }
}

trait ConnectNow: Send + Sync {
    fn connect(
        &self,
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Shared, Error>> + Send + '_>>;
}

struct FactoryConnect<V, D> {
    factory: Arc<Factory<V, D>>,
    shared: SharedConfig,
}

impl<V, D> ConnectNow for FactoryConnect<V, D>
where
    V: Verify,
    D: Dial,
{
    fn connect(
        &self,
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Shared, Error>> + Send + '_>> {
        Box::pin(async move {
            let verified = self.factory.connect(deadline).await?;
            let (shared, _) = verified.share(self.shared);
            Ok(shared)
        })
    }
}

struct Inner {
    connect: Arc<dyn ConnectNow>,
    config: OwnerConfig,
    mail: crate::inbox::Outbox<Mail>,
    closed: AtomicBool,
    connections: AtomicU64,
    recoveries: AtomicU64,
    last_recovery_ms: AtomicU64,
    next_seq: AtomicU64,
    waiting: AtomicU64,
}

/// Persistent shared connections of one [`Factory`].
///
/// Dropping the last handle stops admission.  [`Owner::shutdown`] waits until
/// the task, sockets and pending callers are released.
#[derive(Clone)]
pub struct Owner {
    inner: Arc<Inner>,
}

impl Owner {
    /// Makes no connection before somebody asks.  Must be called inside a
    /// Tokio runtime.
    #[must_use]
    pub fn new<V, D>(factory: Arc<Factory<V, D>>, config: OwnerConfig) -> Self
    where
        V: Verify,
        D: Dial,
        D::Stream: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let config = OwnerConfig {
            lanes: config.lanes.max(1),
            waiting: config.waiting.max(1),
            backoff: config.backoff.max(Duration::from_millis(1)),
            max_backoff: config
                .max_backoff
                .max(config.backoff.max(Duration::from_millis(1))),
            ..config
        };
        let (mail, incoming) = crate::inbox::channel(config.waiting);
        let inner = Arc::new(Inner {
            connect: Arc::new(FactoryConnect {
                factory,
                shared: config.shared,
            }),
            config,
            mail,
            closed: AtomicBool::new(false),
            connections: AtomicU64::new(0),
            recoveries: AtomicU64::new(0),
            last_recovery_ms: AtomicU64::new(0),
            next_seq: AtomicU64::new(1),
            waiting: AtomicU64::new(0),
        });
        tokio::spawn(run(Arc::clone(&inner), incoming));
        Self { inner }
    }

    /// Send `request` once, until `deadline`.  Mutations are never retried.
    pub async fn run(&self, request: Request, deadline: Instant) -> Result<Reply, Error> {
        self.run_with(request, deadline, RetryPolicy::Never).await
    }

    /// Send `request` under `policy`, keeping `deadline` across reconnects.
    pub async fn run_with(
        &self,
        mut request: Request,
        deadline: Instant,
        policy: RetryPolicy,
    ) -> Result<Reply, Error> {
        if request.place() != Place::Shared {
            return Err(Error::unsent(
                Kind::Refused("the command needs a connection of its own"),
                Stage::Check,
            ));
        }
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(Error::unsent(Kind::Closed, Stage::Queue));
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Queue));
        }
        let waiting = self.inner.waiting.fetch_add(1, Ordering::AcqRel);
        if waiting >= self.inner.config.waiting as u64 {
            self.inner.waiting.fetch_sub(1, Ordering::AcqRel);
            return Err(Error::unsent(
                Kind::Refused("too many callers wait for Redis"),
                Stage::Queue,
            ));
        }
        let Some(held) = request.duplicate() else {
            self.inner.waiting.fetch_sub(1, Ordering::AcqRel);
            return Err(Error::unsent(Kind::Closed, Stage::Check));
        };
        let (reply, answer) = oneshot::channel();
        let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed);
        let call = Call {
            seq,
            request: held,
            deadline,
            policy,
            attempts: 0,
            reply,
        };
        let published = if let Some(slot) = self.inner.mail.reserve().await {
            slot.send(Mail::Call(call));
            true
        } else {
            false
        };
        let outcome = if published {
            answer
                .await
                .unwrap_or_else(|_| Err(Error::unsent(Kind::Closed, Stage::Queue)))
        } else {
            Err(Error::unsent(Kind::Closed, Stage::Queue))
        };
        self.inner.waiting.fetch_sub(1, Ordering::AcqRel);
        outcome
    }

    /// Run a script by its name.  `NOSCRIPT` still uses the original deadline
    /// for the one `EVAL` that follows.  A script is never retried.
    pub async fn script<K: AsRef<[u8]>, A: AsRef<[u8]>>(
        &self,
        script: Script<'_>,
        keys: &[K],
        arguments: &[A],
        deadline: Instant,
    ) -> Result<Reply, Error> {
        let request = |command, script| {
            Request::new(command)
                .arg(script)
                .number(keys.len() as i64)
                .args(keys)
                .args(arguments)
        };
        match self.run(request("EVALSHA", script.hash), deadline).await {
            Err(error) if error.is_noscript() => {
                self.run(request("EVAL", script.source), deadline).await
            }
            answer => answer,
        }
    }

    /// Stop admission, drop the sockets and release pending callers.
    pub async fn shutdown(&self, deadline: Instant) -> Result<(), Error> {
        self.inner.closed.store(true, Ordering::Release);
        let (reply, answer) = oneshot::channel();
        if let Some(slot) = self.inner.mail.reserve().await {
            slot.send(Mail::Shutdown { reply });
        } else {
            return Ok(());
        }
        match tokio::time::timeout_at(deadline, answer).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Ok(()),
            Err(_) => Err(Error::unsent(Kind::TimedOut, Stage::Queue)),
        }
    }

    #[must_use]
    pub fn stats(&self) -> OwnerStats {
        let ms = self.inner.last_recovery_ms.load(Ordering::Acquire);
        OwnerStats {
            connections: self.inner.connections.load(Ordering::Acquire),
            recoveries: self.inner.recoveries.load(Ordering::Acquire),
            last_recovery: (ms > 0).then(|| Duration::from_millis(ms)),
        }
    }

    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }
}

impl std::fmt::Debug for Owner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Owner")
            .field("shutdown", &self.is_shutdown())
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) == 2 {
            self.inner.closed.store(true, Ordering::Release);
        }
    }
}

struct Work {
    inner: Arc<Inner>,
    incoming: crate::inbox::Inbox<Mail>,
    lanes: Vec<Lane>,
    queued: VecDeque<Call>,
    inflight: JoinSet<(Call, Result<Reply, Error>)>,
    making: JoinSet<(usize, u64, Result<Shared, Error>)>,
    generation: u64,
    shutting: Option<oneshot::Sender<Result<(), Error>>>,
    next_lane: usize,
}

async fn run(inner: Arc<Inner>, incoming: crate::inbox::Inbox<Mail>) {
    let lanes = (0..inner.config.lanes)
        .map(|_| Lane::new(inner.config.backoff))
        .collect();
    let mut work = Work {
        inner,
        incoming,
        lanes,
        queued: VecDeque::new(),
        inflight: JoinSet::new(),
        making: JoinSet::new(),
        generation: 1,
        shutting: None,
        next_lane: 0,
    };
    work.drive().await;
}

impl Work {
    async fn drive(&mut self) {
        loop {
            self.expire_queued();
            self.retire_lost();
            if self.shutting.is_some() || self.inner.closed.load(Ordering::Acquire) {
                if self.shutting.is_none() {
                    self.inner.closed.store(true, Ordering::Release);
                }
                self.finish_shutdown().await;
                return;
            }
            self.start_connects();
            self.dispatch();
            let wake = self.next_wake();
            tokio::select! {
                mail = self.incoming.recv() => match mail {
                    Some(Mail::Call(call)) => self.admit(call),
                    Some(Mail::Shutdown { reply }) => {
                        self.inner.closed.store(true, Ordering::Release);
                        self.generation = self.generation.wrapping_add(1);
                        self.shutting = Some(reply);
                    }
                    None => {
                        self.inner.closed.store(true, Ordering::Release);
                        self.generation = self.generation.wrapping_add(1);
                    }
                },
                Some(done) = self.making.join_next(), if !self.making.is_empty() => {
                    if let Ok((lane, generation, made)) = done {
                        self.install(lane, generation, made);
                    }
                }
                Some(done) = self.inflight.join_next(), if !self.inflight.is_empty() => {
                    if let Ok((call, outcome)) = done {
                        self.complete(call, outcome);
                    }
                }
                () = sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() => {}
            }
        }
    }

    fn admit(&mut self, call: Call) {
        if call.gone() {
            return;
        }
        if call.expired(Instant::now()) {
            call.finish(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
            return;
        }
        self.insert_ordered(call);
    }

    fn insert_ordered(&mut self, call: Call) {
        let seq = call.seq;
        let index = self
            .queued
            .iter()
            .position(|held| held.seq > seq)
            .unwrap_or(self.queued.len());
        self.queued.insert(index, call);
    }

    fn expire_queued(&mut self) {
        let now = Instant::now();
        let mut kept = VecDeque::new();
        while let Some(call) = self.queued.pop_front() {
            if call.gone() {
                continue;
            }
            if call.expired(now) {
                call.finish(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
            } else {
                kept.push_back(call);
            }
        }
        self.queued = kept;
    }

    fn start_connects(&mut self) {
        if self.queued.is_empty() {
            return;
        }
        let now = Instant::now();
        let deadline = self
            .queued
            .iter()
            .map(|call| call.deadline)
            .max()
            .unwrap_or(now);
        if deadline <= now {
            return;
        }
        for index in 0..self.lanes.len() {
            if self.lanes[index].connecting || self.lanes[index].live() {
                continue;
            }
            if self.lanes[index]
                .backoff_until
                .is_some_and(|until| until > now)
            {
                continue;
            }
            self.lanes[index].connecting = true;
            self.lanes[index].backoff_until = None;
            let connect = Arc::clone(&self.inner.connect);
            let generation = self.generation;
            self.making.spawn(async move {
                let made = connect.connect(deadline).await;
                (index, generation, made)
            });
        }
    }

    fn install(&mut self, lane: usize, generation: u64, made: Result<Shared, Error>) {
        if let Some(slot) = self.lanes.get_mut(lane) {
            slot.connecting = false;
        }
        if generation != self.generation || self.inner.closed.load(Ordering::Acquire) {
            return;
        }
        let Some(slot) = self.lanes.get_mut(lane) else {
            return;
        };
        match made {
            Ok(shared) => {
                if let Some(lost_at) = slot.lost_at.take() {
                    let took = Instant::now().saturating_duration_since(lost_at);
                    self.inner.recoveries.fetch_add(1, Ordering::Relaxed);
                    self.inner
                        .last_recovery_ms
                        .store((took.as_millis() as u64).max(1), Ordering::Release);
                }
                slot.shared = Some(shared);
                slot.backoff = self.inner.config.backoff;
                slot.backoff_until = None;
                self.inner.connections.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                let now = Instant::now();
                slot.backoff_until = Some(now + slot.backoff);
                slot.backoff = (slot.backoff * 2).min(self.inner.config.max_backoff);
            }
        }
    }

    fn dispatch(&mut self) {
        while let Some(front) = self.queued.front() {
            if front.gone() {
                self.queued.pop_front();
                continue;
            }
            if front.expired(Instant::now()) {
                if let Some(call) = self.queued.pop_front() {
                    call.finish(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
                }
                continue;
            }
            let Some(lane) = self.pick_lane() else {
                break;
            };
            let Some(mut call) = self.queued.pop_front() else {
                break;
            };
            let Some(request) = call.request.duplicate() else {
                call.finish(Err(Error::unsent(Kind::Closed, Stage::Check)));
                continue;
            };
            let shared = self.lanes[lane]
                .shared
                .clone()
                .expect("a live lane has a connection");
            self.inflight.spawn(async move {
                let outcome = shared.run(request, call.deadline).await;
                (call, outcome)
            });
        }
    }

    fn pick_lane(&mut self) -> Option<usize> {
        for _ in 0..self.lanes.len() {
            let index = self.next_lane % self.lanes.len();
            self.next_lane = self.next_lane.wrapping_add(1);
            if self.lanes[index].live() {
                return Some(index);
            }
        }
        None
    }

    fn complete(&mut self, mut call: Call, outcome: Result<Reply, Error>) {
        if call.gone() {
            return;
        }
        match outcome {
            Ok(reply) => call.finish(Ok(reply)),
            Err(error) if error.sent() == Sent::Answered => call.finish(Err(error)),
            Err(error) if self.inner.closed.load(Ordering::Acquire) => call.finish(Err(error)),
            Err(error) if call.expired(Instant::now()) => {
                if error.sent() == Sent::No {
                    call.finish(Err(Error::unsent(Kind::TimedOut, error.stage())));
                } else {
                    call.finish(Err(
                        Error::unanswered(Kind::TimedOut).with_completed(error.completed())
                    ));
                }
            }
            Err(error) if error.sent() == Sent::No => {
                self.insert_ordered(call);
            }
            Err(error)
                if call.policy == RetryPolicy::SafeRead
                    && error.sent() == Sent::Unknown
                    && call.attempts < self.inner.config.retries =>
            {
                call.attempts += 1;
                self.insert_ordered(call);
            }
            Err(error) => call.finish(Err(error)),
        }
    }

    fn retire_lost(&mut self) {
        for lane in &mut self.lanes {
            if lane.shared.as_ref().is_some_and(Shared::is_lost) {
                lane.shared = None;
                if lane.lost_at.is_none() {
                    lane.lost_at = Some(Instant::now());
                }
            }
        }
    }

    fn next_wake(&self) -> Option<Instant> {
        let now = Instant::now();
        let backoff = self
            .lanes
            .iter()
            .filter_map(|lane| lane.backoff_until)
            .filter(|until| *until > now)
            .min();
        let deadline = self.queued.iter().map(|call| call.deadline).min();
        match (backoff, deadline) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (left, right) => left.or(right),
        }
        .filter(|wake| *wake > now)
    }

    async fn finish_shutdown(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.inner.closed.store(true, Ordering::Release);
        for lane in &mut self.lanes {
            if let Some(shared) = lane.shared.take() {
                let _ = shared.drain(Instant::now() + Duration::from_secs(1)).await;
            }
        }
        while let Some(call) = self.queued.pop_front() {
            call.finish(Err(Error::unsent(Kind::Closed, Stage::Queue)));
        }
        while let Some(done) = self.inflight.join_next().await {
            if let Ok((call, outcome)) = done
                && !call.gone()
            {
                call.finish(outcome);
            }
        }
        while self.making.join_next().await.is_some() {}
        if let Some(reply) = self.shutting.take() {
            let _ = reply.send(Ok(()));
        }
    }
}
