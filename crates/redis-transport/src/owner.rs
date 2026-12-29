//! One persistent shared connection, replaced when it fails.
//!
//! The caller still chooses the endpoint, credentials, TLS and the check of a
//! new connection.  This owner keeps that connection, makes one replacement
//! at a time, and never installs a socket that finished after shutdown.
//! Replay is a request policy: a mutation whose outcome is unknown is never
//! sent again.

use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::Poll,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, oneshot},
    task::JoinSet,
    time::{Instant, sleep_until},
};

use crate::{
    batch_reads::{BatchLimits, DrainStop, OpKind, QueuedOp, drain_reads},
    connect::{Dial, Factory, Verify},
    diagnostics::Diagnostics,
    error::{Error, Kind, Sent, Stage, Violation},
    pipeline::{Admission, Held, PipelineLimits, Queued},
    reply::{Scan, Scanner, Value, Values},
    request::{Place, Reply, Request},
    script::Script,
    shared::{Shared, SharedConfig},
    words::{Gone, Taken},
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
    kind: OpKind,
    request: Request,
    bytes: usize,
    script_fallback: Option<Request>,
    deadline: Instant,
    policy: RetryPolicy,
    attempts: usize,
    reply: oneshot::Sender<Result<Reply, Error>>,
    _queued: Queued,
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
    reads_inflight: usize,
}

impl Lane {
    fn new(backoff: Duration) -> Self {
        Self {
            shared: None,
            connecting: false,
            backoff_until: None,
            backoff,
            lost_at: None,
            reads_inflight: 0,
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
    queue_budget: Arc<Admission>,
    sweep: Notify,
    diagnostics: Diagnostics,
    closed: AtomicBool,
    connections: AtomicU64,
    recoveries: AtomicU64,
    last_recovery_ms: AtomicU64,
    next_seq: AtomicU64,
    waiting: AtomicU64,
}

/// Decrements [`Inner::waiting`] on every exit path, including cancellation.
struct WaitingGuard<'a> {
    inner: &'a Inner,
    finished: bool,
}

impl Drop for WaitingGuard<'_> {
    fn drop(&mut self) {
        self.inner.waiting.fetch_sub(1, Ordering::AcqRel);
        let diag = self.inner.diagnostics.inner();
        diag.finished_active();
        if !self.finished {
            diag.cancellation();
            self.inner.sweep.notify_one();
        }
    }
}

/// Persistent shared connections of one [`Factory`].
///
/// Dropping the last handle closes admission and wakes the worker to release
/// idle connections.  [`Owner::shutdown`] waits until the task, sockets and
/// pending callers are released.
#[derive(Clone)]
pub struct Owner {
    inner: Arc<Inner>,
    mail: crate::inbox::Outbox<Mail>,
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
        let shared = SharedConfig {
            batches: config.shared.batches.max(1),
            far_batches: config.shared.far_batches.max(config.shared.batches).max(1),
            batch_commands: config.shared.batch_commands.max(1),
            queue_commands: config.shared.queue_commands.clamp(1, Taken::COMMANDS),
            queue_bytes: config.shared.queue_bytes.clamp(1, Taken::BYTES),
            retained_replies: config.shared.retained_replies.max(1),
            retained_bytes: config.shared.retained_bytes.max(1),
            ..config.shared
        };
        let config = OwnerConfig {
            lanes: config.lanes.max(1),
            waiting: config.waiting.max(1),
            backoff: config.backoff.max(Duration::from_millis(1)),
            max_backoff: config
                .max_backoff
                .max(config.backoff.max(Duration::from_millis(1))),
            shared,
            ..config
        };
        let (mail, incoming) = crate::inbox::channel(config.waiting);
        let owner_reply_slots = config.shared.retained_replies.saturating_mul(config.lanes);
        let diagnostics = Diagnostics::new(SharedConfig {
            queue_commands: config.waiting,
            retained_replies: owner_reply_slots,
            ..config.shared
        });
        let queue_budget = Admission::new(PipelineLimits {
            queue_commands: config.waiting,
            queue_bytes: config.shared.queue_bytes,
            ..PipelineLimits::default()
        });
        let inner = Arc::new(Inner {
            connect: Arc::new(FactoryConnect {
                factory,
                shared: config.shared,
            }),
            config,
            queue_budget,
            sweep: Notify::new(),
            diagnostics,
            closed: AtomicBool::new(false),
            connections: AtomicU64::new(0),
            recoveries: AtomicU64::new(0),
            last_recovery_ms: AtomicU64::new(0),
            next_seq: AtomicU64::new(1),
            waiting: AtomicU64::new(0),
        });
        tokio::spawn(run(Arc::clone(&inner), incoming));
        Self { inner, mail }
    }

    /// Lock-free observer of owner queue occupancy, peaks, and overload reasons.
    #[must_use]
    pub fn diagnostics(&self) -> Diagnostics {
        self.inner.diagnostics.clone()
    }

    /// Send `request` once, until `deadline`.  Mutations are never retried.
    pub async fn run(&self, request: Request, deadline: Instant) -> Result<Reply, Error> {
        self.run_op(request, OpKind::Unknown, deadline, RetryPolicy::Never)
            .await
    }

    /// Send `request` under `policy`, keeping `deadline` across reconnects.
    pub async fn run_with(
        &self,
        request: Request,
        deadline: Instant,
        policy: RetryPolicy,
    ) -> Result<Reply, Error> {
        self.run_op(request, OpKind::Unknown, deadline, policy)
            .await
    }

    /// Send `request` with explicit read/barrier classification (`#327`).
    ///
    /// Contiguous queued [`OpKind::Read`] calls may share a single pipelined
    /// flush on the lane without crossing [`OpKind::Write`], [`OpKind::Affine`]
    /// or [`OpKind::Unknown`] barriers.
    pub async fn run_op(
        &self,
        request: Request,
        kind: OpKind,
        deadline: Instant,
        policy: RetryPolicy,
    ) -> Result<Reply, Error> {
        self.run_call(request, kind, deadline, policy, None).await
    }

    async fn run_call(
        &self,
        mut request: Request,
        kind: OpKind,
        deadline: Instant,
        policy: RetryPolicy,
        mut script_fallback: Option<Request>,
    ) -> Result<Reply, Error> {
        let diag = self.inner.diagnostics.inner();
        let entered_at = Instant::now();
        if request.place() != Place::Shared {
            let error = Error::unsent(
                Kind::Refused("the command needs a connection of its own"),
                Stage::Check,
            );
            diag.note_admission_error(&error);
            return Err(error);
        }
        if self.inner.closed.load(Ordering::Acquire) {
            let error = Error::unsent(Kind::Closed, Stage::Queue);
            diag.note_admission_error(&error);
            return Err(error);
        }
        let commands = request.command_count();
        let bytes = request.encoded_len();
        if commands == 0
            || bytes == 0
            || commands > self.inner.config.shared.queue_commands
            || bytes > self.inner.config.shared.queue_bytes
        {
            let error = Error::unsent(Kind::TooLarge, Stage::Check);
            diag.note_admission_error(&error);
            diag.admission_wait(entered_at.elapsed().as_nanos() as u64);
            return Err(error);
        }
        if deadline <= entered_at {
            let error = Error::unsent(Kind::TimedOut, Stage::Queue);
            diag.note_admission_error(&error);
            return Err(error);
        }
        let waiting = self.inner.waiting.fetch_add(1, Ordering::AcqRel);
        if waiting >= self.inner.config.waiting as u64 {
            self.inner.waiting.fetch_sub(1, Ordering::AcqRel);
            let error = Error::unsent(
                Kind::Refused("too many callers wait for Redis"),
                Stage::Queue,
            );
            diag.note_admission_error(&error);
            return Err(error);
        }
        diag.admitted();
        let mut guard = WaitingGuard {
            inner: &self.inner,
            finished: false,
        };
        let queued = match self.inner.queue_budget.admit(1, bytes, deadline).await {
            Ok(queued) => queued,
            Err(error) => {
                guard.finished = true;
                diag.note_admission_error(&error);
                diag.admission_wait(entered_at.elapsed().as_nanos() as u64);
                return Err(error);
            }
        };
        let Some(held) = request.duplicate() else {
            guard.finished = true;
            let error = Error::unsent(Kind::Closed, Stage::Check);
            diag.note_admission_error(&error);
            return Err(error);
        };
        let held_fallback = match script_fallback.as_mut() {
            Some(fallback) => match fallback.duplicate() {
                Some(dup) => Some(dup),
                None => {
                    guard.finished = true;
                    let error = Error::unsent(Kind::Closed, Stage::Check);
                    diag.note_admission_error(&error);
                    return Err(error);
                }
            },
            None => None,
        };
        let (reply, answer) = oneshot::channel();
        let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed);
        let call = Call {
            seq,
            kind,
            request: held,
            bytes,
            script_fallback: held_fallback,
            deadline,
            policy,
            attempts: 0,
            reply,
            _queued: queued,
        };
        let published = if let Some(slot) = self.mail.reserve().await {
            slot.send(Mail::Call(call));
            true
        } else {
            false
        };
        diag.admission_wait(entered_at.elapsed().as_nanos() as u64);
        let redis_at = Instant::now();
        let outcome = if published {
            answer
                .await
                .unwrap_or_else(|_| Err(Error::unsent(Kind::Closed, Stage::Queue)))
        } else {
            Err(Error::unsent(Kind::Closed, Stage::Queue))
        };
        guard.finished = true;
        diag.redis_wait(redis_at.elapsed().as_nanos() as u64);
        if let Err(error) = &outcome {
            diag.note_admission_error(error);
            diag.note_result(&Err(error.clone()));
        }
        outcome
    }

    /// Run a script by its name.  `NOSCRIPT` still uses the original deadline
    /// for the one `EVAL` on the same connection.  A script is never retried.
    pub async fn script<K: AsRef<[u8]>, A: AsRef<[u8]>>(
        &self,
        script: Script<'_>,
        keys: &[K],
        arguments: &[A],
        deadline: Instant,
    ) -> Result<Reply, Error> {
        self.script_with(script, keys, arguments, deadline, RetryPolicy::Never)
            .await
    }

    /// Run a prepared script under `policy`, keeping `deadline` for both the
    /// `EVALSHA` and its one same-connection `EVAL` fallback. A retry policy
    /// other than [`RetryPolicy::Never`] can repeat the script. Use it only
    /// when repetition cannot produce an unintended side effect.
    pub async fn script_with<K: AsRef<[u8]>, A: AsRef<[u8]>>(
        &self,
        script: Script<'_>,
        keys: &[K],
        arguments: &[A],
        deadline: Instant,
        policy: RetryPolicy,
    ) -> Result<Reply, Error> {
        if !script.paired() {
            return Err(Error::unsent(
                Kind::Refused("script hash does not match its source"),
                Stage::Check,
            ));
        }
        let request = |command, body| {
            Request::new(command)
                .arg(body)
                .number(keys.len() as i64)
                .args(keys)
                .args(arguments)
        };
        self.run_call(
            request("EVALSHA", script.hash),
            OpKind::Unknown,
            deadline,
            policy,
            Some(request("EVAL", script.source)),
        )
        .await
    }

    /// Stop admission, drop the sockets and release pending callers.
    pub async fn shutdown(&self, deadline: Instant) -> Result<(), Error> {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.queue_budget.close();
        let (reply, answer) = oneshot::channel();
        if let Some(slot) = self.mail.reserve().await {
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

type CallOutcome = (Call, Result<Reply, Error>);

#[derive(Clone, Copy)]
enum InflightKind {
    ReadBatch,
    ExplicitBarrier,
    Unknown,
}

#[derive(Clone, Copy)]
struct BatchTag {
    lane: usize,
    kind: InflightKind,
    has_safe_read: bool,
}

type BatchOutcome = (BatchTag, Vec<CallOutcome>);

struct Work {
    inner: Arc<Inner>,
    incoming: crate::inbox::Inbox<Mail>,
    lanes: Vec<Lane>,
    queued: VecDeque<Call>,
    inflight: JoinSet<BatchOutcome>,
    making: JoinSet<(usize, u64, Result<Shared, Error>)>,
    /// Tracks explicit `#327` read batches, write/affine barriers, unclassified
    /// non-retryable operations, and in-flight `SafeRead`s so reads never cross
    /// writes and retryable reads never reorder past later mutations.
    read_batches_inflight: usize,
    explicit_barriers_inflight: usize,
    unknown_non_safe_inflight: usize,
    safe_reads_inflight: usize,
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
        read_batches_inflight: 0,
        explicit_barriers_inflight: 0,
        unknown_non_safe_inflight: 0,
        safe_reads_inflight: 0,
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
                        self.inner.queue_budget.close();
                        self.generation = self.generation.wrapping_add(1);
                        self.shutting = Some(reply);
                    }
                    None => {
                        self.inner.closed.store(true, Ordering::Release);
                        self.inner.queue_budget.close();
                        self.generation = self.generation.wrapping_add(1);
                    }
                },
                () = self.inner.sweep.notified() => {}
                Some(done) = self.making.join_next(), if !self.making.is_empty() => {
                    if let Ok((lane, generation, made)) = done {
                        self.install(lane, generation, made);
                    }
                }
                Some(done) = self.inflight.join_next(), if !self.inflight.is_empty() => {
                    if let Ok((tag, results)) = done {
                        self.complete_batch(tag, results);
                    }
                }
                () = sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() => {}
            }
        }
    }

    fn sync_diagnostics(&self) {
        let bytes = self.queued.iter().map(|call| call.bytes).sum();
        let diag = self.inner.diagnostics.inner();
        diag.set_queued(self.queued.len(), bytes);
        diag.set_batches(self.inflight.len());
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
        self.sync_diagnostics();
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
        self.sync_diagnostics();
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
                    self.inner.diagnostics.inner().add_reconnect();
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
        let now = Instant::now();
        while let Some(front) = self.queued.front() {
            if front.gone() {
                self.queued.pop_front();
                continue;
            }
            if front.expired(now) {
                if let Some(call) = self.queued.pop_front() {
                    call.finish(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
                }
                continue;
            }
            match front.kind {
                OpKind::Read => {
                    if self.explicit_barriers_inflight > 0 || self.unknown_non_safe_inflight > 0 {
                        break;
                    }
                    let Some(lane) = self.pick_read_lane() else {
                        break;
                    };
                    let mut read_prefix = VecDeque::new();
                    while let Some(head) = self.queued.front() {
                        if head.kind != OpKind::Read {
                            break;
                        }
                        let mut call = self.queued.pop_front().expect("front");
                        let request_bytes = call.bytes;
                        let commands = call.request.command_count();
                        let expected_reply_bytes = call.request.min_reply_bytes();
                        let cancelled = call.gone();
                        let deadline = call.deadline;
                        read_prefix.push_back(QueuedOp {
                            kind: OpKind::Read,
                            ready: true,
                            cancelled,
                            commands,
                            request_bytes,
                            expected_reply_bytes,
                            deadline,
                            payload: call,
                        });
                    }
                    let limits = BatchLimits {
                        commands: self
                            .inner
                            .config
                            .shared
                            .batch_commands
                            .min(self.inner.config.shared.reply.values.max(1)),
                        request_bytes: self.inner.config.shared.batch_bytes,
                        reply_bytes: self.inner.config.shared.reply.bytes.max(1),
                        request_limit: self.inner.config.shared.queue_bytes,
                    };
                    let (mut taken, stop) = drain_reads(&mut read_prefix, limits, now);
                    if taken.is_empty() {
                        if stop == DrainStop::Limit
                            && let Some(impossible) = read_prefix.pop_front()
                            && !impossible.cancelled
                        {
                            impossible
                                .payload
                                .finish(Err(Error::unsent(Kind::TooLarge, Stage::Check)));
                        }
                        while let Some(rest) = read_prefix.pop_back() {
                            if !rest.cancelled {
                                self.queued.push_front(rest.payload);
                            }
                        }
                        continue;
                    }
                    // Put any unbatched tail reads back ahead of queued barriers.
                    while let Some(rest) = read_prefix.pop_back() {
                        if !rest.cancelled {
                            self.queued.push_front(rest.payload);
                        }
                    }
                    let shared = self.lanes[lane]
                        .shared
                        .clone()
                        .expect("a live lane has a connection");

                    // Reserve one retained-reply slot per caller before merging so
                    // split replies remain charged to the lane's retained budget.
                    let mut reserved: Vec<(Call, Held)> = Vec::with_capacity(taken.len());
                    if taken.len() >= 2 {
                        let mut overflow = Vec::new();
                        let mut saturated = false;
                        for item in taken.drain(..) {
                            if !saturated && let Some(hold) = shared.try_reserve_retained() {
                                reserved.push((item.payload, hold));
                            } else {
                                saturated = true;
                                overflow.push(item.payload);
                            }
                        }
                        if reserved.is_empty() {
                            // Zero slots free right now: serialize the head read
                            // alone on `shared.run` so it waits for capacity under
                            // its own deadline, keeping the rest queued in order.
                            let mut iter = overflow.into_iter();
                            let head = iter.next().expect("taken had >= 2");
                            let tail: Vec<Call> = iter.collect();
                            for rest in tail.into_iter().rev() {
                                self.queued.push_front(rest);
                            }
                            let mut call = head;
                            let Some(request) = call.request.duplicate() else {
                                call.finish(Err(Error::unsent(Kind::Closed, Stage::Check)));
                                continue;
                            };
                            let has_safe_read = call.policy == RetryPolicy::SafeRead;
                            self.read_batches_inflight += 1;
                            self.lanes[lane].reads_inflight += 1;
                            if has_safe_read {
                                self.safe_reads_inflight += 1;
                            }
                            let tag = BatchTag {
                                lane,
                                kind: InflightKind::ReadBatch,
                                has_safe_read,
                            };
                            self.inflight.spawn(async move {
                                let outcome =
                                    run_single_cancellable(shared, request, call, None).await;
                                (tag, vec![outcome])
                            });
                            continue;
                        }
                        for rest in overflow.into_iter().rev() {
                            self.queued.push_front(rest);
                        }
                    } else {
                        let mut call = taken.into_iter().next().expect("one").payload;
                        let Some(request) = call.request.duplicate() else {
                            call.finish(Err(Error::unsent(Kind::Closed, Stage::Check)));
                            continue;
                        };
                        let has_safe_read = call.policy == RetryPolicy::SafeRead;
                        self.read_batches_inflight += 1;
                        self.lanes[lane].reads_inflight += 1;
                        if has_safe_read {
                            self.safe_reads_inflight += 1;
                        }
                        let tag = BatchTag {
                            lane,
                            kind: InflightKind::ReadBatch,
                            has_safe_read,
                        };
                        self.inflight.spawn(async move {
                            let outcome = run_single_cancellable(shared, request, call, None).await;
                            (tag, vec![outcome])
                        });
                        continue;
                    }

                    if reserved.len() == 1 {
                        let (mut call, hold) = reserved.into_iter().next().expect("one");
                        let Some(request) = call.request.duplicate() else {
                            drop(hold);
                            call.finish(Err(Error::unsent(Kind::Closed, Stage::Check)));
                            continue;
                        };
                        let has_safe_read = call.policy == RetryPolicy::SafeRead;
                        self.read_batches_inflight += 1;
                        self.lanes[lane].reads_inflight += 1;
                        if has_safe_read {
                            self.safe_reads_inflight += 1;
                        }
                        let tag = BatchTag {
                            lane,
                            kind: InflightKind::ReadBatch,
                            has_safe_read,
                        };
                        self.inflight.spawn(async move {
                            let outcome =
                                run_single_cancellable(shared, request, call, Some(hold)).await;
                            (tag, vec![outcome])
                        });
                    } else {
                        let has_safe_read = reserved
                            .iter()
                            .any(|(call, _)| call.policy == RetryPolicy::SafeRead);
                        self.read_batches_inflight += 1;
                        self.lanes[lane].reads_inflight += 1;
                        if has_safe_read {
                            self.safe_reads_inflight += 1;
                        }
                        let tag = BatchTag {
                            lane,
                            kind: InflightKind::ReadBatch,
                            has_safe_read,
                        };
                        self.inflight.spawn(async move {
                            let results = run_merged_reads(shared, reserved).await;
                            (tag, results)
                        });
                    }
                }
                OpKind::Write | OpKind::Affine => {
                    if self.read_batches_inflight > 0
                        || self.explicit_barriers_inflight > 0
                        || self.unknown_non_safe_inflight > 0
                        || self.safe_reads_inflight > 0
                    {
                        break;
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
                    self.explicit_barriers_inflight += 1;
                    let tag = BatchTag {
                        lane,
                        kind: InflightKind::ExplicitBarrier,
                        has_safe_read: false,
                    };
                    self.inflight.spawn(async move {
                        let outcome = run_single_cancellable(shared, request, call, None).await;
                        (tag, vec![outcome])
                    });
                }
                OpKind::Unknown => {
                    let is_safe_read = front.policy == RetryPolicy::SafeRead;
                    if is_safe_read {
                        if self.explicit_barriers_inflight > 0 || self.unknown_non_safe_inflight > 0
                        {
                            break;
                        }
                    } else if self.read_batches_inflight > 0
                        || self.explicit_barriers_inflight > 0
                        || self.safe_reads_inflight > 0
                    {
                        break;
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
                    let fallback = match call.script_fallback.as_mut() {
                        Some(fb) => match fb.duplicate() {
                            Some(dup) => Some(dup),
                            None => {
                                call.finish(Err(Error::unsent(Kind::Closed, Stage::Check)));
                                continue;
                            }
                        },
                        None => None,
                    };
                    let shared = self.lanes[lane]
                        .shared
                        .clone()
                        .expect("a live lane has a connection");
                    if is_safe_read {
                        self.safe_reads_inflight += 1;
                    } else {
                        self.unknown_non_safe_inflight += 1;
                    }
                    let tag = BatchTag {
                        lane,
                        kind: InflightKind::Unknown,
                        has_safe_read: is_safe_read,
                    };
                    self.inflight.spawn(async move {
                        let outcome =
                            run_unknown_cancellable(shared, request, fallback, call).await;
                        (tag, vec![outcome])
                    });
                }
            }
        }
        self.sync_diagnostics();
    }

    fn complete_batch(&mut self, tag: BatchTag, results: Vec<CallOutcome>) {
        match tag.kind {
            InflightKind::ReadBatch => {
                self.read_batches_inflight = self.read_batches_inflight.saturating_sub(1);
                if let Some(lane) = self.lanes.get_mut(tag.lane) {
                    lane.reads_inflight = lane.reads_inflight.saturating_sub(1);
                }
            }
            InflightKind::ExplicitBarrier => {
                self.explicit_barriers_inflight = self.explicit_barriers_inflight.saturating_sub(1);
            }
            InflightKind::Unknown => {
                if !tag.has_safe_read {
                    self.unknown_non_safe_inflight =
                        self.unknown_non_safe_inflight.saturating_sub(1);
                }
            }
        }
        if tag.has_safe_read {
            self.safe_reads_inflight = self.safe_reads_inflight.saturating_sub(1);
        }
        for (call, outcome) in results {
            self.complete(call, outcome);
        }
        self.sync_diagnostics();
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

    fn pick_read_lane(&mut self) -> Option<usize> {
        for _ in 0..self.lanes.len() {
            let index = self.next_lane % self.lanes.len();
            self.next_lane = self.next_lane.wrapping_add(1);
            if self.lanes[index].live() && self.lanes[index].reads_inflight == 0 {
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
            Ok(mut reply) => {
                reply.track_owner(self.inner.diagnostics.inner());
                call.finish(Ok(reply));
            }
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
            Err(error)
                if error.stage() == Stage::Check
                    || matches!(error.kind(), Kind::TooLarge | Kind::Refused(_)) =>
            {
                call.finish(Err(error))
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
        self.inner.queue_budget.close();
        for lane in &mut self.lanes {
            if let Some(shared) = lane.shared.take() {
                let _ = shared.drain(Instant::now() + Duration::from_secs(1)).await;
            }
        }
        while let Some(call) = self.queued.pop_front() {
            call.finish(Err(Error::unsent(Kind::Closed, Stage::Queue)));
        }
        while let Some(done) = self.inflight.join_next().await {
            if let Ok((_, results)) = done {
                for (call, mut outcome) in results {
                    if !call.gone() {
                        if let Ok(reply) = &mut outcome {
                            reply.track_owner(self.inner.diagnostics.inner());
                        }
                        call.finish(outcome);
                    }
                }
            }
        }
        self.making.abort_all();
        while self.making.join_next().await.is_some() {}
        self.sync_diagnostics();
        if let Some(reply) = self.shutting.take() {
            let _ = reply.send(Ok(()));
        }
    }
}

async fn run_single_cancellable(
    shared: Shared,
    request: Request,
    mut call: Call,
    pre_reserved: Option<Held>,
) -> CallOutcome {
    let deadline = call.deadline;
    let outcome = {
        let run_fut = async {
            match pre_reserved {
                Some(hold) => shared.run_with_hold(request, deadline, hold).await,
                None => shared.run(request, deadline).await,
            }
        };
        tokio::pin!(run_fut);
        tokio::select! {
            biased;
            () = call.reply.closed() => Err(Error::unsent(Kind::Closed, Stage::Queue)),
            res = &mut run_fut => res,
        }
    };
    (call, outcome)
}

async fn run_unknown_cancellable(
    shared: Shared,
    request: Request,
    fallback: Option<Request>,
    mut call: Call,
) -> CallOutcome {
    let outcome = {
        let first = shared.run(request, call.deadline);
        tokio::pin!(first);
        tokio::select! {
            biased;
            () = call.reply.closed() => Err(Error::unsent(Kind::Closed, Stage::Queue)),
            res = &mut first => res,
        }
    };
    let outcome = match outcome {
        Err(ref error) if error.is_noscript() && !call.gone() => {
            if let Some(fb) = fallback {
                let second = shared.run(fb, call.deadline);
                tokio::pin!(second);
                tokio::select! {
                    biased;
                    () = call.reply.closed() => Err(Error::unsent(Kind::Closed, Stage::Queue)),
                    res = &mut second => res,
                }
            } else {
                Err(error.clone())
            }
        }
        other => other,
    };
    (call, outcome)
}

async fn any_cancelled(active: &mut [(Call, Held, usize, usize)]) -> bool {
    poll_fn(|cx| {
        for (call, _, _, _) in active.iter_mut() {
            if call.reply.poll_closed(cx).is_ready() {
                return Poll::Ready(true);
            }
        }
        Poll::Pending
    })
    .await
}

async fn run_merged_reads(shared: Shared, mut members: Vec<(Call, Held)>) -> Vec<CallOutcome> {
    let reply_limits = shared.config().reply;
    loop {
        let now = Instant::now();
        let mut active = Vec::with_capacity(members.len());
        let mut merged: Option<Request> = None;
        let mut max_deadline = now;
        let mut frame_offset = 0usize;
        for (mut call, hold) in std::mem::take(&mut members) {
            if call.gone() {
                drop(hold);
                continue;
            }
            if call.expired(now) {
                drop(hold);
                call.finish(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
                continue;
            }
            max_deadline = max_deadline.max(call.deadline);
            let count = call.request.command_count();
            let Some(mut dup) = call.request.duplicate() else {
                drop(hold);
                call.finish(Err(Error::unsent(Kind::Closed, Stage::Check)));
                continue;
            };
            match merged.as_mut() {
                None => merged = Some(dup),
                Some(target) => {
                    if !target.append_request(&mut dup) {
                        drop(hold);
                        call.finish(Err(Error::unsent(Kind::Closed, Stage::Check)));
                        continue;
                    }
                }
            }
            active.push((call, hold, frame_offset, count));
            frame_offset += count;
        }
        let Some(merged) = merged else {
            return Vec::new();
        };
        let total_commands = frame_offset;
        let dispatch = Arc::new(Gone::new());
        let mut rebuild = false;
        let outcome = {
            let run_fut = shared.run_merged(merged, max_deadline, Arc::clone(&dispatch));
            tokio::pin!(run_fut);
            loop {
                let earliest = active.iter().map(|(c, _, _, _)| c.deadline).min();
                let Some(deadline) = earliest else {
                    break Err((Error::unsent(Kind::Closed, Stage::Queue), Vec::new()));
                };
                tokio::select! {
                    biased;
                    res = &mut run_fut => break res,
                    () = sleep_until(deadline) => {
                        let tick = Instant::now();
                        if dispatch.withdraw() {
                            let mut kept = Vec::with_capacity(active.len());
                            for (call, hold, _, _) in std::mem::take(&mut active) {
                                if call.gone() {
                                    drop(hold);
                                } else if call.deadline <= tick {
                                    drop(hold);
                                    call.finish(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
                                } else {
                                    kept.push((call, hold));
                                }
                            }
                            members = kept;
                            rebuild = true;
                            break Err((Error::unsent(Kind::Closed, Stage::Queue), Vec::new()));
                        }
                        let mut still = Vec::with_capacity(active.len());
                        for (call, hold, offset, count) in active {
                            if call.gone() {
                                drop(hold);
                            } else if call.deadline <= tick {
                                drop(hold);
                                call.finish(Err(Error::unanswered(Kind::TimedOut)));
                            } else {
                                still.push((call, hold, offset, count));
                            }
                        }
                        active = still;
                        if active.is_empty() {
                            return Vec::new();
                        }
                    }
                    true = any_cancelled(&mut active) => {
                        let tick = Instant::now();
                        if dispatch.withdraw() {
                            let mut kept = Vec::with_capacity(active.len());
                            for (call, hold, _, _) in std::mem::take(&mut active) {
                                if call.gone() {
                                    drop(hold);
                                } else if call.deadline <= tick {
                                    drop(hold);
                                    call.finish(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
                                } else {
                                    kept.push((call, hold));
                                }
                            }
                            members = kept;
                            rebuild = true;
                            break Err((Error::unsent(Kind::Closed, Stage::Queue), Vec::new()));
                        }
                        let mut still = Vec::with_capacity(active.len());
                        for (call, hold, offset, count) in active {
                            if call.gone() {
                                drop(hold);
                            } else if call.deadline <= tick {
                                drop(hold);
                                call.finish(Err(Error::unanswered(Kind::TimedOut)));
                            } else {
                                still.push((call, hold, offset, count));
                            }
                        }
                        active = still;
                        if active.is_empty() {
                            return Vec::new();
                        }
                    }
                }
            }
        };
        if rebuild {
            continue;
        }
        let mut results = Vec::with_capacity(active.len());
        let lane_diag = shared.diagnostics().inner();
        match outcome {
            Ok(wire) => match split_frames(&wire, total_commands, reply_limits) {
                Some(frames) => {
                    for (call, hold, offset, count) in active {
                        if call.gone() {
                            drop(hold);
                            continue;
                        }
                        let slice = &frames[offset..offset + count];
                        let start_byte = slice[0].0;
                        let end_byte = slice[count - 1].1;
                        let raw = &wire[start_byte..end_byte];
                        let res = if count == 1
                            && raw.first() == Some(&b'-')
                            && let Some(Value::Error(line)) = Values::new(raw, 1).next()
                        {
                            drop(hold);
                            Err(Error::answered(line))
                        } else {
                            Ok(Reply::from_wire_held(
                                raw.to_vec(),
                                count,
                                hold,
                                Arc::clone(&lane_diag),
                            ))
                        };
                        results.push((call, res));
                    }
                }
                None => {
                    let error = Error::unanswered(Kind::Protocol(Violation::Framing));
                    for (call, hold, _, _) in active {
                        drop(hold);
                        results.push((call, Err(error.clone())));
                    }
                }
            },
            Err((error, partial)) => {
                let batch_completed = error.completed();
                let frames = if batch_completed > 0 && !partial.is_empty() {
                    split_frames_prefix(&partial, batch_completed, reply_limits)
                } else {
                    None
                };
                for (call, hold, offset, count) in active {
                    if call.gone() {
                        drop(hold);
                        continue;
                    }
                    let caller_completed = batch_completed.saturating_sub(offset).min(count);
                    if caller_completed == count
                        && let Some(frames) = frames.as_ref()
                        && offset + count <= frames.len()
                    {
                        let slice = &frames[offset..offset + count];
                        let start_byte = slice[0].0;
                        let end_byte = slice[count - 1].1;
                        let raw = &partial[start_byte..end_byte];
                        let res = if count == 1
                            && raw.first() == Some(&b'-')
                            && let Some(Value::Error(line)) = Values::new(raw, 1).next()
                        {
                            drop(hold);
                            Err(Error::answered(line))
                        } else {
                            Ok(Reply::from_wire_held(
                                raw.to_vec(),
                                count,
                                hold,
                                Arc::clone(&lane_diag),
                            ))
                        };
                        results.push((call, res));
                    } else {
                        drop(hold);
                        results.push((call, Err(error.clone().with_completed(caller_completed))));
                    }
                }
            }
        }
        return results;
    }
}

fn split_frames(
    bytes: &[u8],
    expected: usize,
    limits: crate::reply::ReplyLimits,
) -> Option<Vec<(usize, usize)>> {
    let frames = split_frames_prefix(bytes, expected, limits)?;
    let end = frames.last().map_or(0, |&(_, end)| end);
    (end == bytes.len()).then_some(frames)
}

fn split_frames_prefix(
    bytes: &[u8],
    count: usize,
    limits: crate::reply::ReplyLimits,
) -> Option<Vec<(usize, usize)>> {
    let mut scanner = Scanner::new(limits);
    let mut out = Vec::with_capacity(count);
    let mut offset = 0usize;
    for _ in 0..count {
        let rest = bytes.get(offset..)?;
        match scanner.scan(rest, 1).ok()? {
            Scan::Whole(len) if len > 0 => {
                out.push((offset, offset + len));
                offset += len;
                scanner.renew();
            }
            _ => return None,
        }
    }
    Some(out)
}
