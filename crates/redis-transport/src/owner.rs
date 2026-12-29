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
    batch_reads::{BatchLimits, DrainStop, OpKind, QueuedOp, drain_reads},
    connect::{Dial, Factory, Verify},
    diagnostics::Diagnostics,
    error::{Error, Kind, Sent, Stage, Violation},
    reply::{Scan, Scanner, Value, Values},
    request::{Place, Reply, Request},
    script::Script,
    shared::{Shared, SharedConfig},
    words::Taken,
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
    script_fallback: Option<Request>,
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

    fn into_read(mut self) -> QueuedOp<Self> {
        QueuedOp {
            kind: self.kind,
            ready: true,
            request_bytes: self.request.encoded_len(),
            commands: self.request.command_count(),
            cancelled: self.gone(),
            expected_reply_bytes: 0,
            deadline: self.deadline,
            payload: self,
        }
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
        }
    }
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
        let diagnostics = Diagnostics::new(SharedConfig {
            queue_commands: config.waiting,
            ..config.shared
        });
        let inner = Arc::new(Inner {
            connect: Arc::new(FactoryConnect {
                factory,
                shared: config.shared,
            }),
            config,
            mail,
            diagnostics,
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
        if deadline <= entered_at {
            let error = Error::unsent(Kind::TimedOut, Stage::Queue);
            diag.note_admission_error(&error);
            return Err(error);
        }
        if kind == OpKind::Read {
            // Apply the lane's hard limits before waiting, publishing or
            // opening a connection. A smaller batch target still allows
            // a single valid read.
            let shared = &self.inner.config.shared;
            let commands = request.command_count();
            if commands == 0
                || commands > shared.queue_commands.clamp(1, Taken::COMMANDS)
                || request.encoded_len() > shared.queue_bytes.clamp(1, Taken::BYTES)
            {
                let error = Error::unsent(Kind::TooLarge, Stage::Check);
                diag.note_admission_error(&error);
                diag.admission_wait(entered_at.elapsed().as_nanos() as u64);
                return Err(error);
            }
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
        let held = if kind == OpKind::Read {
            // encoded_len already finished this request. Move it into the
            // call instead of finalizing and copying it again here.
            request
        } else if let Some(held) = request.duplicate() {
            held
        } else {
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
            script_fallback: held_fallback,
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
            RetryPolicy::Never,
            Some(request("EVAL", script.source)),
        )
        .await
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

type CallOutcome = (Call, Result<Reply, Error>);
type BatchOutcome = (OpKind, Vec<CallOutcome>);

/// Select once at the dispatch clock sample. The lane sees a merged
/// pipeline as one request, so the whole group must fit its queue.
fn select_reads(
    prefix: &mut VecDeque<QueuedOp<Call>>,
    shared: SharedConfig,
    now: Instant,
) -> Vec<QueuedOp<Call>> {
    let limits = BatchLimits {
        commands: shared.batch_commands.min(shared.queue_commands),
        request_bytes: shared.batch_bytes.min(shared.queue_bytes),
        reply_bytes: shared.reply.bytes,
        request_limit: shared.queue_bytes,
    };
    let (taken, stop) = drain_reads(prefix, limits, now);
    // A limit after a valid prefix defers the next read. An empty limit
    // would put the very same invalid head back at the very same time.
    if taken.is_empty()
        && stop == DrainStop::Limit
        && let Some(invalid) = prefix.pop_front()
    {
        invalid
            .payload
            .finish(Err(Error::unsent(Kind::TooLarge, Stage::Check)));
    }
    taken
}

#[test]
fn an_invalid_queued_read_is_removed_in_one_selection_without_losing_its_siblings() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let shared = SharedConfig {
        queue_bytes: 64,
        batch_bytes: 256,
        ..SharedConfig::default()
    };
    let read = |seq, key: &[u8]| {
        let (reply, answer) = oneshot::channel();
        let call = Call {
            seq,
            kind: OpKind::Read,
            request: Request::new("GET").arg(key),
            script_fallback: None,
            deadline,
            policy: RetryPolicy::SafeRead,
            attempts: 0,
            reply,
        };
        (call.into_read(), answer)
    };
    let (a, _a) = read(1, b"a");
    let (bad, mut rejected) = read(2, &[b'x'; 64]);
    let (b, _b) = read(3, b"b");
    let mut prefix = VecDeque::from([a, bad, b]);
    let first = select_reads(&mut prefix, shared, now);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].payload.seq, 1);
    assert_eq!(prefix.len(), 2);
    assert!(select_reads(&mut prefix, shared, now).is_empty());
    assert_eq!(prefix.len(), 1);
    assert_eq!(
        rejected.try_recv().unwrap().unwrap_err(),
        Error::unsent(Kind::TooLarge, Stage::Check)
    );
    let last = select_reads(&mut prefix, shared, now);
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].payload.seq, 3);
    assert!(prefix.is_empty());
}

struct Work {
    inner: Arc<Inner>,
    incoming: crate::inbox::Inbox<Mail>,
    lanes: Vec<Lane>,
    queued: VecDeque<Call>,
    inflight: JoinSet<BatchOutcome>,
    making: JoinSet<(usize, u64, Result<Shared, Error>)>,
    /// Tracks explicit `#327` read batches and write/affine/unknown barriers
    /// so reads never cross writes or unclassified commands.
    read_batches_inflight: usize,
    explicit_barriers_inflight: usize,
    unknown_inflight: usize,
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
        unknown_inflight: 0,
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
                    if let Ok((kind, results)) = done {
                        self.complete_batch(kind, results);
                    }
                }
                () = sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() => {}
            }
        }
    }

    fn sync_diagnostics(&mut self) {
        let bytes = self
            .queued
            .iter_mut()
            .map(|call| call.request.encoded_len())
            .sum();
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
                    if self.explicit_barriers_inflight > 0 || self.unknown_inflight > 0 {
                        break;
                    }
                    let Some(lane) = self.pick_lane() else {
                        break;
                    };
                    let mut read_prefix = VecDeque::new();
                    while let Some(head) = self.queued.front() {
                        if head.kind != OpKind::Read {
                            break;
                        }
                        read_prefix.push_back(self.queued.pop_front().expect("front").into_read());
                    }
                    let shared = self.lanes[lane]
                        .shared
                        .as_ref()
                        .expect("a live lane has a connection");
                    let taken = select_reads(&mut read_prefix, shared.config(), now);
                    // Put any unbatched tail reads back ahead of queued barriers.
                    while let Some(rest) = read_prefix.pop_back() {
                        if !rest.cancelled {
                            self.queued.push_front(rest.payload);
                        }
                    }
                    if taken.is_empty() {
                        continue;
                    }
                    let shared = shared.clone();
                    if taken.len() == 1 {
                        let mut call = taken.into_iter().next().expect("one").payload;
                        let Some(request) = call.request.duplicate() else {
                            call.finish(Err(Error::unsent(Kind::Closed, Stage::Check)));
                            continue;
                        };
                        self.read_batches_inflight += 1;
                        self.inflight.spawn(async move {
                            let outcome = shared.run(request, call.deadline).await;
                            (OpKind::Read, vec![(call, outcome)])
                        });
                    } else {
                        let mut calls = Vec::with_capacity(taken.len());
                        let mut merged: Option<Request> = None;
                        let mut max_deadline = now;
                        let mut frame_offset = 0usize;
                        let mut failed = false;
                        for item in taken {
                            let mut call = item.payload;
                            max_deadline = max_deadline.max(call.deadline);
                            let count = call.request.command_count();
                            let Some(mut dup) = call.request.duplicate() else {
                                call.finish(Err(Error::unsent(Kind::Closed, Stage::Check)));
                                failed = true;
                                continue;
                            };
                            match merged.as_mut() {
                                None => merged = Some(dup),
                                Some(target) => {
                                    if !target.append_request(&mut dup) {
                                        call.finish(Err(Error::unsent(Kind::Closed, Stage::Check)));
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            calls.push((call, frame_offset, count));
                            frame_offset += count;
                        }
                        if failed && calls.is_empty() {
                            continue;
                        }
                        let Some(merged) = merged else {
                            continue;
                        };
                        let total_commands = frame_offset;
                        self.read_batches_inflight += 1;
                        self.inflight.spawn(async move {
                            let reply_limits = shared.config().reply;
                            let run_fut = shared.run(merged, max_deadline);
                            tokio::pin!(run_fut);
                            let mut active = calls;
                            let outcome = loop {
                                let earliest = active.iter().map(|(c, _, _)| c.deadline).min();
                                let Some(deadline) = earliest else {
                                    break Err(Error::unsent(Kind::Closed, Stage::Queue));
                                };
                                tokio::select! {
                                    res = &mut run_fut => break res,
                                    () = sleep_until(deadline) => {
                                        let tick = Instant::now();
                                        let mut still = Vec::with_capacity(active.len());
                                        for (call, offset, count) in active {
                                            if call.deadline <= tick {
                                                call.finish(Err(Error::unanswered(Kind::TimedOut)));
                                            } else {
                                                still.push((call, offset, count));
                                            }
                                        }
                                        active = still;
                                    }
                                }
                            };
                            let mut results = Vec::new();
                            match outcome {
                                Ok(reply) => {
                                    match split_frames(
                                        reply.wire_bytes(),
                                        total_commands,
                                        reply_limits,
                                    ) {
                                        Some(frames) => {
                                            for (call, offset, count) in active {
                                                let slice = &frames[offset..offset + count];
                                                let start_byte = slice[0].0;
                                                let end_byte = slice[count - 1].1;
                                                let raw = &reply.wire_bytes()[start_byte..end_byte];
                                                let res = if count == 1
                                                    && raw.first() == Some(&b'-')
                                                    && let Some(Value::Error(line)) =
                                                        Values::new(raw, 1).next()
                                                {
                                                    Err(Error::answered(line))
                                                } else {
                                                    Ok(Reply::from_wire(raw.to_vec(), count))
                                                };
                                                results.push((call, res));
                                            }
                                        }
                                        None => {
                                            let error = Error::unanswered(Kind::Protocol(
                                                Violation::Framing,
                                            ));
                                            for (call, _, _) in active {
                                                results.push((call, Err(error.clone())));
                                            }
                                        }
                                    }
                                }
                                Err(error) => {
                                    for (call, _, _) in active {
                                        results.push((call, Err(error.clone())));
                                    }
                                }
                            }
                            (OpKind::Read, results)
                        });
                    }
                }
                OpKind::Write | OpKind::Affine => {
                    if self.read_batches_inflight > 0
                        || self.explicit_barriers_inflight > 0
                        || self.unknown_inflight > 0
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
                    let barrier_kind = call.kind;
                    let shared = self.lanes[lane]
                        .shared
                        .clone()
                        .expect("a live lane has a connection");
                    self.explicit_barriers_inflight += 1;
                    self.inflight.spawn(async move {
                        let outcome = shared.run(request, call.deadline).await;
                        (barrier_kind, vec![(call, outcome)])
                    });
                }
                OpKind::Unknown => {
                    if self.read_batches_inflight > 0 || self.explicit_barriers_inflight > 0 {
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
                    self.unknown_inflight += 1;
                    self.inflight.spawn(async move {
                        let outcome = match shared.run(request, call.deadline).await {
                            Err(ref error) if error.is_noscript() => {
                                if let Some(fb) = fallback {
                                    shared.run(fb, call.deadline).await
                                } else {
                                    Err(error.clone())
                                }
                            }
                            other => other,
                        };
                        (OpKind::Unknown, vec![(call, outcome)])
                    });
                }
            }
        }
        self.sync_diagnostics();
    }

    fn complete_batch(&mut self, kind: OpKind, results: Vec<CallOutcome>) {
        match kind {
            OpKind::Read => {
                self.read_batches_inflight = self.read_batches_inflight.saturating_sub(1);
            }
            OpKind::Write | OpKind::Affine => {
                self.explicit_barriers_inflight = self.explicit_barriers_inflight.saturating_sub(1);
            }
            OpKind::Unknown => {
                self.unknown_inflight = self.unknown_inflight.saturating_sub(1);
            }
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
                for (call, outcome) in results {
                    if !call.gone() {
                        call.finish(outcome);
                    }
                }
            }
        }
        while self.making.join_next().await.is_some() {}
        self.sync_diagnostics();
        if let Some(reply) = self.shutting.take() {
            let _ = reply.send(Ok(()));
        }
    }
}

fn split_frames(
    bytes: &[u8],
    expected: usize,
    limits: crate::reply::ReplyLimits,
) -> Option<Vec<(usize, usize)>> {
    let mut scanner = Scanner::new(limits);
    let mut out = Vec::with_capacity(expected);
    let mut offset = 0usize;
    for _ in 0..expected {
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
    (offset == bytes.len()).then_some(out)
}
