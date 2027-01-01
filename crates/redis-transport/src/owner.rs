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
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence},
    },
    task::Poll,
    time::Duration,
};

use arc_swap::ArcSwap;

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
    pipeline::Held,
    reply::{Scan, Scanner, Value, Values},
    request::{Place, Reply, Request},
    script::{PreparedScript, Script},
    shared::{ReclaimError, Shared, SharedConfig},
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

#[allow(clippy::large_enum_variant)]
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
    script_fallback: Option<ScriptFallback>,
    pinned_script_shared: Option<Shared>,
    deadline: Instant,
    policy: RetryPolicy,
    attempts: usize,
    reply: oneshot::Sender<Result<Reply, Error>>,
    reclaimed_ticket: Option<FastTicket>,
    _queued: OwnerQueued,
    _slow: SlowGuard,
}

struct ScriptFallback {
    source: String,
    keys: Vec<Vec<u8>>,
    arguments: Vec<Vec<u8>>,
}

impl ScriptFallback {
    fn new<K: AsRef<[u8]>, A: AsRef<[u8]>>(source: &str, keys: &[K], arguments: &[A]) -> Self {
        Self {
            source: source.to_owned(),
            keys: keys.iter().map(|key| key.as_ref().to_vec()).collect(),
            arguments: arguments
                .iter()
                .map(|argument| argument.as_ref().to_vec())
                .collect(),
        }
    }

    fn request(&self) -> Request {
        Request::new("EVAL")
            .arg(self.source.as_bytes())
            .number(self.keys.len() as i64)
            .args(self.keys.iter().map(Vec::as_slice))
            .args(self.arguments.iter().map(Vec::as_slice))
    }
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

struct LaneReaders(Arc<ArcSwap<Box<[Shared]>>>);
struct LaneWriter(Arc<ArcSwap<Box<[Shared]>>>);

impl LaneReaders {
    #[inline]
    fn load(&self) -> arc_swap::Guard<Arc<Box<[Shared]>>> {
        self.0.load()
    }
}

impl LaneWriter {
    fn publish(&self, lanes: Vec<Shared>) {
        self.0.store(Arc::new(lanes.into_boxed_slice()));
    }

    fn clear(&self) {
        self.0.store(Arc::new(Vec::new().into_boxed_slice()));
    }
}

struct Inner {
    connect: Arc<dyn ConnectNow>,
    config: OwnerConfig,
    queue_budget: OwnerBudget,
    diagnostics: Diagnostics,
    closed: AtomicBool,
    connections: AtomicU64,
    recoveries: AtomicU64,
    last_recovery_ms: AtomicU64,
    next_seq: AtomicU64,
    waiting: AtomicU64,
    gate: Arc<FastGate>,
    lanes: LaneReaders,
    next_direct_lane: AtomicUsize,
}

struct OwnerBudget {
    taken: Taken,
    max_commands: usize,
    max_bytes: usize,
    closed: AtomicBool,
    freed: Notify,
}

struct OwnerLine<'a>(&'a Taken);

impl Drop for OwnerLine<'_> {
    fn drop(&mut self) {
        self.0.step_out();
    }
}

impl OwnerBudget {
    fn new(max_commands: usize, max_bytes: usize) -> Self {
        Self {
            taken: Taken::new(max_commands, max_bytes),
            max_commands,
            max_bytes,
            closed: AtomicBool::new(false),
            freed: Notify::new(),
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        self.freed.notify_waiters();
    }

    fn try_admit(&self, bytes: usize) -> Result<Option<u64>, Error> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::unsent(Kind::Closed, Stage::Queue));
        }
        if bytes == 0 || bytes > self.max_bytes || 1 > self.max_commands {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        let share = Taken::share(1, bytes);
        Ok(self.taken.enter_occupancy(share).map(|_| share))
    }

    async fn admit(&self, bytes: usize, deadline: Instant) -> Result<u64, Error> {
        if Instant::now() >= deadline {
            return Err(Error::unsent(Kind::TimedOut, Stage::Queue));
        }
        if let Some(share) = self.try_admit(bytes)? {
            return Ok(share);
        }
        let share = Taken::share(1, bytes);
        tokio::time::timeout_at(deadline, async {
            self.taken.line_up();
            let _line = OwnerLine(&self.taken);
            loop {
                let freed = self.freed.notified();
                tokio::pin!(freed);
                freed.as_mut().enable();
                fence(Ordering::SeqCst);
                if self.closed.load(Ordering::Acquire) {
                    return Err(Error::unsent(Kind::Closed, Stage::Queue));
                }
                if self.taken.enter_from_line_occupancy(share).is_some() {
                    return Ok(share);
                }
                freed.await;
            }
        })
        .await
        .unwrap_or_else(|_| Err(Error::unsent(Kind::TimedOut, Stage::Queue)))
    }

    fn release(&self, share: u64) {
        if self.taken.leave(share) {
            self.freed.notify_waiters();
        }
    }
}

const GATE_SHUTDOWN: u64 = 1 << 63;
const GATE_CLOSED: u64 = 1 << 62;
const GATE_CLASS_SHIFT: u32 = 60;
const GATE_CLASS_MASK: u64 = 0b11 << GATE_CLASS_SHIFT;
const GATE_DIRECT_SHIFT: u32 = 30;
const GATE_DIRECT_MASK: u64 = ((1 << 30) - 1) << GATE_DIRECT_SHIFT;
const GATE_SLOW_MASK: u64 = (1 << 30) - 1;
const GATE_COUNT_MAX: u64 = (1 << 30) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FastClass {
    UnknownNever = 1,
    ReadNever = 2,
}

impl FastClass {
    const fn bits(self) -> u64 {
        (self as u64) << GATE_CLASS_SHIFT
    }
}

/// Shared state for direct tickets and the actor's drain/reopen handshake.
/// A request ticket clones this Arc, so ticket creation allocates nothing.
pub(crate) struct FastGate {
    actor_gate: AtomicU64,
    fast_drained: Notify,
    sweep: Notify,
}

impl FastGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            actor_gate: AtomicU64::new(0),
            fast_drained: Notify::new(),
            sweep: Notify::new(),
        })
    }

    fn try_fast(self: &Arc<Self>, class: FastClass) -> Option<(FastTicket, usize)> {
        let mut state = self.actor_gate.load(Ordering::SeqCst);
        loop {
            if state & (GATE_SHUTDOWN | GATE_CLOSED) != 0 {
                return None;
            }
            let current_class = state & GATE_CLASS_MASK;
            if current_class != 0 && current_class != class.bits() {
                return None;
            }
            let direct = (state & GATE_DIRECT_MASK) >> GATE_DIRECT_SHIFT;
            if direct == GATE_COUNT_MAX {
                return None;
            }
            let next = (state & !(GATE_CLASS_MASK | GATE_DIRECT_MASK))
                | class.bits()
                | ((direct + 1) << GATE_DIRECT_SHIFT);
            if self
                .actor_gate
                .compare_exchange(state, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Some((FastTicket(Arc::clone(self)), (direct + 1) as usize));
            }
            state = self.actor_gate.load(Ordering::SeqCst);
        }
    }

    fn enter_slow(self: &Arc<Self>) -> SlowGuard {
        let mut state = self.actor_gate.load(Ordering::SeqCst);
        loop {
            let slow = state & GATE_SLOW_MASK;
            assert!(slow < GATE_COUNT_MAX, "owner slow reference count overflow");
            let next = (state | GATE_CLOSED) + 1;
            if self
                .actor_gate
                .compare_exchange(state, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                self.sweep.notify_one();
                return SlowGuard {
                    gate: Arc::clone(self),
                };
            }
            state = self.actor_gate.load(Ordering::SeqCst);
        }
    }

    fn leave_slow(&self) {
        let mut state = self.actor_gate.load(Ordering::SeqCst);
        loop {
            let slow = state & GATE_SLOW_MASK;
            debug_assert!(slow > 0, "owner slow reference count underflow");
            if slow == 0 {
                return;
            }
            if self
                .actor_gate
                .compare_exchange(state, state - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                self.sweep.notify_one();
                return;
            }
            state = self.actor_gate.load(Ordering::SeqCst);
        }
    }

    fn direct_state(&self) -> (bool, Option<FastClass>, u64) {
        let state = self.actor_gate.load(Ordering::SeqCst);
        let closed = state & GATE_CLOSED != 0;
        let direct = (state & GATE_DIRECT_MASK) >> GATE_DIRECT_SHIFT;
        let class = match (state & GATE_CLASS_MASK) >> GATE_CLASS_SHIFT {
            1 => Some(FastClass::UnknownNever),
            2 => Some(FastClass::ReadNever),
            _ => None,
        };
        (closed, class, direct)
    }

    fn direct_tickets(&self) -> u64 {
        (self.actor_gate.load(Ordering::SeqCst) & GATE_DIRECT_MASK) >> GATE_DIRECT_SHIFT
    }

    pub(crate) fn direct_tickets_usize(&self) -> usize {
        self.direct_tickets() as usize
    }

    fn gate_closed(&self) -> bool {
        self.actor_gate.load(Ordering::SeqCst) & GATE_CLOSED != 0
    }

    fn try_reopen(&self) -> bool {
        self.actor_gate
            .compare_exchange(GATE_CLOSED, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn shutdown(&self) {
        let mut state = self.actor_gate.load(Ordering::SeqCst);
        loop {
            let next = state | GATE_SHUTDOWN | GATE_CLOSED;
            if self
                .actor_gate
                .compare_exchange(state, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break;
            }
            state = self.actor_gate.load(Ordering::SeqCst);
        }
        self.fast_drained.notify_one();
        self.sweep.notify_one();
    }
}

pub(crate) struct FastTicket(Arc<FastGate>);

impl Drop for FastTicket {
    fn drop(&mut self) {
        let gate = &self.0;
        let mut state = gate.actor_gate.load(Ordering::SeqCst);
        loop {
            let direct = (state & GATE_DIRECT_MASK) >> GATE_DIRECT_SHIFT;
            debug_assert!(direct > 0, "owner fast ticket count was lost");
            if direct == 0 {
                return;
            }
            let next = if direct == 1 {
                state & !(GATE_DIRECT_MASK | GATE_CLASS_MASK)
            } else {
                state - (1 << GATE_DIRECT_SHIFT)
            };
            if gate
                .actor_gate
                .compare_exchange(state, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                if direct == 1 && state & GATE_CLOSED != 0 {
                    gate.fast_drained.notify_one();
                    gate.sweep.notify_one();
                }
                return;
            }
            state = gate.actor_gate.load(Ordering::SeqCst);
        }
    }
}

struct SlowGuard {
    gate: Arc<FastGate>,
}

impl Drop for SlowGuard {
    fn drop(&mut self) {
        self.gate.leave_slow();
    }
}

struct DirectOwnerQueued<'a> {
    inner: &'a Inner,
    share: Option<u64>,
    bytes: usize,
    counted: bool,
}

impl<'a> DirectOwnerQueued<'a> {
    fn new(inner: &'a Inner, share: u64, bytes: usize) -> Self {
        inner.diagnostics.inner_ref().owner_queue_entered(1, bytes);
        Self {
            inner,
            share: Some(share),
            bytes,
            counted: true,
        }
    }

    fn mark_dispatched(&mut self) {
        if self.counted {
            self.counted = false;
            self.inner
                .diagnostics
                .inner_ref()
                .owner_queue_left(1, self.bytes);
        }
    }

    fn into_owned(mut self, inner: Arc<Inner>) -> OwnerQueued {
        let share = self.share.take().expect("held");
        let counted = self.counted;
        self.counted = false;
        OwnerQueued {
            inner,
            share,
            bytes: self.bytes,
            counted,
        }
    }
}

impl Drop for DirectOwnerQueued<'_> {
    fn drop(&mut self) {
        if self.counted {
            self.inner
                .diagnostics
                .inner_ref()
                .owner_queue_left(1, self.bytes);
        }
        if let Some(share) = self.share.take() {
            self.inner.queue_budget.release(share);
        }
    }
}

struct OwnerQueued {
    inner: Arc<Inner>,
    share: u64,
    bytes: usize,
    counted: bool,
}

impl OwnerQueued {
    fn new(inner: Arc<Inner>, share: u64, bytes: usize) -> Self {
        inner.diagnostics.inner_ref().owner_queue_entered(1, bytes);
        Self {
            inner,
            share,
            bytes,
            counted: true,
        }
    }

    fn mark_dispatched(&mut self) {
        if self.counted {
            self.counted = false;
            self.inner
                .diagnostics
                .inner_ref()
                .owner_queue_left(1, self.bytes);
        }
    }

    fn mark_queued(&mut self) {
        if !self.counted {
            self.counted = true;
            self.inner
                .diagnostics
                .inner_ref()
                .owner_queue_entered(1, self.bytes);
        }
    }
}

impl Drop for OwnerQueued {
    fn drop(&mut self) {
        if self.counted {
            self.inner
                .diagnostics
                .inner_ref()
                .owner_queue_left(1, self.bytes);
        }
        self.inner.queue_budget.release(self.share);
    }
}

/// Decrements [`Inner::waiting`] on every exit path, including cancellation.
struct WaitingGuard<'a> {
    inner: &'a Inner,
    finished: bool,
    admission_recorded: bool,
    direct_accepted: bool,
    entered_at: Instant,
}

impl WaitingGuard<'_> {
    fn admission_fast(&mut self) {
        if !self.admission_recorded {
            self.inner.diagnostics.inner_ref().admission_fast();
            self.admission_recorded = true;
        }
    }

    fn admission_wait(&mut self, nanos: u64) {
        if !self.admission_recorded {
            self.inner.diagnostics.inner_ref().admission_wait(nanos);
            self.admission_recorded = true;
        }
    }
}

impl Drop for WaitingGuard<'_> {
    fn drop(&mut self) {
        self.inner.waiting.fetch_sub(1, Ordering::AcqRel);
        let diag = self.inner.diagnostics.inner_ref();
        diag.finished_active();
        if !self.finished {
            if !self.admission_recorded {
                if self.direct_accepted {
                    diag.admission_fast();
                } else {
                    diag.admission_wait(self.entered_at.elapsed().as_nanos() as u64);
                }
                self.admission_recorded = true;
            }
            diag.cancellation();
            self.inner.gate.sweep.notify_one();
        }
    }
}

/// Persistent shared connections of one [`Factory`].
///
/// Dropping the last handle closes admission and wakes the worker to release
/// idle connections.  [`Owner::shutdown`] waits until the task, sockets and
/// pending callers are released. Caller futures should be polled to completion
/// or dropped promptly; a parked future after an unsent reconnect or NOSCRIPT
/// fallback retains its ordering ticket until polled or dropped.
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
            waiting: config
                .waiting
                .clamp(1, Taken::COMMANDS.min(GATE_COUNT_MAX as usize)),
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
        let queue_budget = OwnerBudget::new(config.waiting, config.shared.queue_bytes);
        let lanes_slot = Arc::new(ArcSwap::from_pointee(Vec::new().into_boxed_slice()));
        let gate = FastGate::new();
        diagnostics
            .inner_ref()
            .watch_owner_gate(Arc::downgrade(&gate));
        let inner = Arc::new(Inner {
            connect: Arc::new(FactoryConnect {
                factory,
                shared: config.shared,
            }),
            config,
            queue_budget,
            diagnostics,
            closed: AtomicBool::new(false),
            connections: AtomicU64::new(0),
            recoveries: AtomicU64::new(0),
            last_recovery_ms: AtomicU64::new(0),
            next_seq: AtomicU64::new(1),
            waiting: AtomicU64::new(0),
            gate,
            lanes: LaneReaders(Arc::clone(&lanes_slot)),
            next_direct_lane: AtomicUsize::new(0),
        });
        tokio::spawn(run(Arc::clone(&inner), incoming, LaneWriter(lanes_slot)));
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
        self.run_call(
            request,
            kind,
            deadline,
            policy,
            None::<fn() -> ScriptFallback>,
        )
        .await
    }

    async fn run_call<F>(
        &self,
        mut request: Request,
        kind: OpKind,
        deadline: Instant,
        policy: RetryPolicy,
        mut script_fallback: Option<F>,
    ) -> Result<Reply, Error>
    where
        F: Fn() -> ScriptFallback,
    {
        let diag = self.inner.diagnostics.inner_ref();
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
        let mut bytes = request.encoded_len();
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
            admission_recorded: false,
            direct_accepted: false,
            entered_at,
        };
        let fast_class = match (kind, policy) {
            (OpKind::Unknown, RetryPolicy::Never) => Some(FastClass::UnknownNever),
            (OpKind::Read, RetryPolicy::Never) => Some(FastClass::ReadNever),
            _ => None,
        };
        let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed);
        let mut queued: Option<OwnerQueued> = None;
        let mut reclaimed_ticket = None;
        let mut pinned_script_shared = None;
        let mut shared_accepted = false;
        let slow = if let Some(class) = fast_class {
            if let Some((ticket, direct_count)) = self.inner.gate.try_fast(class) {
                diag.note_in_flight_peak(direct_count);
                if let Some(shared) = self.pick_direct_lane() {
                    match self.inner.queue_budget.try_admit(bytes) {
                        Ok(Some(share)) => {
                            let mut direct_queued =
                                DirectOwnerQueued::new(&self.inner, share, bytes);
                            let hint =
                                (class == FastClass::ReadNever).then(|| request.min_reply_bytes());
                            if let Err(ticket) =
                                request.attach_fast_ticket(ticket, hint, script_fallback.is_some())
                            {
                                let slow = self.inner.gate.enter_slow();
                                drop(ticket);
                                queued = Some(direct_queued.into_owned(Arc::clone(&self.inner)));
                                slow
                            } else {
                                let direct_result = shared
                                    .run_reclaimable(request, deadline, entered_at, || {
                                        shared_accepted = true;
                                        guard.direct_accepted = true;
                                        direct_queued.mark_dispatched();
                                    })
                                    .await;
                                match direct_result {
                                    Ok((mut reply, returned_at)) => {
                                        drop(direct_queued);
                                        guard.admission_fast();
                                        guard.finished = true;
                                        diag.redis_wait(
                                            returned_at
                                                .saturating_duration_since(entered_at)
                                                .as_nanos()
                                                as u64,
                                        );
                                        reply.track_owner(Arc::clone(diag));
                                        return Ok(reply);
                                    }
                                    Err(ReclaimError::Recoverable(mut recovered)) => {
                                        guard.direct_accepted = false;
                                        // Close admission before releasing the ticket returned by
                                        // Shared; keep it attached until the original seq enters
                                        // the actor queue so barriers cannot overtake this call.
                                        let slow = self.inner.gate.enter_slow();
                                        reclaimed_ticket = recovered.take_fast_ticket();
                                        request = recovered;
                                        queued =
                                            Some(direct_queued.into_owned(Arc::clone(&self.inner)));
                                        slow
                                    }
                                    Err(ReclaimError::Noscript(error, ticket)) => {
                                        let Some(make_eval) = script_fallback.take() else {
                                            drop(ticket);
                                            drop(direct_queued);
                                            if shared.is_lost() {
                                                self.inner.gate.sweep.notify_one();
                                            }
                                            guard.finished = true;
                                            diag.note_admission_error(&error);
                                            guard.admission_fast();
                                            diag.redis_wait(
                                                Instant::now()
                                                    .saturating_duration_since(entered_at)
                                                    .as_nanos()
                                                    as u64,
                                            );
                                            diag.note_result(&Err(error.clone()));
                                            return Err(error);
                                        };
                                        let mut eval = make_eval().request();
                                        let eval_bytes = eval.encoded_len();
                                        let invalid = if eval.place() > Place::Shared {
                                            Some(Error::unsent(
                                                Kind::Refused(
                                                    "the command needs a connection of its own",
                                                ),
                                                Stage::Check,
                                            ))
                                        } else if eval_bytes == 0
                                            || eval_bytes > self.inner.config.shared.queue_bytes
                                        {
                                            Some(Error::unsent(Kind::TooLarge, Stage::Check))
                                        } else if deadline <= Instant::now() {
                                            Some(Error::unsent(Kind::TimedOut, Stage::Queue))
                                        } else {
                                            None
                                        };
                                        if let Some(error) = invalid {
                                            drop(ticket);
                                            drop(direct_queued);
                                            guard.admission_fast();
                                            guard.finished = true;
                                            diag.note_admission_error(&error);
                                            diag.redis_wait(
                                                Instant::now()
                                                    .saturating_duration_since(entered_at)
                                                    .as_nanos()
                                                    as u64,
                                            );
                                            diag.note_result(&Err(error.clone()));
                                            return Err(error);
                                        }

                                        guard.admission_fast();
                                        let slow = self.inner.gate.enter_slow();
                                        reclaimed_ticket = ticket;
                                        request = eval;
                                        bytes = eval_bytes;
                                        pinned_script_shared = Some(shared.clone());
                                        queued =
                                            Some(direct_queued.into_owned(Arc::clone(&self.inner)));
                                        slow
                                    }
                                    Err(ReclaimError::Final(error)) => {
                                        drop(direct_queued);
                                        if shared.is_lost() {
                                            self.inner.gate.sweep.notify_one();
                                        }
                                        guard.finished = true;
                                        diag.note_admission_error(&error);
                                        if !shared_accepted && error.sent() == Sent::No {
                                            guard.admission_wait(
                                                entered_at.elapsed().as_nanos() as u64
                                            );
                                        } else {
                                            guard.admission_fast();
                                            diag.redis_wait(
                                                Instant::now()
                                                    .saturating_duration_since(entered_at)
                                                    .as_nanos()
                                                    as u64,
                                            );
                                        }
                                        diag.note_result(&Err(error.clone()));
                                        return Err(error);
                                    }
                                }
                            }
                        }
                        Ok(None) => {
                            let slow = self.inner.gate.enter_slow();
                            drop(ticket);
                            slow
                        }
                        Err(error) => {
                            let _slow = self.inner.gate.enter_slow();
                            drop(ticket);
                            guard.finished = true;
                            diag.note_admission_error(&error);
                            guard.admission_wait(entered_at.elapsed().as_nanos() as u64);
                            return Err(error);
                        }
                    }
                } else {
                    let slow = self.inner.gate.enter_slow();
                    drop(ticket);
                    slow
                }
            } else {
                self.inner.gate.enter_slow()
            }
        } else {
            self.inner.gate.enter_slow()
        };

        let queued = match queued {
            Some(queued) => queued,
            None => match self.inner.queue_budget.admit(bytes, deadline).await {
                Ok(share) => OwnerQueued::new(Arc::clone(&self.inner), share, bytes),
                Err(error) => {
                    guard.finished = true;
                    diag.note_admission_error(&error);
                    guard.admission_wait(entered_at.elapsed().as_nanos() as u64);
                    return Err(error);
                }
            },
        };
        let (reply, answer) = oneshot::channel();
        let call = Call {
            seq,
            kind,
            request,
            bytes,
            script_fallback: script_fallback.take().map(|make| make()),
            pinned_script_shared,
            deadline,
            policy,
            attempts: 0,
            reply,
            reclaimed_ticket,
            _queued: queued,
            _slow: slow,
        };
        let published = if let Some(slot) = self.mail.reserve().await {
            slot.send(Mail::Call(call));
            true
        } else {
            false
        };
        guard.admission_wait(entered_at.elapsed().as_nanos() as u64);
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

    fn pick_direct_lane(&self) -> Option<Shared> {
        let lanes = self.inner.lanes.load();
        match lanes.as_ref().as_ref() {
            [] => None,
            [only] => (!only.is_lost()).then(|| only.clone()),
            lanes => {
                let start =
                    self.inner.next_direct_lane.fetch_add(1, Ordering::Relaxed) % lanes.len();
                for offset in 0..lanes.len() {
                    let index = (start + offset) % lanes.len();
                    if let Some(shared) = lanes.get(index).filter(|shared| !shared.is_lost()) {
                        return Some(shared.clone());
                    }
                }
                None
            }
        }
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
            Some(|| ScriptFallback::new(script.source, keys, arguments)),
        )
        .await
    }

    /// Run a [`PreparedScript`] without recomputing its SHA-1 on every call.
    pub async fn prepared_script<K: AsRef<[u8]>, A: AsRef<[u8]>>(
        &self,
        script: &PreparedScript,
        keys: &[K],
        arguments: &[A],
        deadline: Instant,
    ) -> Result<Reply, Error> {
        self.prepared_script_with(script, keys, arguments, deadline, RetryPolicy::Never)
            .await
    }

    /// Run a [`PreparedScript`] under `policy` without recomputing its SHA-1.
    /// A safe-read policy may repeat the script after a disconnect, so use it
    /// only when repeating the script cannot produce an unintended side effect.
    pub async fn prepared_script_with<K: AsRef<[u8]>, A: AsRef<[u8]>>(
        &self,
        script: &PreparedScript,
        keys: &[K],
        arguments: &[A],
        deadline: Instant,
        policy: RetryPolicy,
    ) -> Result<Reply, Error> {
        let request = |command, body| {
            Request::new(command)
                .arg(body)
                .number(keys.len() as i64)
                .args(keys)
                .args(arguments)
        };
        self.run_call(
            request("EVALSHA", script.hash()),
            OpKind::Unknown,
            deadline,
            policy,
            Some(|| ScriptFallback::new(script.source(), keys, arguments)),
        )
        .await
    }

    /// Stop admission, drop the sockets and release pending callers.
    pub async fn shutdown(&self, deadline: Instant) -> Result<(), Error> {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.gate.shutdown();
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
    lanes_writer: LaneWriter,
    lanes: Vec<Lane>,
    retired: Vec<Shared>,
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

async fn run(inner: Arc<Inner>, incoming: crate::inbox::Inbox<Mail>, lanes_writer: LaneWriter) {
    let lanes = (0..inner.config.lanes)
        .map(|_| Lane::new(inner.config.backoff))
        .collect();
    let mut work = Work {
        inner,
        incoming,
        lanes_writer,
        lanes,
        retired: Vec::new(),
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
        let inner = Arc::clone(&self.inner);
        loop {
            self.expire_queued();
            self.retire_lost();
            if self.shutting.is_some() || self.inner.closed.load(Ordering::Acquire) {
                if self.shutting.is_none() {
                    self.inner.closed.store(true, Ordering::Release);
                }
                self.inner.gate.shutdown();
                self.lanes_writer.clear();
                self.finish_shutdown().await;
                return;
            }
            self.reopen_gate_if_idle();
            self.start_connects();
            self.dispatch();
            let wake = self.next_wake();
            let fast_drained = inner.gate.fast_drained.notified();
            tokio::pin!(fast_drained);
            fast_drained.as_mut().enable();
            // Register before this recheck so a final ticket drop cannot be
            // lost between observing the count and awaiting the notification.
            let wait_for_fast = inner.gate.gate_closed() && inner.gate.direct_tickets() > 0;
            tokio::select! {
                mail = self.incoming.recv() => match mail {
                    Some(Mail::Call(call)) => self.admit(call),
                    Some(Mail::Shutdown { reply }) => {
                        self.inner.closed.store(true, Ordering::Release);
                        self.inner.gate.shutdown();
                        self.lanes_writer.clear();
                        self.inner.queue_budget.close();
                        self.generation = self.generation.wrapping_add(1);
                        self.shutting = Some(reply);
                    }
                    None => {
                        self.inner.closed.store(true, Ordering::Release);
                        self.inner.gate.shutdown();
                        self.lanes_writer.clear();
                        self.inner.queue_budget.close();
                        self.generation = self.generation.wrapping_add(1);
                    }
                },
                () = inner.gate.sweep.notified() => {}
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
                () = &mut fast_drained, if wait_for_fast => {}
                () = sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() => {}
            }
        }
    }

    fn sync_diagnostics(&self) {
        let diag = self.inner.diagnostics.inner();
        diag.set_batches(self.inflight.len());
        diag.note_in_flight_peak(
            self.inflight
                .len()
                .saturating_add(self.inner.gate.direct_tickets_usize()),
        );
    }

    fn reopen_gate_if_idle(&self) {
        if self.queued.is_empty() && self.inflight.is_empty() && self.lanes.iter().any(Lane::live) {
            let _ = self.inner.gate.try_reopen();
        }
    }

    fn publish_lanes(&self) {
        let lanes: Vec<Shared> = self
            .lanes
            .iter()
            .filter_map(|lane| lane.shared.as_ref())
            .filter(|shared| !shared.is_lost())
            .cloned()
            .collect();
        self.lanes_writer.publish(lanes);
    }

    fn admit(&mut self, mut call: Call) {
        if call.gone() {
            return;
        }
        if call.expired(Instant::now()) {
            call.finish(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
            return;
        }
        let ticket = call.reclaimed_ticket.take();
        self.insert_ordered(call);
        drop(ticket);
        self.sync_diagnostics();
    }

    fn insert_ordered(&mut self, mut call: Call) {
        call._queued.mark_queued();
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
        let len = self.queued.len();
        for _ in 0..len {
            let Some(call) = self.queued.pop_front() else {
                break;
            };
            if call.gone() {
                continue;
            }
            if call.expired(now) {
                call.finish(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
            } else {
                self.queued.push_back(call);
            }
        }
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
                self.publish_lanes();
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
            let (_, direct_class, direct_tickets) = self.inner.gate.direct_state();
            match front.kind {
                OpKind::Read => {
                    if self.explicit_barriers_inflight > 0
                        || self.unknown_non_safe_inflight > 0
                        || (direct_tickets > 0 && direct_class != Some(FastClass::ReadNever))
                    {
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
                            call._queued.mark_dispatched();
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
                        call._queued.mark_dispatched();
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
                        call._queued.mark_dispatched();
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
                        for (call, _) in &mut reserved {
                            call._queued.mark_dispatched();
                        }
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
                        || direct_tickets > 0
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
                    call._queued.mark_dispatched();
                    self.inflight.spawn(async move {
                        let outcome = run_single_cancellable(shared, request, call, None).await;
                        (tag, vec![outcome])
                    });
                }
                OpKind::Unknown => {
                    let is_safe_read = front.policy == RetryPolicy::SafeRead;
                    if is_safe_read {
                        if self.explicit_barriers_inflight > 0
                            || self.unknown_non_safe_inflight > 0
                            || (direct_tickets > 0 && direct_class != Some(FastClass::ReadNever))
                        {
                            break;
                        }
                    } else if self.read_batches_inflight > 0
                        || self.explicit_barriers_inflight > 0
                        || self.safe_reads_inflight > 0
                        || (direct_tickets > 0 && direct_class != Some(FastClass::UnknownNever))
                    {
                        break;
                    }
                    let Some(mut call) = self.queued.pop_front() else {
                        break;
                    };
                    let lane = if call.pinned_script_shared.is_some() {
                        None
                    } else if let Some(lane) = self.pick_lane() {
                        Some(lane)
                    } else {
                        self.queued.push_front(call);
                        break;
                    };
                    let Some(request) = call.request.duplicate() else {
                        call.finish(Err(Error::unsent(Kind::Closed, Stage::Check)));
                        continue;
                    };
                    let shared = call.pinned_script_shared.take().unwrap_or_else(|| {
                        self.lanes[lane.expect("unpinned call has a selected lane")]
                            .shared
                            .clone()
                            .expect("a live lane has a connection")
                    });
                    if is_safe_read {
                        self.safe_reads_inflight += 1;
                    } else {
                        self.unknown_non_safe_inflight += 1;
                    }
                    let tag = BatchTag {
                        lane: lane.unwrap_or(usize::MAX),
                        kind: InflightKind::Unknown,
                        has_safe_read: is_safe_read,
                    };
                    call._queued.mark_dispatched();
                    self.inflight.spawn(async move {
                        let outcome = run_unknown_cancellable(shared, request, call).await;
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
        self.retired.retain(|shared| !shared.is_ended());
        let mut changed = false;
        for lane in &mut self.lanes {
            if lane.shared.as_ref().is_some_and(Shared::is_lost) {
                if let Some(shared) = lane.shared.take()
                    && !shared.is_ended()
                {
                    self.retired.push(shared);
                }
                changed = true;
                if lane.lost_at.is_none() {
                    lane.lost_at = Some(Instant::now());
                }
            }
        }
        if changed {
            self.publish_lanes();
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
        self.inner.gate.shutdown();
        self.lanes_writer.clear();
        self.inner.queue_budget.close();
        let drain_deadline = Instant::now() + Duration::from_secs(1);
        let mut draining = Vec::with_capacity(self.lanes.len() + self.retired.len());
        for lane in &mut self.lanes {
            if let Some(shared) = lane.shared.take() {
                draining.push(shared);
            }
        }
        draining.append(&mut self.retired);
        for shared in draining {
            let _ = shared.drain(drain_deadline).await;
        }
        loop {
            let drained = self.inner.gate.fast_drained.notified();
            tokio::pin!(drained);
            drained.as_mut().enable();
            if self.inner.gate.direct_tickets() == 0 {
                break;
            }
            if tokio::time::timeout_at(drain_deadline, drained)
                .await
                .is_err()
            {
                break;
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

impl Drop for Work {
    fn drop(&mut self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.gate.shutdown();
        self.lanes_writer.clear();
        self.inner.queue_budget.close();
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

async fn run_unknown_cancellable(shared: Shared, request: Request, mut call: Call) -> CallOutcome {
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
            if let Some(fb) = call.script_fallback.as_ref() {
                let second = shared.run(fb.request(), call.deadline);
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
                                raw,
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
                                raw,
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
