//! Connection turnover while a public listener is full (task row M6-C193).
//!
//! A listener permit is held for a whole keep-alive connection
//! ([`crate::ListenerCapacity`]).  Without turnover, a client that holds every
//! permit with busy keep-alive connections keeps them for as long as it keeps
//! sending, and every client that connects later is refused
//! `503 CONNECTION_LIMIT` for the whole flood.  The listener cannot tell users
//! apart when it takes a permit (that happens at accept, before TLS and before
//! any bearer token is read), so fairness here is by turnover, not identity.
//!
//! **Pressure.** A listener is *under pressure* while a connection has
//! arrived with every permit held within the last [`PRESSURE_WINDOW`], that
//! is, it was refused for capacity or had to wait for a permit.  A pressure
//! episode begins with the first such arrival after at least one quiet window.
//!
//! **Turnover.** Under pressure, a served connection that has lived at least
//! its own age budget -- drawn once per connection, uniformly between 50% and
//! 100% of [`ListenerTurnover::max_age`] -- or served at least
//! [`ListenerTurnover::max_requests`] requests, *since the episode began* is
//! closed after its current response.  The per-connection draw keeps permits
//! freeing continuously: with one fixed age, every replacement started at the
//! same burst instant and the bursts repeated every `max_age` for the whole
//! flood (hosted runs 36281427390 / 36281441437, before the jitter).  It is
//! closed HTTP/1.1 by `Connection: close` on that
//! response, HTTP/2 by a graceful GOAWAY that lets in-flight streams finish.
//! A `101 Switching Protocols` response never carries the close, and nothing
//! is ever cut mid-response.  Outside pressure nothing changes.
//!
//! **Work.** Turnover is decided when a request is answered, so it does not
//! reach a connection on which nothing is answered any more.  Under pressure
//! a connection without work for [`ListenerTurnover::max_age`] is closed too.
//! Work is a request that is being answered, an answer that waits for its own
//! source, such as an event stream, or an answer of which the client takes at
//! least [`WORK_BYTES`] in that time.  Such a connection is asked to finish
//! first and closed half a second later, even if an answer is still untaken.
//!
//! **Hand-off.** A freed permit must reach a client that was waiting, not the
//! recycled client's own immediate reconnect, which is usually already in the
//! listen backlog when the permit frees.  So on a listener with turnover, a
//! connection accepted over the limit first waits up to [`HANDOFF_WAIT`],
//! before any TLS work, in the permit semaphore's FIFO queue, holding the
//! refusal-margin slot it was accepted with.  If a permit frees in that time
//! it is served; otherwise it is refused `503 CONNECTION_LIMIT` exactly as
//! before (M6-C153).  Waiting clients get permits in arrival order, in
//! proportion to how many connections each has waiting.  Because each margin
//! slot now refuses at most about twice a second, a flood that does not back
//! off is slowed: arrivals beyond about `2 x refusal_margin` per second wait
//! in the kernel backlog, and beyond the backlog can see a connect timeout
//! instead of a `503`.  A separate hand-off queue with an instant `503` when
//! full was tried and rejected (coordinator decision under the owner's
//! delegation, 2026-09-27): the flood kept the queue full, refusals returned
//! to about 560 -- 1,330/s and a late client went unserved (hosted runs
//! 36283563574, 36284228822).  Measured before the hand-off existed (M6-C193 test at small
//! scale): 80 recycled permits in 20 s all went back to flood workers, and a
//! client connecting every 20 ms was refused 855 times out of 855.
//!
//! Every value here is a count, a flag or a duration: no address, identifier
//! or payload is retained.

use std::{
    pin::Pin,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use bytes::Buf;
use hyper::body::{Body, Frame, SizeHint};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use mesh_transport::RecordSocketDiagnostics;
pub use mesh_transport::{
    DEFAULT_TURNOVER_MAX_AGE, DEFAULT_TURNOVER_MAX_REQUESTS, HANDOFF_WAIT, ListenerTurnover,
    MAX_TURNOVER_MAX_AGE, MAX_TURNOVER_MAX_REQUESTS, MIN_TURNOVER_MAX_AGE, PRESSURE_WINDOW,
};

/// A process-wide, payload-free view of one named listener's pressure and
/// turnover, for the relay's `/metrics` (task row M6-C193).  Listeners that
/// share a name in one process (test fixtures) are summed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListenerFairnessSnapshot {
    /// The listener's fixed name (`consumer`, `device`, `unnamed`).
    pub listener: &'static str,
    /// Whether a connection arrived with every permit held within the last
    /// [`PRESSURE_WINDOW`].
    pub under_pressure: bool,
    /// Pressure episodes begun.
    pub pressure_episodes: u64,
    /// Connections answered `503 CONNECTION_LIMIT` (M6-C153).
    pub capacity_refusals: u64,
    /// Connections accepted over the limit that were served with a permit
    /// freed within [`HANDOFF_WAIT`].
    pub handoffs: u64,
    /// Served connections closed for turnover while under pressure.
    pub recycled: u64,
    /// Connections closed for a new one before a request on them had shown
    /// who it is from.
    pub made_room: u64,
    /// Connections closed with an answer that the client had stopped taking.
    pub untaken_answers: u64,
}

/// The process-wide per-name counters behind [`listener_fairness`].
#[derive(Debug, Default)]
struct NamedCounters {
    last_full_ms: AtomicU64,
    pressure_episodes: AtomicU64,
    capacity_refusals: AtomicU64,
    handoffs: AtomicU64,
    recycled: AtomicU64,
    made_room: AtomicU64,
    untaken_answers: AtomicU64,
}

static PROCESS_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// One entry per listener name, created on first use and never removed.  The
/// registry is append-only, so reading it never waits for a registration.
static NAMED: crate::log_limit::StaticKeyRegistry<Arc<NamedCounters>> =
    crate::log_limit::StaticKeyRegistry::new();

fn named(listener: &'static str) -> Arc<NamedCounters> {
    NAMED.get_or_insert_with(listener, Arc::default).clone()
}

/// Milliseconds since the process epoch, plus one, so zero can mean "never".
fn now_mark() -> u64 {
    u64::try_from(PROCESS_EPOCH.elapsed().as_millis())
        .unwrap_or(u64::MAX - 1)
        .saturating_add(1)
}

fn window_ms() -> u64 {
    u64::try_from(PRESSURE_WINDOW.as_millis()).unwrap_or(u64::MAX)
}

/// Every named listener's pressure and turnover counters in this process, in
/// name order.
pub fn listener_fairness() -> Vec<ListenerFairnessSnapshot> {
    let now = now_mark();
    let mut snapshots: Vec<ListenerFairnessSnapshot> = NAMED
        .iter()
        .map(|(listener, counters)| {
            let last = counters.last_full_ms.load(Ordering::Acquire);
            ListenerFairnessSnapshot {
                listener,
                under_pressure: last != 0 && now.saturating_sub(last) <= window_ms(),
                pressure_episodes: counters.pressure_episodes.load(Ordering::Acquire),
                capacity_refusals: counters.capacity_refusals.load(Ordering::Acquire),
                handoffs: counters.handoffs.load(Ordering::Acquire),
                recycled: counters.recycled.load(Ordering::Acquire),
                made_room: counters.made_room.load(Ordering::Acquire),
                untaken_answers: counters.untaken_answers.load(Ordering::Acquire),
            }
        })
        .collect();
    snapshots.sort_unstable_by_key(|snapshot| snapshot.listener);
    snapshots
}

/// One listener instance's pressure state.  Only the accept loop writes it.
#[derive(Debug)]
pub(crate) struct ListenerPressure {
    last_full_ms: AtomicU64,
    episode_start_ms: AtomicU64,
    episode: AtomicU64,
    /// Since when no connection has got a place, or zero.
    starved_ms: AtomicU64,
    /// Sent when an episode begins. Connections wait for it, so on a listener
    /// with room none of them has a timer for this.
    begins: watch::Sender<()>,
    named: Arc<NamedCounters>,
    diagnostics: Option<crate::AcceptedSocketDiagnostics>,
}

impl ListenerPressure {
    pub(crate) fn new(
        listener: &'static str,
        diagnostics: Option<crate::AcceptedSocketDiagnostics>,
    ) -> Arc<Self> {
        Arc::new(Self {
            last_full_ms: AtomicU64::new(0),
            episode_start_ms: AtomicU64::new(0),
            episode: AtomicU64::new(0),
            starved_ms: AtomicU64::new(0),
            begins: watch::Sender::new(()),
            named: named(listener),
            diagnostics,
        })
    }

    /// Record one connection accepted while every permit was held, starting
    /// a new episode if the previous one is older than [`PRESSURE_WINDOW`].
    /// Only the accept loop calls it.
    pub(crate) fn record_full(&self) {
        let now = now_mark();
        let last = self.last_full_ms.load(Ordering::Acquire);
        let begins = last == 0 || now.saturating_sub(last) > window_ms();
        if begins {
            self.episode_start_ms.store(now, Ordering::Release);
            self.episode.fetch_add(1, Ordering::AcqRel);
            self.named.pressure_episodes.fetch_add(1, Ordering::AcqRel);
        }
        if self.starved_ms.load(Ordering::Acquire) == 0 {
            self.starved_ms.store(now, Ordering::Release);
        }
        self.last_full_ms.store(now, Ordering::Release);
        self.named.last_full_ms.store(now, Ordering::Release);
        if begins {
            self.begins.send_replace(());
        }
    }

    /// A new connection got a place.
    pub(crate) fn gave_place(&self) {
        self.starved_ms.store(0, Ordering::Release);
    }

    /// For how long, in milliseconds, none has got one although some wanted it.
    fn starved_for(&self, now: u64) -> u64 {
        match self.starved_ms.load(Ordering::Acquire) {
            0 => 0,
            since => now.saturating_sub(since),
        }
    }

    /// Count one `503 CONNECTION_LIMIT` refusal.
    pub(crate) fn record_refusal(&self) {
        self.named.capacity_refusals.fetch_add(1, Ordering::AcqRel);
    }

    /// Count one over-limit connection served with a handed-off permit.
    pub(crate) fn record_handoff(&self) {
        self.gave_place();
        self.named.handoffs.fetch_add(1, Ordering::AcqRel);
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.record_fairness_handoff();
        }
    }

    /// Count one connection that gave its place to a new one.
    pub(crate) fn record_made_room(&self) {
        self.named.made_room.fetch_add(1, Ordering::AcqRel);
    }

    /// The current episode and its start, or `None` when not under pressure.
    fn current(&self, now: u64) -> Option<(u64, u64)> {
        let last = self.last_full_ms.load(Ordering::Acquire);
        if last == 0 || now.saturating_sub(last) > window_ms() {
            return None;
        }
        Some((
            self.episode.load(Ordering::Acquire),
            self.episode_start_ms.load(Ordering::Acquire),
        ))
    }

    fn record_recycle(&self) {
        self.named.recycled.fetch_add(1, Ordering::AcqRel);
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.record_fairness_recycle();
        }
    }
}

/// A per-connection age budget, uniform in `[max_age / 2, max_age]` at
/// millisecond resolution, from `random`.
pub(crate) fn jittered_age(max_age: Duration, random: u64) -> Duration {
    let max_ms = u64::try_from(max_age.as_millis()).unwrap_or(u64::MAX);
    let half = max_ms / 2;
    let spread = max_ms - half;
    Duration::from_millis(half + random % spread.saturating_add(1))
}

/// A random `u64` from the standard library's per-instance random hasher
/// keys; enough to spread turnover, not for anything secret.
fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::hash::RandomState::new().build_hasher();
    hasher.write_u64(now_mark());
    hasher.finish()
}

/// Bits of the packed episode mark that hold the request baseline.
const BASELINE_BITS: u32 = 36;
const BASELINE_MASK: u64 = (1 << BASELINE_BITS) - 1;

/// Pack the episode this connection last answered in with the number of
/// requests it had dispatched before that episode's first response.  The two
/// must be read and replaced together, so they share one atomic word: the
/// episode keeps its low 28 bits (it is only ever compared for equality, and
/// episodes start at least [`PRESSURE_WINDOW`] apart) and the baseline
/// saturates at 2^36 - 1 requests.
fn pack_episode_mark(episode: u64, requests_before_episode: u64) -> u64 {
    (episode << BASELINE_BITS) | requests_before_episode.min(BASELINE_MASK)
}

/// How much of its answers a client has to take for it to count as work.  A
/// link that carries less than this in ten seconds is slower than any phone's.
const WORK_BYTES: u64 = 16 * 1024;

/// How long a connection that was asked to finish may take when it has no work.
const TIME_TO_FINISH: Duration = Duration::from_millis(500);

/// The open answer of a caller that has shown who it is may stay untaken until
/// for this many times [`ListenerTurnover::max_age`] nobody else has given way
/// either.
const KNOWN_ANSWER_AGES: u32 = 3;

/// One served connection's turnover state.
#[derive(Debug)]
pub(crate) struct ConnectionTurnover {
    policy: ListenerTurnover,
    /// This connection's age budget: uniform in `[max_age / 2, max_age]`.
    age_budget: Duration,
    pressure: Arc<ListenerPressure>,
    started_ms: u64,
    /// Requests dispatched on this connection.
    requests: AtomicU64,
    /// `(episode, requests_before_episode)`; see [`pack_episode_mark`].
    episode_mark: AtomicU64,
    /// Set by the one response that recycles this connection.
    recycled: AtomicBool,
    /// Requests being answered, and answers that wait for their source.
    working: AtomicU32,
    /// Answers whose end the client has not taken yet.
    answers: AtomicU32,
    /// Who is behind the connection, where the listener asks.
    standing: Option<crate::ConnectionStanding>,
    /// When there was last any work.
    worked_ms: AtomicU64,
    /// What the client took since then.
    taken: AtomicU64,
    /// Cancelled once an HTTP/2 connection is to send GOAWAY.
    pub(crate) goaway: CancellationToken,
}

impl ConnectionTurnover {
    pub(crate) fn new(
        policy: ListenerTurnover,
        pressure: Arc<ListenerPressure>,
        standing: Option<crate::ConnectionStanding>,
    ) -> Arc<Self> {
        Arc::new(Self {
            policy,
            age_budget: jittered_age(policy.max_age, random_u64()),
            pressure,
            started_ms: now_mark(),
            requests: AtomicU64::new(0),
            episode_mark: AtomicU64::new(pack_episode_mark(0, 0)),
            recycled: AtomicBool::new(false),
            working: AtomicU32::new(0),
            answers: AtomicU32::new(0),
            standing,
            worked_ms: AtomicU64::new(now_mark()),
            taken: AtomicU64::new(0),
            goaway: CancellationToken::new(),
        })
    }

    /// Count one dispatched request.
    pub(crate) fn on_request(&self) {
        self.requests.fetch_add(1, Ordering::AcqRel);
    }

    /// Something is being worked on until the guard is dropped.
    pub(crate) fn work(self: &Arc<Self>) -> Work {
        self.working.fetch_add(1, Ordering::AcqRel);
        Work(self.clone())
    }

    fn worked(&self) {
        self.taken.store(0, Ordering::Release);
        self.worked_ms.store(now_mark(), Ordering::Release);
    }

    fn client_took(&self, bytes: u64) {
        if self.taken.fetch_add(bytes, Ordering::AcqRel) + bytes >= WORK_BYTES {
            self.worked();
        }
    }

    /// How much longer this connection may be without work, at least.
    fn idle_left(&self) -> Duration {
        if self.working.load(Ordering::Acquire) > 0 {
            return self.policy.max_age;
        }
        let now = now_mark();
        let idle = now.saturating_sub(self.worked_ms.load(Ordering::Acquire));
        let known = self.standing.as_ref();
        let (limit, since) = if self.answers.load(Ordering::Acquire) > 0
            && known.is_some_and(crate::ConnectionStanding::is_known)
        {
            (
                self.policy.max_age * KNOWN_ANSWER_AGES,
                idle.min(self.pressure.starved_for(now)),
            )
        } else {
            (self.policy.max_age, idle)
        };
        limit.saturating_sub(Duration::from_millis(since))
    }

    /// Resolves when the listener is full and this connection was without work
    /// for too long. Until the listener is full it only waits to be told so.
    pub(crate) async fn idle_under_pressure(&self) {
        let mut begins = self.pressure.begins.subscribe();
        loop {
            begins.borrow_and_update();
            if self.pressure.current(now_mark()).is_none() {
                // The sender is as old as `self`, so it is never gone.
                let _ = begins.changed().await;
                continue;
            }
            let left = self.idle_left();
            if left.is_zero() {
                return;
            }
            tokio::time::sleep(left).await;
        }
    }

    /// Resolves when a connection that was asked to finish still is without
    /// work a moment later, and the listener still is full. A request that
    /// crossed the question is work.
    pub(crate) async fn still_idle(&self) {
        tokio::time::sleep(TIME_TO_FINISH).await;
        self.idle_under_pressure().await;
        if self.answers.load(Ordering::Acquire) > 0 {
            let counted = &self.pressure.named.untaken_answers;
            counted.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// The connection is closed for want of work.
    pub(crate) fn closes_idle(&self) {
        if !self.recycled.swap(true, Ordering::AcqRel) {
            self.pressure.record_recycle();
        }
    }

    /// Whether this connection is to close after the response now being
    /// returned.  True at most once per connection.
    pub(crate) fn recycle_now(&self) -> bool {
        let now = now_mark();
        let Some((episode, episode_start)) = self.pressure.current(now) else {
            return false;
        };
        if self.recycled.load(Ordering::Acquire) {
            return false;
        }
        let episode = episode & (u64::MAX >> BASELINE_BITS);
        // The first response this connection returns in this episode fixes
        // the baseline: the request being answered is the first counted in
        // it.  Concurrent responses race for that with a compare-and-swap, so
        // exactly one baseline is recorded per episode.
        let mut mark = self.episode_mark.load(Ordering::Acquire);
        while mark >> BASELINE_BITS != episode {
            let baseline = self.requests.load(Ordering::Acquire).saturating_sub(1);
            let entered = pack_episode_mark(episode, baseline);
            match self.episode_mark.compare_exchange(
                mark,
                entered,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => mark = entered,
                Err(current) => mark = current,
            }
        }
        let from = self.started_ms.max(episode_start);
        let age = Duration::from_millis(now.saturating_sub(from));
        let served = self
            .requests
            .load(Ordering::Acquire)
            .saturating_sub(mark & BASELINE_MASK);
        if age < self.age_budget && served < self.policy.max_requests {
            return false;
        }
        if self.recycled.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.pressure.record_recycle();
        true
    }
}

/// Holds [`ConnectionTurnover::work`].
pub(crate) struct Work(Arc<ConnectionTurnover>);

impl Drop for Work {
    fn drop(&mut self) {
        self.0.worked();
        self.0.working.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A response body that tells whether the client or its own source is slow.
///
/// Hyper asks for the next frame only when the client has room for it, so a
/// body that was asked and has nothing waits for its source, and one that is
/// not asked waits for the client.
pub struct WatchedBody<B> {
    body: B,
    turnover: Option<Arc<ConnectionTurnover>>,
    /// Asked, and waiting for the source.
    waits: Option<Work>,
    /// The last frame's size, taken once the next one is asked for.
    handed: u64,
}

impl<B> WatchedBody<B> {
    pub(crate) fn new(body: B, turnover: Option<Arc<ConnectionTurnover>>) -> Self {
        if let Some(turnover) = &turnover {
            turnover.answers.fetch_add(1, Ordering::AcqRel);
        }
        Self {
            body,
            turnover,
            waits: None,
            handed: 0,
        }
    }
}

impl<B> Drop for WatchedBody<B> {
    fn drop(&mut self) {
        if let Some(turnover) = &self.turnover {
            turnover.answers.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl<B: Body + Unpin> Body for WatchedBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        let Some(turnover) = &this.turnover else {
            return Pin::new(&mut this.body).poll_frame(context);
        };
        if this.handed > 0 {
            turnover.client_took(std::mem::take(&mut this.handed));
        }
        let polled = Pin::new(&mut this.body).poll_frame(context);
        if polled.is_pending() && this.waits.is_none() {
            this.waits = Some(turnover.work());
        }
        let frame = ready!(polled);
        this.waits = None;
        if let Some(Ok(frame)) = &frame
            && let Some(data) = frame.data_ref()
        {
            this.handed = data.remaining() as u64;
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_recycles_without_pressure_and_request_budget_recycles_under_it() {
        let pressure = ListenerPressure::new("fairness-unit", None);
        let turnover = ConnectionTurnover::new(
            ListenerTurnover {
                max_age: Duration::from_secs(3_600),
                max_requests: 3,
            },
            pressure.clone(),
            None,
        );
        for _ in 0..10 {
            turnover.on_request();
            assert!(!turnover.recycle_now(), "recycled without pressure");
        }
        pressure.record_full();
        // Requests before the episode do not count against its budget.
        turnover.on_request();
        assert!(!turnover.recycle_now());
        turnover.on_request();
        assert!(!turnover.recycle_now());
        turnover.on_request();
        assert!(turnover.recycle_now(), "the third request in the episode");
        turnover.on_request();
        assert!(!turnover.recycle_now(), "recycled twice");
    }

    /// M6-C193 review (B2): each connection's age budget is drawn uniformly
    /// in `[max_age / 2, max_age]`, so budgets differ between connections.
    #[test]
    fn age_budgets_are_jittered_between_half_and_full_max_age() {
        let max_age = Duration::from_secs(10);
        assert_eq!(jittered_age(max_age, 0), Duration::from_secs(5));
        assert_eq!(jittered_age(max_age, 5_000), Duration::from_secs(10));
        let budgets: Vec<Duration> = (0..200)
            .map(|_| jittered_age(max_age, random_u64()))
            .collect();
        assert!(
            budgets
                .iter()
                .all(|b| (Duration::from_secs(5)..=max_age).contains(b))
        );
        let low = budgets
            .iter()
            .filter(|b| **b < Duration::from_millis(7_500))
            .count();
        assert!(
            (40..=160).contains(&low),
            "not spread: {low} of 200 below the midpoint"
        );
    }
}
