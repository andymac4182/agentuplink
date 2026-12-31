//! Verified physical lanes to the Redis authority.
//!
//! The catalog keeps a plain redis-rs `MultiplexedConnection` per lane and
//! never hides a transport failure behind a generic reconnecting pool.  The
//! command that observes the failure returns it, so authorization, ownership
//! and recovery callers keep their fail-closed and unknown-outcome semantics;
//! nothing is replayed.  A lane re-establishes its connection only when a
//! *later* command needs it, and only after repeating the bounded PING/INFO
//! identity check used at startup.
//!
//! **Reconnect budget (M6-C74).**  That reconnect has the full
//! `REDIS_CONNECT_TIMEOUT` for DNS, TCP, TLS and `AUTH` -- a cold lookup on a
//! fresh machine alone can exceed the two-second command deadline -- so it
//! runs as one single-flight task per lane, started for the command that found
//! the lane without a connection, and the lane's bookkeeping never waits for
//! it to connect.  Every caller, the one that started it included, waits for it at
//! most its own `REDIS_OPERATION_TIMEOUT` and otherwise fails closed with the
//! ordinary timeout; the task keeps going and installs its connection for the
//! next command, but only while the lane still has no connection and the
//! attempt is still the lane's current one.  At most one reconnect is in
//! flight per lane, and its whole run is bounded by [`LANE_RECONNECT_BUDGET`].
//!
//! A primary whose `run_id` differs from the one the catalog is bound to has
//! restarted, been restored or been replaced.  The lanes of one catalog share
//! one [`RunBinding`].  A catalog that did not opt in (every `[cluster]`
//! catalog, every library caller) refuses any other run, as before task row
//! M6-C65.  A single relay's catalog (`enable_run_rebinding`) decides with one
//! atomic script on the new connection, before any caller command runs there:
//!
//! * it adopts the new run when the namespace's stored run binding already
//!   names it -- an operator re-attested it (`tunnel-relay rebind-redis-run`)
//!   or a sibling lane has just re-bound it -- and its incarnation is the
//!   configured one, which is exactly what a relay started now would accept;
//!   except that a run this process already refused for continuity stays
//!   refused, whatever an operator later declares;
//! * with a continuity witness (`redis_restart_continuity_seconds`), it moves
//!   the binding when the namespace's continuity token is one this process
//!   wrote and Redis acknowledged (or one whose write outcome it could not
//!   learn), the last acknowledgement was at most one token interval plus the
//!   command deadlines before this process's last reply from the old run, and
//!   `CONFIG GET` on the new run shows `appendonly yes`, `appendfsync always`
//!   and `no-appendfsync-on-rewrite no`.
//!
//! A relay that starts after the restart makes the same decision with the
//! tokens an earlier process left in a file (`witness.rs`, T3C-47).
//!
//! **What the token proves, and what it does not.**  It is sound for one
//! Redis restarting from its own AOF: AOF replay restores a prefix of the
//! command history, so a Redis holding this process's last acknowledged token
//! holds every write acknowledged before it, and with `appendfsync always`
//! nothing acknowledged after it was lost.  It only detects a copy **older
//! than the last token**: an empty Redis, or a snapshot, backup or replica
//! taken before it.  It is **not** sound across failover or replica
//! promotion: an asynchronous replica usually holds the last token and can
//! still lack writes the old primary acknowledged after it.  Likewise a
//! restore or a replica taken within about one interval before Redis went
//! away (plus any time the token loop was failing while Redis still
//! answered) holds the token and can lack writes acknowledged after it,
//! including operator-CLI revocations.  Anything that is not an in-place
//! restart must go through recovery or a new namespace.
//!
//! Lanes of one catalog share a loss generation.  When one lane observes a
//! transport loss, every sibling lane probes its own connection with the same
//! startup `PING` before its next caller command: a connection severed by the
//! same event reconnects there instead of failing one more caller closed,
//! while a live connection keeps its place.  The probe is never the caller's
//! command.
//!
//! A lane does not serialize its callers.  Each lane's connection phase is
//! owned by one actor task that only does bookkeeping: it performs no I/O, so
//! it never waits for the probe that verifies the physical connection
//! (M6-C95) nor for a reconnect (M6-C74, see above);
//! every caller then runs its own command on a handle to that multiplexed
//! connection.  Commands that come while two batches are on their way go
//! together after them (`batch.rs`, M6-C892).  That wait is part of the
//! per-command deadline.  A command that misses it on a connection that
//! answered others in the meantime fails alone; a stalled or severed
//! authority still fails exactly the commands that observed it.

use std::{
    collections::VecDeque,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use redis::{FromRedisValue, RedisError};
use tokio::sync::{mpsc, oneshot, watch};

use super::{
    BOUND_RUN_MARKER, CachedReadOnlyScript, REDIS_CONNECT_TIMEOUT, REDIS_OPERATION_TIMEOUT,
    RestartWitness, batch::BatchedConnection, bound_run_id, connector::Connector, eval_command,
    redis_timeout,
};
use crate::{CatalogConnectionError, CatalogError, UnknownWriteCause};

/// The closed conflict label returned when a reconnect reaches a primary
/// whose `run_id` differs from the bound identity and the namespace does not
/// allow the new run to be adopted.
pub(super) const RUN_ID_CONFLICT: &str = "Redis server run id";

/// Run re-binding was already enabled for this catalog with a different
/// incarnation or different namespace keys.
pub(super) const REBIND_SCOPE_CONFLICT: &str = "Redis run re-binding scope";

/// The namespace has no deployment incarnation or no run binding: it was
/// never activated, or Redis came back without its data (M6-C65).
pub(crate) const NAMESPACE_UNBOUND: &str =
    "namespace has no deployment incarnation or Redis run binding";

/// The namespace is bound to an earlier Redis server run: Redis restarted
/// since the binding was written, and nothing re-attested it (M6-C65).
pub(crate) const RUN_BINDING_CHANGED: &str = "namespace is bound to an earlier Redis server run";

/// The namespace's continuity token is not one this relay wrote: Redis came
/// back without this relay's last acknowledged write (M6-C65).
pub(crate) const CONTINUITY_MISMATCH: &str = "Redis authority continuity token";

/// The restarted Redis does not prove its acknowledged writes are durable
/// (`appendonly yes`, `appendfsync always`, `no-appendfsync-on-rewrite no`,
/// read with `CONFIG GET`), so a continuity token proves nothing (M6-C65).
pub(crate) const PERSISTENCE_UNSOUND: &str =
    "Redis persistence does not make acknowledged writes durable";

/// The whole of one lane reconnect: opening the connection within
/// [`REDIS_CONNECT_TIMEOUT`], the PING/INFO identity check, and the run
/// re-binding decision, each of the last three bounded by
/// [`REDIS_OPERATION_TIMEOUT`] (M6-C74).
const LANE_RECONNECT_BUDGET: Duration = REDIS_CONNECT_TIMEOUT
    .saturating_add(REDIS_OPERATION_TIMEOUT)
    .saturating_add(REDIS_OPERATION_TIMEOUT)
    .saturating_add(REDIS_OPERATION_TIMEOUT);

/// Outcome of one lane reconnect: `None` while in flight.
type ReconnectOutcome = Option<Result<(), CatalogError>>;

/// Bound of a lane actor's and of the binding actor's command queue.  Neither
/// actor waits on anything while handling a command, so the queue only
/// absorbs bursts.  A caller that finds it full waits for room inside its own
/// command deadline and then fails closed with the ordinary timeout.
const ACTOR_QUEUE_BOUND: usize = 64;

/// The event is not allowed in the current phase; nothing changed.
#[derive(Debug, PartialEq, Eq)]
struct IllegalTransition;

/// The owning actor is not running: its runtime has shut down.
fn actor_gone(what: &'static str) -> CatalogError {
    CatalogError::Database(RedisError::from(std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        what,
    )))
}

/// Most continuity tokens whose write outcome is unknown that a witness keeps
/// as candidates.  Beyond it the oldest is forgotten, which can only make a
/// later re-binding refuse.
const MAX_CONTINUITY_CANDIDATES: usize = 8;

/// Most tokens of an earlier relay that stay in the file beside this one's.
const MAX_EARLIER_TOKENS: usize = 64;

/// Most Redis runs a binding remembers having refused for continuity.
const MAX_CONTINUITY_REFUSED_RUNS: usize = 8;

/// The Redis persistence a token re-binding requires, read with `CONFIG GET`
/// on the new run: every acknowledged write is on disk before the reply,
/// including while the AOF is being rewritten.
const REQUIRED_PERSISTENCE: [(&str, &str); 3] = [
    ("appendonly", "yes"),
    ("appendfsync", "always"),
    ("no-appendfsync-on-rewrite", "no"),
];

/// One atomic re-binding decision on a connection to a new Redis run.
///
/// KEYS[1] active incarnation, [2] run binding, [3] continuity token.
/// ARGV[1] configured incarnation, [2] the new run id, [3] `1` when a
/// continuity witness may re-bind, [4..] the witness's candidate tokens.
pub(super) const SCRIPT_REBIND_RUN: &str = r#"
local incarnation = redis.call('GET', KEYS[1])
local run = redis.call('GET', KEYS[2])
if not incarnation or not run then return {'unbound'} end
if incarnation ~= ARGV[1] then return {'incarnation'} end
if run == ARGV[2] then return {'ok'} end
if ARGV[3] ~= '1' then return {'run'} end
local token = redis.call('GET', KEYS[3])
if not token then return {'continuity'} end
for index = 4, #ARGV do
  if token == ARGV[index] then
    redis.call('SET', KEYS[2], ARGV[2])
    return {'rebound'}
  end
end
return {'continuity'}
"#;

/// The keys and incarnation a lane needs to decide a re-binding on its own
/// connection.  Set only for a single relay (`enable_run_rebinding`); a
/// catalog without it refuses every other run, as before M6-C65.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct RebindScope {
    pub(super) incarnation: String,
    pub(super) incarnation_key: String,
    pub(super) run_key: String,
    pub(super) continuity_key: String,
}

/// Continuity tokens this process wrote: the last one Redis acknowledged and
/// any written since whose outcome is unknown.  Only these can be in Redis
/// if Redis still holds this process's acknowledged writes.
struct ContinuityWitness {
    candidates: VecDeque<String>,
    /// The token interval the relay runs, which bounds how stale the last
    /// acknowledged token may be when Redis went away.
    interval: Duration,
    /// When Redis last acknowledged a token, in the binding's clock.
    last_ack_ms: Option<u64>,
}

impl ContinuityWitness {
    /// What the file names while `token` is on its way: every token that
    /// Redis may hold without having lost anything.  Older ones count only
    /// while they are fresh, as they do for a re-binding.
    fn to_keep(&self, earlier: Vec<String>, token: String, last_contact_ms: u64) -> Vec<String> {
        if self.last_ack_ms.is_none() {
            let mut tokens = earlier;
            tokens.retain(|token| !self.candidates.contains(token));
            // The first is what an earlier relay knew Redis to hold; those
            // after it were sent and never answered.
            if let Some(excess) = tokens.len().checked_sub(MAX_EARLIER_TOKENS) {
                tokens.drain(1..=excess);
            }
            tokens.extend(self.candidates.iter().cloned());
            tokens
        } else if token_is_fresh(self.last_ack_ms, last_contact_ms, self.interval) {
            self.candidates.iter().cloned().collect()
        } else {
            vec![token]
        }
    }
}

/// Run file work off the async threads.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|error| Err(std::io::Error::other(error)))
}

/// How far a catalog's run binding may move.  The witness exists only on top
/// of a re-binding scope, so a witness without a scope cannot be represented.
enum BindingMode {
    /// Never opted in: any run but the bound one is refused.
    Pinned,
    /// `enable_run_rebinding`: adopt a run the namespace's stored binding
    /// already names.
    Rebindable(RebindScope),
    /// Rebindable, and a continuity witness may move the stored binding.
    Witnessed {
        scope: RebindScope,
        witness: ContinuityWitness,
    },
}

enum BindingEvent {
    ScopeConfigured(RebindScope),
    WitnessEnabled(Duration),
    WitnessDisabled,
}

impl BindingMode {
    /// The only place the binding mode changes.  A refused event leaves the
    /// mode as it was: enabling an enabled witness keeps its tokens, and a
    /// scope is configured once.
    fn transition(&mut self, event: BindingEvent) -> Result<(), IllegalTransition> {
        let (next, result) = match (std::mem::replace(self, Self::Pinned), event) {
            (Self::Pinned, BindingEvent::ScopeConfigured(scope)) => {
                (Self::Rebindable(scope), Ok(()))
            }
            (Self::Rebindable(scope), BindingEvent::WitnessEnabled(interval)) => (
                Self::Witnessed {
                    scope,
                    witness: ContinuityWitness {
                        candidates: VecDeque::new(),
                        interval,
                        last_ack_ms: None,
                    },
                },
                Ok(()),
            ),
            (Self::Witnessed { scope, .. }, BindingEvent::WitnessDisabled) => {
                (Self::Rebindable(scope), Ok(()))
            }
            (unchanged, _) => (unchanged, Err(IllegalTransition)),
        };
        *self = next;
        result
    }

    fn scope(&self) -> Option<&RebindScope> {
        match self {
            Self::Pinned => None,
            Self::Rebindable(scope) | Self::Witnessed { scope, .. } => Some(scope),
        }
    }

    fn witness(&self) -> Option<&ContinuityWitness> {
        match self {
            Self::Witnessed { witness, .. } => Some(witness),
            Self::Pinned | Self::Rebindable(_) => None,
        }
    }

    fn witness_mut(&mut self) -> Option<&mut ContinuityWitness> {
        match self {
            Self::Witnessed { witness, .. } => Some(witness),
            Self::Pinned | Self::Rebindable(_) => None,
        }
    }
}

/// The run a catalog is bound to and how often that has moved, published by
/// the binding actor for callers that cannot wait.
#[derive(Clone, Default)]
struct BoundRun {
    /// The adopted run; meaningful once `rebinds` is not zero.  Until then
    /// the catalog is bound to the run its first lane connected to.
    run_id: String,
    /// Advanced every time the binding moves to a new run.
    rebinds: u64,
}

/// What callers that cannot wait hand to, or read past, the binding actor.
struct BindingShared {
    /// The binding's clock origin.
    origin: Instant,
    /// Milliseconds since `origin` of the last reply any lane received from
    /// the bound run.  Updated on every successful command.
    last_contact_ms: AtomicU64,
    /// The run the catalog's first lane connected to.  Set once.
    initial_run: OnceLock<String>,
    /// The re-binding scope, configured at most once.
    scope: OnceLock<RebindScope>,
    /// Advanced by every request to stop the witness.
    witness_disables: AtomicU64,
    /// Where the witness is kept for a relay that starts after a restart.
    file: OnceLock<RestartWitness>,
    /// The file could not be written the last time.
    file_failed: AtomicBool,
    /// The bound run was seen not to be durable, and not durable since.
    file_unsound: AtomicBool,
}

impl BindingShared {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// What a re-binding decision needs from the binding, read in one step.
enum RebindPlan {
    /// The catalog is already bound to that run.
    AlreadyBound,
    Decide {
        keys: Vec<String>,
        incarnation: String,
        /// The witness's candidate tokens, when its last acknowledged token
        /// is fresh enough to re-bind on.
        candidates: Option<Vec<String>>,
    },
}

/// Everything about a catalog's run binding that changes, owned by the
/// binding actor.
struct BindingState {
    shared: Arc<BindingShared>,
    mode: BindingMode,
    run: BoundRun,
    published: watch::Sender<BoundRun>,
    /// The `witness_disables` value already applied to `mode`.
    witness_disables_seen: u64,
    /// Runs refused for continuity; they stay refused in this process even if
    /// an operator later re-attests them (M6-C65 review).
    continuity_refused: VecDeque<String>,
}

impl BindingState {
    /// Apply what callers that cannot wait have asked for since the last
    /// command: a configured scope and requests to stop the witness.  The
    /// actor runs this before every command, so each command sees them.
    fn absorb(&mut self) {
        if matches!(self.mode, BindingMode::Pinned)
            && let Some(scope) = self.shared.scope.get()
        {
            let _ = self
                .mode
                .transition(BindingEvent::ScopeConfigured(scope.clone()));
        }
        let disables = self.shared.witness_disables.load(Ordering::Acquire);
        if disables != self.witness_disables_seen {
            self.witness_disables_seen = disables;
            // Refused when no witness is kept: there is nothing to stop.
            let _ = self.mode.transition(BindingEvent::WitnessDisabled);
        }
    }

    fn bound_run_is(&self, run_id: &str) -> bool {
        if self.run.rebinds == 0 {
            self.shared
                .initial_run
                .get()
                .is_some_and(|run| run == run_id)
        } else {
            self.run.run_id == run_id
        }
    }

    fn plan(&self, run_id: &str) -> Result<RebindPlan, CatalogError> {
        if self.bound_run_is(run_id) {
            return Ok(RebindPlan::AlreadyBound);
        }
        let Some(scope) = self.mode.scope() else {
            return Err(CatalogError::Conflict(RUN_ID_CONFLICT));
        };
        if self.continuity_refused.iter().any(|run| run == run_id) {
            return Err(CatalogError::Conflict(CONTINUITY_MISMATCH));
        }
        let candidates = self.mode.witness().and_then(|witness| {
            token_is_fresh(
                witness.last_ack_ms,
                self.shared.last_contact_ms.load(Ordering::Acquire),
                witness.interval,
            )
            .then(|| witness.candidates.iter().cloned().collect::<Vec<_>>())
        });
        Ok(RebindPlan::Decide {
            keys: vec![
                scope.incarnation_key.clone(),
                scope.run_key.clone(),
                scope.continuity_key.clone(),
            ],
            incarnation: scope.incarnation.clone(),
            candidates,
        })
    }

    fn adopt(&mut self, run_id: &str) {
        if !self.bound_run_is(run_id) {
            run_id.clone_into(&mut self.run.run_id);
            self.run.rebinds += 1;
            self.published.send_replace(self.run.clone());
        }
    }

    fn refuse_for_continuity(&mut self, run_id: &str) {
        if !self.continuity_refused.iter().any(|run| run == run_id) {
            self.continuity_refused.push_back(run_id.to_owned());
            while self.continuity_refused.len() > MAX_CONTINUITY_REFUSED_RUNS {
                self.continuity_refused.pop_front();
            }
        }
    }
}

type BindingCommand = Box<dyn FnOnce(&mut BindingState) + Send>;

async fn run_binding(mut state: BindingState, mut commands: mpsc::Receiver<BindingCommand>) {
    while let Some(command) = commands.recv().await {
        state.absorb();
        command(&mut state);
    }
}

/// Whether a token re-binding is still sound: the last acknowledged token
/// was written at most one interval plus the command deadlines before the
/// last reply this process had from the bound Redis run.  A token loop that
/// stopped or kept failing while Redis still answered leaves a larger gap,
/// in which writes the witness never saw may have been acknowledged.
pub(super) fn token_is_fresh(
    last_ack_ms: Option<u64>,
    last_contact_ms: u64,
    interval: Duration,
) -> bool {
    let Some(last_ack_ms) = last_ack_ms else {
        return false;
    };
    let bound = interval + 2 * REDIS_OPERATION_TIMEOUT + Duration::from_secs(1);
    let bound_ms = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
    last_contact_ms.saturating_sub(last_ack_ms) <= bound_ms
}

/// Whether `CONFIG GET` pairs show the persistence a token re-binding needs.
pub(super) fn persistence_is_sound(pairs: &[String]) -> bool {
    REQUIRED_PERSISTENCE.iter().all(|(name, required)| {
        pairs
            .chunks(2)
            .any(|pair| pair.len() == 2 && pair[0] == *name && pair[1] == *required)
    })
}

/// Read the persistence settings on `connection` (M6-C65).  A refused
/// `CONFIG GET` (for example an ACL user without `+config|get`) is unsound,
/// not an error: nothing proves the writes are durable.
pub(super) async fn persistence_verified(connection: &mut BatchedConnection) -> bool {
    let mut command = redis::cmd("CONFIG");
    command.arg("GET");
    for (name, _) in REQUIRED_PERSISTENCE {
        command.arg(name);
    }
    match command.query_async::<Vec<String>>(connection).await {
        Ok(pairs) => persistence_is_sound(&pairs),
        Err(_) => false,
    }
}

/// The Redis server run a catalog is bound to, shared by all of its lanes.
///
/// Everything that changes is owned by one actor task, started on the Tokio
/// runtime the binding is created on; the binding must not outlive that
/// runtime, after which re-binding fails closed.  Callers that cannot wait
/// read the published bound run, and hand the actor a scope (once) or a
/// request to stop the witness, which it applies before its next command.
pub(super) struct RunBinding {
    shared: Arc<BindingShared>,
    bound: watch::Receiver<BoundRun>,
    commands: mpsc::Sender<BindingCommand>,
}

impl Default for RunBinding {
    /// Must be called inside a Tokio runtime.
    fn default() -> Self {
        let shared = Arc::new(BindingShared {
            origin: Instant::now(),
            last_contact_ms: AtomicU64::new(0),
            initial_run: OnceLock::new(),
            scope: OnceLock::new(),
            witness_disables: AtomicU64::new(0),
            file: OnceLock::new(),
            file_failed: AtomicBool::new(false),
            file_unsound: AtomicBool::new(false),
        });
        let (published, bound) = watch::channel(BoundRun::default());
        let (commands, queue) = mpsc::channel(ACTOR_QUEUE_BOUND);
        tokio::spawn(run_binding(
            BindingState {
                shared: Arc::clone(&shared),
                mode: BindingMode::Pinned,
                run: BoundRun::default(),
                published,
                witness_disables_seen: 0,
                continuity_refused: VecDeque::new(),
            },
            queue,
        ));
        Self {
            shared,
            bound,
            commands,
        }
    }
}

impl RunBinding {
    /// Run `operation` on the binding actor and return its result, or `None`
    /// when the actor is no longer running.
    async fn ask<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut BindingState) -> T + Send + 'static,
    ) -> Option<T> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(Box::new(move |state| {
                let _ = reply.send(operation(state));
            }))
            .await
            .ok()?;
        answer.await.ok()
    }

    /// A lane received a reply from the bound run.
    pub(super) fn contact(&self) {
        self.shared
            .last_contact_ms
            .fetch_max(self.shared.now_ms(), Ordering::AcqRel);
    }

    /// The run the catalog is currently bound to.
    pub(super) fn run_id(&self) -> String {
        let bound = self.bound.borrow();
        if bound.rebinds == 0 {
            self.shared.initial_run.get().cloned().unwrap_or_default()
        } else {
            bound.run_id.clone()
        }
    }

    /// How many times the binding has moved to a new run in this process.
    pub(super) fn rebinds(&self) -> u64 {
        self.bound.borrow().rebinds
    }

    fn initialize(&self, run_id: &str) {
        let _ = self.shared.initial_run.set(run_id.to_owned());
    }

    /// Configure the re-binding scope.  It is derived from the catalog's
    /// namespace and incarnation and is set once: a later call with the same
    /// scope changes nothing, and one with a different scope is refused and
    /// keeps the first.
    pub(super) fn set_scope(&self, scope: RebindScope) -> Result<(), CatalogError> {
        match self.shared.scope.set(scope) {
            Ok(()) => Ok(()),
            Err(scope) if self.shared.scope.get() == Some(&scope) => Ok(()),
            Err(_) => Err(CatalogError::Conflict(REBIND_SCOPE_CONFLICT)),
        }
    }

    pub(super) fn has_scope(&self) -> bool {
        self.shared.scope.get().is_some()
    }

    /// Start keeping a continuity witness.  Idempotent.  A request to stop
    /// the witness made after this call began wins, even if the actor reaches
    /// this call's command later: the witness then stays off.
    pub(super) async fn enable_witness(&self, interval: Duration) {
        let disables = self.shared.witness_disables.load(Ordering::Acquire);
        self.ask(move |state| {
            if state.shared.witness_disables.load(Ordering::Acquire) == disables {
                let _ = state
                    .mode
                    .transition(BindingEvent::WitnessEnabled(interval));
            }
        })
        .await;
    }

    /// Stop re-binding on tokens: the token loop is gone (M6-C65 review).
    /// Takes effect before the binding's next command.
    pub(super) fn disable_witness(&self) {
        self.shared.witness_disables.fetch_add(1, Ordering::AcqRel);
        if let Some(file) = self.shared.file.get() {
            let failed = file.forget().is_err();
            self.shared.file_failed.store(failed, Ordering::Release);
        }
    }

    /// Keep the witness in this file from now on.  Only the first counts.
    pub(super) async fn keep_file(&self, file: RestartWitness) -> std::io::Result<()> {
        let reader = file.clone();
        blocking(move || reader.load()).await?;
        let _ = self.shared.file.set(file);
        Ok(())
    }

    pub(super) fn file_is_kept(&self) -> bool {
        !self.shared.file_failed.load(Ordering::Acquire)
    }

    /// The bound run is not durable: no file until a token is acknowledged on
    /// one that is.
    pub(super) async fn forget_file(&self) {
        self.shared.file_unsound.store(true, Ordering::Release);
        self.write_file(RestartWitness::forget).await;
    }

    /// Take a token that Redis refused out of the file, or a relay that is
    /// refused again and again would fill it.
    async fn strike_from_file(&self, token: String) {
        let Some(file) = self.shared.file.get().cloned() else {
            return;
        };
        // Without a file, whether the last write failed still stands.
        let Ok(Some(mut tokens)) = blocking(move || file.load()).await else {
            return;
        };
        self.write_file(move |file| {
            tokens.retain(|known| *known != token);
            if tokens.is_empty() {
                file.forget()
            } else {
                file.save(&tokens)
            }
        })
        .await;
    }

    async fn save_file(&self, tokens: Vec<String>) {
        self.write_file(move |file| file.save(&tokens)).await;
    }

    /// A failure is the relay's to report and stops nothing.  The file goes
    /// then: one that is behind would accept a Redis from its own time.
    async fn write_file(
        &self,
        write: impl FnOnce(&RestartWitness) -> std::io::Result<()> + Send + 'static,
    ) {
        let Some(file) = self.shared.file.get().cloned() else {
            return;
        };
        let written = blocking(move || {
            write(&file).inspect_err(|_| {
                let _ = file.forget();
            })
        });
        let failed = written.await.is_err();
        self.shared.file_failed.store(failed, Ordering::Release);
    }

    pub(super) async fn witness_enabled(&self) -> bool {
        self.ask(|state| state.mode.witness().is_some())
            .await
            .unwrap_or(false)
    }

    /// Record a token about to be written, before it is dispatched, so a
    /// re-binding that races the write still recognizes it.
    pub(super) async fn continuity_dispatching(&self, token: &str) {
        // Before the first token, what an earlier relay left still counts.
        let earlier = match self.shared.file.get().cloned() {
            Some(file) if !self.has_acknowledged().await => blocking(move || file.load())
                .await
                .ok()
                .flatten()
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let token = token.to_owned();
        let kept = self
            .ask(move |state| {
                let last_contact_ms = state.shared.last_contact_ms.load(Ordering::Acquire);
                let witness = state.mode.witness_mut()?;
                witness.candidates.push_back(token.clone());
                while witness.candidates.len() > MAX_CONTINUITY_CANDIDATES {
                    witness.candidates.pop_front();
                }
                Some(witness.to_keep(earlier, token, last_contact_ms))
            })
            .await
            .flatten();
        if let Some(tokens) = kept
            && !self.shared.file_unsound.load(Ordering::Acquire)
        {
            self.save_file(tokens).await;
        }
    }

    async fn has_acknowledged(&self) -> bool {
        self.ask(|state| {
            let witness = state.mode.witness();
            witness.is_some_and(|witness| witness.last_ack_ms.is_some())
        })
        .await
        .unwrap_or(true)
    }

    /// Redis acknowledged `token`: it is now the only candidate.
    pub(super) async fn continuity_acknowledged(&self, token: &str) {
        let now = self.shared.now_ms();
        self.contact();
        let token = token.to_owned();
        let kept = vec![token.clone()];
        self.ask(move |state| {
            if let Some(witness) = state.mode.witness_mut() {
                witness.candidates.clear();
                witness.candidates.push_back(token);
                witness.last_ack_ms = Some(now);
            }
        })
        .await;
        self.shared.file_unsound.store(false, Ordering::Release);
        self.save_file(kept).await;
    }

    /// The write of `token` definitely did not happen.
    pub(super) async fn continuity_not_written(&self, token: &str) {
        let token = token.to_owned();
        let struck = token.clone();
        self.ask(move |state| {
            if let Some(witness) = state.mode.witness_mut() {
                witness.candidates.retain(|candidate| *candidate != token);
            }
        })
        .await;
        self.strike_from_file(struck).await;
    }

    /// Decide on `connection`, already verified to be Redis run `run_id`,
    /// whether the catalog may move its binding there.
    async fn rebind(
        &self,
        connection: &mut BatchedConnection,
        run_id: &str,
    ) -> Result<(), CatalogError> {
        const GONE: &str = "Redis run binding is not running";
        // Decide, in one step on the actor, whether a token re-binding is
        // even possible; the persistence read happens after it.
        let planned = run_id.to_owned();
        let (keys, incarnation, candidates) = match self
            .ask(move |state| state.plan(&planned))
            .await
            .ok_or_else(|| actor_gone(GONE))??
        {
            RebindPlan::AlreadyBound => return Ok(()),
            RebindPlan::Decide {
                keys,
                incarnation,
                candidates,
            } => (keys, incarnation, candidates),
        };
        let mut persistence_unsound = false;
        let candidates = match candidates {
            Some(candidates) if persistence_verified(connection).await => Some(candidates),
            Some(_) => {
                persistence_unsound = true;
                None
            }
            None => None,
        };
        let mut args = vec![incarnation, run_id.to_owned()];
        match candidates {
            Some(candidates) => {
                args.push("1".to_owned());
                args.extend(candidates);
            }
            None => args.push("0".to_owned()),
        }
        let reply: Vec<String> = eval_command(SCRIPT_REBIND_RUN, &keys, &args)
            .query_async(connection)
            .await
            .map_err(CatalogError::Database)?;
        match reply.first().map(String::as_str) {
            Some("ok" | "rebound") => {
                let adopted = run_id.to_owned();
                self.ask(move |state| state.adopt(&adopted))
                    .await
                    .ok_or_else(|| actor_gone(GONE))
            }
            Some("unbound") => Err(CatalogError::Conflict(NAMESPACE_UNBOUND)),
            Some("continuity") => {
                let refused = run_id.to_owned();
                self.ask(move |state| state.refuse_for_continuity(&refused))
                    .await;
                Err(CatalogError::Conflict(CONTINUITY_MISMATCH))
            }
            Some("incarnation") => Err(CatalogError::Conflict(
                "active deployment incarnation or Redis authority run",
            )),
            // No token re-binding was attempted: why not decides the class.
            Some("run") if persistence_unsound => Err(CatalogError::Conflict(PERSISTENCE_UNSOUND)),
            Some("run") => Err(CatalogError::Conflict(RUN_BINDING_CHANGED)),
            _ => Err(CatalogError::Serialization(
                "invalid Redis run binding reply".into(),
            )),
        }
    }
}

/// A staged cluster connection can observe recovery state before approval.
/// It cannot authorize a user or change records under a previous authority.
#[derive(PartialEq, Eq)]
struct ClusterFence {
    incarnation_key: String,
    run_key: String,
    incarnation: String,
}

/// Transport-loss signal and run binding shared by every lane of one catalog.
#[derive(Default)]
pub(super) struct LaneGroup {
    loss_generation: AtomicU64,
    binding: RunBinding,
    went_back: watch::Sender<u64>,
    cluster_slot: Option<u16>,
    cluster_fence: OnceLock<ClusterFence>,
    returned_to_redis_rs: AtomicU64,
}

impl LaneGroup {
    pub(super) fn for_cluster_slot(cluster_slot: Option<u16>) -> Self {
        Self {
            cluster_slot,
            ..Self::default()
        }
    }

    pub(super) fn configure_cluster_fence(
        &self,
        incarnation_key: String,
        run_key: String,
        incarnation: &str,
    ) -> Result<(), CatalogError> {
        let fence = ClusterFence {
            incarnation_key,
            run_key,
            incarnation: incarnation.to_owned(),
        };
        if let Err(attempted) = self.cluster_fence.set(fence)
            && self.cluster_fence.get() != Some(&attempted)
        {
            return Err(CatalogError::Conflict(
                "Redis Cluster authority configuration",
            ));
        }
        Ok(())
    }

    fn fence(&self, source: &str) -> Result<Option<&ClusterFence>, CatalogError> {
        if self.cluster_slot.is_none()
            || source == super::SCRIPT_ACTIVATE_FIRST_INCARNATION
            || source == super::SCRIPT_ENSURE_INCARNATION
        {
            return Ok(None);
        }
        self.cluster_fence
            .get()
            .map(Some)
            .ok_or(CatalogError::Conflict("Redis Cluster incarnation required"))
    }

    /// How often a lane went back to redis-rs by itself.
    pub(super) fn went_back(&self) -> watch::Receiver<u64> {
        self.went_back.subscribe()
    }

    pub(super) fn returned_to_redis_rs(&self) -> u64 {
        self.returned_to_redis_rs.load(Ordering::Acquire)
    }

    pub(super) fn binding(&self) -> &RunBinding {
        &self.binding
    }

    fn validate_cluster_script_keys(&self, keys: &[String]) -> Result<(), CatalogError> {
        let Some(expected_slot) = self.cluster_slot else {
            return Ok(());
        };
        if keys.is_empty()
            || keys
                .iter()
                .any(|key| super::cluster_routing::hash_slot(key.as_bytes()) != expected_slot)
        {
            return Err(CatalogError::InvalidInput(
                "Redis Cluster catalog keys must use the selected partition slot",
            ));
        }
        Ok(())
    }

    fn cluster_redirect(&self, error: &RedisError) -> bool {
        // MOVED/ASK is a definite reply that this cluster lane cannot serve
        // from its current slot owner. Retire only that cluster lane so its
        // next command can re-discover; leave standalone lanes unchanged.
        self.cluster_slot.is_some()
            && error
                .code()
                .is_some_and(|code| matches!(code, "MOVED" | "ASK"))
    }
}

/// One lane's connection phase.  `C` is the connection handle; it is a type
/// parameter only so the transition table can be tested without a socket.
enum LanePhase<C> {
    /// The lane holds a connection verified against a Redis run.
    Connected {
        connection: C,
        /// The Redis run the connection was verified against.
        verified_run_id: String,
        /// The group loss generation it was last verified against.
        verified_generation: u64,
    },
    /// No connection and no reconnect: the next command starts one.
    Disconnected,
    /// No connection, and the lane's single reconnect is in flight (M6-C74).
    Reconnecting(ReconnectAttempt<C>),
}

/// One single-flight lane reconnect, running as its own task while the lane
/// actor keeps answering callers.
struct ReconnectAttempt<C> {
    task: tokio::task::JoinHandle<Result<(C, String), CatalogError>>,
    /// `None` while in flight; the attempt's outcome once it has finished
    /// and, on success, the lane holds its connection.
    outcome: watch::Sender<ReconnectOutcome>,
    /// The group loss generation current when the attempt started: a loss
    /// observed since then makes the next command probe its connection.
    loss_generation: u64,
}

enum LaneEvent<C> {
    /// A command found the lane disconnected and started its reconnect.
    ReconnectStarted(ReconnectAttempt<C>),
    ReconnectSucceeded {
        connection: C,
        run_id: String,
    },
    ReconnectFailed,
    /// A command or a probe observed a transport loss on the connection.
    ConnectionLost,
    /// The connection answered a probe for this group loss generation.
    ProbePassed {
        loss_generation: u64,
    },
    /// A connection by another connector was opened beside whatever the lane
    /// has.  Commands on the old one keep it until they have their answers.
    Replaced {
        connection: C,
        run_id: String,
        loss_generation: u64,
    },
}

struct LaneState<C> {
    phase: LanePhase<C>,
    /// Advanced whenever a connection is released or installed, so a caller
    /// that observed a loss on an older connection cannot release one that a
    /// sibling caller has since re-established.
    connection_generation: u64,
}

impl<C> LaneState<C> {
    /// The only place the lane's connection phase changes.  Returns the
    /// reconnect attempt the event ended, whose outcome the caller publishes.
    fn transition(
        &mut self,
        event: LaneEvent<C>,
    ) -> Result<Option<ReconnectAttempt<C>>, IllegalTransition> {
        let (next, result) = match (
            std::mem::replace(&mut self.phase, LanePhase::Disconnected),
            event,
        ) {
            (LanePhase::Disconnected, LaneEvent::ReconnectStarted(attempt)) => {
                (LanePhase::Reconnecting(attempt), Ok(None))
            }
            (
                LanePhase::Reconnecting(attempt),
                LaneEvent::ReconnectSucceeded { connection, run_id },
            ) => {
                self.connection_generation += 1;
                (
                    LanePhase::Connected {
                        connection,
                        verified_run_id: run_id,
                        verified_generation: attempt.loss_generation,
                    },
                    Ok(Some(attempt)),
                )
            }
            (LanePhase::Reconnecting(attempt), LaneEvent::ReconnectFailed) => {
                (LanePhase::Disconnected, Ok(Some(attempt)))
            }
            (LanePhase::Connected { .. }, LaneEvent::ConnectionLost) => {
                self.connection_generation += 1;
                (LanePhase::Disconnected, Ok(None))
            }
            (
                LanePhase::Connected {
                    connection,
                    verified_run_id,
                    ..
                },
                LaneEvent::ProbePassed { loss_generation },
            ) => (
                LanePhase::Connected {
                    connection,
                    verified_run_id,
                    verified_generation: loss_generation,
                },
                Ok(None),
            ),
            (
                old,
                LaneEvent::Replaced {
                    connection,
                    run_id,
                    loss_generation,
                },
            ) => {
                self.connection_generation += 1;
                let attempt = match old {
                    LanePhase::Reconnecting(attempt) => Some(attempt),
                    LanePhase::Connected { .. } | LanePhase::Disconnected => None,
                };
                (
                    LanePhase::Connected {
                        connection,
                        verified_run_id: run_id,
                        verified_generation: loss_generation,
                    },
                    Ok(attempt),
                )
            }
            (unchanged, _) => (unchanged, Err(IllegalTransition)),
        };
        self.phase = next;
        result
    }

    /// Whether the lane still holds the connection a caller was handed.
    fn holds(&self, connection_generation: u64) -> bool {
        self.connection_generation == connection_generation
            && matches!(self.phase, LanePhase::Connected { .. })
    }
}

/// What the lane actor tells a caller to do next.
enum Verified {
    Ready(Admitted),
    /// A sibling lane observed a transport loss since this connection was
    /// last verified: probe this handle, away from the lane actor, before
    /// the caller's command (M6-C95).
    Probe {
        connection: BatchedConnection,
        connection_generation: u64,
        loss_generation: u64,
    },
    /// The lane has no connection and a reconnect is in flight.
    Reconnecting(watch::Receiver<ReconnectOutcome>),
}

/// What a caller's probe of a connection found.
struct ProbeReport {
    connection_generation: u64,
    loss_generation: u64,
    passed: bool,
}

enum LaneCommand {
    /// Record the caller's probe, if it made one, and decide what it does
    /// next.
    Admit {
        probed: Option<ProbeReport>,
        reply: oneshot::Sender<Verified>,
    },
    /// The caller observed a transport loss on the connection it was handed.
    ReleaseLost {
        connection_generation: u64,
        done: oneshot::Sender<()>,
    },
    /// Use this connector from now on.  A newer one takes the place of a
    /// change that is still under way.
    Change {
        connector: Connector,
        done: oneshot::Sender<Result<(), CatalogError>>,
    },
    #[cfg(test)]
    Inspect(oneshot::Sender<LaneSnapshot>),
}

/// One bounded, payload-free view of the lane owner's current carrier.
#[derive(Clone)]
struct LaneTelemetry {
    carrier: super::RedisLaneCarrier,
    connected: bool,
    reconnecting: bool,
    diagnostics: Option<redis_transport::Diagnostics>,
}

/// The lane's bookkeeping as a test reads it.
#[cfg(test)]
struct LaneSnapshot {
    connected: bool,
    reconnecting: bool,
    connection_generation: u64,
    /// Of the connection the lane holds, if it holds one.
    verified_generation: Option<u64>,
    verified_run_id: Option<String>,
}

/// Everything a lane's actor owns.
struct LaneActor {
    /// What a reconnect uses.
    connector: Connector,
    /// What the lane began with, and goes back to when the other one meets
    /// an answer that it can't read.
    home: Connector,
    group: Arc<LaneGroup>,
    state: LaneState<BatchedConnection>,
    telemetry: watch::Sender<LaneTelemetry>,
    reconnect_attempts: Arc<AtomicU64>,
    /// The change to another connector under way, if there is one.
    change: Option<Change>,
}

fn connector_carrier(connector: &Connector) -> super::RedisLaneCarrier {
    match connector {
        // Cluster discovery selects a primary for a redis-rs connection.
        Connector::RedisRs(_) | Connector::Cluster(_) => super::RedisLaneCarrier::RedisRs,
        Connector::Transport(_) => super::RedisLaneCarrier::RedisTransport,
    }
}

/// A lane gets another connector while it serves: it opens a connection with
/// it beside its own, and takes both only when that has been checked.
struct Change {
    connector: Connector,
    task: tokio::task::JoinHandle<Result<(BatchedConnection, String), CatalogError>>,
    loss_generation: u64,
    done: oneshot::Sender<Result<(), CatalogError>>,
}

impl LaneActor {
    /// The lane's owning task.  It performs no I/O: it answers callers, and
    /// records the end of the reconnect it started.  When the lane is dropped
    /// it abandons an in-flight reconnect instead of leaving a task to finish
    /// a connection nobody will use.
    async fn run(mut self, mut commands: mpsc::Receiver<LaneCommand>) {
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    Some(command) => self.handle(command),
                    None => break,
                },
                finished = reconnect_finished(&mut self.state) => self.reconnected(finished),
                finished = change_finished(&mut self.change) => self.changed(finished),
            }
        }
        if let LanePhase::Reconnecting(attempt) = &self.state.phase {
            attempt.task.abort();
        }
        if let Some(change) = &self.change {
            change.task.abort();
        }
    }

    fn handle(&mut self, command: LaneCommand) {
        match command {
            LaneCommand::Admit { probed, reply } => {
                // Record the result only for the connection it probed: a
                // sibling caller may have released or replaced it since.
                let mut publish = matches!(&self.state.phase, LanePhase::Disconnected);
                if let Some(report) = probed
                    && self.state.holds(report.connection_generation)
                {
                    if !report.passed {
                        self.fallback_if_unreadable();
                        publish = true;
                    }
                    let _ = self.state.transition(if report.passed {
                        LaneEvent::ProbePassed {
                            loss_generation: report.loss_generation,
                        }
                    } else {
                        LaneEvent::ConnectionLost
                    });
                }
                let verified = self.verify();
                if publish {
                    self.publish_telemetry();
                }
                let _ = reply.send(verified);
            }
            LaneCommand::ReleaseLost {
                connection_generation,
                done,
            } => {
                // Only the first observer of one loss releases the connection
                // and advances the group loss generation; a connection a
                // sibling caller already released or replaced is left alone.
                if self.state.holds(connection_generation) {
                    self.fallback_if_unreadable();
                    let _ = self.state.transition(LaneEvent::ConnectionLost);
                    self.group.loss_generation.fetch_add(1, Ordering::AcqRel);
                    self.publish_telemetry();
                }
                let _ = done.send(());
            }
            LaneCommand::Change { connector, done } => {
                if self.change.is_none()
                    && self.connector.same(&connector)
                    && matches!(&self.state.phase, LanePhase::Connected { connection, .. } if !connection.is_lost())
                {
                    let _ = done.send(Ok(()));
                    return;
                }
                let next = Change {
                    task: self.open(connector.clone()),
                    connector,
                    loss_generation: self.group.loss_generation.load(Ordering::Acquire),
                    done,
                };
                if let Some(earlier) = self.change.replace(next) {
                    earlier.task.abort();
                    let error = CatalogError::Conflict("another change of the lane's transport");
                    let _ = earlier.done.send(Err(error));
                }
            }
            #[cfg(test)]
            LaneCommand::Inspect(reply) => {
                let (verified_generation, verified_run_id) = match &self.state.phase {
                    LanePhase::Connected {
                        verified_generation,
                        verified_run_id,
                        ..
                    } => (Some(*verified_generation), Some(verified_run_id.clone())),
                    _ => (None, None),
                };
                let _ = reply.send(LaneSnapshot {
                    connected: matches!(self.state.phase, LanePhase::Connected { .. }),
                    reconnecting: matches!(self.state.phase, LanePhase::Reconnecting(_)),
                    connection_generation: self.state.connection_generation,
                    verified_generation,
                    verified_run_id,
                });
            }
        }
    }

    /// Redis wrote something that the transport can't read.  A new connection
    /// would meet it again, so redis-rs opens the next, until an operator
    /// says otherwise.
    fn fallback_if_unreadable(&mut self) {
        if !matches!(&self.state.phase, LanePhase::Connected { connection, .. } if connection.is_unreadable())
        {
            return;
        }
        self.go_back();
    }

    fn go_back(&mut self) {
        if let (Connector::Transport(_), Connector::RedisRs(_)) = (&self.connector, &self.home) {
            self.connector = self.home.clone();
            increment_saturating(&self.group.returned_to_redis_rs);
            self.group
                .went_back
                .send_modify(|times| *times = (*times).saturating_add(1));
        }
    }

    fn publish_telemetry(&self) {
        let (connected, reconnecting, diagnostics) = match &self.state.phase {
            LanePhase::Connected { connection, .. } => {
                (true, false, connection.transport_diagnostics())
            }
            LanePhase::Reconnecting(_) => (false, true, None),
            LanePhase::Disconnected => (false, false, None),
        };
        self.telemetry.send_replace(LaneTelemetry {
            carrier: connector_carrier(&self.connector),
            connected,
            reconnecting,
            diagnostics,
        });
    }

    /// Decide, without I/O, what the caller does next.
    fn verify(&mut self) -> Verified {
        let loss_generation = self.group.loss_generation.load(Ordering::Acquire);
        match &self.state.phase {
            LanePhase::Connected {
                connection,
                verified_generation,
                ..
            } if *verified_generation != loss_generation => {
                // A sibling lane observed a transport loss since this
                // connection was last verified.  Probe before the caller's
                // command so a connection severed by the same event
                // reconnects here instead of failing this caller closed.
                Verified::Probe {
                    connection: connection.clone(),
                    connection_generation: self.state.connection_generation,
                    loss_generation,
                }
            }
            LanePhase::Connected {
                connection,
                verified_run_id,
                ..
            } => Verified::Ready(Admitted {
                connection: connection.clone(),
                connection_generation: self.state.connection_generation,
                run_id: verified_run_id.clone(),
            }),
            LanePhase::Reconnecting(attempt) => Verified::Reconnecting(attempt.outcome.subscribe()),
            LanePhase::Disconnected => {
                let attempt = self.start_reconnect(loss_generation);
                let outcome = attempt.outcome.subscribe();
                let _ = self.state.transition(LaneEvent::ReconnectStarted(attempt));
                Verified::Reconnecting(outcome)
            }
        }
    }

    /// Start the lane's single reconnect with the full connect budget
    /// (M6-C74).  It runs as its own task, bounded by
    /// [`LANE_RECONNECT_BUDGET`]; the actor learns its result in
    /// [`Self::reconnected`].
    fn start_reconnect(&self, loss_generation: u64) -> ReconnectAttempt<BatchedConnection> {
        increment_saturating(&self.reconnect_attempts);
        ReconnectAttempt {
            task: self.open(self.connector.clone()),
            outcome: watch::channel(None).0,
            loss_generation,
        }
    }

    fn open(
        &self,
        connector: Connector,
    ) -> tokio::task::JoinHandle<Result<(BatchedConnection, String), CatalogError>> {
        let group = Arc::clone(&self.group);
        tokio::spawn(async move {
            tokio::time::timeout(LANE_RECONNECT_BUDGET, reconnect(&connector, &group))
                .await
                .unwrap_or_else(|_| Err(CatalogError::Database(redis_timeout())))
        })
    }

    /// The change ended.  If its connection is good, the lane has it and the
    /// connector from here on, and callers that waited for a reconnect use
    /// it too.  If not, all stays as it was.
    fn changed(&mut self, finished: Result<(BatchedConnection, String), CatalogError>) {
        let Some(change) = self.change.take() else {
            return;
        };
        let result = finished.map(|(connection, run_id)| {
            self.connector = change.connector;
            let replaced = self.state.transition(LaneEvent::Replaced {
                connection,
                run_id,
                loss_generation: change.loss_generation,
            });
            if let Ok(Some(attempt)) = replaced {
                attempt.task.abort();
                attempt.outcome.send_replace(Some(Ok(())));
            }
        });
        if result.is_ok() {
            self.publish_telemetry();
        }
        let _ = change.done.send(result);
    }

    /// The lane's reconnect ended: install its connection, then publish the
    /// outcome so waiting callers verify the lane as it now is.
    fn reconnected(&mut self, finished: Result<(BatchedConnection, String), CatalogError>) {
        let (event, outcome) = match finished {
            Ok((connection, run_id)) => {
                (LaneEvent::ReconnectSucceeded { connection, run_id }, Ok(()))
            }
            Err(error) => {
                if matches!(&error, CatalogError::Database(error)
                    if error.kind() == redis::ErrorKind::Parse)
                {
                    self.go_back();
                }
                (LaneEvent::ReconnectFailed, Err(error))
            }
        };
        if let Ok(Some(attempt)) = self.state.transition(event) {
            attempt.outcome.send_replace(Some(outcome));
        }
        self.publish_telemetry();
    }
}

fn increment_saturating(counter: &AtomicU64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        value.checked_add(1)
    });
}

/// Resolves when the lane's in-flight reconnect has ended; never while the
/// lane has none.  The lane actor applies the result at once, so a finished
/// task is never polled again.
async fn reconnect_finished<C>(state: &mut LaneState<C>) -> Result<(C, String), CatalogError> {
    match &mut state.phase {
        LanePhase::Reconnecting(attempt) => (&mut attempt.task)
            .await
            .unwrap_or_else(|_| Err(actor_gone("Redis authority lane reconnect abandoned"))),
        LanePhase::Connected { .. } | LanePhase::Disconnected => std::future::pending().await,
    }
}

/// [`reconnect_finished`] for a change of the connector.
async fn change_finished(
    change: &mut Option<Change>,
) -> Result<(BatchedConnection, String), CatalogError> {
    match change {
        Some(change) => (&mut change.task)
            .await
            .unwrap_or_else(|_| Err(actor_gone("Redis authority lane change abandoned"))),
        None => std::future::pending().await,
    }
}

pub(super) struct AuthorityLane {
    group: Arc<LaneGroup>,
    commands: mpsc::Sender<LaneCommand>,
    telemetry: watch::Receiver<LaneTelemetry>,
    reconnect_attempts: Arc<AtomicU64>,
}

/// A verified connection handed to one caller, and the run it belongs to.
struct Admitted {
    connection: BatchedConnection,
    connection_generation: u64,
    run_id: String,
}

impl AuthorityLane {
    /// Start the lane's owning actor around a verified startup connection.
    /// Must be called inside a Tokio runtime, which the lane must not
    /// outlive: afterwards every command fails closed.
    pub(super) fn new(
        connector: Connector,
        connection: BatchedConnection,
        verified_run_id: String,
        group: Arc<LaneGroup>,
    ) -> Self {
        group.binding.initialize(&verified_run_id);
        let verified_generation = group.loss_generation.load(Ordering::Acquire);
        let (commands, queue) = mpsc::channel(ACTOR_QUEUE_BOUND);
        let reconnect_attempts = Arc::new(AtomicU64::new(0));
        let (telemetry, observed) = watch::channel(LaneTelemetry {
            carrier: connector_carrier(&connector),
            connected: true,
            reconnecting: false,
            diagnostics: connection.transport_diagnostics(),
        });
        tokio::spawn(
            LaneActor {
                home: connector.clone(),
                connector,
                group: Arc::clone(&group),
                state: LaneState {
                    phase: LanePhase::Connected {
                        connection,
                        verified_run_id,
                        verified_generation,
                    },
                    connection_generation: 0,
                },
                telemetry,
                reconnect_attempts: Arc::clone(&reconnect_attempts),
                change: None,
            }
            .run(queue),
        );
        Self {
            group,
            commands,
            telemetry: observed,
            reconnect_attempts,
        }
    }

    /// Have `connector` open this lane's connections from now on, the next
    /// one at once.  Callers notice nothing.  On an error the lane goes on
    /// as it was.
    pub(super) async fn change(&self, connector: Connector) -> Result<(), CatalogError> {
        const GONE: &str = "Redis authority lane is not running";
        let (done, changed) = oneshot::channel();
        self.commands
            .send(LaneCommand::Change { connector, done })
            .await
            .map_err(|_| actor_gone(GONE))?;
        changed.await.map_err(|_| actor_gone(GONE))?
    }

    /// Read the lane's current carrier and its bounded transport counters.
    /// This is an in-memory watch and atomic snapshot; it never queues behind
    /// the lane actor or waits on Redis.
    pub(super) fn diagnostics(&self) -> super::RedisLaneDiagnostics {
        let telemetry = self.telemetry.borrow();
        super::RedisLaneDiagnostics {
            carrier: telemetry.carrier,
            connected: telemetry.connected,
            reconnecting: telemetry.reconnecting,
            reconnect_attempts: self.reconnect_attempts.load(Ordering::Acquire),
            connection: telemetry
                .diagnostics
                .as_ref()
                .map(redis_transport::Diagnostics::snapshot),
        }
    }

    #[cfg(test)]
    async fn inspect(&self) -> LaneSnapshot {
        let (reply, snapshot) = oneshot::channel();
        self.commands
            .send(LaneCommand::Inspect(reply))
            .await
            .expect("lane actor is running");
        snapshot.await.expect("lane actor answered")
    }

    /// Run one bounded command on this lane.
    ///
    /// A transport failure releases the lane's connection so the *next*
    /// command reconnects; the failed command itself is never retried and its
    /// error is returned unchanged.
    pub(super) async fn query<T: FromRedisValue>(
        &self,
        command: &redis::Cmd,
    ) -> Result<T, CatalogError> {
        self.execute(
            async |connection, _run_id| command.query_async::<T>(connection).await,
            DispatchedFailure::Definite,
        )
        .await
    }

    /// Run one bounded write command on this lane.
    ///
    /// Same transport contract as [`Self::query`], except that once the
    /// command has been dispatched a lost reply (a reply timeout or a severed
    /// connection) is the typed [`CatalogError::WriteOutcomeUnknown`]: the
    /// write may have committed on the authority, for example when it was
    /// written into a stalled socket that later delivered it (M7-C189).  A
    /// failure before dispatch and an actual authority reply keep their
    /// definite shapes, and the write is never replayed.
    pub(super) async fn query_write<T: FromRedisValue>(
        &self,
        command: &redis::Cmd,
    ) -> Result<T, CatalogError> {
        self.execute(
            async |connection, _run_id| command.query_async::<T>(connection).await,
            DispatchedFailure::Unknown,
        )
        .await
    }

    /// Run one script on this lane.  Every argument equal to
    /// `bound_run_id()` is replaced, after the lane has verified its
    /// connection, by the run that connection was verified against, so a
    /// script's run fence always names the run it executes on -- including
    /// the first command after the lane adopted a new run.
    ///
    /// With `owner_write` the script is an owner-affecting write.  Once it
    /// has been dispatched, a lost reply no longer proves the write failed:
    /// the script may have committed on the authority before the reply
    /// deadline passed or the connection was severed.  Those two failures are
    /// reported as the typed [`CatalogError::WriteOutcomeUnknown`] so the
    /// caller can stay unready until it re-reads the authority; a failure
    /// before dispatch (lane admission) and an actual authority reply keep
    /// their definite shapes.  The write itself is never replayed.
    pub(super) async fn query_eval<T: FromRedisValue>(
        &self,
        script: &str,
        keys: &[String],
        args: &[String],
        owner_write: bool,
    ) -> Result<T, CatalogError> {
        self.query_eval_before(
            tokio::time::Instant::now() + REDIS_OPERATION_TIMEOUT,
            script,
            keys,
            args,
            owner_write,
        )
        .await
    }

    /// Gathering renewals consumes part of the existing admission deadline.
    /// Resolve the run binding only on the selected physical lane.
    pub(super) async fn query_eval_before<T: FromRedisValue>(
        &self,
        deadline: tokio::time::Instant,
        script: &str,
        keys: &[String],
        args: &[String],
        owner_write: bool,
    ) -> Result<T, CatalogError> {
        self.group.validate_cluster_script_keys(keys)?;
        let fence = self.group.fence(script)?;
        let cluster_mutation = self.group.cluster_slot.is_some()
            && matches!(
                script,
                super::SCRIPT_ACTIVATE_FIRST_INCARNATION
                    | super::SCRIPT_ISSUE_ATTACHMENT_TICKET
                    | super::SCRIPT_CONSUME_ATTACHMENT_TICKET
            );
        let dispatched = if owner_write || cluster_mutation {
            DispatchedFailure::Unknown
        } else {
            DispatchedFailure::Definite
        };
        reject_reserved_script_args(args, bound_run_id())?;
        let guarded = fence.map(|_| super::scripts::fenced_cluster_source(script));
        let script = guarded.as_deref().unwrap_or(script);
        let hash = redis::Script::new(script).get_hash().to_owned();
        self.execute_before(
            async |connection, run_id| {
                run_script(connection, script, &hash, keys, args, run_id, fence).await
            },
            dispatched,
            deadline,
        )
        .await
    }

    /// Run one fixed read-only script, whose hash is kept.
    pub(super) async fn query_evalsha<T: FromRedisValue>(
        &self,
        script: &CachedReadOnlyScript,
        keys: &[String],
        args: &[String],
    ) -> Result<T, CatalogError> {
        self.group.validate_cluster_script_keys(keys)?;
        reject_reserved_script_args(args, bound_run_id())?;
        let fence = self.group.fence(script.source)?;
        let (source, hash) = if fence.is_some() {
            script.for_cluster()
        } else {
            (script.source, script.hash.as_str())
        };
        self.execute(
            async |connection, run_id| {
                run_script(connection, source, hash, keys, args, run_id, fence).await
            },
            DispatchedFailure::Definite,
        )
        .await
    }

    /// Run one bounded pipeline on this lane with the same failure contract
    /// as [`Self::query`].
    pub(super) async fn query_pipeline<T: FromRedisValue>(
        &self,
        pipeline: &redis::Pipeline,
    ) -> Result<T, CatalogError> {
        self.execute(
            async |connection, _run_id| pipeline.query_async::<T>(connection).await,
            DispatchedFailure::Definite,
        )
        .await
    }

    async fn execute<T>(
        &self,
        operation: impl AsyncFnOnce(&mut BatchedConnection, &str) -> Result<T, RedisError>,
        dispatched: DispatchedFailure,
    ) -> Result<T, CatalogError> {
        self.execute_before(
            operation,
            dispatched,
            tokio::time::Instant::now() + REDIS_OPERATION_TIMEOUT,
        )
        .await
    }

    async fn execute_before<T>(
        &self,
        operation: impl AsyncFnOnce(&mut BatchedConnection, &str) -> Result<T, RedisError>,
        dispatched: DispatchedFailure,
        deadline: tokio::time::Instant,
    ) -> Result<T, CatalogError> {
        let Admitted {
            mut connection,
            connection_generation,
            run_id,
        } = self.admit(deadline).await?;
        if tokio::time::Instant::now() >= deadline {
            return Err(CatalogError::Database(redis_timeout()));
        }
        // The caller's budget covers admission, queueing and the answer.
        // The default batcher samples the deadline before claiming each
        // ticket. Time can pass before its first send poll (M6-C892).
        // A caller that wins cancellation prevents dispatch. After a claim,
        // `dispatched` decides how to report a lost reply.
        connection.send_before(deadline);
        let until = deadline + connection.patience();
        let result = tokio::time::timeout_at(until, operation(&mut connection, &run_id)).await;
        let dispatched = if matches!(result, Ok(Ok(_))) || connection.has_sent() {
            dispatched
        } else {
            DispatchedFailure::Definite
        };
        match result {
            Ok(Ok(value)) => {
                self.group.binding.contact();
                Ok(value)
            }
            // The operation and the caller's timer can each report a
            // timeout. Both use the same ticket classification and release
            // a lost connection so the next call can verify a fresh one
            // (M7-C113). Neither path replays the command.
            //
            // A single caller can time out while other replies are arriving.
            // The default batcher tracks silence separately. Retiring a
            // connection that is still answering would interrupt unrelated
            // work in flight (M6-C892).
            Ok(Err(error)) if error.is_timeout() => {
                if connection.is_lost() {
                    self.release_lost(connection_generation).await;
                }
                Err(dispatched.timeout())
            }
            Ok(Err(error)) => {
                let lost = lane_lost(&error);
                if lost || self.group.cluster_redirect(&error) {
                    // Release the dead connection and tell sibling lanes to
                    // probe theirs.  This command stays failed and is never
                    // replayed.
                    self.release_lost(connection_generation).await;
                }
                Err(dispatched.classify(error, lost))
            }
            Err(_) => {
                if connection.is_lost() {
                    self.release_lost(connection_generation).await;
                }
                Err(dispatched.timeout())
            }
        }
    }

    /// Hand out a handle to this lane's verified physical connection.
    ///
    /// The caller has [`REDIS_OPERATION_TIMEOUT`] in total, from its arrival:
    /// for the lane actor's answers, the sibling-loss probe and waiting on a
    /// reconnect in flight.  The actor only does bookkeeping -- the probe
    /// (M6-C95) and the reconnect (M6-C74) run away from it -- so a caller
    /// never queues behind another caller's probe; concurrent callers each
    /// probe the same multiplexed connection under their own deadline.  A
    /// probe that exceeds it leaves the lane state as it found it, and a
    /// reconnect that exceeds it keeps running for the next command.  What
    /// ends a connection is a loss, or that Redis owes an answer on it and
    /// has been silent for [`REDIS_OPERATION_TIMEOUT`] (M6-C892).
    async fn admit(&self, deadline: tokio::time::Instant) -> Result<Admitted, CatalogError> {
        let timed_out = |_| CatalogError::Database(redis_timeout());
        let mut probed = None;
        loop {
            let verified = tokio::time::timeout_at(deadline, self.verify(probed.take()))
                .await
                .map_err(timed_out)??;
            let mut outcome = match verified {
                // Lost with nobody left to report it.
                Verified::Ready(admitted) if admitted.connection.is_lost() => {
                    self.release_lost(admitted.connection_generation).await;
                    continue;
                }
                Verified::Ready(admitted) => return Ok(admitted),
                Verified::Probe {
                    mut connection,
                    connection_generation,
                    loss_generation,
                } => {
                    // The lane actor is not involved while the probe waits
                    // for the authority's reply.
                    let passed = match tokio::time::timeout_at(
                        deadline,
                        redis::cmd("PING").query_async::<String>(&mut connection),
                    )
                    .await
                    .map_err(timed_out)?
                    {
                        Ok(_) => true,
                        Err(error) if lane_lost(&error) => false,
                        Err(error) => return Err(CatalogError::Database(error)),
                    };
                    probed = Some(ProbeReport {
                        connection_generation,
                        loss_generation,
                        passed,
                    });
                    continue;
                }
                Verified::Reconnecting(outcome) => outcome,
            };
            // The lane actor keeps answering while the reconnect connects.
            let finished: Result<(), CatalogError> =
                match tokio::time::timeout_at(deadline, outcome.wait_for(Option::is_some)).await {
                    Err(elapsed) => Err(timed_out(elapsed)),
                    // The attempt ended without an outcome: the lane is gone.
                    Ok(Err(_)) => Err(actor_gone("Redis authority lane reconnect abandoned")),
                    Ok(Ok(outcome)) => outcome.clone().unwrap_or(Ok(())),
                };
            finished?;
            // The reconnect installed its connection: verify again, which
            // normally hands it out at once.
        }
    }

    /// Ask the lane actor what this caller does next, reporting the probe it
    /// just made, if any.
    async fn verify(&self, probed: Option<ProbeReport>) -> Result<Verified, CatalogError> {
        const GONE: &str = "Redis authority lane is not running";
        let (reply, verified) = oneshot::channel();
        self.commands
            .send(LaneCommand::Admit { probed, reply })
            .await
            .map_err(|_| actor_gone(GONE))?;
        verified.await.map_err(|_| actor_gone(GONE))
    }

    /// Release the connection a caller observed a transport loss on, unless a
    /// sibling caller already released or replaced it.  Only the first
    /// observer of one loss advances the group loss generation.  Returns once
    /// the lane has recorded it.
    async fn release_lost(&self, connection_generation: u64) {
        let (done, released) = oneshot::channel();
        if self
            .commands
            .send(LaneCommand::ReleaseLost {
                connection_generation,
                done,
            })
            .await
            .is_ok()
        {
            let _ = released.await;
        }
    }
}

/// Open and verify one replacement connection, and decide whether the
/// catalog may be bound to the run it reached.
async fn reconnect(
    connector: &Connector,
    group: &LaneGroup,
) -> Result<(BatchedConnection, String), CatalogError> {
    let (mut connection, run_id) = connector
        .open()
        .await
        .map_err(CatalogConnectionError::into_catalog_error)?;
    // A different run is adopted only when the namespace proves it may
    // (see the module documentation); until then no caller command runs
    // on this connection.
    tokio::time::timeout(
        REDIS_OPERATION_TIMEOUT,
        group.binding.rebind(&mut connection, &run_id),
    )
    .await
    .map_err(|_| CatalogError::Database(redis_timeout()))??;
    Ok((connection, run_id))
}

/// How a failure observed after the command was handed to the connection is
/// reported.  Reads and non-owner writes keep the definite `Database` shape;
/// owner-affecting writes report a lost reply as the typed unknown outcome.
#[derive(Clone, Copy)]
enum DispatchedFailure {
    Definite,
    Unknown,
}

impl DispatchedFailure {
    fn classify(self, error: RedisError, lost: bool) -> CatalogError {
        match self {
            Self::Definite => CatalogError::Database(error),
            // A parse or conversion failure does not tell us whether a
            // dispatched script committed. Treat the owner as unconfirmed.
            Self::Unknown
                if matches!(
                    error.kind(),
                    redis::ErrorKind::Parse | redis::ErrorKind::UnexpectedReturnType
                ) =>
            {
                CatalogError::WriteOutcomeUnknown(UnknownWriteCause::InvalidReply)
            }
            Self::Unknown if lost => {
                CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ConnectionLost)
            }
            Self::Unknown if error.is_timeout() => {
                CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ReplyTimeout)
            }
            // Keep explicit server refusals distinct from unreadable replies.
            Self::Unknown => CatalogError::Database(error),
        }
    }

    fn timeout(self) -> CatalogError {
        match self {
            Self::Definite => CatalogError::Database(redis_timeout()),
            Self::Unknown => CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ReplyTimeout),
        }
    }
}

/// A framing failure can desynchronize a physical connection. A decoded
/// reply of the wrong type leaves its boundary intact. A timeout is handled
/// separately and also releases the connection.
pub(super) fn lane_lost(error: &RedisError) -> bool {
    error.is_io_error() || error.is_connection_dropped() || error.kind() == redis::ErrorKind::Parse
}

/// Only the lane-owned run placeholder may carry the reserved marker.  Keep
/// this check shared by EVAL and EVALSHA so the optimization cannot widen the
/// accepted argument language.
pub(super) fn reject_reserved_script_args(
    args: &[String],
    placeholder: &str,
) -> Result<(), CatalogError> {
    if args
        .iter()
        .any(|arg| arg.starts_with(BOUND_RUN_MARKER) && arg != placeholder)
    {
        return Err(CatalogError::InvalidInput(
            "script argument starts with a reserved control character",
        ));
    }
    Ok(())
}

/// Run one script by its hash.  The source of an owner claim takes 5 KiB, and
/// many commands have to fit in what Redis reads at a time (M6-C892).
///
/// A definite NOSCRIPT reply says that nothing ran, so it is the one reply
/// after which the script is sent again, a write included: once, as source,
/// which also fills Redis's script cache without SCRIPT LOAD.  Timeouts,
/// connection failures, ACL errors and every other reply are returned
/// unchanged and are never replayed.
async fn run_script<T: FromRedisValue>(
    connection: &mut BatchedConnection,
    source: &str,
    hash: &str,
    keys: &[String],
    args: &[String],
    run_id: &str,
    fence: Option<&ClusterFence>,
) -> Result<T, RedisError> {
    let placeholder = bound_run_id();
    let command = run_bound_script_command("EVALSHA", hash, keys, args, placeholder, run_id, fence);
    match connection.query_owned(command).await {
        Err(error) if is_noscript(&error) => {
            let command =
                run_bound_script_command("EVAL", source, keys, args, placeholder, run_id, fence);
            connection.query_owned(command).await
        }
        result => result,
    }
}

fn run_bound_script_command(
    command_name: &str,
    script: &str,
    keys: &[String],
    args: &[String],
    placeholder: &str,
    run_id: &str,
    fence: Option<&ClusterFence>,
) -> redis::Cmd {
    let bound = args.iter().map(|arg| {
        if arg == placeholder {
            run_id
        } else {
            arg.as_str()
        }
    });
    // Cmd stores one offset per argument and all its bytes in a second
    // buffer. Allow 20 bytes for the decimal key count.
    let bytes = command_name.len()
        + script.len()
        + 20
        + keys.iter().map(String::len).sum::<usize>()
        + bound.clone().map(str::len).sum::<usize>();
    let extra = if fence.is_some() { 2 } else { 0 };
    let bytes = bytes
        + fence.map_or(0, |f| {
            f.incarnation_key.len() + f.run_key.len() + f.incarnation.len() + run_id.len()
        });
    let mut command = redis::Cmd::with_capacity(3 + keys.len() + args.len() + 2 * extra, bytes);
    command
        .arg(command_name)
        .arg(script)
        .arg((keys.len() + extra) as i64);
    for key in keys {
        command.arg(key);
    }
    if let Some(fence) = fence {
        command.arg(&fence.incarnation_key).arg(&fence.run_key);
    }
    for arg in bound {
        command.arg(arg);
    }
    if let Some(fence) = fence {
        command.arg(&fence.incarnation).arg(run_id);
    }
    command
}

fn is_noscript(error: &RedisError) -> bool {
    error.kind() == redis::ErrorKind::Server(redis::ServerErrorKind::NoScript)
}

#[cfg(test)]
mod tests {
    use super::super::{
        connection_config,
        connector::{Over, with_each_carrier},
    };
    use super::*;
    use mesh_test_support::resp::{ParsedCommand, parse_command};
    use std::{
        collections::VecDeque,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        task::JoinSet,
    };

    with_each_carrier! {
        #[tokio::test]
        expired_renewal_admission_never_dispatches_on_a_ready_lane,
        device_challenge_uses_one_bound_script_and_only_retries_noscript,
        only_a_verified_caller_with_all_scopes_can_read_service_data,
        first_service_lookup_preserves_tenant_and_read_start_on_noscript,
        service_reads_preserve_scope_and_deadlines_on_noscript,
        evalsha_cache_miss_falls_back_once_then_hits_with_identical_bound_inputs,
        evalsha_noperm_is_definite_and_never_falls_back_to_eval,
        evalsha_cache_miss_fallback_shares_one_operation_deadline,
        a_slow_lane_keeps_its_connection,
        severed_lane_fails_once_then_reconnects_only_to_the_same_primary,
        sibling_lanes_probe_after_a_loss_without_failing_their_callers,
        queued_callers_are_measured_against_the_authority_not_the_queue,
        concurrent_loss_observers_release_the_lane_once,
        an_outer_deadline_timeout_releases_the_connection,
        m6c74_slow_lane_reconnect_completes_while_callers_stay_bounded,
        m6c95_callers_behind_a_stalled_sibling_probe_stay_bounded,
        the_admission_and_the_command_share_one_deadline,
        a_write_without_a_readable_answer_is_never_a_definite_failure,
        a_lane_changes_its_carrier_and_no_caller_notices,
    }

    const TEST_DEADLINE: Duration = Duration::from_secs(5);
    const MAX_REQUEST_BYTES: usize = 16 * 1024;
    const MAX_PENDING_REPLIES: usize = 1_024;
    /// Concurrent callers on one lane in the queueing regression.  With the
    /// per-reply delay below, serializing them takes three seconds while any
    /// single reply arrives well inside the two-second operation deadline.
    const QUEUED_CALLERS: usize = 20;
    const QUEUED_REPLY_DELAY: Duration = Duration::from_millis(150);
    /// A stalled authority: one reply takes longer than the operation
    /// deadline even with no other caller queued.
    const STALLED_REPLY_DELAY: Duration = Duration::from_millis(2_600);

    #[test]
    fn bound_script_bytes_keep_keys_and_replace_only_exact_argument_markers() {
        let marker = bound_run_id();
        let embedded = format!("prefix-{marker}");
        let keys = [marker.to_owned(), "key\r\n二".to_owned()];
        let args = [
            marker.to_owned(),
            String::new(),
            embedded.clone(),
            marker.to_owned(),
        ];
        let run = "r".repeat(128);
        for (name, script) in [("EVALSHA", "hash"), ("EVAL", "return ARGV[1]\n")] {
            let command = run_bound_script_command(name, script, &keys, &args, marker, &run, None);
            let expected = redis::cmd(name)
                .arg(script)
                .arg(2)
                .arg(marker)
                .arg("key\r\n二")
                .arg(&run)
                .arg("")
                .arg(&embedded)
                .arg(&run)
                .get_packed_command();
            assert_eq!(command.get_packed_command(), expected);
            let empty = run_bound_script_command(name, script, &[], &[], marker, &run, None);
            assert_eq!(
                empty.get_packed_command(),
                redis::cmd(name).arg(script).arg(0).get_packed_command()
            );
        }
    }

    /// Compare command construction and the copy at batch handoff in isolation.
    /// Run in release mode with --ignored --nocapture on an otherwise idle host.
    #[test]
    #[ignore = "local Redis script command cost, no server required"]
    fn measure_owned_script_command() {
        use std::hint::black_box;

        const CALLS: u32 = 100_000;
        let hash = "a".repeat(40);
        let run = "r".repeat(40);
        let marker = bound_run_id();
        // Field lengths of a fleet device challenge, with a bound run argument.
        let keys = [217, 148, 107, 144, 182, 188, 87, 81, 144].map(|n| "k".repeat(n));
        let mut args = [16, 16, 7, 7, 38, 0, 64, 64, 36, 36].map(|n| "a".repeat(n));
        args[5] = marker.to_owned();
        let previous = || {
            let mut command = redis::cmd("EVALSHA");
            command.arg(&hash).arg(keys.len() as i64);
            for key in &keys {
                command.arg(key);
            }
            for arg in &args {
                command.arg(if arg == marker {
                    run.as_str()
                } else {
                    arg.as_str()
                });
            }
            black_box(&command).clone()
        };
        let owned = || run_bound_script_command("EVALSHA", &hash, &keys, &args, marker, &run, None);
        assert_eq!(
            previous().get_packed_command(),
            owned().get_packed_command()
        );
        let measure = |build: &dyn Fn() -> redis::Cmd| {
            let start = Instant::now();
            for _ in 0..CALLS {
                black_box(build());
            }
            start.elapsed().as_nanos() / u128::from(CALLS)
        };
        for round in 0..6 {
            let (before, after) = if round % 2 == 0 {
                (measure(&previous), measure(&owned))
            } else {
                let after = measure(&owned);
                (measure(&previous), after)
            };
            println!("script command ns/call, previous={before}, owned={after}");
        }
    }

    #[test]
    fn cached_reads_keep_reserved_run_argument_rejection_and_exact_noscript_gate() {
        let placeholder = bound_run_id();
        let reserved = vec![format!("{BOUND_RUN_MARKER}caller-controlled")];
        assert!(matches!(
            reject_reserved_script_args(&reserved, placeholder),
            Err(CatalogError::InvalidInput(
                "script argument starts with a reserved control character"
            ))
        ));

        let noscript = redis::parse_redis_value(b"-NOSCRIPT missing\r\n")
            .expect("NOSCRIPT reply")
            .extract_error()
            .expect_err("NOSCRIPT is an error");
        assert!(is_noscript(&noscript));
        let noperm = redis::parse_redis_value(b"-NOPERM denied\r\n")
            .expect("NOPERM reply")
            .extract_error()
            .expect_err("NOPERM is an error");
        assert!(!is_noscript(&noperm));
    }

    async fn expired_renewal_admission_never_dispatches_on_a_ready_lane(over: Over) {
        let mut server = FakeAuthority::start("lane-run-a").await;
        let catalog = super::super::RedisCatalog::connect_for_recovery(
            &server.url(),
            "test-admission",
            "test-incarnation",
        )
        .await
        .unwrap();
        over.set(&catalog).await;
        let lane = catalog.maintenance_lane();
        let expired = lane
            .query_eval_before::<redis::Value>(
                tokio::time::Instant::now(),
                "return 'expired'",
                &[],
                &[],
                true,
            )
            .await;
        assert!(matches!(expired, Err(CatalogError::Database(e)) if e.is_timeout()));
        // A later command on the same ordered connection witnesses that
        // the expired one never reached the primary.
        lane.query_eval::<redis::Value>("return 'fresh'", &[], &[], true)
            .await
            .unwrap();
        let command = server.next_script_command().await;
        assert_eq!(command.name, "EVALSHA");
        let fresh = redis::Script::new("return 'fresh'");
        assert_eq!(command.args[0], fresh.get_hash().as_bytes());
        assert!(server.script_commands.try_recv().is_err());
        drop(catalog);
        server.shutdown().await;
    }

    async fn device_challenge_uses_one_bound_script_and_only_retries_noscript(over: Over) {
        use crate::{AuthenticatedConsumer, Catalog};
        use uuid::Uuid;

        let mut server = FakeAuthority::start("lane-run-a").await;
        let catalog = super::super::RedisCatalog::connect_for_recovery(
            &server.url(),
            "test-challenge",
            "test-incarnation",
        )
        .await
        .expect("fake catalog");
        over.set(&catalog).await;
        let principal = AuthenticatedConsumer {
            tenant_id: Uuid::from_u128(1),
            principal_id: Uuid::from_u128(2),
        };
        let fingerprint = format!("{:064x}", 5);
        let now = chrono::Utc::now();
        let challenge = || {
            catalog.authorize_device_challenge(
                &principal,
                Uuid::from_u128(3),
                Uuid::from_u128(4),
                &fingerprint,
                now,
                now,
            )
        };
        let script = &*super::super::DEVICE_CHALLENGE_SCRIPT;
        server.script_noscript_once();
        assert!(challenge().await.expect("cold challenge").is_some());
        let first = server.next_script_command().await;
        let second = server.next_script_command().await;
        assert_eq!(first.name, "EVALSHA");
        assert_eq!(first.args[0].as_slice(), script.hash.as_bytes());
        assert_eq!(first.args[1].as_slice(), b"9");
        assert_eq!(first.args[16].as_slice(), b"lane-run-a");
        assert_eq!(second.name, "EVAL");
        assert!(second.args[0].as_slice() == script.source.as_bytes());
        assert!(first.args[1..] == second.args[1..]);
        assert!(server.script_commands.try_recv().is_err());

        assert!(challenge().await.expect("warm challenge").is_some());
        let warm = server.next_script_command().await;
        assert_eq!(warm.name, "EVALSHA");
        assert!(warm.args == first.args);
        assert!(server.script_commands.try_recv().is_err());

        server.script_noperm();
        assert!(matches!(challenge().await, Err(CatalogError::Database(_))));
        assert_eq!(server.next_script_command().await.name, "EVALSHA");
        assert!(server.script_commands.try_recv().is_err());
        drop(catalog);
        server.shutdown().await;
    }

    // A real nested service reply is decoded on both EVALSHA and the
    // definite NOSCRIPT fallback. Keep the grant and identity distinct
    // from the device and service IDs so a swapped field fails the test.
    fn service_reply(group: bool) -> Vec<u8> {
        use uuid::Uuid;
        let [service, tenant, device, principal] = [1, 2, 3, 4].map(Uuid::from_u128);
        let caps = r#"{"operations":["http:invoke"]}"#;
        let identity = format!("*1\r\n*3\r\n+ok\r\n+{tenant}\r\n+{principal}\r\n");
        let devices = format!(
            concat!(
                "*16\r\n+ok\r\n+1\r\n+{}\r\n+{}\r\n+{}\r\n+device\r\n+1\r\n+\r\n+2\r\n+1\r\n",
                "+{}\r\n+http-forward\r\n+service\r\n+{}\r\n+1\r\n+1\r\n"
            ),
            tenant, device, principal, service, caps
        );
        let grant = format!("*5\r\n+ok\r\n+2\r\n+{caps}\r\n+{{}}\r\n+4102444800000000\r\n");
        if group {
            format!(
                "*3\r\n{identity}*1\r\n{devices}*3\r\n*1\r\n+{device}\r\n{grant}*1\r\n+none\r\n"
            )
        } else {
            format!("*2\r\n{identity}*2\r\n{devices}{grant}")
        }
        .into_bytes()
    }

    async fn only_a_verified_caller_with_all_scopes_can_read_service_data(over: Over) {
        use super::super::{
            RESOLVE_CONSUMER_SCRIPT,
            service_owners::{DEVICE_SCRIPT, GROUP_SCRIPT},
        };
        use crate::{OidcError, ServiceOwnerQuery, ServiceQuery};
        use uuid::Uuid;
        let mut server = FakeAuthority::start("lane-run-a").await;
        let catalog = super::super::RedisCatalog::connect_for_recovery(
            &server.url(),
            "test-read-scopes",
            "test-incarnation",
        )
        .await
        .unwrap();
        over.set(&catalog).await;
        let (oidc, token) = crate::oidc::service_verifier();
        let service_id = Uuid::from_u128(1);
        let operation = "http:invoke";
        let caps = [serde_json::json!({"operations":[operation]})];
        let group = ServiceQuery::Group(ServiceOwnerQuery {
            group_id: None,
            service_id,
            service_type: "http-forward",
            operation,
            capabilities: &caps,
        });
        let device = ServiceQuery::Device {
            device_id: Uuid::from_u128(3),
            service_id,
            operation,
            owner: false,
        };
        let read = async |authorization: &str, query| {
            oidc.authenticate_for_service(&catalog, authorization, None, query)
                .await
        };
        assert!(matches!(
            read("", group).await,
            Err(OidcError::MissingBearer)
        ));
        let (_, untrusted) = crate::oidc::service_verifier();
        assert!(matches!(
            read(&untrusted("http:invoke devices:read"), device).await,
            Err(OidcError::InvalidToken)
        ));
        assert!(server.script_commands.try_recv().is_err());
        // Reject each lookup. No command can silently fall through to a
        // second path or use an earlier caller.
        server.script_noperm();
        for (query, script) in [(group, &*GROUP_SCRIPT), (device, &*DEVICE_SCRIPT)] {
            for scope in [
                "",
                "devices:read",
                "http:invoke",
                "devices:read http:invoke",
            ] {
                assert!(matches!(
                    read(&token(scope), query).await,
                    Err(OidcError::Catalog(CatalogError::Database(_)))
                ));
                let expected = if scope == "devices:read http:invoke" {
                    script
                } else {
                    &*RESOLVE_CONSUMER_SCRIPT
                };
                let cmd = server.next_script_command().await;
                assert_eq!(cmd.name, "EVALSHA");
                assert_eq!(cmd.args[0], expected.hash.as_bytes());
                assert!(server.script_commands.try_recv().is_err());
            }
        }
        drop(catalog);
        server.shutdown().await;
    }

    async fn first_service_lookup_preserves_tenant_and_read_start_on_noscript(over: Over) {
        use crate::{Catalog, ServiceOwnerQuery, ServiceQuery};
        use uuid::Uuid;
        let mut server = FakeAuthority::start("lane-run-a").await;
        let catalog = super::super::RedisCatalog::connect_for_recovery(
            &server.url(),
            "test-first-read",
            "test-incarnation",
        )
        .await
        .expect("fake catalog");
        over.set(&catalog).await;
        let service_id = Uuid::from_u128(1);
        let tenant = Uuid::from_u128(2);
        let device_id = Uuid::from_u128(3);
        let operation = "http:invoke";
        let caps = [serde_json::json!({"operations":[operation]})];
        let group = ServiceQuery::Group(ServiceOwnerQuery {
            group_id: None,
            service_id,
            service_type: "http-forward",
            operation,
            capabilities: &caps,
        });
        let device = ServiceQuery::Device {
            device_id,
            service_id,
            operation,
            owner: false,
        };
        let started = chrono::Utc::now();
        let read = |tenant, query| {
            catalog.resolve_consumer_for_service(
                "https://issuer.example",
                "subject",
                tenant,
                query,
                started,
            )
        };
        let check = |result: Option<(crate::AuthenticatedConsumer, Option<crate::ServiceRead>)>,
                     group: bool| {
            let (principal, Some(snapshot)) = result.unwrap() else {
                panic!("missing service reply")
            };
            assert_eq!(principal.tenant_id, tenant);
            assert_eq!(principal.principal_id, Uuid::from_u128(4));
            let grant = match snapshot {
                crate::ServiceRead::Device(pin) => {
                    assert!(!group);
                    assert_eq!(pin.device.unwrap().device_id, device_id);
                    pin.grant.unwrap()
                }
                crate::ServiceRead::Group(members) => {
                    assert!(group);
                    assert_eq!(members.visible[0].device_id, device_id);
                    let (grant, owner) = members.authorized.unwrap().remove(&device_id).unwrap();
                    assert!(owner.is_none());
                    grant
                }
            };
            assert_eq!(grant.revision, 2);
            assert_eq!(grant.read_started_at, started);
            assert!(grant.permits(
                &principal,
                device_id,
                service_id,
                operation,
                chrono::Utc::now()
            ));
        };
        for (query, script, keys) in [
            (group, &*super::super::service_owners::GROUP_SCRIPT, 3_usize),
            (
                device,
                &*super::super::service_owners::DEVICE_SCRIPT,
                1_usize,
            ),
        ] {
            server.script_noscript_once();
            check(read(Some(tenant), query).await.unwrap(), keys == 3);
            let first = server.next_script_command().await;
            let retry = server.next_script_command().await;
            assert_eq!(first.name, "EVALSHA");
            assert_eq!(first.args[0], script.hash.as_bytes());
            assert_eq!(first.args[1], keys.to_string().as_bytes());
            assert_eq!(retry.name, "EVAL");
            assert!(retry.args[0].as_slice() == script.source.as_bytes());
            assert!(first.args[1..] == retry.args[1..]);
            let args = &first.args[2 + keys..];
            assert_eq!(args[1], tenant.to_string().as_bytes());
            assert!(args[2].is_empty());
            let read_start = started.timestamp_micros().to_string();
            if keys == 3 {
                assert_eq!(args[3], service_id.to_string().as_bytes());
                assert_eq!(args[12], read_start.as_bytes());
                assert_eq!(args[14], b"lane-run-a");
                assert_eq!(args[16], operation.as_bytes());
            } else {
                assert_eq!(args[11], device_id.to_string().as_bytes());
                assert_eq!(args[13], read_start.as_bytes());
                assert_eq!(args[16], service_id.to_string().as_bytes());
            }
            assert!(server.script_commands.try_recv().is_err());
            check(read(None, query).await.unwrap(), keys == 3);
            let warm = server.next_script_command().await;
            assert_eq!(warm.name, "EVALSHA");
            assert_eq!(warm.args[0], script.hash.as_bytes());
            assert!(warm.args[3 + keys].is_empty());
            assert!(server.script_commands.try_recv().is_err());
        }
        // A catalog error is terminal for this request. Do not retry
        // identity or selection independently after an uncertain read.
        server.script_noperm();
        for query in [device, group] {
            assert!(matches!(
                read(None, query).await,
                Err(CatalogError::Database(_))
            ));
            assert_eq!(server.next_script_command().await.name, "EVALSHA");
            assert!(server.script_commands.try_recv().is_err());
        }
        drop(catalog);
        server.shutdown().await;
    }

    async fn service_reads_preserve_scope_and_deadlines_on_noscript(over: Over) {
        use crate::{AuthenticatedConsumer, Catalog};
        use uuid::Uuid;
        let mut server = FakeAuthority::start("lane-run-a").await;
        let catalog = super::super::RedisCatalog::connect_for_recovery(
            &server.url(),
            "test-service",
            "test-incarnation",
        )
        .await
        .expect("fake catalog");
        over.set(&catalog).await;
        let principal = AuthenticatedConsumer {
            tenant_id: Uuid::from_u128(1),
            principal_id: Uuid::from_u128(2),
        };
        let device = Uuid::from_u128(3);
        let service = Uuid::from_u128(4);
        let read_at = chrono::Utc::now();
        let assert_retry =
            async |server: &mut FakeAuthority, script: &CachedReadOnlyScript, keys: &[u8]| {
                let first = server.next_script_command().await;
                let second = server.next_script_command().await;
                assert_eq!(first.name, "EVALSHA");
                assert_eq!(first.args[0].as_slice(), script.hash.as_bytes());
                assert_eq!(first.args[1].as_slice(), keys);
                assert_eq!(second.name, "EVAL");
                assert!(second.args[0].as_slice() == script.source.as_bytes());
                assert!(first.args[1..] == second.args[1..]);
                assert!(server.script_commands.try_recv().is_err());
                first
            };
        server.script_noscript_once();
        assert_eq!(
            catalog
                .visible_device_and_grant(&principal, device, service, read_at)
                .await
                .expect("lookup"),
            (None, None)
        );
        let first = assert_retry(&mut server, &super::super::VISIBLE_GRANT_SCRIPT, b"6").await;
        assert_eq!(
            first.args.last().unwrap().as_slice(),
            service.to_string().as_bytes()
        );

        server.script_noscript_once();
        assert!(
            catalog
                .authorized_owner(&principal, device, service, "http:invoke", read_at)
                .await
                .expect("lookup")
                .is_none()
        );
        let first = assert_retry(&mut server, &super::super::AUTHORIZED_OWNER_SCRIPT, b"8").await;
        assert_eq!(first.args[15].as_slice(), b"lane-run-a");
        assert_eq!(first.args[16].as_slice(), b"http:invoke");
        drop(catalog);
        server.shutdown().await;
    }

    async fn evalsha_cache_miss_falls_back_once_then_hits_with_identical_bound_inputs(over: Over) {
        let mut server = FakeAuthority::start("lane-run-a").await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = verified_lane(&connector, "lane-run-a", &group).await;
        let script = CachedReadOnlyScript::new("return ARGV[1]");
        let keys = vec!["key-one".to_owned(), "key-two".to_owned()];
        let args = vec![bound_run_id().to_owned(), "arg-two".to_owned()];

        server.script_noscript_once();
        assert_eq!(
            lane.query_evalsha::<String>(&script, &keys, &args)
                .await
                .expect("NOSCRIPT fallback reply"),
            "OK"
        );
        let first = server.next_script_command().await;
        let second = server.next_script_command().await;
        assert_eq!(first.name, "EVALSHA");
        assert_eq!(second.name, "EVAL");
        assert_eq!(first.args[0].as_slice(), script.hash.as_bytes());
        assert_eq!(first.args[1].as_slice(), b"2");
        assert_eq!(&first.args[1..], &second.args[1..]);
        assert_eq!(first.args[2].as_slice(), b"key-one");
        assert_eq!(first.args[3].as_slice(), b"key-two");
        assert_eq!(first.args[4].as_slice(), b"lane-run-a");
        assert_eq!(first.args[5].as_slice(), b"arg-two");
        assert_eq!(second.args[0].as_slice(), b"return ARGV[1]");

        assert_eq!(
            lane.query_evalsha::<String>(&script, &keys, &args)
                .await
                .expect("cached EVALSHA reply"),
            "OK"
        );
        let third = server.next_script_command().await;
        assert_eq!(third.name, "EVALSHA");
        assert_eq!(&first.args[1..], &third.args[1..]);
        server.shutdown().await;
    }

    async fn evalsha_noperm_is_definite_and_never_falls_back_to_eval(over: Over) {
        let mut server = FakeAuthority::start("lane-run-a").await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = verified_lane(&connector, "lane-run-a", &group).await;
        let script = CachedReadOnlyScript::new("return 'ok'");
        server.script_noperm();

        let error = lane
            .query_evalsha::<String>(&script, &[], &[])
            .await
            .expect_err("NOPERM must be returned");
        match error {
            CatalogError::Database(error) => assert_eq!(
                error.kind(),
                redis::ErrorKind::Server(redis::ServerErrorKind::NoPerm)
            ),
            other => panic!("NOPERM reported as {other:?}"),
        }
        assert_eq!(server.next_script_command().await.name, "EVALSHA");
        assert!(matches!(
            server.script_commands.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        server.shutdown().await;
    }

    async fn evalsha_cache_miss_fallback_shares_one_operation_deadline(over: Over) {
        let mut server = FakeAuthority::start("lane-run-a").await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = verified_lane(&connector, "lane-run-a", &group).await;
        let script = CachedReadOnlyScript::new("return 'ok'");
        server.script_noscript_once();
        server.set_reply_delay(Duration::from_millis(1_500));

        let started = tokio::time::Instant::now();
        let result = lane.query_evalsha::<String>(&script, &[], &[]).await;
        let elapsed = started.elapsed();
        match result {
            Err(CatalogError::Database(error)) => assert!(
                timed_out(&error),
                "fallback deadline reported {error} instead of timeout"
            ),
            other => panic!("fallback exceeded one operation deadline: {other:?}"),
        }
        assert!(
            elapsed < REDIS_OPERATION_TIMEOUT + DEADLINE_SLACK,
            "EVAL fallback restarted the deadline: {elapsed:?}"
        );
        assert_eq!(server.next_script_command().await.name, "EVALSHA");
        assert_eq!(server.next_script_command().await.name, "EVAL");
        server.shutdown().await;
    }

    #[derive(Clone)]
    struct FakeReplies {
        run_id: watch::Receiver<String>,
        reply_delay_ms: Arc<AtomicU64>,
        script_requests: mpsc::Sender<ParsedCommand>,
        script_noscript_once: Arc<AtomicBool>,
        malformed_ping: Arc<AtomicBool>,
        script_noperm: Arc<AtomicBool>,
        script_reply: watch::Receiver<Option<&'static [u8]>>,
    }

    /// A bounded RESP2 authority double. It supports the redis-rs handshake,
    /// PING, INFO and scripted read replies, and can sever any accepted
    /// connection while keeping its listener.
    struct FakeAuthority {
        port: u16,
        /// The `run_id` every later `INFO` reply reports.
        run_id: watch::Sender<String>,
        /// Delay applied to every reply, measured from the command's arrival.
        /// Replies stay in command order but are delayed concurrently, like a
        /// network path that adds latency to each reply rather than a server
        /// that spends that long on each command.
        reply_delay_ms: Arc<AtomicU64>,
        /// Connections accepted so far.
        accepted: Arc<AtomicUsize>,
        /// Sever requests for the accept task, which owns the connections.
        severs: mpsc::Sender<Sever>,
        script_noscript_once: Arc<AtomicBool>,
        malformed_ping: Arc<AtomicBool>,
        script_noperm: Arc<AtomicBool>,
        /// What every script is answered with, bytes and all.
        script_reply: watch::Sender<Option<&'static [u8]>>,
        script_commands: mpsc::Receiver<ParsedCommand>,
        active: Arc<AtomicUsize>,
        shutdown: Option<oneshot::Sender<()>>,
        task: Option<tokio::task::JoinHandle<()>>,
    }

    /// Which accepted connections to sever.  The reply says whether the
    /// request named connections that could be severed.
    enum Sever {
        One(usize, oneshot::Sender<bool>),
        All(oneshot::Sender<bool>),
    }

    impl FakeAuthority {
        async fn start(run_id: &str) -> Self {
            Self::start_with_reply_delay(run_id, Duration::ZERO).await
        }

        async fn start_with_reply_delay(run_id: &str, reply_delay: Duration) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind fake authority");
            let port = listener
                .local_addr()
                .expect("fake authority address")
                .port();
            let (run_id, served_run_id) = watch::channel(run_id.to_owned());
            let reply_delay_ms = Arc::new(AtomicU64::new(
                u64::try_from(reply_delay.as_millis()).expect("bounded reply delay"),
            ));
            let accepted = Arc::new(AtomicUsize::new(0));
            let (severs, sever_requests) = mpsc::channel(8);
            let script_noscript_once = Arc::new(AtomicBool::new(false));
            let malformed_ping = Arc::new(AtomicBool::new(false));
            let script_noperm = Arc::new(AtomicBool::new(false));
            let (script_reply, served_script_reply) = watch::channel(None);
            let (script_requests, script_commands) = mpsc::channel(32);
            let active = Arc::new(AtomicUsize::new(0));
            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            let task = tokio::spawn(run_fake_authority(
                listener,
                FakeReplies {
                    run_id: served_run_id,
                    reply_delay_ms: Arc::clone(&reply_delay_ms),
                    script_requests,
                    script_noscript_once: Arc::clone(&script_noscript_once),
                    malformed_ping: Arc::clone(&malformed_ping),
                    script_noperm: Arc::clone(&script_noperm),
                    script_reply: served_script_reply,
                },
                Arc::clone(&accepted),
                sever_requests,
                Arc::clone(&active),
                shutdown_rx,
            ));
            Self {
                port,
                run_id,
                reply_delay_ms,
                accepted,
                severs,
                script_noscript_once,
                malformed_ping,
                script_noperm,
                script_reply,
                script_commands,
                active,
                shutdown: Some(shutdown_tx),
                task: Some(task),
            }
        }

        fn set_reply_delay(&self, reply_delay: Duration) {
            self.reply_delay_ms.store(
                u64::try_from(reply_delay.as_millis()).expect("bounded reply delay"),
                Ordering::Release,
            );
        }

        fn script_noscript_once(&self) {
            self.script_noscript_once.store(true, Ordering::Release);
        }

        fn script_noperm(&self) {
            self.script_noperm.store(true, Ordering::Release);
        }

        async fn next_script_command(&mut self) -> ParsedCommand {
            tokio::time::timeout(TEST_DEADLINE, self.script_commands.recv())
                .await
                .expect("script command observation deadline")
                .expect("fake authority script command channel")
        }

        fn url(&self) -> String {
            format!("redis://127.0.0.1:{}/", self.port)
        }

        /// Connections accepted so far, in accept order.
        fn accepted(&self) -> usize {
            self.accepted.load(Ordering::Acquire)
        }

        async fn set_run_id(&self, run_id: &str) {
            self.run_id.send_replace(run_id.to_owned());
        }

        /// Sever the connection with this accept index and wait until the
        /// server has dropped it.  The listener keeps accepting.
        async fn sever(&self, index: usize) {
            let before = self.active.load(Ordering::Acquire);
            let (reply, severed) = oneshot::channel();
            self.severs
                .send(Sever::One(index, reply))
                .await
                .expect("fake authority is running");
            assert!(
                severed.await.expect("fake authority answered"),
                "connection index was accepted, not yet severed, and its task is live"
            );
            self.wait_active(before - 1).await;
        }

        /// Sever every live connection and wait until all are dropped.
        async fn sever_all(&self) {
            let (reply, severed) = oneshot::channel();
            self.severs
                .send(Sever::All(reply))
                .await
                .expect("fake authority is running");
            severed.await.expect("fake authority answered");
            self.wait_active(0).await;
        }

        async fn wait_active(&self, expected: usize) {
            let deadline = tokio::time::Instant::now() + TEST_DEADLINE;
            while self.active.load(Ordering::Acquire) != expected {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "fake authority did not sever its connections"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        async fn shutdown(mut self) {
            if let Some(shutdown) = self.shutdown.take() {
                let _ = shutdown.send(());
            }
            if let Some(task) = self.task.take() {
                tokio::time::timeout(TEST_DEADLINE, task)
                    .await
                    .expect("fake authority shutdown deadline")
                    .expect("fake authority task");
            }
        }
    }

    async fn run_fake_authority(
        listener: TcpListener,
        replies: FakeReplies,
        accepted: Arc<AtomicUsize>,
        mut sever_requests: mpsc::Receiver<Sever>,
        active: Arc<AtomicUsize>,
        mut shutdown: oneshot::Receiver<()>,
    ) {
        let mut connections = JoinSet::new();
        // One sever handle per accepted connection, in accept order.
        let mut severs: Vec<Option<oneshot::Sender<()>>> = Vec::new();
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    connections.abort_all();
                    while connections.join_next().await.is_some() {}
                    return;
                }
                accepted_stream = listener.accept() => {
                    let Ok((stream, _)) = accepted_stream else { return; };
                    let (sever_tx, sever_rx) = oneshot::channel();
                    active.fetch_add(1, Ordering::AcqRel);
                    severs.push(Some(sever_tx));
                    accepted.store(severs.len(), Ordering::Release);
                    connections.spawn(serve_fake_connection(
                        stream,
                        replies.clone(),
                        sever_rx,
                        Arc::clone(&active),
                    ));
                }
                Some(request) = sever_requests.recv() => match request {
                    Sever::One(index, reply) => {
                        let severed = severs
                            .get_mut(index)
                            .and_then(Option::take)
                            .is_some_and(|sever| sever.send(()).is_ok());
                        let _ = reply.send(severed);
                    }
                    Sever::All(reply) => {
                        let mut severed = false;
                        for sever in severs.iter_mut().filter_map(Option::take) {
                            severed |= sever.send(()).is_ok();
                        }
                        let _ = reply.send(severed);
                    }
                },
                Some(_) = connections.join_next() => {}
            }
        }
    }

    async fn serve_fake_connection(
        mut stream: TcpStream,
        replies: FakeReplies,
        mut sever: oneshot::Receiver<()>,
        active: Arc<AtomicUsize>,
    ) {
        let mut pending = Vec::new();
        let mut buffer = [0_u8; 1024];
        // Replies due in command order; each is written once its own delay,
        // counted from the command's arrival, has elapsed.
        let mut due: VecDeque<(tokio::time::Instant, Vec<u8>)> = VecDeque::new();
        loop {
            let next_due = due.front().map(|(at, _)| *at);
            tokio::select! {
                // Dropping the stream is the injected transport loss.
                _ = &mut sever => break,
                read = stream.read(&mut buffer) => {
                    let read = match read {
                        Ok(0) | Err(_) => break,
                        Ok(read) => read,
                    };
                    pending.extend_from_slice(&buffer[..read]);
                    if pending.len() > MAX_REQUEST_BYTES {
                        break;
                    }
                    let delay = Duration::from_millis(replies.reply_delay_ms.load(Ordering::Acquire));
                    let arrived = tokio::time::Instant::now();
                    while let Some((command, consumed)) = parse_command(&pending) {
                        pending.drain(..consumed);
                        let reply = match command.name.as_str() {
                            "CLIENT" => b"+OK\r\n".to_vec(),
                            "PING" if replies.malformed_ping.swap(false, Ordering::AcqRel) => b"?bad\r\n".to_vec(),
                            "PING" => b"+PONG\r\n".to_vec(),
                            "INFO" => {
                                let body =
                                    format!("# Server\r\nrun_id:{}\r\n", *replies.run_id.borrow());
                                format!("${}\r\n{body}\r\n", body.len()).into_bytes()
                            }
                            "EVALSHA" | "EVAL" => {
                                let cached = command.name == "EVALSHA";
                                let matches_script = |script: &CachedReadOnlyScript| command.args.first().is_some_and(|arg| {
                                    arg.as_slice() == script.hash.as_bytes()
                                        || arg.as_slice() == script.source.as_bytes()
                                });
                                let challenge = matches_script(&super::super::DEVICE_CHALLENGE_SCRIPT);
                                let visible_service = matches_script(&super::super::VISIBLE_GRANT_SCRIPT);
                                let member_owner = matches_script(&super::super::AUTHORIZED_OWNER_SCRIPT);
                                let device = matches_script(&super::super::service_owners::DEVICE_SCRIPT);
                                let group = matches_script(&super::super::service_owners::GROUP_SCRIPT);
                                let _ = replies.script_requests.try_send(command);
                                let fixed = *replies.script_reply.borrow();
                                if let Some(fixed) = fixed {
                                    fixed.to_vec()
                                } else if cached && replies.script_noperm.load(Ordering::Acquire) {
                                    b"-NOPERM script command denied\r\n".to_vec()
                                } else if cached && replies.script_noscript_once.swap(false, Ordering::AcqRel) {
                                    b"-NOSCRIPT script not cached\r\n".to_vec()
                                } else if group||device {
                                    service_reply(group)
                                } else if visible_service {
                                    b"*2\r\n*1\r\n+none\r\n*1\r\n+none\r\n".to_vec()
                                } else if member_owner {
                                    b"*1\r\n*1\r\n+none\r\n".to_vec()
                                } else if challenge {
                                    // A grant with no current owner or matching credential.
                                    b"*3\r\n*5\r\n+ok\r\n+42\r\n+{\"operations\":[]}\r\n+{}\r\n+4102444800000000\r\n*1\r\n+none\r\n*1\r\n+none\r\n".to_vec()
                                } else {
                                    b"+OK\r\n".to_vec()
                                }
                            }
                            _ => b"-ERR unsupported fake authority command\r\n".to_vec(),
                        };
                        due.push_back((arrived + delay, reply));
                    }
                    if due.len() > MAX_PENDING_REPLIES {
                        break;
                    }
                }
                _ = async {
                    match next_due {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    let Some((_, reply)) = due.pop_front() else { continue };
                    if stream.write_all(&reply).await.is_err() {
                        break;
                    }
                }
            }
        }
        active.fetch_sub(1, Ordering::AcqRel);
    }

    async fn verified_lane(
        connector: &Connector,
        expected_run_id: &str,
        group: &Arc<LaneGroup>,
    ) -> AuthorityLane {
        let (connection, run_id) = tokio::time::timeout(TEST_DEADLINE, connector.open())
            .await
            .expect("bounded startup connection")
            .expect("verified startup connection");
        assert_eq!(run_id, expected_run_id);
        AuthorityLane::new(connector.clone(), connection, run_id, Arc::clone(group))
    }

    /// A lane whose startup connection has no redis-rs response timeout, so
    /// a stalled reply can only be observed by the lane's own outer deadline
    /// in [`AuthorityLane::execute`].  With the production configuration the
    /// two deadlines are equal and which one fires is decided by timer ticks
    /// and scheduling (M7-C113, M5-C17); this makes the outer one certain.
    /// The lane's own reconnects still use the production configuration.
    /// The transport has one deadline, so there it is a lane like any.
    async fn lane_with_outer_deadline_only(
        connector: &Connector,
        run_id: &str,
        group: &Arc<LaneGroup>,
    ) -> AuthorityLane {
        let connection = open_with_outer_deadline_only(connector, run_id).await;
        AuthorityLane::new(
            connector.clone(),
            connection,
            run_id.to_owned(),
            Arc::clone(group),
        )
    }

    async fn open_with_outer_deadline_only(
        connector: &Connector,
        run_id: &str,
    ) -> BatchedConnection {
        let Connector::RedisRs(with) = connector else {
            let (connection, observed_run_id) =
                tokio::time::timeout(TEST_DEADLINE, connector.open())
                    .await
                    .expect("bounded startup connection")
                    .expect("verified startup connection");
            assert_eq!(observed_run_id, run_id);
            return connection;
        };
        let config = redis::AsyncConnectionConfig::new().set_response_timeout(None);
        let connection = tokio::time::timeout(
            TEST_DEADLINE,
            with.client
                .get_multiplexed_async_connection_with_config(&config),
        )
        .await
        .expect("bounded startup connection")
        .expect("startup connection without a response timeout");
        BatchedConnection::new(connection)
    }

    /// Queue [`QUEUED_CALLERS`] pings behind a reply that takes
    /// [`QUEUED_REPLY_DELAY`] and require that every one succeeds, well
    /// inside the authority deadline, on the one connection the lane holds.
    ///
    /// Run twice by the test below: on the outer-deadline-only startup
    /// connection, and again on the lane's own reconnected connection, which
    /// carries the **production** redis-rs response timeout. The second run is
    /// the review follow-up to M5-C17: the rewrite had moved the whole
    /// queued-caller phase onto a connection with no redis-rs timeout, so the
    /// production configuration's queueing was no longer measured.
    async fn assert_queued_callers_share_one_connection(
        server: &FakeAuthority,
        lane: &Arc<AuthorityLane>,
        context: &str,
    ) {
        let accepted = server.accepted();
        server.set_reply_delay(QUEUED_REPLY_DELAY);
        let started = tokio::time::Instant::now();
        let mut callers = JoinSet::new();
        for _ in 0..QUEUED_CALLERS {
            let lane = Arc::clone(lane);
            callers.spawn(async move { ping(&lane).await });
        }
        let mut replies = Vec::with_capacity(QUEUED_CALLERS);
        while let Some(joined) = callers.join_next().await {
            replies.push(joined.expect("queued caller task"));
        }
        let elapsed = started.elapsed();
        let failures: Vec<String> = replies
            .iter()
            .filter_map(|reply| reply.as_ref().err().map(ToString::to_string))
            .collect();
        assert!(
            failures.is_empty(),
            "{context}: {} of {QUEUED_CALLERS} queued callers failed after {elapsed:?} \
             although every reply took {QUEUED_REPLY_DELAY:?}: {failures:?}",
            failures.len()
        );
        assert!(
            elapsed < REDIS_OPERATION_TIMEOUT,
            "{context}: queued callers took {elapsed:?}; the lane serialized them behind \
             each other"
        );
        assert_eq!(
            server.accepted(),
            accepted,
            "{context}: queueing must not open connections"
        );
        server.set_reply_delay(Duration::ZERO);
    }

    /// Drive one stalled command and require that it is reported as a
    /// timeout, is never retried or reconnected in place, and *releases* the
    /// lane: the release is read from the lane itself (the group loss
    /// generation it advances and the empty connection slot), not inferred
    /// from how many connections the fake authority later accepts.
    async fn assert_stall_times_out_and_releases(
        server: &FakeAuthority,
        lane: &AuthorityLane,
        group: &LaneGroup,
        context: &str,
    ) {
        let accepted = server.accepted();
        let generation = group.loss_generation.load(Ordering::Acquire);
        server.set_reply_delay(STALLED_REPLY_DELAY);
        let stalled_started = tokio::time::Instant::now();
        match ping(lane).await {
            Err(CatalogError::Database(error)) => assert!(
                timed_out(&error) && !error.is_connection_dropped(),
                "{context}: stalled authority reported {error} instead of a timeout"
            ),
            other => panic!("{context}: stalled authority reported {other:?} instead of a timeout"),
        }
        assert!(
            stalled_started.elapsed() >= REDIS_OPERATION_TIMEOUT,
            "{context}: the authority deadline fired before the documented bound"
        );
        assert_eq!(
            group.loss_generation.load(Ordering::Acquire),
            generation + 1,
            "{context}: the timed-out command must release the lane's connection"
        );
        assert!(
            !lane.inspect().await.connected,
            "{context}: the lane kept a connection that still owes the stalled reply"
        );
        assert_eq!(
            server.accepted(),
            accepted,
            "{context}: a timeout never reconnects in place"
        );
        server.set_reply_delay(Duration::ZERO);
        assert_eq!(
            ping(lane).await.unwrap_or_else(|error| panic!(
                "{context}: the command after a timeout must re-verify the primary: {error}"
            )),
            "PONG"
        );
        assert_eq!(
            server.accepted(),
            accepted + 1,
            "{context}: exactly one fresh connection replaces the released one"
        );
    }

    async fn ping(lane: &AuthorityLane) -> Result<String, CatalogError> {
        tokio::time::timeout(TEST_DEADLINE, lane.query::<String>(&redis::cmd("PING")))
            .await
            .expect("bounded lane command")
    }

    fn assert_lost(result: Result<String, CatalogError>, context: &str) {
        match result {
            Err(CatalogError::Database(error)) if lane_lost(&error) => {}
            Err(other) => panic!("{context}: reported {other} instead of a transport loss"),
            Ok(reply) => panic!("{context}: succeeded with {reply} on a severed connection"),
        }
    }

    /// The lane learns that its idle connection was severed.  With redis-rs
    /// that takes a caller, whose command fails.  The transport has seen it
    /// by itself, so there nobody's does.
    async fn discover_the_loss(over: Over, lane: &AuthorityLane, context: &str) {
        if over == Over::RedisRs {
            return assert_lost(ping(lane).await, context);
        }
        let Ok(Verified::Ready(admitted)) = lane.verify(None).await else {
            panic!("{context}: the lane has no connection");
        };
        let until = tokio::time::Instant::now() + TEST_DEADLINE;
        while !admitted.connection.is_lost() {
            assert!(tokio::time::Instant::now() < until, "{context}: not seen");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        lane.release_lost(admitted.connection_generation).await;
    }

    /// Redis answers, only not in time for all.  Those that miss their
    /// deadline fail alone, and the lane keeps the connection: a new one is
    /// no faster, and the others on it would fail too (M6-C892).
    async fn a_slow_lane_keeps_its_connection(over: Over) {
        let server = FakeAuthority::start("lane-run-a").await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = Arc::new(verified_lane(&connector, "lane-run-a", &group).await);
        let before = lane.inspect().await.connection_generation;
        server.set_reply_delay(Duration::from_millis(1_800));
        let mut callers = JoinSet::new();
        for number in 0..12 {
            let lane = Arc::clone(&lane);
            callers.spawn(async move {
                // The first two each go alone, and the others together.
                tokio::time::sleep(Duration::from_millis(number * 20)).await;
                ping(&lane).await
            });
        }
        let (mut answered, mut late) = (0, 0);
        while let Some(joined) = callers.join_next().await {
            match joined.expect("caller task") {
                Ok(_) => answered += 1,
                Err(CatalogError::Database(error)) if timed_out(&error) => late += 1,
                Err(error) => panic!("reported {error} instead of a timeout"),
            }
        }
        assert_eq!((answered, late), (2, 10));
        assert_eq!(group.loss_generation.load(Ordering::Acquire), 0);
        assert_eq!(lane.inspect().await.connection_generation, before);
        // What it still owes comes first, and then the next has its answer.
        server.set_reply_delay(Duration::ZERO);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(ping(&lane).await.expect("the same connection"), "PONG");
        assert_eq!(server.accepted(), 1);
        server.shutdown().await;
    }

    async fn severed_lane_fails_once_then_reconnects_only_to_the_same_primary(over: Over) {
        let server = FakeAuthority::start("lane-run-a").await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = verified_lane(&connector, "lane-run-a", &group).await;
        assert_eq!(ping(&lane).await.expect("healthy lane"), "PONG");
        assert_eq!(server.accepted(), 1);

        server.sever_all().await;
        discover_the_loss(over, &lane, "severed lane").await;
        assert_eq!(
            server.accepted(),
            1,
            "the failed command must neither retry nor reconnect"
        );

        server.set_run_id("lane-run-b").await;
        for _ in 0..2 {
            let refused = ping(&lane)
                .await
                .expect_err("a changed primary identity must be refused");
            assert!(
                matches!(refused, CatalogError::Conflict(RUN_ID_CONFLICT)),
                "changed primary reported {refused}"
            );
        }
        assert_eq!(
            server.accepted(),
            3,
            "each refused reconnect verifies identity on a fresh connection"
        );

        server.set_run_id("lane-run-a").await;
        assert_eq!(ping(&lane).await.expect("same primary reconnects"), "PONG");
        assert_eq!(
            ping(&lane).await.expect("reconnected lane is reused"),
            "PONG"
        );
        assert_eq!(server.accepted(), 4);
        server.shutdown().await;
    }

    async fn sibling_lanes_probe_after_a_loss_without_failing_their_callers(over: Over) {
        let server = FakeAuthority::start("lane-run-a").await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let discovering = verified_lane(&connector, "lane-run-a", &group).await;
        let severed_sibling = verified_lane(&connector, "lane-run-a", &group).await;
        let live_sibling = verified_lane(&connector, "lane-run-a", &group).await;
        assert_eq!(server.accepted(), 3);

        // Connections 0 and 1 are lost by the same event; connection 2 stays.
        server.sever(0).await;
        server.sever(1).await;
        discover_the_loss(over, &discovering, "discovering lane").await;
        assert_eq!(server.accepted(), 3, "discovery never reconnects in place");

        assert_eq!(
            ping(&severed_sibling)
                .await
                .expect("a severed sibling reconnects before its caller's command"),
            "PONG"
        );
        assert_eq!(
            server.accepted(),
            4,
            "the severed sibling opened one connection"
        );
        assert_eq!(
            ping(&live_sibling)
                .await
                .expect("a live sibling passes its probe and keeps its connection"),
            "PONG"
        );
        assert_eq!(
            server.accepted(),
            4,
            "the live sibling opened no connection"
        );

        assert_eq!(
            ping(&discovering)
                .await
                .expect("the discovering lane reconnects on its next command"),
            "PONG"
        );
        assert_eq!(server.accepted(), 5);
        for lane in [&discovering, &severed_sibling, &live_sibling] {
            assert_eq!(ping(lane).await.expect("verified lanes are reused"), "PONG");
        }
        assert_eq!(server.accepted(), 5, "no further probe reconnects");
        server.shutdown().await;
    }

    fn timed_out(error: &RedisError) -> bool {
        error.is_timeout()
    }

    /// M7-C32 regression: callers queued on one lane must be measured
    /// against the authority's reply, not against each other.  Twenty
    /// callers whose replies each take 150 ms would take three seconds if the
    /// lane served them one at a time, so the last of them would report a
    /// two-second "authority timeout" that Redis never caused.  A genuinely
    /// stalled reply and a severed connection must still fail closed, with
    /// distinguishable transport classes and no reconnect in place.
    ///
    /// M5-C17: the stalled reply is driven twice.  First on a startup
    /// connection without a redis-rs response timeout, so the lane's outer
    /// deadline is certain to be the one that fires -- the path that kept the
    /// connection before f3aaba9 and failed this test only when load let the
    /// outer timer win a tick race.  Then on the lane's own reconnected
    /// connection, where the production configuration makes the two
    /// deadlines equal and either may fire.  Each stall must release the lane.
    async fn queued_callers_are_measured_against_the_authority_not_the_queue(over: Over) {
        let server = FakeAuthority::start_with_reply_delay("lane-run-a", QUEUED_REPLY_DELAY).await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = Arc::new(lane_with_outer_deadline_only(&connector, "lane-run-a", &group).await);
        assert_eq!(server.accepted(), 1);

        assert_queued_callers_share_one_connection(
            &server,
            &lane,
            "outer-deadline-only connection",
        )
        .await;

        // A reply that genuinely exceeds the deadline is a timeout, reported
        // as such rather than as a severed connection.  The stalled command
        // is never retried; the lane releases the connection so the next
        // command re-verifies the primary before it is trusted again.
        assert_stall_times_out_and_releases(&server, &lane, &group, "outer deadline").await;
        assert_eq!(server.accepted(), 2);
        assert_stall_times_out_and_releases(&server, &lane, &group, "production deadlines").await;
        assert_eq!(server.accepted(), 3);
        // The lane now holds its own reconnected connection, which carries the
        // production redis-rs response timeout: queueing is measured there too.
        assert_queued_callers_share_one_connection(&server, &lane, "production connection").await;
        assert_eq!(server.accepted(), 3);

        // A severed connection is a transport loss, never a timeout, and the
        // discovering command fails closed exactly once.
        server.sever_all().await;
        if over == Over::RedisRs {
            match ping(&lane).await {
                Err(CatalogError::Database(error)) => assert!(
                    lane_lost(&error) && !timed_out(&error),
                    "severed lane reported {error} instead of a transport loss"
                ),
                other => panic!("severed lane reported {other:?} instead of a transport loss"),
            }
        } else {
            discover_the_loss(over, &lane, "severed lane").await;
        }
        assert_eq!(
            server.accepted(),
            3,
            "the discovering command never reconnects"
        );
        assert_eq!(
            ping(&lane).await.expect("the next command reconnects"),
            "PONG"
        );
        assert_eq!(server.accepted(), 4);
        server.shutdown().await;
    }

    /// Callers that observe the same loss concurrently release the lane once
    /// and advance the group loss generation once; a sibling that has already
    /// reconnected is never released by a late observer.
    async fn concurrent_loss_observers_release_the_lane_once(over: Over) {
        let server = FakeAuthority::start_with_reply_delay("lane-run-a", QUEUED_REPLY_DELAY).await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = Arc::new(verified_lane(&connector, "lane-run-a", &group).await);

        let mut callers = JoinSet::new();
        for _ in 0..QUEUED_CALLERS {
            let lane = Arc::clone(&lane);
            callers.spawn(async move { ping(&lane).await });
        }
        // Every caller is in flight behind the delayed replies when the
        // connection is severed, so all of them observe the same loss.
        tokio::time::sleep(QUEUED_REPLY_DELAY / 3).await;
        server.sever_all().await;
        while let Some(joined) = callers.join_next().await {
            assert_lost(joined.expect("queued caller task"), "concurrent observer");
        }
        assert_eq!(
            group.loss_generation.load(Ordering::Acquire),
            1,
            "one loss event advances the group generation once"
        );
        assert_eq!(server.accepted(), 1, "no observer reconnects in place");
        assert_eq!(
            ping(&lane).await.expect("the next command reconnects once"),
            "PONG"
        );
        assert_eq!(server.accepted(), 2);
        server.shutdown().await;
    }

    fn attempt(loss_generation: u64) -> ReconnectAttempt<&'static str> {
        ReconnectAttempt {
            task: tokio::spawn(std::future::pending()),
            outcome: watch::channel(None).0,
            loss_generation,
        }
    }

    fn connected(verified_generation: u64) -> LaneState<&'static str> {
        LaneState {
            phase: LanePhase::Connected {
                connection: "startup",
                verified_run_id: "run-a".to_owned(),
                verified_generation,
            },
            connection_generation: 0,
        }
    }

    /// Every lane event against every lane phase: the legal transitions do
    /// exactly what the lane relies on, and every other pair is refused and
    /// changes nothing.
    #[tokio::test]
    async fn lane_phase_allows_exactly_its_transition_table() {
        // Connected -> Connected: a passed probe records its generation and
        // keeps the connection and its generation.
        let mut lane = connected(3);
        assert!(matches!(
            lane.transition(LaneEvent::ProbePassed { loss_generation: 5 }),
            Ok(None)
        ));
        assert!(matches!(
            lane.phase,
            LanePhase::Connected {
                connection: "startup",
                verified_generation: 5,
                ..
            }
        ));
        assert_eq!(lane.connection_generation, 0);
        assert!(lane.holds(0));

        // Connected refuses every reconnect event.
        for event in [
            LaneEvent::ReconnectStarted(attempt(0)),
            LaneEvent::ReconnectSucceeded {
                connection: "other",
                run_id: "run-b".to_owned(),
            },
            LaneEvent::ReconnectFailed,
        ] {
            assert!(matches!(lane.transition(event), Err(IllegalTransition)));
            assert!(matches!(
                lane.phase,
                LanePhase::Connected {
                    connection: "startup",
                    verified_generation: 5,
                    ..
                }
            ));
            assert_eq!(lane.connection_generation, 0);
        }

        // Connected -> Disconnected: the connection slot changed.
        assert!(matches!(
            lane.transition(LaneEvent::ConnectionLost),
            Ok(None)
        ));
        assert!(matches!(lane.phase, LanePhase::Disconnected));
        assert_eq!(lane.connection_generation, 1);
        assert!(!lane.holds(0) && !lane.holds(1));

        // Disconnected refuses everything but the start of a reconnect.
        for event in [
            LaneEvent::ConnectionLost,
            LaneEvent::ProbePassed { loss_generation: 9 },
            LaneEvent::ReconnectSucceeded {
                connection: "other",
                run_id: "run-b".to_owned(),
            },
            LaneEvent::ReconnectFailed,
        ] {
            assert!(matches!(lane.transition(event), Err(IllegalTransition)));
            assert!(matches!(lane.phase, LanePhase::Disconnected));
            assert_eq!(lane.connection_generation, 1);
        }

        // Disconnected -> Reconnecting -> Disconnected: a failed attempt is
        // handed back for its outcome and installs nothing.
        assert!(matches!(
            lane.transition(LaneEvent::ReconnectStarted(attempt(7))),
            Ok(None)
        ));
        assert!(matches!(lane.phase, LanePhase::Reconnecting(_)));
        // Reconnecting refuses a second attempt, a loss and a probe result.
        for event in [
            LaneEvent::ReconnectStarted(attempt(8)),
            LaneEvent::ConnectionLost,
            LaneEvent::ProbePassed { loss_generation: 9 },
        ] {
            assert!(matches!(lane.transition(event), Err(IllegalTransition)));
            assert!(matches!(
                &lane.phase,
                LanePhase::Reconnecting(current) if current.loss_generation == 7
            ));
            assert_eq!(lane.connection_generation, 1);
        }
        let ended = lane
            .transition(LaneEvent::ReconnectFailed)
            .expect("a reconnect in flight may fail")
            .expect("the failed attempt is handed back");
        assert_eq!(ended.loss_generation, 7);
        assert!(matches!(lane.phase, LanePhase::Disconnected));
        assert_eq!(lane.connection_generation, 1);

        // Disconnected -> Reconnecting -> Connected: the connection is
        // verified against the generation current when the attempt started,
        // and the slot changed once more.
        lane.transition(LaneEvent::ReconnectStarted(attempt(11)))
            .expect("a disconnected lane may reconnect");
        let ended = lane
            .transition(LaneEvent::ReconnectSucceeded {
                connection: "replacement",
                run_id: "run-b".to_owned(),
            })
            .expect("a reconnect in flight may succeed")
            .expect("the finished attempt is handed back");
        assert_eq!(ended.loss_generation, 11);
        assert!(matches!(
            &lane.phase,
            LanePhase::Connected {
                connection: "replacement",
                verified_run_id,
                verified_generation: 11,
            } if verified_run_id == "run-b"
        ));
        assert_eq!(lane.connection_generation, 2);
        assert!(lane.holds(2) && !lane.holds(1));

        // Any phase -> Connected: another carrier's connection takes the
        // place of whatever there is, and a reconnect in flight is handed
        // back to be ended.
        for phase in 0..3 {
            let before = lane.connection_generation;
            let replaced = lane
                .transition(LaneEvent::Replaced {
                    connection: "another",
                    run_id: "run-b".to_owned(),
                    loss_generation: 12,
                })
                .expect("a change is always allowed");
            assert_eq!(
                replaced.map(|attempt| attempt.loss_generation),
                (phase == 2).then_some(13)
            );
            assert!(matches!(
                &lane.phase,
                LanePhase::Connected {
                    connection: "another",
                    verified_generation: 12,
                    ..
                }
            ));
            assert_eq!(lane.connection_generation, before + 1);
            assert!(!lane.holds(before));
            lane.transition(LaneEvent::ConnectionLost).expect("lost");
            if phase == 1 {
                lane.transition(LaneEvent::ReconnectStarted(attempt(13)))
                    .expect("a disconnected lane may reconnect");
            }
        }
    }

    fn scope(incarnation: &str) -> RebindScope {
        RebindScope {
            incarnation: incarnation.to_owned(),
            incarnation_key: "incarnation-key".to_owned(),
            run_key: "run-key".to_owned(),
            continuity_key: "continuity-key".to_owned(),
        }
    }

    /// Every binding event against every binding mode.
    #[test]
    fn binding_mode_allows_exactly_its_transition_table() {
        let interval = Duration::from_secs(5);
        let events = || {
            [
                BindingEvent::ScopeConfigured(scope("other")),
                BindingEvent::WitnessEnabled(interval),
                BindingEvent::WitnessDisabled,
            ]
        };

        // Pinned: only a scope is accepted; a witness needs one.
        let mut mode = BindingMode::Pinned;
        for event in events().into_iter().skip(1) {
            assert_eq!(mode.transition(event), Err(IllegalTransition));
            assert!(matches!(mode, BindingMode::Pinned));
            assert!(mode.scope().is_none() && mode.witness().is_none());
        }
        assert_eq!(
            mode.transition(BindingEvent::ScopeConfigured(scope("first"))),
            Ok(())
        );

        // Rebindable: the scope is set once; there is no witness to stop.
        for event in [
            BindingEvent::ScopeConfigured(scope("other")),
            BindingEvent::WitnessDisabled,
        ] {
            assert_eq!(mode.transition(event), Err(IllegalTransition));
            assert!(matches!(mode, BindingMode::Rebindable(_)));
            assert_eq!(mode.scope().expect("scope").incarnation, "first");
            assert!(mode.witness().is_none());
        }
        assert_eq!(
            mode.transition(BindingEvent::WitnessEnabled(interval)),
            Ok(())
        );
        let witness = mode.witness().expect("a fresh witness");
        assert!(witness.candidates.is_empty() && witness.last_ack_ms.is_none());
        assert_eq!(witness.interval, interval);

        // Witnessed: enabling again keeps the witness and its tokens.
        let witness = mode.witness_mut().expect("witness");
        witness.candidates.push_back("token".to_owned());
        witness.last_ack_ms = Some(42);
        for event in [
            BindingEvent::ScopeConfigured(scope("other")),
            BindingEvent::WitnessEnabled(Duration::from_secs(1)),
        ] {
            assert_eq!(mode.transition(event), Err(IllegalTransition));
            let witness = mode.witness().expect("the witness is kept");
            assert_eq!(witness.candidates, ["token"]);
            assert_eq!(witness.last_ack_ms, Some(42));
            assert_eq!(witness.interval, interval);
            assert_eq!(mode.scope().expect("scope").incarnation, "first");
        }

        // Witnessed -> Rebindable keeps the scope; a later witness is fresh.
        assert_eq!(mode.transition(BindingEvent::WitnessDisabled), Ok(()));
        assert!(matches!(mode, BindingMode::Rebindable(_)));
        assert_eq!(mode.scope().expect("scope").incarnation, "first");
        assert_eq!(
            mode.transition(BindingEvent::WitnessEnabled(interval)),
            Ok(())
        );
        let witness = mode.witness().expect("a fresh witness");
        assert!(witness.candidates.is_empty() && witness.last_ack_ms.is_none());
    }

    /// A request to stop the witness that arrives after an enable was queued
    /// but before the actor reached it is the last request, so the witness
    /// ends up off.
    #[tokio::test]
    async fn a_witness_stop_after_a_queued_enable_wins() {
        let binding = RunBinding::default();
        binding.initialize("run-a");
        assert!(binding.set_scope(scope("first")).is_ok());

        // Queue the enable: on this single-threaded runtime the actor cannot
        // run until the test yields, so the command stays queued.
        let mut enable = std::pin::pin!(binding.enable_witness(Duration::from_secs(5)));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(enable.as_mut().poll(&mut context).is_pending());
        binding.disable_witness();
        enable.await;
        assert!(!binding.witness_enabled().await, "the stop came last");

        // An enable requested after the stop is honoured.
        binding.enable_witness(Duration::from_secs(5)).await;
        assert!(binding.witness_enabled().await);
    }

    /// The binding's callers that cannot wait -- configuring the scope and
    /// stopping the witness -- are applied before the binding's next
    /// command, in the order the old single critical section gave.
    #[tokio::test]
    async fn binding_applies_scope_and_witness_stops_before_its_next_command() {
        let binding = RunBinding::default();
        binding.initialize("run-a");
        binding.initialize("run-b");
        assert_eq!(binding.run_id(), "run-a", "the first lane's run is kept");
        assert_eq!(binding.rebinds(), 0);

        // Without a scope a witness cannot be kept and no other run is
        // accepted.
        binding.enable_witness(Duration::from_secs(5)).await;
        assert!(!binding.witness_enabled().await);
        assert!(matches!(
            binding.ask(|state| state.plan("run-b")).await,
            Some(Err(CatalogError::Conflict(RUN_ID_CONFLICT)))
        ));
        assert!(matches!(
            binding.ask(|state| state.plan("run-a")).await,
            Some(Ok(RebindPlan::AlreadyBound))
        ));

        assert!(!binding.has_scope());
        assert!(binding.set_scope(scope("first")).is_ok());
        // The same scope again changes nothing; a different one is refused
        // and the first is kept (asserted below through the plan).
        assert!(binding.set_scope(scope("first")).is_ok());
        assert!(matches!(
            binding.set_scope(scope("second")),
            Err(CatalogError::Conflict(REBIND_SCOPE_CONFLICT))
        ));
        assert!(binding.has_scope());
        binding.enable_witness(Duration::from_secs(5)).await;
        assert!(binding.witness_enabled().await);

        // A token dispatched and acknowledged is the candidate a re-binding
        // offers, under the first scope.
        binding.continuity_dispatching("token-1").await;
        binding.continuity_dispatching("token-2").await;
        binding.continuity_not_written("token-2").await;
        binding.continuity_acknowledged("token-1").await;
        match binding.ask(|state| state.plan("run-b")).await {
            Some(Ok(RebindPlan::Decide {
                incarnation,
                candidates,
                ..
            })) => {
                assert_eq!(incarnation, "first");
                assert_eq!(candidates, Some(vec!["token-1".to_owned()]));
            }
            _ => panic!("a fresh witness offers its acknowledged token"),
        }

        // Stopping the witness cannot wait, and still precedes the next
        // command: the token is no longer offered, and a witness enabled
        // afterwards starts without it.
        binding.disable_witness();
        assert!(!binding.witness_enabled().await);
        binding.continuity_acknowledged("token-3").await;
        binding.disable_witness();
        binding.enable_witness(Duration::from_secs(5)).await;
        assert!(binding.witness_enabled().await);
        assert!(matches!(
            binding.ask(|state| state.plan("run-b")).await,
            Some(Ok(RebindPlan::Decide {
                candidates: None,
                ..
            }))
        ));

        // Adoption moves the published run once per new run; a run refused
        // for continuity stays refused.
        binding.ask(|state| state.adopt("run-b")).await;
        binding.ask(|state| state.adopt("run-b")).await;
        assert_eq!(binding.run_id(), "run-b");
        assert_eq!(binding.rebinds(), 1);
        binding
            .ask(|state| state.refuse_for_continuity("run-c"))
            .await;
        assert!(matches!(
            binding.ask(|state| state.plan("run-c")).await,
            Some(Err(CatalogError::Conflict(CONTINUITY_MISMATCH)))
        ));
        binding.ask(|state| state.adopt("run-a")).await;
        assert_eq!(binding.run_id(), "run-a");
        assert_eq!(binding.rebinds(), 2);
    }

    #[test]
    fn lane_loss_includes_framing_but_not_a_decoded_type_mismatch() {
        assert!(lane_lost(&RedisError::from(std::io::Error::from(
            std::io::ErrorKind::BrokenPipe
        ))));
        assert!(lane_lost(&RedisError::from(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset
        ))));
        assert!(!lane_lost(&RedisError::from((
            redis::ErrorKind::UnexpectedReturnType,
            "wrong value type"
        ))));
        assert!(lane_lost(&RedisError::from((
            redis::ErrorKind::Parse,
            "malformed reply"
        ))));
    }

    #[tokio::test]
    async fn cluster_authority_fence_is_shared_and_preserves_script_arguments() {
        let group = LaneGroup::for_cluster_slot(Some(1));
        let read = "return ARGV";
        assert!(group.fence(read).is_err());
        assert!(
            group
                .fence(super::super::SCRIPT_ACTIVATE_FIRST_INCARNATION)
                .unwrap()
                .is_none()
        );
        for name in ["one", "one"] {
            group
                .configure_cluster_fence("{realm}:inc".into(), "{realm}:run".into(), name)
                .expect("same incarnation is idempotent");
        }
        assert!(
            group
                .configure_cluster_fence("{realm}:inc".into(), "{realm}:run".into(), "other")
                .is_err()
        );
        let guard = group.fence(read).unwrap();
        let cached = CachedReadOnlyScript::new(read);
        let (source, hash) = cached.for_cluster();
        assert_ne!(hash, cached.hash);
        assert_eq!(redis::Script::new(source).get_hash(), hash);
        for (command, text) in [("EVAL", source), ("EVALSHA", hash)] {
            let result = run_bound_script_command(
                command,
                text,
                &["{realm}:record".into()],
                &["value".into(), bound_run_id().into()],
                bound_run_id(),
                "current",
                guard,
            );
            let expected = redis::cmd(command)
                .arg(text)
                .arg(3)
                .arg("{realm}:record")
                .arg("{realm}:inc")
                .arg("{realm}:run")
                .arg("value")
                .arg("current")
                .arg("one")
                .arg("current")
                .get_packed_command();
            assert_eq!(result.get_packed_command(), expected);
        }
    }

    #[tokio::test]
    async fn cluster_redirects_retire_the_lane_without_becoming_retryable() {
        let group = LaneGroup::for_cluster_slot(Some(1));
        for (reply, expected) in [
            (
                b"-MOVED 1000 redis-b.example.test:6379\r\n".as_slice(),
                "MOVED",
            ),
            (b"-ASK 1000 redis-b.example.test:6379\r\n".as_slice(), "ASK"),
        ] {
            let error = redis::parse_redis_value(reply)
                .expect("cluster redirect reply")
                .extract_error()
                .expect_err("redirect is an error reply");
            assert_eq!(error.code(), Some(expected));
            assert!(!lane_lost(&error));
            assert!(group.cluster_redirect(&error));
            // The existing dispatch contract returns this server reply; lane
            // loss only affects the next operation's connection selection.
            assert!(matches!(
                DispatchedFailure::Definite.classify(error, true),
                CatalogError::Database(_)
            ));
        }
    }

    #[tokio::test]
    async fn cluster_script_keys_must_share_the_selected_partition_slot() {
        let slot = super::super::cluster_routing::hash_slot(b"acme:east");
        let group = LaneGroup::for_cluster_slot(Some(slot));
        let keys = vec![
            "tunnel-catalog:acme:{acme:east}:tenant:1".to_owned(),
            "tunnel-catalog:acme:{acme:east}:coord:epoch:1:2".to_owned(),
        ];
        assert!(group.validate_cluster_script_keys(&keys).is_ok());
        assert!(
            group
                .validate_cluster_script_keys(&["tunnel-catalog:acme:{acme:west}:tenant:1".into()])
                .is_err()
        );
        assert!(group.validate_cluster_script_keys(&[]).is_err());
    }

    #[test]
    fn dispatched_owner_writes_need_a_trustworthy_reply() {
        for kind in [
            redis::ErrorKind::Parse,
            redis::ErrorKind::UnexpectedReturnType,
        ] {
            let error = RedisError::from((kind, "unreadable reply"));
            let lost = lane_lost(&error);
            assert!(matches!(
                DispatchedFailure::Unknown.classify(error.clone(), lost),
                CatalogError::WriteOutcomeUnknown(UnknownWriteCause::InvalidReply)
            ));
            assert!(matches!(
                DispatchedFailure::Definite.classify(error, lost),
                CatalogError::Database(_)
            ));
        }
        let denied = RedisError::from((
            redis::ErrorKind::Server(redis::ServerErrorKind::NoPerm),
            "refused",
        ));
        assert!(!lane_lost(&denied));
        assert!(matches!(
            DispatchedFailure::Unknown.classify(denied, false),
            CatalogError::Database(_)
        ));
    }

    /// M6-C65 review: a token re-binding needs a token acknowledged at most
    /// one interval plus the command deadlines (and one second) before the
    /// last reply from Redis; a loop that stopped or kept failing while
    /// Redis answered leaves a larger gap and is refused.
    #[test]
    fn a_token_is_fresh_only_within_one_interval_of_the_last_reply() {
        let interval = Duration::from_secs(5);
        let bound = 5_000 + 2 * 2_000 + 1_000;
        assert!(token_is_fresh(Some(10_000), 10_000, interval));
        assert!(token_is_fresh(Some(10_000), 10_000 + bound, interval));
        assert!(!token_is_fresh(Some(10_000), 10_000 + bound + 1, interval));
        assert!(!token_is_fresh(None, 0, interval), "no acknowledged token");
        // A reply recorded before the acknowledgement is not a gap.
        assert!(token_is_fresh(Some(10_000), 9_000, interval));
    }

    /// M6-C65 review: all three settings, exactly.
    #[test]
    fn persistence_needs_aof_always_and_fsync_during_rewrite() {
        let pairs = |fsync: &str, rewrite: &str, aof: &str| -> Vec<String> {
            [
                "appendonly",
                aof,
                "appendfsync",
                fsync,
                "no-appendfsync-on-rewrite",
                rewrite,
            ]
            .map(str::to_owned)
            .to_vec()
        };
        assert!(persistence_is_sound(&pairs("always", "no", "yes")));
        assert!(!persistence_is_sound(&pairs("everysec", "no", "yes")));
        assert!(!persistence_is_sound(&pairs("no", "no", "yes")));
        assert!(!persistence_is_sound(&pairs("always", "yes", "yes")));
        assert!(!persistence_is_sound(&pairs("always", "no", "no")));
        assert!(!persistence_is_sound(&[]), "a refused or empty CONFIG GET");
    }

    /// M7-C113 regression: a reply timeout reported by the lane's own outer
    /// deadline releases the connection exactly as one reported by redis-rs.
    ///
    /// The startup connection here has no redis-rs response timeout, so the
    /// outer deadline is the only one that can fire.  Before the fix that
    /// branch kept the connection still owed the stalled reply, and the next
    /// command queued behind it instead of re-verifying on a fresh one.
    async fn an_outer_deadline_timeout_releases_the_connection(over: Over) {
        let server = FakeAuthority::start("lane-run-a").await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = lane_with_outer_deadline_only(&connector, "lane-run-a", &group).await;
        assert_eq!(server.accepted(), 1);

        server.set_reply_delay(STALLED_REPLY_DELAY);
        match ping(&lane).await {
            Err(CatalogError::Database(error)) => assert!(
                timed_out(&error),
                "the outer deadline reported {error} instead of a timeout"
            ),
            other => panic!("stalled authority reported {other:?} instead of a timeout"),
        }
        server.set_reply_delay(Duration::ZERO);
        assert_eq!(
            ping(&lane)
                .await
                .expect("the command after a timeout re-verifies the primary"),
            "PONG"
        );
        assert_eq!(
            server.accepted(),
            2,
            "the timed-out connection must be replaced, not reused"
        );
    }

    /// A resolver that answers with the fake authority's address only once
    /// the test releases it, standing in for the cold DNS lookup measured on
    /// a fresh Fly machine (M6-C73), and counts its lookups.  The test, not
    /// a wall-clock delay, decides when the reconnect can finish (M6-C117:
    /// a fixed delay let the reconnect land inside a late caller's deadline
    /// on Windows' coarse timers).
    struct GatedResolver {
        release: tokio::sync::watch::Receiver<bool>,
        address: std::net::SocketAddr,
        lookups: Arc<AtomicUsize>,
    }

    impl GatedResolver {
        fn connector(self, over: Over) -> Connector {
            match over {
                Over::RedisRs => Connector::redis_rs(
                    redis::Client::open(format!(
                        "redis://gated-reconnect.invalid:{}/",
                        self.address.port()
                    ))
                    .expect("gated resolver URL"),
                    connection_config(REDIS_CONNECT_TIMEOUT).set_dns_resolver(self),
                ),
                Over::Transport => Connector::over(self),
            }
        }
    }

    impl redis::io::AsyncDNSResolver for GatedResolver {
        fn resolve<'a, 'b: 'a>(
            &'a self,
            _host: &'b str,
            _port: u16,
        ) -> redis::RedisFuture<'a, Box<dyn Iterator<Item = std::net::SocketAddr> + Send + 'a>>
        {
            Box::pin(async move {
                self.lookups.fetch_add(1, Ordering::AcqRel);
                let mut release = self.release.clone();
                let _ = release.wait_for(|released| *released).await;
                Ok(Box::new(std::iter::once(self.address))
                    as Box<dyn Iterator<Item = std::net::SocketAddr> + Send>)
            })
        }
    }

    impl redis_transport::Dial for GatedResolver {
        type Stream = TcpStream;

        async fn dial(
            &self,
            _deadline: tokio::time::Instant,
        ) -> Result<TcpStream, redis_transport::Error> {
            self.lookups.fetch_add(1, Ordering::AcqRel);
            let _ = self.release.clone().wait_for(|released| *released).await;
            Ok(TcpStream::connect(self.address).await.expect("listening"))
        }
    }

    /// Longer than the per-command deadline, well inside the connect budget.
    const SLOW_RECONNECT: Duration = Duration::from_millis(3_000);
    const _: () = assert!(SLOW_RECONNECT.as_millis() > REDIS_OPERATION_TIMEOUT.as_millis());
    const _: () = assert!(SLOW_RECONNECT.as_millis() < REDIS_CONNECT_TIMEOUT.as_millis());
    /// Scheduling slack allowed on top of the per-command deadline.
    const DEADLINE_SLACK: Duration = Duration::from_millis(500);
    /// Callers that arrive while the slow reconnect is in flight.
    const SIBLING_CALLERS: usize = 5;

    /// A PING whose wall time is measured, with a bound far above any
    /// deadline under test so a queued caller is measured, not cut off.
    async fn timed_ping(lane: &AuthorityLane) -> (Result<String, CatalogError>, Duration) {
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(60),
            lane.query::<String>(&redis::cmd("PING")),
        )
        .await
        .expect("measurement bound");
        (result, started.elapsed())
    }

    /// M6-C74 regression: after a severed connection, a lane reconnect that
    /// needs longer than the two-second command deadline (a cold DNS lookup)
    /// but less than `REDIS_CONNECT_TIMEOUT` completes and is installed,
    /// while every caller that arrives during it -- the one that started it
    /// included -- stays bounded at the command deadline and fails closed
    /// with a timeout instead of queueing behind the connect.  Exactly one
    /// reconnect runs, and the next command uses its connection at once.
    ///
    /// Before the fix `admit` cancelled the reconnect at two seconds while
    /// keeping the lane to itself, so the siblings queued one full deadline each
    /// and the lane never reconnected at all.
    async fn m6c74_slow_lane_reconnect_completes_while_callers_stay_bounded(over: Over) {
        let server = FakeAuthority::start("lane-run-a").await;
        let group = Arc::new(LaneGroup::default());
        let (connection, run_id) =
            tokio::time::timeout(TEST_DEADLINE, over.connector(&server.url()).open())
                .await
                .expect("bounded startup connection")
                .expect("verified startup connection");
        assert_eq!(run_id, "lane-run-a");
        // The lane reconnects by host name through the slow resolver.
        let lookups = Arc::new(AtomicUsize::new(0));
        let (release_resolver, release) = tokio::sync::watch::channel(false);
        let resolver = GatedResolver {
            release,
            address: std::net::SocketAddr::from(([127, 0, 0, 1], server.port)),
            lookups: Arc::clone(&lookups),
        };
        let slow = resolver.connector(over);
        let lane = Arc::new(AuthorityLane::new(
            slow,
            connection,
            run_id,
            Arc::clone(&group),
        ));
        assert_eq!(ping(&lane).await.expect("healthy lane"), "PONG");
        assert_eq!(server.accepted(), 1);

        server.sever_all().await;
        discover_the_loss(over, &lane, "severed lane").await;
        let generation_after_loss = lane.inspect().await.connection_generation;
        assert_eq!(
            lookups.load(Ordering::Acquire),
            0,
            "discovery never reconnects"
        );

        // Callers arrive while the slow reconnect is in flight: at once, and
        // one second later.  None may wait longer than its own deadline.
        let reconnect_started = tokio::time::Instant::now();
        let mut callers = JoinSet::new();
        for index in 0..SIBLING_CALLERS {
            let lane = Arc::clone(&lane);
            callers.spawn(async move {
                if index + 1 == SIBLING_CALLERS {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                timed_ping(&lane).await
            });
        }
        let mut observed = Vec::with_capacity(SIBLING_CALLERS);
        while let Some(joined) = callers.join_next().await {
            observed.push(joined.expect("caller task"));
        }
        for (result, elapsed) in &observed {
            assert!(
                *elapsed < REDIS_OPERATION_TIMEOUT + DEADLINE_SLACK,
                "a caller waited {elapsed:?} behind the lane reconnect; callers must stay \
                 bounded at {REDIS_OPERATION_TIMEOUT:?}: {observed:?}"
            );
            match result {
                Err(CatalogError::Database(error)) if timed_out(error) => {}
                other => panic!("a caller during the reconnect reported {other:?}, not a timeout"),
            }
        }
        assert_eq!(
            lookups.load(Ordering::Acquire),
            1,
            "concurrent callers share one single-flight reconnect"
        );

        // The reconnect outlives its callers: it is still in flight, held at
        // the resolver, after every caller has given up.  Only now, and not
        // before it has run for SLOW_RECONNECT (longer than any caller's
        // deadline), is the lookup answered (M6-C117).
        tokio::time::sleep_until(reconnect_started + SLOW_RECONNECT).await;
        {
            let state = lane.inspect().await;
            assert!(
                !state.connected,
                "nothing installed before the lookup answers"
            );
            assert!(state.reconnecting, "the reconnect is still in flight");
        }
        release_resolver.send_replace(true);

        // The reconnect then completes and is installed.
        loop {
            if lane.inspect().await.connected {
                break;
            }
            assert!(
                reconnect_started.elapsed() < REDIS_CONNECT_TIMEOUT,
                "the lane never reconnected within REDIS_CONNECT_TIMEOUT \
                 ({REDIS_CONNECT_TIMEOUT:?}) although the reconnect needs only {SLOW_RECONNECT:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            reconnect_started.elapsed() >= SLOW_RECONNECT,
            "the resolver delay applied"
        );
        {
            let state = lane.inspect().await;
            assert!(!state.reconnecting, "the finished attempt is cleared");
            assert_eq!(
                state.connection_generation,
                generation_after_loss + 1,
                "one installed connection advances the connection generation once"
            );
            assert_eq!(
                state.verified_generation,
                Some(group.loss_generation.load(Ordering::Acquire))
            );
            assert_eq!(state.verified_run_id.as_deref(), Some("lane-run-a"));
        }
        assert_eq!(server.accepted(), 2, "exactly one reconnect connection");

        let (reply, elapsed) = timed_ping(&lane).await;
        assert_eq!(reply.expect("the reconnected lane serves"), "PONG");
        assert!(
            elapsed < DEADLINE_SLACK,
            "the next command used the installed connection: {elapsed:?}"
        );
        assert_eq!(server.accepted(), 2);
        assert_eq!(lookups.load(Ordering::Acquire), 1);
        server.shutdown().await;
    }

    /// M6-C95 regression: after a sibling lane observed a transport loss,
    /// the next callers probe this lane's connection before their commands.
    /// With the authority stalled past the command deadline, two concurrent
    /// callers must each fail closed with a timeout within their own
    /// deadline.  Before the fix the probe kept the lane to itself and the
    /// second caller's deadline started only once it had the lane, so it
    /// took about two deadlines.  Redis had then answered nothing on the
    /// connection for the whole limit, so the lane opens another, and no
    /// caller fails for that (M6-C892).
    async fn m6c95_callers_behind_a_stalled_sibling_probe_stay_bounded(over: Over) {
        let server = FakeAuthority::start("lane-run-a").await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let connection = open_with_outer_deadline_only(&connector, "lane-run-a").await;
        let (release_reconnect, release) = watch::channel(false);
        let reconnect = GatedResolver {
            release,
            address: std::net::SocketAddr::from(([127, 0, 0, 1], server.port)),
            lookups: Arc::new(AtomicUsize::new(0)),
        }
        .connector(over);
        let lane = Arc::new(AuthorityLane::new(
            reconnect,
            connection,
            "lane-run-a".to_owned(),
            Arc::clone(&group),
        ));
        assert_eq!(ping(&lane).await.expect("healthy lane"), "PONG");

        // A sibling lane observed a loss: this lane must probe first.
        group.loss_generation.fetch_add(1, Ordering::AcqRel);
        server.set_reply_delay(STALLED_REPLY_DELAY);
        let mut callers = JoinSet::new();
        for _ in 0..2 {
            let lane = Arc::clone(&lane);
            callers.spawn(async move { timed_ping(&lane).await });
        }
        let mut observed = Vec::with_capacity(2);
        while let Some(joined) = callers.join_next().await {
            observed.push(joined.expect("caller task"));
        }
        for (result, elapsed) in &observed {
            assert!(
                *elapsed < REDIS_OPERATION_TIMEOUT + DEADLINE_SLACK,
                "a caller waited {elapsed:?} behind a stalled probe; each caller must stay \
                 bounded at {REDIS_OPERATION_TIMEOUT:?}: {observed:?}"
            );
            match result {
                Err(CatalogError::Database(error)) if timed_out(error) => {}
                other => panic!("a caller behind the stalled probe reported {other:?}"),
            }
        }

        // A caller may have started reconnecting before its deadline. Let
        // that attempt reach the authority only after the delay is cleared.
        server.set_reply_delay(Duration::ZERO);
        release_reconnect.send_replace(true);
        assert_eq!(ping(&lane).await.expect("the lane serves"), "PONG");
        assert_eq!(server.accepted(), 2, "one new connection");
        assert_eq!(
            lane.inspect().await.verified_generation,
            Some(group.loss_generation.load(Ordering::Acquire)),
            "the lane is verified"
        );
        server.shutdown().await;
    }

    /// A write that left and has no readable answer may have run, whichever
    /// way the answer is missing.  As a definite failure it would have the
    /// relay renew on a lease that it may already have moved.
    async fn a_write_without_a_readable_answer_is_never_a_definite_failure(over: Over) {
        use UnknownWriteCause::{ConnectionLost, InvalidReply, ReplyTimeout};
        let server = FakeAuthority::start("lane-run-a").await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = Arc::new(verified_lane(&connector, "lane-run-a", &group).await);
        let write = async || {
            lane.query_eval::<redis::Value>("return 'write'", &[], &[], true)
                .await
        };
        let known = |result| match result {
            Err(CatalogError::Database(error)) => error,
            other => panic!("{other:?} instead of a definite failure"),
        };
        let unknown = |result| match result {
            Err(CatalogError::WriteOutcomeUnknown(cause)) => cause,
            other => panic!("{other:?} instead of an unknown outcome"),
        };
        // Redis said no: nothing is unknown, and the connection stays.
        for reply in [b"-LOADING Redis is loading\r\n".as_slice(), b"-ERR no\r\n"] {
            server.script_reply.send_replace(Some(reply));
            let error = known(write().await);
            assert!(!lane_lost(&error) && !error.is_timeout(), "{error}");
        }
        assert_eq!(server.accepted(), 1);
        // An answer that is none, and one that breaks off for good.
        server.script_reply.send_replace(Some(b"?what\r\n"));
        assert_eq!(unknown(write().await), InvalidReply);
        server.script_reply.send_replace(Some(b"$5\r\nab"));
        assert_eq!(unknown(write().await), ReplyTimeout);
        server.script_reply.send_replace(None);
        // Redis goes with the write, once the lane has a connection again.
        assert_eq!(ping(&lane).await.expect("connects again"), "PONG");
        server.set_reply_delay(Duration::from_millis(300));
        let (written, ()) = tokio::join!(write(), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            server.sever_all().await;
        });
        assert_eq!(unknown(written), ConnectionLost);
        // It never left: no time, and then no Redis that would take it.
        server.set_reply_delay(Duration::ZERO);
        let late = lane.query_eval_before::<redis::Value>(
            tokio::time::Instant::now(),
            "return 'write'",
            &[],
            &[],
            true,
        );
        assert!(known(late.await).is_timeout());
        server.shutdown().await;
        let error = known(write().await);
        assert!(lane_lost(&error), "{error}");
    }

    /// The carrier changes under callers that never stop, there and back,
    /// and a command that is under way ends where it began.
    async fn a_lane_changes_its_carrier_and_no_caller_notices(over: Over) {
        let server =
            FakeAuthority::start_with_reply_delay("lane-run-a", Duration::from_millis(3)).await;
        let own = over.connector(&server.url());
        let other = match over {
            Over::RedisRs => Over::Transport,
            Over::Transport => Over::RedisRs,
        }
        .connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = Arc::new(verified_lane(&own, "lane-run-a", &group).await);
        let stop = Arc::new(AtomicBool::new(false));
        let mut callers = JoinSet::new();
        for _ in 0..QUEUED_CALLERS {
            let (lane, stop) = (Arc::clone(&lane), Arc::clone(&stop));
            callers.spawn(async move {
                let mut answered = 0;
                while !stop.load(Ordering::Acquire) {
                    assert_eq!(ping(&lane).await.expect("nobody notices"), "PONG");
                    answered += 1;
                }
                answered
            });
        }
        for connector in [&other, &own, &other, &own, &other] {
            tokio::time::sleep(Duration::from_millis(20)).await;
            lane.change(connector.clone()).await.expect("a good one");
        }
        stop.store(true, Ordering::Release);
        while let Some(answered) = callers.join_next().await {
            assert!(answered.expect("no caller failed") > 5);
        }
        assert_eq!(server.accepted(), 6);
        assert_eq!(group.loss_generation.load(Ordering::Acquire), 0);
        // The five before the last have nobody left.
        server.wait_active(1).await;

        // One that takes long has its answer from the connection it is on.
        server.set_reply_delay(Duration::from_millis(700));
        let waits = tokio::spawn({
            let lane = Arc::clone(&lane);
            async move { ping(&lane).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        server.set_reply_delay(Duration::ZERO);
        lane.change(own.clone()).await.expect("a good one");
        assert!(!waits.is_finished());
        assert_eq!(ping(&lane).await.expect("the new one"), "PONG");
        assert!(!waits.is_finished());
        assert_eq!(waits.await.unwrap().expect("the old one"), "PONG");
        server.wait_active(1).await;

        // One that leads to another Redis changes nothing.
        let another = FakeAuthority::start("lane-run-b").await;
        let wrong = Over::Transport.connector(&another.url());
        let refused = lane.change(wrong).await.expect_err("another run");
        assert!(matches!(refused, CatalogError::Conflict(RUN_ID_CONFLICT)));
        another.shutdown().await;
        let accepted = server.accepted();
        assert_eq!(ping(&lane).await.expect("as before"), "PONG");
        assert_eq!(server.accepted(), accepted);

        // The lane stays with its carrier when it has to connect again.
        server.sever_all().await;
        discover_the_loss(over, &lane, "severed lane").await;
        assert_eq!(ping(&lane).await.expect("connects again"), "PONG");
        assert_eq!(server.accepted(), accepted + 1);
        server.shutdown().await;
    }

    #[tokio::test]
    async fn fallback_survives_a_failed_probe_and_a_competing_loss_observer() {
        let server = FakeAuthority::start("lane-run-a").await;
        let group = Arc::new(LaneGroup::default());
        let home = Over::RedisRs.connector(&server.url());
        let lane = verified_lane(&home, "lane-run-a", &group).await;
        let transport = Over::Transport.connector(&server.url());
        lane.change(transport.clone()).await.unwrap();
        let diagnostics = lane.diagnostics();
        assert_eq!(
            diagnostics.carrier,
            super::super::RedisLaneCarrier::RedisTransport
        );
        assert!(diagnostics.connected && !diagnostics.reconnecting);
        let connection = diagnostics.connection.expect("bounded transport snapshot");
        assert_eq!(connection.queued_commands.limit, 1_024);
        assert_eq!(connection.queued_bytes.limit, 4 * 1024 * 1024);
        assert!(connection.queued_commands.current <= connection.queued_commands.limit);
        assert!(connection.queued_bytes.current <= connection.queued_bytes.limit);
        server.malformed_ping.store(true, Ordering::Release);
        group.loss_generation.fetch_add(1, Ordering::AcqRel);
        assert_eq!(ping(&lane).await.unwrap(), "PONG");
        assert_eq!(*group.went_back().borrow(), 1);
        assert_eq!(group.returned_to_redis_rs(), 1);
        let diagnostics = lane.diagnostics();
        assert_eq!(diagnostics.carrier, super::super::RedisLaneCarrier::RedisRs);
        assert!(diagnostics.connected && !diagnostics.reconnecting);
        assert!(diagnostics.connection.is_none());
        assert_eq!(diagnostics.reconnect_attempts, 1);

        lane.change(transport).await.unwrap();
        let Verified::Ready(mut admitted) = lane.verify(None).await.unwrap() else {
            panic!()
        };
        server.malformed_ping.store(true, Ordering::Release);
        let cmd = redis::cmd("PING");
        let mut query = Box::pin(cmd.query_async::<String>(&mut admitted.connection));
        // Submit once, then leave the failed request unpolled while a different
        // caller sees the closed connection and releases its generation.
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(query.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        discover_the_loss(Over::Transport, &lane, "competing observer").await;
        assert_eq!(*group.went_back().borrow(), 2);
        assert_eq!(group.returned_to_redis_rs(), 2);
        assert!(query.await.is_err());
        lane.release_lost(admitted.connection_generation).await;
        assert_eq!(ping(&lane).await.unwrap(), "PONG");
        let Verified::Ready(now) = lane.verify(None).await.unwrap() else {
            panic!()
        };
        assert!(!now.connection.is_transport());
        assert_eq!(*group.went_back().borrow(), 2);
        server.shutdown().await;
    }

    /// An answer that the transport can't read costs its callers their
    /// commands, and the lane is with redis-rs after that.  A loss of any
    /// other kind changes nothing.
    #[tokio::test]
    async fn a_lane_goes_back_by_itself_after_an_unreadable_answer() {
        let server = FakeAuthority::start("lane-run-a").await;
        let ours = Over::Transport.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let home = Over::RedisRs.connector(&server.url());
        let lane = verified_lane(&home, "lane-run-a", &group).await;
        let on_the_transport = async || match lane.verify(None).await.expect("verified") {
            Verified::Ready(admitted) => admitted.connection.is_transport(),
            _ => panic!("no connection"),
        };
        let write = async || {
            lane.query_eval::<redis::Value>("return 'write'", &[], &[], true)
                .await
        };
        for round in 1..3 {
            lane.change(ours.clone()).await.expect("a good one");
            server.sever_all().await;
            discover_the_loss(Over::Transport, &lane, "severed lane").await;
            ping(&lane).await.expect("connects again");
            assert!(on_the_transport().await);
            assert_eq!(*group.went_back().borrow(), round - 1);
            let diagnostics = lane.diagnostics();
            assert_eq!(
                diagnostics.carrier,
                super::super::RedisLaneCarrier::RedisTransport
            );
            assert!(diagnostics.connected && !diagnostics.reconnecting);
            assert!(diagnostics.connection.is_some());
            assert_eq!(diagnostics.reconnect_attempts, 2 * round - 1);

            server.script_reply.send_replace(Some(b"?what\r\n"));
            let error = write().await.expect_err("unreadable");
            assert!(matches!(
                error,
                CatalogError::WriteOutcomeUnknown(UnknownWriteCause::InvalidReply)
            ));
            server.script_reply.send_replace(None);
            write().await.expect("redis-rs");
            assert!(!on_the_transport().await);
            assert_eq!(*group.went_back().borrow(), round);
            assert_eq!(group.returned_to_redis_rs(), round);
            let diagnostics = lane.diagnostics();
            assert_eq!(diagnostics.carrier, super::super::RedisLaneCarrier::RedisRs);
            assert!(diagnostics.connected && diagnostics.connection.is_none());
            assert_eq!(diagnostics.reconnect_attempts, 2 * round);
        }
        server.shutdown().await;
    }

    /// The transport sees that an idle connection ended, and the next caller
    /// gets a new one instead of a failure.
    #[tokio::test]
    async fn a_loss_that_the_transport_saw_costs_no_caller() {
        let server = FakeAuthority::start("lane-run-a").await;
        let connector = Over::Transport.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = verified_lane(&connector, "lane-run-a", &group).await;
        server.sever_all().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(ping(&lane).await.expect("a new connection"), "PONG");
        assert_eq!(server.accepted(), 2);
        assert_eq!(group.loss_generation.load(Ordering::Acquire), 1);
        server.shutdown().await;
    }

    /// M6-C892: admission and the command share one deadline.  Each takes
    /// 1.2 s here, and the caller does not wait 2.4 s for them.
    async fn the_admission_and_the_command_share_one_deadline(over: Over) {
        let server = FakeAuthority::start("lane-run-a").await;
        let connector = over.connector(&server.url());
        let group = Arc::new(LaneGroup::default());
        let lane = lane_with_outer_deadline_only(&connector, "lane-run-a", &group).await;
        assert_eq!(ping(&lane).await.expect("healthy lane"), "PONG");

        // The lane has to probe its connection first.
        group.loss_generation.fetch_add(1, Ordering::AcqRel);
        server.set_reply_delay(Duration::from_millis(1_200));
        let started = Instant::now();
        let result = lane
            .query_write::<String>(&redis::cmd("PING"))
            .await
            .expect_err("no time for both");
        let elapsed = started.elapsed();
        assert!(
            elapsed < REDIS_OPERATION_TIMEOUT + DEADLINE_SLACK,
            "{elapsed:?}"
        );
        assert!(
            matches!(
                result,
                CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ReplyTimeout)
            ),
            "it left after the probe, so its outcome is unknown: {result:?}"
        );

        // With the time gone before it leaves, the same write is a definite
        // failure.
        group.loss_generation.fetch_add(1, Ordering::AcqRel);
        server.set_reply_delay(STALLED_REPLY_DELAY);
        let result = lane
            .query_write::<String>(&redis::cmd("PING"))
            .await
            .expect_err("the probe takes all the time");
        assert!(matches!(result, CatalogError::Database(_)), "{result:?}");
        server.shutdown().await;
    }
}
