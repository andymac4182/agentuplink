//! Host-driven admission and retirement for an embedded cluster relay.
//!
//! The host maps its current desired state directly from a watch channel.
//! No forwarding task is required. Even an already accepted socket checks the
//! current state and the generation fence for each request. The listener stays
//! bound across retirement and rollback. Only the relay generation is replaced.
//!
//! Use a nonzero `cluster.leave_seconds` to enable peer response tracking.
//! The supervisor starts one explicit drain. The cluster's normal shutdown
//! honours that one-shot drain and still joins all of its background tasks.

use std::{sync::Arc, time::Duration};

use http::Method;
use tokio::{
    net::TcpListener,
    sync::watch,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, Span};

use crate::{
    EmbeddedIngress, ExitDrainProgress, ExitDrainReport, RunningRelay, startup::ClusterRelay,
};

mod observe;
mod relay;
mod routing;
use routing::{Grace, Withdrawal};
mod server;
#[cfg(test)]
mod tests;

/// Desired state, read synchronously from the host's lifecycle source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Initial probes and explicitly installed authenticated peer tunnels only. Prepare the first generation without admitting
    /// devices or callers. Only the first activation may use this generation.
    Warmup,
    /// Serve work. Supply the revision of the **last deactivation**, initially
    /// zero. Change it on every deactivation even when a receiver sees only
    /// the subsequent activation. Traffic-only changes must preserve it.
    Active(u64),
    /// Drain, then wait for reactivation with a fresh generation.
    Inactive,
    /// Irreversible. Drain and retain only liveness until the stop future fires.
    Terminating,
}

impl Phase {
    fn epoch(self) -> Option<u64> {
        match self {
            Self::Warmup => Some(0),
            Self::Active(epoch) => Some(epoch),
            Self::Inactive | Self::Terminating => None,
        }
    }
}

/// The cluster wrapper owns every background task. Install any host filters
/// on a clone of this same cluster's embedded ingress before returning it.
pub struct Generation {
    pub relay: Box<ClusterRelay>,
    pub ingress: EmbeddedIngress,
}

/// Limits for a persistent listener and each relay generation.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub connections: usize,
    pub startup: Duration,
    /// Remaining initialization allowance after the host requests a stop.
    pub startup_grace: Duration,
    /// Positive, at most 30 seconds. Includes outstanding peer writers and
    /// the HTTP phase of connections handed to the retiring generation.
    pub leave: Duration,
    /// Time for ordered release, beacon cleanup and all cluster task joins.
    pub shutdown: Duration,
    /// Total process-stop deadline, excluding any host telemetry flush.
    pub stop: Duration,
}

/// Optional admission policy for the first warmup of a managed relay.
/// Passing plain [`Limits`] to [`serve`] retains immediate refusal.
pub struct ServeOptions {
    limits: Limits,
    activation: Option<ActivationWait>,
    grace: Option<Grace>,
}

impl From<Limits> for ServeOptions {
    fn from(limits: Limits) -> Self {
        Self {
            limits,
            activation: None,
            grace: None,
        }
    }
}

#[derive(Clone)]
struct ActivationWait {
    timeout: Duration,
    permits: Arc<tokio::sync::Semaphore>,
    eligible: fn(&Method, &str) -> bool,
}

impl Limits {
    /// Allow selected application requests to wait for the first activation
    /// when a load balancer may send traffic before its notification arrives.
    /// The request body remains unread. No work starts before Active(0).
    /// Only select known application paths. Health checks never queue.
    /// Leave room for discovery and origin work in the client timeout.
    ///
    /// # Errors
    /// Refuses a zero wait, more than 30 seconds or a queue that could take
    /// all connection slots. Later generations and rollback never wait.
    pub fn with_activation_wait(
        self,
        wait: Duration,
        capacity: usize,
        eligible: fn(&Method, &str) -> bool,
    ) -> Result<ServeOptions, &'static str> {
        if wait.is_zero()
            || wait > Duration::from_secs(30)
            || capacity == 0
            || capacity >= self.connections
            || capacity > tokio::sync::Semaphore::MAX_PERMITS
        {
            return Err("invalid first activation wait");
        }
        Ok(ServeOptions {
            limits: self,
            grace: None,
            activation: Some(ActivationWait {
                timeout: wait,
                permits: Arc::new(tokio::sync::Semaphore::new(capacity)),
                eligible,
            }),
        })
    }

    // The actor owns the leave deadline. Allow a final report before timing out.
    fn drain_timeout(self) -> Duration {
        self.leave.saturating_add(Duration::from_secs(1))
    }

    fn valid(self) -> bool {
        self.connections != 0
            && !self.startup.is_zero()
            && !self.leave.is_zero()
            && self.leave <= Duration::from_secs(tunnel_cluster_runtime::config::MAX_LEAVE_SECONDS)
            && self.shutdown >= RunningRelay::SHUTDOWN_BUDGET
            && self
                .startup_grace
                .saturating_add(self.drain_timeout())
                .saturating_add(self.shutdown)
                < self.stop
    }
}

/// Bounded lifecycle observations. No requests, device labels or credentials.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Event {
    Active(Duration),
    Inactive,
    Terminating,
    StartupFailed(Duration),
    PeerRoutes {
        required: usize,
        reachable: usize,
        available: usize,
    },
    Load {
        exits: u64,
        streams: u64,
    },
    Progress(ExitDrainProgress),
    Drained {
        report: ExitDrainReport,
        complete: bool,
    },
    Shutdown {
        elapsed: Duration,
        success: bool,
    },
}

/// Phases that can be instrumented with spans supplied by the host.
#[derive(Clone, Copy, Debug)]
pub enum Stage {
    Startup,
    Drain,
    Shutdown,
}

/// Implementations run synchronously. Do not block or perform network I/O.
pub trait Observer {
    fn event(&self, event: Event);
    fn span(&self, _stage: Stage) -> Span {
        Span::none()
    }
}

impl Observer for () {
    fn event(&self, _: Event) {}
}

/// Serve HTTP on a host-provided listener until `stop` resolves. The host
/// retains control of TLS termination, request authentication and signal
/// handling. Map a coherent snapshot in `phase` without blocking or borrowing
/// the channel recursively. A closed channel withdraws admission and fails
/// the supervisor. A terminating source must remain terminal.
///
/// `start` must create new one-shot resources on each call. A stop during
/// startup permits a bounded final wait to retire a late generation. The
/// factory must therefore tolerate cancellation on a startup timeout.
///
/// # Errors
/// Propagates factory errors. Refuses inconsistent limits, lost control or
/// listener state, unexpected relay stops and incomplete ordered shutdown.
/// An incomplete exit drain is observed separately and still runs shutdown.
pub async fn serve<T, F, Fut, E>(
    listener: TcpListener,
    states: watch::Receiver<T>,
    phase: fn(&T) -> Phase,
    start: F,
    stop: impl Future<Output = ()>,
    limits: impl Into<ServeOptions>,
    observer: impl Observer,
) -> Result<(), E>
where
    T: Send + Sync + 'static,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Generation, E>>,
    E: From<&'static str>,
{
    let ServeOptions {
        limits,
        activation,
        grace,
    } = limits.into();
    if !limits.valid() {
        return Err("invalid managed relay limits".into());
    }
    let lifecycle = Lifecycle {
        activation,
        grace,
        states,
        phase,
        limits,
        observer,
        stop: CancellationToken::new(),
    };
    let (publish, routes) = watch::channel(None);
    let serving = async {
        let controller = lifecycle.supervise(start, publish);
        tokio::pin!(controller);
        tokio::select! {
            result = &mut controller => result,
            error = server::accept(listener, routes, limits.connections) => {
                lifecycle.stop.cancel();
                controller.await?;
                Err(error.into())
            }
        }
    };
    tokio::pin!(serving);
    tokio::select! {
        biased;
        () = stop => lifecycle.stop.cancel(),
        result = &mut serving => return result,
    }
    timeout(limits.stop, serving)
        .await
        .map_err(|_| E::from("relay stop timed out"))?
}

// A retired generation can never regain admission, even on an existing socket.
#[derive(Clone)]
struct Gate {
    phase: Phase,
    current: Admission,
    first: Option<(ActivationWait, AwaitActivation)>,
}

type Admission = Arc<dyn Fn(&Method, &str) -> bool + Send + Sync>;

type AwaitActivation =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

impl Gate {
    // Reach private listeners before testing readiness. The tunnel handler
    // still authenticates the upgrade and the inner listener requires mTLS.
    async fn admit_route(&self, method: &Method, path: &str, tunnel: bool) -> bool {
        if tunnel && path == crate::peer_tunnel::PEER_TUNNEL_PATH {
            return method == Method::GET
                && matches!(self.phase, Phase::Warmup | Phase::Active(_))
                && (self.current)(method, path);
        }
        self.admit(method, path).await
    }

    async fn admit(&self, method: &Method, path: &str) -> bool {
        if self.allows(method, path) {
            return true;
        }
        let Some((policy, activate)) = &self.first else {
            return false;
        };
        if matches!(path, "/livez" | "/readyz") || !(policy.eligible)(method, path) {
            return false;
        }
        let Ok(_permit) = policy.permits.try_acquire() else {
            return false;
        };
        timeout(policy.timeout, activate()).await.unwrap_or(false)
    }

    fn allows(&self, method: &Method, path: &str) -> bool {
        if path == "/livez" && matches!(*method, Method::GET | Method::HEAD) {
            return true;
        }
        (self.current)(method, path)
            && match self.phase {
                Phase::Warmup => method == Method::GET && path == "/readyz",
                Phase::Active(_) => true,
                _ => false,
            }
    }
}

// The accept loop clones the route and its lease in a single watch borrow.
// Withdrawal removes the last source of leases. Connections already accepted
// retain theirs until serve_io returns, including the downstream response body.
// The actor drains upgraded device sessions. Peer tunnels have their own
// leases because one landing node can carry another relay's streams.
#[derive(Clone)]
struct Published<R> {
    route: R,
    lease: watch::Receiver<()>,
}

trait Engine {
    type Route;
    fn route(&self, gate: Gate) -> Self::Route;
    async fn monitor(&self, observer: &impl Observer);
    async fn handoff(&self, pair: routing::Handoff) -> bool;
    async fn retire(
        self,
        limits: Limits,
        observer: &impl Observer,
        requests: watch::Sender<()>,
    ) -> Result<(), &'static str>;
}

struct Lifecycle<T, O> {
    activation: Option<ActivationWait>,
    grace: Option<Grace>,
    states: watch::Receiver<T>,
    phase: fn(&T) -> Phase,
    limits: Limits,
    observer: O,
    stop: CancellationToken,
}

impl<T: Send + Sync + 'static, O: Observer> Lifecycle<T, O> {
    fn current(&self) -> Phase {
        (self.phase)(&self.states.borrow())
    }

    fn gate(
        &self,
        phase: Phase,
        closed: &CancellationToken,
        withdrawal: Option<Withdrawal>,
    ) -> Gate {
        let states = self.states.clone();
        let map = self.phase;
        let stop = self.stop.clone();
        let closed = closed.clone();
        Gate {
            first: if phase == Phase::Warmup {
                self.activation
                    .clone()
                    .map(|policy| (policy, self.activation_waiter(&closed)))
            } else {
                None
            },
            phase,
            current: Arc::new(move |method, path| {
                if stop.is_cancelled() || closed.is_cancelled() || states.has_changed().is_err() {
                    return false;
                }
                let now = map(&states.borrow());
                if let Some(grace) = &withdrawal {
                    return grace.admit(phase, now, method, path);
                }
                now == phase
            }),
        }
    }

    fn activation_waiter(&self, closed: &CancellationToken) -> AwaitActivation {
        let states = self.states.clone();
        let map = self.phase;
        let stop = self.stop.clone();
        let closed = closed.clone();
        Arc::new(move || {
            let mut states = states.clone();
            let stop = stop.clone();
            let closed = closed.clone();
            Box::pin(async move {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => return false,
                    () = closed.cancelled() => return false,
                    result = states.wait_for(|s| map(s) != Phase::Warmup) => {
                        if result.is_err() { return false; }
                    }
                }
                // Re-read after a wake. Coalesced deactivation/reactivation
                // must never pass a request to the next generation.
                !stop.is_cancelled()
                    && !closed.is_cancelled()
                    && states.has_changed().is_ok()
                    && map(&states.borrow()) == Phase::Active(0)
            })
        })
    }

    async fn terminal<E>(&self, result: Result<(), E>) -> Result<(), E> {
        self.observer.event(Event::Terminating);
        self.stop.cancelled().await;
        result
    }

    async fn supervise<F, Fut, E, G>(
        &self,
        mut start: F,
        publish: watch::Sender<Option<Published<G::Route>>>,
    ) -> Result<(), E>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<G, E>>,
        E: From<&'static str>,
        G: Engine,
    {
        let mut updates = self.states.clone();
        loop {
            let desired = (self.phase)(&updates.borrow_and_update());
            if self.stop.is_cancelled() {
                return Ok(());
            }
            if desired == Phase::Terminating {
                return self.terminal(Ok(())).await;
            }
            updates
                .has_changed()
                .map_err(|_| E::from("lifecycle source closed"))?;
            let Some(epoch) = desired.epoch() else {
                tokio::select! {
                    () = self.stop.cancelled() => return Ok(()),
                    result = updates.changed() => result.map_err(|_| E::from("lifecycle source closed"))?,
                }
                continue;
            };
            let began = Instant::now();
            let startup = {
                let future = start().instrument(self.observer.span(Stage::Startup));
                tokio::pin!(future);
                tokio::select! {
                    biased;
                    () = self.stop.cancelled() => timeout(self.limits.startup_grace, &mut future).await,
                    result = timeout(self.limits.startup, &mut future) => result,
                }
                .map_err(|_| E::from("relay initialization timed out"))
                .and_then(|result| result)
            };
            let generation = match startup {
                Ok(generation) => generation,
                Err(error) => {
                    self.observer.event(Event::StartupFailed(began.elapsed()));
                    if self.current() == Phase::Terminating {
                        return self.terminal(Err(error)).await;
                    }
                    return Err(error);
                }
            };
            let (requests, lease) = watch::channel(());
            let closed = CancellationToken::new();
            let close = closed.clone().drop_guard();
            let stopped = tokio::select! {
                biased;
                () = self.stop.cancelled() => false,
                () = generation.monitor(&self.observer) => true,
                () = async {
                    // Warmup and active sockets receive distinct gates even
                    // when they share a single verified generation.
                    let mut prior = None;
                    let withdrawal = self.grace.map(Withdrawal::new);
                    loop {
                        let phase = (self.phase)(&updates.borrow_and_update());
                        if updates.has_changed().is_err() {
                            return;
                        }
                        if phase.epoch() != Some(epoch) {
                            if phase == Phase::Inactive && prior == Some(Phase::Active(epoch))
                                && let Some(grace) = &withdrawal
                            {
                                // The outer select still observes a stop or engine failure.
                                grace.wait(&mut updates, self.phase, &generation).await;
                            }
                            return;
                        }
                        if prior != Some(phase) {
                            let route = generation.route(self.gate(phase, &closed, withdrawal.clone()));
                            drop(publish.send_replace(Some(Published { route, lease: lease.clone() })));
                            if matches!(phase, Phase::Active(_)) {
                                self.observer.event(Event::Active(began.elapsed()));
                            }
                            prior = Some(phase);
                        }
                        if updates.changed().await.is_err() {
                            return;
                        }
                    }
                } => false,
            };
            drop(close);
            drop(publish.send_replace(None));
            drop(lease);
            self.observer.event(Event::Inactive);
            // Never cancel cleanup on reactivation. The next iteration reads
            // the latest desired epoch only after all fenced leases are released.
            let result = generation
                .retire(self.limits, &self.observer, requests)
                .instrument(self.observer.span(Stage::Drain))
                .await
                .map_err(E::from);
            if self.current() == Phase::Terminating {
                return self.terminal(result).await;
            }
            result?;
            if stopped && !self.stop.is_cancelled() && self.current().epoch() == Some(epoch) {
                return Err("relay stopped unexpectedly".into());
            }
        }
    }
}
