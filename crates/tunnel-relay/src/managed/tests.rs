use std::{cell::Cell, future::ready};
use tokio::net::TcpStream;

use tokio::sync::{mpsc, oneshot};

use super::*;

const LIMITS: Limits = Limits {
    connections: 8,
    startup: Duration::from_secs(90),
    startup_grace: Duration::from_secs(6),
    leave: Duration::from_secs(12),
    shutdown: Duration::from_secs(20),
    stop: Duration::from_secs(40),
};

type Confirmation = oneshot::Sender<bool>;

struct Fixture {
    id: usize,
    stopped: bool,
    offers: Arc<std::sync::atomic::AtomicUsize>,
    retired: mpsc::Sender<(usize, Confirmation)>,
}

impl Engine for Fixture {
    type Route = (usize, Gate);

    fn route(&self, gate: Gate) -> Self::Route {
        assert!(!self.stopped, "published a stopped generation");
        (self.id, gate)
    }

    async fn handoff(&self, pair: super::routing::Handoff) -> bool {
        assert_eq!(pair.tenant.as_u128(), 1);
        assert_eq!(pair.exit.as_u128(), 2);
        let offered = self
            .offers
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if pair.reserve.as_u128() == 4 {
            return std::future::pending().await;
        }
        assert_eq!(pair.reserve.as_u128(), 3);
        offered > 0
    }

    async fn monitor(&self, _: &impl Observer) {
        if !self.stopped {
            std::future::pending::<()>().await;
        }
    }

    async fn retire(
        self,
        _: Limits,
        _: &impl Observer,
        requests: watch::Sender<()>,
    ) -> Result<(), &'static str> {
        requests.closed().await;
        let (drained, confirmation) = oneshot::channel();
        self.retired.send((self.id, drained)).await.unwrap();
        confirmation
            .await
            .unwrap()
            .then_some(())
            .ok_or("shutdown failed")
    }
}

struct Scenario {
    offers: Arc<std::sync::atomic::AtomicUsize>,
    source: watch::Sender<Phase>,
    stop: CancellationToken,
    routes: watch::Receiver<Option<Published<(usize, Gate)>>>,
    retired: mpsc::Receiver<(usize, Confirmation)>,
}

impl Scenario {
    async fn route(&mut self, expected: usize) -> Gate {
        let (id, gate) = self
            .routes
            .wait_for(Option::is_some)
            .await
            .unwrap()
            .clone()
            .unwrap()
            .route;
        assert_eq!(id, expected);
        gate
    }

    async fn retirement(&mut self, expected: usize) -> Confirmation {
        let (id, done) = self.retired.recv().await.unwrap();
        assert_eq!(id, expected);
        assert!(self.routes.borrow().is_none());
        done
    }

    fn set(&self, phase: Phase) {
        self.source.send(phase).unwrap();
    }
}

#[derive(Clone, Copy)]
enum Startup {
    Normal,
    StopFirst,
    Reactivate,
    Signal,
}

async fn scenario(
    initial: Phase,
    startup: Startup,
    test: impl AsyncFnOnce(&mut Scenario),
) -> Result<(), &'static str> {
    scenario_with_grace(initial, startup, None, test).await
}

async fn scenario_with_grace(
    initial: Phase,
    startup: Startup,
    grace: Option<Grace>,
    test: impl AsyncFnOnce(&mut Scenario),
) -> Result<(), &'static str> {
    let budget = Duration::from_secs(3)
        + if grace.is_some() {
            LIMITS.leave
        } else {
            Duration::ZERO
        };
    timeout(budget, async {
        let (source, states) = watch::channel(initial);
        let lifecycle = Lifecycle {
            grace,
            activation: None,
            states,
            phase: |phase| *phase,
            limits: LIMITS,
            observer: (),
            stop: CancellationToken::new(),
        };
        let (publish, routes) = watch::channel(None);
        let (retired, receive) = mpsc::channel(1);
        let starts = Cell::new(0);
        let offers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let start = || {
            let offers = offers.clone();
            starts.set(starts.get() + 1);
            let id = starts.get();
            let retired = retired.clone();
            let trigger = source.clone();
            let stop = lifecycle.stop.clone();
            async move {
                if id == 1 {
                    match startup {
                        Startup::Reactivate => {
                            trigger.send(Phase::Inactive).unwrap();
                            trigger.send(Phase::Active(1)).unwrap();
                        }
                        Startup::Signal => {
                            stop.cancel();
                            tokio::task::yield_now().await;
                        }
                        _ => {}
                    }
                }
                Ok::<_, &'static str>(Fixture {
                    offers,
                    id,
                    stopped: id == 1 && matches!(startup, Startup::StopFirst | Startup::Signal),
                    retired,
                })
            }
        };
        let mut steps = Scenario {
            offers: offers.clone(),
            source: source.clone(),
            stop: lifecycle.stop.clone(),
            routes,
            retired: receive,
        };
        let (result, ()) = tokio::join!(lifecycle.supervise(start, publish), test(&mut steps));
        result
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn warmup_uses_real_readiness_and_never_upgrades_an_old_socket() {
    scenario(Phase::Warmup, Startup::Normal, async |s| {
        let probe = s.route(1).await;
        assert!(probe.allows(&Method::GET, "/readyz"));
        let tunnel = crate::peer_tunnel::PEER_TUNNEL_PATH;
        assert!(probe.admit_route(&Method::GET, tunnel, true).await);
        assert!(!probe.admit_route(&Method::POST, tunnel, true).await);
        assert!(!probe.admit_route(&Method::GET, tunnel, false).await);
        assert!(
            !probe
                .admit_route(&Method::GET, "/v1/tunnel/control", true)
                .await
        );
        for path in [
            "/v1/tunnel/control",
            "/v1/tunnel/data",
            "/v1/http/service/ping",
        ] {
            assert!(!probe.allows(&Method::GET, path));
        }
        assert!(!probe.allows(&Method::POST, "/readyz"));
        s.set(Phase::Active(0));
        s.routes.changed().await.unwrap();
        let active = s.route(1).await;
        assert!(!probe.allows(&Method::GET, "/readyz"));
        assert!(!probe.admit_route(&Method::GET, tunnel, true).await);
        assert!(active.admit_route(&Method::GET, tunnel, true).await);
        assert!(!probe.allows(&Method::GET, "/v1/tunnel/control"));
        assert!(active.allows(&Method::GET, "/v1/tunnel/control"));
        s.set(Phase::Inactive);
        let done = s.retirement(1).await;
        assert!(!active.allows(&Method::GET, "/readyz"));
        assert!(!active.admit_route(&Method::GET, tunnel, true).await);
        assert!(active.allows(&Method::GET, "/livez"));
        done.send(true).unwrap();
        s.stop.cancel();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rapid_rollback_waits_for_cleanup_and_fences_all_old_requests() {
    scenario(Phase::Active(0), Startup::Normal, async |s| {
        let old = s.route(1).await;
        s.set(Phase::Active(0));
        tokio::task::yield_now().await;
        assert!(old.allows(&Method::GET, "/work"));
        s.set(Phase::Inactive);
        s.set(Phase::Active(2));
        assert!(!old.allows(&Method::GET, "/work"));
        let done = s.retirement(1).await;
        s.set(Phase::Inactive);
        s.set(Phase::Active(4));
        tokio::task::yield_now().await;
        assert!(s.routes.borrow().is_none());
        done.send(true).unwrap();
        let new = s.route(2).await;
        assert_eq!(new.phase, Phase::Active(4));
        assert!(new.allows(&Method::GET, "/work"));
        assert!(!old.allows(&Method::GET, "/work"));
        s.set(Phase::Terminating);
        s.retirement(2).await.send(true).unwrap();
        assert!(!new.allows(&Method::GET, "/work"));
        tokio::task::yield_now().await;
        assert!(s.routes.has_changed().is_ok(), "listener must remain alive");
        s.stop.cancel();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stale_start_or_stop_does_not_poison_a_fresh_activation() {
    for startup in [Startup::Reactivate, Startup::StopFirst] {
        scenario(Phase::Active(0), startup, async |s| {
            let done = s.retirement(1).await;
            s.set(Phase::Inactive);
            s.set(Phase::Active(2));
            done.send(true).unwrap();
            let new = s.route(2).await;
            s.stop.cancel();
            s.retirement(2).await.send(true).unwrap();
            assert!(!new.allows(&Method::GET, "/work"));
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn stopped_current_generation_fails_but_late_signal_start_is_retired() {
    for startup in [Startup::StopFirst, Startup::Signal] {
        let result = scenario(Phase::Active(0), startup, async |s| {
            s.retirement(1).await.send(true).unwrap();
        })
        .await;
        assert_eq!(result.is_ok(), matches!(startup, Startup::Signal));
    }
}

#[tokio::test]
async fn failed_shutdown_fences_rollback_and_defers_terminal_error_until_stop() {
    for phase in [Phase::Inactive, Phase::Terminating] {
        let result = scenario(Phase::Active(0), Startup::Normal, async |s| {
            let gate = s.route(1).await;
            s.set(phase);
            let done = s.retirement(1).await;
            if phase == Phase::Inactive {
                s.set(Phase::Active(1));
            }
            done.send(false).unwrap();
            tokio::task::yield_now().await;
            assert!(!gate.allows(&Method::GET, "/work"));
            assert!(s.routes.borrow().is_none());
            if phase == Phase::Terminating {
                assert!(s.routes.has_changed().is_ok());
                s.stop.cancel();
            }
        })
        .await;
        assert_eq!(result, Err("shutdown failed"));
    }
}

#[tokio::test]
async fn closed_source_fails_closed_and_only_after_retirement() {
    let (source, states) = watch::channel(Phase::Active(0));
    let lifecycle = Lifecycle {
        grace: None,
        activation: None,
        states,
        phase: |p| *p,
        limits: LIMITS,
        observer: (),
        stop: CancellationToken::new(),
    };
    let (publish, mut routes) = watch::channel(None::<Published<(usize, Gate)>>);
    let (retired, mut receive) = mpsc::channel::<(usize, Confirmation)>(1);
    let start = || {
        ready(Ok::<_, &'static str>(Fixture {
            offers: Arc::default(),
            id: 1,
            stopped: false,
            retired: retired.clone(),
        }))
    };
    let scenario = async {
        let (_, gate) = routes
            .wait_for(Option::is_some)
            .await
            .unwrap()
            .clone()
            .unwrap()
            .route;
        drop(source);
        assert!(!gate.allows(&Method::GET, "/work"));
        let (_, done) = receive.recv().await.unwrap();
        done.send(true).unwrap();
    };
    let (result, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(lifecycle.supervise(start, publish), scenario)
    })
    .await
    .unwrap();
    assert_eq!(result, Err("lifecycle source closed"));
}

#[test]
fn budget_reserves_time_for_ordered_release() {
    assert!(LIMITS.valid());
    for limits in [
        Limits {
            connections: 0,
            ..LIMITS
        },
        Limits {
            leave: Duration::ZERO,
            ..LIMITS
        },
        Limits {
            leave: Duration::from_secs(31),
            ..LIMITS
        },
        Limits {
            shutdown: Duration::from_secs(1),
            ..LIMITS
        },
        Limits {
            stop: Duration::from_secs(39),
            ..LIMITS
        },
    ] {
        assert!(!limits.valid());
    }
}

#[tokio::test]
async fn standby_listener_exposes_liveness_but_refuses_work_and_readiness() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (source, states) = watch::channel(Phase::Inactive);
    let stop = CancellationToken::new();
    let serving = serve(
        listener,
        states,
        |phase| *phase,
        || ready(Err("standby cannot start a generation")),
        stop.cancelled(),
        LIMITS,
        (),
    );
    let probe = || async {
        for (path, status) in [
            ("/livez", 200),
            ("/readyz", 503),
            ("/v1/tunnel/control", 503),
            ("/v1/http/service", 503),
        ] {
            let mut client = TcpStream::connect(address).await.unwrap();
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{path}"
            );
        }
    };
    let host = async {
        probe().await;
        source.send(Phase::Terminating).unwrap();
        probe().await;
        stop.cancel();
    };
    let (result, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(serving, host)
    })
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn withdrawal_closes_admission_but_preserves_accepted_work_through_rollback() {
    scenario(Phase::Active(0), Startup::Normal, async |s| {
        let old = s.route(1).await;
        let accepted = s.routes.borrow().clone().unwrap();
        s.set(Phase::Inactive);
        s.routes.wait_for(Option::is_none).await.unwrap();
        s.set(Phase::Active(1));
        assert!(!old.allows(&Method::GET, "/work"));
        assert!(s.retired.try_recv().is_err());
        drop(accepted);
        s.retirement(1).await.send(true).unwrap();
        assert!(s.route(2).await.allows(&Method::GET, "/work"));
        s.stop.cancel();
        s.retirement(2).await.send(true).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn only_selected_requests_can_wait_for_first_activation() {
    let build = |capacity, seconds| {
        LIMITS.with_activation_wait(Duration::from_secs(seconds), capacity, |_, path| {
            path == "/invoke"
        })
    };
    assert!(build(0, 1).is_err());
    assert!(build(LIMITS.connections, 1).is_err());
    assert!(build(1, 0).is_err());
    assert!(build(1, 31).is_err());

    for phase in [
        Phase::Active(0),
        Phase::Active(1),
        Phase::Inactive,
        Phase::Terminating,
    ] {
        let (source, states) = watch::channel(Phase::Warmup);
        let lifecycle = Lifecycle {
            grace: None,
            states,
            phase: |p| *p,
            activation: build(1, 12).unwrap().activation,
            limits: LIMITS,
            observer: (),
            stop: CancellationToken::new(),
        };
        let closed = CancellationToken::new();
        let gate = lifecycle.gate(Phase::Warmup, &closed, None);
        assert!(gate.admit(&Method::GET, "/readyz").await);
        assert!(!gate.admit(&Method::GET, "/v1/tunnel/data").await);
        assert!(!gate.admit(&Method::GET, "/other").await);
        let queued = gate.admit(&Method::POST, "/invoke");
        tokio::pin!(queued);
        assert!(timeout(Duration::from_secs(9), &mut queued).await.is_err());
        assert!(!gate.admit(&Method::GET, "/invoke").await);
        assert!(gate.admit(&Method::GET, "/livez").await);
        source.send(phase).unwrap();
        assert_eq!(queued.await, phase == Phase::Active(0));
        closed.cancel();
        assert!(!gate.admit(&Method::POST, "/invoke").await);
    }
}

#[tokio::test(start_paused = true)]
async fn first_activation_wait_is_bounded_and_cancelled_on_control_loss() {
    for action in 0..4 {
        let (source, states) = watch::channel(Phase::Warmup);
        let lifecycle = Lifecycle {
            grace: None,
            states,
            phase: |p| *p,
            activation: LIMITS
                .with_activation_wait(Duration::from_secs(2), 1, |_, _| true)
                .unwrap()
                .activation,
            limits: LIMITS,
            observer: (),
            stop: CancellationToken::new(),
        };
        let closed = CancellationToken::new();
        let gate = lifecycle.gate(Phase::Warmup, &closed, None);
        let queued = gate.admit(&Method::POST, "/invoke");
        tokio::pin!(queued);
        let start = Instant::now();
        assert!(timeout(Duration::from_secs(1), &mut queued).await.is_err());
        match action {
            0 => drop(source),
            1 => closed.cancel(),
            2 => lifecycle.stop.cancel(),
            _ => {}
        }
        assert!(!queued.await);
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(if action == 3 { 2 } else { 1 })
        );
    }
}

#[tokio::test(start_paused = true)]
async fn late_routed_requests_use_the_original_generation_with_one_bounded_deadline() {
    let policy = |duration| {
        ServeOptions::from(LIMITS).with_routing_grace(duration, |method, path| {
            matches!(*method, Method::GET | Method::POST) && path == "/invoke"
        })
    };
    assert!(policy(Duration::ZERO).is_err());
    assert!(policy(LIMITS.leave + Duration::from_nanos(1)).is_err());
    assert!(policy(LIMITS.leave).is_ok());
    let grace = policy(Duration::from_secs(10)).unwrap().grace;
    scenario_with_grace(Phase::Active(0), Startup::Normal, grace, async |s| {
        let gate = s.route(1).await;
        s.set(Phase::Inactive);
        assert!(!gate.admit(&Method::GET, "/readyz").await);
        assert!(!gate.admit(&Method::GET, "/v1/tunnel/control").await);
        assert!(!gate.admit(&Method::GET, "/v1/tunnel/data").await);
        assert!(!gate.admit(&Method::DELETE, "/invoke").await);
        assert!(!gate.admit(&Method::GET, "/other").await);
        tokio::time::sleep(Duration::from_millis(290)).await;
        let late = s.route(1).await;
        assert!(late.admit(&Method::GET, "/invoke").await);
        s.set(Phase::Inactive);
        assert!(gate.admit(&Method::POST, "/invoke").await);
        // Requests may keep arriving on the old route for several seconds.
        // A second notification or request must never reset the clock.
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert!(late.admit(&Method::GET, "/invoke").await);
        assert!(!gate.admit(&Method::GET, "/v1/tunnel/control").await);
        s.set(Phase::Inactive);
        tokio::time::sleep(Duration::from_millis(710)).await;
        assert!(!late.admit(&Method::GET, "/invoke").await);
        s.retirement(1).await.send(true).unwrap();
        s.stop.cancel();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn routing_grace_is_cancelled_by_rollback_termination_and_signal() {
    for next in [Some(Phase::Active(1)), Some(Phase::Terminating), None] {
        let grace = ServeOptions::from(LIMITS)
            .with_routing_grace(Duration::from_secs(2), |_, _| true)
            .unwrap()
            .grace;
        scenario_with_grace(Phase::Active(0), Startup::Normal, grace, async |s| {
            let old = s.route(1).await;
            s.set(Phase::Inactive);
            tokio::task::yield_now().await;
            assert!(old.admit(&Method::GET, "/invoke").await);
            assert!(!old.admit(&Method::GET, "/readyz").await);
            assert!(!old.admit(&Method::GET, "/v1/tunnel/control").await);
            let start = Instant::now();
            match next {
                Some(phase) => s.set(phase),
                None => s.stop.cancel(),
            }
            assert!(!old.admit(&Method::GET, "/invoke").await);
            s.retirement(1).await.send(true).unwrap();
            assert!(start.elapsed() < Duration::from_secs(1));
            if next == Some(Phase::Active(1)) {
                let new = s.route(2).await;
                assert!(new.admit(&Method::GET, "/invoke").await);
                assert!(!old.admit(&Method::GET, "/invoke").await);
                s.stop.cancel();
                s.retirement(2).await.send(true).unwrap();
            }
            s.stop.cancel();
        })
        .await
        .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn early_handoff_requires_grace_and_keeps_the_original_deadline() {
    use std::sync::atomic::Ordering::SeqCst;
    use uuid::Uuid;
    let [tenant, exit, reserve, blocked] = [1, 2, 3, 4].map(Uuid::from_u128);
    let options = || {
        ServeOptions::from(LIMITS)
            .with_routing_grace(Duration::from_secs(2), |_, p| p == "/invoke")
            .unwrap()
    };
    assert!(
        ServeOptions::from(LIMITS)
            .with_early_handoff(tenant, exit, reserve)
            .is_err()
    );
    assert!(options().with_early_handoff(tenant, exit, exit).is_err());
    assert!(
        options()
            .with_early_handoff(Uuid::nil(), exit, reserve)
            .is_err()
    );
    for other in [reserve, blocked] {
        let grace = options()
            .with_early_handoff(tenant, exit, other)
            .unwrap()
            .grace;
        scenario_with_grace(Phase::Active(0), Startup::Normal, grace, async |s| {
            let gate = s.route(1).await;
            assert_eq!(s.offers.load(SeqCst), 0);
            let since = Instant::now();
            s.set(Phase::Inactive);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(gate.admit(&Method::POST, "/invoke").await);
            assert!(!gate.admit(&Method::GET, "/readyz").await);
            assert!(!gate.admit(&Method::GET, "/v1/tunnel/control").await);
            if other == blocked {
                s.set(Phase::Active(1));
            }
            s.retirement(1).await.send(true).unwrap();
            let expected = if other == blocked { 1 } else { 2 };
            assert_eq!(s.offers.load(SeqCst), expected);
            assert_eq!(since.elapsed(), Duration::from_secs(expected as u64));
            assert!(!gate.admit(&Method::GET, "/invoke").await);
            s.stop.cancel();
        })
        .await
        .unwrap();
    }
}
