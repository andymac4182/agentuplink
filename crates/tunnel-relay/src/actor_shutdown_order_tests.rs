//! Task row E1-39: the order of an ordered relay stop, as another relay
//! sees it.
//!
//! A stopping relay must keep its private peer listener serving, and keep
//! answering its peers' probes, until its ownership release has completed
//! and its departure marker is written; only then may the listener stop.
//! Before this row the listener stopped with the relay's shared shutdown
//! token, which the actor's `close_all` cancels as its first step, so a
//! peer could find the relay's probe unanswered with its beacon still
//! present and no marker: evidence of a running relay it cannot reach, which
//! makes the peer unready until its next pass.
//!
//! Every test runs a real relay (`Relay::start_with_peer`, its real actor
//! and `RunningRelay::shutdown`) behind a real mTLS/HTTP/3 peer listener,
//! and a second relay's real peer runtime probing it with the production
//! refresh pass.  The owner catalog delays releases; the beacon store can
//! hold, fail or hang the departure write.  Synthetic identities only.

use std::{net::UdpSocket, time::Instant};

use tunnel_transport::SharedPeerPins;

use super::*;
use crate::{
    ListenerSocketOptions, PeerListenerConfig, PeerProbeState, PeerRuntime,
    peer_runtime::{
        PeerRuntimeError,
        peer_readiness::{PeerListenerState, PeerReadiness, PeerRouteTarget},
        peer_runtime_probe_tests::{DESTINATION_NODE, PeerRouteParts, peer_route_parts},
    },
    relay_beacon::{
        RELAY_BEACON_OPERATION_DEADLINE, RelayLiveness,
        tests::{BeaconFault, SwitchableBeacons, liveness_for},
    },
};

/// How long the owner catalog takes over each release in the tests that
/// look inside the release: long enough for one loopback probe pass, and
/// well inside the actor's own cleanup deadline.
const HELD_RELEASE: Duration = Duration::from_millis(1_500);

/// One relay about to stop (the route's destination) and one survivor (its
/// source) that has proven the route to it.
struct StopFixture {
    running: Option<RunningRelay>,
    handle: RelayHandle,
    /// The stopping relay's shared shutdown token.
    shared: CancellationToken,
    /// The stopping relay's owner catalog.
    owners: HeldCatalog,
    /// The beacon store both relays use.
    beacons: Arc<SwitchableBeacons>,
    stopping_liveness: Arc<RelayLiveness>,
    stopping_readiness: Arc<PeerReadiness>,
    stopping_peer_address: std::net::SocketAddr,
    survivor: Arc<PeerRuntime>,
    survivor_readiness: Arc<PeerReadiness>,
    target: PeerRouteTarget,
    tenant_id: Uuid,
    device_ids: Vec<Uuid>,
    _registrations: Vec<super::super::ControlRegistration>,
}

impl StopFixture {
    /// A serving relay that owns `sessions` live sessions and has written
    /// its beacon, and a survivor that is ready on its route to it and has
    /// read that beacon's boot.
    async fn serving(sessions: usize) -> Self {
        let PeerRouteParts {
            server_endpoint,
            server_pins,
            limits,
            client_runtime,
            server_runtime,
            client_readiness,
            server_readiness,
            target,
            ..
        } = peer_route_parts(4, Duration::from_secs(2), Duration::from_secs(2)).await;
        let beacons = SwitchableBeacons::new();
        let stopping_liveness = liveness_for(&beacons, DESTINATION_NODE);
        let stopping_runtime = Arc::new(
            PeerRuntime::clone(&server_runtime).with_relay_liveness(Arc::clone(&stopping_liveness)),
        );
        let survivor = Arc::new(PeerRuntime::clone(&client_runtime).with_relay_liveness(
            liveness_for(
                &beacons,
                crate::peer_runtime::peer_runtime_probe_tests::SOURCE_NODE,
            ),
        ));
        assert!(
            stopping_liveness.refresh_once().await,
            "control: the stopping relay wrote its beacon"
        );
        let stopping_peer_address = server_endpoint.local_addr().expect("peer address");
        let owners = HeldCatalog::new();
        let shared = CancellationToken::new();
        let mut options = RelayOptions::new(test_oidc());
        options.shutdown = shared.clone();
        options.owner_lease = Duration::from_secs(30);
        let tls = test_server_config();
        let running = Relay::start_with_peer(
            options,
            Arc::new(owners.clone()),
            TcpListener::bind("127.0.0.1:0").await.expect("consumer"),
            TcpListener::bind("127.0.0.1:0").await.expect("device"),
            tls.clone(),
            tls,
            PeerListenerConfig {
                endpoint: server_endpoint,
                tcp: None,
                pins: SharedPeerPins::new(server_pins).expect("peer pins"),
                limits,
            },
            stopping_runtime,
        )
        .await
        .expect("relay with a peer listener");
        let handle = running.handle.clone();
        let (tenant_id, device_ids, registrations) = if sessions == 0 {
            (Uuid::nil(), Vec::new(), Vec::new())
        } else {
            register_live_sessions(&handle, &owners, sessions).await
        };
        let fixture = Self {
            running: Some(running),
            handle,
            shared,
            owners,
            beacons,
            stopping_liveness,
            stopping_readiness: server_readiness,
            stopping_peer_address,
            survivor,
            survivor_readiness: client_readiness,
            target,
            tenant_id,
            device_ids,
            _registrations: registrations,
        };
        fixture
            .pass()
            .await
            .expect("control: the serving relay answers its probe");
        assert!(fixture.survivor_ready(), "control: the survivor is ready");
        assert_eq!(
            fixture.stopping_listener(),
            PeerListenerState::Bound,
            "control: the serving relay's peer listener is bound"
        );
        fixture
    }

    /// One production refresh pass of the survivor over its one route.
    async fn pass(&self) -> Result<(), PeerRuntimeError> {
        self.survivor
            .refresh_required_routes(vec![self.target.clone()])
            .await
    }

    /// The stopping relay's own listener state: `Draining` makes it unready
    /// and stops it admitting public work.
    fn stopping_listener(&self) -> PeerListenerState {
        self.stopping_readiness.snapshot().listener
    }

    fn survivor_ready(&self) -> bool {
        self.survivor_readiness.is_ready()
    }

    fn route(&self) -> PeerProbeState {
        self.survivor_readiness
            .route_readiness(DESTINATION_NODE)
            .map(|route| route.state)
            .expect("the survivor's route to the stopping relay")
    }

    async fn owned(&self) -> usize {
        still_claimed(&self.owners, self.tenant_id, &self.device_ids).await
    }

    async fn beacon_present(&self) -> bool {
        self.beacons.stored(DESTINATION_NODE).await.is_some()
    }

    async fn marker_present(&self) -> bool {
        self.beacons.departed(DESTINATION_NODE).await.is_some()
    }

    /// Start the ordered stop on its own task.
    fn stop(&mut self) -> JoinHandle<Result<(), RelayError>> {
        let running = self.running.take().expect("a running relay");
        tokio::spawn(running.shutdown())
    }

    /// The survivor's own shutdown; the stopping relay has stopped.
    async fn finish(self) {
        let _ = self.survivor.shutdown().await;
    }
}

/// The acceptance of E1-39: the departure marker is readable before any
/// peer can find the stopping relay's probe unanswered.
///
/// Three instants of one ordered stop are sampled from the survivor with
/// its production refresh pass:
///
/// 1. *Inside the owner release* (the actor's `close_all` has cancelled the
///    shared token and the release is in flight): the stopping relay is
///    unready, still owns its session, has its beacon and no marker.  Its
///    probe must be answered and the survivor must stay ready.  Red before:
///    the peer listener had stopped with the shared token.
/// 2. *At the marker* (held between the authority storing the marker and the
///    publication returning): nothing is owned, the beacon is gone, the
///    marker is stored.  The probe must still be answered: the listener
///    stops only after this.  Red before, for the same reason.
/// 3. *After the stop*: the probe is unanswered and that one pass excuses
///    the route by departure, with the survivor ready throughout.
///
/// Both ways an ordered stop begins are run: `shutdown()` asked first, and
/// the shared token cancelled first (a relay task that failed stops the
/// relay that way, and `shutdown()` then follows).
#[tokio::test]
async fn e1_39_the_peer_listener_answers_until_the_departure_marker_is_written() {
    for cancel_first in [false, true] {
        let mut fixture = StopFixture::serving(1).await;
        fixture
            .owners
            .release_delay_ms
            .store(HELD_RELEASE.as_millis() as u64, Ordering::Release);
        fixture.beacons.hold_next_departure();
        if cancel_first {
            fixture.shared.cancel();
        }
        let stop = fixture.stop();

        // 1. Inside the owner release.
        timeout(Duration::from_secs(5), fixture.shared.cancelled())
            .await
            .expect("the actor reached close_all");
        // The readiness flip is the first thing either start does; the
        // cancel-first start does it from the listener task.
        timeout(Duration::from_secs(5), async {
            while fixture.stopping_listener() != PeerListenerState::Draining {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a stopping relay is draining: unready, admitting no public work");
        let inside_release = fixture.pass().await;
        assert!(
            !fixture.handle.owner_release_complete()
                && fixture.owned().await == 1
                && fixture.beacon_present().await
                && !fixture.marker_present().await,
            "control: the pass ran inside the owner release (cancel_first={cancel_first})"
        );
        // The property a load balancer sees, first: with the beacon present
        // and no marker, an unanswered probe leaves the survivor unready.
        assert!(
            fixture.survivor_ready(),
            "the survivor was unready inside its neighbour's owner release \
             (cancel_first={cancel_first}, route={:?}, probe={inside_release:?})",
            fixture.route()
        );
        assert!(
            inside_release.is_ok(),
            "a stopping relay left its probe unanswered before its marker was written \
             (cancel_first={cancel_first}): {inside_release:?}"
        );
        assert_eq!(fixture.route(), PeerProbeState::Reachable);

        // 2. At the marker.
        timeout(Duration::from_secs(10), fixture.beacons.departure_held())
            .await
            .expect("the stop published a departure");
        assert!(
            fixture.marker_present().await
                && !fixture.beacon_present().await
                && fixture.owned().await == 0,
            "control: marker stored, beacon deleted, nothing owned"
        );
        let at_marker = fixture.pass().await;
        assert!(
            at_marker.is_ok(),
            "the peer listener had stopped when the marker was written \
             (cancel_first={cancel_first}): {at_marker:?}"
        );
        assert_eq!(fixture.route(), PeerProbeState::Reachable);
        assert!(fixture.survivor_ready());
        assert_eq!(
            fixture.survivor_readiness.snapshot().excused_routes,
            0,
            "a relay that still answers is not excused"
        );
        fixture.beacons.release_departure();

        // 3. After the stop.
        timeout(Duration::from_secs(15), stop)
            .await
            .expect("the ordered stop is bounded")
            .expect("stop task")
            .expect("the ordered stop succeeded");
        assert_eq!(
            fixture.stopping_liveness.diagnostics().departures_published,
            1,
            "control: the held publication returned inside its deadline"
        );
        let after_stop = fixture.pass().await;
        assert!(
            after_stop.is_err(),
            "the peer listener was still answering after the ordered stop returned"
        );
        assert_eq!(
            fixture.route(),
            PeerProbeState::Absent,
            "the first unanswered pass did not excuse the departed relay"
        );
        let snapshot = fixture.survivor_readiness.snapshot();
        assert_eq!(
            (
                snapshot.excused_routes,
                snapshot.excused_by_departure_routes
            ),
            (1, 1),
            "excused by the departure marker, on one pass"
        );
        assert!(fixture.survivor_ready());
        fixture.finish().await;
    }
}

/// The fallback: the departure cannot be written (the authority does not
/// answer).  The stop must still end inside its bound with the peer
/// listener stopped, and the survivor falls back to the missed-beacon
/// rule: unready while the beacon is present, excused by two confirmations
/// once it is gone, never by departure.
///
/// The listener must also still be answering *while* the write is being
/// attempted (red before: it had stopped), because a relay whose write then
/// succeeds is the ordinary case.
#[tokio::test]
async fn e1_39_a_departure_that_cannot_be_written_still_stops_the_peer_listener_in_bound() {
    let mut fixture = StopFixture::serving(1).await;
    fixture.beacons.set_writes(BeaconFault::Hang);
    let began = Instant::now();
    let stop = fixture.stop();
    timeout(
        Duration::from_secs(10),
        fixture.beacons.departure_attempted(),
    )
    .await
    .expect("the stop attempted its departure");
    let attempted = Instant::now();
    let during_write = fixture.pass().await;
    assert!(
        during_write.is_ok(),
        "the peer listener had stopped before the departure write returned: {during_write:?}"
    );
    assert!(fixture.survivor_ready());

    // The bound of `RunningRelay::shutdown`: its actor deadline plus one
    // beacon operation deadline.
    let bound = super::super::RUNNING_RELAY_SHUTDOWN_TIMEOUT + RELAY_BEACON_OPERATION_DEADLINE;
    timeout(bound, stop)
        .await
        .expect("a stop whose departure cannot be written ended inside its bound")
        .expect("stop task")
        .expect("the stop itself succeeded");
    assert!(
        attempted.elapsed() >= RELAY_BEACON_OPERATION_DEADLINE - Duration::from_millis(100),
        "control: the write ran into its deadline ({:?})",
        attempted.elapsed()
    );
    assert!(began.elapsed() < bound);
    let diagnostics = fixture.stopping_liveness.diagnostics();
    assert_eq!(
        (
            diagnostics.departures_published,
            diagnostics.departure_failures
        ),
        (0, 1)
    );
    assert_eq!(fixture.owned().await, 0, "the owner release still ran");
    assert!(!fixture.marker_present().await && fixture.beacon_present().await);

    // The survivor: no marker, the beacon present.  Fail closed.
    assert!(fixture.pass().await.is_err(), "the peer listener stopped");
    assert_eq!(fixture.route(), PeerProbeState::Unreachable);
    assert!(
        !fixture.survivor_ready(),
        "a relay that announced nothing was excused while its beacon was present"
    );
    // The beacon lapses (here: is withdrawn).  Two confirmations.
    fixture
        .beacons
        .withdraw(DESTINATION_NODE, &format!("{DESTINATION_NODE}-boot"))
        .await;
    assert!(fixture.pass().await.is_err());
    assert_eq!(
        fixture.route(),
        PeerProbeState::Unreachable,
        "one confirmation excused the route"
    );
    assert!(fixture.pass().await.is_err());
    assert_eq!(fixture.route(), PeerProbeState::Absent);
    let snapshot = fixture.survivor_readiness.snapshot();
    assert_eq!(
        (
            snapshot.excused_routes,
            snapshot.excused_by_departure_routes
        ),
        (1, 0),
        "excused by confirmations, not by a departure that was never written"
    );
    assert!(fixture.survivor_ready());
    fixture.finish().await;
}

/// A relay that is dropped, not stopped in order, announces nothing and
/// must not go on serving its peers: its peer listener stops at once, as it
/// did when the listener hung off the shared token, and the survivor fails
/// closed on its present beacon.
///
/// The listener's UDP port is the witness that it really stopped: it is
/// bound without address reuse, so it can be bound again only once the
/// endpoint is gone.  (The probe alone would not tell: a dropped relay is
/// `Draining` and refuses probes whether or not its listener still runs.)
#[tokio::test]
async fn e1_39_a_dropped_relay_stops_its_peer_listener_at_once_and_announces_nothing() {
    let mut fixture = StopFixture::serving(0).await;
    assert!(
        UdpSocket::bind(fixture.stopping_peer_address).is_err(),
        "control: the serving peer listener holds its port"
    );
    drop(fixture.running.take());
    timeout(Duration::from_secs(5), async {
        while UdpSocket::bind(fixture.stopping_peer_address).is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a dropped relay's peer listener released its port");
    assert_eq!(
        fixture.stopping_liveness.diagnostics().departures_published,
        0
    );
    assert!(!fixture.marker_present().await && fixture.beacon_present().await);
    assert!(fixture.pass().await.is_err());
    assert_eq!(fixture.route(), PeerProbeState::Unreachable);
    assert!(
        !fixture.survivor_ready(),
        "a dropped relay with a present beacon was excused"
    );
    fixture.finish().await;
}

/// Task row M7-C262: a start that is refused leaves its node departed, up to
/// the last step that can refuse one.  The device UDP port is taken, which a
/// start finds out late.
#[tokio::test]
async fn m7_c262_a_start_that_finds_its_device_port_taken_leaves_the_node_departed() {
    let PeerRouteParts {
        server_endpoint,
        server_pins,
        limits,
        client_runtime,
        server_runtime,
        ..
    } = peer_route_parts(4, Duration::from_secs(2), Duration::from_secs(2)).await;
    let beacons = SwitchableBeacons::new();
    beacons
        .depart(
            DESTINATION_NODE,
            "the last process",
            Duration::from_secs(60),
        )
        .await;
    let runtime = Arc::new(
        PeerRuntime::clone(&server_runtime)
            .with_relay_liveness(liveness_for(&beacons, DESTINATION_NODE)),
    );
    let device = TcpListener::bind("127.0.0.1:0").await.expect("device");
    let _taken = UdpSocket::bind(device.local_addr().expect("address")).expect("its UDP port");
    let tls = test_server_config();
    let refused = Relay::start_with_peer_and_listener_options(
        RelayOptions::new(test_oidc()),
        Arc::new(HeldCatalog::new()),
        TcpListener::bind("127.0.0.1:0").await.expect("consumer"),
        device,
        tls.clone(),
        tls,
        PeerListenerConfig {
            endpoint: server_endpoint,
            tcp: None,
            pins: SharedPeerPins::new(server_pins).expect("peer pins"),
            limits,
        },
        runtime,
        ListenerSocketOptions {
            device_masque: true,
            ..ListenerSocketOptions::default()
        },
    )
    .await
    .err()
    .expect("the port is taken");
    assert!(
        refused.to_string().contains("device MASQUE listener"),
        "{refused}"
    );
    assert!(beacons.departed(DESTINATION_NODE).await.is_some());
    let _ = client_runtime.shutdown().await;
}

/// The peer listener's stop signal is no longer a child of the shared
/// token, so this is what still ties the two together when neither
/// `shutdown` nor `Drop` runs: the relay is marked stopping the instant the
/// shared token is cancelled, and the listener is stopped after the grace
/// at the latest.  A listener already stopped is left alone.
#[tokio::test(start_paused = true)]
async fn e1_39_the_peer_listener_cannot_outlive_the_shared_token_past_its_grace() {
    const GRACE: Duration = Duration::from_secs(12);
    let shared = CancellationToken::new();
    let peer_stop = CancellationToken::new();
    let stopping = Arc::new(AtomicUsize::new(0));
    let marked = Arc::clone(&stopping);
    let watch = tokio::spawn(super::super::stop_peer_listener_with_relay(
        shared.clone(),
        peer_stop.clone(),
        GRACE,
        move || {
            marked.fetch_add(1, Ordering::AcqRel);
        },
    ));
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        !peer_stop.is_cancelled() && stopping.load(Ordering::Acquire) == 0,
        "a running relay's peer listener was stopped"
    );
    shared.cancel();
    tokio::time::sleep(GRACE - Duration::from_millis(1)).await;
    assert_eq!(stopping.load(Ordering::Acquire), 1, "marked stopping, once");
    assert!(
        !peer_stop.is_cancelled(),
        "the listener was stopped inside the grace of an ordered stop"
    );
    tokio::time::sleep(Duration::from_millis(2)).await;
    assert!(
        peer_stop.is_cancelled(),
        "the peer listener outlived the shared token past its grace"
    );
    watch.await.expect("watch task");

    // Stopped by `shutdown` or `Drop` first: nothing to mark, nothing to do.
    let shared = CancellationToken::new();
    let peer_stop = CancellationToken::new();
    let marked = Arc::clone(&stopping);
    peer_stop.cancel();
    shared.cancel();
    super::super::stop_peer_listener_with_relay(shared, peer_stop, GRACE, move || {
        marked.fetch_add(1, Ordering::AcqRel);
    })
    .await;
    assert_eq!(stopping.load(Ordering::Acquire), 1);
}
