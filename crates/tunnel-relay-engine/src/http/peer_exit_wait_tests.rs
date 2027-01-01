//! Proxy calls that waited for a slot on this ingress and then found that the
//! owner, another relay, takes no new call for a moment (task row M6-C862).
//!
//! The two relays are those of the parent module. This adds a proxy route to
//! the ingress whose request slots the test holds. The test is the exit, as in
//! `exit_wait_retry_tests`, so `DEVICE_REJECTED` proves that the OPEN was sent.

use super::*;

use crate::{
    actor::{Custody, HttpOpening, HttpRoute},
    body_zstd::HopOutcome,
    http::{
        HttpState, HttpStateFields, OwnerScope, ScopedAdmission, ScopedAdmissionPermit,
        exit_node_group::group_capabilities,
        exit_wait::WaitOutcome,
        exit_wait_retry_tests::Exit,
        exit_wait_tests::{Reply, assert_refused, read},
        gated_catalog::GatedCatalog,
    },
    peer_runtime::peer_readiness::{
        PeerListenerState, PeerProbeState, PeerReadiness, PeerRouteTarget,
    },
    routing::Whereabouts,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::{sync::Semaphore, task::JoinHandle, time::Instant};

#[path = "peer_caller_tests.rs"]
pub(super) mod caller;
#[path = "peer_exit_group_tests.rs"]
mod group;

/// Long enough to see that nothing more happens.
const QUIET: Duration = Duration::from_millis(600);
const PERMITS: usize = 8;

fn proxy_service_id() -> Uuid {
    Uuid::from_u128(0x4400_0000_0000_0000_0000_0000_0000_00c2)
}

struct ProxyIngress {
    relays: TwoRelays,
    address: SocketAddr,
    router: axum::Router,
    state: HttpState,
    admission: Arc<Semaphore>,
    scoped: Arc<ScopedAdmission>,
    /// Holds the grant reads of the ingress when a test asks for it.
    gate: Arc<GatedCatalog>,
    /// Every request slot of the exit on this ingress.
    slots: Vec<ScopedAdmissionPermit>,
}

impl ProxyIngress {
    async fn start(label: &str, wait: Duration) -> Self {
        Self::with_slots(label, wait, 1).await
    }

    async fn with_slots(label: &str, wait: Duration, slots: usize) -> Self {
        Self::build(label, wait, slots, crate::RelayLimits::default()).await
    }

    /// An ingress that tolerates that the owner's relay does not answer.
    async fn with_ways(label: &str, ways: &Arc<PeerReadiness>) -> Self {
        let ways = Some(Arc::clone(ways));
        let mut ingress = Self::build_watching(
            label,
            Duration::from_secs(5),
            1,
            crate::RelayLimits::default(),
            ways,
        )
        .await;
        ingress.slots.clear();
        ingress
    }

    /// Both relays, the exit and the service allow BODY_ZSTD records.
    async fn with_body_zstd(label: &str, wait: Duration) -> Self {
        let owner = crate::RelayLimits {
            http_body_zstd: true,
            ..crate::RelayLimits::default()
        };
        Self::build(label, wait, 1, owner).await
    }

    async fn build(
        label: &str,
        wait: Duration,
        slots: usize,
        owner_limits: crate::RelayLimits,
    ) -> Self {
        Self::build_watching(label, wait, slots, owner_limits, None).await
    }

    /// As [`Self::build`], with what the ingress knows of the other relay.
    async fn build_watching(
        label: &str,
        wait: Duration,
        slots: usize,
        owner_limits: crate::RelayLimits,
        readiness: Option<Arc<PeerReadiness>>,
    ) -> Self {
        Self::with_exports(
            label,
            wait,
            slots,
            owner_limits,
            readiness,
            proxy_exports(),
            OwnerAnswers::AtOnce,
        )
        .await
    }

    async fn with_exports(
        label: &str,
        wait: Duration,
        slots: usize,
        owner_limits: crate::RelayLimits,
        readiness: Option<Arc<PeerReadiness>>,
        exports: crate::HttpForwardExports,
        answers: OwnerAnswers,
    ) -> Self {
        let http_body_zstd = owner_limits.http_body_zstd;
        let exit_groups = owner_limits.exit_groups;
        let exit_group_list = owner_limits.exit_group_list;
        let exit_group_move = owner_limits.exit_group_move;
        let operation_timeout = owner_limits.operation_timeout;
        let http_open_reservations = owner_limits.http_open_reservations;
        let owner_limits = crate::RelayLimits {
            // A busy test machine must change nothing.
            http_body_zstd_max_busy_percent: 100,
            ..owner_limits
        };
        let relays = TwoRelays::start_answering(label, owner_limits, answers).await;
        relays
            .fixture
            .catalog
            .seed_fixture(&CatalogFixture {
                services: vec![ServiceSpec {
                    tenant_id: tenant_id(),
                    device_id: device_id(),
                    service_id: proxy_service_id(),
                    service_type: crate::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
                    display_name: "peer exit wait".to_owned(),
                    capabilities: serde_json::json!({
                        "operations": [crate::HTTP_FORWARD_OPERATION],
                        (crate::HTTP_FORWARD_PROFILE_CAPABILITY):
                            tunnel_http_forward::proxy::PROFILE_ID,
                        (crate::service_capabilities::HTTP_BODY_ZSTD_CAPABILITY): http_body_zstd,
                    }),
                    version: 1,
                    active: true,
                }],
                grants: vec![proxy_grant(device_id())],
                ..CatalogFixture::default()
            })
            .await
            .expect("seed the proxy service");
        let limits = crate::config::RelayLimits {
            max_pending_operations: PERMITS,
            max_pending_operations_per_owner: slots,
            max_waiting_per_exit: Some(4),
            max_exit_wait: Some(wait),
            http_open_reservations,
            http_body_zstd,
            exit_groups,
            exit_group_list,
            exit_group_move,
            operation_timeout,
            // A busy test machine must change nothing.
            http_body_zstd_max_busy_percent: 100,
            ..crate::config::RelayLimits::default()
        };
        let admission = Arc::new(Semaphore::new(PERMITS));
        let scoped = ScopedAdmission::for_limits(&limits, Arc::clone(&admission));
        let gate = Arc::new(GatedCatalog::new(relays.fixture.catalog.clone()));
        let mut peer = Arc::clone(&relays.fixture.runtime);
        if let Some(readiness) = readiness {
            peer = Arc::new(peer.watching(readiness));
        }
        let state = HttpState::from(HttpStateFields {
            handle: Arc::new(relays.ingress.clone()),
            catalog: Some(gate.clone()),
            caller_auth: Arc::clone(&relays.caller_auth),
            limits,
            admission: Arc::clone(&admission),
            scoped_admission: Arc::clone(&scoped),
            connects: Arc::default(),
            peer: Some(peer),
            consumer_upgrade_barrier: None,
            peer_admission_barrier: None,
            control_attach_barrier: None,
            http_forward: Some(Arc::new(exports)),
            device_key_proof: None,
        });
        let router = axum::Router::new()
            .fallback(crate::http::forward::http_proxy_route)
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let served = router.clone();
        tokio::spawn(async move {
            axum::serve(listener, served.into_make_service())
                .await
                .expect("ingress proxy route");
        });
        let slots = hold_slots(&scoped, device_id(), slots).await;
        Self {
            relays,
            address,
            router,
            state,
            admission,
            scoped,
            gate,
            slots,
        }
    }

    /// Send one call and return once it waits for the slot.
    async fn waiting(&self) -> TcpStream {
        self.send(&selector(), 1).await
    }

    /// Send one call for this exit or group and return once `calls` wait.
    async fn send(&self, selector: &str, calls: usize) -> TcpStream {
        self.send_to("/peer-exit-wait", "Connection: close", selector, calls)
            .await
    }

    async fn send_to(
        &self,
        path: &str,
        connection: &str,
        selector: &str,
        calls: usize,
    ) -> TcpStream {
        let mut socket = TcpStream::connect(self.address).await.expect("connect");
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{connection}\r\n\
             Authorization: Bearer {}\r\n{selector}\r\nx-service-id: {}\r\n\r\n",
            self.relays.token,
            proxy_service_id(),
        );
        socket.write_all(request.as_bytes()).await.expect("write");
        until(|| async { self.scoped.waiting().await == calls }).await;
        socket
    }

    /// The request ids of the owner's refusals so far, as this ingress saw
    /// them.
    async fn refusals(&self) -> Vec<String> {
        let snapshot = self.relays.ingress.snapshot().await.expect("snapshot");
        let recent = snapshot.peer_fault_diagnostics.recent;
        recent
            .into_iter()
            .filter_map(|fault| fault.request_id)
            .collect()
    }

    async fn until_refused(&self, times: usize) {
        until(|| async { self.refusals().await.len() >= times }).await;
    }

    async fn seed(&self, fixture: CatalogFixture) {
        let catalog = &self.relays.fixture.catalog;
        catalog.seed_fixture(&fixture).await.expect("seed");
    }

    /// Put the exit of this ingress in a group.
    async fn join(&self, group: Uuid) {
        self.seed(CatalogFixture {
            services: vec![member(device_id(), group)],
            ..CatalogFixture::default()
        })
        .await;
    }

    /// Connect a second exit of the same group to the owner.
    async fn second_exit(&self, exit: Uuid, group: Uuid) -> Exit {
        self.exit_at(&self.relays.fixture.handle, exit, group).await
    }

    /// As [`Self::second_exit`], at one of the two relays.
    async fn exit_at(&self, relay: &RelayHandle, exit: Uuid, group: Uuid) -> Exit {
        self.seed(CatalogFixture {
            devices: vec![FixtureDevice {
                tenant_id: tenant_id(),
                device_id: exit,
                owner_user_id: user_id(),
                display_name: "peer exit wait second".to_owned(),
                active: true,
                last_seen_at: None,
            }],
            services: vec![member(exit, group)],
            grants: vec![proxy_grant(exit)],
            ..CatalogFixture::default()
        })
        .await;
        let catalog = &self.relays.fixture.catalog;
        Exit::connect_to(relay, catalog, tenant_id(), exit).await
    }

    /// Admit the next OPEN, a read without an offer, and make one with it.
    async fn offer(&mut self, name: &str) -> tunnel_protocol::Open {
        let open = self.relays.next_open().await;
        self.offer_on(&open, name).await;
        open
    }

    async fn offer_on(&self, open: &tunnel_protocol::Open, name: &str) {
        use tunnel_protocol::{ControlMessage, Opened, http_open};
        let key = self.relays.key.clone();
        assert_eq!(
            open.metadata.get(http_open::BODYLESS_READ_KEY),
            Some(&http_open::BODYLESS_READ.to_owned())
        );
        assert!(!open.metadata.contains_key(http_open::RESERVATION));
        let mut opened = Opened::new(
            name,
            &open.message_id,
            &key.session_id,
            key.epoch,
            open.stream_id,
            &open.operation_id,
            open.initial_receive_window,
            open.initial_send_window,
        );
        opened.http_open_generation = Some(1);
        self.relays
            .fixture
            .handle
            .inbound_control(key, ControlMessage::Opened(opened))
            .await
            .expect("OPENED is delivered");
    }

    /// Complete the ordinary authorization challenge and consume the
    /// request through FIN. The exit now owes the caller an HTTP response.
    async fn receive_read(&mut self, open: &tunnel_protocol::Open) -> u64 {
        self.receive_request(open).await.0
    }

    async fn receive_request(&mut self, open: &tunnel_protocol::Open) -> (u64, Vec<u8>) {
        use tunnel_protocol::{AuthorizationChallenge, Frame, FrameKind};

        let challenge = AuthorizationChallenge::new(
            "active-challenge",
            &open.session_id,
            open.epoch,
            open.stream_id,
            "active-read",
            "active-nonce",
            &open.service_id,
            &open.metadata["permission_digest"],
            open.metadata["grant_revision"].parse().expect("revision"),
        );
        let owner = &self.relays.fixture.handle;
        owner
            .inbound_control(
                self.relays.key.clone(),
                ControlMessage::AuthorizationChallenge(challenge),
            )
            .await
            .expect("request authorization");
        let carrier = &self.relays.carrier;
        let mut request = Vec::new();
        let mut sequence = 0;
        loop {
            let Some(DataOutbound::Binary(mut bytes)) = self.relays.data_rx.recv().await else {
                panic!("the exit lost its data carrier during the read");
            };
            let frame = Frame::decode(bytes.as_slice()).expect("request frame");
            bytes.release();
            assert_eq!(frame.stream_id, open.stream_id);
            match frame.kind {
                FrameKind::Data => request.extend(frame.payload),
                FrameKind::Fin => assert!(request.ends_with(&tunnel_http_forward::END_RECORD)),
                FrameKind::Reset => panic!("the forwarded read was reset"),
                _ => continue,
            }
            sequence += 1;
            assert_eq!(frame.sequence, sequence);
            let ack = Frame::ack(open.epoch, carrier.generation, open.stream_id, sequence);
            owner
                .inbound_data(carrier.clone(), ack.encode().expect("encode ACK"))
                .await
                .expect("deliver ACK");
            if frame.kind == FrameKind::Fin {
                return (sequence, request);
            }
        }
    }

    /// Answer on the very same stream, including the response END and FIN.
    async fn answer_read(&self, open: &tunnel_protocol::Open, ack: u64) {
        use tunnel_http_forward::{
            END_RECORD, Method, ResponseHead, encode_body, encode_response_head, proxy,
        };
        use tunnel_protocol::Frame;

        let body = br#"{"survived":true}"#;
        let profile = proxy::policies(4096, 4096).expect("proxy policy");
        let head = ResponseHead {
            status: 200,
            headers: vec![],
            body_length: Some(body.len() as u64),
        };
        let mut records = Vec::new();
        encode_response_head(&head, &profile.response, Method::Get, &mut records)
            .expect("HTTP head");
        encode_body(body, &mut records);
        records.extend_from_slice(&END_RECORD);
        let carrier = &self.relays.carrier;
        let generation = carrier.generation;
        for frame in [
            Frame::data(open.epoch, generation, open.stream_id, 1, ack, records),
            Frame::fin(open.epoch, generation, open.stream_id, 2, ack),
        ] {
            self.relays
                .fixture
                .handle
                .inbound_data(carrier.clone(), frame.encode().expect("response frame"))
                .await
                .expect("deliver response");
        }
    }

    async fn finish(self, ended: WaitOutcome) {
        self.finish_all(ended, 1).await;
    }

    /// Every permit is back, and this many waits ended, all in this way.
    async fn finish_all(mut self, ended: WaitOutcome, calls: u64) {
        self.slots.clear();
        until(|| async {
            self.admission.available_permits() == PERMITS && self.scoped.tracked_scopes().await == 0
        })
        .await;
        let diagnostics = self.relays.ingress.http_forward_diagnostics();
        let totals = diagnostics.exit_waits().totals();
        let expected = WaitOutcome::ALL.map(|outcome| if outcome == ended { calls } else { 0 });
        assert_eq!((totals.current, totals.outcomes), (0, expected));
        self.relays.shutdown().await;
    }
}

fn selector() -> String {
    format!("x-exit-node-id: {}", device_id())
}

fn proxy_grant(device_id: Uuid) -> GrantSpec {
    GrantSpec {
        tenant_id: tenant_id(),
        principal_id: user_id(),
        device_id,
        service_id: proxy_service_id(),
        permissions: PermissionSet {
            operations: BTreeSet::from([crate::HTTP_FORWARD_OPERATION.to_owned()]),
        },
        constraints: serde_json::json!({}),
        expires_at: Some(Utc::now() + ChronoDuration::minutes(5)),
        active: true,
    }
}

/// The proxy service of an exit in this group.
fn member(device_id: Uuid, group: Uuid) -> ServiceSpec {
    ServiceSpec {
        tenant_id: tenant_id(),
        device_id,
        service_id: proxy_service_id(),
        service_type: crate::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
        display_name: "peer exit wait group".to_owned(),
        capabilities: group_capabilities(group, crate::http::exit_node_group::Ask::Http)[0].clone(),
        version: 2,
        active: true,
    }
}

async fn hold_slots(
    scoped: &ScopedAdmission,
    exit: Uuid,
    slots: usize,
) -> Vec<ScopedAdmissionPermit> {
    let scope = OwnerScope::new(tenant_id(), exit);
    let mut held = Vec::new();
    for _ in 0..slots {
        held.push(
            scoped
                .try_acquire(scope, Uuid::nil())
                .await
                .expect("a free slot"),
        );
    }
    held
}

pub(super) fn proxy_exports() -> crate::HttpForwardExports {
    crate::HttpForwardExports::proxy_for_tests(60)
}

async fn until<F: Future<Output = bool>>(check: impl Fn() -> F) {
    timeout(BUDGET, async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the expected state arrives");
}

fn answer(socket: TcpStream) -> JoinHandle<Reply> {
    tokio::spawn(read(socket))
}

/// The owner's hold is full, so it refuses the forwarded OPEN at once. The
/// call keeps its slot and asks again until the freeze is over.
#[tokio::test]
async fn a_forwarded_call_that_waited_outlasts_a_freeze_of_the_owner() {
    let mut ingress = ProxyIngress::start("peer-exit-wait-freeze", Duration::from_secs(5)).await;
    let call = answer(ingress.waiting().await);
    let owner = ingress.relays.fixture.handle.clone();
    let key = ingress.relays.key.clone();
    owner.enter_rotation_freeze_for_test(key.clone()).await;
    let consumer = tunnel_catalog::AuthenticatedConsumer {
        tenant_id: tenant_id(),
        principal_id: user_id(),
    };
    let now = Utc::now();
    let grant = ingress
        .relays
        .fixture
        .catalog
        .authorize(&consumer, device_id(), proxy_service_id(), now, now)
        .await
        .expect("read the grant")
        .expect("a grant");
    let held: Vec<_> = (0..8)
        .map(|index| {
            let (owner, consumer, grant) = (owner.clone(), consumer.clone(), grant.clone());
            tokio::spawn(async move {
                let route =
                    HttpRoute::Forwarded(format!("held-{index}"), HttpOpening::Ordinary, None);
                let expires = Utc::now() + ChronoDuration::minutes(1);
                let _ = owner
                    .open_http_stream(
                        consumer,
                        device_id(),
                        proxy_service_id(),
                        grant,
                        expires,
                        route,
                        false,
                    )
                    .await;
            })
        })
        .collect();
    until(|| async {
        let snapshot = owner.snapshot().await.expect("snapshot");
        snapshot.rotation_freeze_hold.currently_held == 8
    })
    .await;

    ingress.slots.clear();
    ingress.until_refused(2).await;
    assert!(!call.is_finished());
    let ids = ingress.refusals().await;
    let distinct: BTreeSet<_> = ids.iter().collect();
    assert_eq!(distinct.len(), ids.len(), "a new request id for each OPEN");
    for task in held {
        task.abort();
    }
    owner.leave_rotation_freeze_for_test(key).await;
    ingress
        .relays
        .refuse_open(tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED, false)
        .await;
    let reply = call.await.expect("an answer");
    assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    ingress.finish(WaitOutcome::Admitted).await;
}

#[tokio::test]
async fn a_grant_withdrawn_while_the_owner_recovers_stops_a_forwarded_call() {
    let mut ingress = ProxyIngress::start("peer-exit-wait-revoked", Duration::from_secs(5)).await;
    let call = answer(ingress.waiting().await);
    let owner = ingress.relays.fixture.handle.clone();
    let _carrier = owner
        .take_carrier_for_test(ingress.relays.key.clone())
        .await;
    ingress.slots.clear();
    ingress.until_refused(1).await;
    ingress
        .relays
        .fixture
        .catalog
        .revoke_grant(
            tenant_id(),
            user_id(),
            device_id(),
            proxy_service_id(),
            Utc::now(),
        )
        .await
        .expect("revoke");
    let (status, body) = call.await.expect("an answer");
    assert!(matches!(status, 403 | 404), "{status} {body}");
    ingress.finish(WaitOutcome::AccessWithdrawn).await;
}

#[tokio::test]
async fn a_forwarded_call_stops_when_its_caller_leaves() {
    let mut ingress = ProxyIngress::start("peer-exit-wait-left", Duration::from_secs(5)).await;
    let gone = ingress.waiting().await;
    let owner = ingress.relays.fixture.handle.clone();
    let _carrier = owner
        .take_carrier_for_test(ingress.relays.key.clone())
        .await;
    ingress.slots.clear();
    ingress.until_refused(2).await;
    drop(gone);
    until(|| async { ingress.admission.available_permits() == PERMITS }).await;
    let before = ingress.refusals().await.len();
    tokio::time::sleep(QUIET).await;
    assert_eq!(ingress.refusals().await.len(), before, "it asks no more");
    ingress.finish(WaitOutcome::CallerLeft).await;
}

/// M7-C263 / M7-C266. The slot became free but the new grant has not
/// arrived. Expiry must drop the read and release both permits without
/// sending the caller's request.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn a_held_grant_cannot_extend_a_forwarded_slot_wait() {
    let wait = Duration::from_secs(1);
    let mut ingress = ProxyIngress::start("slot-grant", wait).await;
    let call = ingress.waiting().await;
    ingress.gate.hold(tenant_id());
    ingress.slots.clear();
    timeout(wait, ingress.gate.until_held(1))
        .await
        .expect("grant read after the slot");
    let reply = timeout(wait * 2, read(call)).await.expect("slot deadline");
    assert_refused(&reply, 503, "PEER_UNAVAILABLE", "");
    ingress.gate.until_held(0).await;
    ingress.gate.release(tenant_id());
    assert_eq!(ingress.relays.more_opens(), 0);
    ingress.finish(WaitOutcome::ExitNotReady).await;
}

/// All four requests hold a stream permit on the same pooled connection.
/// None sends an envelope. Losing the slot deadline during the next
/// checkout must be a pre-dispatch refusal with no owner OPEN or retry.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn a_forwarded_slot_deadline_during_peer_checkout_is_not_dispatched() {
    use crate::{peer_fault_diagnostics::PeerFaultCause, peer_runtime::PeerOpenDiagnosticStage};

    let wait = Duration::from_secs(1);
    let mut ingress = ProxyIngress::start("slot-checkout", wait).await;
    let mut held = Vec::new();
    for _ in 0..test_limits().max_streams_per_connection {
        held.push(open_raw(&ingress.relays.fixture, InternalRoute::ConsumerStreams).await);
    }
    let call = ingress.waiting().await;
    ingress.slots.clear();
    let reply = timeout(wait * 2, read(call)).await.expect("slot deadline");
    assert_refused(&reply, 503, "PEER_UNAVAILABLE", "");
    let faults = ingress
        .relays
        .ingress
        .snapshot()
        .await
        .expect("snapshot")
        .peer_fault_diagnostics
        .recent;
    assert_eq!(faults.len(), 1, "{faults:?}");
    assert_eq!(
        faults[0].stage,
        PeerOpenDiagnosticStage::StreamPermitCheckout
    );
    assert_eq!(faults[0].cause, PeerFaultCause::Deadline);
    assert_eq!(ingress.relays.more_opens(), 0);
    for mut stream in held {
        stream.cancel();
    }
    ingress.finish(WaitOutcome::ExitNotReady).await;
}

/// An unchanged owner's 500 ms includes the grant read after backoff.
/// Exercise the actual peer refusal, route cache and ingress catalog.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn an_unchanged_owner_stops_at_its_own_grant_deadline() {
    let mut ingress = ProxyIngress::start("owner-grant", Duration::from_secs(5)).await;
    ingress.slots.clear();
    let owner = ingress.relays.fixture.handle.clone();
    let _carrier = owner
        .take_carrier_for_test(ingress.relays.key.clone())
        .await;
    ingress.gate.hold_after(tenant_id(), 1);
    let call = ingress.send(&selector(), 0).await;
    timeout(BUDGET, ingress.gate.until_held(1))
        .await
        .expect("retry authorization");
    assert_eq!(ingress.refusals().await.len(), 1);
    let reply = timeout(Duration::from_secs(1), read(call))
        .await
        .expect("no two-second extension");
    assert_refused(&reply, 503, "PEER_UNAVAILABLE", "not ready");
    ingress.gate.until_held(0).await;
    ingress.gate.release(tenant_id());
    assert_eq!(ingress.relays.more_opens(), 0);
    assert_eq!(ingress.refusals().await.len(), 1);
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

#[tokio::test]
async fn a_forwarded_call_asks_again_only_until_its_deadline() {
    let wait = Duration::from_millis(1_500);
    let mut ingress = ProxyIngress::start("peer-exit-wait-deadline", wait).await;
    let started = Instant::now();
    let call = answer(ingress.waiting().await);
    let owner = ingress.relays.fixture.handle.clone();
    let _carrier = owner
        .take_carrier_for_test(ingress.relays.key.clone())
        .await;
    ingress.slots.clear();
    let reply = call.await.expect("an answer");
    assert!(started.elapsed() < wait * 2, "it stops at its deadline");
    assert_refused(&reply, 503, "PEER_UNAVAILABLE", "not ready");
    let asked = ingress.refusals().await.len();
    assert!(
        (3..=12).contains(&asked),
        "the owner was asked {asked} times"
    );
    ingress.finish(WaitOutcome::ExitNotReady).await;
}

/// The exit moves to another owner during the delay. The next try must not
/// use the route that this ingress remembers. Here the new owner is the
/// ingress itself, which has no session for the exit yet.
#[tokio::test]
async fn a_forwarded_call_looks_up_the_owner_again() {
    let mut ingress = ProxyIngress::start("peer-exit-wait-moved", Duration::from_secs(5)).await;
    ingress
        .relays
        .lose_the_device_but_keep_an_owner_claim("peer-exit-wait-moved")
        .await;
    let call = answer(ingress.waiting().await);
    ingress.slots.clear();
    ingress.until_refused(1).await;
    let catalog = &ingress.relays.fixture.catalog;
    let claim = catalog
        .current_owner(tenant_id(), device_id(), Utc::now())
        .await
        .expect("read the claim")
        .expect("a claim");
    assert!(catalog.release_owner(&claim.token).await.expect("release"));
    catalog
        .claim_owner(&OwnerClaimRequest {
            deployment_incarnation: DEPLOYMENT_INCARNATION.to_owned(),
            tenant_id: tenant_id(),
            device_id: device_id(),
            node_id: SOURCE_NODE.to_owned(),
            boot_id: SOURCE_BOOT.to_owned(),
            session_id: "peer-exit-wait-new-owner".to_owned(),
            lease_expires_at: Utc::now() + ChronoDuration::minutes(5),
        })
        .await
        .expect("claim for the ingress");
    let reply = call.await.expect("an answer");
    assert_refused(&reply, 503, "DEVICE_OFFLINE", "");
    ingress.finish(WaitOutcome::Unavailable).await;
}

/// Two calls hold slots on an exit whose owner is another relay, and that exit
/// recovers. The ingress cannot see the recovery. The first call moves to the
/// other exit. The turn then points back at the recovering exit, which has a
/// free slot, but the second call must also move to the other one.
#[tokio::test]
async fn every_group_call_leaves_an_exit_that_recovers_at_another_owner() {
    let wait = Duration::from_secs(5);
    let mut ingress = ProxyIngress::with_slots("peer-exit-wait-group", wait, 3).await;
    let [second, group] = [Uuid::new_v4(), Uuid::new_v4()];
    let mut other = ingress.second_exit(second, group).await;
    ingress.join(group).await;
    let mut other_slots = hold_slots(&ingress.scoped, second, 3).await;
    let selector = format!("x-exit-node-group-id: {group}");
    let calls = [
        answer(ingress.send(&selector, 1).await),
        answer(ingress.send(&selector, 2).await),
    ];
    let owner = ingress.relays.fixture.handle.clone();
    let _carrier = owner
        .take_carrier_for_test(ingress.relays.key.clone())
        .await;
    // Both calls get a slot on the first exit, and stop at their next check.
    ingress.gate.hold(tenant_id());
    ingress.slots.truncate(1);
    ingress.gate.until_held(2).await;
    // Now it has one free slot, and the other exit has two.
    ingress.slots.clear();
    other_slots.truncate(1);
    ingress.gate.release(tenant_id());

    for _ in &calls {
        other.answer_open().await;
    }
    for call in calls {
        let reply = call.await.expect("an answer");
        assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    }
    assert!(other.open_within(QUIET).await.is_none(), "one OPEN each");
    drop(other_slots);
    ingress.finish_all(WaitOutcome::Admitted, 2).await;
}

/// No slot wait: the ingress sends the request with the envelope. A typed
/// refusal before dispatch lets it use the sibling without waiting for the
/// original member to return or recover.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn a_group_call_without_a_slot_wait_moves_on_an_explicit_owner_refusal() {
    use crate::http::gated_catalog::CONSUMERS;
    use crate::peer_fault_diagnostics::PeerFaultCause::{OwnerChanged, OwnerNotReady};

    for (label, expected) in [
        ("peer-group-left", OwnerChanged),
        ("peer-group-recovering", OwnerNotReady),
    ] {
        let slot = Arc::default();
        let mut ingress = ProxyIngress::with_exports(
            label,
            Duration::from_secs(5),
            1,
            crate::RelayLimits {
                exit_group_move: true,
                ..Default::default()
            },
            None,
            proxy_exports(),
            OwnerAnswers::Held(Arc::clone(&slot)),
        )
        .await;
        let [group, local] = [Uuid::new_v4(), Uuid::new_v4()];
        ingress.join(group).await;
        ingress.gate.read_groups_together();
        let mut sibling = ingress.exit_at(&ingress.relays.ingress, local, group).await;

        // Force the remote member to win, then free the sibling before
        // the owner checks its claim. The call itself never queues.
        ingress.slots.clear();
        let held = hold_slots(&ingress.scoped, local, 1).await;
        let catalog = slot.get().expect("owner catalog");
        catalog.hold(CONSUMERS);
        let selector = format!("x-exit-node-group-id: {group}");
        let deadline = Instant::now() + Duration::from_secs(2);
        let call = answer(ingress.send(&selector, 0).await);
        timeout(BUDGET, catalog.until_held(1))
            .await
            .expect("owner received the request");
        drop(held);
        let scope = OwnerScope::new(tenant_id(), local);
        until(|| async { ingress.scoped.in_flight(scope).await == 0 }).await;
        let _carrier = if expected == OwnerChanged {
            ingress.relays.take_the_device_offline().await;
            None
        } else {
            let owner = &ingress.relays.fixture.handle;
            let key = ingress.relays.key.clone();
            Some(owner.take_carrier_for_test(key).await)
        };
        catalog.release(CONSUMERS);

        tokio::time::timeout_at(deadline, sibling.answer_open())
            .await
            .expect("sibling OPEN within the original move deadline");
        assert_refused(&call.await.expect("reply"), 503, "DEVICE_REJECTED", "");
        let snapshot = ingress.relays.ingress.snapshot().await.expect("snapshot");
        let faults = snapshot.peer_fault_diagnostics.recent;
        assert_eq!(faults.len(), 1, "no owner retry: {faults:?}");
        assert_eq!(faults[0].cause, expected);
        assert_eq!(ingress.relays.more_opens(), 0);
        assert!(sibling.open_within(QUIET).await.is_none(), "one OPEN");
        ingress.finish_all(WaitOutcome::Admitted, 0).await;
    }
}

/// A group call with no other exit to go to waits for its own.
#[tokio::test]
async fn a_group_call_with_no_other_exit_waits_for_its_own() {
    let mut ingress = ProxyIngress::start("peer-exit-wait-alone", Duration::from_secs(5)).await;
    let group = Uuid::new_v4();
    ingress.join(group).await;
    let selector = format!("x-exit-node-group-id: {group}");
    let call = answer(ingress.send(&selector, 1).await);
    let owner = ingress.relays.fixture.handle.clone();
    let key = ingress.relays.key.clone();
    let carrier = owner.take_carrier_for_test(key.clone()).await;
    ingress.slots.clear();
    ingress.until_refused(2).await;
    assert!(!call.is_finished());
    owner.return_carrier_for_test(key, carrier).await;
    ingress
        .relays
        .refuse_open(tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED, false)
        .await;
    let reply = call.await.expect("an answer");
    assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    ingress.finish(WaitOutcome::Admitted).await;
}

/// Hops counted at one relay, in the order of [`HopOutcome::ALL`].
fn hops(relay: &RelayHandle) -> [u64; HopOutcome::ALL.len()] {
    relay.http_forward_diagnostics().body_zstd().totals().hops
}

/// Each try asks the owner for BODY_ZSTD records. Only the one that the owner
/// takes is counted, once at each relay.
#[tokio::test]
async fn a_forwarded_call_asks_for_zstd_bodies_again_and_counts_one_hop() {
    let wait = Duration::from_secs(5);
    let mut ingress = ProxyIngress::with_body_zstd("peer-exit-wait-zstd", wait).await;
    let call = answer(ingress.waiting().await);
    let source = ingress.relays.ingress.clone();
    let owner = ingress.relays.fixture.handle.clone();
    let key = ingress.relays.key.clone();
    let carrier = owner.take_carrier_for_test(key.clone()).await;
    ingress.slots.clear();
    ingress.until_refused(2).await;
    for relay in [&source, &owner] {
        assert_eq!(hops(relay), [0; HopOutcome::ALL.len()], "none was opened");
    }

    owner.return_carrier_for_test(key, carrier).await;
    let open = ingress
        .relays
        .refuse_open(tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED, false)
        .await;
    let marker = open.metadata.get(tunnel_protocol::HTTP_BODY_ZSTD_KEY);
    assert_eq!(
        marker.map(String::as_str),
        Some(tunnel_protocol::HTTP_BODY_ZSTD_V1)
    );
    let reply = call.await.expect("an answer");
    assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    for (relay, selected) in [
        (&source, HopOutcome::IngressSelected),
        (&owner, HopOutcome::OwnerSelected),
    ] {
        let expected = HopOutcome::ALL.map(|outcome| u64::from(outcome == selected));
        assert_eq!(hops(relay), expected, "{selected:?}");
    }

    let diagnostics = source.http_forward_diagnostics().clone();
    ingress.finish(WaitOutcome::Admitted).await;
    // The ingress kept the owner's answer for its own end of the stream.
    let exchanges = diagnostics.snapshot(&Default::default()).exchanges;
    let labels: Vec<_> = exchanges.iter().map(|record| record.body_zstd).collect();
    assert_eq!(labels, ["on"]);
}

/// M7-C266. The transport drops the callback while its first read is
/// pending. There is no successful return or writer result to count.
#[tokio::test]
async fn leaving_peer_writers_count_cancellation_during_authorization() {
    use crate::http::gated_catalog::CONSUMERS;

    let slot = Arc::default();
    let mut ingress = ProxyIngress::with_exports(
        "peer-leaving-cancel",
        Duration::from_secs(5),
        1,
        crate::RelayLimits::default(),
        None,
        proxy_exports(),
        OwnerAnswers::Held(Arc::clone(&slot)),
    )
    .await;
    ingress.slots.clear();
    let owner = ingress.relays.fixture.handle.clone();
    let peers = owner.http_hop_aggregates();
    peers.track_responses();
    let writers = peers.responses().expect("enabled");
    let catalog = slot.get().expect("owner catalog");
    catalog.hold(CONSUMERS);
    let call = ingress.send(&selector(), 0).await;
    timeout(BUDGET, catalog.until_held(1))
        .await
        .expect("consumer read");
    assert_eq!(writers.len(), 1);
    writers.close();
    ingress.relays.fixture.stop_server().await;
    timeout(BUDGET, writers.wait())
        .await
        .expect("handler dropped");
    assert_eq!(peers.response_failures(), Some(1));
    catalog.until_held(0).await;
    catalog.release(CONSUMERS);
    let (status, body) = read(call).await;
    let error = body.get("error").unwrap_or(&body);
    assert!(status >= 500, "{status} {body}");
    assert_eq!(error["execution"], "unknown", "{body}");
    assert_eq!(ingress.relays.more_opens(), 0);
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

/// M7-C266. A second peer request is already here when the only active
/// stream ends. Its first consumer lookup has not returned. It must still
/// get its own pre-dispatch refusal once the owner has gone.
#[tokio::test]
async fn leaving_waits_for_the_incoming_authorization_and_refusal() {
    use crate::http::gated_catalog::CONSUMERS;

    let slot = Arc::default();
    let mut ingress = ProxyIngress::with_exports(
        "peer-leaving-auth",
        Duration::from_secs(5),
        2,
        crate::RelayLimits {
            http_open_reservations: true,
            ..Default::default()
        },
        None,
        proxy_exports(),
        OwnerAnswers::Held(Arc::clone(&slot)),
    )
    .await;
    ingress.slots.clear();
    let owner = ingress.relays.fixture.handle.clone();
    let peers = owner.http_hop_aggregates();
    peers.track_responses();
    let writers = peers.responses().expect("drain enabled");
    let first = ingress.send(&selector(), 0).await;
    let open = ingress.offer("one-active-offer").await;
    let ack = timeout(BUDGET, ingress.receive_read(&open))
        .await
        .expect("full request");
    let catalog = slot.get().expect("owner catalog");
    catalog.hold(CONSUMERS);
    let second = ingress.send(&selector(), 0).await;
    timeout(BUDGET, catalog.until_held(1))
        .await
        .expect("consumer read");
    assert_eq!(writers.len(), 2, "include the authorization in progress");

    ingress.answer_read(&open, ack).await;
    assert_eq!(
        timeout(BUDGET, read(first)).await.expect("first call"),
        (200, serde_json::json!({"survived": true}))
    );
    let mut drain = Box::pin(owner.let_exits_go(Duration::from_secs(1)));
    tokio::select! {
        biased;
        result = &mut drain => panic!("returned during the catalog read: {result:?}"),
        () = until(|| async {
            writers.is_closed() && writers.len() == 1
                && ingress.relays.fixture.catalog.current_owner(tenant_id(), device_id(), Utc::now()).await.expect("owner").is_none()
        }) => {}
    }
    catalog.release(CONSUMERS);
    let went = drain.await.expect("refusal inside the original window");
    assert_eq!((went.idle, went.cut), (1, 0));
    assert!(writers.is_empty());
    assert_eq!(peers.response_failures(), Some(0));
    let refused = timeout(BUDGET, read(second)).await.expect("second call");
    assert_refused(&refused, 503, "PEER_UNAVAILABLE", "owner relay changed");
    assert_eq!(ingress.relays.more_opens(), 0, "no extra device dispatch");
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

/// M7-C266. FORGET settles the exit stream before the peer's DATA writer
/// has finished. A stop in that gap must not tear down the writer.
#[tokio::test]
async fn leaving_waits_for_the_last_forwarded_response_writer() {
    use tokio_util::sync::CancellationToken;

    let limits = crate::RelayLimits {
        http_open_reservations: true,
        ..crate::RelayLimits::default()
    };
    let mut ingress =
        ProxyIngress::build("peer-leaving-writer", Duration::from_secs(5), 2, limits).await;
    ingress.slots.clear();
    let owner = ingress.relays.fixture.handle.clone();
    let peers = owner.http_hop_aggregates();
    peers.track_responses();
    let writers = peers.responses().expect("track outgoing responses");
    let aggregate = peers
        .for_peer(SOURCE_NODE)
        .await
        .expect("ingress aggregate");
    let stalled = CancellationToken::new();
    let resume = CancellationToken::new();
    aggregate
        .stall_data
        .set((stalled.clone(), resume.clone()))
        .expect("stall just this peer");

    let call = ingress.send(&selector(), 0).await;
    let open = ingress.offer("last-offer").await;
    let ack = timeout(BUDGET, ingress.receive_read(&open))
        .await
        .expect("exit receives the full request");
    ingress.answer_read(&open, ack).await;
    timeout(BUDGET, stalled.cancelled())
        .await
        .expect("owner writer stalled");
    timeout(BUDGET, async {
        loop {
            let ControlOutbound::Text(text) = ingress
                .relays
                .control_rx
                .recv()
                .await
                .expect("control stays live")
            else {
                panic!("control closed before FORGET");
            };
            let (text, mut charge) = text.into_parts();
            charge.release();
            match wire::parse_control(text.as_bytes()).expect("control message") {
                ControlMessage::StreamForget(forget)
                | ControlMessage::HttpStreamForget(tunnel_protocol::HttpStreamForget {
                    forget,
                    ..
                }) => {
                    assert_eq!(forget.stream_id, open.stream_id);
                    break;
                }
                ControlMessage::Open(_) => panic!("the admitted call was repeated"),
                _ => {}
            }
        }
    })
    .await
    .expect("the exit sees FORGET while DATA is still queued");

    let window = Duration::from_secs(1);
    let deadline = Instant::now() + window;
    let mut drain = Box::pin(owner.let_exits_go(window));
    tokio::select! {
        biased;
        result = &mut drain => panic!("returned before DATA was sent: {result:?}"),
        () = until(|| async { writers.is_closed() }) => {}
    }
    let snapshot = tokio::time::timeout_at(deadline, owner.snapshot())
        .await
        .expect("owner responds while its writer is stalled")
        .expect("owner snapshot");
    assert!(snapshot.sessions.is_empty());
    assert_eq!(writers.len(), 1);
    resume.cancel();
    // The client and both ends of this exchange must finish within the
    // original departure window. No extra read timeout after the drain.
    let (went, reply, received) = tokio::time::timeout_at(deadline, async {
        tokio::join!(drain, read(call), ingress.relays.recorded())
    })
    .await
    .expect("deliver the final answer within the original window");
    let went = went.expect("writer finished within the same deadline");
    assert_eq!((went.idle, went.cut), (1, 0));
    assert!(writers.is_empty());
    assert_eq!(peers.response_failures(), Some(0));
    assert_eq!(reply, (200, serde_json::json!({"survived": true})));
    let sent = owner
        .http_forward_diagnostics()
        .snapshot(&Default::default())
        .exchanges;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].role, "owner_peer");
    assert_eq!(sent[0].stream_id, Some(open.stream_id));
    for record in [&sent[0], &received] {
        assert_eq!(record.request_outcome, "complete", "{record:?}");
        assert_eq!(record.response_outcome, "complete", "{record:?}");
        assert_eq!(record.error_code, None, "{record:?}");
    }
    assert_eq!(ingress.relays.more_opens(), 0);
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

/// M7-C269. The exit has the entire forwarded request and has yet to
/// answer. Only the quiet exit may go. The original call must finish once.
#[tokio::test]
async fn even_out_keeps_an_active_forwarded_call() {
    let limits = crate::RelayLimits {
        http_open_reservations: true,
        ..crate::RelayLimits::default()
    };
    let mut ingress = ProxyIngress::build("peer-even-out", Duration::from_secs(5), 2, limits).await;
    ingress.slots.clear();
    let owner = ingress.relays.fixture.handle.clone();
    let idle = ingress.second_exit(Uuid::new_v4(), Uuid::new_v4()).await;
    owner.age_exit_for_test(ingress.relays.key.clone()).await;
    owner.age_exit_for_test(idle.key.clone()).await;
    let call = ingress.send(&selector(), 0).await;
    let open = ingress.offer("active-offer").await;
    let ack = timeout(BUDGET, ingress.receive_read(&open))
        .await
        .expect("exit receives the full request");
    let scope = OwnerScope::new(tenant_id(), device_id());
    assert_eq!(ingress.scoped.in_flight(scope).await, 1);
    assert_eq!(ingress.admission.available_permits(), PERMITS - 1);

    assert_eq!(
        owner.let_some_go(2, 0, Box::new(|| true)).await,
        Some((1, 1))
    );
    let snapshot = owner.snapshot().await.expect("owner snapshot");
    assert_eq!(snapshot.sessions.len(), 1);
    let active = &snapshot.sessions[0];
    assert_eq!(active.session_id, ingress.relays.key.session_id);
    assert_eq!(active.streams.len(), 1);
    assert!(active.streams[0].http.is_some());
    assert!(!active.streams[0].terminal);
    assert_eq!(
        owner.let_some_go(1, 0, Box::new(|| true)).await,
        Some((1, 0))
    );
    assert_eq!(ingress.relays.more_opens(), 0);
    ingress.answer_read(&open, ack).await;
    let reply = timeout(BUDGET, read(call)).await.expect("forwarded answer");
    assert_eq!(reply, (200, serde_json::json!({"survived": true})));
    // Content-Length can be satisfied before the response FIN. Wait for
    // the exchange itself to finish in both directions.
    let record = ingress.relays.recorded().await;
    assert_eq!(record.request_outcome, "complete", "{record:?}");
    assert_eq!(record.response_outcome, "complete", "{record:?}");
    assert_eq!(record.error_code, None, "{record:?}");
    assert_eq!(
        ingress.relays.more_opens(),
        0,
        "the request was never retried"
    );
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

/// LOSS-08 / M7-C269. The exit sends OPENED and stays silent. A dead
/// client frees its relay permit promptly. The exit slot can still be in
/// use until the peer terminates or the bounded discard interval ends.
#[tokio::test]
async fn even_out_cancels_a_dropped_call_to_a_silent_exit() {
    let limits = crate::RelayLimits {
        http_open_reservations: true,
        ..crate::RelayLimits::default()
    };
    // Fit the ingress deadline plus its discard grace (3 + 3 seconds)
    // inside the same ten-second cleanup budget. The owner stays silent.
    let mut ingress = ProxyIngress::with_exports(
        "peer-even-out-cancel",
        Duration::from_secs(5),
        2,
        limits,
        None,
        crate::HttpForwardExports::proxy_for_tests(3),
        OwnerAnswers::AtOnce,
    )
    .await;
    ingress.slots.clear();
    let owner = ingress.relays.fixture.handle.clone();
    let idle = ingress.second_exit(Uuid::new_v4(), Uuid::new_v4()).await;
    owner.age_exit_for_test(ingress.relays.key.clone()).await;
    owner.age_exit_for_test(idle.key.clone()).await;
    let abandoned = ingress.scoped.abandoned();
    let places = abandoned.available_permits();
    let call = ingress.send(&selector(), 0).await;
    ingress.offer("silent-offer").await;
    assert_eq!(
        owner.let_some_go(2, 0, Box::new(|| true)).await,
        Some((1, 1))
    );
    assert_eq!(
        owner.let_some_go(1, 0, Box::new(|| true)).await,
        Some((1, 0))
    );
    assert_eq!(ingress.admission.available_permits(), PERMITS - 1);
    drop(call);

    timeout(BUDGET, async {
        timeout(
            Duration::from_secs(2),
            until(|| async { ingress.admission.available_permits() == PERMITS }),
        )
        .await
        .expect("caller cancellation returns the relay permit before the deadline");
        let scope = OwnerScope::new(tenant_id(), device_id());
        assert_eq!(abandoned.available_permits(), places - 1);
        assert_eq!(ingress.scoped.in_flight(scope).await, 1);
        let record = ingress.relays.recorded().await;
        assert_eq!(record.error_code, Some("HTTP_CANCELLED"), "{record:?}");
        assert_eq!(record.progress_expired, None, "{record:?}");
        assert_eq!(
            ingress.relays.more_opens(),
            0,
            "no replay after cancellation"
        );
        ingress.finish_all(WaitOutcome::Admitted, 0).await;
        assert_eq!(abandoned.available_permits(), places);
    })
    .await
    .expect("all permits and scopes recovered after bounded discard");
}

/// A forwarded read opens on the exit's offer, as a call to the owner itself
/// does, because the ingress says what the request will be. The exit then
/// needs no second trip for the permission check.
#[tokio::test]
async fn wait02_a_forwarded_read_uses_the_exits_offer() {
    use tunnel_protocol::http_open;
    let owner_limits = crate::RelayLimits {
        http_open_reservations: true,
        ..crate::RelayLimits::default()
    };
    let wait = Duration::from_secs(5);
    let mut ingress = ProxyIngress::build("peer-offer", wait, 2, owner_limits).await;
    ingress.slots.clear();
    let first = answer(ingress.send(&selector(), 0).await);
    ingress.offer("the-offer").await;

    let second = answer(ingress.send(&selector(), 0).await);
    let open = ingress.relays.next_open().await;
    assert_eq!(
        open.metadata
            .get(http_open::RESERVATION)
            .map(String::as_str),
        Some("the-offer")
    );
    // The exit still decides. It can refuse a call that names its offer.
    let refusal = tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED;
    ingress.relays.refuse(&open, refusal).await;
    let reply = second.await.expect("an answer");
    assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    first.abort();
    ingress.relays.shutdown().await;
}

/// The exit refuses a call whose offer had ended before it came. It admitted
/// nothing, so the ingress opens the call once more, without an offer (task
/// row WAIT-05). Every other refusal, and a second one, is the answer.
#[tokio::test]
async fn wait05_a_read_whose_offer_came_too_late_is_opened_once_more() {
    use tunnel_protocol::{Open, http_open, open_refusal as refusal};
    let limits = crate::RelayLimits {
        http_open_reservations: true,
        ..crate::RelayLimits::default()
    };
    let reservation = |open: &Open| open.metadata.get(http_open::RESERVATION).cloned();
    let expired = refusal::AUTHORIZATION_WINDOW_EXPIRED;
    for (label, refused, reopened) in [
        ("late-offer", expired, true),
        ("late-other", refusal::EXPORT_NOT_ALLOWLISTED, false),
        ("late-stale", refusal::OPEN_FORGOTTEN, false),
    ] {
        let wait = Duration::from_secs(5);
        let mut ingress = ProxyIngress::build(label, wait, 2, limits.clone()).await;
        ingress.slots.clear();
        let first = answer(ingress.send(&selector(), 0).await);
        ingress.offer("the-offer").await;

        let second = answer(ingress.send(&selector(), 0).await);
        let open = ingress.relays.next_open().await;
        assert_eq!(reservation(&open).as_deref(), Some("the-offer"), "{label}");
        ingress.relays.refuse(&open, refused).await;
        if reopened {
            let again = ingress.relays.next_open().await;
            assert!(again.stream_id > open.stream_id);
            assert_ne!(again.operation_id, open.operation_id);
            assert_eq!(reservation(&again), None, "{label}");
            // Once, and never a second time.
            ingress.relays.refuse(&again, refused).await;
        }
        let reply = second.await.expect("an answer");
        assert_refused(&reply, 503, "DEVICE_REJECTED", "");
        assert_eq!(ingress.relays.more_opens(), 0, "{label}");
        first.abort();
        ingress.relays.shutdown().await;
    }
}

/// The single permitted reopen shares the existing recovery budget. Exercise
/// both entry followed by owner loss and initial OPEN followed by entry loss.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn wait05_an_expired_offer_keeps_the_original_recovery_clock() {
    use tunnel_protocol::{http_open, open_refusal};
    for (label, entry_wait, code) in [
        ("offer-owner-budget", true, "PEER_UNAVAILABLE"),
        ("offer-entry-budget", false, "CLUSTER_UNREADY"),
    ] {
        let ways = Ways::new(true).await;
        ways.back().await;
        let mut ingress = ProxyIngress::build_watching(
            label,
            Duration::from_secs(5),
            2,
            crate::RelayLimits {
                http_open_reservations: true,
                ..crate::RelayLimits::default()
            },
            Some(Arc::clone(&ways.readiness)),
        )
        .await;
        ingress.slots.clear();
        let first = ingress.send(&selector(), 0).await;
        let seed = ingress.relays.next_open().await;
        let runtime = Arc::clone(&ingress.relays.fixture.runtime);
        // Leave one place to make the start of the wait observable.
        let mut occupied =
            std::iter::from_fn(|| runtime.waiting_place_for_a_way()).collect::<Vec<_>>();
        drop(occupied.pop().expect("one recovery place"));
        if entry_wait {
            ways.found(&ways.owner, PeerProbeState::Unreachable).await;
            ways.found(&ways.other, PeerProbeState::Unreachable).await;
        } else {
            ingress.offer_on(&seed, "the-offer").await;
        }
        let began = Instant::now();
        let second = answer(ingress.send(&selector(), 0).await);
        let earlier = Duration::from_millis(1_100);
        if entry_wait {
            until(|| async { runtime.waiting_place_for_a_way().is_none() }).await;
            tokio::time::sleep(earlier).await;
            // The offer is usable for only 500 ms. Issue it just before
            // recovery so the second read really opens on the offer.
            ingress.offer_on(&seed, "the-offer").await;
            ways.back().await;
            ways.found(&ways.other, PeerProbeState::Reachable).await;
        }
        let open = ingress.relays.next_open().await;
        assert_eq!(
            open.metadata
                .get(http_open::RESERVATION)
                .map(String::as_str),
            Some("the-offer")
        );
        if !entry_wait {
            tokio::time::sleep(earlier).await;
            ways.found(&ways.other, PeerProbeState::Unreachable).await;
        }
        ways.found(&ways.owner, PeerProbeState::Unreachable).await;
        assert_eq!(ways.readiness.is_ready(), entry_wait);
        ingress
            .relays
            .refuse(&open, open_refusal::AUTHORIZATION_WINDOW_EXPIRED)
            .await;
        until(|| async { runtime.waiting_place_for_a_way().is_none() }).await;
        let reply = second.await.expect("answer");
        let elapsed = began.elapsed();
        assert_refused(&reply, 503, code, "");
        assert!(
            (1_900..2_800).contains(&elapsed.as_millis()),
            "{label}: {elapsed:?}"
        );
        assert_eq!(ingress.relays.more_opens(), 0, "{label}");
        assert!(runtime.waiting_place_for_a_way().is_some());
        drop(occupied);
        drop(runtime);
        drop(first);
        ingress.relays.shutdown().await;
    }
}

/// A call on an offer leaves a trip earlier, so its owner can go away while
/// the call may already have run. The caller is never told that it did not.
#[tokio::test]
async fn wait05_a_call_on_an_offer_whose_owner_goes_away_may_have_run() {
    let limits = crate::RelayLimits {
        http_open_reservations: true,
        ..crate::RelayLimits::default()
    };
    let wait = Duration::from_secs(5);
    let mut ingress = ProxyIngress::build("offer-owner-gone", wait, 2, limits).await;
    ingress.slots.clear();
    let first = answer(ingress.send(&selector(), 0).await);
    ingress.offer("the-offer").await;
    let second = answer(ingress.send(&selector(), 0).await);
    let open = ingress.relays.next_open().await;
    let named = open
        .metadata
        .get(tunnel_protocol::http_open::RESERVATION)
        .map(String::as_str);
    assert_eq!(named, Some("the-offer"));
    ingress.relays.fixture.stop_server().await;
    let (_, body) = second.await.expect("an answer");
    let body = body.get("error").unwrap_or(&body);
    assert_eq!(body["execution"], "unknown", "{body}");
    assert_eq!(ingress.relays.more_opens(), 0, "never sent again");
    first.abort();
    ingress.relays.shutdown().await;
}

/// Says so many times that a relay takes requests of this process, and then
/// `last`, after a while.
struct Told {
    takes: AtomicUsize,
    last: (Duration, bool),
    asked: tokio::sync::mpsc::UnboundedSender<String>,
}

impl tunnel_http_bridge::Relays for Told {
    fn take_it(
        &self,
        node_id: &str,
        boot_id: &str,
    ) -> std::pin::Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        let _ = self.asked.send(format!("{node_id}/{boot_id}"));
        let takes = self
            .takes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok();
        Box::pin(async move {
            if takes {
                return true;
            }
            tokio::time::sleep(self.last.0).await;
            self.last.1
        })
    }
}

/// Send a call of this process whose owner refuses every OPEN for now, which
/// allows another try, and which relays take it as `Told` says.  It is opened
/// `opened` times, and nobody reads its body.
async fn refused_after(label: &str, wait: Duration, opened: usize, last: (Duration, bool)) {
    let mut ingress = ProxyIngress::start(label, wait).await;
    let (asked, mut names) = tokio::sync::mpsc::unbounded_channel();
    let told = Arc::new(Told {
        takes: opened.into(),
        last,
        asked,
    });
    let (read, mut reads) = tokio::sync::mpsc::unbounded_channel();
    let body = futures_util::stream::poll_fn(move |_| {
        let _ = read.send(());
        std::task::Poll::Ready(None::<Result<bytes::Bytes, std::io::Error>>)
    });
    let mut request = axum::http::Request::post("/peer-exit-wait")
        .body(axum::body::Body::from_stream(body))
        .expect("a request");
    request
        .extensions_mut()
        .insert(tunnel_http_bridge::Addressed {
            device_id: device_id().to_string(),
            service_id: proxy_service_id().to_string(),
            bearer: ingress.relays.token.as_str().into(),
            ended: tokio_util::sync::CancellationToken::new(),
            held: None,
            relays: Some(told),
        });
    let started = Instant::now();
    let call = tokio::spawn(tower::ServiceExt::oneshot(ingress.router.clone(), request));
    until(|| async { ingress.scoped.waiting().await == 1 }).await;
    let owner = ingress.relays.fixture.handle.clone();
    let key = ingress.relays.key.clone();
    let _carrier = owner.take_carrier_for_test(key).await;
    ingress.slots.clear();
    let response = call.await.expect("a call").expect("an answer");
    assert!(started.elapsed() < wait * 2, "it stops at its deadline");
    assert_eq!(response.status(), 503);
    let body = axum::body::to_bytes(response.into_body(), 4096).await;
    let body: serde_json::Value = serde_json::from_slice(&body.expect("a body")).expect("JSON");
    assert_eq!(body["code"], "PEER_UNAVAILABLE", "{body}");
    // Long enough for an answer that came too late to have done something.
    tokio::time::sleep(last.0).await;
    assert_eq!(ingress.refusals().await.len(), opened);
    assert!(reads.try_recv().is_err(), "the body was read");
    let asked: Vec<_> = std::iter::from_fn(|| names.try_recv().ok()).collect();
    let owner = format!("{DESTINATION_NODE}/{DESTINATION_BOOT}");
    assert_eq!(asked, vec![owner; opened + 1]);
    ingress
        .finish(if last.1 {
            WaitOutcome::ExitNotReady
        } else {
            WaitOutcome::Unavailable
        })
        .await;
}

/// A public address chose the proxy, and the relay that has the exit when the
/// call is opened is asked about by name, for each try.  One that does not
/// take it is sent nothing.
#[tokio::test]
async fn a_call_of_this_process_is_opened_only_at_a_relay_that_takes_it() {
    let no = (Duration::ZERO, false);
    let wait = Duration::from_secs(5);
    refused_after("peer-exit-wait-takes-0", wait, 0, no).await;
    refused_after("peer-exit-wait-takes-1", wait, 1, no).await;
}

/// Asking about the relay can take longer than the call may wait.  It ends at
/// its deadline with both permits back, and an answer after that opens nothing.
#[tokio::test]
async fn a_relay_that_is_asked_about_for_too_long_is_sent_nothing() {
    let wait = Duration::from_millis(600);
    let late = (wait * 2, true);
    refused_after("peer-exit-wait-late-0", wait, 0, late).await;
    refused_after("peer-exit-wait-late-1", wait, 1, late).await;
}

impl ProxyIngress {
    /// Send one call for this exit.  No slot is needed for it.
    async fn call(&self, exit: Uuid) -> JoinHandle<Reply> {
        let waiting = self.scoped.waiting().await;
        answer(self.send(&format!("x-exit-node-id: {exit}"), waiting).await)
    }

    async fn reconnect(&self, exit: Uuid) -> Exit {
        let fixture = &self.relays.fixture;
        Exit::connect_to(&fixture.handle, &fixture.catalog, tenant_id(), exit).await
    }

    /// End the exit's session, and return once its claim is gone.
    async fn disconnect(&self, exit: Exit, device: Uuid) {
        let fixture = &self.relays.fixture;
        assert!(fixture.handle.disconnect_control(exit.key.clone()).await);
        let gone = || async {
            let owner = fixture
                .catalog
                .current_owner(tenant_id(), device, Utc::now());
            owner.await.expect("read the claim").is_none()
        };
        until(gone).await;
    }

    /// Return once so many calls for the exit wait, and hold no permit.
    async fn until_moving(&self, exit: Uuid, calls: usize) {
        let scope = OwnerScope::new(tenant_id(), exit);
        until(|| async {
            self.scoped.in_flight(scope).await == calls
                && self.admission.available_permits() == PERMITS
        })
        .await;
    }
}

/// Each call arrives once, and nothing more does.
async fn arrive_once(exit: &mut Exit, calls: Vec<JoinHandle<Reply>>) {
    let mut streams = BTreeSet::new();
    for _ in &calls {
        streams.insert(exit.answer_open().await.stream_id);
    }
    assert_eq!(streams.len(), calls.len());
    for call in calls {
        let reply = call.await.expect("an answer");
        assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    }
    assert!(exit.open_within(QUIET).await.is_none(), "one OPEN each");
}

/// Calls for two exits on their way to another relay use up every place of
/// this one, and still a third exit is served.  One exit comes back late: each
/// call reaches it once.  The other never does: its calls end in time.
#[tokio::test]
async fn calls_for_exits_on_their_way_take_no_place_from_others() {
    let mut ingress =
        ProxyIngress::with_slots("peer-move-places", Duration::from_secs(5), PERMITS / 2).await;
    ingress.slots.clear();
    let [late, lost, group] = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
    for exit in [late, lost] {
        let mut connected = ingress.second_exit(exit, group).await;
        let known = ingress.call(exit).await;
        arrive_once(&mut connected, vec![known]).await;
        ingress.disconnect(connected, exit).await;
    }
    let left = Instant::now();
    let mut calls = [Vec::new(), Vec::new()];
    for (exit, calls) in [late, lost].into_iter().zip(&mut calls) {
        for _ in 0..PERMITS / 2 {
            calls.push(ingress.call(exit).await);
        }
    }
    let [to_late, to_lost] = calls;
    for exit in [late, lost] {
        ingress.until_moving(exit, PERMITS / 2).await;
    }

    let healthy = ingress.call(device_id()).await;
    let refusal = tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED;
    ingress.relays.refuse_open(refusal, false).await;
    let reply = healthy.await.expect("an answer");
    assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    assert!(left.elapsed() < Duration::from_secs(1));

    tokio::time::sleep_until(left + Duration::from_millis(1_550)).await;
    let mut late = ingress.reconnect(late).await;
    arrive_once(&mut late, to_late).await;
    for call in to_lost {
        let reply = call.await.expect("an answer");
        assert_refused(&reply, 503, "DEVICE_OFFLINE", "");
    }
    assert!(left.elapsed() < Duration::from_secs(3));
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

/// Calls that had waited for a slot go on with an exit that moves as well.
#[tokio::test]
async fn calls_that_waited_for_a_slot_follow_an_exit_that_moves() {
    const CALLS: usize = 3;
    let ingress = ProxyIngress::with_slots("peer-move-queued", Duration::from_secs(5), CALLS).await;
    let [exit, group] = [Uuid::new_v4(), Uuid::new_v4()];
    let mut connected = ingress.second_exit(exit, group).await;
    let known = ingress.call(exit).await;
    arrive_once(&mut connected, vec![known]).await;
    let slots = hold_slots(&ingress.scoped, exit, CALLS).await;
    let mut calls = Vec::new();
    for waiting in 1..=CALLS {
        let selector = format!("x-exit-node-id: {exit}");
        calls.push(answer(ingress.send(&selector, waiting).await));
    }
    ingress.disconnect(connected, exit).await;
    drop(slots);
    ingress.until_moving(exit, CALLS).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(calls.iter().all(|call| !call.is_finished()));
    let mut connected = ingress.reconnect(exit).await;
    arrive_once(&mut connected, calls).await;
    ingress
        .finish_all(WaitOutcome::Admitted, CALLS as u64)
        .await;
}

/// The ways of an ingress to the relay of the exits and to another one, which
/// is always reached.
struct Ways {
    readiness: Arc<PeerReadiness>,
    owner: PeerRouteTarget,
    other: PeerRouteTarget,
}

impl Ways {
    async fn new(owner_answered: bool) -> Self {
        let readiness = PeerReadiness::new(1).expect("readiness").tolerating(1);
        let ways = Self::watching(readiness).await;
        if owner_answered {
            ways.back().await;
        }
        ways.found(&ways.owner, PeerProbeState::Unreachable).await;
        ways
    }

    async fn watching(readiness: PeerReadiness) -> Self {
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        let [owner, other] = [DESTINATION_NODE, "another-relay"].map(|node| {
            PeerRouteTarget::for_test(node, "127.0.0.1:1", "localhost", vec!["a".repeat(64)])
        });
        let routes = [owner.clone(), other.clone()];
        (readiness.replace_required_routes(routes).await).expect("routes");
        let ways = Self {
            readiness: Arc::new(readiness),
            owner,
            other,
        };
        ways.found(&ways.other, PeerProbeState::Reachable).await;
        ways
    }

    async fn found(&self, relay: &PeerRouteTarget, state: PeerProbeState) {
        let revision = self.readiness.current_revision();
        let recorded = self.readiness.record_probe_at(revision, relay, state).await;
        recorded.expect("a probe");
    }

    async fn back(&self) {
        self.found(&self.owner, PeerProbeState::Reachable).await;
    }
}

/// An invalid token must never occupy a place for recovery. Default builds
/// keep their immediate cluster refusal even for a valid token.
#[tokio::test]
async fn an_unready_relay_never_parks_an_invalid_token() {
    let ways = Ways::new(true).await;
    let ingress = ProxyIngress::with_ways("peer-way-token", &ways.readiness).await;
    ways.found(&ways.other, PeerProbeState::Unreachable).await;
    assert!(!ways.readiness.is_ready());
    let mut socket = TcpStream::connect(ingress.address).await.expect("connect");
    let request = format!(
        "GET /peer-exit-wait HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Authorization: Bearer invalid\r\n{}\r\nx-service-id: {}\r\n\r\n",
        selector(),
        proxy_service_id(),
    );
    socket.write_all(request.as_bytes()).await.expect("write");
    let reply = tokio::time::timeout(Duration::from_secs(1), read(socket))
        .await
        .expect("no recovery wait");
    if crate::relay_beacon::ROLLING_UPDATE {
        assert_refused(&reply, 401, "UNAUTHORIZED", "");
    } else {
        assert_refused(&reply, 503, "CLUSTER_UNREADY", "");
        let valid = ingress.call(device_id()).await;
        let reply = tokio::time::timeout(Duration::from_secs(1), valid)
            .await
            .expect("default immediate refusal")
            .expect("reply");
        assert_refused(&reply, 503, "CLUSTER_UNREADY", "");
    }
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

/// First lose the majority, then regain only the other route. The remaining
/// wait for the owner cannot start a fresh two-second budget.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn ingress_and_owner_recovery_share_one_wait_budget() {
    let ways = Ways::new(true).await;
    let ingress = ProxyIngress::with_ways("peer-way-budget", &ways.readiness).await;
    let exit = Uuid::new_v4();
    let mut connected = ingress.second_exit(exit, Uuid::new_v4()).await;
    ways.found(&ways.other, PeerProbeState::Unreachable).await;
    let began = Instant::now();
    let call = ingress.call(exit).await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert!(!call.is_finished());
    assert_eq!(ingress.admission.available_permits(), PERMITS);
    ways.found(&ways.other, PeerProbeState::Reachable).await;
    let reply = call.await.expect("reply");
    assert_refused(&reply, 503, "PEER_UNAVAILABLE", "");
    let elapsed = began.elapsed();
    assert!((1_900..2_800).contains(&elapsed.as_millis()), "{elapsed:?}");
    assert!(connected.open_within(QUIET).await.is_none());
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

/// The way to the exits' relay breaks for a moment (M7-C263).  Calls wait for
/// it without a permit, and arrive once, also when the exit connected again
/// meanwhile.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn calls_wait_for_a_way_that_broke_a_moment_ago() {
    let ways = Ways::new(true).await;
    let ingress = ProxyIngress::with_ways("peer-way-back", &ways.readiness).await;
    let [exit, group] = [Uuid::new_v4(), Uuid::new_v4()];
    let mut connected = ingress.second_exit(exit, group).await;
    ways.back().await;
    let known = ingress.call(exit).await;
    arrive_once(&mut connected, vec![known]).await;
    for connects_again in [false, true] {
        ways.found(&ways.owner, PeerProbeState::Unreachable).await;
        let call = ingress.call(exit).await;
        ingress.until_moving(exit, 1).await;
        if connects_again {
            ingress.disconnect(connected, exit).await;
            connected = ingress.reconnect(exit).await;
        }
        assert!(connected.open_within(QUIET).await.is_none());
        assert!(!call.is_finished());
        ways.back().await;
        arrive_once(&mut connected, vec![call]).await;
    }
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

/// Calls that wait, for a way or for an exit that moves, do not hold up a
/// relay that stops.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn calls_that_wait_end_when_the_relay_stops() {
    for (way_broke, code) in [(true, "PEER_UNAVAILABLE"), (false, "DEVICE_OFFLINE")] {
        let ways = Ways::new(true).await;
        let ingress = ProxyIngress::with_ways("peer-way-stop", &ways.readiness).await;
        let exit = Uuid::new_v4();
        let mut connected = ingress.second_exit(exit, Uuid::new_v4()).await;
        ways.back().await;
        let known = ingress.call(exit).await;
        arrive_once(&mut connected, vec![known]).await;
        if way_broke {
            ways.found(&ways.owner, PeerProbeState::Unreachable).await;
        } else {
            ingress.disconnect(connected, exit).await;
        }
        let call = ingress.call(exit).await;
        ingress.until_moving(exit, 1).await;
        let started = Instant::now();
        ingress.relays.fixture.runtime.begin_ordered_stop();
        let reply = call.await.expect("an answer");
        assert_refused(&reply, 503, code, "");
        assert!(started.elapsed() < Duration::from_millis(500));
        ingress.finish_all(WaitOutcome::Admitted, 0).await;
    }
}

/// A relay that has just lost its way to all others keeps new calls for two
/// seconds at most, and serves them when it is back in time.  One that has
/// been alone for longer refuses them at once.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn a_relay_that_was_just_cut_off_keeps_new_calls_for_a_moment() {
    let ways = Ways::new(true).await;
    let ingress = ProxyIngress::with_ways("peer-way-alone", &ways.readiness).await;
    let exit = Uuid::new_v4();
    let mut connected = ingress.second_exit(exit, Uuid::new_v4()).await;
    ways.found(&ways.other, PeerProbeState::Unreachable).await;
    assert!(!ways.readiness.is_ready());
    let call = ingress.call(exit).await;
    assert!(connected.open_within(QUIET).await.is_none());
    assert!(!call.is_finished());
    ways.back().await;
    arrive_once(&mut connected, vec![call]).await;

    ways.found(&ways.owner, PeerProbeState::Unreachable).await;
    let started = Instant::now();
    let reply = ingress.call(exit).await.await.expect("an answer");
    assert_refused(&reply, 503, "CLUSTER_UNREADY", "");
    let took = started.elapsed();
    assert!((1_900..2_800).contains(&took.as_millis()), "{took:?}");
    ingress.finish_all(WaitOutcome::Admitted, 0).await;

    let ways = Ways::new(false).await;
    let ingress = ProxyIngress::with_ways("peer-way-never", &ways.readiness).await;
    ways.readiness.reset_route_probes().await;
    let started = Instant::now();
    let reply = ingress.call(exit).await.await.expect("an answer");
    assert_refused(&reply, 503, "CLUSTER_UNREADY", "");
    assert!(started.elapsed() < Duration::from_millis(900));
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

/// A way that stays broken costs a call two seconds.  One that broke longer
/// ago, or for which many calls wait already, costs it none.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn calls_do_not_wait_long_for_a_way() {
    let lately = Duration::from_millis(1_900)..Duration::from_millis(2_800);
    let at_once = Duration::ZERO..Duration::from_millis(900);
    for (answered, crowded, budget) in [
        (true, false, &lately),
        (true, true, &at_once),
        (false, false, &at_once),
    ] {
        let ways = Ways::new(answered).await;
        let ingress = ProxyIngress::with_ways("peer-way-lost", &ways.readiness).await;
        let exit = Uuid::new_v4();
        let mut connected = ingress.second_exit(exit, Uuid::new_v4()).await;
        let runtime = &ingress.relays.fixture.runtime;
        let others: Vec<_> = (0..if crowded { 512 } else { 0 })
            .map(|_| runtime.waiting_place().expect("a place"))
            .collect();
        let started = Instant::now();
        let reply = ingress.call(exit).await.await.expect("an answer");
        let took = started.elapsed();
        assert_refused(&reply, 503, "PEER_UNAVAILABLE", "not running");
        assert!(budget.contains(&took), "{answered} {crowded}: {took:?}");
        assert!(connected.open_within(QUIET).await.is_none());
        drop(others);
        ingress.finish_all(WaitOutcome::Admitted, 0).await;
    }
}

/// A relay that stopped has let its exits go.  A call that still knew it as
/// the owner follows the exit instead of being refused.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn a_call_for_a_relay_that_stopped_follows_the_exit() {
    let ways = Ways::new(true).await;
    let ingress = ProxyIngress::with_ways("peer-way-gone", &ways.readiness).await;
    let [exit, group] = [Uuid::new_v4(), Uuid::new_v4()];
    let mut connected = ingress.second_exit(exit, group).await;
    ways.back().await;
    let known = ingress.call(exit).await;
    arrive_once(&mut connected, vec![known]).await;

    let readiness = &ways.readiness;
    let revision = readiness.current_revision();
    let heard = readiness.record_beacon_boot_at(revision, &ways.owner, "its process");
    assert!(heard.await.expect("a beacon"));
    ways.found(&ways.owner, PeerProbeState::Unreachable).await;
    let departed = readiness.record_departure_at(revision, &ways.owner, "its process");
    assert!(departed.await.expect("a departure"));
    ingress.disconnect(connected, exit).await;
    let call = ingress.call(exit).await;
    ingress.until_moving(exit, 1).await;
    ways.back().await;
    let mut connected = ingress.reconnect(exit).await;
    arrive_once(&mut connected, vec![call]).await;
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

/// The claim of an exit that registers here can be read before its session is
/// there. A call waits its whole time for that one, not for a later claim, and
/// uses it once it is there.
#[tokio::test]
async fn an_exit_that_registers_here_is_waited_for() {
    let ingress = ProxyIngress::start("peer-move-registers", Duration::from_secs(5)).await;
    let runtime = &ingress.relays.fixture.runtime;
    let catalog = &ingress.relays.fixture.catalog;
    let exit = Uuid::new_v4();
    let connected = ingress.second_exit(exit, Uuid::new_v4()).await;
    ingress.disconnect(connected, exit).await;
    let claim = async |node: &str, boot: &str| {
        let request = OwnerClaimRequest {
            deployment_incarnation: DEPLOYMENT_INCARNATION.to_owned(),
            tenant_id: tenant_id(),
            device_id: exit,
            node_id: node.to_owned(),
            boot_id: boot.to_owned(),
            session_id: format!("peer-move-registers-{}", Uuid::new_v4()),
            lease_expires_at: Utc::now() + ChronoDuration::minutes(5),
        };
        let claim = catalog.claim_owner(&request).await;
        claim.expect("claim").token
    };
    let release = async |token| {
        let released = catalog.release_owner(&token).await;
        assert!(released.expect("release"));
    };
    let scope = OwnerScope::new(tenant_id(), exit);
    let here = claim(SOURCE_NODE, SOURCE_BOOT).await;
    let coming = runtime.locate(scope, None, async |_| Custody::Coming).await;
    assert!(matches!(
        coming,
        Err(PeerRuntimeError::OwnerNotReady { .. })
    ));
    let found = runtime.whereabouts(scope).await;
    assert!(matches!(found, Whereabouts::Here { new: true }));
    let route = runtime.locate(scope, None, async |_| Custody::Held).await;
    let route = route.expect("a route");
    assert!(route.is_local());
    assert_eq!(route.owner_token(), &here);

    // Someone registers here under its id, but it is at the other relay now.
    release(here).await;
    let here = claim(SOURCE_NODE, SOURCE_BOOT).await;
    runtime.invalidate_routes_for_test(scope).await;
    let held = runtime.locate(scope, None, async |_| Custody::Held).await;
    assert_eq!(held.expect("a route").owner_token(), &here);
    release(here).await;
    let there = claim(DESTINATION_NODE, DESTINATION_BOOT).await;
    let route = runtime.locate(scope, None, async |_| Custody::Coming).await;
    assert_eq!(route.expect("a route").owner_token(), &there);
    release(there).await;
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

/// The task that remembers routes answers nothing, or takes nothing either.
/// A call for an exit that left gives its relay-wide permit back at once, and
/// ends in time.
#[tokio::test]
async fn a_call_for_an_exit_on_its_way_waits_for_routes_only_so_long() {
    for full in [false, true] {
        let mut ingress =
            ProxyIngress::with_slots("peer-move-stall", Duration::from_secs(5), 1).await;
        ingress.slots.clear();
        let [exit, group] = [Uuid::new_v4(), Uuid::new_v4()];
        let mut connected = ingress.second_exit(exit, group).await;
        let known = ingress.call(exit).await;
        arrive_once(&mut connected, vec![known]).await;
        ingress.disconnect(connected, exit).await;

        let stalled = ingress.relays.fixture.runtime.stall_routes(full).await;
        let started = Instant::now();
        let call = ingress.call(exit).await;
        ingress.until_moving(exit, 1).await;
        assert!(started.elapsed() < Duration::from_secs(1), "full: {full}");
        let reply = call.await.expect("an answer");
        assert_refused(&reply, 503, "DEVICE_OFFLINE", "");
        let took = started.elapsed();
        let budget = Duration::from_millis(1_900)..Duration::from_millis(2_800);
        assert!(budget.contains(&took), "full: {full}, {took:?}");
        drop(stalled);
        ingress.finish_all(WaitOutcome::Admitted, 0).await;
    }
}

/// A call follows an exit to its next relay, and asking whether that relay
/// takes it is part of the call's two seconds.
#[tokio::test]
async fn a_relay_that_an_exit_moved_to_is_asked_about_only_so_long() {
    let mut ingress = ProxyIngress::start("peer-move-late", Duration::from_secs(5)).await;
    ingress.slots.clear();
    let exit = Uuid::new_v4();
    let mut connected = ingress.second_exit(exit, Uuid::new_v4()).await;
    let known = ingress.call(exit).await;
    arrive_once(&mut connected, vec![known]).await;
    ingress.disconnect(connected, exit).await;
    let (asked, mut names) = tokio::sync::mpsc::unbounded_channel();
    let mut request = axum::http::Request::get("/peer-exit-wait")
        .body(axum::body::Body::empty())
        .expect("a request");
    request
        .extensions_mut()
        .insert(tunnel_http_bridge::Addressed {
            device_id: exit.to_string(),
            service_id: proxy_service_id().to_string(),
            bearer: ingress.relays.token.as_str().into(),
            ended: tokio_util::sync::CancellationToken::new(),
            held: None,
            relays: Some(Arc::new(Told {
                takes: 0.into(),
                last: (Duration::from_secs(4), true),
                asked,
            })),
        });
    let started = Instant::now();
    let call = tokio::spawn(tower::ServiceExt::oneshot(ingress.router.clone(), request));
    ingress.until_moving(exit, 1).await;
    let mut connected = ingress.reconnect(exit).await;
    let response = call.await.expect("a call").expect("an answer");
    assert_eq!(response.status(), 503);
    let took = started.elapsed();
    let budget = Duration::from_millis(1_900)..Duration::from_millis(2_800);
    assert!(budget.contains(&took), "{took:?}");
    assert!(names.try_recv().is_ok() && names.try_recv().is_err());
    assert!(connected.open_within(QUIET).await.is_none(), "not sent");
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}

#[path = "peer_connect_standing_tests.rs"]
mod connect_standing;

/// A serving relay learns a replacement pool's addresses before it can
/// authenticate them. No request may open while the route gate is down.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn calls_wait_when_new_peers_join_an_already_serving_relay() {
    let ways = Ways::new(true).await;
    ways.back().await;
    let ingress = ProxyIngress::with_ways("peer-way-join", &ways.readiness).await;
    let exit = Uuid::new_v4();
    let mut connected = ingress.second_exit(exit, Uuid::new_v4()).await;
    assert!(ways.readiness.is_ready());
    let new = ["joining-a", "joining-b", "joining-c"].map(|node| {
        PeerRouteTarget::for_test(node, "127.0.0.1:2", "localhost", vec!["b".repeat(64)])
    });
    let routes = [ways.owner.clone(), ways.other.clone()]
        .into_iter()
        .chain(new.clone());
    ways.readiness
        .replace_required_routes(routes)
        .await
        .expect("routes");
    assert!(!ways.readiness.is_ready());
    let call = ingress.call(exit).await;
    assert!(connected.open_within(QUIET).await.is_none());
    assert!(
        !call.is_finished(),
        "a concurrent join must not cause an immediate refusal"
    );
    ways.found(&new[0], PeerProbeState::Reachable).await;
    assert!(!ways.readiness.is_ready());
    ways.found(&new[1], PeerProbeState::Reachable).await;
    assert!(ways.readiness.is_ready());
    arrive_once(&mut connected, vec![call]).await;
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}
