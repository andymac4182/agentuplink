//! Task row M6-C213, route level: a consumer stream that reaches the owner
//! through a peer hop from another cluster relay, whose OPEN the owner's
//! connector refuses, gets the same explicit answer on the ingress's wire as
//! the owner's local consumer gets (M6-C210, M6-C215).
//!
//! Two real relays in one process: the owner is the H3 fixture's relay
//! behind the production peer handler (with an `http-forward/1` export) and
//! a fake connector; the ingress is a second relay whose real consumer router
//! resolves the device's owner through the fixture's `PeerRuntime` and
//! forwards over authenticated HTTP/3.  The connector stand-in refuses the
//! exact OPEN the owner queued, optionally inside a rotation freeze entered
//! through the owner actor's own quiesce transition (the M6-C210 test hook).

use super::*;

use crate::http::gated_catalog::{GatedCatalog, OWNERS};
use crate::{
    actor::SessionKey,
    http::{ECHO_STREAM_SUBPROTOCOL, consumer_router_with_caller_auth_and_peer_and_barriers},
    http_forward_diagnostics::OwnerRecords,
};
use futures_util::StreamExt as _;
use std::sync::OnceLock;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_tungstenite::tungstenite::{
    Message as WsMessage, client::IntoClientRequest, http::HeaderValue,
};
use tunnel_cluster::peer_frame::PeerRecord;
use tunnel_protocol::{Rejected, open_refusal::OpenRefusal};

const PROFILE: &str = "mcp-2026-07-28";
const BUDGET: Duration = Duration::from_secs(10);
/// How long the ingress waits for an owner that never answers.
const SILENT_OWNER_TIMEOUT: Duration = Duration::from_secs(3);

fn http_service_id() -> Uuid {
    Uuid::from_u128(0x4400_0000_0000_0000_0000_0000_0000_00c1)
}

fn exports() -> crate::http::forward::HttpForwardExports {
    let profile = tunnel_mcp::McpProfile::V2026_07_28
        .policies(tunnel_mcp::McpLimits::default())
        .expect("MCP profile");
    crate::http::forward::HttpForwardExports::new()
        .with_profile(
            PROFILE,
            crate::http::forward::HttpForwardExport::new(
                Arc::new(profile),
                tunnel_http_bridge::BridgeConfig::default(),
            ),
        )
        .expect("export")
}

/// The owner also serves the proxy profile, for `peer_exit_wait_tests`.
fn owner_exports() -> crate::http::forward::HttpForwardExports {
    let proxy = tunnel_http_forward::proxy::PROFILE_ID;
    let export = peer_exit_wait_tests::proxy_exports().select(&serde_json::json!({
        crate::HTTP_FORWARD_PROFILE_CAPABILITY: proxy
    }));
    exports()
        .with_profile(proxy, export.expect("the proxy export"))
        .expect("export")
}

/// When the owner answers a forwarded request.
#[derive(Clone)]
enum OwnerAnswers {
    /// As in production.
    AtOnce,
    /// Exercise independent ingress and owner policies over real peer TLS.
    CallerPolicies {
        ingress: Arc<tunnel_catalog::CallerAuth>,
        owner: Arc<tunnel_catalog::CallerAuth>,
    },
    /// Only after it has read the exchange's first record, with a refusal.
    AfterTheRequest(mpsc::UnboundedSender<Option<PeerRecord>>),
    /// Never.  Counts the requests.
    Never(Arc<AtomicUsize>),
    /// As in production, with a catalog that cannot read a consumer.
    WithoutConsumers(Arc<OnceLock<Arc<GatedCatalog>>>),
    /// As in production, with a catalog that a test can hold.
    Held(Arc<OnceLock<Arc<GatedCatalog>>>),
}

struct Answering<H> {
    inner: H,
    answers: OwnerAnswers,
}

impl<H: PeerIngressHandler> PeerIngressHandler for Answering<H> {
    fn handle(&self, request: InboundPeerRequest) -> PeerIngressHandlerFuture {
        match self.answers.clone() {
            OwnerAnswers::AtOnce | OwnerAnswers::WithoutConsumers(_) | OwnerAnswers::Held(_) => {
                self.inner.handle(request)
            }
            OwnerAnswers::CallerPolicies { .. } => {
                peer_exit_wait_tests::caller::check_envelope(&request);
                self.inner.handle(request)
            }
            OwnerAnswers::AfterTheRequest(first) => Box::pin(async move {
                let (mut send, mut recv) = request.split();
                let _ = first.send(recv.recv_message().await?);
                send.respond(StatusCode::FORBIDDEN).await?;
                send.finish().await
            }),
            OwnerAnswers::Never(asked) => Box::pin(async move {
                asked.fetch_add(1, Ordering::AcqRel);
                let _unanswered = request;
                std::future::pending().await
            }),
        }
    }
}

/// The owner relay (the fixture) with one M2 device session, and an ingress
/// relay's consumer router on a loopback listener.
struct TwoRelays {
    fixture: H3PeerFixture,
    ingress: RelayHandle,
    key: SessionKey,
    control_rx: mpsc::Receiver<ControlOutbound>,
    carrier: crate::actor::CarrierKey,
    data_rx: mpsc::Receiver<DataOutbound>,
    /// The ingress relay's router, as its listener at `address` serves it.
    router: axum::Router,
    address: SocketAddr,
    token: String,
    caller_auth: Arc<tunnel_catalog::CallerAuth>,
}

impl TwoRelays {
    async fn start(label: &str) -> Self {
        Self::start_with(label, crate::RelayLimits::default()).await
    }

    /// As [`Self::start`], with the owner relay's own limits.
    async fn start_with(label: &str, owner_limits: crate::RelayLimits) -> Self {
        Self::start_answering(label, owner_limits, OwnerAnswers::AtOnce).await
    }

    async fn start_answering(
        label: &str,
        owner_limits: crate::RelayLimits,
        answers: OwnerAnswers,
    ) -> Self {
        let silent = matches!(answers, OwnerAnswers::Never(_));
        let ingress_auth = match &answers {
            OwnerAnswers::CallerPolicies { ingress, .. } => Some(Arc::clone(ingress)),
            _ => None,
        };
        // Set once, by the one handler factory call the fixture makes.
        let oidc_slot: Arc<OnceLock<Arc<OidcVerifier>>> = Arc::default();
        let slot = Arc::clone(&oidc_slot);
        let fixture = H3PeerFixture::new_with_relay_limits(
            test_limits(),
            owner_limits,
            move |runtime, handle, catalog, oidc, _device, returned_errors| {
                assert!(
                    slot.set(Arc::clone(&oidc)).is_ok(),
                    "the handler factory runs once"
                );
                let catalog: tunnel_catalog::SharedCatalog = match &answers {
                    OwnerAnswers::WithoutConsumers(slot) => {
                        let failing = Arc::new(GatedCatalog::failing_consumers(catalog));
                        slot.get_or_init(|| failing).clone()
                    }
                    OwnerAnswers::Held(slot) => {
                        let held = Arc::new(GatedCatalog::new(catalog));
                        slot.get_or_init(|| held).clone()
                    }
                    _ => catalog,
                };
                let owner_auth = match &answers {
                    OwnerAnswers::CallerPolicies { owner, .. } => Arc::clone(owner),
                    _ => Arc::new(tunnel_catalog::CallerAuth::oidc(oidc).expect("owner policy")),
                };
                let production_handler = super::super::super::peer_ingress_handler_with_caller_auth(
                    handle,
                    catalog,
                    owner_auth,
                    DESTINATION_NODE.to_owned(),
                    DESTINATION_BOOT.to_owned(),
                    Some(owner_exports()),
                );
                runtime.server_handler(RecordingHandler {
                    inner: Answering {
                        inner: production_handler,
                        answers: answers.clone(),
                    },
                    returned_errors,
                })
            },
        )
        .await;
        let oidc = Arc::clone(oidc_slot.get().expect("the handler factory ran"));
        let now = Utc::now();
        // Only the new service and its grant (and the membership below):
        // re-seeding the device would bump its version.
        let mut http = super::super::catalog_fixture(now);
        http.tenants.clear();
        http.users.clear();
        http.identities.clear();
        // The consumer's sibling-tenant membership is deactivated, so the
        // public route resolves its single tenant without a selection.
        http.memberships = vec![CatalogMembershipRecord {
            tenant_id: sibling_tenant_id(),
            user_id: user_id(),
            role: tunnel_catalog::MembershipRole::Member,
            active: false,
        }];
        http.devices.clear();
        http.credentials.clear();
        http.services = vec![ServiceSpec {
            tenant_id: tenant_id(),
            device_id: device_id(),
            service_id: http_service_id(),
            service_type: crate::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
            display_name: "peer refusal http-forward".to_owned(),
            capabilities: serde_json::json!({crate::HTTP_FORWARD_PROFILE_CAPABILITY: PROFILE}),
            version: 1,
            active: true,
        }];
        http.grants = vec![GrantSpec {
            tenant_id: tenant_id(),
            principal_id: user_id(),
            device_id: device_id(),
            service_id: http_service_id(),
            permissions: PermissionSet {
                operations: BTreeSet::from([crate::HTTP_FORWARD_OPERATION.to_owned()]),
            },
            constraints: serde_json::json!({}),
            expires_at: Some(now + ChronoDuration::minutes(5)),
            active: true,
        }];
        fixture
            .catalog
            .seed_fixture(&http)
            .await
            .expect("seed the http-forward service");

        // The owner's device session, admitted on the fixture's relay.
        let identity = fixture
            .catalog
            .resolve_device(DEVICE_SPKI, Utc::now())
            .await
            .expect("resolve device")
            .expect("device identity");
        let mut hello = Hello::new(format!("{label}-hello"), device_id().to_string(), 1, 0);
        hello.features = vec![
            wire::M1_PROFILE_FEATURE.to_owned(),
            wire::ORDERED_ROTATION_FEATURE.to_owned(),
            "echo".to_owned(),
            // Selected only when the relay's own switch is on.
            tunnel_protocol::HTTP_BODY_ZSTD_FEATURE.to_owned(),
            tunnel_protocol::http_open::FEATURE.to_owned(),
        ];
        let registration = fixture
            .handle
            .register_forwarded_control(identity, DEVICE_SPKI.to_owned(), hello)
            .await
            .expect("admit M2 control session");
        let key = registration.key.clone();
        let mut control_rx = registration.rx;
        let ticket = match wire::parse_control(registration.welcome.as_bytes()).expect("WELCOME") {
            ControlMessage::Welcome(welcome) => welcome.attachment_ticket,
            other => panic!("unexpected registration response: {other:?}"),
        };
        // Resolved again: the control admission advanced the owner epoch.
        let data_identity = fixture
            .catalog
            .resolve_device(DEVICE_SPKI, Utc::now())
            .await
            .expect("resolve data device")
            .expect("data device identity");
        let data = fixture
            .handle
            .attach_forwarded_data(data_identity, DEVICE_SPKI.to_owned(), ticket)
            .await
            .expect("attach data carrier");
        let mut data_rx = data.rx;
        drain_queues(&mut control_rx, &mut data_rx).await;

        // The ingress relay: its own actor, the shared catalog, and the
        // fixture's runtime as its peer path to the owner.
        let caller_auth = ingress_auth.unwrap_or_else(|| {
            Arc::new(tunnel_catalog::CallerAuth::oidc(oidc).expect("ingress policy"))
        });
        let mut options = RelayOptions::new_with_caller_auth(Arc::clone(&caller_auth));
        options.node_id = SOURCE_NODE.to_owned();
        options.boot_id = SOURCE_BOOT.to_owned();
        options.deployment_incarnation = DEPLOYMENT_INCARNATION.to_owned();
        if silent {
            options.limits.operation_timeout = SILENT_OWNER_TIMEOUT;
            // So that a call finds out whether the one before it has ended.
            options.limits.max_pending_operations = 1;
        }
        let limits = options.limits.clone();
        let ingress = RelayHandle::spawn(options, fixture.catalog.clone());
        let router = consumer_router_with_caller_auth_and_peer_and_barriers(
            ingress.clone(),
            fixture.catalog.clone(),
            Arc::clone(&caller_auth),
            limits,
            Some(Arc::clone(&fixture.runtime)),
            None,
            None,
            Some(exports()),
            crate::health::ReadinessChecks::default(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let served = router.clone();
        tokio::spawn(async move {
            axum::serve(listener, served.into_make_service())
                .await
                .expect("ingress consumer router");
        });
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("cleanup".to_owned());
        let token = encode(
            &header,
            &Claims {
                iss: ISSUER.to_owned(),
                sub: SUBJECT.to_owned(),
                aud: AUDIENCE.to_owned(),
                exp: usize::try_from(Utc::now().timestamp() + 120).expect("exp"),
                scope: format!(
                    "{} {}",
                    crate::ECHO_OPERATION,
                    crate::HTTP_FORWARD_OPERATION
                ),
            },
            &fixture.consumer_signer,
        )
        .expect("OIDC token");
        Self {
            fixture,
            ingress,
            key,
            control_rx,
            carrier: data.carrier,
            data_rx,
            router,
            address,
            token,
            caller_auth,
        }
    }

    /// Wait for the OPEN the owner queued for the forwarded stream and have
    /// the connector refuse that exact OPEN with `refusal`; with `freeze`, the
    /// owner's session is first frozen with the OPEN in the roster. Returns
    /// the OPEN.
    async fn refuse_open(&mut self, refusal: OpenRefusal, freeze: bool) -> tunnel_protocol::Open {
        let open = self.next_open().await;
        if freeze {
            self.fixture
                .handle
                .enter_rotation_freeze_for_test(self.key.clone())
                .await;
        }
        self.refuse(&open, refusal).await;
        open
    }

    /// The next OPEN that the owner queues for the connector.
    async fn next_open(&mut self) -> tunnel_protocol::Open {
        timeout(BUDGET, async {
            loop {
                match self.control_rx.recv().await.expect("control stays live") {
                    ControlOutbound::Text(text) => {
                        let (text, mut charge) = text.into_parts();
                        charge.release();
                        if let ControlMessage::Open(open) =
                            wire::parse_control(text.as_bytes()).expect("control message")
                        {
                            return open;
                        }
                    }
                    ControlOutbound::Close => {}
                }
            }
        })
        .await
        .expect("the forwarded stream's OPEN is queued at the owner")
    }

    /// How many more OPENs the owner has queued by now.
    fn more_opens(&mut self) -> usize {
        let mut opens = 0;
        while let Ok(message) = self.control_rx.try_recv() {
            let ControlOutbound::Text(text) = message else {
                continue;
            };
            let (text, mut charge) = text.into_parts();
            charge.release();
            let message = wire::parse_control(text.as_bytes()).expect("control message");
            opens += usize::from(matches!(message, ControlMessage::Open(_)));
        }
        opens
    }

    async fn refuse(&self, open: &tunnel_protocol::Open, refusal: OpenRefusal) {
        self.fixture
            .handle
            .inbound_control(
                self.key.clone(),
                ControlMessage::Rejected(Rejected::new(
                    "peer-route-test-refusal",
                    open.message_id.clone(),
                    self.key.session_id.clone(),
                    self.key.epoch,
                    open.stream_id,
                    open.operation_id.clone(),
                    refusal.code(),
                    refusal.reason(),
                )),
            )
            .await
            .expect("the connector's REJECTED is delivered");
    }

    /// Open a consumer echo stream on the ingress.
    async fn echo_stream(&self) -> tokio_tungstenite::WebSocketStream<TcpStream> {
        self.echo_stream_with_context(None).await
    }

    async fn echo_stream_with_context(
        &self,
        context: Option<&'static str>,
    ) -> tokio_tungstenite::WebSocketStream<TcpStream> {
        let mut request = format!(
            "ws://{}/v1/devices/{}/services/{}/stream",
            self.address,
            device_id(),
            service_id()
        )
        .into_client_request()
        .expect("client request");
        let headers = request.headers_mut();
        if let Some(context) = context {
            headers.insert("user-context", HeaderValue::from_static(context));
        }
        headers.insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {}", self.token)).expect("header"),
        );
        headers.insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_str(ECHO_STREAM_SUBPROTOCOL).expect("header"),
        );
        let socket = TcpStream::connect(self.address).await.expect("connect");
        let (stream, response) = timeout(BUDGET, tokio_tungstenite::client_async(request, socket))
            .await
            .expect("upgrade in time")
            .expect("upgrade accepted");
        assert_eq!(response.status(), 101);
        stream
    }

    /// Send one `http-forward/1` request to the ingress, have the owner's
    /// connector refuse its OPEN, and return the response head and body.
    async fn http_forward_refused(
        &mut self,
        refusal: OpenRefusal,
        freeze: bool,
    ) -> (String, serde_json::Value) {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let request = format!(
            "POST /v1/devices/{}/services/{}/http/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Connection: close\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
             MCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\n\r\n{body}",
            device_id(),
            http_service_id(),
            self.token,
            body.len(),
        );
        let mut socket = TcpStream::connect(self.address).await.expect("connect");
        socket
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        self.refuse_open(refusal, freeze).await;
        let mut response = Vec::new();
        timeout(BUDGET, socket.read_to_end(&mut response))
            .await
            .expect("answered in time")
            .expect("read response");
        let response = String::from_utf8(response).expect("UTF-8 response");
        let (head, body) = response.split_once("\r\n\r\n").expect("head and body");
        (
            head.to_owned(),
            serde_json::from_str(body).unwrap_or_else(|_| panic!("JSON body: {body}")),
        )
    }

    async fn shutdown(self) {
        self.ingress.shutdown().await.expect("ingress shutdown");
        self.fixture.shutdown().await;
    }
}

/// The close frame a consumer WebSocket ends with.
async fn close_of(
    mut stream: tokio_tungstenite::WebSocketStream<TcpStream>,
) -> Option<(u16, String)> {
    timeout(BUDGET, async {
        while let Some(message) = stream.next().await {
            match message {
                Ok(WsMessage::Close(frame)) => {
                    return frame.map(|frame| (u16::from(frame.code), frame.reason.to_string()));
                }
                Ok(_) => {}
                Err(error) => panic!("socket failed before its close: {error}"),
            }
        }
        panic!("socket ended without a close frame")
    })
    .await
    .expect("closed in time")
}

/// M6-C213: a forwarded echo stream whose OPEN the owner's connector refuses
/// closes the ingress's consumer with the owner's coded close: 1013
/// `ROTATION_FREEZE` for `GOAWAY` inside a freeze, 1011 `DEVICE_REJECTED`
/// and 1013 `RESOURCE_EXHAUSTED` outside one.
#[tokio::test]
async fn m6c213_route_forwarded_echo_stream_refused_closes_with_the_owners_code() {
    use tunnel_protocol::open_refusal::{CONNECTOR_DRAINING, EXPORT_NOT_ALLOWLISTED, STREAM_LIMIT};
    for (label, refusal, freeze, expected) in [
        (
            "m6c213-echo-freeze",
            CONNECTOR_DRAINING,
            true,
            (1013, "ROTATION_FREEZE"),
        ),
        (
            "m6c213-echo-rejected",
            EXPORT_NOT_ALLOWLISTED,
            false,
            (1011, "DEVICE_REJECTED"),
        ),
        (
            "m6c213-echo-capacity",
            STREAM_LIMIT,
            false,
            (1013, "RESOURCE_EXHAUSTED"),
        ),
    ] {
        let mut relays = TwoRelays::start(label).await;
        let socket = relays.echo_stream().await;
        relays.refuse_open(refusal, freeze).await;
        assert_eq!(
            close_of(socket).await,
            Some((expected.0, expected.1.to_owned())),
            "{label}"
        );
        relays.shutdown().await;
    }
}

/// A completed OPEN and a valid authorization distinguish an impossible
/// DATA reservation from a connector's refusal of the OPEN itself.
#[tokio::test]
async fn forwarded_echo_pre_dispatch_overload_reaches_the_consumer_without_sending_data() {
    // After the control reserve, 128 KiB remains. Replay plus both encoded
    // frames of a maximum-size record exceed it by 136 bytes.
    let mut relays = TwoRelays::start_with(
        "echo-write-overload",
        crate::RelayLimits {
            max_queue_bytes: 256 * 1024,
            ..Default::default()
        },
    )
    .await;
    let socket = relays.echo_stream().await;
    let open = relays.next_open().await;
    crate::http::rotation_refusal_route_tests::assert_echo_write_overload(
        &relays.fixture.handle,
        &relays.key,
        open,
        socket,
        &mut relays.data_rx,
        // Stay inside the peer fixture's chunk limit even with the prefix.
        32 * 1024,
    )
    .await;
    relays.shutdown().await;
}

/// M6-C213: a forwarded `http-forward/1` request whose OPEN the owner's
/// connector refuses `GOAWAY` inside a freeze answers the ingress's consumer
/// the retryable `503 ROTATION_FREEZE`/`not_dispatched`, as the owner's local
/// consumer is answered.
#[tokio::test]
async fn m6c213_route_forwarded_http_forward_refused_during_a_freeze_is_503_rotation_freeze() {
    let mut relays = TwoRelays::start("m6c213-http-freeze").await;
    let (head, body) = relays
        .http_forward_refused(tunnel_protocol::open_refusal::CONNECTOR_DRAINING, true)
        .await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}\n{body}");
    assert!(
        head.lines()
            .any(|line| line.eq_ignore_ascii_case("retry-after: 1")),
        "{head}"
    );
    assert_eq!(body["code"], "ROTATION_FREEZE");
    assert_eq!(body["execution"], "not_dispatched");
    assert_eq!(body["retryable"], true);
    assert_eq!(body["retry_after_ms"], 250);
    relays.shutdown().await;
}

/// M6-C213 with M6-C215: refusals outside a freeze cross the hop too:
/// `503 DEVICE_REJECTED` and the retryable `503 RESOURCE_EXHAUSTED`, both
/// `not_dispatched`.
#[tokio::test]
async fn m6c213_route_forwarded_http_forward_refused_outside_a_freeze_keeps_its_code() {
    use tunnel_protocol::open_refusal::{EXPORT_NOT_ALLOWLISTED, STREAM_LIMIT};
    for (label, refusal, code, retry_after) in [
        (
            "m6c213-http-rejected",
            EXPORT_NOT_ALLOWLISTED,
            "DEVICE_REJECTED",
            false,
        ),
        (
            "m6c213-http-capacity",
            STREAM_LIMIT,
            "RESOURCE_EXHAUSTED",
            true,
        ),
    ] {
        let mut relays = TwoRelays::start(label).await;
        let (head, body) = relays.http_forward_refused(refusal, false).await;
        assert!(head.starts_with("HTTP/1.1 503"), "{label}: {head}\n{body}");
        assert_eq!(
            head.lines()
                .any(|line| line.eq_ignore_ascii_case("retry-after: 1")),
            retry_after,
            "{label}: {head}"
        );
        assert_eq!(body["code"], code, "{label}");
        assert_eq!(body["execution"], "not_dispatched", "{label}");
        relays.shutdown().await;
    }
}

/// M6-C213: a record the ingress's consumer wrote before the refusal, parked
/// at the owner behind the pending OPEN, does not turn the owner's answer
/// into a bare reset: the actor answers that write `not_dispatched`, and the
/// ingress's consumer still gets the coded close.
#[tokio::test]
async fn m6c213_route_forwarded_echo_stream_with_a_parked_record_still_gets_the_coded_close() {
    let mut relays = TwoRelays::start("m6c213-echo-parked").await;
    let mut socket = relays.echo_stream().await;
    let body = b"m6c213-synthetic";
    let mut record = u32::try_from(body.len())
        .expect("record length")
        .to_be_bytes()
        .to_vec();
    record.extend_from_slice(body);
    futures_util::SinkExt::send(&mut socket, WsMessage::Binary(record.into()))
        .await
        .expect("send the record");
    // The record is parked at the owner (charged to the stream's queue)
    // before the connector refuses the OPEN.
    let parked = wait_snapshot(&relays.fixture.handle, |snapshot| {
        find_session(snapshot, device_id()).is_some_and(|session| {
            session
                .streams
                .iter()
                .any(|stream| !stream.terminal && stream.queue_bytes > 0)
        })
    })
    .await;
    assert!(find_session(&parked, device_id()).is_some());
    relays
        .refuse_open(tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED, false)
        .await;
    assert_eq!(
        close_of(socket).await,
        Some((1011, "DEVICE_REJECTED".to_owned()))
    );
    relays.shutdown().await;
}

impl TwoRelays {
    /// Task row M6-C144: end the owner's device session and then give this
    /// owner relay a fresh, live owner claim with no device session behind
    /// it -- the window in which the ingress has resolved the owner and the
    /// owner has since lost the device.  The ingress has not resolved a route
    /// yet, so its first lookup finds this claim.
    async fn lose_the_device_but_keep_an_owner_claim(&mut self, label: &str) {
        assert!(
            self.fixture
                .handle
                .disconnect_control(self.key.clone())
                .await
        );
        timeout(BUDGET, async {
            loop {
                let snapshot = self
                    .fixture
                    .handle
                    .snapshot()
                    .await
                    .expect("owner snapshot");
                let released = self
                    .fixture
                    .catalog
                    .current_owner(tenant_id(), device_id(), Utc::now())
                    .await
                    .expect("read the owner claim")
                    .is_none();
                if find_session(&snapshot, device_id()).is_none() && released {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the owner's device session ends and its claim is released");
        self.fixture
            .catalog
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: DEPLOYMENT_INCARNATION.to_owned(),
                tenant_id: tenant_id(),
                device_id: device_id(),
                node_id: DESTINATION_NODE.to_owned(),
                boot_id: DESTINATION_BOOT.to_owned(),
                session_id: format!("{label}-claim-without-session"),
                lease_expires_at: Utc::now() + ChronoDuration::minutes(5),
            })
            .await
            .expect("claim the owner with no device session");
    }

    /// Send one `http-forward/1` request to the ingress and return the
    /// response head and body, with no connector involvement.
    async fn http_forward_answer(&self) -> (String, serde_json::Value) {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let request = format!(
            "POST /v1/devices/{}/services/{}/http/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Connection: close\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
             MCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\n\r\n{body}",
            device_id(),
            http_service_id(),
            self.token,
            body.len(),
        );
        let mut socket = TcpStream::connect(self.address).await.expect("connect");
        socket
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        let mut response = Vec::new();
        timeout(BUDGET, socket.read_to_end(&mut response))
            .await
            .expect("answered in time")
            .expect("read response");
        let response = String::from_utf8(response).expect("UTF-8 response");
        let (head, body) = response.split_once("\r\n\r\n").expect("head and body");
        (
            head.to_owned(),
            serde_json::from_str(body).unwrap_or_else(|_| panic!("JSON body: {body}")),
        )
    }
}

/// Task row M6-C144, the cluster-owner arm of `handle_peer_http_stream`: the
/// ingress resolved this relay as the device's owner, but the owner holds no
/// device session.  The owner must answer the retryable owner-not-ready
/// refusal, so the ingress's consumer gets `503 PEER_UNAVAILABLE`
/// `not_dispatched` -- not a closed exchange reported as `unknown`.
#[tokio::test]
async fn m6c144_forwarded_http_forward_to_an_owner_without_the_device_is_retryable_not_dispatched()
{
    let mut relays = TwoRelays::start("m6c144-http").await;
    relays
        .lose_the_device_but_keep_an_owner_claim("m6c144-http")
        .await;
    let (head, body) = relays.http_forward_answer().await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}\n{body}");
    assert_eq!(body["code"], "PEER_UNAVAILABLE", "{head}\n{body}");
    assert_eq!(body["execution"], "not_dispatched", "{head}\n{body}");
    assert_eq!(body["retryable"], true, "{head}\n{body}");
    relays.shutdown().await;
}

/// Task row M6-C144, the cluster-owner arm of the forwarded echo stream
/// (`handle_peer_consumer_stream`), added after review of #187: the same
/// state refuses the ingress's consumer before the upgrade with the
/// retryable `503 PEER_UNAVAILABLE` `not_dispatched` answer, not an
/// `unknown` outcome.
#[tokio::test]
async fn m6c144_forwarded_echo_stream_to_an_owner_without_the_device_is_retryable_not_dispatched() {
    let mut relays = TwoRelays::start("m6c144-echo").await;
    relays
        .lose_the_device_but_keep_an_owner_claim("m6c144-echo")
        .await;
    let mut request = format!(
        "ws://{}/v1/devices/{}/services/{}/stream",
        relays.address,
        device_id(),
        service_id()
    )
    .into_client_request()
    .expect("client request");
    let headers = request.headers_mut();
    headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", relays.token)).expect("header"),
    );
    headers.insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_str(ECHO_STREAM_SUBPROTOCOL).expect("header"),
    );
    let socket = TcpStream::connect(relays.address).await.expect("connect");
    let refused = timeout(BUDGET, tokio_tungstenite::client_async(request, socket))
        .await
        .expect("answered in time")
        .expect_err("the upgrade must be refused, not accepted");
    let tokio_tungstenite::tungstenite::Error::Http(response) = refused else {
        panic!("expected an HTTP refusal, got {refused:?}");
    };
    assert_eq!(response.status(), 503);
    let body: serde_json::Value =
        serde_json::from_slice(response.body().as_deref().expect("refusal body"))
            .expect("JSON refusal body");
    assert_eq!(body["code"], "PEER_UNAVAILABLE", "{body}");
    assert_eq!(body["execution"], "not_dispatched", "{body}");
    assert_eq!(body["retryable"], true, "{body}");
    relays.shutdown().await;
}

/// Task row MPATH-02: the request leaves with the envelope instead of a round
/// trip after it, so an owner that answers nothing until it has read the
/// request still gets it.  The owner's refusal is then the consumer's answer.
#[tokio::test]
async fn mpath02_a_forwarded_request_does_not_wait_for_the_owners_answer() {
    let (first, mut firsts) = mpsc::unbounded_channel();
    let relays = TwoRelays::start_answering(
        "mpath02-early",
        crate::RelayLimits::default(),
        OwnerAnswers::AfterTheRequest(first),
    )
    .await;
    let (head, body) = relays.http_forward_answer().await;
    let record = firsts
        .try_recv()
        .expect("the owner answered after it read")
        .expect("the request came before the answer");
    assert!(!record.into_released_body().is_empty());
    assert!(head.starts_with("HTTP/1.1 403"), "{head}\n{body}");
    assert_eq!(body["code"], "FORBIDDEN", "{head}\n{body}");
    assert_eq!(body["execution"], "not_dispatched", "{head}\n{body}");
    relays.shutdown().await;
}

impl TwoRelays {
    async fn with_a_silent_owner(label: &str) -> (Self, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let answers = OwnerAnswers::Never(Arc::clone(&asked));
        let relays = Self::start_answering(label, crate::RelayLimits::default(), answers).await;
        (relays, asked)
    }

    /// The one exchange the ingress recorded.
    async fn recorded(&self) -> crate::http_forward_diagnostics::HttpExchangeRecord {
        timeout(BUDGET, async {
            loop {
                let snapshot = self
                    .ingress
                    .http_forward_diagnostics()
                    .snapshot(&OwnerRecords::default());
                if let Some(record) = snapshot.exchanges.into_iter().next() {
                    return record;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the ingress records the exchange")
    }
}

/// Task row MPATH-02: a request that left with its envelope and was never
/// answered may have run.  The consumer is told so, the ingress keeps the
/// exchange's record, and the request is not sent again.
#[tokio::test]
async fn mpath02_an_owner_that_never_answers_leaves_the_outcome_unknown() {
    let (relays, asked) = TwoRelays::with_a_silent_owner("mpath02-silent").await;
    let (head, body) = relays.http_forward_answer().await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}\n{body}");
    assert_eq!(body["code"], "PEER_UNAVAILABLE", "{head}\n{body}");
    assert_eq!(body["execution"], "unknown", "{head}\n{body}");
    let record = relays.recorded().await;
    assert_eq!(record.role, "ingress_remote", "{record:?}");
    assert!(record.error_code.is_some(), "{record:?}");
    assert_ne!(record.execution, "not_dispatched", "{record:?}");
    assert_eq!(asked.load(Ordering::Acquire), 1, "sent once");
    relays.shutdown().await;
}

/// Task row MPATH-02: a call that has already failed at the ingress, here by a
/// body that breaks off, is answered at once.  It does not wait for the owner.
#[tokio::test]
async fn mpath02_a_broken_request_is_answered_before_a_silent_owner() {
    let (relays, asked) = TwoRelays::with_a_silent_owner("mpath02-broken").await;
    let request = format!(
        "POST /v1/devices/{}/services/{}/http/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Connection: close\r\nAuthorization: Bearer {}\r\n\
         Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
         MCP-Protocol-Version: 2026-07-28\r\nTransfer-Encoding: chunked\r\n\r\n\
         1\r\n{{\r\nnot a chunk\r\n",
        device_id(),
        http_service_id(),
        relays.token,
    );
    let started = tokio::time::Instant::now();
    let (status, _, body) = relays.raw(request).await;
    assert!(started.elapsed() < SILENT_OWNER_TIMEOUT, "{body}");
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["execution"], "unknown", "{body}");
    let record = relays.recorded().await;
    assert!(record.error_code.is_some(), "{record:?}");
    assert_eq!(asked.load(Ordering::Acquire), 1, "sent once");
    relays.shutdown().await;
}

impl TwoRelays {
    /// Begin a call whose body has `size` bytes, and wait until the owner has
    /// its envelope. Dropping the future is what a server does with the call
    /// of a caller that left.
    async fn ask_a_silent_owner(
        &self,
        asked: &AtomicUsize,
        size: usize,
    ) -> impl Future<Output = StatusCode> + use<> {
        use tower::ServiceExt as _;
        let before = asked.load(Ordering::Acquire);
        let path = format!(
            "/v1/devices/{}/services/{}/http/mcp",
            device_id(),
            http_service_id()
        );
        let mut body = br#"{"jsonrpc":"2.0","id":1,"method":"ping","p":""#.to_vec();
        body.resize(size - 2, b'x');
        body.extend(br#""}"#);
        let request = Request::post(path)
            .header("host", "127.0.0.1")
            .header("authorization", format!("Bearer {}", self.token))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2026-07-28")
            .header("content-length", size)
            .body(axum::body::Body::from(body))
            .expect("request");
        let mut call = Box::pin(self.router.clone().oneshot(request));
        tokio::select! {
            early = &mut call => panic!("{size}: answered early: {early:?}"),
            () = async {
                while asked.load(Ordering::Acquire) == before {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                // The whole body, and what ends it, wait behind the answer.
                tokio::time::sleep(Duration::from_millis(100)).await;
            } => {}
        }
        async move { call.await.expect("infallible").status() }
    }
}

/// Task row MPATH-05: a caller that leaves takes its call along, also when
/// more of it waits for the owner's answer than may leave before that. Its
/// place, and what it held of the connection between the relays, are free long
/// before the owner's time to answer is over.
#[tokio::test]
async fn mpath05_a_caller_that_leaves_before_the_answer_ends_its_call() {
    for size in [100, 16_000, 16_384, 40_000, 400_000] {
        let (relays, asked) = TwoRelays::with_a_silent_owner("mpath05-leaves").await;
        let live = || {
            let diagnostics = relays.ingress.http_forward_diagnostics();
            diagnostics
                .snapshot(&OwnerRecords::default())
                .live_peer_hops
                .len()
        };
        let caller = relays.ask_a_silent_owner(&asked, size).await;
        assert_eq!(live(), 1, "{size}");
        drop(caller);
        timeout(SILENT_OWNER_TIMEOUT / 3, async {
            while live() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{size}: the call outlives its caller"));
        // This relay has one place for a call.
        drop(relays.ask_a_silent_owner(&asked, 100).await);
        relays.shutdown().await;
    }
}

/// Task row MPATH-02: a stopping relay resets a request that it never looked
/// at with `H3_REQUEST_REJECTED`.  The caller hears `not_dispatched`, and the
/// ingress records no exchange that would call it unknown.  Any other reset
/// can follow a dispatch, so there both say unknown.
#[tokio::test]
async fn mpath02_the_record_agrees_with_the_answer_when_the_owner_resets_a_request() {
    for (code, execution) in [
        (h3::error::Code::H3_REQUEST_REJECTED, "not_dispatched"),
        (h3::error::Code::H3_REQUEST_CANCELLED, "unknown"),
    ] {
        let mut relays = TwoRelays::start("mpath02-reset").await;
        let owner = relays.fixture.reset_the_next_request(code).await;
        let (head, body) = relays.http_forward_answer().await;
        assert!(head.starts_with("HTTP/1.1 503"), "{code:?}: {head}\n{body}");
        assert_eq!(body["code"], "PEER_UNAVAILABLE", "{code:?}: {head}\n{body}");
        assert_eq!(body["execution"], execution, "{code:?}: {head}\n{body}");
        // The hop leaves the live list just before its exchange is recorded.
        timeout(BUDGET, async {
            let diagnostics = relays.ingress.http_forward_diagnostics();
            while !diagnostics
                .snapshot(&OwnerRecords::default())
                .live_peer_hops
                .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the hop ends");
        if execution == "unknown" {
            let record = relays.recorded().await;
            assert_ne!(record.execution, "not_dispatched", "{record:?}");
        } else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let exchanges = relays
                .ingress
                .http_forward_diagnostics()
                .snapshot(&OwnerRecords::default())
                .exchanges;
            assert!(exchanges.is_empty(), "{exchanges:?}");
        }
        assert!(!owner.is_finished(), "the request was not sent again");
        owner.abort();
        relays.shutdown().await;
    }
}

/// Task row MPATH-01: an owner whose catalog fails the read of a request's
/// consumer refuses at once, as retryable.  It does not wait on the same
/// catalog again for the owner.
#[tokio::test]
async fn mpath01_a_failed_consumer_read_is_not_followed_by_an_owner_read() {
    let slot = Arc::default();
    let answers = OwnerAnswers::WithoutConsumers(Arc::clone(&slot));
    let relays =
        TwoRelays::start_answering("mpath01-failing", crate::RelayLimits::default(), answers).await;
    let (head, body) = relays.http_forward_answer().await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}\n{body}");
    assert_eq!(body["code"], "PEER_UNAVAILABLE", "{head}\n{body}");
    assert_eq!(body["execution"], "not_dispatched", "{head}\n{body}");
    assert_eq!(body["retryable"], true, "{head}\n{body}");
    assert_eq!(slot.get().expect("the owner's catalog").owner_reads(), 0);
    relays.shutdown().await;
}

/// The owner's read of its own claim takes longer than that claim still lasts.
/// It is judged when the answer is there, so this relay is no owner any more.
#[tokio::test]
async fn an_owner_whose_lease_ends_during_its_own_read_refuses_the_request() {
    let slot = Arc::default();
    let answers = OwnerAnswers::Held(Arc::clone(&slot));
    let mut relays =
        TwoRelays::start_answering("lease-ends", crate::RelayLimits::default(), answers).await;
    relays
        .lose_the_device_but_keep_an_owner_claim("lease-ends")
        .await;
    let catalog = &relays.fixture.catalog;
    let owner = catalog
        .current_owner(tenant_id(), device_id(), Utc::now())
        .await
        .expect("read the owner")
        .expect("an owner");
    let ends = Utc::now() + ChronoDuration::milliseconds(700);
    assert!(
        catalog
            .renew_owner(&owner.token, ends)
            .await
            .expect("shorten the lease")
    );
    let held = slot.get().expect("the owner's catalog");
    held.hold(OWNERS);
    let release = async {
        held.until_held(1).await;
        assert!(Utc::now() < ends, "the owner read its claim while it held");
        tokio::time::sleep(Duration::from_millis(750)).await;
        held.release(OWNERS);
    };
    let ((head, body), ()) = tokio::join!(relays.http_forward_answer(), release);
    assert!(head.starts_with("HTTP/1.1 503"), "{head}\n{body}");
    assert_eq!(body["execution"], "not_dispatched", "{head}\n{body}");
    let snapshot = relays.fixture.handle.snapshot().await.expect("snapshot");
    assert_eq!(
        snapshot.peer_fault_diagnostics.stage_counts.get("lease"),
        Some(&1),
        "refused for the lease, before the grant is read"
    );
    relays.shutdown().await;
}

// ---- M6-C147: no live owner is the device being offline --------------------

pub(super) const STRANGER: &str = "peer-refusal-stranger";

pub(super) fn stranger_id() -> Uuid {
    Uuid::from_u128(0x2200_0000_0000_0000_0000_0000_0000_00c7)
}

/// One answer as a caller sees it: status, `Retry-After` presence and body.
type Answer = (u16, bool, serde_json::Value);

impl TwoRelays {
    /// A second tenant member with no grant on the device.
    pub(super) async fn seed_a_member_without_a_grant(&self) {
        let mut stranger = super::super::catalog_fixture(Utc::now());
        stranger.tenants.clear();
        stranger.devices.clear();
        stranger.credentials.clear();
        stranger.services.clear();
        stranger.grants.clear();
        stranger.users = vec![UserRecord {
            user_id: stranger_id(),
            display_name: "peer refusal stranger".to_owned(),
        }];
        stranger.identities = vec![PrincipalIdentity {
            issuer: ISSUER.to_owned(),
            subject: STRANGER.to_owned(),
            user_id: stranger_id(),
        }];
        stranger.memberships = vec![CatalogMembershipRecord {
            tenant_id: tenant_id(),
            user_id: stranger_id(),
            role: tunnel_catalog::MembershipRole::Member,
            active: true,
        }];
        self.fixture
            .catalog
            .seed_fixture(&stranger)
            .await
            .expect("seed the member without a grant");
    }

    pub(super) fn token_for(&self, subject: &str) -> String {
        self.token_naming(
            subject,
            &[crate::ECHO_OPERATION, crate::HTTP_FORWARD_OPERATION],
        )
    }

    pub(super) fn token_naming(&self, subject: &str, operations: &[&str]) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("cleanup".to_owned());
        encode(
            &header,
            &Claims {
                iss: ISSUER.to_owned(),
                sub: subject.to_owned(),
                aud: AUDIENCE.to_owned(),
                exp: usize::try_from(Utc::now().timestamp() + 120).expect("exp"),
                scope: operations.join(" "),
            },
            &self.fixture.consumer_signer,
        )
        .expect("OIDC token")
    }

    /// End the owner's device session and wait until its owner claim is
    /// released: the device then has no live owner anywhere in the cluster.
    async fn take_the_device_offline(&mut self) {
        assert!(
            self.fixture
                .handle
                .disconnect_control(self.key.clone())
                .await
        );
        timeout(BUDGET, async {
            loop {
                let snapshot = self
                    .fixture
                    .handle
                    .snapshot()
                    .await
                    .expect("owner snapshot");
                let released = self
                    .fixture
                    .catalog
                    .current_owner(tenant_id(), device_id(), Utc::now())
                    .await
                    .expect("read the owner claim")
                    .is_none();
                if find_session(&snapshot, device_id()).is_none() && released {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the owner's device session ends and its claim is released");
    }

    async fn raw(&self, request: String) -> Answer {
        let mut socket = TcpStream::connect(self.address).await.expect("connect");
        socket
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        let mut response = Vec::new();
        timeout(BUDGET, socket.read_to_end(&mut response))
            .await
            .expect("answered in time")
            .expect("read response");
        let response = String::from_utf8(response).expect("UTF-8 response");
        let (head, body) = response.split_once("\r\n\r\n").expect("head and body");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("status");
        (
            status,
            head.to_ascii_lowercase().contains("\r\nretry-after:"),
            serde_json::from_str(body).unwrap_or_else(|_| serde_json::json!({"raw": body})),
        )
    }

    async fn echo_answer(&self, device: Uuid, service: Uuid, token: &str) -> Answer {
        let body = "m6c147";
        self.raw(format!(
            "POST /v1/devices/{device}/services/{service}/echo HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Connection: close\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
        ))
        .await
    }

    async fn forward_answer(&self, device: Uuid, service: Uuid, token: &str) -> Answer {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        self.raw(format!(
            "POST /v1/devices/{device}/services/{service}/http/mcp HTTP/1.1\r\n\
             Host: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
             MCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
        ))
        .await
    }

    /// The echo-stream upgrade's refusal; panics if the upgrade is accepted.
    async fn stream_answer(&self, device: Uuid, service: Uuid, token: &str) -> Answer {
        let mut request = format!(
            "ws://{}/v1/devices/{device}/services/{service}/stream",
            self.address
        )
        .into_client_request()
        .expect("client request");
        let headers = request.headers_mut();
        headers.insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {token}")).expect("header"),
        );
        headers.insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_str(ECHO_STREAM_SUBPROTOCOL).expect("header"),
        );
        let socket = TcpStream::connect(self.address).await.expect("connect");
        let refused = timeout(BUDGET, tokio_tungstenite::client_async(request, socket))
            .await
            .expect("answered in time")
            .expect_err("the upgrade must be refused, not accepted");
        let tokio_tungstenite::tungstenite::Error::Http(response) = refused else {
            panic!("expected an HTTP refusal, got {refused:?}");
        };
        (
            response.status().as_u16(),
            response.headers().contains_key("retry-after"),
            response
                .body()
                .as_deref()
                .and_then(|body| serde_json::from_slice(body).ok())
                .unwrap_or(serde_json::Value::Null),
        )
    }

    /// What callers who are not authorized for the device's services see, on
    /// every route: an unknown device, an invented service on the real
    /// device, and a tenant member with no grant asking for the real services.
    async fn unauthorized_answers(&self) -> Vec<(&'static str, Answer)> {
        let unknown_device = Uuid::from_u128(0x3300_0000_0000_0000_0000_0000_0000_0c47);
        let invented = Uuid::from_u128(0x4400_0000_0000_0000_0000_0000_0000_0c47);
        let granted = self.token.clone();
        let stranger = self.token_for(STRANGER);
        vec![
            (
                "echo, unknown device",
                self.echo_answer(unknown_device, service_id(), &granted)
                    .await,
            ),
            (
                "http-forward, unknown device",
                self.forward_answer(unknown_device, http_service_id(), &granted)
                    .await,
            ),
            (
                "stream, unknown device",
                self.stream_answer(unknown_device, service_id(), &granted)
                    .await,
            ),
            (
                "echo, invented service",
                self.echo_answer(device_id(), invented, &granted).await,
            ),
            (
                "http-forward, invented service",
                self.forward_answer(device_id(), invented, &granted).await,
            ),
            (
                "http-forward, granted echo service",
                self.forward_answer(device_id(), service_id(), &granted)
                    .await,
            ),
            (
                "stream, invented service",
                self.stream_answer(device_id(), invented, &granted).await,
            ),
            (
                "echo, no grant",
                self.echo_answer(device_id(), service_id(), &stranger).await,
            ),
            (
                "http-forward, no grant",
                self.forward_answer(device_id(), http_service_id(), &stranger)
                    .await,
            ),
            (
                "stream, no grant",
                self.stream_answer(device_id(), service_id(), &stranger)
                    .await,
            ),
            (
                "http-forward, no grant, invented service",
                self.forward_answer(device_id(), invented, &stranger).await,
            ),
        ]
    }
}

/// Task row M6-C147: at a cluster ingress, an authorized caller whose device
/// has no live owner gets `503 DEVICE_OFFLINE` `not_dispatched` on the unary
/// echo, the echo stream and `http-forward/1` -- the single relay's answer
/// for a device with no session -- not `503 PEER_UNTRUSTED`.
#[tokio::test]
async fn m6c147_a_device_with_no_live_owner_is_device_offline_on_every_ingress_route() {
    let mut relays = TwoRelays::start("m6c147-offline").await;
    relays.take_the_device_offline().await;
    let token = relays.token.clone();
    let answers = [
        (
            "echo",
            relays.echo_answer(device_id(), service_id(), &token).await,
        ),
        (
            "http-forward",
            relays
                .forward_answer(device_id(), http_service_id(), &token)
                .await,
        ),
        (
            "stream",
            relays
                .stream_answer(device_id(), service_id(), &token)
                .await,
        ),
    ];
    for (route, (status, retry_after, body)) in &answers {
        assert_eq!(*status, 503, "{route}: {body}");
        assert_eq!(body["code"], "DEVICE_OFFLINE", "{route}: {body}");
        assert_eq!(body["execution"], "not_dispatched", "{route}: {body}");
        assert!(
            !retry_after,
            "{route}: the single relay's answer has no hint"
        );
    }
    assert_eq!(answers[0].1, answers[1].1, "echo and http-forward agree");
    assert_eq!(answers[0].1, answers[2].1, "echo and stream agree");
    relays.shutdown().await;
}

/// Task row M6-C147, the oracle check: the offline answer is reached only
/// after authorization.  A caller that is not authorized -- unknown device,
/// invented service, or a tenant member with no grant -- gets the same answer
/// whether the device is online or has no live owner, and that answer is
/// never `DEVICE_OFFLINE`.
#[tokio::test]
async fn m6c147_an_unauthorized_caller_cannot_tell_an_offline_device_from_an_online_one() {
    let mut relays = TwoRelays::start("m6c147-oracle").await;
    relays.seed_a_member_without_a_grant().await;
    let online = relays.unauthorized_answers().await;
    relays.take_the_device_offline().await;
    let offline = relays.unauthorized_answers().await;
    // The authorized caller does see the device go offline, so the
    // comparison above was made across a real state change.
    let token = relays.token.clone();
    let authorized = relays.echo_answer(device_id(), service_id(), &token).await;
    assert_eq!(authorized.2["code"], "DEVICE_OFFLINE", "{}", authorized.2);

    assert_eq!(online.len(), offline.len());
    for ((label, before), (_, after)) in online.iter().zip(&offline) {
        assert_eq!(
            before, after,
            "{label}: the answer must not depend on liveness"
        );
        assert!(
            matches!(before.0, 403 | 404),
            "{label}: an unauthorized caller is refused as such: {before:?}"
        );
        assert_ne!(before.2["code"], "DEVICE_OFFLINE", "{label}: {before:?}");
        assert_ne!(before.2["code"], "PEER_UNTRUSTED", "{label}: {before:?}");
    }
    // A member without a grant cannot tell the real service from an
    // invented one either.
    let by_label = |label: &str| {
        offline
            .iter()
            .find(|(name, _)| *name == label)
            .map(|(_, answer)| answer.clone())
            .expect("labelled answer")
    };
    assert_eq!(
        by_label("http-forward, no grant"),
        by_label("http-forward, no grant, invented service")
    );
    // A valid grant for another service type still cannot reach routing
    // through the combined HTTP visibility and grant lookup.
    let wrong_type = by_label("http-forward, granted echo service");
    assert_eq!(wrong_type.0, 404);
    assert_eq!(wrong_type.2["code"], "SERVICE_NOT_FOUND");
    assert_eq!(wrong_type.2["execution"], "not_dispatched");
    relays.shutdown().await;
}

#[path = "peer_exit_wait_tests.rs"]
mod peer_exit_wait_tests;
