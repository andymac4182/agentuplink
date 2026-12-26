//! BODY_ZSTD records through whole requests: a real consumer connection over
//! TCP, the owner relay reached directly or through a second relay over
//! authenticated HTTP/3, and a stand-in exit that runs the real device
//! bridge. Only the exit's two WebSockets are replaced, by the owner's
//! queues.

use super::*;

use std::collections::BTreeSet;

use crate::{
    actor::{CarrierKey, SessionKey},
    body_zstd::HopOutcome::{self, *},
    http::{
        consumer_router_with_peer_and_barriers,
        forward::{HttpForwardExport, HttpForwardExports},
    },
};
use http_body_util::{BodyExt as _, Full};
use std::sync::OnceLock;
use tokio::net::{TcpListener, TcpStream};
use tunnel_http_bridge::{
    BridgeConfig, ChannelBody, Frame as BridgeFrame, FrameReceiver, FrameSender, channel, serve,
};
use tunnel_http_forward::{
    END_RECORD, Method, Profile, RecordHeader, RecordKind, ResponseHead, encode_response_head,
    proxy, zstd_frame_prefix,
};
use tunnel_protocol::{
    AuthorizationChallenge, Direction, Frame, FrameKind, Open, Opened, StreamState,
};

const BUDGET: Duration = Duration::from_secs(20);
const MCP: &str = "mcp-2026-07-28";
const RECORD_BODY: u8 = RecordKind::Body.code();
const RECORD_BODY_ZSTD: u8 = RecordKind::BodyZstd.code();

/// The services of the one device. All of them name the capability except
/// `Plain`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Service {
    /// An HTTP proxy service whose record allows it.
    Opted,
    /// An HTTP proxy service that did not.
    Plain,
    /// An MCP service whose catalog record was edited by hand to opt in.
    Mcp,
}

impl Service {
    const ALL: [Self; 3] = [Self::Opted, Self::Plain, Self::Mcp];

    fn id(self) -> Uuid {
        Uuid::from_u128(0x4400_0000_0000_0000_0000_0000_0000_0d10 + self as u128)
    }

    fn profile_id(self) -> &'static str {
        match self {
            Self::Opted | Self::Plain => proxy::PROFILE_ID,
            Self::Mcp => MCP,
        }
    }

    fn profile(self) -> Arc<Profile> {
        Arc::new(match self {
            Self::Opted | Self::Plain => proxy::policies(1 << 20, 1 << 22).unwrap(),
            Self::Mcp => tunnel_mcp::McpProfile::V2026_07_28
                .policies(tunnel_mcp::McpLimits::default())
                .unwrap(),
        })
    }

    fn capabilities(self) -> serde_json::Value {
        let mut value =
            serde_json::json!({crate::HTTP_FORWARD_PROFILE_CAPABILITY: self.profile_id()});
        value["http_body_zstd"] = (self != Self::Plain).into();
        value
    }
}

fn exports(services: &[Service]) -> HttpForwardExports {
    services
        .iter()
        .fold(HttpForwardExports::new(), |exports, service| {
            let export = HttpForwardExport::new(service.profile(), BridgeConfig::default());
            exports.with_profile(service.profile_id(), export).unwrap()
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Route {
    /// The consumer calls the relay that owns the device.
    Local,
    /// The consumer calls the other relay.
    Forwarded,
}

/// The three switches a relay pair and an exit have. An old relay or exit
/// behaves on the wire exactly like one with its switch off.
#[derive(Clone, Copy, Debug)]
struct Switches {
    ingress: bool,
    owner: bool,
    exit: bool,
}

const ALL_ON: Switches = Switches {
    ingress: true,
    owner: true,
    exit: true,
};

/// What the exit sends back.
#[derive(Clone)]
enum Reply {
    /// The real device bridge answers with this body.
    Bridge(Bytes),
    /// These records, whatever the stream negotiated.
    Raw(Bytes),
}

/// What the exit saw of one stream.
#[derive(Default)]
struct Served {
    marker: Option<String>,
    /// Payload bytes of the DATA frames in each direction.
    request_wire: Vec<u8>,
    response_wire: Vec<u8>,
    /// The body the exit's handler read.
    request_body: Option<Vec<u8>>,
}

struct LiveStream {
    id: u64,
    state: StreamState,
    to_bridge: FrameSender,
    from_bridge: FrameReceiver,
    unsent: Bytes,
    finished: bool,
    handled: tokio::sync::oneshot::Receiver<Vec<u8>>,
}

impl LiveStream {
    fn send_room(&self) -> usize {
        let sent = self.state.direction(Direction::ConnectorToRelay);
        usize::try_from(sent.send_credit() - sent.sent_bytes()).unwrap()
    }

    async fn next_output(&mut self) -> Option<BridgeFrame> {
        if self.unsent.is_empty() {
            return self.from_bridge.recv().await;
        }
        let take = self
            .unsent
            .len()
            .min(self.send_room())
            .min(tunnel_protocol::MAX_PAYLOAD_LEN);
        Some(BridgeFrame::Data(self.unsent.split_to(take)))
    }
}

/// The exit's end of the owner's control and data queues.
struct Exit {
    handle: RelayHandle,
    key: SessionKey,
    carrier: CarrierKey,
    control_rx: mpsc::Receiver<ControlOutbound>,
    data_rx: mpsc::Receiver<DataOutbound>,
}

impl Exit {
    async fn control(&self, message: ControlMessage) {
        self.handle
            .inbound_control(self.key.clone(), message)
            .await
            .expect("the owner takes control messages");
    }

    async fn data(&self, frame: &Frame) {
        self.handle
            .inbound_data(self.carrier.clone(), frame.encode().unwrap())
            .await
            .expect("the owner takes data frames");
    }

    async fn accept(&self, open: &Open, service: Service, reply: &Reply) -> LiveStream {
        self.control(ControlMessage::Opened(Opened::new(
            format!("{}-opened", open.message_id),
            &open.message_id,
            &open.session_id,
            open.epoch,
            open.stream_id,
            &open.operation_id,
            open.initial_receive_window,
            open.initial_send_window,
        )))
        .await;
        self.control(ControlMessage::AuthorizationChallenge(
            AuthorizationChallenge::new(
                format!("{}-challenge", open.message_id),
                &open.session_id,
                open.epoch,
                open.stream_id,
                format!("challenge-{}", open.stream_id),
                format!("nonce-{}", open.stream_id),
                &open.service_id,
                &open.metadata["permission_digest"],
                open.metadata["grant_revision"].parse().unwrap(),
            ),
        ))
        .await;
        let (to_bridge, mut bridge_in, _) = channel(1 << 22);
        let (bridge_out, from_bridge, _) = channel(1 << 22);
        let (handled_tx, handled) = tokio::sync::oneshot::channel();
        // As the exit does: only the marker turns the records on.
        let marked = open
            .metadata
            .get(tunnel_protocol::HTTP_BODY_ZSTD_KEY)
            .is_some_and(|value| value == tunnel_protocol::HTTP_BODY_ZSTD_V1);
        match reply.clone() {
            Reply::Bridge(body) => {
                tokio::spawn(serve(
                    service.profile(),
                    BridgeConfig::default().with_body_zstd(marked),
                    bridge_in,
                    bridge_out,
                    move |request: Request<ChannelBody>| async move {
                        let read = request.into_body().collect().await.map_err(|_| ())?;
                        let _ = handled_tx.send(read.to_bytes().to_vec());
                        Ok::<_, ()>(
                            http::Response::builder()
                                .header("content-type", "application/json")
                                .body(Full::new(body))
                                .unwrap(),
                        )
                    },
                ));
            }
            Reply::Raw(records) => {
                tokio::spawn(async move {
                    // An answer cannot come before the whole request.
                    while !matches!(bridge_in.recv().await, None | Some(BridgeFrame::Fin)) {}
                    bridge_out.send_data(records).await.unwrap();
                    bridge_out.finish().unwrap();
                    std::future::pending::<()>().await;
                });
            }
        }
        LiveStream {
            id: open.stream_id,
            state: StreamState::with_credits(
                open.stream_id,
                open.initial_send_window,
                open.initial_receive_window,
            )
            .unwrap(),
            to_bridge,
            from_bridge,
            unsent: Bytes::new(),
            finished: false,
            handled,
        }
    }

    /// Serve the next stream until the owner forgets or resets it.
    async fn serve_one(&mut self, service: Service, reply: Reply, served: &mut Served) {
        let mut live: Option<LiveStream> = None;
        loop {
            let ready = live.as_ref().is_some_and(|stream| {
                !stream.finished && (stream.unsent.is_empty() || stream.send_room() > 0)
            });
            tokio::select! {
                item = self.control_rx.recv() => {
                    let Some(ControlOutbound::Text(text)) = item else {
                        panic!("the owner closed the control socket");
                    };
                    let (text, mut charge) = text.into_parts();
                    charge.release();
                    match wire::parse_control(text.as_bytes()).unwrap() {
                        ControlMessage::Open(open) => {
                            served.marker = open
                                .metadata
                                .get(tunnel_protocol::HTTP_BODY_ZSTD_KEY)
                                .cloned();
                            live = Some(self.accept(&open, service, &reply).await);
                        }
                        ControlMessage::StreamForget(forget)
                            if live.as_ref().is_some_and(|stream| stream.id == forget.stream_id) =>
                        {
                            served.request_body = live.unwrap().handled.try_recv().ok();
                            return;
                        }
                        _ => {}
                    }
                }
                item = self.data_rx.recv() => {
                    let Some(DataOutbound::Binary(mut bytes)) = item else {
                        panic!("the owner closed the data socket");
                    };
                    let frame = Frame::decode(bytes.as_slice()).unwrap();
                    bytes.release();
                    let Some(stream) = live.as_mut().filter(|stream| stream.id == frame.stream_id)
                    else {
                        continue;
                    };
                    let inbound = Direction::RelayToConnector;
                    stream.state.receive_frame(inbound, &frame).unwrap();
                    match frame.kind {
                        FrameKind::Data => {
                            stream.state.mark_delivered(inbound, frame.sequence).unwrap();
                            served.request_wire.extend(&frame.payload);
                            let _ = stream.to_bridge.send_data(Bytes::from(frame.payload)).await;
                        }
                        FrameKind::Fin => {
                            stream.state.mark_delivered(inbound, frame.sequence).unwrap();
                            let _ = stream.to_bridge.finish();
                        }
                        FrameKind::Reset => return,
                        _ => continue,
                    }
                    let ack = Frame::ack(
                        self.key.epoch,
                        self.carrier.generation,
                        frame.stream_id,
                        frame.sequence,
                    );
                    self.data(&ack).await;
                }
                output = async { live.as_mut().unwrap().next_output().await }, if ready => {
                    let stream = live.as_mut().unwrap();
                    let direction = Direction::ConnectorToRelay;
                    let sequence = stream.state.direction(direction).last_emitted() + 1;
                    let ack = stream
                        .state
                        .direction(Direction::RelayToConnector)
                        .recv_contiguous();
                    let (epoch, generation) = (self.key.epoch, self.carrier.generation);
                    let frame = match output {
                        Some(BridgeFrame::Data(mut data)) => {
                            let room = stream.send_room().min(tunnel_protocol::MAX_PAYLOAD_LEN);
                            if data.len() > room {
                                stream.unsent = data.split_off(room);
                            }
                            if data.is_empty() {
                                continue;
                            }
                            served.response_wire.extend(&data);
                            Frame::data(epoch, generation, stream.id, sequence, ack, data)
                        }
                        Some(BridgeFrame::Fin) => {
                            Frame::fin(epoch, generation, stream.id, sequence, ack)
                        }
                        // The bridge gave up. The owner's own reset or
                        // forget ends this loop.
                        Some(BridgeFrame::Reset(_)) | None => {
                            stream.finished = true;
                            continue;
                        }
                    };
                    stream.state.send_frame(direction, &frame).unwrap();
                    self.data(&frame).await;
                }
            }
        }
    }
}

struct Bench {
    fixture: H3PeerFixture,
    ingress: RelayHandle,
    /// A consumer listener for each route: one for the HTTP proxy, which
    /// must be alone on its listener, and one for MCP.
    addresses: Vec<(Route, Service, SocketAddr)>,
    exit: Exit,
    token: String,
}

/// What the consumer got: the status, and the body unless it broke off. None
/// when the connection closed before a status, which is how the server ends a
/// response whose body fails at once.
type Answer = Option<(StatusCode, Option<Vec<u8>>)>;

/// An owner that keeps its first `silent` requests and never answers them.
struct SilentAtFirst<H> {
    inner: H,
    silent: AtomicUsize,
    kept: Arc<AtomicUsize>,
}

impl<H: PeerIngressHandler> PeerIngressHandler for SilentAtFirst<H> {
    fn handle(&self, request: InboundPeerRequest) -> PeerIngressHandlerFuture {
        let silent = self
            .silent
            .try_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                left.checked_sub(1)
            });
        if silent.is_err() {
            return self.inner.handle(request);
        }
        let kept = Arc::clone(&self.kept);
        Box::pin(async move {
            // The head came without an answer.
            let (_unanswered, mut recv) = request.split();
            assert!(recv.recv_message().await?.is_some());
            kept.fetch_add(1, Ordering::AcqRel);
            std::future::pending().await
        })
    }
}

impl Bench {
    async fn start(switches: Switches) -> Self {
        Self::start_with_silent(switches, 0, Arc::default()).await
    }

    async fn start_with_silent(switches: Switches, silent: usize, kept: Arc<AtomicUsize>) -> Self {
        let limits = |http_body_zstd| crate::RelayLimits {
            http_body_zstd,
            // Every test here but one calls without naming zstd, and so gets
            // the original bytes all the same.
            http_body_zstd_to_callers: true,
            ..crate::RelayLimits::default()
        };
        // Set once, by the one handler factory call the fixture makes.
        let oidc_slot: Arc<OnceLock<Arc<OidcVerifier>>> = Arc::default();
        let slot = Arc::clone(&oidc_slot);
        let transport = if silent == 0 {
            test_limits()
        } else {
            PeerTransportLimits::default()
        };
        let fixture = H3PeerFixture::new_with_relay_limits(
            transport,
            limits(switches.owner),
            move |runtime, handle, catalog, oidc, _device, returned_errors| {
                assert!(slot.set(Arc::clone(&oidc)).is_ok());
                runtime.server_handler(RecordingHandler {
                    inner: SilentAtFirst {
                        inner: super::super::super::peer_ingress_handler_with_http_forward(
                            handle,
                            catalog,
                            oidc,
                            DESTINATION_NODE.to_owned(),
                            DESTINATION_BOOT.to_owned(),
                            Some(exports(&[Service::Opted, Service::Mcp])),
                        ),
                        silent: AtomicUsize::new(silent),
                        kept,
                    },
                    returned_errors,
                })
            },
        )
        .await;
        let oidc = Arc::clone(oidc_slot.get().unwrap());
        Self::seed(&fixture).await;
        let exit = Self::attach_exit(&fixture, switches.exit).await;

        let mut options = RelayOptions::new(Arc::clone(&oidc));
        options.node_id = SOURCE_NODE.to_owned();
        options.boot_id = SOURCE_BOOT.to_owned();
        options.deployment_incarnation = DEPLOYMENT_INCARNATION.to_owned();
        options.limits = limits(switches.ingress);
        let ingress = RelayHandle::spawn(options, fixture.catalog.clone());
        let mut addresses = Vec::new();
        for (route, profile) in [
            (Route::Local, Service::Opted),
            (Route::Local, Service::Mcp),
            (Route::Forwarded, Service::Opted),
            (Route::Forwarded, Service::Mcp),
        ] {
            let (handle, enabled, peer) = match route {
                Route::Local => (&fixture.handle, switches.owner, None),
                Route::Forwarded => (
                    &ingress,
                    switches.ingress,
                    Some(Arc::clone(&fixture.runtime)),
                ),
            };
            let router = consumer_router_with_peer_and_barriers(
                handle.clone(),
                fixture.catalog.clone(),
                Arc::clone(&oidc),
                limits(enabled),
                peer,
                None,
                None,
                Some(exports(&[profile])),
                crate::health::ReadinessChecks::default(),
            );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            addresses.push((route, profile, listener.local_addr().unwrap()));
            tokio::spawn(async move {
                axum::serve(listener, router.into_make_service())
                    .await
                    .unwrap();
            });
        }
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("cleanup".to_owned());
        let claims = Claims {
            iss: ISSUER.to_owned(),
            sub: SUBJECT.to_owned(),
            aud: AUDIENCE.to_owned(),
            exp: usize::try_from(Utc::now().timestamp() + 120).unwrap(),
            scope: crate::HTTP_FORWARD_OPERATION.to_owned(),
        };
        let token = encode(&header, &claims, &fixture.consumer_signer).unwrap();
        Self {
            fixture,
            ingress,
            addresses,
            exit,
            token,
        }
    }

    async fn seed(fixture: &H3PeerFixture) {
        let now = Utc::now();
        let mut records = super::super::catalog_fixture(now);
        records.tenants.clear();
        records.users.clear();
        records.identities.clear();
        // Only one active membership, so requests need not choose a tenant.
        records.memberships = vec![CatalogMembershipRecord {
            tenant_id: sibling_tenant_id(),
            user_id: user_id(),
            role: tunnel_catalog::MembershipRole::Member,
            active: false,
        }];
        records.devices.clear();
        records.credentials.clear();
        records.services = Service::ALL
            .map(|service| ServiceSpec {
                tenant_id: tenant_id(),
                device_id: device_id(),
                service_id: service.id(),
                service_type: crate::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
                display_name: format!("body zstd {service:?}"),
                capabilities: service.capabilities(),
                version: 1,
                active: true,
            })
            .to_vec();
        records.grants = Service::ALL
            .map(|service| GrantSpec {
                tenant_id: tenant_id(),
                principal_id: user_id(),
                device_id: device_id(),
                service_id: service.id(),
                permissions: PermissionSet {
                    operations: BTreeSet::from([crate::HTTP_FORWARD_OPERATION.to_owned()]),
                },
                constraints: serde_json::json!({}),
                expires_at: Some(now + ChronoDuration::minutes(5)),
                active: true,
            })
            .to_vec();
        fixture.catalog.seed_fixture(&records).await.unwrap();
    }

    async fn attach_exit(fixture: &H3PeerFixture, offer: bool) -> Exit {
        // Resolved again for the data socket: the control admission advances
        // the owner epoch.
        let device = || async {
            fixture
                .catalog
                .resolve_device(DEVICE_SPKI, Utc::now())
                .await
                .unwrap()
                .unwrap()
        };
        let mut hello = Hello::new("body-zstd-hello", device_id().to_string(), 1, 0);
        hello.features = vec![
            wire::M1_PROFILE_FEATURE.to_owned(),
            wire::ORDERED_ROTATION_FEATURE.to_owned(),
            "echo".to_owned(),
        ];
        if offer {
            hello
                .features
                .push(tunnel_protocol::HTTP_BODY_ZSTD_FEATURE.to_owned());
        }
        let control = fixture
            .handle
            .register_forwarded_control(device().await, DEVICE_SPKI.to_owned(), hello)
            .await
            .unwrap();
        let ControlMessage::Welcome(welcome) =
            wire::parse_control(control.welcome.as_bytes()).unwrap()
        else {
            panic!("expected WELCOME");
        };
        let data = fixture
            .handle
            .attach_forwarded_data(
                device().await,
                DEVICE_SPKI.to_owned(),
                welcome.attachment_ticket,
            )
            .await
            .unwrap();
        let mut exit = Exit {
            handle: fixture.handle.clone(),
            key: control.key.clone(),
            carrier: data.carrier.clone(),
            control_rx: control.rx,
            data_rx: data.rx,
        };
        drain_queues(&mut exit.control_rx, &mut exit.data_rx).await;
        exit
    }

    /// One POST from a new consumer connection.
    async fn post(address: SocketAddr, token: &str, service: Service, body: Bytes) -> Answer {
        let (status, _, body) = Self::post_reading(address, token, service, body, "gzip").await?;
        Some((status, body))
    }

    /// As [`Self::post`], from a caller that reads these content codings.
    async fn post_reading(
        address: SocketAddr,
        token: &str,
        service: Service,
        body: Bytes,
        codings: &str,
    ) -> Option<(StatusCode, http::HeaderMap, Option<Vec<u8>>)> {
        let socket = TcpStream::connect(address).await.unwrap();
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(socket))
                .await
                .unwrap();
        tokio::spawn(connection);
        let request = Request::builder()
            .method("POST")
            .header("host", "relay.example.test")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("accept-encoding", codings);
        let request = match service {
            Service::Opted | Service::Plain => request
                .uri("/upload")
                .header(proxy::EXIT_NODE_ID, device_id().to_string())
                .header(proxy::SERVICE_ID, service.id().to_string()),
            Service::Mcp => request
                .uri(format!(
                    "/v1/devices/{}/services/{}/http/mcp",
                    device_id(),
                    service.id()
                ))
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", "2026-07-28"),
        };
        let response = sender
            .send_request(request.body(Full::new(body)).unwrap())
            .await
            .ok()?;
        let (parts, body) = response.into_parts();
        let body = body.collect().await.ok();
        let body = body.map(|body| body.to_bytes().to_vec());
        Some((parts.status, parts.headers, body))
    }

    async fn call(
        &mut self,
        route: Route,
        service: Service,
        body: Bytes,
        reply: Reply,
    ) -> (Answer, Served) {
        let address = self
            .addresses
            .iter()
            .find(|(at, profile, _)| *at == route && profile.profile_id() == service.profile_id())
            .unwrap()
            .2;
        let mut served = Served::default();
        let mut answer = None;
        let done = timeout(BUDGET, async {
            tokio::join!(
                async { answer = Self::post(address, &self.token, service, body).await },
                self.exit.serve_one(service, reply, &mut served)
            )
        })
        .await;
        assert!(
            done.is_ok(),
            "{route:?} {service:?}: answered={:?} request={} response={}",
            answer
                .as_ref()
                .map(|(status, body)| (status, body.as_deref().map(String::from_utf8_lossy))),
            served.request_wire.len(),
            served.response_wire.len()
        );
        (answer, served)
    }

    /// Outcomes counted so far, for the ingress and then the owner.
    fn hops(&self) -> Vec<HopOutcome> {
        let mut seen = Vec::new();
        for handle in [&self.ingress, &self.fixture.handle] {
            let totals = handle.http_forward_diagnostics().body_zstd().totals();
            for (outcome, count) in HopOutcome::ALL.into_iter().zip(totals.hops) {
                seen.extend(std::iter::repeat_n(
                    outcome,
                    usize::try_from(count).unwrap(),
                ));
            }
        }
        seen
    }

    async fn shutdown(self) {
        self.ingress.shutdown().await.unwrap();
        self.fixture.shutdown().await;
    }
}

/// JSON-like text that compresses, then a last third that does not.
fn body(seed: u64, len: usize) -> Bytes {
    let mut state = seed | 1;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut out = Vec::with_capacity(len + 64);
    while out.len() < len {
        if out.len() > len - len / 3 {
            out.extend(next().to_be_bytes());
        } else {
            out.extend(format!("{{\"row\":{},\"state\":\"ready\"}}\n", next() % 1000).bytes());
        }
    }
    out.truncate(len);
    out.into()
}

/// The kinds of the body records in one direction's wire bytes.
fn body_kinds(mut wire: &[u8]) -> BTreeSet<u8> {
    let mut kinds = BTreeSet::new();
    while !wire.is_empty() {
        let len = u32::from_be_bytes(wire[4..8].try_into().unwrap()) as usize;
        if matches!(wire[0], RECORD_BODY | RECORD_BODY_ZSTD) {
            kinds.insert(wire[0]);
        }
        wire = &wire[8 + len..];
    }
    kinds
}

/// Send bodies both ways, and check that they arrive unchanged and are
/// compressed in the tunnel only when `compressed`.
async fn exchange(bench: &mut Bench, route: Route, service: Service, compressed: bool) {
    let label = format!("{route:?} {service:?}");
    // The response is larger than the exit's first credit.
    let (request, response) = (body(3, 90_000), body(5, 300_000));
    let (answer, served) = bench
        .call(
            route,
            service,
            request.clone(),
            Reply::Bridge(response.clone()),
        )
        .await;
    let (status, received) = answer.expect(&label);
    assert_eq!(status, StatusCode::OK, "{label}");
    assert!(received.as_deref() == Some(&response[..]), "{label}");
    assert!(
        served.request_body.as_deref() == Some(&request[..]),
        "{label}"
    );
    assert_eq!(served.marker.is_some(), compressed, "{label}");
    for (wire, original) in [
        (&served.request_wire, &request),
        (&served.response_wire, &response),
    ] {
        let kinds = body_kinds(wire);
        if compressed {
            // The part that does not compress stays plain.
            assert_eq!(
                kinds,
                BTreeSet::from([RECORD_BODY, RECORD_BODY_ZSTD]),
                "{label}"
            );
            assert!(wire.len() < original.len() / 2, "{label}: {}", wire.len());
        } else {
            assert_eq!(kinds, BTreeSet::from([RECORD_BODY]), "{label}");
            assert!(wire.len() > original.len(), "{label}");
        }
    }
}

#[tokio::test]
async fn bodies_stay_plain_for_a_service_whose_record_refuses() {
    let mut bench = Bench::start(ALL_ON).await;
    for route in [Route::Local, Route::Forwarded] {
        for service in Service::ALL {
            exchange(&mut bench, route, service, service == Service::Opted).await;
        }
    }
    assert_eq!(
        bench.hops(),
        [
            IngressSelected,
            IngressNotAsked,
            IngressNotAsked,
            OwnerSelected,
            OwnerNotAsked,
            OwnerNotAsked,
        ]
    );
    bench.shutdown().await;
}

/// A caller that reads zstd gets the exit's own frames, through one relay or
/// two, and what the tunnel carried plain still arrives plain.
#[tokio::test]
async fn a_caller_that_names_zstd_gets_the_frames_as_they_came() {
    let mut bench = Bench::start(ALL_ON).await;
    let original = body(5, 300_000);
    for route in [Route::Local, Route::Forwarded] {
        for service in Service::ALL {
            let packed = service == Service::Opted;
            let address = bench
                .addresses
                .iter()
                .find(|(at, profile, _)| {
                    *at == route && profile.profile_id() == service.profile_id()
                })
                .unwrap()
                .2;
            let mut served = Served::default();
            let reply = Reply::Bridge(original.clone());
            let (answer, ()) = timeout(BUDGET, async {
                tokio::join!(
                    Bench::post_reading(address, &bench.token, service, body(3, 900), "br, zstd"),
                    bench.exit.serve_one(service, reply, &mut served)
                )
            })
            .await
            .unwrap();
            let label = format!("{route:?} {service:?}");
            let (status, headers, received) = answer.expect(&label);
            let received = received.expect(&label);
            assert_eq!(status, StatusCode::OK, "{label}");
            assert_eq!(headers.contains_key("content-encoding"), packed, "{label}");
            if packed {
                assert_eq!(headers["content-encoding"], "zstd", "{label}");
                assert!(!headers.contains_key("content-length"), "{label}");
                assert!(received.len() < original.len() / 2, "{label}");
                assert!(zstd_expand(&received) == original, "{label}");
            } else {
                assert!(received == original, "{label}");
            }
        }
    }
    bench.shutdown().await;
}

/// The whole body, by a decoder that knows nothing of records.
fn zstd_expand(body: &[u8]) -> Vec<u8> {
    zstd::stream::decode_all(body).expect("a valid zstd body")
}

/// Task row MPATH-02: large uploads whose owner has yet to answer hold little
/// of the connection that they share, so another upload still goes through.
/// With a full window each, these would hold all that the two relays allow.
#[tokio::test]
async fn mpath02_unanswered_uploads_leave_an_admitted_one_its_room() {
    const SILENT: usize = 40;
    let kept = Arc::new(AtomicUsize::new(0));
    let mut bench = Bench::start_with_silent(ALL_ON, SILENT, Arc::clone(&kept)).await;
    let (_, _, address) = *bench
        .addresses
        .iter()
        .find(|(route, service, _)| (*route, *service) == (Route::Forwarded, Service::Mcp))
        .unwrap();
    let uploads: Vec<_> = (0..SILENT)
        .map(|_| {
            let token = bench.token.clone();
            tokio::spawn(async move {
                Bench::post(address, &token, Service::Mcp, body(7, 400_000)).await
            })
        })
        .collect();
    timeout(BUDGET, async {
        while kept.load(Ordering::Acquire) < SILENT {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // Long enough for each to send all that it may.
    tokio::time::sleep(Duration::from_millis(300)).await;
    exchange(&mut bench, Route::Forwarded, Service::Mcp, false).await;
    for upload in uploads {
        assert!(!upload.is_finished(), "its owner never answered");
        upload.abort();
    }
    bench.shutdown().await;
}

/// Task row MPATH-05: a call that asks for compressed bodies does not wait for
/// the owner's answer either.
#[tokio::test]
async fn mpath05_a_call_that_asks_for_compressed_bodies_starts_at_once() {
    let kept = Arc::new(AtomicUsize::new(0));
    let mut bench = Bench::start_with_silent(ALL_ON, 1, Arc::clone(&kept)).await;
    let (_, _, address) = *bench
        .addresses
        .iter()
        .find(|(route, service, _)| (*route, *service) == (Route::Forwarded, Service::Opted))
        .unwrap();
    let token = bench.token.clone();
    let silent =
        tokio::spawn(
            async move { Bench::post(address, &token, Service::Opted, body(7, 100)).await },
        );
    timeout(BUDGET, async {
        while kept.load(Ordering::Acquire) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the owner reads the request before it answers");
    assert!(!silent.is_finished(), "its owner never answered");
    silent.abort();
    // Once the owner agrees, large bodies are compressed as before.
    exchange(&mut bench, Route::Forwarded, Service::Opted, true).await;
    assert_eq!(bench.hops(), [IngressSelected, OwnerSelected]);
    bench.shutdown().await;
}

/// Task rows MPATH-02 and M7-C238: an owner that lets its exit go refuses an
/// upload whose first part is there already. The next try sends the whole
/// body, and the exit gets it once.
#[tokio::test]
async fn mpath02_an_upload_refused_unread_reaches_the_exit_whole() {
    let mut bench = Bench::start(ALL_ON).await;
    let (owner, ingress) = (bench.fixture.handle.clone(), bench.ingress.clone());
    let key = bench.exit.key.clone();
    let carrier = owner.take_carrier_for_test(key.clone()).await;
    let ready_again = tokio::spawn(async move {
        loop {
            let snapshot = ingress.snapshot().await.expect("snapshot");
            let refused = snapshot.peer_fault_diagnostics.recent.len();
            if refused > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        owner.return_carrier_for_test(key, carrier).await;
    });
    exchange(&mut bench, Route::Forwarded, Service::Opted, true).await;
    ready_again.await.expect("the owner refused it first");
    assert_eq!(bench.hops(), [IngressSelected, OwnerSelected]);
    bench.shutdown().await;
}

/// Each switch alone turns compression off, and every request still works.
/// This is also how a relay or an exit without the feature behaves.
#[tokio::test]
async fn any_switch_that_is_off_leaves_bodies_plain() {
    for (switches, local, forwarded) in [
        (
            Switches {
                ingress: false,
                ..ALL_ON
            },
            true,
            [IngressNotAsked, OwnerNotAsked],
        ),
        (
            Switches {
                owner: false,
                ..ALL_ON
            },
            false,
            [IngressDeclined, OwnerSessionOff],
        ),
        (
            Switches {
                exit: false,
                ..ALL_ON
            },
            false,
            [IngressDeclined, OwnerSessionOff],
        ),
        (
            Switches {
                ingress: false,
                owner: false,
                exit: false,
            },
            false,
            [IngressNotAsked, OwnerNotAsked],
        ),
    ] {
        let mut bench = Bench::start(switches).await;
        exchange(&mut bench, Route::Local, Service::Opted, local).await;
        assert_eq!(bench.hops(), [], "a local request has no hop");
        exchange(&mut bench, Route::Forwarded, Service::Opted, false).await;
        assert_eq!(bench.hops(), forwarded, "{switches:?}");
        bench.shutdown().await;
    }
}

/// A response head, `record`, and a clean end.
fn raw_response(record: &[u8]) -> Bytes {
    let mut out = Vec::new();
    let head = ResponseHead {
        status: 200,
        headers: vec![],
        body_length: None,
    };
    let profile = Service::Opted.profile();
    encode_response_head(&head, &profile.response, Method::Post, &mut out).unwrap();
    out.extend(record);
    out.extend(END_RECORD);
    out.into()
}

/// A compressed record that keeps every header rule, with bad content after
/// the frame's fixed prefix.
fn corrupt_record() -> Vec<u8> {
    let header = RecordHeader::new_body_zstd(4096, 500).unwrap();
    let mut out = header.encode().to_vec();
    out.extend(zstd_frame_prefix(header.raw_len(), header.payload_len()));
    out.resize(8 + 500, 0xff);
    out
}

/// 16384 original bytes in 511, just over the 32:1 limit.
fn over_ratio_record() -> Vec<u8> {
    let mut out = vec![5, 0, 0x40, 0, 0, 0, 1, 0xff];
    out.resize(8 + 511, 0);
    out
}

/// A broken compressed record from the exit, and any compressed record on a
/// stream that did not agree to them, end the request. The consumer never
/// sees a complete body, and the relay that found it counts the reason and
/// names the exit.
#[tokio::test]
async fn a_bad_compressed_response_never_ends_cleanly_and_is_traced() {
    let mut captured = crate::actor::CapturedLog::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(captured.writer())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    for route in [Route::Local, Route::Forwarded] {
        for (service, record, reason) in [
            (Service::Opted, corrupt_record(), "corrupt"),
            (Service::Opted, over_ratio_record(), "header"),
            (Service::Plain, corrupt_record(), "not_negotiated"),
        ] {
            let mut bench = Bench::start(ALL_ON).await;
            let label = format!("{route:?} {reason}");
            let count = || {
                let totals = tunnel_http_bridge::body_zstd_totals();
                match reason {
                    "corrupt" => totals.corrupt_failures,
                    "header" => totals.header_failures,
                    _ => totals.not_negotiated_failures,
                }
            };
            let (before, logged) = (count(), captured.text().len());
            let (answer, served) = bench
                .call(
                    route,
                    service,
                    body(7, 2000),
                    Reply::Raw(raw_response(&record)),
                )
                .await;
            assert_eq!(served.marker.is_some(), service == Service::Opted);
            if let Some((status, Some(received))) = answer {
                assert_eq!(status, StatusCode::BAD_GATEWAY, "{label}");
                let error: serde_json::Value = serde_json::from_slice(&received).unwrap();
                assert_eq!(
                    error["error"],
                    serde_json::json!({"code": "HTTP_BAD_RECORD", "execution": "unknown"}),
                    "{label}"
                );
            }
            assert!(count() > before, "{label}");

            // Only the relay that expands sees a corrupt payload. The owner
            // checks headers before it forwards a record.
            let (finder, role) = match (route, reason) {
                (Route::Local, _) => (&bench.fixture.handle, "ingress_local"),
                (Route::Forwarded, "corrupt") => (&bench.ingress, "ingress_remote"),
                (Route::Forwarded, _) => (&bench.fixture.handle, "owner_peer"),
            };
            let recorded = timeout(BUDGET, async {
                loop {
                    let snapshot = finder
                        .http_forward_diagnostics()
                        .snapshot(&Default::default());
                    if let Some(record) = snapshot.exchanges.into_iter().find(|r| r.role == role) {
                        break record;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect(&label);
            assert_eq!(recorded.body_zstd, reason, "{label}");

            let text = captured.text();
            let lines: Vec<_> = text[logged..]
                .lines()
                .filter(|line| line.contains("http_body_zstd_refused"))
                .collect();
            let [line] = lines[..] else {
                panic!("{label}: {lines:?}");
            };
            let mut expected = vec![
                " WARN ".to_owned(),
                format!("role=\"{role}\""),
                "direction=\"response\"".into(),
                format!("reason=\"{reason}\""),
                format!("tenant_id={}", tenant_id()),
                format!("device_id={}", device_id()),
                "so the call failed".into(),
            ];
            if role != "ingress_remote" {
                expected.push(format!("session_id=\"{}\"", bench.exit.key.session_id));
                expected.push("stream_id=".into());
            }
            if role != "ingress_local" {
                expected.push(format!(
                    "request_id=\"{}\"",
                    recorded.request_id.as_deref().unwrap()
                ));
            }
            if reason == "corrupt" {
                expected.push("raw_len=4096 payload_len=500".into());
            }
            for part in expected {
                assert!(line.contains(&part), "{label}: no {part} in {line}");
            }
            bench.shutdown().await;
        }
    }
}
