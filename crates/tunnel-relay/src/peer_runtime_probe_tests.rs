use super::*;

#[path = "peer_runtime_absence_tests.rs"]
mod absence_tests;
#[path = "peer_runtime_clean_eof_tests.rs"]
mod clean_eof_tests;
#[path = "peer_runtime_links_tests.rs"]
mod links_tests;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use axum::http::{Request, Response};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use tokio::{task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{Catalog, MemoryCatalog};
use tunnel_transport::{
    ApprovedPeerPins, PeerCarrier, PeerClient, PeerDestination, PeerRequestHandler, PeerServer,
    PeerServerStream, PeerTcpListener, PeerTransportError, PeerTransportLimits,
    RotatingPeerIdentity, TlsIdentity, load_peer_client_config_from_pem,
    load_peer_server_config_from_pem, spki_sha256_from_der,
};

use crate::{
    peer_runtime::{
        PeerBindingFuture, PeerRuntime, PeerRuntimeError,
        peer_readiness::{
            ABSENT_PEER_CONFIRMATIONS, PeerListenerState, PeerProbeState, PeerReadiness,
            PeerRouteTarget,
        },
    },
    routing::{OwnerRouter, RelayIdentity},
};

pub(crate) const SOURCE_NODE: &str = "probe-source";
const SOURCE_BOOT: &str = "probe-source-boot";
pub(crate) const DESTINATION_NODE: &str = "probe-destination";
const DESTINATION_BOOT: &str = "probe-destination-boot";

#[derive(Clone, Copy)]
#[repr(u8)]
enum ProbeMode {
    Runtime = 0,
    Body = 1,
    Blackhole = 2,
    Delayed = 3,
}

impl ProbeMode {
    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Runtime,
            1 => Self::Body,
            2 => Self::Blackhole,
            _ => Self::Delayed,
        }
    }
}

/// A binding provider whose own cluster readiness can be flapped.
///
/// Membership readiness is the *receiving* relay's own state.  The probe
/// fixtures drive it explicitly instead of hard-coding `true` so a
/// reachability probe can be tested against a peer which is starting,
/// degraded, or flapping.
#[derive(Clone)]
struct ReadyProvider {
    ready: Arc<AtomicBool>,
    /// The route set this provider's signed membership approves, when the
    /// fixture gives it one (task row E1-43).
    route_targets: Arc<tokio::sync::watch::Sender<Option<Vec<PeerRouteTarget>>>>,
}

impl Default for ReadyProvider {
    fn default() -> Self {
        Self {
            ready: Arc::new(AtomicBool::new(true)),
            route_targets: Arc::new(tokio::sync::watch::Sender::new(None)),
        }
    }
}

impl ReadyProvider {
    fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    fn set_route_targets(&self, targets: Vec<PeerRouteTarget>) {
        self.route_targets.send_replace(Some(targets));
    }
}

impl PeerBindingProvider for ReadyProvider {
    fn binding<'a>(
        &'a self,
        _node_id: &'a str,
        _boot_id: &'a str,
        _now: DateTime<Utc>,
    ) -> PeerBindingFuture<'a> {
        Box::pin(async {
            Err(PeerRuntimeError::Membership(
                "probe fixture has no owner bindings".to_owned(),
            ))
        })
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    fn route_targets(&self) -> Option<Vec<PeerRouteTarget>> {
        self.route_targets.borrow().clone()
    }
}

struct ProbeHandler {
    handler_override: Option<Arc<dyn PeerRequestHandler>>,
    runtime: Arc<PeerRuntime>,
    mode: Arc<AtomicU8>,
    cancel: CancellationToken,
    customer_started: Arc<tokio::sync::Notify>,
    release_customer: Arc<tokio::sync::Notify>,
    admission_started: Arc<tokio::sync::Notify>,
    admission_cancelled: Arc<tokio::sync::Notify>,
    probe_started: Arc<tokio::sync::Notify>,
    release_probe: Arc<tokio::sync::Notify>,
}

impl PeerRequestHandler for ProbeHandler {
    fn handle(
        &self,
        identity: TlsIdentity,
        request: Request<()>,
        stream: PeerServerStream,
    ) -> PeerHandlerFuture {
        if let Some(handler) = &self.handler_override {
            return handler.handle(identity, request, stream);
        }
        let runtime = Arc::clone(&self.runtime);
        let current = Arc::clone(&self.mode);
        let mode = ProbeMode::from_u8(current.load(Ordering::Acquire));
        let cancel = self.cancel.clone();
        let customer_started = Arc::clone(&self.customer_started);
        let release_customer = Arc::clone(&self.release_customer);
        let admission_started = Arc::clone(&self.admission_started);
        let admission_cancelled = Arc::clone(&self.admission_cancelled);
        let probe_started = Arc::clone(&self.probe_started);
        let release_probe = Arc::clone(&self.release_probe);
        Box::pin(async move {
            if request.uri().path() == "/internal/v1/device/data" {
                customer_started.notify_one();
                tokio::select! {
                    _ = release_customer.notified() => {}
                    _ = cancel.cancelled() => return Ok(()),
                }
                let (mut send, mut recv) = stream.split();
                while recv.recv_chunk().await?.is_some() {}
                send.send_response(Response::new(())).await?;
                return send.finish().await;
            }
            if request.uri().path() == "/internal/v1/streams" {
                admission_started.notify_one();
                let (mut send, _recv) = stream.split();
                tokio::time::sleep(Duration::from_millis(200)).await;
                match send.send_response(Response::new(())).await {
                    Ok(()) => return send.finish().await,
                    // A transport timeout means the fixture's own deadline
                    // fired.  It is not evidence that the client cancelled
                    // the dropped stream, so leave the cancellation signal
                    // unset and surface the timeout to the server task.
                    Err(PeerTransportError::Timeout) => {
                        return Err(PeerTransportError::Timeout);
                    }
                    // The client-side drop is reported by h3/quic as a
                    // stream error (or an explicit transport cancellation).
                    // Record only those errors as the expected cancellation.
                    Err(
                        PeerTransportError::H3(_)
                        | PeerTransportError::Quic(_)
                        | PeerTransportError::Cancelled,
                    ) => {
                        admission_cancelled.notify_one();
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                }
            }
            if matches!(mode, ProbeMode::Runtime) {
                return runtime
                    .accept_probe(identity, request, stream)
                    .await
                    .map_err(probe_transport_error);
            }
            if matches!(mode, ProbeMode::Blackhole) {
                // Silent, and holding its place, until the peer answers again.
                let silent = async {
                    while current.load(Ordering::Acquire) == ProbeMode::Blackhole as u8 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                tokio::select! {
                    () = silent => {}
                    () = cancel.cancelled() => {}
                }
                return Ok(());
            }

            if matches!(mode, ProbeMode::Delayed) {
                probe_started.notify_waiters();
                tokio::select! {
                    _ = release_probe.notified() => {}
                    _ = cancel.cancelled() => return Ok(()),
                }
            }

            let (mut send, mut recv) = stream.split();
            while recv.recv_chunk().await?.is_some() {}
            send.send_response(Response::new(())).await?;
            if matches!(mode, ProbeMode::Body) {
                send.send_chunk(Bytes::from_static(b"unexpected probe body"))
                    .await?;
            }
            send.finish().await
        })
    }
}

fn probe_transport_error(error: PeerRuntimeError) -> PeerTransportError {
    match error {
        PeerRuntimeError::Transport(error) => error,
        _ => PeerTransportError::H3("probe fixture rejected request".to_owned()),
    }
}

struct Leaf {
    certificate_pem: String,
    private_key_pem: String,
    der: Vec<u8>,
}

struct FixturePki {
    ca: Certificate,
    ca_key: KeyPair,
    ca_pem: String,
}

impl FixturePki {
    fn new() -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("probe CA key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "probe CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = params.self_signed(&ca_key).expect("probe CA certificate");
        Self {
            ca_pem: ca.pem(),
            ca,
            ca_key,
        }
    }

    fn issue_peer(&self, node_id: &str) -> Leaf {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("probe peer key");
        let mut params =
            CertificateParams::new(vec!["localhost".to_owned()]).expect("probe peer params");
        params
            .distinguished_name
            .push(DnType::CommonName, format!("peer/{node_id}"));
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{node_id}")
                .try_into()
                .expect("probe peer URI SAN"),
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(self.ca.der(), &self.ca_key)
                    .expect("synthetic certificate authority"),
            )
            .expect("probe peer certificate");
        Leaf {
            certificate_pem: certificate.pem(),
            private_key_pem: key.serialize_pem(),
            der: certificate.der().to_vec(),
        }
    }

    fn chain(&self, leaf: &Leaf) -> String {
        format!("{}{}", leaf.certificate_pem, self.ca_pem)
    }
}

/// Both ends of one authenticated peer route over real mTLS/HTTP/3, before
/// anything serves the destination's endpoint: [`H3Fixture`] serves it with
/// its probe handler, and the E1-39 shutdown-order tests hand it to a real
/// relay.
pub(crate) struct PeerRouteParts {
    pub(crate) server_endpoint: quinn::Endpoint,
    tcp: Option<PeerTcpListener>,
    /// The destination's approved pin set: the source's certificate.
    pub(crate) server_pins: ApprovedPeerPins,
    pub(crate) limits: PeerTransportLimits,
    pub(crate) client_runtime: Arc<PeerRuntime>,
    pub(crate) server_runtime: Arc<PeerRuntime>,
    pub(crate) client_readiness: Arc<PeerReadiness>,
    pub(crate) server_readiness: Arc<PeerReadiness>,
    client_provider: ReadyProvider,
    server_provider: ReadyProvider,
    server_route: PeerRouteTarget,
    /// The source's route to the destination.
    pub(crate) target: PeerRouteTarget,
}

pub(crate) async fn peer_route_parts(
    max_streams_per_connection: usize,
    stream_timeout: Duration,
    idle_timeout: Duration,
) -> PeerRouteParts {
    let streams = max_streams_per_connection;
    let asking = Asking::for_streams(streams);
    peer_route_parts_with(streams, asking, stream_timeout, idle_timeout).await
}

/// The relay that asks.
#[derive(Clone, Copy)]
struct Asking {
    /// `cluster.peer_links`, for the one that answers too.
    links: Option<usize>,
    /// What it has permits for, whatever the other one offers.
    streams: usize,
    /// `cluster.tolerated_unreachable_peers`.
    tolerates: usize,
    /// Offer HTTP/2 on the same port and enable the second client pool.
    choice: bool,
    /// TCP presents a fleet-approved certificate for a different node.
    other_tcp_peer: bool,
}

impl Asking {
    const fn for_streams(streams: usize) -> Self {
        Self {
            links: None,
            streams,
            tolerates: 0,
            choice: false,
            other_tcp_peer: false,
        }
    }
}

async fn peer_route_parts_with(
    max_streams_per_connection: usize,
    asking: Asking,
    stream_timeout: Duration,
    idle_timeout: Duration,
) -> PeerRouteParts {
    let pki = FixturePki::new();
    let source_leaf = pki.issue_peer(SOURCE_NODE);
    let destination_leaf = pki.issue_peer(DESTINATION_NODE);
    let alternate = asking.other_tcp_peer.then(|| pki.issue_peer("probe-other"));
    let source_chain = pki.chain(&source_leaf);
    let destination_chain = pki.chain(&destination_leaf);
    let source_pin = spki_sha256_from_der(&source_leaf.der)
        .expect("source SPKI")
        .to_hex();
    let destination_pin = spki_sha256_from_der(&destination_leaf.der)
        .expect("destination SPKI")
        .to_hex();

    let limits = PeerTransportLimits {
        max_streams_per_connection,
        stream_timeout,
        idle_timeout,
        drain_timeout: Duration::from_secs(1),
        ..PeerTransportLimits::default()
    };
    let limits = match asking.links {
        Some(links) => limits.spreading_over(links),
        None => limits,
    };

    let mut server_config = load_peer_server_config_from_pem(
        destination_chain.as_bytes(),
        destination_leaf.private_key_pem.as_bytes(),
        pki.ca_pem.as_bytes(),
    )
    .expect("probe server TLS");
    if asking.streams != max_streams_per_connection {
        limits
            .apply_to_server_config(&mut server_config)
            .expect("offered streams");
    }
    let (server_endpoint, tcp) = loop {
        let endpoint =
            quinn::Endpoint::server(server_config.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
                .expect("probe server endpoint");
        if !asking.choice {
            break (endpoint, None);
        }
        let address = endpoint.local_addr().expect("probe server address");
        let socket = match tokio::net::TcpListener::bind(address).await {
            Ok(socket) => socket,
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("probe TCP socket: {error}"),
        };
        let tcp_leaf = alternate.as_ref().unwrap_or(&destination_leaf);
        let identity = RotatingPeerIdentity::from_pem(
            pki.chain(tcp_leaf).as_bytes(),
            tcp_leaf.private_key_pem.as_bytes(),
            pki.ca_pem.as_bytes(),
        )
        .expect("server identity");
        let tls = identity
            .tcp_server_config(pki.ca_pem.as_bytes())
            .expect("TCP server TLS");
        let listener = PeerTcpListener::new(socket, tls, &[PeerCarrier::Http2]).with_path_counts();
        break (endpoint, Some(listener));
    };
    let destination_address = server_endpoint.local_addr().expect("destination address");

    let mut client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("probe client endpoint");
    let source_address = client_endpoint.local_addr().expect("source address");
    let client_config = load_peer_client_config_from_pem(
        source_chain.as_bytes(),
        source_leaf.private_key_pem.as_bytes(),
        pki.ca_pem.as_bytes(),
    )
    .expect("probe client TLS");
    client_endpoint.set_default_client_config(client_config);

    let mut server_client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("server runtime client endpoint");
    let server_client_config = load_peer_client_config_from_pem(
        destination_chain.as_bytes(),
        destination_leaf.private_key_pem.as_bytes(),
        pki.ca_pem.as_bytes(),
    )
    .expect("server runtime client TLS");
    server_client_endpoint.set_default_client_config(server_client_config);

    let client_route = PeerRouteTarget::for_test(
        DESTINATION_NODE,
        destination_address.to_string(),
        "localhost",
        vec![destination_pin.clone()],
    );
    let client_readiness = readiness(client_route, asking.tolerates).await;
    let server_route = PeerRouteTarget::for_test(
        SOURCE_NODE,
        source_address.to_string(),
        "localhost",
        vec![source_pin.clone()],
    );
    let server_readiness = readiness(server_route.clone(), 0).await;
    let client_provider = ReadyProvider::default();
    let server_provider = ReadyProvider::default();
    let client_bindings: Arc<dyn PeerBindingProvider> = Arc::new(client_provider.clone());
    let server_bindings: Arc<dyn PeerBindingProvider> = Arc::new(server_provider.clone());
    let client_router = owner_router(SOURCE_NODE, SOURCE_BOOT);
    let server_router = owner_router(DESTINATION_NODE, DESTINATION_BOOT);
    let client = PeerClient::new(
        client_endpoint,
        ApprovedPeerPins::new(
            std::iter::once(&destination_leaf)
                .chain(&alternate)
                .map(|leaf| spki_sha256_from_der(&leaf.der).expect("destination pin")),
        )
        .expect("client pins"),
        PeerTransportLimits {
            max_streams_per_connection: asking.streams,
            ..limits.clone()
        },
    )
    .expect("peer client");
    let client = if asking.choice {
        let identity = RotatingPeerIdentity::from_pem(
            source_chain.as_bytes(),
            source_leaf.private_key_pem.as_bytes(),
            pki.ca_pem.as_bytes(),
        )
        .expect("client identity");
        let tls = identity
            .tcp_client_config(pki.ca_pem.as_bytes())
            .expect("TCP client TLS");
        client
            .with_carriers(&[PeerCarrier::Http3, PeerCarrier::Http2], tls.clone())
            .expect("ordered carriers")
            .with_nearby(PeerCarrier::Http2, tls)
            .expect("secondary pool")
    } else {
        client
    };
    let server_client = PeerClient::new(
        server_client_endpoint,
        ApprovedPeerPins::new([spki_sha256_from_der(&source_leaf.der).expect("source pin")])
            .expect("server runtime pins"),
        limits.clone(),
    )
    .expect("server runtime client");
    let client_runtime = Arc::new(PeerRuntime::new_with_readiness(
        client,
        client_router,
        client_bindings,
        SOURCE_NODE,
        SOURCE_BOOT,
        Arc::clone(&client_readiness),
    ));
    let server_runtime = Arc::new(PeerRuntime::new_with_readiness(
        server_client,
        server_router,
        server_bindings,
        DESTINATION_NODE,
        DESTINATION_BOOT,
        Arc::clone(&server_readiness),
    ));
    PeerRouteParts {
        server_endpoint,
        tcp,
        server_pins: ApprovedPeerPins::new([
            spki_sha256_from_der(&source_leaf.der).expect("source server pin")
        ])
        .expect("server pins"),
        limits,
        client_runtime,
        server_runtime,
        client_readiness,
        server_readiness,
        client_provider,
        server_provider,
        server_route,
        target: PeerRouteTarget::for_test(
            DESTINATION_NODE,
            destination_address.to_string(),
            "localhost",
            vec![destination_pin],
        ),
    }
}

pub(super) struct H3Fixture {
    pub(super) client_runtime: Arc<PeerRuntime>,
    server_runtime: Arc<PeerRuntime>,
    client_readiness: Arc<PeerReadiness>,
    server_readiness: Arc<PeerReadiness>,
    client_provider: ReadyProvider,
    server_provider: ReadyProvider,
    server_route: PeerRouteTarget,
    pub(super) target: PeerRouteTarget,
    mode: Arc<AtomicU8>,
    customer_started: Arc<tokio::sync::Notify>,
    release_customer: Arc<tokio::sync::Notify>,
    admission_started: Arc<tokio::sync::Notify>,
    admission_cancelled: Arc<tokio::sync::Notify>,
    probe_started: Arc<tokio::sync::Notify>,
    release_probe: Arc<tokio::sync::Notify>,
    cancel: CancellationToken,
    server_task: JoinHandle<Result<(), PeerTransportError>>,
}

impl H3Fixture {
    async fn new(mode: ProbeMode, max_streams_per_connection: usize) -> Self {
        Self::new_with_limits(
            mode,
            max_streams_per_connection,
            Duration::from_millis(100),
            Duration::from_millis(200),
        )
        .await
    }

    async fn new_with_limits(
        mode: ProbeMode,
        max_streams_per_connection: usize,
        stream_timeout: Duration,
        idle_timeout: Duration,
    ) -> Self {
        Self::new_with_optional_handler(
            mode,
            max_streams_per_connection,
            stream_timeout,
            idle_timeout,
            None,
            Asking::for_streams(max_streams_per_connection),
        )
        .await
    }

    async fn new_with_handler(handler: Arc<dyn PeerRequestHandler>) -> Self {
        Self::new_with_optional_handler(
            ProbeMode::Runtime,
            4,
            Duration::from_secs(2),
            Duration::from_secs(2),
            Some(handler),
            Asking::for_streams(4),
        )
        .await
    }

    pub(super) async fn with_choice(handler: Option<Arc<dyn PeerRequestHandler>>) -> Self {
        Self::with_choice_identity(handler, false).await
    }

    pub(super) async fn with_choice_identity(
        handler: Option<Arc<dyn PeerRequestHandler>>,
        other_tcp_peer: bool,
    ) -> Self {
        let asking = Asking {
            choice: true,
            other_tcp_peer,
            ..Asking::for_streams(8)
        };
        Self::new_with_optional_handler(
            ProbeMode::Runtime,
            8,
            Duration::from_secs(4),
            Duration::from_secs(10),
            handler,
            asking,
        )
        .await
    }

    async fn new_with_optional_handler(
        mode: ProbeMode,
        max_streams_per_connection: usize,
        stream_timeout: Duration,
        idle_timeout: Duration,
        handler_override: Option<Arc<dyn PeerRequestHandler>>,
        asking: Asking,
    ) -> Self {
        let PeerRouteParts {
            server_endpoint,
            tcp,
            server_pins,
            limits,
            client_runtime,
            server_runtime,
            client_readiness,
            server_readiness,
            client_provider,
            server_provider,
            server_route,
            target,
        } = peer_route_parts_with(
            max_streams_per_connection,
            asking,
            stream_timeout,
            idle_timeout,
        )
        .await;
        let mode = Arc::new(AtomicU8::new(mode as u8));
        let customer_started = Arc::new(tokio::sync::Notify::new());
        let release_customer = Arc::new(tokio::sync::Notify::new());
        let admission_started = Arc::new(tokio::sync::Notify::new());
        let admission_cancelled = Arc::new(tokio::sync::Notify::new());
        let probe_started = Arc::new(tokio::sync::Notify::new());
        let release_probe = Arc::new(tokio::sync::Notify::new());
        let cancel = CancellationToken::new();
        let handler = ProbeHandler {
            handler_override,
            runtime: Arc::clone(&server_runtime),
            mode: Arc::clone(&mode),
            customer_started: Arc::clone(&customer_started),
            release_customer: Arc::clone(&release_customer),
            admission_started: Arc::clone(&admission_started),
            admission_cancelled: Arc::clone(&admission_cancelled),
            probe_started: Arc::clone(&probe_started),
            release_probe: Arc::clone(&release_probe),
            cancel: cancel.clone(),
        };
        let server = PeerServer::new(
            server_endpoint,
            server_pins,
            limits,
            PeerRuntime::server_policy(),
            handler,
        )
        .expect("peer server");
        let server = if let Some(tcp) = tcp {
            server_runtime.set_accepted(server.diagnostics());
            server.with_tcp(tcp)
        } else {
            server
        };
        let server_task = tokio::spawn(server.serve(cancel.clone()));

        Self {
            client_runtime,
            server_runtime,
            client_readiness,
            server_readiness,
            client_provider,
            server_provider,
            server_route,
            target,
            mode,
            customer_started,
            release_customer,
            admission_started,
            admission_cancelled,
            probe_started,
            release_probe,
            cancel,
            server_task,
        }
    }

    fn set_mode(&self, mode: ProbeMode) {
        self.mode.store(mode as u8, Ordering::Release);
    }

    /// Drive the destination relay through exactly the withdrawal the
    /// configured relay's peer refresh loop performs when its own membership
    /// readiness is not `Ready`: membership readiness goes false and the
    /// product's [`PeerRuntime::withdraw_peer_readiness`] withdraws its peer
    /// readiness evidence.
    async fn withdraw_server_cluster_readiness(&self) {
        self.server_provider.set_ready(false);
        self.server_runtime.withdraw_peer_readiness().await;
        assert!(
            !self.server_runtime.is_ready(),
            "destination relay stayed ready after a membership withdrawal"
        );
    }

    /// Restore the destination relay the way the refresh loop does once its
    /// membership readiness returns.
    async fn restore_server_cluster_readiness(&self) {
        self.server_provider.set_ready(true);
        self.server_runtime.set_peer_capacity(1).await;
        self.server_readiness
            .replace_required_routes([self.server_route.clone()])
            .await
            .expect("destination route reinstall");
        self.server_readiness
            .record_probe(&self.server_route, PeerProbeState::Reachable)
            .await
            .expect("destination route probe");
    }

    /// Install a route set on the destination which does not approve the
    /// source's authenticated certificate.  Used to show that withdrawing
    /// readiness did not loosen probe admission.
    async fn install_unapproved_server_route(&self) {
        self.server_readiness
            .replace_required_routes([PeerRouteTarget::for_test(
                SOURCE_NODE,
                self.server_route.peer_endpoint(),
                self.server_route.server_name(),
                vec!["00".repeat(32)],
            )])
            .await
            .expect("unapproved destination route");
    }

    pub(super) fn destination(&self) -> PeerDestination {
        PeerDestination::new(
            self.target
                .peer_endpoint()
                .parse()
                .expect("probe destination address"),
            self.target.server_name(),
        )
    }

    fn health_request() -> Request<()> {
        Request::builder()
            .method("GET")
            .uri("https://localhost/internal/v1/health")
            .body(())
            .expect("probe health request")
    }

    fn customer_request() -> Request<()> {
        Request::builder()
            .method("POST")
            .uri("https://localhost/internal/v1/device/data")
            .body(())
            .expect("customer request")
    }

    fn consumer_stream_request() -> Request<()> {
        Request::builder()
            .method("POST")
            .uri("https://localhost/internal/v1/streams")
            .body(())
            .expect("consumer stream request")
    }

    pub(super) async fn shutdown(self) {
        self.cancel.cancel();
        let server_result = timeout(Duration::from_secs(3), self.server_task)
            .await
            .expect("probe server shutdown deadline")
            .expect("probe server join");
        assert!(
            server_result.is_ok(),
            "probe server failed: {server_result:?}"
        );
        self.client_runtime
            .shutdown()
            .await
            .expect("client runtime shutdown");
        self.server_runtime
            .shutdown()
            .await
            .expect("server runtime shutdown");
    }
}

fn owner_router(node_id: &str, boot_id: &str) -> Arc<OwnerRouter<dyn Catalog>> {
    let catalog: Arc<dyn Catalog> = Arc::new(MemoryCatalog::new());
    let identity = RelayIdentity::new("probe-deployment", node_id, boot_id).expect("identity");
    Arc::new(OwnerRouter::new(catalog, identity).expect("owner router"))
}

async fn readiness(target: PeerRouteTarget, tolerates: usize) -> Arc<PeerReadiness> {
    let readiness = PeerReadiness::new(1).expect("readiness");
    let readiness = Arc::new(readiness.tolerating(tolerates));
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    readiness
        .replace_required_routes([target])
        .await
        .expect("readiness route");
    readiness
}

#[tokio::test]
async fn real_h3_probe_accepts_authenticated_empty_eof() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    let result = fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await;
    assert!(
        result.is_ok(),
        "empty authenticated probe failed: {result:?}"
    );
    assert!(fixture.client_readiness.is_ready());
    fixture.shutdown().await;
}

/// Carry enough for the link to be worth a look, and take one.
async fn busy_look(fixture: &H3Fixture, links: &mut peer_choice::Links) -> peer_choice::Why {
    let peer = &fixture.client_runtime;
    let destination = fixture.destination();
    let sent = || async {
        let path = peer.client.path_to(&destination).await;
        path.map_or(0, |path| path.sent)
    };
    let before = sent().await;
    timeout(Duration::from_secs(5), async {
        while sent().await < before + 100 {
            let connection = peer
                .client
                .connect(destination.clone())
                .await
                .expect("connected");
            let request = H3Fixture::health_request();
            drop(connection.open(request).await.expect("a stream"));
        }
    })
    .await
    .expect("generate enough QUIC packets for the next look");
    links.look(peer, vec![fixture.target.clone()]).await;
    peer.link_choices()[0].why
}

/// A typed failure on the selected connection must not withdraw an
/// answering primary, even when peer_links is omitted.
#[tokio::test]
async fn peer_choice_secondary_failures_only_retire_that_connection() {
    let fixture = H3Fixture::with_choice(None).await;
    let peer = &fixture.client_runtime;
    let dest = fixture.destination();
    assert!(!peer.client.spreads());
    peer.refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("primary");
    let target = &fixture.target;
    let select = || async {
        peer.client
            .go_nearby(&dest, |connection| async move {
                peer.probe_connection(
                    &connection,
                    target,
                    TokioInstant::now() + peer_choice::ANSWER,
                    &mut false,
                )
                .await
                .is_ok()
            })
            .await
            .expect("selected");
        peer.client
            .selected_call_connection(&dest)
            .expect("secondary")
    };
    let connection = select().await;
    let hook = RouteUnreachableHook {
        readiness: Some((fixture.client_readiness.clone(), fixture.target.clone())),
        link: (peer.client.clone(), dest.clone()),
        secondary: Some(connection.incarnation()),
        liveness: None,
        owner_route: (peer.router.clone(), absence_tests::open_owner_token()),
    };
    hook.observe(&PeerRuntimeError::Transport(PeerTransportError::Silent))
        .await;
    assert!(peer.is_ready());
    assert!(peer.client.selected_call_connection(&dest).is_none());
    assert_eq!(
        peer.client
            .connect_for_call(dest.clone())
            .await
            .unwrap()
            .carrier(),
        PeerCarrier::Http3
    );
    connection.shutdown().await.expect("close old secondary");
    let replacement = select().await;
    assert_ne!(connection.incarnation(), replacement.incarnation());
    hook.observe(&PeerRuntimeError::Transport(PeerTransportError::GoAway))
        .await;
    let current = peer
        .client
        .selected_call_connection(&dest)
        .expect("new selection");
    assert_eq!(current.incarnation(), replacement.incarnation());
    assert!(peer.is_ready());
    drop((connection, replacement, current));
    fixture.shutdown().await;
}

/// Fixed and older peers can answer health without offering any counters.
#[tokio::test]
async fn peer_choice_does_not_require_counters_for_readiness() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 8).await;
    let runtime = &fixture.client_runtime;
    assert!(!runtime.chooses_transport());
    let connection = runtime
        .client
        .connect(fixture.destination())
        .await
        .expect("HTTP/3");
    let deadline = TokioInstant::now() + Duration::from_secs(2);
    let path = runtime
        .ask_health(&connection, &fixture.target, deadline, &mut false, true)
        .await
        .expect("ordinary health response");
    assert!(path.is_none());
    assert!(runtime.link_choices().is_empty());
    fixture.shutdown().await;
}

/// Each look takes what both relays have counted, and one that no longer
/// answers is noticed at the second.
#[tokio::test]
async fn a_link_is_judged_by_what_both_relays_say() {
    use peer_choice::{Links, Why};

    let fixture = H3Fixture::with_choice(None).await;
    let mut links = Links::new();
    for _ in 0..3 {
        assert_eq!(busy_look(&fixture, &mut links).await, Why::NotKnown);
    }
    fixture.set_mode(ProbeMode::Body);
    assert_eq!(busy_look(&fixture, &mut links).await, Why::NotKnown);
    assert_eq!(busy_look(&fixture, &mut links).await, Why::NoAnswer);
    fixture.set_mode(ProbeMode::Runtime);
    assert_eq!(busy_look(&fixture, &mut links).await, Why::NotKnown);

    // A relay that has left is forgotten.
    let peer = Arc::clone(&fixture.client_runtime);
    links.look(&peer, Vec::new()).await;
    assert!(peer.link_choices().is_empty());
    fixture.shutdown().await;
}

/// **E1-43.** After a trust change -- signed membership no longer approves
/// the key a route was proven with -- the relay must not answer ready from
/// the evidence its next refresh pass is about to discard.  `/readyz` and
/// public admission are this one call, so before the fix a load balancer
/// read ready and the relay refused public work at that pass.
#[tokio::test]
async fn readiness_is_withheld_from_a_trust_change_until_the_route_is_proven_again() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    let proven = fixture.target.clone();
    let local = PeerRouteTarget::for_test(
        SOURCE_NODE,
        "127.0.0.1:1",
        "localhost",
        vec!["00".repeat(32)],
    );
    fixture
        .client_provider
        .set_route_targets(vec![local.clone(), proven.clone()]);
    fixture
        .client_runtime
        .refresh_required_routes(vec![proven.clone()])
        .await
        .expect("the route is proven");
    assert!(
        fixture.client_runtime.reports_ready(),
        "control: ready on a proven route; this relay's own record is not a route"
    );
    assert!(fixture.client_runtime.route_evidence_current());

    // A record that only adds a key keeps the proof (M8-C30) and readiness.
    let other_key = "ab".repeat(32);
    let mut overlap = proven.approved_spki_sha256().to_vec();
    overlap.push(other_key.clone());
    fixture.client_provider.set_route_targets(vec![
        local.clone(),
        PeerRouteTarget::for_test(
            DESTINATION_NODE,
            proven.peer_endpoint(),
            proven.server_name(),
            overlap,
        ),
    ]);
    assert!(
        fixture.client_runtime.reports_ready(),
        "an added key withdrew readiness"
    );

    // The trust change: the proven key is withdrawn.  No refresh pass runs.
    let withdrawn = PeerRouteTarget::for_test(
        DESTINATION_NODE,
        proven.peer_endpoint(),
        proven.server_name(),
        vec![other_key],
    );
    fixture
        .client_provider
        .set_route_targets(vec![local.clone(), withdrawn.clone()]);
    assert!(
        fixture.client_readiness.is_ready(),
        "control: the installed route table is untouched and still reads ready"
    );
    assert!(
        !fixture.client_runtime.reports_ready(),
        "E1-43: the relay answered ready on a route proven with a key signed \
         membership no longer approves; its next refresh pass resets that route \
         and refuses public work"
    );
    assert!(
        !fixture.client_runtime.route_evidence_current(),
        "E1-43: nothing told the refresh loop that a pass is due"
    );
    // Admission is not pre-empted: until the pass has run, a request is
    // judged on its own route, where the withdrawn key is refused
    // `PEER_UNTRUSTED` at the peer binding (`verify-m7-membership-hint-drop`).
    // `/readyz` is already unready, so it never says ready while work is
    // refused.
    assert!(
        crate::http::peer_admits_public_work(Some(&fixture.client_runtime)),
        "the readiness report pre-empted the per-route refusal with CLUSTER_UNREADY"
    );

    // The pass the loop then runs installs the new set.  The peer still
    // presents the withdrawn key, so the route is not proven: the evidence
    // is current again (one publication, one pass) and readiness stays false.
    let refresh = fixture
        .client_runtime
        .refresh_required_routes(vec![withdrawn])
        .await;
    assert!(refresh.is_err(), "a withdrawn key proved the route");
    assert!(fixture.client_runtime.route_evidence_current());
    assert!(!fixture.client_runtime.reports_ready());
    assert!(
        !crate::http::peer_admits_public_work(Some(&fixture.client_runtime)),
        "admission survived a route the pass could not prove"
    );

    // Membership approves the served key again; the next pass proves it.
    fixture
        .client_provider
        .set_route_targets(vec![local, proven.clone()]);
    assert!(
        !fixture.client_runtime.reports_ready(),
        "ready before the re-approved route was probed"
    );
    fixture
        .client_runtime
        .refresh_required_routes(vec![proven])
        .await
        .expect("the route is proven again");
    assert!(fixture.client_runtime.reports_ready());
    fixture.shutdown().await;
}

#[tokio::test]
async fn real_h3_probe_rejects_nonempty_response_body() {
    let fixture = H3Fixture::new(ProbeMode::Body, 2).await;
    let result = fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await;
    assert!(
        matches!(result, Err(PeerRuntimeError::Closed)),
        "unexpected nonempty-body result: {result:?}"
    );
    assert!(!fixture.client_readiness.is_ready());
    fixture.shutdown().await;
}

#[tokio::test]
async fn real_h3_probe_has_one_deadline_after_cached_connection_blackhole() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("seed pooled authenticated connection");
    fixture.set_mode(ProbeMode::Blackhole);
    let started = Instant::now();
    let result = fixture
        .client_runtime
        .probe_route_with_deadline(&fixture.target, Duration::from_millis(75))
        .await;
    assert!(
        matches!(
            result,
            Err(PeerRuntimeError::Transport(PeerTransportError::Timeout))
        ),
        "blackhole result was not a bounded timeout: {result:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    let refresh = fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await;
    assert!(refresh.is_err(), "blackhole refresh unexpectedly succeeded");
    assert!(!fixture.client_readiness.is_ready());
    fixture.shutdown().await;
}

/// **M7-C241.** The log names the peer whose link stopped working, once, and
/// says when it works again.
#[tokio::test]
async fn the_log_names_the_peer_whose_link_stopped_and_came_back() {
    let mut log = crate::actor::CapturedLog::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.writer())
        .with_env_filter("tunnel_relay=info")
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    let runtime = &fixture.client_runtime;
    let refresh = || runtime.refresh_required_routes(vec![fixture.target.clone()]);
    refresh().await.expect("the route works");
    let error = PeerRuntimeError::Transport(PeerTransportError::Silent);
    for _ in 0..3 {
        withdraw_failed_route(&fixture.client_readiness, None, &fixture.target, &error).await;
    }
    refresh().await.expect("the route works again");

    let text = log.text();
    let lines = |words: &str| -> Vec<&str> { text.lines().filter(|l| l.contains(words)).collect() };
    let lost = lines("the link to a relay peer does not work");
    assert_eq!(lost.len(), 1, "{text}");
    let back = lines("the link to a relay peer works again");
    assert_eq!(back.len(), 1, "{text}");
    for line in [lost[0], back[0]] {
        assert!(line.contains(fixture.target.node_id()), "{line}");
        // Private addresses stay out of the logs (`verify-m7-c11-diagnostics`).
        assert!(!line.contains(fixture.target.peer_endpoint()), "{line}");
    }
    assert!(lost[0].contains("peer stopped answering"), "{text}");
    fixture.shutdown().await;
}

/// **M7-C242.** A route lost for a moment is proven again without waiting for
/// the next refresh pass, and one that stays lost is asked again each second.
#[tokio::test]
async fn a_lost_route_is_proven_again_about_a_second_after_it_works() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("the route works");
    let stop = CancellationToken::new();
    let retrying = Arc::clone(&fixture.client_runtime).retry_lost_routes(stop.clone());
    let retrying = tokio::spawn(retrying);
    let ready_within = async |limit: Duration| {
        timeout(limit, async {
            while !fixture.client_readiness.is_ready() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    };

    // One request failed, although the peer is there.
    assert!(
        fixture
            .client_readiness
            .mark_route_unreachable(&fixture.target)
            .await
    );
    assert!(!fixture.client_readiness.is_ready());
    assert!(ready_within(Duration::from_millis(900)).await);

    // The peer does not answer for a while.
    fixture.set_mode(ProbeMode::Blackhole);
    fixture
        .client_readiness
        .mark_route_unreachable(&fixture.target)
        .await;
    assert!(!ready_within(Duration::from_secs(2)).await);
    fixture.set_mode(ProbeMode::Runtime);
    assert!(ready_within(Duration::from_secs(2)).await);

    stop.cancel();
    retrying.await.expect("the retries end");
    fixture.shutdown().await;
}

#[tokio::test]
async fn real_h3_stream_capacity_failure_withdraws_and_recovers_readiness() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 1).await;
    let connection = fixture
        .client_runtime
        .client
        .connect(fixture.destination())
        .await
        .expect("cached connection");
    let mut held = connection
        .open(H3Fixture::health_request())
        .await
        .expect("reserve only request stream");
    held.finish().await.expect("finish held request body");
    held.recv_response()
        .await
        .expect("held request response headers");
    assert!(
        held.recv_chunk()
            .await
            .expect("held request response body")
            .is_none()
    );

    let result = fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await;
    // A reserved stream permit is a bounded capacity condition.  The
    // transport keeps sender-lock and H3 setup timeouts distinct, so refresh
    // records capacity and withdraws readiness without closing the pooled
    // connection.
    assert!(
        matches!(
            result,
            Err(PeerRuntimeError::Transport(PeerTransportError::Capacity))
        ),
        "stream-capacity result was not typed capacity: {result:?}"
    );
    assert_eq!(fixture.client_readiness.snapshot().capacity_ready_routes, 0);
    assert!(!fixture.client_readiness.is_ready());

    drop(held);
    let mut customer_stream = connection
        .open(H3Fixture::health_request())
        .await
        .expect("capacity probe retired a healthy pooled connection");
    customer_stream
        .finish()
        .await
        .expect("customer request body finish");
    let response = customer_stream
        .recv_response()
        .await
        .expect("customer response headers");
    assert!(response.status().is_success());
    assert!(
        customer_stream
            .recv_chunk()
            .await
            .expect("customer response body")
            .is_none()
    );
    drop(customer_stream);
    fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("probe after stream release");
    assert!(fixture.client_readiness.is_ready());
    fixture.shutdown().await;
}

/// A full configured peer connection must report its exhausted HTTP/3 stream
/// permit as capacity.  This intentionally holds every one of the production
/// 128 request-stream permits before asking the authenticated readiness probe
/// for one more, while retaining a separate response-timeout negative case.
#[tokio::test]
async fn real_h3_full_stream_checkout_is_typed_capacity() {
    const STREAM_LIMIT: usize = 128;
    let fixture = H3Fixture::new(ProbeMode::Runtime, STREAM_LIMIT).await;
    fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("seed healthy readiness before exhausting stream permits");
    assert!(fixture.client_readiness.is_ready());
    let connection = fixture
        .client_runtime
        .client
        .connect(fixture.destination())
        .await
        .expect("cached connection");
    let mut held = Vec::with_capacity(STREAM_LIMIT);
    for _ in 0..STREAM_LIMIT {
        let mut stream = connection
            .open(H3Fixture::health_request())
            .await
            .expect("reserve configured request stream");
        stream.finish().await.expect("finish held request body");
        stream
            .recv_response()
            .await
            .expect("held request response headers");
        assert!(
            stream
                .recv_chunk()
                .await
                .expect("held request response body")
                .is_none()
        );
        held.push(stream);
    }

    let result = fixture
        .client_runtime
        .probe_route_with_deadline(&fixture.target, Duration::from_millis(75))
        .await;
    assert!(
        matches!(
            result,
            Err(PeerRuntimeError::Transport(PeerTransportError::Capacity))
        ),
        "full stream checkout was not typed capacity: {result:?}"
    );

    let refresh = fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await;
    assert!(
        matches!(
            refresh,
            Err(PeerRuntimeError::Transport(PeerTransportError::Capacity))
        ),
        "refresh did not preserve the typed capacity result: {refresh:?}"
    );
    assert_eq!(fixture.client_readiness.snapshot().capacity_ready_routes, 0);
    assert!(!fixture.client_readiness.is_ready());

    drop(held);
    fixture.set_mode(ProbeMode::Runtime);
    fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("probe after releasing all stream permits");
    assert!(fixture.client_readiness.is_ready());
    fixture.shutdown().await;
}

/// **M7-C225.** A probe that finds no stream before its deadline met a full
/// link, not a peer that is gone.  Where unreachable peers are tolerated, the
/// relay stays ready, requests for that peer alone are refused as for want of
/// room, and no missing beacon makes the peer an absent one.  Where they are
/// not, everything is as before.
#[tokio::test]
async fn real_h3_probe_that_gets_no_stream_does_not_make_the_peer_unreachable() {
    let second = Duration::from_secs(1);
    // At the same time, because every pass waits for a probe's whole deadline.
    let check = async |tolerates| {
        // This side has permits for four streams, and the peer offers one.
        let asking = Asking {
            tolerates,
            ..Asking::for_streams(4)
        };
        let fixture = H3Fixture::new_with_optional_handler(
            ProbeMode::Runtime,
            1,
            second,
            20 * second,
            None,
            asking,
        )
        .await;
        // Nobody has ever written a beacon there.
        let beacons = crate::relay_beacon::tests::SwitchableBeacons::new();
        let runtime = PeerRuntime::clone(&fixture.client_runtime).with_relay_liveness(
            crate::relay_beacon::tests::liveness_for(&beacons, SOURCE_NODE),
        );
        let connection = runtime.client.connect(fixture.destination()).await;
        let held = connection
            .expect("connection")
            .open(H3Fixture::customer_request())
            .await
            .expect("the only stream");
        for _ in 0..ABSENT_PEER_CONFIRMATIONS {
            let pass = runtime
                .refresh_required_routes(vec![fixture.target.clone()])
                .await;
            assert!(
                matches!(
                    pass,
                    Err(PeerRuntimeError::Transport(PeerTransportError::Timeout))
                ),
                "{pass:?}"
            );
        }
        let route = fixture.client_readiness.route_readiness(DESTINATION_NODE);
        let state = route.expect("route").state;
        let refusal = fixture.client_readiness.route_refusal(&fixture.target);
        if tolerates == 0 {
            assert_eq!(state, PeerProbeState::Absent);
        } else {
            assert_eq!(state, PeerProbeState::CapacityExhausted);
            assert_eq!(refusal, Some(RouteRefusal::Full));
            assert!(fixture.client_readiness.is_ready());
        }
        fixture.release_customer.notify_waiters();
        drop(held);
        runtime
            .refresh_required_routes(vec![fixture.target.clone()])
            .await
            .expect("a stream is free");
        assert_eq!(
            fixture.client_readiness.route_refusal(&fixture.target),
            None
        );
        fixture.shutdown().await;
    };
    tokio::join!(check(0), check(1));
}

/// A response-path timeout is still a timeout.  The permit-specific capacity
/// classification must not relabel a cached-connection blackhole.
#[tokio::test]
async fn real_h3_response_timeout_remains_timeout() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("seed pooled authenticated connection");
    fixture.set_mode(ProbeMode::Blackhole);
    let result = fixture
        .client_runtime
        .probe_route_with_deadline(&fixture.target, Duration::from_millis(75))
        .await;
    assert!(
        matches!(
            result,
            Err(PeerRuntimeError::Transport(PeerTransportError::Timeout))
        ),
        "response timeout was relabeled as capacity: {result:?}"
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn real_h3_probe_failure_does_not_close_active_customer_stream() {
    let fixture = H3Fixture::new(ProbeMode::Body, 2).await;
    let connection = fixture
        .client_runtime
        .client
        .connect(fixture.destination())
        .await
        .expect("cached connection");
    let mut customer_stream = connection
        .open(H3Fixture::customer_request())
        .await
        .expect("customer stream");
    customer_stream
        .finish()
        .await
        .expect("customer request body finish");
    let customer_started = timeout(
        Duration::from_millis(750),
        fixture.customer_started.notified(),
    )
    .await
    .is_ok();
    if !customer_started {
        fixture.shutdown().await;
        panic!("customer request did not reach the peer");
    }

    let probe_result = fixture
        .client_runtime
        .probe_route_with_deadline(&fixture.target, Duration::from_millis(750))
        .await;

    fixture.release_customer.notify_one();
    let customer_result = timeout(Duration::from_secs(1), async {
        let response = customer_stream.recv_response().await?;
        let body = customer_stream.recv_chunk().await?;
        Ok::<bool, PeerTransportError>(response.status().is_success() && body.is_none())
    })
    .await;

    fixture.set_mode(ProbeMode::Runtime);
    let replacement_result = timeout(Duration::from_secs(1), async {
        let replacement = fixture
            .client_runtime
            .client
            .connect(fixture.destination())
            .await?;
        let mut replacement_stream = replacement.open(H3Fixture::health_request()).await?;
        replacement_stream.finish().await?;
        let response = replacement_stream.recv_response().await?;
        let body = replacement_stream.recv_chunk().await?;
        Ok::<bool, PeerTransportError>(response.status().is_success() && body.is_none())
    })
    .await;

    fixture.shutdown().await;
    assert!(
        matches!(&probe_result, &Err(PeerRuntimeError::Closed)),
        "health probe did not fail with the bounded response error: {probe_result:?}"
    );
    assert!(
        matches!(&customer_result, Ok(Ok(true))),
        "customer stream was closed by the failed probe: {customer_result:?}"
    );
    assert!(
        matches!(&replacement_result, Ok(Ok(true))),
        "replacement health stream did not recover: {replacement_result:?}"
    );
}

#[tokio::test]
async fn real_h3_revision_fences_old_success_after_current_route_loss() {
    let fixture = H3Fixture::new(ProbeMode::Delayed, 2).await;
    let started = fixture.probe_started.notified();
    let runtime = Arc::clone(&fixture.client_runtime);
    let target = fixture.target.clone();
    let refresh = tokio::spawn(async move { runtime.refresh_required_routes(vec![target]).await });
    timeout(Duration::from_millis(750), started)
        .await
        .expect("delayed probe did not reach the real H3 handler");
    let second_revision = fixture
        .client_readiness
        .replace_required_routes_with_revision([fixture.target.clone()])
        .await
        .expect("new refresh revision");
    fixture
        .client_readiness
        .record_probe_at(
            second_revision,
            &fixture.target,
            PeerProbeState::Unreachable,
        )
        .await
        .expect("current route loss");
    fixture.release_probe.notify_one();
    let refresh_result = refresh.await.expect("refresh task join");
    assert!(
        refresh_result.is_ok(),
        "stale probe should be ignored rather than fail refresh: {refresh_result:?}"
    );
    assert_eq!(fixture.client_readiness.snapshot().reachable_routes, 0);
    assert!(!fixture.client_readiness.is_ready());

    fixture.set_mode(ProbeMode::Runtime);
    fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("recovery probe");
    assert!(fixture.client_readiness.is_ready());
    fixture.shutdown().await;
}

#[tokio::test]
async fn real_h3_stale_capacity_error_is_returned_without_overwriting_current_healthy_revision() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 1).await;
    fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("seed healthy readiness");
    assert!(fixture.client_readiness.is_ready());

    let connection = fixture
        .client_runtime
        .client
        .connect(fixture.destination())
        .await
        .expect("cached connection");
    let mut held = connection
        .open(H3Fixture::health_request())
        .await
        .expect("hold the only request stream permit");
    held.finish().await.expect("finish held request body");
    held.recv_response()
        .await
        .expect("held request response headers");
    assert!(
        held.recv_chunk()
            .await
            .expect("held request response body")
            .is_none()
    );

    let first_revision = fixture.client_readiness.current_revision();
    let runtime = Arc::clone(&fixture.client_runtime);
    let target = fixture.target.clone();
    let stale_refresh =
        tokio::spawn(async move { runtime.refresh_required_routes(vec![target]).await });
    timeout(Duration::from_millis(750), async {
        loop {
            if fixture.client_readiness.current_revision() > first_revision {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("stale refresh did not install its revision");

    let current_revision = fixture
        .client_readiness
        .replace_required_routes_with_revision([fixture.target.clone()])
        .await
        .expect("current healthy revision");
    fixture
        .client_readiness
        .record_probe_at(current_revision, &fixture.target, PeerProbeState::Reachable)
        .await
        .expect("publish current healthy probe");
    assert!(fixture.client_readiness.is_ready());

    let stale_result = stale_refresh.await.expect("stale refresh task join");
    let newer_revision_stayed_ready = fixture.client_readiness.is_ready();
    let capacity_ready_routes = fixture.client_readiness.snapshot().capacity_ready_routes;

    drop(held);
    fixture.set_mode(ProbeMode::Runtime);
    fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("probe after releasing stream permit");
    assert!(fixture.client_readiness.is_ready());
    fixture.shutdown().await;
    assert!(
        matches!(
            stale_result,
            Err(PeerRuntimeError::Transport(PeerTransportError::Capacity))
        ),
        "stale capacity result was hidden: {stale_result:?}"
    );
    assert!(
        newer_revision_stayed_ready,
        "stale capacity result overwrote the current healthy revision"
    );
    assert_eq!(capacity_ready_routes, 1);
}

#[tokio::test]
async fn real_h3_health_request_body_is_rejected_before_response() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    let connection = fixture
        .client_runtime
        .client
        .connect(fixture.destination())
        .await
        .expect("health connection");
    let mut stream = connection
        .open(H3Fixture::health_request())
        .await
        .expect("health stream");
    stream
        .send_chunk(Bytes::from_static(b"unexpected request body"))
        .await
        .expect("send request body");
    stream.finish().await.expect("finish request body");
    let response = timeout(Duration::from_millis(750), stream.recv_response()).await;
    assert!(
        response.is_err() || response.expect("response result").is_err(),
        "health request body must not receive a successful response"
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn real_h3_dropped_admission_stream_cancels_without_poisoning_connection() {
    // The handler deliberately waits 200 ms before writing headers.  Keep
    // this cancellation fixture's transport deadlines above that delay so a
    // server-side Timeout cannot be mistaken for a client-side stream drop.
    let fixture = H3Fixture::new_with_limits(
        ProbeMode::Runtime,
        2,
        Duration::from_secs(1),
        Duration::from_secs(2),
    )
    .await;
    let connection = fixture
        .client_runtime
        .client
        .connect(fixture.destination())
        .await
        .expect("admission connection");
    // First prove that the production-approved consumer-stream path really
    // reaches a handler and can complete successfully on this connection.
    let control_started = fixture.admission_started.notified();
    let mut control = connection
        .open(H3Fixture::consumer_stream_request())
        .await
        .expect("consumer stream control");
    control.finish().await.expect("finish control request");
    timeout(Duration::from_secs(1), control_started)
        .await
        .expect("consumer stream handler did not start for control");
    let control_response = timeout(Duration::from_secs(1), control.recv_response())
        .await
        .expect("consumer stream control response deadline")
        .expect("consumer stream control response");
    assert!(control_response.status().is_success());
    assert!(
        control
            .recv_chunk()
            .await
            .expect("consumer stream control body")
            .is_none()
    );

    // Now open the same allowed route and cancel it after the handler has
    // started, before it writes headers.  The expected signal is the actual
    // failed send, not a client-side Timeout result.
    let dropped_started = fixture.admission_started.notified();
    let mut stream = connection
        .open(H3Fixture::consumer_stream_request())
        .await
        .expect("consumer stream cancellation request");
    stream.finish().await.expect("finish cancellation request");
    timeout(Duration::from_secs(1), dropped_started)
        .await
        .expect("consumer stream handler did not start for cancellation");
    drop(stream);

    timeout(
        Duration::from_secs(2),
        fixture.admission_cancelled.notified(),
    )
    .await
    .expect("dropped consumer stream was not observed by the peer");

    let mut health = connection
        .open(H3Fixture::health_request())
        .await
        .expect("connection remains reusable after admission cancellation");
    health.finish().await.expect("finish health request");
    let response = health
        .recv_response()
        .await
        .expect("health response after admission cancellation");
    assert!(response.status().is_success());
    assert!(
        health
            .recv_chunk()
            .await
            .expect("health response body after admission cancellation")
            .is_none()
    );

    fixture.shutdown().await;
}

/// Task row E1-34 (review L2, L3): building device routes with a peer
/// runtime -- through the exported constructor, on an actor nobody told
/// about it -- installs the reader the policy timer consults, and that
/// reader follows the runtime's readiness.  Before this the reader was
/// installed only by `Relay::start`, so a relay assembled from `Relay::spawn`
/// and a router constructor had the readiness gate and no deferral, and no
/// test noticed the installation being deleted.
#[tokio::test]
async fn e134_device_routes_with_a_peer_install_the_rotation_readiness_reader() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("seed a reachable route");
    let oidc_key =
        tunnel_catalog::ApprovedJwk::from_ed25519_der("test", &[0_u8; 32]).expect("test OIDC key");
    let oidc_config = tunnel_catalog::OidcConfig::new(
        "https://issuer.example",
        ["audience".to_owned()],
        vec![oidc_key],
    )
    .expect("test OIDC config");
    let oidc =
        Arc::new(tunnel_catalog::OidcVerifier::new(oidc_config).expect("test OIDC verifier"));
    let options = crate::RelayOptions::new(oidc);
    let limits = options.limits.clone();
    let handle = crate::RelayHandle::spawn(options, Arc::new(MemoryCatalog::new()));
    assert_eq!(
        handle.candidate_attach_reading_for_test().await,
        None,
        "an actor with no device routes has no reader"
    );

    let _router = crate::http::device_router_with_peer(
        handle.clone(),
        None,
        limits,
        Some(Arc::clone(&fixture.client_runtime)),
    );
    assert_eq!(
        handle.candidate_attach_reading_for_test().await,
        Some(true),
        "the reader is installed and reads the ready runtime"
    );
    fixture.client_runtime.withdraw_peer_readiness().await;
    assert_eq!(
        handle.candidate_attach_reading_for_test().await,
        Some(false),
        "the reader follows the runtime the device routes refuse on"
    );
}

/// Readiness and public admission must move together in both directions:
/// a withdrawal must fence admission no later than it withdraws readiness,
/// and a recovery must not report readiness before admission accepts.
///
/// They are one atomic read wherever signed membership has not moved past
/// the installed routes — `/readyz` is `health::ready_response(
/// PeerRuntime::reports_ready())`, which is `is_ready` and the E1-43 evidence
/// check, and public admission is `http::peer_admits_public_work`, which is
/// `is_ready` — so this samples
/// both through their production entry points across repeated withdrawals and
/// restorations, including while a concurrent reader is sampling, and requires
/// that no observation ever sees one without the other.
#[tokio::test]
async fn peer_readiness_and_admission_never_disagree() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("seed a reachable route");

    let runtime = Arc::clone(&fixture.client_runtime);
    let sampler_stop = CancellationToken::new();
    let sampler = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        let stop = sampler_stop.clone();
        async move {
            let mut disagreements = 0usize;
            let mut samples = 0usize;
            while !stop.is_cancelled() {
                let admits = crate::http::peer_admits_public_work(Some(&runtime));
                let readyz = crate::health::ready_response(runtime.reports_ready()).status()
                    == StatusCode::OK;
                if admits != readyz {
                    disagreements += 1;
                }
                samples += 1;
                tokio::task::yield_now().await;
            }
            (samples, disagreements)
        }
    });

    for pass in 0..8 {
        // Withdrawal: admission must be fenced no later than readiness.
        fixture.client_runtime.withdraw_peer_readiness().await;
        assert!(
            !crate::http::peer_admits_public_work(Some(&runtime)),
            "pass {pass}: admission survived a readiness withdrawal"
        );
        assert_eq!(
            crate::health::ready_response(runtime.reports_ready()).status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "pass {pass}: /readyz stayed ready through a withdrawal"
        );

        // Recovery: readiness must not be reported before admission accepts.
        fixture.client_runtime.set_peer_capacity(1).await;
        fixture
            .client_runtime
            .refresh_required_routes(vec![fixture.target.clone()])
            .await
            .expect("recovery probe");
        let readyz =
            crate::health::ready_response(runtime.reports_ready()).status() == StatusCode::OK;
        let admits = crate::http::peer_admits_public_work(Some(&runtime));
        assert!(readyz, "pass {pass}: readiness did not recover");
        assert!(
            admits,
            "pass {pass}: readiness reported ready while admission still refused"
        );
    }

    sampler_stop.cancel();
    let (samples, disagreements) = sampler.await.expect("readiness sampler join");
    assert!(samples > 0, "readiness sampler observed nothing");
    assert_eq!(
        disagreements, 0,
        "readiness and admission disagreed in {disagreements} of {samples} samples"
    );

    fixture.shutdown().await;
}

/// A peer which is itself unready must still answer the authenticated
/// reachability probe.  `GET /internal/v1/health` is "Authenticated
/// version/readiness metadata, bounded response" (docs/cluster.md, internal
/// request contract): a route whose purpose is to report readiness cannot
/// require the responder to already be ready, because then the prober cannot
/// distinguish a peer which is starting from one which is unreachable.
#[tokio::test]
async fn real_h3_probe_converges_while_peer_cluster_readiness_is_withdrawn() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    fixture.withdraw_server_cluster_readiness().await;

    let result = fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await;
    assert!(
        result.is_ok(),
        "probe to an unready peer did not converge: {result:?}"
    );
    assert!(
        fixture.client_readiness.is_ready(),
        "source relay stayed unready behind an unready peer"
    );
    assert_eq!(
        fixture
            .client_readiness
            .route_readiness(DESTINATION_NODE)
            .map(|route| route.state),
        Some(PeerProbeState::Reachable)
    );
    // The peer's own readiness is unchanged by answering the probe: admitting
    // a reachability probe is not admitting cluster work.
    assert!(!fixture.server_runtime.is_ready());

    fixture.shutdown().await;
}

/// Two relays must not wait on each other.  The destination flaps through
/// withdrawal and restoration while the source probes; the source's route
/// readiness must converge on each pass rather than starve.
#[tokio::test]
async fn real_h3_probe_converges_across_a_peer_readiness_flap() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    for pass in 0..4 {
        if pass % 2 == 0 {
            fixture.withdraw_server_cluster_readiness().await;
        } else {
            fixture.restore_server_cluster_readiness().await;
        }
        let result = fixture
            .client_runtime
            .refresh_required_routes(vec![fixture.target.clone()])
            .await;
        assert!(
            result.is_ok(),
            "probe pass {pass} failed while the peer flapped: {result:?}"
        );
        assert!(
            fixture.client_readiness.is_ready(),
            "source readiness starved on flap pass {pass}"
        );
    }
    fixture.shutdown().await;
}

/// Withdrawing readiness must not loosen probe admission.  A peer whose
/// authenticated certificate is not one of the currently approved pins is
/// still refused, withdrawn or not, and the refusal is recorded as an
/// explicit route failure rather than silently accepted.
#[tokio::test]
async fn real_h3_probe_still_refuses_an_unapproved_peer_while_withdrawn() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    for withdrawn in [false, true] {
        if withdrawn {
            fixture.withdraw_server_cluster_readiness().await;
        }
        fixture.install_unapproved_server_route().await;
        let result = fixture
            .client_runtime
            .refresh_required_routes(vec![fixture.target.clone()])
            .await;
        assert!(
            result.is_err(),
            "unapproved peer probe was admitted (withdrawn={withdrawn}): {result:?}"
        );
        assert!(
            !fixture.client_readiness.is_ready(),
            "source readiness survived an unapproved peer (withdrawn={withdrawn})"
        );
        assert_eq!(
            fixture
                .client_readiness
                .route_readiness(DESTINATION_NODE)
                .map(|route| route.state),
            Some(PeerProbeState::Unreachable)
        );
    }
    fixture.shutdown().await;
}

/// A relay with no installed route set has no verified pin evidence at all
/// and must refuse every probe, withdrawn or not.  This is the fail-closed
/// boundary the withdrawal path must not cross.
#[tokio::test]
async fn real_h3_probe_is_refused_without_a_known_route_set() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    fixture.withdraw_server_cluster_readiness().await;
    fixture
        .server_readiness
        .replace_required_routes(std::iter::empty::<PeerRouteTarget>())
        .await
        .expect("empty destination route set");

    let result = fixture
        .client_runtime
        .refresh_required_routes(vec![fixture.target.clone()])
        .await;
    assert!(
        result.is_err(),
        "probe was admitted without any approved peer route: {result:?}"
    );
    assert!(!fixture.client_readiness.is_ready());

    fixture.shutdown().await;
}

/// The withdrawal itself must make peer readiness false and drop stale probe
/// evidence, so a relay cannot keep serving on a probe result recorded before
/// its membership authority was lost.
#[tokio::test]
async fn peer_readiness_withdrawal_drops_stale_probe_evidence() {
    let fixture = H3Fixture::new(ProbeMode::Runtime, 2).await;
    fixture
        .server_readiness
        .record_probe(&fixture.server_route, PeerProbeState::Reachable)
        .await
        .expect("seed reachable route");
    assert_eq!(
        fixture
            .server_readiness
            .route_readiness(SOURCE_NODE)
            .map(|route| route.state),
        Some(PeerProbeState::Reachable)
    );
    let before = fixture.server_readiness.current_revision();

    fixture.withdraw_server_cluster_readiness().await;

    assert!(!fixture.server_readiness.is_ready());
    assert_eq!(
        fixture
            .server_readiness
            .route_readiness(SOURCE_NODE)
            .map(|route| route.state),
        Some(PeerProbeState::Pending),
        "withdrawal kept stale reachability evidence"
    );
    let snapshot = fixture.server_readiness.snapshot();
    assert_eq!(snapshot.reachable_routes, 0);
    assert_eq!(snapshot.capacity_ready_routes, 0);
    assert_eq!(snapshot.available_capacity, None);
    assert_eq!(
        snapshot.required_routes, 1,
        "withdrawal dropped the verified route and pin set"
    );
    assert!(
        snapshot.revision > before,
        "withdrawal did not fence in-flight probe results"
    );

    fixture.shutdown().await;
}

/// Binding provider that verifies every requested node/boot with a fresh
/// signed membership record, as the live membership runtime would.
struct SignedBindingProvider;

impl PeerBindingProvider for SignedBindingProvider {
    fn binding<'a>(
        &'a self,
        node_id: &'a str,
        boot_id: &'a str,
        now: DateTime<Utc>,
    ) -> PeerBindingFuture<'a> {
        Box::pin(async move { Ok(crate::routing::tests::remote_binding(node_id, boot_id, now)) })
    }

    fn is_ready(&self) -> bool {
        true
    }
}

/// Task row M7-C107, at the layer that failed: a device reconnecting to the
/// same owner relay takes a new owner epoch on the same node and boot, while
/// an ingress still holds the previous session's route in its cache.
/// `PeerRuntime::resolve` must return the epoch the catalog now names.
///
/// Red without the wiring: if `resolve` re-resolves through the router with
/// the binding (the pre-fix code) instead of binding the read it just made,
/// the cache answers with the superseded epoch 1 and the owner would refuse
/// every request naming it ("peer request is not for this owner").
#[tokio::test]
async fn peer_runtime_resolve_returns_the_read_epoch_not_a_superseded_cached_one() {
    use tunnel_catalog::{
        CatalogFixture, FixtureDevice, MembershipRecord, MembershipRole, OwnerClaimRequest,
        TenantRecord, UserRecord,
    };

    let tenant_id = uuid::Uuid::from_u128(1);
    let device_id = uuid::Uuid::from_u128(2);
    let owner_user_id = uuid::Uuid::from_u128(3);
    let catalog = Arc::new(MemoryCatalog::new());
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: "tenant".to_owned(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id: owner_user_id,
                display_name: "owner".to_owned(),
            }],
            memberships: vec![MembershipRecord {
                tenant_id,
                user_id: owner_user_id,
                role: MembershipRole::Member,
                active: true,
            }],
            devices: vec![FixtureDevice {
                tenant_id,
                device_id,
                owner_user_id,
                display_name: "device".to_owned(),
                active: true,
                last_seen_at: None,
            }],
            ..CatalogFixture::default()
        })
        .await
        .expect("seed device");
    let claim = |session_id: &str| OwnerClaimRequest {
        deployment_incarnation: "inc-1".to_owned(),
        tenant_id,
        device_id,
        node_id: "node-b".to_owned(),
        boot_id: "boot-b".to_owned(),
        session_id: session_id.to_owned(),
        lease_expires_at: Utc::now() + chrono::Duration::seconds(30),
    };

    let directory: Arc<dyn Catalog> = catalog.clone();
    let router = Arc::new(
        OwnerRouter::with_cache_ttl(
            directory,
            RelayIdentity::new("inc-1", "node-a", "boot-a").expect("identity"),
            Duration::from_secs(5),
        )
        .expect("router"),
    );
    let pki = FixturePki::new();
    let leaf = pki.issue_peer("node-a");
    let client = PeerClient::new(
        quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).expect("endpoint"),
        ApprovedPeerPins::new([spki_sha256_from_der(&leaf.der).expect("pin")]).expect("pins"),
        PeerTransportLimits::default(),
    )
    .expect("peer client");
    let runtime = PeerRuntime::new(
        client,
        router,
        Arc::new(SignedBindingProvider),
        "node-a",
        "boot-a",
    );
    let scope = crate::routing::OwnerScope::new(tenant_id, device_id);

    // The previous session: resolved, bound and cached by this ingress.
    let first = catalog
        .claim_owner(&claim("session-1"))
        .await
        .expect("claim");
    let route = runtime
        .resolve(scope, Utc::now())
        .await
        .expect("first route");
    assert_eq!(route.owner_token(), &first.token);
    assert!(route.peer_binding().is_some());

    // The device reconnects to the same relay: same node and boot, new epoch.
    assert!(catalog.release_owner(&first.token).await.expect("release"));
    let second = catalog
        .claim_owner(&claim("session-2"))
        .await
        .expect("reclaim");
    assert!(second.token.epoch > first.token.epoch);
    assert_eq!(
        (second.token.node_id.as_str(), second.token.boot_id.as_str()),
        ("node-b", "boot-b")
    );

    let route = runtime
        .resolve(scope, Utc::now())
        .await
        .expect("second route");
    assert_eq!(
        route.owner_token(),
        &second.token,
        "PeerRuntime::resolve returned a superseded cached owner epoch"
    );
    assert!(route.peer_binding().is_some());
}
