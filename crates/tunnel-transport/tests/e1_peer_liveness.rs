//! E1-23: private peer connection liveness is separate from how long a quiet
//! stream may stay open.
//!
//! Every case runs real QUIC over loopback UDP through a test-owned datagram
//! forwarder.  Cutting the forwarder drops every datagram in both directions,
//! so the peer vanishes the way a killed process or a lost host does: no
//! `CONNECTION_CLOSE`, no reset, nothing.
//!
//! The limits scale the production values down (liveness 15 s -> 3 s,
//! keep-alive 5 s -> 1 s) and keep the same ordering as production: the
//! per-operation stream allowance is several times the liveness timeout.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use mesh_test_support::peer_delay;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use tokio::{
    net::UdpSocket,
    sync::{Notify, watch},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PEER_KEEP_ALIVE_INTERVAL, PEER_LIVENESS_TIMEOUT, PeerClient, PeerDestination,
    PeerServer, PeerServerStream, PeerSilence, PeerTransportError, PeerTransportLimits,
    SharedPeerPins, TlsIdentity, load_peer_client_config_from_pem,
    load_peer_server_config_from_pem, spki_sha256_from_der,
};

const SERVER_NAME: &str = "localhost";
const QUIET_PATH: &str = "/e1/quiet";
const ECHO_PATH: &str = "/e1/echo";
/// Answers with more than one stream may hold unread.
const FLOOD_PATH: &str = "/e1/flood";
const RESPONSE: &[u8] = b"synthetic-liveness-response";

/// The quiet-stream allowance: the per-operation idle timeout.
const STREAM_ALLOWANCE: Duration = Duration::from_secs(16);
/// The scaled connection liveness timeout.
const LIVENESS: Duration = Duration::from_secs(3);
/// The scaled keep-alive interval.
const KEEP_ALIVE: Duration = Duration::from_secs(1);
/// A vanished peer must fail an in-flight request inside this, which is well
/// under [`STREAM_ALLOWANCE`]: the liveness timeout, plus the one idle-timer
/// restart QUIC allows when this side sends after its last receive, plus
/// scheduling margin on a loaded machine.
const VANISHED_PEER_BOUND: Duration = Duration::from_secs(8);
/// How long the quiet healthy stream stays silent: more than two liveness
/// timeouts, less than the stream allowance.
const QUIET_PERIOD: Duration = Duration::from_secs(8);
const SETUP_TIMEOUT: Duration = Duration::from_secs(5);

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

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
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("liveness CA key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "E1 liveness CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = params
            .self_signed(&ca_key)
            .expect("liveness CA certificate");
        Self {
            ca_pem: ca.pem(),
            ca,
            ca_key,
        }
    }

    fn issue_peer(&self, node_id: &str) -> Leaf {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("liveness peer key");
        let mut params =
            CertificateParams::new(vec![SERVER_NAME.to_owned()]).expect("liveness peer params");
        params
            .distinguished_name
            .push(DnType::CommonName, format!("peer/{node_id}"));
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{node_id}")
                .try_into()
                .expect("liveness peer role URI"),
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let issuer = rcgen::Issuer::from_ca_cert_der(self.ca.der(), &self.ca_key)
            .expect("liveness CA issuer");
        let certificate = params
            .signed_by(&key, &issuer)
            .expect("liveness peer certificate");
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

/// A loopback UDP forwarder between one client endpoint and the server.
///
/// While `cut` is set it reads and discards every datagram in both
/// directions, which is a path that silently stopped carrying traffic.
struct Path {
    address: SocketAddr,
    cut: Arc<AtomicBool>,
    replies_cut: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Path {
    async fn start(server: SocketAddr) -> TestResult<Self> {
        let front = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let back = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        back.connect(server).await?;
        let address = front.local_addr()?;
        let cut = Arc::new(AtomicBool::new(false));
        let task_cut = cut.clone();
        let replies_cut = Arc::new(AtomicBool::new(false));
        let task_replies_cut = replies_cut.clone();
        let task = tokio::spawn(async move {
            let mut client = None;
            let mut inbound = vec![0_u8; 65_536];
            let mut outbound = vec![0_u8; 65_536];
            loop {
                tokio::select! {
                    received = front.recv_from(&mut inbound) => {
                        let Ok((length, from)) = received else { break };
                        client = Some(from);
                        if !task_cut.load(Ordering::Acquire) {
                            let _ = back.send(&inbound[..length]).await;
                        }
                    }
                    received = back.recv(&mut outbound) => {
                        let Ok(length) = received else { break };
                        if let Some(client) = client
                            && !task_cut.load(Ordering::Acquire)
                            && !task_replies_cut.load(Ordering::Acquire)
                        {
                            let _ = front.send_to(&outbound[..length], client).await;
                        }
                    }
                }
            }
        });
        Ok(Self {
            address,
            cut,
            replies_cut,
            task,
        })
    }

    fn cut(&self) {
        self.cut.store(true, Ordering::Release);
    }

    fn mend(&self) {
        self.cut.store(false, Ordering::Release);
        self.replies_cut.store(false, Ordering::Release);
    }
}

impl Drop for Path {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Server {
    address: SocketAddr,
    admitted: Arc<Notify>,
    release: watch::Sender<bool>,
    /// Handlers that ended without completing: their stream or connection
    /// failed under them.
    handlers_dropped: Arc<AtomicUsize>,
    handlers_completed: Arc<AtomicUsize>,
    diagnostics: Arc<tunnel_transport::PeerServerDiagnostics>,
    cancel: CancellationToken,
    task: JoinHandle<Result<(), PeerTransportError>>,
}

struct HandlerGuard {
    completed: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
    completed_normally: bool,
}

impl Drop for HandlerGuard {
    fn drop(&mut self) {
        if self.completed_normally {
            self.completed.fetch_add(1, Ordering::AcqRel);
        } else {
            self.dropped.fetch_add(1, Ordering::AcqRel);
        }
    }
}

impl Server {
    fn start(
        pki: &FixturePki,
        server_leaf: &Leaf,
        client_leaf: &Leaf,
        limits: &PeerTransportLimits,
    ) -> Self {
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        Self::start_at(any, pki, server_leaf, &[client_leaf], limits)
    }

    fn start_at(
        address: SocketAddr,
        pki: &FixturePki,
        server_leaf: &Leaf,
        client_leaves: &[&Leaf],
        limits: &PeerTransportLimits,
    ) -> Self {
        let mut server_config = load_peer_server_config_from_pem(
            pki.chain(server_leaf).as_bytes(),
            server_leaf.private_key_pem.as_bytes(),
            pki.ca_pem.as_bytes(),
        )
        .expect("liveness server TLS config");
        limits
            .apply_to_server_config(&mut server_config)
            .expect("liveness server transport config");
        // One that just stopped may hold its address a moment longer.
        let endpoint = (0..100)
            .find_map(|_| {
                let bound = quinn::Endpoint::server(server_config.clone(), address);
                if bound.is_err() {
                    std::thread::sleep(Duration::from_millis(20));
                }
                bound.ok()
            })
            .expect("liveness server endpoint");
        let address = endpoint.local_addr().expect("liveness server address");
        let admitted = Arc::new(Notify::new());
        let (release, release_receiver) = watch::channel(false);
        let handlers_dropped = Arc::new(AtomicUsize::new(0));
        let handlers_completed = Arc::new(AtomicUsize::new(0));
        let handler_admitted = admitted.clone();
        let handler_dropped = handlers_dropped.clone();
        let handler_completed = handlers_completed.clone();
        let handler = move |_identity: TlsIdentity,
                            request: Request<()>,
                            mut stream: PeerServerStream| {
            let admitted = handler_admitted.clone();
            let mut release = release_receiver.clone();
            let completed = handler_completed.clone();
            let dropped = handler_dropped.clone();
            async move {
                // Owned by the handler future itself, so it is dropped when
                // the handler ends or is dropped, not when it is built.
                let mut guard = HandlerGuard {
                    completed,
                    dropped,
                    completed_normally: false,
                };
                // Read the request to its end before answering, as the
                // relay's own handlers do (its health route waits for the
                // request's end before it responds).  A handler that answers and returns
                // while the dialler is still finishing its request drops
                // the receive half unread, which QUIC reports to the dialler
                // as STOP_SENDING(0): its `finish` then fails with "Remote
                // reset: 0x0" whenever the answer wins that race.
                let mut echo = Vec::new();
                while let Some(chunk) = stream.recv_chunk().await? {
                    if request.uri().path() == DELAY_PATH {
                        echo.extend_from_slice(chunk.as_bytes());
                        assert!(echo.len() <= PAYLOAD);
                    }
                }
                if matches!(request.uri().path(), QUIET_PATH | "/probe") {
                    admitted.notify_one();
                    // Silent: no response head, no body, until released.
                    while !*release.borrow() {
                        release
                            .changed()
                            .await
                            .map_err(|_| PeerTransportError::Cancelled)?;
                    }
                }
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .body(())
                    .map_err(|_| PeerTransportError::H3("test response build failed".to_owned()))?;
                stream.send_response(response).await?;
                if request.uri().path() == FLOOD_PATH {
                    loop {
                        stream.send_chunked(&[0; 16 * 1024]).await?;
                    }
                }
                if request.uri().path() == DELAY_PATH {
                    let (mut send, _recv) = stream.split();
                    send.send_body_until(
                        mesh_http::Body::Owned(Bytes::from(echo)),
                        Instant::now() + SETUP_TIMEOUT,
                    )
                    .await?;
                    send.finish().await?;
                } else {
                    stream.send_chunk(Bytes::from_static(RESPONSE)).await?;
                    stream.finish().await?;
                }
                guard.completed_normally = true;
                Ok(())
            }
        };
        let client_pins = client_leaves
            .iter()
            .map(|leaf| spki_sha256_from_der(&leaf.der).expect("liveness client pin"));
        let pins = SharedPeerPins::new(
            ApprovedPeerPins::new(client_pins).expect("liveness client pin set"),
        )
        .expect("liveness client pins");
        let server = PeerServer::new_with_pin_provider(
            endpoint,
            pins,
            limits.clone(),
            |_identity: &TlsIdentity, _request: &Request<()>| true,
            handler,
        )
        .expect("liveness peer server");
        let diagnostics = server.diagnostics();
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move { server.serve(task_cancel).await });
        Self {
            address,
            admitted,
            release,
            handlers_dropped,
            handlers_completed,
            diagnostics,
            cancel,
            task,
        }
    }

    fn connections(&self) -> usize {
        self.diagnostics.snapshot().connections.len()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

fn client(
    pki: &FixturePki,
    client_leaf: &Leaf,
    server_leaf: &Leaf,
    limits: &PeerTransportLimits,
) -> PeerClient {
    let pin = spki_sha256_from_der(&server_leaf.der).expect("liveness server pin");
    client_of(pki, client_leaf, &[pin], limits)
}

fn client_of(
    pki: &FixturePki,
    client_leaf: &Leaf,
    server_pins: &[tunnel_transport::SpkiSha256],
    limits: &PeerTransportLimits,
) -> PeerClient {
    client_with_address(pki, client_leaf, server_pins, limits).0
}

fn client_with_address(
    pki: &FixturePki,
    client_leaf: &Leaf,
    server_pins: &[tunnel_transport::SpkiSha256],
    limits: &PeerTransportLimits,
) -> (PeerClient, SocketAddr) {
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("liveness client endpoint");
    let mut client_config = load_peer_client_config_from_pem(
        pki.chain(client_leaf).as_bytes(),
        client_leaf.private_key_pem.as_bytes(),
        pki.ca_pem.as_bytes(),
    )
    .expect("liveness client TLS config");
    limits
        .apply_to_client_config(&mut client_config)
        .expect("liveness client transport config");
    endpoint.set_default_client_config(client_config);
    let pins = ApprovedPeerPins::new(server_pins.iter().copied()).expect("liveness server pin set");
    let address = endpoint.local_addr().unwrap();
    let client = PeerClient::new(endpoint, pins, limits.clone()).expect("liveness peer client");
    (client, address)
}

const DELAY_PATH: &str = "/e1/delay";
const PAYLOAD: usize = 131_123;

#[tokio::test]
async fn bounded_probe_exchanges_a_fragmented_body_and_releases_its_driver() -> TestResult {
    use tunnel_transport::{PeerProbeError, PeerProbeLimits, peer_probe, serve_peer_probe};
    let pki = FixturePki::new();
    let client = pki.issue_peer("probe-client");
    let server = pki.issue_peer("probe-server");
    let server_config = load_peer_server_config_from_pem(
        pki.chain(&server).as_bytes(),
        server.private_key_pem.as_bytes(),
        pki.ca_pem.as_bytes(),
    )?;
    let remote = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse()?)?;
    let address = remote.local_addr()?;
    let limits = PeerProbeLimits::new(PAYLOAD, SETUP_TIMEOUT, 2)?;
    let cancel = CancellationToken::new();
    let task = tokio::spawn(serve_peer_probe(
        remote,
        ApprovedPeerPins::new([spki_sha256_from_der(&client.der)?])?,
        limits.clone(),
        cancel.clone(),
    ));
    let mut local = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    local.set_default_client_config(load_peer_client_config_from_pem(
        pki.chain(&client).as_bytes(),
        client.private_key_pem.as_bytes(),
        pki.ca_pem.as_bytes(),
    )?);
    let approved = ApprovedPeerPins::new([spki_sha256_from_der(&server.der)?])?;
    let input = Bytes::from(vec![0x56; PAYLOAD]);
    let reply = peer_probe(
        &local,
        address,
        SERVER_NAME,
        input.clone(),
        limits.clone(),
        &approved,
    )
    .await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, input);
    let large = Bytes::from(vec![0; PAYLOAD + 1]);
    assert!(matches!(
        peer_probe(&local, address, SERVER_NAME, large, limits, &approved).await,
        Err(PeerProbeError::BodyTooLarge { .. })
    ));
    timeout(SETUP_TIMEOUT, local.wait_idle()).await?;
    cancel.cancel();
    timeout(SETUP_TIMEOUT, task).await???;
    Ok(())
}

#[tokio::test]
async fn probe_times_out_waiting_for_a_silent_response_and_releases_its_driver() -> TestResult {
    use tunnel_transport::{PeerProbeError, PeerProbeLimits, peer_probe};

    let pki = FixturePki::new();
    let client = pki.issue_peer("probe-client");
    let owner = pki.issue_peer("probe-server");
    let mut server = Server::start(&pki, &owner, &client, &PeerTransportLimits::default());
    let mut local = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    local.set_default_client_config(load_peer_client_config_from_pem(
        pki.chain(&client).as_bytes(),
        client.private_key_pem.as_bytes(),
        pki.ca_pem.as_bytes(),
    )?);
    let approved = ApprovedPeerPins::new([spki_sha256_from_der(&owner.der)?])?;
    let body = Bytes::from_static(b"silent response probe");
    let deadline = Duration::from_secs(3);
    let limits = PeerProbeLimits::new(body.len(), deadline, 1)?;
    let probe = peer_probe(&local, server.address, SERVER_NAME, body, limits, &approved);
    tokio::pin!(probe);

    // The handler signals only after consuming the entire request. A timeout
    // during the handshake or upload must fail this test.
    let started = Instant::now();
    tokio::select! {
        biased;
        _ = server.admitted.notified() => {}
        result = &mut probe => return Err(format!("probe ended before admission: {result:?}").into()),
        _ = sleep(SETUP_TIMEOUT) => return Err("probe was never admitted".into()),
    }
    let result = timeout(SETUP_TIMEOUT, probe).await?;
    assert!(matches!(result, Err(PeerProbeError::Timeout)), "{result:?}");
    assert!(started.elapsed() >= deadline);

    // Leave the listener running and the handler parked until the client
    // releases the connection on its own.
    timeout(SETUP_TIMEOUT, local.wait_idle()).await?;
    wait_until("release of the silent probe", SETUP_TIMEOUT, || {
        server.connections() == 0 && server.handlers_dropped.load(Ordering::Acquire) == 1
    })
    .await?;
    assert_eq!(server.handlers_completed.load(Ordering::Acquire), 0);
    server.cancel.cancel();
    timeout(SETUP_TIMEOUT, &mut server.task).await???;
    Ok(())
}

/// Loopback mTLS transport only. Every stream carries a distinct body.
#[tokio::test]
#[ignore = "opt-in simulated peer latency"]
async fn delayed_mesh_bursts_preserve_each_stream() -> TestResult {
    for rtt_ms in [0, 1, 3, 10] {
        timeout(
            Duration::from_secs(15),
            delayed_bursts(peer_delay::Profile::Delay(rtt_ms)),
        )
        .await??;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "opt-in simulated peer loss, packet size limit and reordering"]
async fn impaired_mesh_bursts_preserve_each_stream() -> TestResult {
    for profile in peer_delay::Profile::IMPAIRED {
        timeout(Duration::from_secs(15), delayed_bursts(profile)).await??;
    }
    Ok(())
}

async fn delayed_bursts(profile: peer_delay::Profile) -> TestResult {
    let rtt_ms = profile.rtt_ms();
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("liveness-client");
    let server_leaf = pki.issue_peer("liveness-server");
    let limits = liveness_limits();
    let server = Server::start(&pki, &server_leaf, &client_leaf, &limits);
    let pin = spki_sha256_from_der(&server_leaf.der)?;
    let (client, ingress) = client_with_address(&pki, &client_leaf, &[pin], &limits);
    let proxy = peer_delay::start_profile(ingress, server.address, profile);
    let address = proxy.address;
    let mut connection_id = None;
    for wave in 0..4 {
        let bodies = (0..8)
            .map(|id| {
                Bytes::from(
                    (0..PAYLOAD)
                        .map(|i| ((i + wave * 8 + id) % 251) as u8)
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>();
        let start = Instant::now();
        let client = &client;
        let requests = bodies.iter().map(|body| async move {
            let (mut send, mut recv) = client
                .open(
                    PeerDestination::new(address, SERVER_NAME),
                    request(DELAY_PATH),
                )
                .await
                .unwrap()
                .split();
            send.send_body_until(
                mesh_http::Body::Owned(body.clone()),
                Instant::now() + SETUP_TIMEOUT,
            )
            .await
            .unwrap();
            send.finish().await.unwrap();
            assert_eq!(recv.recv_response().await.unwrap().status(), StatusCode::OK);
            let mut echoed = Vec::with_capacity(PAYLOAD);
            while let Some(chunk) = recv.recv_chunk().await.unwrap() {
                echoed.extend_from_slice(chunk.as_bytes());
            }
            assert_eq!(echoed.as_slice(), body.as_ref());
        });
        futures_util::future::join_all(requests).await;
        let snapshot = server.diagnostics.snapshot();
        let [connection] = snapshot.connections.as_slice() else {
            panic!("expected one peer connection after wave {wave}");
        };
        let original = connection_id.get_or_insert(connection.connection_id);
        assert_eq!(connection.connection_id, *original, "redial in wave {wave}");
        assert_eq!(connection.accepted_streams, ((wave + 1) * 8) as u64);
        println!(
            "UPLINK_BURST target_rtt_ms={rtt_ms} wave={wave} streams=8 bytes_each_way={PAYLOAD} elapsed_ms={:.2} connections={} profile={profile:?}",
            start.elapsed().as_secs_f64() * 1e3,
            snapshot.connections.len()
        );
    }
    client.shutdown().await?;
    proxy.stop();
    Ok(())
}

fn request(path: &str) -> Request<()> {
    Request::builder()
        .method("POST")
        .uri(format!("https://{SERVER_NAME}{path}"))
        .body(())
        .expect("liveness request")
}

fn liveness_limits() -> PeerTransportLimits {
    PeerTransportLimits {
        handshake_timeout: SETUP_TIMEOUT,
        stream_timeout: SETUP_TIMEOUT,
        idle_timeout: STREAM_ALLOWANCE,
        drain_timeout: Duration::from_secs(1),
        liveness_timeout: LIVENESS,
        keep_alive_interval: KEEP_ALIVE,
        ..PeerTransportLimits::default()
    }
}

/// One echo request on a checked-out connection.  Every failure names the
/// caller's step and the operation that failed.
async fn echo(step: &str, connection: tunnel_transport::PeerConnectionHandle) -> TestResult {
    let mut stream = connection
        .open(request(ECHO_PATH))
        .await
        .map_err(|error| format!("{step} echo: open: {error}"))?;
    stream
        .finish()
        .await
        .map_err(|error| format!("{step} echo: finish request: {error}"))?;
    let response = stream
        .recv_response()
        .await
        .map_err(|error| format!("{step} echo: response head: {error}"))?;
    if response.status() != StatusCode::OK {
        return Err(format!("{step} echo answered {}", response.status()).into());
    }
    while stream
        .recv_chunk()
        .await
        .map_err(|error| format!("{step} echo: response body: {error}"))?
        .is_some()
    {}
    Ok(())
}

async fn wait_until(what: &str, bound: Duration, mut done: impl FnMut() -> bool) -> TestResult {
    let deadline = Instant::now() + bound;
    while !done() {
        if Instant::now() >= deadline {
            return Err(format!("{what} did not happen within {bound:?}").into());
        }
        sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

/// The production values and how the configured idle timeout bounds them.
#[test]
fn liveness_defaults_are_fifteen_and_five_seconds_and_never_exceed_the_idle_timeout() {
    assert_eq!(PEER_LIVENESS_TIMEOUT, Duration::from_secs(15));
    assert_eq!(PEER_KEEP_ALIVE_INTERVAL, Duration::from_secs(5));

    // The relay's default and maximum `cluster.peer_idle_timeout_seconds`.
    let default = PeerTransportLimits::default();
    assert_eq!(default.idle_timeout, Duration::from_secs(60));
    assert_eq!(
        default.effective_liveness_timeout(),
        Duration::from_secs(15)
    );
    assert_eq!(
        default.effective_keep_alive_interval(),
        Duration::from_secs(5)
    );

    // A deployment that configured a shorter idle timeout keeps that shorter
    // detection, with three keep-alive intervals inside it.
    let short = PeerTransportLimits::default()
        .with_timeouts(Duration::from_secs(6), Duration::from_secs(30))
        .expect("short idle limits");
    assert_eq!(short.effective_liveness_timeout(), Duration::from_secs(6));
    assert_eq!(
        short.effective_keep_alive_interval(),
        Duration::from_secs(2)
    );

    let shortest = PeerTransportLimits::default()
        .with_timeouts(Duration::from_secs(1), Duration::from_secs(30))
        .expect("shortest idle limits");
    assert_eq!(
        shortest.effective_liveness_timeout(),
        Duration::from_secs(1)
    );
    assert_eq!(
        shortest.effective_keep_alive_interval(),
        Duration::from_secs(1) / 3
    );

    // A keep-alive interval that rounds to nothing is refused rather than
    // silently disabling keep-alive.
    let invalid = PeerTransportLimits {
        keep_alive_interval: Duration::ZERO,
        ..PeerTransportLimits::default()
    };
    assert!(matches!(
        invalid.validate(),
        Err(PeerTransportError::InvalidLimits)
    ));
}

/// A request is in flight, waiting for its response head, when the peer
/// vanishes without a `CONNECTION_CLOSE`.  The waiting side gets a transport
/// error inside the liveness bound -- not the per-operation timeout at the
/// stream allowance -- and the accepting side drops its handler inside the
/// same bound, so either end notices.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_flight_request_toward_a_vanished_peer_fails_inside_the_liveness_bound() -> TestResult {
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("liveness-client");
    let server_leaf = pki.issue_peer("liveness-server");
    let limits = liveness_limits();
    let server = Server::start(&pki, &server_leaf, &client_leaf, &limits);
    let path = Path::start(server.address).await?;
    let client = client(&pki, &client_leaf, &server_leaf, &limits);

    let connection = client
        .connect(PeerDestination::new(path.address, SERVER_NAME))
        .await?;
    let mut stream = connection.open(request(QUIET_PATH)).await?;
    stream.finish().await?;
    timeout(SETUP_TIMEOUT, server.admitted.notified())
        .await
        .map_err(|_| "the quiet handler did not admit the request")?;

    path.cut();
    let cut_at = Instant::now();
    let result = timeout(STREAM_ALLOWANCE * 2, stream.recv_response())
        .await
        .map_err(|_| "the in-flight request was never answered")?;
    let elapsed = cut_at.elapsed();
    let error = match result {
        Ok(response) => {
            return Err(
                format!("a vanished peer answered with status {}", response.status()).into(),
            );
        }
        Err(error) => error,
    };
    // The per-operation timeout is the *stream* allowance.  Liveness must
    // have ended the wait first, as a connection failure.
    if matches!(error, PeerTransportError::Timeout) {
        return Err(format!(
            "the wait ended at the per-operation timeout after {elapsed:?}, not by liveness"
        )
        .into());
    }
    if elapsed >= VANISHED_PEER_BOUND {
        return Err(format!(
            "a vanished peer was noticed after {elapsed:?}; the bound is {VANISHED_PEER_BOUND:?} ({error})"
        )
        .into());
    }
    if elapsed < KEEP_ALIVE {
        return Err(format!(
            "the request failed after {elapsed:?}, before liveness could have expired ({error})"
        )
        .into());
    }
    eprintln!("vanished peer noticed by the dialling side after {elapsed:?}: {error}");

    // The accepting side: its handler is dropped, uncompleted, in the bound.
    wait_until(
        "the accepting side dropping the vanished dialler's handler",
        VANISHED_PEER_BOUND.saturating_sub(cut_at.elapsed()) + Duration::from_secs(1),
        || server.handlers_dropped.load(Ordering::Acquire) == 1,
    )
    .await?;
    eprintln!(
        "vanished peer noticed by the accepting side within {:?}",
        cut_at.elapsed()
    );
    if server.handlers_completed.load(Ordering::Acquire) != 0 {
        return Err("the quiet handler completed although it was never released".into());
    }
    wait_until(
        "the accepting side releasing the vanished dialler's connection",
        Duration::from_secs(2),
        || server.connections() == 0,
    )
    .await?;

    drop(stream);
    let _ = client.shutdown().await;
    Ok(())
}

/// A healthy owner that is simply slow: the stream is silent for more than
/// two liveness timeouts and nothing else uses the connection.  Keep-alive
/// keeps the connection, and the response still arrives on the same stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quiet_healthy_stream_outlives_the_liveness_timeout() -> TestResult {
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("quiet-client");
    let server_leaf = pki.issue_peer("quiet-server");
    let limits = liveness_limits();
    let server = Server::start(&pki, &server_leaf, &client_leaf, &limits);
    let path = Path::start(server.address).await?;
    let client = client(&pki, &client_leaf, &server_leaf, &limits);
    let destination = PeerDestination::new(path.address, SERVER_NAME);

    let connection = client.connect(destination.clone()).await?;
    let mut stream = connection.open(request(QUIET_PATH)).await?;
    stream.finish().await?;
    timeout(SETUP_TIMEOUT, server.admitted.notified())
        .await
        .map_err(|_| "the quiet handler did not admit the request")?;

    assert!(QUIET_PERIOD > LIVENESS * 2 && QUIET_PERIOD < STREAM_ALLOWANCE);
    let waiting = tokio::spawn(async move {
        let response = stream.recv_response().await;
        (stream, response)
    });
    sleep(QUIET_PERIOD).await;
    if waiting.is_finished() {
        let (_stream, response) = waiting.await?;
        return Err(format!(
            "the quiet stream ended during its quiet period: {:?}",
            response.map(|response| response.status())
        )
        .into());
    }
    let stats = client
        .pool_stats_for(&destination)
        .await
        .ok_or("the quiet connection left the pool")?;
    if stats.closed {
        return Err("the quiet connection was closed under its open stream".into());
    }

    server
        .release
        .send(true)
        .map_err(|_| "the quiet handler was gone at release")?;
    let (mut stream, response) = timeout(SETUP_TIMEOUT, waiting)
        .await
        .map_err(|_| "the released response did not arrive")??;
    let response = response?;
    if response.status() != StatusCode::OK {
        return Err(format!("the quiet stream answered {}", response.status()).into());
    }
    let body = stream
        .recv_chunk()
        .await?
        .ok_or("the quiet stream had no body")?;
    if body.as_bytes() != RESPONSE {
        return Err("the quiet stream's body changed".into());
    }
    wait_until(
        "the quiet handler completing",
        Duration::from_secs(2),
        || server.handlers_completed.load(Ordering::Acquire) == 1,
    )
    .await?;
    if server.handlers_dropped.load(Ordering::Acquire) != 0 {
        return Err("the quiet handler was dropped before it completed".into());
    }
    if server.connections() != 1 {
        return Err("the quiet stream was not served on one connection".into());
    }

    drop(stream);
    let _ = client.shutdown().await;
    Ok(())
}

/// Keep-alive would hold an unused pooled connection open for ever, so the
/// pool closes it itself once it has gone unused for the configured idle
/// timeout: not before, and not while it is in use.  The next request dials
/// a fresh connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unused_pooled_connection_is_closed_at_the_configured_idle_timeout() -> TestResult {
    const POOL_IDLE: Duration = Duration::from_secs(3);
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("pool-client");
    let server_leaf = pki.issue_peer("pool-server");
    let limits = PeerTransportLimits {
        idle_timeout: POOL_IDLE,
        // Liveness could not close a healthy connection anyway; keep it at
        // its effective maximum so only pool eviction can explain a close.
        liveness_timeout: POOL_IDLE,
        keep_alive_interval: Duration::from_secs(1),
        ..liveness_limits()
    };
    let server = Server::start(&pki, &server_leaf, &client_leaf, &limits);
    let path = Path::start(server.address).await?;
    let client = client(&pki, &client_leaf, &server_leaf, &limits);
    let destination = PeerDestination::new(path.address, SERVER_NAME);

    // In use: a request every 500 ms for two idle timeouts keeps the one
    // connection.
    let in_use_until = Instant::now() + POOL_IDLE * 2;
    while Instant::now() < in_use_until {
        echo("in-use", client.connect(destination.clone()).await?).await?;
        sleep(Duration::from_millis(500)).await;
    }
    let stats = client
        .pool_stats_for(&destination)
        .await
        .ok_or("the in-use connection left the pool")?;
    if stats.closed {
        return Err("a pooled connection in regular use was closed".into());
    }
    if server.connections() != 1 {
        return Err(format!(
            "regular use needed {} connections, not one",
            server.connections()
        )
        .into());
    }

    // Unused: still open short of the idle timeout, closed by this side
    // within a quarter more than it (the sampling interval) plus margin.
    echo("last use", client.connect(destination.clone()).await?).await?;
    let last_use = Instant::now();
    sleep(POOL_IDLE - Duration::from_millis(500)).await;
    let stats = client
        .pool_stats_for(&destination)
        .await
        .ok_or("the unused connection left the pool early")?;
    if stats.closed {
        return Err(format!(
            "an unused pooled connection was closed after {:?}, before the idle timeout {POOL_IDLE:?}",
            last_use.elapsed()
        )
        .into());
    }
    let mut closed_after = None;
    while last_use.elapsed() < POOL_IDLE * 3 {
        let closed = client
            .pool_stats_for(&destination)
            .await
            .is_none_or(|stats| stats.closed);
        if closed {
            closed_after = Some(last_use.elapsed());
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    let closed_after = closed_after
        .ok_or("an unused pooled connection was still open after three idle timeouts")?;
    eprintln!(
        "unused pooled connection closed after {closed_after:?} (idle timeout {POOL_IDLE:?})"
    );
    // One idle timeout, the quarter of it between samples, and two seconds
    // of scheduling slack: still far short of "never", which is what a
    // connection pinned by keep-alive would show.
    if closed_after > POOL_IDLE + POOL_IDLE / 4 + Duration::from_secs(2) {
        return Err(format!("idle eviction took {closed_after:?}").into());
    }
    // The accepting side was told: it releases the connection too.
    wait_until(
        "the accepting side releasing the evicted connection",
        Duration::from_secs(2),
        || server.connections() == 0,
    )
    .await?;

    // The next request dials again and succeeds.
    echo("replacement", client.connect(destination.clone()).await?).await?;
    let stats = client
        .pool_stats_for(&destination)
        .await
        .ok_or("the replacement connection is not pooled")?;
    if stats.closed {
        return Err("the replacement connection is closed".into());
    }
    if server.connections() != 1 {
        return Err("the replacement was not one fresh connection".into());
    }

    let _ = client.shutdown().await;
    Ok(())
}

/// A caller checks a pooled connection out and only opens on it later --
/// the relay awaits its binding and admission checks in between.  However
/// long that takes, the open is never refused as "connection closed": the
/// held handle keeps its connection out of idle eviction, and a checkout
/// counts as a use on its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checked_out_connection_is_not_evicted_before_its_open() -> TestResult {
    const POOL_IDLE: Duration = Duration::from_secs(3);
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("held-client");
    let server_leaf = pki.issue_peer("held-server");
    let limits = PeerTransportLimits {
        idle_timeout: POOL_IDLE,
        liveness_timeout: POOL_IDLE,
        keep_alive_interval: Duration::from_secs(1),
        ..liveness_limits()
    };
    let server = Server::start(&pki, &server_leaf, &client_leaf, &limits);
    let path = Path::start(server.address).await?;
    let client = client(&pki, &client_leaf, &server_leaf, &limits);
    let destination = PeerDestination::new(path.address, SERVER_NAME);

    // Pool one connection and let it be used once.
    echo("first", client.connect(destination.clone()).await?).await?;

    // Held for two and a half idle timeouts between checkout and open, with nothing
    // else using the connection: far past the point (1.25 idle timeouts)
    // at which an unused connection is closed.
    let held = client.connect(destination.clone()).await?;
    sleep(POOL_IDLE * 5 / 2).await;
    let stats = client
        .pool_stats_for(&destination)
        .await
        .ok_or("the held connection left the pool")?;
    if stats.closed {
        return Err("a checked-out connection was closed as unused before its open".into());
    }
    echo("held", held).await?;
    if server.connections() != 1 {
        return Err("the held checkout was not served on its one connection".into());
    }

    // A checkout that lands inside an idle period -- half an idle timeout
    // after the last use -- and is opened 0.9 idle timeouts later, which is
    // 1.4 idle timeouts after that last use and past the eviction point.
    // The open must succeed.  (The connection count is not asserted here:
    // on a runner stalled for more than half an idle timeout the checkout
    // itself lands after eviction and is, correctly, a transparent redial.)
    sleep(POOL_IDLE / 2).await;
    let late = client.connect(destination.clone()).await?;
    sleep(POOL_IDLE * 9 / 10).await;
    echo("late", late).await?;

    // With no handle left the connection is unused again, and is closed.
    wait_until(
        "the released connection being closed as unused",
        POOL_IDLE * 3,
        || server.connections() == 0,
    )
    .await?;

    let _ = client.shutdown().await;
    Ok(())
}

/// The production liveness with the peer's silence noticed as well.
fn silence_limits() -> PeerTransportLimits {
    PeerTransportLimits {
        handshake_timeout: SETUP_TIMEOUT,
        stream_timeout: SETUP_TIMEOUT,
        drain_timeout: Duration::from_secs(1),
        ..PeerTransportLimits::default()
    }
    .noticing_silence(PeerSilence::default())
}

/// M7-C237: a request toward a peer that has just vanished fails after about
/// a second, everything else on the connection after about six, at the other
/// end too once that has something to ask, and a new connection is not waited for longer than three.  The liveness timeout is
/// the production 15 s throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vanished_peer_costs_a_new_request_about_a_second() -> TestResult {
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("silence-client");
    let server_leaf = pki.issue_peer("silence-server");
    let healthy_leaf = pki.issue_peer("healthy-peer");
    let limits = silence_limits();
    let server = Server::start(&pki, &server_leaf, &client_leaf, &limits);
    let path = Path::start(server.address).await?;
    let healthy = Server::start(&pki, &healthy_leaf, &client_leaf, &limits);
    let pins = [
        spki_sha256_from_der(&server_leaf.der)?,
        spki_sha256_from_der(&healthy_leaf.der)?,
    ];
    let client = client_of(&pki, &client_leaf, &pins, &limits);
    let healthy_connection = client
        .connect(PeerDestination::new(healthy.address, SERVER_NAME))
        .await?;
    timeout(
        SETUP_TIMEOUT,
        echo("before loss", healthy_connection.clone()),
    )
    .await??;
    let destination = PeerDestination::new(path.address, SERVER_NAME);

    let connection = client.connect(destination.clone()).await?;
    let mut admitted = connection.open(request(ECHO_PATH)).await?;
    admitted.finish().await?;
    assert_eq!(admitted.recv_response().await?.status(), StatusCode::OK);
    while admitted.recv_chunk().await?.is_some() {}
    // Its request body stays open, so it is still in use when the peer goes.
    let mut open = connection.open(request(QUIET_PATH)).await?;

    path.cut();
    let cut_at = Instant::now();
    let mut stream = connection.open(request(ECHO_PATH)).await?;
    stream.finish().await?;
    let error = stream.recv_response().await.expect_err("nobody answers");
    let noticed = cut_at.elapsed();
    assert!(matches!(error, PeerTransportError::Silent), "{error}");
    assert!(
        noticed >= Duration::from_secs(1) && noticed < Duration::from_millis(2_500),
        "{noticed:?}"
    );
    // One more while the silence lasts does not wait at all.
    let mut stream = connection.open(request(ECHO_PATH)).await?;
    let asked = Instant::now();
    let error = stream.recv_response().await.expect_err("nobody answers");
    assert!(matches!(error, PeerTransportError::Silent), "{error}");
    assert!(asked.elapsed() < Duration::from_millis(200));

    timeout(
        SETUP_TIMEOUT,
        echo("during loss", healthy_connection.clone()),
    )
    .await??;

    let error = open.recv_chunk().await.expect_err("the connection ends");
    let closed = cut_at.elapsed();
    assert!(matches!(error, PeerTransportError::Silent), "{error}");
    assert!(
        closed >= Duration::from_secs(4) && closed < Duration::from_millis(7_500),
        "{closed:?}"
    );
    drop((admitted, open, stream, connection));
    // The accepting side finds out by itself: it asks after five quiet
    // seconds, and has nothing else to tell it before 15.
    let bound = Duration::from_secs(12).saturating_sub(cut_at.elapsed());
    let ended = || server.connections() == 0;
    wait_until("the accepting side giving the link up", bound, ended).await?;
    let given_up = cut_at.elapsed();

    let asked = Instant::now();
    let error = client.connect(destination).await.err();
    assert!(error.is_some(), "a vanished peer was reached");
    let dialled = asked.elapsed();
    assert!(dialled < Duration::from_secs(4), "{dialled:?}");
    eprintln!(
        "noticed after {noticed:?}, closed after {closed:?} and {given_up:?} at the other end"
    );
    // Nothing reached the peer after it was gone, and nothing was repeated.
    assert_eq!(server.handlers_completed.load(Ordering::Acquire), 1);
    timeout(SETUP_TIMEOUT, echo("after closure", healthy_connection)).await??;
    let _ = client.shutdown().await;
    Ok(())
}

/// M7-C237: a peer that is held up and comes back keeps its connection and
/// the requests on it, and a quiet healthy one is never taken for silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_is_quiet_or_held_up_keeps_its_connection() -> TestResult {
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("pause-client");
    let server_leaf = pki.issue_peer("pause-server");
    let limits = silence_limits();
    let server = Server::start(&pki, &server_leaf, &client_leaf, &limits);
    let path = Path::start(server.address).await?;
    let client = client(&pki, &client_leaf, &server_leaf, &limits);
    let destination = PeerDestination::new(path.address, SERVER_NAME);

    let connection = client.connect(destination.clone()).await?;
    let mut quiet = connection.open(request(QUIET_PATH)).await?;
    quiet.finish().await?;
    timeout(SETUP_TIMEOUT, server.admitted.notified())
        .await
        .map_err(|_| "the quiet handler did not admit the request")?;
    // Longer than the silence that ends a connection, with a keep-alive in it.
    let waited = timeout(Duration::from_secs(13), quiet.recv_response()).await;
    assert!(waited.is_err(), "the quiet request ended: {waited:?}");
    drop(quiet);

    let mut body = connection.open(request(ECHO_PATH)).await?;
    path.cut();
    let mut stream = connection.open(request(ECHO_PATH)).await?;
    stream.finish().await?;
    let error = stream.recv_response().await.expect_err("nobody answers");
    assert!(matches!(error, PeerTransportError::Silent), "{error}");
    path.mend();
    // The request that was open before the pause goes on.
    sleep(Duration::from_millis(2_500)).await;
    body.finish().await?;
    assert_eq!(body.recv_response().await?.status(), StatusCode::OK);
    let stats = client.pool_stats_for(&destination).await;
    assert!(stats.is_some_and(|stats| !stats.closed));
    assert_eq!(server.connections(), 1);
    let _ = client.shutdown().await;
    Ok(())
}

/// M7-C242: once the path works again, a new connection says so before the
/// old one has sent its packets again, and what the old one carries goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_connection_finds_out_that_a_silent_peer_answers_again() -> TestResult {
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("return-client");
    let server_leaf = pki.issue_peer("return-server");
    let limits = silence_limits();
    let server = Server::start(&pki, &server_leaf, &client_leaf, &limits);
    let path = Path::start(server.address).await?;
    let client = client(&pki, &client_leaf, &server_leaf, &limits);
    let to = PeerDestination::new(path.address, SERVER_NAME);

    let connection = client.connect(to.clone()).await?;
    // The handshake is over on both sides, so this is a link in use.
    echo("before the cut", connection.clone()).await?;
    let mut body = connection.open(request(ECHO_PATH)).await?;
    path.cut();
    let mut lost = connection.open(request(ECHO_PATH)).await?;
    lost.finish().await?;
    let error = lost.recv_response().await.expect_err("nobody answers");
    assert!(matches!(error, PeerTransportError::Silent), "{error}");
    let tried = timeout(
        Duration::from_millis(300),
        client.connect_past_silence(to.clone()),
    )
    .await;
    assert!(tried.is_err(), "the path is still cut");

    path.mend();
    let began = Instant::now();
    let again = client.connect_past_silence(to.clone()).await?;
    echo("the first request after the cut", again).await?;
    let took = began.elapsed();
    assert!(took < Duration::from_millis(250), "{took:?}");
    echo("one like any other", client.connect(to.clone()).await?).await?;

    sleep(Duration::from_secs(2)).await;
    body.finish().await?;
    assert_eq!(body.recv_response().await?.status(), StatusCode::OK);
    drop((body, lost, connection));
    // With nothing left on it, the old one ends.
    wait_until("one connection", SETUP_TIMEOUT, || {
        server.connections() == 1
    })
    .await?;
    let _ = client.shutdown().await;
    Ok(())
}

/// M7-C237: a link that was cut off for less than four seconds is kept with what
/// is on it, whenever the cut began between two looks and though nothing new is
/// asked meanwhile.  One that was cut off for longer is given up, and the next
/// request finds another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_that_was_cut_off_for_less_than_four_seconds_is_kept() -> TestResult {
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("cut-client");
    let server_leaf = pki.issue_peer("cut-server");
    let limits = silence_limits();
    let cases = [2_000, 3_500, 3_900, 10_500].into_iter().flat_map(|cut| {
        [0, 80, 160].map(|phase| (Duration::from_millis(cut), Duration::from_millis(phase)))
    });
    let checks = cases.map(|(cut, phase)| {
        let (pki, client_leaf, server_leaf, limits) = (&pki, &client_leaf, &server_leaf, &limits);
        async move {
            let server = Server::start(pki, server_leaf, client_leaf, limits);
            let path = Path::start(server.address).await?;
            let client = client(pki, client_leaf, server_leaf, limits);
            let to = PeerDestination::new(path.address, SERVER_NAME);
            let connection = client.connect(to.clone()).await?;
            // The handshake is over on both sides, so this is a link in use.
            echo("before the cut", connection.clone()).await?;
            let mut open = connection.open(request(ECHO_PATH)).await?;
            sleep(phase).await;
            if cut == Duration::from_secs(2) {
                path.replies_cut.store(true, Ordering::Release);
            } else {
                path.cut();
            }
            // What starts the silence.  Nothing else is asked until the mend.
            let asked = connection.open(request(ECHO_PATH)).await?;
            sleep(cut).await;
            path.mend();
            // It is asked again at least once a second, whatever the length
            // of the cut.  Until then new requests on it fail.
            let mended = Instant::now();
            let answered = loop {
                if let Ok(mut again) = connection.open(request(ECHO_PATH)).await
                    && again.finish().await.is_ok()
                    && again.recv_response().await.is_ok()
                {
                    break true;
                }
                if cut > Duration::from_secs(4) || mended.elapsed() > Duration::from_secs(2) {
                    break false;
                }
                sleep(Duration::from_millis(50)).await;
            };
            let silent_for = mended.elapsed();
            let finished = open.finish().await;
            let answer = open.recv_response().await.map(|_| ());
            let kept = answered && finished.is_ok() && answer.is_ok();
            if answered && !kept {
                eprintln!("the open request: {finished:?}, then {answer:?}");
            }
            eprintln!("cut for {cut:?} at {phase:?}: kept {kept}, silent {silent_for:?} more");
            let expected = cut < Duration::from_secs(4);
            if kept != expected {
                return Err(format!("cut for {cut:?} at {phase:?}: kept is {kept}").into());
            }
            drop((asked, open, connection));
            echo("after the cut", client.connect(to).await?).await?;
            let _ = client.shutdown().await;
            TestResult::Ok(())
        }
    });
    for check in futures_util::future::join_all(checks).await {
        check?;
    }
    Ok(())
}

/// Streams that stay open, as a forwarded device socket does.
async fn hold(client: &PeerClient, to: &PeerDestination, path: &str) -> TestResult<Held> {
    let connection = client.connect_for_request(to.clone()).await?;
    let mut stream = connection.open(request(path)).await?;
    stream.finish().await?;
    Ok((connection.destination().clone(), stream))
}

type Held = (PeerDestination, tunnel_transport::PeerClientStream);

/// M7-C223: requests go over as many connections as they need, each with the
/// bounds it began with, and the probe always finds room on the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_requests_to_one_relay_are_spread_over_connections() -> TestResult {
    const LINKS: usize = 16;
    // An eighth of the links and of each one's 128 streams a sixteenth stay free.
    const MOST: usize = (LINKS - LINKS / 8) * 120;
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("links-client");
    let server_leaf = pki.issue_peer("links-server");
    let limits = PeerTransportLimits {
        handshake_timeout: SETUP_TIMEOUT,
        stream_timeout: SETUP_TIMEOUT,
        drain_timeout: Duration::from_secs(1),
        ..PeerTransportLimits::default()
    }
    .spreading_over(LINKS);
    let server = Server::start(&pki, &server_leaf, &client_leaf, &limits);
    let client = client(&pki, &client_leaf, &server_leaf, &limits);
    let to = PeerDestination::new(server.address, SERVER_NAME);

    // One that nobody reads, until its 256 KiB are full.
    let (first, mut stalled) = hold(&client, &to, FLOOD_PATH).await?;
    assert_eq!(stalled.recv_response().await?.status(), StatusCode::OK);
    assert_eq!(first, to, "the first link");
    let mut held = Vec::new();
    for _ in 0..255 {
        held.push(hold(&client, &to, QUIET_PATH).await?);
    }
    // 64 and 128 streams were no moment at which anything had to grow.
    // The other end lists a connection a moment after its first request.
    wait_until("three links", SETUP_TIMEOUT, || server.connections() == 3).await?;
    let on_the_first = held.iter().filter(|(link, _)| *link == to).count();
    assert_eq!(on_the_first, 119);
    for _ in 0..8 {
        let asked = Instant::now();
        echo("the probe", client.connect(to.clone()).await?).await?;
        assert!(asked.elapsed() < Duration::from_secs(1));
    }

    // Many at once, and the last ones singly: between its checkout and its
    // stream a request counts twice.
    while held.len() + 1 < MOST {
        let left = MOST - 1 - held.len();
        let at_once = if left > 300 { 100 } else { 1 };
        let more = (0..at_once).map(|_| hold(&client, &to, QUIET_PATH));
        for one in futures_util::future::join_all(more).await {
            held.push(one?);
        }
    }
    let all = LINKS - LINKS / 8;
    wait_until("every link", SETUP_TIMEOUT, || server.connections() == all).await?;
    let asked = Instant::now();
    let refused = client.connect_for_request(to.clone()).await.err();
    assert!(
        matches!(refused, Some(PeerTransportError::Capacity)),
        "{refused:?}"
    );
    assert!(
        asked.elapsed() < Duration::from_millis(100),
        "it did not wait"
    );
    echo(
        "the probe beside them all",
        client.connect(to.clone()).await?,
    )
    .await?;

    // What ends makes room where it was.
    let freed = held
        .iter()
        .position(|(link, _)| *link != to)
        .expect("another link");
    let (link, stream) = held.swap_remove(freed);
    drop(stream);
    sleep(Duration::from_millis(100)).await;
    let (again, stream) = hold(&client, &to, QUIET_PATH).await?;
    assert_eq!(again, link);
    drop((stream, held, stalled));
    let _ = client.shutdown().await;
    Ok(())
}

/// M7-C223: a relay at the other end that does not keep to it costs this one
/// no more than the bounds say.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_that_takes_more_than_its_part_is_refused() -> TestResult {
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("greedy-client");
    let server_leaf = pki.issue_peer("greedy-server");
    let ours = PeerTransportLimits {
        handshake_timeout: SETUP_TIMEOUT,
        stream_timeout: Duration::from_millis(300),
        drain_timeout: Duration::from_secs(1),
        ..PeerTransportLimits::default()
    };
    let server = Server::start(
        &pki,
        &server_leaf,
        &client_leaf,
        &ours.clone().spreading_over(3),
    );
    let to = PeerDestination::new(server.address, SERVER_NAME);
    // It opens twenty times the links, and believes in more streams on each.
    let theirs = PeerTransportLimits {
        max_streams_per_connection: 500,
        ..ours.spreading_over(64)
    };
    let greedy = client(&pki, &client_leaf, &server_leaf, &theirs);
    let opened = futures_util::future::join_all(
        (0..2_000).map(|_| async { timeout(SETUP_TIMEOUT, hold(&greedy, &to, QUIET_PATH)).await }),
    )
    .await;
    let held: Vec<_> = opened.into_iter().filter_map(|it| it.ok()?.ok()).collect();
    sleep(Duration::from_millis(500)).await;
    let seen = server.diagnostics.snapshot().connections;
    assert!(seen.len() <= 3, "{} connections", seen.len());
    assert!(!seen.is_empty());
    for connection in &seen {
        assert!(connection.active_streams <= 128, "{connection:?}");
    }
    drop(held);
    let _ = greedy.shutdown().await;
    Ok(())
}

/// Limits for a few links of a few streams.
fn small_links(links: usize) -> PeerTransportLimits {
    PeerTransportLimits {
        max_streams_per_connection: 8,
        ..silence_limits()
    }
    .spreading_over(links)
}

/// A request handle remembers its exact link. Peer readiness follows the
/// primary even if that handle came from a different connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secondary_handle_checks_readiness_on_the_first_link() -> TestResult {
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("ready-client");
    let server_leaf = pki.issue_peer("ready-server");
    let limits = PeerTransportLimits {
        max_streams_per_connection: 2,
        ..small_links(2)
    };
    let server = Server::start(&pki, &server_leaf, &client_leaf, &limits);
    let client = client(&pki, &client_leaf, &server_leaf, &limits);
    let primary = PeerDestination::new(server.address, SERVER_NAME);
    let (_, first) = hold(&client, &primary, QUIET_PATH).await?;
    let (secondary, other) = hold(&client, &primary, QUIET_PATH).await?;
    assert_ne!(primary, secondary);
    assert!(client.first_link_answers(&secondary).await);

    drop(first);
    client.close_peer(&primary).await?;
    assert!(client.pool_stats_for(&secondary).await.is_some());
    assert!(client.pool_stats_for(&primary).await.is_none());
    let without_primary = client.first_link_answers(&secondary).await;

    drop(other);
    client.close_peer(&secondary).await?;
    echo("primary only", client.connect(primary.clone()).await?).await?;
    assert!(client.pool_stats_for(&secondary).await.is_none());
    assert!(client.first_link_answers(&primary).await);
    let without_secondary = client.first_link_answers(&secondary).await;
    let _ = client.shutdown().await;
    assert_eq!((without_primary, without_secondary), (false, true));
    Ok(())
}

/// M7-C223: the relays that ask for more and more links leave room for the
/// first one of every other relay, and what is refused is told at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_listener_still_takes_the_first_link_of_another_relay() -> TestResult {
    // Three are kept back, for the first links of the other three.
    const LINKS: usize = 24;
    let pki = FixturePki::new();
    let server_leaf = pki.issue_peer("full-server");
    let leaves: Vec<_> = (0..4)
        .map(|n| pki.issue_peer(&format!("full-client-{n}")))
        .collect();
    let limits = small_links(LINKS);
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let server = Server::start_at(
        any,
        &pki,
        &server_leaf,
        &leaves.iter().collect::<Vec<_>>(),
        &limits,
    );
    let to = PeerDestination::new(server.address, SERVER_NAME);
    let clients: Vec<_> = leaves
        .iter()
        .map(|leaf| client(&pki, leaf, &server_leaf, &limits))
        .collect();
    // The first two take all that they are given.
    let mut held = Vec::new();
    for client in &clients[..2] {
        let mut links = std::collections::HashSet::new();
        let refused = loop {
            match hold(client, &to, QUIET_PATH).await {
                Ok((link, stream)) => {
                    links.insert(link);
                    held.push(stream);
                }
                Err(error) => break error,
            }
        };
        let refused = refused.downcast_ref::<PeerTransportError>();
        assert!(
            matches!(refused, Some(PeerTransportError::Capacity)),
            "{refused:?}"
        );
        assert!(!links.is_empty());
    }
    let taken = server.connections();
    assert!((LINKS - LINKS / 8..LINKS).contains(&taken), "{taken}");
    // The others still get one each, with room for a probe and for requests.
    for client in &clients[2..] {
        echo("a probe", client.connect(to.clone()).await?).await?;
        for _ in 0..7 {
            held.push(hold(client, &to, QUIET_PATH).await?.1);
        }
        let asked = Instant::now();
        assert!(hold(client, &to, QUIET_PATH).await.is_err());
        assert!(asked.elapsed() < Duration::from_secs(1));
    }
    for client in &clients {
        echo("its probe", client.connect(to.clone()).await?).await?;
    }
    drop(held);
    for client in &clients {
        let _ = client.shutdown().await;
    }
    Ok(())
}

/// One relay of a small cluster: it listens, and it has links to the others.
struct Node {
    server: Server,
    client: PeerClient,
}

/// M7-C223: four relays with several links between any two are restarted one
/// after another.  Everything that was open between the others stays open, and
/// the one that comes back gets all its links again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_relays_with_many_links_restart_one_after_another() -> TestResult {
    const NODES: usize = 4;
    // Three links to each other relay, nine of the fourteen it may open.
    const EACH: usize = 20;
    let pki = FixturePki::new();
    let leaves: Vec<_> = (0..NODES)
        .map(|n| pki.issue_peer(&format!("rolling-{n}")))
        .collect();
    let all: Vec<_> = leaves.iter().collect();
    let pins: Vec<_> = leaves
        .iter()
        .map(|leaf| spki_sha256_from_der(&leaf.der).expect("pin"))
        .collect();
    let limits = small_links(16);
    let start = |n: usize, address| Node {
        server: Server::start_at(address, &pki, &leaves[n], &all, &limits),
        client: client_of(&pki, &leaves[n], &pins, &limits),
    };
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut nodes: Vec<_> = (0..NODES).map(|n| start(n, any)).collect();
    let addresses: Vec<_> = nodes.iter().map(|it| it.server.address).collect();
    let to = |n: usize| PeerDestination::new(addresses[n], SERVER_NAME);

    let mut open = std::collections::HashMap::new();
    for (from, node) in nodes.iter().enumerate() {
        for other in (0..NODES).filter(|it| *it != from) {
            open.insert(
                (from, other),
                hold_many(&node.client, &to(other), EACH).await?,
            );
        }
    }
    for restarted in 0..NODES {
        // Everything on it ends with it, on both sides.
        let ended = &mut nodes[restarted];
        ended.server.cancel.cancel();
        let _ = timeout(SETUP_TIMEOUT, &mut ended.server.task).await;
        let _ = ended.client.shutdown().await;
        open.retain(|(from, other), _| *from != restarted && *other != restarted);
        nodes[restarted] = start(restarted, addresses[restarted]);

        let began = Instant::now();
        for other in (0..NODES).filter(|it| *it != restarted) {
            for (from, dest) in [(restarted, other), (other, restarted)] {
                let client = &nodes[from].client;
                let again = hold_many(client, &to(dest), EACH).await;
                let again = again.map_err(|error| format!("{from} to {dest}: {error}"))?;
                open.insert((from, dest), again);
                echo("a probe", client.connect(to(dest)).await?).await?;
            }
        }
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "{:?}",
            began.elapsed()
        );
        for ((from, dest), streams) in &mut open {
            for stream in streams {
                let ended = timeout(Duration::from_micros(50), stream.recv_response()).await;
                assert!(ended.is_err(), "{from} to {dest}: {ended:?}");
            }
        }
        for node in &nodes {
            // Nobody has more links than before.
            wait_until("nine links", SETUP_TIMEOUT, || {
                node.server.connections() == 9
            })
            .await?;
        }
    }
    drop(open);
    for node in &nodes {
        let _ = node.client.shutdown().await;
    }
    Ok(())
}

async fn hold_many(
    client: &PeerClient,
    to: &PeerDestination,
    count: usize,
) -> TestResult<Vec<tunnel_transport::PeerClientStream>> {
    let mut streams = Vec::new();
    while streams.len() < count {
        // A link that ended with the peer is seen as ended a moment later.
        match hold(client, to, QUIET_PATH).await {
            Ok((_, stream)) => streams.push(stream),
            Err(_) if streams.is_empty() => sleep(Duration::from_millis(20)).await,
            Err(error) => return Err(error),
        }
    }
    Ok(streams)
}

/// What it costs to find the link with room when there are as many as there
/// can be, and all but the last are full.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement"]
async fn finding_room_on_the_last_of_512_links() -> TestResult {
    const ASKED: u32 = 2_000;
    let pki = FixturePki::new();
    let client_leaf = pki.issue_peer("room-client");
    let server_leaf = pki.issue_peer("room-server");
    let limits = small_links(512);
    let server = Server::start(&pki, &server_leaf, &client_leaf, &limits);
    let client = client(&pki, &client_leaf, &server_leaf, &limits);
    let to = PeerDestination::new(server.address, SERVER_NAME);
    let mut held = Vec::new();
    for links in [1, 32, 128, 448] {
        let more = links * 7 - 2 - held.len();
        held.extend(hold_many(&client, &to, more).await?);
        let began = Instant::now();
        for _ in 0..ASKED {
            drop(client.connect_for_request(to.clone()).await?);
        }
        eprintln!("{links} links: {:?} for each", began.elapsed() / ASKED);
    }
    held.extend(hold_many(&client, &to, 2).await?);
    let began = Instant::now();
    for _ in 0..ASKED {
        assert!(client.connect_for_request(to.clone()).await.is_err());
    }
    eprintln!("all full: {:?} for each", began.elapsed() / ASKED);
    drop(held);
    let _ = client.shutdown().await;
    Ok(())
}
