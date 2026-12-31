//! Every way one relay can reach another behaves the same: the same streams,
//! the same certificates and pins, the same drain, the same liveness.
//!
//! Each case runs real sockets on loopback. The two unencrypted carriers go
//! through a recording proxy, which shows what a network in between sees.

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
use mesh_test_support::peer_delay::{self, Direction, PeerDelay, Profile, RunStats};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::{Notify, oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PeerCarrier, PeerClient, PeerClientStream, PeerCongestion, PeerDestination,
    PeerServer, PeerServerStream, PeerSilence, PeerTcpListener, PeerTransportError,
    PeerTransportLimits, RotatingPeerIdentity, SharedPeerPins, SpkiSha256, StagedPeerIdentity,
    TlsIdentity, spki_sha256_from_der,
};

const SERVER_NAME: &str = "relay.test";
const CANARY: &[u8] = b"synthetic-canary-that-must-not-show";
/// How a `/fail` request ends.
const ONE_OF_MANY: &str = "one of many";
const PATIENCE: Duration = Duration::from_secs(10);

const TCP: [PeerCarrier; 4] = [
    PeerCarrier::Http2,
    PeerCarrier::Http1,
    PeerCarrier::Http2Plain,
    PeerCarrier::Http1Plain,
];

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Pki {
    ca: CertifiedIssuer<'static, KeyPair>,
}

struct Leaf {
    chain: String,
    key: String,
    pin: SpkiSha256,
}

impl Pki {
    fn new() -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("CA key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "carrier test CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        Self {
            ca: CertifiedIssuer::self_signed(params, key).expect("CA certificate"),
        }
    }

    fn relay(&self, node: &str) -> Leaf {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("relay key");
        let mut params = CertificateParams::new(vec![SERVER_NAME.to_owned()]).expect("params");
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{node}")
                .try_into()
                .expect("role"),
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params.signed_by(&key, &self.ca).expect("relay certificate");
        Leaf {
            chain: format!("{}{}", certificate.pem(), self.ca.pem()),
            key: key.serialize_pem(),
            pin: spki_sha256_from_der(certificate.der()).expect("pin"),
        }
    }

    fn identity(&self, leaf: &Leaf) -> Arc<RotatingPeerIdentity> {
        RotatingPeerIdentity::from_pem(
            leaf.chain.as_bytes(),
            leaf.key.as_bytes(),
            self.ca.pem().as_bytes(),
        )
        .expect("identity")
    }
}

fn pins(leaves: &[&Leaf]) -> SharedPeerPins {
    SharedPeerPins::new(ApprovedPeerPins::new(leaves.iter().map(|leaf| leaf.pin)).expect("pins"))
        .expect("shared pins")
}

/// Both sockets at one port, held from here on.  Another test can have the
/// port that one of them was given for the other.
async fn at_one_port() -> TestResult<(UdpSocket, TcpListener)> {
    for attempt in 1..=32 {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        match UdpSocket::bind(tcp.local_addr()?).await {
            Ok(udp) => return Ok((udp, tcp)),
            Err(error) => {
                // A free TCP port can be exclusive or reserved for UDP on
                // Windows (WSAEACCES). Never retry a transport operation.
                let conflict = error.kind() == std::io::ErrorKind::AddrInUse
                    || (cfg!(windows) && error.raw_os_error() == Some(10013));
                if !conflict || attempt == 32 {
                    return Err(error.into());
                }
            }
        }
    }
    unreachable!("the final bind attempt always returns")
}

fn quic_endpoint(config: quinn::ServerConfig, socket: UdpSocket) -> TestResult<quinn::Endpoint> {
    Ok(quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket.into_std()?,
        Arc::new(quinn::TokioRuntime),
    )?)
}

struct Server {
    tcp: SocketAddr,
    udp: SocketAddr,
    pins: SharedPeerPins,
    emergency: CancellationToken,
    planned: CancellationToken,
    /// How many `/hold` and `/count-held` requests were admitted.
    held: Arc<Notify>,
    /// How many `/count`, `/count-held`, and `/fail` requests reached the handler.
    counted: Arc<AtomicUsize>,
    release: watch::Sender<bool>,
    /// Whether the last of them was read to its end.
    whole: watch::Receiver<Option<bool>>,
    task: JoinHandle<Result<(), PeerTransportError>>,
    stats: Arc<tunnel_transport::PeerServerDiagnostics>,
}

async fn echo(mut stream: PeerServerStream) -> Result<(), PeerTransportError> {
    stream.send_response(Response::new(())).await?;
    let (mut send, mut recv) = stream.split();
    while let Some(chunk) = recv.recv_chunk().await? {
        send.send_chunk(chunk.into_bytes()).await?;
    }
    send.finish().await
}

impl Server {
    async fn start(
        pki: &Pki,
        leaf: &Leaf,
        approved: SharedPeerPins,
        limits: PeerTransportLimits,
        accepts: &[PeerCarrier],
    ) -> TestResult<Self> {
        let any = "127.0.0.1:0".parse()?;
        Self::start_on([any, any], pki, leaf, approved, limits, accepts).await
    }

    async fn start_on(
        [udp, tcp]: [SocketAddr; 2],
        pki: &Pki,
        leaf: &Leaf,
        approved: SharedPeerPins,
        limits: PeerTransportLimits,
        accepts: &[PeerCarrier],
    ) -> TestResult<Self> {
        let sockets = (UdpSocket::bind(udp).await?, TcpListener::bind(tcp).await?);
        Self::start_with(sockets, pki, leaf, approved, limits, accepts)
    }

    fn start_with(
        (udp, tcp): (UdpSocket, TcpListener),
        pki: &Pki,
        leaf: &Leaf,
        approved: SharedPeerPins,
        limits: PeerTransportLimits,
        accepts: &[PeerCarrier],
    ) -> TestResult<Self> {
        let identity = pki.identity(leaf);
        let mut quic = identity.quinn_server_config(pki.ca.pem().as_bytes())?;
        limits.apply_to_server_config(&mut quic)?;
        let endpoint = quic_endpoint(quic, udp)?;
        let udp = endpoint.local_addr()?;
        let listener = PeerTcpListener::new(
            tcp,
            identity.tcp_server_config(pki.ca.pem().as_bytes())?,
            accepts,
        );
        let tcp = listener.local_addr()?;
        let held = Arc::new(Notify::new());
        let (release, released) = watch::channel(false);
        let handler_held = held.clone();
        let counted = Arc::new(AtomicUsize::new(0));
        let count = counted.clone();
        let (read, whole) = watch::channel(None);
        let handler =
            move |identity: TlsIdentity, request: Request<()>, stream: PeerServerStream| {
                let held = handler_held.clone();
                let mut released = released.clone();
                let read = read.clone();
                let count = count.clone();
                async move {
                    assert!(identity.role_id().starts_with("relay-"));
                    let mut stream = stream;
                    match request.uri().path() {
                        "/owned" => {
                            // Finish reading before the reply, so a full send and a
                            // full receive never compete for the same stream budget.
                            let (mut send, mut recv) = stream.split();
                            let mut body = Vec::new();
                            while let Some(chunk) = recv.recv_owned_chunk().await? {
                                body.extend_from_slice(chunk.as_ref());
                            }
                            send.send_response(Response::new(())).await?;
                            send.send_chunk(Bytes::from(body)).await?;
                            send.finish().await
                        }
                        "/hold" => {
                            held.notify_one();
                            let _ = released.wait_for(|released| *released).await;
                            let result = echo(stream).await;
                            read.send_replace(Some(result.is_ok()));
                            result
                        }
                        "/refuse" => {
                            // An owner refuses before reading a body, then ends
                            // its answer without one.
                            let (mut send, mut recv) = stream.split();
                            recv.cancel();
                            let mut answer = Response::new(());
                            *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                            send.send_response(answer).await?;
                            send.finish().await
                        }
                        "/count" => {
                            count.fetch_add(1, Ordering::SeqCst);
                            echo(stream).await
                        }
                        "/count-held" => {
                            count.fetch_add(1, Ordering::SeqCst);
                            held.notify_one();
                            let _ = released.wait_for(|released| *released).await;
                            echo(stream).await
                        }
                        "/fail" => {
                            // Answered in full, and then it says so.
                            count.fetch_add(1, Ordering::SeqCst);
                            echo(stream).await?;
                            Err(PeerTransportError::H3(ONE_OF_MANY.to_owned()))
                        }
                        "/keep" => {
                            // Done with the request, but not with its place.
                            stream.cancel();
                            held.notify_one();
                            let _ = released.wait_for(|released| *released).await;
                            Ok(())
                        }
                        "/after" => {
                            // Not done yet when its whole answer is out.
                            let result = echo(stream).await;
                            held.notify_one();
                            let _ = released.wait_for(|released| *released).await;
                            result
                        }
                        "/break" => {
                            // An owner that gives up in the middle of its
                            // answer, without a word.
                            let (mut send, _recv) = stream.split();
                            send.send_response(Response::new(())).await?;
                            send.send_chunk(Bytes::from_static(b"a part")).await?;
                            let _ = released.wait_for(|released| *released).await;
                            Ok(())
                        }
                        "/cancel" => {
                            stream.cancel();
                            Ok(())
                        }
                        _ => echo(stream).await,
                    }
                }
            };
        let server = PeerServer::new_with_pin_provider(
            endpoint,
            approved.clone(),
            limits,
            |_: &TlsIdentity, request: &Request<()>| request.uri().path() != "/forbidden",
            handler,
        )?
        .with_tcp(listener);
        let stats = server.diagnostics();
        let emergency = CancellationToken::new();
        let planned = CancellationToken::new();
        let task =
            tokio::spawn(server.serve_with_planned_shutdown(emergency.clone(), planned.clone()));
        Ok(Self {
            tcp,
            udp,
            pins: approved,
            emergency,
            planned,
            held,
            counted,
            release,
            whole,
            task,
            stats,
        })
    }

    fn address(&self, carrier: PeerCarrier) -> SocketAddr {
        if carrier == PeerCarrier::Http3 {
            self.udp
        } else {
            self.tcp
        }
    }

    async fn stop(self) -> TestResult {
        self.emergency.cancel();
        timeout(PATIENCE, self.task).await???;
        Ok(())
    }
}

fn client(
    pki: &Pki,
    leaf: &Leaf,
    approved: SharedPeerPins,
    limits: PeerTransportLimits,
    carrier: PeerCarrier,
) -> TestResult<(PeerClient, Arc<RotatingPeerIdentity>)> {
    client_of_list(pki, leaf, approved, limits, &[carrier])
}

fn client_of_list(
    pki: &Pki,
    leaf: &Leaf,
    approved: SharedPeerPins,
    limits: PeerTransportLimits,
    carriers: &[PeerCarrier],
) -> TestResult<(PeerClient, Arc<RotatingPeerIdentity>)> {
    let identity = pki.identity(leaf);
    let mut quic = identity.quinn_client_config(pki.ca.pem().as_bytes())?;
    limits.apply_to_client_config(&mut quic)?;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(quic);
    let client = PeerClient::new_with_pin_provider(endpoint, approved, limits)?
        .with_local_identity(identity.clone())
        .with_carriers(
            carriers,
            identity.tcp_client_config(pki.ca.pem().as_bytes())?,
        )?;
    Ok((client, identity))
}

// The synthetic relays all have the same loopback TLS name. The fixture
// gives each logical endpoint a stable address, including during carrier
// changes and same-port replacement. Use it as the test's membership key.
fn fixture_peer(address: SocketAddr) -> PeerDestination {
    PeerDestination::new(address, SERVER_NAME).with_peer_id(address.to_string())
}

fn post(path: &str) -> Request<()> {
    Request::post(format!("https://{SERVER_NAME}{path}"))
        .body(())
        .expect("request")
}

async fn exchange(
    client: &PeerClient,
    address: SocketAddr,
    path: &str,
    body: &[u8],
) -> Result<Vec<u8>, PeerTransportError> {
    let destination = fixture_peer(address);
    let stream = client.open(destination, post(path)).await?;
    exchange_on(stream, body).await
}

async fn exchange_on(stream: PeerClientStream, body: &[u8]) -> Result<Vec<u8>, PeerTransportError> {
    let (mut send, mut recv) = stream.split();
    let sending = async {
        send.send_chunked(body).await?;
        send.finish().await
    };
    let receiving = async {
        recv.recv_response().await?;
        let mut answer = Vec::new();
        while let Some(chunk) = recv.recv_chunk().await? {
            answer.extend_from_slice(chunk.as_bytes());
        }
        Ok(answer)
    };
    // An error of either ends the other, which could otherwise wait for it.
    let ((), received) = tokio::try_join!(sending, receiving)?;
    Ok(received)
}

/// A TCP proxy that holds the first TLS ClientHello until the test publishes
/// a new pin revision. The bytes remain in the socket receive buffer, so the
/// production H2 adapter completes the same handshake after release.
struct HeldClientHello {
    address: SocketAddr,
    started: oneshot::Receiver<()>,
    release: Option<oneshot::Sender<()>>,
    task: JoinHandle<TestResult>,
}

impl HeldClientHello {
    async fn start(server: SocketAddr) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (started_tx, started) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut near, _) = listener.accept().await?;
            let mut far = TcpStream::connect(server).await?;
            let mut first = [0_u8; 1];
            let seen = timeout(PATIENCE, near.peek(&mut first)).await??;
            if seen == 0 {
                return Err(std::io::Error::other("client closed before TLS").into());
            }
            let _ = started_tx.send(());
            released.await?;
            tokio::io::copy_bidirectional(&mut near, &mut far).await?;
            Ok(())
        });
        Ok(Self {
            address,
            started,
            release: Some(release),
            task,
        })
    }

    async fn wait_for_client_hello(&mut self) -> TestResult {
        timeout(PATIENCE, &mut self.started).await??;
        Ok(())
    }

    fn release(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
    }

    async fn finish(mut self) -> TestResult {
        self.release();
        timeout(PATIENCE, self.task).await???;
        Ok(())
    }
}

/// A QUIC listener that pauses between receiving the first Initial packet and
/// accepting it, keeping the client's TLS handshake in flight across a pin
/// publication.
struct HeldQuicHandshake {
    address: SocketAddr,
    started: oneshot::Receiver<()>,
    release: Option<oneshot::Sender<()>>,
    task: JoinHandle<TestResult>,
}

impl HeldQuicHandshake {
    fn start(pki: &Pki, leaf: &Leaf, limits: &PeerTransportLimits) -> TestResult<Self> {
        let identity = pki.identity(leaf);
        let mut config = identity.quinn_server_config(pki.ca.pem().as_bytes())?;
        limits.apply_to_server_config(&mut config)?;
        let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
        let address = endpoint.local_addr()?;
        let (started_tx, started) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let task = tokio::spawn(async move {
            let incoming = endpoint
                .accept()
                .await
                .ok_or_else(|| std::io::Error::other("endpoint closed before handshake"))?;
            let _ = started_tx.send(());
            released.await?;
            match incoming.accept()?.await {
                Ok(connection) => {
                    connection.closed().await;
                }
                Err(quinn::ConnectionError::ConnectionClosed(close))
                    if close.error_code == quinn::TransportErrorCode::APPLICATION_ERROR => {}
                Err(error) => return Err(error.into()),
            }
            endpoint.close(quinn::VarInt::from_u32(0), b"test complete");
            Ok(())
        });
        Ok(Self {
            address,
            started,
            release: Some(release),
            task,
        })
    }

    async fn wait_for_initial(&mut self) -> TestResult {
        timeout(PATIENCE, &mut self.started).await??;
        Ok(())
    }

    fn release(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
    }

    async fn finish(mut self) -> TestResult {
        self.release();
        timeout(PATIENCE, self.task).await???;
        Ok(())
    }
}

/// A TCP forwarder that keeps what passed and can go silent.
struct Wire {
    address: SocketAddr,
    seen: watch::Receiver<Vec<u8>>,
    /// Hold both TCP directions, as the older liveness tests require.
    cut: Arc<AtomicBool>,
    /// Hold only client-to-server bytes.
    requests_cut: Arc<AtomicBool>,
    /// Hold only server-to-client bytes.
    replies_cut: Arc<AtomicBool>,
    counters: Arc<WireCounters>,
}

#[derive(Default)]
struct WireCounters {
    request_forwarded_bytes: AtomicUsize,
    request_blocked_bytes: AtomicUsize,
    request_buffered_bytes: AtomicUsize,
    request_dropped_bytes: AtomicUsize,
    reply_forwarded_bytes: AtomicUsize,
    reply_blocked_bytes: AtomicUsize,
    reply_buffered_bytes: AtomicUsize,
    reply_dropped_bytes: AtomicUsize,
    active_workers: AtomicUsize,
}

#[derive(Clone, Copy, Debug, Default)]
struct WireStats {
    request_forwarded_bytes: usize,
    request_blocked_bytes: usize,
    request_buffered_bytes: usize,
    request_dropped_bytes: usize,
    reply_forwarded_bytes: usize,
    reply_blocked_bytes: usize,
    reply_buffered_bytes: usize,
    reply_dropped_bytes: usize,
    active_workers: usize,
}

impl Wire {
    fn stats(&self) -> WireStats {
        let load = |counter: &AtomicUsize| counter.load(Ordering::Acquire);
        WireStats {
            request_forwarded_bytes: load(&self.counters.request_forwarded_bytes),
            request_blocked_bytes: load(&self.counters.request_blocked_bytes),
            request_buffered_bytes: load(&self.counters.request_buffered_bytes),
            request_dropped_bytes: load(&self.counters.request_dropped_bytes),
            reply_forwarded_bytes: load(&self.counters.reply_forwarded_bytes),
            reply_blocked_bytes: load(&self.counters.reply_blocked_bytes),
            reply_buffered_bytes: load(&self.counters.reply_buffered_bytes),
            reply_dropped_bytes: load(&self.counters.reply_dropped_bytes),
            active_workers: load(&self.counters.active_workers),
        }
    }
}

impl Wire {
    async fn before(server: SocketAddr) -> TestResult<Self> {
        // Nothing is to answer over UDP there, and a TCP port given out alone
        // now and then has the number of the server's UDP port.
        let (_, listener) = at_one_port().await?;
        Self::with_listener(server, listener)
    }

    async fn paired(tcp: SocketAddr, udp: SocketAddr) -> TestResult<(Self, Datagrams)> {
        let (socket, listener) = at_one_port().await?;
        Ok((
            Self::with_listener(tcp, listener)?,
            Datagrams::with_socket(socket, udp)?,
        ))
    }

    fn with_listener(server: SocketAddr, listener: TcpListener) -> TestResult<Self> {
        let address = listener.local_addr()?;
        let (record, seen) = watch::channel(Vec::new());
        let cut = Arc::new(AtomicBool::new(false));
        let silent = cut.clone();
        let requests_cut = Arc::new(AtomicBool::new(false));
        let blocked_requests = requests_cut.clone();
        let replies_cut = Arc::new(AtomicBool::new(false));
        let quiet_replies = replies_cut.clone();
        let counters = Arc::new(WireCounters::default());
        let worker_counters = counters.clone();
        tokio::spawn(async move {
            while let Ok((near, _)) = listener.accept().await {
                let Ok(far) = TcpStream::connect(server).await else {
                    continue;
                };
                let (near_read, near_write) = near.into_split();
                let (far_read, far_write) = far.into_split();
                for (mut from, mut to, reply) in
                    [(near_read, far_write, false), (far_read, near_write, true)]
                {
                    let record = record.clone();
                    let silent = silent.clone();
                    let blocked_requests = blocked_requests.clone();
                    let quiet_replies = quiet_replies.clone();
                    let counters = worker_counters.clone();
                    counters.active_workers.fetch_add(1, Ordering::AcqRel);
                    tokio::spawn(async move {
                        let mut buffer = vec![0_u8; 64 * 1024];
                        while let Ok(length @ 1..) = from.read(&mut buffer).await {
                            // Kept and not lost, as TCP does while a path is cut.
                            let (directional_cut, blocked, buffered, forwarded, dropped) = if reply
                            {
                                (
                                    &quiet_replies,
                                    &counters.reply_blocked_bytes,
                                    &counters.reply_buffered_bytes,
                                    &counters.reply_forwarded_bytes,
                                    &counters.reply_dropped_bytes,
                                )
                            } else {
                                (
                                    &blocked_requests,
                                    &counters.request_blocked_bytes,
                                    &counters.request_buffered_bytes,
                                    &counters.request_forwarded_bytes,
                                    &counters.request_dropped_bytes,
                                )
                            };
                            let held = silent.load(Ordering::Acquire)
                                || directional_cut.load(Ordering::Acquire);
                            if held {
                                blocked.fetch_add(length, Ordering::AcqRel);
                                buffered.fetch_add(length, Ordering::AcqRel);
                            }
                            while held
                                && (silent.load(Ordering::Acquire)
                                    || directional_cut.load(Ordering::Acquire))
                            {
                                sleep(Duration::from_millis(5)).await;
                            }
                            if held {
                                buffered.fetch_sub(length, Ordering::AcqRel);
                            }
                            record.send_modify(|seen| seen.extend_from_slice(&buffer[..length]));
                            let mut written = 0;
                            while written < length {
                                match to.write(&buffer[written..length]).await {
                                    Ok(0) => {
                                        dropped.fetch_add(length - written, Ordering::AcqRel);
                                        break;
                                    }
                                    Ok(count) => {
                                        forwarded.fetch_add(count, Ordering::AcqRel);
                                        written += count;
                                    }
                                    Err(_) => {
                                        dropped.fetch_add(length - written, Ordering::AcqRel);
                                        break;
                                    }
                                }
                            }
                            if written != length {
                                break;
                            }
                        }
                        counters.active_workers.fetch_sub(1, Ordering::AcqRel);
                    });
                }
            }
        });
        Ok(Self {
            address,
            seen,
            cut,
            requests_cut,
            replies_cut,
            counters,
        })
    }
}

/// A TCP forwarder that takes little at once from the server, and for a while
/// nothing at all once it has brought `until` bytes.
async fn halting(server: SocketAddr, until: usize, pause: Duration) -> TestResult<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            let socket = TcpSocket::new_v4().expect("socket");
            socket.set_recv_buffer_size(8 * 1024).expect("small buffer");
            let Ok(far) = socket.connect(server).await else {
                continue;
            };
            let (mut near_read, mut near_write) = near.into_split();
            let (mut far_read, mut far_write) = far.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut near_read, &mut far_write).await;
            });
            tokio::spawn(async move {
                let mut buffer = vec![0_u8; 8 * 1024];
                let mut brought = 0;
                while let Ok(length @ 1..) = far_read.read(&mut buffer).await {
                    if brought < until && brought + length >= until {
                        sleep(pause).await;
                    }
                    brought += length;
                    if near_write.write_all(&buffer[..length]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(address)
}

/// The UDP side of a [`Wire`], for one client. Each direction can be blocked
/// independently, and the shared fixture returns packet and cleanup counts.
struct Datagrams {
    path: PeerDelay,
}

impl Datagrams {
    async fn on(address: SocketAddr, server: SocketAddr) -> TestResult<Self> {
        Self::with_socket(UdpSocket::bind(address).await?, server)
    }

    fn with_socket(socket: UdpSocket, server: SocketAddr) -> TestResult<Self> {
        let ingress = SocketAddr::new(socket.local_addr()?.ip(), 0);
        let socket = socket.into_std()?;
        Ok(Self {
            path: peer_delay::start_on(ingress, server, socket, Profile::Delay(0)),
        })
    }

    fn set_blocked(&self, direction: Direction, blocked: bool) {
        self.path.set_blocked(direction, blocked);
    }

    fn stop(self) -> RunStats {
        self.path.stop()
    }
}

/// What the client's one connection for new requests runs over.
async fn in_use(client: &PeerClient) -> PeerCarrier {
    client.pool_stats().await.pooled_connections[0].carrier
}

async fn echoes(stream: &mut PeerClientStream, data: &'static [u8]) -> TestResult {
    stream.send_chunk(Bytes::from_static(data)).await?;
    let answer = timeout(PATIENCE, stream.recv_chunk()).await??;
    assert_eq!(answer.expect("answer").as_bytes(), data);
    Ok(())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_carrier_charges_owned_data_once_and_returns_credit() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    const SIZE: usize = 4096;
    let limits = PeerTransportLimits {
        max_chunk_bytes: SIZE,
        max_stream_body_bytes: SIZE,
        max_connection_body_bytes: SIZE,
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    for carrier in PeerCarrier::ALL {
        // TCP carries DATA over HTTP/2, including inside WebSockets. Have
        // its reader split one larger response into bounded application chunks.
        let mut receive = limits.clone();
        if carrier != PeerCarrier::Http3 {
            receive.max_chunk_bytes = SIZE / 4;
        }
        let largest = receive.max_chunk_bytes;
        let (client, _) = client(&pki, &a, pins(&[&b]), receive, carrier)?;
        timeout(PATIENCE, async {
            let destination = fixture_peer(server.address(carrier));
            let link = client.connect(destination).await?;
            for value in [0x37, 0x91] {
                let payload = (0..SIZE)
                    .map(|i| (i as u8) ^ ((i >> 8) as u8) ^ value)
                    .collect::<Vec<_>>();
                let (mut send, mut recv) = link.open(post("/owned")).await?.split();
                send.send_chunked(&payload).await?;
                send.finish().await?;
                // HTTP/2 can still hold DATA after accepting END_STREAM.
                // /owned reads the entire body before sending this head.
                assert!(link.body_bytes_charged() <= SIZE, "{carrier}");
                assert_eq!(recv.recv_response().await?.status(), StatusCode::OK);
                assert_eq!(link.body_bytes_charged(), 0, "{carrier}");
                let deadline = Instant::now() + PATIENCE;
                let mut held = Vec::new();
                let mut total = 0;
                while let Some(chunk) = recv.recv_owned_chunk_until(deadline).await? {
                    assert!(chunk.as_ref().len() <= largest, "{carrier}");
                    let end = total + chunk.as_ref().len();
                    assert_eq!(payload.get(total..end), Some(chunk.as_ref()), "{carrier}");
                    held.push(chunk);
                    total = end;
                    assert_eq!(link.body_bytes_charged(), total, "{carrier}");
                }
                assert_eq!(total, SIZE, "{carrier}");
                let last = held.pop().expect("reply data").into_shared();
                let kept = last.clone();
                drop(last);
                drop(held);
                assert_eq!(link.body_bytes_charged(), kept.as_ref().len(), "{carrier}");
                let bytes = kept.into_bytes();
                assert!(!bytes.is_empty());
                assert_eq!(link.body_bytes_charged(), 0, "{carrier}");
            }
            Ok::<_, PeerTransportError>(())
        })
        .await??;
        timeout(PATIENCE, client.shutdown()).await??;
    }
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_carrier_carries_the_same_requests() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    for carrier in PeerCarrier::ALL {
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let address = server.address(carrier);

        // More than one window, both ways at once.
        let large: Vec<u8> = (0..3_000_000_u32).map(|n| (n % 251) as u8).collect();
        let answer = timeout(PATIENCE, exchange(&client, address, "/echo", &large)).await??;
        assert!(answer == large, "{carrier}: a large body changed");

        // Many at once on the one connection.
        let mut calls = tokio::task::JoinSet::new();
        for call in 0..100_u8 {
            let client = client.clone();
            calls.spawn(async move { exchange(&client, address, "/echo", &[call; 300]).await });
        }
        while let Some(answer) = timeout(PATIENCE, calls.join_next()).await? {
            assert_eq!(answer??.len(), 300, "{carrier}");
        }
        let stats = client.pool_stats().await;
        assert_eq!(stats.pooled_connections.len(), 1, "{carrier}");

        // Two-way: the answer to each message comes before the next is sent.
        let destination = fixture_peer(address);
        let stream = client.open(destination.clone(), post("/echo")).await?;
        let (mut send, mut recv) = stream.split();
        timeout(PATIENCE, recv.recv_response()).await??;
        for message in [&b"one"[..], b"two", b"three"] {
            send.send_chunk(Bytes::copy_from_slice(message)).await?;
            let answer = timeout(PATIENCE, recv.recv_chunk())
                .await??
                .expect("answer");
            assert_eq!(answer.as_bytes(), message, "{carrier}");
        }
        send.finish().await?;
        assert!(recv.recv_chunk().await?.is_none(), "{carrier}");

        // A refusal without a body costs one stream, not the connection.
        let mut refused = client.open(destination.clone(), post("/refuse")).await?;
        let answer = timeout(PATIENCE, refused.recv_response()).await??;
        assert_eq!(
            answer.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{carrier}"
        );
        // So do a cancelled stream and a forbidden one.
        for path in ["/cancel", "/forbidden"] {
            let error = timeout(PATIENCE, exchange(&client, address, path, b"x")).await?;
            assert!(
                matches!(error, Err(PeerTransportError::H3(_))),
                "{carrier} {path}: {error:?}"
            );
        }
        let answer = exchange(&client, address, "/echo", b"still here").await?;
        assert_eq!(answer, b"still here", "{carrier}");
        assert_eq!(client.pool_stats().await.pooled_connections.len(), 1);
        timeout(PATIENCE, client.shutdown()).await??;
    }
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_network_in_between_sees_http_and_never_the_contents() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    for carrier in TCP {
        let wire = Wire::before(server.tcp).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let answer = exchange(&client, wire.address, "/echo", CANARY).await?;
        assert_eq!(answer, CANARY);
        let seen = wire.seen.borrow().clone();
        assert!(!contains(&seen, CANARY), "{carrier} showed the contents");
        assert!(!contains(&seen, b"/echo"), "{carrier} showed the request");
        let start: &[u8] = match carrier {
            PeerCarrier::Http1Plain => b"GET /internal/v1/peer/tunnel HTTP/1.1\r\n",
            PeerCarrier::Http2Plain => b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            _ => &[0x16, 0x03],
        };
        assert!(seen.starts_with(start), "{carrier}: {:?}", &seen[..40]);
        client.shutdown().await?;
    }
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_approved_relay_is_served_or_believed() -> TestResult {
    let pki = Pki::new();
    let (a, b, stranger) = (
        pki.relay("relay-a"),
        pki.relay("relay-b"),
        pki.relay("relay-x"),
    );
    let elsewhere = Pki::new();
    let forged = elsewhere.relay("relay-a");
    let limits = PeerTransportLimits::default();
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    for carrier in TCP {
        // The server's key is not the approved one: nothing is sent to it.
        let (wary, _) = client(&pki, &a, pins(&[&stranger]), limits.clone(), carrier)?;
        let error = exchange(&wary, server.tcp, "/echo", CANARY).await;
        assert!(
            matches!(error, Err(PeerTransportError::Authentication(_))),
            "{carrier}: {error:?}"
        );
        // Right authority, key not approved here.
        let (unknown, _) = client(&pki, &stranger, pins(&[&b]), limits.clone(), carrier)?;
        let error = timeout(PATIENCE, exchange(&unknown, server.tcp, "/echo", CANARY)).await?;
        assert!(error.is_err(), "{carrier}: an unapproved relay was served");
        // Another authority's certificate for the same relay name.
        let (forger, _) = client(&elsewhere, &forged, pins(&[&b]), limits.clone(), carrier)?;
        let error = timeout(PATIENCE, exchange(&forger, server.tcp, "/echo", CANARY)).await?;
        assert!(error.is_err(), "{carrier}: a forged relay was served");
    }
    assert!(
        server
            .stats
            .snapshot()
            .connections
            .iter()
            .all(|connection| connection.accepted_streams == 0)
    );
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_carrier_the_relay_does_not_accept_is_refused() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for accepted in TCP {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &[accepted]).await?;
        for carrier in TCP {
            let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
            let answer = timeout(PATIENCE, exchange(&client, server.tcp, "/echo", b"x")).await?;
            assert_eq!(
                answer.is_ok(),
                carrier == accepted,
                "accepting {accepted}, dialled {carrier}: {answer:?}"
            );
        }
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_traffic_on_the_port_gets_nowhere() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        handshake_timeout: Duration::from_secs(1),
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let tunnel = "GET /internal/v1/peer/tunnel HTTP/1.1\r\nHost: relay.test\r\n\
        Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    for (sent, answered) in [
        // Not the tunnel.
        (tunnel.replace("tunnel", "health") + "\r\n", "HTTP/1.1 404"),
        // The tunnel, without saying what for.
        (tunnel.to_owned() + "\r\n", "HTTP/1.1 404"),
        // The tunnel, and then a request instead of TLS.
        (
            tunnel.to_owned() + "Sec-WebSocket-Protocol: agentuplink-peer.v1\r\n\r\n",
            "HTTP/1.1 101",
        ),
        ("SSH-2.0-nobody\r\n".to_owned(), ""),
        // Nothing at all: closed when the handshake time is over.
        (String::new(), ""),
    ] {
        let mut stream = TcpStream::connect(server.tcp).await?;
        stream.write_all(sent.as_bytes()).await?;
        if answered.contains("101") {
            let mut head = [0_u8; 12];
            stream.read_exact(&mut head).await?;
            assert_eq!(&head, answered.as_bytes());
            stream.write_all(b"POST /echo HTTP/1.1\r\n\r\n").await?;
        }
        let mut answer = Vec::new();
        let _ = timeout(PATIENCE, stream.read_to_end(&mut answer)).await?;
        if !answered.contains("101") {
            assert!(answer.starts_with(answered.as_bytes()), "{sent:?}");
        }
    }
    // None of them held on to a connection a relay needs.
    let (client, _) = client(&pki, &a, pins(&[&b]), limits, PeerCarrier::Http2)?;
    assert_eq!(exchange(&client, server.tcp, "/echo", b"x").await?, b"x");
    server.stop().await
}

/// Whoever stops in the middle of a request or an answer has not finished it,
/// and the other side does not take the part for the whole.
#[tokio::test]
async fn what_breaks_off_does_not_look_complete() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let destination = fixture_peer(server.address(carrier));

        let mut request = client.open(destination.clone(), post("/hold")).await?;
        request.send_chunk(Bytes::from_static(b"a part")).await?;
        timeout(PATIENCE, server.held.notified()).await?;
        let mut answer = client.open(destination, post("/break")).await?;
        timeout(PATIENCE, answer.recv_response()).await??;
        let part = timeout(PATIENCE, answer.recv_chunk()).await??;
        assert_eq!(part.expect("a part").len(), 6, "{carrier}");

        drop(request);
        let mut whole = server.whole.clone();
        server.release.send_replace(true);
        let ended = timeout(PATIENCE, answer.recv_chunk()).await?;
        assert!(ended.is_err(), "{carrier}: {ended:?}");
        let whole = timeout(PATIENCE, whole.wait_for(Option::is_some)).await??;
        assert_eq!(*whole, Some(false), "{carrier}");
        drop(whole);
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withdrawing_a_key_ends_its_streams_at_once() -> TestResult {
    let pki = Pki::new();
    let (a, b, other) = (
        pki.relay("relay-a"),
        pki.relay("relay-b"),
        pki.relay("relay-c"),
    );
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        for withdrawn_at_server in [true, false] {
            let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
            let approved = pins(&[&b]);
            let (client, _) = client(&pki, &a, approved.clone(), limits.clone(), carrier)?;
            let destination = fixture_peer(server.address(carrier));
            let mut stream = client.open(destination, post("/echo")).await?;
            timeout(PATIENCE, stream.recv_response()).await??;
            if withdrawn_at_server {
                server.pins.replace([other.pin])?;
            } else {
                approved.replace([other.pin])?;
            }
            let ended = timeout(Duration::from_secs(2), stream.recv_chunk()).await?;
            assert!(ended.is_err(), "{carrier}: {ended:?}");
            server.stop().await?;
        }
    }
    Ok(())
}

async fn open_active(
    client: &PeerClient,
    address: SocketAddr,
) -> Result<PeerClientStream, PeerTransportError> {
    let mut stream = client.open(fixture_peer(address), post("/echo")).await?;
    stream.recv_response().await?;
    Ok(stream)
}

async fn finish_active_echo(
    mut stream: PeerClientStream,
    body: &'static [u8],
) -> Result<Vec<u8>, PeerTransportError> {
    stream.send_chunk(Bytes::from_static(body)).await?;
    stream.finish().await?;
    let mut answer = Vec::new();
    while let Some(chunk) = stream.recv_chunk().await? {
        answer.extend_from_slice(chunk.as_bytes());
    }
    Ok(answer)
}

async fn server_pin_revocation_keeps_an_unrelated_peer(
    pki: &Pki,
    a: &Leaf,
    b: &Leaf,
    c: &Leaf,
    carrier: PeerCarrier,
) -> TestResult {
    let limits = PeerTransportLimits::default();
    let server = Server::start(pki, b, pins(&[a, c]), limits.clone(), &TCP).await?;
    let (revoked, _) = client(pki, a, pins(&[b]), limits.clone(), carrier)?;
    let (healthy, _) = client(pki, c, pins(&[b]), limits.clone(), carrier)?;
    let destination = server.address(carrier);
    let mut revoked_stream = open_active(&revoked, destination).await?;
    let healthy_stream = open_active(&healthy, destination).await?;
    let healthy_incarnation = healthy
        .connect(fixture_peer(destination))
        .await?
        .incarnation();

    server.pins.replace([c.pin])?;
    let ended = timeout(Duration::from_secs(2), revoked_stream.recv_chunk()).await?;
    assert!(ended.is_err(), "revoked peer still reads over {carrier}");
    assert_eq!(
        finish_active_echo(healthy_stream, b"survivor").await?,
        b"survivor".to_vec(),
        "the unrelated active peer must finish over {carrier}"
    );
    assert_eq!(
        healthy
            .connect(fixture_peer(destination))
            .await?
            .incarnation(),
        healthy_incarnation,
        "the healthy peer must keep its pooled connection over {carrier}"
    );
    assert_eq!(
        exchange(&healthy, destination, "/echo", b"still-live").await?,
        b"still-live"
    );
    let refused = timeout(Duration::from_secs(2), async {
        let mut stream = revoked
            .open(fixture_peer(destination), post("/echo"))
            .await?;
        stream.recv_response().await
    })
    .await?;
    assert!(
        refused.is_err(),
        "revoked peer opened a new {carrier} stream"
    );
    server.stop().await
}

async fn client_pin_revocation_keeps_an_unrelated_peer(
    pki: &Pki,
    a: &Leaf,
    b: &Leaf,
    c: &Leaf,
    carrier: PeerCarrier,
) -> TestResult {
    let limits = PeerTransportLimits::default();
    let server_b = Server::start(pki, b, pins(&[a]), limits.clone(), &TCP).await?;
    let server_c = Server::start(pki, c, pins(&[a]), limits.clone(), &TCP).await?;
    let approved = pins(&[b, c]);
    let (client, _) = client(pki, a, approved.clone(), limits, carrier)?;
    let destination_b = server_b.address(carrier);
    let destination_c = server_c.address(carrier);
    let mut revoked_stream = open_active(&client, destination_b).await?;
    let healthy_stream = open_active(&client, destination_c).await?;
    let healthy_incarnation = client
        .connect(fixture_peer(destination_c))
        .await?
        .incarnation();

    approved.replace([c.pin])?;
    let ended = timeout(Duration::from_secs(2), revoked_stream.recv_chunk()).await?;
    assert!(
        ended.is_err(),
        "withdrawn remote peer still reads over {carrier}"
    );
    assert_eq!(
        finish_active_echo(healthy_stream, b"survivor").await?,
        b"survivor".to_vec(),
        "the unrelated active peer must finish over {carrier}"
    );
    assert_eq!(
        client
            .connect(fixture_peer(destination_c))
            .await?
            .incarnation(),
        healthy_incarnation,
        "the healthy remote must keep its pooled connection over {carrier}"
    );
    assert_eq!(
        exchange(&client, destination_c, "/echo", b"still-live").await?,
        b"still-live"
    );
    let refused = timeout(Duration::from_secs(2), async {
        let mut stream = client
            .open(fixture_peer(destination_b), post("/echo"))
            .await?;
        stream.recv_response().await
    })
    .await?;
    assert!(
        refused.is_err(),
        "withdrawn remote peer opened a new {carrier} stream"
    );
    server_b.stop().await?;
    server_c.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_pin_revocation_keeps_unrelated_peers_usable_on_both_carriers() -> TestResult {
    let pki = Pki::new();
    let (a, b, c) = (
        pki.relay("relay-a"),
        pki.relay("relay-b"),
        pki.relay("relay-c"),
    );
    for carrier in [PeerCarrier::Http2, PeerCarrier::Http3] {
        server_pin_revocation_keeps_an_unrelated_peer(&pki, &a, &b, &c, carrier).await?;
        client_pin_revocation_keeps_an_unrelated_peer(&pki, &a, &b, &c, carrier).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_handshake_started_before_pin_replacement_is_revalidated() -> TestResult {
    let pki = Pki::new();
    let (a, b, c) = (
        pki.relay("relay-a"),
        pki.relay("relay-b"),
        pki.relay("relay-c"),
    );
    let limits = PeerTransportLimits::default();
    let server =
        Server::start(&pki, &b, pins(&[&a]), limits.clone(), &[PeerCarrier::Http2]).await?;
    let mut gate = HeldClientHello::start(server.tcp).await?;
    let approved = pins(&[&b]);
    let (client, _) = client(&pki, &a, approved.clone(), limits, PeerCarrier::Http2)?;
    let destination = fixture_peer(gate.address);
    let in_flight = {
        let client = client.clone();
        let destination = destination.clone();
        tokio::spawn(async move { client.connect(destination).await })
    };

    gate.wait_for_client_hello().await?;
    approved.replace([c.pin])?;
    gate.release();
    let result = timeout(PATIENCE, in_flight).await??;
    assert!(result.is_err(), "the old H2 peer pin must not be admitted");
    let error = result.err().expect("checked above");
    assert!(
        matches!(&error, PeerTransportError::Authentication(_)),
        "{error}"
    );
    assert!(!error.to_string().contains(b.chain.as_str()));
    assert!(!error.to_string().contains(b.key.as_str()));
    assert!(client.pool_stats_for(&destination).await.is_none());

    gate.finish().await?;
    client.shutdown().await?;
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_handshake_started_before_pin_replacement_is_revalidated() -> TestResult {
    let pki = Pki::new();
    let (a, b, c) = (
        pki.relay("relay-a"),
        pki.relay("relay-b"),
        pki.relay("relay-c"),
    );
    let limits = PeerTransportLimits::default();
    let mut gate = HeldQuicHandshake::start(&pki, &b, &limits)?;
    let approved = pins(&[&b]);
    let (client, _) = client(&pki, &a, approved.clone(), limits, PeerCarrier::Http3)?;
    let destination = fixture_peer(gate.address);
    let in_flight = {
        let client = client.clone();
        let destination = destination.clone();
        tokio::spawn(async move { client.connect(destination).await })
    };

    gate.wait_for_initial().await?;
    approved.replace([c.pin])?;
    gate.release();
    let result = timeout(PATIENCE, in_flight).await??;
    assert!(result.is_err(), "the old H3 peer pin must not be admitted");
    let error = result.err().expect("checked above");
    assert!(
        matches!(&error, PeerTransportError::Authentication(_)),
        "{error}"
    );
    assert!(!error.to_string().contains(b.chain.as_str()));
    assert!(!error.to_string().contains(b.key.as_str()));
    assert!(client.pool_stats_for(&destination).await.is_none());

    gate.finish().await?;
    client.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_planned_stop_finishes_what_was_admitted() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let address = server.address(carrier);
        let destination = fixture_peer(address);
        let mut stream = client.open(destination.clone(), post("/hold")).await?;
        stream.send_chunk(Bytes::from_static(b"admitted")).await?;
        timeout(PATIENCE, server.held.notified()).await?;
        server.planned.cancel();

        // A request that comes too late is told that nothing ran.
        // So is one that already finds nobody at the address.
        let late = timeout(PATIENCE, async {
            loop {
                // Read the response outcome directly. A concurrent body write
                // can report an inactive stream before the read exposes the
                // protocol's typed refusal.
                let outcome = match client.open(destination.clone(), post("/echo")).await {
                    Ok(mut late) => late.recv_response().await.map(drop),
                    Err(error) => Err(error),
                };
                match outcome {
                    // Over HTTP/3 the refusal can come before the GOAWAY. It
                    // then says only that nothing ran.
                    Ok(_) | Err(PeerTransportError::Capacity) => {
                        sleep(Duration::from_millis(5)).await;
                    }
                    Err(error) => break error,
                }
            }
        })
        .await?;
        assert!(
            matches!(late, PeerTransportError::GoAway),
            "{carrier}: {late}"
        );

        // Its successor takes over the address while the first request is
        // still held. New requests go there, and none waits for the old one.
        let successor = if carrier == PeerCarrier::Http3 {
            None
        } else {
            let any = "127.0.0.1:0".parse()?;
            let next = timeout(PATIENCE, async {
                loop {
                    let approved = pins(&[&a]);
                    match Server::start_on([any, address], &pki, &b, approved, limits.clone(), &TCP)
                        .await
                    {
                        Ok(next) => break next,
                        Err(_) => sleep(Duration::from_millis(5)).await,
                    }
                }
            })
            .await?;
            for _ in 0..3 {
                let call = exchange(&client, address, "/echo", b"new");
                assert_eq!(timeout(PATIENCE, call).await??, b"new", "{carrier}");
            }
            Some(next)
        };

        server.release.send_replace(true);
        stream.finish().await?;
        timeout(PATIENCE, stream.recv_response()).await??;
        let answer = timeout(PATIENCE, stream.recv_chunk())
            .await??
            .expect("body");
        assert_eq!(answer.as_bytes(), b"admitted", "{carrier}");
        drop(answer);
        assert!(stream.recv_chunk().await?.is_none(), "{carrier}");
        drop(stream);
        let ended = timeout(PATIENCE, server.task).await??;
        assert!(ended.is_ok(), "{carrier}: {ended:?}");
        if let Some(successor) = successor {
            successor.stop().await?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_that_finds_only_a_closing_peer_is_told_that_it_never_ran() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let address = server.address(carrier);
        let destination = fixture_peer(address);
        let mut held = client.open(destination, post("/hold")).await?;
        timeout(PATIENCE, server.held.notified()).await?;
        server.planned.cancel();

        // The client hears that the peer closes, and nobody takes over the
        // address, while the first request is still open.
        if carrier != PeerCarrier::Http3 {
            timeout(PATIENCE, async {
                while TcpStream::connect(address).await.is_ok() {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await?;
        }
        sleep(Duration::from_millis(100)).await;
        // The second one hears the same as the first.
        for _ in 0..2 {
            let late = exchange(&client, address, "/echo", b"late");
            let late = timeout(PATIENCE, late).await?;
            assert!(
                matches!(late, Err(PeerTransportError::GoAway)),
                "{carrier}: {late:?}"
            );
        }

        server.release.send_replace(true);
        held.finish().await?;
        timeout(PATIENCE, held.recv_response()).await??;
        while timeout(PATIENCE, held.recv_chunk()).await??.is_some() {}
        drop(held);
        let ended = timeout(PATIENCE, server.task).await??;
        assert!(ended.is_ok(), "{carrier}: {ended:?}");
    }
    Ok(())
}

/// The answer of a request that was admitted is on its way when the link stands
/// still. The peer goes on granting room for more, and once the socket is
/// closed that throws away what the network has not taken yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_planned_stop_waits_for_a_link_that_stands_still() -> TestResult {
    // The client grants more room about every 192 KiB. Its last grant arrives
    // when the server has long written everything.
    const ANSWER: usize = 600 * 1024;
    const PAUSE: Duration = Duration::from_millis(2_500);
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in TCP {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let address = halting(server.tcp, ANSWER - 80 * 1024, PAUSE).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let body = vec![7; ANSWER];
        let answer = async {
            let answer = timeout(PATIENCE, exchange(&client, address, "/hold", &body)).await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(answer.map(|answer| answer.len()))
        };
        let stop = async {
            timeout(PATIENCE, server.held.notified()).await?;
            server.planned.cancel();
            server.release.send_replace(true);
            Ok(())
        };
        let (answer, ()) = tokio::try_join!(answer, stop)?;
        assert!(matches!(answer, Ok(ANSWER)), "{carrier}: {answer:?}");
        let ended = timeout(PATIENCE, server.task).await??;
        assert!(ended.is_ok(), "{carrier}: {ended:?}");
    }
    Ok(())
}

/// The other relay has its whole answer and closes the connection, as it was
/// asked to, before this one has let go of the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_leaves_first_during_a_planned_stop_is_no_failure() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let answer = exchange(&client, server.address(carrier), "/after", b"whole");
        assert_eq!(timeout(PATIENCE, answer).await??, b"whole", "{carrier}");
        timeout(PATIENCE, server.held.notified()).await?;
        server.planned.cancel();
        sleep(Duration::from_millis(300)).await;
        server.release.send_replace(true);
        let ended = timeout(PATIENCE, server.task).await??;
        assert!(ended.is_ok(), "{carrier}: {ended:?}");
    }
    Ok(())
}

/// A relay that stops at once ends the requests it was serving, and that is
/// no fault of the network: the other relay then stops without an error.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_stops_at_once_is_not_a_failure_of_the_network() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let destination = fixture_peer(server.address(carrier));
        let mut stream = client.open(destination, post("/hold")).await?;
        stream.send_chunk(Bytes::from_static(b"admitted")).await?;
        timeout(PATIENCE, server.held.notified()).await?;

        server.stop().await?;
        // The request may have run, so it must not look like one that did not.
        let ended = timeout(PATIENCE, stream.recv_response()).await?;
        assert!(
            !matches!(ended, Ok(_) | Err(PeerTransportError::GoAway)),
            "{carrier}: {ended:?}"
        );
        drop(stream);
        let stopped = timeout(PATIENCE, client.shutdown()).await?;
        assert!(stopped.is_ok(), "{carrier}: {stopped:?}");
    }
    Ok(())
}

/// A terminal close or live GOAWAY wakes every checkout without taking a
/// place from a stream its caller still owns. Stop from another task so the
/// stop itself cannot cause the parked open to be polled again.
async fn queued_checkout_on_stop(carrier: PeerCarrier, planned: bool) -> TestResult {
    // With 66 local places every parked open has its own permit and is
    // waiting solely for shared admission. With one, it waits on the link.
    for local_places in [1, 66] {
        timeout(
            Duration::from_secs(4),
            check_queued_checkout(carrier, planned, local_places),
        )
        .await
        .map_err(|_| {
            format!(
                "{carrier} planned={planned} local_places={local_places} checkout did not complete"
            )
        })??;
    }
    Ok(())
}

async fn check_queued_checkout(
    carrier: PeerCarrier,
    planned: bool,
    local_places: usize,
) -> TestResult {
    use std::task::{Context, Wake, Waker};
    use tunnel_transport::{PeerOpenProgress, PeerTransportOpenStage};

    struct Ready(Notify);

    impl Wake for Ready {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        max_streams_per_connection: local_places,
        stream_timeout: PATIENCE * 6,
        drain_timeout: PATIENCE * 6,
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
    // This wake-list test deliberately needs one more parked checkout
    // than the default 64-entry peer queue for a single-stream link.
    let per_peer = mesh_transport::admission::AdmissionLimits::new(
        2,
        if local_places == 1 { 2 } else { 1 },
        65,
        2 * limits.max_connection_body_bytes,
    );
    let directory = tunnel_transport::PeerAdmissionDirectory::new(per_peer, per_peer, 1)?;
    let budget = directory.budget_for(server.address(carrier).to_string())?;
    let client = client.with_admission_directory(Arc::new(directory));
    let destination = fixture_peer(server.address(carrier));
    let handle = timeout(PATIENCE, client.connect(destination.clone())).await??;
    let mut held = timeout(PATIENCE, handle.open(post("/hold"))).await??;
    held.send_chunk(Bytes::from_static(b"admitted")).await?;
    timeout(PATIENCE, server.held.notified()).await?;
    let counted = server.counted.clone();

    // The same link at capacity still reports a checkout deadline as such.
    assert!(matches!(
        handle.open_until(post("/count"), Instant::now()).await,
        Err(PeerTransportError::Capacity)
    ));
    let mut waiting = tokio::task::JoinSet::new();
    // Cross two complete 32-entry Tokio wake lists on each carrier.
    for _ in 0..65 {
        // Poll and then discard an extra open at each queue position.
        // Each dropped waiter has registered for both GOAWAY and a slot.
        {
            let progress = PeerOpenProgress::new();
            let cancelled = handle.open_with_progress(post("/count"), &progress);
            tokio::pin!(cancelled);
            assert!(futures_util::poll!(&mut cancelled).is_pending());
            assert_eq!(
                progress.stage(),
                PeerTransportOpenStage::StreamPermitCheckout
            );
        }
        let handle = handle.clone();
        let (ready, parked) = tokio::sync::oneshot::channel();
        waiting.spawn(async move {
            let progress = PeerOpenProgress::new();
            let open = handle.open_with_progress(post("/count"), &progress);
            tokio::pin!(open);
            // A task wake from setup or shutdown must never stand in for
            // this particular checkout's own terminal wake.
            let signal = Arc::new(Ready(Notify::new()));
            let waker = Waker::from(signal.clone());
            assert!(
                open.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            ready.send(()).expect("waiting for the parked open");
            signal.0.notified().await;
            let error = open.await.err().expect("the peer is closing");
            assert_eq!(
                progress.stage(),
                PeerTransportOpenStage::StreamPermitCheckout
            );
            if planned {
                assert!(
                    matches!(error, PeerTransportError::GoAway),
                    "{carrier}: {error}"
                );
            } else {
                assert!(
                    matches!(error, PeerTransportError::Quic(_)),
                    "{carrier}: {error}"
                );
            }
        });
        timeout(PATIENCE, parked).await??;
    }

    // No checkout may bypass the queue just because the link is live.
    let parked = budget.usage().peer;
    assert_eq!(parked.queued_work.used, 65);
    assert_eq!(parked.active_streams.used, 1);
    // The pending reservation must survive the transition into the stop
    // select. Restarting it would count each refusal a second time.
    assert_eq!(
        parked.active_streams.limit_hits,
        if local_places == 1 { 0 } else { 130 }
    );
    assert!(matches!(
        handle.open(post("/count")).await,
        Err(PeerTransportError::Capacity)
    ));
    assert_eq!(counted.load(Ordering::SeqCst), 0);

    // An emergency HTTP/2 stop writes NO_ERROR GOAWAY before closing.
    // Cut the connection outright to exercise a close *without* GOAWAY.
    let cut = !planned && carrier == PeerCarrier::Http2;
    if planned {
        server.planned.cancel();
    } else if cut {
        server.task.abort();
    } else {
        server.emergency.cancel();
    }
    timeout(PATIENCE, async {
        while let Some(result) = waiting.join_next().await {
            result.expect("parked open");
        }
    })
    .await
    .map_err(|_| format!("{carrier}: stream checkout did not wake during stop"))?;
    assert_eq!(counted.load(Ordering::SeqCst), 0);
    let stats = client.pool_stats_for(&destination).await.expect("link");
    assert_eq!(stats.closed, !planned);
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    let check_held = |available| {
        // The H3 GOAWAY drain can already be acquiring spare places.
        if planned && carrier == PeerCarrier::Http3 {
            assert!(available < local_places);
        } else {
            assert_eq!(available, local_places - 1);
        }
        assert_eq!(budget.usage().peer.active_streams.used, 1);
    };
    check_held(stats.available_stream_permits);
    if planned {
        // The connection must still be alive. A checkout arriving after
        // the announcement cannot use its last stream place either.
        assert!(matches!(
            handle.open_until(post("/count"), Instant::now()).await,
            Err(PeerTransportError::GoAway)
        ));
        server.release.send_replace(true);
        held.finish().await?;
        timeout(PATIENCE, held.recv_response()).await??;
        let body = timeout(PATIENCE, held.recv_chunk())
            .await??
            .expect("held reply");
        assert_eq!(body.as_bytes(), b"admitted");
        assert!(timeout(PATIENCE, held.recv_chunk()).await??.is_none());
    }
    let (send, recv) = held.split();
    drop(send);
    check_held(
        client
            .pool_stats_for(&destination)
            .await
            .expect("link")
            .available_stream_permits,
    );
    drop(recv);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
    assert_eq!(budget.usage().global.active_streams.used, 0);
    // During H3 drain the driver can take all returned permits for its
    // GOAWAY acknowledgement before the next stats query.
    if !planned || carrier != PeerCarrier::Http3 {
        assert_eq!(
            client
                .pool_stats_for(&destination)
                .await
                .expect("link")
                .available_stream_permits,
            local_places
        );
    }
    drop(handle);
    let stopped = timeout(PATIENCE, server.task).await?;
    let joined = timeout(PATIENCE, client.shutdown()).await?;
    if cut {
        assert!(stopped.expect_err("aborted server").is_cancelled());
        assert!(
            matches!(joined, Err(PeerTransportError::Quic(_))),
            "{joined:?}"
        );
    } else {
        stopped??;
        joined?;
    }
    Ok(())
}

#[tokio::test]
async fn an_ended_link_wakes_stream_permit_waiters_http2() -> TestResult {
    queued_checkout_on_stop(PeerCarrier::Http2, false).await
}

#[tokio::test]
async fn an_ended_link_wakes_stream_permit_waiters_http3() -> TestResult {
    queued_checkout_on_stop(PeerCarrier::Http3, false).await
}

#[tokio::test]
async fn a_live_goaway_wakes_stream_permit_waiters_http2() -> TestResult {
    queued_checkout_on_stop(PeerCarrier::Http2, true).await
}

#[tokio::test]
async fn a_live_goaway_wakes_stream_permit_waiters_http3() -> TestResult {
    queued_checkout_on_stop(PeerCarrier::Http3, true).await
}

/// Both ends may stop in the same moment, and each then writes to a connection
/// that the other is closing.
#[tokio::test(flavor = "multi_thread")]
async fn two_relays_that_stop_together_both_stop() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL.repeat(8) {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        exchange(&client, server.address(carrier), "/echo", b"before").await?;
        let (client, server) = tokio::join!(client.shutdown(), server.stop());
        assert!(client.is_ok(), "{carrier}: {client:?}");
        server?;
    }
    Ok(())
}

/// Twenty device sockets that nobody reads must not hold back a call on the
/// same connection, in either direction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streams_that_nobody_reads_do_not_block_the_others() -> TestResult {
    // All but the one that is called beside them.
    const UNREAD: usize = 127;
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        let server =
            Server::start(&pki, &b, pins(&[&a]), limits.clone(), &PeerCarrier::ALL).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let address = server.address(carrier);
        let mut stuck = tokio::task::JoinSet::new();
        let sent = Arc::new(AtomicUsize::new(0));
        for index in 0..UNREAD {
            // Half stop at the owner, half at the relay that asked.
            let path = if index % 2 == 0 { "/hold" } else { "/echo" };
            let destination = fixture_peer(address);
            let (mut send, recv) = client.open(destination, post(path)).await?.split();
            let sent = sent.clone();
            stuck.spawn(async move {
                let _unread = recv;
                while send
                    .send_chunk(Bytes::from(vec![7; 64 * 1024]))
                    .await
                    .is_ok()
                {
                    sent.fetch_add(64 * 1024, Ordering::Relaxed);
                }
            });
        }
        // A busy machine takes longer to fill them all.  It ends once nothing
        // moves any more, so this is no measure of a stall.
        timeout(PATIENCE * 3, async {
            let (mut before, mut looks) = (0, 0);
            while looks < 3 {
                sleep(Duration::from_millis(300)).await;
                let now = sent.load(Ordering::Relaxed);
                looks = if now > 0 && now == before {
                    looks + 1
                } else {
                    0
                };
                before = now;
            }
        })
        .await?;
        let body = vec![5; 200 * 1024];
        let answer = timeout(PATIENCE, exchange(&client, address, "/echo", &body)).await;
        assert!(
            matches!(&answer, Ok(Ok(answer)) if *answer == body),
            "{carrier:?}: {:?}",
            answer.map(|answer| answer.map(|answer| answer.len()))
        );
        // They are still there, waiting, all on the one connection, and what
        // they keep is bounded.
        assert!(stuck.try_join_next().is_none(), "{carrier}");
        let connections = server.stats.snapshot().connections;
        assert_eq!(connections.len(), 1, "{carrier}");
        assert!(connections[0].active_streams >= UNREAD as u64, "{carrier}");
        // Each way: a window at the reader, and what the writer has queued.
        let full = sent.load(Ordering::Relaxed);
        let most = UNREAD * 2 * (limits.stream_window_bytes + 512 * 1024);
        assert!(full <= most, "{carrier}: {full} of {most}");
        stuck.abort_all();
        drop(client);
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_that_is_dropped_part_way_ends_its_own_stream_alone() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let address = server.address(carrier);
        let destination = fixture_peer(address);
        let mut beside = client.open(destination.clone(), post("/echo")).await?;
        timeout(PATIENCE, beside.recv_response()).await??;

        // Nobody reads `/hold`, so its sender ends up waiting in a write.
        let stream = client.open(destination, post("/hold")).await?;
        timeout(PATIENCE, server.held.notified()).await?;
        let (mut send, mut recv) = stream.split();
        let block = Bytes::from_static(&[7; 64 * 1024]);
        let sending = async {
            loop {
                send.send_chunk(block.clone()).await?;
            }
        };
        let sent: Result<Result<(), PeerTransportError>, _> =
            timeout(Duration::from_millis(500), sending).await;
        assert!(sent.is_err(), "{carrier}: {sent:?}");
        drop(send);

        // The reader learns that the body is not whole while the receive half
        // is still there.
        server.release.send_replace(true);
        let answer = async {
            recv.recv_response().await?;
            while recv.recv_chunk().await?.is_some() {}
            Ok::<_, PeerTransportError>(())
        };
        let _ = timeout(PATIENCE, answer).await?;
        let mut whole = server.whole.clone();
        let whole = *timeout(PATIENCE, whole.wait_for(Option::is_some)).await??;
        assert_eq!(whole, Some(false), "{carrier}: half a body looked whole");

        echoes(&mut beside, b"still here").await?;
        assert_eq!(exchange(&client, address, "/echo", b"x").await?, b"x");
        assert_eq!(server.stats.snapshot().connections.len(), 1, "{carrier}");
        server.stop().await?;
    }
    Ok(())
}

/// A relay that serves two requests at once on a connection, with both places
/// taken: by a call that goes on, and by one that has ended for its caller but
/// not for the owner.
async fn with_no_place_left(
    pki: &Pki,
    carrier: PeerCarrier,
) -> TestResult<(Server, PeerClient, PeerClientStream)> {
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        max_streams_per_connection: 2,
        ..PeerTransportLimits::default()
    };
    let server = Server::start(pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let (client, _) = client(pki, &a, pins(&[&b]), limits, carrier)?;
    let destination = fixture_peer(server.address(carrier));
    let mut sibling = client.open(destination.clone(), post("/echo")).await?;
    timeout(PATIENCE, sibling.recv_response()).await??;
    let ended = client.open(destination, post("/keep")).await?;
    timeout(PATIENCE, server.held.notified()).await?;
    drop(ended);
    Ok((server, client, sibling))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_finds_no_place_leaves_the_connection_good() -> TestResult {
    let pki = Pki::new();
    for carrier in PeerCarrier::ALL {
        let (server, client, mut sibling) = with_no_place_left(&pki, carrier).await?;
        let address = server.address(carrier);
        for _ in 0..3 {
            let refused = timeout(PATIENCE, exchange(&client, address, "/echo", b"x")).await?;
            assert!(
                matches!(refused, Err(PeerTransportError::Capacity)),
                "{carrier}: {refused:?}"
            );
            echoes(&mut sibling, b"still here").await?;
        }
        server.release.send_replace(true);
        timeout(PATIENCE, async {
            while exchange(&client, address, "/echo", b"x").await.is_err() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        echoes(&mut sibling, b"still here").await?;
        // On the connection that refused, not on a new one.
        let connections = server.stats.snapshot().connections;
        assert_eq!(connections.len(), 1, "{carrier}");
        assert!(connections[0].accepted_streams >= 6, "{carrier}");
        server.stop().await?;
    }
    Ok(())
}

/// A caller that gives up while its request waits for a place has not made
/// the owner do anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_given_up_while_it_waits_never_runs() -> TestResult {
    let pki = Pki::new();
    let ways = [false, true].map(|sent| PeerCarrier::ALL.map(|carrier| (carrier, sent)));
    for (carrier, sent) in ways.into_iter().flatten() {
        let (server, client, mut sibling) = with_no_place_left(&pki, carrier).await?;
        let destination = fixture_peer(server.address(carrier));
        let accepted = |server: &Server| server.stats.snapshot().connections[0].accepted_streams;
        for _ in 0..20 {
            let before = accepted(&server);
            let mut waiting = client.open(destination.clone(), post("/count")).await?;
            if sent {
                // Only the answer is left to give up.
                waiting.finish().await?;
            }
            timeout(PATIENCE, async {
                while accepted(&server) == before {
                    sleep(Duration::from_micros(200)).await;
                }
            })
            .await?;
            let (mut send, mut recv) = waiting.split();
            if !sent {
                send.cancel();
            }
            recv.cancel();
        }
        // Drive the same connection after dropping both halves of the last
        // request. In particular, the TCP carriers must process the preceding
        // resets before they can echo these bytes. Keep the place occupied
        // until then, without waiting out the server's admission grace.
        echoes(&mut sibling, b"still here").await?;
        server.release.send_replace(true);
        timeout(PATIENCE, async {
            while exchange(&client, destination.address, "/echo", b"x")
                .await
                .is_err()
            {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        // Every accepted request except the live sibling must have a
        // terminal outcome before we check that no /count handler ran.
        timeout(PATIENCE, async {
            loop {
                let snapshot = server.stats.snapshot();
                let connection = &snapshot.connections[0];
                let ended = connection.completed_streams
                    + connection.cancelled_streams
                    + connection.error_streams;
                if ended + 1 == connection.accepted_streams {
                    break;
                }
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await?;
        let counted = server.counted.load(Ordering::SeqCst);
        assert_eq!(counted, 0, "{carrier}, all sent: {sent}");
        server.stop().await?;
    }
    Ok(())
}

/// Only so many closing connections are kept beside new ones. A peer beyond
/// that is answered with a typed refusal, and never given a request it would
/// refuse.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_peers_that_stop_at_once_are_let_go_in_turn() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), PeerCarrier::Http2)?;
    let mut peers = Vec::new();
    for _ in 0..5 {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let destination = fixture_peer(server.tcp);
        // A handle that outlives its connection takes no room either.
        let handle = client.connect(destination.clone()).await?;
        let mut held = client.open(destination, post("/hold")).await?;
        held.finish().await?;
        timeout(PATIENCE, server.held.notified()).await?;
        peers.push((server, held, handle));
    }
    for (server, ..) in &peers {
        server.planned.cancel();
    }
    sleep(Duration::from_millis(200)).await;
    // The client let the old connection go, and found nobody new.
    let not_there =
        |answer: &Result<_, PeerTransportError>| matches!(answer, Err(PeerTransportError::GoAway));
    for (place, (server, ..)) in peers.iter().enumerate() {
        let answer = exchange(&client, server.tcp, "/echo", b"x").await;
        if place < 4 {
            assert!(not_there(&answer), "{place}: {answer:?}");
        } else {
            assert!(
                matches!(answer, Err(PeerTransportError::Capacity)),
                "{place}: {answer:?}"
            );
        }
    }
    let last = peers[4].0.tcp;
    let (server, mut held, _handle) = peers.remove(0);
    server.release.send_replace(true);
    timeout(PATIENCE, held.recv_response()).await??;
    while held.recv_chunk().await?.is_some() {}
    drop(held);
    timeout(PATIENCE, server.task).await???;
    timeout(PATIENCE, async {
        while !not_there(&exchange(&client, last, "/echo", b"x").await) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    for (server, ..) in peers {
        server.emergency.cancel();
        // It was still draining, so it reports that it was cut short.
        let _ = timeout(PATIENCE, server.task).await??;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_that_follow_each_other_on_a_full_connection_all_succeed() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        max_streams_per_connection: 4,
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    for carrier in PeerCarrier::ALL {
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let address = server.address(carrier);
        let mut callers = tokio::task::JoinSet::new();
        for caller in 0..16 {
            let client = client.clone();
            callers.spawn(async move {
                // Bound each caller's wait for progress. Timing the first join
                // instead requires 100 round trips under contention in one window.
                for call in 1..=100 {
                    let answer = timeout(PATIENCE, exchange(&client, address, "/echo", b"x"))
                        .await
                        .map_err(|_| {
                            format!("{carrier} caller {caller} stalled on call {call}")
                        })??;
                    assert_eq!(answer, b"x", "{carrier} caller {caller} call {call}");
                }
                TestResult::Ok(())
            });
        }
        while let Some(done) = callers.join_next().await {
            assert!(matches!(done, Ok(Ok(()))), "{carrier}: {done:?}");
        }
    }
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clients_of_different_carriers_do_not_share_connections() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let (first, identity) = client(&pki, &a, pins(&[&b]), limits, TCP[0])?;
    // Each policy needs its own simultaneous link to this same peer.
    let directory = PeerTransportLimits::default()
        .spreading_over(TCP.len())
        .default_admission_directory()?;
    let first = first.with_admission_directory(Arc::new(directory));
    let mut clients = vec![first.clone()];
    for carrier in &TCP[1..] {
        let tls = identity.tcp_client_config(pki.ca.pem().as_bytes())?;
        clients.push(first.clone().with_carriers(&[*carrier], tls)?);
    }
    for (index, client) in clients.iter().enumerate() {
        assert_eq!(exchange(client, server.tcp, "/echo", b"x").await?, b"x");
        assert_eq!(server.stats.snapshot().connections.len(), index + 1);
    }
    server.stop().await
}

#[tokio::test]
async fn changing_admission_on_a_clone_keeps_the_two_stream_budgets_separate() -> TestResult {
    use mesh_transport::admission::{AdmissionLimits, AdmissionResource};

    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let (client, _) = client(&pki, &a, pins(&[&b]), limits, PeerCarrier::Http2)?;
    let target = fixture_peer(server.tcp);
    let first = client.connect(target.clone()).await?;
    let same = client
        .clone()
        .with_admission_directory(client.admission_directory());
    assert_eq!(
        same.connect(target.clone()).await?.incarnation(),
        first.incarnation()
    );

    let limits = AdmissionLimits::new(1, 1, 2, 4096);
    let directory = Arc::new(tunnel_transport::PeerAdmissionDirectory::new(
        limits, limits, 1,
    )?);
    let budget = directory.budget_for(server.tcp.to_string())?;
    let occupied = budget.try_reserve(AdmissionResource::ActiveStreams, 1)?;
    let limited = client.clone().with_admission_directory(directory);
    let second = limited.connect(target.clone()).await?;
    assert_ne!(second.incarnation(), first.incarnation());
    assert_eq!(budget.usage().peer.connections.used, 1);
    let deadline = Instant::now() + Duration::from_millis(50);
    assert!(matches!(
        second.open_until(post("/count"), deadline).await,
        Err(PeerTransportError::Capacity)
    ));
    assert_eq!(server.counted.load(Ordering::SeqCst), 0);
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    assert_eq!(
        exchange(&client, server.tcp, "/echo", b"original").await?,
        b"original"
    );
    drop(occupied);
    assert_eq!(
        exchange(&limited, server.tcp, "/echo", b"new").await?,
        b"new"
    );
    assert_eq!(budget.usage().peer.active_streams.used, 0);
    assert_eq!(budget.usage().peer.charged_bytes.used, 0);
    drop((first, second));
    client.shutdown().await?;
    assert_eq!(budget.usage().peer.connections.used, 0);
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_reaches_each_relay_over_the_first_transport_that_works() -> TestResult {
    use PeerCarrier::{Http1, Http1Plain, Http2, Http2Plain};
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let newer = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let older = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &[Http1]).await?;
    let list = [Http2, Http1];
    let (client, identity) = client_of_list(&pki, &a, pins(&[&b]), limits, &list)?;
    assert_eq!(client.carriers(), list);
    for (server, expected) in [(&newer, Http2), (&older, Http1)] {
        let began = Instant::now();
        assert_eq!(exchange(&client, server.tcp, "/echo", b"x").await?, b"x");
        assert!(began.elapsed() < Duration::from_millis(900), "{expected}");
        let stats = client.pool_stats().await;
        let used = stats.pooled_connections.iter();
        assert!(
            used.into_iter()
                .any(|connection| connection.carrier == expected)
        );
    }

    // What is not listed is not used, though the relay would take it. The
    // error names what was tried.
    let tls = || identity.tcp_client_config(pki.ca.pem().as_bytes());
    let strict = client.clone().with_carriers(&[Http2, Http2Plain], tls()?)?;
    let error = exchange(&strict, older.tcp, "/echo", b"x")
        .await
        .expect_err("no listed transport is accepted");
    let error = error.to_string();
    assert!(
        error.contains("http2:") && error.contains("http2-plain:"),
        "{error}"
    );
    assert!(client.clone().with_carriers(&[], tls()?).is_err());
    let twice = [Http1Plain, Http1Plain];
    assert!(client.clone().with_carriers(&twice, tls()?).is_err());
    newer.stop().await?;
    older.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_that_is_starting_is_reached_as_soon_as_it_is_there() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    // Its TCP port refuses at first, for nothing listens at it yet, and nothing
    // answers over UDP at all.
    let (tcp, address, _silent) = loop {
        let tcp = TcpSocket::new_v4()?;
        tcp.bind("127.0.0.1:0".parse()?)?;
        let address = tcp.local_addr()?;
        if let Ok(udp) = UdpSocket::bind(address).await {
            break (tcp, address, udp);
        }
    };
    let list = [PeerCarrier::Http2, PeerCarrier::Http3];
    let (client, _) = client_of_list(&pki, &a, pins(&[&b]), limits.clone(), &list)?;
    let calling = client.clone();
    let call = tokio::spawn(async move { exchange(&calling, address, "/echo", b"x").await });
    sleep(Duration::from_millis(300)).await;
    let sockets = (UdpSocket::bind("127.0.0.1:0").await?, tcp.listen(16)?);
    let server = Server::start_with(sockets, &pki, &b, pins(&[&a]), limits.clone(), &TCP)?;
    assert_eq!(timeout(Duration::from_secs(2), call).await???, b"x");
    assert_eq!(in_use(&client).await, PeerCarrier::Http2);
    server.stop().await
}

/// A peer whose TCP side stops after the TLS handshake has proven its key but
/// serves nobody. It must not win over a transport that works.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transport_that_stops_after_its_handshake_is_not_chosen() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for ends in [false, true] {
        let (udp, stalled) = at_one_port().await?;
        let sockets = (udp, TcpListener::bind("127.0.0.1:0").await?);
        let server = Server::start_with(sockets, &pki, &b, pins(&[&a]), limits.clone(), &[])?;
        let mut tls = pki
            .identity(&b)
            .tcp_server_config(pki.ca.pem().as_bytes())?;
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let (count, stalls) = watch::channel(0);
        tokio::spawn(async move {
            let mut kept = Vec::new();
            while let Ok((stream, _)) = stalled.accept().await {
                if let Ok(stream) = tls.accept(stream).await {
                    count.send_modify(|count| *count += 1);
                    if !ends {
                        kept.push(stream);
                    }
                }
            }
        });
        let list = [PeerCarrier::Http2, PeerCarrier::Http3];
        for call in 1..=2 {
            let (client, _) = client_of_list(&pki, &a, pins(&[&b]), limits.clone(), &list)?;
            let answer = exchange(&client, server.udp, "/echo", b"x");
            assert_eq!(timeout(Duration::from_secs(3), answer).await??, b"x");
            assert_eq!(in_use(&client).await, PeerCarrier::Http3);
            assert!(*stalls.borrow() >= call, "HTTP/2 was never tried");
            client.shutdown().await?;
        }
        server.stop().await?;
    }
    Ok(())
}

/// The same over UDP: QUIC works, and HTTP/3 never starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_that_never_gets_to_http3_is_not_chosen() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let (stalled, tcp) = at_one_port().await?;
    let sockets = (UdpSocket::bind("127.0.0.1:0").await?, tcp);
    let server = Server::start_with(sockets, &pki, &b, pins(&[&a]), limits.clone(), &TCP)?;
    let quic = pki
        .identity(&b)
        .quinn_server_config(pki.ca.pem().as_bytes())?;
    let stalled = quic_endpoint(quic, stalled)?;
    let (count, stalls) = watch::channel(0);
    tokio::spawn(async move {
        let mut kept = Vec::new();
        while let Some(incoming) = stalled.accept().await {
            if let Ok(connection) = incoming.await {
                count.send_modify(|count| *count += 1);
                kept.push(connection);
            }
        }
    });
    let list = [PeerCarrier::Http3, PeerCarrier::Http2];
    for call in 1..=2 {
        let (client, _) = client_of_list(&pki, &a, pins(&[&b]), limits.clone(), &list)?;
        let answer = exchange(&client, server.tcp, "/echo", b"x");
        assert_eq!(timeout(Duration::from_secs(3), answer).await??, b"x");
        assert_eq!(in_use(&client).await, PeerCarrier::Http2);
        assert!(*stalls.borrow() >= call, "HTTP/3 was never tried");
        client.shutdown().await?;
    }
    server.stop().await
}

/// A single configured carrier keeps the existing setup contract: QUIC and
/// local H3 construction are enough to return a pooled connection. A later
/// request owns any wait for the peer's initial SETTINGS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_http3_carrier_does_not_wait_for_peer_settings_to_connect() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let quic = pki
        .identity(&b)
        .quinn_server_config(pki.ca.pem().as_bytes())?;
    let endpoint = quic_endpoint(quic, udp)?;
    let destination = fixture_peer(endpoint.local_addr()?);
    // Complete both sides before closing the client. Otherwise the
    // client can send CONNECTION_CLOSE while the server still awaits
    // confirmation of the handshake. The peer never starts HTTP/3.
    let accept = async {
        let incoming = endpoint.accept().await.ok_or("no connection")?;
        TestResult::Ok(incoming.await?)
    };
    let (client, _) = client(&pki, &a, pins(&[&b]), limits, PeerCarrier::Http3)?;
    let (handle, connection) = timeout(PATIENCE, async {
        tokio::join!(client.connect(destination), accept)
    })
    .await?;
    let handle = handle?;
    let connection = connection?;
    assert_eq!(in_use(&client).await, PeerCarrier::Http3);
    drop(handle);
    client.shutdown().await?;
    let _ = timeout(PATIENCE, connection.closed()).await?;
    Ok(())
}

/// The production server keeps accepting after H3 construction without a
/// separate peer-SETTINGS gate. This preserves its established handshake
/// behavior for clients that complete QUIC before sending HTTP/3 control.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_http3_server_does_not_gate_on_peer_settings() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        handshake_timeout: Duration::from_millis(250),
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits, &[PeerCarrier::Http3]).await?;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(
        pki.identity(&a)
            .quinn_client_config(pki.ca.pem().as_bytes())?,
    );
    let connection = timeout(PATIENCE, endpoint.connect(server.udp, SERVER_NAME)?).await??;

    // This raw QUIC peer never creates an H3 connection and therefore sends
    // no SETTINGS. The production server must not close it at the handshake
    // deadline while request acceptance waits for H3 control progress.
    sleep(Duration::from_millis(500)).await;
    assert!(
        connection.close_reason().is_none(),
        "production server unexpectedly gated on peer SETTINGS"
    );

    connection.close(0_u32.into(), b"settings compatibility test done");
    endpoint.close(0_u32.into(), b"settings compatibility test done");
    server.stop().await?;
    Ok(())
}

/// HTTP/3 may send a stream of padding when it has room for one. A peer that
/// gives none for it is still heard.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_without_room_for_padding_is_heard() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for list in [
        &[PeerCarrier::Http3][..],
        &[PeerCarrier::Http3, PeerCarrier::Http2][..],
    ] {
        let mut quic = pki
            .identity(&b)
            .quinn_server_config(pki.ca.pem().as_bytes())?;
        let mut transport = quinn::TransportConfig::default();
        // For the control stream and the two of the header compression.
        transport.max_concurrent_uni_streams(3u8.into());
        quic.transport_config(Arc::new(transport));
        let endpoint = quinn::Endpoint::server(quic, "127.0.0.1:0".parse()?)?;
        let destination = fixture_peer(endpoint.local_addr()?);
        let (closing, close) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let connection = endpoint.accept().await.ok_or("no connection")?.await?;
            let quic = h3_quinn::Connection::new(connection);
            let mut http = h3::server::Connection::<_, Bytes>::new(quic).await?;
            close.await?;
            http.shutdown(0).await?;
            while http.accept().await?.is_some() {}
            TestResult::Ok(())
        });
        let (client, _) = client_of_list(&pki, &a, pins(&[&b]), limits.clone(), list)?;
        let handle = timeout(PATIENCE, client.connect(destination)).await??;
        let _ = closing.send(());
        let told = async {
            while handle.open(post("/echo")).await.is_ok() {
                sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(Duration::from_secs(3), told).await?;
        drop(handle);
        client.shutdown().await?;
        peer.abort();
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_move_between_transports_and_open_ones_stay_where_they_are() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        liveness_timeout: Duration::from_millis(1_500),
        keep_alive_interval: Duration::from_millis(500),
        preferred_carrier_retry: Duration::from_millis(200),
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let (wire, datagrams) = Wire::paired(server.tcp, server.udp).await?;
    datagrams.set_blocked(Direction::IngressToOwner, true);
    let list = [PeerCarrier::Http3, PeerCarrier::Http2];
    let (client, _) = client_of_list(&pki, &a, pins(&[&b]), limits, &list)?;
    let destination = fixture_peer(wire.address);

    // One-way loss before setup prevents the QUIC handshake from reaching the
    // owner; the approved TCP carrier completes setup without dispatching the
    // request on the failed candidate.
    let began = Instant::now();
    let mut first = timeout(PATIENCE, client.open(destination.clone(), post("/echo"))).await??;
    timeout(PATIENCE, first.recv_response()).await??;
    let took = began.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert_eq!(in_use(&client).await, PeerCarrier::Http2);

    // Trying it again holds nobody up.
    let until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < until {
        let call = exchange(&client, wire.address, "/echo", b"small");
        assert_eq!(timeout(Duration::from_millis(500), call).await??, b"small");
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(in_use(&client).await, PeerCarrier::Http2);

    // It comes back: new calls go there, and the open one is not cut.
    datagrams.set_blocked(Direction::IngressToOwner, false);
    timeout(PATIENCE, async {
        while in_use(&client).await != PeerCarrier::Http3 {
            // Checkout drives the probe. A new POST on that handle could
            // race its retirement. Keep sending on the admitted stream.
            drop(client.connect(destination.clone()).await?);
            echoes(&mut first, b"x").await?;
            sleep(Duration::from_millis(10)).await;
        }
        TestResult::Ok(())
    })
    .await??;
    let mut second = client.open(destination, post("/count")).await?;
    timeout(PATIENCE, second.recv_response()).await??;
    echoes(&mut second, b"over HTTP/3").await?;
    assert_eq!(server.counted.load(Ordering::SeqCst), 1);
    echoes(&mut first, b"still over HTTP/2").await?;
    // Longer than a drain may take after a key change.
    sleep(Duration::from_secs(1)).await;
    echoes(&mut first, b"still over HTTP/2").await?;

    // It goes away again. A call on it fails, once, and the next one is
    // carried by what is left.
    datagrams.set_blocked(Direction::IngressToOwner, true);
    datagrams.set_blocked(Direction::OwnerToIngress, true);
    let ended = timeout(PATIENCE, second.recv_chunk()).await?;
    assert!(ended.is_err(), "{ended:?}");
    // The draining HTTP/2 stream owns one link. Retaining the failed
    // HTTP/3 stream still holds the other one. A pending call must resume
    // when the caller drops that last handle, without acquiring a third.
    let budget = client
        .admission_directory()
        .budget_for(wire.address.to_string())?;
    let before = budget.usage().peer.connections;
    assert_eq!((before.used, before.maximum), (2, 2));
    let call = exchange(&client, wire.address, "/echo", b"next");
    tokio::pin!(call);
    let resumed = timeout(Duration::from_secs(2), async {
        tokio::select! {
            result = &mut call => panic!("reused a held connection slot: {result:?}"),
            () = async {
                while budget.usage().peer.connections.limit_hits == before.limit_hits {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        drop(second);
        call.await
    })
    .await??;
    assert_eq!(resumed, b"next");
    assert_eq!(budget.usage().peer.connections.high_water, 2);
    assert_eq!(in_use(&client).await, PeerCarrier::Http2);
    echoes(&mut first, b"still over HTTP/2").await?;
    client.shutdown().await?;
    server.stop().await?;
    let stats = datagrams.stop();
    assert!(stats.ingress_to_owner.blocked_packets > 0);
    assert!(stats.owner_to_ingress.blocked_packets > 0);
    assert!(stats.ingress_to_owner.forwarded_packets > 0);
    assert!(stats.owner_to_ingress.forwarded_packets > 0);
    assert_eq!(stats.buffered_packets_after_cleanup, 0);
    assert_eq!(stats.buffered_bytes_after_cleanup, 0);
    assert_eq!(stats.active_workers_after_cleanup, 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_after_dispatch_is_not_replayed_on_another_carrier() -> TestResult {
    let pki = Pki::new();
    let (a, b, c) = (
        pki.relay("relay-a"),
        pki.relay("relay-b"),
        pki.relay("relay-c"),
    );
    let limits = PeerTransportLimits {
        stream_timeout: Duration::from_secs(2),
        liveness_timeout: Duration::from_millis(1_500),
        keep_alive_interval: Duration::from_millis(500),
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let healthy = Server::start(&pki, &c, pins(&[&a]), limits.clone(), &TCP).await?;
    let (wire, datagrams) = Wire::paired(server.tcp, server.udp).await?;
    let carriers = [PeerCarrier::Http3, PeerCarrier::Http2];
    let approved = pins(&[&b, &c]);
    let (client, identity) = client_of_list(&pki, &a, approved.clone(), limits.clone(), &carriers)?;
    let destination = fixture_peer(wire.address);

    // Block request traffic only after the server has counted the mutation.
    // Its response head still gets through the unblocked reverse direction.
    let mut request_partition = timeout(
        PATIENCE,
        client.open(destination.clone(), post("/count-held")),
    )
    .await??;
    timeout(PATIENCE, server.held.notified()).await?;
    assert_eq!(in_use(&client).await, PeerCarrier::Http3);
    assert_eq!(server.counted.load(Ordering::SeqCst), 1);

    datagrams.set_blocked(Direction::IngressToOwner, true);
    let probe = Bytes::from_static(b"request queued during the partition");
    request_partition.send_chunk(probe.clone()).await?;
    // Don't rely on an incidental ACK racing the reverse-path response.
    timeout(PATIENCE, async {
        while datagrams.path.blocked_packets(Direction::IngressToOwner) == 0 {
            sleep(Duration::from_millis(2)).await;
        }
    })
    .await?;
    server.release.send_replace(true);
    assert_eq!(
        timeout(PATIENCE, request_partition.recv_response())
            .await??
            .status(),
        StatusCode::OK,
        "the reverse path must carry a response while requests are blocked"
    );
    datagrams.set_blocked(Direction::IngressToOwner, false);
    request_partition.finish().await?;
    let mut echoed = Vec::new();
    while let Some(part) = timeout(PATIENCE, request_partition.recv_chunk()).await?? {
        echoed.extend_from_slice(part.as_bytes());
        assert!(echoed.len() <= probe.len());
    }
    assert_eq!(echoed, probe);
    assert_eq!(server.counted.load(Ordering::SeqCst), 1);

    server.release.send_replace(false);
    // Count a second mutation, then lose only its reply. HTTP/2 remains an
    // approved and reachable alternative, but this dispatched request must
    // not move there or run twice.
    let mut dispatched = timeout(PATIENCE, client.open(destination, post("/count-held"))).await??;
    timeout(PATIENCE, server.held.notified()).await?;
    assert_eq!(server.counted.load(Ordering::SeqCst), 2);
    datagrams.set_blocked(Direction::OwnerToIngress, true);
    server.release.send_replace(true);
    let outcome = timeout(PATIENCE, dispatched.recv_response()).await?;
    assert!(
        matches!(
            &outcome,
            Err(PeerTransportError::H3(_)
                | PeerTransportError::Quic(_)
                | PeerTransportError::Timeout
                | PeerTransportError::Silent)
        ),
        "a post-dispatch loss must remain an unknown outcome: {outcome:?}"
    );
    assert_eq!(server.counted.load(Ordering::SeqCst), 2);

    let healthy_client = client.clone().with_carriers(
        &[PeerCarrier::Http3],
        identity.tcp_client_config(pki.ca.pem().as_bytes())?,
    )?;
    assert_eq!(
        timeout(
            PATIENCE,
            exchange(&healthy_client, healthy.udp, "/echo", b"healthy peer")
        )
        .await??,
        b"healthy peer"
    );

    datagrams.set_blocked(Direction::OwnerToIngress, false);
    let recovered_at = Instant::now();
    assert_eq!(
        timeout(
            PATIENCE,
            exchange(&client, wire.address, "/echo", b"recovered")
        )
        .await??,
        b"recovered"
    );
    let recovery_time = recovered_at.elapsed();
    let active_connections = server.stats.snapshot().connections.len();
    assert!(
        active_connections > 0,
        "healed peer has no active connection"
    );
    assert_eq!(server.counted.load(Ordering::SeqCst), 2);

    // A retired relay identity is refused after the client drops its old pin.
    let replacement = pki.relay("relay-b");
    let replacement_addresses = [server.udp, server.tcp];
    server.stop().await?;
    approved.replace([replacement.pin, c.pin])?;
    // Quinn's endpoint driver may still own the UDP socket after the
    // serving task exits. Reuse the exact pair, with no fallback port.
    let replacement_server = timeout(PATIENCE, async {
        loop {
            match Server::start_on(
                replacement_addresses,
                &pki,
                &replacement,
                pins(&[&a]),
                limits.clone(),
                &TCP,
            )
            .await
            {
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::AddrInUse) =>
                {
                    sleep(Duration::from_millis(10)).await;
                }
                other => return other,
            }
        }
    })
    .await??;
    let (recovered_client, _) = client_of_list(&pki, &a, approved.clone(), limits, &carriers)?;
    let replacement_recovery = Instant::now();
    assert_eq!(
        timeout(
            PATIENCE,
            exchange(&recovered_client, wire.address, "/echo", b"new identity")
        )
        .await??,
        b"new identity"
    );
    println!(
        "MESH_IDENTITY_RECOVERY recovery_ms={:.2} active_connections={}",
        replacement_recovery.elapsed().as_secs_f64() * 1e3,
        replacement_server.stats.snapshot().connections.len(),
    );

    let retired_server =
        Server::start(&pki, &b, pins(&[&a]), PeerTransportLimits::default(), &TCP).await?;
    let (retired_client, _) = client_of_list(
        &pki,
        &a,
        approved.clone(),
        PeerTransportLimits::default(),
        &[PeerCarrier::Http2],
    )?;
    let retired = timeout(
        PATIENCE,
        exchange(&retired_client, retired_server.tcp, "/count", b"retired"),
    )
    .await?;
    assert!(
        matches!(&retired, Err(PeerTransportError::Authentication(_))),
        "retired identity was accepted: {retired:?}"
    );
    assert_eq!(retired_server.counted.load(Ordering::SeqCst), 0);

    healthy_client.shutdown().await?;
    client.shutdown().await?;
    recovered_client.shutdown().await?;
    retired_client.shutdown().await?;
    retired_server.stop().await?;
    replacement_server.stop().await?;
    healthy.stop().await?;

    let stats = datagrams.stop();
    println!(
        "MESH_ASYMMETRIC_RECOVERY recovery_ms={:.2} active_connections={} ingress_to_owner_forwarded={} ingress_to_owner_dropped={} owner_to_ingress_forwarded={} owner_to_ingress_dropped={} buffered_after_cleanup={} active_workers_after_cleanup={}",
        recovery_time.as_secs_f64() * 1e3,
        active_connections,
        stats.ingress_to_owner.forwarded_packets,
        stats.ingress_to_owner.dropped_packets,
        stats.owner_to_ingress.forwarded_packets,
        stats.owner_to_ingress.dropped_packets,
        stats.buffered_packets_after_cleanup,
        stats.active_workers_after_cleanup,
    );
    assert!(stats.ingress_to_owner.blocked_packets > 0);
    assert!(stats.owner_to_ingress.blocked_packets > 0);
    assert!(stats.ingress_to_owner.forwarded_packets > 0);
    assert!(stats.owner_to_ingress.forwarded_packets > 0);
    assert_eq!(stats.buffered_packets_after_cleanup, 0);
    assert_eq!(stats.buffered_bytes_after_cleanup, 0);
    assert_eq!(stats.active_workers_after_cleanup, 0);

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asymmetric_tcp_directions_hold_independently_and_heal() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let wire = Wire::before(server.tcp).await?;
    let (client, _) = client(&pki, &a, pins(&[&b]), limits, PeerCarrier::Http2)?;
    let destination = fixture_peer(wire.address);

    // A request already admitted by B completes over B-to-A while new A-to-B
    // bytes are held in the TCP fixture.
    let mut in_flight = timeout(
        PATIENCE,
        client.open(destination.clone(), post("/count-held")),
    )
    .await??;
    timeout(PATIENCE, server.held.notified()).await?;
    assert_eq!(server.counted.load(Ordering::SeqCst), 1);
    wire.requests_cut.store(true, Ordering::Release);
    server.release.send_replace(true);
    assert_eq!(
        timeout(PATIENCE, in_flight.recv_response())
            .await??
            .status(),
        StatusCode::OK
    );

    // A new request cannot reach the handler while A-to-B is held. Healing
    // that direction forwards the buffered stream exactly once.
    server.release.send_replace(false);
    let mut held_request =
        timeout(PATIENCE, client.open(destination.clone(), post("/count"))).await??;
    held_request.finish().await?;
    timeout(PATIENCE, async {
        while wire.stats().request_buffered_bytes == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    assert_eq!(server.counted.load(Ordering::SeqCst), 1);
    wire.requests_cut.store(false, Ordering::Release);
    // The original request FIN must also cross the held direction. Do
    // not wait for its echo's EOF until forwarding has resumed.
    in_flight.finish().await?;
    assert!(timeout(PATIENCE, in_flight.recv_chunk()).await??.is_none());
    assert_eq!(
        timeout(PATIENCE, held_request.recv_response())
            .await??
            .status(),
        StatusCode::OK
    );
    assert!(
        timeout(PATIENCE, held_request.recv_chunk())
            .await??
            .is_none()
    );
    assert_eq!(server.counted.load(Ordering::SeqCst), 2);

    // Reverse the partition after another counted mutation. B-to-A bytes stay
    // buffered until healing, then the original response completes.
    server.release.send_replace(false);
    let mut held_reply = timeout(PATIENCE, client.open(destination, post("/count-held"))).await??;
    timeout(PATIENCE, server.held.notified()).await?;
    assert_eq!(server.counted.load(Ordering::SeqCst), 3);
    held_reply.finish().await?;
    wire.replies_cut.store(true, Ordering::Release);
    server.release.send_replace(true);
    timeout(PATIENCE, async {
        while wire.stats().reply_buffered_bytes == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    let held_stats = wire.stats();
    assert!(held_stats.reply_blocked_bytes > 0);
    assert!(held_stats.reply_buffered_bytes > 0);
    wire.replies_cut.store(false, Ordering::Release);
    assert_eq!(
        timeout(PATIENCE, held_reply.recv_response())
            .await??
            .status(),
        StatusCode::OK
    );
    assert!(timeout(PATIENCE, held_reply.recv_chunk()).await??.is_none());
    assert_eq!(server.counted.load(Ordering::SeqCst), 3);

    // Check the healed exchange while both endpoints are still live.
    // Closing them can race with forwarding final connection-control bytes.
    let healed = wire.stats();
    assert!(healed.request_forwarded_bytes > 0);
    assert!(healed.request_blocked_bytes > 0);
    assert!(healed.reply_forwarded_bytes > 0);
    assert!(healed.reply_blocked_bytes > 0);
    assert_eq!(healed.request_dropped_bytes, 0);
    assert_eq!(healed.reply_dropped_bytes, 0);
    assert_eq!(healed.request_buffered_bytes, 0);
    assert_eq!(healed.reply_buffered_bytes, 0);

    client.shutdown().await?;
    server.stop().await?;
    timeout(Duration::from_secs(1), async {
        while wire.stats().active_workers != 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    let stats = wire.stats();
    println!(
        "MESH_ASYMMETRIC_TCP request_forwarded_bytes={} request_blocked_bytes={} request_dropped_bytes={} reply_forwarded_bytes={} reply_blocked_bytes={} reply_dropped_bytes={} shutdown_request_dropped_bytes={} shutdown_reply_dropped_bytes={} buffered_after_cleanup={} active_workers_after_cleanup={}",
        healed.request_forwarded_bytes,
        healed.request_blocked_bytes,
        healed.request_dropped_bytes,
        healed.reply_forwarded_bytes,
        healed.reply_blocked_bytes,
        healed.reply_dropped_bytes,
        stats.request_dropped_bytes - healed.request_dropped_bytes,
        stats.reply_dropped_bytes - healed.reply_dropped_bytes,
        stats.request_buffered_bytes + stats.reply_buffered_bytes,
        stats.active_workers,
    );
    assert_eq!(stats.request_buffered_bytes, 0);
    assert_eq!(stats.reply_buffered_bytes, 0);
    assert_eq!(stats.active_workers, 0);
    Ok(())
}

/// A preferred replacement retires retained handles while admitted streams drain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_preferred_replacement_drains_admitted_streams_and_refuses_fresh_opens() -> TestResult {
    use mesh_transport::admission::AdmissionResource;
    use tunnel_transport::{PeerOpenProgress, PeerTransportOpenStage};

    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    for (most, returns) in [(1, false), (2, false), (3, true), (16, true)] {
        let limits = PeerTransportLimits {
            preferred_carrier_retry: Duration::from_millis(50),
            max_connections: most,
            ..PeerTransportLimits::default()
        };
        let roomy = PeerTransportLimits::default();
        let server = Server::start(&pki, &b, pins(&[&a]), roomy, &TCP).await?;
        let wire = Wire::before(server.tcp).await?;
        let list = [PeerCarrier::Http3, PeerCarrier::Http2];
        let (client, _) = client_of_list(&pki, &a, pins(&[&b]), limits, &list)?;
        let destination = fixture_peer(wire.address);
        let held = client.connect(destination.clone()).await?;
        let ports = (wire.address, server.udp, server.tcp);
        assert_eq!(held.carrier(), PeerCarrier::Http2, "{most}: {ports:?}");

        let mut admitted = held.open(post("/echo")).await?;
        timeout(PATIENCE, admitted.recv_response()).await??;

        // In the largest pool a second open wins its local permit before
        // replacement but has to wait for shared stream capacity.
        let budget = client
            .admission_directory()
            .budget_for(wire.address.to_string())?;
        let waiting = held.open(post("/count"));
        tokio::pin!(waiting);
        let occupied = if most == 16 {
            let active = budget.usage().peer.active_streams;
            assert_eq!(active.used, 1);
            let reservation = budget.try_reserve(
                AdmissionResource::ActiveStreams,
                active.maximum - active.used,
            )?;
            assert!(futures_util::poll!(&mut waiting).is_pending());
            assert_eq!(
                budget.usage().peer.active_streams.limit_hits,
                active.limit_hits + 1
            );
            Some(reservation)
        } else {
            None
        };
        let _datagrams = Datagrams::on(wire.address, server.udp).await?;
        let until = Instant::now() + Duration::from_secs(if returns { 5 } else { 1 });
        while in_use(&client).await != PeerCarrier::Http3 && Instant::now() < until {
            if returns {
                drop(client.connect(destination.clone()).await?);
                echoes(&mut admitted, b"x").await?;
            } else {
                assert_eq!(exchange(&client, wire.address, "/echo", b"x").await?, b"x");
            }
            sleep(Duration::from_millis(5)).await;
        }
        let used = in_use(&client).await;
        assert_eq!(used == PeerCarrier::Http3, returns, "{most}: {used}");

        if returns {
            let progress = PeerOpenProgress::new();
            assert!(matches!(
                held.open_with_progress(post("/count"), &progress).await,
                Err(PeerTransportError::GoAway)
            ));
            assert_eq!(
                progress.stage(),
                PeerTransportOpenStage::StreamPermitCheckout
            );
            assert_eq!(server.counted.load(Ordering::SeqCst), 0);
            if let Some(occupied) = occupied {
                // Pool retirement cannot reclaim an admitted open. Only
                // shared credit lets that exact POST reach the old link.
                assert!(futures_util::poll!(&mut waiting).is_pending());
                drop(occupied);
                let mut draining = timeout(PATIENCE, waiting).await??;
                timeout(PATIENCE, draining.recv_response()).await??;
                echoes(&mut draining, b"draining").await?;
                assert_eq!(server.counted.load(Ordering::SeqCst), 1);
            }
            assert_eq!(
                exchange(&client, wire.address, "/count", b"fresh").await?,
                b"fresh"
            );
            assert_eq!(
                server.counted.load(Ordering::SeqCst),
                if most == 16 { 2 } else { 1 }
            );
        }
        echoes(&mut admitted, b"still over HTTP/2").await?;
        if returns {
            assert_eq!(server.stats.snapshot().connections.len(), 2, "{most}");
            if most == 3 {
                // Retiring this relay's key ends both.
                assert_eq!(client.retire_local_generations_before(u64::MAX).await, 2);
                let ended = timeout(PATIENCE, admitted.recv_chunk()).await?;
                assert!(ended.is_err(), "{ended:?}");
                server.stop().await?;
                continue;
            }
            // Nothing else holds the old one, so it closes with its last call.
            drop(admitted);
            timeout(PATIENCE, async {
                while server.stats.snapshot().connections.len() > 1 {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await?;
        }
        server.stop().await?;
    }
    Ok(())
}

/// Trying a better transport never takes the last free connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_try_leaves_room_for_whoever_dials() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        preferred_carrier_retry: Duration::from_millis(1),
        max_connections: 3,
        ..PeerTransportLimits::default()
    };
    let roomy = PeerTransportLimits::default();
    let first = Server::start(&pki, &b, pins(&[&a]), roomy.clone(), &TCP).await?;
    let second = Server::start(&pki, &b, pins(&[&a]), roomy, &TCP).await?;
    // Nothing answers over UDP there, so each try takes seconds.
    let _silent = UdpSocket::bind(first.tcp).await?;
    let list = [PeerCarrier::Http3, PeerCarrier::Http2];
    let (client, _) = client_of_list(&pki, &a, pins(&[&b]), limits, &list)?;
    assert_eq!(exchange(&client, first.tcp, "/echo", b"x").await?, b"x");
    sleep(Duration::from_millis(5)).await;
    for _ in 0..10 {
        assert_eq!(exchange(&client, first.tcp, "/echo", b"x").await?, b"x");
        sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(client.pool_stats().await.available_connection_permits, 1);
    let other = exchange(&client, second.udp, "/echo", b"x");
    assert_eq!(timeout(Duration::from_secs(1), other).await??, b"x");
    first.stop().await?;
    second.stop().await
}

/// One of a group of relays that call each other all the time.
struct Member {
    server: Server,
    client: PeerClient,
    stop: CancellationToken,
    /// The latest stable generation that answered on each route.
    answered: Arc<[AtomicUsize]>,
    /// How many calls succeeded.
    calls: JoinHandle<TestResult<usize>>,
}

/// Every relay's address, and how often it started or stopped: it is away
/// while that is odd.
type Group = Arc<Vec<(SocketAddr, AtomicUsize)>>;

impl Member {
    async fn start(
        index: usize,
        group: &Group,
        pki: &Pki,
        leaves: &[Leaf],
        carriers: &[PeerCarrier],
        accepts: &[PeerCarrier],
    ) -> TestResult<Self> {
        let limits = PeerTransportLimits {
            preferred_carrier_retry: Duration::from_millis(100),
            ..PeerTransportLimits::default()
        };
        let approved = || pins(&leaves.iter().collect::<Vec<_>>());
        let leaf = &leaves[index];
        let address = group[index].0;
        // The one before lets go of its sockets a moment after it ended.
        let sockets = timeout(PATIENCE, async {
            loop {
                if let Ok(udp) = UdpSocket::bind(address).await
                    && let Ok(tcp) = TcpListener::bind(address).await
                {
                    break (udp, tcp);
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        let server = Server::start_with(sockets, pki, leaf, approved(), limits.clone(), accepts)?;
        group[index].1.fetch_add(1, Ordering::SeqCst);
        let (client, _) = client_of_list(pki, leaf, approved(), limits, carriers)?;
        let stop = CancellationToken::new();
        let answered: Arc<[AtomicUsize]> = group.iter().map(|_| AtomicUsize::new(0)).collect();
        let calls = tokio::spawn(Self::call_the_others(
            answered.clone(),
            index,
            group.clone(),
            client.clone(),
            stop.clone(),
        ));
        Ok(Self {
            server,
            client,
            stop,
            answered,
            calls,
        })
    }

    async fn call_the_others(
        answered: Arc<[AtomicUsize]>,
        index: usize,
        group: Group,
        client: PeerClient,
        stop: CancellationToken,
    ) -> TestResult<usize> {
        let mut succeeded = 0;
        while !stop.is_cancelled() {
            for (other, (address, changes)) in group.iter().enumerate() {
                let before = changes.load(Ordering::SeqCst);
                if other == index || before % 2 == 1 {
                    continue;
                }
                let call = async {
                    let destination = fixture_peer(*address);
                    let link = client.connect(destination.clone()).await?;
                    let deadline = Instant::now() + client.limits().stream_timeout;
                    let stream = match link.open_if_current(post("/echo"), deadline, None).await? {
                        Some(stream) => stream,
                        None => {
                            // The pool preferred a new carrier between
                            // checkout and admission. Nothing was sent.
                            // Require a fresh call on a different link,
                            // still within the original deadline.
                            let fresh = client.connect(destination).await?;
                            assert_ne!(link.incarnation(), fresh.incarnation());
                            fresh.open_until(post("/echo"), deadline).await?
                        }
                    };
                    exchange_on(stream, b"call").await
                };
                let answer = timeout(PATIENCE, call).await?;
                let stayed = changes.load(Ordering::SeqCst) == before;
                match answer {
                    Ok(answer) => {
                        assert_eq!(answer, b"call");
                        if stayed {
                            answered[other].store(before, Ordering::SeqCst);
                        }
                        succeeded += 1;
                    }
                    Err(error) if stayed => {
                        return Err(format!("relay {index} to relay {other}: {error}").into());
                    }
                    Err(_) => {}
                }
            }
            sleep(Duration::from_millis(1)).await;
        }
        Ok(succeeded)
    }

    // Require replies to and from every current member, including the
    // original three. A full pool alone says nothing about delivered calls.
    async fn converged(members: &mut [Self], group: &Group, preferred: PeerCarrier) -> TestResult {
        for (index, member) in members.iter_mut().enumerate() {
            let moved = async {
                loop {
                    let stats = member.client.pool_stats().await;
                    let mut used = stats.pooled_connections.iter();
                    if used.len() == group.len() - 1
                        && used.all(|used| used.carrier == preferred)
                        && group.iter().enumerate().all(|(peer, (_, generation))| {
                            peer == index
                                || member.answered[peer].load(Ordering::SeqCst)
                                    == generation.load(Ordering::SeqCst)
                        })
                    {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::select! {
                biased;
                result = &mut member.calls => {
                    result??;
                    return Err(format!("relay {index} caller stopped early").into());
                }
                result = timeout(PATIENCE, moved) => {
                    assert!(result.is_ok(), "relay {index} never got to {preferred:?}");
                }
            }
        }
        Ok(())
    }

    async fn stop(self, changes: &AtomicUsize) -> TestResult<usize> {
        self.stop.cancel();
        let succeeded = self.calls.await??;
        self.client.shutdown().await?;
        changes.fetch_add(1, Ordering::SeqCst);
        self.server.planned.cancel();
        timeout(PATIENCE, self.server.task).await???;
        Ok(succeeded)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_changes_its_transport_one_relay_at_a_time() -> TestResult {
    use PeerCarrier::{Http1Plain, Http2, Http3};
    let pki = Pki::new();
    let leaves: Vec<Leaf> = (0..3).map(|n| pki.relay(&format!("relay-{n}"))).collect();
    let mut addresses = Vec::new();
    for _ in &leaves {
        let (udp, _tcp) = at_one_port().await?;
        addresses.push((udp.local_addr()?, AtomicUsize::new(1)));
    }
    let group: Group = Arc::new(addresses);
    let mut members = Vec::new();
    for index in 0..leaves.len() {
        members.push(Member::start(index, &group, &pki, &leaves, &[Http3], &[Http3]).await?);
    }
    Member::converged(&mut members, &group, Http3).await?;
    let both = [Http2, Http3];
    let steps: [(&[PeerCarrier], &[PeerCarrier]); 5] = [
        // First every relay accepts the new one, then each uses it.
        (&[Http3], &both),
        (&[Http2], &both),
        // With a list, the order of the changes does not matter.
        (&[Http2, Http3], &both),
        (&[Http1Plain, Http2], &[Http1Plain, Http2]),
        (&[Http1Plain], &[Http1Plain]),
    ];
    for (carriers, accepts) in steps {
        for index in 0..leaves.len() {
            let old = members.remove(index);
            let succeeded = old.stop(&group[index].1).await?;
            assert!(succeeded > 0, "{carriers:?}: relay {index} never called");
            let new = Member::start(index, &group, &pki, &leaves, carriers, accepts).await?;
            members.insert(index, new);
            sleep(Duration::from_millis(100)).await;
        }
        // Those that changed before the others got there move on by themselves.
        Member::converged(&mut members, &group, carriers[0]).await?;
    }
    for (member, (_, changes)) in members.into_iter().zip(group.iter()) {
        member.stop(changes).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relays_with_different_chunk_sizes_understand_each_other() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let small = PeerTransportLimits {
        max_chunk_bytes: 8 * 1024,
        ..PeerTransportLimits::default()
    };
    let body: Vec<u8> = (0..200 * 1024).map(|index| (index % 251) as u8).collect();
    for (ours, theirs) in [
        (PeerTransportLimits::default(), small.clone()),
        (small, PeerTransportLimits::default()),
    ] {
        for carrier in PeerCarrier::ALL {
            let server =
                Server::start(&pki, &b, pins(&[&a]), theirs.clone(), &PeerCarrier::ALL).await?;
            let (client, _) = client(&pki, &a, pins(&[&b]), ours.clone(), carrier)?;
            let answer = exchange(&client, server.address(carrier), "/echo", &body);
            let answer = timeout(PATIENCE, answer).await?;
            assert!(
                matches!(&answer, Ok(answer) if *answer == body),
                "{carrier}: {:?}",
                answer.map(|answer| answer.len())
            );
            server.stop().await?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_never_starts_http_is_given_one_deadline() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let identity = pki.identity(&a);
    let mut tls = identity.tcp_client_config(pki.ca.pem().as_bytes())?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let limits = PeerTransportLimits {
        handshake_timeout: Duration::from_secs(2),
        ..PeerTransportLimits::default()
    };
    for ending in ["deadline", "planned", "emergency"] {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let began = Instant::now();
        let stream = TcpStream::connect(server.tcp).await?;
        // Most of the time goes by before TLS. The rest is all that is left.
        sleep(Duration::from_millis(1_500)).await;
        let mut stream = tls.connect(SERVER_NAME.try_into()?, stream).await?;
        sleep(Duration::from_millis(100)).await;
        match ending {
            "planned" => server.planned.cancel(),
            "emergency" => server.emergency.cancel(),
            _ => {}
        }
        // The server says first what it allows, then nothing more.
        let mut rest = Vec::new();
        let _ = timeout(PATIENCE, stream.read_to_end(&mut rest)).await?;
        let took = began.elapsed();
        if ending == "deadline" {
            assert!(took >= Duration::from_millis(1_900), "{took:?}");
            assert!(took < Duration::from_millis(2_900), "{took:?}");
        } else {
            assert!(took < Duration::from_millis(1_900), "{ending}: {took:?}");
        }
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_goes_silent_is_noticed() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        liveness_timeout: Duration::from_millis(1_500),
        keep_alive_interval: Duration::from_millis(500),
        ..PeerTransportLimits::default()
    };
    for carrier in TCP {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let wire = Wire::before(server.tcp).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let destination = fixture_peer(wire.address);
        let mut stream = client.open(destination, post("/echo")).await?;
        timeout(PATIENCE, stream.recv_response()).await??;
        // Quiet for two liveness timeouts, but still there.
        sleep(Duration::from_secs(3)).await;
        stream.send_chunk(Bytes::from_static(b"here")).await?;
        let answer = timeout(PATIENCE, stream.recv_chunk()).await??;
        assert_eq!(answer.expect("answer").as_bytes(), b"here", "{carrier}");

        wire.cut.store(true, Ordering::Release);
        let began = Instant::now();
        let ended = timeout(PATIENCE, stream.recv_chunk()).await?;
        assert!(ended.is_err(), "{carrier}");
        let took = began.elapsed();
        assert!(took >= Duration::from_secs(1), "{carrier}: {took:?}");
        // The limit itself, not the limit and one more keep-alive interval.
        assert!(took < Duration::from_millis(1_900), "{carrier}: {took:?}");
        // The accepting side let go as well.
        timeout(Duration::from_secs(4), async {
            while server
                .stats
                .snapshot()
                .connections
                .iter()
                .any(|connection| connection.active_streams > 0)
            {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        server.stop().await?;
    }
    Ok(())
}

/// M7-C240: over TCP as over HTTP/3, a call to a peer that stopped answering
/// costs about a second and the connection ends after about four, although the
/// kernel would go on acknowledging for a peer that hangs. A quiet one, and one
/// that is held up for less, keep theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_peer_costs_a_call_a_second_over_tcp_too() -> TestResult {
    async fn over(carrier: PeerCarrier) -> TestResult {
        let pki = Pki::new();
        let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
        let c = pki.relay("relay-c");
        let limits = PeerTransportLimits::default().noticing_silence(PeerSilence::default());
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let wire = Wire::before(server.tcp).await?;
        let healthy = Server::start(&pki, &c, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b, &c]), limits, carrier)?;
        let healthy_to = fixture_peer(healthy.tcp);
        let mut healthy_stream = client.open(healthy_to, post("/echo")).await?;
        timeout(PATIENCE, healthy_stream.recv_response()).await??;
        echoes(&mut healthy_stream, b"before loss").await?;
        let to = fixture_peer(wire.address);

        // The answer takes longer than silence may last.
        let mut slow = client.open(to.clone(), post("/hold")).await?;
        server.held.notified().await;
        let waited = timeout(Duration::from_secs(5), slow.recv_response()).await;
        assert!(waited.is_err(), "{carrier}: {waited:?}");

        // Hold replies for two seconds while requests still reach the peer.
        // The original request continues when the reply path returns.
        wire.replies_cut.store(true, Ordering::Release);
        sleep(Duration::from_secs(2)).await;
        wire.replies_cut.store(false, Ordering::Release);
        sleep(Duration::from_millis(600)).await;
        server.release.send_replace(true);
        slow.finish().await?;
        timeout(PATIENCE, slow.recv_response()).await??;

        // A started request remains active when the path goes away. Its
        // handler count must stay at one after the client reconnects.
        let mut admitted = client.open(to.clone(), post("/count")).await?;
        timeout(PATIENCE, admitted.recv_response()).await??;
        assert_eq!(server.counted.load(Ordering::Acquire), 1, "{carrier}");

        wire.cut.store(true, Ordering::Release);
        let began = Instant::now();
        let mut lost = client.open(to.clone(), post("/echo")).await?;
        let error = timeout(PATIENCE, lost.recv_response()).await?;
        let took = began.elapsed();
        assert!(
            matches!(error, Err(PeerTransportError::Silent)),
            "{carrier}: {error:?}"
        );
        assert!(took >= Duration::from_secs(1), "{carrier}: {took:?}");
        assert!(took < Duration::from_millis(2_500), "{carrier}: {took:?}");
        echoes(&mut healthy_stream, b"during loss").await?;
        while !client
            .pool_stats()
            .await
            .pooled_connections
            .iter()
            .any(|connection| connection.closed)
        {
            assert!(began.elapsed() < Duration::from_secs(7), "{carrier}");
            sleep(Duration::from_millis(50)).await;
        }
        eprintln!(
            "{carrier}: silence noticed after {took:?}, closed by {:?}",
            began.elapsed()
        );
        let close_budget = Duration::from_secs(7).saturating_sub(began.elapsed());
        assert!(
            timeout(close_budget, admitted.recv_chunk()).await?.is_err(),
            "{carrier}: an active request on the closed peer must fail"
        );
        drop((lost, admitted));
        wire.cut.store(false, Ordering::Release);
        assert_eq!(
            timeout(
                PATIENCE,
                exchange(&client, wire.address, "/echo", b"reconnected")
            )
            .await??,
            b"reconnected",
            "{carrier}"
        );
        assert_eq!(server.counted.load(Ordering::Acquire), 1, "{carrier}");
        echoes(&mut healthy_stream, b"after closure").await?;
        healthy_stream.finish().await?;
        healthy.stop().await?;
        server.stop().await
    }
    let (a, b, c, d) = tokio::join!(over(TCP[0]), over(TCP[1]), over(TCP[2]), over(TCP[3]));
    a.and(b).and(c).and(d)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_key_is_used_for_new_requests_while_old_ones_finish() -> TestResult {
    let pki = Pki::new();
    let (a, next, b) = (
        pki.relay("relay-a"),
        pki.relay("relay-a"),
        pki.relay("relay-b"),
    );
    let limits = PeerTransportLimits::default();
    for carrier in TCP {
        let server = Server::start(&pki, &b, pins(&[&a, &next]), limits.clone(), &TCP).await?;
        let (client, identity) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let destination = fixture_peer(server.tcp);
        let mut old = client.open(destination.clone(), post("/echo")).await?;
        timeout(PATIENCE, old.recv_response()).await??;
        let generation = identity.install(StagedPeerIdentity::from_pem(
            next.chain.as_bytes(),
            next.key.as_bytes(),
            pki.ca.pem().as_bytes(),
        )?)?;
        assert_eq!(
            exchange(&client, server.tcp, "/echo", b"new").await?,
            b"new"
        );
        assert_eq!(client.draining_connection_count(), 1, "{carrier}");
        old.send_chunk(Bytes::from_static(b"old")).await?;
        let answer = timeout(PATIENCE, old.recv_chunk()).await??;
        assert_eq!(answer.expect("answer").as_bytes(), b"old", "{carrier}");
        assert_eq!(client.retire_local_generations_before(generation).await, 1);
        let ended = timeout(PATIENCE, old.recv_chunk()).await?;
        assert!(
            matches!(ended, Err(PeerTransportError::LocalIdentityRetired)),
            "{carrier}: {ended:?}"
        );
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unused_connection_is_closed() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        idle_timeout: Duration::from_millis(400),
        congestion: PeerCongestion::Bbr,
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    for carrier in PeerCarrier::ALL {
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        exchange(&client, server.address(carrier), "/echo", b"x").await?;
        assert!(!client.pool_stats().await.pooled_connections[0].closed);
        timeout(Duration::from_secs(2), async {
            while !client.pool_stats().await.pooled_connections[0].closed {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        // And replaced when it is needed again.
        exchange(&client, server.address(carrier), "/echo", b"x").await?;
    }
    server.stop().await
}

#[test]
fn carriers_are_named_in_configuration() {
    for carrier in PeerCarrier::ALL {
        assert_eq!(carrier.as_str().parse(), Ok(carrier));
    }
    assert!("h2c".parse::<PeerCarrier>().is_err());
    assert_eq!(PeerCarrier::default(), PeerCarrier::Http3);
}

/// Early data reaches a peer before the handshake that then fails, and can be
/// sent to it twice. A relay lets some calls go to another exit because the way
/// to the first one failed (`docs/exit-groups-lost-relay.md`). That is safe only
/// while no link between relays can carry early data.
#[tokio::test]
async fn no_link_between_relays_can_carry_early_data() -> TestResult {
    let pki = Pki::new();
    let ca = pki.ca.pem();
    let [server, client] = ["relay-a", "relay-b"].map(|node| pki.identity(&pki.relay(node)));
    let accepts = server.tcp_server_config(ca.as_bytes())?;
    assert_eq!(
        (accepts.max_early_data_size, accepts.send_tls13_tickets),
        (0, 0)
    );
    assert!(!client.tcp_client_config(ca.as_bytes())?.enable_early_data);

    // And over QUIC, with the configurations as a relay makes them.
    let limits = PeerTransportLimits::default();
    let mut accepts = server.quinn_server_config(ca.as_bytes())?;
    limits.apply_to_server_config(&mut accepts)?;
    let mut dials = client.quinn_client_config(ca.as_bytes())?;
    limits.apply_to_client_config(&mut dials)?;
    let (udp, _tcp) = at_one_port().await?;
    let address = udp.local_addr()?;
    let listener = quic_endpoint(accepts, udp)?;
    let accepting = tokio::spawn(async move {
        while let Some(incoming) = listener.accept().await {
            let connection = incoming.await.expect("a connection");
            let mut stream = connection.open_uni().await.expect("a stream");
            // After the handshake, where a ticket would come.
            stream.write_all(b"hello").await.expect("a greeting");
            stream.finish().expect("the end");
            connection.closed().await;
        }
    });
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    for _ in 0..3 {
        let connecting = endpoint.connect_with(dials.clone(), address, SERVER_NAME)?;
        let connecting = connecting
            .into_0rtt()
            .map(|_| "early data")
            .expect_err("none");
        let connection = connecting.await?;
        let mut stream = connection.accept_uni().await?;
        assert_eq!(stream.read_to_end(16).await?, b"hello");
        connection.close(0_u32.into(), b"done");
    }
    accepting.abort();
    Ok(())
}

/// Counts what a server says about the `/fail` requests it lets go of.
struct LetGo(Arc<AtomicUsize>);

impl tracing::Subscriber for LetGo {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn event(&self, event: &tracing::Event<'_>) {
        struct Find(bool);
        impl tracing::field::Visit for Find {
            fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0 |= format!("{value:?}").contains(ONE_OF_MANY);
            }
        }
        let mut find = Find(false);
        event.record(&mut find);
        self.0.fetch_add(usize::from(find.0), Ordering::SeqCst);
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Each ended request holds a few KiB until its connection lets go of it, so
/// that has to happen while others keep coming.  `peer/tcp.rs` tests the same
/// for the other carriers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ended_requests_are_let_go_while_others_keep_coming() -> TestResult {
    const REQUESTS: usize = 4_000;
    let let_go = Arc::new(AtomicUsize::new(0));
    // Only this test asks for `/fail`.
    tracing::subscriber::set_global_default(LetGo(let_go.clone()))?;
    let pki = Pki::new();
    let (one, two) = (pki.relay("relay-one"), pki.relay("relay-two"));
    let accepts = [PeerCarrier::Http3];
    let server = Server::start(
        &pki,
        &one,
        pins(&[&one, &two]),
        PeerTransportLimits::default(),
        &accepts,
    )
    .await?;
    // Frames written ahead and answers left alone: a peer that asks as fast as
    // it can.
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(
        pki.identity(&two)
            .quinn_client_config(pki.ca.pem().as_bytes())?,
    );
    let connection = endpoint.connect(server.udp, SERVER_NAME)?.await?;
    let mut control = connection.open_uni().await?;
    // The control stream, and SETTINGS that say nothing.
    control.write_all(&[0, 4, 0]).await?;
    let mut fields = vec![0, 0, 0xd1, 0xd7];
    for (name, value) in [(0x50, SERVER_NAME), (0x51, "/fail")] {
        fields.extend([name, u8::try_from(value.len())?]);
        fields.extend(value.as_bytes());
    }
    let mut request = vec![1, u8::try_from(fields.len())?];
    request.extend(fields);
    let (mut answers, mut most) = (Vec::with_capacity(REQUESTS), 0);
    for _ in 0..REQUESTS {
        let (mut send, answer) = timeout(PATIENCE, connection.open_bi()).await??;
        send.write_all(&request).await?;
        send.finish()?;
        answers.push(answer);
        let gone = let_go.load(Ordering::SeqCst);
        most = most.max(server.counted.load(Ordering::SeqCst).saturating_sub(gone));
    }
    assert!(most <= 256, "{most} ended requests were held");
    connection.close(0_u32.into(), b"");
    server.stop().await
}
