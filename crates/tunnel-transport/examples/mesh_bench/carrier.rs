//! One request/response stream over each HTTP version, with the same peer
//! certificates, stream permits and per-operation deadlines on all of them.

use std::{
    convert::Infallible,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response};
use hyper::body::{Body, Frame, Incoming};
use mesh_transport::http3 as standalone_h3;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{OnceCell, OwnedSemaphorePermit, Semaphore, mpsc},
    time::{Instant, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PeerCarrier, PeerClient, PeerClientRecv, PeerClientSend, PeerCongestion,
    PeerConnectionHandle, PeerDestination, PeerServer, PeerServerRecv, PeerServerSend,
    PeerServerStream, PeerTcpListener, PeerTransportError, PeerTransportLimits,
    RotatingPeerIdentity, SharedPeerPins, TlsIdentity, load_peer_client_config_from_pem,
    load_peer_server_config_from_pem, spki_sha256_from_der,
};

use crate::{
    Error, Options, load,
    peer_measure::{PEER_ID, Settings as PeerMeasureSettings, Snapshot as PeerMeasureSnapshot},
};

pub(super) const OPERATION: Duration = Duration::from_secs(60);
const RECORD: usize = 64 * 1024;

pub trait Io: AsyncRead + AsyncWrite + Unpin + std::marker::Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + std::marker::Send> Io for T {}

/// What the command line can change about a carrier.
#[derive(Clone)]
pub struct Tuning {
    pub mode: String,
    pub adapter: String,
    /// Connections per peer: a ceiling for HTTP/1.1, a fixed set otherwise.
    pub connections: usize,
    pub streams: usize,
    /// 0 keeps the library's default.
    pub stream_window: u64,
    pub connection_window: u64,
    pub bbr: bool,
    pub udp_buffer: usize,
    pub gso: bool,
    pub mtu: u16,
    pub initial_mtu: u16,
    pub ack_every: u64,
    pub h2_frame: u32,
    pub nodelay: bool,
    pub io_thread: bool,
}

impl Tuning {
    pub fn new(options: &Options) -> Result<Self, Error> {
        let mode = options.text("mode", "h3");
        let adapter = options.text("adapter", "relay");
        let connections = if mode.starts_with("h1") { 128 } else { 1 };
        let mtu = options.number("mtu", 1452);
        let initial_mtu = options.number("initial-mtu", 1200);
        // Reject impossible controls instead of measuring a wrapped value
        // or letting Quinn clamp the requested ceiling to a higher start.
        if !(1200..=65_527).contains(&mtu) || !(1200..=mtu).contains(&initial_mtu) {
            return Err("expected 1200 <= --initial-mtu <= --mtu <= 65527".into());
        }
        if !matches!(adapter.as_str(), "relay" | "standalone") {
            return Err("--adapter must be relay or standalone".into());
        }
        if adapter == "standalone" && mode != "h3" {
            return Err("--adapter standalone supports only --mode h3".into());
        }
        if mode == "h3" && options.number("conns", 1) != 1 {
            return Err("HTTP/3 adapter comparisons use one connection per peer".into());
        }
        if adapter == "standalone" && options.text("cc", "cubic") != "cubic" {
            return Err(
                "the standalone HTTP/3 adapter comparison supports cubic congestion only".into(),
            );
        }
        if adapter == "standalone" && options.number("stream-window", 0) != 0 {
            return Err(
                "the standalone HTTP/3 adapter comparison uses shared stream credit".into(),
            );
        }
        Ok(Self {
            connections: options.number("conns", connections) as usize,
            streams: options.number("streams", 128) as usize,
            stream_window: options.number("stream-window", 0),
            connection_window: options.number("conn-window", 0),
            bbr: options.text("cc", "cubic") == "bbr",
            udp_buffer: options.number("udp-buffer", 0) as usize,
            gso: options.number("gso", 1) == 1,
            mtu: mtu as u16,
            initial_mtu: initial_mtu as u16,
            ack_every: options.number("ack-every", 0),
            h2_frame: options.number("h2-frame", 0) as u32,
            io_thread: options.number("io-thread", 0) == 1,
            nodelay: options.number("nodelay", 1) == 1,
            adapter,
            mode,
        })
    }

    fn limits(&self) -> PeerTransportLimits {
        let mut limits = PeerTransportLimits {
            max_streams_per_connection: self.streams,
            max_connections: self.connections,
            ..PeerTransportLimits::default()
        };
        if self.connection_window > 0 {
            limits.max_connection_body_bytes = self.connection_window as usize;
        }
        if self.carrier().is_some() && self.stream_window > 0 {
            limits.stream_window_bytes = self.stream_window as usize;
        }
        // Both HTTP/3 names use the relay's actual congestion policy. A BBR
        // experiment must not also switch to Quinn's default flow control.
        if self.bbr {
            limits.congestion = PeerCongestion::Bbr;
        }
        limits
    }

    fn standalone_limits(&self) -> standalone_h3::Limits {
        let limits = self.limits();
        standalone_h3::Limits {
            stream_body_bytes: limits.max_stream_body_bytes,
            connection_body_bytes: limits.max_connection_body_bytes,
            streams: limits.max_streams_per_connection,
            chunk_bytes: limits.max_chunk_bytes,
            header_bytes: limits.max_header_bytes,
        }
    }

    fn quic_overrides(&self) -> bool {
        matches!(self.mode.as_str(), "h3" | "http3")
            && (self.stream_window > 0
                || !self.gso
                || self.mtu != 1452
                || self.initial_mtu != 1200
                || self.ack_every > 0)
    }

    fn tune_quic(&self, quic: &mut quinn::TransportConfig) -> Result<(), Error> {
        if !self.gso {
            quic.enable_segmentation_offload(false);
        }
        if self.initial_mtu != 1200 {
            quic.initial_mtu(self.initial_mtu);
        }
        if self.mtu != 1452 {
            let mut discovery = quinn::MtuDiscoveryConfig::default();
            discovery.upper_bound(self.mtu);
            quic.mtu_discovery_config(Some(discovery));
        }
        if self.stream_window > 0 {
            // Only an explicit stream-window experiment opts out of shared
            // stream credit. Keep the connection's send and receive limits.
            quic.stream_receive_window(quinn::VarInt::from_u64(self.stream_window)?);
        }
        if self.ack_every > 0 {
            let mut acks = quinn::AckFrequencyConfig::default();
            acks.ack_eliciting_threshold(quinn::VarInt::from_u64(self.ack_every)?);
            quic.ack_frequency_config(Some(acks));
        }
        Ok(())
    }

    fn server_config(&self, pem: &Pem) -> Result<quinn::ServerConfig, Error> {
        let mut config = load_peer_server_config_from_pem(&pem.chain, &pem.key, &pem.ca)?;
        self.apply_quic_policy(&mut config)?;
        Ok(config)
    }

    fn apply_quic_policy(&self, config: &mut quinn::ServerConfig) -> Result<(), Error> {
        self.limits().apply_to_server_config(config)?;
        if self.quic_overrides() {
            self.tune_quic(Arc::get_mut(&mut config.transport).ok_or("shared benchmark config")?)?;
        }
        Ok(())
    }

    fn client_config(
        &self,
        pem: &Pem,
        limits: &PeerTransportLimits,
    ) -> Result<quinn::ClientConfig, Error> {
        let mut config = load_peer_client_config_from_pem(&pem.chain, &pem.key, &pem.ca)?;
        if self.quic_overrides() {
            // Quinn exposes only the server's transport field. The fixtures
            // are dual-use. Build the identical transport during setup and
            // carry over just that field, leaving the client TLS untouched.
            config.transport_config(self.server_config(pem)?.transport);
        } else {
            limits.apply_to_client_config(&mut config)?;
        }
        Ok(config)
    }

    /// The relays' own transport this mode names, for the modes that measure
    /// it: `http3` (`h3` with changes to QUIC), `http2`, `http1` and the two
    /// plain ones. The others are what a transport written only for that HTTP
    /// version would do.
    fn carrier(&self) -> Option<PeerCarrier> {
        self.mode.parse().ok()
    }

    fn secure(&self) -> bool {
        !self.mode.ends_with('c')
    }

    fn h2(&self) -> bool {
        self.mode.starts_with("h2")
    }
}

struct Pem {
    chain: Vec<u8>,
    key: Vec<u8>,
    ca: Vec<u8>,
    pins: Vec<tunnel_transport::SpkiSha256>,
}

impl Pem {
    fn read(options: &Options) -> Result<Self, Error> {
        use rustls::pki_types::pem::PemObject;
        let directory = std::path::PathBuf::from(options.text("certs", "certs"));
        let node = options.number("node", 0);
        let mut pins = Vec::new();
        for other in 0..64 {
            let Ok(pem) = std::fs::read(directory.join(format!("{other}.pem"))) else {
                break;
            };
            let leaf = rustls::pki_types::CertificateDer::from_pem_slice(&pem)?;
            pins.push(spki_sha256_from_der(leaf.as_ref())?);
        }
        Ok(Self {
            chain: std::fs::read(directory.join(format!("{node}.pem")))?,
            key: std::fs::read(directory.join(format!("{node}.key")))?,
            ca: std::fs::read(directory.join("ca.pem"))?,
            pins,
        })
    }

    fn pins(&self) -> Result<SharedPeerPins, Error> {
        Ok(SharedPeerPins::new(ApprovedPeerPins::new(
            self.pins.iter().copied(),
        )?)?)
    }

    fn identity(&self) -> Result<Arc<RotatingPeerIdentity>, Error> {
        Ok(RotatingPeerIdentity::from_pem_at_startup(
            &self.chain,
            &self.key,
        )?)
    }

    /// The peers' own TLS settings (ML-DSA-65 certificates both ways, hybrid
    /// key exchange, no resumption), offered to a TCP carrier.
    fn tls(&self, alpn: &[u8]) -> Result<(rustls::ServerConfig, rustls::ClientConfig), Error> {
        let identity = self.identity()?;
        let mut server = identity.tcp_server_config(&self.ca)?;
        let mut client = identity.tcp_client_config(&self.ca)?;
        server.alpn_protocols = vec![alpn.to_vec()];
        client.alpn_protocols = vec![alpn.to_vec()];
        Ok((server, client))
    }
}

fn require_approved_peer(
    identity: &standalone_h3::PeerIdentity,
    approved_pins: &[tunnel_transport::SpkiSha256],
) -> Result<(), Error> {
    let pin = spki_sha256_from_der(identity.leaf().as_ref())?;
    if approved_pins.contains(&pin) {
        Ok(())
    } else {
        Err("authenticated certificate is not in the synthetic peer set".into())
    }
}

fn udp_socket(bind: SocketAddr, buffer: usize) -> Result<std::net::UdpSocket, Error> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(bind),
        socket2::Type::DGRAM,
        None,
    )?;
    if buffer > 0 {
        socket.set_recv_buffer_size(buffer)?;
        socket.set_send_buffer_size(buffer)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&bind.into())?;
    Ok(socket.into())
}

fn endpoint(
    server: Option<quinn::ServerConfig>,
    bind: SocketAddr,
    tuning: &Tuning,
) -> Result<quinn::Endpoint, Error> {
    let mut config = quinn::EndpointConfig::default();
    if tuning.mtu > 1472 {
        config.max_udp_payload_size(tuning.mtu)?;
    }
    Ok(quinn::Endpoint::new(
        config,
        server,
        udp_socket(bind, tuning.udp_buffer)?,
        if tuning.io_thread {
            Arc::new(IoThread::start())
        } else {
            tunnel_masque::quic_runtime()
        },
    )?)
}

/// Runs QUIC's own tasks on one thread of their own (`--io-thread 1`), so a
/// packet's work does not hop between the relay's worker threads.
#[derive(Debug)]
struct IoThread(tokio::runtime::Handle);

impl IoThread {
    fn start() -> Self {
        let (reply, handle) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            reply.send(runtime.handle().clone()).expect("handle");
            runtime.block_on(std::future::pending::<()>());
        });
        Self(handle.recv().expect("handle"))
    }
}

impl quinn::Runtime for IoThread {
    fn new_timer(&self, at: std::time::Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        let _here = self.0.enter();
        quinn::TokioRuntime.new_timer(at)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + std::marker::Send>>) {
        self.0.spawn(future);
    }

    fn wrap_udp_socket(
        &self,
        socket: std::net::UdpSocket,
    ) -> std::io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let _here = self.0.enter();
        quinn::TokioRuntime.wrap_udp_socket(socket)
    }
}

/// A body whose chunks are written by another task.
pub struct ChannelBody {
    chunks: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.chunks
            .poll_recv(context)
            .map(|chunk| chunk.map(|chunk| Ok(Frame::data(chunk))))
    }
}

fn channel_body() -> (mpsc::Sender<Bytes>, ChannelBody) {
    let (sender, chunks) = mpsc::channel(2);
    (sender, ChannelBody { chunks })
}

pub enum Send {
    H3Client(PeerClientSend),
    H3Server(PeerServerSend),
    StandaloneClient(standalone_h3::PeerSend),
    StandaloneServer(standalone_h3::ServerSend),
    H2(h2::SendStream<Bytes>),
    H1(Option<mpsc::Sender<Bytes>>),
}

impl Send {
    pub async fn send(&mut self, chunk: Bytes) -> Result<(), Error> {
        match self {
            Self::H3Client(stream) => timeout(OPERATION, stream.send_chunk(chunk)).await??,
            Self::H3Server(stream) => timeout(OPERATION, stream.send_chunk(chunk)).await??,
            Self::StandaloneClient(stream) => {
                stream
                    .send_chunk_until(chunk, Instant::now() + OPERATION)
                    .await?
            }
            Self::StandaloneServer(stream) => {
                stream
                    .send_chunk_until(chunk, Instant::now() + OPERATION)
                    .await?
            }
            Self::H2(stream) => timeout(OPERATION, send_h2(stream, chunk)).await??,
            Self::H1(sender) => timeout(OPERATION, sender.as_ref().ok_or("finished")?.send(chunk))
                .await?
                .map_err(|_| "closed")?,
        }
        Ok(())
    }

    pub async fn finish(&mut self) -> Result<(), Error> {
        match self {
            Self::H3Client(stream) => timeout(OPERATION, stream.finish()).await??,
            Self::H3Server(stream) => timeout(OPERATION, stream.finish()).await??,
            Self::StandaloneClient(stream) => {
                stream.finish_until(Instant::now() + OPERATION).await?
            }
            Self::StandaloneServer(stream) => {
                stream.finish_until(Instant::now() + OPERATION).await?
            }
            Self::H2(stream) => stream.send_data(Bytes::new(), true)?,
            Self::H1(sender) => drop(sender.take()),
        }
        Ok(())
    }

    pub async fn response(&mut self, response: Response<()>) -> Result<(), Error> {
        match self {
            Self::H3Server(stream) => timeout(OPERATION, stream.send_response(response)).await??,
            Self::StandaloneServer(stream) => {
                stream
                    .send_response_until(response, Instant::now() + OPERATION)
                    .await?
            }
            _ => return Err("only a server HTTP/3 stream can send a response head".into()),
        }
        Ok(())
    }
}

async fn send_h2(stream: &mut h2::SendStream<Bytes>, mut chunk: Bytes) -> Result<(), Error> {
    while !chunk.is_empty() {
        stream.reserve_capacity(chunk.len());
        let capacity = std::future::poll_fn(|context| stream.poll_capacity(context))
            .await
            .ok_or("closed")??;
        if capacity > 0 {
            let part = chunk.split_to(capacity.min(chunk.len()));
            stream.send_data(part, false)?;
        }
    }
    Ok(())
}

pub enum Receive {
    H3Client(PeerClientRecv),
    H3Server(PeerServerRecv),
    StandaloneClient(standalone_h3::PeerRecv),
    StandaloneServer(standalone_h3::ServerRecv),
    H2Client(Option<h2::client::ResponseFuture>, Option<h2::RecvStream>),
    H2(h2::RecvStream),
    H1Client {
        head: Option<tokio::sync::oneshot::Receiver<Result<Response<Incoming>, hyper::Error>>>,
        body: Option<Incoming>,
        /// Gives the connection back once the response has been read.
        lease: Option<H1Lease>,
    },
    H1(Incoming),
}

// The benchmark assumes accounting responsibility at the same point as the
// HTTP/1.1 and HTTP/2 paths. A single consumer can hand off the inline charge.
fn take_received(chunk: Option<mesh_http::ReceivedChunk>) -> Option<Bytes> {
    chunk.map(mesh_http::ReceivedChunk::into_bytes)
}

impl Receive {
    pub async fn head(&mut self) -> Result<(), Error> {
        let status = match self {
            Self::H3Client(stream) => timeout(OPERATION, stream.recv_response()).await??.status(),
            Self::StandaloneClient(stream) => stream
                .recv_response_until(Instant::now() + OPERATION)
                .await?
                .status(),
            Self::H2Client(response, body) => {
                let response =
                    timeout(OPERATION, response.take().ok_or("head was read")?).await??;
                let status = response.status();
                *body = Some(response.into_body());
                status
            }
            Self::H1Client { head, body, .. } => {
                let response = timeout(OPERATION, head.take().ok_or("head was read")?).await???;
                let status = response.status();
                *body = Some(response.into_body());
                status
            }
            _ => return Err("a request has no response head".into()),
        };
        if status.is_success() {
            Ok(())
        } else {
            Err(format!("status {status}").into())
        }
    }

    pub async fn receive(&mut self) -> Result<Option<Bytes>, Error> {
        match self {
            Self::H3Client(stream) => Ok(take_received(
                timeout(OPERATION, stream.recv_owned_chunk()).await??,
            )),
            Self::H3Server(stream) => Ok(take_received(
                timeout(OPERATION, stream.recv_owned_chunk()).await??,
            )),
            Self::StandaloneClient(stream) => Ok(take_received(
                stream
                    .recv_owned_chunk_until(Instant::now() + OPERATION)
                    .await?,
            )),
            Self::StandaloneServer(stream) => Ok(take_received(
                stream
                    .recv_owned_chunk_until(Instant::now() + OPERATION)
                    .await?,
            )),
            Self::H2(body) => receive_h2(body).await,
            Self::H2Client(_, body) => receive_h2(body.as_mut().ok_or("no head")?).await,
            Self::H1(body) => receive_h1(body).await,
            Self::H1Client { body, lease, .. } => {
                let part = receive_h1(body.as_mut().ok_or("no head")?).await?;
                if part.is_none() {
                    *body = None;
                    if let Some(lease) = lease.take() {
                        lease.reuse();
                    }
                }
                Ok(part)
            }
        }
    }
}

async fn receive_h2(body: &mut h2::RecvStream) -> Result<Option<Bytes>, Error> {
    let Some(part) = timeout(OPERATION, body.data()).await? else {
        return Ok(None);
    };
    let part = part?;
    body.flow_control().release_capacity(part.len())?;
    Ok(Some(part))
}

async fn receive_h1(body: &mut Incoming) -> Result<Option<Bytes>, Error> {
    loop {
        let frame = timeout(
            OPERATION,
            std::future::poll_fn(|context| Pin::new(&mut *body).poll_frame(context)),
        )
        .await?;
        match frame {
            None => return Ok(None),
            Some(frame) => {
                if let Ok(part) = frame?.into_data() {
                    return Ok(Some(part));
                }
            }
        }
    }
}

type H1Sender = hyper::client::conn::http1::SendRequest<ChannelBody>;

pub struct H1Lease {
    sender: H1Sender,
    idle: mpsc::UnboundedSender<H1Sender>,
    _permit: OwnedSemaphorePermit,
}

impl H1Lease {
    fn reuse(self) {
        let Self {
            mut sender,
            idle,
            _permit: permit,
        } = self;
        // The connection takes its next request once the body's end was read
        // off the wire, which is ordinarily already true here.
        if sender.is_ready() {
            let _ = idle.send(sender);
        } else {
            tokio::spawn(async move {
                if sender.ready().await.is_ok() {
                    let _ = idle.send(sender);
                }
                drop(permit);
            });
        }
    }
}

struct H2Connection {
    sender: h2::client::SendRequest<Bytes>,
    active: Arc<AtomicUsize>,
    closed: CancellationToken,
}

struct StandaloneClient {
    endpoint: quinn::Endpoint,
    address: SocketAddr,
    tls: standalone_h3::ClientTls,
    transport_template: quinn::ServerConfig,
    tuning: Tuning,
    limits: standalone_h3::Limits,
    approved_pins: Vec<tunnel_transport::SpkiSha256>,
    connection: OnceCell<Arc<standalone_h3::PeerClient>>,
}

impl StandaloneClient {
    async fn ready(&self) -> Result<Arc<standalone_h3::PeerClient>, Error> {
        let peer = self
            .connection
            .get_or_try_init(|| async {
                let deadline = Instant::now() + self.tuning.limits().handshake_timeout;
                let mut config = self.transport_template.clone();
                self.tuning.apply_quic_policy(&mut config)?;
                let transport =
                    Arc::try_unwrap(config.transport).map_err(|_| "shared benchmark transport")?;
                let peer = standalone_h3::PeerClient::connect(
                    &self.endpoint,
                    self.address,
                    self.tls.clone(),
                    transport,
                    self.limits,
                    deadline,
                )
                .await?;
                require_approved_peer(peer.peer_identity(), &self.approved_pins)?;
                Ok::<_, Error>(Arc::new(peer))
            })
            .await?;
        Ok(Arc::clone(peer))
    }

    fn close(&self) {
        self.endpoint
            .close(quinn::VarInt::from_u32(0), b"benchmark reset");
    }
}

/// One for each run, so its size does not matter.
#[allow(clippy::large_enum_variant)]
enum Pool {
    H3(PeerClient, PeerDestination),
    Standalone(Arc<StandaloneClient>),
    H2 {
        slots: Vec<tokio::sync::watch::Sender<Option<Arc<H2Connection>>>>,
        dialing: Arc<Semaphore>,
        permits: Arc<Semaphore>,
    },
    H1 {
        idle: mpsc::UnboundedSender<H1Sender>,
        // One task at a time takes from the pool; there is no await while
        // it is held except for the dial, which gives it back first.
        ready: tokio::sync::mpsc::Sender<tokio::sync::oneshot::Sender<Option<H1Sender>>>,
        permits: Arc<Semaphore>,
        closed: tokio::sync::watch::Sender<CancellationToken>,
    },
}

pub struct Client {
    tuning: Tuning,
    peer: SocketAddr,
    tls: Option<tokio_rustls::TlsConnector>,
    pool: Pool,
    tcp_dials: AtomicUsize,
    quic_endpoint: Option<quinn::Endpoint>,
    peer_measure: Option<PeerMeasureSettings>,
    peer_connection: OnceCell<PeerConnectionHandle>,
}

pub struct ActiveStream(Arc<AtomicUsize>);

impl Drop for ActiveStream {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Both directions of one exchange, with what it holds until it ends.
pub struct Exchange {
    pub send: Send,
    pub receive: Receive,
    _held: (Option<OwnedSemaphorePermit>, Option<ActiveStream>),
}

impl Client {
    pub fn new(
        options: &Options,
        peer: SocketAddr,
        peer_measure: Option<PeerMeasureSettings>,
    ) -> Result<Self, Error> {
        let tuning = Tuning::new(options)?;
        let pem = Pem::read(options)?;
        let alpn: &[u8] = if tuning.h2() { b"h2" } else { b"http/1.1" };
        let tls = (tuning.mode != "h3" && tuning.secure())
            .then(|| pem.tls(alpn))
            .transpose()?
            .map(|(_, client)| tokio_rustls::TlsConnector::from(Arc::new(client)));
        let mut quic_endpoint = None;
        let peer_admission = peer_measure
            .map(PeerMeasureSettings::directory)
            .transpose()?;
        let mut destination = PeerDestination::new(peer, "localhost");
        if peer_measure.is_some() {
            destination = destination.with_peer_id(PEER_ID);
        }
        let pool = if tuning.adapter == "standalone" {
            let (_, client_config) = pem.tls(b"h3")?;
            let tls = standalone_h3::ClientTls::new(
                Arc::new(client_config),
                rustls::pki_types::ServerName::try_from("localhost".to_owned())?,
            );
            Pool::Standalone(Arc::new(StandaloneClient {
                endpoint: endpoint(None, ([0, 0, 0, 0], 0).into(), &tuning)?,
                address: peer,
                tls,
                transport_template: tuning.server_config(&pem)?,
                tuning: tuning.clone(),
                limits: tuning.standalone_limits(),
                approved_pins: pem.pins.clone(),
                connection: OnceCell::new(),
            }))
        } else {
            match tuning.mode.as_str() {
                "h3" => {
                    let limits = tuning.limits();
                    let config = tuning.client_config(&pem, &limits)?;
                    let mut endpoint = endpoint(None, ([0, 0, 0, 0], 0).into(), &tuning)?;
                    endpoint.set_default_client_config(config);
                    quic_endpoint = Some(endpoint.clone());
                    let client = PeerClient::new_with_pin_provider(endpoint, pem.pins()?, limits)?;
                    let client = if let Some(admission) = &peer_admission {
                        client.with_admission_directory(Arc::clone(admission))
                    } else {
                        client
                    };
                    Pool::H3(client, destination.clone())
                }
                "h2" | "h2c" => Pool::H2 {
                    slots: (0..tuning.connections)
                        .map(|_| tokio::sync::watch::Sender::new(None))
                        .collect(),
                    dialing: Arc::new(Semaphore::new(1)),
                    permits: Arc::new(Semaphore::new(tuning.streams * tuning.connections)),
                },
                "h1" | "h1c" => {
                    let (idle, mut returned) = mpsc::unbounded_channel::<H1Sender>();
                    let (ready, mut wanted) =
                        mpsc::channel::<tokio::sync::oneshot::Sender<Option<H1Sender>>>(256);
                    tokio::spawn(async move {
                        let mut connections = Vec::<H1Sender>::new();
                        loop {
                            tokio::select! {
                                biased;
                                Some(sender) = returned.recv() => connections.push(sender),
                                wanted = wanted.recv() => {
                                    let Some(reply) = wanted else { break };
                                    while let Ok(sender) = returned.try_recv() {
                                        connections.push(sender);
                                    }
                                    let mut usable = connections.pop();
                                    while usable.as_ref().is_some_and(|sender| sender.is_closed()) {
                                        usable = connections.pop();
                                    }
                                    let _ = reply.send(usable);
                                }
                            }
                        }
                    });
                    Pool::H1 {
                        idle,
                        ready,
                        permits: Arc::new(Semaphore::new(tuning.connections)),
                        closed: tokio::sync::watch::Sender::new(CancellationToken::new()),
                    }
                }
                mode => {
                    let carrier: PeerCarrier = mode.parse()?;
                    let limits = tuning.limits();
                    let config = tuning.client_config(&pem, &limits)?;
                    let mut endpoint = endpoint(None, ([0, 0, 0, 0], 0).into(), &tuning)?;
                    endpoint.set_default_client_config(config);
                    quic_endpoint = Some(endpoint.clone());
                    let client = PeerClient::new_with_pin_provider(endpoint, pem.pins()?, limits)?
                        .with_carriers(&[carrier], pem.identity()?.tcp_client_config(&pem.ca)?)?;
                    let client = if let Some(admission) = &peer_admission {
                        client.with_admission_directory(Arc::clone(admission))
                    } else {
                        client
                    };
                    Pool::H3(client, destination.clone())
                }
            }
        };
        Ok(Self {
            tuning,
            peer,
            tls,
            pool,
            tcp_dials: AtomicUsize::new(0),
            quic_endpoint,
            peer_measure,
            peer_connection: OnceCell::new(),
        })
    }

    /// Count the physical handshakes, independent of configured pool size.
    pub fn dials(&self) -> u64 {
        let quic = match &self.pool {
            Pool::Standalone(client) => Some(&client.endpoint),
            _ => self.quic_endpoint.as_ref(),
        };
        self.tcp_dials.load(Ordering::Relaxed) as u64
            + quic.map_or(0, |endpoint| endpoint.stats().outgoing_handshakes)
    }

    async fn tcp(&self) -> Result<Box<dyn Io>, Error> {
        self.tcp_dials.fetch_add(1, Ordering::Relaxed);
        let stream = TcpStream::connect(self.peer).await?;
        stream.set_nodelay(self.tuning.nodelay)?;
        Ok(match &self.tls {
            Some(tls) => Box::new(tls.connect("localhost".try_into()?, stream).await?),
            None => Box::new(stream),
        })
    }

    async fn dial_h2(&self) -> Result<Arc<H2Connection>, Error> {
        let mut builder = h2::client::Builder::new();
        builder
            .max_send_buffer_size(1 << 20)
            .initial_max_send_streams(self.tuning.streams);
        if self.tuning.stream_window > 0 {
            builder.initial_window_size(self.tuning.stream_window as u32);
        }
        if self.tuning.connection_window > 0 {
            builder.initial_connection_window_size(self.tuning.connection_window as u32);
        }
        if self.tuning.h2_frame > 0 {
            builder.max_frame_size(self.tuning.h2_frame);
        }
        let (sender, connection) = builder.handshake::<_, Bytes>(self.tcp().await?).await?;
        let closed = CancellationToken::new();
        let ended = closed.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = ended.cancelled() => {}
                _ = connection => ended.cancel(),
            }
        });
        Ok(Arc::new(H2Connection {
            sender,
            active: Arc::new(AtomicUsize::new(0)),
            closed,
        }))
    }

    async fn dial_h1(&self, closed: CancellationToken) -> Result<H1Sender, Error> {
        let mut builder = hyper::client::conn::http1::Builder::new();
        if self.tuning.stream_window > 0 {
            builder.max_buf_size(self.tuning.stream_window as usize);
        }
        let (sender, connection) = builder
            .handshake::<_, ChannelBody>(hyper_util::rt::TokioIo::new(self.tcp().await?))
            .await?;
        tokio::spawn(async move {
            tokio::select! {
                _ = closed.cancelled() => {}
                _ = connection => {}
            }
        });
        Ok(sender)
    }

    /// Make every connection the pool will use, before the load starts.
    pub async fn warm(&self) -> Result<(), Error> {
        if let Pool::H2 { slots, .. } = &self.pool {
            for slot in slots {
                if slot
                    .borrow()
                    .as_ref()
                    .is_none_or(|connection| connection.closed.is_cancelled())
                {
                    slot.send_replace(Some(self.dial_h2().await?));
                }
            }
        }
        match &self.pool {
            Pool::Standalone(client) => {
                client.ready().await?;
            }
            Pool::H3(client, destination) if self.peer_measure.is_some() => {
                let connection = client.connect(destination.clone()).await?;
                let settings = self.peer_measure.expect("peer-measure settings");
                if settings.isolation {
                    connection.configure_isolation(settings.classes)?;
                }
                self.peer_connection
                    .set(connection)
                    .map_err(|_| "peer-measure connection was warmed more than once")?;
            }
            Pool::H3(client, destination) => {
                client.connect(destination.clone()).await?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Open the measured request on the one retained production peer handle.
    /// The baseline uses its ordinary stream admission; the candidate adds
    /// the handle's RPC/bulk class reservation to that same admission path.
    pub async fn open_classified(
        &self,
        path: &str,
        class: mesh_transport::isolation::WorkClass,
    ) -> Result<Exchange, Error> {
        let Some(settings) = self.peer_measure else {
            return Err("classified peer open requires --peer-measure 1".into());
        };
        let connection = self
            .peer_connection
            .get()
            .ok_or("peer-measure connection was not warmed")?;
        let request = Request::builder()
            .method("POST")
            .header("content-type", "application/octet-stream")
            .uri(format!("https://localhost{path}"))
            .body(())?;
        let stream = if settings.isolation {
            connection.open_with_class(request, class).await?
        } else {
            connection.open(request).await?
        };
        let (send, receive) = stream.split();
        Ok(Exchange {
            send: Send::H3Client(send),
            receive: Receive::H3Client(receive),
            _held: (None, None),
        })
    }

    /// Verify one retained production link and return counters from the same
    /// peer budget that admitted its measured streams.
    pub async fn peer_measurement_snapshot(
        &self,
        overlapped_operations: usize,
    ) -> Result<(u64, String), Error> {
        let settings = self
            .peer_measure
            .ok_or("peer admission snapshot requires --peer-measure 1")?;
        let Pool::H3(client, destination) = &self.pool else {
            return Err("peer-measure did not construct the production adapter".into());
        };
        let connection = self
            .peer_connection
            .get()
            .ok_or("peer-measure connection was not warmed")?;
        let expected_carrier = match self.tuning.mode.as_str() {
            "http2" => PeerCarrier::Http2,
            "h3" => PeerCarrier::Http3,
            _ => return Err("peer-measure selected an unsupported carrier".into()),
        };
        let pool = client.pool_stats().await;
        if pool.max_connection_permits != 1
            || pool.pooled_connections.len() != 1
            || pool.pooled_connections[0].carrier != expected_carrier
            || pool.pooled_connections[0].closed
            || pool.pooled_connections[0].max_stream_permits != settings.limits.active_streams
        {
            return Err(
                "peer-measure did not retain exactly one live connection on the requested carrier"
                    .into(),
            );
        }
        if connection.carrier() != expected_carrier || connection.destination() != destination {
            return Err("peer-measure connection identity changed during the phase".into());
        }
        if connection.body_bytes_charged() != 0 {
            return Err("peer-measure retained body bytes after the measured phase".into());
        }
        let usage = client
            .admission_directory()
            .budget_for(PEER_ID.to_owned())?
            .usage();
        if usage.peer != usage.global
            || usage.peer.connections.used != 1
            || usage.peer.active_streams.used != 0
            || usage.peer.queued_work.used != 0
            || usage.peer.charged_bytes.used != 0
        {
            return Err("peer-measure retained or mis-scoped actual admission charges".into());
        }
        let isolation = connection.isolation_usage();
        if isolation.is_some() != settings.isolation
            || isolation.is_some_and(|usage| {
                usage.rpc.active != 0
                    || usage.rpc.queued != 0
                    || usage.bulk.active != 0
                    || usage.bulk.queued != 0
            })
        {
            return Err("peer-measure retained class reservations or used the wrong policy".into());
        }
        Ok((
            pool.pooled_connections.len() as u64,
            PeerMeasureSnapshot {
                carrier: expected_carrier,
                pool_links: pool.pooled_connections.len(),
                isolation,
                scope: usage.peer,
                overlapped_operations,
            }
            .json(),
        ))
    }

    pub async fn open(&self, path: &str) -> Result<Exchange, Error> {
        let request = Request::builder()
            .method("POST")
            .header("content-type", "application/octet-stream");
        match &self.pool {
            Pool::H3(client, destination) => {
                let request = request.uri(format!("https://localhost{path}")).body(())?;
                let stream = timeout(OPERATION, async {
                    let connection = client.connect(destination.clone()).await?;
                    connection.open(request).await
                })
                .await??;
                let (send, receive) = stream.split();
                Ok(Exchange {
                    send: Send::H3Client(send),
                    receive: Receive::H3Client(receive),
                    _held: (None, None),
                })
            }
            Pool::Standalone(client) => {
                let peer = client.ready().await?;
                let deadline = Instant::now() + OPERATION;
                let (send, receive) = timeout_at(
                    deadline,
                    peer.open_request(
                        request.uri(format!("https://localhost{path}")).body(())?,
                        deadline,
                    ),
                )
                .await??;
                Ok(Exchange {
                    send: Send::StandaloneClient(send),
                    receive: Receive::StandaloneClient(receive),
                    _held: (None, None),
                })
            }
            Pool::H2 {
                slots,
                dialing,
                permits,
            } => {
                let permit = permits.clone().acquire_owned().await?;
                let usable = |slot: &tokio::sync::watch::Sender<Option<Arc<H2Connection>>>| {
                    slot.borrow()
                        .as_ref()
                        .filter(|connection| !connection.closed.is_cancelled())
                        .cloned()
                };
                let connection = loop {
                    let least = slots
                        .iter()
                        .filter_map(&usable)
                        .min_by_key(|connection| connection.active.load(Ordering::Relaxed));
                    if let Some(connection) = least {
                        break connection;
                    }
                    let _turn = dialing.acquire().await?;
                    for slot in slots {
                        if usable(slot).is_none() {
                            slot.send_replace(Some(self.dial_h2().await?));
                        }
                    }
                };
                connection.active.fetch_add(1, Ordering::Relaxed);
                let active = ActiveStream(connection.active.clone());
                let mut sender = connection.sender.clone().ready().await?;
                let (response, send) = sender.send_request(
                    request.uri(format!("https://localhost{path}")).body(())?,
                    false,
                )?;
                Ok(Exchange {
                    send: Send::H2(send),
                    receive: Receive::H2Client(Some(response), None),
                    _held: (Some(permit), Some(active)),
                })
            }
            Pool::H1 {
                idle,
                ready,
                permits,
                closed,
            } => {
                let permit = permits.clone().acquire_owned().await?;
                let (reply, answer) = tokio::sync::oneshot::channel();
                ready.send(reply).await.map_err(|_| "pool ended")?;
                let mut sender = match answer.await? {
                    Some(sender) => sender,
                    None => {
                        let closed = closed.borrow().clone();
                        self.dial_h1(closed).await?
                    }
                };
                let (chunks, body) = channel_body();
                let response =
                    sender.send_request(request.uri(path).header("host", "localhost").body(body)?);
                let (reply, head) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    let _ = reply.send(response.await);
                });
                Ok(Exchange {
                    send: Send::H1(Some(chunks)),
                    receive: Receive::H1Client {
                        head: Some(head),
                        body: None,
                        lease: Some(H1Lease {
                            sender,
                            idle: idle.clone(),
                            _permit: permit,
                        }),
                    },
                    _held: (None, None),
                })
            }
        }
    }

    /// Close `count` connections under whatever is using them.
    pub async fn drop_connections(&self, all: bool) {
        match &self.pool {
            Pool::H3(client, destination) => {
                let _ = client.close_peer(destination).await;
            }
            Pool::Standalone(client) => client.close(),
            Pool::H2 { slots, .. } => {
                for slot in slots.iter().take(if all { usize::MAX } else { 1 }) {
                    if let Some(connection) = slot.borrow().as_ref() {
                        connection.closed.cancel();
                    }
                }
            }
            Pool::H1 { closed, .. } => {
                closed.send_replace(CancellationToken::new()).cancel();
            }
        }
    }
}

/// Serve this mode until the process ends.
pub async fn serve(options: &Options, listen: SocketAddr) -> Result<(), Error> {
    let tuning = Tuning::new(options)?;
    let pem = Pem::read(options)?;
    if tuning.adapter == "standalone" {
        return serve_standalone(&tuning, &pem, listen).await;
    }
    let carrier = tuning.carrier();
    if tuning.mode == "h3" || carrier.is_some() {
        let limits = tuning.limits();
        let config = tuning.server_config(&pem)?;
        let server = PeerServer::new_with_pin_provider(
            endpoint(Some(config), listen, &tuning)?,
            pem.pins()?,
            limits,
            |_: &TlsIdentity, _: &Request<()>| true,
            |_: TlsIdentity, request: Request<()>, stream: PeerServerStream| async move {
                let uri = request.into_parts().0.uri;
                let (send, receive) = stream.split();
                serve_h3_request(uri, Send::H3Server(send), Receive::H3Server(receive))
                    .await
                    .map_err(|error| match error.downcast::<PeerTransportError>() {
                        Ok(error) => *error,
                        Err(error) => PeerTransportError::H3(error.to_string()),
                    })
            },
        )?;
        let server = match carrier {
            None | Some(PeerCarrier::Http3) => server,
            Some(carrier) => server.with_tcp(PeerTcpListener::new(
                TcpListener::bind(listen).await?,
                pem.identity()?.tcp_server_config(&pem.ca)?,
                &[carrier],
            )),
        };
        println!("ready");
        server.serve(CancellationToken::new()).await?;
        return Ok(());
    }
    let alpn: &[u8] = if tuning.h2() { b"h2" } else { b"http/1.1" };
    let tls = tuning
        .secure()
        .then(|| pem.tls(alpn))
        .transpose()?
        .map(|(server, _)| tokio_rustls::TlsAcceptor::from(Arc::new(server)));
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.set_reuseaddr(true)?;
    socket.bind(listen)?;
    let listener: TcpListener = socket.listen(4096)?;
    println!("ready");
    loop {
        let (stream, _) = listener.accept().await?;
        stream.set_nodelay(tuning.nodelay)?;
        let tls = tls.clone();
        let tuning = tuning.clone();
        tokio::spawn(async move {
            let stream: Box<dyn Io> = match tls {
                Some(tls) => match tls.accept(stream).await {
                    Ok(stream) => Box::new(stream),
                    Err(_) => return,
                },
                None => Box::new(stream),
            };
            let _ = if tuning.h2() {
                serve_h2(stream, &tuning).await
            } else {
                serve_h1(stream).await
            };
        });
    }
}

async fn serve_h3_request(
    uri: http::Uri,
    mut send: Send,
    mut receive: Receive,
) -> Result<(), Error> {
    let route = uri.path();
    let payload_byte = if route == "/echo" { 0x42 } else { 0x62 };
    let mut received = 0;
    // /call keeps the original immediate response. /seen waits for a full
    // envelope and /done waits for FIN. Verify any bytes consumed here too.
    match route {
        "/seen" => {
            while received < load::ENVELOPE as u64 {
                let Some(chunk) = receive.receive().await? else {
                    return Err("request ended before its envelope".into());
                };
                load::verify_request_chunk(received, &chunk, payload_byte)?;
                received += chunk.len() as u64;
            }
        }
        "/done" => {
            while let Some(part) = receive.receive().await? {
                load::verify_request_chunk(received, &part, payload_byte)?;
                received += part.len() as u64;
            }
        }
        _ => {}
    }
    send.response(Response::new(())).await?;
    load::answer(uri, received, send, receive).await
}

async fn serve_standalone(tuning: &Tuning, pem: &Pem, listen: SocketAddr) -> Result<(), Error> {
    let limits = tuning.standalone_limits();
    let (server_config, _) = pem.tls(b"h3")?;
    let mut config = standalone_h3::ServerTls::new(Arc::new(server_config))
        .server_config(quinn::TransportConfig::default(), limits)?;
    tuning.apply_quic_policy(&mut config)?;
    let endpoint = endpoint(Some(config), listen, tuning)?;
    let connection_slots = Arc::new(Semaphore::new(tuning.connections));
    let approved_pins = pem.pins.clone();
    println!("ready");
    while let Some(incoming) = endpoint.accept().await {
        let permit = Arc::clone(&connection_slots).acquire_owned().await?;
        let setup_deadline =
            Instant::now() + tunnel_transport::PeerTransportLimits::default().handshake_timeout;
        let connection = match timeout_at(setup_deadline, incoming).await {
            Ok(Ok(connection)) => connection,
            Ok(Err(_)) | Err(_) => continue,
        };
        let mut server =
            match standalone_h3::ServerConnection::new(connection, limits, setup_deadline).await {
                Ok(server) => server,
                Err(_) => continue,
            };
        if require_approved_peer(server.peer_identity(), &approved_pins).is_err() {
            server.close();
            continue;
        }
        let approved_pins = approved_pins.clone();
        tokio::spawn(async move {
            let _permit = permit;
            loop {
                let pending = match server.accept_until(Instant::now() + OPERATION).await {
                    Ok(Some(pending)) => pending,
                    Ok(None) | Err(_) => break,
                };
                if require_approved_peer(pending.peer_identity(), &approved_pins).is_err() {
                    pending.refuse();
                    continue;
                }
                let (request, stream) = pending.admit();
                let uri = request.uri().clone();
                tokio::spawn(async move {
                    let (send, receive) = stream.split();
                    let _ = serve_h3_request(
                        uri,
                        Send::StandaloneServer(send),
                        Receive::StandaloneServer(receive),
                    )
                    .await;
                });
            }
        });
    }
    Ok(())
}

async fn serve_h2(stream: Box<dyn Io>, tuning: &Tuning) -> Result<(), Error> {
    let mut builder = h2::server::Builder::new();
    builder
        .max_send_buffer_size(1 << 20)
        .max_concurrent_streams(tuning.streams as u32);
    if tuning.stream_window > 0 {
        builder.initial_window_size(tuning.stream_window as u32);
    }
    if tuning.connection_window > 0 {
        builder.initial_connection_window_size(tuning.connection_window as u32);
    }
    if tuning.h2_frame > 0 {
        builder.max_frame_size(tuning.h2_frame);
    }
    let mut connection = builder.handshake::<_, Bytes>(stream).await?;
    while let Some(request) = connection.accept().await {
        let (request, mut respond) = request?;
        tokio::spawn(async move {
            let (head, body) = request.into_parts();
            let send = respond.send_response(Response::new(()), false)?;
            load::answer(head.uri, 0, Send::H2(send), Receive::H2(body)).await
        });
    }
    Ok(())
}

async fn serve_h1(stream: Box<dyn Io>) -> Result<(), Error> {
    let service = hyper::service::service_fn(|request: Request<Incoming>| async move {
        let (head, incoming) = request.into_parts();
        let (chunks, body) = channel_body();
        tokio::spawn(async move {
            load::answer(head.uri, 0, Send::H1(Some(chunks)), Receive::H1(incoming)).await
        });
        Ok::<_, Infallible>(Response::new(body))
    });
    hyper::server::conn::http1::Builder::new()
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
        .await?;
    Ok(())
}

pub const fn record_bytes() -> usize {
    RECORD
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_receive_preserves_data_eof_and_releases_only_the_transferred_charge() {
        let used = Arc::new(AtomicUsize::new(0));
        let budget = mesh_http::BodyBudget::new(used.clone(), 8, 8, 4);
        let earlier = budget.receive_owned(Bytes::from_static(b"hold")).unwrap();
        let input = Bytes::from(vec![0, 255, 2, 3]);
        let original = input.as_ptr();
        let body = budget.receive_owned(input).unwrap();
        assert_eq!(used.load(Ordering::Acquire), 8);
        let handed = take_received(Some(body)).unwrap();
        assert_eq!(handed.as_ptr(), original);
        assert_eq!(handed.as_ref(), &[0, 255, 2, 3]);
        assert_eq!(budget.stream_bytes(), 4);
        assert_eq!(used.load(Ordering::Acquire), 4);
        let empty = budget.receive_owned(Bytes::new()).unwrap();
        assert_eq!(take_received(Some(empty)), Some(Bytes::new()));
        assert_eq!(take_received(None), None);
        assert_eq!(earlier.as_ref(), b"hold");
        drop(earlier);
        assert_eq!(used.load(Ordering::Acquire), 0);
        assert_eq!(handed.len(), 4);
    }

    fn tuning(mode: &str) -> Tuning {
        let mut options = Options::default();
        options.0.insert("mode".to_owned(), mode.to_owned());
        options.0.insert("cc".to_owned(), "bbr".to_owned());
        Tuning::new(&options).unwrap()
    }

    #[test]
    fn mtu_controls_do_not_wrap_or_silently_raise_the_ceiling() {
        let setup = |initial: u64, ceiling: u64| {
            let mut options = Options::default();
            options.0.insert("initial-mtu".into(), initial.to_string());
            options.0.insert("mtu".into(), ceiling.to_string());
            Tuning::new(&options)
        };
        assert!(setup(1199, 1452).is_err());
        assert!(setup(1453, 1452).is_err());
        assert!(setup(1200, 65_528).is_err());
        assert!(setup(1200, 65_536 + 1452).is_err());
        assert!(setup(65_536 + 1200, 1452).is_err());
        assert_eq!(setup(1200, 1200).unwrap().mtu, 1200);
        assert_eq!(setup(1200, 4096).unwrap().mtu, 4096);
    }

    #[test]
    fn quic_bbr_alone_uses_the_unmodified_peer_profile_on_both_paths() {
        for mode in ["http3", "h3"] {
            let t = tuning(mode);
            assert_eq!(t.limits().congestion, PeerCongestion::Bbr);
            assert!(!t.quic_overrides());
        }
    }

    fn profile() -> quinn::TransportConfig {
        let mut config = quinn::TransportConfig::default();
        let limits = PeerTransportLimits::default();
        let windows = mesh_transport::flow::PeerWindows {
            stream_bytes: limits.max_stream_body_bytes,
            connection_bytes: limits.max_connection_body_bytes,
            streams: limits.max_streams_per_connection,
        };
        assert!(windows.apply_initial(&mut config).unwrap());
        config
            .share_stream_receive_window()
            .keep_alive_interval(Some(Duration::from_secs(7)));
        config
    }

    #[test]
    fn quic_ack_and_packet_tuning_preserve_negotiated_credit() {
        for mode in ["http3", "h3"] {
            let mut t = tuning(mode);
            t.ack_every = 6;
            t.gso = false;
            t.initial_mtu = 1280;
            t.mtu = 1400;
            assert!(t.quic_overrides());
            let mut actual = profile();
            t.tune_quic(&mut actual).unwrap();
            let mut expected = profile();
            let mut acks = quinn::AckFrequencyConfig::default();
            acks.ack_eliciting_threshold(quinn::VarInt::from_u32(6));
            let mut mtu = quinn::MtuDiscoveryConfig::default();
            mtu.upper_bound(1400);
            expected
                .ack_frequency_config(Some(acks))
                .enable_segmentation_offload(false)
                .initial_mtu(1280)
                .mtu_discovery_config(Some(mtu));
            // These fields have no public getters. Compare all visible
            // settings, including the negotiated windows and sharing flag.
            assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
        }
    }

    #[test]
    fn quic_stream_override_is_explicit_and_separate_from_tcp() {
        for mode in ["http1", "http2", "http3", "h3"] {
            let mut t = tuning(mode);
            t.stream_window = 65536;
            if matches!(mode, "http1" | "http2") {
                assert_eq!(t.limits().stream_window_bytes, 65536);
                assert!(!t.quic_overrides());
            } else {
                assert!(t.quic_overrides());
                let mut actual = profile();
                t.tune_quic(&mut actual).unwrap();
                let mut expected = profile();
                expected.stream_receive_window(quinn::VarInt::from_u32(65536));
                assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
            }
        }
    }
}
