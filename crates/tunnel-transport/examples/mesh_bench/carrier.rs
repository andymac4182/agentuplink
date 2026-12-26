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
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PeerCarrier, PeerClient, PeerClientRecv, PeerClientSend, PeerCongestion,
    PeerDestination, PeerServer, PeerServerRecv, PeerServerSend, PeerServerStream, PeerTcpListener,
    PeerTransportLimits, RotatingPeerIdentity, SharedPeerPins, TlsIdentity,
    load_peer_client_config_from_pem, load_peer_server_config_from_pem, spki_sha256_from_der,
};

use crate::{Error, Options, load};

const OPERATION: Duration = Duration::from_secs(60);
const RECORD: usize = 64 * 1024;

pub trait Io: AsyncRead + AsyncWrite + Unpin + std::marker::Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + std::marker::Send> Io for T {}

/// What the command line can change about a carrier.
#[derive(Clone)]
pub struct Tuning {
    pub mode: String,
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
    pub fn new(options: &Options) -> Self {
        let mode = options.text("mode", "h3");
        let connections = if mode.starts_with("h1") { 128 } else { 1 };
        Self {
            connections: options.number("conns", connections) as usize,
            streams: options.number("streams", 128) as usize,
            stream_window: options.number("stream-window", 0),
            connection_window: options.number("conn-window", 0),
            bbr: options.text("cc", "cubic") == "bbr",
            udp_buffer: options.number("udp-buffer", 0) as usize,
            gso: options.number("gso", 1) == 1,
            mtu: options.number("mtu", 1452) as u16,
            initial_mtu: options.number("initial-mtu", 1200) as u16,
            ack_every: options.number("ack-every", 0),
            h2_frame: options.number("h2-frame", 0) as u32,
            io_thread: options.number("io-thread", 0) == 1,
            nodelay: options.number("nodelay", 1) == 1,
            mode,
        }
    }

    fn limits(&self) -> PeerTransportLimits {
        let mut limits = PeerTransportLimits {
            max_streams_per_connection: self.streams,
            ..PeerTransportLimits::default()
        };
        if self.connection_window > 0 {
            limits.max_connection_body_bytes = self.connection_window as usize;
        }
        if self.carrier().is_some() {
            if self.stream_window > 0 {
                limits.stream_window_bytes = self.stream_window as usize;
            }
            if self.bbr {
                limits.congestion = PeerCongestion::Bbr;
            }
        }
        limits
    }

    /// The peer transport's own QUIC settings, or the same with the changes
    /// asked for.
    fn quic(&self, limits: &PeerTransportLimits) -> Option<Arc<quinn::TransportConfig>> {
        // The relays' own transport takes BBR from its limits. Its other
        // settings stay, credit that streams share among them.
        let changed = self.stream_window > 0
            || (self.bbr && self.carrier().is_none())
            || !self.gso
            || self.mtu != 1452
            || self.initial_mtu != 1200
            || self.ack_every > 0;
        if !changed {
            return None;
        }
        let mut quic = quinn::TransportConfig::default();
        quic.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(limits.effective_liveness_timeout()).expect("idle"),
        ))
        .keep_alive_interval(Some(limits.effective_keep_alive_interval()))
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(self.streams as u32))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(16))
        .enable_segmentation_offload(self.gso)
        .initial_mtu(self.initial_mtu);
        let mut discovery = quinn::MtuDiscoveryConfig::default();
        discovery.upper_bound(self.mtu);
        quic.mtu_discovery_config(Some(discovery));
        if self.stream_window > 0 {
            quic.stream_receive_window(quinn::VarInt::from_u64(self.stream_window).expect("var"));
        }
        if self.bbr {
            quic.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        if self.ack_every > 0 {
            let mut acks = quinn::AckFrequencyConfig::default();
            acks.ack_eliciting_threshold(quinn::VarInt::from_u64(self.ack_every).expect("var"));
            quic.ack_frequency_config(Some(acks));
        }
        Some(Arc::new(quic))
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
            Arc::new(quinn::TokioRuntime)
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
    H2(h2::SendStream<Bytes>),
    H1(Option<mpsc::Sender<Bytes>>),
}

impl Send {
    pub async fn send(&mut self, chunk: Bytes) -> Result<(), Error> {
        match self {
            Self::H3Client(stream) => stream.send_chunk(chunk).await?,
            Self::H3Server(stream) => stream.send_chunk(chunk).await?,
            Self::H2(stream) => timeout(OPERATION, send_h2(stream, chunk)).await??,
            Self::H1(sender) => timeout(OPERATION, sender.as_ref().ok_or("finished")?.send(chunk))
                .await?
                .map_err(|_| "closed")?,
        }
        Ok(())
    }

    pub async fn finish(&mut self) -> Result<(), Error> {
        match self {
            Self::H3Client(stream) => stream.finish().await?,
            Self::H3Server(stream) => stream.finish().await?,
            Self::H2(stream) => stream.send_data(Bytes::new(), true)?,
            Self::H1(sender) => drop(sender.take()),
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

impl Receive {
    pub async fn head(&mut self) -> Result<(), Error> {
        let status = match self {
            Self::H3Client(stream) => stream.recv_response().await?.status(),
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
            Self::H3Client(stream) => Ok(stream.recv_chunk().await?.map(|part| part.into_bytes())),
            Self::H3Server(stream) => Ok(stream.recv_chunk().await?.map(|part| part.into_bytes())),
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

/// One for each run, so its size does not matter.
#[allow(clippy::large_enum_variant)]
enum Pool {
    H3(PeerClient, PeerDestination),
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
    pub dials: AtomicUsize,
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
    pub fn new(options: &Options, peer: SocketAddr) -> Result<Self, Error> {
        let tuning = Tuning::new(options);
        let pem = Pem::read(options)?;
        let alpn: &[u8] = if tuning.h2() { b"h2" } else { b"http/1.1" };
        let tls = (tuning.mode != "h3" && tuning.secure())
            .then(|| pem.tls(alpn))
            .transpose()?
            .map(|(_, client)| tokio_rustls::TlsConnector::from(Arc::new(client)));
        let pool = match tuning.mode.as_str() {
            "h3" => {
                let limits = tuning.limits();
                let mut config = load_peer_client_config_from_pem(&pem.chain, &pem.key, &pem.ca)?;
                limits.apply_to_client_config(&mut config)?;
                if let Some(quic) = tuning.quic(&limits) {
                    config.transport_config(quic);
                }
                let mut endpoint = endpoint(None, ([0, 0, 0, 0], 0).into(), &tuning)?;
                endpoint.set_default_client_config(config);
                Pool::H3(
                    PeerClient::new_with_pin_provider(endpoint, pem.pins()?, limits)?,
                    PeerDestination::new(peer, "localhost"),
                )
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
                let mut config = load_peer_client_config_from_pem(&pem.chain, &pem.key, &pem.ca)?;
                limits.apply_to_client_config(&mut config)?;
                let mut endpoint = endpoint(None, ([0, 0, 0, 0], 0).into(), &tuning)?;
                endpoint.set_default_client_config(config);
                Pool::H3(
                    PeerClient::new_with_pin_provider(endpoint, pem.pins()?, limits)?
                        .with_carriers(&[carrier], pem.identity()?.tcp_client_config(&pem.ca)?)?,
                    PeerDestination::new(peer, "localhost"),
                )
            }
        };
        Ok(Self {
            tuning,
            peer,
            tls,
            pool,
            dials: AtomicUsize::new(0),
        })
    }

    async fn tcp(&self) -> Result<Box<dyn Io>, Error> {
        self.dials.fetch_add(1, Ordering::Relaxed);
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
        Ok(())
    }

    pub async fn open(&self, path: &str) -> Result<Exchange, Error> {
        let request = Request::builder()
            .method("POST")
            .header("content-type", "application/octet-stream");
        match &self.pool {
            Pool::H3(client, destination) => {
                let connection = client.connect(destination.clone()).await?;
                let stream = connection
                    .open(request.uri(format!("https://localhost{path}")).body(())?)
                    .await?;
                let (send, receive) = stream.split();
                Ok(Exchange {
                    send: Send::H3Client(send),
                    receive: Receive::H3Client(receive),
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
    let tuning = Tuning::new(options);
    let pem = Pem::read(options)?;
    let carrier = tuning.carrier();
    if tuning.mode == "h3" || carrier.is_some() {
        let limits = tuning.limits();
        let mut config = load_peer_server_config_from_pem(&pem.chain, &pem.key, &pem.ca)?;
        limits.apply_to_server_config(&mut config)?;
        if let Some(quic) = tuning.quic(&limits) {
            config.transport_config(quic);
        }
        let server = PeerServer::new_with_pin_provider(
            endpoint(Some(config), listen, &tuning)?,
            pem.pins()?,
            limits,
            |_: &TlsIdentity, _: &Request<()>| true,
            |_: TlsIdentity, request: Request<()>, mut stream: PeerServerStream| async move {
                let path = request.uri().to_string();
                let head = Response::new(());
                stream.send_response(head).await?;
                let (send, receive) = stream.split();
                let _ = load::answer(&path, Send::H3Server(send), Receive::H3Server(receive)).await;
                Ok(())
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
            let path = request.uri().to_string();
            let send = respond.send_response(Response::new(()), false)?;
            load::answer(&path, Send::H2(send), Receive::H2(request.into_body())).await
        });
    }
    Ok(())
}

async fn serve_h1(stream: Box<dyn Io>) -> Result<(), Error> {
    let service = hyper::service::service_fn(|request: Request<Incoming>| async move {
        let path = request.uri().to_string();
        let (chunks, body) = channel_body();
        tokio::spawn(async move {
            load::answer(
                &path,
                Send::H1(Some(chunks)),
                Receive::H1(request.into_body()),
            )
            .await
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
