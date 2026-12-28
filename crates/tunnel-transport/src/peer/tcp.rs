//! Relay peer connections over TCP.
//!
//! Every carrier ends in the same thing: mutual TLS 1.3 with the relays' own
//! peer certificates, and HTTP/2 inside it carrying one stream per request.
//! They differ only in what a network in between sees:
//!
//! | Carrier | On the wire |
//! | --- | --- |
//! | `http2` | TLS, then HTTP/2 |
//! | `http1` | TLS, then one HTTP/1.1 WebSocket |
//! | `http2-plain` | unencrypted HTTP/2 with one long request |
//! | `http1-plain` | one unencrypted HTTP/1.1 WebSocket |
//!
//! The two plain carriers put the relays' TLS *inside* the unencrypted HTTP
//! exchange. A platform can route, terminate or re-encrypt the outside; the
//! relays still prove who they are to each other, end to end, with the same
//! certificates, pins, rotation and revocation as over HTTP/3, and nothing
//! in between can read or change what they send. So a carrier is a routing
//! choice and never a security one: forcing another one gains an attacker
//! nothing.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
use futures_util::{Sink, Stream};
use http::{Request, Response, StatusCode};
use mesh_transport::requests::RequestGuard;
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpSocket, TcpStream},
    task::JoinSet,
    time::{Instant, sleep_until, timeout_at},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::WebSocketConfig},
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use tunnel_tcp_start::PathReader;

use super::{
    ConnectionDrain, DiagnosticsSlot, DrainEvent, FORCED_JOIN_GRACE, PeerConnectionDrain,
    PeerDestination, PeerRequestHandler, PeerRequestPolicy, PeerServerConnectionDiagnostics,
    PeerServerStream, PeerShutdownMode, PeerTransportError, PeerTransportLimits, Places,
    PlannedDrainSignal, PlannedDrainStep, SharedPeerPins, VerifyPinSnapshot,
    drain_peer_tasks_without_recording_task_errors, join_handle_until, join_handle_until_bounded,
    map_probe_error, request_outcome, spawn_pin_watcher, stream_budgets,
    wire::{H2Body, H2Reply, ServerRx, ServerTx},
};
use crate::{
    peer_silence::{self, LastLook, PeerSilence, Unanswered},
    tls::{TlsIdentity, parse_leaf_identity},
};

/// Where a plain or HTTP/1.1 carrier opens its tunnel.
const TUNNEL_PATH: &str = "/internal/v1/peer/tunnel";
/// Names what is inside the tunnel, so another service on the same address
/// is never mistaken for a relay.
const TUNNEL_PROTOCOL: &str = "agentuplink-peer.v1";
const H2_ALPN: &[u8] = b"h2";
const H1_ALPN: &[u8] = b"http/1.1";
/// The most a WebSocket message carries. Smaller ones cost framing; larger
/// ones only wait longer in a proxy.
const MESSAGE_BYTES: usize = 64 * 1024;
/// Unsent bytes the kernel takes before a socket stops being writable.
///
/// All of a peer's requests share the connection, so whatever is already in
/// the kernel goes out ahead of the next small request. Linux would otherwise
/// take megabytes. HTTP/2 keeps the rest and interleaves the streams.
const UNSENT_BYTES: u32 = 128 * 1024;

/// How one relay reaches another.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PeerCarrier {
    /// HTTP/3 over QUIC. The default.
    #[default]
    Http3,
    /// HTTP/2 over TLS on TCP.
    Http2,
    /// One HTTP/1.1 WebSocket over TLS on TCP.
    Http1,
    /// Unencrypted HTTP/2 on TCP, with the relays' TLS inside it.
    Http2Plain,
    /// One unencrypted HTTP/1.1 WebSocket on TCP, with the relays' TLS
    /// inside it.
    Http1Plain,
}

impl PeerCarrier {
    /// Every carrier, in the order the documentation lists them.
    pub const ALL: [Self; 5] = [
        Self::Http3,
        Self::Http2,
        Self::Http1,
        Self::Http2Plain,
        Self::Http1Plain,
    ];

    /// The name used in configuration and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http3 => "http3",
            Self::Http2 => "http2",
            Self::Http1 => "http1",
            Self::Http2Plain => "http2-plain",
            Self::Http1Plain => "http1-plain",
        }
    }

    /// Whether the outside of the connection is unencrypted HTTP.
    #[must_use]
    pub const fn is_plain(self) -> bool {
        matches!(self, Self::Http2Plain | Self::Http1Plain)
    }
}

impl fmt::Display for PeerCarrier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A carrier name this version does not know.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("must be one of http3, http2, http1, http2-plain or http1-plain")]
pub struct UnknownPeerCarrier;

impl FromStr for PeerCarrier {
    type Err = UnknownPeerCarrier;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|carrier| carrier.as_str() == name)
            .ok_or(UnknownPeerCarrier)
    }
}

/// The dialling relay's TLS settings for a TCP carrier.
#[derive(Clone)]
pub(super) struct TcpDialer {
    carrier: PeerCarrier,
    /// Where connections come from, or `None` for the system's choice.
    source: Option<IpAddr>,
    /// Offers HTTP/2 when it is the outermost or innermost HTTP, HTTP/1.1
    /// when a WebSocket runs inside it.
    tls: TlsConnector,
    count_path: bool,
}

impl TcpDialer {
    pub(super) fn new(
        carrier: PeerCarrier,
        source: Option<IpAddr>,
        mut tls: rustls::ClientConfig,
        count_path: bool,
    ) -> Result<Self, PeerTransportError> {
        let alpn = match carrier {
            PeerCarrier::Http3 => return Err(PeerTransportError::InvalidLimits),
            PeerCarrier::Http1 => H1_ALPN,
            PeerCarrier::Http2 | PeerCarrier::Http2Plain | PeerCarrier::Http1Plain => H2_ALPN,
        };
        tls.alpn_protocols = vec![alpn.to_vec()];
        Ok(Self {
            carrier,
            source: source.filter(|source| !source.is_unspecified()),
            tls: TlsConnector::from(Arc::new(tls)),
            count_path,
        })
    }

    /// Connect to `destination` and prove both identities. The caller bounds
    /// the time and checks the identity against its pins.
    pub(super) async fn dial(
        &self,
        destination: &PeerDestination,
        limits: &PeerTransportLimits,
    ) -> Result<(Watched, TlsIdentity), PeerTransportError> {
        let reached = async {
            let stream = self
                .connect(destination.address)
                .await
                .map_err(connection_error)?;
            tune(&stream, limits);
            let path = path_reader(&stream, self.count_path);
            let (io, identity) = self.secure(stream, destination).await?;
            Ok((io.on(path), identity))
        };
        // The likeliest cause is a peer that does not accept the carrier, so
        // the error names it.
        reached.await.map_err(|error| match error {
            PeerTransportError::Quic(error) => connection_error(format_args!(
                "could not reach the peer over {}: {error}",
                self.carrier
            )),
            error => error,
        })
    }

    async fn connect(&self, address: SocketAddr) -> std::io::Result<TcpStream> {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        if let Some(source) = self.source
            && source.is_ipv4() == address.is_ipv4()
        {
            socket.bind(SocketAddr::new(source, 0))?;
        }
        socket.connect(address).await
    }

    /// What this dialer reaches every destination over.
    pub(super) const fn carrier(&self) -> PeerCarrier {
        self.carrier
    }

    /// Put the carrier and the relays' TLS on a connected stream.
    async fn secure(
        &self,
        stream: TcpStream,
        destination: &PeerDestination,
    ) -> Result<(Watched, TlsIdentity), PeerTransportError> {
        let outside: BoxIo = match self.carrier {
            PeerCarrier::Http2Plain => open_plain_h2(stream, destination).await?,
            PeerCarrier::Http1Plain => open_websocket(stream, destination).await?,
            PeerCarrier::Http3 | PeerCarrier::Http2 | PeerCarrier::Http1 => Box::new(stream),
        };
        let name = ServerName::try_from(destination.server_name.clone())
            .map_err(|_| PeerTransportError::Quic("invalid peer server name".to_owned()))?;
        let secured = self
            .tls
            .connect(name, outside)
            .await
            .map_err(connection_error)?;
        let identity = identity(secured.get_ref().1.peer_certificates())?;
        let inside: BoxIo = if self.carrier == PeerCarrier::Http1 {
            // Never speak on behalf of an unapproved peer: the caller checks
            // the pin before it sends a request, and this handshake carries
            // nothing but the fixed path.
            open_websocket(secured, destination).await?
        } else {
            Box::new(secured)
        };
        Ok((Watched::new(inside), identity))
    }
}

/// The accepting relay's TCP listener: one port that takes every carrier it
/// was told to accept, told apart by the first byte.
pub struct PeerTcpListener {
    listener: TcpListener,
    accepts: Arc<[PeerCarrier]>,
    /// TLS straight on TCP, for `http2` and `http1`.
    outer: TlsAcceptor,
    /// TLS inside a plain carrier: always HTTP/2.
    inner: TlsAcceptor,
    count_path: bool,
}

impl PeerTcpListener {
    /// Accept `carriers` on `listener`. `tls` is the relay's peer server
    /// configuration ([`crate::RotatingPeerIdentity::tcp_server_config`]).
    /// [`PeerCarrier::Http3`] in the list is ignored: the QUIC endpoint
    /// serves it.
    #[must_use]
    pub fn new(listener: TcpListener, tls: rustls::ServerConfig, carriers: &[PeerCarrier]) -> Self {
        let accepts: Arc<[PeerCarrier]> = carriers
            .iter()
            .copied()
            .filter(|carrier| *carrier != PeerCarrier::Http3)
            .collect();
        let mut outer = tls.clone();
        outer.alpn_protocols = [(PeerCarrier::Http2, H2_ALPN), (PeerCarrier::Http1, H1_ALPN)]
            .into_iter()
            .filter(|(carrier, _)| accepts.contains(carrier))
            .map(|(_, alpn)| alpn.to_vec())
            .collect();
        let mut inner = tls;
        inner.alpn_protocols = vec![H2_ALPN.to_vec()];
        Self {
            listener,
            accepts,
            outer: TlsAcceptor::from(Arc::new(outer)),
            inner: TlsAcceptor::from(Arc::new(inner)),
            count_path: false,
        }
    }

    /// Collect TCP packet counts for the relay's opt-in link measurements.
    #[must_use]
    pub fn with_path_counts(mut self) -> Self {
        self.count_path = true;
        self
    }

    pub(super) const fn counts_paths(&self) -> bool {
        self.count_path
    }

    /// The bound address.
    ///
    /// # Errors
    /// The socket has none.
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }

    pub(super) async fn accept(&self) -> std::io::Result<Incoming> {
        let (stream, peer) = self.listener.accept().await?;
        Ok(Incoming {
            peer: peer.ip(),
            stream,
            accepts: self.accepts.clone(),
            outer: self.outer.clone(),
            inner: self.inner.clone(),
            count_path: self.count_path,
        })
    }
}

/// A TCP connection that has not proved anything yet.
pub(super) struct Incoming {
    pub(super) peer: std::net::IpAddr,
    stream: TcpStream,
    accepts: Arc<[PeerCarrier]>,
    outer: TlsAcceptor,
    inner: TlsAcceptor,
    count_path: bool,
}

/// A connection whose peer proved its identity.
pub(super) struct Established {
    io: Watched,
    identity: TlsIdentity,
    server_name: Option<String>,
    carrier: PeerCarrier,
}

impl Incoming {
    /// Find the carrier and complete its handshakes. The caller bounds the
    /// time.
    pub(super) async fn establish(
        self,
        limits: &PeerTransportLimits,
    ) -> Result<Established, PeerTransportError> {
        let Self {
            peer: _,
            stream,
            accepts,
            outer,
            inner,
            count_path,
        } = self;
        tune(&stream, limits);
        let path = path_reader(&stream, count_path);
        let mut first = [0_u8; 1];
        if stream.peek(&mut first).await.map_err(connection_error)? == 0 {
            return Err(PeerTransportError::Cancelled);
        }
        let allowed = |carrier: PeerCarrier| {
            if accepts.contains(&carrier) {
                Ok(carrier)
            } else {
                Err(PeerTransportError::Quic(format!(
                    "a peer tried {carrier}, which this relay does not accept"
                )))
            }
        };
        let (outside, carrier): (BoxIo, _) = match first[0] {
            // A TLS handshake record.
            0x16 => {
                let secured = outer.accept(stream).await.map_err(connection_error)?;
                let session = secured.get_ref().1;
                let identity = identity(session.peer_certificates())?;
                let server_name = session.server_name().map(str::to_owned);
                let (io, carrier): (BoxIo, _) = if session.alpn_protocol() == Some(H1_ALPN) {
                    let carrier = allowed(PeerCarrier::Http1)?;
                    (accept_websocket(secured).await?, carrier)
                } else {
                    let carrier = allowed(PeerCarrier::Http2)?;
                    (Box::new(secured), carrier)
                };
                return Ok(Established {
                    io: Watched::new(io).on(path),
                    identity,
                    server_name,
                    carrier,
                });
            }
            b'G' => {
                let carrier = allowed(PeerCarrier::Http1Plain)?;
                (accept_websocket(stream).await?, carrier)
            }
            b'P' => {
                let carrier = allowed(PeerCarrier::Http2Plain)?;
                (accept_plain_h2(stream).await?, carrier)
            }
            _ => {
                return Err(PeerTransportError::Quic(
                    "a peer connection is neither TLS nor HTTP".to_owned(),
                ));
            }
        };
        let secured = inner.accept(outside).await.map_err(connection_error)?;
        let session = secured.get_ref().1;
        Ok(Established {
            identity: identity(session.peer_certificates())?,
            server_name: session.server_name().map(str::to_owned),
            io: Watched::new(Box::new(secured)).on(path),
            carrier,
        })
    }
}

/// Where the system says how the connection does. Nothing depends on it but
/// the choice of a carrier.
fn path_reader(stream: &TcpStream, enabled: bool) -> Option<Arc<PathReader>> {
    if !enabled {
        return None;
    }
    PathReader::new(stream).ok().map(Arc::new)
}

fn connection_error(error: impl fmt::Display) -> PeerTransportError {
    PeerTransportError::Quic(error.to_string())
}

fn identity(
    certificates: Option<&[rustls::pki_types::CertificateDer<'static>]>,
) -> Result<TlsIdentity, PeerTransportError> {
    let certificates = certificates.ok_or_else(|| {
        PeerTransportError::Authentication("the peer sent no certificate".to_owned())
    })?;
    parse_leaf_identity(certificates)
        .map_err(|error| PeerTransportError::Authentication(error.to_string()))
}

/// Set what only this end needs. Each is a preference: a system without one
/// keeps its own behaviour.
fn tune(stream: &TcpStream, limits: &PeerTransportLimits) {
    let _ = stream.set_nodelay(true);
    #[cfg(target_os = "linux")]
    {
        let socket = socket2::SockRef::from(stream);
        let _ = socket.set_tcp_notsent_lowat(UNSENT_BYTES);
        if limits.congestion == super::PeerCongestion::Bbr
            && let Err(error) = socket.set_tcp_congestion(b"bbr")
        {
            tracing::debug!(%error, "this system does not offer BBR to TCP");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (UNSENT_BYTES, limits);
}

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
type BoxIo = Box<dyn Io>;

/// The end of a connection this side has finished with.
///
/// Closing a socket that still has unread bytes resets it, and the reset can
/// destroy answers the peer has not read yet. So does whatever the peer sends
/// to a closed one, such as room for more, while the network still brings it
/// the last answer. So this side says it is done, then reads and drops what
/// arrives until the peer closes too, or has been silent for so long that it
/// counts as gone.
#[derive(Default)]
enum Ending {
    #[default]
    Open,
    Lingering(Pin<Box<tokio::time::Sleep>>),
    Done,
}

/// When anything last arrived, in milliseconds since the connection began, and
/// how often something was read and written.
#[derive(Clone)]
struct Heard {
    began: Instant,
    last: Arc<AtomicU64>,
    reads: Arc<AtomicU64>,
    writes: Arc<AtomicU64>,
}

impl Heard {
    fn new() -> Self {
        Self {
            began: Instant::now(),
            last: Arc::default(),
            reads: Arc::default(),
            writes: Arc::default(),
        }
    }

    fn note(&self) {
        let now = u64::try_from(self.began.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.store(now, Ordering::Relaxed);
        self.reads.fetch_add(1, Ordering::Relaxed);
    }

    fn last(&self) -> Instant {
        self.began + Duration::from_millis(self.last.load(Ordering::Relaxed))
    }
}

/// A connection that notes when it reads, so a peer that went silent is
/// told apart from one whose answer to a ping waits behind its data.
pub(super) struct Watched {
    io: BoxIo,
    heard: Heard,
    ending: Ending,
    /// How long a peer may be silent when this side has finished.
    patience: Duration,
    path: Option<Arc<PathReader>>,
}

impl Watched {
    fn new(io: BoxIo) -> Self {
        Self {
            io,
            heard: Heard::new(),
            ending: Ending::Open,
            patience: super::PEER_LIVENESS_TIMEOUT,
            path: None,
        }
    }

    fn on(mut self, path: Option<Arc<PathReader>>) -> Self {
        self.path = path;
        self
    }
}

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.io).poll_read(context, buffer);
        if buffer.filled().len() > before {
            self.heard.note();
        }
        result
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.heard.writes.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut self.io).poll_write(context, bytes)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        parts: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.heard.writes.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut self.io).poll_write_vectored(context, parts)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.ending {
                Ending::Open => {
                    ready!(Pin::new(&mut this.io).poll_shutdown(context))?;
                    this.ending = Ending::Lingering(Box::pin(tokio::time::sleep(this.patience)));
                }
                Ending::Lingering(limit) => {
                    let mut dropped = [0_u8; 4096];
                    let mut buffer = ReadBuf::new(&mut dropped);
                    let ended = match Pin::new(&mut this.io).poll_read(context, &mut buffer) {
                        Poll::Ready(Ok(())) => {
                            limit.as_mut().reset(Instant::now() + this.patience);
                            buffer.filled().is_empty()
                        }
                        Poll::Ready(Err(_)) => true,
                        Poll::Pending => {
                            ready!(limit.as_mut().poll(context));
                            true
                        }
                    };
                    if ended {
                        this.ending = Ending::Done;
                    }
                }
                Ending::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// Bytes read from a message-oriented carrier and not yet handed on.
#[derive(Default)]
struct Unread(Bytes);

impl Unread {
    fn fill(&mut self, buffer: &mut ReadBuf<'_>) -> bool {
        let length = self.0.len().min(buffer.remaining());
        buffer.put_slice(&self.0[..length]);
        self.0.advance(length);
        length > 0
    }
}

/// Whether the peer ended the connection, however abruptly. A network that no
/// longer reaches it shows as something else.
fn is_a_close(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{HostUnreachable, NetworkUnreachable, TimedOut};
    !matches!(
        error.kind(),
        TimedOut | HostUnreachable | NetworkUnreachable
    )
}

/// Keeps what the socket below said.
fn websocket_error(error: tokio_tungstenite::tungstenite::Error) -> std::io::Error {
    match error {
        tokio_tungstenite::tungstenite::Error::Io(error) => error,
        error => std::io::Error::other(error),
    }
}

/// The two directions of a WebSocket as one byte stream.
struct WebSocketIo<S> {
    socket: WebSocketStream<S>,
    unread: Unread,
}

/// One TLS record. The library fills the whole buffer with zeros before every
/// read and keeps it for as long as the connection lasts. Its default of
/// 128 KiB carries large bodies no faster; 4 KiB costs them speed without TLS.
const READ_BYTES: usize = 16 * 1024;

fn websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(READ_BYTES)
        .max_message_size(Some(2 * MESSAGE_BYTES))
        .max_frame_size(Some(2 * MESSAGE_BYTES))
        .write_buffer_size(0)
}

impl<S: Io> AsyncRead for WebSocketIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if buffer.remaining() == 0 || self.unread.fill(buffer) {
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.socket).poll_next(context)) {
                Some(Ok(Message::Binary(bytes))) => self.unread.0 = bytes,
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Text(_))) => {
                    return Poll::Ready(Err(std::io::ErrorKind::InvalidData.into()));
                }
                Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(())),
                Some(Err(error)) => return Poll::Ready(Err(websocket_error(error))),
            }
        }
    }
}

impl<S: Io> AsyncWrite for WebSocketIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut socket = Pin::new(&mut self.socket);
        ready!(socket.as_mut().poll_ready(context)).map_err(websocket_error)?;
        let length = bytes.len().min(MESSAGE_BYTES);
        let message = Message::Binary(Bytes::copy_from_slice(&bytes[..length]));
        socket.start_send(message).map_err(websocket_error)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket)
            .poll_flush(context)
            .map_err(websocket_error)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket)
            .poll_close(context)
            .map_err(websocket_error)
    }
}

async fn open_websocket<S: Io + 'static>(
    stream: S,
    destination: &PeerDestination,
) -> Result<BoxIo, PeerTransportError> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut request = format!("ws://{}{TUNNEL_PATH}", destination.server_name)
        .into_client_request()
        .map_err(connection_error)?;
    request.headers_mut().insert(
        http::header::SEC_WEBSOCKET_PROTOCOL,
        http::HeaderValue::from_static(TUNNEL_PROTOCOL),
    );
    // tungstenite refuses an answer without the protocol it asked for.
    let (socket, _) =
        tokio_tungstenite::client_async_with_config(request, stream, Some(websocket_config()))
            .await
            .map_err(connection_error)?;
    Ok(Box::new(WebSocketIo {
        socket,
        unread: Unread::default(),
    }))
}

async fn accept_websocket<S: Io + 'static>(stream: S) -> Result<BoxIo, PeerTransportError> {
    use tokio_tungstenite::tungstenite::handshake::server::{
        ErrorResponse, Request as Upgrade, Response as Answer,
    };
    #[allow(clippy::result_large_err)]
    let check = |request: &Upgrade, mut answer: Answer| -> Result<Answer, ErrorResponse> {
        let asked = request
            .headers()
            .get(http::header::SEC_WEBSOCKET_PROTOCOL)
            .is_some_and(|protocol| protocol == TUNNEL_PROTOCOL);
        if request.uri().path() != TUNNEL_PATH || !asked {
            let mut refusal = ErrorResponse::new(None);
            *refusal.status_mut() = StatusCode::NOT_FOUND;
            return Err(refusal);
        }
        answer.headers_mut().insert(
            http::header::SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static(TUNNEL_PROTOCOL),
        );
        Ok(answer)
    };
    let socket =
        tokio_tungstenite::accept_hdr_async_with_config(stream, check, Some(websocket_config()))
            .await
            .map_err(connection_error)?;
    Ok(Box::new(WebSocketIo {
        socket,
        unread: Unread::default(),
    }))
}

/// One long HTTP/2 exchange as a byte stream. The relays' own HTTP/2 inside
/// it does the flow control, so this one's windows are as wide as they go
/// and what waits here is bounded by the windows inside.
struct PlainH2Io {
    send: h2::SendStream<Bytes>,
    receive: h2::RecvStream,
    unread: Unread,
    /// Drives the outer connection for as long as the stream is in use.
    _connection: AbortOnDropHandle<()>,
}

const PLAIN_H2_WINDOW: u32 = (1 << 31) - 1;

fn h2_io_error(error: h2::Error) -> std::io::Error {
    if error.is_io() {
        error
            .into_io()
            .unwrap_or_else(|| std::io::ErrorKind::ConnectionAborted.into())
    } else {
        std::io::Error::other(error)
    }
}

impl AsyncRead for PlainH2Io {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if buffer.remaining() == 0 || self.unread.fill(buffer) {
                return Poll::Ready(Ok(()));
            }
            match ready!(self.receive.poll_data(context)) {
                Some(Ok(bytes)) => {
                    self.receive
                        .flow_control()
                        .release_capacity(bytes.len())
                        .map_err(h2_io_error)?;
                    self.unread.0 = bytes;
                }
                Some(Err(error)) => return Poll::Ready(Err(h2_io_error(error))),
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for PlainH2Io {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(bytes.len().min(MESSAGE_BYTES));
        let capacity = if self.send.capacity() > 0 {
            self.send.capacity()
        } else {
            match ready!(self.send.poll_capacity(context)) {
                Some(Ok(capacity)) => capacity,
                Some(Err(error)) => return Poll::Ready(Err(h2_io_error(error))),
                None => return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            }
        };
        let length = capacity.min(bytes.len());
        self.send
            .send_data(Bytes::copy_from_slice(&bytes[..length]), false)
            .map_err(h2_io_error)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // The connection's own task writes and flushes.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

async fn open_plain_h2(
    stream: TcpStream,
    destination: &PeerDestination,
) -> Result<BoxIo, PeerTransportError> {
    let (sender, connection) = h2::client::Builder::new()
        .initial_window_size(PLAIN_H2_WINDOW)
        .initial_connection_window_size(PLAIN_H2_WINDOW)
        .max_send_buffer_size(2 * MESSAGE_BYTES)
        .enable_push(false)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(connection_error)?;
    let connection = AbortOnDropHandle::new(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let request = Request::post(format!("http://{}{TUNNEL_PATH}", destination.server_name))
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .header(http::header::SEC_WEBSOCKET_PROTOCOL, TUNNEL_PROTOCOL)
        .body(())
        .map_err(connection_error)?;
    let (response, send) = sender
        .ready()
        .await
        .map_err(connection_error)?
        .send_request(request, false)
        .map_err(connection_error)?;
    let response = response.await.map_err(connection_error)?;
    if response.status() != StatusCode::OK
        || response.headers().get(http::header::SEC_WEBSOCKET_PROTOCOL)
            != Some(&http::HeaderValue::from_static(TUNNEL_PROTOCOL))
    {
        return Err(PeerTransportError::Quic(format!(
            "the address answered {} instead of a relay",
            response.status()
        )));
    }
    Ok(Box::new(PlainH2Io {
        send,
        receive: response.into_body(),
        unread: Unread::default(),
        _connection: connection,
    }))
}

async fn accept_plain_h2(stream: TcpStream) -> Result<BoxIo, PeerTransportError> {
    let mut connection = h2::server::Builder::new()
        .initial_window_size(PLAIN_H2_WINDOW)
        .initial_connection_window_size(PLAIN_H2_WINDOW)
        .max_send_buffer_size(2 * MESSAGE_BYTES)
        .max_concurrent_streams(1)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(connection_error)?;
    let (request, mut reply) = connection
        .accept()
        .await
        .ok_or(PeerTransportError::Cancelled)?
        .map_err(connection_error)?;
    let asked = request
        .headers()
        .get(http::header::SEC_WEBSOCKET_PROTOCOL)
        .is_some_and(|protocol| protocol == TUNNEL_PROTOCOL);
    if request.uri().path() != TUNNEL_PATH || !asked {
        reply.send_reset(h2::Reason::REFUSED_STREAM);
        return Err(PeerTransportError::PolicyRejected);
    }
    let answer = Response::builder()
        .header(http::header::SEC_WEBSOCKET_PROTOCOL, TUNNEL_PROTOCOL)
        .body(())
        .map_err(connection_error)?;
    let send = reply
        .send_response(answer, false)
        .map_err(connection_error)?;
    let connection = AbortOnDropHandle::new(tokio::spawn(async move {
        // One tunnel to a connection: anything else is refused by the
        // stream limit, or dropped here.
        while let Some(Ok(_)) = connection.accept().await {}
    }));
    Ok(Box::new(PlainH2Io {
        send,
        receive: request.into_body(),
        unread: Unread::default(),
        _connection: connection,
    }))
}

/// A TCP peer connection as its owner sees it: something to close, and
/// whether it has ended.
#[derive(Clone)]
pub(super) struct TcpLink {
    close: CancellationToken,
    ended: CancellationToken,
    heard: Heard,
    path: Option<Arc<PathReader>>,
}

impl TcpLink {
    fn new(heard: Heard, path: Option<Arc<PathReader>>) -> Self {
        Self {
            close: CancellationToken::new(),
            ended: CancellationToken::new(),
            heard,
            path,
        }
    }

    /// How often something has arrived.
    pub(super) fn received(&self) -> u64 {
        self.heard.reads.load(Ordering::Relaxed)
    }

    pub(super) fn path_reader(&self) -> Option<Arc<PathReader>> {
        self.path.clone()
    }

    pub(super) fn close(&self) {
        self.close.cancel();
    }

    pub(super) fn is_closed(&self) -> bool {
        self.close.is_cancelled() || self.ended.is_cancelled()
    }

    /// Local shutdown already wakes checkouts through the connection token.
    /// Also wake them when the driver itself ends.
    pub(super) fn closed(&self) -> impl Future<Output = ()> + '_ {
        self.ended.cancelled()
    }
}

/// The questions this side asks its peer: one HTTP/2 PING at a time.
///
/// TCP acknowledges for a peer that hangs, so only an answer from the relay
/// itself shows that it is there.
struct Questions {
    pings: h2::PingPong,
    waiting: bool,
}

impl Questions {
    /// Whether a question waits for its answer.
    fn waits(&mut self) -> bool {
        if self.waiting {
            let answered = futures_util::FutureExt::now_or_never(std::future::poll_fn(|context| {
                self.pings.poll_pong(context)
            }));
            self.waiting = answered.is_none();
        }
        self.waiting
    }

    fn ask(&mut self) {
        if !self.waits() {
            self.waiting = self.pings.send_ping(h2::Ping::opaque()).is_ok();
        }
    }
}

/// Resolve once nothing at all has arrived for the liveness timeout, asking
/// the peer for a sign of life in every quiet interval before that.  With
/// [`PeerSilence`] it is asked as soon as something was sent and nothing came
/// back, and given up as over HTTP/3 ([`crate::peer_silence`]).
async fn peer_vanished(
    pings: Option<h2::PingPong>,
    heard: Heard,
    interval: Duration,
    limit: Duration,
    silence: Option<(PeerSilence, LastLook)>,
) {
    let Some(pings) = pings else {
        return std::future::pending().await;
    };
    let mut questions = Questions {
        pings,
        waiting: false,
    };
    let Some((silence, last_look)) = silence else {
        loop {
            sleep_until((Instant::now() + interval).min(heard.last() + limit)).await;
            if heard.last().elapsed() >= limit {
                return;
            }
            questions.ask();
        }
    };
    let mut unanswered = Unanswered::default();
    let mut steps = tokio::time::interval(peer_silence::STEP);
    steps.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut asked = 0_u64;
    // The shortest way there and back, because one that was held up once would
    // otherwise be waited for that long again.
    let (mut asked_at, mut trip) = (Instant::now(), None);
    // The writes up to the last answered question need no other answer. The
    // question itself takes one or a few, the fewest seen so far.
    let (mut before, mut answered, mut cost) = (0, 0, u64::MAX);
    loop {
        steps.tick().await;
        let reads = heard.reads.load(Ordering::Relaxed);
        let writes = heard.writes.load(Ordering::Relaxed);
        let waited = questions.waiting;
        if questions.waits() {
            // Count the same outstanding PING at each look. Any read starts
            // the silence clock over, even if it was not the PONG. The next
            // look must still see a question. Unanswered supplies the RTT
            // allowance and the final grace without another wire PING.
            asked = asked.wrapping_add(1);
        } else {
            if waited {
                let took = asked_at.elapsed().saturating_sub(peer_silence::STEP);
                trip = Some(trip.map_or(took, |trip: Duration| trip.min(took)));
                cost = cost.min(writes.wrapping_sub(before));
                answered = before.wrapping_add(cost);
            }
            let quiet = heard.last().elapsed();
            if quiet >= interval || (quiet >= peer_silence::STEP && writes != answered) {
                questions.ask();
                asked_at = Instant::now();
                before = writes;
            }
        }
        let heard = unanswered.look(reads, asked, trip.unwrap_or_default(), &silence);
        last_look.publish(heard, reads);
        if heard == peer_silence::Heard::Gone {
            return;
        }
    }
}

type ClientDriver = Pin<Box<dyn Future<Output = Result<(), PeerTransportError>> + Send>>;

/// Start HTTP/2 on an authenticated connection the relay dialled.
///
/// This side can write its first frames, and requests after them, before the
/// peer has answered any. With `answered`, wait for that answer as well, which
/// takes one more round trip: a peer that stops after the TLS handshake must
/// not win over another carrier that works. The caller sets the deadline.
pub(super) async fn start_client(
    mut io: Watched,
    limits: &PeerTransportLimits,
    answered: bool,
    last_look: LastLook,
) -> Result<(h2::client::SendRequest<Bytes>, TcpLink, ClientDriver), PeerTransportError> {
    io.patience = limits.effective_liveness_timeout();
    let heard = io.heard.clone();
    let path = io.path.clone();
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .initial_window_size(window(limits.stream_window_bytes))
        .initial_connection_window_size(connection_window(limits))
        .max_send_buffer_size(limits.max_stream_body_bytes)
        .max_header_list_size(u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX))
        .max_frame_size(frame_bytes(limits))
        .initial_max_send_streams(limits.max_streams_per_connection);
    let (sender, mut connection) = builder
        .handshake::<_, Bytes>(io)
        .await
        .map_err(connection_error)?;
    let mut pings = connection.ping_pong();
    if let (true, Some(pings)) = (answered, &mut pings) {
        pings
            .send_ping(h2::Ping::opaque())
            .map_err(connection_error)?;
        std::future::poll_fn(|context| {
            if let Poll::Ready(pong) = pings.poll_pong(context) {
                return Poll::Ready(pong.map(|_| ()).map_err(connection_error));
            }
            Pin::new(&mut connection).poll(context).map(|ended| {
                Err(ended.map_or_else(connection_error, |()| {
                    PeerTransportError::H3("the peer closed before it answered".to_owned())
                }))
            })
        })
        .await?;
    }
    let link = TcpLink::new(heard.clone(), path);
    let vanished = peer_vanished(
        pings,
        heard,
        limits.effective_keep_alive_interval(),
        limits.effective_liveness_timeout(),
        limits.silence.map(|silence| (silence, last_look)),
    );
    let driven = link.clone();
    let driver = Box::pin(async move {
        let _ended = driven.ended.clone().drop_guard();
        tokio::select! {
            biased;
            () = driven.close.cancelled() => Ok(()),
            result = connection => result.map_err(connection_error),
            () = vanished => {
                tracing::warn!("closed a connection to a peer that stopped answering");
                Err(PeerTransportError::Timeout)
            }
        }
    });
    Ok((sender, link, driver))
}

fn window(bytes: usize) -> u32 {
    u32::try_from(bytes).map_or(PLAIN_H2_WINDOW, |bytes| bytes.min(PLAIN_H2_WINDOW))
}

/// Room for every stream to fill its own window. With less, a few streams that
/// nobody reads would use it up and hold back all the others. HTTP/3 has no
/// limit across its streams either.
fn connection_window(limits: &PeerTransportLimits) -> u32 {
    window(
        limits
            .stream_window_bytes
            .saturating_mul(limits.max_streams_per_connection),
    )
}

/// The largest DATA frame to receive: never more than one body chunk, which
/// is what a caller can be handed at once.
fn frame_bytes(limits: &PeerTransportLimits) -> u32 {
    const SMALLEST: usize = 1 << 14;
    const LARGEST: usize = (1 << 24) - 1;
    u32::try_from(limits.max_chunk_bytes.clamp(SMALLEST, LARGEST)).unwrap_or(1 << 14)
}

/// Serve one authenticated TCP peer connection, with the lifecycle an HTTP/3
/// one has: the same pin watcher, stream permits, planned drain and
/// diagnostics.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) async fn serve_connection<P, H>(
    established: Established,
    pin_provider: &SharedPeerPins,
    limits: &PeerTransportLimits,
    policy: Arc<P>,
    handler: Arc<H>,
    diagnostics_slot: Option<DiagnosticsSlot>,
    admission: Option<super::nearby::Admission>,
    cancel: CancellationToken,
    mode: PeerShutdownMode,
    planned: PlannedDrainSignal,
    deadline: Instant,
) -> Result<(), PeerTransportError>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    let Established {
        mut io,
        identity,
        server_name,
        carrier,
    } = established;
    io.patience = limits.effective_liveness_timeout();
    pin_provider
        .snapshot()
        .verify(&identity)
        .map_err(map_probe_error)?;
    let _link_admission = super::nearby::admit(admission, identity.role_id()).await?;
    let heard = io.heard.clone();
    let path = io.path.clone();
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(window(limits.stream_window_bytes))
        .initial_connection_window_size(connection_window(limits))
        .max_send_buffer_size(limits.max_stream_body_bytes)
        .max_header_list_size(u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX))
        .max_frame_size(frame_bytes(limits))
        .max_concurrent_streams(
            u32::try_from(limits.max_streams_per_connection).unwrap_or(u32::MAX),
        )
        // The peer is a relay we approved, and many of its callers can leave at
        // once.  h2's own bound of 20 ended the whole connection for that.
        // Each may hold its header, so this grows with the streams: see
        // docs/cluster.md.
        .max_pending_accept_reset_streams(8 * limits.max_streams_per_connection);
    // The same deadline as for everything before it, and a relay that stops
    // does not wait for a peer that says nothing.
    let mut connection = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        () = planned.draining(), if mode == PeerShutdownMode::PlannedDrain => return Ok(()),
        result = timeout_at(deadline, builder.handshake::<_, Bytes>(io)) => result
            .map_err(|_| PeerTransportError::Timeout)?
            .map_err(connection_error)?,
    };
    let link = TcpLink::new(heard.clone(), path);
    let _ended = link.ended.clone().drop_guard();
    let shared = super::PeerLink::Tcp(link.clone());
    let pin_watcher = spawn_pin_watcher(
        &identity,
        pin_provider,
        &shared,
        cancel.clone(),
        None,
        None,
        LastLook::default(),
    );
    let places = Places::new(limits);
    let diagnostics = diagnostics_slot.as_ref().and_then(|slot| {
        slot.diagnostics.register(
            slot,
            identity.role_id(),
            server_name,
            &shared,
            places.free.clone(),
            limits.max_streams_per_connection,
        )
    });
    tracing::debug!(%carrier, "accepted a relay peer connection over TCP");
    let vanished = peer_vanished(
        connection.ping_pong(),
        heard,
        limits.effective_keep_alive_interval(),
        limits.effective_liveness_timeout(),
        limits.silence.map(|silence| (silence, LastLook::default())),
    );
    tokio::pin!(vanished);
    let connection_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stream_cancel = cancel.child_token();
    let mut streams = JoinSet::new();
    let mut failure = None;
    let mut drain = ConnectionDrain::new(diagnostics.clone());

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = planned.draining(), if mode == PeerShutdownMode::PlannedDrain => {
                drain.on_event(DrainEvent::PlannedRequested);
                break;
            }
            () = &mut vanished => {
                failure = Some(PeerTransportError::Timeout);
                break;
            }
            // Before the next one: it holds its memory until then, and there may
            // always be a next one.
            Some(result) = streams.join_next() => match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::debug!(?error, "TCP peer stream closed"),
                Err(error) => {
                    failure = Some(PeerTransportError::Task(error));
                    break;
                }
            },
            request = connection.accept() => {
                let (request, mut reply) = match request {
                    Some(Ok(request)) => request,
                    Some(Err(error)) => {
                        failure = Some(connection_error(error));
                        break;
                    }
                    None => break,
                };
                if let Some(diagnostics) = &diagnostics {
                    diagnostics.requests.record_accepted();
                }
                let Some(place) = places.find() else {
                    if let Some(diagnostics) = &diagnostics {
                        diagnostics.requests.record_refused();
                    }
                    reply.send_reset(super::wire::busy());
                    continue;
                };
                let serve = {
                    let (identity, pin_provider) = (identity.clone(), pin_provider.clone());
                    let (policy, handler) = (policy.clone(), handler.clone());
                    let (diagnostics, planned) = (diagnostics.clone(), planned.clone());
                    let (cancel, limits) = (stream_cancel.child_token(), limits.clone());
                    let connection_bytes = connection_bytes.clone();
                    async move {
                        let gone = std::future::poll_fn(|context| {
                            reply.poll_reset(context).map(|_| ())
                        });
                        let Some(permit) = place.take(&cancel, gone).await else {
                            if let Some(diagnostics) = &diagnostics {
                                diagnostics.requests.record_refused();
                            }
                            reply.send_reset(super::wire::busy());
                            return Ok(());
                        };
                        let (head, body) = request.into_parts();
                        let stream = PeerServerStream::new(
                            ServerTx::H2(H2Reply::Head(reply)),
                            ServerRx::H2(Some(H2Body::new(body, limits.max_chunk_bytes))),
                            stream_budgets(&limits, connection_bytes, permit),
                            limits.idle_timeout,
                        );
                        serve_stream(
                            Request::from_parts(head, ()),
                            stream,
                            identity,
                            pin_provider,
                            policy,
                            handler,
                            diagnostics,
                            cancel,
                            planned,
                        )
                        .await
                    }
                };
                streams.spawn(serve);
            }
        }
    }

    let planned_deadline = match mode {
        PeerShutdownMode::PlannedDrain => planned.draining_deadline(),
        PeerShutdownMode::Emergency => None,
    };
    if drain.state() == PeerConnectionDrain::Serving {
        drain.on_event(DrainEvent::EmergencyRequested {
            planned_deadline_published: planned_deadline.is_some(),
        });
    }
    let deadline = planned_deadline.unwrap_or_else(|| Instant::now() + limits.drain_timeout);
    if matches!(drain.state(), PeerConnectionDrain::Planned(_)) {
        // GOAWAY first: admitted streams finish, and a request that raced it
        // is refused as not processed. The connection completes when its
        // last stream does.
        connection.graceful_shutdown();
        drain.on_event(DrainEvent::GoAwaySent);
        let wait = deadline
            .checked_sub(FORCED_JOIN_GRACE)
            .unwrap_or(deadline)
            .max(Instant::now());
        while drain.state() == PeerConnectionDrain::Planned(PlannedDrainStep::GoAwaySent) {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    failure.get_or_insert(PeerTransportError::Cancelled);
                    drain.on_event(DrainEvent::Emergency);
                }
                () = sleep_until(wait) => {
                    failure.get_or_insert(PeerTransportError::Timeout);
                    drain.on_event(DrainEvent::Deadline {
                        streams_outstanding: !streams.is_empty(),
                    });
                }
                request = connection.accept() => match request {
                    Some(Ok((_, mut reply))) => reply.send_reset(h2::Reason::REFUSED_STREAM),
                    // The peer leaves, as it was asked to, maybe before this
                    // side has written its last frame or let go of the
                    // requests. How that reads depends on the carrier. Its
                    // callers know what became of a request it had open.
                    Some(Err(error)) if error.get_io().is_some_and(is_a_close) => {
                        tracing::debug!(%error, "a relay peer left during a planned drain");
                        drain.on_event(DrainEvent::H3Complete);
                    }
                    Some(Err(error)) => {
                        failure.get_or_insert(connection_error(error));
                        drain.on_event(DrainEvent::H3Failed);
                    }
                    None => drain.on_event(DrainEvent::H3Complete),
                },
                Some(result) = streams.join_next() => {
                    if let Err(error) = result {
                        failure.get_or_insert(PeerTransportError::Task(error));
                    }
                }
            }
        }
        while drain.state() == PeerConnectionDrain::Planned(PlannedDrainStep::H3Complete) {
            tokio::select! {
                biased;
                () = sleep_until(wait) => {
                    failure.get_or_insert(PeerTransportError::Timeout);
                    drain.on_event(DrainEvent::Deadline { streams_outstanding: true });
                }
                result = streams.join_next() => match result {
                    Some(Ok(_)) => {}
                    Some(Err(error)) => {
                        failure.get_or_insert(PeerTransportError::Task(error));
                    }
                    None => drain.on_event(DrainEvent::StreamsReturned),
                },
            }
        }
    }
    let emergency = cancel.is_cancelled() && planned_deadline.is_none();
    stream_cancel.cancel();
    if failure.is_none() && planned_deadline.is_none() {
        // Say that this end is deliberate, as a QUIC close does, so the
        // dialling relay does not count it as a failure of the network.
        connection.abrupt_shutdown(h2::Reason::NO_ERROR);
        let _ = timeout_at(Instant::now() + FORCED_JOIN_GRACE, async {
            // A failed connection answers every call with its error.
            while let Some(Ok(_)) = connection.accept().await {}
        })
        .await;
    }
    // Closing the socket ends whatever is still using it.
    drop(connection);
    let joined = drain_peer_tasks_without_recording_task_errors(
        &mut streams,
        deadline,
        emergency,
        &mut failure,
        "peer-streams",
    )
    .await;
    drain.on_event(DrainEvent::TasksJoined(joined));
    cancel.cancel();
    let watcher = if planned_deadline.is_some() {
        join_handle_until_bounded(pin_watcher, deadline).await
    } else {
        join_handle_until(pin_watcher, deadline).await
    };
    match watcher {
        Some(Ok(())) => {}
        Some(Err(error)) => {
            failure.get_or_insert(PeerTransportError::Task(error));
        }
        None => {
            tracing::warn!("peer pin watcher exceeded drain timeout");
            failure.get_or_insert(PeerTransportError::Timeout);
            drain.on_event(DrainEvent::PinWatcherAbandoned);
        }
    }
    failure.map_or(Ok(()), Err)
}

/// Admit and run one request, with the checks and the order an HTTP/3 one
/// gets.
#[allow(clippy::too_many_arguments)]
async fn serve_stream<P, H>(
    request: Request<()>,
    mut stream: PeerServerStream,
    identity: TlsIdentity,
    pin_provider: SharedPeerPins,
    policy: Arc<P>,
    handler: Arc<H>,
    diagnostics: Option<Arc<PeerServerConnectionDiagnostics>>,
    cancel: CancellationToken,
    planned: PlannedDrainSignal,
) -> Result<(), PeerTransportError>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    let mut diagnostics =
        RequestGuard::new(diagnostics.as_ref().map(|connection| &connection.requests));
    let result = async {
        if !pin_provider.snapshot().contains(identity.spki_sha256()) {
            stream.cancel();
            cancel.cancel();
            return Err(PeerTransportError::Authentication(
                "peer SPKI pin was revoked".to_owned(),
            ));
        }
        if planned.admission_closed() {
            stream.refuse();
            return Ok(());
        }
        diagnostics.mark_active();
        if !policy.authorize(&identity, &request) {
            stream.cancel();
            return Err(PeerTransportError::PolicyRejected);
        }
        if !planned.begin_admission() {
            stream.refuse();
            return Ok(());
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => Ok(()),
            result = handler.handle(identity, request, stream) => result,
        }
    }
    .await;
    diagnostics.finish(request_outcome(
        cancel.is_cancelled() || planned.is_draining(),
        &result,
    ));
    result
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::AsyncWriteExt as _;

    use super::super::{ApprovedPeerPins, PeerServerStream};
    use super::*;

    const REQUESTS: usize = 2_000;
    const AT_ONCE: usize = 64;

    /// A peer that always has another request, sent before it is asked for.
    struct Eager {
        unread: Vec<u8>,
        asked: usize,
        answered: Arc<AtomicUsize>,
    }

    impl AsyncRead for Eager {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let count = self.unread.len().min(buffer.remaining());
            if count > 0 {
                let rest = self.unread.split_off(count);
                buffer.put_slice(&self.unread);
                self.unread = rest;
                return Poll::Ready(Ok(()));
            }
            // HTTP/2 reads until nothing is left, so it has to end, and the
            // next requests are there when it comes back.
            while self.asked < REQUESTS
                && self.asked < self.answered.load(Ordering::SeqCst) + AT_ONCE
            {
                self.asked += 1;
                let stream = u32::try_from(self.asked * 2 - 1).expect("a stream id");
                // GET https://r/ in HPACK, whole.
                let head = [0x82, 0x87, 0x84, 0x01, 0x01, b'r'];
                self.unread.extend([0, 0, 6, 1, 5]);
                self.unread.extend(stream.to_be_bytes());
                self.unread.extend(head);
            }
            context.waker().wake_by_ref();
            Poll::Pending
        }
    }

    impl AsyncWrite for Eager {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Counts what the server says of the requests it lets go of.
    struct LetGo(Arc<AtomicUsize>);

    impl tracing::Subscriber for LetGo {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn event(&self, event: &tracing::Event<'_>) {
            struct Closed(bool);
            impl tracing::field::Visit for Closed {
                fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn fmt::Debug) {
                    self.0 |= format!("{value:?}") == "TCP peer stream closed";
                }
            }
            let mut closed = Closed(false);
            event.record(&mut closed);
            self.0.fetch_add(usize::from(closed.0), Ordering::SeqCst);
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn peer() -> (TlsIdentity, SharedPeerPins) {
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names.push(rcgen::SanType::URI(
            "urn:agent-tunnel:peer:relay-one".try_into().expect("role"),
        ));
        let certificate = params.self_signed(&key).expect("certificate");
        let identity =
            parse_leaf_identity(std::slice::from_ref(certificate.der())).expect("identity");
        let pin = identity.spki_sha256();
        let pins = SharedPeerPins::new(ApprovedPeerPins::new([pin]).expect("pins")).expect("pins");
        (identity, pins)
    }

    /// A remote GOAWAY is observable without EOF while stream 1 remains open.
    /// Exercise the first-probe path and the driver's pending-poll path.
    #[tokio::test]
    async fn queued_h2_appears_before_or_after_a_pending_goaway() {
        tokio::time::timeout(Duration::from_secs(3), check_queued_h2_goaway())
            .await
            .expect("pending H2 GOAWAY did not complete");
    }

    async fn check_queued_h2_goaway() {
        use super::super::{ClientConnection, PeerLink, RequestSender, observe_h2_goaway};
        use std::task::{Wake, Waker};
        use tokio::sync::{Semaphore, mpsc};

        #[derive(Default)]
        struct Wakes(AtomicUsize);

        impl Wake for Wakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        impl Wakes {
            fn pair() -> (Arc<Self>, Waker) {
                let target = Arc::new(Self::default());
                let waker = Waker::from(target.clone());
                (target, waker)
            }

            fn count(&self) -> usize {
                self.0.load(Ordering::Relaxed)
            }
        }

        for before in [true, false] {
            let (identity, pin_provider) = peer();
            let (near, mut far) = tokio::io::duplex(8192);
            let (mut sender, driver) = h2::client::handshake(near).await.unwrap();
            let (joins, _requests) = mpsc::channel(1);
            let connection_permits = Arc::new(Semaphore::new(1));
            let c = ClientConnection {
                incarnation: 1,
                destination: PeerDestination::new("127.0.0.1:7".parse().unwrap(), "peer.test"),
                identity,
                pin_provider,
                connection: PeerLink::Tcp(TcpLink::new(Heard::new(), None)),
                sender: RequestSender::Http2 {
                    sender: sender.clone(),
                    largest: 16384,
                },
                joins,
                stream_permits: Arc::new(Semaphore::new(1)),
                uses: Arc::default(),
                handles: Arc::default(),
                connection_bytes: Arc::default(),
                limits: PeerTransportLimits {
                    max_streams_per_connection: 1,
                    ..PeerTransportLimits::default()
                },
                cancel: CancellationToken::new(),
                phase: Arc::default(),
                last_look: LastLook::default(),
                local_generation: 0,
                carrier: 0,
                runs_over: PeerCarrier::Http2,
                connection_permit: connection_permits
                    .clone()
                    .try_acquire_owned()
                    .unwrap()
                    .into(),
            };
            let mut probe = sender.clone();
            let phase = c.phase.clone();
            let mut driver = Box::pin(driver);
            let mut driver = Box::pin(std::future::poll_fn(move |cx| {
                let result = driver.as_mut().poll(cx);
                if result.is_pending() && phase.waiting_h2.load(Ordering::Relaxed) != 0 {
                    observe_h2_goaway(&mut probe, &phase);
                }
                result
            }));
            let (driver_wakes, driver_waker) = Wakes::pair();
            let (first_wakes, first_waker) = Wakes::pair();
            let (follower_wakes, follower_waker) = Wakes::pair();
            let mut cx = Context::from_waker(&driver_waker);
            let mut follower_cx = Context::from_waker(&follower_waker);
            far.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            assert!(driver.as_mut().poll(&mut cx).is_pending());
            assert!(matches!(sender.poll_ready(&mut cx), Poll::Ready(Ok(()))));
            let _open = sender
                .send_request(Request::get("https://peer/").body(()).unwrap(), false)
                .unwrap();
            assert!(driver.as_mut().poll(&mut cx).is_pending());
            let deadline = Instant::now() + Duration::from_secs(60);
            let held = c.stream_permits.clone().try_acquire_owned().unwrap();
            let mut follower = Box::pin(c.acquire_stream_permit_until(deadline));
            if !before {
                let mut first = Box::pin(c.acquire_stream_permit_until(deadline));
                let mut first_cx = Context::from_waker(&first_waker);
                assert!(first.as_mut().poll(&mut first_cx).is_pending());
                assert!(follower.as_mut().poll(&mut follower_cx).is_pending());
                drop(first);
                assert_eq!(c.phase.waiting_h2.load(Ordering::Relaxed), 1);
            }
            let prior_driver_wakes = driver_wakes.count();
            assert_eq!(first_wakes.count(), 0);
            assert_eq!(follower_wakes.count(), 0);
            // NO_ERROR with last stream 1. Do not finish the open request.
            far.write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0])
                .await
                .unwrap();
            assert!(driver_wakes.count() > prior_driver_wakes);
            assert!(driver.as_mut().poll(&mut cx).is_pending());
            assert_eq!(c.phase().remote_goaway(), !before);
            // Verify delivery before the next poll could discover the flag.
            assert_eq!(first_wakes.count(), 0, "cancelled head was woken");
            assert_eq!(
                follower_wakes.count() > 0,
                !before,
                "wrong GOAWAY recipient"
            );
            assert!(matches!(
                follower.as_mut().poll(&mut follower_cx),
                Poll::Ready(Err(PeerTransportError::GoAway))
            ));
            drop(follower);
            assert!(c.phase().remote_goaway());
            assert_eq!(c.phase.waiting_h2.load(Ordering::Relaxed), 0);
            assert_eq!(c.stream_permits.available_permits(), 0);
            assert!(!c.cancel.is_cancelled());
            assert_eq!(Arc::strong_count(&c.phase), 2);
            drop(driver);
            assert_eq!(Arc::strong_count(&c.phase), 1);
            drop(held);
            assert_eq!(c.stream_permits.available_permits(), 1);
            drop(c);
            assert_eq!(connection_permits.available_permits(), 1);
        }
    }

    struct TestLinks {
        sender: h2::client::SendRequest<Bytes>,
        joins: tokio::sync::mpsc::Sender<super::super::JoinRequest>,
        identity: TlsIdentity,
        pins: SharedPeerPins,
    }

    impl TestLinks {
        fn new(
            sender: h2::client::SendRequest<Bytes>,
            joins: tokio::sync::mpsc::Sender<super::super::JoinRequest>,
        ) -> Self {
            let (identity, pins) = peer();
            Self {
                sender,
                joins,
                identity,
                pins,
            }
        }

        fn connection(
            &self,
            limits: &PeerTransportLimits,
            destination: PeerDestination,
            local_generation: u64,
            permit: super::super::ConnectionPermit,
        ) -> Arc<super::super::ClientConnection> {
            use super::super::{ClientConnection, PeerLink, RequestSender};
            Arc::new(ClientConnection {
                incarnation: 1
                    + destination.link as u64
                    + local_generation * limits.max_connections as u64,
                destination,
                identity: self.identity.clone(),
                pin_provider: self.pins.clone(),
                connection: PeerLink::Tcp(TcpLink::new(Heard::new(), None)),
                sender: RequestSender::Http2 {
                    sender: self.sender.clone(),
                    largest: 16384,
                },
                joins: self.joins.clone(),
                stream_permits: Arc::new(tokio::sync::Semaphore::new(
                    limits.max_streams_per_connection,
                )),
                uses: Arc::default(),
                handles: Arc::default(),
                connection_bytes: Arc::default(),
                limits: limits.clone(),
                cancel: CancellationToken::new(),
                phase: Arc::default(),
                last_look: LastLook::default(),
                local_generation,
                carrier: 0,
                runs_over: PeerCarrier::Http2,
                connection_permit: permit,
            })
        }

        fn fill(&self, pool: &mut super::super::PeerPool, primary: &PeerDestination, count: usize) {
            for link in 0..count {
                let key = primary.clone().on_link(link);
                let permit = pool.permits.clone().try_acquire_owned().unwrap();
                let connection = self.connection(&pool.limits, key.clone(), 0, permit.into());
                pool.dials.insert(key.clone(), super::super::DialSlot::Idle);
                pool.connections.insert(key, connection);
            }
        }

        fn checkout(
            &self,
            pool: &mut super::super::PeerPool,
            destination: &PeerDestination,
            spread: bool,
        ) -> Result<super::super::Checkout, PeerTransportError> {
            let (reply, mut answer) = tokio::sync::oneshot::channel();
            pool.handle(super::super::PoolCommand::Checkout {
                destination: destination.clone(),
                spread,
                pins: self.pins.snapshot(),
                local_identity: None,
                reply,
            });
            answer.try_recv().unwrap()
        }

        fn granted_successor(
            &self,
            pool: &mut super::super::PeerPool,
            destination: &PeerDestination,
        ) -> super::super::DialTurn {
            let Ok(super::super::Checkout::Dial { turn, .. }) =
                self.checkout(pool, destination, false)
            else {
                panic!("expected successor dial");
            };
            turn
        }

        // Only the wire is simulated. Let the actual directory grant and
        // finish the dial turn, and put its reserved permit in the successor.
        async fn reopen(&self, pool: &mut super::super::PeerPool) -> usize {
            let links: Vec<_> = pool
                .draining
                .iter()
                .filter_map(|entry| {
                    entry
                        .successor
                        .as_ref()
                        .map(|(destination, _)| destination.clone())
                })
                .collect();
            let count = links.len();
            for destination in links {
                let mut turn = self.granted_successor(pool, &destination);
                let permit = turn
                    .capacity
                    .reserved
                    .take()
                    .expect("exact successor permit");
                let replacement = self.connection(
                    &pool.limits,
                    destination.clone(),
                    1,
                    super::super::ConnectionPermit::Successor(permit),
                );
                let mut accepted = turn.connected(replacement);
                let (key, outcome) =
                    tokio::time::timeout(Duration::from_secs(1), pool.turn_ended())
                        .await
                        .expect("successor returned its turn");
                assert_eq!(key, destination);
                pool.finish_turn(key, outcome);
                assert!(accepted.try_recv().unwrap());
                assert_eq!(pool.connections[&destination].local_generation, 1);
            }
            count
        }
    }

    fn automatic_pool(limits: &PeerTransportLimits) -> super::super::PeerPool {
        use super::super::{PeerPool, PeerPoolShared, RotationBudget, choice};
        use tokio::sync::Semaphore;

        let rotation: RotationBudget = Arc::default();
        rotation.get_or_init(|| Arc::new(Semaphore::new(limits.rotation_budget_size())));
        PeerPool::new(
            limits.clone(),
            CancellationToken::new(),
            &PeerPoolShared::new(),
            Arc::new(Semaphore::new(limits.max_connections)),
            rotation,
            choice::Choices::new(&[choice::Dialer::Quic], limits),
        )
    }

    /// A TCP driver can exit without cancelling the pin watcher. Enable
    /// automatic mode between its first idle sample and the driver exit.
    #[tokio::test(start_paused = true)]
    async fn only_automatic_pools_wake_when_a_tcp_driver_exits() {
        use super::super::{PeerLink, tests::idle_eviction_fixture};
        use tokio::{sync::Semaphore, time::timeout};

        for automatic in [false, true] {
            let (identity, pins) = peer();
            let link = TcpLink::new(Heard::new(), None);
            let ended = link.ended.clone();
            let cancel = CancellationToken::new();
            let idle = idle_eviction_fixture(Duration::from_secs(60));
            let rotation = idle.rotation_budget.clone();
            let reap = idle.reap.clone();
            let watcher = spawn_pin_watcher(
                &identity,
                &pins,
                &PeerLink::Tcp(link),
                cancel.clone(),
                Some(idle),
                None,
                LastLook::default(),
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
            if automatic {
                rotation.get_or_init(|| Arc::new(Semaphore::new(1)));
            }
            ended.cancel();
            let signalled = timeout(Duration::from_millis(10), reap.notified()).await;
            assert_eq!(signalled.is_ok(), automatic);
            if !automatic {
                assert!(!watcher.is_finished());
            }
            cancel.cancel();
            timeout(Duration::from_secs(1), watcher)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn automatic_reaping_preserves_the_companion_shutdown_join() {
        use super::super::PoolCommand;
        use tokio::sync::{mpsc, oneshot};

        let mut pool = automatic_pool(&PeerTransportLimits::default().spreading_over(16));
        let (stream, _other) = tokio::io::duplex(4096);
        let (sender, _driver) = h2::client::handshake(stream).await.unwrap();
        let (joins, _requests) = mpsc::channel(1);
        let fixture = TestLinks::new(sender, joins);
        let primary = PeerDestination::new("127.0.0.1:7".parse().unwrap(), "peer.test");
        fixture.fill(&mut pool, &primary, 3);
        // A link ended while the pool was still operating in fixed mode.
        pool.connections[&primary].cancel.cancel();
        pool.handle(PoolCommand::EnableReaping);
        assert_eq!(pool.dials.len(), 2);
        assert_eq!(pool.permits.available_permits(), 14);

        // The parent cancelled the whole subtree. A watcher's wake-up can
        // precede the queued shutdown command, but both joins must survive.
        pool.cancel.cancel();
        for connection in pool.connections.values() {
            connection.cancel.cancel();
        }
        pool.reap_ended_connections();
        let (reply, mut joining) = oneshot::channel();
        pool.handle(PoolCommand::BeginShutdown { reply });
        assert_eq!(joining.try_recv().unwrap().len(), 2);
    }

    /// Only primaries remain indexed, so both attempts go through the
    /// single-link fast path. The reserved link is deliberately not link 1.
    #[tokio::test(start_paused = true)]
    async fn reserved_secondary_wins_at_the_fresh_link_limit_on_the_fast_path() {
        use super::super::Checkout;
        use tokio::sync::mpsc;

        let limits = PeerTransportLimits {
            max_streams_per_connection: 2,
            max_destinations: 16,
            ..PeerTransportLimits::default()
        }
        .spreading_over(16);
        let mut pool = automatic_pool(&limits);
        let (stream, _other) = tokio::io::duplex(4096);
        let (sender, _driver) = h2::client::handshake(stream).await.unwrap();
        let (joins, _requests) = mpsc::channel(1);
        let fixture = TestLinks::new(sender, joins);
        let peer = |port: u16| PeerDestination::new(([127, 0, 0, 1], port).into(), "peer.test");
        for port in 1..=13 {
            fixture.fill(&mut pool, &peer(port), 1);
        }
        let primary = peer(1);
        let first = pool.connections[&primary].clone();
        let _primary_stream = first.stream_permits.try_acquire().unwrap();
        let link = primary.clone().on_link(7);
        let permit = pool.permits.clone().try_acquire_owned().unwrap();
        let old = fixture.connection(&limits, link.clone(), 0, permit.into());
        let _old_stream = old.stream_permits.try_acquire().unwrap();
        assert!(pool.begin_drain(&old, false));
        assert!(pool.dials.secondary.is_empty());
        let Ok(Checkout::Dial {
            destination, turn, ..
        }) = fixture.checkout(&mut pool, &primary, true)
        else {
            panic!("expected the secondary grant");
        };
        assert_eq!(destination, link);
        let reserved = Arc::downgrade(turn.capacity.reserved.as_ref().unwrap());
        drop(turn);
        let (key, outcome) = tokio::time::timeout(Duration::from_secs(1), pool.turn_ended())
            .await
            .unwrap();
        assert!(outcome.is_none());
        pool.finish_turn(key, outcome);

        let other = peer(14);
        fixture.fill(&mut pool, &other, 1);
        let newcomer = pool.connections[&other].clone();
        let _new_stream = newcomer.stream_permits.try_acquire().unwrap();
        assert!(pool.dials.secondary.is_empty());
        assert_eq!(pool.dials.len(), 14);
        assert_eq!(pool.permits.available_permits(), 0);
        assert!(matches!(
            fixture.checkout(&mut pool, &other, true),
            Err(PeerTransportError::Capacity)
        ));
        let Ok(Checkout::Dial {
            destination, turn, ..
        }) = fixture.checkout(&mut pool, &primary, true)
        else {
            panic!("the reserved retry must bypass the fresh-link quota");
        };
        assert_eq!(destination, link);
        assert!(Arc::ptr_eq(
            &reserved.upgrade().unwrap(),
            turn.capacity.reserved.as_ref().unwrap()
        ));
        pool.cancel.cancel();
    }

    /// A closure may race its notification. Cancel after the dial takes
    /// its permit and check that a retry uses that exact permit, once.
    #[tokio::test(start_paused = true)]
    async fn cancelled_turn_can_retry_its_shared_successor_permit() {
        use super::super::PoolCommand;
        use tokio::sync::mpsc;

        let limits = PeerTransportLimits::default().spreading_over(16);
        let mut pool = automatic_pool(&limits);
        let permits = pool.permits.clone();
        let (stream, _other) = tokio::io::duplex(4096);
        let (sender, _driver) = h2::client::handshake(stream).await.unwrap();
        let (joins, _requests) = mpsc::channel(1);
        let fixture = TestLinks::new(sender, joins);
        let primary = PeerDestination::new("127.0.0.1:7".parse().unwrap(), "peer.test");
        fixture.fill(&mut pool, &primary, 2);
        let predecessor = pool.connections[&primary].clone();
        let _stream = predecessor.stream_permits.try_acquire().unwrap();
        let _others = permits.clone().try_acquire_many_owned(14).unwrap();
        let ended = primary.clone().on_link(1);
        pool.connections[&ended].cancel.cancel();
        assert_eq!(permits.available_permits(), 0);
        pool.handle(PoolCommand::AdvanceRotation {
            generation: 1,
            drain_timeout: limits.drain_timeout,
        });
        assert!(!pool.connections.contains_key(&ended));
        assert!(pool.dials.get(&ended).is_none());
        assert_eq!(pool.draining.len(), 1);
        assert_eq!(permits.available_permits(), 0);

        let mut granted = fixture.granted_successor(&mut pool, &primary);
        let dialing = granted.capacity.reserved.take().unwrap();
        let reservation = Arc::downgrade(&dialing);
        drop((dialing, granted));
        let (link, outcome) = tokio::time::timeout(Duration::from_secs(1), pool.turn_ended())
            .await
            .unwrap();
        assert_eq!(link, primary);
        assert!(outcome.is_none());
        pool.finish_turn(link, outcome);
        assert!(permits.clone().try_acquire_owned().is_err());
        assert_eq!(reservation.strong_count(), 1);
        assert_eq!(fixture.reopen(&mut pool).await, 1);
        assert!(pool.draining[0].successor.is_none());
        assert_eq!(reservation.strong_count(), 1);
        assert_eq!(permits.available_permits(), 0);
        pool.cancel.cancel();
    }

    /// Keep every predecessor busy until its timer expires. Charge a
    /// replacement as soon as each drain starts, and answer driver joins
    /// only at the next tick. Both pools must finish before hard retirement.
    #[tokio::test(start_paused = true)]
    async fn two_busy_pools_rotate_96_and_512_links_within_one_overlap() {
        use super::super::{PeerPool, PoolCommand, RotationBudget, choice};
        use tokio::sync::{Semaphore, mpsc};

        let tick = Duration::from_secs(1);
        let overlap = Duration::from_secs(600);
        for (links, occupied) in [(96, 84_usize), (512, 448)] {
            let limits = PeerTransportLimits::default().spreading_over(links);
            let drain_timeout = limits.rotation_wave_timeout(overlap, tick);
            assert!(drain_timeout <= limits.drain_timeout);
            let waves = occupied.div_ceil(limits.rotation_budget_size());
            let per_wave = drain_timeout + tick + Duration::from_secs(1);
            assert!(limits.drain_timeout + per_wave * u32::try_from(waves).unwrap() < overlap);
            let permits = Arc::new(Semaphore::new(links));
            let rotation: RotationBudget = Arc::default();
            let slots =
                rotation.get_or_init(|| Arc::new(Semaphore::new(limits.rotation_budget_size())));
            assert_eq!(slots.available_permits(), 4);
            let primary = PeerDestination::new("127.0.0.1:7".parse().unwrap(), "peer.test");
            let (stream, _other) = tokio::io::duplex(4096);
            let (sender, _driver) = h2::client::handshake(stream).await.unwrap();
            let (joins, mut requests) = mpsc::channel(4);
            let fixture = TestLinks::new(sender, joins);
            let mut held = Vec::new();
            let mut pools = [false, true].map(|secondary| {
                let mut pool = PeerPool::new(
                    limits.clone(),
                    CancellationToken::new(),
                    &super::super::PeerPoolShared::new(),
                    permits.clone(),
                    rotation.clone(),
                    choice::Choices::new(&[choice::Dialer::Quic], &limits),
                );
                pool.secondary = secondary;
                fixture.fill(&mut pool, &primary, occupied / 2);
                for connection in pool.connections.values() {
                    let streams = connection
                        .stream_permits
                        .clone()
                        .try_acquire_many_owned(pool.link_capacity() as u32)
                        .unwrap();
                    held.push((connection.clone(), streams));
                }
                pool
            });
            assert_eq!(held.len(), occupied);
            let mut successors = 0;
            let start = Instant::now();
            while start.elapsed() < overlap {
                for pool in &mut pools {
                    pool.handle(PoolCommand::AdvanceRotation {
                        generation: 1,
                        drain_timeout,
                    });
                    successors += fixture.reopen(pool).await;
                    assert_eq!(pool.connections.len(), occupied / 2);
                }
                assert!(permits.available_permits() >= links - occupied - 4);
                assert!(held.len() + successors <= occupied + 4);
                tokio::time::sleep(tick).await;
                while let Ok(request) = requests.try_recv() {
                    let _ = request.reply.send(Ok(()));
                }
                tokio::task::yield_now().await;
                held.retain(|(connection, _)| !connection.has_ended());
                if start.elapsed() < limits.drain_timeout {
                    assert_eq!(held.len(), occupied, "initial grace was cut short");
                }
                if held.is_empty() && slots.available_permits() == 4 {
                    break;
                }
            }
            assert!(
                start.elapsed() < overlap,
                "{links} links, {} still busy",
                held.len()
            );
            assert_eq!(successors, occupied);
            assert_eq!(permits.available_permits(), links - occupied);
        }
    }

    #[tokio::test]
    async fn dial_pool_checks_silence_on_the_requested_link_after_primary_lookup() {
        use super::super::{Checkout, PeerPool, PoolCommand, choice};
        use tokio::sync::{Semaphore, mpsc, oneshot};

        let limits = PeerTransportLimits {
            max_connections: 2,
            max_destinations: 2,
            max_streams_per_connection: 8,
            spread: true,
            ..PeerTransportLimits::default()
        };
        let mut pool = PeerPool::new(
            limits.clone(),
            CancellationToken::new(),
            &super::super::PeerPoolShared::new(),
            Arc::new(Semaphore::new(2)),
            Arc::default(),
            choice::Choices::new(&[choice::Dialer::Quic], &limits),
        );
        let primary = PeerDestination::new("127.0.0.1:7".parse().unwrap(), "peer.test");
        let (stream, _other) = tokio::io::duplex(4096);
        let (sender, _driver) = h2::client::handshake(stream).await.unwrap();
        let (joins, _requests) = mpsc::channel(1);
        let fixture = TestLinks::new(sender, joins);
        fixture.fill(&mut pool, &primary, 2);
        let pins = fixture.pins;
        let pick = |pool: &mut PeerPool, link| {
            let (reply, mut answer) = oneshot::channel();
            pool.handle(PoolCommand::Checkout {
                destination: primary.clone().on_link(link),
                spread: true,
                pins: pins.snapshot(),
                local_identity: None,
                reply,
            });
            match answer.try_recv().unwrap() {
                Ok(Checkout::Reuse { handle, .. }) => Some(handle.destination().link),
                Err(PeerTransportError::Capacity) => None,
                _ => panic!("unexpected dial or checkout error"),
            }
        };
        let first = pool.connections[&primary].clone();
        let second = pool.connections[&primary.clone().on_link(1)].clone();
        // An answering secondary skips a silent primary. A silent
        // requested link still chooses the first link with room.
        first
            .last_look
            .publish(peer_silence::Heard::Silent, first.received());
        assert_eq!(pick(&mut pool, 0), Some(0));
        assert_eq!(pick(&mut pool, 1), Some(1));
        assert_eq!(pick(&mut pool, 9), Some(1));
        second
            .last_look
            .publish(peer_silence::Heard::Silent, second.received());
        assert_eq!(pick(&mut pool, 1), Some(0));
        first
            .last_look
            .publish(peer_silence::Heard::Answering, first.received());
        let held = first
            .stream_permits
            .try_acquire_many(pool.link_capacity() as u32)
            .unwrap();
        assert_eq!(pick(&mut pool, 0), None);
        assert_eq!(pick(&mut pool, 1), Some(1));
        drop(held);
        assert_eq!(pick(&mut pool, 0), Some(0));
        assert_eq!(first.handles.load(Ordering::Acquire), 0);
        assert_eq!(second.handles.load(Ordering::Acquire), 0);
    }

    /// Each ended request holds a few KiB until the connection lets go of it,
    /// so it has to do that while others keep coming.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ended_requests_are_let_go_while_others_keep_coming() {
        let (identity, pins) = peer();

        let answered = Arc::new(AtomicUsize::new(0));
        let let_go = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let peer = Eager {
            unread: [
                b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".as_slice(),
                &[0, 0, 0, 4, 0, 0, 0, 0, 0],
            ]
            .concat(),
            asked: 0,
            answered: answered.clone(),
        };
        let handler = {
            let (answered, let_go, most) = (answered.clone(), let_go.clone(), most.clone());
            move |_: TlsIdentity, _: Request<()>, mut stream: PeerServerStream| {
                let ended = answered.fetch_add(1, Ordering::SeqCst) + 1;
                let held = ended.saturating_sub(let_go.load(Ordering::SeqCst));
                most.fetch_max(held, Ordering::SeqCst);
                async move {
                    stream.cancel();
                    // The only end that the connection says anything about.
                    Err(PeerTransportError::PolicyRejected)
                }
            }
        };
        let cancel = CancellationToken::new();
        // With one subscriber alive, a log line that another test's thread
        // reaches first is switched off for this one too. With two it isn't.
        let _second = tracing::Dispatch::new(LetGo(Arc::default()));
        let connection = {
            let cancel = cancel.clone();
            // Of this task alone, which is the one that lets go.
            let let_go = tracing::Dispatch::new(LetGo(let_go.clone()));
            let established = Established {
                io: Watched::new(Box::new(peer)),
                identity,
                server_name: None,
                carrier: PeerCarrier::Http2,
            };
            tokio::spawn(async move {
                let limits = PeerTransportLimits::default();
                let serving = serve_connection(
                    established,
                    &pins,
                    &limits,
                    Arc::new(|_: &TlsIdentity, _: &Request<()>| true),
                    Arc::new(handler),
                    None,
                    None,
                    cancel,
                    PeerShutdownMode::Emergency,
                    PlannedDrainSignal::new(),
                    Instant::now() + Duration::from_secs(10),
                );
                tokio::pin!(serving);
                std::future::poll_fn(|context| {
                    tracing::dispatcher::with_default(&let_go, || serving.as_mut().poll(context))
                })
                .await
            })
        };
        let all = async {
            while let_go.load(Ordering::SeqCst) < REQUESTS {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        timeout_at(Instant::now() + Duration::from_secs(60), all)
            .await
            .expect("every request ends");
        cancel.cancel();
        connection.await.expect("connection").expect("served");
        let most = most.load(Ordering::SeqCst);
        assert!(most <= 2 * AT_ONCE, "{most} ended requests were held");
    }
    /// Many callers of a peer that leave at once, before their requests are
    /// looked at, end their own streams and no other.
    #[tokio::test]
    async fn requests_given_up_together_leave_the_connection() {
        const GIVEN_UP: u32 = 100;
        let (identity, pins) = peer();
        let (near, mut far) = tokio::io::duplex(1 << 20);
        let mut sent = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        sent.extend([0, 0, 0, 4, 0, 0, 0, 0, 0]);
        for number in 0..=GIVEN_UP {
            let stream = (2 * number + 1).to_be_bytes();
            sent.extend([0, 0, 6, 1, 5]);
            sent.extend(stream);
            sent.extend([0x82, 0x87, 0x84, 0x01, 0x01, b'r']);
            if number < GIVEN_UP {
                sent.extend([0, 0, 4, 3, 0]);
                sent.extend(stream);
                sent.extend(u32::from(h2::Reason::CANCEL).to_be_bytes());
            }
        }
        // All of it is there when the server first reads.
        far.write_all(&sent).await.expect("sent");
        let served = Arc::new(tokio::sync::Notify::new());
        let handler = {
            let served = served.clone();
            move |_: TlsIdentity, _: Request<()>, mut stream: PeerServerStream| {
                let served = served.clone();
                async move {
                    stream.send_response(http::Response::new(())).await?;
                    served.notify_one();
                    stream.finish().await
                }
            }
        };
        let cancel = CancellationToken::new();
        let limits = PeerTransportLimits::default();
        let established = Established {
            io: Watched::new(Box::new(near)),
            identity,
            server_name: None,
            carrier: PeerCarrier::Http2,
        };
        let serving = serve_connection(
            established,
            &pins,
            &limits,
            Arc::new(|_: &TlsIdentity, _: &Request<()>| true),
            Arc::new(handler),
            None,
            None,
            cancel.clone(),
            PeerShutdownMode::Emergency,
            PlannedDrainSignal::new(),
            Instant::now() + Duration::from_secs(10),
        );
        let last = async {
            let answer = tokio::time::timeout(Duration::from_secs(10), served.notified());
            answer.await.expect("the last one is answered");
            cancel.cancel();
        };
        let (ended, ()) = tokio::join!(serving, last);
        ended.expect("served to its end");
    }

    // A peer that can still send a last WINDOW_UPDATE after it stops reading.
    // Observe an actual PING, then leave it unanswered on the open connection.
    async fn pending_ping(late: Option<Duration>) {
        use tokio::io::AsyncReadExt as _;
        use tokio::time::{sleep, timeout};

        let silence = PeerSilence::default();
        let limits = PeerTransportLimits::default().noticing_silence(silence);
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        let last = LastLook::default();
        let (_sender, link, driver) =
            start_client(Watched::new(Box::new(near)), &limits, false, last.clone())
                .await
                .expect("client");
        far.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .expect("SETTINGS");
        let driver = tokio::spawn(driver);
        let ping = async {
            far.read_exact(&mut [0; 24]).await.expect("client preface");
            loop {
                let mut head = [0; 9];
                far.read_exact(&mut head).await.expect("frame header");
                let size = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                far.read_exact(&mut vec![0; size]).await.expect("frame");
                if head[3] == 6 {
                    assert_eq!(head, [0, 0, 8, 6, 0, 0, 0, 0, 0]);
                    break;
                }
            }
        };
        timeout(Duration::from_secs(8), ping).await.expect("PING");

        if let Some(delay) = late {
            sleep(delay).await;
            far.write_all(&[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1])
                .await
                .expect("WINDOW_UPDATE");
        }
        let since = Instant::now();
        sleep(peer_silence::STEP).await;
        if late.is_some() {
            assert!(link.received() >= 2, "the last frame arrived");
        }
        assert!(!last.is_silent(link.received()), "a fresh read counts");
        let ended = timeout(silence.close + peer_silence::STEP * 6, driver)
            .await
            .expect("an unanswered PING still ends the connection")
            .expect("driver");
        assert!(matches!(ended, Err(PeerTransportError::Timeout)));
        assert!(since.elapsed() >= silence.close + peer_silence::STEP * 2);
        assert!(link.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn pending_ping_without_late_traffic() {
        pending_ping(None).await;
    }

    #[tokio::test(start_paused = true)]
    async fn pending_ping_with_a_read_on_the_first_look() {
        pending_ping(Some(peer_silence::STEP / 2)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn pending_ping_with_a_read_while_silent() {
        pending_ping(Some(Duration::from_millis(1_625))).await;
    }

    #[tokio::test(start_paused = true)]
    async fn pending_ping_with_a_read_during_the_last_answer_grace() {
        pending_ping(Some(Duration::from_millis(4_625))).await;
    }

    /// **M7-C240.** As over HTTP/3, a request that begins to wait just after a
    /// silent peer was heard again does not fail for what the last look found.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_has_just_been_heard_again_is_not_silent() {
        let limits = PeerTransportLimits::default().noticing_silence(PeerSilence::default());
        let (near, far) = tokio::io::duplex(64 * 1024);
        let hangs = tokio::sync::watch::Sender::new(false);
        let mut hang = hangs.subscribe();
        let peer = tokio::spawn(async move {
            let mut peer = h2::server::handshake(far).await.expect("handshake");
            loop {
                hang.wait_for(|hangs| !*hangs).await.expect("the test runs");
                tokio::select! {
                    biased;
                    _ = hang.wait_for(|hangs| *hangs) => {}
                    request = peer.accept() => if request.is_none() {
                        return;
                    },
                }
            }
        });
        let last_look = LastLook::default();
        let (sender, link, driver) = start_client(
            Watched::new(Box::new(near)),
            &limits,
            true,
            last_look.clone(),
        )
        .await
        .expect("the peer answers");
        let driver = tokio::spawn(driver);
        let mut sender = sender.ready().await.expect("room");
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!last_look.is_silent(link.received()));

        hangs.send_replace(true);
        let request = Request::post("https://peer/").body(()).expect("request");
        let _waits = sender.send_request(request, false).expect("sent");
        last_look.silence(|| link.received()).await;
        assert!(last_look.is_silent(link.received()));

        // No time passes from here, so no other look comes.
        let (before, now) = (link.received(), Instant::now());
        hangs.send_replace(false);
        while link.received() == before {
            tokio::task::yield_now().await;
        }
        assert_eq!(now.elapsed(), Duration::ZERO);
        assert!(!last_look.is_silent(link.received()));
        driver.abort();
        peer.abort();
    }
}
