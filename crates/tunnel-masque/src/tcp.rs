//! The TCP/TLS HTTP/2 MASQUE carrier.
//!
//! This module deliberately implements only the device profile used by this
//! crate.  The first request obtains the relay's label for this association;
//! the second request is the one and only extended CONNECT stream carrying the
//! device messages.  It is not a general HTTP/2 proxy.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{Request, Response, StatusCode, Version};
use rustls::pki_types::ServerName;
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::TlsConnector;
use tunnel_protocol::congestion::TcpCongestion;
use tunnel_tcp_start::TcpStart;

use crate::{Error, Role, Socket, WindowProfile, WindowSettings, handshake, target::offer_port};

const H2_ALPN: &[u8] = b"h2";
const H1_ALPN: &[u8] = b"http/1.1";
const CONNECT_PROTOCOL: &str = "connect-udp";
const PROBE: Duration = Duration::from_secs(3);
const H2_WINDOW: u32 = 256 * 1024;
/// The standard connection limit. The stream limit above is still what bounds
/// the one association until a larger profile is negotiated.
///
/// `h2` closes a connection when buffered DATA frames below 256 bytes exceed
/// half of this window, 256 KiB here. That allowance follows the negotiated
/// window, because a busy distant tunnel delivers its acknowledgements and
/// credit updates in bursts. Do not replace it with a fixed budget.
const H2_CONNECTION_WINDOW: u32 = 512 * 1024;
const H2_BUFFER: usize = 256 * 1024;
const MAX_STREAMS: u32 = 2;
const DRAIN: Duration = Duration::from_secs(1);

/// A bidirectional HTTP/2 stream after the CONNECT response has been
/// admitted.  `tx` is the local sending half and `rx` is the peer's body.
pub(crate) struct H2Stream {
    pub(crate) tx: h2::SendStream<Bytes>,
    pub(crate) rx: h2::RecvStream,
}

pub(crate) struct H2WindowRequest {
    pub(crate) settings: WindowSettings,
    pub(crate) complete: oneshot::Sender<Result<(), ()>>,
}

pub(crate) type H2WindowSender = mpsc::Sender<H2WindowRequest>;

pub(crate) async fn request_h2_window_upgrade(
    sender: &H2WindowSender,
    settings: WindowSettings,
) -> Result<(), Error> {
    timeout(crate::SETUP, async {
        let (complete, result) = oneshot::channel();
        sender
            .send(H2WindowRequest { settings, complete })
            .await
            .map_err(|_| Error::Closed)?;
        result
            .await
            .map_err(|_| Error::Closed)?
            .map_err(|_| Error::Transport)
    })
    .await
    .map_err(|_| Error::Transport)?
}

fn apply_h2_server_window<IO>(
    connection: &mut h2::server::Connection<IO, Bytes>,
    settings: WindowSettings,
) -> Result<(), ()>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    connection.set_target_window_size(settings.connection);
    connection
        .set_initial_window_size(settings.stream)
        .map_err(|_| ())
}

fn apply_h2_client_window<IO>(
    connection: &mut h2::client::Connection<IO, Bytes>,
    settings: WindowSettings,
) -> Result<(), ()>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    connection.set_target_window_size(settings.connection);
    connection
        .set_initial_window_size(settings.stream)
        .map_err(|_| ())
}

/// A CONNECT stream that has been authenticated by the shared handshake but
/// has not yet been accepted by the application handler.
///
/// Keeping the response handle and request body together makes it impossible
/// for an admission response to accidentally lose one half of the stream.
pub(crate) struct Pending {
    response: h2::server::SendResponse<Bytes>,
    rx: h2::RecvStream,
}

impl Pending {
    /// Accept the pending CONNECT and return its two stream directions.
    pub(crate) fn accept(mut self, response: Response<()>) -> Result<H2Stream, Error> {
        let tx = self
            .response
            .send_response(response, false)
            .map_err(|_| Error::Transport)?;
        Ok(H2Stream { tx, rx: self.rx })
    }

    /// Refuse the pending CONNECT with a terminal response.
    pub(crate) fn reject(mut self, response: Response<()>) -> Result<(), Error> {
        self.response
            .send_response(response, true)
            .map(|_| ())
            .map_err(|_| Error::Transport)
    }
}

/// Connect one device association over TCP, TLS and HTTP/2.
pub async fn connect_h2(
    host: &str,
    port: u16,
    tls: Arc<rustls::ClientConfig>,
    role: Role,
    ticket: Option<&str>,
    max_message: usize,
) -> Result<Socket, Error> {
    connect_h2_with_profile(
        host,
        port,
        tls,
        role,
        ticket,
        max_message,
        WindowProfile::Standard,
    )
    .await
}

/// How the device's end of one HTTP/2 carrier sends and receives. A plain
/// [`WindowProfile`] leaves the TCP socket alone.
#[derive(Clone, Debug)]
pub struct H2Profile {
    pub windows: WindowProfile,
    /// Set before `tcp_start` looks, which acts only on a socket with CUBIC.
    pub congestion: TcpCongestion,
    pub tcp_start: TcpStart,
}

impl From<WindowProfile> for H2Profile {
    fn from(windows: WindowProfile) -> Self {
        Self {
            windows,
            congestion: TcpCongestion::default(),
            tcp_start: TcpStart::default(),
        }
    }
}

/// Connect one device association over TCP, TLS and HTTP/2 with an explicit
/// flow-control profile, and optionally a [`TcpStart`]. A large request falls
/// back to standard windows when the peer omits the exact acknowledgement
/// header.
pub async fn connect_h2_with_profile(
    host: &str,
    port: u16,
    tls: Arc<rustls::ClientConfig>,
    role: Role,
    ticket: Option<&str>,
    max_message: usize,
    profile: impl Into<H2Profile>,
) -> Result<Socket, Error> {
    let H2Profile {
        windows: profile,
        congestion,
        tcp_start,
    } = profile.into();
    role.check_limit(max_message)?;

    let (tcp_host, server_name) = split_host(host)?;
    let authority = authority(&tcp_host, port);
    let deadline = Instant::now() + PROBE;

    // A TCP failure is the only network failure that is known before TLS and
    // therefore the only pre-CONNECT failure classified as Unavailable.
    let tcp = match timeout_at(deadline, TcpStream::connect((tcp_host.as_str(), port))).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) | Err(_) => return Err(Error::Unavailable),
    };
    tcp.set_nodelay(true).map_err(|_| Error::Transport)?;
    // A host that does not offer it keeps its own controller.
    #[cfg(target_os = "linux")]
    if let Some(name) = congestion.kernel_name() {
        let _ = socket2::SockRef::from(&tcp).set_tcp_congestion(name.as_bytes());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = congestion;
    let local_addr = tcp.local_addr().map_err(|_| Error::Transport)?;
    let peer = tcp.peer_addr().ok();
    let tcp = tcp_start.wrap(tcp);

    // Do not inherit a caller's session cache or early-data choice for this
    // carrier.  The device profile has no 0-RTT request and every association
    // starts with a fresh authenticated HTTP/2 exchange.
    let mut tls_config = (*tls).clone();
    // Offer H1 after H2 so a WebSocket-only listener can complete TLS and
    // let the caller choose its fallback.  This function still accepts only
    // H2; a negotiated H1 protocol is an explicit unavailability result.
    tls_config.alpn_protocols = vec![H2_ALPN.to_vec(), H1_ALPN.to_vec()];
    tls_config.resumption = rustls::client::Resumption::disabled();
    tls_config.enable_early_data = false;
    let connector = TlsConnector::from(Arc::new(tls_config));
    let tls_stream = match timeout_at(deadline, connector.connect(server_name, tcp)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Err(tls_error(error)),
        Err(_) => return Err(Error::Transport),
    };

    if tls_stream.get_ref().1.alpn_protocol() != Some(H2_ALPN) {
        return Err(Error::Unavailable);
    }

    let mut h2_builder = h2::client::Builder::new();
    h2_builder
        .initial_window_size(H2_WINDOW)
        .initial_connection_window_size(H2_CONNECTION_WINDOW)
        .max_header_list_size(crate::HEADER_LIMIT as u32)
        .max_concurrent_streams(MAX_STREAMS)
        .max_send_buffer_size(H2_BUFFER)
        .max_pending_accept_reset_streams(MAX_STREAMS as usize)
        .enable_push(false);
    let (sender, connection) = match timeout_at(deadline, h2_builder.handshake(tls_stream)).await {
        Ok(Ok(parts)) => parts,
        Ok(Err(_)) | Err(_) => return Err(Error::Transport),
    };

    // h2 only advances stream state while its connection future is polled.
    // The guard is retained by Socket and aborts the driver when the socket is
    // dropped, including every early-return path below.
    let (upgrade_tx, mut upgrade_rx) = mpsc::channel::<H2WindowRequest>(1);
    let driver = tokio::spawn(async move {
        let mut connection = connection;
        loop {
            tokio::select! {
                result = &mut connection => {
                    let _ = result;
                    break;
                }
                request = upgrade_rx.recv() => {
                    let Some(request) = request else { break };
                    let result = apply_h2_client_window(&mut connection, request.settings);
                    let _ = request.complete.send(result);
                }
            }
        }
    });
    let guard: Box<dyn Send> = Box::new(DriverGuard {
        task: driver,
        _upgrade: upgrade_tx.clone(),
    });

    let mut offer = crate::handshake::offer_request(&authority)?;
    *offer.version_mut() = Version::HTTP_2;
    let mut sender = match timeout_at(deadline, sender.ready()).await {
        Ok(Ok(sender)) => sender,
        Ok(Err(_)) | Err(_) => return Err(Error::Transport),
    };
    let (offer_response, _offer_body) = sender
        .send_request(offer, true)
        .map_err(|_| Error::Transport)?;
    let offer_response = match timeout_at(deadline, offer_response).await {
        Ok(Ok(response)) => {
            if response.status().is_success() && !response.body().is_end_stream() {
                return Err(Error::Protocol);
            }
            response.map(|_| ())
        }
        Ok(Err(_)) | Err(_) => return Err(Error::Transport),
    };

    // Parse the response before capability classification.  A real refusal
    // (429/503/authorization/etc.) must remain a refusal and must not be
    // rewritten as an availability hint merely because SETTINGS was absent.
    let target_port = crate::handshake::parse_offer(&offer_response)?;
    if !sender.is_extended_connect_protocol_enabled() {
        return Err(Error::Unavailable);
    }

    let mut connect =
        handshake::request_with_profile(&authority, target_port, role, ticket, profile)?;
    *connect.version_mut() = Version::HTTP_2;
    connect
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static(CONNECT_PROTOCOL));
    let mut sender = timeout(crate::SETUP, sender.ready())
        .await
        .map_err(|_| Error::Transport)?
        .map_err(|_| Error::Transport)?;
    let (response, tx) = sender
        .send_request(connect, false)
        .map_err(|_| Error::Transport)?;
    let response = timeout(crate::SETUP, response)
        .await
        .map_err(|_| Error::Transport)?
        .map_err(|_| Error::Transport)?;
    let (parts, rx) = response.into_parts();
    if parts.status.is_success() && rx.is_end_stream() {
        return Err(Error::Protocol);
    }
    let response = Response::from_parts(parts, ());
    let large = profile.is_large() && handshake::large_flow_acknowledged(&response);
    crate::handshake::accepted(&response, role)?;
    if large {
        request_h2_window_upgrade(&upgrade_tx, WindowSettings::for_profile(profile, role)).await?;
    }

    let mut socket = Socket::h2_client(H2Stream { tx, rx }, role, max_message, local_addr, guard);
    socket.set_tcp_peer(peer);
    if large {
        socket.set_window_profile(profile);
    }
    Ok(socket)
}

/// Serve one authenticated relay-side HTTP/2 connection.  `place` is dropped
/// when the handler accepts the association, or else when the connection ends.
pub async fn serve_h2<IO>(
    io: IO,
    identity: tunnel_identity::TlsIdentity,
    local_addr: SocketAddr,
    handler: crate::Handler,
    place: crate::Place,
) -> Result<(), Error>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let occupied = crate::server::Occupied::new(place);
    if !identity.role().is_device() {
        return Err(Error::Protocol);
    }

    let mut h2_builder = h2::server::Builder::new();
    h2_builder
        .initial_window_size(H2_WINDOW)
        .initial_connection_window_size(H2_CONNECTION_WINDOW)
        .max_header_list_size(crate::HEADER_LIMIT as u32)
        .max_concurrent_streams(MAX_STREAMS)
        .max_send_buffer_size(H2_BUFFER)
        .max_pending_accept_reset_streams(MAX_STREAMS as usize)
        .enable_connect_protocol();

    // On the heap, like the handshake: what this function moves from step to
    // step would otherwise count several times for as long as the device stays.
    let handshake = Box::pin(h2_builder.handshake::<IO, Bytes>(io));
    let mut connection = Box::new(
        timeout(crate::SETUP, handshake)
            .await
            .map_err(|_| Error::Transport)?
            .map_err(|_| Error::Transport)?,
    );

    // The offer and CONNECT are deliberately sequential.  This both keeps
    // admission state bounded and ensures an unnegotiated destination can
    // never be supplied by the device.
    let (offer_request, mut offer_response) = next_request(&mut connection).await?;
    let (offer_parts, offer_body) = offer_request.into_parts();
    if !offer_body.is_end_stream() {
        return finish_protocol(connection).await;
    }
    let offer_request = Request::from_parts(offer_parts, ());
    let authority = crate::handshake::offer_authority(&offer_request)?;
    let port = offer_port();
    offer_response
        .send_response(crate::handshake::offer_response(port), true)
        .map_err(|_| Error::Transport)?;

    let (connect_request, mut response) = next_request(&mut connection).await?;
    let (connect_parts, connect_body) = connect_request.into_parts();
    let connect_request = Request::from_parts(connect_parts, ());
    if connect_body.is_end_stream() {
        let _ = response.send_response(status_response(StatusCode::BAD_REQUEST), true);
        return finish_protocol(connection).await;
    }
    if !has_connect_protocol(&connect_request) {
        let _ = response.send_response(status_response(StatusCode::BAD_REQUEST), true);
        return finish_connection(connection).await;
    }
    let (role, ticket) = match crate::handshake::admit(&connect_request, &authority, port) {
        Ok(admission) => admission,
        Err(error) => {
            let status = match error {
                Error::Refused { status, .. } => status,
                _ => StatusCode::BAD_REQUEST.as_u16(),
            };
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            let _ = response.send_response(status_response(status), true);
            return finish_connection(connection).await;
        }
    };
    let pending = Pending {
        response,
        rx: connect_body,
    };
    let (upgrade_tx, mut upgrade_rx) = mpsc::channel::<H2WindowRequest>(1);
    let incoming = crate::Incoming::new(
        role,
        ticket,
        identity,
        local_addr,
        crate::server::Pending::H2 {
            stream: pending,
            upgrade: upgrade_tx,
        },
        handshake::large_flow_requested(connect_request.headers()),
        occupied.clone(),
    );

    // The handler and h2 connection must be driven by the same task.  A
    // separate connection task would leave RecvStream notifications stalled
    // during a long-running device handler; polling accept here also gives us
    // a bounded place to reject any stream beyond the one association.
    let mut handler = std::pin::pin!(handler(incoming));
    loop {
        tokio::select! {
            () = &mut handler => {
                return finish_connection(connection).await;
            }
            Some(request) = upgrade_rx.recv() => {
                let result = apply_h2_server_window(&mut connection, request.settings);
                let _ = request.complete.send(result);
            }
            accepted = connection.accept() => {
                return match accepted {
                    Some(Ok((request, mut response))) => {
                        drop(request);
                        let _ = response.send_response(status_response(StatusCode::MISDIRECTED_REQUEST), true);
                        finish_protocol(connection).await
                    }
                    Some(Err(_)) => Err(Error::Transport),
                    None => Err(Error::Closed),
                };
            }
        }
    }
}

/// Drive one request acceptance with the bounded setup deadline.
async fn next_request<IO>(
    connection: &mut h2::server::Connection<IO, Bytes>,
) -> Result<(Request<h2::RecvStream>, h2::server::SendResponse<Bytes>), Error>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    match timeout(crate::SETUP, connection.accept()).await {
        Ok(Some(Ok(request))) => Ok(request),
        Ok(Some(Err(_))) => Err(Error::Transport),
        Ok(None) => Err(Error::Closed),
        Err(_) => Err(Error::Transport),
    }
}

fn has_connect_protocol(request: &Request<()>) -> bool {
    request
        .extensions()
        .get::<h2::ext::Protocol>()
        .is_some_and(|protocol| protocol.as_str() == CONNECT_PROTOCOL)
}

fn status_response(status: StatusCode) -> Response<()> {
    Response::builder()
        .status(status)
        .version(Version::HTTP_2)
        .body(())
        .expect("static HTTP/2 status response")
}

async fn finish_connection<IO>(
    mut connection: Box<h2::server::Connection<IO, Bytes>>,
) -> Result<(), Error>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    connection.graceful_shutdown();
    match timeout(DRAIN, std::future::poll_fn(|cx| connection.poll_closed(cx))).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(Error::Transport),
        Err(_) => Ok(()),
    }
}

async fn finish_protocol<IO>(
    mut connection: Box<h2::server::Connection<IO, Bytes>>,
) -> Result<(), Error>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    connection.abrupt_shutdown(h2::Reason::PROTOCOL_ERROR);
    let _ = timeout(DRAIN, std::future::poll_fn(|cx| connection.poll_closed(cx))).await;
    Err(Error::Protocol)
}

fn split_host(host: &str) -> Result<(String, ServerName<'static>), Error> {
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    let server_name = ServerName::try_from(host.to_owned()).map_err(|_| Error::Protocol)?;
    Ok((host.to_owned(), server_name))
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn tls_error(error: std::io::Error) -> Error {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>())
        .cloned()
        .map_or(Error::Transport, Error::Tls)
}

struct DriverGuard {
    task: tokio::task::JoinHandle<()>,
    _upgrade: H2WindowSender,
}

impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}
