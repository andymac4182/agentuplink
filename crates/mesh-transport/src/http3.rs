//! Bounded HTTP/3 peer streams over caller-owned Rustls and Quinn settings.
//!
//! TLS wrappers preserve the caller's provider, trust and identity policy,
//! while fixing the protocol ALPN and disabling early data. The client exposes
//! its verified server chain before any request can be dispatched. Server-side
//! callers inspect the verified client chain and each bounded request head
//! before admitting a request body.

mod server;

use std::{
    fmt,
    future::Future,
    net::SocketAddr,
    sync::{Arc, atomic::AtomicUsize},
};

use bytes::Bytes;
use http::{Request, Response};
use mesh_http::{Body, Chunk, LimitExceeded, ReceivedChunk};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::{
    sync::Semaphore,
    task::JoinHandle,
    time::{Instant, timeout_at},
};

pub use crate::identity::{PeerIdentity, PeerIdentityError};
use crate::{
    flow::{self, PeerWindows, StreamLease},
    h3_body,
};
pub use server::{PendingRequest, ServerConnection, ServerRecv, ServerSend, ServerStream};

/// HTTP/3's application protocol negotiation identifier.
pub const H3_ALPN: &[u8] = b"h3";

/// Per-connection application and HTTP/3 header bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Application bytes reserved for either direction of one stream.
    pub stream_body_bytes: usize,
    /// Application bytes reserved across all streams on the connection.
    pub connection_body_bytes: usize,
    /// Maximum admitted request streams on the connection.
    pub streams: usize,
    /// Largest application DATA chunk.
    pub chunk_bytes: usize,
    /// Maximum HTTP/3 field section accepted by the peer.
    pub header_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            stream_body_bytes: flow::DEFAULT_PEER_STREAM_BODY_BYTES,
            connection_body_bytes: flow::DEFAULT_PEER_CONNECTION_BODY_BYTES,
            streams: flow::DEFAULT_PEER_STREAMS_PER_CONNECTION,
            chunk_bytes: 64 * 1024,
            header_bytes: 32 * 1024,
        }
    }
}

impl Limits {
    fn validate(self) -> Result<(), Error> {
        if self.stream_body_bytes == 0
            || self.stream_body_bytes.checked_add(2 * 1024).is_none()
            || self.connection_body_bytes < self.stream_body_bytes
            || self.streams == 0
            || self.streams > Semaphore::MAX_PERMITS
            || self.chunk_bytes == 0
            || self.chunk_bytes > self.stream_body_bytes
            || self.header_bytes == 0
        {
            return Err(Error::InvalidLimits);
        }
        Ok(())
    }

    fn windows(self) -> PeerWindows {
        PeerWindows {
            stream_bytes: self.stream_body_bytes,
            connection_bytes: self.connection_body_bytes,
            streams: self.streams,
        }
    }
}

/// Failure from HTTP/3 peer setup, request admission or stream I/O.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The absolute setup or operation deadline elapsed.
    #[error("HTTP/3 peer deadline elapsed")]
    Timeout,
    /// TLS peer authentication failed or no peer certificate was provided.
    #[error("TLS peer authentication failed: {0}")]
    Authentication(String),
    /// TLS did not negotiate the HTTP/3 ALPN identifier.
    #[error("TLS did not negotiate HTTP/3 ALPN")]
    Alpn,
    /// This side has no free bounded application stream place.
    #[error("HTTP/3 peer stream capacity is exhausted")]
    Capacity,
    /// The remote peer cancelled a stream.
    #[error("HTTP/3 peer cancelled the stream")]
    Cancelled,
    /// A stream or connection ended before the body completed.
    #[error("HTTP/3 body was interrupted")]
    Interrupted,
    /// The peer is draining and will not accept another request.
    #[error("HTTP/3 peer is going away")]
    GoAway,
    /// The peer rejected this request before application dispatch.
    #[error("HTTP/3 peer refused the request before dispatch")]
    Refused,
    /// The operation requires a stream direction that has already ended.
    #[error("HTTP/3 stream is not in a state for this operation")]
    StreamEnded,
    /// The application supplied a chunk larger than the configured bound.
    #[error("HTTP/3 body chunk has {observed} bytes, maximum is {maximum}")]
    ChunkTooLarge {
        /// Supplied byte count.
        observed: usize,
        /// Configured maximum byte count.
        maximum: usize,
    },
    /// An HTTP/3 request or response field section exceeded its configured bound.
    #[error("HTTP/3 header field section has {observed} bytes, maximum is {maximum}")]
    HeaderTooLarge {
        /// Observed encoded header size.
        observed: u64,
        /// Configured maximum header size.
        maximum: u64,
    },
    /// Quinn or HTTP/3 rejected a connection or stream operation.
    #[error("HTTP/3 transport failed: {0}")]
    Transport(String),
    /// Bounded HTTP/3 DATA transfer failed.
    #[error("HTTP/3 body transfer failed: {0:?}")]
    Body(h3_body::Error),
    /// The configured application limits are inconsistent or out of range.
    #[error("invalid HTTP/3 peer limits")]
    InvalidLimits,
}

/// Failure while waiting for the peer's initial HTTP/3 SETTINGS frame.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    /// The caller's absolute setup deadline elapsed.
    #[error("HTTP/3 peer SETTINGS deadline elapsed")]
    Timeout,
    /// The HTTP/3 connection failed before peer SETTINGS arrived.
    #[error("HTTP/3 peer SETTINGS failed: {0}")]
    Connection(h3::error::ConnectionError),
}

/// Wait for initial peer SETTINGS without extending the caller's setup budget.
///
/// The future must be the connection's `wait_for_peer_settings` operation.
/// This helper deliberately has no skip or optional mode: callers that retain
/// a compatibility path where SETTINGS are consumed by later request handling
/// can keep that path explicit at the call site.
pub async fn wait_for_peer_settings_until<F>(
    deadline: Instant,
    wait: F,
) -> Result<(), SettingsError>
where
    F: Future<Output = Result<(), h3::error::ConnectionError>>,
{
    if Instant::now() >= deadline {
        return Err(SettingsError::Timeout);
    }

    match timeout_at(deadline, wait).await {
        Ok(Ok(())) if Instant::now() < deadline => Ok(()),
        Ok(Ok(())) | Err(_) => Err(SettingsError::Timeout),
        Ok(Err(error)) => Err(SettingsError::Connection(error)),
    }
}

/// Caller-owned client TLS policy constrained to this HTTP/3 protocol.
///
/// The supplied configuration retains its crypto provider, server trust roots
/// and client identity. The adapter clones it, fixes ALPN to `h3`, and disables
/// early data before constructing the Quinn configuration.
#[derive(Clone)]
pub struct ClientTls {
    config: Arc<rustls::ClientConfig>,
    expected_server_name: ServerName<'static>,
}

impl fmt::Debug for ClientTls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientTls")
            .field("expected_server_name", &self.expected_server_name)
            .field("alpn", &"h3")
            .finish_non_exhaustive()
    }
}

impl ClientTls {
    /// Configure HTTP/3 using caller-selected trust roots and client identity.
    #[must_use]
    pub fn new(
        config: Arc<rustls::ClientConfig>,
        expected_server_name: ServerName<'static>,
    ) -> Self {
        let mut config = (*config).clone();
        config.alpn_protocols = vec![H3_ALPN.to_vec()];
        config.enable_early_data = false;
        Self {
            config: Arc::new(config),
            expected_server_name,
        }
    }

    /// Build the caller-configured Quinn client with bounded peer windows.
    pub fn client_config(
        &self,
        mut transport: quinn::TransportConfig,
        limits: Limits,
    ) -> Result<quinn::ClientConfig, Error> {
        limits.validate()?;
        apply_initial_windows(&mut transport, limits)?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&self.config))
            .map_err(|error| Error::Transport(error.to_string()))?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        Ok(config)
    }
}

/// Caller-owned server TLS policy constrained to this HTTP/3 protocol.
///
/// The supplied configuration retains its crypto provider, client trust roots
/// and server identity. The adapter clones it, fixes ALPN to `h3`, and disables
/// early data before constructing the Quinn configuration. The caller chooses
/// whether client certificates are mandatory; server request admission still
/// needs to apply its own identity and authorization policy.
#[derive(Clone)]
pub struct ServerTls {
    config: Arc<rustls::ServerConfig>,
}

impl fmt::Debug for ServerTls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerTls")
            .field("alpn", &"h3")
            .finish_non_exhaustive()
    }
}

impl ServerTls {
    /// Configure HTTP/3 using caller-selected server identity and client trust.
    #[must_use]
    pub fn new(config: Arc<rustls::ServerConfig>) -> Self {
        let mut config = (*config).clone();
        config.alpn_protocols = vec![H3_ALPN.to_vec()];
        config.max_early_data_size = 0;
        Self {
            config: Arc::new(config),
        }
    }

    /// Build the caller-configured Quinn server with bounded peer windows.
    pub fn server_config(
        &self,
        mut transport: quinn::TransportConfig,
        limits: Limits,
    ) -> Result<quinn::ServerConfig, Error> {
        limits.validate()?;
        apply_initial_windows(&mut transport, limits)?;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::clone(&self.config))
            .map_err(|error| Error::Transport(error.to_string()))?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        Ok(config)
    }
}

fn apply_initial_windows(
    transport: &mut quinn::TransportConfig,
    limits: Limits,
) -> Result<(), Error> {
    let shared = limits
        .windows()
        .apply_initial(transport)
        .map_err(|_| Error::InvalidLimits)?;
    if shared {
        transport.share_stream_receive_window();
    }
    Ok(())
}

/// Return the verified peer certificate chain after a completed HTTP/3 TLS
/// handshake.
///
/// Call this on the server after accepting the QUIC handshake and before
/// building the HTTP/3 server or dispatching a request. The supplied Rustls
/// verifier authenticates the chain; the caller still applies its own peer
/// identity and authorization policy. Connections with another Quinn crypto
/// implementation, missing certificates, or a different ALPN are rejected.
pub fn verified_peer_identity(connection: &quinn::Connection) -> Result<PeerIdentity, Error> {
    let handshake = connection
        .handshake_data()
        .ok_or_else(|| Error::Authentication("TLS handshake metadata is unavailable".to_owned()))?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .map_err(|_| {
            Error::Authentication("caller TLS provider did not expose Rustls metadata".to_owned())
        })?;
    if handshake.protocol.as_deref() != Some(H3_ALPN) {
        return Err(Error::Alpn);
    }

    let certificates = connection
        .peer_identity()
        .ok_or_else(|| Error::Authentication(PeerIdentityError::Missing.to_string()))?
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| {
            Error::Authentication(
                "caller TLS provider did not expose a certificate chain".to_owned(),
            )
        })?;
    PeerIdentity::try_from_verified_certificates(&certificates)
        .map_err(|error| Error::Authentication(error.to_string()))
}

/// Apply the same application-derived windows after the QUIC handshake.
///
/// Callers using the server configuration helper apply this to each accepted
/// connection. The client adapter applies it during setup itself.
pub fn apply_live_windows(connection: &quinn::Connection, limits: Limits) -> Result<(), Error> {
    limits.validate()?;
    limits
        .windows()
        .apply_live(connection)
        .map_err(|_| Error::InvalidLimits)
}

/// Authenticated, HTTP/3-ready client side of a peer connection.
///
/// Dropping this value closes the QUIC connection and stops its H3 driver.
/// Request heads are opened through one mutable sender; the returned stream
/// halves can then make progress independently on separate tasks.
pub struct PeerClient {
    connection: quinn::Connection,
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver: JoinHandle<h3::error::ConnectionError>,
    peer_identity: PeerIdentity,
    places: Arc<Semaphore>,
    connection_bytes: Arc<AtomicUsize>,
    limits: Limits,
}

impl PeerClient {
    /// Connect and wait for the peer's HTTP/3 SETTINGS using one absolute
    /// deadline for QUIC and H3 setup.
    ///
    /// `tls` retains caller-selected trust roots, provider, client identity and
    /// expected server name. It fixes `h3` ALPN and disables early data. No H3
    /// request is opened before the complete QUIC handshake, verified peer
    /// identity check and peer SETTINGS readiness. The caller's other QUIC
    /// transport settings are supplied in `transport`; the adapter replaces
    /// only the application windows and stream counts before the handshake.
    pub async fn connect(
        endpoint: &quinn::Endpoint,
        address: SocketAddr,
        tls: ClientTls,
        transport: quinn::TransportConfig,
        limits: Limits,
        setup_deadline: Instant,
    ) -> Result<Self, Error> {
        let config = tls.client_config(transport, limits)?;
        ensure_before(setup_deadline)?;
        let server_name = tls.expected_server_name.to_str();
        let connecting = endpoint
            .connect_with(config, address, server_name.as_ref())
            .map_err(|error| Error::Transport(error.to_string()))?;
        let connection = timeout_at(setup_deadline, connecting)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(classify_handshake_error)?;

        let setup = async {
            ensure_before(setup_deadline)?;
            let peer_identity = verified_peer_identity(&connection)?;
            apply_live_windows(&connection, limits)?;
            let quic = h3_quinn::Connection::new(connection.clone());
            let mut builder = h3::client::builder();
            builder.max_field_section_size(limits.header_bytes as u64);
            let (mut driver, sender) =
                timeout_at(setup_deadline, builder.build::<_, _, Bytes>(quic))
                    .await
                    .map_err(|_| Error::Timeout)?
                    .map_err(|error| Error::Transport(error.to_string()))?;
            ensure_before(setup_deadline)?;
            wait_for_peer_settings_until(setup_deadline, driver.wait_for_peer_settings())
                .await
                .map_err(map_settings_error)?;
            ensure_before(setup_deadline)?;
            Ok::<_, Error>((driver, sender, peer_identity))
        }
        .await;

        let (mut driver, sender, peer_identity) = match setup {
            Ok(setup) => setup,
            Err(error) => {
                connection.close(quinn::VarInt::from_u32(0), b"HTTP/3 setup failed");
                return Err(error);
            }
        };
        let driver = tokio::spawn(async move { driver.wait_idle().await });
        Ok(Self {
            connection,
            sender,
            driver,
            peer_identity,
            places: Arc::new(Semaphore::new(limits.streams)),
            connection_bytes: Arc::new(AtomicUsize::new(0)),
            limits,
        })
    }

    /// The server chain verified by the caller's TLS policy during connect.
    #[must_use]
    pub fn peer_identity(&self) -> &PeerIdentity {
        &self.peer_identity
    }

    /// Open a request under an absolute stream-admission and header-write
    /// deadline. `Refused` and `GoAway` mean the request was not dispatched.
    pub async fn open_request(
        &self,
        request: Request<()>,
        deadline: Instant,
    ) -> Result<(PeerSend, PeerRecv), Error> {
        if self.connection.close_reason().is_some() {
            return Err(Error::Interrupted);
        }
        let connection = self.connection.clone();
        let places = Arc::clone(&self.places);
        let permit = flow::acquire_stream_before(
            &places,
            deadline,
            move || async move {
                let _ = connection.closed().await;
                Error::Interrupted
            },
            || Error::Capacity,
        )
        .await?;
        let mut sender = self.sender.clone();
        let stream = timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(classify_stream_error)?;
        let (send, recv) = stream.split();
        let (send_budget, recv_budget) = StreamLease::pair(
            permit,
            Arc::clone(&self.connection_bytes),
            self.limits.stream_body_bytes,
            self.limits.connection_body_bytes,
            self.limits.chunk_bytes,
        );
        Ok((
            PeerSend {
                stream: send,
                budget: send_budget,
                finished: false,
                cancelled: false,
            },
            PeerRecv {
                stream: recv,
                budget: recv_budget,
                finished: false,
                response_received: false,
            },
        ))
    }

    /// Open one bounded request stream under an absolute deadline.
    pub async fn open(
        &self,
        request: Request<()>,
        deadline: Instant,
    ) -> Result<ClientStream, Error> {
        let (send, recv) = self.open_request(request, deadline).await?;
        Ok(ClientStream { send, recv })
    }

    /// Close the transport with an orderly application close.
    pub fn close(&self) {
        self.connection
            .close(quinn::VarInt::from_u32(0), b"HTTP/3 peer closed");
    }
}

impl Drop for PeerClient {
    fn drop(&mut self) {
        self.close();
        self.driver.abort();
    }
}

/// Client-side HTTP/3 connection, matching the shared HTTP/2 client role.
pub type Client = PeerClient;

/// Client request and response stream, matching the shared HTTP/2 stream role.
pub struct ClientStream {
    send: PeerSend,
    recv: PeerRecv,
}

impl ClientStream {
    /// Split request sending and response receiving for concurrent progress.
    pub fn split(self) -> (ClientSend, ClientRecv) {
        (self.send, self.recv)
    }

    /// Cancel both directions of this request stream.
    pub fn cancel(&mut self) {
        self.send.cancel();
        self.recv.cancel();
    }

    /// Send one request body chunk under the caller's absolute deadline.
    pub async fn send_chunk_until(&mut self, chunk: Bytes, deadline: Instant) -> Result<(), Error> {
        self.send.send_chunk_until(chunk, deadline).await
    }

    /// Finish the request body under the caller's absolute deadline.
    pub async fn finish_until(&mut self, deadline: Instant) -> Result<(), Error> {
        self.send.finish_until(deadline).await
    }

    /// Receive response headers under the caller's absolute deadline.
    pub async fn recv_response_until(&mut self, deadline: Instant) -> Result<Response<()>, Error> {
        self.recv.recv_response_until(deadline).await
    }

    /// Receive one response chunk under the caller's absolute deadline.
    pub async fn recv_chunk_until(&mut self, deadline: Instant) -> Result<Option<Chunk>, Error> {
        self.recv.recv_chunk_until(deadline).await
    }
}

/// Request sender returned by [`ClientStream::split`].
pub type ClientSend = PeerSend;

/// Response receiver returned by [`ClientStream::split`].
pub type ClientRecv = PeerRecv;

/// HTTP/3 request body sender returned by [`PeerClient::open_request`].
pub struct PeerSend {
    stream: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    budget: StreamLease,
    finished: bool,
    cancelled: bool,
}

struct CancelPeerSendOnDrop<'a> {
    send: &'a mut PeerSend,
    armed: bool,
}

impl Drop for CancelPeerSendOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.send.cancel();
        }
    }
}

impl PeerSend {
    /// Send one application chunk under an absolute deadline.
    pub async fn send_chunk_until(&mut self, chunk: Bytes, deadline: Instant) -> Result<(), Error> {
        if self.finished {
            return Err(Error::StreamEnded);
        }
        let mut write = CancelPeerSendOnDrop {
            send: self,
            armed: true,
        };
        let budget = Arc::clone(&*write.send.budget);
        let result =
            h3_body::client::send_chunk_until(&mut write.send.stream, &budget, deadline, chunk)
                .await
                .map_err(classify_body_error);
        if matches!(
            &result,
            Ok(())
                | Err(Error::Body(h3_body::Error::Limit(
                    LimitExceeded::Body { .. }
                )))
        ) {
            write.armed = false;
        }
        result
    }

    /// Send one logical body under an absolute deadline without ending it.
    pub async fn send_body_until(
        &mut self,
        body: Body<'_>,
        deadline: Instant,
    ) -> Result<(), Error> {
        if self.finished {
            return Err(Error::StreamEnded);
        }
        let mut write = CancelPeerSendOnDrop {
            send: self,
            armed: true,
        };
        let budget = Arc::clone(&*write.send.budget);
        let result =
            h3_body::client::send_body_until(&mut write.send.stream, &budget, deadline, body)
                .await
                .map_err(classify_body_error);
        if matches!(
            &result,
            Ok(())
                | Err(Error::Body(h3_body::Error::Limit(
                    LimitExceeded::Body { .. }
                )))
        ) {
            write.armed = false;
        }
        result
    }

    /// Finish the request body under an absolute deadline.
    pub async fn finish_until(&mut self, deadline: Instant) -> Result<(), Error> {
        if self.finished {
            return Err(Error::StreamEnded);
        }
        let mut write = CancelPeerSendOnDrop {
            send: self,
            armed: true,
        };
        match timeout_at(deadline, write.send.stream.finish()).await {
            Ok(Ok(())) => {
                write.send.finished = true;
                write.send.budget.finish();
                write.armed = false;
                Ok(())
            }
            Ok(Err(error)) => {
                let error = classify_stream_error(error);
                Err(error)
            }
            Err(_) => Err(Error::Timeout),
        }
    }

    /// Abort the request sending direction.
    pub fn cancel(&mut self) {
        if !self.cancelled {
            self.stream
                .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            self.cancelled = true;
        }
        self.finished = true;
        self.budget.finish();
    }
}

impl Drop for PeerSend {
    fn drop(&mut self) {
        if !self.finished {
            self.stream
                .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

/// HTTP/3 response receiver returned by [`PeerClient::open_request`].
pub struct PeerRecv {
    stream: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    budget: StreamLease,
    finished: bool,
    response_received: bool,
}

struct CancelPeerRecvOnDrop<'a> {
    recv: &'a mut PeerRecv,
    armed: bool,
}

impl Drop for CancelPeerRecvOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.recv.cancel();
        }
    }
}

impl PeerRecv {
    /// Receive response headers under an absolute deadline.
    pub async fn recv_response_until(&mut self, deadline: Instant) -> Result<Response<()>, Error> {
        if self.response_received || self.finished {
            return Err(Error::StreamEnded);
        }
        let mut read = CancelPeerRecvOnDrop {
            recv: self,
            armed: true,
        };
        match timeout_at(deadline, read.recv.stream.recv_response()).await {
            Ok(Ok(response)) => {
                read.recv.response_received = true;
                read.armed = false;
                Ok(response)
            }
            Ok(Err(error)) => Err(classify_stream_error(error)),
            Err(_) => Err(Error::Timeout),
        }
    }

    /// Receive one bounded response chunk. `None` means a clean HTTP/3 body
    /// end; reset or incomplete body data remains an error.
    pub async fn recv_chunk_until(&mut self, deadline: Instant) -> Result<Option<Chunk>, Error> {
        if !self.response_received || self.finished {
            return Err(Error::StreamEnded);
        }
        let mut read = CancelPeerRecvOnDrop {
            recv: self,
            armed: true,
        };
        let budget = Arc::clone(&*read.recv.budget);
        let chunk = h3_body::client::recv_chunk_until(&mut read.recv.stream, &budget, deadline)
            .await
            .map_err(classify_body_error);
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(error) => {
                if matches!(
                    &error,
                    Error::Body(h3_body::Error::Limit(LimitExceeded::Body { .. }))
                ) {
                    read.armed = false;
                }
                return Err(error);
            }
        };
        if chunk.is_none() {
            read.recv.finished = true;
            read.recv.budget.finish();
        }
        read.armed = false;
        Ok(chunk)
    }

    /// Receive one chunk while retaining its single-owner byte reservation.
    pub async fn recv_owned_chunk_until(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<ReceivedChunk>, Error> {
        if !self.response_received || self.finished {
            return Err(Error::StreamEnded);
        }
        let mut read = CancelPeerRecvOnDrop {
            recv: self,
            armed: true,
        };
        let budget = Arc::clone(&*read.recv.budget);
        let chunk =
            h3_body::client::recv_owned_chunk_until(&mut read.recv.stream, &budget, deadline)
                .await
                .map_err(classify_body_error);
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(error) => {
                if matches!(
                    &error,
                    Error::Body(h3_body::Error::Limit(LimitExceeded::Body { .. }))
                ) {
                    read.armed = false;
                }
                return Err(error);
            }
        };
        if chunk.is_none() {
            read.recv.finished = true;
            read.recv.budget.finish();
        }
        read.armed = false;
        Ok(chunk)
    }

    /// Stop receiving the response body.
    pub fn cancel(&mut self) {
        if !self.finished {
            self.stream
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            self.finished = true;
        }
        self.budget.finish();
    }
}

impl Drop for PeerRecv {
    fn drop(&mut self) {
        if !self.finished {
            self.stream
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

fn classify_handshake_error(error: quinn::ConnectionError) -> Error {
    let no_application_protocol = quinn::TransportErrorCode::crypto(u8::from(
        rustls::AlertDescription::NoApplicationProtocol,
    ));
    let code = match &error {
        quinn::ConnectionError::TransportError(error) => Some(error.code),
        quinn::ConnectionError::ConnectionClosed(close) => Some(close.error_code),
        _ => None,
    };
    if code == Some(no_application_protocol) {
        Error::Alpn
    } else {
        Error::Transport(error.to_string())
    }
}

fn classify_stream_error(error: h3::error::StreamError) -> Error {
    match &error {
        #[allow(clippy::unneeded_struct_pattern)]
        h3::error::StreamError::RemoteClosing { .. } => Error::GoAway,
        h3::error::StreamError::RemoteTerminate { code, .. }
            if *code == h3::error::Code::H3_REQUEST_REJECTED =>
        {
            Error::Refused
        }
        h3::error::StreamError::RemoteTerminate { code, .. }
            if *code == h3::error::Code::H3_REQUEST_CANCELLED =>
        {
            Error::Cancelled
        }
        h3::error::StreamError::RemoteTerminate { .. } => Error::Interrupted,
        h3::error::StreamError::HeaderTooBig {
            actual_size,
            max_size,
            ..
        } => Error::HeaderTooLarge {
            observed: *actual_size,
            maximum: *max_size,
        },
        _ => Error::Transport(error.to_string()),
    }
}

fn classify_connection_error(error: h3::error::ConnectionError) -> Error {
    if error.is_timeout() {
        Error::Timeout
    } else if error.is_h3_no_error() {
        Error::Interrupted
    } else {
        Error::Transport(error.to_string())
    }
}

fn map_settings_error(error: SettingsError) -> Error {
    match error {
        SettingsError::Timeout => Error::Timeout,
        SettingsError::Connection(error) => classify_connection_error(error),
    }
}

fn classify_body_error(error: h3_body::Error) -> Error {
    match error {
        h3_body::Error::Timeout => Error::Timeout,
        h3_body::Error::Limit(LimitExceeded::Chunk { observed, maximum }) => {
            Error::ChunkTooLarge { observed, maximum }
        }
        h3_body::Error::Client(error) | h3_body::Error::Server(error) => {
            classify_stream_error(error)
        }
        error => Error::Body(error),
    }
}

fn ensure_before(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Timeout)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    };

    #[test]
    fn tls_wrappers_keep_caller_policy_and_disable_early_data() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_config = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let client = ClientTls::new(
            Arc::new(client_config),
            ServerName::try_from("peer.example.test".to_owned()).expect("server name"),
        );
        assert_eq!(client.config.alpn_protocols, vec![H3_ALPN.to_vec()]);
        assert!(!client.config.enable_early_data);
        assert!(Arc::ptr_eq(client.config.crypto_provider(), &provider));
        client
            .client_config(quinn::TransportConfig::default(), Limits::default())
            .expect("caller Rustls client policy converts to Quinn");

        let key = rcgen::KeyPair::generate().expect("server key");
        let certificate = rcgen::CertificateParams::new(vec!["peer.example.test".to_owned()])
            .expect("server certificate params")
            .self_signed(&key)
            .expect("server certificate");
        let server_config = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("server config");
        let server = ServerTls::new(Arc::new(server_config));
        assert_eq!(server.config.alpn_protocols, vec![H3_ALPN.to_vec()]);
        assert_eq!(server.config.max_early_data_size, 0);
        assert!(Arc::ptr_eq(server.config.crypto_provider(), &provider));
        server
            .server_config(quinn::TransportConfig::default(), Limits::default())
            .expect("caller Rustls server policy converts to Quinn");
    }
}
