//! Authenticated, bounded HTTP/2 peer transport over caller-owned TLS.
//!
//! This module owns the HTTP/2 handshake, request multiplexing, flow-control
//! limits and stream result classification. It does not decide which peer a
//! certificate represents or whether a request is authorized. A server gets
//! the verified peer certificate chain with each pending request and must
//! admit that request before it can access the body.

mod queued;

use std::{
    fmt,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

pub use crate::identity::{PeerIdentity, PeerIdentityError};
use bytes::Bytes;
use http::{Request, Response};
use mesh_http::BodyBudget;
use queued::SendQueue;
use rustls::pki_types::{CertificateDer, ServerName};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// HTTP/2's application protocol negotiation identifier.
pub const H2_ALPN: &[u8] = b"h2";

/// Largest frame size this adapter will advertise.
pub const MAX_FRAME_BYTES: u32 = (1 << 24) - 1;

/// Default maximum concurrently active request streams on one connection.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: u32 = 128;

/// Default maximum decompressed HTTP/2 header-list size.
pub const DEFAULT_MAX_HEADER_LIST_BYTES: u32 = 64 * 1024;

/// Stream reset code used when a relay has no free request slot.
const BUSY_REASON: u32 = u32::from_be_bytes(*b"busy");

/// Bounds for one authenticated HTTP/2 connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum active request streams.
    pub max_concurrent_streams: u32,
    /// Maximum decompressed request or response header-list size.
    pub max_header_list_bytes: u32,
    /// Receive window offered to one stream.
    pub stream_window_bytes: u32,
    /// Receive window offered to the whole connection.
    pub connection_window_bytes: u32,
    /// Maximum bytes the h2 sender may buffer before flow control.
    pub max_send_buffer_bytes: usize,
    /// Largest body chunk returned to an application.
    pub max_chunk_bytes: usize,
    /// Maximum wait for one stream operation to make progress.
    pub stream_idle_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            max_header_list_bytes: DEFAULT_MAX_HEADER_LIST_BYTES,
            stream_window_bytes: 384 * 1024,
            connection_window_bytes: 48 * 1024 * 1024,
            max_send_buffer_bytes: 384 * 1024,
            max_chunk_bytes: 64 * 1024,
            stream_idle_timeout: Duration::from_secs(15),
        }
    }
}

impl Limits {
    fn stream_deadline(self) -> Result<Instant, Error> {
        Instant::now()
            .checked_add(self.stream_idle_timeout)
            .ok_or(Error::InvalidLimits)
    }

    fn validate(self) -> Result<Self, Error> {
        const MAX_WINDOW: u32 = (1 << 31) - 1;
        if self.max_concurrent_streams == 0
            || self.max_header_list_bytes == 0
            || self.stream_window_bytes == 0
            || self.stream_window_bytes > MAX_WINDOW
            || self.connection_window_bytes == 0
            || self.connection_window_bytes > MAX_WINDOW
            || self.max_send_buffer_bytes == 0
            || u32::try_from(self.max_send_buffer_bytes).is_err()
            || self.max_chunk_bytes == 0
            || u32::try_from(self.max_chunk_bytes).is_err()
            || self.stream_idle_timeout.is_zero()
            || Instant::now()
                .checked_add(self.stream_idle_timeout)
                .is_none()
        {
            return Err(Error::InvalidLimits);
        }
        Ok(self)
    }

    fn frame_size(self) -> u32 {
        u32::try_from(
            self.max_chunk_bytes
                .clamp(1 << 14, MAX_FRAME_BYTES as usize),
        )
        .unwrap_or(1 << 14)
    }
}

/// A result specific to an HTTP/2 peer connection or stream.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum Error {
    /// The setup deadline or stream inactivity deadline elapsed.
    #[error("HTTP/2 transport deadline elapsed")]
    Timeout,
    /// TLS peer authentication failed or no peer certificate was provided.
    #[error("TLS peer authentication failed: {0}")]
    Authentication(String),
    /// TLS did not negotiate the HTTP/2 ALPN identifier.
    #[error("TLS did not negotiate HTTP/2 ALPN")]
    Alpn,
    /// The remote peer refused a stream before dispatch.
    #[error("HTTP/2 peer refused the stream")]
    Refused,
    /// The remote peer has no free request slot.
    #[error("HTTP/2 peer has no free request slot")]
    Capacity,
    /// The remote peer cancelled a stream.
    #[error("HTTP/2 peer cancelled the stream")]
    Cancelled,
    /// A stream or connection ended before the body completed.
    #[error("HTTP/2 body was interrupted")]
    Interrupted,
    /// The peer announced GOAWAY and did not accept this request.
    #[error("HTTP/2 peer is going away")]
    GoAway,
    /// The operation requires a response body that has not been admitted or
    /// whose response head has already been consumed.
    #[error("HTTP/2 stream is not in a state for this operation")]
    StreamEnded,
    /// The application supplied a chunk larger than the configured bound.
    #[error("HTTP/2 body chunk has {observed} bytes, maximum is {maximum}")]
    ChunkTooLarge {
        /// Supplied byte count.
        observed: usize,
        /// Configured maximum byte count.
        maximum: usize,
    },
    /// The caller's aggregate body budget refused this DATA chunk.
    /// No part of this chunk was enqueued and the stream is still open.
    #[error("HTTP/2 in-flight body would have {observed} bytes, maximum is {maximum}")]
    BodyTooLarge {
        /// Resulting number of charged bytes.
        observed: usize,
        /// Budget limit in bytes.
        maximum: usize,
    },
    /// A connection limit is zero or exceeds the protocol range.
    #[error("HTTP/2 limits must be nonzero and fit the protocol")]
    InvalidLimits,
    /// The HTTP/2 implementation rejected a connection or stream operation.
    #[error("HTTP/2 transport failed: {0}")]
    Transport(String),
}

fn peer_identity_from_certificates(
    certificates: Option<&[CertificateDer<'static>]>,
) -> Result<PeerIdentity, Error> {
    let certificates = certificates
        .ok_or_else(|| Error::Authentication(PeerIdentityError::Missing.to_string()))?;
    PeerIdentity::from_verified_certificates(certificates)
}

impl PeerIdentity {
    /// Retain a certificate chain authenticated by the caller's TLS policy.
    ///
    /// This preserves the HTTP/2 adapter's original return type. Applications
    /// that share the identity type without enabling HTTP/2 can use
    /// [`Self::try_from_verified_certificates`].
    pub fn from_verified_certificates(
        certificates: &[CertificateDer<'static>],
    ) -> Result<Self, Error> {
        Self::try_from_verified_certificates(certificates)
            .map_err(|error| Error::Authentication(error.to_string()))
    }
}

/// A client-side TLS configuration for this HTTP/2 protocol.
///
/// The supplied rustls configuration remains the source of the crypto
/// provider, trust roots and client credentials. This adapter clones it and
/// changes only ALPN and early-data settings for the HTTP/2 connection.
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
            .field("alpn", &"h2")
            .finish_non_exhaustive()
    }
}

impl ClientTls {
    /// Configure HTTP/2 using caller-selected trust roots and client identity.
    #[must_use]
    pub fn new(
        config: Arc<rustls::ClientConfig>,
        expected_server_name: ServerName<'static>,
    ) -> Self {
        let mut config = (*config).clone();
        config.alpn_protocols = vec![H2_ALPN.to_vec()];
        // HTTP/2 requests are only exposed after this handshake returns.
        // Disabling early data also keeps callers from accidentally enabling
        // replayable request bytes through a shared relay configuration.
        config.enable_early_data = false;
        Self {
            config: Arc::new(config),
            expected_server_name,
        }
    }

    /// Complete TLS under one caller-provided absolute setup deadline.
    ///
    /// The caller's certificate verifier checks the expected server name and
    /// trust root. The returned identity is safe for caller policy to inspect
    /// before it sends its first request.
    pub async fn connect<S>(
        &self,
        io: S,
        deadline: Instant,
    ) -> Result<(PeerIdentity, tokio_rustls::client::TlsStream<S>), Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let tls = TlsConnector::from(self.config.clone());
        let stream = timeout_at(deadline, tls.connect(self.expected_server_name.clone(), io))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(classify_tls_error)?;
        let (_, session) = stream.get_ref();
        require_h2_alpn(session.alpn_protocol())?;
        let identity = peer_identity_from_certificates(session.peer_certificates())?;
        Ok((identity, stream))
    }
}

/// A server-side TLS configuration for this HTTP/2 protocol.
///
/// The caller supplies mandatory client-certificate verification, trust roots,
/// provider and server identity. The adapter clones that configuration and
/// fixes the protocol to `h2` with early data disabled.
#[derive(Clone)]
pub struct ServerTls {
    config: Arc<rustls::ServerConfig>,
}

impl fmt::Debug for ServerTls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerTls")
            .field("alpn", &"h2")
            .field("mutual_authentication", &"required")
            .finish_non_exhaustive()
    }
}

impl ServerTls {
    /// Configure HTTP/2 using caller-selected server identity and client CA.
    #[must_use]
    pub fn new(config: Arc<rustls::ServerConfig>) -> Self {
        let mut config = (*config).clone();
        config.alpn_protocols = vec![H2_ALPN.to_vec()];
        config.max_early_data_size = 0;
        Self {
            config: Arc::new(config),
        }
    }

    /// Complete TLS under one caller-provided absolute setup deadline.
    ///
    /// A server configuration that does not require client certificates is
    /// rejected after the handshake, before any HTTP request is admitted.
    pub async fn accept<S>(
        &self,
        io: S,
        deadline: Instant,
    ) -> Result<(PeerIdentity, tokio_rustls::server::TlsStream<S>), Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let tls = TlsAcceptor::from(self.config.clone());
        let stream = timeout_at(deadline, tls.accept(io))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(classify_tls_error)?;
        let (_, session) = stream.get_ref();
        require_h2_alpn(session.alpn_protocol())?;
        let identity = peer_identity_from_certificates(session.peer_certificates())?;
        Ok((identity, stream))
    }
}

fn classify_tls_error(error: std::io::Error) -> Error {
    match error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::NoApplicationProtocol)
        | Some(rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol)) => {
            Error::Alpn
        }
        Some(_) => Error::Authentication(error.to_string()),
        None => Error::Transport(error.to_string()),
    }
}

fn require_h2_alpn(alpn: Option<&[u8]>) -> Result<(), Error> {
    if alpn == Some(H2_ALPN) {
        Ok(())
    } else {
        Err(Error::Alpn)
    }
}

/// A completed client HTTP/2 handshake and its connection driver.
pub struct ClientHandshake<S> {
    /// Authenticated server certificate chain, verified by client TLS policy.
    pub peer_identity: PeerIdentity,
    /// Request opener for concurrent streams.
    pub client: Client,
    /// The future that drives frames, PINGs and GOAWAY on this connection.
    pub driver: h2::client::Connection<S, Bytes>,
}

/// A completed server HTTP/2 handshake.
pub struct ServerConnection<S> {
    peer_identity: PeerIdentity,
    connection: h2::server::Connection<S, Bytes>,
    limits: Limits,
}

impl<S> ServerConnection<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// The mTLS-authenticated client certificate chain for every request.
    #[must_use]
    pub fn peer_identity(&self) -> &PeerIdentity {
        &self.peer_identity
    }

    /// Ask HTTP/2 to send GOAWAY and stop admitting later streams.
    pub fn graceful_shutdown(&mut self) {
        self.connection.graceful_shutdown();
    }

    /// Abruptly end the HTTP/2 connection with `NO_ERROR` after local
    /// cancellation or emergency shutdown.
    pub fn abrupt_shutdown(&mut self) {
        self.connection.abrupt_shutdown(h2::Reason::NO_ERROR);
    }

    /// Get the HTTP/2 PING handle used by a caller's connection liveness
    /// policy.
    pub fn ping_pong(&mut self) -> Option<h2::PingPong> {
        self.connection.ping_pong()
    }
}

impl<S> ServerConnection<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Accept the next request head. Its body remains unavailable until
    /// [`PendingRequest::admit`] is called after caller policy succeeds.
    pub async fn accept(&mut self) -> Result<Option<PendingRequest>, Error> {
        let Some(request) = self.connection.accept().await else {
            return Ok(None);
        };
        let (request, reply) = request.map_err(|error| classify_h2_error(&error))?;
        let (parts, body) = request.into_parts();
        Ok(Some(PendingRequest {
            inner: Some(PendingInner {
                head: Request::from_parts(parts, ()),
                body,
                reply,
            }),
            peer_identity: self.peer_identity.clone(),
            limits: self.limits,
        }))
    }
}

/// The client side of one HTTP/2 connection.
#[derive(Clone)]
pub struct Client {
    sender: h2::client::SendRequest<Bytes>,
    limits: Limits,
}

impl Client {
    /// Open one request stream. The request body can be sent concurrently with
    /// reading its response after splitting the returned handle.
    pub async fn open(&self, request: Request<()>) -> Result<ClientStream, Error> {
        let deadline = self.limits.stream_deadline()?;
        let mut sender = timeout_at(deadline, self.sender.clone().ready())
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|error| classify_h2_error(&error))?;
        let (response, send) = sender
            .send_request(request, false)
            .map_err(|error| classify_h2_error(&error))?;
        Ok(ClientStream {
            send: ClientSend::new(send, self.limits),
            recv: ClientRecv {
                state: ClientResponse::Head(response),
                limits: self.limits,
            },
        })
    }

    /// Whether the peer has sent GOAWAY or the HTTP/2 connection has closed.
    ///
    /// This does not dispatch a request or register a wakeup. Callers that
    /// supervise an idle connection should also poll the connection driver.
    #[must_use]
    pub fn is_going_away(&self) -> bool {
        let mut sender = self.sender.clone();
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        matches!(
            sender.poll_ready(&mut context),
            std::task::Poll::Ready(Err(error)) if classify_h2_error(&error) == Error::GoAway
        )
    }
}

/// One client request and response stream.
pub struct ClientStream {
    send: ClientSend,
    recv: ClientRecv,
}

impl ClientStream {
    /// Split request sending and response receiving for concurrent progress.
    pub fn split(self) -> (ClientSend, ClientRecv) {
        (self.send, self.recv)
    }

    /// Reset both halves of this HTTP/2 stream with `CANCEL`.
    pub fn cancel(&mut self) {
        self.send.cancel();
        self.recv.cancel_read();
    }

    /// Send one request body chunk.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), Error> {
        self.send.send_chunk(chunk).await
    }

    /// End the request body cleanly.
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.send.finish().await
    }

    /// Receive response headers.
    pub async fn recv_response(&mut self) -> Result<Response<()>, Error> {
        self.recv.recv_response().await
    }

    /// Receive one response body chunk. `Ok(None)` is a clean end-of-body.
    pub async fn recv_chunk(&mut self) -> Result<Option<Bytes>, Error> {
        self.recv.recv_chunk().await
    }

    /// Receive one response body chunk using the caller's absolute deadline.
    pub async fn recv_chunk_until(&mut self, deadline: Instant) -> Result<Option<Bytes>, Error> {
        self.recv.recv_chunk_until(deadline).await
    }
}

/// A client request body sender. Calling [`Self::cancel`] sends one
/// `RST_STREAM`, which terminates both HTTP/2 directions.
pub struct ClientSend {
    stream: Option<h2::SendStream<Bytes>>,
    queue: SendQueue,
    limits: Limits,
    ended: bool,
}

struct CancelClientWriteOnDrop<'a> {
    send: &'a mut ClientSend,
    armed: bool,
}

impl Drop for CancelClientWriteOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.send.cancel();
        }
    }
}

impl ClientSend {
    fn new(stream: h2::SendStream<Bytes>, limits: Limits) -> Self {
        Self {
            stream: Some(stream),
            limits,
            queue: SendQueue::default(),
            ended: false,
        }
    }

    /// Send one bounded request body chunk under the stream idle policy.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), Error> {
        let deadline = self.limits.stream_deadline()?;
        self.send_chunk_until(chunk, deadline).await
    }

    /// Send one bounded request body chunk under a caller-supplied deadline.
    pub async fn send_chunk_until(&mut self, chunk: Bytes, deadline: Instant) -> Result<(), Error> {
        self.send_inner(chunk, deadline, None).await
    }

    /// Charge queued DATA through the final transport buffer, including
    /// splits retained after this call returns. Wait for this sender's own
    /// queue under the caller's deadline. Refusal by the shared byte budget
    /// leaves the stream open and does not queue the rejected chunk.
    pub async fn send_budgeted_chunk_until(
        &mut self,
        chunk: Bytes,
        deadline: Instant,
        budget: &Arc<BodyBudget>,
    ) -> Result<(), Error> {
        self.send_inner(chunk, deadline, Some(budget)).await
    }

    async fn send_inner(
        &mut self,
        chunk: Bytes,
        deadline: Instant,
        budget: Option<&Arc<BodyBudget>>,
    ) -> Result<(), Error> {
        if self.ended {
            return Err(Error::StreamEnded);
        }
        if chunk.len() > self.limits.max_chunk_bytes {
            self.cancel();
            return Err(Error::ChunkTooLarge {
                observed: chunk.len(),
                maximum: self.limits.max_chunk_bytes,
            });
        }
        let mut write = CancelClientWriteOnDrop {
            send: self,
            armed: true,
        };
        let stream = write.send.stream.as_mut().ok_or(Error::StreamEnded)?;
        let result = send_h2_chunk(
            stream,
            chunk,
            deadline,
            budget,
            &mut write.send.queue,
            write.send.limits.max_chunk_bytes,
        )
        .await;
        write.armed = !matches!(result, Ok(()) | Err(Error::BodyTooLarge { .. }));
        result
    }

    /// End the request body cleanly.
    pub async fn finish(&mut self) -> Result<(), Error> {
        if self.ended {
            return Err(Error::StreamEnded);
        }
        let deadline = self.limits.stream_deadline()?;
        let result = {
            let stream = self.stream.as_mut().ok_or(Error::StreamEnded)?;
            match timeout_at(deadline, async {
                stream
                    .send_data(Bytes::new(), true)
                    .map_err(|error| classify_h2_error(&error))
            })
            .await
            {
                Ok(result) => result,
                Err(_) => Err(Error::Timeout),
            }
        };
        match result {
            Ok(()) => {
                // Keep the stream handle until the response side is done so
                // an explicit later cancellation can still reset both sides.
                self.ended = true;
                Ok(())
            }
            Err(error) => {
                self.cancel();
                Err(error)
            }
        }
    }

    /// Reset request and response halves of this stream.
    pub fn cancel(&mut self) {
        if let Some(stream) = self.stream.as_mut() {
            stream.send_reset(h2::Reason::CANCEL);
        }
        self.stream = None;
        self.ended = true;
    }
}

impl Drop for ClientSend {
    fn drop(&mut self) {
        if !self.ended {
            self.cancel();
        }
    }
}

enum ClientResponse {
    Head(h2::client::ResponseFuture),
    Body(ReceiveBody),
    Ended,
}

/// A client response receiver.
pub struct ClientRecv {
    state: ClientResponse,
    limits: Limits,
}

impl ClientRecv {
    /// Receive response headers under the stream idle policy.
    pub async fn recv_response(&mut self) -> Result<Response<()>, Error> {
        let ClientResponse::Head(head) = &mut self.state else {
            return Err(Error::StreamEnded);
        };
        let deadline = self.limits.stream_deadline()?;
        let response = timeout_at(deadline, head)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|error| classify_h2_error(&error))?;
        let (parts, body) = response.into_parts();
        self.state = ClientResponse::Body(ReceiveBody::new(body, self.limits));
        Ok(Response::from_parts(parts, ()))
    }

    /// Receive one response body chunk. `Ok(None)` means the peer sent a
    /// clean `END_STREAM`; resets and transport loss return typed errors.
    pub async fn recv_chunk(&mut self) -> Result<Option<Bytes>, Error> {
        let deadline = self.limits.stream_deadline()?;
        self.recv_chunk_until(deadline).await
    }

    /// Receive one response body chunk under a caller-supplied deadline.
    pub async fn recv_chunk_until(&mut self, deadline: Instant) -> Result<Option<Bytes>, Error> {
        match &mut self.state {
            ClientResponse::Body(body) => body.next_until(deadline).await,
            ClientResponse::Head(_) | ClientResponse::Ended => Err(Error::StreamEnded),
        }
    }

    fn cancel_read(&mut self) {
        self.state = ClientResponse::Ended;
    }
}

struct PendingInner {
    head: Request<()>,
    body: h2::RecvStream,
    reply: h2::server::SendResponse<Bytes>,
}

/// An authenticated request whose body is not yet available to the caller.
///
/// Inspect [`Self::peer_identity`] and [`Self::request`] first. Calling
/// [`Self::admit`] transfers the body to the handler; calling [`Self::refuse`]
/// resets the stream with `REFUSED_STREAM` so the peer knows it was not
/// dispatched.
pub struct PendingRequest {
    inner: Option<PendingInner>,
    peer_identity: PeerIdentity,
    limits: Limits,
}

impl PendingRequest {
    /// The authenticated peer certificate chain for caller identity policy.
    #[must_use]
    pub fn peer_identity(&self) -> &PeerIdentity {
        &self.peer_identity
    }

    /// Request method, URI, headers and extensions, without a body handle.
    #[must_use]
    pub fn request(&self) -> &Request<()> {
        &self
            .inner
            .as_ref()
            .expect("pending request is present")
            .head
    }

    /// Poll for a reset from the request sender while caller policy or a
    /// bounded stream slot is pending.
    pub fn poll_reset(&mut self, context: &mut Context<'_>) -> Poll<()> {
        match self.inner.as_mut() {
            Some(inner) => inner.reply.poll_reset(context).map(|_| ()),
            None => Poll::Ready(()),
        }
    }

    /// Admit the request body after caller policy succeeds.
    pub fn admit(mut self) -> (Request<()>, Http2ServerStream) {
        let inner = self.inner.take().expect("pending request is present");
        let stream = Http2ServerStream {
            send: ServerSend::new(inner.reply, self.limits),
            recv: ReceiveBody::new(inner.body, self.limits),
        };
        (inner.head, stream)
    }

    /// Refuse the request before dispatching its body.
    pub fn refuse(mut self) {
        if let Some(mut inner) = self.inner.take() {
            inner.reply.send_reset(h2::Reason::REFUSED_STREAM);
        }
    }

    /// Refuse a request before dispatch because no bounded stream slot is
    /// available. The peer may safely retry after capacity returns.
    pub fn refuse_capacity(mut self) {
        if let Some(mut inner) = self.inner.take() {
            inner.reply.send_reset(h2::Reason::from(BUSY_REASON));
        }
    }

    /// Cancel the request and response stream.
    pub fn cancel(mut self) {
        if let Some(mut inner) = self.inner.take() {
            inner.reply.send_reset(h2::Reason::CANCEL);
        }
    }
}

impl Drop for PendingRequest {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.as_mut() {
            inner.reply.send_reset(h2::Reason::CANCEL);
        }
    }
}

/// A request body receiver and response sender on an admitted server stream.
pub struct Http2ServerStream {
    send: ServerSend,
    recv: ReceiveBody,
}

impl Http2ServerStream {
    /// Split response sending and request receiving for concurrent progress.
    pub fn split(self) -> (ServerSend, ServerRecv) {
        (self.send, ServerRecv { body: self.recv })
    }
}

/// The server response sender for one admitted stream.
pub struct ServerSend {
    state: ServerSendState,
    queue: SendQueue,
    limits: Limits,
    ended: bool,
}

enum ServerSendState {
    Head(h2::server::SendResponse<Bytes>),
    Body(h2::SendStream<Bytes>),
    Ended,
}

struct CancelServerWriteOnDrop<'a> {
    send: &'a mut ServerSend,
    armed: bool,
}

impl Drop for CancelServerWriteOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.send.cancel();
        }
    }
}

impl ServerSend {
    fn new(reply: h2::server::SendResponse<Bytes>, limits: Limits) -> Self {
        Self {
            state: ServerSendState::Head(reply),
            limits,
            queue: SendQueue::default(),
            ended: false,
        }
    }

    /// Send the response head. The body remains open for bounded chunks.
    pub async fn send_response(&mut self, response: Response<()>) -> Result<(), Error> {
        if self.ended {
            return Err(Error::StreamEnded);
        }
        if !matches!(&self.state, ServerSendState::Head(_)) {
            return Err(Error::StreamEnded);
        }
        let deadline = self.limits.stream_deadline()?;
        let send = {
            let mut write = CancelServerWriteOnDrop {
                send: self,
                armed: true,
            };
            let ServerSendState::Head(reply) = &mut write.send.state else {
                unreachable!("response head state remains while sending headers")
            };
            let result = timeout_at(deadline, async {
                reply
                    .send_response(response, false)
                    .map_err(|error| classify_h2_error(&error))
            })
            .await
            .map_err(|_| Error::Timeout)
            .and_then(|result| result);
            if result.is_ok() {
                write.armed = false;
            }
            result
        };
        let send = match send {
            Ok(send) => send,
            Err(error) => {
                self.cancel();
                return Err(error);
            }
        };
        self.state = ServerSendState::Body(send);
        Ok(())
    }

    /// Send one bounded response body chunk.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), Error> {
        let deadline = self.limits.stream_deadline()?;
        self.send_chunk_until(chunk, deadline).await
    }

    /// Send one bounded response body chunk under a caller-supplied deadline.
    pub async fn send_chunk_until(&mut self, chunk: Bytes, deadline: Instant) -> Result<(), Error> {
        self.send_inner(chunk, deadline, None).await
    }

    /// Charge queued DATA through the final transport buffer, including
    /// splits retained after this call returns. Wait for this sender's own
    /// queue under the caller's deadline. Refusal by the shared byte budget
    /// leaves the stream open and does not queue the rejected chunk.
    pub async fn send_budgeted_chunk_until(
        &mut self,
        chunk: Bytes,
        deadline: Instant,
        budget: &Arc<BodyBudget>,
    ) -> Result<(), Error> {
        self.send_inner(chunk, deadline, Some(budget)).await
    }

    async fn send_inner(
        &mut self,
        chunk: Bytes,
        deadline: Instant,
        budget: Option<&Arc<BodyBudget>>,
    ) -> Result<(), Error> {
        if self.ended {
            return Err(Error::StreamEnded);
        }
        if chunk.len() > self.limits.max_chunk_bytes {
            self.cancel();
            return Err(Error::ChunkTooLarge {
                observed: chunk.len(),
                maximum: self.limits.max_chunk_bytes,
            });
        }
        if !matches!(&self.state, ServerSendState::Body(_)) {
            return Err(Error::StreamEnded);
        }
        let mut write = CancelServerWriteOnDrop {
            send: self,
            armed: true,
        };
        let ServerSendState::Body(stream) = &mut write.send.state else {
            unreachable!("response body state remains while sending DATA")
        };
        let result = send_h2_chunk(
            stream,
            chunk,
            deadline,
            budget,
            &mut write.send.queue,
            write.send.limits.max_chunk_bytes,
        )
        .await;
        write.armed = !matches!(result, Ok(()) | Err(Error::BodyTooLarge { .. }));
        result
    }

    /// End the response body cleanly.
    pub async fn finish(&mut self) -> Result<(), Error> {
        if self.ended {
            return Err(Error::StreamEnded);
        }
        let deadline = self.limits.stream_deadline()?;
        let result = {
            let ServerSendState::Body(stream) = &mut self.state else {
                return Err(Error::StreamEnded);
            };
            match timeout_at(deadline, async {
                stream
                    .send_data(Bytes::new(), true)
                    .map_err(|error| classify_h2_error(&error))
            })
            .await
            {
                Ok(result) => result,
                Err(_) => Err(Error::Timeout),
            }
        };
        match result {
            Ok(()) => {
                // Retain the handle so an explicit cancellation can still
                // reset an unfinished request body after this response ends.
                self.ended = true;
                Ok(())
            }
            Err(error) => {
                self.cancel();
                Err(error)
            }
        }
    }

    /// Observe a peer reset even after the request body has reached its clean end.
    pub fn poll_reset(&mut self, context: &mut Context<'_>) -> Poll<Error> {
        let reset = match &mut self.state {
            ServerSendState::Head(reply) => reply.poll_reset(context),
            ServerSendState::Body(stream) => stream.poll_reset(context),
            ServerSendState::Ended => return Poll::Ready(Error::StreamEnded),
        };
        reset.map(|result| match result {
            Ok(h2::Reason::CANCEL) => Error::Cancelled,
            Ok(_) => Error::Interrupted,
            Err(error) => classify_h2_error(&error),
        })
    }

    /// Refuse a stream that has not been dispatched.
    pub fn refuse(&mut self) {
        match &mut self.state {
            ServerSendState::Head(reply) => reply.send_reset(h2::Reason::REFUSED_STREAM),
            ServerSendState::Body(stream) => stream.send_reset(h2::Reason::REFUSED_STREAM),
            ServerSendState::Ended => return,
        }
        self.state = ServerSendState::Ended;
        self.ended = true;
    }

    /// Reset both directions of this stream.
    pub fn cancel(&mut self) {
        match &mut self.state {
            ServerSendState::Head(reply) => reply.send_reset(h2::Reason::CANCEL),
            ServerSendState::Body(stream) => stream.send_reset(h2::Reason::CANCEL),
            ServerSendState::Ended => return,
        }
        self.state = ServerSendState::Ended;
        self.ended = true;
    }
}

impl Drop for ServerSend {
    fn drop(&mut self) {
        if !self.ended {
            self.cancel();
        }
    }
}

/// The server request body receiver.
pub struct ServerRecv {
    body: ReceiveBody,
}

impl ServerRecv {
    /// Receive one request body chunk. `Ok(None)` is a clean body end.
    pub async fn recv_chunk(&mut self) -> Result<Option<Bytes>, Error> {
        let deadline = self.body.limits.stream_deadline()?;
        self.recv_chunk_until(deadline).await
    }

    /// Receive one request body chunk under a caller-supplied deadline.
    pub async fn recv_chunk_until(&mut self, deadline: Instant) -> Result<Option<Bytes>, Error> {
        self.body.next_until(deadline).await
    }
}

struct ReceiveBody {
    stream: h2::RecvStream,
    rest: Bytes,
    limits: Limits,
}

impl ReceiveBody {
    const fn new(stream: h2::RecvStream, limits: Limits) -> Self {
        Self {
            stream,
            rest: Bytes::new(),
            limits,
        }
    }

    async fn next_until(&mut self, deadline: Instant) -> Result<Option<Bytes>, Error> {
        loop {
            if self.rest.is_empty() {
                let next = timeout_at(deadline, self.stream.data())
                    .await
                    .map_err(|_| Error::Timeout)?;
                let Some(bytes) = next else {
                    return Ok(None);
                };
                let bytes = bytes.map_err(|error| classify_h2_error(&error))?;
                self.stream
                    .flow_control()
                    .release_capacity(bytes.len())
                    .map_err(|error| classify_h2_error(&error))?;
                if bytes.is_empty() {
                    continue;
                }
                self.rest = bytes;
            }
            let length = self.rest.len().min(self.limits.max_chunk_bytes);
            return Ok(Some(self.rest.split_to(length)));
        }
    }
}

async fn send_h2_chunk(
    stream: &mut h2::SendStream<Bytes>,
    mut chunk: Bytes,
    deadline: Instant,
    budget: Option<&Arc<BodyBudget>>,
    queue: &mut SendQueue,
    max_chunk_bytes: usize,
) -> Result<(), Error> {
    if let Some(budget) = budget {
        chunk = queue
            .charge(chunk, deadline, budget, max_chunk_bytes)
            .await?;
    }
    while !chunk.is_empty() {
        let length = chunk.len();
        stream.reserve_capacity(length);
        let capacity = timeout_at(
            deadline,
            std::future::poll_fn(|context| {
                stream
                    .poll_capacity(context)
                    .map(|available| match available {
                        Some(result) => result.map_err(|error| classify_h2_error(&error)),
                        // h2 closes the DATA window before exposing the reset reason.
                        None if matches!(
                            stream.poll_reset(context),
                            Poll::Ready(Ok(h2::Reason::CANCEL))
                        ) =>
                        {
                            Err(Error::Cancelled)
                        }
                        None => Err(Error::StreamEnded),
                    })
            }),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        let part = chunk.split_to(capacity.min(chunk.len()));
        if !part.is_empty() {
            stream
                .send_data(part, false)
                .map_err(|error| classify_h2_error(&error))?;
        }
    }
    Ok(())
}

fn classify_h2_error(error: &h2::Error) -> Error {
    if error.is_go_away() && error.is_remote() && error.reason() == Some(h2::Reason::NO_ERROR) {
        return Error::GoAway;
    }
    if error.is_reset() && error.reason() == Some(h2::Reason::CANCEL) {
        return Error::Cancelled;
    }
    if error.is_reset() && error.is_remote() {
        return match error.reason() {
            Some(reason) if reason == h2::Reason::REFUSED_STREAM => Error::Refused,
            Some(reason) if u32::from(reason) == BUSY_REASON => Error::Capacity,
            _ => Error::Interrupted,
        };
    }
    if error.is_io() || error.is_reset() || error.is_go_away() {
        return Error::Interrupted;
    }
    Error::Transport(error.to_string())
}

/// Complete the HTTP/2 client handshake under one absolute setup deadline.
pub async fn client_handshake<S>(
    io: S,
    peer_identity: PeerIdentity,
    limits: Limits,
    deadline: Instant,
) -> Result<ClientHandshake<S>, Error>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let limits = limits.validate()?;
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .initial_window_size(limits.stream_window_bytes)
        .initial_connection_window_size(limits.connection_window_bytes)
        .max_send_buffer_size(limits.max_send_buffer_bytes)
        .max_header_list_size(limits.max_header_list_bytes)
        .max_frame_size(limits.frame_size())
        .initial_max_send_streams(
            usize::try_from(limits.max_concurrent_streams).unwrap_or(usize::MAX),
        );
    let (sender, driver) = timeout_at(deadline, builder.handshake::<_, Bytes>(io))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|error| classify_h2_error(&error))?;
    Ok(ClientHandshake {
        peer_identity,
        client: Client { sender, limits },
        driver,
    })
}

/// Complete the HTTP/2 server handshake under one absolute setup deadline.
pub async fn server_handshake<S>(
    io: S,
    peer_identity: PeerIdentity,
    limits: Limits,
    deadline: Instant,
) -> Result<ServerConnection<S>, Error>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    let limits = limits.validate()?;
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(limits.stream_window_bytes)
        .initial_connection_window_size(limits.connection_window_bytes)
        .max_send_buffer_size(limits.max_send_buffer_bytes)
        .max_header_list_size(limits.max_header_list_bytes)
        .max_frame_size(limits.frame_size())
        .max_concurrent_streams(limits.max_concurrent_streams)
        .max_pending_accept_reset_streams(
            usize::try_from(limits.max_concurrent_streams)
                .unwrap_or(usize::MAX)
                .saturating_mul(8),
        );
    let connection = timeout_at(deadline, builder.handshake::<_, Bytes>(io))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|error| classify_h2_error(&error))?;
    Ok(ServerConnection {
        peer_identity,
        connection,
        limits,
    })
}

/// Wait for one future under the configured stream inactivity duration.
pub async fn with_idle_timeout<T>(
    idle_timeout: Duration,
    future: impl std::future::Future<Output = T>,
) -> Result<T, Error> {
    timeout(idle_timeout, future)
        .await
        .map_err(|_| Error::Timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    };

    #[test]
    fn caller_tls_configs_keep_their_provider_and_disable_early_data() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let client = ClientTls::new(
            Arc::new(client_config),
            ServerName::try_from("peer.example.test".to_owned()).expect("server name"),
        );
        assert_eq!(client.config.alpn_protocols, vec![H2_ALPN.to_vec()]);
        assert!(!client.config.enable_early_data);

        let key = rcgen::KeyPair::generate().expect("server key");
        let certificate = rcgen::CertificateParams::new(vec!["peer.example.test".to_owned()])
            .expect("server certificate params")
            .self_signed(&key)
            .expect("server certificate");
        let server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("server config");
        let server = ServerTls::new(Arc::new(server_config));
        assert_eq!(server.config.alpn_protocols, vec![H2_ALPN.to_vec()]);
        assert_eq!(server.config.max_early_data_size, 0);
    }

    #[test]
    fn send_buffer_limits_that_h2_would_panic_on_are_rejected() {
        let limits = Limits {
            max_send_buffer_bytes: usize::MAX,
            ..Limits::default()
        };
        assert_eq!(
            limits.validate().is_err(),
            usize::BITS > u32::BITS,
            "h2 accepts only send-buffer limits that fit in u32"
        );
    }

    #[test]
    fn stream_deadline_overflow_is_a_typed_limit_error() {
        let limits = Limits {
            stream_idle_timeout: Duration::MAX,
            ..Limits::default()
        };
        assert_eq!(limits.validate(), Err(Error::InvalidLimits));
        assert_eq!(limits.stream_deadline(), Err(Error::InvalidLimits));
    }
}
