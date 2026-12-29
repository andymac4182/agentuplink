//! Request and response stream halves for peer servers and clients.

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http::Response;
use mesh_http::{Body, BodyBudget, LimitExceeded, ReceivedChunk};
use mesh_transport::flow::StreamLease;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

use super::{
    ClientConnection, PeerBodyChunk, PeerTransportError,
    wire::{self, ClientRx, ClientTx, ServerRx, ServerTx},
};

pub(super) type ClientSender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
pub(super) type ClientSendStream = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
pub(super) type ClientRecvStream = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;
pub(super) type ServerSendStream = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
pub(super) type ServerRecvStream = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

/// Classify how a connection ended while its client driver was in a planned
/// GOAWAY drain.
///
/// Every local close of a pooled client connection -- `shutdown_until`, the
/// handle's `Drop` and the pin watcher -- cancels the connection's token
/// before it closes the connection.  So once that token is cancelled, the
/// close this driver observed may be the local one, which quinn reports as
/// `LocallyClosed` and h3 as `Remote error: Error undefined by h3: closed`.
/// That is the end the local side asked for, not a transport failure.  The
/// driver's cancellation arms are polled first, but on a multi-threaded
/// runtime the cancellation can land after the driver polled that arm and
/// before it polled the idle one, so the race has to be settled here (task
/// row M7-C105).  Without a local cancellation the peer's close is classified
/// by [`planned_idle_result`].
pub(super) fn planned_drain_result(
    connection_result: h3::error::ConnectionError,
    cancel: &CancellationToken,
) -> Result<(), PeerTransportError> {
    if cancel.is_cancelled() {
        return Ok(());
    }
    planned_idle_result(connection_result)
}

pub(super) fn planned_idle_result(
    connection_result: h3::error::ConnectionError,
) -> Result<(), PeerTransportError> {
    if connection_result.is_h3_no_error()
        || connection_result.is_remote_no_error_application_close()
    {
        Ok(())
    } else {
        Err(PeerTransportError::H3(connection_result.to_string()))
    }
}

/// Classify an HTTP/3 client stream error raised after a request stream was
/// created.  A peer that is gracefully closing refuses the stream with
/// `RemoteClosing`.  A `H3_REQUEST_REJECTED` terminate code means that the
/// owner did not process the request
/// ([RFC 9114 §8.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-8.1)):
/// it had no place for it, or it was closing.  It says nothing about the
/// connection, so [`ClientConnection::observe_stream_result`] calls it a
/// closing one only if the peer's GOAWAY is there already.  Both are typed pre-dispatch outcomes
/// (`not_dispatched`).  An already admitted stream that the owner reset for any
/// other reason keeps its generic HTTP/3 classification, preserving the
/// `unknown`-certainty contract for work that may have been dispatched.
pub(super) fn classify_client_stream_error(error: h3::error::StreamError) -> PeerTransportError {
    match &error {
        // Downstream transport-only builds see a non-exhaustive variant.
        // Cargo unifies the H3 backend feature when MASQUE is linked.
        #[allow(clippy::unneeded_struct_pattern)]
        h3::error::StreamError::RemoteClosing { .. } => PeerTransportError::GoAway,
        h3::error::StreamError::RemoteTerminate { code, .. }
            if *code == h3::error::Code::H3_REQUEST_REJECTED =>
        {
            PeerTransportError::Capacity
        }
        _ => PeerTransportError::H3(error.to_string()),
    }
}

/// Server-side stream with a request body and response body on the same
/// long-lived request stream.
pub struct PeerServerStream {
    send: PeerServerSend,
    recv: PeerServerRecv,
}

impl PeerServerStream {
    pub(super) fn new(
        send: ServerTx,
        recv: ServerRx,
        budgets: (StreamLease, StreamLease),
        idle_timeout: Duration,
    ) -> Self {
        Self {
            send: PeerServerSend {
                inner: send,
                budget: budgets.0,
                idle_timeout,
            },
            recv: PeerServerRecv {
                inner: recv,
                budget: budgets.1,
                idle_timeout,
            },
        }
    }

    /// Split request receive and response send directions so they can make
    /// progress concurrently.  This is required for response headers/body to
    /// be sent before the request body reaches request-end.
    pub fn split(self) -> (PeerServerSend, PeerServerRecv) {
        (self.send, self.recv)
    }

    /// Send response headers before reading or finishing the request body.
    pub async fn send_response(
        &mut self,
        response: Response<()>,
    ) -> Result<(), PeerTransportError> {
        self.send.send_response(response).await
    }

    /// Send one bounded response body chunk.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        self.send.send_chunk(chunk).await
    }

    /// Send one logical body as bounded body chunks.
    ///
    /// This preserves the supplied byte sequence as one application payload
    /// while allowing the transport to fragment it at its configured body
    /// chunk limit.  The peer record decoder reassembles records across these
    /// arbitrary chunk boundaries.
    pub async fn send_chunked(&mut self, bytes: &[u8]) -> Result<(), PeerTransportError> {
        self.send.send_chunked(bytes).await
    }

    /// Send one already bounded response body chunk.
    pub async fn send_body_chunk(
        &mut self,
        chunk: PeerBodyChunk,
    ) -> Result<(), PeerTransportError> {
        self.send.send_body_chunk(chunk).await
    }

    /// Finish the response body.
    pub async fn finish(&mut self) -> Result<(), PeerTransportError> {
        self.send.finish().await
    }

    /// Receive one bounded request body chunk.
    pub async fn recv_chunk(&mut self) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv.recv_chunk().await
    }

    /// Cancel both directions of this stream.
    pub fn cancel(&mut self) {
        self.recv.cancel();
        self.send.cancel();
    }
}

/// Server-side response sender returned by [`PeerServerStream::split`].
pub struct PeerServerSend {
    inner: ServerTx,
    budget: StreamLease,
    idle_timeout: Duration,
}

impl PeerServerSend {
    /// Send response headers before request-end.
    pub async fn send_response(
        &mut self,
        response: Response<()>,
    ) -> Result<(), PeerTransportError> {
        match timeout(self.idle_timeout, self.inner.send_response(response)).await {
            Ok(result) => result,
            Err(_) => {
                self.inner.cancel();
                Err(PeerTransportError::Timeout)
            }
        }
    }

    /// Send one bounded response body chunk.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        send_server_chunk(&mut self.inner, &self.budget, self.idle_timeout, chunk).await
    }

    /// Send one logical body as bounded HTTP/3 body chunks.
    ///
    /// The bytes remain one application payload; only the HTTP/3 body
    /// representation is fragmented at the configured transport limit.
    pub async fn send_chunked(&mut self, bytes: &[u8]) -> Result<(), PeerTransportError> {
        self.send_chunked_until(bytes, Instant::now() + self.idle_timeout)
            .await
    }

    /// Send one logical response body under an absolute deadline supplied by
    /// the caller's operation.  See
    /// [`PeerClientSend::send_chunked_until`] for the shared contract.
    pub async fn send_chunked_until(
        &mut self,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<(), PeerTransportError> {
        self.send_body_until(Body::Borrowed(bytes), deadline).await
    }

    /// Send owned or borrowed bytes under one absolute deadline. Owned
    /// frames retain their backing allocation through backpressure. After
    /// cancellation H3 can retain a pending write until the sender drops.
    /// Bound and charge the full allocation behind owned input until its
    /// last slice drops. For unbounded input use the borrowed form. Drop
    /// this send half after cancelling a pending write.
    pub async fn send_body_until(
        &mut self,
        body: Body<'_>,
        deadline: Instant,
    ) -> Result<(), PeerTransportError> {
        send_server_chunks_until(&mut self.inner, &self.budget, deadline, body).await
    }

    /// Send one already bounded response body chunk.
    pub async fn send_body_chunk(
        &mut self,
        chunk: PeerBodyChunk,
    ) -> Result<(), PeerTransportError> {
        self.send_chunk(chunk.into_bytes()).await
    }

    /// Finish the response body.
    pub async fn finish(&mut self) -> Result<(), PeerTransportError> {
        match timeout(self.idle_timeout, self.inner.finish()).await {
            Ok(result) => result,
            Err(_) => {
                self.inner.cancel();
                Err(PeerTransportError::Timeout)
            }
        }
    }

    /// Cancel the response direction.
    pub fn cancel(&mut self) {
        self.inner.cancel();
    }
}

/// Server-side request body receiver returned by [`PeerServerStream::split`].
pub struct PeerServerRecv {
    inner: ServerRx,
    budget: StreamLease,
    idle_timeout: Duration,
}

impl PeerServerRecv {
    /// Configured idle bound for this peer's request body.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Receive one bounded request body chunk.
    pub async fn recv_chunk(&mut self) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv_chunk_until(Instant::now() + self.idle_timeout)
            .await
    }

    /// Receive one request body chunk without allocating a shared reservation.
    /// The inline charge lasts until the chunk is dropped or handed off.
    /// Use [`ReceivedChunk::into_shared`] to keep the charge across clones.
    pub async fn recv_owned_chunk(&mut self) -> Result<Option<ReceivedChunk>, PeerTransportError> {
        self.recv_owned_chunk_until(Instant::now() + self.idle_timeout)
            .await
    }

    /// Receive one bounded request body chunk under an absolute deadline
    /// supplied by the caller's operation instead of the idle timeout.
    ///
    /// A peer that is legitimately silent because it waits on this side's
    /// parked response is not idle-faulted; the caller's own bound (the
    /// consumer's absolute authorization deadline) applies.  Resets, request
    /// end and malformed chunks are still surfaced immediately.
    pub async fn recv_chunk_until(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv_owned_chunk_until(deadline)
            .await
            .map(|chunk| chunk.map(|owned| PeerBodyChunk(owned.into_shared())))
    }

    /// Like [`Self::recv_chunk_until`], with a single-owner charge.
    pub async fn recv_owned_chunk_until(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<ReceivedChunk>, PeerTransportError> {
        recv_server_chunk_until(&mut self.inner, &self.budget, deadline).await
    }

    /// Ask the peer to stop sending the request body.
    pub fn cancel(&mut self) {
        self.inner.cancel();
    }
}

async fn send_server_chunk(
    stream: &mut ServerTx,
    budget: &Arc<BodyBudget>,
    idle_timeout: Duration,
    chunk: Bytes,
) -> Result<(), PeerTransportError> {
    send_server_chunk_until(stream, budget, Instant::now() + idle_timeout, chunk).await
}

/// The half of a request that can reset its send direction.
trait ResetSend {
    fn reset_send(&mut self);
}

impl ResetSend for wire::ClientTx {
    fn reset_send(&mut self) {
        self.cancel();
    }
}

impl ResetSend for wire::ServerTx {
    fn reset_send(&mut self) {
        self.cancel();
    }
}

/// Resets the stream when a write is dropped before it ends, as when the
/// task that sends is aborted. Quinn finishes a dropped stream. After half a
/// DATA frame the peer reads that as `H3_FRAME_ERROR` and closes the whole
/// connection, with every other call on it. HTTP/2 would tell the peer
/// nothing until the receive half goes as well.
struct UnfinishedWrite<'a, T: ResetSend>(Option<&'a mut T>);

impl<T: ResetSend> Drop for UnfinishedWrite<'_, T> {
    fn drop(&mut self) {
        if let Some(stream) = self.0.take() {
            stream.reset_send();
        }
    }
}

/// Write one bounded body chunk against an already-created absolute deadline.
///
/// The deadline belongs to the caller's operation.  It is never recomputed
/// here, so a multi-chunk body cannot renew its own bound one physical write
/// at a time.  An elapsed deadline cancels the stream before returning.
async fn send_server_chunk_until(
    stream: &mut ServerTx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
    chunk: Bytes,
) -> Result<(), PeerTransportError> {
    if chunk.len() > budget.max_chunk_bytes() {
        stream.cancel();
        return Err(PeerTransportError::ChunkTooLarge {
            observed: chunk.len(),
            maximum: budget.max_chunk_bytes(),
        });
    }
    let charge = budget.reserve(chunk.len())?;
    let mut write = UnfinishedWrite(Some(stream));
    let sent = match write.0.as_mut() {
        Some(stream) => timeout_at(deadline, stream.send_data(chunk, deadline)).await,
        None => unreachable!("the write was just armed"),
    };
    let Some(stream) = write.0.take() else {
        unreachable!("only a dropped write disarms itself");
    };
    let result = match sent {
        Ok(result) => result,
        Err(_) => {
            stream.cancel();
            Err(PeerTransportError::Timeout)
        }
    };
    drop(charge);
    result
}

/// Write one logical body as bounded chunks that all share one absolute
/// deadline.  The deadline is created once by the caller, so the total wall
/// clock cost of the body cannot grow with its chunk count.
async fn send_server_chunks_until(
    stream: &mut ServerTx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
    bytes: Body<'_>,
) -> Result<(), PeerTransportError> {
    for chunk in bytes.chunks(budget.outbound_chunk_bytes()) {
        send_server_chunk_until(stream, budget, deadline, chunk).await?;
    }
    Ok(())
}

fn map_server_h3_body_error(error: mesh_transport::h3_body::Error) -> PeerTransportError {
    match error {
        mesh_transport::h3_body::Error::Timeout => PeerTransportError::Timeout,
        mesh_transport::h3_body::Error::Limit(error) => error.into(),
        mesh_transport::h3_body::Error::Server(error)
        | mesh_transport::h3_body::Error::Client(error) => {
            PeerTransportError::H3(error.to_string())
        }
    }
}

/// Read one bounded request body chunk against an absolute deadline.
async fn recv_server_chunk_until(
    stream: &mut ServerRx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
) -> Result<Option<ReceivedChunk>, PeerTransportError> {
    if let ServerRx::H3(stream) = stream {
        return mesh_transport::h3_body::server::recv_owned_chunk_until(stream, budget, deadline)
            .await
            .map_err(map_server_h3_body_error);
    }

    let chunk = match timeout_at(deadline, stream.recv_data(deadline)).await {
        Ok(result) => result?,
        Err(_) => {
            stream.cancel();
            return Err(PeerTransportError::Timeout);
        }
    };
    let Some(chunk) = chunk else {
        return Ok(None);
    };
    let received = budget.receive_owned(chunk).inspect_err(|error| {
        if matches!(error, LimitExceeded::Chunk { .. }) {
            stream.cancel();
        }
    })?;
    Ok(Some(received))
}

/// Client-side request/response stream before splitting its directions.
pub struct PeerClientStream {
    send: PeerClientSend,
    recv: PeerClientRecv,
}

impl PeerClientStream {
    pub(super) fn new(
        send: ClientTx,
        recv: ClientRx,
        budgets: (StreamLease, StreamLease),
        connection: Arc<ClientConnection>,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            send: PeerClientSend {
                inner: send,
                budget: budgets.0,
                _connection: connection.clone(),
                idle_timeout,
            },
            recv: PeerClientRecv {
                inner: recv,
                budget: budgets.1,
                _connection: connection,
                idle_timeout,
            },
        }
    }

    /// Split request sending and response receiving so both directions can
    /// make progress concurrently.
    pub fn split(self) -> (PeerClientSend, PeerClientRecv) {
        (self.send, self.recv)
    }

    /// Send one bounded request body chunk.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        self.send.send_chunk(chunk).await
    }

    /// Send one logical body as bounded body chunks.
    ///
    /// This preserves the supplied byte sequence as one application payload
    /// while allowing the transport to fragment it at its configured body
    /// chunk limit.  The peer record decoder reassembles records across these
    /// arbitrary chunk boundaries.
    pub async fn send_chunked(&mut self, bytes: &[u8]) -> Result<(), PeerTransportError> {
        self.send.send_chunked(bytes).await
    }

    /// Send one already bounded request body chunk.
    pub async fn send_body_chunk(
        &mut self,
        chunk: PeerBodyChunk,
    ) -> Result<(), PeerTransportError> {
        self.send.send_body_chunk(chunk).await
    }

    /// Finish the request body.
    pub async fn finish(&mut self) -> Result<(), PeerTransportError> {
        self.send.finish().await
    }

    /// Receive response headers.  This may complete before the request body
    /// has been finished.
    pub async fn recv_response(&mut self) -> Result<Response<()>, PeerTransportError> {
        let result = self.recv.recv_response().await;
        if matches!(
            result,
            Err(PeerTransportError::Timeout | PeerTransportError::Silent)
        ) {
            self.send.cancel();
        }
        result
    }

    /// Receive one bounded response body chunk.
    pub async fn recv_chunk(&mut self) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv.recv_chunk().await
    }

    /// Cancel this stream.
    pub fn cancel(&mut self) {
        self.send.cancel();
    }
}

/// Client-side request sender returned by [`PeerClientStream::split`].
pub struct PeerClientSend {
    inner: ClientTx,
    budget: StreamLease,
    _connection: Arc<ClientConnection>,
    idle_timeout: Duration,
}

impl PeerClientSend {
    /// Send one bounded request body chunk.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        let result =
            send_client_chunk(&mut self.inner, &self.budget, self.idle_timeout, chunk).await;
        self._connection.observe_stream_result(result)
    }

    /// Send one logical body as bounded HTTP/3 body chunks.
    ///
    /// The bytes remain one application payload; only the HTTP/3 body
    /// representation is fragmented at the configured transport limit.
    pub async fn send_chunked(&mut self, bytes: &[u8]) -> Result<(), PeerTransportError> {
        self.send_chunked_until(bytes, Instant::now() + self.idle_timeout)
            .await
    }

    /// Send one logical body under an absolute deadline supplied by the
    /// caller's operation.
    ///
    /// Every physical write of this body is bounded by the same instant, so a
    /// blackholed peer cannot hold the writer past the operation's budget by
    /// accepting one chunk at a time.  An elapsed deadline cancels the send
    /// stream and returns [`PeerTransportError::Timeout`].
    pub async fn send_chunked_until(
        &mut self,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<(), PeerTransportError> {
        self.send_body_until(Body::Borrowed(bytes), deadline).await
    }

    /// Send owned or borrowed bytes under one absolute deadline. Owned
    /// frames retain their backing allocation through backpressure. After
    /// cancellation H3 can retain a pending write until the sender drops.
    /// Bound and charge the full allocation behind owned input until its
    /// last slice drops. For unbounded input use the borrowed form. Drop
    /// this send half after cancelling a pending write.
    pub async fn send_body_until(
        &mut self,
        body: Body<'_>,
        deadline: Instant,
    ) -> Result<(), PeerTransportError> {
        let result = send_client_chunks_until(&mut self.inner, &self.budget, deadline, body).await;
        self._connection.observe_stream_result(result)
    }

    /// Send one already bounded request body chunk.
    pub async fn send_body_chunk(
        &mut self,
        chunk: PeerBodyChunk,
    ) -> Result<(), PeerTransportError> {
        self.send_chunk(chunk.into_bytes()).await
    }

    /// Finish the request body.
    pub async fn finish(&mut self) -> Result<(), PeerTransportError> {
        let result = match timeout(self.idle_timeout, self.inner.finish()).await {
            Ok(result) => result,
            Err(_) => {
                self.inner.cancel();
                Err(PeerTransportError::Timeout)
            }
        };
        self._connection.observe_stream_result(result)
    }

    /// Cancel the request direction.
    pub fn cancel(&mut self) {
        self.inner.cancel();
    }
}

/// Client-side response receiver returned by [`PeerClientStream::split`].
pub struct PeerClientRecv {
    inner: ClientRx,
    budget: StreamLease,
    _connection: Arc<ClientConnection>,
    idle_timeout: Duration,
}

impl PeerClientRecv {
    /// The configured peer idle bound applied to each read of this stream.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Receive response headers before request-end.
    pub async fn recv_response(&mut self) -> Result<Response<()>, PeerTransportError> {
        let waiting = timeout(self.idle_timeout, self.inner.recv_response());
        let result = match self._connection.unless_silent(waiting).await {
            Some(Ok(result)) => result,
            ended => {
                self.inner.cancel();
                Err(ended.map_or(PeerTransportError::Silent, |_| PeerTransportError::Timeout))
            }
        };
        self._connection.observe_stream_result(result)
    }

    /// Receive one bounded response body chunk.
    pub async fn recv_chunk(&mut self) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv_chunk_until(Instant::now() + self.idle_timeout)
            .await
    }

    /// Receive one response body chunk without allocating a shared reservation.
    /// The inline charge lasts until the chunk is dropped or handed off.
    /// Use [`ReceivedChunk::into_shared`] to keep the charge across clones.
    pub async fn recv_owned_chunk(&mut self) -> Result<Option<ReceivedChunk>, PeerTransportError> {
        self.recv_owned_chunk_until(Instant::now() + self.idle_timeout)
            .await
    }

    /// Receive one bounded response body chunk under an absolute deadline
    /// supplied by the caller's operation instead of the idle timeout.
    ///
    /// The mirror of [`PeerServerRecv::recv_chunk_until`] on the ingress
    /// side.  A saturated-but-healthy owner is legitimately silent while it
    /// queues this response, so it is not idle-faulted; the caller's own
    /// bound (the consumer's absolute authorization deadline) applies.
    /// Resets, response end and malformed chunks are still surfaced
    /// immediately, and the QUIC connection idle timeout remains the
    /// transport-level liveness check for a peer that has actually gone
    /// away.
    pub async fn recv_chunk_until(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv_owned_chunk_until(deadline)
            .await
            .map(|chunk| chunk.map(|owned| PeerBodyChunk(owned.into_shared())))
    }

    /// Like [`Self::recv_chunk_until`], with a single-owner charge.
    pub async fn recv_owned_chunk_until(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<ReceivedChunk>, PeerTransportError> {
        let result = recv_client_chunk_until(&mut self.inner, &self.budget, deadline).await;
        self._connection.observe_stream_result(result)
    }

    /// Ask the peer to stop sending the response body.
    pub fn cancel(&mut self) {
        self.inner.cancel();
    }
}

async fn send_client_chunk(
    stream: &mut ClientTx,
    budget: &Arc<BodyBudget>,
    idle_timeout: Duration,
    chunk: Bytes,
) -> Result<(), PeerTransportError> {
    send_client_chunk_until(stream, budget, Instant::now() + idle_timeout, chunk).await
}

/// Write one bounded request body chunk against an already-created absolute
/// deadline.  See [`send_server_chunk_until`] for the shared contract.
async fn send_client_chunk_until(
    stream: &mut ClientTx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
    chunk: Bytes,
) -> Result<(), PeerTransportError> {
    if chunk.len() > budget.max_chunk_bytes() {
        stream.cancel();
        return Err(PeerTransportError::ChunkTooLarge {
            observed: chunk.len(),
            maximum: budget.max_chunk_bytes(),
        });
    }
    let charge = budget.reserve(chunk.len())?;
    let mut write = UnfinishedWrite(Some(stream));
    let sent = match write.0.as_mut() {
        Some(stream) => timeout_at(deadline, stream.send_data(chunk, deadline)).await,
        None => unreachable!("the write was just armed"),
    };
    let Some(stream) = write.0.take() else {
        unreachable!("only a dropped write disarms itself");
    };
    let result = match sent {
        Ok(result) => result,
        Err(_) => {
            stream.cancel();
            Err(PeerTransportError::Timeout)
        }
    };
    drop(charge);
    result
}

/// Write one logical request body as bounded chunks that all share one
/// absolute deadline created by the caller.
async fn send_client_chunks_until(
    stream: &mut ClientTx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
    bytes: Body<'_>,
) -> Result<(), PeerTransportError> {
    for chunk in bytes.chunks(budget.outbound_chunk_bytes()) {
        send_client_chunk_until(stream, budget, deadline, chunk).await?;
    }
    Ok(())
}

fn map_client_h3_body_error(error: mesh_transport::h3_body::Error) -> PeerTransportError {
    match error {
        mesh_transport::h3_body::Error::Timeout => PeerTransportError::Timeout,
        mesh_transport::h3_body::Error::Limit(error) => error.into(),
        mesh_transport::h3_body::Error::Client(error) => wire::classify_client_stream_error(error),
        mesh_transport::h3_body::Error::Server(error) => PeerTransportError::H3(error.to_string()),
    }
}

/// Read one bounded response body chunk against an absolute deadline.
async fn recv_client_chunk_until(
    stream: &mut ClientRx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
) -> Result<Option<ReceivedChunk>, PeerTransportError> {
    if let ClientRx::H3(stream) = stream {
        return mesh_transport::h3_body::client::recv_owned_chunk_until(stream, budget, deadline)
            .await
            .map_err(map_client_h3_body_error);
    }

    let chunk = match timeout_at(deadline, stream.recv_data(deadline)).await {
        Ok(result) => result?,
        Err(_) => {
            stream.cancel();
            return Err(PeerTransportError::Timeout);
        }
    };
    let Some(chunk) = chunk else {
        return Ok(None);
    };
    let received = budget.receive_owned(chunk).inspect_err(|error| {
        if matches!(error, LimitExceeded::Chunk { .. }) {
            stream.cancel();
        }
    })?;
    Ok(Some(received))
}
