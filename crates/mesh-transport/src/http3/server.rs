//! Server request admission and independently owned HTTP/3 stream halves.

use std::sync::{Arc, atomic::AtomicUsize};

use bytes::Bytes;
use http::{Request, Response};
use mesh_http::{Body, Chunk, LimitExceeded, ReceivedChunk};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout_at},
};

use super::{
    Error, Limits, PeerIdentity, apply_live_windows, classify_body_error,
    classify_connection_error, classify_stream_error, ensure_before, verified_peer_identity,
};
use crate::{
    flow::{self, StreamLease},
    h3_body,
};

/// Authenticated HTTP/3 server connection with bounded request admission.
///
/// The caller supplies an already authenticated QUIC connection. Construction
/// checks its `h3` ALPN and client certificate, applies the configured live
/// QUIC windows, sends its HTTP/3 SETTINGS, and waits for the peer's SETTINGS
/// under one absolute deadline.
/// Each returned [`PendingRequest`] holds a bounded stream place and hides its
/// DATA stream until the caller admits the request.
pub struct ServerConnection {
    connection: quinn::Connection,
    http: h3::server::Connection<h3_quinn::Connection, Bytes>,
    peer_identity: PeerIdentity,
    places: Arc<Semaphore>,
    connection_bytes: Arc<AtomicUsize>,
    limits: Limits,
}

impl ServerConnection {
    /// Build an authenticated HTTP/3 server connection under one absolute
    /// setup deadline.
    ///
    /// `connection` must come from the caller's QUIC listener configured with
    /// [`super::ServerTls`]. Its Rustls verifier remains the source of certificate
    /// trust. This method rejects missing peer certificates and non-`h3`
    /// connections before exposing request admission.
    pub async fn new(
        connection: quinn::Connection,
        limits: Limits,
        setup_deadline: Instant,
    ) -> Result<Self, Error> {
        if let Err(error) = limits.validate() {
            connection.close(quinn::VarInt::from_u32(0), b"HTTP/3 setup failed");
            return Err(error);
        }
        let setup = async {
            ensure_before(setup_deadline)?;
            let peer_identity = verified_peer_identity(&connection)?;
            apply_live_windows(&connection, limits)?;
            let mut builder = h3::server::builder();
            builder.max_field_section_size(limits.header_bytes as u64);
            let mut http = builder
                .build::<_, Bytes>(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(classify_connection_error)?;
            timeout_at(setup_deadline, http.wait_for_peer_settings())
                .await
                .map_err(|_| Error::Timeout)?
                .map_err(classify_connection_error)?;
            ensure_before(setup_deadline)?;
            Ok::<_, Error>((peer_identity, http))
        };

        let (peer_identity, http) = match timeout_at(setup_deadline, setup).await {
            Ok(Ok(setup)) => setup,
            Ok(Err(error)) => {
                connection.close(quinn::VarInt::from_u32(0), b"HTTP/3 setup failed");
                return Err(error);
            }
            Err(_) => {
                connection.close(quinn::VarInt::from_u32(0), b"HTTP/3 setup timed out");
                return Err(Error::Timeout);
            }
        };

        Ok(Self {
            connection,
            http,
            peer_identity,
            places: Arc::new(Semaphore::new(limits.streams)),
            connection_bytes: Arc::new(AtomicUsize::new(0)),
            limits,
        })
    }

    /// The mTLS-authenticated client certificate chain for this connection.
    #[must_use]
    pub fn peer_identity(&self) -> &PeerIdentity {
        &self.peer_identity
    }

    /// Accept one bounded request head under an absolute deadline.
    ///
    /// The request DATA stream stays private inside the returned
    /// [`PendingRequest`] until [`PendingRequest::admit`] transfers it to the
    /// application. An expired deadline or exhausted stream capacity resets
    /// any resolver already accepted by HTTP/3 before returning an error.
    pub async fn accept_until(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<PendingRequest>, Error> {
        let accepted = timeout_at(deadline, self.http.accept())
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(classify_connection_error)?;
        let Some(resolver) = accepted else {
            ensure_before(deadline)?;
            return Ok(None);
        };
        let mut resolver = RejectResolverOnDrop(Some(resolver));
        ensure_before(deadline)?;

        let connection = self.connection.clone();
        let permit = flow::acquire_stream_before(
            &self.places,
            deadline,
            move || async move {
                let _ = connection.closed().await;
                Error::Interrupted
            },
            || Error::Capacity,
        )
        .await?;
        let resolver = resolver.0.take().expect("request resolver is present");
        let resolved = timeout_at(
            deadline,
            resolver.resolve_request_with_rejection_on_cancel(h3::error::Code::H3_REQUEST_REJECTED),
        )
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(classify_stream_error)?;
        let (head, mut stream) = resolved;
        if Instant::now() >= deadline {
            stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
            stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
            return Err(Error::Timeout);
        }

        Ok(Some(PendingRequest {
            inner: Some(PendingInner {
                head,
                stream,
                permit,
            }),
            peer_identity: self.peer_identity.clone(),
            limits: self.limits,
            connection_bytes: Arc::clone(&self.connection_bytes),
        }))
    }

    /// Initiate graceful HTTP/3 shutdown with the given request allowance.
    pub async fn graceful_shutdown(&mut self, max_requests: usize) -> Result<(), Error> {
        self.http
            .shutdown(max_requests)
            .await
            .map_err(classify_connection_error)
    }

    /// Close the underlying QUIC connection.
    pub fn close(&self) {
        self.connection
            .close(quinn::VarInt::from_u32(0), b"HTTP/3 peer closed");
    }
}

impl Drop for ServerConnection {
    fn drop(&mut self) {
        self.close();
    }
}

struct RejectResolverOnDrop(Option<h3::server::RequestResolver<h3_quinn::Connection, Bytes>>);

impl Drop for RejectResolverOnDrop {
    fn drop(&mut self) {
        if let Some(resolver) = self.0.take() {
            resolver.reject(h3::error::Code::H3_REQUEST_REJECTED);
        }
    }
}

struct PendingInner {
    head: Request<()>,
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    permit: OwnedSemaphorePermit,
}

/// An authenticated request head whose body has not been admitted.
///
/// Inspect [`Self::peer_identity`] and [`Self::request`] first. Calling
/// [`Self::admit`] transfers the body and response directions to the handler;
/// [`Self::refuse`] resets both directions with `H3_REQUEST_REJECTED`, before
/// dispatch.
pub struct PendingRequest {
    inner: Option<PendingInner>,
    peer_identity: PeerIdentity,
    limits: Limits,
    connection_bytes: Arc<AtomicUsize>,
}

impl PendingRequest {
    /// The authenticated client certificate chain for caller identity policy.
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

    /// Admit the request body after caller policy succeeds.
    pub fn admit(mut self) -> (Request<()>, ServerStream) {
        let inner = self.inner.take().expect("pending request is present");
        let (send_budget, recv_budget) = StreamLease::pair(
            inner.permit,
            Arc::clone(&self.connection_bytes),
            self.limits.stream_body_bytes,
            self.limits.connection_body_bytes,
            self.limits.chunk_bytes,
        );
        let (send, recv) = inner.stream.split();
        (
            inner.head,
            ServerStream {
                send: ServerSend {
                    state: ServerSendState::Head(send),
                    budget: send_budget,
                },
                recv: ServerRecv {
                    stream: recv,
                    budget: recv_budget,
                    finished: false,
                },
            },
        )
    }

    /// Refuse the request before dispatching its body.
    pub fn refuse(mut self) {
        if let Some(mut inner) = self.inner.take() {
            inner
                .stream
                .stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
            inner
                .stream
                .stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
        }
    }

    /// Cancel both directions of the request and response stream.
    pub fn cancel(mut self) {
        if let Some(mut inner) = self.inner.take() {
            inner
                .stream
                .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            inner
                .stream
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

impl Drop for PendingRequest {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.as_mut() {
            inner
                .stream
                .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            inner
                .stream
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

/// The request receiver and response sender for one admitted HTTP/3 stream.
pub struct ServerStream {
    send: ServerSend,
    recv: ServerRecv,
}

impl ServerStream {
    /// Split response sending and request receiving for concurrent progress.
    pub fn split(self) -> (ServerSend, ServerRecv) {
        (self.send, self.recv)
    }

    /// Cancel both directions of this request and response stream.
    pub fn cancel(&mut self) {
        self.send.cancel();
        self.recv.cancel();
    }
}

/// The server response sender for one admitted stream.
pub struct ServerSend {
    state: ServerSendState,
    budget: StreamLease,
}

enum ServerSendState {
    Head(h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>),
    Body(h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>),
    Ended,
}

struct CancelServerSendOnDrop<'a> {
    send: &'a mut ServerSend,
    armed: bool,
}

impl Drop for CancelServerSendOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.send.cancel();
        }
    }
}

impl ServerSend {
    /// Send response headers under an absolute deadline.
    pub async fn send_response_until(
        &mut self,
        response: Response<()>,
        deadline: Instant,
    ) -> Result<(), Error> {
        if !matches!(&self.state, ServerSendState::Head(_)) {
            return Err(Error::StreamEnded);
        }
        let mut write = CancelServerSendOnDrop {
            send: self,
            armed: true,
        };
        let ServerSendState::Head(stream) = &mut write.send.state else {
            unreachable!("response head state remains while sending headers")
        };
        let result = timeout_at(deadline, stream.send_response(response)).await;
        match result {
            Ok(Ok(())) => {
                let state = std::mem::replace(&mut write.send.state, ServerSendState::Ended);
                let ServerSendState::Head(stream) = state else {
                    unreachable!("response head state remains while sending the head")
                };
                write.send.state = ServerSendState::Body(stream);
                write.armed = false;
                Ok(())
            }
            Ok(Err(error)) => Err(classify_stream_error(error)),
            Err(_) => Err(Error::Timeout),
        }
    }

    /// Send one bounded response body chunk under an absolute deadline.
    pub async fn send_chunk_until(&mut self, chunk: Bytes, deadline: Instant) -> Result<(), Error> {
        let ServerSendState::Body(_) = &self.state else {
            return Err(Error::StreamEnded);
        };
        let mut write = CancelServerSendOnDrop {
            send: self,
            armed: true,
        };
        let ServerSendState::Body(stream) = &mut write.send.state else {
            unreachable!("response body state remains while sending DATA")
        };
        let budget = Arc::clone(&*write.send.budget);
        let result = h3_body::server::send_chunk_until(stream, &budget, deadline, chunk)
            .await
            .map_err(classify_body_error);
        if matches!(
            &result,
            Ok(())
                | Err(Error::Body(super::h3_body::Error::Limit(
                    LimitExceeded::Body { .. }
                )))
        ) {
            write.armed = false;
        }
        result
    }

    /// Send one logical response body under an absolute deadline.
    pub async fn send_body_until(
        &mut self,
        body: Body<'_>,
        deadline: Instant,
    ) -> Result<(), Error> {
        let ServerSendState::Body(_) = &self.state else {
            return Err(Error::StreamEnded);
        };
        let mut write = CancelServerSendOnDrop {
            send: self,
            armed: true,
        };
        let ServerSendState::Body(stream) = &mut write.send.state else {
            unreachable!("response body state remains while sending DATA")
        };
        let budget = Arc::clone(&*write.send.budget);
        let result = h3_body::server::send_body_until(stream, &budget, deadline, body)
            .await
            .map_err(classify_body_error);
        if result.is_ok() {
            write.armed = false;
        }
        result
    }

    /// Finish the response body under an absolute deadline.
    pub async fn finish_until(&mut self, deadline: Instant) -> Result<(), Error> {
        if !matches!(&self.state, ServerSendState::Body(_)) {
            return Err(Error::StreamEnded);
        }
        let mut write = CancelServerSendOnDrop {
            send: self,
            armed: true,
        };
        let ServerSendState::Body(stream) = &mut write.send.state else {
            unreachable!("response body state remains while ending the body")
        };
        let result = timeout_at(deadline, stream.finish()).await;
        match result {
            Ok(Ok(())) => {
                write.send.state = ServerSendState::Ended;
                write.send.budget.finish();
                write.armed = false;
                Ok(())
            }
            Ok(Err(error)) => Err(classify_stream_error(error)),
            Err(_) => Err(Error::Timeout),
        }
    }

    /// Abort the response sending direction.
    pub fn cancel(&mut self) {
        let state = std::mem::replace(&mut self.state, ServerSendState::Ended);
        match state {
            ServerSendState::Head(mut stream) | ServerSendState::Body(mut stream) => {
                stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            }
            ServerSendState::Ended => {}
        }
        self.budget.finish();
    }
}

impl Drop for ServerSend {
    fn drop(&mut self) {
        if !matches!(&self.state, ServerSendState::Ended) {
            self.cancel();
        }
    }
}

/// The server request body receiver for one admitted stream.
pub struct ServerRecv {
    stream: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    budget: StreamLease,
    finished: bool,
}

struct CancelServerRecvOnDrop<'a> {
    recv: &'a mut ServerRecv,
    armed: bool,
}

impl Drop for CancelServerRecvOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.recv.cancel();
        }
    }
}

impl ServerRecv {
    /// Receive one request body chunk. `None` means a clean end-of-body.
    pub async fn recv_chunk_until(&mut self, deadline: Instant) -> Result<Option<Chunk>, Error> {
        if self.finished {
            return Err(Error::StreamEnded);
        }
        let mut read = CancelServerRecvOnDrop {
            recv: self,
            armed: true,
        };
        let budget = Arc::clone(&*read.recv.budget);
        let chunk = h3_body::server::recv_chunk_until(&mut read.recv.stream, &budget, deadline)
            .await
            .map_err(classify_body_error);
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(error) => {
                if matches!(
                    &error,
                    Error::Body(super::h3_body::Error::Limit(LimitExceeded::Body { .. }))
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

    /// Receive one request body buffer while retaining its byte reservation.
    pub async fn recv_owned_chunk_until(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<ReceivedChunk>, Error> {
        if self.finished {
            return Err(Error::StreamEnded);
        }
        let mut read = CancelServerRecvOnDrop {
            recv: self,
            armed: true,
        };
        let budget = Arc::clone(&*read.recv.budget);
        let chunk =
            h3_body::server::recv_owned_chunk_until(&mut read.recv.stream, &budget, deadline)
                .await
                .map_err(classify_body_error);
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(error) => {
                if matches!(
                    &error,
                    Error::Body(super::h3_body::Error::Limit(LimitExceeded::Body { .. }))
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

    /// Stop receiving the request body.
    pub fn cancel(&mut self) {
        if !self.finished {
            self.stream
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
        self.finished = true;
        self.budget.finish();
    }
}

impl Drop for ServerRecv {
    fn drop(&mut self) {
        if !self.finished {
            self.cancel();
        }
    }
}
