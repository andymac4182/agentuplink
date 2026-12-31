//! Request and response stream halves for peer servers and clients.

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http::Response;
use mesh_http::{Body, ReceivedChunk};
use mesh_transport::flow::StreamLease;
use mesh_transport::isolation::IsolationPermit;
use tokio::time::{Instant, timeout};
#[cfg(feature = "http3")]
use tokio_util::sync::CancellationToken;

use super::{
    ClientConnection, PeerBodyChunk, PeerTransportError,
    refusal::{Refusal, RefusalEvidence},
    wire::{BodySender, ClientRx, ClientTx, ServerRx, ServerTx},
};

#[cfg(feature = "http3")]
pub(super) type ClientSender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
#[cfg(feature = "http3")]
pub(super) type ClientSendStream = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
#[cfg(feature = "http3")]
pub(super) type ClientRecvStream = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;
#[cfg(feature = "http3")]
pub(super) type ServerSendStream = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
#[cfg(feature = "http3")]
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
#[cfg(feature = "http3")]
pub(super) fn planned_drain_result(
    connection_result: h3::error::ConnectionError,
    cancel: &CancellationToken,
) -> Result<(), PeerTransportError> {
    if cancel.is_cancelled() {
        return Ok(());
    }
    planned_idle_result(connection_result)
}

#[cfg(feature = "http3")]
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
#[cfg(feature = "http3")]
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
        self.inner
            .send_chunk_until(&self.budget, Instant::now() + self.idle_timeout, chunk)
            .await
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
        self.inner
            .send_body_until(&self.budget, deadline, body)
            .await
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
        self.inner.recv_chunk_until(&self.budget, deadline).await
    }

    /// Ask the peer to stop sending the request body.
    pub fn cancel(&mut self) {
        self.inner.cancel();
    }
}

/// Client-side request/response stream before splitting its directions.
pub struct PeerClientStream {
    send: PeerClientSend,
    recv: PeerClientRecv,
}

/// State owned by the two halves of one request. Received chunks keep only
/// their byte credit, so they cannot extend the class permit's lifetime.
struct ClientStreamState {
    connection: Arc<ClientConnection>,
    refusal: RefusalEvidence,
    _isolation: Option<IsolationPermit>,
}

impl ClientStreamState {
    fn idle_timeout(&self) -> Duration {
        self.connection.limits.idle_timeout
    }
}

impl RefusalEvidence {
    fn observe_response_head<T>(&self, result: &Result<T, PeerTransportError>) {
        self.observe(match result {
            Err(PeerTransportError::Capacity) => Some(Refusal::Capacity),
            Err(PeerTransportError::GoAway) => Some(Refusal::GoAway),
            _ => None,
        });
    }

    fn classify_send(
        &self,
        result: Result<(), PeerTransportError>,
        locally_cancelled: bool,
    ) -> (Result<(), PeerTransportError>, bool) {
        match result {
            Err(PeerTransportError::H3(error)) => {
                match self.after_failed_write(locally_cancelled) {
                    Some(Refusal::Capacity) => (Err(PeerTransportError::Capacity), true),
                    Some(Refusal::GoAway) => (Err(PeerTransportError::GoAway), true),
                    None => (Err(PeerTransportError::H3(error)), false),
                }
            }
            result => (result, false),
        }
    }
}

impl PeerClientStream {
    pub(super) fn new(
        send: ClientTx,
        recv: ClientRx,
        budgets: (StreamLease, StreamLease),
        connection: Arc<ClientConnection>,
        isolation: Option<IsolationPermit>,
    ) -> Self {
        let state = Arc::new(ClientStreamState {
            connection,
            refusal: RefusalEvidence::default(),
            _isolation: isolation,
        });
        Self {
            send: PeerClientSend {
                inner: send,
                budget: budgets.0,
                state: Arc::clone(&state),
                locally_cancelled: false,
            },
            recv: PeerClientRecv {
                inner: recv,
                budget: budgets.1,
                state,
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
    state: Arc<ClientStreamState>,
    locally_cancelled: bool,
}

impl PeerClientSend {
    fn observe_result(
        &self,
        result: Result<(), PeerTransportError>,
    ) -> Result<(), PeerTransportError> {
        let (result, refusal_observed) = self
            .state
            .refusal
            .classify_send(result, self.locally_cancelled);
        if refusal_observed {
            // The receive half already ran connection-level classification
            // when it delivered this refusal. Keep that same-stream evidence
            // from being overwritten by a later connection state change.
            result
        } else {
            self.state.connection.observe_stream_result(result)
        }
    }

    /// Send one bounded request body chunk.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        let result = self
            .inner
            .send_chunk_until(
                &self.budget,
                Instant::now() + self.state.idle_timeout(),
                chunk,
            )
            .await;
        self.observe_result(result)
    }

    /// Send one logical body as bounded HTTP/3 body chunks.
    ///
    /// The bytes remain one application payload; only the HTTP/3 body
    /// representation is fragmented at the configured transport limit.
    pub async fn send_chunked(&mut self, bytes: &[u8]) -> Result<(), PeerTransportError> {
        self.send_chunked_until(bytes, Instant::now() + self.state.idle_timeout())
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
        let result = self
            .inner
            .send_body_until(&self.budget, deadline, body)
            .await;
        self.observe_result(result)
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
        let result = match timeout(self.state.idle_timeout(), self.inner.finish()).await {
            Ok(result) => result,
            Err(_) => {
                self.cancel();
                Err(PeerTransportError::Timeout)
            }
        };
        self.observe_result(result)
    }

    /// Cancel the request direction.
    pub fn cancel(&mut self) {
        self.locally_cancelled = true;
        self.inner.cancel();
    }
}

/// Client-side response receiver returned by [`PeerClientStream::split`].
pub struct PeerClientRecv {
    inner: ClientRx,
    budget: StreamLease,
    state: Arc<ClientStreamState>,
}

impl PeerClientRecv {
    fn observe_result<T>(
        &self,
        result: Result<T, PeerTransportError>,
    ) -> Result<T, PeerTransportError> {
        self.state.connection.observe_stream_result(result)
    }

    fn observe_response_result<T>(
        &self,
        result: Result<T, PeerTransportError>,
    ) -> Result<T, PeerTransportError> {
        let result = self.observe_result(result);
        // Only a typed failure before response headers proves non-dispatch;
        // a reset while reading an admitted response body does not.
        self.state.refusal.observe_response_head(&result);
        result
    }

    /// The configured peer idle bound applied to each read of this stream.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.state.idle_timeout()
    }

    /// Receive response headers before request-end.
    pub async fn recv_response(&mut self) -> Result<Response<()>, PeerTransportError> {
        let waiting = timeout(self.state.idle_timeout(), self.inner.recv_response());
        let result = match self.state.connection.unless_silent(waiting).await {
            Some(Ok(result)) => result,
            ended => {
                self.inner.cancel();
                Err(ended.map_or(PeerTransportError::Silent, |_| PeerTransportError::Timeout))
            }
        };
        self.observe_response_result(result)
    }

    /// Receive one bounded response body chunk.
    pub async fn recv_chunk(&mut self) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv_chunk_until(Instant::now() + self.state.idle_timeout())
            .await
    }

    /// Receive one response body chunk without allocating a shared reservation.
    /// The inline charge lasts until the chunk is dropped or handed off.
    /// Use [`ReceivedChunk::into_shared`] to keep the charge across clones.
    pub async fn recv_owned_chunk(&mut self) -> Result<Option<ReceivedChunk>, PeerTransportError> {
        self.recv_owned_chunk_until(Instant::now() + self.state.idle_timeout())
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
        let result = self.inner.recv_chunk_until(&self.budget, deadline).await;
        self.observe_result(result)
    }

    /// Ask the peer to stop sending the response body.
    pub fn cancel(&mut self) {
        self.state
            .refusal
            .observe_response_head(&Err::<(), _>(PeerTransportError::Cancelled));
        self.inner.cancel();
    }
}

#[cfg(test)]
#[path = "outbound_tests.rs"]
mod outbound_tests;

#[cfg(test)]
mod refusal_tests {
    use super::*;

    #[test]
    fn body_write_error_uses_only_an_already_observed_same_stream_refusal() {
        let refusal = RefusalEvidence::default();
        let (before_refusal, observed) = refusal.classify_send(
            Err(PeerTransportError::H3("inactive stream".to_owned())),
            false,
        );
        assert!(!observed);
        assert!(matches!(before_refusal, Err(PeerTransportError::H3(_))));

        refusal.observe_response_head(&Err::<(), PeerTransportError>(PeerTransportError::GoAway));
        let (after_refusal, observed) = refusal.classify_send(
            Err(PeerTransportError::H3("inactive stream".to_owned())),
            false,
        );
        assert!(observed);
        assert!(matches!(after_refusal, Err(PeerTransportError::GoAway)));

        let capacity_refusal = RefusalEvidence::default();
        capacity_refusal
            .observe_response_head(&Err::<(), PeerTransportError>(PeerTransportError::Capacity));
        let (after_capacity, observed) = capacity_refusal.classify_send(
            Err(PeerTransportError::H3("inactive stream".to_owned())),
            false,
        );
        assert!(observed);
        assert!(matches!(after_capacity, Err(PeerTransportError::Capacity)));
    }

    #[test]
    fn later_refusal_cannot_replace_a_response_or_local_read_end() {
        for head in [
            Ok(()),
            Err(PeerTransportError::Cancelled),
            Err(PeerTransportError::Timeout),
            Err(PeerTransportError::H3("response ended".to_owned())),
        ] {
            let stream = RefusalEvidence::default();
            let other = RefusalEvidence::default();
            stream.observe_response_head(&head);
            stream.observe_response_head(&Err::<(), _>(PeerTransportError::Capacity));
            other.observe_response_head(&Err::<(), _>(PeerTransportError::GoAway));
            let send_error = || Err::<(), _>(PeerTransportError::H3("closed".to_owned()));
            assert!(matches!(
                stream.classify_send(send_error(), false),
                (Err(PeerTransportError::H3(_)), false)
            ));
            assert!(matches!(
                other.classify_send(send_error(), false),
                (Err(PeerTransportError::GoAway), true)
            ));
        }
    }

    #[test]
    fn refusal_evidence_preserves_capacity_and_operation_failures() {
        let refusal = RefusalEvidence::default();
        refusal.observe_response_head(&Err::<(), PeerTransportError>(PeerTransportError::GoAway));

        assert!(matches!(
            refusal
                .classify_send(Err(PeerTransportError::Capacity), false)
                .0,
            Err(PeerTransportError::Capacity)
        ));
        assert!(matches!(
            refusal
                .classify_send(Err(PeerTransportError::Timeout), false)
                .0,
            Err(PeerTransportError::Timeout)
        ));
        assert!(matches!(
            refusal
                .classify_send(Err(PeerTransportError::Cancelled), false)
                .0,
            Err(PeerTransportError::Cancelled)
        ));
        assert!(matches!(
            refusal
                .classify_send(
                    Err(PeerTransportError::ChunkTooLarge {
                        observed: 2,
                        maximum: 1,
                    }),
                    false,
                )
                .0,
            Err(PeerTransportError::ChunkTooLarge {
                observed: 2,
                maximum: 1,
            })
        ));
        assert!(matches!(
            refusal
                .classify_send(Err(PeerTransportError::H3("local reset".to_owned())), true,)
                .0,
            Err(PeerTransportError::H3(_))
        ));
    }
}
