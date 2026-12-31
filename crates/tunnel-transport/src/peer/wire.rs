//! One relay peer request stream, over HTTP/3 or over HTTP/2.
//!
//! Everything above this file sees the same four halves. HTTP/2 maps onto
//! them this way:
//!
//! * cancelling a send half resets the stream with `CANCEL`; HTTP/2 has one
//!   reset for both directions;
//! * cancelling a receive half stops reading and gives back what was
//!   buffered. HTTP/2 cannot ask only the sender to stop, so the sender waits
//!   on its window until this side ends the stream;
//! * refusing a request that was never dispatched resets it with
//!   `REFUSED_STREAM`, which has the meaning of `H3_REQUEST_REJECTED`;
//! * refusing one because every stream place is taken uses the shared
//!   capacity refusal. It was not dispatched either, and the connection stays
//!   good.

use std::sync::Arc;

use bytes::Bytes;
use http::Response;
use mesh_http::{Body, BodyBudget, LimitExceeded, ReceivedChunk};
#[cfg(feature = "http3")]
use mesh_transport::h3_body;
use mesh_transport::http2 as shared_h2;
use tokio::time::{Instant, error::Elapsed, timeout_at};

use super::PeerTransportError;
#[cfg(feature = "http3")]
use super::{
    ClientRecvStream, ClientSendStream, ServerRecvStream, ServerSendStream,
    classify_client_stream_error,
};

fn ended() -> PeerTransportError {
    PeerTransportError::H3("the HTTP/2 stream has ended".to_owned())
}

fn finish_h2_receive<R>(
    body: &mut Option<R>,
    budget: &Arc<BodyBudget>,
    result: Result<Result<Option<Bytes>, PeerTransportError>, Elapsed>,
) -> Result<Option<ReceivedChunk>, PeerTransportError> {
    let bytes = match result {
        Ok(result) => result?,
        Err(_) => {
            *body = None;
            return Err(PeerTransportError::Timeout);
        }
    };
    bytes
        .map(|chunk| {
            budget.receive_owned(chunk).inspect_err(|error| {
                if matches!(error, LimitExceeded::Chunk { .. }) {
                    *body = None;
                }
            })
        })
        .transpose()
        .map_err(Into::into)
}

pub(super) fn map_shared_h2_error(error: shared_h2::Error) -> PeerTransportError {
    match error {
        shared_h2::Error::Timeout => PeerTransportError::Timeout,
        shared_h2::Error::Authentication(reason) => PeerTransportError::Authentication(reason),
        shared_h2::Error::Alpn => {
            PeerTransportError::Quic("HTTP/2 TLS did not negotiate h2 ALPN".to_owned())
        }
        shared_h2::Error::Refused | shared_h2::Error::GoAway => PeerTransportError::GoAway,
        shared_h2::Error::Capacity => PeerTransportError::Capacity,
        // The relay treats a remote reset as an ambiguous stream outcome
        // on either carrier. Its Cancelled variant is also used for local shutdown.
        shared_h2::Error::Cancelled => PeerTransportError::H3(error.to_string()),
        shared_h2::Error::Interrupted => {
            PeerTransportError::H3("HTTP/2 body was interrupted".to_owned())
        }
        shared_h2::Error::StreamEnded => ended(),
        shared_h2::Error::ChunkTooLarge { observed, maximum } => {
            PeerTransportError::ChunkTooLarge { observed, maximum }
        }
        shared_h2::Error::BodyTooLarge { observed, maximum } => {
            PeerTransportError::BodyTooLarge { observed, maximum }
        }
        shared_h2::Error::InvalidLimits => PeerTransportError::InvalidLimits,
        shared_h2::Error::Transport(reason) => PeerTransportError::H3(reason),
    }
}

#[cfg(feature = "http3")]
fn client_body_error(error: h3_body::Error) -> PeerTransportError {
    match error {
        h3_body::Error::Timeout => PeerTransportError::Timeout,
        h3_body::Error::Limit(error) => error.into(),
        h3_body::Error::Client(error) => classify_client_stream_error(error),
        h3_body::Error::Server(error) => server_error(error),
    }
}

#[cfg(feature = "http3")]
fn server_body_error(error: h3_body::Error) -> PeerTransportError {
    match error {
        h3_body::Error::Timeout => PeerTransportError::Timeout,
        h3_body::Error::Limit(error) => error.into(),
        h3_body::Error::Server(error) | h3_body::Error::Client(error) => server_error(error),
    }
}

/// The send half of an HTTP/3 request or answer.
///
/// QUIC ends a send half that is dropped as if it were complete. So when
/// whoever writes gives up, or is stopped with its connection, the other relay
/// would take the part it got for the whole. HTTP/2 resets the stream then,
/// and so does this.
#[cfg(feature = "http3")]
pub(super) struct H3Tx<S: H3Send> {
    stream: S,
    ended: bool,
}

#[cfg(feature = "http3")]
pub(super) trait H3Send {
    fn reset(&mut self, code: h3::error::Code);
}

#[cfg(feature = "http3")]
impl H3Send for ClientSendStream {
    fn reset(&mut self, code: h3::error::Code) {
        self.stop_stream(code);
    }
}

#[cfg(feature = "http3")]
impl H3Send for ServerSendStream {
    fn reset(&mut self, code: h3::error::Code) {
        self.stop_stream(code);
    }
}

#[cfg(feature = "http3")]
impl<S: H3Send> H3Tx<S> {
    pub(super) const fn new(stream: S) -> Self {
        Self {
            stream,
            ended: false,
        }
    }

    fn stop(&mut self, code: h3::error::Code) {
        self.ended = true;
        self.stream.reset(code);
    }
}

#[cfg(feature = "http3")]
impl<S: H3Send> Drop for H3Tx<S> {
    fn drop(&mut self) {
        if !self.ended {
            self.stop(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

// The large variant is the default transport's, so boxing it would only add an
// allocation to every request.
#[allow(clippy::large_enum_variant)]
pub(super) enum ClientTx {
    #[cfg(feature = "http3")]
    H3(H3Tx<ClientSendStream>),
    H2(shared_h2::ClientSend),
}

/// Each carrier owns cancellation of its pending write. Keep one
/// deadline for all DATA frames, in either direction.
pub(super) trait BodySender {
    async fn send_chunk_until(
        &mut self,
        budget: &Arc<BodyBudget>,
        deadline: Instant,
        chunk: Bytes,
    ) -> Result<(), PeerTransportError>;

    async fn send_body_until(
        &mut self,
        budget: &Arc<BodyBudget>,
        deadline: Instant,
        body: Body<'_>,
    ) -> Result<(), PeerTransportError> {
        for chunk in body.chunks(budget.outbound_chunk_bytes()) {
            self.send_chunk_until(budget, deadline, chunk).await?;
        }
        Ok(())
    }
}

impl BodySender for ClientTx {
    async fn send_chunk_until(
        &mut self,
        budget: &Arc<BodyBudget>,
        deadline: Instant,
        chunk: Bytes,
    ) -> Result<(), PeerTransportError> {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(tx) => h3_body::client::send_chunk_until_with_reset(
                &mut tx.stream,
                budget,
                deadline,
                chunk,
                || tx.ended = true,
            )
            .await
            .map_err(client_body_error),
            Self::H2(stream) => stream
                .send_budgeted_chunk_until(chunk, deadline, budget)
                .await
                .map_err(map_shared_h2_error),
        }
    }
}

impl ClientTx {
    pub(super) async fn finish(&mut self) -> Result<(), PeerTransportError> {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(tx) => {
                let finished = tx.stream.finish().await;
                tx.ended |= finished.is_ok();
                finished.map_err(classify_client_stream_error)
            }
            Self::H2(stream) => stream.finish().await.map_err(map_shared_h2_error),
        }
    }

    pub(super) fn cancel(&mut self) {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(tx) => tx.stop(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(stream) => stream.cancel(),
        }
    }
}

pub(super) enum ClientRx {
    #[cfg(feature = "http3")]
    H3(ClientRecvStream),
    H2(Option<shared_h2::ClientRecv>),
}

impl ClientRx {
    pub(super) async fn recv_response(&mut self) -> Result<Response<()>, PeerTransportError> {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(stream) => stream
                .recv_response()
                .await
                .map_err(classify_client_stream_error),
            Self::H2(Some(response)) => response.recv_response().await.map_err(map_shared_h2_error),
            Self::H2(None) => Err(ended()),
        }
    }

    pub(super) async fn recv_chunk_until(
        &mut self,
        budget: &Arc<BodyBudget>,
        deadline: Instant,
    ) -> Result<Option<ReceivedChunk>, PeerTransportError> {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(stream) => h3_body::client::recv_owned_chunk_until(stream, budget, deadline)
                .await
                .map_err(client_body_error),
            Self::H2(body) => {
                let stream = body.as_mut().ok_or_else(ended)?;
                let result = timeout_at(deadline, async {
                    stream
                        .recv_chunk_until(deadline)
                        .await
                        .map_err(map_shared_h2_error)
                })
                .await;
                finish_h2_receive(body, budget, result)
            }
        }
    }

    pub(super) fn cancel(&mut self) {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(stream) => stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(response) => *response = None,
        }
    }
}

// As for `ClientTx`.
#[allow(clippy::large_enum_variant)]
pub(super) enum ServerTx {
    #[cfg(feature = "http3")]
    H3(H3Tx<ServerSendStream>),
    H2(shared_h2::ServerSend),
}

#[cfg(feature = "http3")]
fn server_error(error: impl std::fmt::Display) -> PeerTransportError {
    PeerTransportError::H3(error.to_string())
}

/// An owner's own write never means "not processed", whatever reset ended it.
fn server_h2_error(error: PeerTransportError) -> PeerTransportError {
    match error {
        PeerTransportError::GoAway => PeerTransportError::H3("stream refused by peer".to_owned()),
        other => other,
    }
}

impl BodySender for ServerTx {
    async fn send_chunk_until(
        &mut self,
        budget: &Arc<BodyBudget>,
        deadline: Instant,
        chunk: Bytes,
    ) -> Result<(), PeerTransportError> {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(tx) => h3_body::server::send_chunk_until_with_reset(
                &mut tx.stream,
                budget,
                deadline,
                chunk,
                || tx.ended = true,
            )
            .await
            .map_err(server_body_error),
            Self::H2(stream) => stream
                .send_budgeted_chunk_until(chunk, deadline, budget)
                .await
                .map_err(map_shared_h2_error)
                .map_err(server_h2_error),
        }
    }
}

impl ServerTx {
    pub(super) async fn send_response(
        &mut self,
        response: Response<()>,
    ) -> Result<(), PeerTransportError> {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(tx) => {
                let sent = tx.stream.send_response(response).await;
                sent.map_err(server_error)
            }
            Self::H2(reply) => reply
                .send_response(response)
                .await
                .map_err(map_shared_h2_error)
                .map_err(server_h2_error),
        }
    }

    pub(super) async fn finish(&mut self) -> Result<(), PeerTransportError> {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(tx) => {
                let finished = tx.stream.finish().await;
                tx.ended |= finished.is_ok();
                finished.map_err(server_error)
            }
            Self::H2(body) => match body.finish().await {
                Ok(()) => Ok(()),
                Err(shared_h2::Error::StreamEnded) => {
                    body.cancel();
                    Ok(())
                }
                Err(error) => Err(server_h2_error(map_shared_h2_error(error))),
            },
        }
    }

    pub(super) fn cancel(&mut self) {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(tx) => tx.stop(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(body) => body.cancel(),
        }
    }
}

pub(super) enum ServerRx {
    #[cfg(feature = "http3")]
    H3(ServerRecvStream),
    /// `None` once this side stopped reading.
    H2(Option<shared_h2::ServerRecv>),
}

impl ServerRx {
    pub(super) async fn recv_chunk_until(
        &mut self,
        budget: &Arc<BodyBudget>,
        deadline: Instant,
    ) -> Result<Option<ReceivedChunk>, PeerTransportError> {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(stream) => h3_body::server::recv_owned_chunk_until(stream, budget, deadline)
                .await
                .map_err(server_body_error),
            Self::H2(body) => {
                let stream = body.as_mut().ok_or_else(ended)?;
                let result = timeout_at(deadline, async {
                    stream
                        .recv_chunk_until(deadline)
                        .await
                        .map_err(map_shared_h2_error)
                        .map_err(server_h2_error)
                })
                .await;
                finish_h2_receive(body, budget, result)
            }
        }
    }

    pub(super) fn cancel(&mut self) {
        match self {
            #[cfg(feature = "http3")]
            Self::H3(stream) => stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(body) => *body = None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_http2_outcomes_keep_the_peer_transport_result_typed() {
        assert!(matches!(
            map_shared_h2_error(shared_h2::Error::Refused),
            PeerTransportError::GoAway
        ));
        assert!(matches!(
            map_shared_h2_error(shared_h2::Error::Capacity),
            PeerTransportError::Capacity
        ));
        assert!(matches!(
            map_shared_h2_error(shared_h2::Error::Cancelled),
            PeerTransportError::H3(_)
        ));
        assert!(matches!(
            map_shared_h2_error(shared_h2::Error::Interrupted),
            PeerTransportError::H3(_)
        ));
    }
}
