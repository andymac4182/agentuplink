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

use bytes::{Buf, Bytes};
use http::Response;
use mesh_transport::http2 as shared_h2;
use tokio::time::Instant;

use super::{
    ClientRecvStream, ClientSendStream, PeerTransportError, ServerRecvStream, ServerSendStream,
    classify_client_stream_error,
};

fn ended() -> PeerTransportError {
    PeerTransportError::H3("the HTTP/2 stream has ended".to_owned())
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
        shared_h2::Error::Cancelled => PeerTransportError::Cancelled,
        shared_h2::Error::Interrupted => {
            PeerTransportError::H3("HTTP/2 body was interrupted".to_owned())
        }
        shared_h2::Error::StreamEnded => ended(),
        shared_h2::Error::ChunkTooLarge { observed, maximum } => {
            PeerTransportError::ChunkTooLarge { observed, maximum }
        }
        shared_h2::Error::InvalidLimits => PeerTransportError::InvalidLimits,
        shared_h2::Error::Transport(reason) => PeerTransportError::H3(reason),
    }
}

/// The send half of an HTTP/3 request or answer.
///
/// QUIC ends a send half that is dropped as if it were complete. So when
/// whoever writes gives up, or is stopped with its connection, the other relay
/// would take the part it got for the whole. HTTP/2 resets the stream then,
/// and so does this.
pub(super) struct H3Tx<S: H3Send> {
    stream: S,
    ended: bool,
}

pub(super) trait H3Send {
    fn reset(&mut self, code: h3::error::Code);
}

impl H3Send for ClientSendStream {
    fn reset(&mut self, code: h3::error::Code) {
        self.stop_stream(code);
    }
}

impl H3Send for ServerSendStream {
    fn reset(&mut self, code: h3::error::Code) {
        self.stop_stream(code);
    }
}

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
    H3(H3Tx<ClientSendStream>),
    H2(shared_h2::ClientSend),
}

impl ClientTx {
    pub(super) async fn send_data(
        &mut self,
        chunk: Bytes,
        deadline: Instant,
    ) -> Result<(), PeerTransportError> {
        match self {
            Self::H3(tx) => tx
                .stream
                .send_data(chunk)
                .await
                .map_err(classify_client_stream_error),
            Self::H2(stream) => stream
                .send_chunk_until(chunk, deadline)
                .await
                .map_err(map_shared_h2_error),
        }
    }

    pub(super) async fn finish(&mut self) -> Result<(), PeerTransportError> {
        match self {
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
            Self::H3(tx) => tx.stop(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(stream) => stream.cancel(),
        }
    }
}

pub(super) enum ClientRx {
    H3(ClientRecvStream),
    H2(Option<shared_h2::ClientRecv>),
}

impl ClientRx {
    pub(super) async fn recv_response(&mut self) -> Result<Response<()>, PeerTransportError> {
        match self {
            Self::H3(stream) => stream
                .recv_response()
                .await
                .map_err(classify_client_stream_error),
            Self::H2(Some(response)) => response.recv_response().await.map_err(map_shared_h2_error),
            Self::H2(None) => Err(ended()),
        }
    }

    pub(super) async fn recv_data(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<Bytes>, PeerTransportError> {
        match self {
            Self::H3(stream) => Ok(stream
                .recv_data()
                .await
                .map_err(classify_client_stream_error)?
                .map(|mut chunk| chunk.copy_to_bytes(chunk.remaining()))),
            Self::H2(Some(response)) => response
                .recv_chunk_until(deadline)
                .await
                .map_err(map_shared_h2_error),
            Self::H2(None) => Err(ended()),
        }
    }

    pub(super) fn cancel(&mut self) {
        match self {
            Self::H3(stream) => stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(response) => *response = None,
        }
    }
}

// As for `ClientTx`.
#[allow(clippy::large_enum_variant)]
pub(super) enum ServerTx {
    H3(H3Tx<ServerSendStream>),
    H2(shared_h2::ServerSend),
}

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

impl ServerTx {
    pub(super) async fn send_response(
        &mut self,
        response: Response<()>,
    ) -> Result<(), PeerTransportError> {
        match self {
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

    pub(super) async fn send_data(
        &mut self,
        chunk: Bytes,
        deadline: Instant,
    ) -> Result<(), PeerTransportError> {
        match self {
            Self::H3(tx) => tx.stream.send_data(chunk).await.map_err(server_error),
            Self::H2(body) => body
                .send_chunk_until(chunk, deadline)
                .await
                .map_err(map_shared_h2_error)
                .map_err(server_h2_error),
        }
    }

    pub(super) async fn finish(&mut self) -> Result<(), PeerTransportError> {
        match self {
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
        self.stop(h3::error::Code::H3_REQUEST_CANCELLED, h2::Reason::CANCEL);
    }

    /// Refuse a request that was never dispatched.
    pub(super) fn refuse(&mut self) {
        self.stop(
            h3::error::Code::H3_REQUEST_REJECTED,
            h2::Reason::REFUSED_STREAM,
        );
    }

    fn stop(&mut self, h3: h3::error::Code, _h2: h2::Reason) {
        match self {
            Self::H3(tx) => tx.stop(h3),
            Self::H2(body) if h3 == h3::error::Code::H3_REQUEST_REJECTED => body.refuse(),
            Self::H2(body) => body.cancel(),
        }
    }
}

pub(super) enum ServerRx {
    H3(ServerRecvStream),
    /// `None` once this side stopped reading.
    H2(Option<shared_h2::ServerRecv>),
}

impl ServerRx {
    pub(super) async fn recv_data(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<Bytes>, PeerTransportError> {
        match self {
            Self::H3(stream) => Ok(stream
                .recv_data()
                .await
                .map_err(server_error)?
                .map(|mut chunk| chunk.copy_to_bytes(chunk.remaining()))),
            Self::H2(Some(body)) => body
                .recv_chunk_until(deadline)
                .await
                .map_err(map_shared_h2_error)
                .map_err(server_h2_error),
            Self::H2(None) => Err(ended()),
        }
    }

    pub(super) fn cancel(&mut self) {
        match self {
            Self::H3(stream) => stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(body) => *body = None,
        }
    }

    /// Refuse the body of a request that was never dispatched.
    pub(super) fn refuse(&mut self) {
        match self {
            Self::H3(stream) => stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED),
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
            PeerTransportError::Cancelled
        ));
        assert!(matches!(
            map_shared_h2_error(shared_h2::Error::Interrupted),
            PeerTransportError::H3(_)
        ));
    }
}
