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
//! * refusing one because every stream place is taken resets it with
//!   [`BUSY`]. It was not dispatched either, and the connection stays good.

use std::sync::Arc;

use bytes::{Buf, Bytes};
use http::Response;
use tokio::sync::watch;

use super::{
    ClientRecvStream, ClientSendStream, PeerTransportError, ServerRecvStream, ServerSendStream,
    classify_client_stream_error,
};

/// The reset for a request that found every stream place taken.
pub(super) const BUSY: h2::Reason = h2::Reason::ENHANCE_YOUR_CALM;

/// Whether a stream error says the peer did not process the request: it was
/// closing and refused it, or the connection was already going away.
pub(super) fn classify_h2_error(error: &h2::Error) -> PeerTransportError {
    let refused = error.is_reset() && error.reason() == Some(h2::Reason::REFUSED_STREAM);
    let closing =
        error.is_go_away() && error.is_remote() && error.reason() == Some(h2::Reason::NO_ERROR);
    if refused || closing {
        PeerTransportError::GoAway
    } else if error.is_reset() && error.is_remote() && error.reason() == Some(BUSY) {
        PeerTransportError::Capacity
    } else {
        PeerTransportError::H3(error.to_string())
    }
}

fn ended() -> PeerTransportError {
    PeerTransportError::H3("the HTTP/2 stream has ended".to_owned())
}

/// Hand `chunk` to HTTP/2 as the stream's and the connection's windows allow.
async fn send_h2(
    stream: &mut h2::SendStream<Bytes>,
    mut chunk: Bytes,
) -> Result<(), PeerTransportError> {
    while !chunk.is_empty() {
        stream.reserve_capacity(chunk.len());
        match std::future::poll_fn(|context| stream.poll_capacity(context)).await {
            Some(Ok(capacity)) => {
                let part = chunk.split_to(capacity.min(chunk.len()));
                if !part.is_empty() {
                    stream
                        .send_data(part, false)
                        .map_err(|error| classify_h2_error(&error))?;
                }
            }
            Some(Err(error)) => return Err(classify_h2_error(&error)),
            None => {
                // The stream left its sending states: a reset says why.
                return Err(
                    match std::future::poll_fn(|context| stream.poll_reset(context)).await {
                        Ok(h2::Reason::REFUSED_STREAM) => PeerTransportError::GoAway,
                        Ok(BUSY) => PeerTransportError::Capacity,
                        Ok(reason) => PeerTransportError::H3(format!("stream reset: {reason}")),
                        Err(error) => classify_h2_error(&error),
                    },
                );
            }
        }
    }
    Ok(())
}

/// How one HTTP/2 connection receives bodies.
#[derive(Clone)]
pub(super) struct H2Receive {
    /// The largest piece of a body to hand to a caller.
    pub(super) largest: usize,
    /// The largest window that any stream of the connection has asked for.
    /// Its driver tells the peer.
    pub(super) window: Arc<watch::Sender<usize>>,
}

/// The body of an HTTP/2 message, in pieces a caller accepts. A peer may send
/// frames of 16 KiB whatever this side's largest chunk is.
pub(super) struct H2Body {
    stream: h2::RecvStream,
    rest: Bytes,
    receive: H2Receive,
}

impl H2Body {
    pub(super) const fn new(stream: h2::RecvStream, receive: H2Receive) -> Self {
        Self {
            stream,
            rest: Bytes::new(),
            receive,
        }
    }

    /// Let the peer keep this many bytes on the way. HTTP/2 announces one
    /// window for every stream. What a stream may really send is up to the
    /// credit above it.
    fn raise_window(&self, bytes: usize) {
        // HTTP/2 may hold back credit for half of its window.
        let needed = bytes.saturating_mul(2);
        self.receive.window.send_if_modified(|window| {
            let raised = needed > *window;
            if raised {
                *window = needed.checked_next_power_of_two().unwrap_or(needed);
            }
            raised
        });
    }

    async fn next(&mut self) -> Result<Option<Bytes>, PeerTransportError> {
        if self.rest.is_empty() {
            let Some(part) = receive_h2(&mut self.stream).await? else {
                return Ok(None);
            };
            self.rest = part;
        }
        Ok(Some(
            self.rest
                .split_to(self.rest.len().min(self.receive.largest)),
        ))
    }
}

async fn receive_h2(body: &mut h2::RecvStream) -> Result<Option<Bytes>, PeerTransportError> {
    while let Some(part) = body.data().await {
        let part = part.map_err(|error| classify_h2_error(&error))?;
        body.flow_control()
            .release_capacity(part.len())
            .map_err(|error| classify_h2_error(&error))?;
        // The frame that ends a body is usually empty; a caller sees the end.
        if !part.is_empty() {
            return Ok(Some(part));
        }
    }
    Ok(None)
}

// The large variant is the default transport's, so boxing it would only add an
// allocation to every request.
#[allow(clippy::large_enum_variant)]
pub(super) enum ClientTx {
    H3(ClientSendStream),
    H2(h2::SendStream<Bytes>),
}

impl ClientTx {
    pub(super) async fn send_data(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        match self {
            Self::H3(stream) => stream
                .send_data(chunk)
                .await
                .map_err(classify_client_stream_error),
            Self::H2(stream) => send_h2(stream, chunk).await,
        }
    }

    pub(super) async fn finish(&mut self) -> Result<(), PeerTransportError> {
        match self {
            Self::H3(stream) => stream.finish().await.map_err(classify_client_stream_error),
            Self::H2(stream) => stream
                .send_data(Bytes::new(), true)
                .map_err(|error| classify_h2_error(&error)),
        }
    }

    pub(super) fn cancel(&mut self) {
        match self {
            Self::H3(stream) => stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(stream) => stream.send_reset(h2::Reason::CANCEL),
        }
    }
}

/// The receive half of an HTTP/2 request: its head, then its body.
pub(super) enum H2Response {
    Head(h2::client::ResponseFuture, H2Receive),
    Body(H2Body),
    Ended,
}

pub(super) enum ClientRx {
    H3(ClientRecvStream),
    H2(H2Response),
}

impl ClientRx {
    pub(super) async fn recv_response(&mut self) -> Result<Response<()>, PeerTransportError> {
        match self {
            Self::H3(stream) => stream
                .recv_response()
                .await
                .map_err(classify_client_stream_error),
            Self::H2(response) => {
                let H2Response::Head(head, receive) = response else {
                    return Err(ended());
                };
                let (head, body) = head
                    .await
                    .map_err(|error| classify_h2_error(&error))?
                    .into_parts();
                *response = H2Response::Body(H2Body::new(body, receive.clone()));
                Ok(Response::from_parts(head, ()))
            }
        }
    }

    pub(super) async fn recv_data(&mut self) -> Result<Option<Bytes>, PeerTransportError> {
        match self {
            Self::H3(stream) => Ok(stream
                .recv_data()
                .await
                .map_err(classify_client_stream_error)?
                .map(|mut chunk| chunk.copy_to_bytes(chunk.remaining()))),
            Self::H2(H2Response::Body(body)) => body.next().await,
            Self::H2(_) => Err(ended()),
        }
    }

    /// See [`H2Body::raise_window`]. HTTP/3 sets its own windows.
    pub(super) fn raise_window(&self, bytes: usize) {
        if let Self::H2(H2Response::Body(body)) = self {
            body.raise_window(bytes);
        }
    }

    pub(super) fn cancel(&mut self) {
        match self {
            Self::H3(stream) => stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(response) => *response = H2Response::Ended,
        }
    }
}

/// The send half of an HTTP/2 response: before and after its head.
pub(super) enum H2Reply {
    Head(h2::server::SendResponse<Bytes>),
    Body(h2::SendStream<Bytes>),
}

// As for `ClientTx`.
#[allow(clippy::large_enum_variant)]
pub(super) enum ServerTx {
    H3(ServerSendStream),
    H2(H2Reply),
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
            Self::H3(stream) => stream.send_response(response).await.map_err(server_error),
            Self::H2(reply) => {
                let H2Reply::Head(head) = reply else {
                    return Err(ended());
                };
                let body = head.send_response(response, false).map_err(server_error)?;
                *reply = H2Reply::Body(body);
                Ok(())
            }
        }
    }

    pub(super) async fn send_data(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        match self {
            Self::H3(stream) => stream.send_data(chunk).await.map_err(server_error),
            Self::H2(H2Reply::Body(body)) => send_h2(body, chunk).await.map_err(server_h2_error),
            Self::H2(H2Reply::Head(_)) => Err(ended()),
        }
    }

    pub(super) async fn finish(&mut self) -> Result<(), PeerTransportError> {
        match self {
            Self::H3(stream) => stream.finish().await.map_err(server_error),
            Self::H2(H2Reply::Body(body)) => {
                body.send_data(Bytes::new(), true).map_err(server_error)
            }
            // An answer without a head: the peer sees the request end
            // unanswered, on this stream alone.
            Self::H2(H2Reply::Head(head)) => {
                head.send_reset(h2::Reason::CANCEL);
                Ok(())
            }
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

    fn stop(&mut self, h3: h3::error::Code, h2: h2::Reason) {
        match self {
            Self::H3(stream) => stream.stop_stream(h3),
            Self::H2(H2Reply::Head(head)) => head.send_reset(h2),
            Self::H2(H2Reply::Body(body)) => body.send_reset(h2),
        }
    }
}

pub(super) enum ServerRx {
    H3(ServerRecvStream),
    /// `None` once this side stopped reading.
    H2(Option<H2Body>),
}

impl ServerRx {
    pub(super) async fn recv_data(&mut self) -> Result<Option<Bytes>, PeerTransportError> {
        match self {
            Self::H3(stream) => Ok(stream
                .recv_data()
                .await
                .map_err(server_error)?
                .map(|mut chunk| chunk.copy_to_bytes(chunk.remaining()))),
            Self::H2(Some(body)) => body.next().await.map_err(server_h2_error),
            Self::H2(None) => Err(ended()),
        }
    }

    /// As [`ClientRx::raise_window`].
    pub(super) fn raise_window(&self, bytes: usize) {
        if let Self::H2(Some(body)) = self {
            body.raise_window(bytes);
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
