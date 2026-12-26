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

use bytes::{Buf, Bytes};
use http::Response;

use super::{
    ClientRecvStream, ClientSendStream, PeerTransportError, ServerRecvStream, ServerSendStream,
    classify_client_stream_error, link, quic,
};

/// The reset for a request that found every stream place taken.
///
/// It is a code of the relays' own ("busy"), because the caller may send the
/// request again when it sees this. HTTP/2 itself uses `ENHANCE_YOUR_CALM` for
/// connection errors as well, which end requests that are already running.
const BUSY: u32 = u32::from_be_bytes(*b"busy");

pub(super) fn busy() -> h2::Reason {
    h2::Reason::from(BUSY)
}

/// What a reason says of a request that the peer did not process. Neither code
/// is ever HTTP/2's own for a whole connection.
fn refusal(reason: h2::Reason) -> Option<PeerTransportError> {
    if reason == h2::Reason::REFUSED_STREAM {
        Some(PeerTransportError::GoAway)
    } else if u32::from(reason) == BUSY {
        Some(PeerTransportError::Capacity)
    } else {
        None
    }
}

/// Whether a stream error says the peer did not process the request: it was
/// closing and refused it, or the connection was already going away.
pub(super) fn classify_h2_error(error: &h2::Error) -> PeerTransportError {
    let refused = error
        .reason()
        .filter(|_| error.is_reset() && error.is_remote())
        .and_then(refusal);
    // HTTP/2 gives this error only to requests above the last one that the
    // peer's GOAWAY says it has seen, and to those not yet sent.
    let closing =
        error.is_go_away() && error.is_remote() && error.reason() == Some(h2::Reason::NO_ERROR);
    match refused {
        Some(refused) => refused,
        None if closing => PeerTransportError::GoAway,
        None => PeerTransportError::H3(error.to_string()),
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
                        Ok(reason) => refusal(reason).unwrap_or_else(|| {
                            PeerTransportError::H3(format!("stream reset: {reason}"))
                        }),
                        Err(error) => classify_h2_error(&error),
                    },
                );
            }
        }
    }
    Ok(())
}

/// The body of an HTTP/2 message, in pieces a caller accepts. A peer may send
/// frames of 16 KiB whatever this side's largest chunk is.
pub(super) struct H2Body {
    stream: h2::RecvStream,
    rest: Bytes,
    largest: usize,
}

impl H2Body {
    pub(super) const fn new(stream: h2::RecvStream, largest: usize) -> Self {
        Self {
            stream,
            rest: Bytes::new(),
            largest,
        }
    }

    async fn next(&mut self) -> Result<Option<Bytes>, PeerTransportError> {
        if self.rest.is_empty() {
            let Some(part) = receive_h2(&mut self.stream).await? else {
                return Ok(None);
            };
            self.rest = part;
        }
        Ok(Some(self.rest.split_to(self.rest.len().min(self.largest))))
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
    H2(h2::SendStream<Bytes>),
    Link(link::Tx),
    Quic(quic::Tx),
}

impl ClientTx {
    pub(super) async fn send_data(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        match self {
            Self::H3(tx) => tx
                .stream
                .send_data(chunk)
                .await
                .map_err(classify_client_stream_error),
            Self::H2(stream) => send_h2(stream, chunk).await,
            Self::Link(tx) => tx.send(chunk).await,
            Self::Quic(tx) => tx.send(chunk).await,
        }
    }

    pub(super) async fn finish(&mut self) -> Result<(), PeerTransportError> {
        match self {
            Self::H3(tx) => {
                let finished = tx.stream.finish().await;
                tx.ended = finished.is_ok();
                finished.map_err(classify_client_stream_error)
            }
            Self::H2(stream) => stream
                .send_data(Bytes::new(), true)
                .map_err(|error| classify_h2_error(&error)),
            Self::Link(tx) => tx.finish(),
            Self::Quic(tx) => tx.finish().await,
        }
    }

    pub(super) fn cancel(&mut self) {
        match self {
            Self::H3(tx) => tx.stop(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(stream) => stream.send_reset(h2::Reason::CANCEL),
            Self::Link(tx) => tx.reset(link::CANCELLED),
            Self::Quic(tx) => tx.reset(link::CANCELLED),
        }
    }
}

/// The receive half of an HTTP/2 request: its head, then its body.
pub(super) enum H2Response {
    /// The answer to come, and the largest chunk of its body to hand on.
    Head(h2::client::ResponseFuture, usize),
    Body(H2Body),
    Ended,
}

pub(super) enum ClientRx {
    H3(ClientRecvStream),
    H2(H2Response),
    Link(link::Rx),
    Quic(quic::Rx),
}

impl ClientRx {
    pub(super) async fn recv_response(&mut self) -> Result<Response<()>, PeerTransportError> {
        match self {
            Self::H3(stream) => stream
                .recv_response()
                .await
                .map_err(classify_client_stream_error),
            Self::H2(response) => {
                let H2Response::Head(head, largest) = response else {
                    return Err(ended());
                };
                let (head, body) = head
                    .await
                    .map_err(|error| classify_h2_error(&error))?
                    .into_parts();
                *response = H2Response::Body(H2Body::new(body, *largest));
                Ok(Response::from_parts(head, ()))
            }
            Self::Link(rx) => rx.answer().await,
            Self::Quic(rx) => rx.answer().await,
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
            Self::Link(rx) => rx.receive().await,
            Self::Quic(rx) => rx.receive().await,
            Self::H2(_) => Err(ended()),
        }
    }

    pub(super) fn cancel(&mut self) {
        match self {
            Self::H3(stream) => stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(response) => *response = H2Response::Ended,
            Self::Link(rx) => rx.stop(link::CANCELLED),
            Self::Quic(rx) => rx.stop(link::CANCELLED),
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
    H3(H3Tx<ServerSendStream>),
    H2(H2Reply),
    Link(link::Tx),
    Quic(quic::Tx),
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
            Self::H2(reply) => {
                let H2Reply::Head(head) = reply else {
                    return Err(ended());
                };
                let body = head.send_response(response, false).map_err(server_error)?;
                *reply = H2Reply::Body(body);
                Ok(())
            }
            Self::Link(tx) => tx.answer(&response).map_err(server_h2_error),
            Self::Quic(tx) => tx.answer(&response).await.map_err(server_h2_error),
        }
    }

    pub(super) async fn send_data(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        match self {
            Self::H3(tx) => tx.stream.send_data(chunk).await.map_err(server_error),
            Self::H2(H2Reply::Body(body)) => send_h2(body, chunk).await.map_err(server_h2_error),
            Self::H2(H2Reply::Head(_)) => Err(ended()),
            Self::Link(tx) => tx.send(chunk).await.map_err(server_h2_error),
            Self::Quic(tx) => tx.send(chunk).await.map_err(server_h2_error),
        }
    }

    pub(super) async fn finish(&mut self) -> Result<(), PeerTransportError> {
        match self {
            Self::H3(tx) => {
                let finished = tx.stream.finish().await;
                tx.ended = finished.is_ok();
                finished.map_err(server_error)
            }
            Self::H2(H2Reply::Body(body)) => {
                body.send_data(Bytes::new(), true).map_err(server_error)
            }
            // An answer without a head: the peer sees the request end
            // unanswered, on this stream alone.
            Self::H2(H2Reply::Head(head)) => {
                head.send_reset(h2::Reason::CANCEL);
                Ok(())
            }
            Self::Link(tx) => tx.finish().map_err(server_h2_error),
            Self::Quic(tx) => tx.finish().await.map_err(server_h2_error),
        }
    }

    pub(super) fn cancel(&mut self) {
        self.stop(
            h3::error::Code::H3_REQUEST_CANCELLED,
            h2::Reason::CANCEL,
            link::CANCELLED,
        );
    }

    /// Refuse a request that was never dispatched.
    pub(super) fn refuse(&mut self) {
        self.stop(
            h3::error::Code::H3_REQUEST_REJECTED,
            h2::Reason::REFUSED_STREAM,
            link::REFUSED,
        );
    }

    /// Refuse a request because every place is taken.
    pub(super) fn turn_away(&mut self) {
        self.stop(h3::error::Code::H3_REQUEST_REJECTED, busy(), link::BUSY);
    }

    /// Ready once the peer wants no answer any more.
    pub(super) fn poll_gone(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        match self {
            Self::H2(H2Reply::Head(head)) => head.poll_reset(context).map(|_| ()),
            Self::H2(H2Reply::Body(body)) => body.poll_reset(context).map(|_| ()),
            Self::Link(tx) => tx.poll_stopped(context),
            Self::H3(_) | Self::Quic(_) => std::task::Poll::Pending,
        }
    }

    fn stop(&mut self, h3: h3::error::Code, h2: h2::Reason, link: u32) {
        match self {
            Self::H3(tx) => tx.stop(h3),
            Self::H2(H2Reply::Head(head)) => head.send_reset(h2),
            Self::H2(H2Reply::Body(body)) => body.send_reset(h2),
            Self::Link(tx) => tx.reset(link),
            Self::Quic(tx) => tx.reset(link),
        }
    }
}

pub(super) enum ServerRx {
    H3(ServerRecvStream),
    /// `None` once this side stopped reading.
    H2(Option<H2Body>),
    Link(link::Rx),
    Quic(quic::Rx),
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
            Self::Link(rx) => rx.receive().await.map_err(server_h2_error),
            Self::Quic(rx) => rx.receive().await.map_err(server_h2_error),
        }
    }

    pub(super) fn cancel(&mut self) {
        match self {
            Self::H3(stream) => stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED),
            Self::H2(body) => *body = None,
            Self::Link(rx) => rx.stop(link::CANCELLED),
            Self::Quic(rx) => rx.stop(link::CANCELLED),
        }
    }

    /// Refuse the body of a request that was never dispatched.
    pub(super) fn refuse(&mut self) {
        match self {
            Self::H3(stream) => stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED),
            Self::H2(body) => *body = None,
            Self::Link(rx) => rx.stop(link::REFUSED),
            Self::Quic(rx) => rx.stop(link::REFUSED),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// One HTTP/2 frame, on the connection (0) or the first request (1).
    fn frame(kind: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
        let length = u8::try_from(payload.len()).expect("short");
        [&[0, 0, length, kind, 0, 0, 0, 0, stream], payload].concat()
    }

    fn reset(reason: u32) -> Vec<u8> {
        frame(3, 1, &reason.to_be_bytes())
    }

    fn goaway(last: u32, reason: u32) -> Vec<u8> {
        frame(7, 0, &[last.to_be_bytes(), reason.to_be_bytes()].concat())
    }

    /// What the two halves of a request report whose body is under way when
    /// the peer sends `answer` and closes.
    async fn cut_short(answer: Vec<u8>) -> [PeerTransportError; 2] {
        let (near, far) = tokio::io::duplex(1 << 20);
        let (sender, connection) = h2::client::handshake(near).await.expect("handshake");
        tokio::spawn(connection);
        let (mut read, mut write) = tokio::io::split(far);
        write.write_all(&frame(4, 0, &[])).await.expect("settings");
        let mut sender = sender.ready().await.expect("ready");
        let request = http::Request::post("https://relay.test/").body(());
        let (response, mut send) = sender
            .send_request(request.expect("request"), false)
            .expect("sent");
        // More than the window lets through, so the body cannot end.
        let sending =
            tokio::spawn(async move { send_h2(&mut send, Bytes::from(vec![0; 1 << 18])).await });
        let mut seen = vec![0; 1 << 16];
        let mut length = 0;
        while length < 60_000 {
            length += read.read(&mut seen).await.expect("the body");
        }
        write.write_all(&answer).await.expect("answer");
        let closing = tokio::spawn(async move {
            // Its error goes out before the end is seen.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            write.shutdown().await.expect("closed");
            while matches!(read.read(&mut seen).await, Ok(1..)) {}
        });
        let sent = sending.await.expect("task").expect_err("cut short");
        let received = classify_h2_error(&response.await.expect_err("cut short"));
        closing.await.expect("task");
        [sent, received]
    }

    #[tokio::test]
    async fn only_a_refusal_of_the_request_itself_says_that_it_did_not_run() {
        use PeerTransportError::{Capacity, GoAway, H3};
        let calm = u32::from(h2::Reason::ENHANCE_YOUR_CALM);
        let refused = u32::from(h2::Reason::REFUSED_STREAM);
        for error in cut_short(reset(BUSY)).await {
            assert!(matches!(error, Capacity), "{error}");
        }
        for error in cut_short(reset(refused)).await {
            assert!(matches!(error, GoAway), "{error}");
        }
        // The peer's GOAWAY says that it never saw the request.
        let unseen = cut_short(goaway(0, 0)).await;
        assert!(matches!(unseen[1], GoAway), "{}", unseen[1]);

        // Headers that never end: this side gives up the whole connection,
        // with the same reason that a peer may give for one request.
        let mut endless = frame(1, 1, &[0x88]);
        for _ in 0..2_000 {
            endless.extend(frame(9, 1, &[0x88]));
        }
        let unclear = [
            ("a reset that is no refusal", reset(calm)),
            ("seen, then an error", goaway(1, calm)),
            ("seen, then busy", goaway(1, BUSY)),
            ("seen, then refused", goaway(1, refused)),
            ("seen, then closed", goaway(1, 0)),
            ("this side's own error", endless),
        ];
        for (case, answer) in unclear {
            for error in cut_short(answer).await {
                assert!(matches!(error, H3(_)), "{case}: {error}");
            }
        }
    }
}
