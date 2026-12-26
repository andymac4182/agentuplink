//! Calls between two relays as bare QUIC streams, without HTTP/3.
//!
//! A trial, off unless a relay names it in `cluster.peer_transport`. Each call
//! is one stream, as over HTTP/3. The dialling side opens it and writes the
//! length of a request head, the head ([`super::link::head`]) and then the
//! body as it is. The answer goes the same way. The end of the stream is the
//! end of the body, and resets carry the reasons of [`super::link`].
//!
//! QUIC itself does the rest: credit, liveness, order and repair.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use bytes::{BufMut, Bytes, BytesMut};
use http::{Request, Response};

use super::{
    PeerTransportError,
    link::{BUSY, CANCELLED, REFUSED, head},
};

/// The name that TLS agrees on.
pub(super) const ALPN: &[u8] = b"agentuplink-calls/1";

fn number(code: u32) -> quinn::VarInt {
    quinn::VarInt::from_u32(code)
}

/// What a reset says: the peer's own reasons, or that the call was given up.
fn why(code: quinn::VarInt) -> PeerTransportError {
    if code == number(REFUSED) {
        PeerTransportError::GoAway
    } else if code == number(BUSY) {
        PeerTransportError::Capacity
    } else {
        PeerTransportError::H3(format!("the peer gave the call up ({code})"))
    }
}

fn write_error(error: quinn::WriteError) -> PeerTransportError {
    match error {
        quinn::WriteError::Stopped(code) => why(code),
        error => PeerTransportError::Quic(error.to_string()),
    }
}

fn read_error(error: quinn::ReadError) -> PeerTransportError {
    match error {
        quinn::ReadError::Reset(code) => why(code),
        error => PeerTransportError::Quic(error.to_string()),
    }
}

fn exact_error(error: quinn::ReadExactError) -> PeerTransportError {
    match error {
        quinn::ReadExactError::ReadError(error) => read_error(error),
        quinn::ReadExactError::FinishedEarly(_) => {
            PeerTransportError::H3("a call without a head".to_owned())
        }
    }
}

fn framed(head: Result<Bytes, head::BadHead>) -> Result<Bytes, PeerTransportError> {
    let too_large = || PeerTransportError::H3("the head is too large".to_owned());
    let head = head.map_err(|_| too_large())?;
    let mut out = BytesMut::with_capacity(2 + head.len());
    out.put_u16(u16::try_from(head.len()).map_err(|_| too_large())?);
    out.put_slice(&head);
    Ok(out.freeze())
}

async fn read_head(stream: &mut quinn::RecvStream) -> Result<Vec<u8>, PeerTransportError> {
    let mut length = [0; 2];
    stream.read_exact(&mut length).await.map_err(exact_error)?;
    let length = usize::from(u16::from_be_bytes(length));
    if length > head::MAX_HEAD {
        return Err(PeerTransportError::H3(
            "a head that is too large".to_owned(),
        ));
    }
    let mut head = vec![0; length];
    stream.read_exact(&mut head).await.map_err(exact_error)?;
    Ok(head)
}

fn unreadable(_: head::BadHead) -> PeerTransportError {
    PeerTransportError::H3("a head that cannot be read".to_owned())
}

/// The half that sends. The head waits for the first bytes of the body, so
/// both leave in one packet.
pub(super) struct Tx {
    stream: quinn::SendStream,
    head: Option<Bytes>,
    ended: bool,
}

impl Tx {
    async fn flush(&mut self) -> Result<(), PeerTransportError> {
        if let Some(head) = self.head.take() {
            self.stream.write_chunk(head).await.map_err(write_error)?;
        }
        Ok(())
    }

    pub(super) async fn answer(&mut self, answer: &Response<()>) -> Result<(), PeerTransportError> {
        self.head = Some(framed(head::encode_answer(answer))?);
        self.flush().await
    }

    pub(super) async fn send(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        match self.head.take() {
            Some(head) => self
                .stream
                .write_all_chunks(&mut [head, chunk])
                .await
                .map_err(write_error),
            None => self.stream.write_chunk(chunk).await.map_err(write_error),
        }
    }

    pub(super) async fn finish(&mut self) -> Result<(), PeerTransportError> {
        self.flush().await?;
        self.ended = true;
        self.stream
            .finish()
            .map_err(|error| PeerTransportError::Quic(error.to_string()))
    }

    pub(super) fn reset(&mut self, code: u32) {
        if !self.ended {
            self.ended = true;
            let _ = self.stream.reset(number(code));
        }
    }
}

impl Drop for Tx {
    // Quinn ends a stream that is dropped as if the body were whole.
    fn drop(&mut self) {
        self.reset(CANCELLED);
    }
}

/// The half that receives.
pub(super) struct Rx {
    stream: quinn::RecvStream,
    largest: usize,
}

impl Rx {
    pub(super) async fn answer(&mut self) -> Result<Response<()>, PeerTransportError> {
        let head = read_head(&mut self.stream).await?;
        head::decode_answer(&head).map_err(unreadable)
    }

    pub(super) async fn receive(&mut self) -> Result<Option<Bytes>, PeerTransportError> {
        // A packet holds little of a large body. Take all that is there at
        // once, so that whoever reads wakes once for it.
        let mut parts: [Bytes; 32] = std::array::from_fn(|_| Bytes::new());
        let most = parts.len().min(self.largest / 1500 + 1);
        let Some(count) = self
            .stream
            .read_chunks(&mut parts[..most])
            .await
            .map_err(read_error)?
        else {
            return Ok(None);
        };
        let length = parts[..count].iter().map(Bytes::len).sum();
        let mut whole = BytesMut::with_capacity(length);
        for part in &parts[..count] {
            whole.put_slice(part);
        }
        Ok(Some(whole.freeze()))
    }

    pub(super) fn stop(&mut self, code: u32) {
        let _ = self.stream.stop(number(code));
    }
}

/// Opens calls on a connection.
#[derive(Clone)]
pub(super) struct Opener {
    connection: quinn::Connection,
    largest: usize,
    leaving: Arc<AtomicBool>,
}

impl Opener {
    pub(super) fn new(connection: quinn::Connection, largest: usize) -> Self {
        Self {
            connection,
            largest,
            leaving: Arc::default(),
        }
    }

    pub(super) async fn open(&self, request: &Request<()>) -> Result<(Tx, Rx), PeerTransportError> {
        if self.is_leaving() {
            return Err(PeerTransportError::GoAway);
        }
        let head = framed(head::encode_request(request))?;
        let (send, stream) = self
            .connection
            .open_bi()
            .await
            .map_err(|error| PeerTransportError::Quic(error.to_string()))?;
        let tx = Tx {
            stream: send,
            head: Some(head),
            ended: false,
        };
        let largest = self.largest;
        Ok((tx, Rx { stream, largest }))
    }

    /// Whether the peer has said that it takes no more calls.
    pub(super) fn is_leaving(&self) -> bool {
        self.leaving.load(Ordering::Acquire)
    }

    /// Follow the connection until it ends. A stream towards the dialling side
    /// that carries nothing says that the peer takes no new calls, and one
    /// back says that no more will come.
    pub(super) async fn follow(self) -> Result<(), PeerTransportError> {
        while self.connection.accept_uni().await.is_ok() {
            if !self.leaving.swap(true, Ordering::AcqRel)
                && let Ok(mut stream) = self.connection.open_uni().await
            {
                let _ = stream.finish();
            }
        }
        Ok(())
    }
}

/// The accepting side.
pub(super) struct Accepting {
    connection: quinn::Connection,
    leaving: bool,
}

impl Accepting {
    pub(super) const fn new(connection: quinn::Connection) -> Self {
        Self {
            connection,
            leaving: false,
        }
    }

    /// The next stream, `None` once no more come.
    pub(super) async fn accept(
        &mut self,
    ) -> Option<Result<(quinn::SendStream, quinn::RecvStream), PeerTransportError>> {
        let accepted = tokio::select! {
            accepted = self.connection.accept_bi() => accepted,
            _ = self.connection.accept_uni(), if self.leaving => return None,
        };
        match accepted {
            Ok(streams) => Some(Ok(streams)),
            Err(
                quinn::ConnectionError::ApplicationClosed(_)
                | quinn::ConnectionError::LocallyClosed,
            ) => None,
            Err(error) => Some(Err(PeerTransportError::Quic(error.to_string()))),
        }
    }

    pub(super) fn leave(&mut self) {
        self.leaving = true;
        let connection = self.connection.clone();
        tokio::spawn(async move {
            if let Ok(mut stream) = connection.open_uni().await {
                let _ = stream.finish();
            }
        });
    }

    pub(super) fn close(&self) {
        self.connection.close(quinn::VarInt::from_u32(0), b"");
    }
}

/// Read what a call that the peer opened asks for.
pub(super) async fn accept(
    send: quinn::SendStream,
    mut stream: quinn::RecvStream,
    largest: usize,
) -> Result<(Request<()>, Tx, Rx), PeerTransportError> {
    let tx = Tx {
        stream: send,
        head: None,
        ended: false,
    };
    let head = read_head(&mut stream).await?;
    let request = head::decode_request(&head).map_err(unreadable)?;
    Ok((request, tx, Rx { stream, largest }))
}

pub(super) fn refuse(mut send: quinn::SendStream, mut receive: quinn::RecvStream, code: u32) {
    let _ = receive.stop(number(code));
    let _ = send.reset(number(code));
}

/// Whether TLS agreed on bare calls.
pub(super) fn is_calls(connection: &quinn::Connection) -> bool {
    connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .is_some_and(|data| data.protocol.as_deref() == Some(ALPN))
}
