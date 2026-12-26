//! The binary messages of a WebSocket as a byte stream.

use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{BufMut, BytesMut};
use futures_util::{Sink, StreamExt, TryStreamExt, stream::SplitSink};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{self, Message, protocol::WebSocketConfig},
};
use tokio_util::io::StreamReader;

/// A TLS record is at most 16 KiB and a little.  An app may put a few in one
/// message.
const MAX_MESSAGE: usize = 256 * 1024;
/// The most that goes into one message here.
const MAX_WRITE: usize = 64 * 1024;
/// The library clears as much before each read, and keeps it while idle.
const READ: usize = 32 * 1024;

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// The limits both ends run with.
#[must_use]
pub fn limits() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE))
        .read_buffer_size(READ)
        // Each write is a whole message already.
        .write_buffer_size(0)
}

/// Anything but binary messages is left out.
pub fn stream<S: Io + 'static>(socket: WebSocketStream<S>) -> impl Io + 'static {
    let (sink, stream) = socket.split();
    let reader = StreamReader::new(stream.map_err(io::Error::other).try_filter_map(
        async |message| {
            Ok(match message {
                Message::Binary(bytes) => Some(bytes),
                _ => None,
            })
        },
    ));
    tokio::io::join(Box::pin(reader), Writer(sink))
}

/// Each write is one message, however many pieces it has: TLS writes a record
/// for the head of a large frame and one for the rest.
struct Writer<S>(SplitSink<WebSocketStream<S>, Message>);

impl<S: Io> Writer<S> {
    fn sink(&mut self) -> Pin<&mut SplitSink<WebSocketStream<S>, Message>> {
        Pin::new(&mut self.0)
    }
}

fn done<T>(result: Result<T, tungstenite::Error>) -> io::Result<T> {
    result.map_err(io::Error::other)
}

impl<S: Io> AsyncWrite for Writer<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        some: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(some)])
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pieces: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let all: usize = pieces.iter().map(|piece| piece.len()).sum();
        if all == 0 {
            return Poll::Ready(Ok(0));
        }
        done(ready!(self.sink().poll_ready(cx)))?;
        let mut message = BytesMut::with_capacity(all.min(MAX_WRITE));
        for piece in pieces {
            let room = MAX_WRITE - message.len();
            message.put_slice(&piece[..piece.len().min(room)]);
        }
        let written = message.len();
        done(self.sink().start_send(Message::Binary(message.freeze())))?;
        Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sink().poll_flush(cx).map(done)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sink().poll_close(cx).map(done)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_tungstenite::tungstenite::protocol::Role;

    use super::*;

    #[tokio::test]
    async fn a_write_of_many_pieces_is_one_message() {
        let (near, far) = duplex(1 << 20);
        let near = WebSocketStream::from_raw_socket(near, Role::Client, Some(limits())).await;
        let mut far = WebSocketStream::from_raw_socket(far, Role::Server, Some(limits())).await;
        let mut near = stream(near);
        let pieces = [&b"a head "[..], b"", b"and the rest"].map(IoSlice::new);
        assert_eq!(near.write_vectored(&pieces).await.unwrap(), 19);
        near.flush().await.unwrap();
        let message = far.next().await.unwrap().unwrap();
        assert_eq!(message, Message::binary(&b"a head and the rest"[..]));
        // More than one message takes is several, and nothing gets lost.
        let long: Vec<u8> = (0..300_000_u32).map(|n| (n % 251) as u8).collect();
        let written = long.clone();
        let writing = tokio::spawn(async move {
            near.write_all(&written).await.unwrap();
            near.shutdown().await.unwrap();
            near
        });
        let mut read = Vec::new();
        stream(far).read_to_end(&mut read).await.unwrap();
        assert!(read == long);
        writing.await.unwrap();
    }
}
