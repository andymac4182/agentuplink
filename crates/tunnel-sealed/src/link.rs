//! The binary messages of a WebSocket as a byte stream.

use std::io;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt, TryStreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::WebSocketConfig},
};
use tokio_util::io::{CopyToBytes, SinkWriter, StreamReader};

/// A TLS record is at most 16 KiB and a little.  An app may put a few in one
/// message.
const MAX_MESSAGE: usize = 256 * 1024;

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// The limits both ends run with.
#[must_use]
pub fn limits() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE))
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
    let writer = SinkWriter::new(CopyToBytes::new(
        sink.sink_map_err(io::Error::other)
            .with(async |bytes: Bytes| Ok::<_, io::Error>(Message::Binary(bytes))),
    ));
    tokio::io::join(Box::pin(reader), Box::pin(writer))
}
