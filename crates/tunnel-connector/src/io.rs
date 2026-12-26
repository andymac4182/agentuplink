//! A pair of streaming HTTP bodies as one async byte stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The body one direction is read from.
pub type ReadBody = UnsyncBoxBody<Bytes, BoxError>;

/// Chunks a writer may have queued before it waits.  Flow control belongs to
/// the tunnel; this only decouples the two tasks.
const WRITE_QUEUE: usize = 4;
/// How long a cancelled exchange may take to let go of its body.
const CANCELLED_WITHIN: Duration = Duration::from_secs(5);
/// The largest chunk one write queues.
const MAX_CHUNK: usize = 32 * 1024;

/// A request or response body fed by a [`TunnelIo`]'s writes.  It ends when
/// the writer shuts down or is dropped.
#[derive(Debug)]
pub struct WriteBody(mpsc::Receiver<Bytes>);

/// A body and the sender that feeds it.
#[must_use]
pub fn write_channel() -> (mpsc::Sender<Bytes>, WriteBody) {
    let (sender, receiver) = mpsc::channel(WRITE_QUEUE);
    (sender, WriteBody(receiver))
}

impl Body for WriteBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.0
            .poll_recv(cx)
            .map(|chunk| chunk.map(|bytes| Ok(Frame::data(bytes))))
    }
}

/// One byte stream through the tunnel.
pub struct TunnelIo {
    read: ReadBody,
    pending: Bytes,
    ended: bool,
    write: PollSender<Bytes>,
}

impl std::fmt::Debug for TunnelIo {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TunnelIo")
            .field("pending", &self.pending.len())
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

impl TunnelIo {
    #[must_use]
    pub fn new<B>(read: B, write: mpsc::Sender<Bytes>) -> Self
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        Self {
            read: read.map_err(Into::into).boxed_unsync(),
            pending: Bytes::new(),
            ended: false,
            write: PollSender::new(write),
        }
    }
}

impl TunnelIo {
    /// End the stream so that the other side can tell it from one that is
    /// done.  Merely dropping it may end what was written in good order.
    pub fn abort(self) {
        let Self { read, write, .. } = self;
        // This cancels the exchange, and what was written goes with it.
        drop(read);
        if let Some(sender) = write.get_ref().cloned() {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(CANCELLED_WITHIN, sender.closed()).await;
                drop(write);
            });
        }
    }
}

fn broken() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the tunnel stream is closed")
}

impl AsyncRead for TunnelIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.pending.is_empty() {
            if self.ended {
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.read).poll_frame(cx)) {
                None => self.ended = true,
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        self.pending = data;
                    }
                }
                Some(Err(error)) => {
                    self.ended = true;
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, error)));
                }
            }
        }
        let take = self.pending.len().min(buf.remaining());
        buf.put_slice(&self.pending[..take]);
        if take == self.pending.len() {
            // A drained cursor still owns its frame, possibly until the next read.
            self.pending.clear();
        } else {
            self.pending.advance(take);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TunnelIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.write.poll_reserve(cx)).map_err(|_| broken())?;
        let take = buf.len().min(MAX_CHUNK);
        self.write
            .send_item(Bytes::copy_from_slice(&buf[..take]))
            .map_err(|_| broken())?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Each queued chunk is taken by the tunnel's own pump at once.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.close();
        Poll::Ready(Ok(()))
    }
}

/// A body that streams everything `reader` yields until its end.
pub fn reader_body<R>(reader: R) -> ReadBody
where
    R: AsyncRead + Send + Unpin + 'static,
{
    ReaderBody {
        reader,
        buffer: BytesMut::new(),
        ended: false,
    }
    .boxed_unsync()
}

struct ReaderBody<R> {
    reader: R,
    buffer: BytesMut,
    ended: bool,
}

impl<R: AsyncRead + Unpin> Body for ReaderBody<R> {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        let this = &mut *self;
        this.buffer.reserve(MAX_CHUNK);
        match ready!(tokio_util::io::poll_read_buf(
            Pin::new(&mut this.reader),
            cx,
            &mut this.buffer
        )) {
            Ok(0) => {
                this.ended = true;
                Poll::Ready(None)
            }
            Ok(_) => Poll::Ready(Some(Ok(Frame::data(this.buffer.split().freeze())))),
            Err(error) => {
                this.ended = true;
                Poll::Ready(Some(Err(error.into())))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn pair() -> (TunnelIo, TunnelIo) {
        let (left_tx, left_body) = write_channel();
        let (right_tx, right_body) = write_channel();
        (
            TunnelIo::new(right_body, left_tx),
            TunnelIo::new(left_body, right_tx),
        )
    }

    #[tokio::test]
    async fn a_drained_frame_is_released_before_the_next_read() {
        let (sender, body) = write_channel();
        let frame = Bytes::copy_from_slice(b"abcd");
        sender.try_send(frame.clone()).unwrap();
        let mut io = TunnelIo::new(body, sender);
        let mut bytes = [0; 2];
        io.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ab");
        assert!(!frame.is_unique());
        io.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"cd");
        assert!(frame.is_unique());
    }

    #[tokio::test]
    async fn bytes_cross_both_ways_and_each_half_ends_alone() {
        let (mut left, mut right) = pair();
        let sent: Vec<u8> = (0..200_000_u32).map(|n| (n % 251) as u8).collect();
        let expected = sent.clone();
        let writer = tokio::spawn(async move {
            left.write_all(&sent).await.expect("write");
            left.shutdown().await.expect("shutdown");
            let mut answer = String::new();
            left.read_to_string(&mut answer).await.expect("answer");
            answer
        });
        let mut got = Vec::new();
        right.read_to_end(&mut got).await.expect("read");
        assert_eq!(got, expected);
        // The other direction still works after this one ended.
        right.write_all(b"still here").await.expect("reply");
        right.shutdown().await.expect("shutdown");
        assert_eq!(writer.await.expect("join"), "still here");
    }

    #[tokio::test]
    async fn a_write_after_the_reader_left_is_an_error() {
        let (mut left, right) = pair();
        drop(right);
        let error = left.write_all(&[1; 10]).await.expect_err("closed");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn a_reader_body_yields_all_bytes() {
        let body = reader_body(io::Cursor::new(vec![7_u8; 100_000]));
        let collected = body.collect().await.expect("body").to_bytes();
        assert_eq!(collected.len(), 100_000);
    }
}
