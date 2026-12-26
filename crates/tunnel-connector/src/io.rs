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

/// What an opening resolves to: the body to read from, or why there is none.
type Opening = Pin<Box<dyn Future<Output = Result<ReadBody, BoxError>> + Send>>;

/// The side of a [`TunnelIo`] that is read.
///
/// | state     | event                    | next                         |
/// |-----------|--------------------------|------------------------------|
/// | `Opening` | the other side took it   | `Open`                       |
/// | `Opening` | it did not               | `Refused`, reported once     |
enum ReadSide {
    Opening(Opening),
    Open(ReadBody),
    Refused,
}

impl ReadSide {
    /// Drive the opening.  Ready once it has ended; an error is reported to
    /// whoever sees it first.
    fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self::Opening(opening) = self else {
            return Poll::Ready(Ok(()));
        };
        match ready!(opening.as_mut().poll(cx)) {
            Ok(body) => {
                *self = Self::Open(body);
                Poll::Ready(Ok(()))
            }
            Err(error) => {
                *self = Self::Refused;
                Poll::Ready(Err(io::Error::other(error)))
            }
        }
    }
}

/// One byte stream through the tunnel.
pub struct TunnelIo {
    read: ReadSide,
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
            read: ReadSide::Open(read.map_err(Into::into).boxed_unsync()),
            pending: Bytes::new(),
            ended: false,
            write: PollSender::new(write),
        }
    }

    /// A stream that can be written before the other side has answered.  What
    /// is written goes along with the request that opens it; `opening` is that
    /// request's answer.
    ///
    /// Reading and writing drive `opening`, and if it fails its error comes
    /// from the first of them that sees it, inside an [`io::Error`] of kind
    /// `Other`.
    #[must_use]
    pub fn opening<F, B>(opening: F, write: mpsc::Sender<Bytes>) -> Self
    where
        F: Future<Output = Result<B, BoxError>> + Send + 'static,
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let opening = async move {
            let body = opening.await?;
            Ok(body.map_err(Into::into).boxed_unsync())
        };
        Self {
            read: ReadSide::Opening(Box::pin(opening)),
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
            ready!(self.read.poll_open(cx))?;
            let ReadSide::Open(read) = &mut self.read else {
                return Poll::Ready(Err(broken()));
            };
            match ready!(Pin::new(read).poll_frame(cx)) {
                None => self.ended = true,
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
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
        self.pending.advance(take);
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
        // Until the other side has answered, nothing else may be reading.
        let opened = self.read.poll_open(cx)?;
        match ready!(self.write.poll_reserve(cx)) {
            Ok(()) => {}
            // Its body was let go of: the answer that says why is on its way.
            Err(_) if opened.is_pending() => return Poll::Pending,
            Err(_) => return Poll::Ready(Err(broken())),
        }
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
    async fn a_stream_is_written_before_it_is_open() {
        let (sender, body) = write_channel();
        let (answer, answered) = tokio::sync::oneshot::channel();
        let mut stream = TunnelIo::opening(
            async move { answered.await.map_err(BoxError::from) },
            sender,
        );
        stream.write_all(b"question").await.expect("written ahead");
        let mut body = TunnelIo::new(body, mpsc::channel(1).0);
        let mut got = [0; 8];
        body.read_exact(&mut got).await.expect("it goes along");
        assert_eq!(&got, b"question");
        let (reply, reply_body) = write_channel();
        answer.send(reply_body).expect("waiting");
        reply
            .send(Bytes::from_static(b"answer"))
            .await
            .expect("sent");
        drop(reply);
        let mut got = String::new();
        stream.read_to_string(&mut got).await.expect("answer");
        assert_eq!(got, "answer");
    }

    #[tokio::test]
    async fn why_a_stream_did_not_open_is_told_once() {
        for reads_first in [true, false] {
            let (sender, body) = write_channel();
            let opening = async move {
                // As a refusal does: the body goes first, then its reason.
                drop(body);
                tokio::task::yield_now().await;
                Err::<WriteBody, BoxError>("the reason".into())
            };
            let mut stream = TunnelIo::opening(opening, sender);
            let error = if reads_first {
                stream.read_u8().await.expect_err("refused")
            } else {
                stream.write_all(&[1; 200_000]).await.expect_err("refused")
            };
            assert_eq!(error.to_string(), "the reason");
            let error = stream.read_u8().await.expect_err("still refused");
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        }
    }

    #[tokio::test]
    async fn a_reader_body_yields_all_bytes() {
        let body = reader_body(io::Cursor::new(vec![7_u8; 100_000]));
        let collected = body.collect().await.expect("body").to_bytes();
        assert_eq!(collected.len(), 100_000);
    }
}
