//! A pair of streaming HTTP bodies as one async byte stream.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use futures_util::task::AtomicWaker;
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

/// The tasks that wait for an opening.  The two halves of a split
/// [`TunnelIo`] can be two tasks, and a future wakes only the last one that
/// polled it, so the opening wakes both through this.
#[derive(Default)]
struct Waiters {
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl Wake for Waiters {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.reader.wake();
        self.writer.wake();
    }
}

/// Which half of the stream polls.
#[derive(Clone, Copy)]
enum Half {
    Reader,
    Writer,
}

/// The side of a [`TunnelIo`] that is read.
///
/// | state     | event                    | next                          |
/// |-----------|--------------------------|-------------------------------|
/// | `Opening` | the other side took it   | `Open`                        |
/// | `Opening` | it did not               | `Refused`, the reason is told |
/// | `Refused` | any read or write        | `Refused`, `BrokenPipe`       |
enum ReadSide {
    Opening(Opening, Arc<Waiters>),
    Open(ReadBody),
    Refused,
}

impl ReadSide {
    /// Drive the opening.  Ready once it has ended.  Why it failed is told to
    /// whoever sees it first, and everyone after that gets `BrokenPipe`.
    fn poll_open(&mut self, half: Half, cx: &mut Context<'_>) -> Poll<io::Result<&mut ReadBody>> {
        if let Self::Opening(opening, waiters) = self {
            match half {
                Half::Reader => waiters.reader.register(cx.waker()),
                Half::Writer => waiters.writer.register(cx.waker()),
            }
            let both = Waker::from(Arc::clone(waiters));
            let opened = ready!(opening.as_mut().poll(&mut Context::from_waker(&both)));
            // Whoever polled now goes on.  The other half may still sleep.
            both.wake();
            match opened {
                Ok(body) => *self = Self::Open(body),
                Err(error) => {
                    *self = Self::Refused;
                    return Poll::Ready(Err(io::Error::other(error)));
                }
            }
        }
        Poll::Ready(match self {
            Self::Open(body) => Ok(body),
            Self::Opening(..) | Self::Refused => Err(broken()),
        })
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
            read: ReadSide::Opening(Box::pin(opening), Arc::default()),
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
            let read = ready!(self.read.poll_open(Half::Reader, cx))?;
            match ready!(Pin::new(read).poll_frame(cx)) {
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
        // Until the other side has answered, nothing else may be reading.
        let opened = self.read.poll_open(Half::Writer, cx)?.is_ready();
        match ready!(self.write.poll_reserve(cx)) {
            Ok(()) => {}
            // Its body was let go of: the answer that says why is on its way.
            Err(_) if !opened => return Poll::Pending,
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
        ended: false,
    }
    .boxed_unsync()
}

const SHORT_CHUNK: usize = MAX_CHUNK / 8;
// A pending read owns no bytes. Cache one read buffer and one short-frame
// buffer per polling thread. Take the read buffer out before calling the
// reader so nested polls have independent storage.
thread_local! {
    static SHORT_SCRATCH: std::cell::Cell<Option<BytesMut>> = const { std::cell::Cell::new(None) };
    static READ_SCRATCH: std::cell::Cell<Option<BytesMut>> = const { std::cell::Cell::new(None) };
}

struct ReaderBody<R> {
    reader: R,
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
        let mut buffer = READ_SCRATCH
            .take()
            .unwrap_or_else(|| BytesMut::with_capacity(MAX_CHUNK));
        let result = tokio_util::io::poll_read_buf(Pin::new(&mut self.reader), cx, &mut buffer);
        if let Poll::Ready(Ok(1..)) = result {
            // A slow consumer may keep a short frame alive indefinitely.
            // Split off disjoint pieces of a smaller allocation. try_reclaim
            // can reuse the consumed prefix only after all its frames drop.
            let data = if buffer.len() <= SHORT_CHUNK {
                let mut short = SHORT_SCRATCH.take().unwrap_or_default();
                if !short.try_reclaim(buffer.len()) {
                    short = BytesMut::with_capacity(SHORT_CHUNK);
                }
                short.extend_from_slice(&buffer);
                let data = short.split().freeze();
                SHORT_SCRATCH.set(Some(short));
                buffer.clear();
                READ_SCRATCH.set(Some(buffer));
                data
            } else {
                buffer.freeze()
            };
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        debug_assert!(buffer.is_empty());
        READ_SCRATCH.set(Some(buffer));
        let end = ready!(result);
        self.ended = true;
        Poll::Ready(end.err().map(|error| Err(error.into())))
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

    /// The two halves of a split stream are two tasks here.  The writer polls
    /// the opening last, writes a little and ends, so only the opening itself
    /// can wake the reader.
    #[tokio::test]
    async fn a_split_reader_wakes_when_the_stream_opens() {
        for opens in [true, false] {
            let (sender, body) = write_channel();
            let (answer, answered) = tokio::sync::oneshot::channel();
            let opening = async move {
                answered
                    .await
                    .map_err(BoxError::from)
                    .and_then(|answer| answer)
            };
            let stream = TunnelIo::opening(opening, sender);
            let (mut read, mut write) = tokio::io::split(stream);
            let reader = tokio::spawn(async move {
                let mut got = String::new();
                read.read_to_string(&mut got).await.map(|_| got)
            });
            tokio::task::yield_now().await;
            let writer = tokio::spawn(async move { write.write_all(b"small").await });
            writer.await.expect("join").expect("written ahead");
            tokio::task::yield_now().await;
            assert!(!reader.is_finished());

            let (reply, reply_body) = write_channel();
            let refusal: BoxError = "the reason".into();
            let ends = if opens { Ok(reply_body) } else { Err(refusal) };
            assert!(answer.send(ends).is_ok(), "waiting");
            let _ = reply.send(Bytes::from_static(b"answer")).await;
            drop(reply);
            let got = tokio::time::timeout(Duration::from_secs(5), reader)
                .await
                .expect("the reader wakes")
                .expect("join");
            match got {
                Ok(got) => assert_eq!((opens, got.as_str()), (true, "answer")),
                Err(error) => {
                    assert_eq!((opens, error.to_string().as_str()), (false, "the reason"))
                }
            }
            drop(body);
        }
    }

    /// With its queue full the writer waits too, and both halves are asleep
    /// when the answer comes.
    #[tokio::test]
    async fn both_halves_wake_when_the_queue_is_full() {
        for opens in [true, false] {
            let (sender, body) = write_channel();
            let (answer, answered) = tokio::sync::oneshot::channel();
            let opening = async move {
                answered
                    .await
                    .map_err(BoxError::from)
                    .and_then(|answer| answer)
            };
            let stream = TunnelIo::opening(opening, sender);
            let (mut read, mut write) = tokio::io::split(stream);
            let reader = tokio::spawn(async move {
                let mut got = String::new();
                read.read_to_string(&mut got).await.map(|_| got)
            });
            tokio::task::yield_now().await;
            let writer = tokio::spawn(async move {
                for _ in 0..=WRITE_QUEUE {
                    write.write_all(b"ahead").await?;
                }
                Ok::<_, io::Error>(())
            });
            while body.0.len() < WRITE_QUEUE {
                tokio::task::yield_now().await;
            }
            tokio::task::yield_now().await;
            assert!(!reader.is_finished() && !writer.is_finished());

            let (reply, reply_body) = write_channel();
            let refusal: BoxError = "the reason".into();
            let ends = if opens { Ok(reply_body) } else { Err(refusal) };
            assert!(answer.send(ends).is_ok(), "waiting");
            let _ = reply.send(Bytes::from_static(b"answer")).await;
            drop(reply);
            let within = Duration::from_secs(5);
            let got = tokio::time::timeout(within, reader).await;
            let got = got.expect("the reader wakes").expect("join");
            if opens {
                assert_eq!(got.expect("the answer"), "answer");
                // The answer makes no room.  Only taking what was written does.
                assert!(!writer.is_finished());
                let taken = body.collect().await.expect("body").to_bytes();
                assert_eq!(taken.len(), (WRITE_QUEUE + 1) * b"ahead".len());
                writer.await.expect("join").expect("written");
            } else {
                let wrote = tokio::time::timeout(within, writer).await;
                let wrote = wrote.expect("the writer wakes").expect("join");
                // One is told why, and the other that the stream is gone.
                let mut told = [got.expect_err("refused"), wrote.expect_err("refused")]
                    .map(|error| error.to_string());
                told.sort();
                assert_eq!(told, ["the reason", "the tunnel stream is closed"]);
                drop(body);
            }
        }
    }

    /// The body of a refused stream may still be held, with room in it.
    #[tokio::test]
    async fn a_write_after_a_refusal_fails_at_once() {
        let (sender, _held) = write_channel();
        let opening = async { Err::<WriteBody, BoxError>("the reason".into()) };
        let mut stream = TunnelIo::opening(opening, sender);
        let error = stream.write_all(b"one").await.expect_err("refused");
        assert_eq!(error.to_string(), "the reason");
        for _ in 0..=WRITE_QUEUE {
            let write = tokio::time::timeout(Duration::from_secs(5), stream.write_all(b"two"));
            let error = write.await.expect("at once").expect_err("still refused");
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        }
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
    async fn idle_readers_share_only_the_empty_buffer() {
        use futures_util::FutureExt as _;

        let (mut first, a) = tokio::io::duplex(16);
        let (mut second, b) = tokio::io::duplex(16);
        let (mut left, mut right) = (reader_body(a), reader_body(b));
        assert!(left.frame().now_or_never().is_none());
        let empty = READ_SCRATCH.take().unwrap();
        let address = empty.as_ptr();
        READ_SCRATCH.set(Some(empty));
        assert!(right.frame().now_or_never().is_none());
        let reused = READ_SCRATCH.take().unwrap();
        assert_eq!(address, reused.as_ptr());
        READ_SCRATCH.set(Some(reused));

        second.write_all(b"two").await.unwrap();
        let two = right.frame().await.unwrap().unwrap().into_data().unwrap();
        let scratch = READ_SCRATCH.take().unwrap();
        assert!(scratch.is_empty());
        assert_eq!(address, scratch.as_ptr());
        READ_SCRATCH.set(Some(scratch));
        first.write_all(b"one").await.unwrap();
        let one = left.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(one, &b"one"[..]);
        assert_eq!(two, &b"two"[..]);
    }

    #[tokio::test]
    async fn retained_frames_own_their_data_across_the_copy_boundary() {
        let mut held = Vec::new();
        for size in [MAX_CHUNK / 8, MAX_CHUNK / 8 + 1, MAX_CHUNK, 1] {
            let mut body = reader_body(io::Cursor::new(vec![size as u8; size]));
            let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
            let scratch = READ_SCRATCH.take();
            assert_eq!(scratch.is_some(), size <= MAX_CHUNK / 8);
            READ_SCRATCH.set(scratch);
            assert!(body.frame().await.is_none());
            held.push((size, data));
        }
        for (size, data) in held {
            assert_eq!(data.len(), size);
            assert!(data.iter().all(|&byte| byte == size as u8));
        }
    }

    #[tokio::test]
    async fn short_frames_survive_refills_and_reader_drop() {
        let mut held = Vec::new();
        for index in 1..=17u8 {
            let mut body = reader_body(io::Cursor::new(vec![index; 1024]));
            held.push(body.frame().await.unwrap().unwrap().into_data().unwrap());
        }
        for (i, frame) in held.iter().enumerate() {
            assert_eq!(frame.as_ref(), &[i as u8 + 1; 1024]);
        }
    }

    #[tokio::test]
    async fn a_reader_body_yields_all_bytes() {
        let body = reader_body(io::Cursor::new(vec![7_u8; 100_000]));
        let collected = body.collect().await.expect("body").to_bytes();
        assert_eq!(collected.len(), 100_000);
    }
}
