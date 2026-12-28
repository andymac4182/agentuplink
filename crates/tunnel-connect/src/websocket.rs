//! A connection, or datagrams, in the binary messages of a WebSocket.

use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use axum::{
    Error,
    extract::{
        WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
};
use bytes::Bytes as Buffer;
use futures_util::{SinkExt, StreamExt, task::AtomicWaker};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot},
    time::{Instant, MissedTickBehavior},
};
use tokio_util::sync::PollSender;
use tunnel_connector::{Capsules, MAX_DATAGRAM, Piece, datagram};

/// CloudFront ends a WebSocket on which the relay sends nothing for ten
/// minutes, and home routers forget a connection sooner.
const PING: Duration = Duration::from_secs(20);
/// A client that answers none of three pings has gone.
const SILENCE: Duration = Duration::from_secs(80);
/// Unless there is something for it to read first: it may be slow, and the
/// tunnel waits as long for either end.
const STALL: Duration = Duration::from_secs(10 * 60);
/// For the last messages, and for the client to close as well.
const LINGER: Duration = Duration::from_secs(10);
const MAX_MESSAGE: usize = 1024 * 1024;
const MAX_WRITE: usize = 32 * 1024;
/// Messages between the socket and the connection.
const INBOUND: usize = 2;
const OUTBOUND: usize = 8;

pub(crate) fn limits(upgrade: WebSocketUpgrade) -> WebSocketUpgrade {
    upgrade
        .read_buffer_size(16 * 1024)
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .write_buffer_size(0)
        .max_write_buffer_size(4 * MAX_MESSAGE)
}

fn broken(error: Error) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, error)
}

/// The pump completes a reply only after the sink has flushed it. One
/// writer can be waiting for room or for its final reply, never both.
#[derive(Default)]
struct Delivery {
    completed: AtomicU64,
    waiter: AtomicWaker,
    abandoned: AtomicBool,
    // A peer that closed with no reply pending no longer needs a pump.
    peer_closed: AtomicBool,
}

impl Delivery {
    fn complete(&self, count: u64) {
        self.completed.store(count, Ordering::Release);
        self.waiter.wake();
    }
}

/// The two ends of the task that has the socket.  It pings whether or not
/// anybody reads or writes here.
struct Socket {
    inbound: mpsc::Receiver<io::Result<Buffer>>,
    outbound: PollSender<Buffer>,
    _lifetime: oneshot::Sender<()>,
    // At most OUTBOUND + 1 binary messages can be outstanding, even
    // across counter wrap. Only the pump writes the completed count.
    queued: u64,
    sent: Arc<Delivery>,
}

impl Socket {
    fn new(socket: WebSocket) -> Self {
        let (to_connection, inbound) = mpsc::channel(INBOUND);
        let (outbound, from_connection) = mpsc::channel(OUTBOUND);
        // Watching inbound.closed() with a cloned sender would hide EOF
        // from the reader until the writing half also finished.
        let (lifetime, left) = oneshot::channel();
        let (sink, stream) = socket.split();
        let connection = Self::from_channels(inbound, outbound, lifetime);
        tokio::spawn(pump(
            sink,
            stream,
            to_connection,
            from_connection,
            left,
            connection.sent.clone(),
        ));
        connection
    }

    fn from_channels(
        inbound: mpsc::Receiver<io::Result<Buffer>>,
        outbound: mpsc::Sender<Buffer>,
        lifetime: oneshot::Sender<()>,
    ) -> Self {
        Self {
            inbound,
            outbound: PollSender::new(outbound),
            _lifetime: lifetime,
            queued: 0,
            sent: Arc::default(),
        }
    }

    /// The next binary message, or `None` at the end.
    fn poll_message(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Buffer>>> {
        self.inbound.poll_recv(cx).map(Option::transpose)
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The pump drops its only inbound sender as soon as it sees Close.
        // Its writer can still be waiting on the queue at that point.
        if self.inbound.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let room = self.outbound.poll_reserve(cx);
        if room.is_pending() {
            // A stalled sink may never free a slot after a peer Close.
            self.sent.waiter.register(cx.waker());
            if self.inbound.is_closed() {
                self.sent.waiter.take();
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
        }
        room.map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, message: Buffer) -> Poll<io::Result<()>> {
        ready!(self.poll_ready(cx))?;
        self.outbound
            .send_item(message)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.queued = self.queued.wrapping_add(1);
        Poll::Ready(Ok(()))
    }

    fn outstanding(&self) -> bool {
        self.sent.completed.load(Ordering::Acquire) != self.queued
    }

    /// What was sent is on its way; this says whether there is still one.
    fn flushed(&self) -> io::Result<()> {
        // A peer Close can finish the reader while the writer still
        // owns a reply or has more in the queue. Neither can be assumed
        // to have reached the sink just because its receiver is alive.
        let lost_writer = self.outbound.get_ref().is_some_and(mpsc::Sender::is_closed)
            && !self.sent.peer_closed.load(Ordering::Acquire);
        if lost_writer || (self.inbound.is_closed() && self.outstanding()) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    /// Ordinary flushes allow pipelining. Before carry starts its final
    /// linger, wait under its existing stall deadline for all replies.
    fn poll_drained(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Register before checking both completion and closure.
        self.sent.waiter.register(cx.waker());
        let status = self.flushed();
        if status.is_ok() && self.outstanding() {
            return Poll::Pending;
        }
        self.sent.waiter.take();
        Poll::Ready(status)
    }

    fn close(&mut self) {
        self.outbound.close();
        // poll_datagrams reserves before looking for the next datagram.
        // close alone keeps that unused permit and its sender alive.
        self.outbound.abort_send();
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        // Mark abandoned replies before dropping either channel or waking
        // the pump via _lifetime. A drained socket can still close normally.
        if self.outstanding() {
            self.sent.abandoned.store(true, Ordering::Release);
        }
    }
}

async fn pump(
    mut sink: impl futures_util::Sink<Message> + Unpin,
    mut stream: impl futures_util::Stream<Item = Result<Message, Error>> + Unpin,
    inbound: mpsc::Sender<io::Result<Buffer>>,
    mut outbound: mpsc::Receiver<Buffer>,
    left: oneshot::Receiver<()>,
    sent: Arc<Delivery>,
) {
    let unheard = AtomicBool::new(false);
    let reading = async {
        // Dropped with this, which is the end for whoever reads.
        let inbound = inbound;
        let mut silent = Duration::ZERO;
        loop {
            // Tungstenite can flush a pending binary frame along with
            // an automatic Pong. Check ownership on every read poll too.
            let next = std::future::poll_fn(|cx| {
                if sent.abandoned.load(Ordering::Acquire) {
                    return Poll::Ready(None);
                }
                stream.poll_next_unpin(cx)
            });
            let Ok(message) = tokio::time::timeout(SILENCE, next).await else {
                silent += SILENCE;
                if unheard.load(Ordering::Relaxed) && silent < STALL {
                    continue;
                }
                let _ = inbound.send(Err(io::ErrorKind::TimedOut.into())).await;
                return false;
            };
            silent = Duration::ZERO;
            unheard.store(false, Ordering::Relaxed);
            let item = match message {
                Some(Ok(Message::Close(_))) => return true,
                None => return false,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(Message::Binary(bytes))) => Ok(bytes),
                Some(Ok(Message::Text(_))) => Err(io::ErrorKind::InvalidData.into()),
                Some(Err(error)) => Err(broken(error)),
            };
            let last = item.is_err();
            // Once nobody reads any more, the rest is thrown away.
            let _ = inbound.send(item).await;
            if last {
                return false;
            }
        }
    };
    let reading = async {
        let peer_closed = reading.await;
        // The last inbound sender has dropped, even if the sink is stuck.
        sent.waiter.wake();
        peer_closed
    };
    let mut writing_reply = false;
    let writing = async {
        let mut completed = 0_u64;
        let mut pings = tokio::time::interval_at(Instant::now() + PING, PING);
        pings.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let message = tokio::select! {
                message = outbound.recv() => match message {
                    Some(bytes) => {
                        unheard.store(true, Ordering::Relaxed);
                        Message::Binary(bytes)
                    }
                    None => break,
                },
                _ = pings.tick() => Message::Ping(Buffer::new()),
            };
            writing_reply = matches!(message, Message::Binary(_));
            // The owner can leave while this task is already running,
            // including between the reader and writer in a single poll.
            let mut sending = std::pin::pin!(sink.send(message));
            let delivered = std::future::poll_fn(|cx| {
                if sent.abandoned.load(Ordering::Acquire) {
                    return Poll::Ready(false);
                }
                sending.as_mut().poll(cx).map(|result| result.is_ok())
            })
            .await;
            if !delivered {
                outbound.close();
                sent.waiter.wake();
                return false;
            }
            if writing_reply {
                writing_reply = false;
                completed = completed.wrapping_add(1);
                sent.complete(completed);
            }
        }
        true
    };
    let given_up = async {
        let _ = left.await;
        // Only a drained writer gets time for the closing handshake.
        if !sent.abandoned.load(Ordering::Acquire) {
            tokio::time::sleep(LINGER).await;
        }
    };
    tokio::pin!(given_up, reading);
    let drained = tokio::select! {
        biased;
        () = &mut given_up => return,
        // Read first. After peer Close the codec can report success for
        // a pending send without flushing the underlying transport.
        peer_closed = &mut reading => {
            if peer_closed
                && !writing_reply
                && outbound.is_empty()
                && !sent.abandoned.load(Ordering::Acquire)
            {
                // The codec has queued a Close response. Send it now,
                // even if the device keeps its response side open.
                sent.peer_closed.store(true, Ordering::Release);
                // The owner may have left while a heartbeat was blocked.
                // Keep its earlier deadline as well as the peer's.
                tokio::select! {
                    biased;
                    () = given_up => {}
                    _ = tokio::time::timeout(LINGER, sink.close()) => {}
                }
            }
            return;
        }
        drained = writing => drained,
    };
    // The device ended first. Preserve the reader through the handshake.
    let closing = async {
        if drained {
            let _ = sink.close().await;
        }
    };
    tokio::select! {
        biased;
        () = given_up => {}
        _ = futures_util::future::join(reading, closing) => {}
    }
}

/// The subprotocol whose bytes are connect-tcp's capsules.  They say which
/// side is done, which a WebSocket alone cannot.
pub(crate) const CAPSULES: &str = tunnel_connector::Protocol::Tcp.upgrade_token();

/// A connection.  Where messages end means nothing.
pub(crate) struct Bytes {
    socket: Socket,
    unread: Buffer,
    /// Whether something inside says that one side is done.  The WebSocket
    /// itself can only end as a whole.
    ends_inside: bool,
}

impl Bytes {
    pub fn new(socket: WebSocket) -> Self {
        let chosen = socket.protocol().map(http::HeaderValue::as_bytes);
        Self {
            ends_inside: chosen == Some(CAPSULES.as_bytes()),
            socket: Socket::new(socket),
            unread: Buffer::new(),
        }
    }

    pub fn has_capsules(&self) -> bool {
        self.ends_inside
    }
}

impl AsyncRead for Bytes {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.unread.is_empty() {
            match ready!(this.socket.poll_message(cx))? {
                Some(bytes) => this.unread = bytes,
                None => return Poll::Ready(Ok(())),
            }
        }
        let length = this.unread.len().min(buffer.remaining());
        buffer.put_slice(&this.unread.split_to(length));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Bytes {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let length = bytes.len().min(MAX_WRITE);
        let message = Buffer::copy_from_slice(&bytes[..length]);
        ready!(self.get_mut().socket.poll_send(cx, message))?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.socket.flushed())
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.socket.poll_drained(cx))?;
        if !self.ends_inside {
            self.socket.close();
        }
        Poll::Ready(Ok(()))
    }
}

/// UDP, one datagram in each message.  Towards the device it reads and writes
/// the capsules that the device takes.
pub(crate) struct Datagrams {
    socket: Socket,
    unread: Buffer,
    capsules: Capsules,
}

impl Datagrams {
    pub fn new(socket: WebSocket) -> Self {
        Self {
            socket: Socket::new(socket),
            unread: Buffer::new(),
            capsules: Capsules::default(),
        }
    }

    /// Send every datagram that has arrived whole.
    fn poll_datagrams(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Sending the last datagram can fill the queue. There is no
        // next message to reserve space for when the input is whole.
        while !self.capsules.is_whole() {
            // Room first: a piece that was taken has to be sent.
            ready!(self.socket.poll_ready(cx))?;
            match self.capsules.piece() {
                Ok(Some(Piece::Datagram(payload))) => {
                    ready!(self.socket.poll_send(cx, payload))?;
                }
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(error) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Datagrams {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.unread.is_empty() {
            match ready!(this.socket.poll_message(cx))? {
                // No network carries such a datagram either.
                Some(payload) if payload.len() > MAX_DATAGRAM => {}
                Some(payload) => this.unread = datagram(&payload),
                None => return Poll::Ready(Ok(())),
            }
        }
        let length = this.unread.len().min(buffer.remaining());
        buffer.put_slice(&this.unread.split_to(length));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Datagrams {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_datagrams(cx))?;
        ready!(this.socket.poll_ready(cx))?;
        let length = bytes.len().min(MAX_WRITE);
        this.capsules.push(&bytes[..length]);
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_datagrams(cx))?;
        Poll::Ready(this.socket.flushed())
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.socket.outbound.get_ref().is_some() {
            ready!(this.poll_datagrams(cx))?;
            // A flush can fall between pieces. Shutdown must account for
            // every accepted byte before closing the queue.
            if !this.capsules.is_whole() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            ready!(this.socket.poll_drained(cx))?;
            this.socket.close();
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use futures_util::FutureExt as _;
    use tokio::io::AsyncWriteExt;

    type Incoming = mpsc::Sender<io::Result<Buffer>>;

    fn datagram_writer(capacity: usize) -> (Datagrams, mpsc::Receiver<Buffer>, Incoming) {
        let (tx, rx) = mpsc::channel(capacity);
        let (incoming, inbound) = mpsc::channel(INBOUND);
        let socket = Socket::from_channels(inbound, tx, oneshot::channel().0);
        let stream = Datagrams {
            socket,
            unread: Buffer::new(),
            capsules: Capsules::default(),
        };
        (stream, rx, incoming)
    }

    fn finish_datagram(
        stream: &mut Datagrams,
        rx: &mut mpsc::Receiver<Buffer>,
        count: u64,
    ) -> Buffer {
        let sent = stream.socket.sent.clone();
        let mut end = std::pin::pin!(stream.shutdown());
        assert!(end.as_mut().now_or_never().is_none());
        let last = rx.try_recv().expect("room for the last message is enough");
        sent.complete(count);
        end.as_mut().now_or_never().unwrap().unwrap();
        last
    }

    #[tokio::test]
    async fn a_cancelled_datagram_write_needs_no_spare_slot_at_shutdown() {
        let (mut stream, mut rx, _incoming) = datagram_writer(1);
        let pair = [datagram(b"one"), datagram(b"two")].concat();
        stream.write_all(&pair).await.unwrap();
        // The first message fills the queue, the second is still buffered.
        assert!(
            stream
                .write(&datagram(b"cancelled"))
                .now_or_never()
                .is_none()
        );
        assert_eq!(rx.try_recv().unwrap(), &b"one"[..]);
        stream.socket.sent.complete(1);
        assert_eq!(finish_datagram(&mut stream, &mut rx, 2), &b"two"[..]);
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
    }

    #[tokio::test]
    async fn a_partial_datagram_cannot_finish_until_its_tail_arrives() {
        let frame = datagram(b"last");
        for end in 1..frame.len() {
            let (mut stream, mut rx, _incoming) = datagram_writer(2);
            stream.write_all(&frame[..end]).await.unwrap();
            stream.flush().await.unwrap();
            let error = stream.shutdown().await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
            stream.write_all(&frame[end..]).await.unwrap();
            assert_eq!(finish_datagram(&mut stream, &mut rx, 1), &b"last"[..]);
            assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
        }
    }

    #[tokio::test]
    async fn a_large_datagram_is_admitted_in_bounded_writes() {
        let (mut stream, mut rx, _incoming) = datagram_writer(2);
        let payload = vec![7; MAX_DATAGRAM];
        let frame = datagram(&payload);
        let first = stream.write(&frame).await.unwrap();
        assert_eq!(first, MAX_WRITE);
        stream.write_all(&frame[first..]).await.unwrap();
        assert_eq!(finish_datagram(&mut stream, &mut rx, 1), payload.as_slice());
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
    }

    #[tokio::test]
    async fn datagram_shutdown_notices_a_receiver_lost_after_reservation() {
        let (mut stream, rx, _incoming) = datagram_writer(1);
        stream.write_all(&datagram(b"last")).await.unwrap();
        drop(rx);
        assert_eq!(
            stream.shutdown().await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn datagram_shutdown_releases_the_unused_reservation() {
        let (mut stream, mut rx, _incoming) = datagram_writer(OUTBOUND);
        stream.write_all(&datagram(b"last")).await.unwrap();
        assert_eq!(
            finish_datagram(&mut stream, &mut rx, 1),
            Buffer::from_static(b"last")
        );
        stream.shutdown().await.unwrap();
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_delivers_queued_bytes_then_eof_with_writer_open() {
        let (tx, mut inbound) = mpsc::channel(INBOUND);
        let (_writer, rx) = mpsc::channel(OUTBOUND);
        let (lifetime, left) = oneshot::channel();
        let bytes = Buffer::from_static(b"last");
        let stream = futures_util::stream::iter([
            Ok(Message::Binary(bytes.clone())),
            Ok(Message::Close(None)),
        ]);
        let task = tokio::spawn(pump(
            futures_util::sink::drain(),
            stream,
            tx,
            rx,
            left,
            Arc::default(),
        ));
        assert_eq!(inbound.recv().await.unwrap().unwrap(), bytes);
        assert!(
            tokio::time::timeout(PING, inbound.recv())
                .await
                .unwrap()
                .is_none()
        );
        drop(lifetime);
        tokio::time::timeout(LINGER + PING, task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_websocket_reply_needs_its_writer_until_shutdown() {
        for lost in [false, true] {
            let (_inbound, inbound) = mpsc::channel(INBOUND);
            let (tx, outbound) = mpsc::channel(1);
            let client = Bytes {
                socket: Socket::from_channels(inbound, tx, oneshot::channel().0),
                unread: Buffer::new(),
                ends_inside: false,
            };
            let sent = client.socket.sent.clone();
            let (mut device, mut service) = tokio::io::duplex(1);
            service.write_all(b"x").await.unwrap();
            let mut transfer =
                std::pin::pin!(crate::carry(client, &mut device, std::future::pending()));
            assert!(transfer.as_mut().now_or_never().is_none());
            assert_eq!(outbound.len(), 1);
            // The writer can fail with an accepted reply still in its
            // queue. The next step sees the device's end of stream.
            let mut writer = (!lost).then_some(outbound);
            service.shutdown().await.unwrap();
            if let Some(writer) = writer.as_mut() {
                assert!(transfer.as_mut().now_or_never().is_none());
                assert_eq!(writer.try_recv().unwrap(), &b"x"[..]);
                sent.complete(1);
            }
            assert_eq!(transfer.await.done, !lost);
            if let Some(mut writer) = writer {
                assert_eq!(
                    writer.try_recv(),
                    Err(mpsc::error::TryRecvError::Disconnected)
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiting_writer_wakes_on_sink_success_failure_or_peer_close() {
        struct Woke(AtomicBool);
        impl std::task::Wake for Woke {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        for (sink_result, full) in [
            (Some(Ok(())), false),
            (Some(Err(())), false),
            (None, false),
            (None, true),
        ] {
            let (tx, inbound) = mpsc::channel(INBOUND);
            let (outbound, rx) = mpsc::channel(1);
            let (lifetime, left) = oneshot::channel();
            let (close, closed) = oneshot::channel();
            let stream = Box::pin(futures_util::stream::once(async move {
                let _ = closed.await;
                Ok(Message::Close(None))
            }));
            let (release, gate) = oneshot::channel::<Result<(), ()>>();
            let sink = Box::pin(futures_util::sink::unfold(
                Some(gate),
                |gate, message| async move {
                    assert!(matches!(message, Message::Binary(_)));
                    gate.unwrap().await.unwrap()?;
                    Ok::<_, ()>(None)
                },
            ));
            let mut client = Bytes {
                socket: Socket::from_channels(inbound, outbound, lifetime),
                unread: Buffer::new(),
                ends_inside: false,
            };
            let mut task =
                std::pin::pin!(pump(sink, stream, tx, rx, left, client.socket.sent.clone()));
            client.write_all(b"x").await.unwrap();
            assert!(task.as_mut().now_or_never().is_none());
            if full {
                client.write_all(b"y").await.unwrap();
            } else {
                // Dropping the first wait must not lose the reply or the next waker.
                assert!(client.shutdown().now_or_never().is_none());
            }
            let flag = Arc::new(Woke(AtomicBool::new(false)));
            let waker = std::task::Waker::from(flag.clone());
            let mut end = std::pin::pin!(async {
                if full {
                    client.write_all(b"z").await
                } else {
                    client.shutdown().await
                }
            });
            assert!(
                end.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            if let Some(result) = sink_result {
                release.send(result).unwrap();
            } else {
                close.send(()).unwrap();
            }
            // A terminal read also stops an outstanding sink send.
            assert_eq!(
                task.as_mut().now_or_never().is_some(),
                sink_result.is_none()
            );
            assert!(flag.0.load(Ordering::Relaxed));
            let status = end.as_mut().now_or_never().unwrap();
            if sink_result == Some(Ok(())) {
                status.unwrap();
            } else {
                assert_eq!(status.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_final_reply_obeys_cancellation_and_the_transfer_deadline() {
        for cancelled in [false, true] {
            let (_incoming, inbound) = mpsc::channel(INBOUND);
            let (outbound, mut rx) = mpsc::channel(1);
            let client = Bytes {
                socket: Socket::from_channels(inbound, outbound, oneshot::channel().0),
                unread: Buffer::new(),
                ends_inside: false,
            };
            let (mut device, mut service) = tokio::io::duplex(1);
            service.write_all(b"x").await.unwrap();
            service.shutdown().await.unwrap();
            let (stop, stopped) = oneshot::channel();
            let ends = async { stopped.await.unwrap() };
            let mut transfer = std::pin::pin!(crate::carry(client, &mut device, ends));
            let began = Instant::now();
            assert!(transfer.as_mut().now_or_never().is_none());
            assert_eq!(rx.try_recv().unwrap(), &b"x"[..]);
            if cancelled {
                stop.send("revoked").unwrap();
            }
            let end = tokio::time::timeout(STALL + PING, transfer).await.unwrap();
            assert!(!end.done);
            if cancelled {
                assert_eq!(end.why, "revoked");
                assert!(began.elapsed() < PING);
            } else {
                assert_eq!(end.why, "one end took nothing for too long");
                assert!(began.elapsed() >= STALL);
            }
            assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
        }
    }

    fn reply_client(socket: Socket, udp: bool) -> crate::Client {
        if udp {
            crate::Client::new(Datagrams {
                socket,
                unread: Buffer::new(),
                capsules: Capsules::default(),
            })
        } else {
            crate::Client::new(Bytes {
                socket,
                unread: Buffer::new(),
                ends_inside: false,
            })
        }
    }

    /// Use the production HTTP upgrade and WebSocket codec on either
    /// a bounded duplex transport or a loopback connection.
    async fn upgraded(
        server: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
        peer: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> WebSocket {
        upgrade_with(server, peer, limits).await
    }

    async fn upgrade_with(
        server: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
        peer: &mut (impl AsyncRead + AsyncWrite + Unpin),
        configure: fn(WebSocketUpgrade) -> WebSocketUpgrade,
    ) -> WebSocket {
        use axum::extract::FromRequestParts;
        use hyper::{body::Incoming, server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use tokio::io::AsyncReadExt as _;

        let (send, mut receive) = mpsc::channel(1);
        let handler = service_fn(move |request: http::Request<Incoming>| {
            let send = send.clone();
            async move {
                let (mut parts, _) = request.into_parts();
                let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &())
                    .await
                    .unwrap();
                Ok::<_, std::convert::Infallible>(configure(upgrade).on_upgrade(
                    move |socket| async move {
                        send.send(socket).await.unwrap();
                    },
                ))
            }
        });
        let connection = http1::Builder::new()
            .serve_connection(TokioIo::new(server), handler)
            .with_upgrades();
        let request = async {
            peer.write_all(
                concat!(
                    "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n",
                    "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n",
                    "Sec-WebSocket-Key: AAECAwQFBgcICQoLDA0ODw==\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                assert_ne!(peer.read_buf(&mut headers).await.unwrap(), 0);
                assert!(headers.len() < 1024);
            }
            assert!(headers.starts_with(b"HTTP/1.1 101 "));
            receive.recv().await.unwrap()
        };
        let (served, socket) = tokio::join!(connection, request);
        served.unwrap();
        socket
    }

    async fn queue_reply(client: &mut crate::Client, udp: bool) {
        let input = if udp {
            datagram(b"x")
        } else {
            Buffer::from_static(b"x")
        };
        client.write_all(&input).await.unwrap();
        client.flush().await.unwrap();
    }

    async fn output_after_control(udp: bool, opcode: u8, cancel: bool) -> Vec<u8> {
        use std::cell::Cell;
        use tokio::io::AsyncReadExt as _;

        let (mut peer, server) = tokio::io::duplex(256);
        let mut socket = upgraded(server, &mut peer).await;
        // This binary frame fills the transport exactly, four header
        // bytes and 252 body bytes. The reply can reach only the codec.
        socket
            .send(Message::Binary(Buffer::from(vec![0; 252])))
            .await
            .unwrap();
        let (sink, stream) = socket.split();
        let (tx, inbound) = mpsc::channel(INBOUND);
        let (outbound, rx) = mpsc::channel(1);
        let monitor = outbound.clone();
        let (lifetime, left) = oneshot::channel();
        let connection = Socket::from_channels(inbound, outbound, lifetime);
        let sent = connection.sent.clone();
        let mut client = reply_client(connection, udp);
        queue_reply(&mut client, udp).await;
        let owner = Cell::new(Some(client));
        let seen = Cell::new(false);
        {
            let stream = stream.inspect(|item| {
                assert!(matches!(
                    (opcode, item),
                    (0x89, Ok(Message::Ping(_)))
                        | (0x8a, Ok(Message::Pong(_)))
                        | (0x88, Ok(Message::Close(_)))
                ));
                seen.set(true);
                if cancel {
                    drop(owner.take());
                }
            });
            let mut task = std::pin::pin!(pump(sink, stream, tx, rx, left, sent.clone()));
            assert!(task.as_mut().now_or_never().is_none());
            assert_eq!(monitor.capacity(), 1);
            drop(monitor);
            assert_eq!(sent.completed.load(Ordering::Acquire), 0);
            let mut first = [0; 256];
            peer.read_exact(&mut first).await.unwrap();
            assert_eq!(&first[..4], &[0x82, 126, 0, 252]);
            // A masked, empty control frame. Return room to the writer
            // and deliver the control frame on the very same pump poll.
            peer.write_all(&[opcode, 0x80, 1, 2, 3, 4]).await.unwrap();
            let _ = task.as_mut().now_or_never();
            assert!(seen.get());
        }
        let mut output = Vec::new();
        peer.read_to_end(&mut output).await.unwrap();
        output
    }

    #[tokio::test(start_paused = true)]
    async fn automatic_pong_cannot_flush_an_abandoned_reply() {
        let raw = output_after_control(false, 0x89, true).await;
        let udp = output_after_control(true, 0x89, true).await;
        assert_eq!([raw, udp], [Vec::<u8>::new(), Vec::new()]);
    }

    #[tokio::test(start_paused = true)]
    async fn control_frames_preserve_a_live_reply_and_stop_on_abandonment() {
        for udp in [false, true] {
            assert_eq!(
                output_after_control(udp, 0x89, false).await,
                [0x82, 1, b'x', 0x8a, 0]
            );
            for opcode in [0x88, 0x8a] {
                assert!(output_after_control(udp, opcode, true).await.is_empty());
            }
        }
    }

    /// Give the blocked flush exactly `room` bytes before the peer
    /// closes. BufWriter accepts a frame even when flushing has to wait.
    async fn buffered_close(
        udp: bool,
        device_first: bool,
        ping: bool,
        room: usize,
        delay: bool,
    ) -> (u64, bool) {
        use tokio::io::{AsyncReadExt as _, BufWriter};

        let (mut peer, server) = tokio::io::duplex(256);
        let mut socket = upgraded(BufWriter::new(server), &mut peer).await;
        socket
            .send(Message::Binary(Buffer::from(vec![0; 252])))
            .await
            .unwrap();
        let (sink, stream) = socket.split();
        let (tx, inbound) = mpsc::channel(INBOUND);
        let (outbound, rx) = mpsc::channel(1);
        let monitor = outbound.clone();
        let (lifetime, left) = oneshot::channel();
        let connection = Socket::from_channels(inbound, outbound, lifetime);
        let sent = connection.sent.clone();
        let client = reply_client(connection, udp);
        let mut wire = vec![0; room];
        let done = {
            let (mut device, mut service) = tokio::io::duplex(16);
            let mut transfer =
                std::pin::pin!(crate::carry(client, &mut device, std::future::pending()));
            let mut task = std::pin::pin!(pump(sink, stream, tx, rx, left, sent.clone()));
            let input = if udp {
                datagram(b"x")
            } else {
                Buffer::from_static(b"x")
            };
            service.write_all(&input).await.unwrap();
            assert!(transfer.as_mut().now_or_never().is_none());
            assert_eq!(monitor.capacity(), 0);
            assert!(task.as_mut().now_or_never().is_none());
            assert_eq!(monitor.capacity(), 1);
            drop(monitor);
            if device_first {
                service.shutdown().await.unwrap();
                assert!(transfer.as_mut().now_or_never().is_none());
            }
            if ping {
                peer.write_all(&[0x89, 0x80, 1, 2, 3, 4]).await.unwrap();
                assert!(task.as_mut().now_or_never().is_none());
            }
            assert_eq!(sent.completed.load(Ordering::Acquire), 0);
            if room > 0 {
                peer.read_exact(&mut wire).await.unwrap();
                assert!(task.as_mut().now_or_never().is_none());
            }
            assert_eq!(
                sent.completed.load(Ordering::Acquire),
                u64::from(room >= if ping { 5 } else { 3 })
            );
            // Close while the owner is live. Do not give the transport
            // any additional room before the transfer returns.
            peer.write_all(&[0x88, 0x80, 1, 2, 3, 4]).await.unwrap();
            let stopped = task.as_mut().now_or_never().is_some();
            if delay {
                // The owner can be busy while the next heartbeat falls due.
                tokio::time::sleep(PING).await;
                if !stopped {
                    let _ = task.as_mut().now_or_never();
                }
            }
            if !device_first {
                service.shutdown().await.unwrap();
            }
            tokio::time::timeout(PING, transfer).await.unwrap().done
        };
        peer.read_to_end(&mut wire).await.unwrap();
        let reply = [0x82, 1, b'x', 0x8a, 0];
        let length = room.min(if ping { 5 } else { 3 });
        let mut expected = reply[..length].to_vec();
        if room == 256 {
            // The binary flush completed and the echo also fits.
            expected.extend([0x88, 0]);
        }
        assert_eq!(&wire[256..], expected);
        (sent.completed.load(Ordering::Acquire), done)
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_cannot_complete_a_blocked_or_partial_transport_flush() {
        let mut outcomes = Vec::new();
        for udp in [false, true] {
            for device_first in [false, true] {
                for ping in [false, true] {
                    for room in 0..3 {
                        outcomes.push(buffered_close(udp, device_first, ping, room, false).await);
                    }
                }
            }
        }
        assert_eq!(outcomes, [(0, false); 24]);
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_cannot_certify_a_flush_still_waiting_for_an_automatic_pong() {
        let mut outcomes = Vec::new();
        for udp in [false, true] {
            for device_first in [false, true] {
                for room in 3..5 {
                    // The binary frame made it out but the same flush
                    // still has part or all of the automatic Pong.
                    outcomes.push(buffered_close(udp, device_first, true, room, false).await);
                }
            }
        }
        assert_eq!(outcomes, [(0, false); 8]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_heartbeat_after_peer_close_cannot_invalidate_a_completed_reply() {
        let mut outcomes = Vec::new();
        for udp in [false, true] {
            for device_first in [false, true] {
                for ping in [false, true] {
                    outcomes.push(buffered_close(udp, device_first, ping, 256, true).await);
                }
            }
        }
        assert_eq!(outcomes, [(1, true); 8]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_completed_transport_flush_stays_complete_on_peer_close() {
        for udp in [false, true] {
            for device_first in [false, true] {
                for ping in [false, true] {
                    for room in [if ping { 5 } else { 3 }, 256] {
                        assert_eq!(
                            buffered_close(udp, device_first, ping, room, false).await,
                            (1, true)
                        );
                    }
                }
            }
        }
    }

    /// Fill the transport up to the last few bytes, or leave it empty.
    /// The device reads EOF but keeps its response open until the peer
    /// has observed the Close or the bounded handshake has expired.
    async fn peer_first_close(
        udp: bool,
        reply: bool,
        room: Option<usize>,
        release: bool,
        heartbeat: bool,
        buffered: bool,
    ) -> (bool, Vec<u8>, bool) {
        use tokio::io::AsyncReadExt as _;

        let (mut peer, server) = tokio::io::duplex(256);
        let mut socket = if buffered {
            upgraded(tokio::io::BufWriter::new(server), &mut peer).await
        } else {
            upgraded(server, &mut peer).await
        };
        let binary = if reply { &[0x82, 1, b'x'][..] } else { &[] };
        let mut prefix = Vec::new();
        if let Some(room) = room {
            let size = 252 - binary.len() - room;
            socket
                .send(Message::Binary(Buffer::from(vec![0; size])))
                .await
                .unwrap();
            prefix.extend([0x82, 126, 0, size as u8]);
            prefix.resize(4 + size, 0);
        }
        prefix.extend_from_slice(binary);
        let (sink, stream) = socket.split();
        let (tx, inbound) = mpsc::channel(INBOUND);
        let (outbound, rx) = mpsc::channel(1);
        let (lifetime, left) = oneshot::channel();
        let connection = Socket::from_channels(inbound, outbound, lifetime);
        let sent = connection.sent.clone();
        let client = reply_client(connection, udp);
        let (mut device, mut service) = tokio::io::duplex(16);
        let mut transfer =
            std::pin::pin!(crate::carry(client, &mut device, std::future::pending()));
        let mut wire = Vec::new();
        let on_time = {
            let mut task = std::pin::pin!(pump(sink, stream, tx, rx, left, sent.clone()));
            if reply {
                let input = if udp {
                    datagram(b"x")
                } else {
                    Buffer::from_static(b"x")
                };
                service.write_all(&input).await.unwrap();
            }
            assert!(transfer.as_mut().now_or_never().is_none());
            assert!(task.as_mut().now_or_never().is_none());
            assert_eq!(sent.completed.load(Ordering::Acquire), u64::from(reply));
            if heartbeat {
                tokio::time::sleep(PING).await;
                assert!(task.as_mut().now_or_never().is_none());
            }
            // A masked Close with status 1000, echoed without a mask.
            peer.write_all(&[0x88, 0x82, 1, 2, 3, 4, 0x02, 0xea])
                .await
                .unwrap();
            let began = Instant::now();
            let stopped = task.as_mut().now_or_never().is_some();
            assert!(transfer.as_mut().now_or_never().is_none());
            assert_eq!(service.read(&mut [0]).now_or_never().unwrap().unwrap(), 0);
            if release {
                tokio::time::sleep(LINGER / 2).await;
                wire.resize(if heartbeat { 6 } else { 4 }, 0);
                peer.read_exact(&mut wire).await.unwrap();
            }
            let finished = stopped
                || tokio::time::timeout(LINGER + Duration::from_secs(1), task)
                    .await
                    .is_ok();
            let elapsed = began.elapsed();
            finished
                && match (room, release) {
                    (None, _) | (Some(_), true) => elapsed < LINGER,
                    (Some(_), false) => {
                        elapsed >= LINGER && elapsed < LINGER + Duration::from_secs(1)
                    }
                }
        };
        peer.read_to_end(&mut wire).await.unwrap();
        assert!(wire.starts_with(&prefix));
        service.shutdown().await.unwrap();
        let done = tokio::time::timeout(PING, transfer).await.unwrap().done;
        (on_time, wire.split_off(prefix.len()), done)
    }

    /// Start closing with a heartbeat already blocked on a full transport.
    /// Neither end can renew the other's ten seconds by closing later.
    async fn overlapping_linger(udp: bool, owner_first: bool) -> Duration {
        let (mut peer, server) = tokio::io::duplex(256);
        let mut socket = upgraded(server, &mut peer).await;
        socket
            .send(Message::Binary(Buffer::from(vec![0; 252])))
            .await
            .unwrap();
        let (sink, stream) = socket.split();
        let (tx, inbound) = mpsc::channel(INBOUND);
        let (outbound, rx) = mpsc::channel(1);
        let (lifetime, left) = oneshot::channel();
        let connection = Socket::from_channels(inbound, outbound, lifetime);
        let mut task = std::pin::pin!(pump(sink, stream, tx, rx, left, connection.sent.clone()));
        let mut owner = Some(reply_client(connection, udp));
        assert!(task.as_mut().now_or_never().is_none());
        tokio::time::sleep(PING).await;
        assert!(task.as_mut().now_or_never().is_none());

        let began = Instant::now();
        for dropping in [owner_first, !owner_first] {
            if dropping {
                drop(owner.take().unwrap());
            } else {
                peer.write_all(&[0x88, 0x80, 1, 2, 3, 4]).await.unwrap();
            }
            assert!(task.as_mut().now_or_never().is_none());
            if dropping == owner_first {
                tokio::time::sleep(LINGER - Duration::from_secs(1)).await;
            }
        }
        tokio::time::timeout(LINGER + Duration::from_secs(1), task)
            .await
            .unwrap();
        began.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_peer_close_cannot_restart_the_owners_linger() {
        let mut elapsed = Vec::new();
        for udp in [false, true] {
            for owner_first in [false, true] {
                elapsed.push(overlapping_linger(udp, owner_first).await.as_secs());
            }
        }
        assert_eq!(elapsed, [LINGER.as_secs(); 4]);
    }

    #[tokio::test(start_paused = true)]
    async fn peer_first_close_is_answered_before_device_eof() {
        let mut observed = Vec::new();
        for udp in [false, true] {
            for reply in [false, true] {
                observed.push(peer_first_close(udp, reply, None, false, false, false).await);
            }
        }
        assert_eq!(observed, vec![(true, vec![0x88, 2, 3, 0xe8], true); 4]);
    }

    #[tokio::test(start_paused = true)]
    async fn peer_first_close_resumes_a_partial_response_or_expires() {
        let mut observed = Vec::new();
        let mut expected = Vec::new();
        let close = [0x88, 2, 3, 0xe8];
        for udp in [false, true] {
            for room in 0..close.len() {
                for release in [true, false] {
                    observed
                        .push(peer_first_close(udp, true, Some(room), release, false, false).await);
                    let len = if release { close.len() } else { room };
                    expected.push((true, close[..len].to_vec(), true));
                }
            }
        }
        assert_eq!(observed, expected);
    }

    #[tokio::test(start_paused = true)]
    async fn a_deferred_close_wakes_the_reader_and_writer_without_replaying_a_prefix() {
        use futures_util::Sink as _;
        use tokio::io::{AsyncReadExt as _, BufWriter};

        struct Woke(AtomicBool);
        impl std::task::Wake for Woke {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        for read_first in [false, true] {
            let (mut peer, server) = tokio::io::duplex(256);
            let mut socket = upgrade_with(BufWriter::new(server), &mut peer, |upgrade| {
                upgrade.write_buffer_size(3).max_write_buffer_size(4)
            })
            .await;
            // The transport is full and the codec cannot fit both
            // the preceding Ping and the automatic Close response.
            for _ in 0..64 {
                socket
                    .send(Message::Binary(Buffer::from_static(b"ab")))
                    .await
                    .unwrap();
            }
            socket
                .feed(Message::Ping(Buffer::from_static(b"k")))
                .await
                .unwrap();
            peer.write_all(&[0x88, 0x82, 1, 2, 3, 4, 2, 0xea])
                .await
                .unwrap();
            peer.shutdown().await.unwrap();
            assert!(matches!(socket.next().await, Some(Ok(Message::Close(_)))));

            let woke = Arc::new(Woke(AtomicBool::new(false)));
            let waker = std::task::Waker::from(woke.clone());
            let mut cx = Context::from_waker(&waker);
            let mut drive = |reading: bool| {
                if reading {
                    socket
                        .poll_next_unpin(&mut cx)
                        .map(|item| assert!(item.is_none()))
                } else {
                    Pin::new(&mut socket)
                        .poll_close(&mut cx)
                        .map(Result::unwrap)
                }
            };
            let mut wire = vec![0; 7];
            for (reading, bytes) in [(read_first, 0..3), (!read_first, 3..7)] {
                assert!(drive(reading).is_pending());
                woke.0.store(false, Ordering::Relaxed);
                peer.read_exact(&mut wire[bytes]).await.unwrap();
                assert!(woke.0.load(Ordering::Relaxed));
            }
            assert!(drive(read_first).is_ready());
            drop(socket);
            peer.read_to_end(&mut wire).await.unwrap();
            assert_eq!(&wire[256..], &[0x89, 1, b'k', 0x88, 2, 3, 0xe8]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_buffered_close_resumes_the_flush_without_repeating_the_frame() {
        for udp in [false, true] {
            for heartbeat in [false, true] {
                let mut frames = Vec::new();
                if heartbeat {
                    frames.extend([0x89, 0]);
                }
                frames.extend([0x88, 2, 3, 0xe8]);
                for room in 0..frames.len() {
                    let released =
                        peer_first_close(udp, true, Some(room), true, heartbeat, true).await;
                    assert_eq!(released, (true, frames.clone(), true));
                    let stalled =
                        peer_first_close(udp, true, Some(room), false, heartbeat, true).await;
                    assert_eq!(stalled, (true, frames[..room].to_vec(), true));
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn peer_first_close_bounds_an_already_blocked_heartbeat() {
        for udp in [false, true] {
            let stalled = peer_first_close(udp, true, Some(0), false, true, false).await;
            let released = peer_first_close(udp, true, Some(0), true, true, false).await;
            assert_eq!(stalled, (true, Vec::new(), true));
            assert_eq!(released, (true, vec![0x89, 0, 0x88, 2, 3, 0xe8], true));
        }
    }

    #[tokio::test]
    async fn loopback_peer_observes_close_with_the_writer_still_open() {
        use tokio::{
            io::AsyncReadExt as _,
            net::{TcpListener, TcpStream},
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        for udp in [false, true] {
            let check = async {
                let (mut peer, (server, _)) =
                    tokio::try_join!(TcpStream::connect(address), listener.accept()).unwrap();
                let socket = upgraded(server, &mut peer).await;
                let mut client = reply_client(Socket::new(socket), udp);
                queue_reply(&mut client, udp).await;
                let mut reply = [0; 3];
                peer.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, [0x82, 1, b'x']);
                peer.write_all(&[0x88, 0x82, 1, 2, 3, 4, 0x02, 0xea])
                    .await
                    .unwrap();
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
                let mut close = [0; 4];
                peer.read_exact(&mut close).await.unwrap();
                assert_eq!(close, [0x88, 2, 3, 0xe8]);
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(
                    client.write(b"late").await.unwrap_err().kind(),
                    io::ErrorKind::BrokenPipe
                );
                client.shutdown().await.unwrap();
            };
            tokio::time::timeout(Duration::from_secs(2), check)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn loopback_websocket_drops_abandoned_replies_and_closes_after_draining() {
        use tokio::{
            io::AsyncReadExt as _,
            net::{TcpListener, TcpStream},
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        for udp in [false, true] {
            for cancel in [true, false] {
                let check = async {
                    let (mut peer, (server, _)) =
                        tokio::try_join!(TcpStream::connect(address), listener.accept()).unwrap();
                    let socket = upgraded(server, &mut peer).await;
                    // On this current-thread runtime the pump cannot run
                    // before the owner drops unless we yield to it.
                    let mut client = reply_client(Socket::new(socket), udp);
                    queue_reply(&mut client, udp).now_or_never().unwrap();
                    if !cancel {
                        client.shutdown().await.unwrap();
                    }
                    drop(client);
                    if cancel {
                        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
                    } else {
                        let mut frames = [0; 5];
                        peer.read_exact(&mut frames).await.unwrap();
                        assert_eq!(frames, [0x82, 1, b'x', 0x88, 0]);
                        peer.write_all(&[0x88, 0x80, 1, 2, 3, 4]).await.unwrap();
                    }
                };
                tokio::time::timeout(PING, check).await.unwrap();
            }
        }
    }

    async fn replies_after_cancellation(udp: bool, blocked: bool) -> (u8, u8, bool) {
        use std::cell::Cell;

        let (tx, inbound) = mpsc::channel(INBOUND);
        let (outbound, rx) = mpsc::channel(1);
        let monitor = outbound.clone();
        let (lifetime, left) = oneshot::channel();
        let (release, gate) = oneshot::channel::<()>();
        let started = Cell::new(0_u8);
        let finished = Cell::new(0_u8);
        let sink = Box::pin(futures_util::sink::unfold(Some(gate), |gate, message| {
            let Message::Binary(bytes) = message else {
                panic!("expected a binary reply")
            };
            assert_eq!(bytes.as_ref(), &[started.get()]);
            started.set(started.get() + 1);
            let finished = &finished;
            async move {
                if let Some(gate) = gate {
                    gate.await.unwrap();
                }
                finished.set(finished.get() + 1);
                Ok::<_, ()>(None)
            }
        }));
        let socket = Socket::from_channels(inbound, outbound, lifetime);
        let mut task = std::pin::pin!(pump(
            sink,
            futures_util::stream::pending(),
            tx,
            rx,
            left,
            socket.sent.clone()
        ));
        let client = reply_client(socket, udp);
        let (mut device, mut service) = tokio::io::duplex(16);
        let (cancel, cancelled) = oneshot::channel();
        let ends = async { cancelled.await.unwrap() };
        let mut transfer = std::pin::pin!(crate::carry(client, &mut device, ends));
        for byte in 0..=u8::from(blocked) {
            let input = if udp {
                datagram(&[byte])
            } else {
                Buffer::copy_from_slice(&[byte])
            };
            service.write_all(&input).await.unwrap();
            assert!(transfer.as_mut().now_or_never().is_none());
            assert_eq!(monitor.capacity(), 0);
            if blocked && byte == 0 {
                // The first send starts but cannot flush. Leave the second queued.
                assert!(task.as_mut().now_or_never().is_none());
            }
        }
        drop(monitor);
        service.shutdown().await.unwrap();
        assert!(transfer.as_mut().now_or_never().is_none());
        cancel.send("revoked").unwrap();
        let end = transfer.await;
        assert_eq!(end.why, "revoked");
        assert!(!end.done);
        assert_eq!((started.get(), finished.get()), (u8::from(blocked), 0));
        // Both the ownership signal and the sink are ready on the next poll.
        release.send(()).unwrap();
        let stopped = task.as_mut().now_or_never().is_some();
        (started.get(), finished.get(), stopped)
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_preempts_a_queued_reply_before_the_pump_starts() {
        let raw = replies_after_cancellation(false, false).await;
        let udp = replies_after_cancellation(true, false).await;
        assert_eq!([raw, udp], [(0, 0, true); 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_preempts_a_blocked_send_and_the_next_queued_reply() {
        let raw = replies_after_cancellation(false, true).await;
        let udp = replies_after_cancellation(true, true).await;
        assert_eq!([raw, udp], [(1, 0, true); 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_owner_lost_during_the_read_poll_cannot_start_a_queued_reply() {
        let (tx, inbound) = mpsc::channel(INBOUND);
        let (outbound, rx) = mpsc::channel(1);
        let (lifetime, left) = oneshot::channel();
        let (writer, mut wire) = mpsc::channel(1);
        let socket = Socket::from_channels(inbound, outbound, lifetime);
        let sent = socket.sent.clone();
        let mut client = reply_client(socket, false);
        client.write_all(b"x").await.unwrap();
        // The outer select can already have polled the ownership signal
        // when the reader and writer take their turns.
        let owner = std::cell::Cell::new(Some(client));
        let stream = futures_util::stream::poll_fn(|_| {
            drop(owner.take());
            Poll::Pending
        });
        let task = pump(PollSender::new(writer), stream, tx, rx, left, sent);
        let _ = task.now_or_never();
        assert!(owner.take().is_none());
        assert!(matches!(
            wire.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_drained_owner_still_closes_the_sink_and_waits_for_the_peer() {
        for udp in [false, true] {
            let (tx, inbound) = mpsc::channel(INBOUND);
            let (outbound, rx) = mpsc::channel(1);
            let (lifetime, left) = oneshot::channel();
            let (writer, mut wire) = mpsc::channel(1);
            let socket = Socket::from_channels(inbound, outbound, lifetime);
            let mut task = std::pin::pin!(pump(
                PollSender::new(writer),
                futures_util::stream::pending(),
                tx,
                rx,
                left,
                socket.sent.clone()
            ));
            let mut client = reply_client(socket, udp);
            queue_reply(&mut client, udp).await;
            assert!(task.as_mut().now_or_never().is_none());
            assert!(
                matches!(wire.try_recv(), Ok(Message::Binary(bytes)) if bytes.as_ref() == b"x")
            );
            client.shutdown().await.unwrap();
            drop(client);
            assert!(task.as_mut().now_or_never().is_none());
            assert!(matches!(
                wire.try_recv(),
                Err(mpsc::error::TryRecvError::Disconnected)
            ));
            let began = Instant::now();
            tokio::time::timeout(LINGER + PING, task).await.unwrap();
            assert!(began.elapsed() >= LINGER);
        }
    }

    async fn peer_close_with_a_reply(
        udp: bool,
        blocked: bool,
        replies: u8,
        device_first: bool,
    ) -> bool {
        use futures_util::future::Either;

        let (tx, inbound) = mpsc::channel(INBOUND);
        let (outbound, rx) = mpsc::channel(1);
        let monitor = outbound.clone();
        let (lifetime, left) = oneshot::channel();
        let (close, closed) = oneshot::channel();
        let stream = Box::pin(futures_util::stream::once(async move {
            closed.await.unwrap();
            Ok(Message::Close(None))
        }));
        let started = std::cell::Cell::new(0_u8);
        let pinged = std::cell::Cell::new(false);
        let sink = futures_util::sink::unfold((), |(), message: Message| {
            if matches!(message, Message::Ping(_)) {
                pinged.set(true);
                return Either::Right(std::future::ready(Ok(())));
            }
            let Message::Binary(bytes) = message else {
                panic!("expected a reply")
            };
            assert_eq!(bytes.as_ref(), &[started.get()]);
            started.set(started.get() + 1);
            if blocked {
                Either::Left(std::future::pending::<Result<(), ()>>())
            } else {
                Either::Right(std::future::ready(Ok(())))
            }
        });
        let socket = Socket::from_channels(inbound, outbound, lifetime);
        let mut task = std::pin::pin!(pump(sink, stream, tx, rx, left, socket.sent.clone()));
        let client = reply_client(socket, udp);
        let (mut device, mut service) = tokio::io::duplex(16);
        let mut transfer =
            std::pin::pin!(crate::carry(client, &mut device, std::future::pending()));
        // A successful ping does not complete a binary reply.
        assert!(task.as_mut().now_or_never().is_none());
        tokio::time::sleep(PING).await;
        assert!(task.as_mut().now_or_never().is_none());
        assert!(pinged.get());
        for byte in 0..replies {
            let input = if udp {
                datagram(&[byte])
            } else {
                Buffer::copy_from_slice(&[byte])
            };
            service.write_all(&input).await.unwrap();
            assert!(transfer.as_mut().now_or_never().is_none());
            assert_eq!(monitor.capacity(), 0);
            assert!(task.as_mut().now_or_never().is_none());
        }
        // The sink has taken the first reply. When it stalls there,
        // a second reply fills the only slot and cannot be sent later.
        assert_eq!(started.get(), if blocked { 1 } else { replies });
        assert_eq!(monitor.capacity(), usize::from(!blocked || replies < 2));
        drop(monitor);
        if device_first {
            service.shutdown().await.unwrap();
            assert!(transfer.as_mut().now_or_never().is_none());
        }
        close.send(()).unwrap();
        let _ = task.as_mut().now_or_never();
        if !device_first {
            service.shutdown().await.unwrap();
        }
        tokio::time::timeout(PING, transfer).await.unwrap().done
    }

    async fn check_unsent(udp: bool) {
        let mut outcomes = Vec::new();
        for device_first in [false, true] {
            for replies in [1, 2] {
                outcomes.push(peer_close_with_a_reply(udp, true, replies, device_first).await);
            }
        }
        assert_eq!(
            outcomes, [false; 4],
            "peer first then device first, one and two replies"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_with_an_unsent_raw_reply_is_not_a_clean_end() {
        check_unsent(false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_with_an_unsent_datagram_is_not_a_clean_end() {
        check_unsent(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_without_an_outstanding_reply_is_a_clean_end() {
        for udp in [false, true] {
            for device_first in [false, true] {
                for replies in [0, 1, 2] {
                    assert!(peer_close_with_a_reply(udp, false, replies, device_first).await);
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_in_band_half_close_still_allows_a_reply_and_final_data() {
        use tokio::io::AsyncReadExt as _;

        let (tx, inbound) = mpsc::channel(INBOUND);
        let (outbound, rx) = mpsc::channel(1);
        let (lifetime, left) = oneshot::channel();
        let stream =
            futures_util::stream::iter([Ok(Message::Binary(Buffer::from_static(&[9, 0])))])
                .chain(futures_util::stream::pending());
        let mut replies = Vec::new();
        {
            let sink = futures_util::sink::unfold((), |(), message: Message| {
                let Message::Binary(bytes) = message else {
                    panic!("expected a capsule")
                };
                replies.extend_from_slice(&bytes);
                std::future::ready(Ok::<(), ()>(()))
            });
            let socket = Socket::from_channels(inbound, outbound, lifetime);
            let mut task = std::pin::pin!(pump(sink, stream, tx, rx, left, socket.sent.clone()));
            assert!(task.as_mut().now_or_never().is_none());
            let client = tunnel_connector::CapsuleIo::new(Bytes {
                socket,
                unread: Buffer::new(),
                ends_inside: true,
            });
            let (mut device, mut service) = tokio::io::duplex(1);
            let mut transfer =
                std::pin::pin!(crate::carry(client, &mut device, std::future::pending()));
            assert!(transfer.as_mut().now_or_never().is_none());
            assert_eq!(service.read(&mut [0]).now_or_never().unwrap().unwrap(), 0);
            service.write_all(b"x").await.unwrap();
            service.shutdown().await.unwrap();
            // The DATA and FINAL_DATA capsules share one queue slot.
            assert!(transfer.as_mut().now_or_never().is_none());
            assert!(task.as_mut().now_or_never().is_none());
            // FINAL_DATA is queued now. Wait until the sink takes it.
            assert!(transfer.as_mut().now_or_never().is_none());
            assert!(task.as_mut().now_or_never().is_none());
            assert!(transfer.as_mut().now_or_never().unwrap().done);
            let _ = task.as_mut().now_or_never();
        }
        assert_eq!(replies, [8, 1, b'x', 9, 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_close_cannot_accept_a_later_websocket_reply() {
        for reply in [false, true] {
            let (tx, inbound) = mpsc::channel(INBOUND);
            let (outbound, rx) = mpsc::channel(1);
            let (lifetime, left) = oneshot::channel();
            let stream = futures_util::stream::iter([Ok(Message::Close(None))]);
            let socket = Socket::from_channels(inbound, outbound, lifetime);
            let mut task = std::pin::pin!(pump(
                futures_util::sink::drain(),
                stream,
                tx,
                rx,
                left,
                socket.sent.clone()
            ));
            // The pump saw and answered Close before device EOF.
            assert!(task.as_mut().now_or_never().is_some());
            assert!(socket.inbound.is_closed());
            let client = Bytes {
                socket,
                unread: Buffer::new(),
                ends_inside: false,
            };
            let (mut device, mut service) = tokio::io::duplex(1);
            if reply {
                service.write_all(b"x").await.unwrap();
            }
            service.shutdown().await.unwrap();
            let transfer = crate::carry(client, &mut device, std::future::pending()).await;
            assert_eq!(transfer.done, !reply);
        }
    }
}
