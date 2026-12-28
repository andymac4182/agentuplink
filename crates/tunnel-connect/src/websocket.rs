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
use futures_util::{SinkExt, StreamExt};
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
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .max_write_buffer_size(4 * MAX_MESSAGE)
}

fn broken(error: Error) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, error)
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
    sent: Arc<AtomicU64>,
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
        self.outbound
            .poll_reserve(cx)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, message: Buffer) -> Poll<io::Result<()>> {
        ready!(self.poll_ready(cx))?;
        self.outbound
            .send_item(message)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.queued = self.queued.wrapping_add(1);
        Poll::Ready(Ok(()))
    }

    /// What was sent is on its way; this says whether there is still one.
    fn flushed(&self) -> io::Result<()> {
        // A peer Close can finish the reader while the writer still
        // owns a reply or has more in the queue. Neither can be assumed
        // to have reached the sink just because its receiver is alive.
        if self.inbound.is_closed() && self.sent.load(Ordering::Acquire) != self.queued {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        match self.outbound.get_ref() {
            Some(outbound) if outbound.is_closed() => Err(io::ErrorKind::BrokenPipe.into()),
            _ => Ok(()),
        }
    }

    fn close(&mut self) {
        self.outbound.close();
        // poll_datagrams reserves before looking for the next datagram.
        // close alone keeps that unused permit and its sender alive.
        self.outbound.abort_send();
    }
}

async fn pump(
    mut sink: impl futures_util::Sink<Message> + Unpin,
    mut stream: impl futures_util::Stream<Item = Result<Message, Error>> + Unpin,
    inbound: mpsc::Sender<io::Result<Buffer>>,
    mut outbound: mpsc::Receiver<Buffer>,
    left: oneshot::Receiver<()>,
    sent: Arc<AtomicU64>,
) {
    let unheard = AtomicBool::new(false);
    let reading = async {
        // Dropped with this, which is the end for whoever reads.
        let inbound = inbound;
        let mut silent = Duration::ZERO;
        loop {
            let Ok(message) = tokio::time::timeout(SILENCE, stream.next()).await else {
                silent += SILENCE;
                if unheard.load(Ordering::Relaxed) && silent < STALL {
                    continue;
                }
                let _ = inbound.send(Err(io::ErrorKind::TimedOut.into())).await;
                return;
            };
            silent = Duration::ZERO;
            unheard.store(false, Ordering::Relaxed);
            let item = match message {
                None | Some(Ok(Message::Close(_))) => return,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(Message::Binary(bytes))) => Ok(bytes),
                Some(Ok(Message::Text(_))) => Err(io::ErrorKind::InvalidData.into()),
                Some(Err(error)) => Err(broken(error)),
            };
            let last = item.is_err();
            // Once nobody reads any more, the rest is thrown away.
            let _ = inbound.send(item).await;
            if last {
                return;
            }
        }
    };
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
            let reply = matches!(message, Message::Binary(_));
            if sink.send(message).await.is_err() {
                outbound.close();
                return;
            }
            if reply {
                completed = completed.wrapping_add(1);
                sent.store(completed, Ordering::Release);
            }
        }
        let _ = sink.close().await;
    };
    let given_up = async {
        // Whoever had the other ends has let go of them.
        let _ = left.await;
        tokio::time::sleep(LINGER).await;
    };
    tokio::select! {
        _ = futures_util::future::join(reading, writing) => {}
        () = given_up => {}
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

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.flushed()?;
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
            this.socket.flushed()?;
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
        stream
            .shutdown()
            .now_or_never()
            .expect("room for the last message is enough")
            .unwrap();
        assert_eq!(rx.try_recv().unwrap(), &b"two"[..]);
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
            stream.shutdown().await.unwrap();
            assert_eq!(rx.try_recv().unwrap(), &b"last"[..]);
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
        stream.shutdown().await.unwrap();
        assert_eq!(rx.try_recv().unwrap(), payload.as_slice());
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
        stream.shutdown().await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(rx.try_recv().unwrap(), Buffer::from_static(b"last"));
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
            let (mut device, mut service) = tokio::io::duplex(1);
            service.write_all(b"x").await.unwrap();
            let mut transfer =
                std::pin::pin!(crate::carry(client, &mut device, std::future::pending()));
            assert!(transfer.as_mut().now_or_never().is_none());
            assert_eq!(outbound.len(), 1);
            // The writer can fail with an accepted reply still in its
            // queue. The next step sees the device's end of stream.
            let writer = (!lost).then_some(outbound);
            service.shutdown().await.unwrap();
            assert_eq!(transfer.await.done, !lost);
            if let Some(mut writer) = writer {
                assert_eq!(writer.try_recv().unwrap(), &b"x"[..]);
                assert_eq!(
                    writer.try_recv(),
                    Err(mpsc::error::TryRecvError::Disconnected)
                );
            }
        }
    }

    async fn peer_close_with_a_reply(udp: bool, blocked: bool, replies: u8) {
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
        let client = if udp {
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
        };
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
        close.send(()).unwrap();
        let _ = task.as_mut().now_or_never();
        service.shutdown().await.unwrap();
        let result = tokio::time::timeout(PING, transfer).await.unwrap();
        assert_eq!(
            result.done, !blocked,
            "udp={udp} replies={replies} blocked={blocked}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_with_an_unsent_raw_reply_is_not_a_clean_end() {
        peer_close_with_a_reply(false, true, 2).await;
        peer_close_with_a_reply(false, true, 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_with_an_unsent_datagram_is_not_a_clean_end() {
        peer_close_with_a_reply(true, true, 2).await;
        peer_close_with_a_reply(true, true, 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_without_an_outstanding_reply_is_a_clean_end() {
        for udp in [false, true] {
            peer_close_with_a_reply(udp, false, 0).await;
            peer_close_with_a_reply(udp, false, 2).await;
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
            // The pump saw the Close. Do not poll its writer again before EOF.
            assert!(task.as_mut().now_or_never().is_none());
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
