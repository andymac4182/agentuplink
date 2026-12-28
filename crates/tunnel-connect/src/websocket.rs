//! A connection, or datagrams, in the binary messages of a WebSocket.

use std::{
    io,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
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
}

impl Socket {
    fn new(socket: WebSocket) -> Self {
        let (to_connection, inbound) = mpsc::channel(INBOUND);
        let (outbound, from_connection) = mpsc::channel(OUTBOUND);
        // Watching inbound.closed() with a cloned sender would hide EOF
        // from the reader until the writing half also finished.
        let (lifetime, left) = oneshot::channel();
        let (sink, stream) = socket.split();
        tokio::spawn(pump(sink, stream, to_connection, from_connection, left));
        Self {
            inbound,
            outbound: PollSender::new(outbound),
            _lifetime: lifetime,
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
        let sent = self.outbound.send_item(message);
        Poll::Ready(sent.map_err(|_| io::ErrorKind::BrokenPipe.into()))
    }

    /// What was sent is on its way; this says whether there is still one.
    fn flushed(&self) -> io::Result<()> {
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
            if sink.send(message).await.is_err() {
                outbound.close();
                return;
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
        let socket = Socket {
            inbound,
            outbound: PollSender::new(tx),
            _lifetime: oneshot::channel().0,
        };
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
        let task = tokio::spawn(pump(futures_util::sink::drain(), stream, tx, rx, left));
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
                socket: Socket {
                    inbound,
                    outbound: PollSender::new(tx),
                    _lifetime: oneshot::channel().0,
                },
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

    #[tokio::test(start_paused = true)]
    async fn a_peer_close_cannot_accept_a_later_websocket_reply() {
        for reply in [false, true] {
            let (tx, inbound) = mpsc::channel(INBOUND);
            let (outbound, rx) = mpsc::channel(1);
            let (lifetime, left) = oneshot::channel();
            let stream = futures_util::stream::iter([Ok(Message::Close(None))]);
            let mut task = std::pin::pin!(pump(futures_util::sink::drain(), stream, tx, rx, left));
            // The pump saw the Close. Do not poll its writer again before EOF.
            assert!(task.as_mut().now_or_never().is_none());
            assert!(inbound.is_closed());
            let client = Bytes {
                socket: Socket {
                    inbound,
                    outbound: PollSender::new(outbound),
                    _lifetime: lifetime,
                },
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
