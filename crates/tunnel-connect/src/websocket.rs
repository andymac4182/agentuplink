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
    sync::mpsc,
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
}

impl Socket {
    fn new(socket: WebSocket) -> Self {
        let (to_connection, inbound) = mpsc::channel(INBOUND);
        let (outbound, from_connection) = mpsc::channel(OUTBOUND);
        tokio::spawn(pump(socket, to_connection, from_connection));
        Self {
            inbound,
            outbound: PollSender::new(outbound),
        }
    }

    /// The next binary message, or `None` at the end.
    fn poll_message(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Buffer>>> {
        self.inbound.poll_recv(cx).map(Option::transpose)
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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
    }
}

async fn pump(
    socket: WebSocket,
    inbound: mpsc::Sender<io::Result<Buffer>>,
    mut outbound: mpsc::Receiver<Buffer>,
) {
    let (mut sink, mut stream) = socket.split();
    let unheard = AtomicBool::new(false);
    let left = inbound.clone();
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
        left.closed().await;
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
        loop {
            // Room first: a piece that was taken has to be sent.
            ready!(self.socket.poll_ready(cx))?;
            match self.capsules.piece() {
                Ok(Some(Piece::Datagram(payload))) => {
                    ready!(self.socket.poll_send(cx, payload))?;
                }
                Ok(Some(_)) => {}
                Ok(None) => return Poll::Ready(Ok(())),
                Err(error) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
                }
            }
        }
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
        this.capsules.push(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_datagrams(cx))?;
        Poll::Ready(this.socket.flushed())
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_datagrams(cx))?;
        this.socket.close();
        Poll::Ready(Ok(()))
    }
}
