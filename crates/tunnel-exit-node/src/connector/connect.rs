//! The end of a CONNECT: this device dials the target.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use tokio::{
    io::{AsyncRead, AsyncWriteExt, ReadBuf},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::Instant,
};
use tokio_util::sync::{CancellationToken, DropGuard, WaitForCancellationFutureOwned};
use tunnel_connector::{
    BoxError, Capsules, MAX_DATAGRAM, Piece, Protocol, TARGET_HEADER, Target, TunnelIo, datagram,
    reader_body,
};
use tunnel_http_bridge::ChannelBody;

use super::{
    Shared,
    allow::Refused,
    handler::{DIAL_TIMEOUT, QueueBody, SyncBody, empty},
};
use crate::http_forward::{HttpBody, HttpHandlerError};

/// Connections for all who connect through this device, of the streams it
/// takes.  The rest is for its service.
pub(super) const MOST: usize = 40;
/// A UDP exchange has no end of its own.  As long as RFC 4787 asks of a NAT.
const UDP_IDLE: Duration = Duration::from_secs(2 * 60);
/// Answers that wait for the tunnel.  More are dropped, as a network does.
const UDP_QUEUE: usize = 64;

pub(super) async fn open(
    shared: &Arc<Shared>,
    request: Request<ChannelBody>,
) -> Result<Response<HttpBody>, HttpHandlerError> {
    let target = request
        .headers()
        .get(TARGET_HEADER)
        .and_then(|target| target.to_str().ok())
        .and_then(|target| target.parse::<Target>().ok());
    let Some(target) = target else {
        return empty(StatusCode::BAD_REQUEST);
    };
    let Ok(place) = shared.places.clone().try_acquire_owned() else {
        return empty(StatusCode::SERVICE_UNAVAILABLE);
    };
    let rules = shared.rules.borrow().clone();
    let opened = async {
        let addresses = rules
            .addresses(&target)
            .await
            .map_err(|error| match error {
                Refused::NotAllowed => (StatusCode::FORBIDDEN, "not allowed here".to_owned()),
                Refused::NotFound => (StatusCode::BAD_GATEWAY, "no such name".to_owned()),
            })?;
        dial(target.protocol, &addresses)
            .await
            .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))
    };
    let opened = tokio::time::timeout(DIAL_TIMEOUT, opened)
        .await
        .unwrap_or_else(|_| Err((StatusCode::GATEWAY_TIMEOUT, "timed out".to_owned())));
    let socket = match opened {
        Ok(socket) => socket,
        Err((status, why)) => {
            shared.observer.note(&format!("connect {target}: {why}"));
            return empty(status);
        }
    };
    shared.observer.note(&format!("connect {target}: open"));

    // Lives as long as the way back does.  Once the target has closed its side
    // the other one ends too, as Envoy has it: whether it closed one or both
    // cannot be seen from here.
    let ended = CancellationToken::new();
    let open = Open {
        shared: shared.clone(),
        target: target.clone(),
        _place: place,
        _ended: ended.clone().drop_guard(),
    };
    tokio::spawn(end_when_not_allowed(shared.clone(), target, ended.clone()));
    let body = request.into_body();
    Ok(Response::new(match socket {
        Socket::Tcp(socket) => tcp(socket, body, open, ended),
        Socket::Udp(socket) => udp(socket, body, open, ended),
    }))
}

struct Open {
    shared: Arc<Shared>,
    target: Target,
    _place: tokio::sync::OwnedSemaphorePermit,
    _ended: DropGuard,
}

impl Drop for Open {
    fn drop(&mut self) {
        self.shared
            .observer
            .note(&format!("connect {}: closed", self.target));
    }
}

/// End a connection once its owner takes the rule for it away.
async fn end_when_not_allowed(shared: Arc<Shared>, target: Target, ended: CancellationToken) {
    let mut rules = shared.rules.subscribe();
    tokio::select! {
        () = ended.cancelled() => {}
        _ = rules.wait_for(|rules| !rules.allows(&target)) => ended.cancel(),
    }
}

enum Socket {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

/// How long one address of several has before the next one is tried.
const TURN: Duration = Duration::from_millis(1500);

/// The first address that answers.  UDP says nothing until something is sent.
async fn dial(protocol: Protocol, addresses: &[SocketAddr]) -> io::Result<Socket> {
    let mut failed = io::Error::from(io::ErrorKind::AddrNotAvailable);
    for (index, address) in addresses.iter().enumerate() {
        let connected = async {
            match protocol {
                Protocol::Tcp => TcpStream::connect(address).await.map(Socket::Tcp),
                Protocol::Udp => associate(*address).await.map(Socket::Udp),
            }
        };
        let turn = if index + 1 < addresses.len() {
            TURN
        } else {
            DIAL_TIMEOUT
        };
        let socket = tokio::time::timeout(turn, connected)
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        match socket {
            Ok(socket) => return Ok(socket),
            // What the first one said is what a person looks for.
            Err(error) if failed.kind() == io::ErrorKind::AddrNotAvailable => failed = error,
            Err(_) => {}
        }
    }
    Err(failed)
}

/// A socket that hears nobody but the target.
async fn associate(address: SocketAddr) -> io::Result<UdpSocket> {
    let any: SocketAddr = match address {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = tunnel_connector::bind_udp(any).await?;
    socket.connect(address).await?;
    Ok(socket)
}

/// A reader that fails when the connection has to end.
struct Until<R> {
    reader: R,
    ended: Pin<Box<WaitForCancellationFutureOwned>>,
    /// Set once the target has closed its side.
    closed: Arc<AtomicBool>,
    _open: Open,
}

impl<R: AsyncRead + Unpin> AsyncRead for Until<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.ended.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.reader).poll_read(cx, buffer))?;
        if buffer.filled().len() == before {
            self.closed.store(true, Ordering::Release);
        }
        Poll::Ready(Ok(()))
    }
}

fn tcp(socket: TcpStream, body: ChannelBody, open: Open, ended: CancellationToken) -> HttpBody {
    let _ = socket.set_nodelay(true);
    let (from_target, mut to_target) = socket.into_split();
    let (unused, _) = mpsc::channel(1);
    let mut from_client = TunnelIo::new(body, unused);
    let (cut, closed) = (ended.clone(), Arc::new(AtomicBool::new(false)));
    let target_closed = closed.clone();
    tokio::spawn(async move {
        let whole = tokio::select! {
            () = cut.cancelled() => false,
            copied = tokio::io::copy(&mut from_client, &mut to_target) => copied.is_ok(),
        };
        if whole || target_closed.load(Ordering::Acquire) {
            // A client that is done sending may still wait for its answer.
            let _ = to_target.shutdown().await;
            return;
        }
        // An end that nobody meant must not look like one to the target: what
        // it has may be half a file.  So it gets a reset.
        let _ = to_target.as_ref().set_zero_linger();
        // Dropping it would say that it is done.
        to_target.forget();
        cut.cancel();
    });
    SyncBody::boxed(reader_body(Until {
        reader: from_target,
        ended: Box::pin(ended.cancelled_owned()),
        closed,
        _open: open,
    }))
}

fn udp(socket: UdpSocket, mut body: ChannelBody, open: Open, ended: CancellationToken) -> HttpBody {
    let (answers, queue) = mpsc::channel::<Result<Bytes, BoxError>>(UDP_QUEUE);
    tokio::spawn(async move {
        let _open = open;
        let mut capsules = Capsules::default();
        let mut buffer = vec![0; MAX_DATAGRAM];
        let mut idle = std::pin::pin!(tokio::time::sleep(UDP_IDLE));
        loop {
            tokio::select! {
                () = ended.cancelled() => {
                    let _ = answers.try_send(Err("not allowed any more".into()));
                    return;
                }
                () = answers.closed() => return,
                () = &mut idle => return,
                frame = body.frame() => {
                    let Some(Ok(frame)) = frame else { return };
                    let Ok(bytes) = frame.into_data() else { continue };
                    capsules.push(&bytes);
                    loop {
                        match capsules.piece() {
                            // What the network does not take is lost, as ever.
                            Ok(Some(Piece::Datagram(payload))) => {
                                let _ = socket.try_send(&payload);
                            }
                            Ok(Some(_)) => {}
                            Ok(None) => break,
                            Err(error) => {
                                let _ = answers.try_send(Err(error.into()));
                                return;
                            }
                        }
                    }
                }
                received = socket.recv(&mut buffer) => {
                    // An error is about something sent before: nobody listens
                    // there now, and somebody may later.
                    if let Ok(length) = received {
                        let _ = answers.try_send(Ok(datagram(&buffer[..length])));
                    }
                }
            }
            idle.as_mut().reset(Instant::now() + UDP_IDLE);
        }
    });
    QueueBody(queue).boxed()
}
