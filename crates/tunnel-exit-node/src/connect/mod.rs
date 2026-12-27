//! The end of a CONNECT: this device dials the target (docs/connect.md).
//!
//! It comes as an exchange of the HTTP proxy whose two bodies are the
//! connection, for a device that joined by itself and for one with a
//! configuration alike.

mod allow;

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
    sync::{Semaphore, mpsc, watch},
    time::Instant,
};
use tokio_util::sync::{CancellationToken, DropGuard, WaitForCancellationFutureOwned};
use tunnel_connector::{
    BoxError, Capsules, MAX_DATAGRAM, Piece, Protocol, Target, TunnelIo, datagram, reader_body,
};
use tunnel_http_bridge::{BridgeConfig, ChannelBody, websocket};
use tunnel_http_forward::proxy::connect_policies;

pub(crate) use allow::follow;
pub use allow::{Rule, Rules};

use allow::Refused;

use crate::{
    http_forward::{HttpBody, HttpExport, HttpHandlerError},
    stream_body::{QueueBody, SyncBody, empty},
};

/// Connections for all who connect through this device, of the streams it
/// takes.  The rest is for its service.
const MOST: usize = 40;

/// The places of one device, shared by all its services that connect.
#[derive(Clone, Debug)]
pub(crate) struct Places(Arc<Semaphore>);

impl Default for Places {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(MOST)))
    }
}
/// How long a target has to answer.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// A UDP exchange has no end of its own.  As long as RFC 4787 asks of a NAT.
const UDP_IDLE: Duration = Duration::from_secs(2 * 60);
/// Answers that wait for the tunnel.  More are dropped, as a network does.
const UDP_QUEUE: usize = 64;

/// What opens connections, as far as the rules allow.
pub(crate) struct Opener {
    /// They may change while connections are open.
    rules: watch::Receiver<Rules>,
    places: Places,
    /// Told what is opened and what is not.
    note: Box<dyn Fn(&str) + Send + Sync>,
    /// Whatever the rules say, for a device that trusts no relay.
    pub(crate) closed: bool,
}

impl Opener {
    pub(crate) fn new(
        rules: watch::Receiver<Rules>,
        places: Places,
        note: impl Fn(&str) + Send + Sync + 'static,
    ) -> Self {
        Self {
            rules,
            places,
            note: Box::new(note),
            closed: false,
        }
    }

    /// A service that does nothing else.
    pub(crate) fn export(self: Arc<Self>) -> Result<HttpExport, &'static str> {
        let config = websocket::bridge_config(BridgeConfig::default());
        Ok(HttpExport {
            profile: Arc::new(connect_policies()?),
            config: config.map_err(|_| "connect limits are invalid")?,
            handler: Arc::new(move |request| -> crate::http_forward::HttpHandlerFuture {
                let opener = self.clone();
                Box::pin(async move { open(&opener, request).await })
            }),
        })
    }
}

pub(crate) async fn open(
    shared: &Arc<Opener>,
    request: Request<ChannelBody>,
) -> Result<Response<HttpBody>, HttpHandlerError> {
    let target = Target::in_path(request.uri().path()).and_then(|(_, target)| target);
    open_to(shared, target, request.into_body()).await
}

/// Open a connection for whoever is at the other end of `body`.
pub(crate) async fn open_to(
    shared: &Arc<Opener>,
    target: Option<Target>,
    body: ChannelBody,
) -> Result<Response<HttpBody>, HttpHandlerError> {
    let Some(target) = target else {
        return empty(StatusCode::BAD_REQUEST);
    };
    if shared.closed {
        return empty(StatusCode::FORBIDDEN);
    }
    let Ok(place) = shared.places.0.clone().try_acquire_owned() else {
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
            (shared.note)(&format!("connect {target}: {why}"));
            return empty(status);
        }
    };
    (shared.note)(&format!("connect {target}: open"));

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
    Ok(Response::new(match socket {
        Socket::Tcp(socket) => tcp(socket, body, open, ended),
        Socket::Udp(socket) => udp(socket, body, open, ended),
    }))
}

struct Open {
    shared: Arc<Opener>,
    target: Target,
    _place: tokio::sync::OwnedSemaphorePermit,
    _ended: DropGuard,
}

impl Drop for Open {
    fn drop(&mut self) {
        (self.shared.note)(&format!("connect {}: closed", self.target));
    }
}

/// End a connection once its owner takes the rule for it away.
async fn end_when_not_allowed(shared: Arc<Opener>, target: Target, ended: CancellationToken) {
    let mut rules = shared.rules.clone();
    tokio::select! {
        () = ended.cancelled() => {}
        // Rules that nobody can change any more stay as they are.
        Ok(_) = rules.wait_for(|rules| !rules.allows(&target)) => ended.cancel(),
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
    // Until the runtime has seen that it can send, it says that it cannot, and
    // what a client sends at once would be lost.
    socket.writable().await?;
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
    tunnel_connector::keep_asking(&socket);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_first_datagram_can_go_at_once() {
        for _ in 0..50 {
            let target = tunnel_connector::bind_udp((Ipv4Addr::LOCALHOST, 0).into())
                .await
                .unwrap();
            let socket = associate(target.local_addr().unwrap()).await.unwrap();
            assert_eq!(socket.try_send(b"first").unwrap(), 5);
        }
    }
}
