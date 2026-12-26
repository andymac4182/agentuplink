//! Connections that the relay carries and cannot read
//! (docs/end-to-end-encryption.md).  An experiment, and off unless asked for.
//!
//! They arrive as any other stream of the relay's does.  The first bytes tell
//! which one it is: the relay opens a stream of its own for every request that
//! asks for another protocol, so no stream is ever both.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::{OnceCell, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_util::task::AbortOnDropHandle;
use tunnel_connector::{Door, LoopbackOrigin, TunnelIo, write_channel};
use tunnel_http_bridge::ChannelBody;
use tunnel_sealed::{Machine, PATH, Store};

use super::{
    Event, Observer, Shared,
    direct::{self, Direct},
    handler::dial,
};
use crate::http_forward::HttpBody;

/// For the first bytes of a stream.  The relay opens one when it has a
/// request to send.
const BEGIN: Duration = Duration::from_secs(30);
/// For a relay to take an answer that ends the stream.
const LEAVE: Duration = Duration::from_secs(5);

/// How soon the relay hears that a removed app's tickets are nobody's.
const CHECK_DOOR: Duration = Duration::from_secs(5);
/// It forgets what it does not hear again.
const TELL_AGAIN: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// After a relay that could not be told.
pub(super) const TRY_AGAIN: Duration = Duration::from_secs(60);

/// How a TLS connection begins.
const TLS_HANDSHAKE: u8 = 0x16;

/// What a machine does with connections that the relay cannot read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sealing {
    /// The service such a connection leads to.  The relay can move the other
    /// one ([`tunnel_connector::ORIGIN_PATH`]), and never this.
    pub origin: LoopbackOrigin,
    /// Refuse everything else, so that nothing reaches the service on the
    /// relay's word alone.
    pub only: bool,
    /// Take them at an address of this machine too.  The relay hears nothing
    /// of it.
    pub direct: Option<Direct>,
}

/// What a caller gets where only sealed connections are taken.
const WHY: &str = "This machine only takes connections that the relay cannot read.\n";

pub(super) struct Sealed {
    machine: Arc<Machine>,
    only: bool,
    direct: Option<Direct>,
    hostname: watch::Sender<String>,
    /// Where the HTTP proxy leads such a connection, once it needs to.
    door: OnceCell<(LoopbackOrigin, AbortOnDropHandle<()>)>,
}

impl Sealed {
    pub(super) async fn open(
        sealing: Sealing,
        state: &Path,
        observer: Arc<dyn Observer>,
    ) -> Result<Self, String> {
        let store = Store::in_state(state);
        let hears = observer.clone();
        let opening = move || {
            Machine::open(store, sealing.origin, move |app| {
                hears.event(&Event::AppApproved {
                    id: app.id.map(|id| id.to_string()).unwrap_or_default(),
                    name: app.name.clone(),
                });
            })
        };
        let machine = tokio::task::spawn_blocking(opening)
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| format!("the key for sealed connections: {error}"))?;
        observer.event(&Event::Sealed {
            key: machine.fingerprint().to_string(),
            only: sealing.only,
        });
        Ok(Self {
            machine: Arc::new(machine),
            only: sealing.only,
            direct: sealing.direct,
            hostname: watch::Sender::new(String::new()),
            door: OnceCell::new(),
        })
    }

    pub(super) fn only(&self) -> bool {
        self.only
    }

    /// Take the connections that come to this machine itself, until it is
    /// dropped.
    pub(super) async fn serve_directly(&self, observer: &dyn Observer) {
        let Some(direct) = &self.direct else {
            // Invites are not to name an address that an earlier run had.  An
            // app that is told of one all the same goes by the relay.
            let _ = self.machine.at_directly(Vec::new()).await;
            return std::future::pending().await;
        };
        direct::serve(direct, &self.machine, observer).await;
    }

    /// The machine's public name, from the relay.  An app that is led
    /// elsewhere by it finds no machine with the right key there.
    pub(super) async fn at(&self, hostname: &str) -> std::io::Result<()> {
        if *self.hostname.borrow() != hostname {
            self.machine.at(hostname).await?;
            self.hostname.send_replace(hostname.to_owned());
        }
        Ok(())
    }

    /// What the relay is to know this machine's tickets by, once that is
    /// something else than what it was `told`, or once that is long ago.
    pub(super) async fn door_to_tell(&self, told: Option<&(Door, Instant)>) -> Door {
        loop {
            let known = told.filter(|(_, at)| at.elapsed() < TELL_AGAIN);
            if let Ok(door) = self.machine.door().await
                && known.is_none_or(|(known, _)| *known != door)
            {
                return door;
            }
            tokio::time::sleep(CHECK_DOOR).await;
        }
    }

    /// An address on this machine that takes sealed connections, for the HTTP
    /// proxy, which hands requests on by address.  Whoever else finds it gets
    /// no further than a stranger on the internet.
    pub(super) async fn door(&self) -> std::io::Result<LoopbackOrigin> {
        let open = || async {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
            let port = listener.local_addr()?.port();
            let origin = LoopbackOrigin::new("127.0.0.1", port).map_err(std::io::Error::other)?;
            let (machine, hostname) = (self.machine.clone(), self.hostname.subscribe());
            let serving = tokio::spawn(async move {
                // They end with this machine's connector.
                let mut open = JoinSet::new();
                loop {
                    let accepted = tokio::select! {
                        accepted = listener.accept() => accepted,
                        Some(_) = open.join_next() => continue,
                    };
                    let Ok((socket, _)) = accepted else {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    let _ = socket.set_nodelay(true);
                    let (machine, hostname) = (machine.clone(), hostname.borrow().clone());
                    open.spawn(async move {
                        let _ = machine.serve_websocket(socket, &hostname).await;
                    });
                }
            });
            Ok::<_, std::io::Error>((origin, AbortOnDropHandle::new(serving)))
        };
        self.door
            .get_or_try_init(open)
            .await
            .map(|(origin, _)| *origin)
    }
}

/// Whether a request of its own asks for a sealed connection.
pub(super) fn is_sealed<B>(request: &Request<B>) -> bool {
    request.method() == http::Method::GET && request.uri().path() == PATH
}

/// The answer to any other request where only those are taken.
pub(super) fn refusal(mut unread: ChannelBody) -> Response<HttpBody> {
    // A body that is dropped early takes the answer with it.
    let rest = async move { while let Some(Ok(_)) = unread.frame().await {} };
    tokio::spawn(timeout(LEAVE, rest));
    let body = Full::new(Bytes::from_static(WHY.as_bytes()));
    let mut answer = Response::new(body.map_err(|never| match never {}).boxed());
    *answer.status_mut() = StatusCode::FORBIDDEN;
    let headers = answer.headers_mut();
    let text = http::HeaderValue::from_static("text/plain; charset=UTF-8");
    headers.insert(header::CONTENT_TYPE, text);
    let store = http::HeaderValue::from_static("no-store");
    headers.insert(header::CACHE_CONTROL, store);
    answer
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    /// The WebSocket at [`PATH`].
    WebSocket,
    /// TLS that the relay passes through by its server name.
    Tls,
    /// What the relay can read.
    Plain,
}

/// `None` until the bytes so far can only be one of them.
fn kind(first: &[u8]) -> Option<Kind> {
    if first.first() == Some(&TLS_HANDSHAKE) {
        return Some(Kind::Tls);
    }
    let wanted = ["GET ", PATH, " HTTP/1.1\r\n"].concat();
    let both = first.len().min(wanted.len());
    if first[..both] != wanted.as_bytes()[..both] {
        return Some(Kind::Plain);
    }
    (both == wanted.len()).then_some(Kind::WebSocket)
}

/// Take a stream before it is known what it is.  A service that cannot be
/// reached then closes it without a byte, which the relay takes for the same.
pub(super) fn open_stream(
    shared: Arc<Shared>,
    request: Request<ChannelBody>,
) -> Response<HttpBody> {
    let (writer, body) = write_channel();
    let io = TunnelIo::new(request.into_body(), writer);
    tokio::spawn(async move { serve(&shared, io).await });
    Response::new(body.boxed())
}

async fn serve(shared: &Shared, mut io: TunnelIo) {
    let Some(sealed) = &shared.sealed else {
        return;
    };
    let Ok(Some((kind, first))) = timeout(BEGIN, begin(&mut io)).await else {
        return;
    };
    let hostname = sealed.hostname.borrow().clone();
    match kind {
        Kind::Plain if sealed.only => {
            let _ = timeout(LEAVE, refuse(io)).await;
        }
        Kind::Plain => {
            let origin = *shared.origin.borrow();
            let Some(origin) = origin else { return };
            if let Some(mut service) = dial(shared, origin).await
                && service.write_all(&first).await.is_ok()
            {
                let _ = tokio::io::copy_bidirectional(&mut io, &mut service).await;
            }
        }
        Kind::WebSocket | Kind::Tls => {
            let (read, write) = tokio::io::split(io);
            let io = tokio::io::join(std::io::Cursor::new(first).chain(read), write);
            // How it ended is the app's to tell.  A line here for each would
            // let a stranger fill a disk.
            let _ = match kind {
                Kind::Tls => sealed.machine.serve_tls(io, &hostname).await,
                _ => sealed.machine.serve_websocket(io, &hostname).await,
            };
        }
    }
}

/// Which one it is, and the bytes that told.  `None` when it ended before.
async fn begin(io: &mut (impl AsyncRead + Unpin)) -> Option<(Kind, Vec<u8>)> {
    let mut first = Vec::new();
    loop {
        if let Some(kind) = kind(&first) {
            return Some((kind, first));
        }
        match io.read_buf(&mut first).await {
            Ok(1..) => {}
            Ok(0) | Err(_) => return None,
        }
    }
}

async fn refuse(mut io: impl AsyncRead + AsyncWrite + Unpin) {
    let answer = format!(
        "HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain; charset=UTF-8\r\n\
         cache-control: no-store\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{WHY}",
        WHY.len()
    );
    if io.write_all(answer.as_bytes()).await.is_ok() {
        let _ = io.shutdown().await;
        // A stream that is dropped early takes the answer with it.
        let _ = tokio::io::copy(&mut io, &mut tokio::io::sink()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_bytes_tell_what_a_stream_is() {
        let asked = format!("GET {PATH} HTTP/1.1\r\nhost: a\r\n");
        for (first, expected) in [
            ("", None),
            ("G", None),
            ("GET /agentuplink/sealed/0", None),
            (&*asked, Some(Kind::WebSocket)),
            ("GET / HTTP/1.1\r\n", Some(Kind::Plain)),
            ("POST /agentuplink/sealed/0 HTTP/1.1\r\n", Some(Kind::Plain)),
            ("GET /agentuplink/sealed/01 HTTP/1.1\r\n", Some(Kind::Plain)),
            (
                "GET /agentuplink/sealed/0?x HTTP/1.1\r\n",
                Some(Kind::Plain),
            ),
            ("\u{16}\u{3}", Some(Kind::Tls)),
        ] {
            assert_eq!(kind(first.as_bytes()), expected, "{first:?}");
        }
    }
}
