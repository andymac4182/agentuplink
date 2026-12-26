//! Connections that the relay carries and cannot read
//! (docs/end-to-end-encryption.md).  An experiment, and off unless asked for.
//!
//! They arrive as any other stream of the relay's does.  The first bytes tell
//! which one it is: the relay opens a stream of its own for every request that
//! asks for another protocol, so no stream is ever both.

use std::{path::Path, sync::Arc, time::Duration};

use http::{Request, Response};
use http_body_util::BodyExt;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use tunnel_connector::{LoopbackOrigin, TunnelIo, write_channel};
use tunnel_http_bridge::ChannelBody;
use tunnel_sealed::{Machine, PATH, Store};

use super::{Event, Observer, Shared, handler::dial};
use crate::http_forward::HttpBody;

/// For the first bytes of a stream.  The relay opens one when it has a
/// request to send.
const BEGIN: Duration = Duration::from_secs(30);
/// For a relay to take an answer that ends the stream.
const LEAVE: Duration = Duration::from_secs(5);

/// How a TLS connection begins.
const TLS_HANDSHAKE: u8 = 0x16;

/// What a machine does with connections that the relay cannot read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sealing {
    /// The service such a connection leads to.  The relay can move the other
    /// one ([`tunnel_connector::ORIGIN_PATH`]), and never this.
    pub origin: LoopbackOrigin,
    /// Refuse everything else, so that nothing reaches the service on the
    /// relay's word alone.
    pub only: bool,
}

pub(super) struct Sealed {
    machine: Machine,
    only: bool,
    hostname: tokio::sync::watch::Sender<String>,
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
            machine,
            only: sealing.only,
            hostname: tokio::sync::watch::Sender::new(String::new()),
        })
    }

    pub(super) fn only(&self) -> bool {
        self.only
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

async fn refuse(mut io: TunnelIo) {
    const WHY: &str = "This machine only takes connections that the relay cannot read.\n";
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
