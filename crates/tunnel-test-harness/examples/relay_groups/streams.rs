//! What people have open while relays are updated: calls, uploads, downloads
//! and WebSockets, to exits and to machines with T3 Code.  What went wrong is
//! told by kind, and whether the service behind saw a request twice.

use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt, stream};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    body::{Frame, Incoming},
    client::conn::http1 as client,
    server::conn::http1 as server,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, handshake::derive_accept_key, protocol::Role},
};
use tokio_util::sync::CancellationToken;

use super::{
    exits::{Exit, Targets},
    load::reasons,
    run::Outcome,
};

type Body = UnsyncBoxBody<Bytes, Infallible>;

/// Of an upload and of a download, and the pause after each.
const PIECES: usize = 32;
/// Below what a service without settings of its own takes.
const PIECE: usize = 30 * 1_024;
const PAUSE: Duration = Duration::from_millis(60);
const LIMIT: Duration = Duration::from_secs(30);

fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into()).boxed_unsync()
}

/// So many pieces that differ, each after a pause.
fn slowly(pieces: usize) -> Body {
    let pieces = stream::iter(0..pieces).then(|n| async move {
        sleep(PAUSE).await;
        Ok(Frame::data(piece(n)))
    });
    StreamBody::new(pieces).boxed_unsync()
}

fn piece(n: usize) -> Bytes {
    Bytes::from(vec![u8::try_from(n % 251).unwrap_or(0); PIECE])
}

fn sum_of(pieces: usize) -> String {
    let mut sum = Sha256::new();
    for n in 0..pieces {
        sum.update(piece(n));
    }
    hex(&sum.finalize())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The service behind every exit and machine.  It tells which requests began
/// there, by their path.
pub async fn origin(seen: mpsc::UnboundedSender<String>) -> Outcome<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                sleep(Duration::from_millis(20)).await;
                continue;
            };
            let _ = stream.set_nodelay(true);
            let seen = seen.clone();
            let answer = service_fn(move |request| answer(request, seen.clone()));
            let connection = server::Builder::new().serve_connection(TokioIo::new(stream), answer);
            tokio::spawn(connection.with_upgrades());
        }
    });
    Ok(port)
}

async fn answer(
    mut request: Request<Incoming>,
    seen: mpsc::UnboundedSender<String>,
) -> Result<Response<Body>, Infallible> {
    let path = request.uri().path().to_owned();
    let _ = seen.send(path.clone());
    if let Some(key) = request.headers().get(header::SEC_WEBSOCKET_KEY) {
        let accept = derive_accept_key(key.as_bytes());
        let upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            let Ok(upgraded) = upgrade.await else { return };
            let upgraded = TokioIo::new(upgraded);
            let mut socket = WebSocketStream::from_raw_socket(upgraded, Role::Server, None).await;
            while let Some(Ok(message)) = socket.next().await {
                if message.is_text() && socket.send(message).await.is_err() {
                    return;
                }
            }
        });
        let mut response = Response::new(full(""));
        *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        let headers = response.headers_mut();
        headers.insert(
            header::CONNECTION,
            header::HeaderValue::from_static("upgrade"),
        );
        headers.insert(
            header::UPGRADE,
            header::HeaderValue::from_static("websocket"),
        );
        headers.insert(
            header::SEC_WEBSOCKET_ACCEPT,
            accept.parse().expect("an accept key is a header"),
        );
        return Ok(response);
    }
    if request.method() == Method::POST {
        let mut sum = Sha256::new();
        let mut body = request.into_body();
        while let Some(frame) = body.frame().await {
            let Ok(frame) = frame else {
                // The caller must not take this for an answer to all of it.
                return Ok(Response::new(full("cut")));
            };
            if let Some(data) = frame.data_ref() {
                sum.update(data);
            }
        }
        return Ok(Response::new(full(hex(&sum.finalize()))));
    }
    if path.starts_with("/download/") {
        return Ok(Response::new(slowly(PIECES)));
    }
    Ok(Response::new(full(path)))
}

/// How a kind of caller reaches what it calls.
#[derive(Clone)]
pub enum Front {
    /// Exits behind the relays' own listeners, through a load balancer.
    Exits {
        relays: Vec<SocketAddr>,
        targets: Arc<Targets>,
        exits: Vec<Arc<Exit>>,
        service: String,
        token: String,
        tls: Arc<rustls::ClientConfig>,
    },
    /// Machines by their public names, all at one port.
    Machines {
        port: u16,
        names: Vec<String>,
        tls: Arc<rustls::ClientConfig>,
    },
}

impl Front {
    fn name(&self) -> &'static str {
        match self {
            Self::Exits { .. } => "exit",
            Self::Machines { .. } => "t3",
        }
    }

    async fn connect(&self, which: usize) -> Result<client::SendRequest<Body>, String> {
        let (address, name, tls) = match self {
            Self::Exits {
                relays,
                targets,
                tls,
                ..
            } => {
                let relay = targets.any().ok_or("no relay")?;
                (relays[relay], "localhost".to_owned(), tls)
            }
            Self::Machines { port, names, tls } => {
                let address = SocketAddr::from(([127, 0, 0, 1], *port));
                (address, names[which % names.len()].clone(), tls)
            }
        };
        let open = async {
            let stream = TcpStream::connect(address).await?;
            stream.set_nodelay(true)?;
            let name = name.try_into().map_err(std::io::Error::other)?;
            let stream = tokio_rustls::TlsConnector::from(tls.clone())
                .connect(name, stream)
                .await?;
            let (sender, connection) = client::handshake(TokioIo::new(stream))
                .await
                .map_err(std::io::Error::other)?;
            tokio::spawn(connection.with_upgrades());
            Ok::<_, std::io::Error>(sender)
        };
        match timeout(Duration::from_secs(5), open).await {
            Ok(Ok(sender)) => Ok(sender),
            Ok(Err(error)) => Err(format!("not connected: {:?}", error.kind())),
            Err(_) => Err("not connected in 5 s".to_owned()),
        }
    }

    fn request(&self, which: usize, method: Method, path: &str) -> http::request::Builder {
        let request = Request::builder().method(method).uri(path);
        match self {
            Self::Exits {
                exits,
                service,
                token,
                ..
            } => request
                .header(header::HOST, "localhost")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-service-id", service)
                .header(
                    "x-exit-node-id",
                    exits[which % exits.len()].device.to_string(),
                ),
            Self::Machines { port, names, .. } => {
                let name = &names[which % names.len()];
                request.header(header::HOST, format!("{name}:{port}"))
            }
        }
    }
}

/// One thing done, or a WebSocket that opened, failed to or was cut.
pub struct Done {
    what: String,
    began: u64,
    at: u64,
    /// Empty when all was well.
    wrong: String,
}

/// Those that go on until told to stop.
pub struct Users {
    pub start: Instant,
    pub done: mpsc::UnboundedSender<Done>,
}

impl Users {
    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(0)
    }

    fn tell(&self, front: &Front, kind: &str, began: u64, wrong: String) {
        let _ = self.done.send(Done {
            what: format!("{} {kind}", front.name()),
            began,
            at: self.now(),
            wrong,
        });
    }

    /// One after the other, a new connection each.
    pub async fn repeat(
        self: Arc<Self>,
        front: Front,
        which: usize,
        kind: &'static str,
        stop: CancellationToken,
    ) {
        while !stop.is_cancelled() {
            let began = self.now();
            let done = timeout(LIMIT, once(&front, which, kind)).await;
            let wrong = match done {
                Ok(Ok(())) => String::new(),
                Ok(Err(wrong)) => wrong,
                Err(_) => "no end in 30 s".to_owned(),
            };
            self.tell(&front, kind, began, wrong);
            sleep(Duration::from_millis(100)).await;
        }
    }

    /// A WebSocket that asks something every 200 ms and is opened again when
    /// it ends, as an app does.
    pub async fn socket(self: Arc<Self>, front: Front, which: usize, stop: CancellationToken) {
        while !stop.is_cancelled() {
            let began = self.now();
            let opened = timeout(Duration::from_secs(10), open(&front, which)).await;
            let mut socket = match opened.unwrap_or_else(|_| Err("no answer in 10 s".to_owned())) {
                Ok(socket) => socket,
                Err(wrong) => {
                    self.tell(&front, "socket open", began, wrong);
                    sleep(Duration::from_millis(250)).await;
                    continue;
                }
            };
            self.tell(&front, "socket open", began, String::new());
            let mut number = 0_u64;
            let wrong = loop {
                if stop.is_cancelled() {
                    let _ = timeout(Duration::from_secs(1), socket.close(None)).await;
                    return;
                }
                number += 1;
                let asked = Message::text(number.to_string());
                if let Err(error) = socket.send(asked.clone()).await {
                    break format!("send: {error}");
                }
                match timeout(Duration::from_secs(5), socket.next()).await {
                    Ok(Some(Ok(answer))) if answer == asked => {}
                    Ok(Some(Ok(Message::Close(why)))) => {
                        break why.map_or("closed".to_owned(), |why| format!("closed {why}"));
                    }
                    Ok(Some(Ok(_))) => break "WRONG answer".to_owned(),
                    Ok(Some(Err(error))) => break format!("receive: {error}"),
                    Ok(None) => break "ended".to_owned(),
                    Err(_) => break "silent for 5 s".to_owned(),
                }
                sleep(Duration::from_millis(200)).await;
            };
            self.tell(&front, "socket", began, wrong);
        }
    }
}

async fn refused(answer: Response<Incoming>) -> String {
    let status = answer.status().as_u16();
    let body = answer.into_body().collect().await;
    let body = body.map(http_body_util::Collected::to_bytes);
    let body = serde_json::from_slice(&body.unwrap_or_default()).unwrap_or_default();
    format!("{status} {}", reasons(&body).join(" "))
}

async fn once(front: &Front, which: usize, kind: &str) -> Result<(), String> {
    let id = uuid::Uuid::new_v4().simple();
    let path = format!("/{kind}/{id}");
    let mut sender = front.connect(which).await?;
    let (method, body) = match kind {
        "upload" => (Method::POST, slowly(PIECES)),
        _ => (Method::GET, full("")),
    };
    let request = front.request(which, method, &path).body(body);
    let answer = sender.send_request(request.map_err(|error| error.to_string())?);
    let answer = answer.await.map_err(|_| "cut before an answer")?;
    if answer.status() != StatusCode::OK {
        return Err(refused(answer).await);
    }
    let body = answer.into_body().collect().await;
    let body = body.map_err(|_| "answer cut")?.to_bytes();
    let right = match kind {
        "upload" => body == sum_of(PIECES),
        "download" => hex(&Sha256::digest(&body)) == sum_of(PIECES),
        _ => body == path,
    };
    if right {
        Ok(())
    } else if body == "cut" {
        Err("upload cut, and answered".to_owned())
    } else {
        Err(format!("WRONG: {} bytes with 200", body.len()))
    }
}

async fn open(
    front: &Front,
    which: usize,
) -> Result<WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>, String> {
    let mut sender = front.connect(which).await?;
    let id = uuid::Uuid::new_v4().simple();
    let request = front
        .request(which, Method::GET, &format!("/socket/{id}"))
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(
            header::SEC_WEBSOCKET_KEY,
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .body(full(""))
        .map_err(|error| error.to_string())?;
    let mut answer = sender
        .send_request(request)
        .await
        .map_err(|_| "cut before an answer")?;
    if answer.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(refused(answer).await);
    }
    let upgraded = hyper::upgrade::on(&mut answer).await;
    let upgraded = TokioIo::new(upgraded.map_err(|error| error.to_string())?);
    Ok(WebSocketStream::from_raw_socket(upgraded, Role::Client, None).await)
}

fn spread(mut all: Vec<u64>) -> [u64; 3] {
    all.sort_unstable();
    let at = |percent: usize| {
        let index = (all.len() * percent).div_ceil(100).saturating_sub(1);
        all.get(index).copied().unwrap_or(0)
    };
    [at(50), at(95), at(100)]
}

/// By kind: how many, what went wrong, in which seconds since `from`, and for
/// each upload or download cut, when that was and how long it had run.
pub fn summary(done: &[Done], from: u64, to: u64) -> serde_json::Value {
    let mut kinds: BTreeMap<&str, Vec<&Done>> = BTreeMap::new();
    for one in done.iter().filter(|it| (from..to).contains(&it.at)) {
        kinds.entry(&one.what).or_default().push(one);
    }
    let of = |all: &Vec<&Done>| {
        let mut wrong: BTreeMap<&str, usize> = BTreeMap::new();
        let mut seconds: BTreeMap<u64, usize> = BTreeMap::new();
        let mut cut: Vec<[u64; 2]> = Vec::new();
        for one in all.iter().filter(|it| !it.wrong.is_empty()) {
            *wrong.entry(&one.wrong).or_default() += 1;
            *seconds.entry((one.at - from) / 1_000).or_default() += 1;
            if one.what.ends_with("load") {
                cut.push([one.at - from, one.at - one.began]);
            }
        }
        let well = all.iter().filter(|it| it.wrong.is_empty());
        let took = well.map(|it| it.at - it.began).collect::<Vec<_>>();
        serde_json::json!({"all": all.len(), "well": took.len(), "wrong": wrong,
            "wrong_in_second": seconds, "wrong_at_and_took_ms": cut, "ms_p50_p95_max": spread(took)})
    };
    kinds
        .iter()
        .map(|(what, all)| ((*what).to_owned(), of(all)))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// Paths that the service behind saw more than once.
pub fn twice(seen: &mut mpsc::UnboundedReceiver<String>) -> serde_json::Value {
    let mut counts: HashMap<String, usize> = HashMap::new();
    while let Ok(path) = seen.try_recv() {
        *counts.entry(path).or_default() += 1;
    }
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let all = counts.len();
    for (path, _) in counts.iter().filter(|(_, count)| **count > 1) {
        let kind = path.split('/').nth(1).unwrap_or("").to_owned();
        *kinds.entry(kind).or_default() += 1;
    }
    serde_json::json!({"requests_seen": all, "seen_twice": kinds})
}
