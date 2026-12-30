//! What people have open while relays are updated: calls, uploads, downloads
//! and WebSockets, to exits and to machines with T3 Code.  What went wrong is
//! told by kind, and whether the service behind saw a request twice.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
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
    net::TcpStream,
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
    load::{self, Sample, reasons},
    run::Outcome,
    script::Witness,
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
pub async fn origin(witness: Witness, rolling: bool) -> Outcome<load::Origin> {
    load::listen(rolling, move |stream, closing| {
        let witness = witness.clone();
        async move {
            let answer = service_fn(move |request| answer(request, witness.clone()));
            let connection = server::Builder::new()
                .half_close(rolling)
                .serve_connection(TokioIo::new(stream), answer)
                .with_upgrades();
            tokio::pin!(connection);
            tokio::select! {
                biased;
                _ = &mut connection => {}
                () = closing.cancelled() => {
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
        }
    })
    .await
}

async fn answer(
    mut request: Request<Incoming>,
    witness: Witness,
) -> Result<Response<Body>, Infallible> {
    let path = request.uri().path().to_owned();
    witness.served(&path, 0);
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
        let relay = match self {
            Self::Exits { targets, .. } => targets.any().ok_or("no relay")?,
            Self::Machines { .. } => which,
        };
        self.connect_at(relay, which).await
    }

    async fn connect_at(
        &self,
        relay: usize,
        which: usize,
    ) -> Result<client::SendRequest<Body>, String> {
        let (address, name, tls) = match self {
            Self::Exits { relays, tls, .. } => {
                let address = *relays.get(relay).ok_or("no relay")?;
                (address, "localhost".to_owned(), tls)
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
        self.request_as(which, method, path, None)
    }

    fn request_as(
        &self,
        which: usize,
        method: Method,
        path: &str,
        token: Option<&str>,
    ) -> http::request::Builder {
        let request = Request::builder().method(method).uri(path);
        match self {
            Self::Exits {
                exits,
                service,
                token: default_token,
                ..
            } => request
                .header(header::HOST, "localhost")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", token.unwrap_or(default_token.as_str())),
                )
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

/// Send one authenticated request through an explicitly selected relay and
/// require the synthetic origin to echo the exact path.  The caller chooses a
/// relay different from the exit's recorded owner to exercise peer routing.
pub async fn probe_admitted(front: &Front, ingress: usize, exit: usize) -> Result<String, String> {
    let path = format!("/mixed-relay-acceptance/{}", uuid::Uuid::new_v4().simple());
    let mut sender = front.connect_at(ingress, exit).await?;
    let request = front
        .request(exit, Method::GET, &path)
        .body(full(""))
        .map_err(|error| error.to_string())?;
    let answer = sender
        .send_request(request)
        .await
        .map_err(|_| "admitted request ended before an HTTP response".to_owned())?;
    if answer.status() != StatusCode::OK {
        return Err(format!(
            "admitted request returned HTTP {}",
            answer.status().as_u16()
        ));
    }
    let body = answer
        .into_body()
        .collect()
        .await
        .map_err(|_| "admitted response body was cut".to_owned())?
        .to_bytes();
    if body.as_ref() != path.as_bytes() {
        return Err("admitted request did not return the synthetic echo".to_owned());
    }
    Ok(path)
}

/// Use a valid tenant identity without a grant and require the catalog-backed
/// admission path to refuse the operation before it reaches the echo origin.
pub async fn probe_denied(
    front: &Front,
    ingress: usize,
    exit: usize,
    token: &str,
) -> Result<(String, u16), String> {
    let path = format!("/mixed-relay-denied/{}", uuid::Uuid::new_v4().simple());
    let mut sender = front.connect_at(ingress, exit).await?;
    let request = front
        .request_as(exit, Method::GET, &path, Some(token))
        .body(full(""))
        .map_err(|error| error.to_string())?;
    let answer = sender
        .send_request(request)
        .await
        .map_err(|_| "denied request ended before an HTTP response".to_owned())?;
    let status = answer.status().as_u16();
    if !matches!(status, 403 | 404) {
        return Err(format!(
            "ungranted tenant member returned unexpected HTTP {status}"
        ));
    }
    let _ = answer.into_body().collect().await;
    Ok((path, status))
}

/// One thing done, or a WebSocket that opened, failed to or was cut.
pub struct Done {
    what: String,
    /// The handshake has a request path. A later socket cut is not a second request.
    path: Option<String>,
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

    fn tell(&self, front: &Front, kind: &str, began: u64, path: Option<String>, wrong: String) {
        let _ = self.done.send(Done {
            what: format!("{} {kind}", front.name()),
            path,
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
            let path = format!("/{kind}/{}", uuid::Uuid::new_v4().simple());
            let done = timeout(LIMIT, once(&front, which, kind, &path)).await;
            let wrong = match done {
                Ok(Ok(())) => String::new(),
                Ok(Err(wrong)) => wrong,
                Err(_) => "no end in 30 s".to_owned(),
            };
            self.tell(&front, kind, began, Some(path), wrong);
            sleep(Duration::from_millis(100)).await;
        }
    }

    /// A WebSocket that asks something every 200 ms and is opened again when
    /// it ends, as an app does.
    pub async fn socket(self: Arc<Self>, front: Front, which: usize, stop: CancellationToken) {
        while !stop.is_cancelled() {
            let began = self.now();
            let path = format!("/socket/{}", uuid::Uuid::new_v4().simple());
            let opened = timeout(Duration::from_secs(10), open(&front, which, &path)).await;
            let mut socket = match opened.unwrap_or_else(|_| Err("no answer in 10 s".to_owned())) {
                Ok(socket) => socket,
                Err(wrong) => {
                    self.tell(&front, "socket open", began, Some(path), wrong);
                    sleep(Duration::from_millis(250)).await;
                    continue;
                }
            };
            self.tell(&front, "socket open", began, Some(path), String::new());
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
            self.tell(&front, "socket", began, None, wrong);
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

async fn once(front: &Front, which: usize, kind: &str, path: &str) -> Result<(), String> {
    let mut sender = front.connect(which).await?;
    let (method, body) = match kind {
        "upload" => (Method::POST, slowly(PIECES)),
        _ => (Method::GET, full("")),
    };
    let request = front.request(which, method, path).body(body);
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
        _ => body.as_ref() == path.as_bytes(),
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
    path: &str,
) -> Result<WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>, String> {
    let mut sender = front.connect(which).await?;
    let request = front
        .request(which, Method::GET, path)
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

/// Compare service deliveries with the caller's own verified request paths.
/// A receipt records arrival at the service. Completion is checked by the caller.
/// Include successful warmup requests too, so an unrelated path cannot stand
/// in for a measured call and a duplicate is caught across interval boundaries.
pub fn service_receipts(
    counts: HashMap<String, usize>,
    samples: &[Sample],
    done: &[Done],
    rolling: Option<&mut Vec<String>>,
) -> serde_json::Value {
    let mut twice = BTreeMap::new();
    for (path, _) in counts.iter().filter(|(_, n)| **n > 1) {
        let kind = path.split('/').nth(1).unwrap_or("");
        let kind = match kind {
            "call" | "upload" | "download" | "socket" => kind,
            _ if rolling.is_some() => "forward",
            _ => kind,
        };
        *twice.entry(kind).or_insert(0_usize) += 1;
    }
    let mut report = serde_json::json!({"requests_seen": counts.len(), "seen_twice": twice});
    let Some(failures) = rolling else {
        return report;
    };
    let forwards = samples
        .iter()
        .filter(|it| it.status == 200)
        .map(|it| it.path.as_str());
    let users = done
        .iter()
        .filter(|it| it.wrong.is_empty())
        .filter_map(|it| it.path.as_deref());
    let mut expected = HashSet::new();
    let mut repeated = 0_usize;
    for path in forwards.chain(users) {
        if !expected.insert(path) {
            repeated += 1;
        }
    }
    let missing = expected
        .iter()
        .filter(|path| !counts.contains_key(**path))
        .count();
    let unexpected = counts
        .keys()
        .filter(|path| !expected.contains(path.as_str()))
        .count();
    report["successful_requests"] = (expected.len() + repeated).into();
    report["repeated_ids"] = repeated.into();
    report["missing"] = missing.into();
    report["unexpected"] = unexpected.into();
    if counts.is_empty() {
        failures.push("no service receipts".to_owned());
    }
    if !twice.is_empty() {
        failures.push("service received duplicate requests".to_owned());
    }
    if repeated > 0 || missing > 0 || unexpected > 0 {
        failures.push(format!(
            "service receipt mismatch ({repeated} repeated ids, {missing} missing, {unexpected} unexpected)"
        ));
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(path: &str) -> Sample {
        Sample {
            group: 0,
            relay: 0,
            exit: 1,
            offered_at: 0,
            at: 1,
            micros: 1_000,
            status: 200,
            refusal: String::new(),
            path: path.to_owned(),
        }
    }

    async fn delivered(paths: &[&str]) -> HashMap<String, usize> {
        let log = super::super::script::WitnessLog::to("", true).expect("start collector");
        for path in paths {
            log.witness.served(path, 0);
        }
        let (counts, result) = log
            .finish(tokio::time::Instant::now() + Duration::from_secs(1))
            .await;
        result.expect("collect receipts");
        counts
    }

    #[tokio::test]
    async fn witness_joins_a_delayed_duplicate_before_sealing_the_file_and_counts() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = dir.path().join("duplicate.witness");
        let mut log =
            super::super::script::WitnessLog::to(path.to_str().expect("path"), true).expect("log");
        let request = "/abcd/1/0/1";
        log.witness.served(request, 0);
        let entered = CancellationToken::new();
        let release = CancellationToken::new();
        let draining = CancellationToken::new();
        let origin = load::listen(false, {
            let witness = log.witness.clone();
            let entered = entered.clone();
            let release = release.clone();
            let draining = draining.clone();
            move |_stream, closing| {
                let draining = draining.clone();
                let entered = entered.clone();
                let release = release.clone();
                let witness = witness.clone();
                async move {
                    entered.cancel();
                    closing.cancelled().await;
                    draining.cancel();
                    release.cancelled().await;
                    witness.served(request, 0);
                }
            }
        })
        .await
        .expect("origin");
        let port = log.observe(origin);
        let _client = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        tokio::time::timeout_at(deadline, entered.cancelled())
            .await
            .expect("accepted");
        let finish = log.finish(deadline);
        tokio::pin!(finish);
        tokio::select! {
            _ = &mut finish => panic!("sealed while a handler was still running"),
            () = draining.cancelled() => {}
        }
        assert!(futures_util::poll!(&mut finish).is_pending());
        release.cancel();
        let (counts, result) = finish.await;
        result.expect("joined");
        assert_eq!(counts[request], 2);
        let lines = std::fs::read_to_string(path).expect("file");
        assert_eq!(lines.lines().count(), 2);
        for line in lines.lines() {
            let row: serde_json::Value = serde_json::from_str(line).expect("receipt");
            assert_eq!(row[1], "served");
            assert_eq!(row[2], request);
        }
        let mut failures = Vec::new();
        let report = service_receipts(counts, &[call(request)], &[], Some(&mut failures));
        assert_eq!(report["seen_twice"]["forward"], 1);
        assert!(!failures.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn witness_drains_a_written_duplicate_still_in_the_accept_queue() {
        use std::io::Write;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for users in [false, true] {
            let mut log = super::super::script::WitnessLog::to("", true).expect("collector");
            let service = if users {
                origin(log.witness.clone(), true).await
            } else {
                load::origin(Arc::default(), log.witness.clone(), 0, true).await
            }
            .expect("origin");
            let address: SocketAddr = ([127, 0, 0, 1], log.observe(service)).into();
            let path = "/abcd/1/0/1";
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let budget = Duration::from_secs(5);
            let mut first = TcpStream::connect(address).await.expect("connect");
            first.write_all(request.as_bytes()).await.expect("request");
            first.shutdown().await.expect("first request complete");
            let mut reply = Vec::new();
            timeout(budget, first.read_to_end(&mut reply))
                .await
                .expect("in time")
                .expect("reply");
            assert!(reply.ends_with(path.as_bytes()));

            // No await on this current-thread runtime between the second
            // connect and the first poll of finish. The listener cannot
            // accept the duplicate before shutdown becomes ready.
            let mut duplicate =
                std::net::TcpStream::connect_timeout(&address, budget).expect("duplicate");
            duplicate
                .set_write_timeout(Some(budget))
                .expect("bound write");
            duplicate
                .write_all(request.as_bytes())
                .expect("queued request");
            duplicate
                .shutdown(std::net::Shutdown::Write)
                .expect("sender stopped");
            let (counts, result) = log.finish(tokio::time::Instant::now() + budget).await;
            result.expect("backlog drained");
            assert_eq!(counts[path], 2, "users={users}");
            let mut failures = Vec::new();
            let report = service_receipts(counts, &[call(path)], &[], Some(&mut failures));
            assert_eq!(report["seen_twice"]["forward"], 1);
            assert!(!failures.is_empty());
        }
    }

    #[tokio::test]
    async fn witness_fails_a_stuck_origin_at_the_shared_deadline() {
        let mut log = super::super::script::WitnessLog::to("", true).expect("log");
        let entered = CancellationToken::new();
        let origin = load::listen(false, {
            let entered = entered.clone();
            move |_stream, _closing| {
                entered.cancel();
                std::future::pending()
            }
        })
        .await
        .expect("origin");
        let port = log.observe(origin);
        let _client = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect");
        timeout(Duration::from_secs(5), entered.cancelled())
            .await
            .expect("accepted");
        tokio::time::pause();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        let error = log.finish(deadline).await.1.expect_err("stuck producer");
        assert!(error.contains("origin handlers timed out"), "{error}");
        assert!(
            (deadline..deadline + Duration::from_millis(2)).contains(&tokio::time::Instant::now())
        );
    }

    #[tokio::test]
    async fn rolling_forward_receipts_match_every_path_once_without_users() {
        let a = "/abcd/1/0/1";
        let b = "/abcd/2/0/1";
        let calls = [call(a), call(b)];
        for (paths, missing, unexpected, duplicates) in [
            (vec![b, a], 0, 0, 0),
            (vec![a], 1, 0, 0),
            (vec![a, "/unrelated"], 1, 1, 0),
            (vec![a, b, b], 0, 0, 1),
            (vec![], 2, 0, 0),
        ] {
            let mut failures = Vec::new();
            let service =
                service_receipts(delivered(&paths).await, &calls, &[], Some(&mut failures));
            assert_eq!(service["missing"], missing);
            assert_eq!(service["unexpected"], unexpected);
            assert_eq!(
                service["seen_twice"]["forward"].as_u64().unwrap_or(0),
                duplicates
            );
            assert_eq!(failures.is_empty(), missing + unexpected + duplicates == 0);
        }
        let mut failures = Vec::new();
        let service = service_receipts(
            delivered(&[a]).await,
            &[call(a), call(a)],
            &[],
            Some(&mut failures),
        );
        assert_eq!(service["repeated_ids"], 1);
        assert!(!failures.is_empty());
    }

    #[tokio::test]
    async fn rolling_users_cannot_substitute_unrelated_receipts_for_successes() {
        let paths = ["/call/1", "/download/2", "/upload/3", "/socket/4"];
        let mut done: Vec<_> = paths
            .iter()
            .map(|path| Done {
                what: "exit".to_owned(),
                path: Some((*path).to_owned()),
                began: 0,
                at: 1,
                wrong: String::new(),
            })
            .collect();
        // The socket close belongs to the original handshake.
        done.push(Done {
            what: "exit socket".to_owned(),
            path: None,
            began: 1,
            at: 2,
            wrong: "cut".to_owned(),
        });
        let mut failures = Vec::new();
        let calls = [call("/abcd/1/0/1")];
        let report = service_receipts(
            delivered(&["/call/unrelated"]).await,
            &calls,
            &done,
            Some(&mut failures),
        );
        assert_eq!(report["missing"], 5);
        assert_eq!(report["unexpected"], 1);
        assert!(!failures.is_empty());
        failures.clear();
        let mut observed = paths.to_vec();
        observed.push(&calls[0].path);
        let report = service_receipts(
            delivered(&observed).await,
            &calls,
            &done,
            Some(&mut failures),
        );
        assert_eq!(report["successful_requests"], 5);
        assert!(failures.is_empty());
        observed.push(paths[2]);
        let report = service_receipts(
            delivered(&observed).await,
            &calls,
            &done,
            Some(&mut failures),
        );
        assert_eq!(report["seen_twice"]["upload"], 1);
        assert!(!failures.is_empty());
    }
}
