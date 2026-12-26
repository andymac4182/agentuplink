//! The service behind the exit node, and the caller's transfers.

use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Body,
    extract::Path,
    routing::{get, post},
};
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
use hyper::{Request, body::Frame};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::json;
use tokio::{sync::mpsc, time::timeout};

use super::run::Outcome;

pub const ORIGIN_PORT: u16 = 9_900;
const PIECE: usize = 256 * 1024;

fn pieces(mut length: usize) -> impl futures_util::Stream<Item = Result<Bytes, Infallible>> {
    let piece = Bytes::from(vec![0x5a; PIECE]);
    futures_util::stream::poll_fn(move |_| {
        let next = length.min(PIECE);
        length -= next;
        std::task::Poll::Ready((next > 0).then(|| Ok(piece.slice(..next))))
    })
}

async fn download(Path(length): Path<usize>) -> axum::response::Response {
    axum::response::Response::builder()
        .header("content-length", length)
        .header("content-type", "application/octet-stream")
        .body(Body::from_stream(pieces(length)))
        .expect("a fixed response")
}

fn now_nanos() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |since| u64::try_from(since.as_nanos()).unwrap_or(0))
}

/// Bytes of one piece of a streamed answer. It starts with when it was sent.
const SPOKEN: usize = 200;

/// `count` small pieces, one every 5 ms, as a language model answers.
async fn speak(Path(count): Path<usize>) -> axum::response::Response {
    let every = tokio::time::interval(Duration::from_millis(5));
    let pieces = futures_util::stream::unfold((every, count), |(mut every, left)| async move {
        if left == 0 {
            return None;
        }
        every.tick().await;
        let mut piece = vec![0x5a; SPOKEN];
        piece[..8].copy_from_slice(&now_nanos().to_be_bytes());
        Some((Ok::<_, Infallible>(Bytes::from(piece)), (every, left - 1)))
    });
    axum::response::Response::new(Body::from_stream(pieces))
}

async fn upload(body: Body) -> String {
    let mut body = body.into_data_stream();
    let mut length = 0;
    while let Some(Ok(piece)) = body.next().await {
        length += piece.len();
    }
    length.to_string()
}

/// `GET /bytes/N` answers with N bytes, and `POST /count` with how many came.
pub async fn origin() -> Outcome {
    let service = Router::new()
        .route("/bytes/{length}", get(download))
        .route("/speak/{count}", get(speak))
        .route("/count", post(upload));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", ORIGIN_PORT))
        .await
        .map_err(|error| error.to_string())?;
    axum::serve(listener, service)
        .await
        .map_err(|error| error.to_string())
}

#[derive(Clone)]
pub struct Caller {
    pub relay: SocketAddr,
    pub tls: Arc<rustls::ClientConfig>,
    pub http2: bool,
    pub token: String,
    pub service: String,
    pub device: String,
}

type Payload = BoxBody<Bytes, Infallible>;

#[derive(Clone)]
enum Sender {
    One(mpsc::Sender<hyper::client::conn::http1::SendRequest<Payload>>),
    Two(hyper::client::conn::http2::SendRequest<Payload>),
}

pub struct Connection {
    sender: Sender,
    idle: Option<mpsc::Receiver<hyper::client::conn::http1::SendRequest<Payload>>>,
}

/// What one transfer did.
pub struct Done {
    pub seconds: f64,
    pub first_byte: f64,
    /// Bytes that had arrived, and when, about every 50 ms. Only downloads.
    pub course: Vec<(f64, usize)>,
}

impl Caller {
    pub async fn connect(&self) -> Outcome<Connection> {
        self.connect_with(None).await
    }

    /// `kernel` bounds what the system takes for a caller that reads nothing.
    /// Otherwise it goes on taking long after the caller has stopped.
    pub async fn connect_with(&self, kernel: Option<u32>) -> Outcome<Connection> {
        let text = |error: &dyn std::fmt::Display| error.to_string();
        let socket = if self.relay.is_ipv4() {
            tokio::net::TcpSocket::new_v4()
        } else {
            tokio::net::TcpSocket::new_v6()
        }
        .map_err(|error| text(&error))?;
        if let Some(bytes) = kernel {
            socket
                .set_recv_buffer_size(bytes)
                .map_err(|error| text(&error))?;
        }
        let stream = socket
            .connect(self.relay)
            .await
            .map_err(|error| text(&error))?;
        stream.set_nodelay(true).map_err(|error| text(&error))?;
        let name = "localhost".to_owned().try_into().map_err(|_| "a name")?;
        let stream = tokio_rustls::TlsConnector::from(self.tls.clone())
            .connect(name, stream)
            .await
            .map_err(|error| text(&error))?;
        let io = TokioIo::new(stream);
        if self.http2 {
            let (sender, connection) =
                hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                    // A caller that wants speed sets these; the relay's own
                    // limits are what is measured.
                    .initial_stream_window_size(256 << 20)
                    .initial_connection_window_size(1 << 30)
                    .max_send_buf_size(4 << 20)
                    .handshake(io)
                    .await
                    .map_err(|error| text(&error))?;
            tokio::spawn(connection);
            return Ok(Connection {
                sender: Sender::Two(sender),
                idle: None,
            });
        }
        let (sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(4 << 20)
            .handshake(io)
            .await
            .map_err(|error| text(&error))?;
        tokio::spawn(connection);
        let (back, idle) = mpsc::channel(1);
        back.try_send(sender)
            .map_err(|_| "a new channel is empty")?;
        Ok(Connection {
            sender: Sender::One(back),
            idle: Some(idle),
        })
    }

    /// Start a download and stop after `read` bytes. The body stays open.
    pub async fn stall(
        &self,
        connection: &mut Connection,
        length: usize,
        read: usize,
    ) -> Outcome<hyper::body::Incoming> {
        let answer = self.ask(connection, false, length).await?;
        let status = answer.status();
        let mut body = answer.into_body();
        if !status.is_success() {
            let text = body.collect().await.map_err(|error| error.to_string())?;
            return Err(format!("{status}: {:?}", text.to_bytes()));
        }
        let mut arrived = 0;
        while arrived < read {
            let frame = body.frame().await.ok_or("the body ended")?;
            let frame = frame.map_err(|error| error.to_string())?;
            arrived += frame.data_ref().map_or(0, Bytes::len);
        }
        Ok(body)
    }

    /// Send or fetch `length` bytes on `connection`.
    pub async fn transfer(
        &self,
        connection: &mut Connection,
        up: bool,
        length: usize,
    ) -> Outcome<Done> {
        let method = if up { "POST" } else { "GET" };
        let began = Instant::now();
        let answer = self.ask(connection, up, length).await?;
        let first_byte = began.elapsed().as_secs_f64();
        let status = answer.status();
        let mut body = answer.into_body();
        if !status.is_success() || up {
            let bytes = body
                .collect()
                .await
                .map_err(|error| error.to_string())?
                .to_bytes();
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(400)]).into_owned();
            if status != 200 || text != length.to_string() {
                return Err(format!("{method} answered {status}: {text}"));
            }
            return Ok(Done {
                seconds: began.elapsed().as_secs_f64(),
                first_byte,
                course: Vec::new(),
            });
        }
        let pace = std::env::var("PATH_PACE")
            .ok()
            .and_then(|pace| pace.parse::<f64>().ok());
        let (mut arrived, mut course) = (0, Vec::new());
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|error| format!("after {arrived} bytes: {error}"))?;
            arrived += frame.data_ref().map_or(0, Bytes::len);
            let at = began.elapsed().as_secs_f64();
            // PATH_PACE holds a reader to that many MB/s, to tell queues in
            // the path from a machine that has no processor time left.
            if let Some(pace) = pace {
                let due = arrived as f64 / 1e6 / pace;
                if due > at + 0.001 {
                    tokio::time::sleep(Duration::from_secs_f64(due - at)).await;
                }
            }
            if course.last().is_none_or(|(last, _)| at - last > 0.05) {
                course.push((at, arrived));
            }
        }
        if arrived != length {
            return Err(format!("{arrived} of {length} bytes arrived"));
        }
        Ok(Done {
            seconds: began.elapsed().as_secs_f64(),
            first_byte,
            course,
        })
    }

    /// Calls of `length` bytes one after another until `end`, in milliseconds.
    pub async fn calls(
        &self,
        connection: &mut Connection,
        length: usize,
        end: Instant,
    ) -> Outcome<Vec<f64>> {
        let mut took = Vec::new();
        while Instant::now() < end {
            let done = self.transfer(connection, false, length).await?;
            took.push(done.seconds * 1_000.0);
        }
        Ok(took)
    }

    /// A streamed answer: how many milliseconds each piece was under way.
    pub async fn listen(&self, connection: &mut Connection, count: usize) -> Outcome<Vec<f64>> {
        let answer = self.ask_at(connection, format!("/speak/{count}")).await?;
        if !answer.status().is_success() {
            return Err(answer.status().to_string());
        }
        let (mut body, mut held, mut took) = (answer.into_body(), Vec::new(), Vec::new());
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|error| error.to_string())?;
            held.extend_from_slice(frame.data_ref().map_or(&[][..], |data| data));
            let now = now_nanos();
            while held.len() >= SPOKEN {
                let sent = u64::from_be_bytes(held[..8].try_into().map_err(|_| "a time")?);
                took.push(now.saturating_sub(sent) as f64 / 1e6);
                held.drain(..SPOKEN);
            }
        }
        if took.len() == count {
            Ok(took)
        } else {
            Err(format!("{} of {count} pieces arrived", took.len()))
        }
    }

    async fn ask(
        &self,
        connection: &mut Connection,
        up: bool,
        length: usize,
    ) -> Outcome<hyper::Response<hyper::body::Incoming>> {
        if up {
            self.send(connection, "POST", "/count".to_owned(), length)
                .await
        } else {
            self.ask_at(connection, format!("/bytes/{length}")).await
        }
    }

    async fn ask_at(
        &self,
        connection: &mut Connection,
        path: String,
    ) -> Outcome<hyper::Response<hyper::body::Incoming>> {
        self.send(connection, "GET", path, 0).await
    }

    async fn send(
        &self,
        connection: &mut Connection,
        method: &str,
        path: String,
        length: usize,
    ) -> Outcome<hyper::Response<hyper::body::Incoming>> {
        let up = method == "POST";
        let mut request = Request::builder()
            .method(method)
            .uri(format!("https://localhost{path}"))
            .header("authorization", format!("Bearer {}", self.token))
            .header("x-service-id", &self.service)
            .header("x-exit-node-id", &self.device);
        if !self.http2 {
            request = request.uri(path).header("host", "localhost");
        }
        let body: Payload = if up {
            request = request
                .header("content-length", length)
                .header("content-type", "application/octet-stream");
            BodyExt::boxed(StreamBody::new(
                pieces(length).map(|piece| piece.map(Frame::data)),
            ))
        } else {
            http_body_util::Empty::new().boxed()
        };
        let request = request.body(body).map_err(|error| error.to_string())?;
        match &mut connection.sender {
            Sender::Two(sender) => {
                sender.ready().await.map_err(|error| error.to_string())?;
                sender.send_request(request).await
            }
            Sender::One(back) => {
                let idle = connection.idle.as_mut().ok_or("no connection")?;
                let mut sender = idle.recv().await.ok_or("the connection ended")?;
                sender.ready().await.map_err(|error| error.to_string())?;
                let answer = sender.send_request(request).await;
                let _ = back.try_send(sender);
                answer
            }
        }
        .map_err(|error| format!("{method}: {error}"))
    }
}

impl Done {
    /// MB/s over the second half of a download's bytes.
    fn later(&self) -> Option<f64> {
        let (end, all) = *self.course.last()?;
        let (from, some) = self
            .course
            .iter()
            .find(|(_, arrived)| *arrived >= all / 2)?;
        (end - from > 0.1).then(|| (all - some) as f64 / 1e6 / (end - from))
    }

    pub fn facts(&self, length: usize) -> serde_json::Value {
        let round = |value: f64| (value * 1_000.0).round() / 1_000.0;
        json!({"seconds": round(self.seconds), "first_byte": round(self.first_byte),
            "mb_s": round(length as f64 / 1e6 / self.seconds), "later_mb_s": self.later().map(round)})
    }
}

/// Small calls beside whatever else runs, one every 20 ms whether the ones
/// before it have been answered or not.
pub struct SmallCalls {
    ready: Vec<Connection>,
    caller: Caller,
}

/// Each has a connection of its own, so one waits only when a call takes
/// longer than all their turns together.
const SMALL_CALLERS: usize = 40;
const SMALL_CALL_EVERY: Duration = Duration::from_millis(20);

/// How many milliseconds each call took, and how many seconds in it began.
type Took = Vec<(f64, f64)>;

pub struct RunningCalls {
    stop: tokio::sync::watch::Sender<bool>,
    calls: Vec<tokio::task::JoinHandle<Outcome<Took>>>,
}

impl SmallCalls {
    /// Connect, and make one call on each connection.
    pub async fn prepare(caller: &Caller) -> Outcome<Self> {
        // Few at a time: a device takes 32 streams at once.
        use futures_util::{StreamExt as _, TryStreamExt as _};
        let ready = futures_util::stream::iter(0..SMALL_CALLERS)
            .map(|_| async {
                let mut connection = caller.connect().await?;
                caller.transfer(&mut connection, false, 100).await?;
                Outcome::Ok(connection)
            })
            .buffer_unordered(8)
            .try_collect()
            .await?;
        Ok(Self {
            ready,
            caller: caller.clone(),
        })
    }

    pub fn start(self) -> RunningCalls {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let began = Instant::now();
        let calls = (0_u32..).zip(self.ready).map(|(turn, mut connection)| {
            let (caller, mut stopped) = (self.caller.clone(), stopped.clone());
            tokio::spawn(async move {
                let first = tokio::time::Instant::now() + SMALL_CALL_EVERY * turn;
                let every = SMALL_CALL_EVERY * SMALL_CALLERS as u32;
                let mut every = tokio::time::interval_at(first, every);
                let mut took = Vec::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = stopped.wait_for(|stopped| *stopped) => return Ok(took),
                        _ = every.tick() => {}
                    }
                    let at = began.elapsed().as_secs_f64();
                    let done = caller.transfer(&mut connection, false, 100).await?;
                    took.push((done.seconds * 1_000.0, at));
                }
            })
        });
        RunningCalls {
            calls: calls.collect(),
            stop,
        }
    }
}

impl RunningCalls {
    /// How long they took, in milliseconds.
    pub async fn stop(self) -> Outcome<serde_json::Value> {
        self.stop.send_replace(true);
        let mut took = Vec::new();
        for calls in self.calls {
            took.extend(calls.await.map_err(|error| error.to_string())??);
        }
        took.sort_by(|a, b| a.0.total_cmp(&b.0));
        let tenth = |value: f64| (value * 10.0).round() / 10.0;
        // The slowest, and how many seconds in they started.
        let slowest: Vec<_> = took
            .iter()
            .rev()
            .take(6)
            .map(|(ms, at)| (tenth(*ms), tenth(*at)))
            .collect();
        let at = |part: f64| {
            let index = ((took.len() as f64 * part) as usize).min(took.len().saturating_sub(1));
            took.get(index).map(|(ms, _)| tenth(*ms))
        };
        Ok(
            json!({"calls": took.len(), "p50": at(0.5), "p99": at(0.99), "most": at(1.0),
            "slowest_ms_and_start": slowest}),
        )
    }
}

pub async fn within<T>(limit: Duration, work: impl Future<Output = Outcome<T>>) -> Outcome<T> {
    timeout(limit, work)
        .await
        .unwrap_or_else(|_| Err("too slow".to_owned()))
}
