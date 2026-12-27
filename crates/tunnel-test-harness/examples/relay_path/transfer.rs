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

    async fn ask(
        &self,
        connection: &mut Connection,
        up: bool,
        length: usize,
    ) -> Outcome<hyper::Response<hyper::body::Incoming>> {
        let (method, path) = if up {
            ("POST", "/count".to_owned())
        } else {
            ("GET", format!("/bytes/{length}"))
        };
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

/// Of one kind of call in one second of a mix.
#[derive(Clone, Default)]
struct Second {
    small_ms: Vec<f64>,
    attempted: usize,
    downloads: usize,
    failed: Vec<String>,
}

const LARGE: usize = 5_000_000;

/// Make 50 small calls a second beside `downloads` of 5 MB that follow each
/// other. A call that fails is noted, and the next one connects again.
pub async fn mix(
    caller: &Caller,
    lasts: Duration,
    downloads: usize,
) -> Outcome<Vec<serde_json::Value>> {
    let caller = Arc::new(caller.clone());
    mix_with(
        lasts,
        downloads,
        move |previous: Option<Connection>, length| {
            let caller = caller.clone();
            async move {
                let mut open = match previous {
                    Some(open) => open,
                    None => caller.connect().await?,
                };
                caller.transfer(&mut open, false, length).await?;
                Ok(open)
            }
        },
    )
    .await
}

/// Schedule all workers against one clock. Include connection setup in
/// each operation. No worker may issue another request after the deadline.
async fn mix_with<C, F, Fut>(
    lasts: Duration,
    downloads: usize,
    transfer: F,
) -> Outcome<Vec<serde_json::Value>>
where
    C: Send + 'static,
    F: Fn(Option<C>, usize) -> Fut + Send + Clone + 'static,
    Fut: Future<Output = Outcome<C>> + Send + 'static,
{
    use tokio::time::{Instant as Clock, sleep_until};
    let (tell, mut told) = mpsc::channel(128);
    let began = Clock::now();
    let until = began + lasts;
    let mut tasks = tokio::task::JoinSet::new();
    for number in 0..SMALL_CALLERS + downloads {
        let (transfer, tell) = (transfer.clone(), tell.clone());
        let small = number < SMALL_CALLERS;
        tasks.spawn(async move {
            let mut connection = None;
            let mut next = began + SMALL_CALL_EVERY * number as u32;
            let every = SMALL_CALL_EVERY * SMALL_CALLERS as u32;
            loop {
                let scheduled = if small {
                    if next >= until {
                        break;
                    }
                    let scheduled = next;
                    sleep_until(scheduled).await;
                    next += every;
                    scheduled
                } else {
                    Clock::now()
                };
                if Clock::now() >= until {
                    break;
                }
                let length = if small { 100 } else { LARGE };
                let call = transfer(connection.take(), length);
                let result = within(Duration::from_secs(30), call).await;
                let ended = began.elapsed();
                let outcome = result.map(|open| connection = Some(open));
                let at = scheduled.duration_since(began);
                if tell.send((at, ended, small, outcome)).await.is_err() {
                    return;
                }
                if connection.is_none() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        });
    }
    drop(tell);
    let periods = lasts.as_nanos().div_ceil(1_000_000_000) as usize;
    // The final bucket is only for downloads that finished after the run.
    let mut seconds = vec![Second::default(); periods + 1];
    let observe = async {
        while let Some((at, ended, small, outcome)) = told.recv().await {
            let issued = &mut seconds[at.as_secs() as usize];
            if small {
                issued.attempted += 1;
            }
            match outcome {
                Ok(()) if small => issued.small_ms.push((ended - at).as_secs_f64() * 1_000.0),
                Ok(()) => seconds[(ended.as_secs() as usize).min(periods)].downloads += 1,
                Err(error) => issued.failed.push(error),
            }
        }
        Outcome::Ok(())
    };
    let join = async move {
        while let Some(worker) = tasks.join_next().await {
            worker.map_err(|error| format!("mix worker failed: {error}"))?;
        }
        Outcome::Ok(())
    };
    tokio::try_join!(observe, join)?;
    if seconds[periods].downloads == 0 {
        seconds.pop();
    }
    Ok(seconds
        .into_iter()
        .enumerate()
        .map(|(second, mut seen)| {
            seen.small_ms.sort_by(f64::total_cmp);
            let at = |part: f64| {
                let index = (seen.small_ms.len() as f64 * part) as usize;
                let value = seen
                    .small_ms
                    .get(index.min(seen.small_ms.len().saturating_sub(1)));
                value.map(|ms| (ms * 10.0).round() / 10.0)
            };
            let window = lasts
                .saturating_sub(Duration::from_secs(second as u64))
                .min(Duration::from_secs(1));
            let scheduled = window.as_nanos().div_ceil(SMALL_CALL_EVERY.as_nanos()) as usize;
            json!({"second": second, "p50": at(0.5), "most": at(1.0), "calls": seen.small_ms.len(),
                "missed_small": scheduled - seen.attempted, "after_window": second == periods,
                "mb": seen.downloads * LARGE / 1_000_000, "failed": seen.failed})
        })
        .collect())
}

pub async fn within<T>(limit: Duration, work: impl Future<Output = Outcome<T>>) -> Outcome<T> {
    timeout(limit, work)
        .await
        .unwrap_or_else(|_| Err("too slow".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    const SECOND: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn a_one_second_mix_starts_exactly_fifty_calls() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let seconds = mix_with(SECOND, 0, move |_: Option<()>, size| {
            assert_eq!(size, 100);
            count.fetch_add(1, Ordering::Relaxed);
            std::future::ready(Ok(()))
        })
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 50);
        assert_eq!(seconds.len(), 1);
        assert_eq!(seconds[0]["calls"], 50);
        assert_eq!(seconds[0]["missed_small"], 0);
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_connections_count_in_latency_and_completion_buckets() {
        let seconds = mix_with(SECOND, 1, |previous: Option<()>, _| async move {
            assert!(previous.is_none());
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(seconds[0]["calls"], SMALL_CALLERS);
        assert_eq!(seconds[0]["missed_small"], 50 - SMALL_CALLERS);
        assert!(seconds[0]["p50"].as_f64().unwrap() >= 1_200.0);
        assert_eq!(seconds[0]["mb"], 0);
        assert_eq!(seconds[1]["mb"], 5);
        assert_eq!(seconds[1]["after_window"], true);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_call_charges_reconnection_to_the_next_sample() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let seconds = mix_with(SECOND, 0, move |previous: Option<()>, _| {
            let attempt = attempts.fetch_add(1, Ordering::Relaxed);
            async move {
                if attempt == 0 {
                    return Err("disconnected".to_owned());
                }
                if previous.is_none() && attempt >= SMALL_CALLERS {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                Ok(())
            }
        })
        .await
        .unwrap();
        assert_eq!(seconds[0]["calls"], 49);
        assert_eq!(seconds[0]["failed"], json!(["disconnected"]));
        assert!(seconds[0]["most"].as_f64().unwrap() >= 150.0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_panicking_worker_invalidates_the_mix() {
        let result = mix_with(SECOND, 0, |_: Option<()>, _| async {
            panic!("injected worker failure")
        })
        .await;
        assert!(result.unwrap_err().contains("mix worker failed"));
    }
}
