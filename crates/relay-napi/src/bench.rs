//! Benchmark-only entry point (`--features bench`); never built into a
//! shipped addon.
//!
//! `startBenchRelay()` returns an object with the same `request` and
//! `connect` methods as a real relay, served by the same carrying code in
//! this crate and, for streams, by `tunnel_transport::serve_io` — the HTTP
//! stack `EmbeddedIngress::serve_io` uses.  Behind them is a small router
//! instead of the relay's, so the boundary can be measured without Redis, a
//! cluster or a device.  See `bench/README.md`.

use std::sync::atomic::{AtomicU64, Ordering};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{
        Query,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    response::Response,
    routing::{get, post},
};
use futures_util::{StreamExt, stream};
use http_body_util::BodyExt;
use napi::{
    bindgen_prelude::{Buffer, Result},
    threadsafe_function::ThreadsafeFunction,
};
use napi_derive::napi;
use tokio_util::sync::CancellationToken;
use tunnel_transport::ListenerTimeouts;

use crate::{
    Life, Refusal, RelayRequest, RelayStream, RequestHead, STOPPED_MESSAGE, StagedPeerKey, Stopped,
    open_request, open_stream, refused_request, refused_stream, scrape_metrics,
};

/// The largest tunnel frame: what a device data socket carries per message.
const FRAME_BYTES: usize = 64 + 64 * 1024;
/// Body chunk the source routes produce.
const SOURCE_CHUNK_BYTES: usize = 64 * 1024;

/// Bytes the source routes have handed to the transport.  A stalled reader
/// must stop this from growing.
static PRODUCED: AtomicU64 = AtomicU64::new(0);
/// Bytes the sink and echo routes have taken from the transport.
static CONSUMED: AtomicU64 = AtomicU64::new(0);

#[derive(serde::Deserialize)]
struct Source {
    bytes: u64,
    frame: Option<usize>,
}

fn chunks(total: u64, size: usize) -> impl futures_util::Stream<Item = Bytes> {
    let chunk = Bytes::from(vec![0x5a_u8; size]);
    stream::unfold(total, move |left| {
        let chunk = chunk.clone();
        async move {
            if left == 0 {
                return None;
            }
            let take = usize::try_from(left).map_or(chunk.len(), |left| left.min(chunk.len()));
            PRODUCED.fetch_add(take as u64, Ordering::Relaxed);
            Some((chunk.slice(..take), left - take as u64))
        }
    })
}

async fn source(Query(query): Query<Source>) -> Response {
    Response::new(Body::from_stream(
        chunks(query.bytes, SOURCE_CHUNK_BYTES).map(Ok::<_, std::convert::Infallible>),
    ))
}

async fn sink(body: Body) -> String {
    let mut body = body.into_data_stream();
    let mut total = 0_u64;
    while let Some(Ok(chunk)) = body.next().await {
        total += chunk.len() as u64;
        CONSUMED.fetch_add(chunk.len() as u64, Ordering::Relaxed);
    }
    total.to_string()
}

async fn echo(body: Body) -> Response {
    Response::new(Body::new(body.map_frame(|frame| {
        if let Some(data) = frame.data_ref() {
            CONSUMED.fetch_add(data.len() as u64, Ordering::Relaxed);
        }
        frame
    })))
}

/// An early refusal: answers without reading the request body, as the relay
/// does before authentication.  `stream` sends the body in chunks instead of
/// whole with the head.
async fn early(Query(query): Query<Early>) -> Response {
    let body = if query.stream.unwrap_or(false) {
        Body::from_stream(chunks(query.bytes, 16 * 1024).map(Ok::<_, std::convert::Infallible>))
    } else {
        Body::from(vec![0x5a_u8; usize::try_from(query.bytes).unwrap_or(0)])
    };
    Response::builder()
        .status(401)
        .header("www-authenticate", "Bearer realm=\"bench\"")
        .header("content-length", query.bytes)
        .body(body)
        .unwrap_or_default()
}

#[derive(serde::Deserialize)]
struct Early {
    bytes: u64,
    stream: Option<bool>,
}

/// A streamed body that is never complete: one small chunk every 50 ms.
async fn drip() -> Response {
    Response::new(Body::from_stream(stream::unfold((), |()| async {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        Some((
            Ok::<_, std::convert::Infallible>(Bytes::from_static(b"drip\n")),
            (),
        ))
    })))
}

/// A body that fails after its first chunk, once the head is long gone.
async fn broken() -> Response {
    Response::new(Body::from_stream(stream::unfold(0_u8, |sent| async move {
        match sent {
            0 => Some((Ok(Bytes::from_static(b"first")), 1)),
            1 => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                Some((Err(std::io::Error::other("the stand-in's body failed")), 2))
            }
            _ => None,
        }
    })))
}

#[derive(serde::Deserialize)]
struct Status {
    code: u16,
}

/// An answer with the given status and no body.
async fn status(Query(query): Query<Status>) -> Response {
    Response::builder()
        .status(query.code)
        .header("etag", "\"bench\"")
        .body(Body::empty())
        .unwrap_or_default()
}

/// The request header names the relay's side received, as a JSON array.
async fn headers(headers: axum::http::HeaderMap) -> String {
    let names: Vec<String> = headers
        .keys()
        .map(|name| format!("\"{}\"", name.as_str()))
        .collect();
    format!("[{}]", names.join(","))
}

/// The request headers the relay's side received, in order, one
/// `name: value` line each.
async fn header_pairs(headers: axum::http::HeaderMap) -> String {
    headers
        .iter()
        .map(|(name, value)| {
            format!(
                "{}: {}\n",
                name.as_str(),
                String::from_utf8_lossy(value.as_bytes())
            )
        })
        .collect()
}

/// The HTTP version the relay's side was given for the request, as its
/// `Debug` text (`HTTP/1.1`, `HTTP/2.0`).
async fn version(request: axum::extract::Request) -> String {
    format!("{:?}", request.version())
}

/// The request's `host` header as the relay's side received it.
async fn host(headers: axum::http::HeaderMap) -> String {
    headers
        .get("host")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

/// What the stand-in's metrics router answers a scrape with.
#[derive(Clone)]
struct MetricsMode(std::sync::Arc<std::sync::atomic::AtomicU8>);

/// Stands for the relay's private metrics router: `GET /metrics` only.
/// Mode 0 answers a small scrape; 1 answers as a relay with a scrape already
/// running; 2 answers more text than the addon hands to the host.
fn metrics_router(mode: MetricsMode) -> Router {
    Router::new().route(
        "/metrics",
        get(move || {
            let mode = mode.0.load(Ordering::Relaxed);
            async move {
                match mode {
                    0 => Response::builder()
                        .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
                        .body(Body::from(
                            "# TYPE bench_relay_ready gauge\nbench_relay_ready 1\n",
                        ))
                        .unwrap_or_default(),
                    1 => Response::builder()
                        .status(503)
                        .body(Body::from("scrape in progress\n"))
                        .unwrap_or_default(),
                    _ => Response::new(Body::from_stream(
                        chunks(2 * 1024 * 1024, SOURCE_CHUNK_BYTES)
                            .map(Ok::<_, std::convert::Infallible>),
                    )),
                }
            }
        }),
    )
}

/// An answer carrying hop-by-hop headers a relay should never send through
/// the host, and one end-to-end header.
async fn hop() -> Response {
    Response::builder()
        .header("connection", "x-nominated, keep-alive")
        .header("x-nominated", "1")
        .header("keep-alive", "timeout=5")
        .header("proxy-authenticate", "Basic")
        .header("proxy-connection", "keep-alive")
        .header("te", "trailers")
        .header("trailer", "x-later")
        .header("upgrade", "bench/1")
        .header("x-kept", "yes")
        .body(Body::from("hop"))
        .unwrap_or_default()
}

/// How long the slow routes read nothing.
const SLOW: std::time::Duration = std::time::Duration::from_secs(2);

/// Reads nothing for a while, then the whole body: a relay that is slow to
/// take an upload, not one that never does.
async fn slow(body: Body) -> String {
    tokio::time::sleep(SLOW).await;
    sink(body).await
}

/// Holds the request body unread until the host gives up.
async fn stall(body: Body) -> &'static str {
    std::future::pending::<()>().await;
    drop(body);
    ""
}

/// The device data socket's limits (`tunnel-relay` `http.rs`).
fn data_socket(upgrade: WebSocketUpgrade) -> WebSocketUpgrade {
    upgrade
        .max_message_size(FRAME_BYTES)
        .max_frame_size(FRAME_BYTES)
        .write_buffer_size(0)
        .max_write_buffer_size(FRAME_BYTES * 2)
}

async fn ws_echo(upgrade: WebSocketUpgrade) -> Response {
    data_socket(upgrade).on_upgrade(|mut socket: WebSocket| async move {
        while let Some(Ok(message)) = socket.next().await {
            if let Message::Binary(bytes) = message {
                CONSUMED.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                if socket.send(Message::Binary(bytes)).await.is_err() {
                    break;
                }
            }
        }
    })
}

async fn ws_sink(upgrade: WebSocketUpgrade) -> Response {
    data_socket(upgrade).on_upgrade(|mut socket: WebSocket| async move {
        while let Some(Ok(message)) = socket.next().await {
            if let Message::Binary(bytes) = message {
                CONSUMED.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            }
        }
    })
}

async fn ws_source(upgrade: WebSocketUpgrade, Query(query): Query<Source>) -> Response {
    data_socket(upgrade).on_upgrade(move |mut socket: WebSocket| async move {
        let frame = query.frame.unwrap_or(FRAME_BYTES).clamp(1, FRAME_BYTES);
        let mut frames = std::pin::pin!(chunks(query.bytes, frame));
        while let Some(bytes) = frames.next().await {
            if socket.send(Message::Binary(bytes)).await.is_err() {
                return;
            }
        }
        let _ = socket.send(Message::Close(None)).await;
    })
}

/// Accepts the upgrade, reads nothing for a while, then reads to the end.
async fn ws_slow(upgrade: WebSocketUpgrade) -> Response {
    data_socket(upgrade).on_upgrade(|mut socket: WebSocket| async move {
        tokio::time::sleep(SLOW).await;
        while let Some(Ok(_)) = socket.next().await {}
    })
}

/// Accepts the upgrade and never reads.
async fn ws_stall(upgrade: WebSocketUpgrade) -> Response {
    data_socket(upgrade).on_upgrade(|socket: WebSocket| async move {
        std::future::pending::<()>().await;
        drop(socket);
    })
}

fn router() -> Router {
    Router::new()
        .route("/small", get(|| async { "ok" }))
        .route("/source", get(source))
        .route("/sink", post(sink))
        .route("/echo", post(echo))
        .route("/stall", post(stall))
        .route("/slow", post(slow))
        .route("/ws-slow", get(ws_slow))
        .route("/early", post(early))
        .route("/ws-echo", get(ws_echo))
        .route("/ws-sink", get(ws_sink))
        .route("/ws-source", get(ws_source))
        .route("/ws-stall", get(ws_stall))
        .route("/drip", get(drip))
        .route("/broken", get(broken))
        .route("/status", get(status))
        .route("/headers", get(headers))
        .route("/header-pairs", get(header_pairs))
        .route("/version", get(version))
        .route("/host", get(host))
        .route("/hop", get(hop))
}

/// The benchmark's stand-in for a relay.
#[napi]
pub struct BenchRelay {
    router: Router,
    cancel: CancellationToken,
    life: Life,
    /// 0: serve; 1: refuse streams as at the connection limit; 2: as when
    /// shutting down.
    refuse: std::sync::atomic::AtomicU8,
    /// Why the stand-in "failed", when `stopItself` said so.
    failure: std::sync::Arc<std::sync::OnceLock<String>>,
    /// Stands for the relay's connection permits, for plain requests.
    requests: std::sync::Arc<tokio::sync::Semaphore>,
    /// Stands for the relay's private metrics router; never in `router`.
    metrics: Router,
    metrics_mode: MetricsMode,
    /// What `reloadPeerKeys` answers: 0 nothing configured, 1 staged.
    rekey: std::sync::atomic::AtomicU8,
    /// What `ready` answers while the stand-in runs.
    ready: std::sync::atomic::AtomicBool,
    /// What `pathPrefix` answers; the stand-in's routes are at the root.
    path_prefix: String,
}

/// Reject as `startRelay` rejects for a start that failed with `kind`:
/// `"membership"` the relay's own typed membership-bootstrap refusal,
/// `"catalog"` its typed Redis connection refusal, anything else an untyped
/// startup failure.  The cause is the relay library's own error value and
/// the code is derived from it by the function `startRelay` uses.
#[napi]
pub async fn bench_start_failure(kind: String) -> Result<()> {
    use tunnel_relay::{MembershipReadiness, redis_connection::RedisConnectionError, startup};
    let error: startup::StartupError = match kind.as_str() {
        "membership" => startup::membership_bootstrap_refusal(&MembershipReadiness::Starting, None),
        "catalog" => RedisConnectionError::CatalogConnection.into(),
        _ => "the cluster peer listener could not bind its UDP socket".into(),
    };
    Err(crate::start_refused(crate::StartCode::of(&error), &error))
}

/// `max_requests`: plain requests in flight at once before one more is
/// refused as at the relay's connection limit; unbounded when absent.
#[napi]
pub fn start_bench_relay(max_requests: Option<u32>, path_prefix: Option<String>) -> BenchRelay {
    let cancel = CancellationToken::new();
    let failure = std::sync::Arc::new(std::sync::OnceLock::<String>::new());
    let life = Life::watch_over(cancel.clone(), {
        let cancel = cancel.clone();
        let failure = std::sync::Arc::clone(&failure);
        move || async move {
            cancel.cancel();
            failure.get().cloned().map_or(Ok(()), Err)
        }
    });
    let metrics_mode = MetricsMode(std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0)));
    BenchRelay {
        metrics: metrics_router(metrics_mode.clone()),
        metrics_mode,
        rekey: std::sync::atomic::AtomicU8::new(0),
        ready: std::sync::atomic::AtomicBool::new(true),
        path_prefix: path_prefix.unwrap_or_default(),
        router: router(),
        cancel,
        life,
        refuse: std::sync::atomic::AtomicU8::new(0),
        failure,
        requests: std::sync::Arc::new(tokio::sync::Semaphore::new(
            max_requests.map_or(tokio::sync::Semaphore::MAX_PERMITS, |max| max as usize),
        )),
    }
}

/// `[produced, consumed, liveStreamParts, liveRequests]`: byte counts of the
/// benchmark routes, then what the addon still holds (two parts per open
/// upgrade stream, one task per plain request in flight).
#[napi]
#[allow(clippy::cast_precision_loss)]
pub fn bench_counters() -> Vec<f64> {
    vec![
        PRODUCED.load(Ordering::Relaxed) as f64,
        CONSUMED.load(Ordering::Relaxed) as f64,
        crate::LIVE_STREAM_PARTS.load(Ordering::Relaxed) as f64,
        crate::LIVE_REQUESTS.load(Ordering::Relaxed) as f64,
    ]
}

#[napi]
impl BenchRelay {
    #[napi]
    pub fn request(&self, head: RequestHead) -> RelayRequest {
        if self.life.stopping() {
            return refused_request(Refusal::Stopped);
        }
        match std::sync::Arc::clone(&self.requests).try_acquire_owned() {
            Ok(permit) => open_request(
                self.router.clone(),
                permit,
                self.life.stopped_signal(),
                &head,
            ),
            Err(_) => refused_request(Refusal::ConnectionLimit),
        }
    }

    #[napi]
    pub fn connect(&self, on_data: ThreadsafeFunction<Option<Buffer>>) -> RelayStream {
        let router = self.router.clone();
        let cancel = self.cancel.child_token();
        if self.life.stopping() {
            return refused_stream(&on_data, Refusal::Stopped);
        }
        let refuse = self.refuse.load(Ordering::Relaxed);
        open_stream(
            on_data,
            self.life.stopped_signal(),
            move |relay| async move {
                match refuse {
                    0 => {}
                    1 => return Some(Refusal::ConnectionLimit),
                    _ => return Some(Refusal::Stopped),
                }
                // One request per stream, as `EmbeddedIngress::serve_io`.
                let _ = tunnel_transport::serve_io_with_options(
                    relay,
                    router,
                    None,
                    cancel,
                    ListenerTimeouts::default(),
                    tunnel_transport::ServeIoOptions {
                        single_request: true,
                    },
                )
                .await;
                None
            },
        )
    }

    /// Refuse the streams opened from now on: `"limit"` as at the connection
    /// limit, `"shutdown"` as when shutting down, anything else serves.
    #[napi]
    pub fn refuse_streams(&self, kind: String) {
        let refuse = match kind.as_str() {
            "limit" => 1,
            "shutdown" => 2,
            _ => 0,
        };
        self.refuse.store(refuse, Ordering::Relaxed);
    }

    /// What a failing relay task does: cancel the relay from inside.  The
    /// reason is what the relay's own shutdown then reports.
    #[napi]
    pub fn stop_itself(&self, reason: String) {
        let _ = self.failure.set(reason);
        self.cancel.cancel();
    }

    /// As `Relay::metrics`, through the same scrape, of the stand-in's
    /// metrics router.
    #[napi]
    pub async fn metrics(&self) -> Result<String> {
        if self.life.stopping() {
            return Err(crate::failed(STOPPED_MESSAGE));
        }
        scrape_metrics(self.metrics.clone()).await
    }

    /// What the stand-in's metrics router answers from now on: `"busy"` as
    /// with a scrape already running, `"oversized"` more text than the
    /// addon returns, anything else a small scrape.
    #[napi]
    pub fn metrics_answer(&self, kind: String) {
        let mode = match kind.as_str() {
            "busy" => 1,
            "oversized" => 2,
            _ => 0,
        };
        self.metrics_mode.0.store(mode, Ordering::Relaxed);
    }

    /// Stands for `Relay::reload_peer_keys`: the same answers, without a
    /// peer identity.  `configure_successor` makes the next call stage.
    #[napi]
    pub async fn reload_peer_keys(&self) -> Result<StagedPeerKey> {
        if self.life.stopping() {
            return Err(crate::failed(STOPPED_MESSAGE));
        }
        if self.rekey.load(Ordering::Relaxed) == 0 {
            return Err(crate::failed(
                "peer rekey refused: no cluster.peer_tls_next_* identity is configured, nothing staged",
            ));
        }
        Ok(StagedPeerKey {
            spki_sha256: "0".repeat(64),
            convergence_hold_seconds: 30,
        })
    }

    /// As `Relay::ready`: the stand-in's readiness, and never ready once
    /// stopping.
    #[napi]
    pub fn ready(&self) -> bool {
        !self.life.stopping() && self.ready.load(Ordering::Relaxed)
    }

    /// What the stand-in's readiness is from now on.
    #[napi]
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Relaxed);
    }

    #[napi]
    pub fn path_prefix(&self) -> String {
        self.path_prefix.clone()
    }

    #[napi]
    pub fn well_known_path(&self) -> String {
        format!("/.well-known/oauth-protected-resource{}", self.path_prefix)
    }

    #[napi]
    pub fn configure_successor(&self) {
        self.rekey.store(1, Ordering::Relaxed);
    }

    #[napi]
    pub async fn shutdown(&self) -> Result<()> {
        self.life.shutdown().await
    }

    #[napi]
    pub async fn stopped(&self) -> Stopped {
        self.life.stopped().await
    }
}
