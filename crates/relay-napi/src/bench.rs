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

use crate::{RelayRequest, RelayStream, RequestHead, open_request, open_stream};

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
        .route("/ws-echo", get(ws_echo))
        .route("/ws-sink", get(ws_sink))
        .route("/ws-source", get(ws_source))
        .route("/ws-stall", get(ws_stall))
}

/// The benchmark's stand-in for a relay.
#[napi]
pub struct BenchRelay {
    router: Router,
    cancel: CancellationToken,
}

#[napi]
pub fn start_bench_relay() -> BenchRelay {
    BenchRelay {
        router: router(),
        cancel: CancellationToken::new(),
    }
}

/// `[produced, consumed]` byte counts of the benchmark routes.
#[napi]
#[allow(clippy::cast_precision_loss)]
pub fn bench_counters() -> Vec<f64> {
    vec![
        PRODUCED.load(Ordering::Relaxed) as f64,
        CONSUMED.load(Ordering::Relaxed) as f64,
    ]
}

#[napi]
impl BenchRelay {
    #[napi]
    pub fn request(&self, head: RequestHead) -> Result<RelayRequest> {
        open_request(self.router.clone(), &head)
    }

    #[napi]
    pub fn connect(&self, on_data: ThreadsafeFunction<Option<Buffer>>) -> RelayStream {
        let router = self.router.clone();
        let cancel = self.cancel.child_token();
        open_stream(on_data, move |relay| async move {
            let _ = tunnel_transport::serve_io(
                relay,
                router,
                None,
                cancel,
                ListenerTimeouts::default(),
            )
            .await;
        })
    }

    #[napi]
    pub async fn shutdown(&self) -> Result<()> {
        self.cancel.cancel();
        Ok(())
    }
}
