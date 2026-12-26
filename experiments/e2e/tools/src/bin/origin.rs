//! `origin LISTEN DIRECTORY`: a service with small answers, large ones, a
//! place to upload to and a WebSocket that says everything again.

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Request, State, WebSocketUpgrade, ws::Message},
    http::header,
    response::IntoResponse,
    routing::{get, post},
};
use futures_util::StreamExt;
use std::path::PathBuf;

const MARKER: &str = "MARKER-only-the-two-ends-may-read-this";

async fn file(State(directory): State<PathBuf>, Path(name): Path<String>) -> impl IntoResponse {
    let kind = match name.rsplit_once('.').map(|(_, end)| end) {
        Some("js") => "text/javascript",
        Some("wasm") => "application/wasm",
        _ => "text/html",
    };
    let content = if name.contains("..") {
        None
    } else {
        std::fs::read(directory.join(name)).ok()
    };
    (
        [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, "no-store"),
        ],
        content.unwrap_or_default(),
    )
}

async fn upload(request: Request) -> String {
    let mut stream = request.into_body().into_data_stream();
    let mut bytes = 0;
    while let Some(Ok(part)) = stream.next().await {
        bytes += part.len();
    }
    bytes.to_string()
}

async fn echo(upgrade: WebSocketUpgrade) -> impl IntoResponse {
    upgrade
        .max_message_size(64 << 20)
        .on_upgrade(async |mut socket| {
            while let Some(Ok(message)) = socket.recv().await {
                if let Message::Binary(_) | Message::Text(_) = message
                    && socket.send(message).await.is_err()
                {
                    break;
                }
            }
        })
}

#[tokio::main]
async fn main() {
    let mut arguments = std::env::args().skip(1);
    let listen = arguments.next().expect("LISTEN");
    let directory = PathBuf::from(arguments.next().expect("DIRECTORY"));
    let app = Router::new()
        .route(
            "/small",
            get(async || format!("{{\"text\":\"{MARKER}\",\"more\":\"{}\"}}", "x".repeat(400))),
        )
        .route(
            "/bytes/{count}",
            get(async |Path(count): Path<usize>| {
                let part = Bytes::from(MARKER.repeat(65_536 / MARKER.len() + 1)).slice(..65_536);
                let parts = (0..count.div_ceil(65_536)).map(move |at| {
                    Ok::<_, std::io::Error>(part.slice(..(count - at * 65_536).min(65_536)))
                });
                (
                    [(header::CONTENT_LENGTH, count)],
                    Body::from_stream(futures_util::stream::iter(parts)),
                )
            }),
        )
        .route("/upload", post(upload))
        .route("/echo", get(echo))
        .route("/page/{name}", get(file))
        .layer(DefaultBodyLimit::disable())
        .with_state(directory);
    let listener = tokio::net::TcpListener::bind(listen).await.expect("bind");
    axum::serve(
        axum::serve::ListenerExt::tap_io(listener, |io| {
            let _ = io.set_nodelay(true);
        }),
        app,
    )
    .await
    .expect("serve");
}
