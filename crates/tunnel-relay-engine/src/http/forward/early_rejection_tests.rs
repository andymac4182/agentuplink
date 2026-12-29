use std::{convert::Infallible, time::Duration};

use axum::{Router, body::Body, response::IntoResponse, routing::any};
use bytes::Bytes;
use futures_util::stream;
use http::{Request, Response, StatusCode, header};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

use super::{EARLY_413_DRAIN_MAX_BYTES, finish_early_413_response};

fn early_413() -> Response<Body> {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        axum::Json(serde_json::json!({
            "error": {
                "code": "HTTP_BODY_LIMIT",
                "execution": "not_dispatched"
            }
        })),
    )
        .into_response()
}

async fn drain_then_refuse(request: Request<Body>) -> Response<Body> {
    let (parts, mut body) = request.into_parts();
    let declared_length = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    finish_early_413_response(
        &mut body,
        early_413(),
        parts.version,
        declared_length,
        parts.headers.contains_key(header::EXPECT),
    )
    .await
}

#[tokio::test]
async fn early_413_keeps_a_real_http1_response_readable_after_a_small_upload() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        axum::serve(listener, Router::new().fallback(any(drain_then_refuse)))
            .await
            .expect("server");
    });

    let mut socket = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect");
    socket
        .write_all(
            b"POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 9\r\n\r\n123456789",
        )
        .await
        .expect("send the complete synthetic upload");
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), socket.read_to_end(&mut response))
        .await
        .expect("read response before deadline")
        .expect("read response bytes");
    let response = String::from_utf8(response).expect("HTTP response is ASCII");
    assert!(response.starts_with("HTTP/1.1 413"), "{response:?}");
    assert!(response.contains("HTTP_BODY_LIMIT"), "{response:?}");
    assert!(response.contains("not_dispatched"), "{response:?}");

    server.abort();
}

#[tokio::test]
async fn an_incomplete_early_413_drain_has_a_deadline_and_closes_http1() {
    let mut body = Body::from_stream(stream::pending::<Result<Bytes, Infallible>>());
    let started = tokio::time::Instant::now();
    let response = finish_early_413_response(
        &mut body,
        early_413(),
        http::Version::HTTP_11,
        Some(9),
        false,
    )
    .await;

    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.headers()[header::CONNECTION], "close");
}

#[tokio::test]
async fn an_early_413_does_not_drain_over_budget_or_expect_continue_bodies() {
    let mut too_large = Body::from_stream(stream::pending::<Result<Bytes, Infallible>>());
    let too_large_response = finish_early_413_response(
        &mut too_large,
        early_413(),
        http::Version::HTTP_11,
        Some(EARLY_413_DRAIN_MAX_BYTES + 1),
        false,
    )
    .await;
    assert_eq!(too_large_response.headers()[header::CONNECTION], "close");

    let mut expect_continue = Body::from_stream(stream::pending::<Result<Bytes, Infallible>>());
    let expect_response = finish_early_413_response(
        &mut expect_continue,
        early_413(),
        http::Version::HTTP_11,
        Some(9),
        true,
    )
    .await;
    assert_eq!(expect_response.headers()[header::CONNECTION], "close");
}
