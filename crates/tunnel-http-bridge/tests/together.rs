//! A short message leaves as one frame, and nothing waits for a body to make
//! it so.

mod common;

use bytes::Bytes;
use common::{
    Link, Running, STREAM_CREDIT, TestBody, TestError, collect, data, declared_body, empty_body,
    exchange, full, link, next_chunk, profile, request, trailers, within,
};
use http::Response;
use tunnel_http_bridge::{BridgeConfig, Frame, FrameReceiver, Outcome, serve};
use tunnel_http_forward::{
    HttpErrorCode, HttpVersion, Method, RecordKind, RequestHead, encode_record, encode_request_head,
};

/// The frames a device answers a GET (or HEAD) with.
async fn answered(method: Method, response: Response<TestBody>) -> Vec<Frame> {
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let head = RequestHead {
        method,
        path: "/events".into(),
        query: String::new(),
        http_version: HttpVersion::Http11,
        headers: vec![],
        body_length: None,
    };
    let mut bytes = Vec::new();
    encode_request_head(&head, &profile().request, &mut bytes).unwrap();
    encode_record(RecordKind::End, &[], &mut bytes).unwrap();
    to_device.send_data(bytes.into()).await.unwrap();
    to_device.finish().unwrap();
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        |_| async move { Ok::<_, TestError>(response) },
    ));
    let frames = within(all(owner_rx)).await;
    assert_eq!(within(device).await.unwrap().response, Outcome::Complete);
    drop(to_device);
    frames
}

async fn all(mut rx: FrameReceiver) -> Vec<Frame> {
    let mut frames = Vec::new();
    while let Some(frame) = rx.recv().await {
        let last = matches!(frame, Frame::Fin | Frame::Reset(_));
        frames.push(frame);
        if last {
            break;
        }
    }
    frames
}

fn answer(status: u16, body: TestBody) -> Response<TestBody> {
    Response::builder().status(status).body(body).unwrap()
}

#[tokio::test]
async fn a_short_answer_is_one_or_two_frames_and_a_fin() {
    for (label, method, response) in [
        ("a small answer", Method::Get, answer(200, full(b"hello"))),
        ("HEAD", Method::Head, answer(200, full(b""))),
        ("204", Method::Get, answer(204, full(b""))),
        ("304", Method::Get, answer(304, full(b""))),
    ] {
        let frames = answered(method, response).await;
        assert!(frames.len() <= 3, "{label}: {frames:?}");
        assert_eq!(frames.last(), Some(&Frame::Fin), "{label}");
    }
}

#[tokio::test]
async fn answers_without_a_body_keep_their_heads() {
    for (method, status, length) in [
        ("HEAD", 200, Some("1234")),
        ("GET", 204, None),
        ("GET", 304, None),
        ("GET", 200, Some("0")),
    ] {
        let running = exchange(
            request(method, "/events", &[], empty_body()),
            link(STREAM_CREDIT),
            BridgeConfig::default(),
            move |_| async move {
                let mut response = Response::builder().status(status).header("etag", "\"a\"");
                if let Some(length) = length {
                    response = response.header("content-length", length);
                }
                Ok::<_, TestError>(response.body(empty_body()).unwrap())
            },
        )
        .await;
        let response = running.response;
        assert_eq!(response.status(), status, "{method}");
        assert_eq!(response.headers()["etag"], "\"a\"");
        assert_eq!(collect(response.into_body()).await.unwrap(), b"");
        assert_eq!(within(running.device).await.unwrap().error, None);
        assert_eq!(within(running.handle.report()).await.error, None);
    }
}

/// An answer whose short body is declared but comes later.
async fn late(length: u64) -> (common::BodyTx, Running) {
    let (tx, body) = declared_body(4, length);
    let running = exchange(
        request("GET", "/events", &[], empty_body()),
        link(STREAM_CREDIT),
        BridgeConfig::default(),
        move |_| async move { Ok::<_, TestError>(answer(200, body)) },
    )
    .await;
    // The head is here, and not one byte of the body exists.
    assert_eq!(running.response.status(), 200);
    (tx, running)
}

#[tokio::test]
async fn a_head_does_not_wait_for_a_late_body() {
    let (tx, mut running) = late(5).await;
    let body = running.response.body_mut();
    tokio::task::yield_now().await;
    tx.send(data(b"late")).await.unwrap();
    assert_eq!(
        within(next_chunk(body)).await,
        Some(Ok(Bytes::from("late")))
    );
    tx.send(data(b"r")).await.unwrap();
    drop(tx);
    assert_eq!(within(next_chunk(body)).await, Some(Ok(Bytes::from("r"))));
    assert_eq!(within(next_chunk(body)).await, None);
    let report = within(running.device).await.unwrap();
    assert_eq!((report.response, report.error), (Outcome::Complete, None));
}

#[tokio::test]
async fn a_caller_that_leaves_before_a_late_body_ends_the_call() {
    let (tx, running) = late(5).await;
    drop(running.response);
    within(tx.closed()).await;
    let device = within(running.device).await.unwrap();
    assert_eq!(device.response, Outcome::Aborted);
    assert_eq!(device.error, Some(HttpErrorCode::Cancelled));
    let owner = within(running.handle.report()).await;
    assert_eq!(owner.response, Outcome::Released);
}

#[tokio::test]
async fn a_late_body_that_breaks_its_length_or_has_trailers_fails() {
    for (chunks, error) in [
        (vec![data(b"1234")], HttpErrorCode::LengthMismatch),
        (vec![data(b"123456")], HttpErrorCode::LengthMismatch),
        (
            vec![data(b"12345"), trailers("x-late", "1")],
            HttpErrorCode::UnsupportedFeature,
        ),
        (vec![Err(TestError)], HttpErrorCode::StreamInterrupted),
    ] {
        let (tx, running) = late(5).await;
        for chunk in chunks {
            tx.send(chunk).await.unwrap();
        }
        drop(tx);
        assert!(within(collect(running.response.into_body())).await.is_err());
        let report = within(running.device).await.unwrap();
        assert_eq!(report.response, Outcome::Aborted);
        assert_eq!(report.error, Some(error));
    }
}
