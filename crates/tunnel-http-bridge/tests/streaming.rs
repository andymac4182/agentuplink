//! Concurrency, half-close, SSE byte exactness, backpressure, cancellation
//! and deadlines through the owner and device adapters.

mod common;

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame as BodyFrame};
use tokio::sync::oneshot;
use tunnel_http_bridge::Frame;
use tunnel_http_bridge::{
    BridgeConfig, ChannelBody, Execution, GatewayError, HandlerCancellation, Outcome, PauseSignal,
    begin_paused, forward, serve,
};
use tunnel_http_forward::{HttpErrorCode, RecordKind, encode_body, encode_record};

/// Echo the request body into a streaming response as it arrives.
async fn echo_handler(request: Request<ChannelBody>) -> Result<Response<TestBody>, TestError> {
    let (tx, body) = test_body(4);
    tokio::spawn(async move {
        let mut upload = request.into_body();
        while let Some(chunk) = next_chunk(&mut upload).await {
            let frame = chunk.map(BodyFrame::data).map_err(|_| TestError);
            if tx.send(frame).await.is_err() {
                return;
            }
        }
    });
    Ok(Response::builder()
        .status(200)
        .header("content-type", "application/octet-stream")
        .body(body)
        .unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn early_response_arrives_and_streams_while_the_upload_is_still_open() {
    let (upload, body) = test_body(4);
    upload.send(data(b"part-1;")).await.unwrap();
    let mut running = exchange(
        request(
            "POST",
            "/echo",
            &[("content-type", "application/octet-stream")],
            body,
        ),
        link(STREAM_CREDIT),
        BridgeConfig::default(),
        echo_handler,
    )
    .await;
    // `upload` is still open: the response head and first echoed bytes must
    // not wait for the request END.
    assert_eq!(running.response.status(), StatusCode::OK);
    assert!(running.response.headers().get("content-length").is_none());
    let body = running.response.body_mut();
    assert_eq!(within(next_chunk(body)).await.unwrap().unwrap(), "part-1;");
    upload.send(data(b"part-2;")).await.unwrap();
    assert_eq!(within(next_chunk(body)).await.unwrap().unwrap(), "part-2;");
    drop(upload);
    let rest = within(collect(running.response.into_body())).await.unwrap();
    assert!(rest.is_empty());
    let owner = within(running.handle.report()).await;
    let device = within(running.device).await.unwrap();
    for report in [owner, device] {
        assert_eq!(report.request, Outcome::Complete);
        assert_eq!(report.response, Outcome::Complete);
        assert_eq!(report.execution, Execution::Dispatched);
        assert_eq!(report.error, None);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_half_close_ends_only_the_request_and_the_response_keeps_streaming() {
    let (upload, body) = test_body(4);
    let (gate_tx, gate_rx) = oneshot::channel::<()>();
    let link = link(STREAM_CREDIT);
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link;
    let (device_rx, request_log) = tap(device_rx, STREAM_CREDIT, Vec::new());
    let (owner_rx, response_log) = tap(owner_rx, STREAM_CREDIT, Vec::new());
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        move |request: Request<ChannelBody>| async move {
            let (tx, body) = test_body(4);
            tokio::spawn(async move {
                // A clean end of the request body happens only after END+FIN.
                let upload = collect(request.into_body())
                    .await
                    .expect("clean request end");
                let line = format!("upload-complete:{}\n", upload.len());
                tx.send(data(line.as_bytes())).await.unwrap();
                gate_rx.await.unwrap();
                for index in 0..3 {
                    let line = format!("after-half-close:{index}\n");
                    tx.send(data(line.as_bytes())).await.unwrap();
                }
            });
            Ok::<_, TestError>(
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(body)
                    .unwrap(),
            )
        },
    ));
    let (mut response, handle) = within(forward(
        request("POST", "/upload", &[], body),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
    ))
    .await;
    upload.send(data(b"synthetic-upload")).await.unwrap();
    drop(upload);
    let body = response.body_mut();
    assert_eq!(
        within(next_chunk(body)).await.unwrap().unwrap(),
        "upload-complete:16\n"
    );
    {
        let request = request_log.borrow();
        assert!(request.fin, "request FIN was forwarded");
        assert!(request.reset.is_none());
        assert_eq!(
            request.record_kinds(),
            [RecordKind::RequestHead, RecordKind::Body, RecordKind::End]
        );
        let response = response_log.borrow();
        assert!(
            !response.fin && response.reset.is_none(),
            "response still open"
        );
    }
    gate_tx.send(()).unwrap();
    let rest = within(collect(response.into_body())).await.unwrap();
    assert_eq!(
        rest,
        b"after-half-close:0\nafter-half-close:1\nafter-half-close:2\n"
    );
    let owner = within(handle.report()).await;
    let device = within(device).await.unwrap();
    assert_eq!(owner.error, None);
    assert_eq!(device.error, None);
    assert_eq!(device.request, Outcome::Complete);
    assert_eq!(device.response, Outcome::Complete);
    let response = response_log.borrow();
    assert!(response.fin && response.reset.is_none());
    assert_eq!(response.record_kinds().last(), Some(&RecordKind::End));
}

const SSE: &[u8] = b"data: caf\xc3\xa9\n\nid: 7\r\ndata: {\"a\":1}\r\n\r\n: keep\n\ndata: \xf0\x9f\x8e\x89\rdata: x\r\r";

async fn sse_exchange(chunks: Vec<Vec<u8>>, cuts: Vec<usize>) -> Vec<u8> {
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let (owner_rx, _log) = tap(owner_rx, STREAM_CREDIT, cuts);
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        move |_request: Request<ChannelBody>| async move {
            let frames = chunks.iter().map(|chunk| data(chunk)).collect();
            Ok::<_, TestError>(
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .header("cache-control", "no-store")
                    .body(frames_body(frames, None))
                    .unwrap(),
            )
        },
    ));
    let (response, handle) = within(forward(
        request(
            "GET",
            "/events",
            &[("accept", "text/event-stream")],
            empty_body(),
        ),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
    ))
    .await;
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = within(collect(response.into_body())).await.unwrap();
    assert_eq!(within(handle.report()).await.error, None);
    assert_eq!(within(device).await.unwrap().error, None);
    bytes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sse_body_split_by_the_handler_at_every_pair_of_offsets_is_byte_exact() {
    // Covers splits inside `\n`, `\r\n`, `\r`, blank-line delimiters and
    // two- and four-byte UTF-8 sequences.
    for first in 0..=SSE.len() {
        for second in first..=SSE.len() {
            let chunks = vec![
                SSE[..first].to_vec(),
                SSE[first..second].to_vec(),
                SSE[second..].to_vec(),
            ];
            let got = sse_exchange(chunks, Vec::new()).await;
            assert_eq!(got, SSE, "handler split at {first},{second}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sse_record_stream_cut_at_every_transport_offset_is_byte_exact() {
    // First learn the record stream length for a single-chunk body.
    let mut total = 0;
    {
        let Link {
            to_device,
            device_rx,
            to_owner,
            owner_rx,
            ..
        } = link(STREAM_CREDIT);
        let (owner_rx, log) = tap(owner_rx, STREAM_CREDIT, Vec::new());
        tokio::spawn(serve(
            profile(),
            BridgeConfig::default(),
            device_rx,
            to_owner,
            |_request: Request<ChannelBody>| async move {
                Ok::<_, TestError>(
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .header("cache-control", "no-store")
                        .body(frames_body(vec![data(SSE)], None))
                        .unwrap(),
                )
            },
        ));
        let (response, _handle) = within(forward(
            request("GET", "/events", &[], empty_body()),
            profile(),
            BridgeConfig::default(),
            to_device,
            owner_rx,
        ))
        .await;
        within(collect(response.into_body())).await.unwrap();
        total += log.borrow().bytes.len();
    }
    assert!(total > SSE.len());
    for cut in 1..total {
        let got = sse_exchange(vec![SSE.to_vec()], vec![cut]).await;
        assert_eq!(got, SSE, "transport cut at {cut}");
    }
    // And every byte in its own DATA frame at once.
    let got = sse_exchange(vec![SSE.to_vec()], (1..total).collect()).await;
    assert_eq!(got, SSE);
}

/// A lazily produced body that counts bytes handed out.
struct CountingBody {
    produced: Arc<AtomicU64>,
    chunk: usize,
    remaining: u64,
    dropped: Arc<AtomicBool>,
}

impl Body for CountingBody {
    type Data = Bytes;
    type Error = TestError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Bytes>, TestError>>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let len = (self.chunk as u64).min(self.remaining);
        self.remaining -= len;
        self.produced.fetch_add(len, Ordering::SeqCst);
        Poll::Ready(Some(Ok(BodyFrame::data(Bytes::from(vec![
            b'x';
            len as usize
        ])))))
    }
}

impl Drop for CountingBody {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

/// Every record fits in the queue. Neither credit nor the source forces
/// the device's response pump to yield to the request pump or watchdog.
struct ReadyResponse {
    reset_on_first_poll: Option<tunnel_http_bridge::FrameSender>,
    polled: Arc<AtomicU64>,
    chunk: &'static [u8],
}

impl Body for ReadyResponse {
    type Data = Bytes;
    type Error = TestError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Bytes>, TestError>>> {
        let n = self.polled.fetch_add(1, Ordering::SeqCst);
        if n == 0
            && let Some(owner) = &self.reset_on_first_poll
        {
            assert!(owner.reset(tunnel_http_bridge::ResetDetail {
                code: HttpErrorCode::Cancelled,
                execution: Execution::Dispatched,
            }));
        }
        Poll::Ready((n < 2_048).then(|| Ok(BodyFrame::data(Bytes::from_static(self.chunk)))))
    }
}

#[tokio::test]
async fn always_ready_response_yields_to_a_reset_after_request_fin() {
    // HEAD drains empty frames before sending headers. Ordinary GETs
    // pump them after headers, with or without DATA in the response.
    for (method, chunk) in [("GET", b"x".as_slice()), ("GET", b""), ("HEAD", b"")] {
        let link = link(64 * 1024);
        let owner = link.to_device.clone();
        let polled = Arc::new(AtomicU64::new(0));
        let count = Arc::clone(&polled);
        let running = exchange(
            request(method, "/events", &[], empty_body()),
            link,
            BridgeConfig::default(),
            move |request: Request<ChannelBody>| async move {
                assert!(collect(request.into_body()).await.unwrap().is_empty());
                Ok::<_, TestError>(Response::new(ReadyResponse {
                    reset_on_first_poll: Some(owner),
                    polled: count,
                    chunk,
                }))
            },
        )
        .await;
        let device = within(running.device).await.unwrap();
        assert_eq!(device.request, Outcome::Complete);
        assert_eq!(device.response, Outcome::Aborted);
        assert_eq!(device.execution, Execution::Dispatched);
        assert_eq!(device.error, Some(HttpErrorCode::Cancelled));
        assert!(polled.load(Ordering::SeqCst) < 2_048);
        drop(running.response);
        within(running.handle.report()).await;
    }
}

#[tokio::test(start_paused = true)]
async fn always_ready_empty_response_yields_to_the_device_deadline() {
    let deadline = Duration::from_secs(1);
    let polled = Arc::new(AtomicU64::new(0));
    let count = Arc::clone(&polled);
    let running = exchange_with(
        request("GET", "/events", &[], empty_body()),
        link(STREAM_CREDIT),
        BridgeConfig::default(),
        BridgeConfig::default().with_deadline(deadline).unwrap(),
        profile(),
        move |request: Request<ChannelBody>| async move {
            assert!(collect(request.into_body()).await.unwrap().is_empty());
            Ok::<_, TestError>(Response::new(ReadyResponse {
                reset_on_first_poll: None,
                polled: count,
                chunk: b"",
            }))
        },
    )
    .await;
    assert_eq!(running.response.status(), StatusCode::OK);
    tokio::time::advance(deadline).await;
    let device = within(running.device).await.unwrap();
    assert_eq!(device.request, Outcome::Complete);
    assert_eq!(device.response, Outcome::Aborted);
    assert_eq!(device.error, Some(HttpErrorCode::DeadlineExceeded));
    assert!((1..2_048).contains(&polled.load(Ordering::SeqCst)));
    let owner = within(running.handle.report()).await;
    assert_eq!(owner.error, Some(HttpErrorCode::DeadlineExceeded));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_consumer_bounds_bytes_produced_by_the_handler_and_queued() {
    const CREDIT: usize = 64 * 1024;
    const CHUNK: usize = 4096;
    let produced = Arc::new(AtomicU64::new(0));
    let dropped = Arc::new(AtomicBool::new(false));
    let link = link(CREDIT);
    let response_stats = Arc::clone(&link.response_stats);
    let handler_produced = Arc::clone(&produced);
    let handler_dropped = Arc::clone(&dropped);
    let mut running = exchange(
        request("GET", "/events", &[], empty_body()),
        link,
        BridgeConfig::default(),
        move |_request: Request<ChannelBody>| async move {
            Ok::<_, TestError>(
                Response::builder()
                    .status(200)
                    .body(CountingBody {
                        produced: handler_produced,
                        chunk: CHUNK,
                        remaining: 32 * 1024 * 1024,
                        dropped: handler_dropped,
                    })
                    .unwrap(),
            )
        },
    )
    .await;
    let body = running.response.body_mut();
    within(next_chunk(body)).await.unwrap().unwrap();
    // Stall the consumer until production stops moving.  Unbounded
    // buffering would never stabilize below the bound.
    let stalled = wait_until_stable(|| produced.load(Ordering::SeqCst)).await;
    // One handler chunk in hand, the stream credit, one DATA frame in the
    // owner pump, the body queue (4 chunks), and the chunk the consumer took.
    let bound = (CHUNK + CREDIT + CREDIT + 4 * CHUNK + CHUNK) as u64;
    assert!(
        stalled <= bound,
        "produced {stalled} bytes while stalled; bound {bound}"
    );
    // The queue high-water mark is bounded by the credit semaphore by
    // construction; the produced-bytes bound above is the meaningful check.
    assert!(response_stats.high_water() > 0, "the stream queue was used");
    // Reading resumes production.
    for _ in 0..64 {
        within(next_chunk(body)).await.unwrap().unwrap();
    }
    assert!(produced.load(Ordering::SeqCst) > stalled);
    drop(running.response);
    let device = within(running.device).await.unwrap();
    assert_eq!(device.response, Outcome::Aborted);
    assert_eq!(device.error, Some(HttpErrorCode::Cancelled));
    assert!(dropped.load(Ordering::SeqCst), "handler body was dropped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_handler_bounds_bytes_read_from_the_consumer_upload() {
    const CREDIT: usize = 64 * 1024;
    const CHUNK: usize = 4096;
    let produced = Arc::new(AtomicU64::new(0));
    let dropped = Arc::new(AtomicBool::new(false));
    let upload = CountingBody {
        produced: Arc::clone(&produced),
        chunk: CHUNK,
        remaining: 900 * 1024,
        dropped: Arc::clone(&dropped),
    };
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let link = link(CREDIT);
    let request_stats = Arc::clone(&link.request_stats);
    let running = tokio::spawn(async move {
        exchange(
            request("POST", "/upload", &[], upload),
            link,
            BridgeConfig::default(),
            move |request: Request<ChannelBody>| async move {
                release_rx.await.unwrap();
                let upload = collect(request.into_body()).await.unwrap();
                Ok::<_, TestError>(
                    Response::builder()
                        .status(200)
                        .body(ChannelBody::full(Bytes::from(upload.len().to_string())))
                        .unwrap(),
                )
            },
        )
        .await
    });
    let stalled = wait_until_stable(|| produced.load(Ordering::SeqCst)).await;
    // Owner: one chunk in hand plus stream credit.  Device: one DATA frame in
    // its pump plus the request body queue.
    let bound = (CHUNK + CREDIT + CREDIT + 4 * CHUNK) as u64;
    assert!(
        stalled <= bound,
        "read {stalled} upload bytes while the handler stalled; bound {bound}"
    );
    assert!(request_stats.high_water() > 0, "the stream queue was used");
    release_tx.send(()).unwrap();
    let running = within(running).await.unwrap();
    let body = within(collect(running.response.into_body())).await.unwrap();
    assert_eq!(body, (900 * 1024).to_string().as_bytes());
    assert_eq!(within(running.device).await.unwrap().error, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consumer_drop_mid_body_resets_both_directions_and_the_handler_observes_it() {
    let producer_closed = Arc::new(AtomicBool::new(false));
    let token_cancelled = Arc::new(AtomicBool::new(false));
    let (closed, cancelled) = (Arc::clone(&producer_closed), Arc::clone(&token_cancelled));
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let (device_rx, request_log) = tap(device_rx, STREAM_CREDIT, Vec::new());
    let (owner_rx, response_log) = tap(owner_rx, STREAM_CREDIT, Vec::new());
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        move |request: Request<ChannelBody>| async move {
            let token = request
                .extensions()
                .get::<HandlerCancellation>()
                .unwrap()
                .0
                .clone();
            tokio::spawn(async move {
                token.cancelled().await;
                cancelled.store(true, Ordering::SeqCst);
            });
            let (tx, body) = test_body(1);
            tokio::spawn(async move {
                for index in 0..2 {
                    let event = format!("data: {index}\n\n");
                    tx.send(data(event.as_bytes())).await.unwrap();
                }
                // Then stay idle, as an SSE stream between events does: the
                // owner pump is waiting on the device, not writing a body.
                tx.closed().await;
                closed.store(true, Ordering::SeqCst);
            });
            Ok::<_, TestError>(Response::builder().status(200).body(body).unwrap())
        },
    ));
    let (mut response, handle) = within(forward(
        request("GET", "/events", &[], empty_body()),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
    ))
    .await;
    for _ in 0..2 {
        within(next_chunk(response.body_mut()))
            .await
            .unwrap()
            .unwrap();
    }
    drop(response);
    let owner = within(handle.report()).await;
    let device = within(device).await.unwrap();
    // A release after the head is its own recorded outcome (M3-32); the
    // device's record, not the ingress's, says the call was cut short.
    assert_eq!(owner.response, Outcome::Released);
    assert_eq!(owner.error, Some(HttpErrorCode::Cancelled));
    assert_eq!(
        device.request,
        Outcome::Complete,
        "the GET had already ended"
    );
    assert_eq!(device.response, Outcome::Aborted);
    assert_eq!(device.error, Some(HttpErrorCode::Cancelled));
    assert_eq!(device.execution, Execution::Dispatched);
    within(async {
        while !(producer_closed.load(Ordering::SeqCst) && token_cancelled.load(Ordering::SeqCst)) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let request = request_log.borrow();
    assert_eq!(
        request.record_kinds(),
        [RecordKind::RequestHead, RecordKind::End]
    );
    assert!(request.fin);
    assert_eq!(
        request.reset.map(|detail| detail.code),
        Some(HttpErrorCode::Cancelled)
    );
    let response = response_log.borrow();
    assert!(!response.fin);
    assert!(response.reset.is_some(), "response direction reset");
    assert!(
        !response.record_kinds().contains(&RecordKind::End),
        "no fabricated END"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_the_forward_future_cancels_a_handler_that_is_not_reading_its_upload() {
    let handler_dropped = Arc::new(AtomicBool::new(false));
    let token_cancelled = Arc::new(AtomicBool::new(false));
    let (dropped, cancelled) = (Arc::clone(&handler_dropped), Arc::clone(&token_cancelled));
    let (started_tx, started_rx) = oneshot::channel();
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        move |request: Request<ChannelBody>| async move {
            struct Guard(Arc<AtomicBool>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let _guard = Guard(dropped);
            let token = request
                .extensions()
                .get::<HandlerCancellation>()
                .unwrap()
                .0
                .clone();
            tokio::spawn(async move {
                token.cancelled().await;
                cancelled.store(true, Ordering::SeqCst);
            });
            started_tx.send(()).unwrap();
            std::future::pending::<()>().await;
            Ok::<_, TestError>(Response::new(empty_body()))
        },
    ));
    let produced = Arc::new(AtomicU64::new(0));
    // Larger than the stream credit plus the device body queue, so the
    // device's request pump stalls on a handler that never reads.
    let upload = CountingBody {
        produced: Arc::clone(&produced),
        chunk: 4096,
        remaining: 900 * 1024,
        dropped: Arc::new(AtomicBool::new(false)),
    };
    let mut forwarding = Box::pin(forward(
        request("POST", "/upload", &[], upload),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
    ));
    tokio::select! {
        _ = &mut forwarding => panic!("no response head is ever produced"),
        started = started_rx => started.unwrap(),
    }
    let stalled = within(async {
        let mut last = u64::MAX;
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let now = produced.load(Ordering::SeqCst);
            if now == last {
                return now;
            }
            last = now;
        }
    })
    .await;
    assert!(stalled < 900 * 1024, "the upload is stalled, not finished");
    drop(forwarding);
    let device = within(device).await.unwrap();
    assert_eq!(device.error, Some(HttpErrorCode::Cancelled));
    assert_eq!(device.execution, Execution::Dispatched);
    assert!(
        handler_dropped.load(Ordering::SeqCst),
        "handler future dropped"
    );
    within(async {
        while !token_cancelled.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deadline_before_headers_is_a_504_with_unknown_execution() {
    let owner_config = BridgeConfig::default()
        .with_deadline(Duration::from_millis(150))
        .unwrap();
    let running = exchange_with(
        request("GET", "/events", &[], empty_body()),
        link(STREAM_CREDIT),
        owner_config,
        BridgeConfig::default(),
        profile(),
        |_request: Request<ChannelBody>| async move {
            std::future::pending::<()>().await;
            Ok::<_, TestError>(Response::new(empty_body()))
        },
    )
    .await;
    assert_eq!(running.response.status(), StatusCode::GATEWAY_TIMEOUT);
    let error = running.response.extensions().get::<GatewayError>().copied();
    assert_eq!(
        error,
        Some(GatewayError {
            code: HttpErrorCode::DeadlineExceeded,
            execution: Execution::Unknown,
        })
    );
    let body = within(collect(running.response.into_body())).await.unwrap();
    assert_eq!(
        body,
        br#"{"error":{"code":"HTTP_DEADLINE_EXCEEDED","execution":"unknown"}}"#
    );
    let device = within(running.device).await.unwrap();
    assert_eq!(device.error, Some(HttpErrorCode::DeadlineExceeded));
    assert_eq!(device.execution, Execution::Dispatched);
}

/// M4-47: a response DATA refusal at the relay's bounded budget is a scoped
/// stream failure, not a request-admission refusal.  The actor's local reset
/// makes its response carrier close without a connector RESET; after the
/// request FIN has reached the bridge, both public profiles use the same
/// mapping: the consumer receives 502 `HTTP_STREAM_INTERRUPTED` with
/// `unknown` execution, and the bridge emits its ordered RESET after FIN.
/// The existing RESET detail maps to `ADAPTER_FAILURE`; no new reason is
/// introduced for pressure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_47_pressure_is_http_interrupted_unknown_for_forward_and_proxy_profiles() {
    let interrupted =
        tunnel_http_bridge::detail_from_reason(tunnel_protocol::reset_reason::ADAPTER_FAILURE);
    assert_eq!(
        tunnel_http_bridge::reset_reason_for(interrupted),
        tunnel_protocol::reset_reason::ADAPTER_FAILURE
    );
    let profiles = [
        ("http-forward/1", profile()),
        (
            "http-proxy-v1",
            Arc::new(
                tunnel_http_forward::proxy::policies(
                    tunnel_http_forward::proxy::DEFAULT_REQUEST_BYTES,
                    tunnel_http_forward::proxy::DEFAULT_RESPONSE_BYTES,
                )
                .expect("the pinned proxy profile is valid"),
            ),
        ),
    ];

    for (profile_name, profile) in profiles {
        let Link {
            to_device,
            mut device_rx,
            to_owner,
            owner_rx,
            ..
        } = link(STREAM_CREDIT);
        let (handle, head) = begin_paused(
            request("GET", "/events", &[], empty_body()),
            profile,
            BridgeConfig::default(),
            to_device,
            owner_rx,
            PauseSignal::never(),
        );
        loop {
            match within(device_rx.recv()).await {
                Some(Frame::Data(_)) => {}
                Some(Frame::Fin) => break,
                other => panic!("{profile_name}: request did not reach FIN: {other:?}"),
            }
        }
        drop(to_owner);
        let response = within(head).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{profile_name}");
        assert_eq!(
            response.extensions().get::<GatewayError>().copied(),
            Some(GatewayError {
                code: HttpErrorCode::StreamInterrupted,
                execution: Execution::Unknown,
            }),
            "{profile_name}: typed public outcome"
        );
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .and_then(|value| value.to_str().ok()),
            Some("no-store"),
            "{profile_name}: gateway response is not cacheable"
        );
        assert_eq!(
            within(collect(response.into_body())).await.unwrap(),
            br#"{"error":{"code":"HTTP_STREAM_INTERRUPTED","execution":"unknown"}}"#,
            "{profile_name}: sanitized public body"
        );

        let report = within(handle.report()).await;
        assert_eq!(
            within(device_rx.recv()).await,
            Some(Frame::Reset(interrupted)),
            "{profile_name}: bridge RESET follows request FIN"
        );
        assert_eq!(
            report.error,
            Some(HttpErrorCode::StreamInterrupted),
            "{profile_name}"
        );
        assert_eq!(report.execution, Execution::Unknown, "{profile_name}");
        assert_eq!(report.request, Outcome::Complete, "{profile_name}");
        assert_eq!(report.response, Outcome::Aborted, "{profile_name}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deadline_after_headers_errors_the_body_instead_of_ending_it() {
    let owner_config = BridgeConfig::default()
        .with_deadline(Duration::from_millis(200))
        .unwrap();
    let (tx, body) = test_body(1);
    let running = exchange_with(
        request("GET", "/events", &[], empty_body()),
        link(STREAM_CREDIT),
        owner_config,
        BridgeConfig::default(),
        profile(),
        move |_request: Request<ChannelBody>| async move {
            tx.send(data(b"data: first\n\n")).await.unwrap();
            tokio::spawn(async move {
                std::future::pending::<()>().await;
                drop(tx);
            });
            Ok::<_, TestError>(Response::builder().status(200).body(body).unwrap())
        },
    )
    .await;
    assert_eq!(running.response.status(), StatusCode::OK);
    let error = within(collect(running.response.into_body()))
        .await
        .unwrap_err();
    assert_eq!(error.code(), HttpErrorCode::DeadlineExceeded);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_completed_response_survives_a_later_upload_failure() {
    let (upload, body) = test_body(4);
    upload.send(data(b"unread upload")).await.unwrap();
    let mut running = exchange(
        request("POST", "/upload", &[], body),
        link(STREAM_CREDIT),
        BridgeConfig::default(),
        |request: Request<ChannelBody>| async move {
            // Answer without reading the upload; the device discards it.
            drop(request);
            Ok::<_, TestError>(Response::new(frames_body(
                vec![data(b"early and complete")],
                None,
            )))
        },
    )
    .await;
    let mut complete = Vec::new();
    while let Some(chunk) = within(next_chunk(running.response.body_mut())).await {
        complete.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(complete, b"early and complete");
    // Wait until the owner has seen the response FIN before failing the upload.
    within(async {
        while !http_body::Body::is_end_stream(running.response.body()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    upload.send(Err(TestError)).await.unwrap();
    let owner = within(running.handle.report()).await;
    assert_eq!(owner.response, Outcome::Complete, "response stays complete");
    assert_eq!(owner.request, Outcome::Aborted);
    assert_eq!(owner.error, Some(HttpErrorCode::StreamInterrupted));
    let device = within(running.device).await.unwrap();
    assert_eq!(device.response, Outcome::Complete);
    assert_eq!(device.request, Outcome::Aborted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_upload_over_the_body_limit_is_413_from_the_owner() {
    let produced = Arc::new(AtomicU64::new(0));
    let upload = CountingBody {
        produced: Arc::clone(&produced),
        chunk: 4096,
        remaining: REQUEST_LIMIT + 1,
        dropped: Arc::new(AtomicBool::new(false)),
    };
    let running = exchange(
        request("POST", "/upload", &[], upload),
        link(STREAM_CREDIT),
        BridgeConfig::default(),
        |request: Request<ChannelBody>| async move {
            collect(request.into_body()).await.map_err(|_| TestError)?;
            Ok::<_, TestError>(Response::new(empty_body()))
        },
    )
    .await;
    assert_eq!(running.response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        running.response.extensions().get::<GatewayError>().copied(),
        Some(GatewayError {
            code: HttpErrorCode::BodyLimit,
            execution: Execution::Unknown,
        })
    );
    let device = within(running.device).await.unwrap();
    assert_eq!(device.error, Some(HttpErrorCode::BodyLimit));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_keeps_accounting_peer_frames_until_the_device_learns_of_the_reset() {
    const CREDIT: usize = 64 * 1024;
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(CREDIT);
    // The owner's RESET travels slowly; the device's response writes are
    // stalled on credit the whole time.
    let (device_rx, _log) =
        tap_with_reset_delay(device_rx, CREDIT, Vec::new(), Duration::from_millis(150));
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        |_request: Request<ChannelBody>| async move {
            // A paced producer, so discarded bytes stay far below the
            // response body limit while the RESET is in flight.
            let (tx, body) = test_body(1);
            tokio::spawn(async move {
                while tx.send(data(&[b'x'; 4096])).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
            Ok::<_, TestError>(Response::builder().status(200).body(body).unwrap())
        },
    ));
    let (mut response, handle) = within(forward(
        request("GET", "/events", &[], empty_body()),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
    ))
    .await;
    within(next_chunk(response.body_mut()))
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(response);
    let device = within(device).await.unwrap();
    assert_eq!(
        device.error,
        Some(HttpErrorCode::Cancelled),
        "the device saw the ordered RESET, not a carrier failure"
    );
    assert_eq!(
        within(handle.report()).await.error,
        Some(HttpErrorCode::Cancelled)
    );
}

/// Review regression: a RESET queued *after* the owner's request FIN must
/// still reach a device whose request pump is stalled delivering an unread
/// upload into a full body queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reset_after_request_fin_cancels_a_device_stalled_on_an_unread_upload() {
    // One full record each.
    const PAYLOAD: usize = 65_456;
    let token_cancelled = Arc::new(AtomicBool::new(false));
    let cancelled = Arc::clone(&token_cancelled);
    let link = link(STREAM_CREDIT);
    let request_stats = Arc::clone(&link.request_stats);
    let request_sender = link.to_device.clone();
    let chunks = (0..6).map(|_| data(&[b'u'; PAYLOAD])).collect();
    let upload_len = (6 * PAYLOAD).to_string();
    let mut running = exchange(
        request(
            "POST",
            "/upload",
            &[("content-length", &upload_len)],
            frames_body(chunks, None),
        ),
        link,
        BridgeConfig::default(),
        move |request: Request<ChannelBody>| async move {
            let token = request
                .extensions()
                .get::<HandlerCancellation>()
                .unwrap()
                .0
                .clone();
            tokio::spawn(async move {
                token.cancelled().await;
                cancelled.store(true, Ordering::SeqCst);
            });
            // Hold the request (and its body queue) without reading it, and
            // stream SSE until the consumer goes away.
            let (tx, body) = test_body(1);
            tokio::spawn(async move {
                let _unread = request;
                while tx.send(data(b"data: tick\n\n")).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            Ok::<_, TestError>(Response::builder().status(200).body(body).unwrap())
        },
    )
    .await;
    within(next_chunk(running.response.body_mut()))
        .await
        .unwrap()
        .unwrap();
    // Deterministic ordering: the owner has queued FIN, and the device pump
    // has taken the head and five BODY records (four fill its body queue and
    // one is in hand), leaving exactly the sixth BODY record and END queued.
    let stalled_queue = 8 + PAYLOAD + 8;
    within(async {
        while !(request_sender.fin_sent() && request_stats.queued() == stalled_queue) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    drop(request_sender);
    drop(running.response);
    let bound = Duration::from_secs(5);
    let device = tokio::time::timeout(bound, running.device)
        .await
        .expect("device report returns promptly")
        .unwrap();
    assert_eq!(device.error, Some(HttpErrorCode::Cancelled));
    assert_eq!(device.execution, Execution::Dispatched);
    let owner = tokio::time::timeout(bound, running.handle.report())
        .await
        .expect("owner report returns promptly");
    assert_eq!(owner.error, Some(HttpErrorCode::Cancelled));
    assert_eq!(owner.request, Outcome::Complete, "the upload had finished");
    tokio::time::timeout(bound, async {
        while !token_cancelled.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("handler observed cancellation");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_terminal_discard_is_bounded_by_the_deadline_when_the_device_never_finishes() {
    let config = BridgeConfig::default()
        .with_deadline(Duration::from_millis(300))
        .unwrap();
    let Link {
        to_device,
        mut device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    // A device that answers with a head and one BODY record, then goes
    // silent forever: it never sends FIN or RESET and never drops its sender.
    let silent = tokio::spawn(async move {
        while let Some(frame) = device_rx.recv().await {
            if frame == Frame::Fin {
                break;
            }
        }
        let mut records = Vec::new();
        encode_record(
            RecordKind::ResponseHead,
            br#"{"status":200,"headers":[],"body_length":null}"#,
            &mut records,
        )
        .unwrap();
        encode_body(b"data: 1\n\n", &mut records);
        to_owner.send_data(Bytes::from(records)).await.unwrap();
        std::future::pending::<()>().await;
        drop((to_owner, device_rx));
    });
    let (mut response, handle) = within(forward(
        request("GET", "/events", &[], empty_body()),
        profile(),
        config,
        to_device,
        owner_rx,
    ))
    .await;
    within(next_chunk(response.body_mut()))
        .await
        .unwrap()
        .unwrap();
    drop(response);
    let report = tokio::time::timeout(Duration::from_secs(5), handle.report())
        .await
        .expect("the owner report is bounded by the deadline");
    assert_eq!(report.error, Some(HttpErrorCode::Cancelled));
    silent.abort();
}

/// LOSS-08: the report waits for a silent device until the deadline, but what
/// a call holds for its caller can go as soon as the caller has.
#[tokio::test(start_paused = true)]
async fn an_exchange_settles_when_its_consumer_leaves_a_silent_device() {
    let Link {
        to_device,
        device_rx: _silent,
        to_owner: _open,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let (handle, head) = tunnel_http_bridge::begin_paused(
        request("GET", "/events", &[], empty_body()),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
        tunnel_http_bridge::PauseSignal::never(),
    );
    let settled = handle.settled();
    tokio::pin!(settled);
    let second = Duration::from_secs(1);
    assert!(tokio::time::timeout(second, &mut settled).await.is_err());
    drop(head);
    tokio::time::timeout(second, settled)
        .await
        .expect("settled at once");
    let mut report = tokio::spawn(handle.report());
    assert!(tokio::time::timeout(second, &mut report).await.is_err());
    let report = report.await.expect("bounded by the deadline");
    assert_eq!(report.error, Some(HttpErrorCode::Cancelled));
}

#[test]
fn bridge_config_has_no_unlimited_deadline() {
    use tunnel_http_bridge::{ConfigError, DEFAULT_DEADLINE, MAX_DEADLINE};
    assert_eq!(BridgeConfig::default().deadline(), DEFAULT_DEADLINE);
    assert!(DEFAULT_DEADLINE <= MAX_DEADLINE);
    assert_eq!(
        BridgeConfig::default().with_deadline(MAX_DEADLINE + Duration::from_nanos(1)),
        Err(ConfigError::Deadline)
    );
    assert_eq!(
        BridgeConfig::default().with_deadline(Duration::ZERO),
        Err(ConfigError::Deadline)
    );
    assert!(BridgeConfig::default().with_deadline(MAX_DEADLINE).is_ok());
    assert_eq!(
        BridgeConfig::default().with_body_queue(0),
        Err(ConfigError::BodyQueue)
    );
}

/// The owner is stalled delivering a response the device already finished
/// (END and FIN queued) when the device resets for an upload failure.  The
/// post-FIN RESET must not truncate the completed response.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn post_fin_device_reset_does_not_truncate_a_completed_response_being_delivered() {
    // One full record each.
    const PAYLOAD: usize = 65_456;
    let owner_profile = profile();
    let mut request_policy = owner_profile.request.clone();
    // Rebuild the device request policy with a tiny body limit.
    let mut small = tunnel_http_forward::RequestPolicy::new(16).unwrap();
    small
        .allow_route(tunnel_http_forward::Method::Post, "/upload")
        .unwrap();
    small.allow_http_version(tunnel_http_forward::HttpVersion::Http11);
    std::mem::swap(&mut request_policy, &mut small);
    let device_profile = Arc::new(tunnel_http_bridge::Profile {
        request: request_policy,
        response: owner_profile.response.clone(),
    });
    let link = link(STREAM_CREDIT);
    let response_stats = Arc::clone(&link.response_stats);
    let response_sender = link.to_owner.clone();
    let (upload, body) = test_body(1);
    let expected: Vec<u8> = (0..6u8)
        .flat_map(|index| vec![b'a' + index; PAYLOAD])
        .collect();
    let chunks: Vec<_> = expected.chunks(PAYLOAD).map(data).collect();
    let running = exchange_with(
        request("POST", "/upload", &[], body),
        link,
        BridgeConfig::default(),
        BridgeConfig::default(),
        device_profile,
        move |request: Request<ChannelBody>| async move {
            drop(request);
            Ok::<_, TestError>(
                Response::builder()
                    .status(200)
                    .body(frames_body(chunks, None))
                    .unwrap(),
            )
        },
    )
    .await;
    // Deterministic ordering: the device has queued its response FIN, and
    // the owner pump has taken the head and five BODY records (four in the
    // body queue, one in hand), leaving the sixth BODY record and END queued.
    let stalled_queue = 8 + PAYLOAD + 8;
    within(async {
        while !(response_sender.fin_sent() && response_stats.queued() == stalled_queue) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    drop(response_sender);
    // Now the upload exceeds the device's limit: the device resets after its
    // response FIN, and its report returns once the owner's request ends.
    upload.send(data(&[b'u'; 32])).await.unwrap();
    drop(upload);
    let device = within(running.device).await.unwrap();
    assert_eq!(device.error, Some(HttpErrorCode::BodyLimit));
    assert_eq!(device.response, Outcome::Complete);
    // Only now does the consumer read: it receives the whole response.
    let received = within(collect(running.response.into_body()))
        .await
        .expect("a completed response is not truncated by a later RESET");
    assert_eq!(received, expected);
    let owner = within(running.handle.report()).await;
    assert_eq!(owner.response, Outcome::Complete);
    // Both owner directions had completed before the RESET arrived, so the
    // owner records no failure for an exchange it finished.
    assert_eq!(owner.request, Outcome::Complete);
}

/// Review regression: when the owner's deadline fires while the device is
/// busy streaming, the owner must keep accounting device frames long enough
/// for its RESET to arrive, so the device records the deadline rather than a
/// vanished receiver.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_deadline_reaches_a_busy_device_as_an_ordered_reset() {
    const CREDIT: usize = 64 * 1024;
    let owner_config = BridgeConfig::default()
        .with_deadline(Duration::from_secs(1))
        .unwrap();
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(CREDIT);
    // The owner's RESET reaches the device only after a carrier delay.
    let (device_rx, _log) =
        tap_with_reset_delay(device_rx, CREDIT, Vec::new(), Duration::from_millis(150));
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        |_request: Request<ChannelBody>| async move {
            let (tx, body) = test_body(1);
            tokio::spawn(async move {
                while tx.send(data(&[b'x'; 4096])).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
            Ok::<_, TestError>(Response::builder().status(200).body(body).unwrap())
        },
    ));
    let (response, handle) = within(forward(
        request("GET", "/events", &[], empty_body()),
        profile(),
        owner_config,
        to_device,
        owner_rx,
    ))
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    // The consumer reads nothing, so the device's writes stall on credit.
    let owner = within(handle.report()).await;
    assert_eq!(owner.error, Some(HttpErrorCode::DeadlineExceeded));
    let device = within(device).await.unwrap();
    assert_eq!(
        device.error,
        Some(HttpErrorCode::DeadlineExceeded),
        "the device saw the ordered RESET, not an interrupted carrier"
    );
    drop(response);
}

/// M3-32.  An MCP client (rmcp 3.4.0's `close_on_response`) drops a POST's
/// SSE stream once the final JSON-RPC response has arrived.  The device sends
/// END and FIN straight after that event, but they can reach the ingress
/// later than the release.  The ingress cannot tell a release after the
/// application's final message from one in the middle of it without
/// interpreting the body, which the relay does not do, so it records the
/// release as [`Outcome::Released`] — never as a completed exchange and not
/// as an ordinary abort — and the device's record, which finished before the
/// RESET arrived, is the one that says the call completed.
///
/// The frames after the final event (END and FIN) are held between the
/// device and the ingress until the consumer has released the body and the
/// ingress has sent its RESET: the window the gate's drain used to hide.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_after_the_final_event_and_before_end_is_recorded_as_released() {
    const INTERIM: &[u8] = b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n";
    const FINAL: &[u8] = b"data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n";
    let Link {
        to_device,
        device_rx,
        to_owner,
        mut owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let (device_rx, request_log) = tap(device_rx, STREAM_CREDIT, Vec::new());
    let (held_tx, held_rx, _) = tunnel_http_bridge::channel(STREAM_CREDIT);
    let released = Arc::new(tokio::sync::Notify::new());
    let release = Arc::clone(&released);
    // Forward everything up to the end of the final event at once; hold the
    // rest (END) and FIN until the consumer has gone.
    let relay = tokio::spawn(async move {
        let mut seen: Vec<u8> = Vec::new();
        let mut sent = 0usize;
        let mut cut: Option<usize> = None;
        let mut fin = false;
        while let Some(frame) = owner_rx.recv().await {
            match frame {
                Frame::Data(bytes) => {
                    seen.extend_from_slice(&bytes);
                    if cut.is_none() {
                        cut = seen
                            .windows(FINAL.len())
                            .position(|window| window == FINAL)
                            .map(|at| at + FINAL.len());
                    }
                    let upto = cut.unwrap_or(seen.len()).min(seen.len());
                    if upto > sent {
                        held_tx
                            .send_data(Bytes::copy_from_slice(&seen[sent..upto]))
                            .await
                            .unwrap();
                        sent = upto;
                    }
                }
                Frame::Fin => {
                    fin = true;
                    break;
                }
                Frame::Reset(_) => break,
            }
        }
        let held = seen.len() - sent;
        release.notified().await;
        if held > 0 {
            let _ = held_tx
                .send_data(Bytes::copy_from_slice(&seen[sent..]))
                .await;
        }
        if fin {
            let _ = held_tx.finish();
        }
        (fin, held)
    });
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        |_request: Request<ChannelBody>| async move {
            Ok::<_, TestError>(
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(frames_body(vec![data(INTERIM), data(FINAL)], None))
                    .unwrap(),
            )
        },
    ));
    let (mut response, handle) = within(forward(
        request("GET", "/events", &[], empty_body()),
        profile(),
        BridgeConfig::default(),
        to_device,
        held_rx,
    ))
    .await;
    let mut received = Vec::new();
    while !received.ends_with(FINAL) {
        let chunk = within(next_chunk(response.body_mut()))
            .await
            .expect("a chunk")
            .expect("no body error before the final event");
        received.extend_from_slice(&chunk);
    }
    assert_eq!(
        received,
        [INTERIM, FINAL].concat(),
        "the consumer has the whole call"
    );
    // The device finished its response before the consumer let go.
    let device = within(device).await.unwrap();
    assert_eq!(device.response, Outcome::Complete);
    assert_eq!(device.error, None, "the device completed the call");
    assert_eq!(device.execution, Execution::Dispatched);
    // The consumer releases the body; END and FIN are still in transit.
    drop(response);
    within(async {
        while request_log.borrow().reset.is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert_eq!(
        request_log.borrow().reset.map(|detail| detail.code),
        Some(HttpErrorCode::Cancelled),
        "the transport is still cancelled, so a handler still running is told"
    );
    released.notify_one();
    let (fin, held) = within(relay).await.unwrap();
    assert!(fin && held > 0, "END and FIN really were held back");
    let ingress = within(handle.report()).await;
    assert_eq!(ingress.request, Outcome::Complete);
    assert_eq!(
        ingress.response,
        Outcome::Released,
        "a release after the head is recorded as released, not aborted and not complete"
    );
    assert_eq!(ingress.error, Some(HttpErrorCode::Cancelled));
    assert_eq!(ingress.execution, Execution::Dispatched);
}

/// M3-14.  [`begin_paused`] hands back the exchange's handle before the
/// response head exists, so a consumer that leaves while its request is
/// dispatched and unanswered — the head future dropped — still yields a
/// terminal report for the caller to record.  Before the head it is an
/// ordinary consumer cancellation, not a release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consumer_that_leaves_before_any_head_still_yields_a_report() {
    let (started_tx, started_rx) = oneshot::channel();
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        move |_request: Request<ChannelBody>| async move {
            started_tx.send(()).unwrap();
            std::future::pending::<()>().await;
            Ok::<_, TestError>(Response::new(empty_body()))
        },
    ));
    let (handle, head) = tunnel_http_bridge::begin_paused(
        request("GET", "/events", &[], empty_body()),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
        tunnel_http_bridge::PauseSignal::never(),
    );
    within(started_rx).await.unwrap();
    drop(head);
    let ingress = within(handle.report()).await;
    assert_eq!(ingress.error, Some(HttpErrorCode::Cancelled));
    assert_eq!(ingress.response, Outcome::Aborted, "no head, so no release");
    let device = within(device).await.unwrap();
    assert_eq!(device.error, Some(HttpErrorCode::Cancelled));
    assert_eq!(device.execution, Execution::Dispatched);
}

/// Spawn a device exchange whose handler streams one SSE event and then
/// idles, and report its [`HandlerCancellation`] token once it has one.
fn idle_sse_device(
    device_rx: tunnel_http_bridge::FrameReceiver,
    to_owner: tunnel_http_bridge::FrameSender,
) -> (
    tokio::task::JoinHandle<tunnel_http_bridge::ExchangeReport>,
    oneshot::Receiver<tokio_util::sync::CancellationToken>,
) {
    let (token_tx, token_rx) = oneshot::channel();
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        move |request: Request<ChannelBody>| async move {
            let token = request
                .extensions()
                .get::<HandlerCancellation>()
                .unwrap()
                .0
                .clone();
            let _ = token_tx.send(token);
            let (tx, body) = test_body(1);
            tokio::spawn(async move {
                tx.send(data(b"data: 0\n\n")).await.unwrap();
                tx.closed().await;
            });
            Ok::<_, TestError>(Response::builder().status(200).body(body).unwrap())
        },
    ));
    (device, token_rx)
}

/// Task row M3-53: the connector reclaims an HTTP stream (STREAM_FORGET) as
/// soon as both sides' terminals are proved, and dropping the stream's state
/// aborts its exchange task. After a RESET that can happen before the task is
/// next polled, before its watchdog has cancelled the handler. An exchange
/// future dropped before its response completed must cancel the handler.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exchange_task_aborted_before_its_response_completed_cancels_the_handler() {
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let (device, token) = idle_sse_device(device_rx, to_owner);
    let (mut response, _handle) = within(forward(
        request("GET", "/events", &[], empty_body()),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
    ))
    .await;
    within(next_chunk(response.body_mut()))
        .await
        .unwrap()
        .unwrap();
    let token = within(token).await.unwrap();
    assert!(!token.is_cancelled(), "the exchange is still running");
    // What dropping the connector's stream state does to a live exchange.
    device.abort();
    assert!(within(device).await.unwrap_err().is_cancelled());
    assert!(
        token.is_cancelled(),
        "an abandoned exchange must still cancel its handler"
    );
}

/// The other side of M3-53's rule: `HandlerCancellation` is for an exchange
/// that ends before its response completes. One whose response already
/// completed -- here while the upload is still open -- is not cancelled by
/// being dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exchange_task_aborted_after_its_response_completed_does_not_cancel_the_handler() {
    let (upload, body) = test_body(4);
    upload.send(data(b"part-1;")).await.unwrap();
    let (token_tx, token_rx) = oneshot::channel();
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        move |request: Request<ChannelBody>| async move {
            let token = request
                .extensions()
                .get::<HandlerCancellation>()
                .unwrap()
                .0
                .clone();
            let _ = token_tx.send(token);
            // Keep the request body open and unread: the upload outlives
            // the complete response.
            tokio::spawn(async move {
                let _request = request;
                std::future::pending::<()>().await;
            });
            Ok::<_, TestError>(Response::builder().status(200).body(full(b"done")).unwrap())
        },
    ));
    let (response, handle) = within(forward(
        request(
            "POST",
            "/echo",
            &[("content-type", "application/octet-stream")],
            body,
        ),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
    ))
    .await;
    assert_eq!(
        within(collect(response.into_body())).await.unwrap(),
        b"done"
    );
    let token = within(token_rx).await.unwrap();
    device.abort();
    assert!(within(device).await.unwrap_err().is_cancelled());
    assert!(
        !token.is_cancelled(),
        "a completed response is not a cancellation"
    );
    drop((upload, handle));
}

/// Task row M4-71: the response-head bound applied by one endpoint.
const HEAD_BOUND: Duration = Duration::from_millis(150);

fn head_bounded() -> BridgeConfig {
    BridgeConfig::default()
        .with_response_head_deadline(HEAD_BOUND)
        .unwrap()
}

/// M4-71: a streaming response outlives the device's response-head bound.
/// The SSE head arrives at once, then the stream stays open and silent for
/// longer than the bound between events and ends cleanly at four times it.
/// Before M4-71 the connector clamped the device's absolute deadline to the
/// single-request timeout, which cut exactly this stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_streaming_response_outlives_the_response_head_bound() {
    const EVENTS: [&[u8]; 3] = [b"data: first\n\n", b"data: second\n\n", b"data: third\n\n"];
    let (tx, body) = test_body(1);
    let started = tokio::time::Instant::now();
    let running = exchange_with(
        request("GET", "/events", &[], empty_body()),
        link(STREAM_CREDIT),
        head_bounded(),
        head_bounded(),
        profile(),
        move |_request: Request<ChannelBody>| async move {
            tokio::spawn(async move {
                for event in EVENTS {
                    tx.send(data(event)).await.unwrap();
                    tokio::time::sleep(HEAD_BOUND * 4 / 3).await;
                }
            });
            Ok::<_, TestError>(
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(body)
                    .unwrap(),
            )
        },
    )
    .await;
    assert_eq!(running.response.status(), StatusCode::OK);
    let received = within(collect(running.response.into_body()))
        .await
        .expect("the stream ends cleanly, not at the head bound");
    assert_eq!(received, EVENTS.concat());
    assert!(
        started.elapsed() >= HEAD_BOUND * 3,
        "the stream must have outlived the head bound several times over"
    );
    let device = within(running.device).await.unwrap();
    assert_eq!(device.error, None);
    assert_eq!(device.response, Outcome::Complete);
    let owner = within(running.handle.report()).await;
    assert_eq!(owner.error, None);
    assert_eq!(owner.response, Outcome::Complete);
}

/// M4-71: a handler that never answers still fails at the device's
/// response-head bound, long before the absolute deadline (300 s here).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_handler_that_never_answers_misses_the_response_head_bound() {
    let started = tokio::time::Instant::now();
    let running = exchange_with(
        request("POST", "/upload", &[], empty_body()),
        link(STREAM_CREDIT),
        BridgeConfig::default(),
        head_bounded(),
        profile(),
        |_request: Request<ChannelBody>| async move {
            std::future::pending::<()>().await;
            Ok::<_, TestError>(Response::new(empty_body()))
        },
    )
    .await;
    assert_eq!(running.response.status(), StatusCode::GATEWAY_TIMEOUT);
    let error = running.response.extensions().get::<GatewayError>().copied();
    assert_eq!(
        error.map(|error| error.code),
        Some(HttpErrorCode::DeadlineExceeded)
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    let device = within(running.device).await.unwrap();
    assert_eq!(device.error, Some(HttpErrorCode::DeadlineExceeded));
    assert_eq!(device.execution, Execution::Dispatched);
}

/// M4-71: the owner endpoint honours the same bound when the device never
/// sends a `RESPONSE_HEAD`, and the device then learns of it by RESET.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_without_a_response_head_misses_the_response_head_bound() {
    let started = tokio::time::Instant::now();
    let running = exchange_with(
        request("POST", "/upload", &[], empty_body()),
        link(STREAM_CREDIT),
        head_bounded(),
        BridgeConfig::default(),
        profile(),
        |_request: Request<ChannelBody>| async move {
            std::future::pending::<()>().await;
            Ok::<_, TestError>(Response::new(empty_body()))
        },
    )
    .await;
    assert_eq!(running.response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(started.elapsed() < Duration::from_secs(10));
    let owner = within(running.handle.report()).await;
    assert_eq!(owner.error, Some(HttpErrorCode::DeadlineExceeded));
    let device = within(running.device).await.unwrap();
    assert!(
        device.error.is_some(),
        "the device must see the owner's RESET"
    );
}

/// The bound is validated like the absolute deadline and never outlives it.
#[test]
fn the_response_head_bound_is_finite_and_capped_by_the_deadline() {
    assert!(
        BridgeConfig::default()
            .with_response_head_deadline(Duration::ZERO)
            .is_err()
    );
    assert!(
        BridgeConfig::default()
            .with_response_head_deadline(tunnel_http_bridge::MAX_DEADLINE + Duration::from_secs(1))
            .is_err()
    );
    assert_eq!(BridgeConfig::default().response_head_deadline(), None);
    let capped = BridgeConfig::default()
        .with_deadline(Duration::from_secs(2))
        .unwrap()
        .with_response_head_deadline(Duration::from_secs(60))
        .unwrap();
    assert_eq!(
        capped.response_head_deadline(),
        Some(Duration::from_secs(2))
    );
}

/// A request body whose first poll panics, ending the exchange task before
/// it answers the consumer's head.
struct PanickingBody;

impl Body for PanickingBody {
    type Data = Bytes;
    type Error = TestError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Bytes>, TestError>>> {
        panic!("synthetic request body panic");
    }
}

/// M6-C278 item 1.  An exchange task that ends without answering the head
/// (here its request body panics) must not leave the consumer waiting: the
/// pending head resolves to a gateway failure.  The head future used to keep
/// the head sender alive through its own `Arc<Owner>`, so the queue never
/// closed and the head never resolved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exchange_task_that_ends_unanswered_still_resolves_the_head() {
    let Link {
        to_device,
        device_rx: _device_rx,
        to_owner: _to_owner,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let (handle, head) = tunnel_http_bridge::begin_paused(
        request(
            "POST",
            "/echo",
            &[("content-type", "application/octet-stream")],
            PanickingBody,
        ),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
        tunnel_http_bridge::PauseSignal::never(),
    );
    let response = tokio::time::timeout(Duration::from_secs(5), head)
        .await
        .expect("the head resolves once the exchange task is gone");
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let report = within(handle.report()).await;
    assert_eq!(report.error, Some(HttpErrorCode::StreamInterrupted));
}

/// Task row M3-53: a handler that never answers and ignores its
/// `HandlerCancellation` -- ACP's bridge never reads the token -- must still
/// be dropped when the connector abandons the exchange task. The handler ran
/// on a plain spawned task, so dropping the exchange detached it with no
/// deadline, head bound or discard bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_abandoned_exchange_drops_a_handler_that_never_answers() {
    struct Dropped(Option<oneshot::Sender<()>>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let (entered_tx, entered_rx) = oneshot::channel();
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        move |_request: Request<ChannelBody>| async move {
            let _guard = Dropped(Some(dropped_tx));
            let _ = entered_tx.send(());
            std::future::pending::<Result<Response<TestBody>, TestError>>().await
        },
    ));
    let owner = tokio::spawn(forward(
        request("GET", "/events", &[], empty_body()),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
    ));
    within(entered_rx).await.unwrap();
    // What dropping the connector's stream state does to a live exchange.
    device.abort();
    assert!(within(device).await.unwrap_err().is_cancelled());
    within(dropped_rx)
        .await
        .expect("the handler future must be dropped with its exchange");
    owner.abort();
}

/// Task row M3-53 (review of #251): one cancellation rule. A response that
/// completed while the upload was still open is not cancelled when the owner
/// then resets the upload and the exchange runs to its end -- the watchdog
/// follows the same rule as an abandoned exchange.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reset_upload_after_a_completed_response_does_not_cancel_the_handler() {
    let (upload, body) = test_body(4);
    upload.send(data(b"part-1;")).await.unwrap();
    let (token_tx, token_rx) = oneshot::channel();
    let Link {
        to_device,
        device_rx,
        to_owner,
        owner_rx,
        ..
    } = link(STREAM_CREDIT);
    let device = tokio::spawn(serve(
        profile(),
        BridgeConfig::default(),
        device_rx,
        to_owner,
        move |request: Request<ChannelBody>| async move {
            let token = request
                .extensions()
                .get::<HandlerCancellation>()
                .unwrap()
                .0
                .clone();
            let _ = token_tx.send(token);
            tokio::spawn(async move {
                let _request = request;
                std::future::pending::<()>().await;
            });
            Ok::<_, TestError>(Response::builder().status(200).body(full(b"done")).unwrap())
        },
    ));
    let (response, handle) = within(forward(
        request(
            "POST",
            "/echo",
            &[("content-type", "application/octet-stream")],
            body,
        ),
        profile(),
        BridgeConfig::default(),
        to_device,
        owner_rx,
    ))
    .await;
    assert_eq!(
        within(collect(response.into_body())).await.unwrap(),
        b"done"
    );
    let token = within(token_rx).await.unwrap();
    // The owner resets the still-open upload.
    handle.cancel();
    let report = within(device).await.unwrap();
    assert_eq!(report.response, Outcome::Complete);
    assert_eq!(report.request, Outcome::Aborted);
    assert!(
        !token.is_cancelled(),
        "a completed response is not a cancellation"
    );
    drop(upload);
}
