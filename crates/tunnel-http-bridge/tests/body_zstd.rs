//! BODY_ZSTD through both adapters: the bytes that arrive, what is refused,
//! and what stays bounded.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use http::{Request, Response, StatusCode};
use tokio::sync::{Notify, oneshot};
use tokio::time::Instant;
use tunnel_http_bridge::{
    BridgeConfig, ChannelBody, ExchangeHandle, ExchangeReport, Execution, Frame, FrameReceiver,
    FrameSender, Outcome, PauseSignal, ProgressBudgets, ProgressKind, ResetDetail, forward, serve,
    serve_prepared,
};
use tunnel_http_forward::{
    END_RECORD, HeaderField, HttpErrorCode, HttpVersion, Method, RECORD_HEADER_LEN, RecordHeader,
    RecordKind, RequestHead, ResponseHead, ZSTD_FRAME_PREFIX_LEN, encode_body, encode_request_head,
    encode_response_head, zstd_frame_prefix,
};
use zstd::zstd_safe::{CCtx, CParameter};

fn on() -> BridgeConfig {
    BridgeConfig::default().with_body_zstd(true)
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 11) as usize % n
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// Synthetic JSON lines, different at every position.
fn json(first: usize, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 80);
    let mut id = first;
    while out.len() < len {
        let mark = (id as u32).wrapping_mul(0x9e37_79b1);
        let line = format!("{{\"id\":{id},\"role\":\"user\",\"text\":\"line {mark}\"}}\n");
        out.extend_from_slice(line.as_bytes());
        id += 1;
    }
    out.truncate(len);
    out
}

/// One valid BODY_ZSTD record, made without the bridge's encoder.
fn zstd_record(raw: &[u8]) -> Vec<u8> {
    let mut context = CCtx::try_create().unwrap();
    let level = CParameter::CompressionLevel(3);
    context.set_parameter(level).unwrap();
    let mut payload = Vec::with_capacity(raw.len());
    context.compress2(&mut payload, raw).unwrap();
    let header = RecordHeader::new_body_zstd(raw.len(), payload.len()).unwrap();
    [&header.encode()[..], &payload].concat()
}

/// A record whose header and prefix are right and whose content is not.
fn corrupt_record(raw_len: u16) -> Vec<u8> {
    let payload_len = 300;
    let header = RecordHeader::new_body_zstd(raw_len.into(), payload_len).unwrap();
    let mut out = header.encode().to_vec();
    out.extend(zstd_frame_prefix(raw_len, payload_len as u32));
    out.resize(RECORD_HEADER_LEN + payload_len, 0xff);
    out
}

fn plain_record(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_body(data, &mut out);
    out
}

fn request_head(body_length: Option<u64>) -> Vec<u8> {
    let head = RequestHead {
        method: Method::Post,
        path: "/upload".into(),
        query: String::new(),
        http_version: HttpVersion::Http11,
        headers: vec![],
        body_length,
    };
    let mut out = Vec::new();
    encode_request_head(&head, &profile().request, &mut out).unwrap();
    out
}

fn response_head(body_length: Option<u64>) -> Vec<u8> {
    let head = ResponseHead {
        status: 200,
        headers: vec![HeaderField::new("content-type", "application/json")],
        body_length,
    };
    let mut out = Vec::new();
    encode_response_head(&head, &profile().response, Method::Get, &mut out).unwrap();
    out
}

/// Join a link through two taps.
fn tapped(credit: usize, cuts: Vec<usize>) -> (Link, TapObserver, TapObserver) {
    let mut link = link(credit);
    let (device_rx, requests) = tap(link.device_rx, credit, cuts.clone());
    let (owner_rx, responses) = tap(link.owner_rx, credit, cuts);
    (link.device_rx, link.owner_rx) = (device_rx, owner_rx);
    (link, requests, responses)
}

fn frames(chunks: &[Vec<u8>]) -> TestBody {
    frames_body(chunks.iter().map(|chunk| data(chunk)).collect(), None)
}

/// Upload and download chunk lists. Returns the bytes each direction wrote.
async fn transfer(
    config: BridgeConfig,
    credit: usize,
    cuts: Vec<usize>,
    upload: &[Vec<u8>],
    download: &[Vec<u8>],
) -> (Vec<u8>, Vec<u8>) {
    let (link, requests, responses) = tapped(credit, cuts);
    let (seen_tx, seen_rx) = oneshot::channel();
    let answer = frames(download);
    let running = exchange(
        request("POST", "/echo", &[], frames(upload)),
        link,
        config,
        move |request: Request<ChannelBody>| async move {
            let body = collect(request.into_body()).await.map_err(|_| TestError)?;
            seen_tx.send(body).unwrap();
            Ok::<_, TestError>(Response::new(answer))
        },
    )
    .await;
    let body = within(collect(running.response.into_body())).await;
    assert!(within(seen_rx).await.unwrap() == upload.concat(), "upload");
    assert!(body.unwrap() == download.concat(), "download");
    for report in [
        within(running.handle.report()).await,
        within(running.device).await.unwrap(),
    ] {
        assert_eq!(report.request, Outcome::Complete);
        assert_eq!(report.response, Outcome::Complete);
        assert_eq!(report.error, None);
    }
    (
        requests.borrow().bytes.clone(),
        responses.borrow().bytes.clone(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_directions_are_byte_identical_and_never_larger() {
    let mut rng = Rng(11);
    let sizes = [
        1, 511, 512, 513, 16_383, 16_384, 16_385, 65_527, 65_528, 65_529, 150_000,
    ];
    let mut packed = 0;
    for round in 0..45 {
        let mut chunks = || -> Vec<Vec<u8>> {
            (0..1 + rng.below(6))
                .map(|_| {
                    let len = match rng.below(3) {
                        0 => 1 + rng.below(3000),
                        _ => sizes[rng.below(sizes.len())],
                    };
                    let mut data = json(rng.below(5000), len);
                    match rng.below(5) {
                        0 => data = rng.bytes(len),
                        1 => data.fill(b' '),
                        2 => {
                            let half = len / 2;
                            data[half..].copy_from_slice(&rng.bytes(len - half));
                        }
                        _ => {}
                    }
                    data
                })
                .collect()
        };
        let (upload, download) = (chunks(), chunks());
        let credit = [700, 16 * 1024, STREAM_CREDIT][round % 3];
        let mut cuts: Vec<usize> = (0..rng.below(40)).map(|_| rng.below(300_000)).collect();
        cuts.sort_unstable();
        cuts.dedup();
        let off = BridgeConfig::default();
        let plain = transfer(off, credit, cuts.clone(), &upload, &download).await;
        let small = transfer(on(), credit, cuts, &upload, &download).await;
        for (plain, small) in [(plain.0, small.0), (plain.1, small.1)] {
            assert!(small.len() <= plain.len());
            assert!(!record_kinds(&plain).contains(&RecordKind::BodyZstd));
            if record_kinds(&small).contains(&RecordKind::BodyZstd) {
                packed += 1;
                assert!(small.len() < plain.len());
            }
        }
    }
    assert!(packed > 40, "only {packed} directions were compressed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn images_and_random_data_stay_plain() {
    let mut rng = Rng(12);
    let random = rng.bytes(200_000);
    for (kind, body, compressed) in [
        ("image/png", json(0, 200_000), false),
        ("application/octet-stream", random, false),
        ("application/json", json(0, 200_000), true),
    ] {
        let (link, requests, responses) = tapped(STREAM_CREDIT, vec![]);
        let answer = body.clone();
        let running = exchange(
            request("POST", "/echo", &[("content-type", kind)], full(&body)),
            link,
            on(),
            move |request: Request<ChannelBody>| async move {
                collect(request.into_body()).await.map_err(|_| TestError)?;
                let mut response = Response::new(full(&answer));
                let value = http::HeaderValue::from_static(kind);
                response.headers_mut().insert("content-type", value);
                Ok::<_, TestError>(response)
            },
        )
        .await;
        let got = within(collect(running.response.into_body())).await;
        assert!(got.unwrap() == body);
        for log in [requests, responses] {
            let kinds = log.borrow().record_kinds();
            assert_eq!(kinds.contains(&RecordKind::BodyZstd), compressed, "{kind}");
        }
    }
}

/// Sign-in and token calls, and short answers with a cookie or `no-store`, keep
/// their size, in both directions and beside others that are compressed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sign_in_and_token_bodies_stay_plain() {
    let mut open = tunnel_http_forward::proxy::policies(1 << 20, 1 << 20).unwrap();
    let options = tunnel_http_forward::proxy::Options {
        pass_through: true,
        ..Default::default()
    };
    options.widen(&mut open).unwrap();
    let open = Arc::new(open);
    let none = ("x-other", "1");
    for (path, header, up, down) in [
        ("/api/projects", none, true, true),
        ("/api/auth/session", none, false, false),
        ("/oauth/token", none, false, false),
        ("/api/connect/relay-config", none, false, false),
        ("/api/voice/cloud/openai/key", none, false, false),
        ("/%6fauth/token", none, false, false),
        ("/", ("set-cookie", "session=1; HttpOnly"), true, false),
        ("/", ("cache-control", "private, no-store"), true, false),
        ("/", ("cache-control", "no-cache"), true, true),
    ] {
        let (link, requests, responses) = tapped(STREAM_CREDIT, vec![]);
        let body = json(0, 40_000);
        let answer = body.clone();
        let device = tokio::spawn(serve(
            open.clone(),
            on(),
            link.device_rx,
            link.to_owner,
            move |request: Request<ChannelBody>| async move {
                collect(request.into_body()).await.map_err(|_| TestError)?;
                let mut response = Response::new(full(&answer));
                let value = http::HeaderValue::from_static(header.1);
                response.headers_mut().insert(header.0, value);
                Ok::<_, TestError>(response)
            },
        ));
        let call = request("POST", path, &[], full(&body));
        let (to_device, owner_rx) = (link.to_device, link.owner_rx);
        let call = forward(call, open.clone(), on(), to_device, owner_rx);
        let (response, _handle) = within(call).await;
        assert_eq!(response.status(), StatusCode::OK, "{path} {header:?}");
        assert_eq!(response.headers()[header.0], header.1);
        let got = within(collect(response.into_body())).await;
        assert!(got.unwrap() == body, "{path}");
        within(device).await.unwrap();
        for (log, expected) in [(requests, up), (responses, down)] {
            let kinds = log.borrow().record_kinds();
            let compressed = kinds.contains(&RecordKind::BodyZstd);
            assert_eq!(compressed, expected, "{path} {header:?}");
        }
    }
}

/// From 64 KiB an answer that only says `no-store` is compressed. No size
/// makes a cookie, or T3 Code's or another service's sign-in, token or key
/// call, large enough, and nothing is compressed for a service that is off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_large_answers_that_say_no_store_are_compressed() {
    const STORE: (&str, &str) = ("cache-control", "no-store");
    const COOKIE: (&str, &str) = ("set-cookie", "session=1");
    const EVENTS: (&str, &str) = ("content-type", "text/event-stream");
    let mut open = tunnel_http_forward::proxy::policies(1 << 20, 1 << 20).unwrap();
    let options = tunnel_http_forward::proxy::Options {
        pass_through: true,
        ..Default::default()
    };
    options.widen(&mut open).unwrap();
    let open = Arc::new(open);
    for (path, headers, known, large) in [
        ("/api/orchestration/threads/7f", &[STORE][..], true, true),
        ("/reports/2026", &[STORE], true, true),
        ("/reports/2026", &[STORE], false, true),
        ("/reports/2026", &[STORE, EVENTS], false, false),
        ("/reports/2026", &[STORE, EVENTS], true, false),
        ("/reports/2026", &[STORE, COOKIE], true, false),
        ("/reports/2026", &[STORE, COOKIE], false, false),
        ("/reports/2026", &[COOKIE], true, false),
        ("/api/auth/session", &[STORE], true, false),
        ("/api/auth/session", &[STORE], false, false),
        ("/oauth/token", &[STORE], true, false),
        ("/oauth/token", &[], true, false),
        ("/api/voice/cloud/openai/key", &[STORE], false, false),
        ("/login", &[STORE], true, false),
        ("/v1/api-keys", &[STORE], false, false),
    ] {
        for (size, config) in [
            (65_535, on()),
            (65_536, on()),
            (66_047, on()),
            (66_048, on()),
            (80_511, on()),
            (300_000, on()),
            (300_000, BridgeConfig::default()),
        ] {
            let mut body = json(0, size);
            body.truncate(size);
            // A body of unknown length is counted before it is compressed,
            // and what is left of it must be worth a try.
            let least = if known { 65_536 } else { 65_536 + 512 };
            let expected = config.body_zstd() && large && size >= least;
            let (link, _, responses) = tapped(STREAM_CREDIT, vec![]);
            let answer = body.clone();
            let device = tokio::spawn(serve(
                open.clone(),
                config,
                link.device_rx,
                link.to_owner,
                move |request: Request<ChannelBody>| async move {
                    collect(request.into_body()).await.map_err(|_| TestError)?;
                    // The last size also comes as one large piece.
                    let cut = if size == 300_000 { size } else { 16_000 };
                    let pieces: Vec<_> = answer.chunks(cut).map(<[u8]>::to_vec).collect();
                    let body = if known {
                        full(&answer)
                    } else {
                        frames(&pieces)
                    };
                    let mut response = Response::new(body);
                    for (name, value) in headers {
                        let value = http::HeaderValue::from_static(value);
                        response.headers_mut().append(*name, value);
                    }
                    Ok::<_, TestError>(response)
                },
            ));
            let call = request("GET", path, &[], empty_body());
            let call = forward(call, open.clone(), config, link.to_device, link.owner_rx);
            let (response, _handle) = within(call).await;
            let case = format!("{path} {headers:?} {known} {size}");
            assert_eq!(response.status(), StatusCode::OK, "{case}");
            let got = within(collect(response.into_body())).await;
            assert!(got.unwrap() == body, "{case}");
            within(device).await.unwrap();
            let kinds = responses.borrow().record_kinds();
            let compressed = kinds.contains(&RecordKind::BodyZstd);
            assert_eq!(compressed, expected, "{case}");
        }
    }
}

/// Nothing is held back to compress it with later events.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_event_arrives_before_the_next_is_produced() {
    let (events, body) = test_body(1);
    let (link, _, responses) = tapped(STREAM_CREDIT, vec![]);
    let mut running = exchange(
        request("GET", "/events", &[], empty_body()),
        link,
        on(),
        move |_request: Request<ChannelBody>| async move {
            let mut response = Response::new(body);
            let kind = http::HeaderValue::from_static("text/event-stream");
            response.headers_mut().insert("content-type", kind);
            Ok::<_, TestError>(response)
        },
    )
    .await;
    for (index, len) in [40, 511, 512, 3000, 16_384, 30].into_iter().enumerate() {
        let event = json(index * 100, len);
        events.send(data(&event)).await.unwrap();
        let chunk = within(next_chunk(running.response.body_mut())).await;
        assert_eq!(chunk.unwrap().unwrap(), event);
    }
    drop(events);
    assert!(
        within(next_chunk(running.response.body_mut()))
            .await
            .is_none()
    );
    let kinds = responses.borrow().record_kinds();
    let compressed = kinds.iter().filter(|kind| **kind == RecordKind::BodyZstd);
    assert_eq!(compressed.count(), 3);
}

/// An endpoint without the feature refuses the record like any unknown kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endpoint_that_did_not_agree_refuses_the_record() {
    for (owner, device) in [
        (on(), BridgeConfig::default()),
        (BridgeConfig::default(), on()),
    ] {
        let running = exchange_with(
            // Only the enabled side's own direction can carry the record.
            request("POST", "/echo", &[], full(&json(0, 4000))),
            link(STREAM_CREDIT),
            owner,
            device,
            profile(),
            |request: Request<ChannelBody>| async move {
                collect(request.into_body()).await.map_err(|_| TestError)?;
                Ok::<_, TestError>(Response::new(full(&json(0, 4000))))
            },
        )
        .await;
        let _ = within(collect(running.response.into_body())).await;
        let report = within(running.handle.report()).await;
        assert_eq!(report.error, Some(HttpErrorCode::BadRecord));
        within(running.device).await.unwrap();
    }
}

// ----- raw peers -------------------------------------------------------------

/// A GET whose response records come from the test.
struct Device {
    to_owner: FrameSender,
    from_owner: FrameReceiver,
    exchange: tokio::task::JoinHandle<(Response<ChannelBody>, ExchangeHandle)>,
}

fn raw_device(config: BridgeConfig) -> Device {
    let link = link(8 * 1024 * 1024);
    let exchange = tokio::spawn(forward(
        request("GET", "/status", &[], empty_body()),
        profile(),
        config,
        link.to_device,
        link.owner_rx,
    ));
    Device {
        to_owner: link.to_owner,
        from_owner: link.device_rx,
        exchange,
    }
}

impl Device {
    async fn send(&self, bytes: Vec<u8>) {
        self.to_owner.send_data(Bytes::from(bytes)).await.unwrap();
    }
}

async fn reset_of(rx: &mut FrameReceiver) -> ResetDetail {
    within(async {
        loop {
            match rx.recv().await {
                Some(Frame::Reset(detail)) => return detail,
                Some(_) => {}
                None => panic!("closed without RESET"),
            }
        }
    })
    .await
}

fn bad_payloads() -> Vec<(&'static str, Vec<u8>)> {
    let good = zstd_record(&json(0, 4000));
    let mut cases = vec![("content", corrupt_record(4000))];
    for index in [0, 4, 5, 7] {
        let mut bad = good.clone();
        bad[RECORD_HEADER_LEN + index] ^= 1;
        cases.push(("prefix", bad));
    }
    // Two frames in one payload.
    let half = zstd_record(&json(0, 2000));
    let frame = &half[RECORD_HEADER_LEN..];
    let header = RecordHeader::new_body_zstd(4000, 2 * frame.len()).unwrap();
    cases.push((
        "second frame",
        [&header.encode()[..], frame, frame].concat(),
    ));
    // The header claims one byte more than the frame holds.
    let header = RecordHeader::new_body_zstd(4001, good.len() - RECORD_HEADER_LEN).unwrap();
    let mut bad = header.encode().to_vec();
    bad.extend(zstd_frame_prefix(4001, header.payload_len()));
    bad.extend_from_slice(&good[RECORD_HEADER_LEN + ZSTD_FRAME_PREFIX_LEN..]);
    cases.push(("size", bad));
    cases
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_corrupt_response_record_fails_the_body_and_resets_the_device() {
    for (name, record) in bad_payloads() {
        let mut device = raw_device(on());
        let start = [response_head(None), zstd_record(&json(9, 1000)), record].concat();
        device.send(start).await;
        device.send(END_RECORD.to_vec()).await;
        let _ = device.to_owner.finish();
        let (response, handle) = within(device.exchange).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let first = within(next_chunk(&mut body)).await.unwrap().unwrap();
        assert_eq!(first, json(9, 1000), "{name}");
        let error = within(next_chunk(&mut body)).await.unwrap().unwrap_err();
        assert_eq!(error.code(), HttpErrorCode::BadRecord, "{name}");
        let reset = reset_of(&mut device.from_owner).await;
        assert_eq!(reset.code, HttpErrorCode::BadRecord);
        let report = within(handle.report()).await;
        assert_eq!(report.response, Outcome::Aborted);
        assert_eq!(report.execution, Execution::Dispatched);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_corrupt_request_record_never_gives_the_handler_a_clean_end() {
    for (name, record) in bad_payloads() {
        let mut link = link(STREAM_CREDIT);
        let (started_tx, started_rx) = oneshot::channel();
        let (seen_tx, seen_rx) = oneshot::channel();
        let device = tokio::spawn(serve(
            profile(),
            on(),
            link.device_rx,
            link.to_owner,
            move |request: Request<ChannelBody>| async move {
                started_tx.send(()).unwrap();
                let clean = collect(request.into_body()).await.is_ok();
                let _ = seen_tx.send(clean);
                Ok::<_, TestError>(Response::new(empty_body()))
            },
        ));
        let head = Bytes::from(request_head(None));
        link.to_device.send_data(head).await.unwrap();
        within(started_rx).await.unwrap();
        let rest = [&record[..], &END_RECORD].concat();
        link.to_device.send_data(rest.into()).await.unwrap();
        let _ = link.to_device.finish();
        let reset = reset_of(&mut link.owner_rx).await;
        assert_eq!(reset.code, HttpErrorCode::BadRecord, "{name}");
        assert_eq!(reset.execution, Execution::Dispatched);
        // The handler saw a failure, or was dropped before it could look.
        assert_ne!(within(seen_rx).await, Ok(true), "{name}");
        let report = within(device).await.unwrap();
        assert_eq!(report.request, Outcome::Aborted);
    }
}

/// A body that is read in full before the handler starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_corrupt_record_in_a_prepared_request_is_not_dispatched() {
    let mut link = link(STREAM_CREDIT);
    let device = tokio::spawn(serve_prepared(
        profile(),
        on(),
        link.device_rx,
        link.to_owner,
        PauseSignal::never(),
        |request: Request<ChannelBody>| async move {
            let (parts, body) = request.into_parts();
            let body = collect(body).await.ok()?;
            Some(Request::from_parts(parts, ChannelBody::full(body.into())))
        },
        |_request: Request<ChannelBody>| async move {
            panic!("the handler must not start");
            #[allow(unreachable_code)]
            Ok::<_, TestError>(Response::new(empty_body()))
        },
    ));
    let bytes = [request_head(Some(4000)), corrupt_record(4000)].concat();
    link.to_device.send_data(bytes.into()).await.unwrap();
    let reset = reset_of(&mut link.owner_rx).await;
    assert_eq!(reset.code, HttpErrorCode::BadRecord);
    assert_eq!(reset.execution, Execution::NotDispatched);
    drop(link.to_device);
    within(device).await.unwrap();
}

/// With no reader left, a payload is not expanded: only its framing and its
/// claimed length are checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_the_reader_has_gone_only_framing_and_length_are_checked() {
    for (declared, error) in [(5000, None), (4999, Some(HttpErrorCode::LengthMismatch))] {
        let mut link = link(STREAM_CREDIT);
        let gone = Arc::new(Notify::new());
        let finish = Arc::new(Notify::new());
        let (handler_gone, handler_finish) = (gone.clone(), finish.clone());
        let device = tokio::spawn(serve(
            profile(),
            on(),
            link.device_rx,
            link.to_owner,
            move |request: Request<ChannelBody>| async move {
                drop(request);
                handler_gone.notify_one();
                handler_finish.notified().await;
                Ok::<_, TestError>(Response::new(empty_body()))
            },
        ));
        let head = Bytes::from(request_head(Some(declared)));
        link.to_device.send_data(head).await.unwrap();
        within(gone.notified()).await;
        // The first record finds the reader gone. The second is not checked.
        for record in [plain_record(&[7; 1000]), corrupt_record(4000)] {
            link.to_device.send_data(record.into()).await.unwrap();
        }
        let end = Bytes::from_static(&END_RECORD);
        link.to_device.send_data(end).await.unwrap();
        link.to_device.finish().unwrap();
        if let Some(code) = error {
            assert_eq!(reset_of(&mut link.owner_rx).await.code, code);
        }
        finish.notify_one();
        let report = within(device).await.unwrap();
        assert_eq!(report.error, error);
    }
}

// ----- bounded work and memory -----------------------------------------------

/// Records at the highest ratio, records of the smallest size, and plain
/// ones: `(wire bytes, original bytes)`.
fn dense_stream(records: usize) -> (Vec<u8>, Vec<u8>) {
    // The noise makes the payload just long enough for the 32:1 limit.
    let mut highest = Rng(13).bytes(520);
    highest.resize(16_384, 0);
    let smallest = json(0, 512);
    let plain = json(3, 100);
    let kinds = [
        (zstd_record(&highest), highest),
        (zstd_record(&smallest), smallest),
        (plain_record(&plain), plain),
    ];
    assert!(kinds[0].0.len() < 600, "{}", kinds[0].0.len());
    let (mut wire, mut raw) = (Vec::new(), Vec::new());
    for index in 0..records {
        let (record, original) = &kinds[index % 7 % 3];
        wire.extend_from_slice(record);
        raw.extend_from_slice(original);
    }
    (wire, raw)
}

/// Six full records that arrive together, and the bytes they hold.
fn six_full_records() -> (Vec<u8>, Vec<u8>) {
    let raw = json(0, 6 * 16_384);
    let wire = raw.chunks(16_384).flat_map(zstd_record).collect();
    (wire, raw)
}

/// Read a body whose records arrive together on a one-thread runtime. The
/// reader first runs when the pump yields after 64 KiB, and by then all four
/// expanded chunks must be there.
async fn read_across_the_yield(mut body: ChannelBody, raw: &[u8]) {
    let stats = body.stats();
    let first = next_chunk(&mut body).await.unwrap().unwrap();
    assert_eq!(first.len() + stats.queued(), 4 * 16_384);
    let rest = collect(body).await.unwrap();
    assert!([&first[..], &rest[..]].concat() == raw);
}

#[tokio::test]
async fn the_response_pump_delivers_a_chunk_before_it_yields() {
    let (wire, raw) = six_full_records();
    let device = raw_device(on().with_body_queue(8).unwrap());
    device.send(response_head(None)).await;
    let (response, handle) = within(device.exchange).await.unwrap();
    let records = [wire, END_RECORD.to_vec()].concat();
    device.to_owner.send_data(records.into()).await.unwrap();
    device.to_owner.finish().unwrap();
    within(read_across_the_yield(response.into_body(), &raw)).await;
    assert_eq!(within(handle.report()).await.error, None);
}

#[tokio::test]
async fn the_request_pump_delivers_a_chunk_before_it_yields() {
    let (wire, raw) = six_full_records();
    let link = link(8 * 1024 * 1024);
    let (started_tx, started_rx) = oneshot::channel();
    let device = tokio::spawn(serve(
        profile(),
        on().with_body_queue(8).unwrap(),
        link.device_rx,
        link.to_owner,
        move |request: Request<ChannelBody>| async move {
            started_tx.send(()).unwrap();
            read_across_the_yield(request.into_body(), &raw).await;
            Ok::<_, TestError>(Response::new(empty_body()))
        },
    ));
    let head = Bytes::from(request_head(None));
    link.to_device.send_data(head).await.unwrap();
    within(started_rx).await.unwrap();
    let records = [wire, END_RECORD.to_vec()].concat();
    link.to_device.send_data(records.into()).await.unwrap();
    link.to_device.finish().unwrap();
    let report = within(device).await.unwrap();
    assert_eq!(report.error, None);
}

/// The queue between the pump and the reader holds a few chunks, whatever
/// the ratio, and the reader still gets every byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_reader_bounds_the_expanded_bytes() {
    const QUEUE: usize = 2;
    let (wire, raw) = dense_stream(700);
    assert!(raw.len() > 40 * QUEUE * 16_384);
    let device = raw_device(on().with_body_queue(QUEUE).unwrap());
    device.send([response_head(None), wire].concat()).await;
    device.send(END_RECORD.to_vec()).await;
    device.to_owner.finish().unwrap();
    let (response, handle) = within(device.exchange).await.unwrap();
    let mut body = response.into_body();
    let stats = body.stats();
    assert!(wait_until_stable(|| stats.queued()).await <= QUEUE * 16_384);
    let mut got = Vec::new();
    while let Some(chunk) = within(next_chunk(&mut body)).await {
        let chunk = chunk.unwrap();
        got.extend_from_slice(&chunk);
        if got.len() % 5 == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // An expanded chunk owns exactly its own bytes. Plain ones share the
        // received buffer.
        if chunk.len() >= 512 {
            let len = chunk.len();
            assert_eq!(chunk.try_into_mut().unwrap().capacity(), len);
        }
    }
    assert!(got == raw);
    // A chunk being taken frees its slot just before its byte count.
    assert!(stats.high_water() <= (QUEUE + 1) * 16_384);
    assert_eq!(within(handle.report()).await.error, None);
}

/// A handler that does not read cannot keep a RESET or the deadline waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_reader_still_lets_a_reset_or_the_deadline_through() {
    for reset in [true, false] {
        let mut link = link(8 * 1024 * 1024);
        let bound = Duration::from_millis(if reset { 15_000 } else { 300 });
        let device = tokio::spawn(serve(
            profile(),
            on().with_deadline(bound).unwrap(),
            link.device_rx,
            link.to_owner,
            |request: Request<ChannelBody>| async move {
                let _unread = request;
                std::future::pending::<()>().await;
                Ok::<_, TestError>(Response::new(empty_body()))
            },
        ));
        let (wire, _) = dense_stream(100);
        let bytes = [request_head(None), wire].concat();
        link.to_device.send_data(bytes.into()).await.unwrap();
        let started = Instant::now();
        let code = if reset {
            tokio::time::sleep(Duration::from_millis(50)).await;
            link.to_device.reset(ResetDetail {
                code: HttpErrorCode::Cancelled,
                execution: Execution::Unknown,
            });
            HttpErrorCode::Cancelled
        } else {
            HttpErrorCode::DeadlineExceeded
        };
        assert_eq!(reset_of(&mut link.owner_rx).await.code, code);
        assert!(started.elapsed() < Duration::from_secs(10));
        drop(link.to_device);
        let report: ExchangeReport = within(device).await.unwrap();
        assert_eq!(report.error, Some(code));
    }
}

/// The header already claims the last declared byte, but the record is not
/// complete: the record budget must run, not the shorter FIN budget.
#[tokio::test(start_paused = true)]
async fn a_trickled_final_record_expires_the_record_budget() {
    let progress = ProgressBudgets::default()
        .with_record(Duration::from_secs(10))
        .and_then(|budgets| budgets.with_fin_after_end(Duration::from_secs(3)))
        .unwrap();
    let raw = json(0, 4000);
    let record = zstd_record(&raw);
    let config = on()
        .with_progress(progress)
        .with_deadline(Duration::from_secs(3600))
        .unwrap();
    let device = raw_device(config);
    let first = [&response_head(Some(4000))[..], &record[..100]].concat();
    device.send(first).await;
    let started = Instant::now();
    let (response, handle) = device.exchange.await.unwrap();
    let trickle = async {
        for byte in &record[100..120] {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if device.to_owner.send_data(vec![*byte].into()).await.is_err() {
                break;
            }
        }
    };
    let failed = async {
        assert!(collect(response.into_body()).await.is_err());
        started.elapsed()
    };
    let ((), at) = tokio::join!(trickle, failed);
    assert_eq!(at, Duration::from_secs(10));
    drop(device.to_owner);
    let report = handle.report().await;
    assert_eq!(report.progress_expired, Some(ProgressKind::Record));

    // Once the whole record has arrived, the FIN budget runs.
    let device = raw_device(config);
    device
        .send([response_head(Some(4000)), record].concat())
        .await;
    let (response, handle) = device.exchange.await.unwrap();
    let mut body = response.into_body();
    assert_eq!(next_chunk(&mut body).await.unwrap().unwrap(), raw);
    let started = Instant::now();
    assert!(next_chunk(&mut body).await.unwrap().is_err());
    assert_eq!(started.elapsed(), Duration::from_secs(3));
    drop(device.to_owner);
    let report = handle.report().await;
    assert_eq!(report.progress_expired, Some(ProgressKind::FinAfterEnd));
}

/// A service may carry both WebSockets and compressed bodies. Its ordinary
/// bodies shrink. A WebSocket stays plain, and each message arrives before
/// the next one is sent.
#[tokio::test]
async fn a_websocket_is_never_compressed_and_never_held_back() {
    use tunnel_http_forward::proxy::{Options, policies};
    let options = Options {
        websockets: true,
        ..Options::default()
    };
    let mut proxy = policies(1024 * 1024, 1024 * 1024).unwrap();
    options.widen(&mut proxy).unwrap();
    let proxy = Arc::new(proxy);
    let message = json(0, 8 * 1024);
    for websocket in [true, false] {
        let (link, requests, responses) = tapped(STREAM_CREDIT, vec![]);
        let (from_caller, upload) = test_body(1);
        let (to_caller, download) = test_body(1);
        let (seen_tx, seen_rx) = oneshot::channel();
        let device = tokio::spawn(serve(
            Arc::clone(&proxy),
            on(),
            link.device_rx,
            link.to_owner,
            move |request: Request<ChannelBody>| async move {
                assert!(seen_tx.send(request.into_body()).is_ok());
                let mut answer = Response::new(download);
                if websocket {
                    let accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".parse().unwrap();
                    answer.headers_mut().insert("sec-websocket-accept", accept);
                }
                Ok::<_, TestError>(answer)
            },
        ));
        let opening = if websocket {
            let key = ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
            request("GET", "/live", &[key], upload)
        } else {
            request("POST", "/live", &[], upload)
        };
        let (response, handle) = within(forward(
            opening,
            Arc::clone(&proxy),
            on(),
            link.to_device,
            link.owner_rx,
        ))
        .await;
        let mut at_device = within(seen_rx).await.unwrap();
        let mut at_caller = response.into_body();
        for _ in 0..3 {
            for (sender, receiver) in [(&from_caller, &mut at_device), (&to_caller, &mut at_caller)]
            {
                sender.send(data(&message)).await.unwrap();
                let mut arrived = Vec::new();
                while arrived.len() < message.len() {
                    let chunk = within(next_chunk(receiver)).await.unwrap().unwrap();
                    arrived.extend_from_slice(&chunk);
                }
                assert!(arrived == message);
            }
        }
        drop((from_caller, to_caller));
        assert!(within(next_chunk(&mut at_device)).await.is_none());
        assert!(within(next_chunk(&mut at_caller)).await.is_none());
        for report in [within(handle.report()).await, within(device).await.unwrap()] {
            assert_eq!(report.error, None);
        }
        for direction in [requests, responses] {
            let kinds = direction.borrow().record_kinds();
            assert_ne!(kinds.contains(&RecordKind::BodyZstd), websocket);
        }
    }
}
