use std::sync::Arc;

use http::{HeaderValue, Request, Response};
use http_body_util::{BodyExt, Full};
use tunnel_http_forward::{
    END_RECORD, RecordHeader, RecordKind, ResponseHead, encode_record, encode_response_head, proxy,
};
use zstd::zstd_safe::DCtx;

use super::*;
use crate::status::Outcome;
use crate::stream::{Frame, channel};
use crate::{BodyError, BridgeConfig, ChannelBody, forward, serve};

const YES: CallerReadsZstd = CallerReadsZstd::Yes;

/// Every frame of a packed body, expanded by the library as a caller does.
fn expand(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut context = DCtx::create();
    while !body.is_empty() {
        let len = zstd::zstd_safe::find_frame_compressed_size(body).expect("a whole frame");
        let mut piece = Vec::with_capacity(128 * 1024);
        context
            .decompress(&mut piece, &body[..len])
            .expect("a valid frame");
        out.extend_from_slice(&piece);
        body = &body[len..];
    }
    out
}

fn text(len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for id in 0_u32.. {
        if out.len() >= len {
            break;
        }
        let mark = id.wrapping_mul(0x9e37_79b1);
        out.extend_from_slice(format!("{{\"id\":{id},\"mark\":\"{mark}\"}}\n").as_bytes());
    }
    out.truncate(len);
    out
}

/// Bytes that zstd cannot shrink.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes());
    }
    out.truncate(len);
    out
}

fn headers(fields: &[(&'static str, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in fields {
        headers.append(*name, HeaderValue::from_str(value).unwrap());
    }
    headers
}

#[test]
fn only_a_caller_that_names_zstd_reads_it() {
    for (value, reads) in [
        ("zstd", true),
        ("gzip, deflate, br, zstd", true),
        ("ZSTD;q=0.5", true),
        ("zstd ; q = 1", true),
        ("gzip;q=0, zstd;q=0.001", true),
        ("zstd;q=0", false),
        ("gzip, zstd;Q=0.000", false),
        ("zstd;q=", false),
        ("zstd;q=-1", false),
        ("zstd;q=nan", false),
        ("zstd;q=2", false),
        ("*", false),
        ("*;q=1, gzip", false),
        ("identity", false),
        ("x-zstd, zstdx", false),
        ("zstd, zstd;q=0", false),
        ("identity;q=0", false),
        ("", false),
    ] {
        let found = CallerReadsZstd::of(&headers(&[("accept-encoding", value)]));
        assert_eq!(found == CallerReadsZstd::Yes, reads, "{value:?}");
    }
    assert_eq!(CallerReadsZstd::of(&HeaderMap::new()), CallerReadsZstd::No);
    let two = headers(&[("accept-encoding", "gzip"), ("accept-encoding", "zstd")]);
    assert_eq!(CallerReadsZstd::of(&two), CallerReadsZstd::Yes);
}

#[test]
fn an_answer_that_may_not_change_is_left_alone() {
    let json = ("content-type", "application/json");
    let begin = |method, status, fields: &[(&'static str, &str)], declared| {
        let mut head = headers(fields);
        let before = head.clone();
        let packed = Packed::begin(YES, method, status, &mut head, declared).is_some();
        assert!(packed || head == before, "{fields:?}");
        packed
    };
    let large = Some(100_000);
    assert!(begin(Method::Get, 200, &[json], large));
    assert!(begin(Method::Post, 200, &[json], None));
    assert!(!begin(Method::Head, 200, &[json], large));
    for status in [201, 204, 205, 206, 301, 304, 404, 416, 500] {
        assert!(!begin(Method::Get, status, &[json], large), "{status}");
    }
    assert!(!begin(Method::Get, 200, &[json], Some(511)));
    assert!(!begin(Method::Get, 200, &[json], Some(0)));
    for other in [
        ("content-encoding", "gzip"),
        ("content-encoding", "identity"),
        ("set-cookie", "a=b"),
        ("cache-control", "no-transform"),
        ("cache-control", "public, No-Transform, max-age=5"),
        ("content-range", "bytes 0-9/10"),
        ("content-digest", "sha-256=:AA==:"),
        ("repr-digest", "sha-256=:AA==:"),
        ("digest", "sha-256=AA=="),
        ("content-md5", "AA=="),
        ("signature", "sig=:AA==:"),
    ] {
        assert!(!begin(Method::Get, 200, &[json, other], large), "{other:?}");
    }
    // A short or endless answer that nobody may keep can hold a token.
    let private = ("cache-control", "no-store");
    assert!(!begin(Method::Get, 200, &[json, private], Some(5_000)));
    assert!(!begin(Method::Get, 200, &[json, private], None));
    for kind in [
        "text/event-stream",
        "Text/Event-Stream; charset=utf-8",
        "image/png",
        "video/mp4",
    ] {
        let fields = [("content-type", kind)];
        assert!(!begin(Method::Get, 200, &fields, None), "{kind}");
    }
}

#[test]
fn the_head_says_what_changed() {
    let mut head = headers(&[
        ("content-length", "100000"),
        ("accept-ranges", "bytes"),
        ("etag", "\"abc\""),
        ("vary", "origin"),
    ]);
    Packed::begin(YES, Method::Get, 200, &mut head, Some(100_000)).unwrap();
    let expected = headers(&[
        ("content-encoding", "zstd"),
        ("etag", "W/\"abc\""),
        ("vary", "origin"),
        ("vary", "accept-encoding"),
    ]);
    assert_eq!(head, expected);
    let mut head = headers(&[("etag", "W/\"abc\"")]);
    Packed::begin(YES, Method::Get, 200, &mut head, None).unwrap();
    assert_eq!(head[header::ETAG], "W/\"abc\"");
}

#[test]
fn stored_frames_of_every_kind_of_length_expand() {
    for len in [0, 1, 255, 256, 511, 16_375, 16_384, 65_528, 65_535, 65_536] {
        let raw = text(len);
        let frame = stored(&raw);
        assert_eq!(frame.len(), len + 12);
        assert_eq!(expand(&frame), raw, "{len}");
    }
}

/// A cache keeps the plain copy beside the packed one, and not for everyone.
#[test]
fn a_plain_copy_of_an_answer_that_could_be_packed_varies_too() {
    let begin = |reads, method, vary: &[(&'static str, &str)]| {
        let mut head = headers(vary);
        head.insert(header::ETAG, HeaderValue::from_static("\"abc\""));
        let packed = Packed::begin(reads, method, 200, &mut head, Some(5_000)).is_some();
        let vary: Vec<_> = head.get_all(header::VARY).iter().cloned().collect();
        (packed, vary, head)
    };
    let (packed, vary, head) = begin(CallerReadsZstd::No, Method::Get, &[]);
    assert!(!packed);
    assert_eq!(vary, ["accept-encoding"]);
    // Nothing else changes.
    assert_eq!(head[header::ETAG], "\"abc\"");
    assert_eq!(head.len(), 2);
    // Not said twice.
    for said in ["Accept-Encoding", "origin, accept-encoding", "*"] {
        for reads in [YES, CallerReadsZstd::No] {
            assert_eq!(begin(reads, Method::Get, &[("vary", said)]).1, [said]);
        }
    }
    // One that is never packed does not vary.
    assert!(begin(CallerReadsZstd::No, Method::Head, &[]).1.is_empty());
}

struct Got {
    head: HeaderMap,
    body: Result<Vec<u8>, BodyError>,
}

/// One call through both real bridges.
async fn call(asks: bool, allowed: bool, path: &str, answer: Response<Full<Bytes>>) -> Got {
    let profile = Arc::new(proxy::policies(1 << 20, 1 << 24).unwrap());
    let (to_device, device_in, _) = channel(1 << 25);
    let (device_out, from_device, _) = channel(1 << 25);
    let config = BridgeConfig::default().with_body_zstd(allowed);
    tokio::spawn(serve(
        Arc::clone(&profile),
        config,
        device_in,
        device_out,
        move |request: Request<ChannelBody>| async move {
            let _ = request.into_body().collect().await;
            Ok::<_, ()>(answer)
        },
    ));
    let mut request = Request::get(path).body(Full::new(Bytes::new())).unwrap();
    let reads = if asks { YES } else { CallerReadsZstd::No };
    request.extensions_mut().insert(reads);
    let (response, handle) = forward(request, profile, config, to_device, from_device).await;
    let (parts, body) = response.into_parts();
    let body = body.collect().await.map(|body| body.to_bytes().to_vec());
    let report = handle.report().await;
    assert_eq!(report.response, Outcome::Complete, "{report:?}");
    Got {
        head: parts.headers,
        body,
    }
}

fn answer(body: Vec<u8>) -> Response<Full<Bytes>> {
    Response::builder()
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

#[tokio::test]
async fn a_caller_gets_the_same_bytes_packed_or_not() {
    // Text that shrinks, bytes that do not, and both after one another.
    let mixed = [text(70_001), noise(200_000), text(33_333)].concat();
    for body in [
        text(600),
        text(16_384),
        text(1 << 20),
        noise(200_000),
        mixed,
    ] {
        let plain = call(false, true, "/list", answer(body.clone())).await;
        assert!(!plain.head.contains_key(header::CONTENT_ENCODING));
        assert_eq!(
            plain.head[header::CONTENT_LENGTH],
            body.len().to_string().as_str()
        );
        assert_eq!(plain.head[header::VARY], "accept-encoding");
        assert!(plain.body.unwrap() == body);

        let packed = call(true, true, "/list", answer(body.clone())).await;
        assert_eq!(packed.head[header::CONTENT_ENCODING], "zstd");
        assert!(!packed.head.contains_key(header::CONTENT_LENGTH));
        assert!(expand(&packed.body.unwrap()) == body);
    }
}

#[tokio::test]
async fn what_the_tunnel_leaves_plain_reaches_the_caller_plain() {
    let body = text(100_000);
    // The service or the exit has compression off, and a path about tokens.
    for (allowed, path) in [
        (false, "/list"),
        (true, "/oauth/token"),
        (true, "/%61uth/x"),
    ] {
        let got = call(true, allowed, path, answer(body.clone())).await;
        assert!(!got.head.contains_key(header::CONTENT_ENCODING), "{path}");
        assert!(!got.head.contains_key(header::VARY), "{path}");
        assert!(got.body.unwrap() == body);
    }
    let short = body[..5_000].to_vec();
    let mut kept_by_nobody = answer(short.clone());
    let value = HeaderValue::from_static("no-store");
    kept_by_nobody
        .headers_mut()
        .insert(header::CACHE_CONTROL, value);
    let got = call(true, true, "/list", kept_by_nobody).await;
    assert!(!got.head.contains_key(header::CONTENT_ENCODING));
    assert!(got.body.unwrap() == short);
}

/// The relay's side alone, fed with these records.
async fn fed(records: Vec<Bytes>, fin: bool) -> (HeaderMap, Vec<Bytes>, Option<BodyError>) {
    let profile = Arc::new(proxy::policies(1 << 20, 1 << 24).unwrap());
    let (to_device, mut device_in, _) = channel(1 << 25);
    let (device_out, from_device, _) = channel(1 << 25);
    tokio::spawn(async move { while device_in.recv().await.is_some_and(|it| it != Frame::Fin) {} });
    let head = ResponseHead {
        status: 200,
        headers: Vec::new(),
        body_length: None,
    };
    let mut first = Vec::new();
    encode_response_head(&head, &profile.response, Method::Get, &mut first).unwrap();
    device_out.send_data(Bytes::from(first)).await.unwrap();
    for record in records {
        device_out.send_data(record).await.unwrap();
    }
    if fin {
        let end = Bytes::from_static(&END_RECORD);
        device_out.send_data(end).await.unwrap();
        device_out.finish().unwrap();
    } else {
        drop(device_out);
    }
    let mut request = Request::get("/list").body(Full::new(Bytes::new())).unwrap();
    request.extensions_mut().insert(YES);
    let config = BridgeConfig::default().with_body_zstd(true);
    let (response, _handle) = forward(request, profile, config, to_device, from_device).await;
    let (parts, mut body) = response.into_parts();
    let mut pieces = Vec::new();
    loop {
        match body.frame().await {
            Some(Ok(frame)) => pieces.push(frame.into_data().unwrap()),
            Some(Err(error)) => return (parts.headers, pieces, Some(error)),
            None => return (parts.headers, pieces, None),
        }
    }
}

fn plain(raw: &[u8]) -> Bytes {
    let mut out = Vec::new();
    encode_record(RecordKind::Body, raw, &mut out).unwrap();
    Bytes::from(out)
}

#[tokio::test]
async fn an_answer_without_a_byte_is_one_empty_frame() {
    let (head, pieces, error) = fed(Vec::new(), true).await;
    assert_eq!(head[header::CONTENT_ENCODING], "zstd");
    assert!(error.is_none());
    assert_eq!(pieces.len(), 1);
    assert_eq!(pieces[0], stored(&[]));
}

/// The error is what makes the server break the connection or the stream off.
/// So a caller never takes a cut answer for a whole one, although what came
/// before the cut are whole frames.
#[tokio::test]
async fn an_answer_that_is_cut_off_still_fails() {
    let (_, pieces, error) = fed(vec![plain(b"first"), plain(b"second")], false).await;
    assert!(error.is_some());
    assert_eq!(expand(&pieces.concat()), b"firstsecond");
    let (_, pieces, error) = fed(Vec::new(), false).await;
    assert!(error.is_some());
    assert!(
        pieces.is_empty(),
        "an empty frame would say that this is all"
    );
}

#[tokio::test]
async fn a_payload_that_is_not_the_declared_frame_never_reaches_the_caller() {
    let raw = text(4_096);
    let mut good = Vec::with_capacity(8_192);
    let mut context = zstd::zstd_safe::CCtx::create();
    context.compress(&mut good, &raw, 1).unwrap();
    // No magic, another frame header, another length.
    for at in [0, 4, 5] {
        let mut bad = good.clone();
        bad[at] ^= 4;
        let header = RecordHeader::new_body_zstd(4_096, bad.len()).unwrap();
        let record = Bytes::from([&header.encode()[..], &bad].concat());
        let (_, pieces, error) = fed(vec![record], true).await;
        assert!(error.is_some(), "byte {at}");
        assert!(pieces.is_empty(), "byte {at}");
    }
}
