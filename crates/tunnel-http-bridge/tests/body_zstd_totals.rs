//! The process-wide BODY_ZSTD counts. One test, alone in its process.

mod common;

use common::*;
use http::{Request, Response};
use tunnel_http_bridge::{
    BodyZstdRefusal, BodyZstdTotals, BridgeConfig, ChannelBody, body_zstd_totals,
};
use tunnel_http_forward::{
    HttpVersion, Method, RecordHeader, RequestHead, ResponseHead, encode_request_head,
    encode_response_head,
};

#[tokio::test]
async fn totals_count_original_and_wire_bytes() {
    assert_eq!(body_zstd_totals(), BodyZstdTotals::default());
    let upload: String = (0..200).map(|i| format!("line {}, ", i * i)).collect();
    let upload = upload.into_bytes();
    let mut link = link(STREAM_CREDIT);
    let (device_rx, requests) = tap(link.device_rx, STREAM_CREDIT, vec![]);
    let (owner_rx, responses) = tap(link.owner_rx, STREAM_CREDIT, vec![]);
    (link.device_rx, link.owner_rx) = (device_rx, owner_rx);
    // 700 original bytes that do not compress.
    let noise: Vec<u8> = (0..700u32)
        .map(|i| (i.wrapping_mul(0x9e37_79b1).rotate_left(i % 32) >> 13) as u8)
        .collect();
    let answer = noise.clone();
    let running = exchange(
        request("POST", "/echo", &[], full(&upload)),
        link,
        BridgeConfig::default().with_body_zstd(true),
        move |request: Request<ChannelBody>| async move {
            collect(request.into_body()).await.map_err(|_| TestError)?;
            Ok::<_, TestError>(Response::new(full(&answer)))
        },
    )
    .await;
    assert_eq!(collect(running.response.into_body()).await.unwrap(), noise);
    within(running.device).await.unwrap();

    let wire = zstd_wire_bytes(&requests.borrow().bytes) as u64;
    assert_eq!(zstd_wire_bytes(&responses.borrow().bytes), 0);
    assert!(wire > 0);
    assert_eq!(
        body_zstd_totals(),
        BodyZstdTotals {
            compress_raw_bytes: upload.len() as u64,
            compress_wire_bytes: wire,
            compress_records: 1,
            expand_raw_bytes: upload.len() as u64,
            expand_wire_bytes: wire,
            expand_records: 1,
            misses_little_saving: 1,
            ..BodyZstdTotals::default()
        }
    );
    plain_bodies_are_counted_by_reason().await;
    refused_records_are_counted_and_reported().await;
}

fn on() -> BridgeConfig {
    BridgeConfig::default().with_body_zstd(true)
}

/// Send `chunks` in one POST, and return what changed in the counts.
async fn upload(content_type: &str, declared: bool, chunks: Vec<Vec<u8>>) -> BodyZstdTotals {
    let before = body_zstd_totals();
    let whole = chunks.concat();
    let body = frames_body(chunks.iter().map(|chunk| data(chunk)).collect(), None);
    let length = whole.len().to_string();
    let mut headers = vec![("content-type", content_type)];
    if declared {
        headers.push(("content-length", &length));
    }
    let running = exchange(
        request("POST", "/echo", &headers, body),
        link(STREAM_CREDIT),
        on(),
        move |request: Request<ChannelBody>| async move {
            let read = collect(request.into_body()).await.map_err(|_| TestError)?;
            assert_eq!(read, whole);
            Ok::<_, TestError>(Response::new(full(b"")))
        },
    )
    .await;
    assert_eq!(running.response.status(), 200);
    within(running.device).await.unwrap();
    let after = body_zstd_totals();
    BodyZstdTotals {
        misses_little_saving: after.misses_little_saving - before.misses_little_saving,
        misses_over_ratio: after.misses_over_ratio - before.misses_over_ratio,
        untried_short_bodies: after.untried_short_bodies - before.untried_short_bodies,
        untried_compressed_types: after.untried_compressed_types - before.untried_compressed_types,
        untried_short_chunks: after.untried_short_chunks - before.untried_short_chunks,
        compress_records: after.compress_records - before.compress_records,
        ..BodyZstdTotals::default()
    }
}

/// When nothing is compressed, the counts say why.
async fn plain_bodies_are_counted_by_reason() {
    let none = BodyZstdTotals::default();
    let zeros = vec![0; 16_384];
    for (label, content_type, declared, chunks, expected) in [
        (
            "too compressible for the wire limit",
            "text/plain",
            true,
            vec![zeros.clone()],
            BodyZstdTotals {
                misses_over_ratio: 1,
                ..none
            },
        ),
        (
            "a short body",
            "text/plain",
            true,
            vec![vec![b'a'; 511]],
            BodyZstdTotals {
                untried_short_bodies: 1,
                ..none
            },
        ),
        (
            "an image",
            "image/png",
            true,
            vec![zeros],
            BodyZstdTotals {
                untried_compressed_types: 1,
                ..none
            },
        ),
        (
            "chat tokens",
            "text/plain",
            false,
            vec![vec![b'a'; 40]; 3],
            BodyZstdTotals {
                untried_short_chunks: 3,
                ..none
            },
        ),
        ("no body", "text/plain", true, vec![], none),
    ] {
        assert_eq!(
            upload(content_type, declared, chunks).await,
            expected,
            "{label}"
        );
    }
}

/// Each refusal has its own count, at both ends, and the report names it.
async fn refused_records_are_counted_and_reported() {
    // 16384 original bytes in 511 is just over the ratio limit.
    let over_ratio = [5, 0, 0x40, 0, 0, 0, 1, 0xff];
    let mut corrupt = RecordHeader::new_body_zstd(4096, 300)
        .unwrap()
        .encode()
        .to_vec();
    corrupt.resize(8 + 300, 0xff);
    let lengths = BodyZstdRefusal::Corrupt {
        raw_len: 4096,
        payload_len: 300,
    };
    for (config, record, refusal) in [
        (on(), over_ratio.to_vec(), BodyZstdRefusal::Header),
        (
            BridgeConfig::default(),
            over_ratio.to_vec(),
            BodyZstdRefusal::NotNegotiated,
        ),
        (on(), corrupt, lengths),
    ] {
        let failures = |totals: BodyZstdTotals| {
            [
                totals.header_failures,
                totals.not_negotiated_failures,
                totals.corrupt_failures,
                totals.local_failures,
            ]
        };
        let mut expected = failures(body_zstd_totals());
        expected[match refusal {
            BodyZstdRefusal::Header => 0,
            BodyZstdRefusal::NotNegotiated => 1,
            _ => 2,
        }] += 2;

        // The exit refuses a request record.
        let link_up = link(STREAM_CREDIT);
        let device = tokio::spawn(tunnel_http_bridge::serve(
            profile(),
            config,
            link_up.device_rx,
            link_up.to_owner,
            |request: Request<ChannelBody>| async move {
                collect(request.into_body()).await.map_err(|_| TestError)?;
                Ok::<_, TestError>(Response::new(full(b"")))
            },
        ));
        let head = RequestHead {
            method: Method::Post,
            path: "/echo".into(),
            query: String::new(),
            http_version: HttpVersion::Http11,
            headers: vec![],
            body_length: None,
        };
        let mut bytes = Vec::new();
        encode_request_head(&head, &profile().request, &mut bytes).unwrap();
        bytes.extend(&record);
        link_up.to_device.send_data(bytes.into()).await.unwrap();
        drop(link_up.to_device);
        assert_eq!(within(device).await.unwrap().body_zstd, Some(refusal));

        // The relay refuses a response record.
        let link_down = link(STREAM_CREDIT);
        let head = ResponseHead {
            status: 200,
            headers: vec![],
            body_length: None,
        };
        let mut bytes = Vec::new();
        encode_response_head(&head, &profile().response, Method::Get, &mut bytes).unwrap();
        bytes.extend(&record);
        link_down.to_owner.send_data(bytes.into()).await.unwrap();
        drop(link_down.to_owner);
        let (_response, handle) = tunnel_http_bridge::forward(
            request("GET", "/status", &[], empty_body()),
            profile(),
            config,
            link_down.to_device,
            link_down.owner_rx,
        )
        .await;
        assert_eq!(within(handle.report()).await.body_zstd, Some(refusal));
        assert_eq!(failures(body_zstd_totals()), expected, "{refusal:?}");
    }
}
