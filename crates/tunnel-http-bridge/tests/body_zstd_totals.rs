//! The process-wide BODY_ZSTD counts. One test, alone in its process.

mod common;

use common::*;
use http::{Request, Response};
use tunnel_http_bridge::{BodyZstdTotals, BridgeConfig, ChannelBody, body_zstd_totals};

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
            misses: 1,
            corrupt_failures: 0,
            local_failures: 0,
        }
    );
}
