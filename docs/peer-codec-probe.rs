// Standalone model of the bare 200 path at 248b7024. See peer-connection-cost.md.
// Keep this outside the production crate. The end-to-end test runs the real streams.
use bytes::{Bytes, BytesMut};
use h3::{proto::headers::Header, qpack};
use http::{Response, StatusCode, Version};
use std::hint::black_box;

fn round_trip<const FAST: bool>(resp: Response<()>, limit: u64) -> Response<()> {
    let (parts, _) = resp.into_parts();
    let (block, size) = if FAST && parts.status == StatusCode::OK && parts.headers.is_empty() {
        (Bytes::from_static(&[0, 0, 217]), 42)
    } else {
        let headers = Header::response(parts.status, parts.headers);
        let mut data = BytesMut::with_capacity(Header::USUAL_BLOCK);
        let size = qpack::encode_fields(&mut data, headers.iter()).unwrap();
        (data.freeze(), size)
    };
    assert!(size <= limit);
    let mut encoded = black_box(block);
    let mut response = Response::new(());
    if !(FAST && encoded.as_ref() == [0, 0, 217] && limit >= 42) {
        let decoded = qpack::decode_stateless(&mut encoded, limit).unwrap();
        let (status, headers) = Header::try_from(decoded.fields)
            .unwrap()
            .into_response_parts()
            .unwrap();
        *response.status_mut() = status;
        *response.headers_mut() = headers;
    }
    *response.version_mut() = Version::HTTP_3;
    response
}

fn run<const FAST: bool>(n: u64) {
    for _ in 0..n {
        let resp = round_trip::<FAST>(black_box(Response::new(())), black_box(4096));
        assert_eq!(resp.status(), StatusCode::OK);
        black_box(resp);
    }
}

fn main() {
    let n = 5_000_000;
    match std::env::args().nth(1).as_deref() {
        Some("static") => run::<true>(n),
        Some("control") => run::<false>(n),
        _ => panic!("expected control or static"),
    }
}
