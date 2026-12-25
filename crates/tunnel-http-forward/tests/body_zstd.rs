//! BODY_ZSTD framing. Payloads here are only framed, never expanded, so they
//! are the fixed frame prefix followed by filler.

mod common;

use common::*;
use tunnel_http_forward::{
    CodecError, END_RECORD, HttpErrorCode, HttpVersion, MAX_ZSTD_RATIO, MAX_ZSTD_RAW_LEN,
    MIN_ZSTD_RAW_LEN, Method, Phase, RecordDecoder, RecordHeader, RecordKind, RequestHead,
    RequestPolicy, RequestReader, ResponseHead, ResponsePolicy, ResponseReader,
    ZSTD_FRAME_PREFIX_LEN, encode_body, encode_record, encode_request_head, response_head_json,
    zstd_frame_prefix,
};

/// `(raw_len, payload_len, record header, frame prefix)`.
const GOLDEN: [(u16, u32, [u8; 8], [u8; 10]); 2] = [
    (
        16_384,
        5000,
        [0x05, 0, 0x40, 0, 0, 0, 0x13, 0x88],
        [0x28, 0xb5, 0x2f, 0xfd, 0x60, 0, 0x3f, 0xf5, 0x9b, 0],
    ),
    (
        512,
        100,
        [0x05, 0, 0x02, 0, 0, 0, 0, 0x64],
        [0x28, 0xb5, 0x2f, 0xfd, 0x60, 0, 0x01, 0xd5, 0x02, 0],
    ),
];

fn raw_header(raw_len: u16, payload_len: u32) -> [u8; 8] {
    let (r, p) = (raw_len.to_be_bytes(), payload_len.to_be_bytes());
    [0x05, 0, r[0], r[1], p[0], p[1], p[2], p[3]]
}

fn payload(raw_len: usize, payload_len: usize) -> Vec<u8> {
    let mut out = zstd_frame_prefix(raw_len as u16, payload_len as u32).to_vec();
    out.extend((out.len()..payload_len).map(|i| (i * 7) as u8));
    out
}

fn zstd_record(raw_len: usize, payload_len: usize) -> Vec<u8> {
    let header = RecordHeader::new_body_zstd(raw_len, payload_len).unwrap();
    let mut out = header.encode().to_vec();
    out.extend(payload(raw_len, payload_len));
    out
}

fn body(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_record(RecordKind::Body, data, &mut out).unwrap();
    out
}

fn request_head_record(body_length: Option<u64>) -> Vec<u8> {
    let mut out = Vec::new();
    let head = request_head(Method::Post, body_length);
    encode_request_head(&head, &request_policy(), &mut out).unwrap();
    out
}

fn response_head_record(status: u16, body_length: Option<u64>) -> Vec<u8> {
    let json = response_head_json(&response_head(status, body_length));
    let mut out = Vec::new();
    encode_record(RecordKind::ResponseHead, json.as_bytes(), &mut out).unwrap();
    out
}

fn zstd_flow<H>(raw_len: usize, payload_len: usize) -> Flow<H> {
    Flow::Zstd {
        data: payload(raw_len, payload_len),
        raw_len: raw_len as u16,
        payload_len: payload_len as u32,
        done: true,
    }
}

type Run<H> = (Vec<Flow<H>>, Option<CodecError>);

fn request(chunks: &[&[u8]], enabled: bool, fin: bool) -> Run<RequestHead> {
    let mut reader = RequestReader::new(request_policy()).with_body_zstd(enabled);
    run_request(&mut reader, chunks, fin)
}

fn response(chunks: &[&[u8]], method: Method, enabled: bool) -> Run<ResponseHead> {
    let mut reader = ResponseReader::new(response_policy(), method).with_body_zstd(enabled);
    run_response(&mut reader, chunks, true)
}

/// The result for one chunk, after checking that single bytes agree.
fn request_result(bytes: &[u8], enabled: bool) -> Run<RequestHead> {
    let whole = request(&[bytes], enabled, true);
    assert_eq!(request(&one_byte_chunks(bytes), enabled, true), whole);
    whole
}

fn response_result(bytes: &[u8], method: Method, enabled: bool) -> Run<ResponseHead> {
    let whole = response(&[bytes], method, enabled);
    assert_eq!(response(&one_byte_chunks(bytes), method, enabled), whole);
    whole
}

#[test]
fn limits_are_pinned() {
    assert_eq!(RecordKind::BodyZstd.code(), 0x05);
    assert_eq!(RecordKind::from_code(0x05), Ok(RecordKind::BodyZstd));
    assert_eq!(MIN_ZSTD_RAW_LEN, 512);
    assert_eq!(MAX_ZSTD_RAW_LEN, 16_384);
    assert_eq!(MAX_ZSTD_RATIO, 32);
    assert_eq!(ZSTD_FRAME_PREFIX_LEN, 10);
}

#[test]
fn golden_headers_and_prefixes() {
    for (raw_len, payload_len, header_bytes, prefix) in GOLDEN {
        let header = RecordHeader::new_body_zstd(raw_len.into(), payload_len as usize).unwrap();
        assert_eq!(header.encode(), header_bytes);
        assert_eq!(RecordHeader::decode(header_bytes), Ok(header));
        assert_eq!(header.kind(), RecordKind::BodyZstd);
        assert_eq!(header.raw_len(), raw_len);
        assert_eq!(header.payload_len(), payload_len);
        assert_eq!(header.body_len(), u32::from(raw_len));
        assert_eq!(zstd_frame_prefix(raw_len, payload_len), prefix);
    }
    // Other kinds have no original length.
    let plain = RecordHeader::new(RecordKind::Body, 700).unwrap();
    assert_eq!((plain.raw_len(), plain.body_len()), (0, 700));
    let head = RecordHeader::new(RecordKind::RequestHead, 700).unwrap();
    assert_eq!((head.raw_len(), head.body_len()), (0, 0));
    let end = RecordHeader::new(RecordKind::End, 0).unwrap();
    assert_eq!((end.raw_len(), end.body_len()), (0, 0));
}

#[test]
fn every_split_of_the_golden_records_is_identical() {
    for (raw_len, payload_len, ..) in GOLDEN {
        let (raw, len) = (usize::from(raw_len), payload_len as usize);
        let record = zstd_record(raw, len);
        let header = RecordHeader::new_body_zstd(raw, len).unwrap();
        let events = vec![
            Normal::Header(header),
            Normal::ZstdRecord(header, payload(raw, len)),
        ];
        let decode = |chunks: &[&[u8]]| {
            decode_chunks_with(RecordDecoder::new().with_body_zstd(true), chunks)
        };
        assert_eq!(decode(&one_byte_chunks(&record)), (events.clone(), None));

        let head = request_head_record(Some(raw_len.into()));
        let mut stream = head.clone();
        stream.extend_from_slice(&record);
        stream.extend_from_slice(&END_RECORD);
        let whole = request_result(&stream, true);
        assert_eq!(
            whole,
            (
                vec![
                    Flow::Head(request_head(Method::Post, Some(raw_len.into()))),
                    zstd_flow(raw, len),
                    Flow::End,
                    Flow::Fin,
                ],
                None
            )
        );
        for split in 0..=record.len() {
            let (a, b) = record.split_at(split);
            assert_eq!(decode(&[a, b]), (events.clone(), None), "split {split}");
            let (a, b) = stream.split_at(head.len() + split);
            assert_eq!(request(&[a, b], true, true), whole, "split {split}");
        }
    }
}

#[test]
fn header_limits_at_their_boundaries() {
    let bad = Err(CodecError::InvalidZstdHeader);
    for (raw, len, ok) in [
        (511, 100, false),
        (512, 100, true),
        (16_384, 5000, true),
        (16_385, 5000, false),
        // The payload must be smaller than the original.
        (512, 511, true),
        (512, 512, false),
        (512, 513, false),
        (16_384, 16_383, true),
        (16_384, 16_384, false),
        // Expansion of exactly 32, and just over.
        (512, 16, true),
        (512, 15, false),
        (513, 16, false),
        (16_384, 512, true),
        (16_384, 511, false),
        (0, 0, false),
        (512, 0, false),
        (0, 100, false),
        (65_535, 16_383, false),
    ] {
        let built = RecordHeader::new_body_zstd(raw, len);
        assert_eq!(built.is_ok(), ok, "{raw} {len}");
        let decoded = RecordHeader::decode(raw_header(raw as u16, len as u32));
        assert_eq!(decoded, built, "{raw} {len}");
        if !ok {
            assert_eq!(decoded, bad, "{raw} {len}");
        }
    }
    // Lengths that would pass if they were truncated.
    for (raw, len) in [
        (65_536 + 512, 100),
        (512, 65_536 + 100),
        (usize::MAX, 100),
        (512, usize::MAX),
        (usize::MAX, usize::MAX),
    ] {
        assert_eq!(RecordHeader::new_body_zstd(raw, len), bad, "{raw} {len}");
    }
    for len in [16_384, 65_536 + 100, 0x0100_0064, u32::MAX] {
        assert_eq!(RecordHeader::decode(raw_header(512, len)), bad, "{len}");
    }
}

#[test]
fn every_accepted_header_round_trips() {
    for raw in 0..=u16::MAX {
        let size = u32::from(raw);
        for len in [
            0,
            1,
            15,
            16,
            size / 32,
            size / 32 + 1,
            size.max(1) - 1,
            size,
            size + 1,
        ] {
            let decoded = RecordHeader::decode(raw_header(raw, len));
            let legal = (512..=16_384).contains(&raw) && len < size && size <= 32 * len;
            assert_eq!(decoded.is_ok(), legal, "{raw} {len}");
            if let Ok(header) = decoded {
                assert_eq!(header.encode(), raw_header(raw, len));
                // The prefix always fits, and says what the header says.
                assert!(len as usize > ZSTD_FRAME_PREFIX_LEN);
                let p = zstd_frame_prefix(raw, len);
                assert_eq!(u32::from(u16::from_le_bytes([p[5], p[6]])) + 256, size);
                let block = u32::from_le_bytes([p[7], p[8], p[9], 0]);
                assert_eq!((block & 7, (block >> 3) + 10), (5, len));
            }
        }
    }
}

#[test]
fn flags_are_checked_before_the_lengths() {
    let mut header = raw_header(1, 0);
    header[1] = 1;
    assert_eq!(RecordHeader::decode(header), Err(CodecError::NonzeroFlags));
}

#[test]
fn only_the_dedicated_constructor_builds_the_kind() {
    assert_eq!(
        RecordHeader::new(RecordKind::BodyZstd, 100),
        Err(CodecError::InvalidZstdHeader)
    );
    let mut out = Vec::new();
    assert_eq!(
        encode_record(RecordKind::BodyZstd, &[0; 100], &mut out),
        Err(CodecError::InvalidZstdHeader)
    );
    assert!(out.is_empty());
}

#[test]
fn errors_map_to_bad_record() {
    for error in [CodecError::InvalidZstdHeader, CodecError::InvalidZstdFrame] {
        assert_eq!(error.code(), HttpErrorCode::BadRecord);
    }
}

#[test]
fn a_disabled_reader_reports_an_unknown_kind() {
    let unknown = Some(CodecError::UnknownKind(5));
    let mut malformed = raw_header(512, 100);
    malformed[1] = 0xff;
    // Valid, bad flags, bad lengths: the kind decides first.
    for header in [
        raw_header(512, 100),
        malformed,
        raw_header(0, u32::MAX),
        [5; 8],
    ] {
        assert_eq!(decode_chunks(&[&header]), (vec![], unknown));
        assert_eq!(decode_chunks(&one_byte_chunks(&header)), (vec![], unknown));
        // Today's decoder waits for the whole header.
        assert_eq!(decode_chunks(&[&header[..7]]), (vec![], None));

        // Before and after the head, in both directions.
        assert_eq!(request_result(&header, false), (vec![], unknown));
        assert_eq!(
            response_result(&header, Method::Get, false),
            (vec![], unknown)
        );
        let mut bytes = request_head_record(None);
        bytes.extend_from_slice(&header);
        let (flow, error) = request_result(&bytes, false);
        assert_eq!((flow.len(), error), (1, unknown));
        let mut bytes = response_head_record(200, None);
        bytes.extend_from_slice(&header);
        let (flow, error) = response_result(&bytes, Method::Get, false);
        assert_eq!((flow.len(), error), (1, unknown));
    }
}

#[test]
fn before_the_head() {
    let record = zstd_record(512, 100);
    let early = Some(CodecError::BodyBeforeHead);
    assert_eq!(request_result(&record, true), (vec![], early));
    assert_eq!(response_result(&record, Method::Get, true), (vec![], early));
    // The header alone is enough.
    assert_eq!(request_result(&record[..8], true), (vec![], early));
    let malformed = raw_header(511, 100);
    assert_eq!(
        request_result(&malformed, true),
        (vec![], Some(CodecError::InvalidZstdHeader))
    );
}

#[test]
fn after_the_end() {
    for (enabled, expected) in [
        (true, CodecError::BodyAfterEnd),
        (false, CodecError::DataAfterEnd),
    ] {
        let mut bytes = request_head_record(None);
        bytes.extend_from_slice(&END_RECORD);
        // The kind byte alone decides.
        bytes.push(0x05);
        let (flow, error) = request_result(&bytes, enabled);
        assert_eq!((flow.len(), error), (2, Some(expected)));

        let mut bytes = response_head_record(200, None);
        bytes.extend_from_slice(&END_RECORD);
        bytes.extend(zstd_record(512, 100));
        let (flow, error) = response_result(&bytes, Method::Get, enabled);
        assert_eq!((flow.len(), error), (2, Some(expected)));
    }
}

#[test]
fn responses_without_a_body_refuse_it() {
    for (method, status) in [
        (Method::Head, 200),
        (Method::Get, 204),
        (Method::Post, 205),
        (Method::Get, 304),
    ] {
        let mut bytes = response_head_record(status, Some(0));
        bytes.extend_from_slice(&raw_header(512, 100));
        for (enabled, expected) in [
            (true, CodecError::BodyForbidden),
            (false, CodecError::UnknownKind(5)),
        ] {
            let (flow, error) = response_result(&bytes, method, enabled);
            assert_eq!(error, Some(expected), "{method:?} {status}");
            assert_eq!(flow.len(), 1);
        }
    }
}

/// Read `head`, then only the record header, and expect `expected`.
fn fails_at_the_header(limit: u64, declared: Option<u64>, before: &[u8], expected: CodecError) {
    let mut policy = RequestPolicy::new(limit).unwrap();
    policy.allow_route(Method::Post, "/acp").unwrap();
    policy.headers = request_policy().headers;
    policy.allow_http_version(HttpVersion::Http2);
    let mut bytes = request_head_record(declared);
    bytes.extend_from_slice(before);
    bytes.extend_from_slice(&raw_header(600, 100));
    let mut reader = RequestReader::new(policy).with_body_zstd(true);
    let (_, error) = run_request(&mut reader, &[&bytes], false);
    assert_eq!(error, Some(expected));
    assert_eq!(reader.phase(), Phase::Failed(expected));

    let mut policy = ResponsePolicy::new(limit).unwrap();
    policy.headers = response_policy().headers;
    let mut bytes = response_head_record(200, declared);
    bytes.extend_from_slice(before);
    bytes.extend_from_slice(&raw_header(600, 100));
    let mut reader = ResponseReader::new(policy, Method::Get).with_body_zstd(true);
    let (_, error) = run_response(&mut reader, &one_byte_chunks(&bytes), false);
    assert_eq!(error, Some(expected));
}

#[test]
fn limits_and_declared_lengths_count_original_bytes_at_the_header() {
    let (limit, longer) = (
        CodecError::BodyLimitExceeded,
        CodecError::BodyLongerThanDeclared,
    );
    // The payload is 100 bytes, so only the original 600 can break these.
    fails_at_the_header(599, None, &[], limit);
    fails_at_the_header(10_000, Some(599), &[], longer);
    // Earlier plain and compressed records count too.
    fails_at_the_header(601, None, &body(b"ab"), limit);
    fails_at_the_header(1111, None, &zstd_record(512, 100), limit);
    fails_at_the_header(10_000, Some(1111), &zstd_record(512, 100), longer);
}

#[test]
fn mixed_kinds_share_one_original_byte_count() {
    let mut records = body(b"abc");
    records.extend(zstd_record(16_384, 5000));
    records.extend(zstd_record(512, 100));
    encode_body(&[9; 40], &mut records);
    records.extend_from_slice(&END_RECORD);
    let total = 3 + 16_384 + 512 + 40;
    for (declared, expected) in [
        (Some(total), None),
        (None, None),
        (Some(total + 1), Some(CodecError::BodyShorterThanDeclared)),
        (Some(total - 1), Some(CodecError::BodyLongerThanDeclared)),
    ] {
        let mut bytes = response_head_record(200, declared);
        bytes.extend_from_slice(&records);
        let (flow, error) = response_result(&bytes, Method::Get, true);
        assert_eq!(error, expected);
        assert_eq!(flow[1], Flow::Body(b"abc".to_vec()));
        assert_eq!(flow[2], zstd_flow(16_384, 5000));
        assert_eq!(flow[3], zstd_flow(512, 100));
        if error.is_none() {
            assert_eq!(flow[4..], [Flow::Body(vec![9; 40]), Flow::End, Flow::Fin]);
        }
    }
}

#[test]
fn the_count_moves_at_the_header_and_nothing_is_retained() {
    let mut reader = RequestReader::new(request_policy()).with_body_zstd(true);
    let record = zstd_record(16_384, 5000);
    let (_, error) = run_request(&mut reader, &[&request_head_record(None)], false);
    assert_eq!(error, None);
    for (sent, received) in [(7, 0), (8, 16_384), (9, 16_384), (5007, 16_384)] {
        let mut fresh = RequestReader::new(request_policy()).with_body_zstd(true);
        let chunks: [&[u8]; 2] = [&request_head_record(None), &record[..sent]];
        run_request(&mut fresh, &chunks, false);
        assert_eq!(fresh.body_received(), received, "after {sent}");
        let partial = fresh.partial_record().unwrap();
        assert_eq!(partial.received, sent as u32);
        // Wire bytes, for the record completion deadline.
        assert_eq!(partial.total, (sent >= 8).then_some(5008));
        // FIN inside the record is an error at any point.
        assert_eq!(fresh.fin(), Err(CodecError::EofInsideRecord));
    }

    let mut decoder = RecordDecoder::new().with_body_zstd(true);
    for chunk in record.chunks(1000) {
        let mut input = chunk;
        while decoder.decode(&mut input).unwrap().is_some() {
            assert!(decoder.retained_len() < 8);
        }
    }
    assert!(decoder.is_idle());
}

#[test]
fn seeded_mutations_agree_at_every_chunking() {
    let mut bytes = request_head_record(None);
    let start = bytes.len();
    bytes.extend(zstd_record(512, 40));
    bytes.extend(body(b"tail"));
    bytes.extend_from_slice(&END_RECORD);
    let mut rng = Rng::new(0x5eed_0005);
    let mut rejected = 0;
    for _ in 0..5_000 {
        let mut mutated = bytes.clone();
        let index = start + rng.below(bytes.len() - start);
        mutated[index] = rng.next_u64() as u8;
        for enabled in [true, false] {
            let (_, error) = request_result(&mutated, enabled);
            assert!(enabled || error.is_some());
            rejected += usize::from(enabled && error.is_some());
        }
    }
    assert!(rejected > 500, "only {rejected} mutations rejected");
}
