use std::cell::Cell;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::{HeaderValue, Request, Response};
use http_body_util::BodyExt;
use tunnel_http_forward::{
    HttpVersion, MAX_BODY_PAYLOAD_LEN, MAX_ZSTD_RATIO, Method, Occurrence, Profile, RecordDecoder,
    RecordEvent, RequestPolicy, ResponsePolicy,
};

use super::*;
use crate::status::{Execution, GatewayError, Outcome};
use crate::stream::{Frame, channel};
use crate::{BridgeConfig, ChannelBody, PauseSignal};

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

fn compressor() -> Slot<Compressor> {
    Slot::new(new_compressor)
}

fn expander() -> Slot<DCtx<'static>> {
    Slot::new(new_expander)
}

fn corrupt(raw_len: u16, payload: &[u8]) -> BodyZstdRefusal {
    BodyZstdRefusal::Corrupt {
        raw_len,
        payload_len: u32::try_from(payload.len()).unwrap(),
    }
}

/// The payload `raw` compresses to on a fresh context.
fn payload(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    compress(&mut compressor(), raw, &mut out).unwrap();
    out.split_off(RECORD_HEADER_LEN)
}

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn exchange(credit: usize) -> (Exchange, crate::FrameReceiver) {
    let (peer, rx, _) = channel(credit);
    let exchange = Exchange::new(
        peer,
        Execution::Dispatched,
        PauseSignal::never(),
        BridgeConfig::default().progress(),
    );
    (exchange, rx)
}

fn encoder(declared: Option<u64>) -> Option<Encoder> {
    Encoder::for_body(true, false, &HeaderMap::new(), declared)
}

/// Pump source chunks and return every DATA write, END excluded.
async fn writes(chunks: &[Vec<u8>], encoder: Option<Encoder>) -> Vec<Bytes> {
    let (exchange, mut rx) = exchange(64 * 1024 * 1024);
    let (sender, body) = ChannelBody::channel(chunks.len(), None, None);
    for chunk in chunks {
        sender.send(Bytes::from(chunk.clone())).await.unwrap();
    }
    sender.finish();
    let body = std::pin::pin!(body);
    crate::pump::pump_body(&exchange, body, None, u64::MAX, encoder, Default::default())
        .await
        .unwrap();
    let mut out = Vec::new();
    while let Some(Frame::Data(data)) = rx.recv().await {
        out.push(data);
    }
    assert_eq!(out.pop().unwrap()[0], RecordKind::End.code());
    out
}

/// The original bytes and record kinds of some whole records.
fn decode(records: &[u8]) -> (Vec<u8>, Vec<RecordKind>) {
    let mut decoder = RecordDecoder::new().with_body_zstd(true);
    let mut collector = Collector::default();
    let (mut raw, mut kinds) = (Vec::new(), Vec::new());
    let mut input = records;
    while let Some(event) = decoder.decode(&mut input).unwrap() {
        match event {
            RecordEvent::Header(header) => kinds.push(header.kind()),
            RecordEvent::Body { data, .. } => raw.extend_from_slice(data),
            RecordEvent::BodyZstd {
                header,
                data,
                record_done,
            } => {
                let fragment = ZstdFragment {
                    data,
                    raw_len: header.raw_len(),
                    payload_len: header.payload_len(),
                    record_done,
                };
                if let Some(chunk) = collector.push(fragment) {
                    raw.extend_from_slice(&chunk.unwrap());
                }
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    (raw, kinds)
}

// ----- compressing -----------------------------------------------------------

#[test]
fn every_size_round_trips_and_keeps_the_limits() {
    let mut slot = compressor();
    let mut back = expander();
    let data = json(0, 2 * MAX_ZSTD_RAW_LEN);
    for len in (MIN_ZSTD_RAW_LEN..=MAX_ZSTD_RAW_LEN).step_by(97).chain([
        MIN_ZSTD_RAW_LEN + 1,
        MAX_ZSTD_RAW_LEN - 1,
        MAX_ZSTD_RAW_LEN,
    ]) {
        let raw = &data[len / 2..len / 2 + len];
        let mut out = vec![1, 2, 3];
        assert_eq!(compress(&mut slot, raw, &mut out), Ok(()), "{len}");
        assert_eq!(out[..3], [1, 2, 3]);
        let header = RecordHeader::decode(out[3..11].try_into().unwrap()).unwrap();
        assert_eq!(usize::from(header.raw_len()), len);
        assert_eq!(header.payload_len() as usize, out.len() - 11);
        assert!(out.len() - 11 <= len - len / MIN_SAVING_DIVISOR);
        let expanded = expand(&mut back, &out[11..], header.raw_len()).unwrap();
        assert_eq!(expanded, raw, "{len}");
        assert_eq!(expanded.capacity(), len, "no spare room is retained");
    }
}

#[test]
fn a_miss_leaves_the_output_alone() {
    let mut slot = compressor();
    // Too little saved, and too much saved for the wire limit.
    let random = Rng(1).bytes(MAX_ZSTD_RAW_LEN);
    let zeros = vec![0; MAX_ZSTD_RAW_LEN];
    for (raw, miss) in [(random, Miss::LittleSaving), (zeros, Miss::OverRatio)] {
        let mut out = vec![9];
        assert_eq!(compress(&mut slot, &raw, &mut out), Err(miss));
        assert_eq!(out, [9]);
    }
    let mut none = Slot::new(|| None);
    let mut out = vec![9];
    let miss = compress(&mut none, &json(0, 4000), &mut out);
    assert_eq!((miss, out), (Err(Miss::CompressorFailed), vec![9]));
}

/// Only "no room" says something about the content.
#[test]
fn a_failed_call_is_told_apart_from_a_piece_that_saves_too_little() {
    for (code, miss) in [
        (
            ZSTD_ErrorCode::ZSTD_error_dstSize_tooSmall,
            Miss::LittleSaving,
        ),
        (
            ZSTD_ErrorCode::ZSTD_error_memory_allocation,
            Miss::CompressorFailed,
        ),
        (ZSTD_ErrorCode::ZSTD_error_GENERIC, Miss::CompressorFailed),
    ] {
        assert_eq!(failed_call((code as usize).wrapping_neg()), miss);
    }
}

/// Only these two header errors concern compressed records.
#[test]
fn only_a_compressed_record_header_is_named_a_refusal() {
    for (error, refusal) in [
        (CodecError::InvalidZstdHeader, Some(BodyZstdRefusal::Header)),
        (
            CodecError::UnknownKind(5),
            Some(BodyZstdRefusal::NotNegotiated),
        ),
        (CodecError::UnknownKind(6), None),
        (CodecError::NonzeroFlags, None),
        (CodecError::BodyLongerThanDeclared, None),
    ] {
        assert_eq!(count_refused_record(error), refusal);
        if let Some(refusal) = refusal {
            assert_eq!(refusal.code(), error.code());
        }
    }
}

/// Every record is independent, even after another tenant's bytes or a
/// failed call on the same context.
#[test]
fn a_reused_compressor_gives_the_bytes_of_a_fresh_one() {
    let mut rng = Rng(2);
    let mut reused = compressor();
    for round in 0..200 {
        let len = MIN_ZSTD_RAW_LEN + rng.below(MAX_ZSTD_RAW_LEN - MIN_ZSTD_RAW_LEN + 1);
        let first = rng.below(1000);
        let raw = json(first, len);
        let fresh = payload(&raw);
        let mut out = Vec::new();
        match round % 3 {
            // The same text at another offset, which history would help.
            0 => compress(&mut reused, &json(first + 1, len), &mut out).unwrap(),
            1 => assert!(compress(&mut reused, &rng.bytes(len), &mut out).is_err()),
            _ => {}
        }
        out.clear();
        compress(&mut reused, &raw, &mut out).unwrap();
        assert_eq!(out[RECORD_HEADER_LEN..], fresh);
    }
}

#[tokio::test]
async fn records_never_cost_more_bytes_or_writes_than_plain_ones() {
    let mut rng = Rng(3);
    for _ in 0..60 {
        let chunks: Vec<Vec<u8>> = (0..1 + rng.below(6))
            .map(|_| {
                let len = match rng.below(4) {
                    0 => 1 + rng.below(1200),
                    1 => MAX_ZSTD_RAW_LEN + rng.below(3) - 1,
                    2 => MAX_BODY_PAYLOAD_LEN + rng.below(600),
                    _ => 1 + rng.below(140_000),
                };
                // Mix compressible and random 16 KiB pieces in one chunk.
                let mut data = json(rng.below(1000), len);
                for piece in data.chunks_mut(MAX_ZSTD_RAW_LEN) {
                    if rng.below(3) == 0 {
                        piece.copy_from_slice(&rng.bytes(piece.len()));
                    }
                }
                data
            })
            .collect();
        let plain = writes(&chunks, None).await;
        let packed = writes(&chunks, encoder(None)).await;
        assert_eq!(plain.len(), packed.len());
        for (plain, packed) in plain.iter().zip(packed) {
            assert!(packed.len() <= plain.len());
            assert_eq!(decode(&packed).0, plain[RECORD_HEADER_LEN..]);
            // The owner actors keep this allocation for replay.
            let len = packed.len();
            assert_eq!(Vec::from(packed).capacity(), len);
        }
    }
}

#[tokio::test]
async fn a_chunk_mixes_kinds_only_after_its_first_piece() {
    use RecordKind::{Body, BodyZstd};
    let mut rng = Rng(4);
    let good = json(0, MAX_ZSTD_RAW_LEN);
    let bad = rng.bytes(MAX_ZSTD_RAW_LEN);
    let tail = json(0, MIN_ZSTD_RAW_LEN - 1);
    for (chunk, kinds) in [
        (
            [&good[..], &bad, &good, &tail].concat(),
            vec![BodyZstd, Body, BodyZstd, Body],
        ),
        ([&bad[..], &good, &good].concat(), vec![Body]),
        (tail.clone(), vec![Body]),
        (json(0, MIN_ZSTD_RAW_LEN), vec![BodyZstd]),
    ] {
        let sent = writes(std::slice::from_ref(&chunk), encoder(None)).await;
        assert_eq!(sent.len(), 1);
        assert_eq!(decode(&sent[0]), (chunk, kinds));
    }
}

#[tokio::test]
async fn misses_back_off_and_a_body_that_improves_recovers() {
    let mut rng = Rng(5);
    let mut chunks: Vec<Vec<u8>> = (0..3).map(|_| rng.bytes(2000)).collect();
    chunks.extend((0..20).map(|i| json(i, 2000)));
    let compressed = |sent: Vec<Bytes>| -> Vec<usize> {
        (0..sent.len())
            .filter(|&i| sent[i][0] == RecordKind::BodyZstd.code())
            .collect()
    };
    // Chunk 0 misses, 1 to 4 are skipped, and 5 succeeds.
    let sent = writes(&chunks, encoder(None)).await;
    assert_eq!(compressed(sent), (5..23).collect::<Vec<_>>());
    // A small body is not tried again.
    let small = encoder(Some(SMALL_BODY_BYTES));
    assert_eq!(
        compressed(writes(&chunks, small).await),
        Vec::<usize>::new()
    );
    let larger = encoder(Some(SMALL_BODY_BYTES + 1));
    assert_eq!(compressed(writes(&chunks, larger).await).len(), 18);
}

#[test]
fn the_attempt_table() {
    use AttemptEvent::{Hit, Miss, Refused, Skipped};
    let large = Miss { small_body: false };
    let small = Miss { small_body: true };
    let skip = |left, penalty| Attempt::Skip { left, penalty };
    let ready = |penalty| Attempt::Try { penalty };
    for (state, event, next) in [
        (ready(4), Hit, ready(4)),
        (ready(32), Hit, ready(4)),
        (ready(4), large, skip(4, 8)),
        (ready(32), large, skip(32, 64)),
        (ready(64), large, skip(64, 64)),
        (ready(4), small, Attempt::GivenUp),
        (ready(4), Skipped, ready(4)),
        (skip(4, 8), Skipped, skip(3, 8)),
        (skip(1, 8), Skipped, ready(8)),
        (skip(4, 8), Hit, skip(4, 8)),
        (skip(4, 8), large, skip(4, 8)),
        (skip(4, 8), small, skip(4, 8)),
        (Attempt::GivenUp, Hit, Attempt::GivenUp),
        (Attempt::GivenUp, large, Attempt::GivenUp),
        (Attempt::GivenUp, small, Attempt::GivenUp),
        (Attempt::GivenUp, Skipped, Attempt::GivenUp),
        (ready(4), Refused, Attempt::GivenUp),
        (skip(4, 8), Refused, Attempt::GivenUp),
    ] {
        assert_eq!(state.on_event(event), next, "{state:?} + {event:?}");
    }
}

#[test]
fn only_some_bodies_are_tried() {
    let tried = |name: http::HeaderName, value: &'static str| {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_static(value));
        Encoder::for_body(true, false, &headers, None).is_some()
    };
    for (value, expected) in [
        ("application/json", true),
        ("text/event-stream", true),
        ("application/octet-stream", true),
        ("image/svg+xml; charset=utf-8", true),
        ("font/ttf", true),
        ("nonsense", true),
        ("image/png", false),
        ("IMAGE/PNG ; q=1", false),
        ("video/mp4", false),
        ("audio/ogg", false),
        ("font/woff", false),
        ("font/woff2", false),
        ("application/zip", false),
        ("application/gzip", false),
        ("application/x-gzip", false),
        ("Application/Zstd", false),
        ("application/x-7z-compressed", false),
        ("application/x-rar-compressed", false),
        ("application/vnd.rar", false),
        ("application/x-bzip2", false),
        ("application/x-xz", false),
    ] {
        assert_eq!(tried(header::CONTENT_TYPE, value), expected, "{value}");
    }
    assert!(tried(header::CONTENT_ENCODING, "Identity"));
    assert!(!tried(header::CONTENT_ENCODING, "gzip"));
    assert!(!tried(header::SET_COOKIE, "a=1"));
    let none = HeaderMap::new();
    assert!(Encoder::for_body(false, false, &none, None).is_none());
    assert!(Encoder::for_body(true, false, &none, Some(511)).is_none());
    assert!(Encoder::for_body(true, false, &none, Some(512)).is_some());
    assert!(Encoder::for_body(true, true, &none, None).is_none());
    assert!(Encoder::for_body(true, true, &none, Some(1 << 30)).is_none());
}

/// The original bytes that went plain before the first compressed record, or
/// `None` if there was none, and the original bytes in all.
fn plain_start(writes: &[Bytes]) -> (Option<usize>, usize) {
    let (mut first, mut raw) = (None, 0);
    for mut write in writes.iter().map(|write| &write[..]) {
        while let Some((header, rest)) = write.split_first_chunk() {
            let header = RecordHeader::decode(*header).unwrap();
            let payload = header.payload_len() as usize;
            if header.kind() == RecordKind::BodyZstd {
                first = first.or(Some(raw));
                raw += usize::from(header.raw_len());
            } else {
                raw += payload;
            }
            write = &rest[payload..];
        }
    }
    (first, raw)
}

/// A `no-store` body that does not say its length is counted first. However
/// it is cut, compression starts after exactly 64 KiB, unless the piece that
/// is left of that chunk is too short to try.
#[tokio::test]
async fn a_no_store_body_of_unknown_length_starts_plain() {
    const START: usize = 65_536;
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for size in [
        600, 1000, 4096, 16_000, 16_384, 65_528, 65_536, 131_072, 200_000,
    ] {
        for total in [
            30_000,
            65_535,
            65_536,
            66_047,
            66_048,
            80_000,
            80_511,
            80_512,
            131_072,
            200_000_usize,
        ] {
            let mut body = json(0, total);
            body.truncate(total);
            let chunks: Vec<_> = body.chunks(size).map(<[u8]>::to_vec).collect();
            let encoder = Encoder::for_body(true, false, &headers, None);
            let writes = writes(&chunks, encoder).await;
            let (first, raw) = plain_start(&writes);
            assert_eq!(raw, total);
            // Each frame is cut to records again. Where does the first piece
            // that is long enough begin?
            let mut at = 0;
            let mut expected = None;
            for piece in chunks
                .iter()
                .flat_map(|chunk| chunk.chunks(crate::pump::BODY_CHUNK_LEN))
            {
                let begin = at.max(START);
                at += piece.len();
                if at >= begin + MIN_ZSTD_RAW_LEN {
                    expected = expected.or(Some(begin));
                }
            }
            assert_eq!(first, expected, "{total} bytes in frames of {size}");
            let plain: usize = chunks
                .iter()
                .flat_map(|chunk| chunk.chunks(crate::pump::BODY_CHUNK_LEN))
                .map(|piece| piece.len() + RECORD_HEADER_LEN)
                .sum();
            let sent: usize = writes.iter().map(Bytes::len).sum();
            assert!(sent <= plain, "{sent} of {plain}");
        }
    }
}

#[tokio::test]
async fn a_stop_is_seen_between_the_pieces_of_a_chunk() {
    let (exchange, _rx) = exchange(1024 * 1024);
    let mut encoder = encoder(None).unwrap();
    let chunk = json(0, 4 * MAX_ZSTD_RAW_LEN - 8);
    let (result, ()) = tokio::join!(biased; encoder.encode(&exchange, &chunk), async {
        exchange.abort(HttpErrorCode::Cancelled);
    });
    assert_eq!(result, Err(PumpError::Stopped));
}

/// Task row MPATH-05: a body starts plain while the far end has yet to agree,
/// and waits before it sends more than a little that could be compressed.
#[tokio::test]
async fn a_body_waits_for_the_answer_after_the_calls_first_16_kib() {
    let (exchange, _rx) = exchange(1024 * 1024);
    let chunk = json(0, 10_000);
    for agreed in [true, false] {
        let answer = BodyZstdAnswer::default();
        let mut encoder = encoder(None).unwrap().after(Some(answer.clone()), 300);
        assert_eq!(encoder.encode(&exchange, &chunk).await, Ok(None));
        let sent = {
            let mut second = std::pin::pin!(encoder.encode(&exchange, &chunk));
            tokio::select! {
                biased;
                early = &mut second => panic!("{early:?} did not wait"),
                () = std::future::ready(()) => {}
            }
            answer.tell(agreed);
            second.await.unwrap()
        };
        assert_eq!(sent.is_some(), agreed);
        if let Some(records) = sent {
            assert_eq!(decode(&records).0, chunk);
        }
        // The answer holds for the rest of the body.
        let third = encoder.encode(&exchange, &chunk).await.unwrap();
        assert_eq!(third.is_some(), agreed);
    }
    // An owner that refuses the call never answers. The call's end is seen.
    let mut encoder = encoder(None)
        .unwrap()
        .after(Some(BodyZstdAnswer::default()), 300);
    // A chunk of 16 KiB does not fit beside the head and its own frame.
    let large = json(0, 16_384);
    let (result, ()) = tokio::join!(biased; encoder.encode(&exchange, &large), async {
        exchange.abort(HttpErrorCode::Cancelled);
    });
    assert_eq!(result, Err(PumpError::Stopped));
}

/// A far end that has not agreed must not send compressed records either.
#[tokio::test]
async fn a_response_is_held_to_the_answer() {
    for (told, accepted) in [(Some(true), true), (Some(false), false), (None, false)] {
        let answer = BodyZstdAnswer::default();
        if let Some(told) = told {
            answer.tell(told);
        }
        let download = json(7, 40_000);
        // Random bytes go plain, so only the response is compressed.
        let mut upload = Request::new(Rng(6).bytes(8_000));
        upload.extensions_mut().insert(answer);
        let (response, handle, device) = round_trip(upload, download.clone()).await;
        let body = response.into_body().collect().await;
        assert_eq!(body.is_ok(), accepted, "{told:?}");
        let error = (!accepted).then_some(HttpErrorCode::BadRecord);
        assert_eq!(handle.report().await.error, error, "{told:?}");
        device.await.unwrap();
    }
}

// ----- expanding -------------------------------------------------------------

/// Frames made once with zstd 1.6.0 at levels 1 and 19. Decoding them must
/// keep working. What our own encoder emits is not pinned.
#[test]
fn fixed_frames_decode() {
    for (hex, raw_len) in [(FRAME_LEVEL_1, 512), (FRAME_LEVEL_19, 3000)] {
        let raw = expand(&mut expander(), &unhex(hex), raw_len).unwrap();
        assert_eq!(raw, json(0, raw_len.into()));
    }
}

#[test]
fn every_prefix_byte_is_checked() {
    let raw = json(0, 4000);
    let good = payload(&raw);
    let mut slot = expander();
    for index in 0..ZSTD_FRAME_PREFIX_LEN {
        for bit in 0..8 {
            let mut bad = good.clone();
            bad[index] ^= 1 << bit;
            assert_eq!(expand(&mut slot, &bad, 4000), Err(corrupt(4000, &bad)));
        }
    }
    assert!(slot.context.is_none(), "the decompressor never saw them");
    assert_eq!(expand(&mut slot, &good, 4000).unwrap(), raw);
}

/// `body` behind the prefix that its length and `raw_len` call for.
fn framed(raw_len: u16, body: &[u8]) -> Vec<u8> {
    let len = (ZSTD_FRAME_PREFIX_LEN + body.len()) as u32;
    [&zstd_frame_prefix(raw_len, len)[..], body].concat()
}

#[test]
fn malformed_payloads_are_corrupt() {
    let raw = json(0, 4000);
    let good = payload(&raw);
    let block = &good[ZSTD_FRAME_PREFIX_LEN..];
    let truncated = &block[..block.len() - 1];
    let mut slot = expander();
    let cases = [
        ("empty", 4000, vec![]),
        ("prefix only", 4000, framed(4000, &[])),
        ("truncated", 4000, good[..good.len() - 1].to_vec()),
        ("truncated, reframed", 4000, framed(4000, truncated)),
        ("trailing byte", 4000, [&good[..], &[0]].concat()),
        ("second frame", 4000, [&good[..], &good].concat()),
        ("size too small", 3999, framed(3999, block)),
        ("size too large", 4001, framed(4001, block)),
        ("wrong claim", 4001, good.clone()),
        ("bad content", 4000, framed(4000, &[0xff; 300])),
        // Tables that would have to come from an earlier frame.
        ("treeless literals", 4000, framed(4000, &[0x03; 300])),
    ];
    for (name, raw_len, bytes) in cases {
        let result = expand(&mut slot, &bytes, raw_len);
        assert_eq!(result, Err(corrupt(raw_len, &bytes)), "{name}");
        // The same context still works.
        assert_eq!(expand(&mut slot, &good, 4000).unwrap(), raw, "{name}");
    }
}

/// How long a fuzz test runs, and its random numbers.
/// `TUNNEL_BODY_ZSTD_FUZZ_SECONDS` runs it for a time instead of a number of
/// rounds, and `TUNNEL_BODY_ZSTD_FUZZ_SEED` gives it other numbers.
struct Fuzz {
    name: &'static str,
    started: Instant,
    seconds: Option<u64>,
    rounds: u64,
    round: u64,
}

impl Fuzz {
    fn start(name: &'static str, rounds: u64) -> (Self, Rng) {
        let read = |name| {
            std::env::var(name)
                .ok()
                .map(|text| text.parse::<u64>().expect("a whole number"))
        };
        let seconds = read("TUNNEL_BODY_ZSTD_FUZZ_SECONDS");
        let seed = read("TUNNEL_BODY_ZSTD_FUZZ_SEED").unwrap_or(0x7a73_7464);
        assert_ne!(seed, 0, "a seed of 0 gives no random numbers");
        let fuzz = Self {
            name,
            started: Instant::now(),
            seconds,
            rounds,
            round: 0,
        };
        (fuzz, Rng(seed))
    }

    /// The next round's number, or `None` when the run is over.
    fn next(&mut self) -> Option<u64> {
        let done = match self.seconds {
            Some(seconds) => self.started.elapsed() >= Duration::from_secs(seconds),
            None => self.round == self.rounds,
        };
        if done {
            return None;
        }
        self.round += 1;
        Some(self.round - 1)
    }

    /// Say what a timed run did. Shown with `--nocapture`.
    fn finish(self, counts: &str) {
        eprintln!(
            "{}: {} rounds in {} s, {counts}",
            self.name,
            self.round,
            self.started.elapsed().as_secs()
        );
    }
}

/// Seeded arbitrary and mutated payloads, on a new and on a reused context.
/// Each has an allocation of its own exact size, so that AddressSanitizer
/// sees a read of one byte past it.
#[test]
fn hostile_payloads_never_break_the_expander() {
    let (mut fuzz, mut rng) = Fuzz::start("expander", 20_000);
    let mut valid = Vec::new();
    for len in [512usize, 513, 700, 2048, 5000, 16_383, 16_384] {
        let mut mixed = json(len, len);
        let noise = rng.bytes(len / 3);
        mixed[len / 2..len / 2 + noise.len()].copy_from_slice(&noise);
        // Bytes with an uneven spread: literals, but few matches.
        let skewed = (0..len).map(|_| rng.below(40).min(rng.below(40)) as u8);
        let skewed: Vec<u8> = skewed.collect();
        for raw in [json(0, len), mixed, skewed] {
            valid.push((payload(&raw), raw));
        }
    }
    let mut reused = expander();
    let (mut accepted, mut refused) = (0u64, 0u64);
    while let Some(round) = fuzz.next() {
        let (good, raw) = &valid[rng.below(valid.len())];
        let raw_len = raw.len() as u16;
        let mut block = good[ZSTD_FRAME_PREFIX_LEN..].to_vec();
        let mut claimed = raw_len;
        let bytes = match rng.below(8) {
            0 => {
                let len = rng.below(600);
                rng.bytes(len)
            }
            1 => {
                let len = rng.below(2000);
                framed(raw_len, &rng.bytes(len))
            }
            2 => {
                block.truncate(rng.below(block.len()));
                framed(raw_len, &block)
            }
            3 => {
                claimed = (MIN_ZSTD_RAW_LEN + rng.below(MAX_ZSTD_RAW_LEN)) as u16;
                framed(claimed, &block)
            }
            4 => {
                // The start holds the section headers and tables.
                let index = rng.below(block.len().min(24));
                block[index] = rng.next() as u8;
                framed(raw_len, &block)
            }
            5 => {
                let (from, to) = (rng.below(block.len()), rng.below(block.len()));
                let len = 1 + rng.below(block.len() - from.max(to));
                block.copy_within(from..from + len, to);
                framed(raw_len, &block)
            }
            _ => {
                for _ in 0..1 + rng.below(6) {
                    let index = rng.below(block.len());
                    block[index] ^= 1 << rng.below(8);
                }
                framed(raw_len, &block)
            }
        };
        let bytes = bytes.into_boxed_slice();
        let old = expand(&mut reused, &bytes, claimed);
        assert_eq!(old, expand(&mut expander(), &bytes, claimed));
        match old {
            Ok(out) => {
                assert_eq!(
                    (out.len(), out.capacity()),
                    (claimed.into(), claimed.into())
                );
                accepted += 1;
            }
            Err(error) => {
                assert!(matches!(error, BodyZstdRefusal::Corrupt { .. }));
                refused += 1;
            }
        }
        if round.is_multiple_of(16) {
            assert_eq!(&expand(&mut reused, good, raw_len).unwrap(), raw);
        }
    }
    fuzz.finish(&format!("{accepted} accepted, {refused} refused"));
    // Both outcomes must be reached, or the mutations are not doing much.
    assert!(accepted > 100 && refused > 1000, "{accepted} {refused}");
}

/// Bodies that a caller or an origin could choose: runs, copies, noise and
/// text in any order. A compressed one must come back as it was.
#[test]
fn hostile_bodies_survive_the_round_trip() {
    let (mut fuzz, mut rng) = Fuzz::start("round trip", 2_000);
    let (mut compressor, mut expander) = (compressor(), expander());
    let (mut hits, mut misses) = (0u64, 0u64);
    while fuzz.next().is_some() {
        let len = MIN_ZSTD_RAW_LEN + rng.below(MAX_ZSTD_RAW_LEN - MIN_ZSTD_RAW_LEN + 1);
        let mut raw = Vec::with_capacity(len);
        while raw.len() < len {
            let left = len - raw.len();
            // Mostly short parts, sometimes the whole rest.
            let most = 1 << (1 + rng.below(14));
            let part = 1 + rng.below(left.min(most));
            match rng.below(5) {
                0 => raw.extend(rng.bytes(part)),
                1 => raw.resize(raw.len() + part, rng.next() as u8),
                2 => raw.extend(json(rng.below(1000), part)),
                3 => raw.extend((0..part).map(|_| b'a' + rng.below(4) as u8)),
                _ => {
                    // A copy from an earlier place, which may overlap itself.
                    let distance = 1 + rng.below(raw.len().max(1));
                    for _ in 0..part {
                        let byte = raw.len().checked_sub(distance).map_or(0, |at| raw[at]);
                        raw.push(byte);
                    }
                }
            }
        }
        let raw = raw.into_boxed_slice();
        let mut out = Vec::new();
        match compress(&mut compressor, &raw, &mut out) {
            Ok(()) => {
                let sent = out.split_off(RECORD_HEADER_LEN).into_boxed_slice();
                let back = expand(&mut expander, &sent, raw.len() as u16).unwrap();
                assert_eq!(back[..], raw[..]);
                hits += 1;
            }
            Err(Miss::LittleSaving | Miss::OverRatio) => misses += 1,
            Err(other) => panic!("{other:?}"),
        }
    }
    fuzz.finish(&format!("{hits} compressed, {misses} sent plain"));
    assert!(hits > 100 && misses > 10, "{hits} {misses}");
}

#[test]
fn a_split_payload_is_joined_in_one_exact_allocation() {
    let raw = json(0, MAX_ZSTD_RAW_LEN);
    let bytes = payload(&raw);
    let mut collector = Collector::default();
    for split in [1, 9, 10, 11, bytes.len() / 2, bytes.len() - 1] {
        let fragment = |data, record_done| ZstdFragment {
            data,
            raw_len: raw.len() as u16,
            payload_len: bytes.len() as u32,
            record_done,
        };
        assert!(collector.push(fragment(&bytes[..split], false)).is_none());
        assert_eq!(collector.partial.capacity(), bytes.len());
        let chunk = collector.push(fragment(&bytes[split..], true));
        let chunk = chunk.unwrap().unwrap();
        assert_eq!(chunk, raw);
        assert_eq!(chunk.try_into_mut().unwrap().capacity(), raw.len());
        assert_eq!(collector.partial.capacity(), 0, "nothing is kept");

        assert!(collector.push(fragment(&bytes[..split], false)).is_none());
        collector.clear();
        assert_eq!(collector.partial.capacity(), 0);
    }
}

#[tokio::test]
async fn expanding_yields_once_per_64_kib() {
    let raw = json(0, MAX_ZSTD_RAW_LEN);
    let bytes = payload(&raw);
    let mut collector = Collector::default();
    let mut yields = Vec::new();
    for index in 0..12 {
        let chunk = collector.push(ZstdFragment {
            data: &bytes,
            raw_len: raw.len() as u16,
            payload_len: bytes.len() as u32,
            record_done: true,
        });
        assert_eq!(chunk.unwrap().unwrap(), raw);
        // The second call stands for a plain chunk: nothing was expanded.
        for expanded in [true, false] {
            let mut pace = std::pin::pin!(collector.pace());
            let pending = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(pace.as_mut().poll(cx).is_pending())
            })
            .await;
            if pending {
                assert!(expanded);
                yields.push(index);
                pace.await;
            }
        }
    }
    assert_eq!(yields, [3, 7, 11]);
}

// ----- context failures ------------------------------------------------------

thread_local! {
    static FAILURES: Cell<u32> = const { Cell::new(0) };
}

#[test]
fn a_failed_context_creation_is_retried() {
    fn flaky() -> Option<DCtx<'static>> {
        if FAILURES.get() > 0 {
            FAILURES.set(FAILURES.get() - 1);
            return None;
        }
        new_expander()
    }
    FAILURES.set(2);
    let raw = json(0, 1000);
    let bytes = payload(&raw);
    let mut slot = Slot::new(flaky);
    assert_eq!(expand(&mut slot, &bytes, 1000), Err(BodyZstdRefusal::Local));
    assert_eq!(expand(&mut slot, &bytes, 1000), Err(BodyZstdRefusal::Local));
    assert_eq!(expand(&mut slot, &bytes, 1000).unwrap(), raw);
}

/// Makes this thread's contexts impossible to create, until dropped.
struct NoContexts;

impl NoContexts {
    fn compressor() -> Self {
        COMPRESSOR.set(Slot::new(|| None));
        Self
    }

    fn expander() -> Self {
        EXPANDER.set(Slot::new(|| None));
        Self
    }
}

impl Drop for NoContexts {
    fn drop(&mut self) {
        COMPRESSOR.set(compressor());
        EXPANDER.set(expander());
    }
}

/// Send `upload` with its extensions, answer with `download`, all on this
/// test's thread.
async fn round_trip(
    upload: Request<Vec<u8>>,
    download: Vec<u8>,
) -> (
    Response<ChannelBody>,
    crate::ExchangeHandle,
    tokio::task::JoinHandle<crate::ExchangeReport>,
) {
    let mut request = RequestPolicy::new(1 << 20).unwrap();
    request.allow_route(Method::Post, "/echo").unwrap();
    request.allow_http_version(HttpVersion::Http11);
    let mut response = ResponsePolicy::new(1 << 20).unwrap();
    let allowed = response
        .headers
        .allow("content-type", Occurrence::Singleton);
    allowed.unwrap();
    let profile = Arc::new(Profile { request, response });
    let config = BridgeConfig::default().with_body_zstd(true);
    let (to_device, device_rx, _) = channel(1 << 18);
    let (to_owner, owner_rx, _) = channel(1 << 18);
    let sent = upload.body().len();
    let device = tokio::spawn(crate::serve(
        profile.clone(),
        config,
        device_rx,
        to_owner,
        move |request: Request<ChannelBody>| async move {
            let body = request.into_body().collect().await.map_err(|_| ())?;
            assert_eq!(body.to_bytes().len(), sent);
            Ok::<_, ()>(Response::new(ChannelBody::full(download.into())))
        },
    ));
    let mut request = upload.map(|upload| ChannelBody::full(upload.into()));
    *request.method_mut() = http::Method::POST;
    *request.uri_mut() = http::Uri::from_static("/echo");
    let (response, handle) = crate::forward(request, profile, config, to_device, owner_rx).await;
    (response, handle, device)
}

#[tokio::test]
async fn without_a_compressor_both_directions_go_plain() {
    let _none = NoContexts::compressor();
    // The expander is missing too, so any compressed record would fail.
    let _no_expander = NoContexts::expander();
    let before = body_zstd_totals().misses_compressor_failed;
    let download = json(7, 40_000);
    let (response, handle, device) =
        round_trip(Request::new(json(0, 40_000)), download.clone()).await;
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, download);
    assert_eq!(handle.report().await.error, None);
    assert_eq!(device.await.unwrap().error, None);
    // One for each direction: small bodies are not tried again.
    assert!(body_zstd_totals().misses_compressor_failed >= before + 2);
}

#[tokio::test]
async fn without_an_expander_the_exit_fails_the_request() {
    let _none = NoContexts::expander();
    let before = body_zstd_totals().local_failures;
    let (response, handle, device) = round_trip(Request::new(json(0, 40_000)), Vec::new()).await;
    let code = HttpErrorCode::StreamInterrupted;
    let device = device.await.unwrap();
    assert_eq!(
        (device.request, device.error),
        (Outcome::Aborted, Some(code))
    );
    assert_eq!(response.status(), http::StatusCode::BAD_GATEWAY);
    let gateway = response.extensions().get::<GatewayError>().unwrap();
    assert_eq!(gateway.code, code);
    assert_eq!(gateway.execution, device.execution);
    assert_eq!(device.body_zstd, Some(BodyZstdRefusal::Local));
    let relay = handle.report().await;
    assert_eq!((relay.error, relay.body_zstd), (Some(code), None));
    assert!(body_zstd_totals().local_failures > before);
}

#[tokio::test]
async fn without_an_expander_the_relay_fails_the_response_body() {
    let _none = NoContexts::expander();
    // Random bytes go plain, so only the response needs a context.
    let upload = Rng(6).bytes(40_000);
    let (response, handle, device) = round_trip(Request::new(upload), json(0, 40_000)).await;
    let code = HttpErrorCode::StreamInterrupted;
    assert_eq!(response.status(), http::StatusCode::OK);
    let error = response.into_body().collect().await.unwrap_err();
    assert_eq!(error.code(), code);
    let report = handle.report().await;
    assert_eq!(
        (report.response, report.error),
        (Outcome::Aborted, Some(code))
    );
    assert_eq!(report.execution, Execution::Dispatched);
    assert_eq!(report.body_zstd, Some(BodyZstdRefusal::Local));
    device.await.unwrap();
}

#[test]
fn the_wire_ratio_limit_is_reached_and_not_passed() {
    // Random bytes then zeros: the length of the random part sets the ratio.
    let mut rng = Rng(8);
    let noise = rng.bytes(2000);
    let mut slot = compressor();
    let mut best = usize::MAX;
    for random in 0..noise.len() {
        let mut raw = vec![0; MAX_ZSTD_RAW_LEN];
        raw[..random].copy_from_slice(&noise[..random]);
        let mut out = Vec::new();
        if compress(&mut slot, &raw, &mut out).is_ok() {
            best = best.min(out.len() - RECORD_HEADER_LEN);
        }
    }
    let limit = MAX_ZSTD_RAW_LEN / MAX_ZSTD_RATIO;
    assert!((limit..limit + 16).contains(&best), "{best}");
}

const FRAME_LEVEL_1: &str = "\
    28b52ffd600001b50400f2c8191980b569035917d1d71fe3a76544d75ed9bdb9e50b256340522776f74c2fda \
    299d5f7b5a34ded1d56eab4d776a62397dc2f46256aa5ddd95348beaa9bb668a688655a73593cb9867ff6159 \
    3030342805e398629280920c314839004c31e53020435031046304021400daeb0aa02160171408d805050276 \
    a72a0edc2b9576805d502060171408d805050276a72a10b07b35a827";
const FRAME_LEVEL_19: &str = "\
    28b52ffd60b80a8d0e0066aa5619a0b7301cd08ad173b69de9ff35442629654a09e8ddd5b55a015d004a004a \
    00456e4c5cfcd32825f53addb9af888962359587cc2c47cd4624fc7afb161e9d86a3393aab21d22b143f4e0c \
    9a5ed57ea61dd2515d8c1b92da321c8004430438188090b070e060612818140e0a18180c868304020a434118 \
    0c02100604019e6a0d91842aba6fff191412954b71e4e2775a93e06635247549e326abae6fd111b2e85a1af4 \
    3e43b1b22cd86075ea6bd16e502a272a978446e26486b3772614fd66933939659c16ca3015964762bd89f1cb \
    c82c476ae3662ede0f89b769657c45c3425244b52bb6ad7ef0e2a16f52c9ff84836253f35b31a25c8621236e \
    cd0daa594f92116a4b9a2aae9f3164336519a5466b01e3154dc41e24524a636ad2cfaad5893eb7d3d3a2af53 \
    11453ca90d871ee388a165d8d848ccbcf9bc31db888d503a54b2e482422adcf6e3ca2ecf2f7fbfa21da48f62 \
    cafea64296e50e7ca811c095800889717cef70afa4cd221004100472c482ffeb17e684e35b13479002501b21 \
    9bbb17a874227229248aeff118e45fa004be205b7694e17aab658c2c7b2f9260ec0c8f39a5d045b004112a55 \
    fe293c0aa90e4b90e59345203e4d63b51c5c299445eaa7c58d60564da2b6093f00a40a";
