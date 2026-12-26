//! Many damaged streams at once, beside healthy ones: each may only end its
//! own call. A healthy call arrives whole, and a damaged one never looks
//! complete.
//!
//! `TUNNEL_BODY_ZSTD_FUZZ_SECONDS` repeats it for a time, with other numbers
//! from `TUNNEL_BODY_ZSTD_FUZZ_SEED`. `TUNNEL_BODY_ZSTD_FUZZ_STREAMS` sets how
//! many streams run at once.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use http::{Request, Response};
use tokio::sync::{Barrier, oneshot};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tunnel_http_bridge::{BridgeConfig, ChannelBody, FrameSender, Outcome, forward, serve};
use tunnel_http_forward::{
    END_RECORD, HeaderField, HttpVersion, MAX_ZSTD_RAW_LEN, Method, RECORD_HEADER_LEN,
    RecordHeader, RequestHead, ResponseHead, ZSTD_FRAME_PREFIX_LEN, encode_body,
    encode_request_head, encode_response_head, zstd_frame_prefix,
};
use zstd::zstd_safe::{CCtx, CParameter};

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

/// Text that shrinks, but by less than the ratio limit.
fn text(rng: &mut Rng, len: usize) -> Vec<u8> {
    let words = ["alpha", "beta", "gamma", "delta", "true", "false"];
    let mut out = Vec::with_capacity(len + 40);
    while out.len() < len {
        let word = words[rng.below(words.len())];
        out.extend(format!("{{\"{word}\":{}}}\n", rng.below(100_000)).as_bytes());
    }
    out.truncate(len);
    out
}

/// One whole frame, made without the bridge's encoder.
fn frame(raw: &[u8]) -> Vec<u8> {
    let mut context = CCtx::try_create().unwrap();
    let level = CParameter::CompressionLevel(3);
    context.set_parameter(level).unwrap();
    let mut out = Vec::with_capacity(raw.len() + 100);
    context.compress2(&mut out, raw).unwrap();
    out
}

/// A record whose header and frame prefix agree with each other.
fn record(raw_len: usize, block: &[u8]) -> Vec<u8> {
    let payload_len = ZSTD_FRAME_PREFIX_LEN + block.len();
    let header = RecordHeader::new_body_zstd(raw_len, payload_len).unwrap();
    let prefix = zstd_frame_prefix(header.raw_len(), header.payload_len());
    [&header.encode()[..], &prefix, block].concat()
}

/// A valid block of about 600 bytes that unpacks to 128 KiB.
fn bomb(rng: &mut Rng) -> Vec<u8> {
    let mut raw = rng.bytes(560);
    raw.resize(128 * 1024, 0);
    let frame = frame(&raw);
    // Magic, descriptor, a content size of four bytes, one block header.
    assert_eq!(frame[4], 0xa0);
    assert_eq!(frame[9] & 7, 5, "one last compressed block");
    frame[12..].to_vec()
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Attack {
    None,
    /// The header names another original size; the frame agrees with it.
    RawSize,
    /// Only the header names another original size.
    HeaderSize,
    /// The header names another payload length.
    PayloadLength,
    /// The sizes break the ratio limit.
    Ratio,
    Bomb,
    /// The stream stops anywhere, with a clean end of the connection.
    Cut,
    NoEnd,
    AfterEnd,
    Garbage,
    /// The receiver did not agree to compressed records.
    NotAgreed,
    /// One bit anywhere. A changed letter in the text cannot be noticed.
    Flip,
}

const ATTACKS: [Attack; 14] = [
    Attack::None,
    Attack::None,
    Attack::None,
    Attack::RawSize,
    Attack::HeaderSize,
    Attack::PayloadLength,
    Attack::Ratio,
    Attack::Bomb,
    Attack::Cut,
    Attack::NoEnd,
    Attack::AfterEnd,
    Attack::Garbage,
    Attack::NotAgreed,
    Attack::Flip,
];

struct Case {
    attack: Attack,
    /// The records after the head, as they go on the wire.
    wire: Vec<u8>,
    body: Vec<u8>,
}

fn case(rng: &mut Rng, attack: Attack) -> Case {
    let pieces = 1 + rng.below(6);
    let target = rng.below(pieces);
    let (mut wire, mut body) = (Vec::new(), Vec::new());
    for index in 0..pieces {
        let len = 600 + rng.below(MAX_ZSTD_RAW_LEN - 600 + 1);
        let mut raw = text(rng, len);
        let block = frame(&raw).split_off(ZSTD_FRAME_PREFIX_LEN);
        let block = &block[..];
        let mut bytes = record(len, block);
        if index == target {
            match attack {
                Attack::RawSize => {
                    let lie = [len - 1, len.min(MAX_ZSTD_RAW_LEN - 1) + 1, len - len / 9];
                    let mut lie = lie[rng.below(3)];
                    if lie == len {
                        lie -= 1;
                    }
                    bytes = record(lie, block);
                }
                Attack::HeaderSize => {
                    let lie = (len - 1 - rng.below(40)) as u16;
                    bytes[2..4].copy_from_slice(&lie.to_be_bytes());
                }
                Attack::PayloadLength => {
                    let real = (bytes.len() - RECORD_HEADER_LEN) as u32;
                    let lies = [real - 1, real + 1, real + 7, real / 2, u32::MAX, 0];
                    bytes[4..8].copy_from_slice(&lies[rng.below(6)].to_be_bytes());
                }
                Attack::Ratio => {
                    // Nothing else is wrong with it: 16 KiB of zeros.
                    raw = vec![0; MAX_ZSTD_RAW_LEN];
                    let block = &frame(&raw)[ZSTD_FRAME_PREFIX_LEN..];
                    let payload_len = (ZSTD_FRAME_PREFIX_LEN + block.len()) as u32;
                    let raw_len = MAX_ZSTD_RAW_LEN as u16;
                    bytes.truncate(2);
                    bytes.extend(raw_len.to_be_bytes());
                    bytes.extend(payload_len.to_be_bytes());
                    bytes.extend(zstd_frame_prefix(raw_len, payload_len));
                    bytes.extend(block);
                }
                Attack::Bomb => bytes = record(MAX_ZSTD_RAW_LEN, &bomb(rng)),
                Attack::Garbage => {
                    let noise = 600 + rng.below(3000);
                    bytes = record(len.max(noise + 100), &rng.bytes(noise));
                }
                _ => {}
            }
        }
        wire.extend(bytes);
        body.extend(raw);
        if rng.below(3) == 0 {
            let len = 1 + rng.below(900);
            let plain = rng.bytes(len);
            encode_body(&plain, &mut wire);
            body.extend(plain);
        }
    }
    match attack {
        Attack::Cut => wire.truncate(rng.below(wire.len())),
        Attack::NoEnd => {}
        Attack::AfterEnd => {
            wire.extend(END_RECORD);
            let more = text(rng, 700);
            wire.extend(record(700, &frame(&more)[ZSTD_FRAME_PREFIX_LEN..]));
        }
        _ => wire.extend(END_RECORD),
    }
    if attack == Attack::Flip {
        let index = rng.below(wire.len());
        wire[index] ^= 1 << rng.below(8);
    }
    Case { attack, wire, body }
}

/// Send `bytes` in parts of any size, then close. The receiver may leave. The
/// second half waits until every stream has sent its first, so that all are
/// open at once.
async fn deliver(to: FrameSender, bytes: Vec<u8>, mut rng: Rng, all: Arc<Barrier>) {
    let mut left = Bytes::from(bytes);
    let half = left.len() / 2;
    let mut waited = false;
    let mut gone = false;
    while !left.is_empty() && !gone {
        if !waited && left.len() <= half {
            all.wait().await;
            waited = true;
        }
        let most = [3, 200, 20_000][rng.below(3)];
        let part = left.split_to(left.len().min(1 + rng.below(most)));
        gone = to.send_data(part).await.is_err();
    }
    if !waited {
        all.wait().await;
    }
    let _ = to.finish();
}

/// What a reader gets: the bytes, and whether the body ended cleanly.
async fn read(mut body: ChannelBody) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    loop {
        match next_chunk(&mut body).await {
            Some(Ok(chunk)) => {
                assert!(chunk.len() <= 1 << 16, "a chunk of {}", chunk.len());
                out.extend_from_slice(&chunk);
            }
            Some(Err(_)) => return (out, false),
            None => return (out, true),
        }
    }
}

fn check(case: &Case, got: &[u8], clean: bool, direction: &str) {
    let name = format!("{direction} {:?}", case.attack);
    assert!(got.len() <= case.body.len(), "{name}: too much");
    if case.attack == Attack::Flip {
        assert!(!clean || got.len() == case.body.len(), "{name}: too little");
        return;
    }
    assert!(case.body.starts_with(got), "{name}: other bytes");
    if clean {
        assert_eq!(case.attack, Attack::None, "{name} looked complete");
        assert_eq!(got.len(), case.body.len(), "{name}: too little");
    } else {
        assert_ne!(case.attack, Attack::None, "{name}: a healthy call failed");
    }
}

fn config(attack: Attack) -> BridgeConfig {
    BridgeConfig::default().with_body_zstd(attack != Attack::NotAgreed)
}

/// A hostile exit answers a call.
async fn download(case: Case, rng: Rng, all: Arc<Barrier>) {
    let head = ResponseHead {
        status: 200,
        headers: vec![HeaderField::new("content-type", "application/json")],
        body_length: None,
    };
    let mut bytes = Vec::new();
    encode_response_head(&head, &profile().response, Method::Get, &mut bytes).unwrap();
    bytes.extend_from_slice(&case.wire);
    let link = link(256 * 1024);
    let sending = tokio::spawn(deliver(link.to_owner, bytes, rng, all));
    let call = forward(
        request("GET", "/status", &[], empty_body()),
        profile(),
        config(case.attack),
        link.to_device,
        link.owner_rx,
    );
    let (response, handle) = within(call).await;
    // A refused body can end the call before its head is passed on.
    if response.status() == http::StatusCode::OK {
        let (got, clean) = within(read(response.into_body())).await;
        check(&case, &got, clean, "download");
    } else {
        assert_ne!(case.attack, Attack::None);
    }
    drop(link.device_rx);
    within(handle.report()).await;
    within(sending).await.unwrap();
}

/// A hostile relay sends a request.
async fn upload(case: Case, rng: Rng, all: Arc<Barrier>) {
    let head = RequestHead {
        method: Method::Post,
        path: "/upload".into(),
        query: String::new(),
        http_version: HttpVersion::Http11,
        headers: vec![],
        body_length: None,
    };
    let mut bytes = Vec::new();
    encode_request_head(&head, &profile().request, &mut bytes).unwrap();
    bytes.extend_from_slice(&case.wire);
    let mut link = link(256 * 1024);
    let sending = tokio::spawn(deliver(link.to_device, bytes, rng, all));
    let (seen_tx, seen_rx) = oneshot::channel();
    let device = tokio::spawn(serve(
        profile(),
        config(case.attack),
        link.device_rx,
        link.to_owner,
        move |request: Request<ChannelBody>| async move {
            let _ = seen_tx.send(read(request.into_body()).await);
            Ok::<_, TestError>(Response::new(empty_body()))
        },
    ));
    let draining = tokio::spawn(async move { while link.owner_rx.recv().await.is_some() {} });
    // A handler that was dropped saw no end at all.
    if let Ok((got, clean)) = within(seen_rx).await {
        check(&case, &got, clean, "upload");
    } else {
        assert_ne!(case.attack, Attack::None, "a healthy call was dropped");
    }
    let report = within(device).await.unwrap();
    if !matches!(case.attack, Attack::None | Attack::Flip | Attack::AfterEnd) {
        assert_ne!(report.request, Outcome::Complete, "{:?}", case.attack);
    }
    within(sending).await.unwrap();
    within(draining).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_hostile_streams_only_ends_its_own_calls() {
    let read = |name| {
        std::env::var(name)
            .ok()
            .map(|text| text.parse::<u64>().expect("a whole number"))
    };
    let seconds = read("TUNNEL_BODY_ZSTD_FUZZ_SECONDS").unwrap_or(0);
    let mut rng = Rng(read("TUNNEL_BODY_ZSTD_FUZZ_SEED").unwrap_or(0x0062_7572_7374));
    let at_once = read("TUNNEL_BODY_ZSTD_FUZZ_STREAMS").unwrap_or(280) as usize;
    let started = Instant::now();
    let mut counts = BTreeMap::new();
    let mut waves = 0;
    while waves == 0 || started.elapsed() < Duration::from_secs(seconds) {
        // Made first: a sender that pauses for ten seconds is ended.
        let cases: Vec<_> = (0..at_once)
            .map(|index| case(&mut rng, ATTACKS[index % ATTACKS.len()]))
            .collect();
        let all = Arc::new(Barrier::new(at_once));
        let mut running = JoinSet::new();
        for case in cases {
            *counts.entry(case.attack).or_insert(0u64) += 1;
            let other = Rng(rng.next() | 1);
            if rng.below(2) == 0 {
                running.spawn(download(case, other, all.clone()));
            } else {
                running.spawn(upload(case, other, all.clone()));
            }
        }
        while let Some(done) = running.join_next().await {
            done.expect("no stream breaks another");
        }
        waves += 1;
    }
    eprintln!(
        "{waves} waves of {at_once} in {} s: {counts:?}",
        started.elapsed().as_secs()
    );
}
