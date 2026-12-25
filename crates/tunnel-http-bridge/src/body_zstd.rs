//! BODY_ZSTD: compressing outgoing body bytes and expanding incoming ones.
//!
//! Each record is one independent frame of at most 16 KiB of original
//! bytes, so no state is carried between records, bodies or streams.
//! Compression is only an optimization: whenever it fails or does not pay,
//! the bytes go out as plain BODY.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http::{HeaderMap, header};
use tunnel_http_forward::{
    CodecError, HttpErrorCode, MAX_ZSTD_RAW_LEN, MIN_ZSTD_RAW_LEN, RECORD_HEADER_LEN, RecordHeader,
    RecordKind, ZSTD_FRAME_PREFIX_LEN, ZstdFragment, encode_record, zstd_frame_prefix,
};
use zstd::zstd_safe::{CCtx, CParameter, DCtx, ResetDirective};

use crate::exchange::Exchange;
use crate::pump::PumpError;

const ZSTD_LEVEL: i32 = 1;
/// A piece must shrink by at least one part in this many.
const MIN_SAVING_DIVISOR: usize = 16;
/// A body declared this small is not tried again after one miss.
const SMALL_BODY_BYTES: u64 = 65_536;
/// Source chunks sent plain after the first miss. Doubles up to the maximum.
const MISS_SKIP_FIRST: u8 = 4;
const MISS_SKIP_MAX: u8 = 64;
/// Original bytes worked on before other tasks get a turn.
const COMPRESS_YIELD_BYTES: usize = 32_768;
const EXPAND_YIELD_BYTES: usize = 65_536;

// ----- totals ----------------------------------------------------------------

/// Process-wide BODY_ZSTD counts. In a relay, compressing is the request
/// direction and expanding is the response direction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BodyZstdTotals {
    /// Original bytes of the records this process compressed.
    pub compress_raw_bytes: u64,
    /// Those records on the wire, headers included.
    pub compress_wire_bytes: u64,
    pub compress_records: u64,
    /// Original bytes of the records this process expanded.
    pub expand_raw_bytes: u64,
    /// Those records on the wire, headers included.
    pub expand_wire_bytes: u64,
    pub expand_records: u64,
    /// Pieces that were tried and sent plain.
    pub misses: u64,
    /// Received records whose payload was not the promised frame.
    pub corrupt_failures: u64,
    /// Received records this process had no decompressor for.
    pub local_failures: u64,
}

struct Direction {
    raw_bytes: AtomicU64,
    wire_bytes: AtomicU64,
    records: AtomicU64,
}

impl Direction {
    const fn new() -> Self {
        Self {
            raw_bytes: AtomicU64::new(0),
            wire_bytes: AtomicU64::new(0),
            records: AtomicU64::new(0),
        }
    }

    fn add(&self, raw: usize, wire: usize) {
        self.raw_bytes.fetch_add(raw as u64, Ordering::Relaxed);
        self.wire_bytes.fetch_add(wire as u64, Ordering::Relaxed);
        self.records.fetch_add(1, Ordering::Relaxed);
    }
}

static COMPRESSED: Direction = Direction::new();
static EXPANDED: Direction = Direction::new();
static MISSES: AtomicU64 = AtomicU64::new(0);
static CORRUPT: AtomicU64 = AtomicU64::new(0);
static LOCAL: AtomicU64 = AtomicU64::new(0);

/// The counts so far. Each is read separately, so they can be a record apart.
#[must_use]
pub fn body_zstd_totals() -> BodyZstdTotals {
    let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
    BodyZstdTotals {
        compress_raw_bytes: read(&COMPRESSED.raw_bytes),
        compress_wire_bytes: read(&COMPRESSED.wire_bytes),
        compress_records: read(&COMPRESSED.records),
        expand_raw_bytes: read(&EXPANDED.raw_bytes),
        expand_wire_bytes: read(&EXPANDED.wire_bytes),
        expand_records: read(&EXPANDED.records),
        misses: read(&MISSES),
        corrupt_failures: read(&CORRUPT),
        local_failures: read(&LOCAL),
    }
}

// ----- contexts --------------------------------------------------------------

/// A context created on first use. A failed creation is retried next time.
struct Slot<T> {
    context: Option<T>,
    create: fn() -> Option<T>,
}

impl<T> Slot<T> {
    const fn new(create: fn() -> Option<T>) -> Self {
        Self {
            context: None,
            create,
        }
    }

    fn get(&mut self) -> Option<&mut T> {
        if self.context.is_none() {
            self.context = (self.create)();
        }
        self.context.as_mut()
    }
}

struct Compressor {
    context: CCtx<'static>,
    scratch: Box<[u8; MAX_ZSTD_RAW_LEN]>,
}

fn new_compressor() -> Option<Compressor> {
    let mut context = CCtx::try_create()?;
    context
        .set_parameter(CParameter::CompressionLevel(ZSTD_LEVEL))
        .ok()?;
    Some(Compressor {
        context,
        scratch: Box::new([0; MAX_ZSTD_RAW_LEN]),
    })
}

fn new_expander() -> Option<DCtx<'static>> {
    DCtx::try_create()
}

// Borrowed only inside the two synchronous functions below, never across an
// await.
thread_local! {
    static COMPRESSOR: RefCell<Slot<Compressor>> =
        const { RefCell::new(Slot::new(new_compressor)) };
    static EXPANDER: RefCell<Slot<DCtx<'static>>> =
        const { RefCell::new(Slot::new(new_expander)) };
}

/// Append `raw` to `out` as one BODY_ZSTD record. False is a miss, and
/// leaves `out` as it was.
fn compress(slot: &mut Slot<Compressor>, raw: &[u8], out: &mut Vec<u8>) -> bool {
    let Some(compressor) = slot.get() else {
        return false;
    };
    // The caller passes at most MAX_ZSTD_RAW_LEN bytes.
    let room = &mut compressor.scratch[..raw.len() - raw.len() / MIN_SAVING_DIVISOR];
    let Ok(len) = compressor.context.compress2(room, raw) else {
        // A failed call leaves its frame open.
        if compressor
            .context
            .reset(ResetDirective::SessionOnly)
            .is_err()
        {
            slot.context = None;
        }
        return false;
    };
    let payload = &room[..len];
    // This also refuses a ratio above the wire limit.
    let Ok(header) = RecordHeader::new_body_zstd(raw.len(), len) else {
        return false;
    };
    // The receiver accepts one frame shape. A library change cannot make us
    // send another.
    if !payload.starts_with(&zstd_frame_prefix(header.raw_len(), header.payload_len())) {
        return false;
    }
    out.reserve_exact(RECORD_HEADER_LEN + len);
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(payload);
    true
}

/// Why a received record could not be expanded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExpandError {
    /// The payload is not the frame its header promised.
    Corrupt,
    /// No decompressor could be created here.
    Local,
}

impl ExpandError {
    pub(crate) const fn code(self) -> HttpErrorCode {
        match self {
            Self::Corrupt => CodecError::InvalidZstdFrame.code(),
            Self::Local => HttpErrorCode::StreamInterrupted,
        }
    }
}

/// Expand one complete payload to exactly `raw_len` bytes. The prefix check
/// runs first, so the decompressor only ever sees one frame with one block
/// and the declared size.
fn expand(
    slot: &mut Slot<DCtx<'static>>,
    payload: &[u8],
    raw_len: u16,
) -> Result<Vec<u8>, ExpandError> {
    let payload_len = u32::try_from(payload.len()).map_err(|_| ExpandError::Corrupt)?;
    if payload.len() < ZSTD_FRAME_PREFIX_LEN
        || !payload.starts_with(&zstd_frame_prefix(raw_len, payload_len))
    {
        return Err(ExpandError::Corrupt);
    }
    let context = slot.get().ok_or(ExpandError::Local)?;
    let mut raw = Vec::with_capacity(usize::from(raw_len));
    match context.decompress(&mut raw, payload) {
        Ok(len) if len == usize::from(raw_len) && raw.len() == len => Ok(raw),
        _ => Err(ExpandError::Corrupt),
    }
}

// ----- sending ---------------------------------------------------------------

/// Whether the next source chunk of a body is worth compressing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Attempt {
    /// Try it. A miss then skips `penalty` chunks.
    Try { penalty: u8 },
    /// Send this many more chunks plain, then try again.
    Skip { left: u8, penalty: u8 },
    /// Send the rest of the body plain.
    GivenUp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AttemptEvent {
    /// A chunk was sent plain without trying it.
    Skipped,
    /// The first piece of a chunk was compressed.
    Hit,
    /// The first piece of a chunk did not pay.
    Miss { small_body: bool },
}

impl Attempt {
    const START: Self = Self::Try {
        penalty: MISS_SKIP_FIRST,
    };

    /// The only place the attempt state changes. Other pairs change nothing.
    fn on_event(self, event: AttemptEvent) -> Self {
        match (self, event) {
            (Self::Try { .. }, AttemptEvent::Hit) => Self::START,
            (Self::Try { .. }, AttemptEvent::Miss { small_body: true }) => Self::GivenUp,
            (Self::Try { penalty }, AttemptEvent::Miss { small_body: false }) => Self::Skip {
                left: penalty,
                penalty: penalty.saturating_mul(2).min(MISS_SKIP_MAX),
            },
            (Self::Skip { left, penalty }, AttemptEvent::Skipped) if left > 1 => Self::Skip {
                left: left - 1,
                penalty,
            },
            (Self::Skip { penalty, .. }, AttemptEvent::Skipped) => Self::Try { penalty },
            (state, _) => state,
        }
    }
}

/// Compresses the chunks of one outgoing body.
#[derive(Debug)]
pub(crate) struct Encoder {
    attempt: Attempt,
    small_body: bool,
    /// Original bytes compressed since the last yield.
    since_yield: usize,
}

impl Encoder {
    /// Decide once, from the head, whether to try this body at all.
    pub(crate) fn for_body(
        enabled: bool,
        headers: &HeaderMap,
        declared: Option<u64>,
    ) -> Option<Self> {
        if !enabled
            || declared.is_some_and(|length| length < MIN_ZSTD_RAW_LEN as u64)
            || already_compressed(headers)
        {
            return None;
        }
        Some(Self {
            attempt: Attempt::START,
            small_body: declared.is_some_and(|length| length <= SMALL_BODY_BYTES),
            since_yield: 0,
        })
    }

    /// Encode one source chunk of at most one BODY payload as records in a
    /// single buffer. `None` means "send this chunk as plain BODY". The
    /// buffer is never longer than that plain record.
    pub(crate) async fn encode(
        &mut self,
        exchange: &Exchange,
        chunk: &[u8],
    ) -> Result<Option<Bytes>, PumpError> {
        if !matches!(self.attempt, Attempt::Try { .. }) {
            self.attempt = self.attempt.on_event(AttemptEvent::Skipped);
            return Ok(None);
        }
        if chunk.len() < MIN_ZSTD_RAW_LEN {
            return Ok(None);
        }
        let mut records = Vec::new();
        for (index, piece) in chunk.chunks(MAX_ZSTD_RAW_LEN).enumerate() {
            if self.since_yield >= COMPRESS_YIELD_BYTES {
                self.since_yield = 0;
                tokio::task::yield_now().await;
            }
            if exchange.is_stopped() {
                return Err(PumpError::Stopped);
            }
            if piece.len() >= MIN_ZSTD_RAW_LEN {
                self.since_yield += piece.len();
                let before = records.len();
                let hit = COMPRESSOR
                    .with_borrow_mut(|compressor| compress(compressor, piece, &mut records));
                if hit {
                    COMPRESSED.add(piece.len(), records.len() - before);
                } else {
                    MISSES.fetch_add(1, Ordering::Relaxed);
                }
                if index == 0 {
                    self.attempt = self.attempt.on_event(if hit {
                        AttemptEvent::Hit
                    } else {
                        AttemptEvent::Miss {
                            small_body: self.small_body,
                        }
                    });
                    if !hit {
                        return Ok(None);
                    }
                }
                if hit {
                    continue;
                }
            }
            records.reserve_exact(RECORD_HEADER_LEN + piece.len());
            encode_record(RecordKind::Body, piece, &mut records)
                .map_err(|_| PumpError::Source(HttpErrorCode::BadRecord))?;
        }
        Ok(Some(Bytes::from(records)))
    }
}

/// Whether the head names a format that zstd would not shrink.
fn already_compressed(headers: &HeaderMap) -> bool {
    // The bridge refuses such heads already. This is a safeguard.
    let encoded = headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"));
    encoded
        || headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(compressed_media_type)
}

fn compressed_media_type(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let Some((kind, subtype)) = essence.split_once('/') else {
        return false;
    };
    match kind {
        "image" => subtype != "svg+xml",
        "video" | "audio" => true,
        "font" => matches!(subtype, "woff" | "woff2"),
        "application" => matches!(
            subtype,
            "zip"
                | "gzip"
                | "x-gzip"
                | "zstd"
                | "x-7z-compressed"
                | "x-rar-compressed"
                | "vnd.rar"
                | "x-bzip2"
                | "x-xz"
        ),
        _ => false,
    }
}

// ----- receiving -------------------------------------------------------------

/// Joins the fragments of one incoming record and expands it. Holds at most
/// one partial payload, and no allocation between records.
#[derive(Debug, Default)]
pub(crate) struct Collector {
    partial: Vec<u8>,
    /// A record was expanded since the last `pace`.
    expanded: bool,
    /// Original bytes expanded since the last yield.
    since_yield: usize,
}

impl Collector {
    /// Take one fragment. `Some` once the record is complete.
    pub(crate) fn push(
        &mut self,
        fragment: ZstdFragment<'_>,
    ) -> Option<Result<Bytes, ExpandError>> {
        if !fragment.record_done || !self.partial.is_empty() {
            if self.partial.is_empty() {
                // At most MAX_ZSTD_RAW_LEN - 1: the reader checked the header.
                self.partial.reserve_exact(fragment.payload_len as usize);
            }
            self.partial.extend_from_slice(fragment.data);
        }
        if !fragment.record_done {
            return None;
        }
        let joined = std::mem::take(&mut self.partial);
        let payload = if joined.is_empty() {
            fragment.data
        } else {
            &joined
        };
        let raw = EXPANDER.with_borrow_mut(|expander| expand(expander, payload, fragment.raw_len));
        match &raw {
            Ok(raw) => {
                self.expanded = true;
                self.since_yield += raw.len();
                EXPANDED.add(raw.len(), RECORD_HEADER_LEN + payload.len());
            }
            Err(ExpandError::Corrupt) => {
                CORRUPT.fetch_add(1, Ordering::Relaxed);
            }
            Err(ExpandError::Local) => {
                LOCAL.fetch_add(1, Ordering::Relaxed);
            }
        }
        Some(raw.map(Bytes::from))
    }

    /// Give other tasks a turn after expanding a record. Call this once the
    /// chunk is delivered, so finished bytes never wait for it. Does nothing
    /// after a plain chunk.
    pub(crate) async fn pace(&mut self) {
        if !std::mem::take(&mut self.expanded) {
            return;
        }
        tokio::task::consume_budget().await;
        if self.since_yield >= EXPAND_YIELD_BYTES {
            self.since_yield = 0;
            tokio::task::yield_now().await;
        }
    }

    /// Free a partial payload that will never be completed or read.
    pub(crate) fn clear(&mut self) {
        self.partial = Vec::new();
    }
}

#[cfg(test)]
mod tests;
