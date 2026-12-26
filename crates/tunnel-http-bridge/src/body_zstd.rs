//! BODY_ZSTD: compressing outgoing body bytes and expanding incoming ones.
//!
//! Each record is one independent frame of at most 16 KiB of original
//! bytes, so no state is carried between records, bodies or streams.
//! Compression is only an optimization: whenever it fails or does not pay,
//! the bytes go out as plain BODY.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http::{HeaderMap, header};
use tokio::sync::SetOnce;
use tunnel_http_forward::{
    CodecError, HttpErrorCode, MAX_ZSTD_RAW_LEN, MIN_ZSTD_RAW_LEN, RECORD_HEADER_LEN, RecordHeader,
    RecordKind, ZSTD_FRAME_PREFIX_LEN, ZstdFragment, encode_record, zstd_frame_prefix,
};
use zstd::zstd_safe::zstd_sys::ZSTD_ErrorCode;
use zstd::zstd_safe::{CCtx, CParameter, DCtx, ErrorCode, ResetDirective};

use crate::exchange::Exchange;
use crate::private::{PrivateHead, private_head};
use crate::pump::PumpError;

/// Level 1 with a search table of 16 KiB instead of 128. It fits the first
/// level of the processor's cache, and leaves the second to the caller. On
/// JSON a piece takes a quarter less time and saves 65% instead of 67%. A
/// receiver does not see the difference.
const ZSTD_LEVEL: i32 = 1;
const ZSTD_HASH_LOG: u32 = 12;
const ZSTD_MIN_MATCH: u32 = 7;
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

/// Request extension: whoever sends this call wants its bodies plain, whatever
/// the service allows. Only code in the relay's own process can attach one.
#[derive(Clone, Copy, Debug)]
pub struct PlainBodies;

/// What a call whose body could be compressed may send while the far end has
/// yet to say whether it takes BODY_ZSTD records: its head, and plain body
/// records. More than this waits. The relays let no more go before that
/// answer either, so a larger allowance would only choose plain records for
/// bytes that then leave after it.
const SENT_BEFORE_ANSWER: usize = 16_384;
/// What a frame may add to its record on the way there, the record's own
/// header included.
const FRAME_OVERHEAD: usize = 32;

/// Request extension: the far end still has to say whether this stream uses
/// BODY_ZSTD records. The head and a small body go out without waiting for
/// that. The caller must tell the answer before it passes on the first
/// response bytes: an untold one counts as no.
/// [`BridgeConfig::with_body_zstd`](crate::BridgeConfig::with_body_zstd) must
/// be on as well.
#[derive(Clone, Debug, Default)]
pub struct BodyZstdAnswer(Arc<SetOnce<bool>>);

impl BodyZstdAnswer {
    /// Only the first answer counts.
    pub fn tell(&self, agreed: bool) {
        let _ = self.0.set(agreed);
    }

    /// `None` until it is told.
    #[must_use]
    pub fn get(&self) -> Option<bool> {
        self.0.get().copied()
    }

    #[must_use]
    pub fn agreed(&self) -> bool {
        self.get() == Some(true)
    }

    /// Wait for the answer, however long it takes.
    async fn wait(&self) -> bool {
        *self.0.wait().await
    }
}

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
    /// As the three above, for records that went to a caller unexpanded.
    pub passed_on_raw_bytes: u64,
    pub passed_on_wire_bytes: u64,
    pub passed_on_records: u64,
    /// Pieces that were tried and sent plain, by [`Miss`].
    pub misses_little_saving: u64,
    pub misses_over_ratio: u64,
    pub misses_compressor_failed: u64,
    pub misses_unexpected_frame: u64,
    /// Bodies and chunks that were not tried, by [`Untried`].
    pub untried_short_bodies: u64,
    pub untried_compressed_types: u64,
    pub untried_short_chunks: u64,
    pub untried_private_bodies: u64,
    /// Received records that ended their call, by [`BodyZstdRefusal`].
    pub corrupt_failures: u64,
    pub local_failures: u64,
    pub header_failures: u64,
    pub not_negotiated_failures: u64,
}

impl BodyZstdTotals {
    /// Every piece that was tried and sent plain.
    #[must_use]
    pub const fn misses(&self) -> u64 {
        self.misses_little_saving
            .saturating_add(self.misses_over_ratio)
            .saturating_add(self.misses_compressor_failed)
            .saturating_add(self.misses_unexpected_frame)
    }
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
static PASSED_ON: Direction = Direction::new();
// One count for each variant, at the variant's own index.
static MISSES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static UNTRIED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static CORRUPT: AtomicU64 = AtomicU64::new(0);
static LOCAL: AtomicU64 = AtomicU64::new(0);
static BAD_HEADERS: AtomicU64 = AtomicU64::new(0);
static NOT_NEGOTIATED: AtomicU64 = AtomicU64::new(0);

/// Why a piece was tried and still sent plain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Miss {
    /// It shrank by less than a sixteenth.
    LittleSaving,
    /// It shrank further than the wire's ratio limit allows.
    OverRatio,
    /// zstd could not be set up or failed, in practice for lack of memory.
    CompressorFailed,
    /// zstd wrote a frame of another shape than the receiver accepts.
    UnexpectedFrame,
}

/// Why a body or a chunk was sent plain without trying it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Untried {
    /// The body declares fewer bytes than the smallest record.
    ShortBody,
    /// The body's headers name a compressed format.
    CompressedType,
    /// The source gave fewer bytes at once than the smallest record.
    ShortChunk,
    /// The body may hold a password, a session or a token.
    Private,
}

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
        passed_on_raw_bytes: read(&PASSED_ON.raw_bytes),
        passed_on_wire_bytes: read(&PASSED_ON.wire_bytes),
        passed_on_records: read(&PASSED_ON.records),
        misses_little_saving: read(&MISSES[Miss::LittleSaving as usize]),
        misses_over_ratio: read(&MISSES[Miss::OverRatio as usize]),
        misses_compressor_failed: read(&MISSES[Miss::CompressorFailed as usize]),
        misses_unexpected_frame: read(&MISSES[Miss::UnexpectedFrame as usize]),
        untried_short_bodies: read(&UNTRIED[Untried::ShortBody as usize]),
        untried_compressed_types: read(&UNTRIED[Untried::CompressedType as usize]),
        untried_short_chunks: read(&UNTRIED[Untried::ShortChunk as usize]),
        untried_private_bodies: read(&UNTRIED[Untried::Private as usize]),
        corrupt_failures: read(&CORRUPT),
        local_failures: read(&LOCAL),
        header_failures: read(&BAD_HEADERS),
        not_negotiated_failures: read(&NOT_NEGOTIATED),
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
    for parameter in [
        CParameter::CompressionLevel(ZSTD_LEVEL),
        CParameter::HashLog(ZSTD_HASH_LOG),
        CParameter::MinMatch(ZSTD_MIN_MATCH),
    ] {
        context.set_parameter(parameter).ok()?;
    }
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

/// zstd reports "no room" for a piece that saves too little. Everything else
/// is a fault of this process.
fn failed_call(code: ErrorCode) -> Miss {
    let no_room = (ZSTD_ErrorCode::ZSTD_error_dstSize_tooSmall as usize).wrapping_neg();
    if code == no_room {
        Miss::LittleSaving
    } else {
        Miss::CompressorFailed
    }
}

/// Append `raw` to `out` as one BODY_ZSTD record. A miss leaves `out` as it
/// was.
fn compress(slot: &mut Slot<Compressor>, raw: &[u8], out: &mut Vec<u8>) -> Result<(), Miss> {
    let compressor = slot.get().ok_or(Miss::CompressorFailed)?;
    // The caller passes at most MAX_ZSTD_RAW_LEN bytes.
    let room = &mut compressor.scratch[..raw.len() - raw.len() / MIN_SAVING_DIVISOR];
    let len = match compressor.context.compress2(room, raw) {
        Ok(len) => len,
        Err(code) => {
            // A failed call leaves its frame open.
            if compressor
                .context
                .reset(ResetDirective::SessionOnly)
                .is_err()
            {
                slot.context = None;
            }
            return Err(failed_call(code));
        }
    };
    let payload = &room[..len];
    // The sizes are in range here, so only the ratio can be refused.
    let header = RecordHeader::new_body_zstd(raw.len(), len).map_err(|_| Miss::OverRatio)?;
    // The receiver accepts one frame shape. A library change cannot make us
    // send another.
    if !payload.starts_with(&zstd_frame_prefix(header.raw_len(), header.payload_len())) {
        return Err(Miss::UnexpectedFrame);
    }
    out.reserve_exact(RECORD_HEADER_LEN + len);
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(payload);
    Ok(())
}

/// Why a received BODY_ZSTD record ended its call. Each is counted in
/// [`BodyZstdTotals`] when it is found.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BodyZstdRefusal {
    /// The payload is not the frame its header promised. The lengths are the
    /// ones the header claimed.
    Corrupt { raw_len: u16, payload_len: u32 },
    /// This process could not create a decompressor.
    Local,
    /// The header breaks a size or ratio limit.
    Header,
    /// The stream did not agree to these records.
    NotNegotiated,
}

impl BodyZstdRefusal {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Corrupt { .. } => "corrupt",
            Self::Local => "local",
            Self::Header => "header",
            Self::NotNegotiated => "not_negotiated",
        }
    }

    /// The claimed original and payload lengths of a corrupt record.
    #[must_use]
    pub const fn lengths(self) -> Option<(u16, u32)> {
        match self {
            Self::Corrupt {
                raw_len,
                payload_len,
            } => Some((raw_len, payload_len)),
            _ => None,
        }
    }

    /// What happened and what to do, for a log line.
    #[must_use]
    pub const fn advice(self) -> &'static str {
        match self {
            Self::Corrupt { .. } => {
                "the peer sent a compressed HTTP body record whose content is not valid, so the call failed; update or isolate that peer"
            }
            Self::Local => {
                "this process could not create a zstd decompressor, so the call failed; check its memory"
            }
            Self::Header => {
                "the peer sent a compressed HTTP body record that breaks a size or ratio limit, so the call failed; update or isolate that peer"
            }
            Self::NotNegotiated => {
                "the peer sent a compressed HTTP body record on a stream that did not agree to them, so the call failed; update or isolate that peer"
            }
        }
    }

    pub(crate) const fn code(self) -> HttpErrorCode {
        match self {
            Self::Corrupt { .. } => CodecError::InvalidZstdFrame.code(),
            Self::Header => CodecError::InvalidZstdHeader.code(),
            Self::NotNegotiated => CodecError::UnknownKind(RecordKind::BodyZstd.code()).code(),
            Self::Local => HttpErrorCode::StreamInterrupted,
        }
    }

    fn count(self) {
        let counter = match self {
            Self::Corrupt { .. } => &CORRUPT,
            Self::Local => &LOCAL,
            Self::Header => &BAD_HEADERS,
            Self::NotNegotiated => &NOT_NEGOTIATED,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// Recognize and count a BODY_ZSTD record that a record reader refused at
/// its header. Call this once for each reader that fails. Other errors are
/// `None` and not counted.
pub fn count_refused_record(error: CodecError) -> Option<BodyZstdRefusal> {
    let refusal = match error {
        CodecError::InvalidZstdHeader => BodyZstdRefusal::Header,
        CodecError::UnknownKind(kind) if kind == RecordKind::BodyZstd.code() => {
            BodyZstdRefusal::NotNegotiated
        }
        _ => return None,
    };
    refusal.count();
    Some(refusal)
}

fn corrupt(payload: &[u8], raw_len: u16) -> BodyZstdRefusal {
    BodyZstdRefusal::Corrupt {
        raw_len,
        // The reader checked the header, so a payload is far below `u32::MAX`.
        payload_len: u32::try_from(payload.len()).unwrap_or(u32::MAX),
    }
}

/// Check that a payload is one frame with one block and the declared size, so
/// that nothing else ever reaches a decompressor, here or at the caller.
fn check_frame(payload: &[u8], raw_len: u16) -> Result<(), BodyZstdRefusal> {
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    if payload.len() < ZSTD_FRAME_PREFIX_LEN
        || !payload.starts_with(&zstd_frame_prefix(raw_len, len))
    {
        return Err(corrupt(payload, raw_len));
    }
    Ok(())
}

/// Expand one complete payload to exactly `raw_len` bytes, after
/// [`check_frame`].
fn expand(
    slot: &mut Slot<DCtx<'static>>,
    payload: &[u8],
    raw_len: u16,
) -> Result<Vec<u8>, BodyZstdRefusal> {
    check_frame(payload, raw_len)?;
    let context = slot.get().ok_or(BodyZstdRefusal::Local)?;
    let mut raw = Vec::with_capacity(usize::from(raw_len));
    match context.decompress(&mut raw, payload) {
        Ok(len) if len == usize::from(raw_len) && raw.len() == len => Ok(raw),
        _ => Err(corrupt(payload, raw_len)),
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
    /// The far end does not take compressed records.
    Refused,
}

impl Attempt {
    const START: Self = Self::Try {
        penalty: MISS_SKIP_FIRST,
    };

    /// The only place the attempt state changes. Other pairs change nothing.
    fn on_event(self, event: AttemptEvent) -> Self {
        match (self, event) {
            (_, AttemptEvent::Refused) => Self::GivenUp,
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
    /// Original bytes still to go out plain before the first try.
    plain_first: u64,
    small_body: bool,
    /// Original bytes compressed since the last yield.
    since_yield: usize,
    /// Set until the far end has said whether it takes compressed records.
    unanswered: Option<BodyZstdAnswer>,
    /// What this body may still send plain before that.
    plain_left: usize,
}

impl Encoder {
    /// Decide once, from the head, whether to try this body at all. `private`
    /// is whether the call's path says that it must not be.
    pub(crate) fn for_body(
        enabled: bool,
        private: bool,
        headers: &HeaderMap,
        declared: Option<u64>,
    ) -> Option<Self> {
        // An empty body has nothing to decide or to count.
        if !enabled || declared == Some(0) {
            return None;
        }
        let head = private_head(headers, declared);
        let untried = if private || head == PrivateHead::Always {
            Some(Untried::Private)
        } else if declared.is_some_and(|length| length < MIN_ZSTD_RAW_LEN as u64) {
            Some(Untried::ShortBody)
        } else if already_compressed(headers) {
            Some(Untried::CompressedType)
        } else {
            None
        };
        if let Some(reason) = untried {
            UNTRIED[reason as usize].fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(Self {
            attempt: Attempt::START,
            plain_first: match head {
                PrivateHead::Until(bytes) => bytes,
                PrivateHead::Always | PrivateHead::No => 0,
            },
            small_body: declared.is_some_and(|length| length <= SMALL_BODY_BYTES),
            since_yield: 0,
            unanswered: None,
            plain_left: SENT_BEFORE_ANSWER,
        })
    }

    /// Compress only once `answer` says that the far end agrees. The head
    /// record goes first, and the end record last.
    pub(crate) fn after(self, answer: Option<BodyZstdAnswer>, head: usize) -> Self {
        Self {
            unanswered: answer,
            plain_left: SENT_BEFORE_ANSWER.saturating_sub(head + 2 * FRAME_OVERHEAD),
            ..self
        }
    }

    /// Encode one source chunk of at most one BODY payload as records in a
    /// single buffer. `None` means "send this chunk as plain BODY". The
    /// buffer is never longer than that plain record.
    pub(crate) async fn encode(
        &mut self,
        exchange: &Exchange,
        chunk: &[u8],
    ) -> Result<Option<Bytes>, PumpError> {
        if let Some(answer) = &self.unanswered {
            let left = self.plain_left.checked_sub(chunk.len() + FRAME_OVERHEAD);
            let agreed = match (answer.get(), left) {
                (Some(agreed), _) => agreed,
                (None, Some(left)) => {
                    self.plain_left = left;
                    self.plain_first = self.plain_first.saturating_sub(chunk.len() as u64);
                    return Ok(None);
                }
                (None, None) => tokio::select! {
                    biased;
                    () = exchange.stopped() => return Err(PumpError::Stopped),
                    agreed = answer.wait() => agreed,
                },
            };
            self.unanswered = None;
            if !agreed {
                self.attempt = self.attempt.on_event(AttemptEvent::Refused);
            }
        }
        // The chunk that holds the end of the plain part goes out as a plain
        // record and compressed ones.
        let plain = usize::try_from(self.plain_first).map_or(chunk.len(), |at| at.min(chunk.len()));
        self.plain_first -= plain as u64;
        let (plain, chunk) = chunk.split_at(plain);
        if !plain.is_empty() && chunk.len() < MIN_ZSTD_RAW_LEN {
            return Ok(None);
        }
        if !matches!(self.attempt, Attempt::Try { .. }) {
            self.attempt = self.attempt.on_event(AttemptEvent::Skipped);
            return Ok(None);
        }
        if chunk.len() < MIN_ZSTD_RAW_LEN {
            UNTRIED[Untried::ShortChunk as usize].fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
        let mut records = Vec::new();
        if !plain.is_empty() {
            encode_record(RecordKind::Body, plain, &mut records)
                .map_err(|_| PumpError::Source(HttpErrorCode::BadRecord))?;
        }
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
                let result = COMPRESSOR
                    .with_borrow_mut(|compressor| compress(compressor, piece, &mut records));
                match result {
                    Ok(()) => COMPRESSED.add(piece.len(), records.len() - before),
                    Err(miss) => {
                        MISSES[miss as usize].fetch_add(1, Ordering::Relaxed);
                    }
                }
                let hit = result.is_ok();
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
pub(crate) fn already_compressed(headers: &HeaderMap) -> bool {
    // Only a service with `pass_through` gets this far with a coding.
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
    /// Take one fragment. `Some` with the original bytes once the record is
    /// complete.
    pub(crate) fn push(
        &mut self,
        fragment: ZstdFragment<'_>,
    ) -> Option<Result<Bytes, BodyZstdRefusal>> {
        self.take(fragment, |collector, payload, raw_len| {
            let raw = EXPANDER.with_borrow_mut(|expander| expand(expander, payload, raw_len))?;
            collector.expanded = true;
            collector.since_yield += raw.len();
            EXPANDED.add(raw.len(), RECORD_HEADER_LEN + payload.len());
            Ok(Bytes::from(raw))
        })
    }

    /// As [`Self::push`], and give the frame itself instead of expanding it.
    /// `whole` is what the fragment is a part of.
    pub(crate) fn push_packed(
        &mut self,
        fragment: ZstdFragment<'_>,
        whole: &Bytes,
    ) -> Option<Result<Bytes, BodyZstdRefusal>> {
        let joined = !self.partial.is_empty();
        self.take(fragment, |_, payload, raw_len| {
            check_frame(payload, raw_len)?;
            PASSED_ON.add(usize::from(raw_len), RECORD_HEADER_LEN + payload.len());
            Ok(if joined {
                Bytes::copy_from_slice(payload)
            } else {
                whole.slice_ref(payload)
            })
        })
    }

    /// Join the fragments of a record, and `finish` its payload.
    fn take(
        &mut self,
        fragment: ZstdFragment<'_>,
        finish: impl FnOnce(&mut Self, &[u8], u16) -> Result<Bytes, BodyZstdRefusal>,
    ) -> Option<Result<Bytes, BodyZstdRefusal>> {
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
        let done = finish(self, payload, fragment.raw_len);
        if let Err(refusal) = &done {
            refusal.count();
        }
        Some(done)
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
