//! zstd for the bodies inside a sealed connection.  Whoever carries it cannot
//! shrink what it cannot read, so the two ends do that before they encrypt.
//!
//! Each body is one zstd frame of its own, and shares nothing with another
//! one.  What came is passed on at once, so nothing waits for more.  Only the
//! two ends see that a body is packed: the service and the app's windows get
//! it as it was.
//!
//! WebSockets are left alone.  An app and a service agree on a compression of
//! their own there, and it reaches both of them unchanged.

use std::{
    cell::Cell,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use crate::private::{private_head, private_path};
use bytes::{Buf, Bytes};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use hyper::body::{Body, Frame, SizeHint};
use zstd::zstd_safe::{
    CCtx, CParameter, DCtx, DParameter, ErrorCode, InBuffer, OutBuffer, ResetDirective,
    get_error_name, zstd_sys::ZSTD_EndDirective,
};

/// What a body is packed with, and how long it is without that, if known.
/// The names begin as all do that no service and no app may set itself.
pub(crate) const PACKED: HeaderName = HeaderName::from_static("x-agent-uplink-packed");
const LENGTH: HeaderName = HeaderName::from_static("x-agent-uplink-length");
const ZSTD: HeaderValue = HeaderValue::from_static("zstd");

/// The fastest level with 256 KiB to look back on: a third of the size for
/// text.  Each body takes 1 MiB of memory for that, and 700 KiB at the other
/// end, so a shorter one says less ([`window_log`]).
const LEVEL: i32 = 1;
const WINDOW_LOG: u32 = 18;
const SMALLEST_WINDOW_LOG: u32 = 10;
/// The most a body may make the other end remember.
const MAX_WINDOW_LOG: u32 = 20;
/// Shorter ones gain nothing.
const SHORTEST: u64 = 512;
/// The most that comes out at once, however much a body grows.
const PIECE: usize = 64 * 1024;

/// To look back on all of a body, whose length may be known.  One that turns
/// out longer than it said is packed a little worse, and no less right.
fn window_log(length: Option<u64>) -> u32 {
    let whole = length.and_then(u64::checked_next_power_of_two);
    whole.map_or(WINDOW_LOG, |whole| {
        whole.ilog2().clamp(SMALLEST_WINDOW_LOG, WINDOW_LOG)
    })
}

/// More memory than this is not kept for a next body.
const MOST_KEPT: usize = 256 * 1024;

thread_local! {
    /// What this thread keeps of a body that is done.  Making one anew asks the
    /// processor what it can do, and a virtual machine waits for its host then,
    /// longer than a short body takes to pack.  Only the memory is used again:
    /// what the next body becomes does not depend on it.
    static PACKER: Cell<Option<CCtx<'static>>> = const { Cell::new(None) };
    static UNPACKER: Cell<Option<DCtx<'static>>> = const { Cell::new(None) };
}

fn failed(code: ErrorCode) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, get_error_name(code))
}

fn encoder(length: Option<u64>) -> io::Result<CCtx<'static>> {
    let kept = PACKER.take().or_else(CCtx::try_create);
    let mut encoder = kept.ok_or(io::ErrorKind::OutOfMemory)?;
    let level = CParameter::CompressionLevel(LEVEL);
    let window = CParameter::WindowLog(window_log(length));
    encoder
        .reset(ResetDirective::SessionAndParameters)
        .and_then(|_| encoder.set_parameter(level))
        .and_then(|_| encoder.set_parameter(window))
        .map_err(failed)?;
    Ok(encoder)
}

fn decoder() -> io::Result<DCtx<'static>> {
    let kept = UNPACKER.take().or_else(DCtx::try_create);
    let mut decoder = kept.ok_or(io::ErrorKind::OutOfMemory)?;
    let most = DParameter::WindowLogMax(MAX_WINDOW_LOG);
    decoder
        .reset(ResetDirective::SessionAndParameters)
        .and_then(|_| decoder.set_parameter(most))
        .map_err(failed)?;
    Ok(decoder)
}

/// Types that are packed already.
fn is_packed_type(headers: &HeaderMap) -> bool {
    let Some(kind) = headers.get(header::CONTENT_TYPE) else {
        return false;
    };
    let kind = kind.to_str().unwrap_or_default().to_ascii_lowercase();
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let packed = ["image/", "video/", "audio/", "font/woff"];
    (packed.iter().any(|start| kind.starts_with(start)) && kind != "image/svg+xml")
        || [
            "zip",
            "gzip",
            "zstd",
            "x-7z-compressed",
            "x-xz",
            "x-bzip2",
            "pdf",
        ]
        .iter()
        .any(|end| kind.strip_prefix("application/") == Some(end))
}

/// A length as HTTP has it: digits, and nothing else.
fn plain_number(value: &HeaderValue) -> Option<u64> {
    let text = value.to_str().ok()?;
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

pub(crate) fn length(headers: &HeaderMap) -> Option<u64> {
    plain_number(headers.get(header::CONTENT_LENGTH)?)
}

/// Whether a body with these headers, to or from `path`, is better packed.
fn is_worth_it(path: &str, headers: &HeaderMap, exact: Option<u64>) -> bool {
    length(headers)
        .or(exact)
        .is_none_or(|length| length >= SHORTEST)
        && !headers.contains_key(header::CONTENT_ENCODING)
        && !private_head(headers)
        && !is_packed_type(headers)
        && !private_path(path)
}

/// Whether to pack an answer to a request for `path`.
pub(crate) fn packs_answer(
    asked: &Method,
    path: &str,
    status: StatusCode,
    headers: &HeaderMap,
) -> bool {
    *asked != Method::HEAD
        && status != StatusCode::NO_CONTENT
        && status != StatusCode::NOT_MODIFIED
        && is_worth_it(path, headers, None)
}

/// Whether to pack what a request for `path` brings.
pub(crate) fn packs_request(path: &str, headers: &HeaderMap, exact: Option<u64>) -> bool {
    is_worth_it(path, headers, exact)
}

/// Say that the body is packed.
pub(crate) fn mark(headers: &mut HeaderMap) {
    if let Some(length) = headers.remove(header::CONTENT_LENGTH) {
        headers.insert(LENGTH, length);
    }
    headers.insert(PACKED, ZSTD);
}

/// Whether the body is packed, and its headers as they were.
///
/// # Errors
/// A way of packing that nobody here knows, or a length that is not one.
pub(crate) fn unmark(headers: &mut HeaderMap) -> io::Result<bool> {
    let lengths = headers.get_all(LENGTH).iter().count();
    let length = headers.remove(LENGTH);
    let Some(way) = headers.remove(PACKED) else {
        return Ok(false);
    };
    if way != ZSTD {
        return Err(io::ErrorKind::Unsupported.into());
    }
    if lengths > 1 || length.as_ref().is_some_and(|it| plain_number(it).is_none()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    headers.remove(header::CONTENT_LENGTH);
    if let Some(length) = length {
        headers.insert(header::CONTENT_LENGTH, length);
    }
    Ok(true)
}

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// A body, packed.
pub(crate) struct Pack<B> {
    body: Pin<Box<B>>,
    /// `None` once its last bytes are out.
    encoder: Option<CCtx<'static>>,
    /// What came last, after the end of the frame.
    trailers: Option<Frame<Bytes>>,
    /// What went wrong right behind bytes that were still good.
    failure: Option<Failure>,
}

impl<B: Body> Pack<B> {
    pub(crate) fn new(body: B) -> io::Result<Self> {
        Ok(Self {
            encoder: Some(encoder(body.size_hint().exact())?),
            body: Box::pin(body),
            trailers: None,
            failure: None,
        })
    }
}

/// Pack `some`.  Of what came before, all comes out but with
/// [`ZSTD_EndDirective::ZSTD_e_continue`].
fn pack(
    encoder: &mut CCtx<'static>,
    some: &[u8],
    end: ZSTD_EndDirective,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    out.reserve(some.len() / 3 + 64);
    let mut input = InBuffer::around(some);
    loop {
        let written = out.len();
        let mut output = OutBuffer::around_pos(out, written);
        let left = encoder.compress_stream2(&mut output, &mut input, end);
        let left = left.map_err(failed)?;
        let done = match end {
            ZSTD_EndDirective::ZSTD_e_continue => input.pos() == some.len(),
            _ => left == 0,
        };
        if done {
            return Ok(());
        }
        out.reserve(1024);
    }
}

impl<B> Body for Pack<B>
where
    B: Body,
    B::Error: Into<Failure>,
{
    type Data = Bytes;
    type Error = Failure;

    /// All that is there now, as one piece, and never a wait for more.
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Failure>>> {
        let this = &mut *self;
        let Some(encoder) = &mut this.encoder else {
            let failed = this.failure.take().map(Err);
            return Poll::Ready(failed.or_else(|| this.trailers.take().map(Ok)));
        };
        let (mut out, mut taken) = (Vec::new(), 0);
        let whole = loop {
            if this.body.is_end_stream() {
                break true;
            }
            match this.body.as_mut().poll_frame(cx) {
                Poll::Pending if taken == 0 => return Poll::Pending,
                Poll::Pending => break false,
                Poll::Ready(None) => break true,
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(mut data) => {
                        taken += data.remaining().max(1);
                        while data.has_remaining() {
                            let some = data.chunk();
                            pack(encoder, some, ZSTD_EndDirective::ZSTD_e_continue, &mut out)?;
                            let read = some.len();
                            data.advance(read);
                        }
                        if taken >= PIECE && !this.body.is_end_stream() {
                            break false;
                        }
                    }
                    Err(frame) => {
                        this.trailers = frame.into_trailers().ok().map(Frame::trailers);
                        break true;
                    }
                },
                Poll::Ready(Some(Err(error))) if taken == 0 => {
                    // The frame stays open, so nobody takes it for whole.
                    this.encoder = None;
                    return Poll::Ready(Some(Err(error.into())));
                }
                Poll::Ready(Some(Err(error))) => {
                    this.failure = Some(error.into());
                    break false;
                }
            }
        };
        let end = if whole {
            ZSTD_EndDirective::ZSTD_e_end
        } else {
            ZSTD_EndDirective::ZSTD_e_flush
        };
        pack(encoder, &[], end, &mut out)?;
        if whole || this.failure.is_some() {
            let done = this.encoder.take();
            if let Some(done) = done.filter(|it| whole && it.sizeof() <= MOST_KEPT) {
                PACKER.set(Some(done));
            }
        }
        Poll::Ready(Some(Ok(Frame::data(out.into()))))
    }

    fn is_end_stream(&self) -> bool {
        self.encoder.is_none() && self.trailers.is_none() && self.failure.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// A packed body as it was.  However much it grows, it never holds more than
/// one piece of it.
pub(crate) struct Unpack<B: Body> {
    body: Pin<Box<B>>,
    /// `None` once the frame has come to its end.
    decoder: Option<DCtx<'static>>,
    /// What came and was not read yet.
    waiting: Option<B::Data>,
    /// More can come out without more going in.
    full: bool,
    /// For what comes out next, a little more than came out last.
    room: usize,
}

impl<B: Body> Unpack<B> {
    pub(crate) fn new(body: B) -> io::Result<Self> {
        Ok(Self {
            body: Box::pin(body),
            decoder: Some(decoder()?),
            waiting: None,
            full: false,
            room: PIECE,
        })
    }

    /// The next bytes, if what waits has any.
    fn step(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            let some = self.waiting.as_ref().map(Buf::chunk).unwrap_or_default();
            if some.is_empty() && !self.full {
                self.waiting = None;
                return Ok(None);
            }
            let Some(decoder) = &mut self.decoder else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "more than one frame",
                ));
            };
            // Most text grows less than eightfold.
            let room = self.room.min(some.len().saturating_mul(8));
            let room = if self.full { PIECE } else { room.max(1024) };
            let mut piece = Vec::with_capacity(room);
            let mut input = InBuffer::around(some);
            let mut output = OutBuffer::around(&mut piece);
            let left = decoder.decompress_stream(&mut output, &mut input);
            let whole = left.map_err(failed)? == 0;
            let (read, written) = (input.pos(), output.pos());
            self.full = !whole && written == piece.capacity();
            if whole {
                let done = self.decoder.take();
                if let Some(done) = done.filter(|it| it.sizeof() <= MOST_KEPT) {
                    UNPACKER.set(Some(done));
                }
            }
            if let Some(waiting) = &mut self.waiting {
                waiting.advance(read);
            }
            if written > 0 {
                self.room = (written + written / 8).min(PIECE);
                // Whoever keeps a few bytes does not keep the room for many.
                piece.shrink_to_fit();
                return Ok(Some(piece.into()));
            }
        }
    }
}

impl<B> Body for Unpack<B>
where
    B: Body,
    B::Data: Unpin,
    B::Error: Into<Failure>,
{
    type Data = Bytes;
    type Error = Failure;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Failure>>> {
        let this = &mut *self;
        loop {
            if let Some(bytes) = this.step()? {
                return Poll::Ready(Some(Ok(Frame::data(bytes))));
            }
            match ready!(this.body.as_mut().poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => this.waiting = Some(data),
                    Err(frame) if this.decoder.is_none() => {
                        let trailers = frame.into_trailers().ok().map(Frame::trailers);
                        return Poll::Ready(trailers.map(Ok));
                    }
                    Err(_) => return Poll::Ready(Some(Err(cut().into()))),
                },
                Some(Err(error)) => return Poll::Ready(Some(Err(error.into()))),
                None if this.decoder.is_none() => return Poll::Ready(None),
                None => return Poll::Ready(Some(Err(cut().into()))),
            }
        }
    }
}

fn cut() -> io::Error {
    io::ErrorKind::UnexpectedEof.into()
}

#[cfg(test)]
mod tests {
    use futures_util::{FutureExt, StreamExt};
    use http_body_util::{BodyExt, Full, StreamBody};

    use super::*;

    fn pieces(all: Vec<Bytes>) -> impl Body<Data = Bytes, Error = io::Error> {
        StreamBody::new(futures_util::stream::iter(
            all.into_iter().map(|piece| Ok(Frame::data(piece))),
        ))
    }

    async fn unpacked(packed: Vec<Bytes>) -> Result<Bytes, Failure> {
        Ok(Unpack::new(pieces(packed))?.collect().await?.to_bytes())
    }

    async fn packed(body: Vec<Bytes>) -> Vec<Bytes> {
        let mut body = Pack::new(pieces(body)).unwrap();
        let mut all = Vec::new();
        while let Some(frame) = body.frame().await {
            all.push(frame.unwrap().into_data().unwrap());
        }
        all
    }

    #[tokio::test]
    async fn a_body_comes_out_as_it_went_in_however_it_is_cut_up() {
        let text = "a line of some text, over and over\n".repeat(20_000);
        let noise: Vec<u8> = (0..200_000u32)
            .map(|n| (n.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        for whole in [
            Bytes::new(),
            Bytes::from("x"),
            Bytes::from(text),
            Bytes::from(noise),
        ] {
            for size in [1_usize, 700, 70_000, usize::MAX] {
                if size == 1 && whole.len() > 1000 {
                    continue;
                }
                let some = whole.chunks(size).map(Bytes::copy_from_slice).collect();
                let small = packed(some).await;
                assert_eq!(unpacked(small.clone()).await.unwrap(), whole);
                // And however a relay cuts up what it carries.
                let one = small.concat();
                let odd = one.chunks(13).map(Bytes::copy_from_slice).collect();
                assert_eq!(unpacked(odd).await.unwrap(), whole);
            }
        }
    }

    #[tokio::test]
    async fn each_piece_can_be_read_before_the_next_one_comes() {
        let (send, mut come) = tokio::sync::mpsc::unbounded_channel();
        let body = futures_util::stream::poll_fn(move |cx| come.poll_recv(cx));
        let mut body = Pack::new(StreamBody::new(body.map(Ok::<_, io::Error>))).unwrap();
        let mut decoder = Unpack::new(pieces(Vec::new())).unwrap();
        for word in ["one", " word", " after", " another"] {
            assert!(body.frame().now_or_never().is_none(), "nothing to say yet");
            // What is there together goes out together.
            let (some, rest) = word.split_at(2);
            for part in [some, rest] {
                let part = Bytes::copy_from_slice(part.as_bytes());
                send.send(Frame::data(part)).unwrap();
            }
            let piece = body.frame().now_or_never().unwrap().unwrap().unwrap();
            decoder.waiting = piece.into_data().ok();
            assert_eq!(decoder.step().unwrap().unwrap(), word);
            assert_eq!(decoder.step().unwrap(), None);
        }
    }

    /// An error behind good bytes is still one, and the frame stays open.
    #[tokio::test]
    async fn what_came_before_an_error_goes_out_and_the_error_after_it() {
        let all = [
            Ok(Frame::data(Bytes::from_static(b"good"))),
            Err(io::Error::other("cut")),
        ];
        let body = StreamBody::new(futures_util::stream::iter(all));
        let mut body = Pack::new(body).unwrap();
        let good = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert!(!body.is_end_stream());
        assert!(body.frame().await.unwrap().is_err());
        assert!(body.is_end_stream() && body.frame().await.is_none());
        let mut decoder = Unpack::new(pieces(vec![good])).unwrap();
        let said = decoder.frame().await.unwrap().unwrap();
        assert_eq!(said.into_data().unwrap(), "good");
        assert!(decoder.frame().await.unwrap().is_err());
    }

    #[tokio::test]
    async fn trailers_come_after_the_whole_body() {
        let mut last = HeaderMap::new();
        last.insert("x-sum", HeaderValue::from_static("5"));
        let all = [
            Ok::<_, io::Error>(Frame::data(Bytes::from_static(b"text"))),
            Ok(Frame::trailers(last.clone())),
        ];
        let body = StreamBody::new(futures_util::stream::iter(all));
        let packed = Pack::new(body).unwrap();
        let all = Unpack::new(packed).unwrap().collect().await.unwrap();
        assert_eq!(all.trailers(), Some(&last));
        assert_eq!(all.to_bytes(), "text");
    }

    #[tokio::test]
    async fn a_short_body_asks_for_little_memory_and_is_as_small() {
        for (length, log) in [
            (0, 10),
            (1024, 10),
            (1025, 11),
            (1 << 18, 18),
            (1 << 40, 18),
        ] {
            assert_eq!(window_log(Some(length)), log, "{length}");
        }
        assert_eq!(window_log(Some(u64::MAX)), WINDOW_LOG);
        assert_eq!(window_log(None), WINDOW_LOG);
        let text = Bytes::from("some text, and more of it. ".repeat(500));
        let known = Pack::new(Full::new(text.clone())).unwrap();
        let known = known.collect().await.unwrap().to_bytes();
        let unknown = packed(vec![text.clone()]).await.concat();
        assert_eq!(known.len(), unknown.len());
        assert_eq!(unpacked(vec![known]).await.unwrap(), text);
    }

    /// The memory of one body is used for the next one.  Were anything of it
    /// left, a size could tell one person something about another's text.
    #[tokio::test]
    async fn what_a_body_becomes_does_not_depend_on_the_one_before() {
        let secret = "token=5e884898da28047151d0e56f8dc62927 ";
        let bodies: Vec<Bytes> = [
            secret.repeat(3),
            secret.into(),
            format!("{secret}and more"),
            "x".repeat(900),
            secret.repeat(400),
            "another person's text, which has token=5e88 in it".into(),
            secret.repeat(90_000),
            String::new(),
        ]
        .map(Bytes::from)
        .into();
        let whole = async |body: &Bytes| {
            let packed = Pack::new(Full::new(body.clone())).unwrap();
            packed.collect().await.unwrap().to_bytes()
        };
        let mut alone = Vec::new();
        for body in &bodies {
            drop(PACKER.take());
            alone.push(whole(body).await);
        }
        let mut used_again = 0;
        for before in &bodies {
            for (body, alone) in bodies.iter().zip(&alone) {
                whole(before).await;
                let kept = PACKER.take();
                used_again += usize::from(kept.is_some());
                PACKER.set(kept);
                assert_eq!(whole(body).await, *alone);
                // Nor on one that was given up halfway, or was damaged.
                let mut half = Pack::new(pieces(vec![before.clone()])).unwrap();
                let _ = half.frame().await;
                drop(half);
                assert_eq!(whole(body).await, *alone);
                let damaged = vec![alone.slice(..alone.len() / 2), Bytes::from_static(b"?!")];
                assert!(unpacked(damaged).await.is_err());
                assert_eq!(unpacked(vec![alone.clone()]).await.unwrap(), *body);
            }
        }
        assert!(used_again > bodies.len() * 4, "{used_again}");
    }

    #[tokio::test]
    async fn a_thread_keeps_no_more_than_a_little() {
        let long = Bytes::from("some text and more ".repeat(20_000));
        let small = packed(vec![long.clone()]).await;
        assert!(PACKER.take().is_none());
        assert_eq!(unpacked(small).await.unwrap(), long);
        assert!(UNPACKER.take().is_none());
        let short = Pack::new(Full::new(long.slice(..16_384))).unwrap();
        let small = short.collect().await.unwrap().to_bytes();
        unpacked(vec![small]).await.unwrap();
        let (packer, unpacker) = (PACKER.take().unwrap(), UNPACKER.take().unwrap());
        assert!(packer.sizeof() <= MOST_KEPT && unpacker.sizeof() <= MOST_KEPT);
    }

    /// Whoever says less than comes gets all of it over there all the same.
    #[tokio::test]
    async fn a_body_longer_than_it_said_is_whole() {
        let text = "the length of this was wrong. ".repeat(20_000);
        let mut small = Pack::new(pieces(vec![Bytes::from(text.clone())])).unwrap();
        small.encoder = Some(encoder(Some(100)).unwrap());
        let small = small.collect().await.unwrap().to_bytes();
        assert_eq!(unpacked(vec![small]).await.unwrap(), text);
    }

    #[tokio::test]
    async fn a_body_that_was_cut_or_damaged_is_an_error() {
        let text = Bytes::from("some text to cut, and more of it. ".repeat(300));
        let small = packed(vec![text.clone()]).await.concat();
        for end in 0..small.len() {
            let cut = vec![Bytes::copy_from_slice(&small[..end])];
            assert!(unpacked(cut).await.is_err(), "cut at {end}");
        }
        for extra in [&b"x"[..], &small] {
            let more = vec![Bytes::from([&small, extra].concat())];
            assert!(unpacked(more).await.is_err());
        }
    }

    #[tokio::test]
    async fn a_body_that_grows_a_thousandfold_comes_out_in_small_pieces() {
        let zeros = vec![Bytes::from(vec![0; 1 << 20]); 64];
        let small = packed(zeros).await;
        let size: usize = small.iter().map(Bytes::len).sum();
        assert!(size < 64 << 10, "{size}");
        let mut body = Unpack::new(Full::new(Bytes::from(small.concat()))).unwrap();
        let mut whole = 0;
        while let Some(frame) = body.frame().await {
            let piece = frame.unwrap().into_data().unwrap();
            assert!(piece.len() <= PIECE);
            whole += piece.len();
        }
        assert_eq!(whole, 64 << 20);
    }

    #[test]
    fn a_request_can_have_a_declared_length_an_exact_hint_or_neither() {
        let mut headers = HeaderMap::new();
        assert!(packs_request("/", &headers, None));
        assert!(!packs_request("/", &headers, Some(511)));
        assert!(packs_request("/", &headers, Some(512)));
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("511"));
        assert!(!packs_request("/", &headers, None));
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("512"));
        assert!(packs_request("/", &headers, None));
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("br"));
        assert!(!packs_request("/", &headers, Some(512)));
    }

    #[test]
    fn what_signs_in_and_what_is_packed_already_stays_as_it_is() {
        let headers = |all: &[(&'static str, &'static str)]| -> HeaderMap {
            all.iter()
                .map(|(name, value)| {
                    (
                        HeaderName::from_static(name),
                        HeaderValue::from_static(value),
                    )
                })
                .collect()
        };
        let packs = |path: &str, all: &[(&'static str, &'static str)]| {
            packs_answer(&Method::GET, path, StatusCode::OK, &headers(all))
        };
        assert!(packs("/", &[]));
        assert!(packs(
            "/api/files/author.ts",
            &[("content-type", "text/plain")]
        ));
        assert!(packs("/logo.svg", &[("content-type", "image/svg+xml")]));
        for path in [
            "/oauth/token",
            "/api/auth/session",
            "/api/auth/websocket-ticket",
            "/login",
            "/v1/api-keys",
            "/%61uth/x",
        ] {
            assert!(!packs(path, &[]), "{path}");
        }
        for header in [
            ("content-length", "511"),
            ("content-encoding", "br"),
            ("set-cookie", "a=b"),
            ("cache-control", "private, No-Store"),
            ("content-type", "image/png"),
            ("content-type", "application/zip"),
        ] {
            assert!(!packs("/", &[header]), "{header:?}");
        }
        assert!(!packs_answer(
            &Method::HEAD,
            "/",
            StatusCode::OK,
            &headers(&[])
        ));
        let mut all = headers(&[("content-length", "5000")]);
        mark(&mut all);
        assert!(!all.contains_key(header::CONTENT_LENGTH));
        assert!(unmark(&mut all).unwrap());
        assert_eq!(all, headers(&[("content-length", "5000")]));
        assert!(!unmark(&mut all).unwrap());
        assert!(unmark(&mut headers(&[("x-agent-uplink-packed", "lz4")])).is_err());
    }
}
