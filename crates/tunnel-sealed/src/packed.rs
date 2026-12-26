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
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use hyper::body::{Body, Frame, SizeHint};
use zstd::stream::raw::{CParameter, DParameter, Decoder, Encoder, Operation};

/// What a body is packed with, and how long it is without that, if known.
/// The names begin as all do that no service and no app may set itself.
pub(crate) const PACKED: HeaderName = HeaderName::from_static("x-agent-uplink-packed");
const LENGTH: HeaderName = HeaderName::from_static("x-agent-uplink-length");
const ZSTD: HeaderValue = HeaderValue::from_static("zstd");

/// The fastest level with 256 KiB to look back on: a third of the size for
/// text, and little memory for each body.
const LEVEL: i32 = 1;
const WINDOW_LOG: u32 = 18;
/// The most a body may make the other end remember.
const MAX_WINDOW_LOG: u32 = 20;
/// Shorter ones gain nothing.
const SHORTEST: u64 = 512;
/// The most that comes out at once, however much a body grows.
const PIECE: usize = 64 * 1024;

fn encoder() -> io::Result<Encoder<'static>> {
    let mut encoder = Encoder::new(LEVEL)?;
    encoder.set_parameter(CParameter::WindowLog(WINDOW_LOG))?;
    Ok(encoder)
}

fn decoder() -> io::Result<Decoder<'static>> {
    let mut decoder = Decoder::new()?;
    decoder.set_parameter(DParameter::WindowLogMax(MAX_WINDOW_LOG))?;
    Ok(decoder)
}

/// Whether what an address answers, or gets, can sign someone in.  The size of
/// a packed body says a little about what is in it, and there that is too
/// much.
fn signs_in(path: &str) -> bool {
    path.split(['/', '.', '-', '_']).any(|part| {
        [
            "auth",
            "oauth",
            "oauth2",
            "token",
            "tokens",
            "login",
            "signin",
            "session",
            "sessions",
            "key",
            "keys",
            "jwks",
            "secret",
            "secrets",
            "credential",
            "credentials",
            "password",
            "pair",
            "pairing",
        ]
        .contains(&part.to_ascii_lowercase().as_str())
    })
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

fn length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// Whether a body with these headers, to or from `path`, is better packed.
fn is_worth_it(path: &str, headers: &HeaderMap) -> bool {
    let no_store = headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.to_ascii_lowercase().contains("no-store"));
    length(headers).is_none_or(|length| length >= SHORTEST)
        && !headers.contains_key(header::CONTENT_ENCODING)
        && !headers.contains_key(header::SET_COOKIE)
        && !no_store
        && !is_packed_type(headers)
        && !signs_in(path)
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
        && is_worth_it(path, headers)
}

/// Whether to pack what a request for `path` brings.
pub(crate) fn packs_request(path: &str, headers: &HeaderMap) -> bool {
    is_worth_it(path, headers)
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
/// A way of packing that nobody here knows.
pub(crate) fn unmark(headers: &mut HeaderMap) -> io::Result<bool> {
    let length = headers.remove(LENGTH);
    let Some(way) = headers.remove(PACKED) else {
        return Ok(false);
    };
    if way != ZSTD {
        return Err(io::ErrorKind::Unsupported.into());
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
    encoder: Option<Encoder<'static>>,
    /// What came last, after the end of the frame.
    trailers: Option<Frame<Bytes>>,
}

impl<B> Pack<B> {
    pub(crate) fn new(body: B) -> io::Result<Self> {
        Ok(Self {
            body: Box::pin(body),
            encoder: Some(encoder()?),
            trailers: None,
        })
    }
}

/// Everything that `step` has to write, until it says that nothing is left.
fn drain(
    out: &mut BytesMut,
    mut step: impl FnMut(&mut zstd::stream::raw::OutBuffer<'_, [u8]>) -> io::Result<usize>,
) -> io::Result<()> {
    let mut piece = [0; 8192];
    loop {
        let mut buffer = zstd::stream::raw::OutBuffer::around(&mut piece[..]);
        let left = step(&mut buffer)?;
        out.extend_from_slice(buffer.as_slice());
        if left == 0 {
            return Ok(());
        }
    }
}

fn pack(encoder: &mut Encoder<'static>, mut data: impl Buf) -> io::Result<Bytes> {
    let mut out = BytesMut::with_capacity(data.remaining() / 3 + 64);
    while data.has_remaining() {
        let some = data.chunk();
        let mut input = zstd::stream::raw::InBuffer::around(some);
        while input.pos() < some.len() {
            drain(&mut out, |buffer| {
                encoder.run(&mut input, buffer)?;
                Ok(usize::from(buffer.pos() == 8192))
            })?;
        }
        let read = some.len();
        data.advance(read);
    }
    drain(&mut out, |buffer| encoder.flush(buffer))?;
    Ok(out.freeze())
}

impl<B> Body for Pack<B>
where
    B: Body,
    B::Error: Into<Failure>,
{
    type Data = Bytes;
    type Error = Failure;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Failure>>> {
        let this = &mut *self;
        let Some(encoder) = &mut this.encoder else {
            return Poll::Ready(this.trailers.take().map(Ok));
        };
        match ready!(this.body.as_mut().poll_frame(cx)) {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => Poll::Ready(Some(
                    pack(encoder, data).map(Frame::data).map_err(Into::into),
                )),
                Err(frame) => {
                    this.trailers = frame.into_trailers().ok().map(Frame::trailers);
                    Poll::Ready(Some(this.finish()))
                }
            },
            Some(Err(error)) => {
                // The frame stays open, so nobody takes it for whole.
                this.encoder = None;
                Poll::Ready(Some(Err(error.into())))
            }
            None => Poll::Ready(Some(this.finish())),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.encoder.is_none() && self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

impl<B> Pack<B> {
    fn finish(&mut self) -> Result<Frame<Bytes>, Failure> {
        let mut out = BytesMut::new();
        if let Some(mut encoder) = self.encoder.take() {
            drain(&mut out, |buffer| encoder.finish(buffer, true))?;
        }
        Ok(Frame::data(out.freeze()))
    }
}

/// A packed body as it was.  However much it grows, it never holds more than
/// one piece of it.
pub(crate) struct Unpack<B: Body> {
    body: Pin<Box<B>>,
    decoder: Decoder<'static>,
    /// What came and was not read yet.
    waiting: Option<B::Data>,
    /// The frame has come to its end.
    whole: bool,
    /// More can come out without more going in.
    full: bool,
    piece: Box<[u8]>,
}

impl<B: Body> Unpack<B> {
    pub(crate) fn new(body: B) -> io::Result<Self> {
        Ok(Self {
            body: Box::pin(body),
            decoder: decoder()?,
            waiting: None,
            whole: false,
            full: false,
            piece: vec![0; PIECE].into(),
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
            if self.whole {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "more than one frame",
                ));
            }
            let mut input = zstd::stream::raw::InBuffer::around(some);
            let mut output = zstd::stream::raw::OutBuffer::around(&mut self.piece[..]);
            let left = self.decoder.run(&mut input, &mut output)?;
            let (read, written) = (input.pos(), output.pos());
            self.whole = left == 0;
            self.full = !self.whole && written == PIECE;
            if let Some(waiting) = &mut self.waiting {
                waiting.advance(read);
            }
            if written > 0 {
                return Ok(Some(Bytes::copy_from_slice(&self.piece[..written])));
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
                    Err(frame) if this.whole => {
                        let trailers = frame.into_trailers().ok().map(Frame::trailers);
                        return Poll::Ready(trailers.map(Ok));
                    }
                    Err(_) => return Poll::Ready(Some(Err(cut().into()))),
                },
                Some(Err(error)) => return Poll::Ready(Some(Err(error.into()))),
                None if this.whole => return Poll::Ready(None),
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
        let words = ["one", " word", " after", " another"];
        let some = words.iter().map(|word| Bytes::from_static(word.as_bytes()));
        let small = packed(some.collect()).await;
        assert_eq!(small.len(), words.len() + 1);
        let mut decoder = Unpack::new(pieces(Vec::new())).unwrap();
        for (piece, word) in small.into_iter().zip(words) {
            decoder.waiting = Some(piece);
            assert_eq!(decoder.step().unwrap().unwrap(), word);
            assert_eq!(decoder.step().unwrap(), None);
        }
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
            "/.well-known/jwks.json",
            "/v1/api-keys",
            "/Pairing/start",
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
