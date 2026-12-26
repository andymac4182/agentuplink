//! The binary head of a request or an answer between relays.
//!
//! What the relays send each other is a small, fixed set: five routes and a
//! few header names. Those travel as one byte. Anything else travels as text,
//! so nothing that HTTP could say is lost.
//!
//! ```text
//! request:  method u8 (0 = text) | path u8 (0 = text) | headers
//! answer:   status u16           | headers
//! headers:  count u8, then for each: name u8 (0 = text) | value
//! text:     length u8 (names, methods) or u16 (paths, values), then bytes
//! ```

use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};

/// The largest head that this side writes or takes.
pub(in crate::peer) const MAX_HEAD: usize = 16 * 1024;

const METHODS: [Method; 2] = [Method::GET, Method::POST];

const PATHS: [&str; 5] = [
    "/internal/v1/device/control",
    "/internal/v1/device/data",
    "/internal/v1/streams",
    "/internal/v1/operations/status",
    "/internal/v1/health",
];

const NAMES: [HeaderName; 9] = [
    http::header::CONTENT_TYPE,
    HeaderName::from_static("x-agent-tunnel-admission"),
    HeaderName::from_static("x-agent-tunnel-execution"),
    HeaderName::from_static("x-agent-tunnel-error-code"),
    HeaderName::from_static("x-agent-tunnel-retryable"),
    HeaderName::from_static("x-agent-tunnel-retry-after-ms"),
    HeaderName::from_static("x-agent-tunnel-body-zstd"),
    HeaderName::from_static("x-agent-tunnel-grant-revision"),
    HeaderName::from_static("x-agent-tunnel-stream-profile"),
];

/// A head that does not follow the format, or is too large to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::peer) struct BadHead;

fn number<T: PartialEq>(known: &[T], value: &T) -> u8 {
    known
        .iter()
        .position(|one| one == value)
        .and_then(|place| u8::try_from(place + 1).ok())
        .unwrap_or(0)
}

fn put_short(out: &mut BytesMut, text: &[u8]) -> Result<(), BadHead> {
    out.put_u8(u8::try_from(text.len()).map_err(|_| BadHead)?);
    out.put_slice(text);
    Ok(())
}

fn put_long(out: &mut BytesMut, text: &[u8]) -> Result<(), BadHead> {
    out.put_u16(u16::try_from(text.len()).map_err(|_| BadHead)?);
    out.put_slice(text);
    Ok(())
}

fn put_headers(out: &mut BytesMut, headers: &HeaderMap) -> Result<(), BadHead> {
    out.put_u8(u8::try_from(headers.len()).map_err(|_| BadHead)?);
    for (name, value) in headers {
        let known = number(&NAMES, name);
        out.put_u8(known);
        if known == 0 {
            put_short(out, name.as_str().as_bytes())?;
        }
        put_long(out, value.as_bytes())?;
    }
    if out.len() > MAX_HEAD {
        return Err(BadHead);
    }
    Ok(())
}

pub(in crate::peer) fn encode_request(request: &Request<()>) -> Result<Bytes, BadHead> {
    let mut out = BytesMut::with_capacity(64);
    let method = number(&METHODS, request.method());
    out.put_u8(method);
    if method == 0 {
        put_short(&mut out, request.method().as_str().as_bytes())?;
    }
    let target = request
        .uri()
        .path_and_query()
        .map_or("/", |target| target.as_str());
    let path = number(&PATHS, &target);
    out.put_u8(path);
    if path == 0 {
        put_long(&mut out, target.as_bytes())?;
    }
    put_headers(&mut out, request.headers())?;
    Ok(out.freeze())
}

pub(in crate::peer) fn encode_answer(answer: &Response<()>) -> Result<Bytes, BadHead> {
    let mut out = BytesMut::with_capacity(16);
    out.put_u16(answer.status().as_u16());
    put_headers(&mut out, answer.headers())?;
    Ok(out.freeze())
}

/// Reads a head from the front of a slice. Every length is checked against
/// what is there before anything is copied.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], BadHead> {
        let (taken, rest) = self.0.split_at_checked(length).ok_or(BadHead)?;
        self.0 = rest;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, BadHead> {
        Ok(self.take(1)?[0])
    }

    fn short(&mut self) -> Result<&'a [u8], BadHead> {
        let length = self.byte()?;
        self.take(usize::from(length))
    }

    fn long(&mut self) -> Result<&'a [u8], BadHead> {
        let length = self.number()?;
        self.take(usize::from(length))
    }

    fn number(&mut self) -> Result<u16, BadHead> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn headers(&mut self) -> Result<HeaderMap, BadHead> {
        let count = usize::from(self.byte()?);
        // Two bytes of length at least for each: a count alone never sets
        // memory aside.
        if self.0.len() < 3 * count {
            return Err(BadHead);
        }
        let mut headers = HeaderMap::with_capacity(count);
        for _ in 0..count {
            let name = match self.byte()? {
                0 => HeaderName::from_bytes(self.short()?).map_err(|_| BadHead)?,
                known => NAMES.get(usize::from(known) - 1).ok_or(BadHead)?.clone(),
            };
            let value = HeaderValue::from_bytes(self.long()?).map_err(|_| BadHead)?;
            headers.append(name, value);
        }
        // What a later version adds after the headers is skipped.
        Ok(headers)
    }
}

pub(in crate::peer) fn decode_request(bytes: &[u8]) -> Result<Request<()>, BadHead> {
    let mut reader = Reader(bytes);
    let method = match reader.byte()? {
        0 => Method::from_bytes(reader.short()?).map_err(|_| BadHead)?,
        known => METHODS.get(usize::from(known) - 1).ok_or(BadHead)?.clone(),
    };
    let uri = match reader.byte()? {
        0 => Uri::try_from(reader.long()?).map_err(|_| BadHead)?,
        known => Uri::from_static(PATHS.get(usize::from(known) - 1).ok_or(BadHead)?),
    };
    let headers = reader.headers()?;
    let mut request = Request::new(());
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    Ok(request)
}

pub(in crate::peer) fn decode_answer(bytes: &[u8]) -> Result<Response<()>, BadHead> {
    let mut reader = Reader(bytes);
    let status = StatusCode::from_u16(reader.number()?).map_err(|_| BadHead)?;
    let headers = reader.headers()?;
    let mut answer = Response::new(());
    *answer.status_mut() = status;
    *answer.headers_mut() = headers;
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request<()> {
        Request::post("https://relay-b.test/internal/v1/streams")
            .header("content-type", "application/octet-stream")
            .header("x-agent-tunnel-body-zstd", "v1")
            .header("x-something-new", "yes")
            .body(())
            .expect("request")
    }

    #[test]
    fn heads_come_back_as_they_were() {
        let sent = request();
        let bytes = encode_request(&sent).expect("encoded");
        assert!(bytes.len() < 80, "{}", bytes.len());
        let read = decode_request(&bytes).expect("decoded");
        assert_eq!(read.method(), sent.method());
        assert_eq!(read.uri().path(), sent.uri().path());
        assert_eq!(read.headers(), sent.headers());

        let sent = Request::builder()
            .method("PURGE")
            .uri("/other?with=query")
            .body(())
            .expect("request");
        let read = decode_request(&encode_request(&sent).expect("encoded")).expect("decoded");
        assert_eq!((read.method(), read.uri()), (sent.method(), sent.uri()));

        let sent = Response::builder()
            .status(503)
            .header("x-agent-tunnel-admission", "capacity")
            .body(())
            .expect("answer");
        let read = decode_answer(&encode_answer(&sent).expect("encoded")).expect("decoded");
        assert_eq!(
            (read.status(), read.headers()),
            (sent.status(), sent.headers())
        );
    }

    #[test]
    fn cut_or_changed_heads_are_refused_and_never_panic() {
        let whole = encode_request(&request()).expect("encoded");
        for length in 0..whole.len() {
            assert!(decode_request(&whole[..length]).is_err(), "{length}");
        }
        // Every single-byte change either reads as something or is refused.
        for place in 0..whole.len() {
            for value in 0..=u8::MAX {
                let mut changed = whole.to_vec();
                changed[place] = value;
                let _ = decode_request(&changed);
                let _ = decode_answer(&changed);
            }
        }
        assert!(decode_answer(&[0, 0, 0]).is_err());
        // 255 headers promised, none there.
        assert!(decode_answer(&[0, 200, 255]).is_err());
    }
}
