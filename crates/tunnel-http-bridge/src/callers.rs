//! Handing an answer's compressed records to a caller that reads zstd itself.
//!
//! Each BODY_ZSTD record is a whole zstd frame, and one frame after another is
//! a valid body of the content coding `zstd` (RFC 8878, section 3.1). So the
//! relay passes the frames on as they came instead of expanding them, and says
//! so in the head. What the exit sent plain goes into frames that store it
//! uncompressed, twelve bytes longer.
//!
//! Only an answer that the exit itself may compress is passed on this way, so
//! a body that may hold a secret is as plain for the caller as in the tunnel.

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use tunnel_http_forward::{MIN_ZSTD_RAW_LEN, Method};

use crate::body_zstd::already_compressed;
use crate::private::{PrivateHead, is_event_stream, private_head};

/// Request extension: whether whoever sends this call reads zstd. A relay sets
/// it if it may answer so at all. [`BridgeConfig::with_body_zstd`](crate::BridgeConfig::with_body_zstd)
/// must be on as well.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerReadsZstd {
    Yes,
    /// The answer stays plain, but says that another caller may get another.
    No,
}

impl CallerReadsZstd {
    /// Whether a call's own `Accept-Encoding` names zstd and does not refuse it.
    /// `*` alone does not count: few who send it can read zstd.
    /// Nor does one that names it twice and refuses it once.
    #[must_use]
    pub fn of(headers: &HeaderMap) -> Self {
        let mut found = Self::No;
        for coding in headers
            .get_all(header::ACCEPT_ENCODING)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
        {
            let mut parts = coding.split(';').map(str::trim);
            if !parts
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("zstd"))
            {
                continue;
            }
            if parts.any(refuses) {
                return Self::No;
            }
            found = Self::Yes;
        }
        found
    }
}

/// `q=0` in any of its spellings, and every weight that is none.
fn refuses(parameter: &str) -> bool {
    parameter.split_once('=').is_some_and(|(name, weight)| {
        name.trim_end().eq_ignore_ascii_case("q")
            && !weight
                .trim_start()
                .parse::<f32>()
                .is_ok_and(|weight| weight > 0.0 && weight <= 1.0)
    })
}

/// Fields that speak of the exact bytes of the body. They would be wrong for
/// packed ones.
const ABOUT_THE_BYTES: [&str; 7] = [
    "content-range",
    "content-md5",
    "digest",
    "content-digest",
    "repr-digest",
    "signature",
    "signature-input",
];

/// Whether this answer may go to the caller packed.
fn may_pack(method: Method, status: u16, headers: &HeaderMap, declared: Option<u64>) -> bool {
    method != Method::Head
        && status == StatusCode::OK.as_u16()
        && declared.is_none_or(|length| length >= MIN_ZSTD_RAW_LEN as u64)
        && private_head(headers, declared) == PrivateHead::No
        && !headers.contains_key(header::CONTENT_ENCODING)
        && !already_compressed(headers)
        // Events are short, and each has to reach the caller at once.
        && !is_event_stream(headers)
        && !ABOUT_THE_BYTES.iter().any(|name| headers.contains_key(*name))
        && !no_transform(headers)
}

fn no_transform(headers: &HeaderMap) -> bool {
    lists(headers, header::CACHE_CONTROL, |it| {
        it.eq_ignore_ascii_case(b"no-transform")
    })
}

fn varies_by_coding(headers: &HeaderMap) -> bool {
    lists(headers, header::VARY, |it| {
        it == b"*" || it.eq_ignore_ascii_case(b"accept-encoding")
    })
}

/// Whether a member of a comma-separated field is `wanted`.
fn lists(headers: &HeaderMap, name: HeaderName, wanted: impl Fn(&[u8]) -> bool) -> bool {
    headers.get_all(name).iter().any(|value| {
        value
            .as_bytes()
            .split(|byte| *byte == b',')
            .any(|member| wanted(member.trim_ascii()))
    })
}

/// An answer that goes to the caller as zstd frames.
#[derive(Debug, Default)]
pub(crate) struct Packed {
    any: bool,
}

impl Packed {
    /// Decide from the head, and change the head to say so. The body's length
    /// is no longer known. A plain copy of an answer that could have gone out
    /// packed has the same `Vary`, or a cache would give it to everyone.
    pub(crate) fn begin(
        reads: CallerReadsZstd,
        method: Method,
        status: u16,
        headers: &mut HeaderMap,
        declared: Option<u64>,
    ) -> Option<Self> {
        if !may_pack(method, status, headers, declared) {
            return None;
        }
        if !varies_by_coding(headers) {
            headers.append(header::VARY, HeaderValue::from_static("accept-encoding"));
        }
        if reads == CallerReadsZstd::No {
            return None;
        }
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("zstd"));
        headers.remove(header::CONTENT_LENGTH);
        headers.remove(header::ACCEPT_RANGES);
        // The tag stands for the content and no longer for these bytes.
        if let Some(tag) = headers.get_mut(header::ETAG)
            && !tag.as_bytes().starts_with(b"W/")
            && let Ok(weak) = HeaderValue::from_bytes(&[b"W/", tag.as_bytes()].concat())
        {
            *tag = weak;
        }
        Some(Self::default())
    }

    /// A frame goes to the caller as it is.
    pub(crate) fn passed(&mut self) {
        self.any = true;
    }

    /// One plain piece, of at most one BODY payload, as a frame.
    pub(crate) fn store(&mut self, raw: &[u8]) -> Bytes {
        self.any = true;
        stored(raw)
    }

    /// What has to follow the last piece. Some readers take a body of no bytes
    /// at all for one that was cut off, so an empty one is an empty frame.
    pub(crate) fn end(&self) -> Option<Bytes> {
        (!self.any).then(|| stored(&[]))
    }
}

/// The magic, a frame header with four bytes of length and no checksum, and
/// one last block that is stored. A record is far below the 128 KiB a block
/// may hold.
fn stored(raw: &[u8]) -> Bytes {
    let len = raw.len() as u32;
    let size = len.to_le_bytes();
    let block = ((len << 3) | 1).to_le_bytes();
    let mut prefix = [0x28, 0xb5, 0x2f, 0xfd, 0xa0, 0, 0, 0, 0, 0, 0, 0];
    prefix[5..9].copy_from_slice(&size);
    prefix[9..].copy_from_slice(&block[..3]);
    let mut frame = Vec::with_capacity(prefix.len() + raw.len());
    frame.extend_from_slice(&prefix);
    frame.extend_from_slice(raw);
    Bytes::from(frame)
}

#[cfg(test)]
mod tests;
