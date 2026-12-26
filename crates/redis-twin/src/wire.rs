//! RESP2 request packing and incremental reply framing.
//!
//! Keep one decoder per stream. Append to the same logical input until a complete
//! frame arrives. No pointer into the receive buffer survives a call.
#![forbid(unsafe_code)]

use crate::{Error, Value};
use bytes::{Buf, BytesMut};

mod encode;
pub use encode::{pack, packed_len, packed_len_with};

pub const MAX_REQUEST: usize = 1 << 20;
pub const MAX_FRAME: usize = 2 << 20;
const STACK: usize = 64;

/// Wire sizes include framing. The line limit excludes the prefix and CRLF.
/// `items` is the sum of array lengths throughout one reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub request: usize,
    pub frame: usize,
    pub line: usize,
    pub items: usize,
    pub depth: usize,
    pub bulk: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            request: MAX_REQUEST,
            frame: MAX_FRAME,
            line: 4096,
            items: 8192,
            depth: 24,
            bulk: MAX_FRAME,
        }
    }
}

impl Limits {
    pub fn is_valid(&self) -> bool {
        self.request > 0
            && self.frame > 0
            && self.line > 0
            && self.items > 0
            && self.items <= u32::MAX as usize
            && self.depth <= STACK
    }
}

/// A complete reply borrowing only the input, including any nested values.
/// A rejection carries the short code only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Frame<'a> {
    Simple(&'a [u8]),
    Integer(i64),
    Bulk(Option<&'a [u8]>),
    NullArray,
    Array(Elements<'a>),
    Rejected(&'a [u8]),
}

/// A cursor over an already validated array. Cloning a cursor copies two
/// indices and a pointer, independent of the number of elements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Elements<'a> {
    tail: &'a [u8],
    count: usize,
}

impl Frame<'_> {
    pub fn into_owned(self) -> Value {
        match self {
            Self::Simple(data) => Value::Simple(data.to_vec()),
            Self::Integer(number) => Value::Integer(number),
            Self::Bulk(data) => Value::Bulk(data.map(<[u8]>::to_vec)),
            Self::NullArray => Value::NullArray,
            Self::Array(mut items) => own_array(&mut items.tail, items.count),
            Self::Rejected(code) => Value::Rejected(String::from_utf8_lossy(code).into_owned()),
        }
    }
}

// The scanner already bounded both depth and total item count. A borrowed
// child needs an independent end offset, but materializing the entire tree
// can leave one cursor positioned at the next sibling after each descent.
fn own_array(tail: &mut &[u8], count: usize) -> Value {
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        let child = atom(tail).expect("validated RESP2 array element");
        values.push(match child {
            Frame::Array(array) => own_array(tail, array.count),
            scalar => scalar.into_owned(),
        });
    }
    Value::Array(values)
}

// Short bulk headers occur in both singleton GETs and long arrays. Match
// the digits and their delimiter together. A miss (including a fragmented
// header or body) falls back to the incremental parser with its cursor intact.
// A child viewed after preflight already passed the trailer and size checks.
#[inline]
fn short_bulk<const PREFLIGHT: bool>(input: &[u8], maximum: usize) -> Option<(Frame<'_>, usize)> {
    let (header, len) = match input {
        [b'$', a, b, c, b'\r', b'\n', ..]
            if a.is_ascii_digit() && b.is_ascii_digit() && c.is_ascii_digit() =>
        {
            (
                6,
                usize::from(*a - b'0') * 100 + usize::from(*b - b'0') * 10 + usize::from(*c - b'0'),
            )
        }
        [b'$', b'-', b'1', b'\r', b'\n', ..] => return Some((Frame::Bulk(None), 5)),
        [b'$', a, b, b'\r', b'\n', ..] if a.is_ascii_digit() && b.is_ascii_digit() => {
            (5, usize::from(*a - b'0') * 10 + usize::from(*b - b'0'))
        }
        [b'$', a, b'\r', b'\n', ..] if a.is_ascii_digit() => (4, usize::from(*a - b'0')),
        _ => return None,
    };
    let end = header + len;
    if PREFLIGHT && (len > maximum || input.get(end..end + 2)? != b"\r\n") {
        return None;
    }
    Some((Frame::Bulk(Some(input.get(header..end)?)), end + 2))
}

// The wire permits a sign on integers. Array/bulk lengths have just one
// negative spelling, -1. Decimal fields never go through a String.
#[inline]
fn magnitude(digits: &[u8]) -> Result<u64, Error> {
    if digits.is_empty() {
        return Err(Error::OutcomeUnknown);
    }
    let mut n = 0_u64;
    for &b in digits {
        let digit = b.wrapping_sub(b'0');
        if digit > 9 {
            return Err(Error::OutcomeUnknown);
        }
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(digit)))
            .ok_or(Error::OutcomeUnknown)?;
    }
    Ok(n)
}

#[inline]
fn integer(text: &[u8]) -> Result<i64, Error> {
    let value = match text {
        [b'-', digits @ ..] => {
            let n = magnitude(digits)?;
            if n == (1_u64 << 63) {
                return Ok(i64::MIN);
            }
            return i64::try_from(n)
                .map(|n| -n)
                .map_err(|_| Error::OutcomeUnknown);
        }
        [b'+', digits @ ..] => magnitude(digits)?,
        _ => magnitude(text)?,
    };
    i64::try_from(value).map_err(|_| Error::OutcomeUnknown)
}

#[inline]
fn length(text: &[u8]) -> Result<usize, Error> {
    usize::try_from(magnitude(text)?).map_err(|_| Error::OutcomeUnknown)
}

#[inline]
fn rejection(line: &[u8]) -> &[u8] {
    let head = &line[..line.len().min(64)];
    head.split(u8::is_ascii_whitespace)
        .next()
        .unwrap_or_default()
}

/// One linear pass validates all limits before the first owned allocation.
/// `stack` records the remaining child counts. A bulk payload is never
/// scanned for delimiters, even when received one byte at a time.
pub struct Decoder {
    limits: Limits,
    stack: [u32; STACK],
    depth: usize,
    items: usize,
    start: usize,
    search: usize,
    bulk_end: usize,
    array_start: usize,
    array_len: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

impl Decoder {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            stack: [0; STACK],
            depth: 0,
            items: 0,
            start: 0,
            search: 0,
            bulk_end: 0,
            array_start: 0,
            array_len: 0,
        }
    }

    /// Decode one reply, advancing only on success. Server rejections are
    /// values at this level, so arrays retain their original shape.
    pub fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Value>, Error> {
        let Some((frame, consumed)) = self.decode_ref(src)? else {
            return Ok(None);
        };
        let value = frame.into_owned();
        src.advance(consumed);
        Ok(Some(value))
    }

    /// Return one borrowed reply and its exact wire length, leaving coalesced
    /// replies for a later call. After `None`, append more bytes without
    /// modifying the existing prefix. Discard the stream on a framing error.
    pub fn decode_ref<'a>(&mut self, src: &'a [u8]) -> Result<Option<(Frame<'a>, usize)>, Error> {
        let cap = self.limits.frame;
        if !self.limits.is_valid() {
            return Err(Error::OutcomeUnknown);
        }
        let result = self.scan(&src[..src.len().min(cap)])?;
        if result.is_some() {
            self.start = 0;
            self.items = 0;
        } else if src.len() >= cap {
            return Err(Error::OutcomeUnknown);
        }
        Ok(result)
    }

    fn scan<'a>(&mut self, src: &'a [u8]) -> Result<Option<(Frame<'a>, usize)>, Error> {
        loop {
            // A complete bulk header gives us an absolute wake-up position.
            if self.bulk_end > src.len() {
                return Ok(None);
            }
            let start = self.start;
            let Some(&tag) = src.get(start) else {
                return Ok(None);
            };
            if tag == b'$'
                && self.limits.line >= 3
                && let Some((item, used)) = short_bulk::<true>(&src[start..], self.limits.bulk)
            {
                self.search = 0;
                self.bulk_end = 0;
                self.start += used;
                if self.depth == 0 {
                    return Ok(Some((item, self.start)));
                }
                if self.finished_array() {
                    break;
                }
                continue;
            }
            if !matches!(tag, b'+' | b'-' | b':' | b'$' | b'*') {
                return Err(Error::OutcomeUnknown);
            }
            let first = start + 1;
            let mut end = self.search.max(first);
            while let Some(&byte) = src.get(end) {
                if byte == b'\r' {
                    break;
                }
                if byte == b'\n' || end - first == self.limits.line {
                    return Err(Error::OutcomeUnknown);
                }
                end += 1;
            }
            if end + 1 >= src.len() {
                self.search = end;
                return Ok(None);
            }
            if src[end + 1] != b'\n' {
                return Err(Error::OutcomeUnknown);
            }
            self.search = 0;
            let line = &src[first..end];
            self.start = end + 2;
            let item = match tag {
                b'+' => Frame::Simple(line),
                b'-' => Frame::Rejected(rejection(line)),
                b':' => Frame::Integer(integer(line)?),
                b'$' if line == b"-1" => Frame::Bulk(None),
                b'*' if line == b"-1" => Frame::NullArray,
                b'$' => {
                    let len = length(line)?;
                    let begin = self.start;
                    if len > self.limits.bulk || len > self.limits.frame - begin {
                        return Err(Error::OutcomeUnknown);
                    }
                    let last = begin + len;
                    if self.limits.frame - last < 2 {
                        return Err(Error::OutcomeUnknown);
                    }
                    if src.len() < last + 2 {
                        self.start = start;
                        self.search = end;
                        self.bulk_end = last + 2;
                        return Ok(None);
                    }
                    if &src[last..last + 2] != b"\r\n" {
                        return Err(Error::OutcomeUnknown);
                    }
                    self.bulk_end = 0;
                    self.start = last + 2;
                    Frame::Bulk(Some(&src[begin..last]))
                }
                b'*' => {
                    let count = length(line)?;
                    if self.depth == self.limits.depth
                        || count > self.limits.items - self.items
                        || count > (self.limits.frame - self.start) / 3
                    {
                        return Err(Error::OutcomeUnknown);
                    }
                    if count > 0 {
                        if self.depth == 0 {
                            self.array_start = self.start;
                            self.array_len = count;
                        }
                        self.items += count;
                        self.stack[self.depth] = count as u32;
                        self.depth += 1;
                        continue;
                    }
                    Frame::Array(Elements {
                        tail: &[],
                        count: 0,
                    })
                }
                _ => unreachable!(),
            };
            if self.depth == 0 {
                return Ok(Some((item, self.start)));
            }
            if self.finished_array() {
                break;
            }
        }
        let array = Elements {
            tail: &src[self.array_start..self.start],
            count: self.array_len,
        };
        Ok(Some((Frame::Array(array), self.start)))
    }

    // A complete child can also be the last element in several ancestors.
    #[inline]
    fn finished_array(&mut self) -> bool {
        while self.depth > 0 {
            let pending = &mut self.stack[self.depth - 1];
            *pending -= 1;
            if *pending > 0 {
                return false;
            }
            self.depth -= 1;
        }
        true
    }
}

// Array elements come from a fully scanned frame. Consume one atom, leaving
// the children of a nonempty array in the tail. Only visited atoms need
// decoding, so a short-circuiting caller never constructs the rest.
#[inline]
fn atom<'a>(tail: &mut &'a [u8]) -> Option<Frame<'a>> {
    #[cfg(test)]
    tests::ATOM_VISITS.set(tests::ATOM_VISITS.get() + 1);
    let input = *tail;
    let (&tag, body) = input.split_first()?;
    if tag == b'$'
        && let Some((item, used)) = short_bulk::<false>(input, usize::MAX)
    {
        *tail = input.get(used..)?;
        return Some(item);
    }
    let n = body.iter().position(|&b| b == b'\r')?;
    let line = &body[..n];
    let rest = body.get(n + 2..)?;
    *tail = rest;
    Some(match tag {
        b'+' => Frame::Simple(line),
        b'-' => Frame::Rejected(rejection(line)),
        b':' => Frame::Integer(integer(line).ok()?),
        b'$' if line == b"-1" => Frame::Bulk(None),
        b'*' if line == b"-1" => Frame::NullArray,
        b'$' => {
            let len = length(line).ok()?;
            let bytes = rest.get(..len)?;
            *tail = rest.get(len + 2..)?;
            Frame::Bulk(Some(bytes))
        }
        b'*' => Frame::Array(Elements {
            tail: &[],
            count: length(line).ok()?,
        }),
        _ => return None,
    })
}

impl<'a> Iterator for Elements<'a> {
    type Item = Frame<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.count = self.count.checked_sub(1)?;
        let mut frame = atom(&mut self.tail)?;
        if let Frame::Array(array) = &mut frame {
            // The parent span already ends at the last child's boundary.
            if self.count == 0 {
                array.tail = std::mem::take(&mut self.tail);
                return Some(frame);
            }
            let first = self.tail;
            let mut left = array.count;
            while left > 0 {
                left -= 1;
                if let Frame::Array(nested) = atom(&mut self.tail)? {
                    left += nested.count;
                }
            }
            array.tail = &first[..first.len() - self.tail.len()];
        }
        Some(frame)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.count, Some(self.count))
    }
}

impl ExactSizeIterator for Elements<'_> {}
impl std::iter::FusedIterator for Elements<'_> {}

// Only constructed from validated, complete frames. Save the contents of a
// scalar or the exact child span of an array, excluding coalesced neighbours.
#[derive(Clone, Copy)]
pub(crate) enum Layout {
    Simple,
    Integer(i64),
    NullBulk,
    Bulk,
    NullArray,
    Array(usize),
}

impl Layout {
    pub fn save(frame: Frame<'_>, buffer: &mut Vec<u8>) -> Self {
        debug_assert!(buffer.is_empty());
        match frame {
            Frame::Simple(bytes) => {
                buffer.extend_from_slice(bytes);
                Self::Simple
            }
            Frame::Integer(n) => Self::Integer(n),
            Frame::Bulk(None) => Self::NullBulk,
            Frame::Bulk(Some(bytes)) => {
                buffer.extend_from_slice(bytes);
                Self::Bulk
            }
            Frame::NullArray => Self::NullArray,
            Frame::Array(items) => {
                buffer.extend_from_slice(items.tail);
                Self::Array(items.count)
            }
            Frame::Rejected(_) => unreachable!("top-level rejection belongs to the caller"),
        }
    }

    pub fn view(self, bytes: &[u8]) -> Frame<'_> {
        match self {
            Self::Simple => Frame::Simple(bytes),
            Self::Integer(n) => Frame::Integer(n),
            Self::NullBulk => Frame::Bulk(None),
            Self::Bulk => Frame::Bulk(Some(bytes)),
            Self::NullArray => Frame::NullArray,
            Self::Array(count) => Frame::Array(Elements { tail: bytes, count }),
        }
    }
}

#[cfg(test)]
mod tests;
