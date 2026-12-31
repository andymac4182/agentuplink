//! RESP2 request packing and incremental reply framing.
//!
//! Keep one decoder per stream. Append to the same logical input until a complete
//! frame arrives. No pointer into the receive buffer survives a call.
#![forbid(unsafe_code)]

use crate::{Error, Value};
use bytes::{Buf, BytesMut};

mod encode;
pub(crate) use crate::fixture_codec::{Command, decimal_bytes};
pub(crate) use encode::command_len;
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

// A common top-level array contains equally sized bulk values. Keep its
// validated layout in the same space as a 64-bit count. The item limit
// fits u32 and only short bulk frames (at most 1007 bytes) set a stride.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ArrayLayout {
    count: u32,
    stride: u16,
    // Zero denotes null bulks. Otherwise the offset includes the length line.
    payload: u16,
}

impl ArrayLayout {
    fn mixed(count: u32) -> Self {
        Self {
            count,
            ..Self::default()
        }
    }

    pub fn pipeline(count: usize) -> Self {
        Self::mixed(u32::try_from(count).expect("bounded pipeline"))
    }

    // Only learn a layout from the first validated reply. Any mismatch
    // makes the whole group mixed forever, including across socket reads.
    #[inline]
    pub fn observe(&mut self, remaining: usize, frame: Frame<'_>, used: usize) -> bool {
        let first = remaining == self.count as usize;
        if !first && self.stride == 0 {
            return false;
        }
        let payload = match frame {
            Frame::Bulk(None) if used == 5 => 0,
            Frame::Bulk(Some(bytes)) if used <= 1007 => used - bytes.len() - 2,
            _ => {
                self.stride = 0;
                return false;
            }
        };
        if !matches!(payload, 0 | 4..=6)
            || (!first && (self.stride as usize != used || self.payload as usize != payload))
        {
            self.stride = 0;
            return false;
        }
        self.stride = used as u16;
        self.payload = payload as u16;
        true
    }

    // A byte-identical length line gives each following bulk the same
    // validated limits as the first. Stop before a different, incomplete
    // or malformed frame. The ordinary decoder must handle that next byte.
    #[inline]
    pub fn following(self, input: &[u8]) -> impl Iterator<Item = &[u8]> {
        let stride = self.stride as usize;
        let (first, rest) = input.split_at(stride);
        rest.chunks_exact(stride).take_while(move |cell| {
            let same = match self.payload {
                4 => cell.first_chunk::<4>() == first.first_chunk::<4>(),
                0 | 5 => cell.first_chunk::<5>() == first.first_chunk::<5>(),
                6 => cell.first_chunk::<6>() == first.first_chunk::<6>(),
                _ => unreachable!("validated short bulk"),
            };
            same && cell.ends_with(b"\r\n")
        })
    }

    #[inline]
    fn bulk(self, cell: &[u8]) -> Option<&[u8]> {
        (self.payload != 0).then(|| &cell[self.payload as usize..cell.len() - 2])
    }
}

/// A cursor over an already validated array. Cloning it never copies data.
#[derive(Clone, Copy, Debug)]
pub struct Elements<'a> {
    tail: &'a [u8],
    layout: ArrayLayout,
}

// The fast-path metadata does not change the identity of a borrowed reply.
impl PartialEq for Elements<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.layout.count == other.layout.count && self.tail == other.tail
    }
}

impl Eq for Elements<'_> {}

impl Frame<'_> {
    pub fn into_owned(self) -> Value {
        match self {
            Self::Simple(data) => Value::Simple(data.to_vec()),
            Self::Integer(number) => Value::Integer(number),
            Self::Bulk(data) => Value::Bulk(data.map(<[u8]>::to_vec)),
            Self::NullArray => Value::NullArray,
            Self::Array(items) if items.layout.stride != 0 => {
                let mut values = Vec::with_capacity(items.len());
                for cell in items.tail.chunks_exact(items.layout.stride as usize) {
                    values.push(Value::Bulk(items.layout.bulk(cell).map(<[u8]>::to_vec)));
                }
                Value::Array(values)
            }
            Self::Array(mut items) => own_array(&mut items.tail, items.layout.count as usize),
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
            Frame::Array(array) => own_array(tail, array.layout.count as usize),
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
    let (header, len) = crate::fixture_codec::short_bulk_header(input)?;
    let Some(len) = len else {
        return Some((Frame::Bulk(None), header));
    };
    let end = header + len;
    if PREFLIGHT && (len > maximum || input.get(end..end + 2)? != b"\r\n") {
        return None;
    }
    Some((Frame::Bulk(Some(input.get(header..end)?)), end + 2))
}

// Advance over complete words that contain neither CR nor LF. For a byte
// equal to the needle, XOR gives zero and subtracting one sets its high bit.
// We only skip a whole word when no byte matched. The scalar caller locates
// and validates the exact delimiter, irrespective of native byte order.
fn skip_line_words(bytes: &[u8]) -> usize {
    #[inline]
    fn contains(word: u64, needle: u8) -> bool {
        const ONES: u64 = u64::from_ne_bytes([1; 8]);
        const HIGH: u64 = u64::from_ne_bytes([0x80; 8]);
        let diff = word ^ u64::from_ne_bytes([needle; 8]);
        diff.wrapping_sub(ONES) & !diff & HIGH != 0
    }
    let mut rest = bytes;
    while let Some((chunk, tail)) = rest.split_first_chunk::<8>() {
        let word = u64::from_ne_bytes(*chunk);
        if contains(word, b'\r') || contains(word, b'\n') {
            break;
        }
        rest = tail;
    }
    bytes.len() - rest.len()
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
    array: ArrayLayout,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

impl Decoder {
    pub fn new(mut limits: Limits) -> Self {
        // Validate immutable limits once. A zero frame cap rejects all input.
        if !limits.is_valid() {
            limits.frame = 0;
        }
        Self {
            limits,
            stack: [0; STACK],
            depth: 0,
            items: 0,
            start: 0,
            search: 0,
            bulk_end: 0,
            array_start: 0,
            array: ArrayLayout::default(),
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
    #[inline]
    pub fn decode_ref<'a>(&mut self, src: &'a [u8]) -> Result<Option<(Frame<'a>, usize)>, Error> {
        let cap = self.limits.frame;
        if cap == 0 {
            return Err(Error::OutcomeUnknown);
        }
        let input = &src[..src.len().min(cap)];
        // A complete standalone bulk needs no incremental state.
        if self.start == 0
            && self.search == 0
            && self.limits.line >= 3
            && let Some(reply) = short_bulk::<true>(input, self.limits.bulk)
        {
            return Ok(Some(reply));
        }
        let result = self.scan(input)?;
        if result.is_some() {
            self.start = 0;
            self.items = 0;
        } else if src.len() >= cap {
            return Err(Error::OutcomeUnknown);
        }
        Ok(result)
    }

    // A matching length line has already passed all size and syntax checks.
    // Compare a fixed number of bytes, advance local cursors, and publish a
    // single checkpoint for the whole run. A short or changed cell is left
    // intact for the caller, which handles shorter final siblings as well.
    #[inline]
    fn scan_run<const HEADER: usize>(&mut self, src: &[u8]) -> Result<(), Error> {
        let stride = self.array.stride as usize;
        let expected = src[self.array_start..]
            .first_chunk::<HEADER>()
            .expect("validated first bulk header");
        let mut tail = &src[self.start..];
        let mut left = self.stack[0];
        while let Some((cell, rest)) = tail.split_at_checked(stride) {
            if cell.first_chunk::<HEADER>() != Some(expected) {
                break;
            }
            if !cell.ends_with(b"\r\n") {
                return Err(Error::OutcomeUnknown);
            }
            tail = rest;
            left -= 1;
            if left == 0 {
                break;
            }
        }
        self.start = src.len() - tail.len();
        self.stack[0] = left;
        Ok(())
    }

    fn scan<'a>(&mut self, src: &'a [u8]) -> Result<Option<(Frame<'a>, usize)>, Error> {
        loop {
            // A complete bulk header gives us an absolute wake-up position.
            if self.bulk_end != 0 {
                if self.bulk_end > src.len() {
                    return Ok(None);
                }
                // A mixed array needs only the end of an already checked
                // bulk. Its header and extent were validated before pausing.
                // Leave standalone values, first children and equal runs
                // to the ordinary paths that also derive their layout.
                if self.array.stride == 0 && self.depth != 0 && self.start != self.array_start {
                    if !src[..self.bulk_end].ends_with(b"\r\n") {
                        return Err(Error::OutcomeUnknown);
                    }
                    self.start = std::mem::take(&mut self.bulk_end);
                    self.search = 0;
                    if self.finished_array() {
                        break;
                    }
                    continue;
                }
            }
            if self.array.stride != 0 && self.start <= src.len() {
                self.bulk_end = 0;
                match self.array.payload {
                    4 => self.scan_run::<4>(src)?,
                    0 | 5 => self.scan_run::<5>(src)?,
                    6 => self.scan_run::<6>(src)?,
                    _ => unreachable!("short bulk length line"),
                }
                if self.stack[0] == 0 {
                    self.depth = 0;
                    break;
                }
                let stride = self.array.stride as usize;
                let tail = &src[self.start..];
                if tail.len() < stride {
                    let head = if self.array.payload == 0 {
                        5
                    } else {
                        self.array.payload as usize
                    };
                    let expected = &src[self.array_start..self.array_start + head];
                    if tail.starts_with(expected) {
                        if stride > self.limits.frame - self.start {
                            return Err(Error::OutcomeUnknown);
                        }
                        self.bulk_end = self.start + stride;
                        return Ok(None);
                    }
                    if expected.starts_with(tail) {
                        return Ok(None);
                    }
                }
                self.array = ArrayLayout::mixed(self.array.count);
            }
            let start = self.start;
            let Some(&tag) = src.get(start) else {
                return Ok(None);
            };
            if tag == b'$'
                && self.limits.line >= 3
                && let Some((header, len)) = crate::fixture_codec::short_bulk_header(&src[start..])
            {
                // The length line is complete even when the payload is
                // split. Preserve the exact wake-up boundary instead of
                // scanning and parsing the same decimal line again.
                let used = if let Some(n) = len {
                    if n > self.limits.bulk {
                        return Err(Error::OutcomeUnknown);
                    }
                    let span = header + n + 2;
                    let Some(cell) = src[start..].get(..span) else {
                        if span > self.limits.frame - start {
                            return Err(Error::OutcomeUnknown);
                        }
                        self.search = start + header - 2;
                        self.bulk_end = start + span;
                        return Ok(None);
                    };
                    if !cell.ends_with(b"\r\n") {
                        return Err(Error::OutcomeUnknown);
                    }
                    span
                } else {
                    header
                };
                if self.depth == 1 && self.array_start == start {
                    self.array.stride = used as u16;
                    self.array.payload = len.map_or(0, |_| header as u16);
                }
                self.search = 0;
                self.bulk_end = 0;
                self.start += used;
                if self.depth == 0 {
                    let data = len.map(|n| &src[start + header..start + header + n]);
                    return Ok(Some((Frame::Bulk(data), self.start)));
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
            // Keep short numeric headers on the scalar path. Never read a
            // word beyond the configured line limit, even on partial input.
            if matches!(tag, b'+' | b'-') {
                let stop = src.len().min(first.saturating_add(self.limits.line));
                if stop.saturating_sub(end) >= 8 {
                    end += skip_line_words(&src[end..stop]);
                }
            }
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
                            self.array = ArrayLayout::mixed(count as u32);
                        }
                        self.items += count;
                        self.stack[self.depth] = count as u32;
                        self.depth += 1;
                        continue;
                    }
                    Frame::Array(Elements {
                        tail: &[],
                        layout: ArrayLayout::default(),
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
            layout: std::mem::take(&mut self.array),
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
    let skipped = if matches!(tag, b'+' | b'-') && body.len() >= 8 {
        skip_line_words(body)
    } else {
        0
    };
    let n = skipped + body[skipped..].iter().position(|&b| b == b'\r')?;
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
            layout: ArrayLayout::mixed(u32::try_from(length(line).ok()?).ok()?),
        }),
        _ => return None,
    })
}

impl<'a> Iterator for Elements<'a> {
    type Item = Frame<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.layout.count = self.layout.count.checked_sub(1)?;
        if self.layout.stride != 0 {
            let (cell, rest) = self.tail.split_at(self.layout.stride as usize);
            self.tail = rest;
            return Some(Frame::Bulk(self.layout.bulk(cell)));
        }
        let mut frame = atom(&mut self.tail)?;
        if let Frame::Array(array) = &mut frame {
            // The parent span already ends at the last child's boundary.
            if self.layout.count == 0 {
                array.tail = std::mem::take(&mut self.tail);
                return Some(frame);
            }
            let first = self.tail;
            let mut left = array.layout.count;
            while left > 0 {
                left -= 1;
                if let Frame::Array(nested) = atom(&mut self.tail)? {
                    left += nested.layout.count;
                }
            }
            array.tail = &first[..first.len() - self.tail.len()];
        }
        Some(frame)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.layout.count as usize, Some(self.layout.count as usize))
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
    Array(ArrayLayout),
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
                Self::Array(items.layout)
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
            Self::Array(layout) => Frame::Array(Elements {
                tail: bytes,
                layout,
            }),
        }
    }
}

#[cfg(test)]
mod tests;
