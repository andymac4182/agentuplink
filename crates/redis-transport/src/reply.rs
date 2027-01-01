//! Where an answer ends, and what is in it.
//!
//! An answer stays the bytes that Redis sent.  [`Scanner`] checks them as they
//! arrive and finds the end without reserving anything, so an answer never
//! takes more memory than it has bytes.  [`Value`] then reads them in place.

use crate::error::{ErrorLine, Violation};

#[path = "reply/allowance.rs"]
mod allowance;
pub(crate) use allowance::LEAST;

#[cfg(test)]
mod budget;

/// Deepest nesting the scanner can follow.
const DEPTH: usize = 32;

/// What one answer may have, a pipeline's answers taken together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyLimits {
    /// All bytes on the wire, which is also the most memory it takes.
    pub bytes: usize,
    /// The longest status or error line.
    pub line: usize,
    /// How deep arrays lie in arrays, 32 at most.
    pub depth: usize,
    /// All values, arrays included.
    pub values: usize,
}

impl Default for ReplyLimits {
    fn default() -> Self {
        Self {
            bytes: 64 * 1024 * 1024,
            line: 64 * 1024,
            depth: 16,
            values: 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Of {
    Integer,
    Bulk,
    Array,
}

/// What the next byte belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Marker,
    Number {
        of: Of,
        sign: Option<u8>,
        digits: u8,
        value: u64,
    },
    /// The line feed after a number.
    NumberEnd {
        of: Of,
        negative: bool,
        value: u64,
    },
    Text {
        left: usize,
    },
    TextEnd,
    Body {
        left: usize,
    },
    BodyReturn,
    BodyEnd,
}

/// What a piece of input did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scan {
    /// The answer ends after so many bytes of the piece.
    Whole(usize),
    /// All of the piece belongs to it, and it goes on.
    More,
}

/// Follows one answer after the other through any split of the bytes.
pub(crate) struct Scanner {
    limits: ReplyLimits,
    bytes: usize,
    values: usize,
    /// Values still to come in each open array.
    open: [u32; DEPTH],
    depth: usize,
    state: State,
}

impl Scanner {
    pub(crate) fn new(limits: ReplyLimits) -> Self {
        let limits = ReplyLimits {
            depth: limits.depth.min(DEPTH),
            values: limits.values.min(u32::MAX as usize),
            ..limits
        };
        Self {
            limits,
            bytes: limits.bytes,
            values: limits.values,
            open: [0; DEPTH],
            depth: 0,
            state: State::Marker,
        }
    }

    /// The next answer has the whole budget again.
    pub(crate) fn renew(&mut self) {
        self.bytes = self.limits.bytes;
        self.values = self.limits.values;
    }

    /// The most bytes an answer may have.
    pub(crate) fn limit(&self) -> usize {
        self.limits.bytes
    }

    /// Exact lower bound on wire bytes still required to finish the current
    /// top-level value. Never overestimates.
    pub(crate) fn min_remaining(&self) -> usize {
        let open_siblings = self.open[..self.depth].iter().fold(0usize, |acc, &left| {
            acc.saturating_add((left as usize).saturating_sub(1).saturating_mul(LEAST))
        });
        let current = match self.state {
            State::Marker => {
                if self.depth > 0 {
                    LEAST
                } else {
                    0
                }
            }
            State::Number { digits, .. } => usize::from(digits == 0) + 2,
            State::NumberEnd { .. } | State::TextEnd | State::BodyEnd => 1,
            State::Text { .. } | State::BodyReturn => 2,
            State::Body { left } => left.saturating_add(2),
        };
        current.saturating_add(open_siblings)
    }

    /// What the answer that has begun still lacks: the rest of its text, and
    /// for each value to come in the inner list as much as those before it
    /// had on average.  A guess, and never more than the limit.
    pub(crate) fn likely_left(&self) -> usize {
        let body = match self.state {
            State::Body { left } => left + 2,
            _ => 0,
        };
        let rest = self.depth.checked_sub(1).map_or(0, |inner| {
            let left = self.open[inner] as usize - 1;
            let had = self.limits.bytes - self.bytes + body;
            let whole = self.limits.values - self.values;
            let whole = whole.saturating_sub(left).max(1);
            left.saturating_mul(had.div_ceil(whole))
        });
        body.saturating_add(rest).min(self.bytes)
    }

    /// `owed` counts this reply and the remaining top-level replies of
    /// the same request. Nested elements and later callers do not count.
    pub(crate) fn scan(&mut self, input: &[u8], owed: usize) -> Result<Scan, Violation> {
        debug_assert!(owed > 0);
        // An invalid byte outside this request's budget must not change
        // the error just because it arrived in the same read.
        let input = &input[..input.len().min(self.bytes)];
        if self.state != State::Marker {
            return self.scan_slow(input, owed);
        }
        if self.depth == 0 && !input.is_empty() {
            let first = input[0];
            if first == b'$' {
                if let Some(end) = scan_short_bulk_end(input, 0) {
                    self.values = self.values.checked_sub(1).ok_or(Violation::Limit)?;
                    return self.whole(end, owed);
                }
            } else if first == b'+'
                && input.len() >= 5
                && input[1] == b'O'
                && input[2] == b'K'
                && input[3] == b'\r'
                && input[4] == b'\n'
                && self.limits.line >= 2
            {
                self.values = self.values.checked_sub(1).ok_or(Violation::Limit)?;
                return self.whole(5, owed);
            }
        }
        self.scan_fast(input, owed)
    }

    #[inline(never)]
    fn scan_fast(&mut self, input: &[u8], owed: usize) -> Result<Scan, Violation> {
        let mut at = 0usize;
        let mut depth = self.depth;
        let mut open_top = if depth == 0 { 0 } else { self.open[depth - 1] };
        let rem_bytes = self.bytes;
        let mut rem_values = self.values;

        while at < input.len() {
            if depth > 0 && open_top > 0 {
                while at < input.len() {
                    let end = match input[at] {
                        b'$' => {
                            let Some(end) = scan_short_bulk_end(input, at) else {
                                return self.scan_slow_from(
                                    input, at, owed, rem_bytes, rem_values, depth, open_top,
                                );
                            };
                            end
                        }
                        b':' => {
                            let Some(end) = scan_short_integer_end(input, at) else {
                                return self.scan_slow_from(
                                    input, at, owed, rem_bytes, rem_values, depth, open_top,
                                );
                            };
                            end
                        }
                        _ => break,
                    };

                    at = end;
                    if open_top > 1 {
                        open_top -= 1;
                        continue;
                    }
                    if depth == 1 {
                        return self.whole_local(at, owed, rem_bytes, rem_values, 0);
                    }
                    if finish_value(&self.open, &mut depth, &mut open_top) {
                        return self.whole_local(at, owed, rem_bytes, rem_values, depth);
                    }
                    if depth == 0 {
                        break;
                    }
                }
            }
            if at == input.len() {
                break;
            }

            if depth == 0 {
                rem_values = rem_values.checked_sub(1).ok_or(Violation::Limit)?;
            }

            match input[at] {
                b'$' => {
                    if let Some(end) = scan_short_bulk_end(input, at) {
                        at = end;
                        if finish_value(&self.open, &mut depth, &mut open_top) {
                            return self.whole_local(at, owed, rem_bytes, rem_values, depth);
                        }
                        continue;
                    }
                    return self
                        .scan_slow_from(input, at, owed, rem_bytes, rem_values, depth, open_top);
                }
                b':' => {
                    let Some(end) = scan_short_integer_end(input, at) else {
                        return self.scan_slow_from(
                            input, at, owed, rem_bytes, rem_values, depth, open_top,
                        );
                    };
                    at = end;
                    if finish_value(&self.open, &mut depth, &mut open_top) {
                        return self.whole_local(at, owed, rem_bytes, rem_values, depth);
                    }
                    continue;
                }
                b'*' => {
                    let Some(next) = input.get(at + 1).copied() else {
                        return self.scan_slow_from(
                            input, at, owed, rem_bytes, rem_values, depth, open_top,
                        );
                    };
                    let first_digit = next.wrapping_sub(b'0');
                    if first_digit < 10 {
                        let Some((count, header_end)) =
                            scan_short_len_after_first(input, at + 1, first_digit)
                        else {
                            return self.scan_slow_from(
                                input, at, owed, rem_bytes, rem_values, depth, open_top,
                            );
                        };
                        let Ok(count) = fits_local(rem_bytes, count as u64, LEAST, header_end)
                        else {
                            return self.scan_slow_from(
                                input, at, owed, rem_bytes, rem_values, depth, open_top,
                            );
                        };
                        if depth >= self.limits.depth {
                            return self.scan_slow_from(
                                input, at, owed, rem_bytes, rem_values, depth, open_top,
                            );
                        }
                        let Some(next_values) = rem_values.checked_sub(count) else {
                            return self.scan_slow_from(
                                input, at, owed, rem_bytes, rem_values, depth, open_top,
                            );
                        };
                        rem_values = next_values;
                        at = header_end;
                        if count > 0 {
                            let child_open = count as u32;
                            if depth > 0 {
                                self.open[depth - 1] = open_top;
                            }
                            self.open[depth] = child_open;
                            depth += 1;
                            open_top = child_open;
                            continue;
                        }
                        if finish_value(&self.open, &mut depth, &mut open_top) {
                            return self.whole_local(at, owed, rem_bytes, rem_values, depth);
                        }
                        continue;
                    }
                    if next == b'-' && input.get(at + 1..at + 5) == Some(&b"-1\r\n"[..]) {
                        at += 5;
                        if finish_value(&self.open, &mut depth, &mut open_top) {
                            return self.whole_local(at, owed, rem_bytes, rem_values, depth);
                        }
                        continue;
                    }
                    return self
                        .scan_slow_from(input, at, owed, rem_bytes, rem_values, depth, open_top);
                }
                b'+' | b'-' => {
                    let start = at + 1;
                    let mut end = start;
                    while end < input.len() && !matches!(input[end], b'\r' | b'\n') {
                        end += 1;
                    }
                    let length = end - start;
                    if length > self.limits.line {
                        return Err(Violation::Limit);
                    }
                    if end < input.len()
                        && input[end] == b'\r'
                        && input.get(end + 1) == Some(&b'\n')
                    {
                        at = end + 2;
                        if finish_value(&self.open, &mut depth, &mut open_top) {
                            return self.whole_local(at, owed, rem_bytes, rem_values, depth);
                        }
                        continue;
                    }
                    return self
                        .scan_slow_from(input, at, owed, rem_bytes, rem_values, depth, open_top);
                }
                _ => return Err(Violation::Syntax),
            }
        }

        if at >= rem_bytes {
            return Err(Violation::Limit);
        }
        self.state = State::Marker;
        self.bytes = rem_bytes - at;
        self.values = rem_values;
        self.depth = depth;
        if depth > 0 {
            self.open[depth - 1] = open_top;
        }
        Ok(Scan::More)
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn scan_slow_from(
        &mut self,
        input: &[u8],
        at: usize,
        owed: usize,
        rem_bytes: usize,
        mut rem_values: usize,
        depth: usize,
        open_top: u32,
    ) -> Result<Scan, Violation> {
        if depth == 0 {
            rem_values += 1;
        }
        self.bytes = rem_bytes - at;
        self.values = rem_values;
        self.depth = depth;
        if depth > 0 {
            self.open[depth - 1] = open_top;
        }
        self.state = State::Marker;
        match self.scan_slow(&input[at..], owed)? {
            Scan::Whole(end) => Ok(Scan::Whole(at + end)),
            Scan::More => Ok(Scan::More),
        }
    }

    #[cold]
    #[inline(never)]
    fn scan_slow(&mut self, input: &[u8], owed: usize) -> Result<Scan, Violation> {
        let input = &input[..input.len().min(self.bytes)];
        let mut state = self.state;
        let mut at = 0;
        let mut depth = self.depth;
        let mut open_top = if depth == 0 { 0 } else { self.open[depth - 1] };
        let rem_bytes = self.bytes;
        let mut rem_values = self.values;
        while at < input.len() {
            let byte = input[at];
            match state {
                State::Marker => {
                    if depth == 0 {
                        rem_values = rem_values.checked_sub(1).ok_or(Violation::Limit)?;
                    }
                    at += 1;
                    state = match byte {
                        b'$' => State::Number {
                            of: Of::Bulk,
                            sign: None,
                            digits: 0,
                            value: 0,
                        },
                        b':' => State::Number {
                            of: Of::Integer,
                            sign: None,
                            digits: 0,
                            value: 0,
                        },
                        b'*' => State::Number {
                            of: Of::Array,
                            sign: None,
                            digits: 0,
                            value: 0,
                        },
                        b'+' | b'-' => State::Text {
                            left: self.limits.line,
                        },
                        _ => return Err(Violation::Syntax),
                    };
                }
                State::Number {
                    of,
                    mut sign,
                    mut digits,
                    mut value,
                } => {
                    let mut next = byte;
                    loop {
                        match next {
                            b'0'..=b'9' if digits < 19 => {
                                // A padded integer can have more than 19 bytes but at most 19 significant digits.
                                if of == Of::Integer && value == 0 {
                                    digits = 0;
                                }
                                value = value * 10 + u64::from(next - b'0');
                                digits += 1;
                            }
                            b'\r' if digits > 0 => {
                                at += 1;
                                state = State::NumberEnd {
                                    of,
                                    negative: sign == Some(b'-'),
                                    value,
                                };
                                break;
                            }
                            b'-' | b'+'
                                if sign.is_none()
                                    && digits == 0
                                    && (next == b'-' || of == Of::Integer) =>
                            {
                                sign = Some(next)
                            }
                            _ => return Err(Violation::Syntax),
                        }
                        at += 1;
                        let Some(&next_byte) = input.get(at) else {
                            state = State::Number {
                                of,
                                sign,
                                digits,
                                value,
                            };
                            break;
                        };
                        next = next_byte;
                    }
                }
                State::NumberEnd {
                    of,
                    negative,
                    value,
                } => {
                    if byte != b'\n' {
                        return Err(Violation::Framing);
                    }
                    at += 1;
                    let ended = match (of, negative, value) {
                        (Of::Integer, false, _) if i64::try_from(value).is_ok() => true,
                        (Of::Integer, true, _) if 0_i64.checked_sub_unsigned(value).is_some() => {
                            true
                        }
                        (Of::Bulk | Of::Array, true, 1) => true,
                        (Of::Bulk, false, _) => {
                            let overhead = at.checked_add(2).ok_or(Violation::Limit)?;
                            let left = fits_local(rem_bytes, value, 1, overhead)?;
                            state = if left == 0 {
                                State::BodyReturn
                            } else {
                                State::Body { left }
                            };
                            false
                        }
                        (Of::Array, false, _) => {
                            let count = fits_local(rem_bytes, value, LEAST, at)?;
                            if depth >= self.limits.depth {
                                return Err(Violation::Limit);
                            }
                            rem_values = rem_values.checked_sub(count).ok_or(Violation::Limit)?;
                            if count > 0 {
                                let child_open =
                                    u32::try_from(count).map_err(|_| Violation::Limit)?;
                                if depth > 0 {
                                    self.open[depth - 1] = open_top;
                                }
                                self.open[depth] = child_open;
                                depth += 1;
                                open_top = child_open;
                                state = State::Marker;
                            }
                            count == 0
                        }
                        _ => return Err(Violation::Syntax),
                    };
                    if ended {
                        if finish_value(&self.open, &mut depth, &mut open_top) {
                            return self.whole_local(at, owed, rem_bytes, rem_values, depth);
                        }
                        state = State::Marker;
                    }
                }
                State::Text { left } => {
                    let rest = &input[at..];
                    let end = line_ending(rest);
                    let left = left.checked_sub(end).ok_or(Violation::Limit)?;
                    at += end;
                    state = match input.get(at) {
                        None => State::Text { left },
                        Some(b'\r') => {
                            at += 1;
                            State::TextEnd
                        }
                        Some(_) => return Err(Violation::Framing),
                    };
                }
                State::Body { left } => {
                    let here = left.min(input.len() - at);
                    at += here;
                    state = if here == left {
                        State::BodyReturn
                    } else {
                        State::Body { left: left - here }
                    };
                }
                State::BodyReturn => {
                    if byte != b'\r' {
                        return Err(Violation::Framing);
                    }
                    at += 1;
                    state = State::BodyEnd;
                }
                State::BodyEnd | State::TextEnd => {
                    if byte != b'\n' {
                        return Err(Violation::Framing);
                    }
                    at += 1;
                    if finish_value(&self.open, &mut depth, &mut open_top) {
                        return self.whole_local(at, owed, rem_bytes, rem_values, depth);
                    }
                    state = State::Marker;
                }
            }
        }
        if at >= rem_bytes {
            return Err(Violation::Limit);
        }
        self.state = state;
        self.bytes = rem_bytes - at;
        self.values = rem_values;
        self.depth = depth;
        if depth > 0 {
            self.open[depth - 1] = open_top;
        }
        Ok(Scan::More)
    }

    /// One value more is whole.  Says whether that ends the answer.
    #[inline(always)]
    fn whole(&mut self, at: usize, owed: usize) -> Result<Scan, Violation> {
        self.state = State::Marker;
        self.bytes = self.bytes.checked_sub(at).ok_or(Violation::Limit)?;
        if !allowance::fits_later_replies(owed, self.bytes, self.values) {
            return Err(Violation::Limit);
        }
        Ok(Scan::Whole(at))
    }

    #[inline(always)]
    fn whole_local(
        &mut self,
        at: usize,
        owed: usize,
        rem_bytes: usize,
        rem_values: usize,
        depth: usize,
    ) -> Result<Scan, Violation> {
        self.bytes = rem_bytes;
        self.values = rem_values;
        self.depth = depth;
        self.whole(at, owed)
    }
}

#[inline(always)]
fn fits_local(
    rem_bytes: usize,
    count: u64,
    size: usize,
    overhead: usize,
) -> Result<usize, Violation> {
    allowance::declared_items(rem_bytes, count, size, overhead).ok_or(Violation::Limit)
}

#[inline(always)]
fn scan_short_len_after_first(
    input: &[u8],
    start: usize,
    first_digit: u8,
) -> Option<(usize, usize)> {
    if first_digit == 0 {
        return (input.get(start + 1) == Some(&b'\r') && input.get(start + 2) == Some(&b'\n'))
            .then_some((0, start + 3));
    }

    let mut end = start + 1;
    let mut number = usize::from(first_digit);
    let mut digits = 1usize;
    loop {
        let byte = *input.get(end)?;
        let digit = byte.wrapping_sub(b'0');
        if digit < 10 {
            if digits == 7 {
                return None;
            }
            number = number * 10 + usize::from(digit);
            digits += 1;
            end += 1;
        } else if byte == b'\r' && input.get(end + 1) == Some(&b'\n') {
            return Some((number, end + 2));
        } else {
            return None;
        }
    }
}

#[inline(always)]
fn scan_short_bulk_end(input: &[u8], at: usize) -> Option<usize> {
    let next = *input.get(at + 1)?;
    let first_digit = next.wrapping_sub(b'0');
    if first_digit < 10 {
        let (body, header_end) = scan_short_len_after_first(input, at + 1, first_digit)?;
        if input.len() - header_end < body + 2 {
            return None;
        }
        let body_end = header_end + body;
        if input[body_end] == b'\r' && input[body_end + 1] == b'\n' {
            return Some(body_end + 2);
        }
        return None;
    }
    if next == b'-' && input.get(at + 1..at + 5) == Some(&b"-1\r\n"[..]) {
        return Some(at + 5);
    }
    None
}

#[inline(always)]
fn scan_short_integer_end(input: &[u8], at: usize) -> Option<usize> {
    let mut end = at + 1;
    if input.get(end) == Some(&b'-') {
        end += 1;
    }
    let mut digits = 0usize;
    loop {
        let byte = *input.get(end)?;
        let digit = byte.wrapping_sub(b'0');
        if digit < 10 {
            if digits == 0
                && digit == 0
                && input
                    .get(end + 1)
                    .is_some_and(|next| next.wrapping_sub(b'0') < 10)
            {
                return None;
            }
            if digits == 18 {
                return None;
            }
            digits += 1;
            end += 1;
        } else if byte == b'\r' && digits > 0 && input.get(end + 1) == Some(&b'\n') {
            return Some(end + 2);
        } else {
            return None;
        }
    }
}

#[inline(always)]
fn finish_value(open: &[u32; DEPTH], depth: &mut usize, open_top: &mut u32) -> bool {
    if *depth == 0 {
        return true;
    }
    *open_top -= 1;
    if *open_top > 0 {
        return false;
    }
    loop {
        *depth -= 1;
        if *depth == 0 {
            *open_top = 0;
            return true;
        }
        *open_top = open[*depth - 1] - 1;
        if *open_top > 0 {
            return false;
        }
    }
}

#[inline]
fn line_ending(bytes: &[u8]) -> usize {
    if bytes.len() < 8 {
        return bytes
            .iter()
            .position(|byte| matches!(byte, b'\r' | b'\n'))
            .unwrap_or(bytes.len());
    }
    let (chunks, tail) = bytes.as_chunks::<8>();
    for (index, chunk) in chunks.iter().enumerate() {
        let word = u64::from_ne_bytes(*chunk);
        let cr = zero_byte_mask(word ^ 0x0d0d_0d0d_0d0d_0d0d);
        let lf = zero_byte_mask(word ^ 0x0a0a_0a0a_0a0a_0a0a);
        let hits = cr | lf;
        if hits != 0 {
            let byte = if cfg!(target_endian = "little") {
                hits.trailing_zeros() / 8
            } else {
                hits.leading_zeros() / 8
            };
            let byte = usize::try_from(byte).expect("byte index fits usize");
            if matches!(chunk[byte], b'\r' | b'\n') {
                return index * 8 + byte;
            }
            if let Some(byte) = chunk
                .iter()
                .position(|value| matches!(value, b'\r' | b'\n'))
            {
                return index * 8 + byte;
            }
        }
    }
    chunks.len() * 8
        + tail
            .iter()
            .position(|byte| matches!(byte, b'\r' | b'\n'))
            .unwrap_or(tail.len())
}

#[inline]
fn zero_byte_mask(value: u64) -> u64 {
    value.wrapping_sub(0x0101_0101_0101_0101) & !value & 0x8080_8080_8080_8080
}

/// A value of an answer, read where it lies.
///
/// `Debug` shows shapes and sizes and never the content, which can be a
/// credential or a customer's data.
#[derive(Clone, Copy)]
pub enum Value<'a> {
    /// A status line such as `OK`.
    Status(&'a [u8]),
    Integer(i64),
    Bulk(&'a [u8]),
    /// A missing value, `$-1`.
    Null,
    /// A missing list, `*-1`: an `EXEC` whose watched key changed, or a
    /// blocking read that ran out of time.  An empty list is an [`Array`]
    /// without values.
    ///
    /// [`Array`]: Value::Array
    NullArray,
    Array(Values<'a>),
    /// A command inside a pipeline, a transaction or a script's answer that
    /// Redis refused.  The others beside it stand.
    Error(ErrorLine<'a>),
}

/// The values of an array or of a pipeline, in order.
#[derive(Clone, Copy)]
pub struct Values<'a> {
    rest: &'a [u8],
    left: usize,
}

impl<'a> Values<'a> {
    /// `count` whole values that a [`Scanner`] has passed.
    #[inline]
    pub(crate) fn new(scanned: &'a [u8], count: usize) -> Self {
        Self {
            rest: scanned,
            left: count,
        }
    }

    #[inline]
    pub(crate) fn remaining_len(&self) -> usize {
        self.rest.len()
    }

    #[inline]
    pub(crate) fn is_exhausted(&self) -> bool {
        self.left == 0 && self.rest.is_empty()
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.left
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.left == 0
    }

    #[inline(never)]
    fn next_array(&mut self) -> Option<Value<'a>> {
        let bytes = self.rest;
        let rest = bytes.get(1..)?;
        let mut at = 0usize;
        let mut count = 0usize;
        while let Some(&b) = rest.get(at) {
            let d = b.wrapping_sub(b'0');
            if d < 10 {
                if at == 7 {
                    return self.next_slow();
                }
                count = count * 10 + usize::from(d);
                at += 1;
            } else {
                if b == b'\r' && at > 0 && rest.get(at + 1) == Some(&b'\n') {
                    let after = at + 3;
                    let values = Values {
                        rest: &bytes[after..],
                        left: count,
                    };
                    let left = self.left.checked_sub(1)?;
                    if left == 0 {
                        self.left = 0;
                        return Some(Value::Array(values));
                    }
                    let end = after.checked_add(length(values)?)?;
                    self.rest = bytes.get(end..)?;
                    self.left = left;
                    return Some(Value::Array(values));
                }
                break;
            }
        }
        self.next_slow()
    }

    #[inline(never)]
    fn next_slow(&mut self) -> Option<Value<'a>> {
        let left = self.left.checked_sub(1)?;
        let (value, end) = read(self.rest)?;
        if matches!(value, Value::Array(_)) && left == 0 {
            self.left = left;
            return Some(value);
        }
        let end = match value {
            Value::Array(values) => end.checked_add(length(values)?)?,
            _ => end,
        };
        let rest = self.rest.get(end..)?;
        self.left = left;
        self.rest = rest;
        Some(value)
    }
}

impl<'a> Iterator for Values<'a> {
    type Item = Value<'a>;

    #[inline]
    fn next(&mut self) -> Option<Value<'a>> {
        if self.left == 0 {
            return None;
        }
        let bytes = self.rest;
        match *bytes.first()? {
            b'$' => {
                let rest = &bytes[1..];
                if rest.starts_with(b"-1\r\n") {
                    self.left -= 1;
                    self.rest = &bytes[5..];
                    return Some(Value::Null);
                }
                let mut at = 0usize;
                let mut len = 0usize;
                while let Some(&b) = rest.get(at) {
                    let d = b.wrapping_sub(b'0');
                    if d < 10 {
                        if at == 7 {
                            return self.next_slow();
                        }
                        len = len * 10 + usize::from(d);
                        at += 1;
                    } else {
                        if b == b'\r' && at > 0 && rest.get(at + 1) == Some(&b'\n') {
                            let after = at + 3;
                            let body_end = after + len;
                            let end = body_end + 2;
                            if end <= bytes.len() {
                                self.left -= 1;
                                self.rest = &bytes[end..];
                                return Some(Value::Bulk(&bytes[after..body_end]));
                            }
                        }
                        break;
                    }
                }
                self.next_slow()
            }
            b':' => {
                let rest = &bytes[1..];
                let (negative, mut at) = match rest.first().copied() {
                    Some(b'-') => (true, 1usize),
                    Some(b'0'..=b'9') => (false, 0usize),
                    _ => return self.next_slow(),
                };
                let start = at;
                let mut mag = 0u64;
                while let Some(&b) = rest.get(at) {
                    let d = b.wrapping_sub(b'0');
                    if d < 10 {
                        if at - start == 18 {
                            return self.next_slow();
                        }
                        mag = mag * 10 + u64::from(d);
                        at += 1;
                    } else {
                        if b == b'\r' && at > start && rest.get(at + 1) == Some(&b'\n') {
                            let value = if negative { -(mag as i64) } else { mag as i64 };
                            self.left -= 1;
                            self.rest = &bytes[at + 3..];
                            return Some(Value::Integer(value));
                        }
                        break;
                    }
                }
                self.next_slow()
            }
            b'*' => self.next_array(),
            _ => self.next_slow(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

impl ExactSizeIterator for Values<'_> {}

/// How many bytes these values take, with all that is in them.
#[inline]
fn length(values: Values<'_>) -> Option<usize> {
    let rest = values.rest;
    let (mut left, mut at) = (values.left, 0usize);
    while left > 0 {
        left -= 1;
        let marker = *rest.get(at)?;
        match marker {
            b':' | b'+' | b'-' => {
                let mut pos = at + 1;
                while pos < rest.len() && rest[pos] != b'\n' {
                    pos += 1;
                }
                if pos == rest.len() {
                    return None;
                }
                at = pos + 1;
            }
            b'$' | b'*' => {
                let (negative, number, after) = {
                    let mut end = at + 1;
                    if rest
                        .get(end)
                        .is_some_and(|byte| byte.wrapping_sub(b'0') < 10)
                    {
                        let mut number = 0usize;
                        let mut digits = 0usize;
                        loop {
                            let byte = *rest.get(end)?;
                            let digit = byte.wrapping_sub(b'0');
                            if digit < 10 {
                                if digits == 7 {
                                    break parse_scanned_len(rest.get(at + 1..)?)?;
                                }
                                number = number * 10 + usize::from(digit);
                                digits += 1;
                                end += 1;
                            } else if byte == b'\r'
                                && digits > 0
                                && rest.get(end + 1) == Some(&b'\n')
                            {
                                break (false, number, end + 2 - at);
                            } else {
                                return None;
                            }
                        }
                    } else {
                        parse_scanned_len(rest.get(at + 1..)?)?
                    }
                };
                at = at.checked_add(after)?;
                match (marker, negative) {
                    (b'$', false) => {
                        at = at.checked_add(number)?.checked_add(2)?;
                    }
                    (b'*', false) => {
                        left = left.checked_add(number)?;
                    }
                    (b'$' | b'*', true) => {}
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    Some(at)
}

/// A validated bulk or array length and its offset from the marker.
#[inline]
fn parse_scanned_len(rest: &[u8]) -> Option<(bool, usize, usize)> {
    if *rest.first()? == b'-' {
        if rest.starts_with(b"-1\r\n") {
            return Some((true, 0, 5));
        }
        return parse_scanned_null_len(rest);
    }

    let mut at = 0usize;
    let mut number = 0usize;
    loop {
        match *rest.get(at)? {
            digit @ b'0'..=b'9' if at < 9 => {
                number = number * 10 + usize::from(digit - b'0');
                at += 1;
            }
            digit @ b'0'..=b'9' if at < 19 => {
                number = number
                    .checked_mul(10)?
                    .checked_add(usize::from(digit - b'0'))?;
                at += 1;
            }
            b'\r' if at > 0 && rest.get(at.checked_add(1)?) == Some(&b'\n') => {
                return Some((false, number, at.checked_add(3)?));
            }
            _ => return None,
        }
    }
}

#[cold]
#[inline(never)]
fn parse_scanned_null_len(rest: &[u8]) -> Option<(bool, usize, usize)> {
    let mut at = 1usize;
    let mut number = 0u64;
    let mut digits = 0usize;
    loop {
        match *rest.get(at)? {
            digit @ b'0'..=b'9' if digits < 19 => {
                number = number * 10 + u64::from(digit - b'0');
                digits += 1;
                at += 1;
            }
            b'\r' if digits > 0 && number == 1 && rest.get(at.checked_add(1)?) == Some(&b'\n') => {
                return Some((true, 0, at.checked_add(3)?));
            }
            _ => return None,
        }
    }
}

/// The value at the front and where it ends. An array ends after its head.
#[inline]
fn read(bytes: &[u8]) -> Option<(Value<'_>, usize)> {
    match *bytes.first()? {
        marker @ (b'$' | b'*') => {
            let (negative, length, after) = parse_scanned_len(bytes.get(1..)?)?;
            if marker == b'$' {
                if negative {
                    return Some((Value::Null, after));
                }
                let body_end = after.checked_add(length)?;
                let end = body_end.checked_add(2)?;
                Some((Value::Bulk(bytes.get(after..body_end)?), end))
            } else if negative {
                Some((Value::NullArray, after))
            } else {
                Some((
                    Value::Array(Values {
                        rest: bytes.get(after..)?,
                        left: length,
                    }),
                    after,
                ))
            }
        }
        b':' => {
            let (number, after) = parse_scanned_int(bytes.get(1..)?)?;
            Some((Value::Integer(number), after))
        }
        marker @ (b'+' | b'-') => {
            let line = bytes.iter().position(|&byte| byte == b'\r')?;
            let text = bytes.get(1..line)?;
            let end = line.checked_add(2)?;
            let value = if marker == b'+' {
                Value::Status(text)
            } else {
                Value::Error(ErrorLine::new(text))
            };
            Some((value, end))
        }
        _ => None,
    }
}

#[inline]
fn parse_scanned_int(rest: &[u8]) -> Option<(i64, usize)> {
    let mut at = 0usize;
    let negative = match *rest.first()? {
        b'-' => {
            at = 1;
            true
        }
        b'+' => return parse_scanned_int_slow(rest),
        b'0'..=b'9' => false,
        _ => return None,
    };
    if rest.get(at) == Some(&b'0') && rest.get(at + 1).is_some_and(u8::is_ascii_digit) {
        return parse_scanned_int_slow(rest);
    }

    let mut magnitude = 0u64;
    let mut digits = 0usize;
    while let Some(&digit @ b'0'..=b'9') = rest.get(at) {
        if digits == 18 {
            return parse_scanned_int_slow(rest);
        }
        magnitude = magnitude * 10 + u64::from(digit - b'0');
        digits += 1;
        at += 1;
    }
    if digits == 0 {
        return None;
    }
    if rest
        .get(at..)
        .is_some_and(|suffix| suffix.starts_with(b"\r\n"))
    {
        let value = if negative {
            0_i64.checked_sub_unsigned(magnitude)?
        } else {
            i64::try_from(magnitude).ok()?
        };
        return Some((value, at.checked_add(3)?));
    }
    parse_scanned_int_slow(rest)
}

#[cold]
#[inline(never)]
fn parse_scanned_int_slow(rest: &[u8]) -> Option<(i64, usize)> {
    let mut at = 0usize;
    let negative = match *rest.first()? {
        b'-' => {
            at = 1;
            true
        }
        b'+' => {
            at = 1;
            false
        }
        b'0'..=b'9' => false,
        _ => return None,
    };
    let maximum = if negative {
        i64::MAX.unsigned_abs() + 1
    } else {
        i64::MAX.unsigned_abs()
    };
    let mut magnitude = 0u64;
    let mut digits = 0usize;
    loop {
        match *rest.get(at)? {
            digit @ b'0'..=b'9' => {
                magnitude = magnitude
                    .checked_mul(10)?
                    .checked_add(u64::from(digit - b'0'))?;
                if magnitude > maximum {
                    return None;
                }
                digits += 1;
                at += 1;
            }
            b'\r' if digits > 0 && rest.get(at.checked_add(1)?) == Some(&b'\n') => {
                let value = if negative {
                    0_i64.checked_sub_unsigned(magnitude)?
                } else {
                    i64::try_from(magnitude).ok()?
                };
                return Some((value, at.checked_add(3)?));
            }
            _ => return None,
        }
    }
}

impl std::fmt::Debug for Value<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status(line) => write!(formatter, "Status({} bytes)", line.len()),
            Self::Integer(_) => formatter.write_str("Integer"),
            Self::Bulk(bytes) => write!(formatter, "Bulk({} bytes)", bytes.len()),
            Self::Null => formatter.write_str("Null"),
            Self::NullArray => formatter.write_str("NullArray"),
            Self::Array(values) => values.fmt(formatter),
            Self::Error(error) => error.fmt(formatter),
        }
    }
}

impl std::fmt::Debug for Values<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_list().entries(*self).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a value holds, to compare with.
    #[derive(Clone, Debug, PartialEq)]
    enum Held {
        Status(Vec<u8>),
        Integer(i64),
        Bulk(Vec<u8>),
        Null,
        NullArray,
        Array(Vec<Held>),
        Error(Vec<u8>),
    }

    fn hold(value: Value<'_>) -> Held {
        match value {
            Value::Status(line) => Held::Status(line.to_vec()),
            Value::Integer(number) => Held::Integer(number),
            Value::Bulk(bytes) => Held::Bulk(bytes.to_vec()),
            Value::Null => Held::Null,
            Value::NullArray => Held::NullArray,
            Value::Array(values) => Held::Array(values.map(hold).collect()),
            Value::Error(error) => Held::Error(error.text().to_vec()),
        }
    }

    impl Held {
        fn write(&self, out: &mut Vec<u8>) {
            let mut line = |marker: u8, text: &[u8]| {
                out.push(marker);
                out.extend_from_slice(text);
                out.extend_from_slice(b"\r\n");
            };
            match self {
                Self::Status(text) => line(b'+', text),
                Self::Error(text) => line(b'-', text),
                Self::Integer(number) => line(b':', number.to_string().as_bytes()),
                Self::Null => line(b'$', b"-1"),
                Self::NullArray => line(b'*', b"-1"),
                Self::Bulk(bytes) => {
                    line(b'$', bytes.len().to_string().as_bytes());
                    out.extend_from_slice(bytes);
                    out.extend_from_slice(b"\r\n");
                }
                Self::Array(values) => {
                    line(b'*', values.len().to_string().as_bytes());
                    for value in values {
                        value.write(out);
                    }
                }
            }
        }
    }

    /// Small, seeded and the same on every machine.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 % sides as u64).unwrap()
        }

        fn value(&mut self, depth: usize) -> Held {
            let kinds = if depth < 5 { 9 } else { 6 };
            let bytes = |dice: &mut Self, most| {
                let length = dice.roll(most);
                (0..length)
                    .map(|_| b"\r\n$*-:+a0\0\xff"[dice.roll(11)])
                    .collect()
            };
            match self.roll(kinds) {
                0 => Held::Status(b"OK"[..self.roll(3)].to_vec()),
                1 => Held::Integer([0, -1, i64::MIN, i64::MAX, 7_000][self.roll(5)]),
                2 => Held::Bulk(bytes(self, 40)),
                3 => Held::Null,
                4 => Held::NullArray,
                5 => Held::Error(b"ERR what"[..self.roll(9)].to_vec()),
                _ => {
                    let count = self.roll(6);
                    Held::Array((0..count).map(|_| self.value(depth + 1)).collect())
                }
            }
        }
    }

    fn scan_all(input: &[u8], limits: ReplyLimits) -> Result<Scan, Violation> {
        Scanner::new(limits).scan(input, 1)
    }

    fn assert_chunked_parity(
        input: &[u8],
        limits: ReplyLimits,
        owed: usize,
        chunk_size: usize,
        expected: Result<Scan, Violation>,
    ) {
        let mut fast = Scanner::new(limits);
        let mut slow = Scanner::new(limits);
        let mut offset = 0usize;
        loop {
            let end = offset.saturating_add(chunk_size).min(input.len());
            let chunk = &input[offset..end];
            let fast_result = fast.scan(chunk, owed);
            let slow_result = slow.scan_slow(chunk, owed);
            assert_eq!(
                fast_result,
                slow_result,
                "chunk size {chunk_size}, offset {offset}, wire {}",
                input.escape_ascii()
            );
            match fast_result {
                Ok(Scan::Whole(consumed)) => {
                    assert_eq!(Ok(Scan::Whole(offset + consumed)), expected);
                    return;
                }
                Err(violation) => {
                    assert_eq!(Err(violation), expected);
                    return;
                }
                Ok(Scan::More) if end == input.len() => {
                    assert_eq!(Ok(Scan::More), expected);
                    return;
                }
                Ok(Scan::More) => offset = end,
            }
        }
    }

    fn assert_resumed_flat_parity(input: &[u8], header_end: usize, chunk_size: usize) {
        let limits = ReplyLimits::default();
        let mut fast = Scanner::new(limits);
        let mut slow = Scanner::new(limits);
        let fast_first = fast.scan(&input[..header_end], 1);
        let slow_first = slow.scan_slow(&input[..header_end], 1);
        assert_eq!(fast_first, slow_first);
        assert_eq!(fast_first, Ok(Scan::More));

        let mut offset = header_end;
        loop {
            let end = offset.saturating_add(chunk_size).min(input.len());
            let chunk = &input[offset..end];
            let fast_result = fast.scan(chunk, 1);
            let slow_result = slow.scan_slow(chunk, 1);
            assert_eq!(
                fast_result,
                slow_result,
                "resumed chunk size {chunk_size}, offset {offset}, wire {}",
                input.escape_ascii()
            );
            match fast_result {
                Ok(Scan::Whole(consumed)) => {
                    assert_eq!(offset + consumed, input.len());
                    return;
                }
                Ok(Scan::More) if end == input.len() => {
                    panic!("complete array remained partial: {}", input.escape_ascii());
                }
                Ok(Scan::More) => offset = end,
                Err(violation) => panic!("unexpected {violation:?}: {}", input.escape_ascii()),
            }
        }
    }

    #[test]
    fn flat_array_fast_path_matches_slow_across_tiny_chunks() {
        let values = b"*12\r\n$0\r\n\r\n$-1\r\n*-1\r\n:0\r\n:-1\r\n:9223372036854775807\r\n:-9223372036854775808\r\n:+1\r\n:0001\r\n:-0001\r\n*0\r\n*2\r\n+ok\r\n-ERR\r\n";
        let long_zero_headers = b"*2\r\n$0000000000000000000\r\n\r\n*0000000000000000000\r\n";
        let oversized_bulk = b"*1\r\n$1234567890123456789\r\n";
        let oversized_array = b"*1\r\n*1234567890123456789\r\n";
        let flat_last_child = b"*1\r\n$1\r\nx\r\n";
        let nested_last_child = b"*1\r\n*1\r\n:1\r\n";
        let nested_then_flat_sibling = b"*2\r\n*1\r\n:1\r\n:2\r\n";

        assert_eq!(
            scan_all(values, ReplyLimits::default()),
            Ok(Scan::Whole(values.len()))
        );
        assert_eq!(
            scan_all(long_zero_headers, ReplyLimits::default()),
            Ok(Scan::Whole(long_zero_headers.len()))
        );
        for (wire, expected) in [
            (values.as_slice(), Ok(Scan::Whole(values.len()))),
            (
                long_zero_headers.as_slice(),
                Ok(Scan::Whole(long_zero_headers.len())),
            ),
            (
                flat_last_child.as_slice(),
                Ok(Scan::Whole(flat_last_child.len())),
            ),
            (
                nested_last_child.as_slice(),
                Ok(Scan::Whole(nested_last_child.len())),
            ),
            (
                nested_then_flat_sibling.as_slice(),
                Ok(Scan::Whole(nested_then_flat_sibling.len())),
            ),
            (oversized_bulk.as_slice(), Err(Violation::Limit)),
            (oversized_array.as_slice(), Err(Violation::Limit)),
        ] {
            for chunk_size in [1, 2] {
                assert_chunked_parity(wire, ReplyLimits::default(), 1, chunk_size, expected);
            }
        }

        for chunk_size in [1, 2] {
            assert_resumed_flat_parity(values, b"*12\r\n".len(), chunk_size);
        }
        assert_resumed_flat_parity(values, b"*12\r\n".len(), values.len());
        for wire in [
            flat_last_child.as_slice(),
            nested_last_child.as_slice(),
            nested_then_flat_sibling.as_slice(),
        ] {
            assert_resumed_flat_parity(wire, 4, wire.len());
        }
    }

    #[test]
    fn chunked_budget_boundaries_match_the_slow_scanner() {
        let bytes_wire = b"$3\r\nabc\r\n";
        let bytes_short = ReplyLimits {
            bytes: bytes_wire.len() - 1,
            ..ReplyLimits::default()
        };
        let bytes_exact = ReplyLimits {
            bytes: bytes_wire.len(),
            ..ReplyLimits::default()
        };

        let line_wire = b"+four\r\n";
        let line_short = ReplyLimits {
            line: 3,
            ..ReplyLimits::default()
        };
        let line_exact = ReplyLimits {
            line: 4,
            ..ReplyLimits::default()
        };

        let depth_wire = b"*1\r\n*1\r\n+ok\r\n";
        let depth_short = ReplyLimits {
            depth: 1,
            ..ReplyLimits::default()
        };
        let depth_exact = ReplyLimits {
            depth: 2,
            ..ReplyLimits::default()
        };

        let values_wire = b"*1\r\n+ok\r\n";
        let values_short = ReplyLimits {
            values: 1,
            ..ReplyLimits::default()
        };
        let values_exact = ReplyLimits {
            values: 2,
            ..ReplyLimits::default()
        };

        let owed_short = b"+ok\r\n";
        let owed_short_limits = ReplyLimits {
            bytes: owed_short.len(),
            ..ReplyLimits::default()
        };
        let owed_exact = b"+ok\r\n+next\r\n";
        let owed_exact_limits = ReplyLimits {
            bytes: owed_exact.len(),
            ..ReplyLimits::default()
        };

        for chunk_size in [1, 2] {
            for (wire, limits, owed, expected) in [
                (bytes_wire.as_slice(), bytes_short, 1, Err(Violation::Limit)),
                (
                    bytes_wire.as_slice(),
                    bytes_exact,
                    1,
                    Ok(Scan::Whole(bytes_wire.len())),
                ),
                (line_wire.as_slice(), line_short, 1, Err(Violation::Limit)),
                (
                    line_wire.as_slice(),
                    line_exact,
                    1,
                    Ok(Scan::Whole(line_wire.len())),
                ),
                (depth_wire.as_slice(), depth_short, 1, Err(Violation::Limit)),
                (
                    depth_wire.as_slice(),
                    depth_exact,
                    1,
                    Ok(Scan::Whole(depth_wire.len())),
                ),
                (
                    values_wire.as_slice(),
                    values_short,
                    1,
                    Err(Violation::Limit),
                ),
                (
                    values_wire.as_slice(),
                    values_exact,
                    1,
                    Ok(Scan::Whole(values_wire.len())),
                ),
                (
                    owed_short.as_slice(),
                    owed_short_limits,
                    2,
                    Err(Violation::Limit),
                ),
                (
                    owed_exact.as_slice(),
                    owed_exact_limits,
                    2,
                    Ok(Scan::Whole(5)),
                ),
            ] {
                assert_chunked_parity(wire, limits, owed, chunk_size, expected);
            }
        }
    }

    #[test]
    fn top_level_leaf_fast_paths_match_slow_across_tiny_chunks() {
        let ok = b"+OK\r\n";
        let ok_line_short = ReplyLimits {
            line: 1,
            ..ReplyLimits::default()
        };
        let ok_line_exact = ReplyLimits {
            line: 2,
            ..ReplyLimits::default()
        };
        let ok_bytes_short = ReplyLimits {
            bytes: 4,
            ..ReplyLimits::default()
        };
        let ok_values_short = ReplyLimits {
            values: 0,
            ..ReplyLimits::default()
        };
        let owed_bytes_short = ReplyLimits {
            bytes: 7,
            ..ReplyLimits::default()
        };
        let owed_values_short = ReplyLimits {
            bytes: 8,
            values: 1,
            ..ReplyLimits::default()
        };
        let owed_exact = ReplyLimits {
            bytes: 8,
            values: 2,
            ..ReplyLimits::default()
        };

        for chunk_size in [1, 2] {
            for (limits, owed, expected) in [
                (ok_line_short, 1, Err(Violation::Limit)),
                (ok_line_exact, 1, Ok(Scan::Whole(ok.len()))),
                (ok_bytes_short, 1, Err(Violation::Limit)),
                (ok_values_short, 1, Err(Violation::Limit)),
                (owed_bytes_short, 2, Err(Violation::Limit)),
                (owed_values_short, 2, Err(Violation::Limit)),
                (owed_exact, 2, Ok(Scan::Whole(ok.len()))),
            ] {
                assert_chunked_parity(ok, limits, owed, chunk_size, expected);
            }
        }

        let leaves = [
            (&b"$0\r\n\r\n"[..], Ok(Scan::Whole(6))),
            (b"$00\r\n\r\n", Ok(Scan::Whole(7))),
            (b"$01\r\na\r\n", Ok(Scan::Whole(8))),
            (b"$-1\r\n", Ok(Scan::Whole(5))),
        ];
        for (wire, expected) in leaves {
            for chunk_size in [1, 2] {
                assert_chunked_parity(wire, ReplyLimits::default(), 1, chunk_size, expected);
                assert_chunked_parity(
                    wire,
                    ReplyLimits {
                        values: 0,
                        ..ReplyLimits::default()
                    },
                    1,
                    chunk_size,
                    Err(Violation::Limit),
                );
            }
        }
    }

    #[test]
    fn top_level_leaf_fast_paths_commit_whole_state_without_touching_open_arrays() {
        let limits = ReplyLimits {
            bytes: 10,
            values: 2,
            ..ReplyLimits::default()
        };
        let mut scanner = Scanner::new(limits);
        scanner.open[0] = 7;
        scanner.open[3] = 11;

        assert_eq!(scanner.scan(b"$0\r\n\r\n", 1), Ok(Scan::Whole(6)));
        assert_eq!(scanner.state, State::Marker);
        assert_eq!(scanner.bytes, 4);
        assert_eq!(scanner.values, 1);
        assert_eq!(scanner.depth, 0);
        assert_eq!(scanner.open[0], 7);
        assert_eq!(scanner.open[3], 11);
    }

    #[test]
    fn short_length_digit_ceiling_falls_back_without_changing_budget_results() {
        let seven_digits = b"9999999\r\n";
        assert_eq!(
            scan_short_len_after_first(seven_digits, 0, 9),
            Some((9_999_999, seven_digits.len()))
        );
        let eight_digits = b"99999999\r\n";
        assert_eq!(scan_short_len_after_first(eight_digits, 0, 9), None);

        for (wire, expected) in [
            (&b"$9999999\r\n"[..], Ok(Scan::More)),
            (b"$99999999\r\n", Err(Violation::Limit)),
        ] {
            for chunk_size in [1, 2] {
                assert_chunked_parity(wire, ReplyLimits::default(), 1, chunk_size, expected);
            }
        }
    }

    #[test]
    fn chunked_flat_array_syntax_and_framing_match_the_slow_scanner() {
        for (wire, expected) in [
            (&b"*1\r\n$+1\r\n"[..], Err(Violation::Syntax)),
            (b"*1\r\n:x\r\n", Err(Violation::Syntax)),
            (b"*1\r\n%1\r\n", Err(Violation::Syntax)),
            (b"*1\r\n$1\r\naX", Err(Violation::Framing)),
            (b"*1\r\n:1\rX", Err(Violation::Framing)),
            (b"*1\r\n+ok\n", Err(Violation::Framing)),
        ] {
            for chunk_size in [1, 2] {
                assert_chunked_parity(wire, ReplyLimits::default(), 1, chunk_size, expected);
            }
        }
    }

    #[test]
    fn length_walks_nested_lines_bulks_nulls_and_long_headers() {
        let wire = b"*2\r\n+outer\r\n*00000003\r\n$2\r\nxy\r\n$-1\r\n*-1\r\n";
        assert_eq!(length(Values::new(wire, 1)), Some(wire.len()));
        assert_eq!(length(Values::new(&wire[..wire.len() - 1], 1)), None);
    }

    #[test]
    fn short_lengths_fall_back_on_noncanonical_or_incomplete_headers() {
        for header in [&b"01\r\n"[..], b"12345678\r\n", b"1\r", b"1\n"] {
            let first_digit = header[0].wrapping_sub(b'0');
            assert!(first_digit < 10);
            assert_eq!(
                scan_short_len_after_first(header, 0, first_digit),
                None,
                "{}",
                header.escape_ascii()
            );
        }
        assert_eq!(scan_short_len_after_first(b"0\r\n", 0, 0), Some((0, 3)));
    }

    #[test]
    fn short_bulk_lengths_preserve_fragment_and_budget_boundaries() {
        for size in [0, 9, 10, 99, 100, 999, 1000] {
            let value = Held::Bulk(vec![b'x'; size]);
            let mut wire = Vec::new();
            value.write(&mut wire);
            let limits = ReplyLimits {
                bytes: wire.len(),
                ..ReplyLimits::default()
            };
            let one_short = ReplyLimits {
                bytes: wire.len() - 1,
                ..limits
            };
            assert_eq!(scan_all(&wire, one_short), Err(Violation::Limit));
            assert_eq!(scan_all(&wire, limits), Ok(Scan::Whole(wire.len())));
            assert_eq!(hold(Values::new(&wire, 1).next().unwrap()), value);
            let split = wire.iter().position(|&byte| byte == b'\r').unwrap() + 2;
            let mut scanner = Scanner::new(limits);
            assert_eq!(scanner.scan(&wire[..split], 1), Ok(Scan::More));
            assert_eq!(
                scanner.scan(&wire[split..], 1),
                Ok(Scan::Whole(wire.len() - split))
            );
            *wire.last_mut().unwrap() = b'!';
            assert_eq!(scan_all(&wire, limits), Err(Violation::Framing));
        }
    }

    #[test]
    fn every_shape_is_the_same_after_every_split() {
        let mut dice = Dice(0x5eed);
        for round in 0..3_000 {
            let value = dice.value(0);
            let mut wire = Vec::new();
            value.write(&mut wire);
            let whole = wire.len();
            wire.extend_from_slice(b"+next\r\n");
            assert_eq!(
                scan_all(&wire, ReplyLimits::default()),
                Ok(Scan::Whole(whole))
            );
            // One split at each place, or a byte at a time.
            let splits = if round % 10 == 0 { whole } else { 1 };
            for split in 1..=splits {
                let mut scanner = Scanner::new(ReplyLimits::default());
                if split < whole {
                    assert_eq!(scanner.scan(&wire[..split], 1), Ok(Scan::More), "{split}");
                    assert_eq!(
                        scanner.scan(&wire[split..], 1),
                        Ok(Scan::Whole(whole - split))
                    );
                }
            }
            let mut scanner = Scanner::new(ReplyLimits::default());
            for (at, byte) in wire[..whole].iter().enumerate() {
                let expected = if at + 1 == whole {
                    Scan::Whole(1)
                } else {
                    Scan::More
                };
                assert_eq!(scanner.scan(&[*byte], 1), Ok(expected));
            }
            let mut values = Values::new(&wire, 2);
            assert_eq!(hold(values.next().unwrap()), value);
            assert_eq!(hold(values.next().unwrap()), Held::Status(b"next".to_vec()));
            assert!(values.next().is_none());
        }
    }

    /// Whatever comes, the scanner says something and what it lets through
    /// can be read.
    #[test]
    fn damaged_bytes_are_refused_or_readable() {
        let mut dice = Dice(0xbad);
        let mut refused = 0;
        for _ in 0..60_000 {
            let mut wire = Vec::new();
            dice.value(0).write(&mut wire);
            for _ in 0..=dice.roll(3) {
                let at = dice.roll(wire.len());
                match dice.roll(3) {
                    0 => wire[at] = b"\r\n$*-:+1290\0"[dice.roll(12)],
                    1 => drop(wire.remove(at)),
                    _ => wire.insert(at, b"\r\n$*-:+1290\0"[dice.roll(12)]),
                }
                if wire.is_empty() {
                    wire.push(b'+');
                }
            }
            let limits = ReplyLimits {
                bytes: 4096,
                ..ReplyLimits::default()
            };
            let found = scan_all(&wire, limits);
            // A byte at a time it takes no short way.
            let mut scanner = Scanner::new(limits);
            let slow = wire
                .iter()
                .enumerate()
                .find_map(|(at, byte)| match scanner.scan(&[*byte], 1) {
                    Ok(Scan::More) => None,
                    Ok(Scan::Whole(_)) => Some(Ok(Scan::Whole(at + 1))),
                    Err(violation) => Some(Err(violation)),
                })
                .unwrap_or(Ok(Scan::More));
            assert_eq!(found, slow, "{}", wire.escape_ascii());
            match found {
                Ok(Scan::Whole(end)) => {
                    let mut again = Vec::new();
                    let mut values = Values::new(&wire[..end], 1);
                    hold(values.next().expect("readable")).write(&mut again);
                    assert_eq!(length(Values::new(&wire[..end], 1)), Some(end));
                    // Writing removes leading zeroes and redundant signs.
                    assert!(again.len() <= end);
                }
                Ok(Scan::More) => {}
                Err(_) => refused += 1,
            }
        }
        assert!(refused > 10_000, "{refused}");
    }

    fn integer_at_every_split(literal: &str, want: i64) {
        // The second item also exercises length() when walking past the inner array.
        let wire = format!("*2\r\n*1\r\n:{literal}\r\n:7\r\n");
        let bytes = wire.as_bytes();
        for split in 0..bytes.len() {
            let mut scanner = Scanner::new(ReplyLimits::default());
            assert_eq!(scanner.scan(&bytes[..split], 1), Ok(Scan::More));
            assert_eq!(
                scanner.scan(&bytes[split..], 1),
                Ok(Scan::Whole(bytes.len() - split))
            );
        }
        assert_eq!(length(Values::new(bytes, 1)), Some(bytes.len()));
        assert_eq!(
            hold(Values::new(bytes, 1).next().unwrap()),
            Held::Array(vec![
                Held::Array(vec![Held::Integer(want)]),
                Held::Integer(7)
            ])
        );
    }

    #[test]
    fn integer_explicit_plus() {
        integer_at_every_split("+9", 9);
        integer_at_every_split("+9223372036854775807", i64::MAX);
    }

    #[test]
    fn integer_padded_magnitude() {
        integer_at_every_split("00000000000000000000000000000", 0);
        integer_at_every_split("-00009223372036854775808", i64::MIN);
        integer_at_every_split("+00000000000000000000000000004", 4);
    }

    #[test]
    fn what_is_not_resp2_is_refused_where_it_shows() {
        for (wire, violation) in [
            (&b"!x\r\n"[..], Violation::Syntax),
            (b"_\r\n", Violation::Syntax),
            (b"%1\r\n", Violation::Syntax),
            (b"$-2\r\n", Violation::Syntax),
            (b"*-2\r\n", Violation::Syntax),
            (b"$+3\r\n", Violation::Syntax),
            (b"*+1\r\n", Violation::Syntax),
            (b":+\r\n", Violation::Syntax),
            (b":++1\r\n", Violation::Syntax),
            (b":+-1\r\n", Violation::Syntax),
            (b":-+1\r\n", Violation::Syntax),
            (b":0+1\r\n", Violation::Syntax),
            (b":+0009223372036854775808\r\n", Violation::Syntax),
            (b":-0009223372036854775809\r\n", Violation::Syntax),
            (b"$\r\n", Violation::Syntax),
            (b":-\r\n", Violation::Syntax),
            (b":--1\r\n", Violation::Syntax),
            (b":9223372036854775808\r\n", Violation::Syntax),
            (b":-9223372036854775809\r\n", Violation::Syntax),
            (b":12345678901234567890\r\n", Violation::Syntax),
            (b"$1\r\naXX", Violation::Framing),
            (b"$1\r\na\rX", Violation::Framing),
            (b"$1\rx", Violation::Framing),
            (b"+a\nb\r\n", Violation::Framing),
            (b"+a\rb", Violation::Framing),
            (b"-a\n", Violation::Framing),
            (b"$9223372036854775807\r\n", Violation::Limit),
            (b"*9223372036854775807\r\n", Violation::Limit),
        ] {
            assert_eq!(
                scan_all(wire, ReplyLimits::default()),
                Err(violation),
                "{:?}",
                String::from_utf8_lossy(wire)
            );
        }
    }

    #[test]
    fn incomplete_value_cannot_wait_after_using_the_last_byte() {
        for prefix in [
            &b":00000000000000000000"[..],
            b"$3\r",
            b"*2\r\n:3\r\n:4\r",
            b"+done\r",
        ] {
            for split in 0..prefix.len() {
                let mut scanner = Scanner::new(ReplyLimits {
                    bytes: prefix.len(),
                    ..ReplyLimits::default()
                });
                assert_eq!(scanner.scan(&prefix[..split], 1), Ok(Scan::More));
                assert_eq!(scanner.scan(&prefix[split..], 1), Err(Violation::Limit));
            }
        }
    }

    #[test]
    fn limits_hold_at_the_exact_byte_and_before_the_rest_comes() {
        let limits = |bytes, line, depth, values| ReplyLimits {
            bytes,
            line,
            depth,
            values,
        };
        let ok = |wire: &[u8], at| {
            assert_eq!(scan_all(wire, at), Ok(Scan::Whole(wire.len())));
        };
        let over = |wire: &[u8], at| assert_eq!(scan_all(wire, at), Err(Violation::Limit));
        ok(b"$3\r\nabc\r\n", limits(9, 0, 0, 1));
        over(b"$3\r\nabc\r\n", limits(8, 0, 0, 1));
        over(b"$5\r\n", limits(8, 0, 0, 1));
        ok(b"+abc\r\n", limits(6, 3, 0, 1));
        over(b"+abc\r\n", limits(6, 2, 0, 1));
        over(b"+abc", limits(6, 2, 0, 1));
        ok(b"*1\r\n*0\r\n", limits(99, 9, 2, 2));
        over(b"*1\r\n*0\r\n", limits(99, 9, 1, 2));
        ok(b"*2\r\n:1\r\n:2\r\n", limits(99, 9, 1, 3));
        over(b"*2\r\n", limits(99, 9, 1, 2));
        over(b"*4\r\n", limits(15, 9, 1, 99));
        over(&b"*1\r\n".repeat(33), limits(9_999, 9, 99, 99));

        // A pipeline shares one budget, and the next command has a new one.
        let mut scanner = Scanner::new(limits(8, 9, 0, 9));
        assert_eq!(scanner.scan(b":1\r\n", 2), Ok(Scan::Whole(4)));
        assert_eq!(scanner.scan(b":1\r\n", 1), Ok(Scan::Whole(4)));
        scanner.renew();
        assert_eq!(scanner.scan(b":1\r\n", 2), Ok(Scan::Whole(4)));
        assert_eq!(
            scanner.scan(b":1234", 1),
            Ok(Scan::More).and(Err(Violation::Limit))
        );
    }

    #[test]
    fn debug_shows_no_content() {
        let wire = b"*3\r\n+secret\r\n$6\r\nsecret\r\n-WRONGTYPE at secret\r\n";
        let shown = format!("{:?}", Values::new(wire, 1));
        assert!(!shown.contains("secret"), "{shown}");
        assert!(shown.contains("WRONGTYPE") && shown.contains("6 bytes"));
    }
}
