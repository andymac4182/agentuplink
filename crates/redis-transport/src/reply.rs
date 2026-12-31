//! Where an answer ends, and what is in it.
//!
//! An answer stays the bytes that Redis sent.  [`Scanner`] checks them as they
//! arrive and finds the end without reserving anything, so an answer never
//! takes more memory than it has bytes.  [`Value`] then reads them in place.

use crate::error::{ErrorLine, Violation};

// The standalone scanner harness loads this file by path.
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
        // the error just because it arrived in the same read. Bound both
        // whole_value and the incremental path before either looks ahead.
        let input = &input[..input.len().min(self.bytes)];
        let mut state = self.state;
        let mut at = 0;
        while let Some(&byte) = input.get(at) {
            match state {
                State::Marker => {
                    if self.depth == 0 {
                        self.values = self.values.checked_sub(1).ok_or(Violation::Limit)?;
                    }
                    if let Some(end) = whole_value(&input[at..]) {
                        at += end;
                        if self.value_ends() {
                            return self.whole(at, owed);
                        }
                        continue;
                    }
                    at += 1;
                    let number = |of| State::Number {
                        of,
                        sign: None,
                        digits: 0,
                        value: 0,
                    };
                    state = match byte {
                        b'$' => number(Of::Bulk),
                        b':' => number(Of::Integer),
                        b'*' => number(Of::Array),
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
                                // A padded integer can have more than 19 bytes but at
                                // most 19 significant digits. Still charge every byte.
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
                        let Some(&byte) = input.get(at) else {
                            state = State::Number {
                                of,
                                sign,
                                digits,
                                value,
                            };
                            break;
                        };
                        next = byte;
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
                            // A non-null bulk needs a trailing CRLF even
                            // when empty. Check it before waiting for a body.
                            let overhead = at.checked_add(2).ok_or(Violation::Limit)?;
                            let left = self.fits(value, 1, overhead)?;
                            state = if left == 0 {
                                State::BodyReturn
                            } else {
                                State::Body { left }
                            };
                            false
                        }
                        (Of::Array, false, _) => {
                            let count = self.fits(value, LEAST, at)?;
                            if self.depth >= self.limits.depth {
                                return Err(Violation::Limit);
                            }
                            self.values = self.values.checked_sub(count).ok_or(Violation::Limit)?;
                            if count > 0 {
                                self.open[self.depth] =
                                    u32::try_from(count).map_err(|_| Violation::Limit)?;
                                self.depth += 1;
                                state = State::Marker;
                            }
                            count == 0
                        }
                        _ => return Err(Violation::Syntax),
                    };
                    if ended {
                        if self.value_ends() {
                            return self.whole(at, owed);
                        }
                        state = State::Marker;
                    }
                }
                State::Text { left } => {
                    let rest = &input[at..];
                    let end = rest
                        .iter()
                        .position(|byte| matches!(byte, b'\r' | b'\n'))
                        .unwrap_or(rest.len());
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
                    if self.value_ends() {
                        return self.whole(at, owed);
                    }
                    state = State::Marker;
                }
            }
        }
        // Only a final reply may consume the last byte via whole(). Here at
        // least one more byte is required, even if the peer stays silent.
        if at >= self.bytes {
            return Err(Violation::Limit);
        }
        self.state = state;
        self.bytes -= at;
        Ok(Scan::More)
    }

    /// Check the declared items against the bytes left after this piece's
    /// prefix and any mandatory trailer. Charge bytes only as they arrive.
    fn fits(&self, count: u64, size: usize, overhead: usize) -> Result<usize, Violation> {
        allowance::declared_items(self.bytes, count, size, overhead).ok_or(Violation::Limit)
    }

    /// One value more is whole.  Says whether that ends the answer.
    fn value_ends(&mut self) -> bool {
        while let Some(last) = self.depth.checked_sub(1) {
            self.open[last] -= 1;
            if self.open[last] > 0 {
                return false;
            }
            self.depth = last;
        }
        true
    }

    fn whole(&mut self, at: usize, owed: usize) -> Result<Scan, Violation> {
        self.state = State::Marker;
        self.bytes = self.bytes.checked_sub(at).ok_or(Violation::Limit)?;
        if !allowance::fits_later_replies(owed, self.bytes, self.values) {
            return Err(Violation::Limit);
        }
        Ok(Scan::Whole(at))
    }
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
    pub(crate) fn new(scanned: &'a [u8], count: usize) -> Self {
        Self {
            rest: scanned,
            left: count,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.left
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.left == 0
    }
}

impl<'a> Iterator for Values<'a> {
    type Item = Value<'a>;

    fn next(&mut self) -> Option<Value<'a>> {
        self.left = self.left.checked_sub(1)?;
        let (value, end) = read(self.rest)?;
        let end = match value {
            // Nobody reads on after the last one.
            Value::Array(_) if self.left == 0 => return Some(value),
            Value::Array(values) => end + length(values)?,
            _ => end,
        };
        self.rest = self.rest.get(end..)?;
        Some(value)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

/// How many bytes these values take, with all that is in them.
fn length(values: Values<'_>) -> Option<usize> {
    let (mut left, mut at) = (values.left, 0);
    while left > 0 {
        let bytes = values.rest.get(at..)?;
        left -= 1;
        if let b'+' | b'-' = bytes.first()? {
            at += bytes.iter().position(|byte| *byte == b'\n')? + 1;
            continue;
        }
        let (negative, number, after) = number(bytes)?;
        at += after;
        match bytes.first()? {
            b'$' if !negative => at += usize::try_from(number).ok()? + 2,
            b'*' if !negative => left += usize::try_from(number).ok()?,
            _ => {}
        }
    }
    Some(at)
}

/// The value at the front and where it ends.  An array ends after its head.
fn read(bytes: &[u8]) -> Option<(Value<'_>, usize)> {
    let marker = *bytes.first()?;
    if let b'+' | b'-' = marker {
        let line = bytes.iter().position(|byte| *byte == b'\r')?;
        let text = &bytes[1..line];
        let value = if marker == b'+' {
            Value::Status(text)
        } else {
            Value::Error(ErrorLine::new(text))
        };
        return Some((value, line + 2));
    }
    let (negative, number, after) = number(bytes)?;
    Some(match (marker, negative) {
        (b':', false) => (Value::Integer(i64::try_from(number).ok()?), after),
        (b':', true) => (Value::Integer(0_i64.checked_sub_unsigned(number)?), after),
        (b'$', true) => (Value::Null, after),
        (b'*', true) => (Value::NullArray, after),
        (b'$', false) => {
            let end = after.checked_add(usize::try_from(number).ok()?)?;
            (Value::Bulk(bytes.get(after..end)?), end + 2)
        }
        _ => {
            let values = Values {
                rest: bytes.get(after..)?,
                left: usize::try_from(number).ok()?,
            };
            (Value::Array(values), after)
        }
    })
}

/// The number after the marker, and what comes after its line.  `None` if it
/// is incomplete or has more than nineteen significant decimal digits.
#[inline]
fn number(bytes: &[u8]) -> Option<(bool, u64, usize)> {
    let (&marker, rest) = bytes.split_first()?;
    let (negative, mut rest) = match rest {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] if marker == b':' => (false, rest),
        _ => (false, rest),
    };
    if marker == b':' {
        while let [b'0', b'0'..=b'9', ..] = rest {
            rest = &rest[1..];
        }
    }
    let prefix = bytes.len() - rest.len();
    let mut number = 0_u64;
    for (count, byte) in rest.iter().enumerate().take(20) {
        let digit = byte.wrapping_sub(b'0');
        if digit <= 9 {
            number = number.wrapping_mul(10).wrapping_add(u64::from(digit));
            continue;
        }
        let ends = count > 0 && *byte == b'\r' && rest.get(count + 1) == Some(&b'\n');
        return ends.then_some((negative, number, prefix + count + 2));
    }
    None
}

/// The common short bulk length lines, including nil. The scanner still
/// checks the reply budget and trailer.
#[inline]
fn short_bulk_number(rest: &[u8]) -> Option<(bool, u64, usize)> {
    let digit = |byte: u8| u64::from(byte - b'0');
    match rest {
        [a @ b'0'..=b'9', b'\r', b'\n', ..] => Some((false, digit(*a), 4)),
        [a @ b'0'..=b'9', b @ b'0'..=b'9', b'\r', b'\n', ..] => {
            Some((false, digit(*a) * 10 + digit(*b), 5))
        }
        [b'-', b'1', b'\r', b'\n', ..] => Some((true, 1, 5)),
        [
            a @ b'0'..=b'9',
            b @ b'0'..=b'9',
            c @ b'0'..=b'9',
            b'\r',
            b'\n',
            ..,
        ] => Some((false, digit(*a) * 100 + digit(*b) * 10 + digit(*c), 6)),
        _ => None,
    }
}

/// Where the text, number or missing value at the front ends, if all of it is
/// here and there is nothing wrong with it.  Most values are read in this one
/// step, and what this does not know the scanner takes byte by byte.
#[inline]
fn whole_value(bytes: &[u8]) -> Option<usize> {
    let marker = *bytes.first()?;
    if marker != b'$' && marker != b':' {
        return None;
    }
    let (negative, number, after) = if marker == b'$' {
        short_bulk_number(&bytes[1..]).or_else(|| number(bytes))?
    } else {
        number(bytes)?
    };
    if marker == b':' {
        // The least and the largest number are for the scanner.
        return (number < i64::MAX as u64).then_some(after);
    }
    if negative {
        return (number == 1).then_some(after);
    }
    let end = after.checked_add(usize::try_from(number).ok()?)?;
    let ends = bytes.get(end..end.checked_add(2)?)? == b"\r\n";
    ends.then_some(end + 2)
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
