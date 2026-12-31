//! Shared RESP2 framing. Callers own the buffers, command policy, budgets
//! and any retry or cancellation decisions.

/// Both flat commands and script calls can walk their fields directly.
/// Iterator folds let chained slices each run a separate inner loop.
pub trait Command {
    /// Number of fields, including the command name.
    fn count(&self) -> usize;
    /// Borrow the same fields in the same order for sizing and packing.
    fn fields(&self) -> impl Iterator<Item = &[u8]>;

    /// For two fields only, optionally return them without an iterator.
    /// Script commands always have at least three fields.
    fn pair(&self) -> Option<(&[u8], &[u8])> {
        None
    }

    /// Exact RESP2 length, or None if empty, overflowing or over budget.
    #[inline]
    fn packed_len(&self, limit: usize) -> Option<usize> {
        let count = self.count();
        if count == 0 || count > limit / 6 {
            return None;
        }
        if let Some((a, b)) = self.pair() {
            let (a, b) = (a.len(), b.len());
            let size = if a < 100 && b < 100 {
                // Four array bytes and two six-byte bulk wrappers, plus any tens.
                16 + a + b + usize::from(a >= 10) + usize::from(b >= 10)
            } else {
                (a + b).checked_add(14 + digits(a) + digits(b))?
            };
            return (size <= limit).then_some(size);
        }
        self.fields().try_fold(3 + digits(count), |size, bytes| {
            let n = bytes.len();
            // Slice lengths fit isize, so the bulk header always fits too.
            let next = size.checked_add(5 + digits(n) + n)?;
            if next > limit {
                return None;
            }
            Some(next)
        })
    }

    /// Append a preflighted command. Callers can reserve once for a full pipeline.
    #[inline]
    fn encode(&self, out: &mut Vec<u8>) {
        let count = self.count();
        if let Some((verb, key)) = self.pair() {
            if verb.len() == 3 && key.len() < 100 {
                // GET, TTL and other three-byte verbs can emit both headers
                // with a single append. Neither field needs to be UTF-8.
                let mut prefix = *b"*2\r\n$3\r\n...\r\n$00\r\n";
                prefix[8..11].copy_from_slice(verb);
                let end = if key.len() < 10 {
                    prefix[14..17].copy_from_slice(&[b'0' + key.len() as u8, b'\r', b'\n']);
                    17
                } else {
                    prefix[14..16].copy_from_slice(&PAIRS[key.len()]);
                    18
                };
                out.extend_from_slice(&prefix[..end]);
                out.extend_from_slice(key);
            } else {
                out.extend_from_slice(b"*2");
                append_bulk(out, verb);
                append_bulk(out, key);
            }
            out.extend_from_slice(b"\r\n");
            return;
        }
        array_start(out, count);
        self.fields().for_each(|bytes| append_bulk(out, bytes));
        out.extend_from_slice(b"\r\n");
    }
}

/// A command with a caller-supplied prefix on one binary argument.
/// Keep both slices borrowed until the exact request size is admitted.
#[derive(Clone, Copy)]
pub struct Prefixed<'a> {
    before: &'a [&'a [u8]],
    prefix: &'a [u8],
    field: &'a [u8],
    after: &'a [&'a [u8]],
    size: usize,
}

impl<'a> Prefixed<'a> {
    /// Field zero is the verb and cannot be changed. Reject missing fields,
    /// overflows and requests exceeding the full wire limit.
    #[inline]
    pub fn prepare(
        args: &'a [&'a [u8]],
        index: usize,
        prefix: &'a [u8],
        limit: usize,
    ) -> Option<Self> {
        let (before, rest) = args.split_at_checked(index)?;
        if before.is_empty() {
            return None;
        }
        let (field, after) = rest.split_first()?;
        let n = field.len().checked_add(prefix.len())?;
        // Only this bulk header changes. Subtract before adding so the
        // combined length is never rounded down on overflow.
        let size = (args.packed_len(limit)? - digits(field.len()))
            .checked_add(prefix.len())?
            .checked_add(digits(n))?;
        (size <= limit).then_some(Self {
            before,
            prefix,
            field,
            after,
            size,
        })
    }

    /// Exact number of bytes appended by [Self::encode].
    #[inline]
    pub fn packed_len(self) -> usize {
        self.size
    }

    /// Append directly to a reserved pipeline or command buffer.
    #[inline]
    pub fn encode(self, out: &mut Vec<u8>) {
        let start = out.len();
        array_start(out, self.before.len() + 1 + self.after.len());
        for bytes in self.before {
            append_bulk(out, bytes);
        }
        bulk_start(out, self.prefix.len() + self.field.len());
        out.extend_from_slice(self.prefix);
        out.extend_from_slice(self.field);
        for bytes in self.after {
            append_bulk(out, bytes);
        }
        out.extend_from_slice(b"\r\n");
        debug_assert_eq!(out.len() - start, self.size);
    }
}

#[inline]
fn array_start(out: &mut Vec<u8>, count: usize) {
    if count < 10 {
        out.extend_from_slice(&[b'*', b'0' + count as u8]);
    } else {
        out.push(b'*');
        decimal(out, count);
    }
}

impl<A: AsRef<[u8]>> Command for [A] {
    #[inline]
    fn pair(&self) -> Option<(&[u8], &[u8])> {
        match self {
            [a, b] => Some((a.as_ref(), b.as_ref())),
            _ => None,
        }
    }

    fn count(&self) -> usize {
        self.len()
    }

    fn fields(&self) -> impl Iterator<Item = &[u8]> {
        self.iter().map(AsRef::as_ref)
    }
}

#[inline]
fn digits(n: usize) -> usize {
    match n {
        0..=9 => 1,
        10..=99 => 2,
        100..=999 => 3,
        _ => n.ilog10() as usize + 1,
    }
}

// Emit each line ending with the next bulk header. That saves an
// independent Vec append per argument while retaining one payload copy.
#[inline]
fn append_bulk(out: &mut Vec<u8>, bytes: &[u8]) {
    bulk_start(out, bytes.len());
    out.extend_from_slice(bytes);
}

#[inline]
fn bulk_start(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=9 => out.extend_from_slice(&[b'\r', b'\n', b'$', b'0' + n as u8, b'\r', b'\n']),
        10..=99 => out.extend_from_slice(&BULK_LINES[n]),
        100..=999 => {
            let [a, b] = PAIRS[n % 100];
            let first = b'0' + (n / 100) as u8;
            out.extend_from_slice(&[b'\r', b'\n', b'$', first, a, b, b'\r', b'\n']);
        }
        _ => {
            out.extend_from_slice(b"\r\n$");
            decimal(out, n);
            out.extend_from_slice(b"\r\n");
        }
    }
}

const PAIRS: [[u8; 2]; 100] = {
    let mut out = [[0; 2]; 100];
    let mut n = 0;
    while n < 100 {
        out[n] = [b'0' + (n / 10) as u8, b'0' + (n % 10) as u8];
        n += 1;
    }
    out
};

// Many-key commands repeatedly append two-digit lengths. Store the whole
// seven-byte separator with each pair so the writer can copy it directly.
const BULK_LINES: [[u8; 7]; 100] = {
    let mut lines = [[0; 7]; 100];
    let mut n = 10;
    while n < 100 {
        let [a, b] = PAIRS[n];
        lines[n] = [b'\r', b'\n', b'$', a, b, b'\r', b'\n'];
        n += 1;
    }
    lines
};

// Array counts and larger payloads. A usize has at most 20 decimal digits.
fn decimal(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(decimal_bytes(n, &mut [0; 20]));
}

/// Write a decimal field into caller-provided storage, including zero.
#[inline]
pub fn decimal_bytes(mut n: usize, buffer: &mut [u8; 20]) -> &[u8] {
    if n < 10 {
        buffer[19] = b'0' + n as u8;
        return &buffer[19..];
    }
    let mut pos = buffer.len();
    while n >= 10 {
        pos -= 2;
        buffer[pos..pos + 2].copy_from_slice(&PAIRS[n % 100]);
        n /= 100;
    }
    if n != 0 {
        pos -= 1;
        buffer[pos] = b'0' + n as u8;
    }
    &buffer[pos..]
}

/// Recognize a complete short RESP2 bulk length line, including nil. Return
/// the header size in bytes and the optional payload size. The caller must
/// check its limits, payload availability and trailing CRLF. A miss requires
/// the ordinary streaming parser, including for lengths above three digits.
// This header is decoded in the caller's bulk fast path. Keep the
// optional lengths in registers across the crate boundary.
#[inline(always)]
pub fn short_bulk_header(input: &[u8]) -> Option<(usize, Option<usize>)> {
    let (header, len) = match input {
        [b'$', b'-', b'1', b'\r', b'\n', ..] => return Some((5, None)),
        [b'$', a, b'\r', b'\n', ..] if a.is_ascii_digit() => (4, usize::from(*a - b'0')),
        [b'$', a, b, c, b'\r', b'\n', ..]
            if a.is_ascii_digit() && b.is_ascii_digit() && c.is_ascii_digit() =>
        {
            (
                6,
                usize::from(*a - b'0') * 100 + usize::from(*b - b'0') * 10 + usize::from(*c - b'0'),
            )
        }
        [b'$', a, b, b'\r', b'\n', ..] if a.is_ascii_digit() && b.is_ascii_digit() => {
            (5, usize::from(*a - b'0') * 10 + usize::from(*b - b'0'))
        }
        _ => return None,
    };
    Some((header, Some(len)))
}

/// Advance an outgoing frame without blocking the connection's read side.
#[cfg(feature = "io")]
pub mod io {
    use std::{
        io::{ErrorKind, Result},
        pin::Pin,
        task::{Context, Poll, ready},
    };
    use tokio::io::AsyncWrite;

    /// A completed step of a frame write.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum WriteStep {
        /// A short write made progress. The owner can poll again immediately.
        Advanced,
        /// The entire frame was accepted and the writer finished flushing it.
        Flushed,
    }

    /// Poll at most one write and, after the final byte, one flush. Start
    /// with an offset of zero. Keep the same bytes and offset until Flushed.
    /// Pending can mean that the last bytes were accepted but flushing must
    /// resume later. The caller can service earlier replies in the meantime.
    #[inline]
    pub fn poll_write_frame<W: AsyncWrite + Unpin + ?Sized>(
        writer: &mut W,
        cx: &mut Context<'_>,
        frame: &[u8],
        offset: &mut usize,
    ) -> Poll<Result<WriteStep>> {
        let Some(rest) = frame.get(*offset..) else {
            return Poll::Ready(Err(ErrorKind::InvalidInput.into()));
        };
        if !rest.is_empty() {
            let count = ready!(Pin::new(&mut *writer).poll_write(cx, rest))?;
            if count == 0 {
                return Poll::Ready(Err(ErrorKind::WriteZero.into()));
            }
            *offset += count;
            if *offset < frame.len() {
                return Poll::Ready(Ok(WriteStep::Advanced));
            }
        }
        Pin::new(writer)
            .poll_flush(cx)
            .map_ok(|()| WriteStep::Flushed)
    }
}

#[cfg(test)]
mod tests {
    use super::{Command, short_bulk_header};

    #[test]
    fn the_limit_includes_framing_and_pipelines_append_binary_data() {
        let args: &[&[u8]] = &[b"SET", b"k\r\n", b"\0\xff"];
        let expected = b"*3\r\n$3\r\nSET\r\n$3\r\nk\r\n\r\n$2\r\n\0\xff\r\n";
        assert_eq!((&[] as &[&[u8]]).packed_len(usize::MAX), None);
        assert_eq!(args.packed_len(expected.len() - 1), None);
        assert_eq!(args.packed_len(expected.len()), Some(expected.len()));
        let mut out = Vec::with_capacity(2 * expected.len());
        let start = out.as_ptr();
        args.encode(&mut out);
        args.encode(&mut out);
        assert_eq!(out, expected.repeat(2));
        assert_eq!(out.as_ptr(), start);
    }

    #[test]
    fn binary_get_and_mget_append_to_one_reused_exact_buffer() {
        let get: &[&[u8]] = &[b"GET", b"\0\xff\r\n"];
        let mget: &[&[u8]] = &[b"MGET", b"", b"a\r\n\xff", b"0123456789"];
        let first = b"*2\r\n$3\r\nGET\r\n$4\r\n\0\xff\r\n\r\n";
        let second = b"*4\r\n$4\r\nMGET\r\n$0\r\n\r\n$4\r\na\r\n\xff\r\n$10\r\n0123456789\r\n";
        let total = first.len() + second.len();
        let mut output = Vec::with_capacity(total);
        let retained = (output.as_ptr(), output.capacity());
        for _ in 0..32 {
            output.clear();
            assert_eq!(get.packed_len(first.len()), Some(first.len()));
            assert_eq!(mget.packed_len(second.len()), Some(second.len()));
            get.encode(&mut output);
            mget.encode(&mut output);
            assert_eq!(&output[..first.len()], first);
            assert_eq!(&output[first.len()..], second);
            assert_eq!((output.as_ptr(), output.capacity()), retained);
        }
    }

    #[test]
    fn short_headers_never_consume_payload_or_a_coalesced_neighbour() {
        for (wire, head, size) in [
            (b"$-1\r\n:1\r\n".as_slice(), 5, None),
            (b"$0\r\n\r\n", 4, Some(0)),
            (b"$09\r\n", 5, Some(9)),
            (b"$100\r\nbody", 6, Some(100)),
            (b"$999\r\n", 6, Some(999)),
        ] {
            for prefix in 0..head {
                assert_eq!(short_bulk_header(&wire[..prefix]), None);
            }
            assert_eq!(short_bulk_header(wire), Some((head, size)));
        }
        for miss in [
            b"$+1\r\n".as_slice(),
            b"$1000\r\n",
            b"$-01\r\n",
            b"$1\r!",
            b"*\r\n",
        ] {
            assert_eq!(short_bulk_header(miss), None);
        }
    }

    #[test]
    fn every_short_length_and_each_incomplete_header_agree() {
        for n in 0..1000 {
            let header = format!("${n}\r\n");
            for cut in 0..header.len() {
                assert_eq!(short_bulk_header(&header.as_bytes()[..cut]), None);
            }
            let stream = format!("{header}$-1\r\n");
            assert_eq!(
                short_bulk_header(stream.as_bytes()),
                Some((header.len(), Some(n)))
            );
        }
    }

    #[cfg(feature = "io")]
    #[test]
    fn short_and_blocked_writes_resume_at_the_exact_offset_through_flush() {
        use super::io::{WriteStep, poll_write_frame};
        use std::{
            io::{ErrorKind, Result},
            pin::Pin,
            task::{Context, Poll, Waker},
        };
        use tokio::io::AsyncWrite;

        #[derive(Default)]
        struct Writer {
            bytes: Vec<u8>,
            grant: Option<usize>,
            can_flush: bool,
        }

        impl AsyncWrite for Writer {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                input: &[u8],
            ) -> Poll<Result<usize>> {
                let Some(grant) = self.grant.take() else {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                };
                let count = grant.min(input.len());
                self.bytes.extend_from_slice(&input[..count]);
                Poll::Ready(Ok(count))
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
                if self.can_flush {
                    return Poll::Ready(Ok(()));
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
                self.poll_flush(cx)
            }
        }

        let frame = b"*1\r\n$4\r\nPING\r\n";
        let mut writer = Writer {
            grant: Some(3),
            ..Writer::default()
        };
        let mut cx = Context::from_waker(Waker::noop());
        let mut offset = 0;
        assert!(matches!(
            poll_write_frame(&mut writer, &mut cx, frame, &mut offset),
            Poll::Ready(Ok(WriteStep::Advanced))
        ));
        assert_eq!(offset, 3);
        assert!(poll_write_frame(&mut writer, &mut cx, frame, &mut offset).is_pending());
        assert_eq!(offset, 3);
        writer.grant = Some(frame.len());
        assert!(poll_write_frame(&mut writer, &mut cx, frame, &mut offset).is_pending());
        assert_eq!(offset, frame.len());
        writer.grant = Some(0);
        writer.can_flush = true;
        assert!(matches!(
            poll_write_frame(&mut writer, &mut cx, frame, &mut offset),
            Poll::Ready(Ok(WriteStep::Flushed))
        ));
        assert_eq!(writer.bytes, frame);
        assert_eq!(writer.grant, Some(0));
        offset = 0;
        assert!(
            matches!(poll_write_frame(&mut writer, &mut cx, frame, &mut offset), Poll::Ready(Err(e)) if e.kind() == ErrorKind::WriteZero)
        );
        assert_eq!(offset, 0);
    }
}

#[cfg(test)]
mod prefixed_tests {
    use super::{Command, Prefixed};

    #[test]
    fn exact_at_bulk_and_array_decimal_boundaries() {
        let mut out = Vec::new();
        for size in [0, 1, 9, 10, 99, 100, 999, 1000, 9999, 10000] {
            let key = (0..size).map(|n| n as u8).collect::<Vec<_>>();
            for i in [0, size / 2, size] {
                let (prefix, suffix) = key.split_at(i);
                for (count, index) in [(2, 1), (5, 1), (5, 3), (10, 9), (101, 55)] {
                    let mut fields: Vec<&[u8]> = vec![b"\0\r\n\xff"; count];
                    fields[0] = b"GET";
                    fields[index] = &key;
                    let mut expected = vec![0xab];
                    fields.encode(&mut expected);
                    let size = expected.len() - 1;
                    fields[index] = suffix;
                    assert!(Prefixed::prepare(&fields, index, prefix, size - 1).is_none());
                    let plan = Prefixed::prepare(&fields, index, prefix, size).unwrap();
                    assert_eq!(plan.packed_len(), size);
                    out.clear();
                    out.push(0xab);
                    plan.encode(&mut out);
                    assert_eq!(out, expected);
                }
            }
        }
    }

    #[test]
    fn argument_must_exist_and_cannot_be_the_verb() {
        for index in [0, 2, usize::MAX] {
            assert!(Prefixed::prepare(&[b"DEL", b"x"], index, b"ns", 100).is_none());
        }
    }
}
