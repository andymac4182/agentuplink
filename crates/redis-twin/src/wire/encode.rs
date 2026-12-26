use super::{Error, Limits};

/// Exact size in bytes, including the array header and all bulk delimiters.
#[inline]
pub fn packed_len<A: AsRef<[u8]>>(args: &[A]) -> Result<usize, Error> {
    packed_len_with(args, Limits::default())
}

/// Reject a command before reserving an output buffer. Reply limits do not
/// cap request argument counts: the request's wire byte ceiling does that.
#[inline]
pub fn packed_len_with<A: AsRef<[u8]>>(args: &[A], limits: Limits) -> Result<usize, Error> {
    if args.is_empty() || !limits.is_valid() {
        return Err(Error::NotDispatched);
    }
    let mut size = 3 + digits(args.len());
    for argument in args {
        let n = argument.as_ref().len();
        // Slice lengths fit isize, so even the largest header fits the
        // remaining half of usize. Check the running sum independently.
        size = size
            .checked_add(5 + digits(n) + n)
            .ok_or(Error::NotDispatched)?;
        if size > limits.request {
            return Err(Error::NotDispatched);
        }
    }
    Ok(size)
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

/// Append a preflighted command. Reserve the size returned by [`packed_len`]
/// in the destination once, or the sum of the sizes for a pipeline.
#[inline]
pub fn pack<A: AsRef<[u8]>>(args: &[A], out: &mut Vec<u8>) {
    // Emit each line ending with the next bulk header. That saves an
    // independent Vec append per argument while retaining one payload copy.
    if args.len() < 10 {
        out.extend_from_slice(&[b'*', b'0' + args.len() as u8]);
    } else {
        out.push(b'*');
        decimal(out, args.len());
    }
    for argument in args {
        let bytes = argument.as_ref();
        let n = bytes.len();
        match n {
            0..=9 => out.extend_from_slice(&[b'\r', b'\n', b'$', b'0' + n as u8, b'\r', b'\n']),
            10..=99 => {
                let [a, b] = PAIRS[n];
                out.extend_from_slice(&[b'\r', b'\n', b'$', a, b, b'\r', b'\n']);
            }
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
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(b"\r\n");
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

// Array counts and larger payloads. A usize has at most 20 decimal digits.
fn decimal(out: &mut Vec<u8>, mut n: usize) {
    let mut buffer = [0; 20];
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
    out.extend_from_slice(&buffer[pos..]);
}
