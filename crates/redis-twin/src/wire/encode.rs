use super::{Command, Error, Limits};

/// Exact size in bytes, including the array header and all bulk delimiters.
#[inline]
pub fn packed_len<A: AsRef<[u8]>>(args: &[A]) -> Result<usize, Error> {
    packed_len_with(args, Limits::default())
}

/// Reject a command before reserving an output buffer. Reply limits do not
/// cap request argument counts: the request's wire byte ceiling does that.
#[inline]
pub fn packed_len_with<A: AsRef<[u8]>>(args: &[A], limits: Limits) -> Result<usize, Error> {
    command_len(args, limits)
}

#[inline]
pub(crate) fn command_len<C: Command + ?Sized>(args: &C, limits: Limits) -> Result<usize, Error> {
    if !limits.is_valid() {
        return Err(Error::NotDispatched);
    }
    args.packed_len(limits.request).ok_or(Error::NotDispatched)
}

/// Append a preflighted command. Reserve the size returned by [`packed_len`]
/// in the destination once, or the sum of the sizes for a pipeline.
#[inline]
pub fn pack<A: AsRef<[u8]>>(args: &[A], out: &mut Vec<u8>) {
    args.encode(out)
}
