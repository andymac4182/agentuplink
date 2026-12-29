//! Wire and value allowances checked before continuing to read a reply.

/// The least a value takes: a marker and a line end.
pub(crate) const LEAST: usize = 3;

/// The number of declared items if their minimum wire size fits.
pub(super) fn declared_items(
    bytes: usize,
    count: u64,
    size: usize,
    overhead: usize,
) -> Option<usize> {
    let left = bytes.checked_sub(overhead)?;
    usize::try_from(count)
        .ok()
        .filter(|count| count.checked_mul(size).is_some_and(|size| size <= left))
}

/// Each later top-level reply needs one slot and at least "+\r\n".
pub(super) fn fits_later_replies(owed: usize, bytes: usize, values: usize) -> bool {
    let later = owed.saturating_sub(1);
    // Compare by division so even a large reply count cannot wrap.
    later <= bytes / LEAST && later <= values
}
