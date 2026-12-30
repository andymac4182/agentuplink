//! Pure capacity arithmetic shared by admission and its formal model.

/// Return the next usage only when a non-zero reservation fits without
/// overflow. The atomic caller repeats this decision after every failed CAS.
#[inline]
pub const fn next_used(used: usize, requested: usize, maximum: usize) -> Option<usize> {
    if requested == 0 {
        return None;
    }
    match used.checked_add(requested) {
        Some(next) if next <= maximum => Some(next),
        _ => None,
    }
}
