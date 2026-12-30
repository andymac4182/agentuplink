//! Counter arithmetic and reservation order shared by admission and its formal model.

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

/// Reserve the peer first. A global refusal must return exactly our charge,
/// even if another request changed the peer counter in the meantime. There
/// is no await point between these operations.
#[inline]
pub(super) fn try_reserve_pair<E>(
    amount: usize,
    peer: impl FnOnce(usize) -> Result<(), E>,
    global: impl FnOnce(usize) -> Result<(), E>,
    release_peer: impl FnOnce(usize),
) -> Result<(), E> {
    peer(amount)?;
    global(amount).inspect_err(|_| release_peer(amount))
}
