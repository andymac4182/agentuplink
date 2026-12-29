/// Limit a queued decision using the actor's live count, including exits
/// that have disconnected on their own since the last poll.
#[must_use]
pub fn release_count(held: usize, most: usize, keep: usize) -> usize {
    most.min(held.saturating_sub(keep))
}

/// Spend the previous allowance and preserve the retention floor with a live count.
pub(super) fn after_departures(previous: u32, gone: u32, held: u32, keep: u32) -> u32 {
    previous.saturating_sub(gone).min(held.saturating_sub(keep))
}
