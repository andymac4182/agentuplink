pub(super) const WINDOW_LOG: u32 = 18;
const SMALLEST_WINDOW_LOG: u32 = 10;
/// The most a body may make the other end remember.
pub(super) const MAX_WINDOW_LOG: u32 = 20;

/// To look back on all of a body, whose length may be known.  One that turns
/// out longer than it said is packed a little worse, and no less right.
pub(super) fn window_log(length: Option<u64>) -> u32 {
    let whole = length.and_then(u64::checked_next_power_of_two);
    whole.map_or(WINDOW_LOG, |whole| {
        whole.ilog2().clamp(SMALLEST_WINDOW_LOG, WINDOW_LOG)
    })
}
