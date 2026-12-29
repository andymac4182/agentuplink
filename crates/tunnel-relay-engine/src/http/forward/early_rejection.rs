/// Upper bound on bytes discarded before returning a known-length HTTP/1.1 refusal.
pub(super) const MAX_DRAIN_BYTES: u64 = (1 << 20) + (64 << 10);

pub(super) fn can_drain(declared_length: Option<u64>, expects_continue: bool) -> bool {
    !expects_continue && declared_length.is_some_and(|length| length <= MAX_DRAIN_BYTES)
}

pub(super) fn count_frame(consumed: u64, length: u64) -> Option<u64> {
    consumed
        .checked_add(length)
        .filter(|next| *next <= MAX_DRAIN_BYTES)
}
