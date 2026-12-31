//! Pure packed-word decision shared by the Redis Twin admission gate and its
//! standalone Kani suite. Atomic compare-exchange remains in capacity.rs.

pub(crate) const BYTES: u64 = u32::MAX as u64;
pub(crate) const ITEM: u64 = 1 << 32;
pub(crate) const COUNT: u64 = ((1 << 17) - 1) << 32;
pub(crate) const SLOT: u64 = 1 << 49;
pub(crate) const SLOTS: u64 = ((1 << 12) - 1) << 49;
pub(crate) const INLINE: u64 = SLOTS / SLOT;
pub(crate) const QUEUE_WAIT: u64 = 1 << 61;
pub(crate) const SLOT_WAIT: u64 = 1 << 62;
pub(crate) const WAITING: u64 = QUEUE_WAIT | SLOT_WAIT;
pub(crate) const CLOSED: u64 = 1 << 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Closed,
    Wait(u64),
    Grant(u64),
}

/// Decide one joint queue, byte, and caller-slot claim against a packed word.
///
/// The slot increment is SLOT for inline callers and zero when the caller
/// count is held in Capacity's wide side counter. A zero-byte claim is used
/// only by the isolated slot tests. Ordinary requests pass a positive,
/// prevalidated size.
pub(crate) fn commit_word(
    seen: u64,
    n: u64,
    bytes: u64,
    items: u64,
    callers: u64,
    head: bool,
    slot: u64,
) -> Decision {
    let amount = if n == 0 { 0 } else { ITEM + n };
    if seen & CLOSED != 0 {
        return Decision::Closed;
    }
    if (!head && seen & WAITING != 0)
        || (n != 0 && (seen & COUNT >= items || (seen & BYTES) + n > bytes))
    {
        return Decision::Wait(QUEUE_WAIT);
    }
    if (seen & SLOTS) / SLOT >= callers {
        return Decision::Wait(SLOT_WAIT);
    }
    Decision::Grant(seen + amount + slot)
}
