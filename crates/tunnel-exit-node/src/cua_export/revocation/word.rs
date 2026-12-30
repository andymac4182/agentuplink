//! Pure decisions for the CUA revocation accounting word.

pub(super) const ENDED: u64 = 1 << 63;
pub(super) const ACTIVE_MASK: u64 = ENDED - 1;

/// Return the successor word for one admitted activity, or refuse a sealed or
/// full word. The checked increment is safe for every unsealed word below the
/// low-bit capacity and cannot set the high-bit seal.
pub(super) const fn admission_successor(state: u64) -> Option<u64> {
    if state & ENDED != 0 || state & ACTIVE_MASK == ACTIVE_MASK {
        None
    } else {
        state.checked_add(1)
    }
}

/// Whether the atomic fetch-or observed the first end of this word.
pub(super) const fn newly_sealed(previous: u64) -> bool {
    previous & ENDED == 0
}

/// Whether dropping this activity observes the last in-flight item after seal.
pub(super) const fn activity_drop_notifies_prune(previous: u64) -> bool {
    previous & ENDED != 0 && previous & ACTIVE_MASK == 1
}

pub(super) const fn is_ended(state: u64) -> bool {
    state & ENDED != 0
}

pub(super) const fn in_flight(state: u64) -> u64 {
    state & ACTIVE_MASK
}
