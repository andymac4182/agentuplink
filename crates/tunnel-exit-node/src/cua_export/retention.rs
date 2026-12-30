//! Pure admission policy. Only the owner can release or evict a session.

pub(super) const LEASE_IDLE_NS: u64 = 300 * 1_000_000_000;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Retention {
    Keep,
    ReleaseLease,
    Evictable { idle_ns: u64 },
}

/// No idle duration exists while an exchange still owns a session handle.
/// An ambiguous input may still have effects at the backend and requires
/// explicit release even if the transport has already stopped waiting.
pub(super) const fn retention(
    idle_ns: Option<u64>,
    holds_lease: bool,
    ambiguous_input: bool,
) -> Retention {
    match idle_ns {
        None => Retention::Keep,
        Some(idle_ns) if !holds_lease => Retention::Evictable { idle_ns },
        Some(ns) if ns >= LEASE_IDLE_NS && !ambiguous_input => Retention::ReleaseLease,
        Some(_) => Retention::Keep,
    }
}

#[cfg(test)]
mod tests {
    use super::{LEASE_IDLE_NS, Retention, retention};

    #[test]
    fn only_an_idle_holder_with_a_known_outcome_can_time_out() {
        use Retention::{Evictable, Keep, ReleaseLease};
        for (idle, held, ambiguous, expected) in [
            (None, false, false, Keep),
            (None, true, false, Keep),
            (Some(3), false, false, Evictable { idle_ns: 3 }),
            (Some(LEASE_IDLE_NS - 1), true, false, Keep),
            (Some(LEASE_IDLE_NS), true, false, ReleaseLease),
            (Some(u64::MAX), true, true, Keep),
        ] {
            assert_eq!(retention(idle, held, ambiguous), expected);
        }
    }
}
