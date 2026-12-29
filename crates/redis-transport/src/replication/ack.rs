//! Pure replication-offset bounds shared by ACK handling and its proofs.

/// Maximum offset representable by Redis's signed `long long` replication API.
pub(crate) const MAX_REPLICATION_OFFSET: u64 = i64::MAX as u64;

/// Extend the bytes delivered after `base` without crossing Redis's offset
/// range or overflowing the caller's delivery count.
pub(crate) const fn delivered_after(base: u64, delivered: u64, additional: u64) -> Option<u64> {
    if base > MAX_REPLICATION_OFFSET {
        return None;
    }
    let Some(next) = delivered.checked_add(additional) else {
        return None;
    };
    let Some(upper) = base.checked_add(next) else {
        return None;
    };
    if upper <= MAX_REPLICATION_OFFSET {
        Some(next)
    } else {
        None
    }
}

/// Whether an explicitly requested ACK is monotone and covers only bytes the
/// caller has received in this PSYNC history.
pub(crate) const fn offset_allowed(
    base: u64,
    delivered: u64,
    last_sent: Option<u64>,
    candidate: u64,
) -> bool {
    if base > MAX_REPLICATION_OFFSET || candidate > MAX_REPLICATION_OFFSET {
        return false;
    }
    let Some(upper) = base.checked_add(delivered) else {
        return false;
    };
    if upper > MAX_REPLICATION_OFFSET || candidate < base || candidate > upper {
        return false;
    }
    match last_sent {
        Some(previous) => candidate >= previous,
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivered_and_ack_offsets_stay_in_signed_range_and_history() {
        assert_eq!(delivered_after(10, 2, 3), Some(5));
        assert_eq!(delivered_after(MAX_REPLICATION_OFFSET, 0, 1), None);
        assert!(offset_allowed(10, 3, None, 13));
        assert!(!offset_allowed(10, 3, Some(12), 11));
        assert!(!offset_allowed(10, 3, None, 14));
        assert!(!offset_allowed(
            MAX_REPLICATION_OFFSET,
            1,
            None,
            MAX_REPLICATION_OFFSET
        ));
    }
}
