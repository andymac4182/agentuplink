/// Advance past the first usable slot when both arrival and slot meet the deadline.
pub(crate) fn advance(next: u64, earliest: u64, at: u64, last: u64, between: u64) -> Option<u64> {
    let slot = next.max(earliest);
    if slot > last || at > last {
        return None;
    }
    slot.checked_add(between)
}

#[cfg(test)]
mod tests {
    use super::advance;

    #[test]
    fn refuses_a_slot_whose_successor_cannot_be_represented() {
        assert_eq!(advance(u64::MAX - 1, 0, 0, u64::MAX, 1), Some(u64::MAX));
        assert_eq!(advance(u64::MAX, 0, 0, u64::MAX, 1), None);
    }
}
