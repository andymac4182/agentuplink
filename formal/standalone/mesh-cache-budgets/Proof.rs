#[path = "../../../crates/mesh-cache-distributed/measure/src/budget_policy.rs"]
mod budget_policy;

#[kani::proof]
fn cache_byte_ceiling_selection_matches_all_allocation_cases() {
    let allocations = u64::from(kani::any::<u8>());
    let calibrated_bytes = if kani::any::<bool>() {
        Some(kani::any::<u64>())
    } else {
        None
    };

    let selected = budget_policy::byte_ceiling(allocations, calibrated_bytes);
    let expected = if allocations == 0 {
        0
    } else {
        calibrated_bytes.unwrap_or(u64::MAX)
    };
    assert_eq!(selected, expected);
    if allocations == 0 {
        assert_eq!(selected, 0);
    } else if let Some(calibrated) = calibrated_bytes {
        assert_eq!(selected, calibrated);
    } else {
        assert_eq!(selected, u64::MAX);
    }

    kani::cover!(allocations == 0 && calibrated_bytes.is_none());
    kani::cover!(allocations == 0 && calibrated_bytes.is_some_and(|bytes| bytes > 0));
    kani::cover!(allocations > 0 && calibrated_bytes == Some(0));
    kani::cover!(allocations > 0 && calibrated_bytes.is_some_and(|bytes| bytes > 0));
    kani::cover!(allocations > 0 && calibrated_bytes.is_none());
}
