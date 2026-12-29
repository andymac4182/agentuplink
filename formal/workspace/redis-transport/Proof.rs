#[path = "../../../crates/redis-transport/src/reply/allowance.rs"]
mod allowance;

#[kani::proof]
fn declared_items_fit_only_with_overhead_and_minimum_wire_bytes() {
    let bytes: usize = kani::any();
    let count: u64 = kani::any();
    let overhead: usize = kani::any();
    let size = if kani::any() { 1 } else { 3 };
    let found = allowance::declared_items(bytes, count, size, overhead);
    let fits = u128::from(count) * size as u128 + overhead as u128 <= bytes as u128;

    assert_eq!(found.is_some(), fits);
    if let Some(found) = found {
        assert_eq!(found as u128, u128::from(count));
    }

    kani::cover!(size == 1 && bytes == 5 && count == 3 && overhead == 2 && fits);
    kani::cover!(size == 3 && bytes == 5 && count == 2 && overhead == 0 && !fits);
    kani::cover!(count == 0 && bytes == 1 && overhead == 2 && !fits);
    kani::cover!(count == u64::MAX && size == 3 && !fits);
}

#[kani::proof]
fn later_pipeline_replies_require_both_budgets() {
    let owed: usize = kani::any();
    let bytes: usize = kani::any();
    let values: usize = kani::any();
    let later = owed.saturating_sub(1);
    let minimum_bytes = 3 * later as u128;
    let fits = allowance::fits_later_replies(owed, bytes, values);

    assert_eq!(fits, minimum_bytes <= bytes as u128 && later <= values);
    kani::cover!(owed == 1 && bytes == 0 && values == 0 && fits);
    kani::cover!(owed == 2 && bytes == 3 && values == 1 && fits);
    kani::cover!(owed == 2 && bytes == 2 && values == 1 && !fits);
    kani::cover!(owed == 2 && bytes == 3 && values == 0 && !fits);
}
