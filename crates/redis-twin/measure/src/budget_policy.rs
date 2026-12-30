//! Dependency-free per-repeat budget decisions shared by measurement binaries.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BudgetDecision {
    pub(crate) median_total: u64,
    pub(crate) checked_total: u64,
    pub(crate) strict_zero: bool,
    pub(crate) exceeded: bool,
}

/// Apply the measurement policy to one metric's sorted repeat totals.
///
/// A zero heap ceiling checks the largest repeat so a single bad sample cannot
/// disappear in the median. Positive ceilings and CPU ceilings use the median.
/// `units` normalizes batch measurements to a complete number of units.
pub(crate) fn check_sorted_totals<const N: usize>(
    totals: [u64; N],
    budget: u64,
    count: usize,
    units: usize,
    cpu: bool,
) -> BudgetDecision {
    assert!(N > 0 && count != 0 && units != 0 && count.is_multiple_of(units));
    let median_total = totals[N / 2];
    let strict_zero = !cpu && budget == 0;
    let checked_total = if strict_zero {
        totals[N - 1]
    } else {
        median_total
    };
    let allowance_total = u128::from(budget) * (count / units) as u128;
    BudgetDecision {
        median_total,
        checked_total,
        strict_zero,
        exceeded: u128::from(checked_total) > allowance_total,
    }
}
