#[path = "../../../crates/mesh-cache-distributed/measure/src/budget_policy.rs"]
mod budget_policy;

#[kani::proof]
fn repeat_selection_matches_heap_and_cpu_meter_policy() {
    let heap_samples = kani::any::<[u64; 3]>();
    let cpu_samples = kani::any::<[u64; 5]>();
    let heap_budget: u64 = kani::any();
    let cpu_budget: u64 = kani::any();

    kani::assume(heap_samples[0] <= heap_samples[1] && heap_samples[1] <= heap_samples[2]);
    kani::assume(
        cpu_samples[0] <= cpu_samples[1]
            && cpu_samples[1] <= cpu_samples[2]
            && cpu_samples[2] <= cpu_samples[3]
            && cpu_samples[3] <= cpu_samples[4],
    );
    let heap = budget_policy::check_sorted_totals(heap_samples, heap_budget, 64, 16, false);
    let cpu = budget_policy::check_sorted_totals(cpu_samples, cpu_budget, 64, 16, true);

    let sorted_heap = heap_samples;
    let sorted_cpu = cpu_samples;
    let heap_checked = if heap_budget == 0 {
        sorted_heap[2]
    } else {
        sorted_heap[1]
    };
    let heap_allowance = u128::from(heap_budget) * 4;
    let cpu_allowance = u128::from(cpu_budget) * 4;

    assert_eq!(heap.median_total, sorted_heap[1]);
    assert_eq!(heap.checked_total, heap_checked);
    assert_eq!(heap.strict_zero, heap_budget == 0);
    assert_eq!(heap.exceeded, u128::from(heap_checked) > heap_allowance);
    assert_eq!(cpu.median_total, sorted_cpu[2]);
    assert_eq!(cpu.checked_total, sorted_cpu[2]);
    assert!(!cpu.strict_zero);
    assert_eq!(cpu.exceeded, u128::from(sorted_cpu[2]) > cpu_allowance);

    kani::cover!(heap_budget == 0 && sorted_heap[1] == 0 && sorted_heap[2] > 0);
    kani::cover!(
        heap_budget > 0
            && u128::from(sorted_heap[1]) <= heap_allowance
            && u128::from(sorted_heap[2]) > heap_allowance
    );
    kani::cover!(cpu_budget == 0 && sorted_cpu[2] == 0 && sorted_cpu[4] > 0);
    kani::cover!(cpu_budget == 0 && sorted_cpu[2] > 0);
}

fn check_batch<const UNITS: usize>(batches: usize, budget: u64) {
    let count = UNITS * batches;
    let threshold = budget * batches as u64;
    let exact = budget_policy::check_sorted_totals([threshold; 3], budget, count, UNITS, false);
    let over = budget_policy::check_sorted_totals([threshold + 1; 3], budget, count, UNITS, false);

    assert_eq!(count % UNITS, 0);
    assert_eq!(count / UNITS, batches);
    assert_eq!(exact.checked_total, threshold);
    assert!(!exact.exceeded);
    assert_eq!(over.checked_total, threshold + 1);
    assert!(over.exceeded);
}

#[kani::proof]
fn batch_allowance_uses_count_divided_by_units() {
    let batches = usize::from(kani::any::<u16>()).max(1);
    let budget = u64::from(kani::any::<u16>());
    // Keep the actual divisors explicit. Both contention widths exceed u8.
    check_batch::<1>(batches, budget);
    check_batch::<8>(batches, budget);
    check_batch::<64>(batches, budget);
    check_batch::<256>(batches, budget);
    check_batch::<512>(batches, budget);

    kani::cover!(batches == 1 && budget == 0);
    kani::cover!(batches > 1 && budget > 0);
    kani::cover!(batches == usize::from(u16::MAX) && budget == u64::from(u16::MAX));
}
