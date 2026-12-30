// Keep each paired cell's first client position in the eligible slice and
// reverse adjacent rounds so every pair runs in opposite order.
pub(crate) fn paired_start(
    eligible_count: usize,
    workload_index: usize,
    width_count: usize,
    width_index: usize,
    pair_index: usize,
) -> usize {
    (workload_index * width_count + width_index + pair_index) % eligible_count
}

pub(crate) fn reverse_paired_round(round: usize) -> bool {
    round % 2 == 1
}
