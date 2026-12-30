#[path = "../../../tests/redis-transport-contract/race/src/paired_order.rs"]
mod paired_order;

use paired_order::{paired_start, reverse_paired_round};

#[kani::proof]
fn paired_three_client_cells_rotate_start_and_remain_in_bounds() {
    let workload_index: usize = kani::any();
    let width_count: usize = kani::any();
    let width_index: usize = kani::any();
    kani::assume(workload_index < 3);
    kani::assume(width_count > 0 && width_count <= 6);
    kani::assume(width_index < width_count);

    let starts = [
        paired_start(3, workload_index, width_count, width_index, 0),
        paired_start(3, workload_index, width_count, width_index, 1),
        paired_start(3, workload_index, width_count, width_index, 2),
    ];
    assert!(starts[0] < 3 && starts[1] < 3 && starts[2] < 3);
    assert_ne!(starts[0], starts[1]);
    assert_ne!(starts[0], starts[2]);
    assert_ne!(starts[1], starts[2]);

    kani::cover!(starts == [0, 1, 2]);
    kani::cover!(starts == [1, 2, 0]);
    kani::cover!(starts == [2, 0, 1]);
}

#[kani::proof]
fn adjacent_paired_rounds_reverse_order() {
    let pair: usize = kani::any();
    kani::assume(pair <= (usize::MAX - 1) / 2);
    let forward = reverse_paired_round(pair * 2);
    let reverse = reverse_paired_round(pair * 2 + 1);
    assert!(!forward);
    assert!(reverse);

    kani::cover!(pair == 0 && !forward && reverse);
    kani::cover!(pair == 1 && !forward && reverse);
    kani::cover!(pair == (usize::MAX - 1) / 2 && !forward && reverse);
}

#[kani::proof]
fn one_and_two_eligible_clients_have_no_holes() {
    let work: usize = kani::any();
    let widths: usize = kani::any();
    let width: usize = kani::any();
    kani::assume(work < 3 && widths > 0 && widths <= 6 && width < widths);
    assert_eq!(paired_start(1, work, widths, width, 0), 0);
    let first = paired_start(2, work, widths, width, 0);
    let next = paired_start(2, work, widths, width, 1);
    assert!(first < 2 && next < 2 && first != next);
    kani::cover!(first == 0 && next == 1);
    kani::cover!(first == 1 && next == 0);
}
