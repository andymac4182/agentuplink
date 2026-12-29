#[path = "../../../crates/tunnel-cluster-runtime/src/even_out/budget.rs"]
mod budget;

#[kani::proof]
fn live_count_and_poll_budget_bound_each_release() {
    let held: usize = kani::any();
    let most: usize = kani::any();
    let keep: usize = kani::any();
    let released = budget::release_count(held, most, keep);

    assert!(released <= most && released <= held);
    assert!(held - released >= keep.min(held));
    if held <= keep {
        assert_eq!(released, 0);
    } else if held - keep <= most {
        assert_eq!(held - released, keep);
    } else {
        assert_eq!(released, most);
    }

    kani::cover!(released == 0 && held < keep && most > 0);
    kani::cover!(released == most && most > 0 && held - keep > most);
    kani::cover!(released > 0 && held - released == keep);
}

#[kani::proof]
fn departures_only_reduce_the_previous_allowance() {
    let previous: u32 = kani::any();
    let gone: u32 = kani::any();
    let held: u32 = kani::any();
    let keep: u32 = kani::any();
    let after = budget::after_departures(previous, gone, held, keep);

    assert!(after <= previous && after <= held);
    assert!(held - after >= keep.min(held));
    if gone >= previous || held <= keep {
        assert_eq!(after, 0);
    } else {
        assert!(after <= previous - gone);
        assert!(after == previous - gone || held - after == keep);
    }

    kani::cover!(gone >= previous && previous > 0 && held > keep && after == 0);
    kani::cover!(gone < previous && held <= keep && after == 0);
    kani::cover!(gone > 0 && after > 0 && after == previous - gone);
}
