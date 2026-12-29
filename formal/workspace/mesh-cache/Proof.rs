#[path = "../../../crates/mesh-cache/src/budget.rs"]
mod budget;
#[path = "../../../crates/mesh-cache/src/expiry.rs"]
mod expiry;

#[kani::proof]
#[kani::unwind(5)]
fn reserve_acq_rel_never_overbooks_or_changes_rejected_state() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let used = kani::any::<usize>();
    let charge = kani::any::<usize>();
    let limit = kani::any::<usize>();
    let expected = used
        .checked_add(charge)
        .filter(|next| *next <= limit);
    let counter = AtomicUsize::new(used);

    let result = budget::try_reserve_acq_rel(&counter, charge, limit);
    assert_eq!(result.is_ok(), expected.is_some());
    match expected {
        Some(next) => {
            assert_eq!(counter.load(Ordering::Acquire), next);
            assert!(next <= limit);
        }
        None => {
            assert_eq!(result, Err(used));
            assert_eq!(counter.load(Ordering::Acquire), used);
        }
    }

    kani::cover!(expected.is_some());
    kani::cover!(expected.is_none());
    kani::cover!(used.checked_add(charge).is_none());
}

#[kani::proof]
#[kani::unwind(5)]
fn expiry_hint_tracks_the_minimum_and_uses_an_inclusive_cutoff() {
    let deadlines = kani::any::<[u8; 4]>();
    let mut expected = deadlines[0];
    for deadline in deadlines.iter().copied().skip(1) {
        expected = expected.min(deadline);
    }

    let mut hint = expiry::ExpiryHint::default();
    for deadline in deadlines {
        hint.observe(deadline);
    }
    assert_eq!(hint.earliest(), Some(expected));

    let now = kani::any::<u8>();
    assert_eq!(hint.due(now), expected <= now);
    kani::cover!(expected == deadlines[0]);
    kani::cover!(expected == deadlines[3]);
}
