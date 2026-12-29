#[path = "../../../crates/tunnel-relay-engine/src/http/forward/early_rejection.rs"]
mod early_rejection;

const LIMIT: u64 = 1_114_112;

#[kani::proof]
fn only_known_bounded_bodies_without_expect_are_drained() {
    let size: u64 = kani::any();
    let has_declared_size: bool = kani::any();
    let expects: bool = kani::any();
    let length = has_declared_size.then_some(size);
    let ok = early_rejection::can_drain(length, expects);
    assert_eq!(ok, has_declared_size && !expects && size <= LIMIT);

    kani::cover!(ok && size == LIMIT);
    kani::cover!(!ok && has_declared_size && !expects && size == LIMIT + 1);
    kani::cover!(!ok && has_declared_size && expects && size == LIMIT);
    kani::cover!(!ok && !has_declared_size && !expects);
}

#[kani::proof]
fn body_accounting_never_exceeds_drain_allowance_or_wraps() {
    let consumed: u64 = kani::any();
    let frame: u64 = kani::any();
    let expected = u128::from(consumed) + u128::from(frame);
    let counted = early_rejection::count_frame(consumed, frame);
    assert_eq!(
        counted.map(u128::from),
        (expected <= u128::from(LIMIT)).then_some(expected)
    );
    if let Some(total) = counted {
        assert!(total >= consumed && total <= LIMIT);
    }

    kani::cover!(counted == Some(LIMIT) && consumed < LIMIT && frame > 0);
    kani::cover!(counted.is_none() && consumed == LIMIT && frame == 1);
    kani::cover!(counted.is_none() && consumed == u64::MAX && frame > 0);
}
