#[path = "../../../crates/tunnel-core/src/config/bounds.rs"]
mod bounds;

#[kani::proof]
fn accepts_exactly_the_ordered_bounded_rotation_timings() {
    let interval: u64 = kani::any();
    let handshake: u64 = kani::any();
    let overlap: u64 = kani::any();

    let accepted = bounds::validate_rotation(interval, handshake, overlap).is_ok();
    let within_policy = 0 < handshake
        && handshake <= 300
        && handshake < overlap
        && overlap <= 3_600
        && overlap < interval
        && interval <= 86_400;

    assert_eq!(accepted, within_policy);
    kani::cover!(accepted && handshake == 1 && overlap == 2 && interval == 3);
    kani::cover!(accepted && handshake == 300 && overlap == 3_600 && interval == 86_400);
    kani::cover!(!accepted && handshake == overlap && overlap == 300 && interval == 301);
    kani::cover!(!accepted && overlap == interval && overlap == 3_600 && handshake == 1);
}
