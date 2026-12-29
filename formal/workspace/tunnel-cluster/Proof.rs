#[path = "../../../crates/tunnel-cluster/src/peer_frame/allowance.rs"]
mod allowance;

#[kani::proof]
fn a_peer_charge_is_admitted_only_when_the_exact_balance_fits() {
    let current: usize = kani::any();
    let requested: usize = kani::any();
    let maximum: usize = kani::any();

    let actual = allowance::next_charge(current, requested, maximum);
    let exact = current as u128 + requested as u128;
    assert_eq!(
        actual.map(|value| value as u128),
        (exact <= maximum as u128).then_some(exact)
    );

    kani::cover!(current == maximum && requested == 0 && actual == Some(maximum));
    kani::cover!(current == maximum && requested == 1 && actual.is_none());
    kani::cover!(
        current == usize::MAX && requested == 1 && maximum == usize::MAX && actual.is_none()
    );
    kani::cover!(current == 1 && requested == 1 && maximum == 2 && actual == Some(2));
}
