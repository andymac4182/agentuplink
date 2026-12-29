#[path = "../../../crates/tunnel-relay/src/config/descriptors.rs"]
mod descriptors;

#[kani::proof]
fn descriptor_floor_accounts_for_all_pools_without_wrapping() {
    let serving: u64 = kani::any();
    let refusals: u64 = kani::any();
    let waiting: u64 = kani::any();
    let masque: bool = kani::any();
    let public: u64 = kani::any();
    let devices: u64 = kani::any();

    let own = descriptors::own_listeners(serving, refusals, waiting, masque);
    let floor = descriptors::total(own, public, devices);
    let own_exact =
        2 * (u128::from(serving) + u128::from(refusals) + u128::from(waiting)) + u128::from(masque);
    let total_exact = own_exact + u128::from(public) + u128::from(devices);
    let limit = u128::from(u64::MAX);
    assert_eq!(u128::from(own), own_exact.min(limit));
    assert_eq!(u128::from(floor), total_exact.min(limit));

    kani::cover!(serving == 1 && refusals == 1 && waiting == 1 && masque && own == 7);
    kani::cover!(own == 0 && public == 3 && devices == 2 && floor == 5);
    kani::cover!(own_exact > limit && own == u64::MAX);
    kani::cover!(own_exact < limit && total_exact > limit && floor == u64::MAX);
}
