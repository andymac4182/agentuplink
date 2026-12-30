#[path = "../../../tests/mesh-coordination-model/src/owner_fence.rs"]
mod owner_fence;

#[kani::proof]
fn lease_fence_requires_live_owner_token_and_generation() {
    let owner_is_live = kani::any::<bool>();
    let owner_token = kani::any::<u8>();
    let lease_token = kani::any::<u8>();
    let owner_generation = kani::any::<u64>();
    let lease_generation = kani::any::<u64>();

    let live_owner = owner_is_live.then_some((&owner_token, owner_generation));
    let current = owner_fence::lease_fence_is_current(live_owner, &lease_token, lease_generation);
    assert_eq!(
        current,
        owner_is_live && owner_token == lease_token && owner_generation == lease_generation
    );

    kani::cover!(!owner_is_live);
    kani::cover!(
        owner_is_live && owner_token == lease_token && owner_generation == lease_generation
    );
    kani::cover!(
        owner_is_live && owner_token != lease_token && owner_generation == lease_generation
    );
    kani::cover!(
        owner_is_live && owner_token == lease_token && lease_generation < owner_generation
    );
    kani::cover!(
        owner_is_live && owner_token == lease_token && lease_generation > owner_generation
    );
}

#[kani::proof]
fn replacement_generation_rejects_stale_lease() {
    let lease_token = kani::any::<u8>();
    let old_generation = kani::any::<u64>();
    let replacement_generation = kani::any::<u64>();

    if old_generation < replacement_generation {
        assert!(!owner_fence::lease_fence_is_current(
            Some((&lease_token, replacement_generation)),
            &lease_token,
            old_generation,
        ));
        kani::cover!(old_generation < replacement_generation);
    }
}
