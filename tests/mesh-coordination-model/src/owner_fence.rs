//! Pure fencing predicate shared with the standalone Kani proof.

pub(crate) fn lease_fence_is_current<T: Eq>(
    live_owner: Option<(&T, u64)>,
    lease_token: &T,
    lease_generation: u64,
) -> bool {
    live_owner.is_some_and(|(owner_token, owner_generation)| {
        owner_token == lease_token && owner_generation == lease_generation
    })
}
