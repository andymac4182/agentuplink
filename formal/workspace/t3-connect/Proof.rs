#[path = "../../../crates/t3-connect/src/records/host_request/retention.rs"]
mod retention;

#[path = "../../../crates/t3-connect/src/records/endpoint/ownership.rs"]
mod ownership;

#[path = "../../../crates/t3-connect/src/records/machine/ownership.rs"]
mod machine;

#[kani::proof]
fn a_machine_join_is_never_removed_by_an_older_generation() {
    let same: bool = kani::any();
    let linked: Option<u128> = kani::any();
    let current: Option<u128> = kani::any();
    let remove = machine::owns(same, linked, current);
    match (linked, current) {
        (None, None) => assert_eq!(remove, same),
        (Some(left), Some(right)) => assert_eq!(remove, same && left == right),
        _ => assert!(!remove),
    }
    kani::cover!(same && linked.is_none() && current.is_none() && remove);
    kani::cover!(same && linked.is_none() && current.is_some() && !remove);
    kani::cover!(same && linked.is_some() && current.is_none() && !remove);
    kani::cover!(same && linked.is_some() && linked == current && remove);
    kani::cover!(same && linked.is_some() && current.is_some() && linked != current && !remove);
    kani::cover!(!same && linked.is_some() && linked == current && !remove);
}

#[kani::proof]
fn endpoint_reuse_requires_a_managed_link_and_device_ownership() {
    use ownership::Binding;

    let managed: bool = kani::any();
    let assigned: u128 = kani::any();
    let found: u128 = kani::any();
    let state: u8 = kani::any();
    let binding = match state {
        0 => Binding::Legacy,
        1 => Binding::Assigned(assigned),
        _ => Binding::Unavailable,
    };
    let reused = ownership::owns(managed, binding, found);
    assert_eq!(
        reused,
        managed && (state == 0 || (state == 1 && assigned == found))
    );
    kani::cover!(!managed && state == 0 && !reused);
    kani::cover!(managed && state == 0 && reused);
    kani::cover!(managed && state == 1 && assigned == found && reused);
    kani::cover!(managed && state == 1 && assigned != found && !reused);
    kani::cover!(managed && state > 1 && !reused);
}

#[kani::proof]
fn pending_eviction_counts_the_incoming_request() {
    let sender_pending: usize = kani::any();
    let largest_pending: usize = kani::any();
    let use_sender = retention::displace_from_sender(sender_pending, largest_pending);

    assert_eq!(
        use_sender,
        largest_pending as u128 <= sender_pending as u128 + 1
    );
    kani::cover!(sender_pending == largest_pending && largest_pending > 0 && use_sender);
    kani::cover!(sender_pending == 1 && largest_pending == 2 && use_sender);
    kani::cover!(sender_pending == 1 && largest_pending == 3 && !use_sender);
    kani::cover!(sender_pending == usize::MAX && largest_pending == usize::MAX && use_sender);
}
