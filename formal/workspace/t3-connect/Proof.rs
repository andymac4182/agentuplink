#[path = "../../../crates/t3-connect/src/records/host_request/retention.rs"]
mod retention;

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
