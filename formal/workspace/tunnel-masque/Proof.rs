#[path = "../../../crates/tunnel-masque/src/target.rs"]
mod target;

#[kani::proof]
fn dynamic_ports_are_bounded_and_consecutive_offers_differ() {
    let sequence: u16 = kani::any();
    let current = target::port_for_sequence(sequence);
    let next = target::port_for_sequence(sequence.wrapping_add(1));

    assert!(current >= 49_152);
    assert_eq!(u32::from(current), 49_152 + u32::from(sequence) % 16_384);
    assert_ne!(current, next);
    kani::cover!(sequence == 16_383 && current == 65_535 && next == 49_152);
    kani::cover!(sequence == u16::MAX && current == 65_535 && next == 49_152);
}
