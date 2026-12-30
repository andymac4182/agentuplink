#[path = "../../../crates/redis-transport/measure/src/lookup_counts.rs"]
mod lookup_counts;

#[kani::proof]
fn lookup_counting_separates_slots_from_found_bytes() {
    let keys = usize::from(kani::any::<u8>());
    let hits = usize::from(kani::any::<u8>());
    let bytes_per_hit = usize::from(kani::any::<u8>());
    kani::assume(hits <= keys);

    let answer = lookup_counts::lookup_counts(keys, hits, bytes_per_hit);
    assert_eq!(answer.values, keys);
    assert_eq!(answer.bytes, hits * bytes_per_hit);
    assert!(answer.bytes <= keys * bytes_per_hit);

    let odd_half = lookup_counts::lookup_counts(257, 129, 256);
    assert_eq!(odd_half.values, 257);
    assert_eq!(odd_half.bytes, 33_024);

    kani::cover!(keys == 0);
    kani::cover!(keys > 0 && hits == 0);
    kani::cover!(keys > 0 && hits == keys);
    kani::cover!(hits > 0 && hits < keys);
}
