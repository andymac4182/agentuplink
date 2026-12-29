#[path = "../../../crates/tunnel-connector/src/capsule/integers.rs"]
mod integers;

#[kani::proof]
#[kani::unwind(9)]
fn wire_integer_width_round_trip_and_truncation() {
    let value: u64 = kani::any();
    kani::assume(value < 1 << 62);
    let (word, width) = integers::encode(value);
    let expected_width = if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    };
    assert_eq!(width, expected_width);

    let array = word.to_be_bytes();
    let wire = &array[8 - width..];
    assert_eq!(integers::decode(wire), Some((value, width)));

    let truncated: usize = kani::any();
    kani::assume(truncated < width);
    assert_eq!(integers::decode(&wire[..truncated]), None);

    kani::cover!(value == 63 && width == 1);
    kani::cover!(value == 64 && width == 2);
    kani::cover!(value == 16_384 && width == 4);
    kani::cover!(value == 1 << 30 && width == 8);
    kani::cover!(value == (1 << 62) - 1 && truncated == 7);
}
