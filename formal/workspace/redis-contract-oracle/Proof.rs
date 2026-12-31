#[path = "../../../tests/redis-transport-contract/src/fixture_codec.rs"]
mod fixture_codec;

#[kani::proof]
#[kani::unwind(6)]
fn short_bulk_header_round_trips_one_to_three_decimal_digits() {
    let value = kani::any::<usize>();
    kani::assume(value <= 999);

    let mut digits_buffer = [0u8; 20];
    let digits = fixture_codec::decimal_bytes(value, &mut digits_buffer);
    let mut header = [0u8; 24];
    header[0] = b'$';
    header[1..1 + digits.len()].copy_from_slice(digits);
    header[1 + digits.len()] = b'\r';
    header[2 + digits.len()] = b'\n';
    let header_len = digits.len() + 3;

    assert_eq!(
        fixture_codec::short_bulk_header(&header[..header_len]),
        Some((header_len, Some(value)))
    );
    kani::cover!(digits.len() == 1);
    kani::cover!(digits.len() == 2);
    kani::cover!(digits.len() == 3);
}

#[kani::proof]
#[kani::unwind(4)]
fn short_bulk_header_rejects_non_decimal_header_bytes() {
    let bad = kani::any::<u8>();
    kani::assume(!(b'0'..=b'9').contains(&bad));
    let header = [b'$', bad, b'\r', b'\n'];
    assert_eq!(fixture_codec::short_bulk_header(&header), None);
    kani::cover!(bad == b'X');
}
