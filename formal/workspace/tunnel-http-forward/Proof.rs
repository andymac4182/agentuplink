
#[path = "../../../crates/tunnel-http-forward/src/error.rs"]
mod error;
#[path = "../../../crates/tunnel-http-forward/src/record.rs"]
mod record;

use record::RecordHeader;

#[kani::proof]
fn fixed_headers_are_canonical_and_within_record_budgets() {
    let wire: [u8; 8] = kani::any();
    let tag = wire[0];
    let flags = wire[1];
    let raw = u64::from(u16::from_be_bytes([wire[2], wire[3]]));
    let payload = u64::from(u32::from_be_bytes([wire[4], wire[5], wire[6], wire[7]]));
    let allowed = flags == 0
        && match tag {
            1 | 2 => raw == 0 && (1..=16_384).contains(&payload),
            3 => raw == 0 && (1..=65_528).contains(&payload),
            4 => raw == 0 && payload == 0,
            5 => (512..=16_384).contains(&raw) && payload < raw && raw <= 32 * payload,
            _ => false,
        };

    let parsed = RecordHeader::decode(wire);
    assert_eq!(parsed.is_ok(), allowed);
    if let Ok(header) = parsed {
        assert_eq!(header.encode(), wire);
        assert_eq!(u64::from(header.payload_len()), payload);
        assert!(8 + payload <= 65_536);
        assert_eq!(
            u64::from(header.body_len()),
            match tag {
                3 => payload,
                5 => raw,
                _ => 0,
            }
        );
    }
    kani::cover!(allowed && tag == 1 && payload == 16_384);
    kani::cover!(allowed && tag == 2);
    kani::cover!(allowed && tag == 3 && payload == 65_528);
    kani::cover!(allowed && tag == 4);
    kani::cover!(allowed && tag == 5 && raw == 32 * payload);
    kani::cover!(!allowed && tag == 3 && flags == 0 && raw == 0 && payload == 65_529);
    kani::cover!(!allowed && tag == 4 && flags == 0 && raw == 1 && payload == 0);
}
