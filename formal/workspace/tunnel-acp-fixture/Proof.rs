#[path = "../../../crates/tunnel-acp-fixture/src/correctness.rs"]
mod correctness;

use correctness::{
    IdentifierKind, StopReason, append_marker, identifier_prefix, marker_name_bytes_valid,
    permission_stop_reason,
};
use std::io::{self, Write};

#[derive(Default)]
struct FixedSink {
    bytes: [u8; 8],
    len: usize,
    calls: u8,
}

impl Write for FixedSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let end = self.len + bytes.len();
        if end > self.bytes.len() {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        self.bytes[self.len..end].copy_from_slice(bytes);
        self.len = end;
        self.calls += 1;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn bounded_marker_byte_names_reject_empty_and_linebreaks() {
    let bytes: [u8; 4] = kani::any();
    let length: u8 = kani::any();
    kani::assume(length <= 4);
    let name = &bytes[..usize::from(length)];
    let expected = length != 0 && !name.contains(&b'\r') && !name.contains(&b'\n');
    assert!(marker_name_bytes_valid(name) == expected);

    kani::cover!(length == 0);
    kani::cover!(length > 0 && name.contains(&b'\r'));
    kani::cover!(length > 0 && name.contains(&b'\n'));
    kani::cover!(expected);
}

#[kani::proof]
#[kani::unwind(8)]
fn marker_append_uses_one_write_or_refuses_before_writing() {
    let mut empty = FixedSink::default();
    assert!(append_marker(&mut empty, "").is_err());
    assert!(empty.calls == 0 && empty.len == 0);

    let mut lf = FixedSink::default();
    assert!(append_marker(&mut lf, "a\nb").is_err());
    assert!(lf.calls == 0 && lf.len == 0);

    let mut cr = FixedSink::default();
    assert!(append_marker(&mut cr, "a\rb").is_err());
    assert!(cr.calls == 0 && cr.len == 0);

    let mut valid = FixedSink::default();
    assert!(append_marker(&mut valid, "turn-0").is_ok());
    assert!(valid.calls == 1);
    assert!(valid.len == 7);
    assert!(&valid.bytes[..7] == b"turn-0\n");

    kani::cover!(empty.calls == 0);
    kani::cover!(lf.calls == 0);
    kani::cover!(cr.calls == 0);
    kani::cover!(valid.calls == 1 && valid.bytes[6] == b'\n');
}

#[kani::proof]
#[kani::unwind(4)]
fn typed_waiter_id_prefixes_do_not_alias() {
    let tag: u8 = kani::any();
    let kind = if tag & 1 == 0 {
        IdentifierKind::String
    } else {
        IdentifierKind::Other
    };
    let actual = identifier_prefix(kind);
    let expected = match kind {
        IdentifierKind::String => "s:",
        IdentifierKind::Other => "n:",
    };
    assert!(actual == expected);
    assert!(identifier_prefix(IdentifierKind::String) != identifier_prefix(IdentifierKind::Other));

    kani::cover!(kind == IdentifierKind::String);
    kani::cover!(kind == IdentifierKind::Other);
}

#[kani::proof]
#[kani::unwind(16)]
fn permission_outcome_maps_to_one_v1_stop_reason() {
    let cancelled: bool = kani::any();
    let rejected_option: bool = kani::any();
    let actual = permission_stop_reason(cancelled, rejected_option);
    let expected = if cancelled {
        StopReason::Cancelled
    } else if rejected_option {
        StopReason::Refusal
    } else {
        StopReason::EndTurn
    };
    assert!(actual == expected);
    assert!(
        actual.as_str()
            == match expected {
                StopReason::Cancelled => "cancelled",
                StopReason::Refusal => "refusal",
                StopReason::EndTurn => "end_turn",
            }
    );

    kani::cover!(cancelled && rejected_option);
    kani::cover!(cancelled && !rejected_option);
    kani::cover!(!cancelled && rejected_option);
    kani::cover!(!cancelled && !rejected_option);
}
