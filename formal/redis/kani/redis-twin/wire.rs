use super::*;

// The driver has accepted a one-byte bulk. The next candidate may be
// truncated or malformed and is followed by another valid frame. A batched
// read must not skip a mismatch to pick up a later reply.
#[kani::proof]
#[kani::unwind(6)]
fn twin_bulk_prefix() {
    let mut layout = ArrayLayout::pipeline(3);
    assert!(layout.observe(3, Frame::Bulk(Some(b"a")), 7));
    let candidate: [u8; 7] = kani::any();
    let after: usize = kani::any();
    kani::assume(after <= 14);
    let mut bytes = *b"$1\r\na\r\n.......$1\r\nz\r\n";
    bytes[7..14].copy_from_slice(&candidate);
    let mut more = layout.following(&bytes[..7 + after]);
    let valid = after >= 7 && matches!(candidate, [b'$', b'1', b'\r', b'\n', _, b'\r', b'\n']);
    let next = more.next();
    assert!(next.is_some() == valid, "wrong bulk run boundary");
    if let Some(cell) = next {
        assert!(cell.len() == 7 && cell[4] == candidate[4]);
    }
    assert!(more.next().is_some() == (valid && after == 14));
    assert!(more.next().is_none());
    kani::cover!(
        valid && after == 14 && candidate[4] == 0,
        "two complete following frames"
    );
    kani::cover!(
        !valid && after == 14 && candidate[6] != b'\n',
        "bad terminator before good frame"
    );
    kani::cover!(valid && after == 13, "incomplete final frame");
    kani::cover!(after == 6, "incomplete candidate");
}
