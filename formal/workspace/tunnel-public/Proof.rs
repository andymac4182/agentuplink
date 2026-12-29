extern crate self as tunnel_catalog;

// The production catalog's address length ceiling is pinned by source.py.
pub const MAX_ADDRESS_NAME: usize = 32;

#[path = "../../../crates/tunnel-public/src/config/labels.rs"]
mod labels;

#[kani::proof]
#[kani::unwind(10)]
fn short_labels_respect_the_alphabet_and_separator() {
    let bytes: [u8; 8] = kani::any();
    let valid = labels::tenant_label_bytes(&bytes);
    let part_of_alphabet = |byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-');
    let alphabet = bytes.into_iter().all(part_of_alphabet);
    let separator = bytes.windows(2).any(|pair| pair == b"--");
    assert_eq!(
        valid,
        alphabet && !separator && bytes[0] != b'-' && bytes[7] != b'-'
    );

    kani::cover!(valid && bytes[1] == b'-');
    kani::cover!(!valid && alphabet && separator && bytes[0] != b'-' && bytes[7] != b'-');
    kani::cover!(!valid && bytes[5] > 127);
}

#[kani::proof]
#[kani::unwind(33)]
fn public_names_and_address_length_keep_their_namespace() {
    let length: usize = kani::any();
    let bytes = [b'a'; 64];
    kani::assume(length <= bytes.len());
    let valid = labels::tenant_label_bytes(&bytes[..length]);
    assert_eq!(valid, length > 0 && length + 2 + MAX_ADDRESS_NAME <= 63);
    assert!(!labels::is_tenant_label("relay"));
    assert!(!labels::is_tenant_label("t3-origin"));

    kani::cover!(valid && length == 29);
    kani::cover!(!valid && length == 30);
}
