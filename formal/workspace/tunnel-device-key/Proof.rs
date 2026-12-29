#[path = "../../../crates/tunnel-device-key/src/reference_layout.rs"]
mod reference_layout;

use reference_layout::{MAX_REFERENCE_BYTES, PUBLIC_KEY_BYTES, REFERENCE_PREFIX_BYTES, layout};

#[kani::proof]
fn reference_layout_accepts_exact_nonempty_bounded_envelopes() {
    let provider: usize = kani::any();
    let layout = layout(provider);
    let provider_end = REFERENCE_PREFIX_BYTES as u128 + provider as u128;
    let end = provider_end + PUBLIC_KEY_BYTES as u128;
    let fits = provider > 0 && end <= MAX_REFERENCE_BYTES as u128;

    assert_eq!(layout.is_some(), fits);
    if let Some((actual_provider_end, actual_end)) = layout {
        assert_eq!(actual_provider_end as u128, provider_end);
        assert_eq!(actual_end as u128, end);
        assert!(provider <= u16::MAX as usize);
    }

    kani::cover!(provider == 0 && layout.is_none());
    kani::cover!(provider == 1 && layout.is_some());
    kani::cover!(end == MAX_REFERENCE_BYTES as u128 && layout.is_some());
    kani::cover!(end == MAX_REFERENCE_BYTES as u128 + 1 && layout.is_none());
    kani::cover!(provider == usize::MAX && layout.is_none());
}
