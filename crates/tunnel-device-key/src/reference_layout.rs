//! Identity-reference envelope layout. Provider references remain opaque here.

pub(super) const REFERENCE_MAGIC: &[u8] = b"AGENTUPLINK-HARDWARE-P256\0";
pub(super) const REFERENCE_PREFIX_BYTES: usize = REFERENCE_MAGIC.len() + 1 + 1 + 2;
pub(super) const MAX_REFERENCE_BYTES: usize = 8 * 1024;
pub(super) const PUBLIC_KEY_BYTES: usize = 65;

/// End offsets of the provider record and envelope when the envelope fits.
pub(super) fn layout(provider_bytes: usize) -> Option<(usize, usize)> {
    if provider_bytes == 0 {
        return None;
    }
    let provider_end = REFERENCE_PREFIX_BYTES.checked_add(provider_bytes)?;
    let end = provider_end.checked_add(PUBLIC_KEY_BYTES)?;
    (end <= MAX_REFERENCE_BYTES).then_some((provider_end, end))
}
