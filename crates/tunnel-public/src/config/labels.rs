/// The public name at which connectors open sessions for every tenant.
pub(super) const RELAY_LABEL: &str = "relay";
/// What a distribution in front calls the relay itself (deploy/aws).
const ORIGIN_LABEL: &str = "t3-origin";
/// Separates the address and tenant names inside one DNS label.
pub(super) const SEPARATOR: &str = "--";
const DNS_LABEL_LIMIT: usize = 63;
/// Leaves room for the longest name of an address in the same DNS label.
pub(super) const MAX_TENANT_LABEL: usize =
    DNS_LABEL_LIMIT - SEPARATOR.len() - tunnel_catalog::MAX_ADDRESS_NAME;

/// Lower-case letters, digits and inner hyphens.
pub fn is_label(label: &str) -> bool {
    label_bytes(label.as_bytes())
}

fn label_bytes(label: &[u8]) -> bool {
    !label.is_empty()
        && label.len() <= DNS_LABEL_LIMIT
        && !label.starts_with(b"-")
        && !label.ends_with(b"-")
        && label
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Whether a tenant may have this label.
pub fn is_tenant_label(label: &str) -> bool {
    tenant_label_bytes(label.as_bytes())
}

pub(super) fn tenant_label_bytes(label: &[u8]) -> bool {
    label.len() <= MAX_TENANT_LABEL
        && label_bytes(label)
        && label != RELAY_LABEL.as_bytes()
        && label != ORIGIN_LABEL.as_bytes()
        && !label
            .windows(SEPARATOR.len())
            .any(|pair| pair == SEPARATOR.as_bytes())
}
