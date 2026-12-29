//! Capability names of a catalog service record that the relay reads when it
//! serves an `http-proxy-v1` export.  Whoever writes the records uses the
//! same names.

/// Catalog capability carrying the shared active-active HTTP proxy group.
pub const EXIT_NODE_GROUP_ID_CAPABILITY: &str = "exit_node_group_id";

/// Catalog capability enabling the opted-in HTTP proxy authorization mapping.
pub const FORWARD_AUTHORIZATION_CAPABILITY: &str = "forward_authorization";

/// Catalog capability with a service's [`tunnel_http_forward::proxy::Options`].
/// Absent when they are the defaults.
pub const PROXY_OPTIONS_CAPABILITY: &str = "proxy_options";

/// Catalog capability saying whether an `http-proxy-v1` service's bodies may
/// be compressed between the relay and the exit.
pub const HTTP_BODY_ZSTD_CAPABILITY: &str = "http_body_zstd";

/// Whether the service's record lets its bodies be compressed. A record
/// without the field does. Any value but JSON `true` does not, so a value
/// from another release never turns it on.
#[must_use]
pub fn allows_body_zstd(capabilities: &serde_json::Value) -> bool {
    capabilities
        .get(HTTP_BODY_ZSTD_CAPABILITY)
        .is_none_or(|value| value.as_bool() == Some(true))
}

/// Whether a boolean opt-in is on. Anything but JSON `true` is off.
#[must_use]
pub fn opted_in(capabilities: &serde_json::Value, capability: &str) -> bool {
    capabilities
        .get(capability)
        .and_then(serde_json::Value::as_bool)
        == Some(true)
}
