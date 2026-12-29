//! Rules for what a host may ask of an embedded relay, checked at its start.
//! A configuration reader applies the same ones, so that a bad file is
//! refused before anything runs.

/// The most names `embedded.drop_request_headers` may list.
pub const MAX_EMBEDDED_DROP_REQUEST_HEADERS: usize = 32;

/// The longest name `embedded.drop_request_headers` may list, in bytes.
const MAX_EMBEDDED_DROP_REQUEST_HEADER_BYTES: usize = 64;

/// Header names `embedded.drop_request_headers` may never list.
///
/// The relay reads them (`authorization`, `host`, `accept`, the upgrade
/// handshake), a profile forwards them (`last-event-id`), or their refusal
/// is itself a decision that a deployment's configuration must not undo:
/// `cookie` is a credential, and `origin` is refused because no
/// `http-forward` endpoint is browser-capable (docs/mcp.md, M3-11).
const UNDROPPABLE_REQUEST_HEADERS: [&str; 13] = [
    "accept",
    "authorization",
    "connection",
    "cookie",
    "expect",
    "host",
    "keep-alive",
    "last-event-id",
    "origin",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Prefixes of header names `embedded.drop_request_headers` may never list:
/// the body's description, the MCP and ACP protocol headers, the WebSocket
/// handshake, the hop-by-hop `proxy-*` family, and the relay's own
/// namespaces, where a header a consumer presents must stay refused rather
/// than be dropped (the principal binding, M3-04).
const UNDROPPABLE_REQUEST_HEADER_PREFIXES: [&str; 7] = [
    "content-",
    "mcp-",
    "acp-",
    "sec-websocket-",
    "proxy-",
    "tunnel-",
    "x-agent-tunnel-",
];

/// Why `name` cannot be listed in `embedded.drop_request_headers`, or `None`
/// when it can: a lower-case HTTP token of bounded length that the relay
/// neither reads nor decides on.
fn embedded_drop_request_header_refusal(name: &str) -> Option<&'static str> {
    let token = !name.is_empty()
        && name.len() <= MAX_EMBEDDED_DROP_REQUEST_HEADER_BYTES
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        });
    if !token {
        return Some(
            "embedded.drop_request_headers names must be 1..=64 bytes of lower-case ASCII letters, digits, `-`, `_` or `.`",
        );
    }
    if UNDROPPABLE_REQUEST_HEADERS.contains(&name)
        || UNDROPPABLE_REQUEST_HEADER_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
    {
        return Some(
            "embedded.drop_request_headers must not name a header the relay reads or decides on: accept, authorization, connection, cookie, expect, host, keep-alive, last-event-id, origin, te, trailer, transfer-encoding, upgrade, or any content-*, mcp-*, acp-*, sec-websocket-*, proxy-*, tunnel-* or x-agent-tunnel-* header",
        );
    }
    None
}

/// The refusal for a whole `drop_request_headers` list, or `None`.
pub fn embedded_drop_request_headers_refusal(names: &[String]) -> Option<&'static str> {
    if names.len() > MAX_EMBEDDED_DROP_REQUEST_HEADERS {
        return Some("embedded.drop_request_headers must list at most 32 names");
    }
    if let Some(refusal) = names
        .iter()
        .find_map(|name| embedded_drop_request_header_refusal(name))
    {
        return Some(refusal);
    }
    let distinct: std::collections::BTreeSet<&str> = names.iter().map(String::as_str).collect();
    (distinct.len() != names.len())
        .then_some("embedded.drop_request_headers must not repeat a name")
}

/// Whether `prefix` can mount the relay's routes: one or more `/segment`
/// parts, no trailing slash, unreserved URL characters only.
pub fn embedded_path_prefix_is_valid(prefix: &str) -> bool {
    if prefix.len() > 128 || !prefix.starts_with('/') {
        return false;
    }
    prefix[1..].split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~')
            })
    })
}
