//! The M8-01 pin: which published artifacts this crate is compiled against,
//! and the assertions that keep that true.
//!
//! **This module proves that the pin is the pin. It proves nothing about
//! interoperability.** The separate official-client exercise is in
//! `tunnel-acp-fixture`; compiling against a crate is not running against it.
//!
//! Three things are asserted rather than asserted-in-a-comment:
//!
//! 1. The versions and checksums below are the ones `Cargo.lock` records.  The
//!    integration test `tests/pin.rs` reads the workspace lockfile and
//!    compares it, so a `cargo update` that moved either crate turns a test
//!    red instead of leaving a stale sentence in a document.
//! 2. `unstable_mcp_over_acp` is off in the **built artifact**.  The schema's
//!    method-name table gains `mcp/connect`, `mcp/message` and
//!    `mcp/disconnect` members when that feature is on, and
//!    [`enabled_client_method_keys`] reads the compiled table back through
//!    serde.  Turning the feature on anywhere in the workspace unifies it into
//!    this build and turns that test red.
//! 3. `unstable_protocol_v2` is off.  It has a second, stronger guard: the
//!    schema deliberately removes `ProtocolVersion::LATEST` when that feature
//!    is enabled, so [`LATEST_PROTOCOL_VERSION`] below does not compile at
//!    all if anything in the workspace turns it on.  A compile failure is not
//!    a red test, so `tests/pin.rs` also scans every workspace manifest for
//!    the two feature names, which is a red test.

use agent_client_protocol::schema::ProtocolVersion;

// Keep the exact wire-contract dependency in Cargo.lock. Its public client
// and server features are intentionally off in this I/O-free profile crate.
use agent_client_protocol_http as _;

/// The pinned core SDK crate.
pub const CORE_CRATE: &str = "agent-client-protocol";
/// Exact version; the manifest requires `=5.10.0`.
pub const CORE_VERSION: &str = "5.10.0";
/// `Cargo.lock` checksum, equal to the crates.io index `cksum` and to the
/// SHA-256 of the downloaded `.crate` archive.
pub const CORE_CHECKSUM: &str = "66ced73f124af0757e04b871b75ab9496d1f14a7e49e6c56cab77eeb5283daa2";

/// The derive crate required by the pinned core SDK crate.
pub const DERIVE_CRATE: &str = "agent-client-protocol-derive";
pub const DERIVE_VERSION: &str = "5.10.0";
pub const DERIVE_CHECKSUM: &str =
    "c1162a949199ec1707ef3ffcb394dbf18fded196f6f8c5d47ed6add589bbff02";

/// The pinned HTTP/WebSocket transport crate.
pub const HTTP_CRATE: &str = "agent-client-protocol-http";
pub const HTTP_VERSION: &str = "5.10.0";
pub const HTTP_CHECKSUM: &str = "d7e3657406ea1706725aa0ae3bd7ecabe0655e1a83b4ed1cd87cefb155d79f5b";

/// The wire-format schema crate.  It is not named in this crate's manifest:
/// the core SDK requires it as `=1.26.1`, and it is the crate the normative v1
/// method names and the `StopReason` vocabulary actually live in, so it is
/// pinned here too and checked in the lockfile.
pub const SCHEMA_CRATE: &str = "agent-client-protocol-schema";
pub const SCHEMA_VERSION: &str = "1.26.1";
pub const SCHEMA_CHECKSUM: &str =
    "b4bc17cc5ef7b062a8c228d97758de7564a1e0c9695e40c1afeee5c71ca1223a";

/// The upstream commit the core, derive and HTTP 5.10.0 crates were published
/// from, read from each `.cargo_vcs_info.json` in the published archives.
pub const SDK_VCS_COMMIT: &str = "151bff6f3ff60d19efc940103cf9bfbe5445b0b6";
pub const CORE_VCS_PATH: &str = "src/agent-client-protocol";
pub const DERIVE_VCS_PATH: &str = "src/agent-client-protocol-derive";
pub const HTTP_VCS_PATH: &str = "src/agent-client-protocol-http";
/// The upstream commit and source path from the schema 1.26.1 archive's own
/// `.cargo_vcs_info.json`.
pub const SCHEMA_VCS_COMMIT: &str = "5ae7a2a51d74f0856c2d4264db21bd23ef3c93fd";
pub const SCHEMA_VCS_PATH: &str = "agent-client-protocol-schema";

/// The immutable commit of the upstream transport RFD this profile's HTTP
/// shape was taken from, in `agentclientprotocol/agent-client-protocol`, path
/// `docs/rfds/streamable-http-websocket-transport.mdx`.
///
/// Its revision history's **last** entry is 2026-07-02.  `docs/acp.md`
/// originally pinned "revision 2026-05-04, the last listed revision", which
/// was already two revisions stale; `docs/sources.md` records the
/// reconciliation and the one place the pinned SDK and this revision of the
/// RFD disagree.
pub const TRANSPORT_RFD_COMMIT: &str = "ccff4e7d2e431880225804a8c136c2ccfcb313d0";
/// The last revision listed in the RFD's own revision history at that commit.
pub const TRANSPORT_RFD_REVISION: &str = "2026-07-02";
/// The revision `docs/acp.md` named before this chunk reconciled it.
pub const TRANSPORT_RFD_REVISION_PREVIOUSLY_CLAIMED: &str = "2026-05-04";

/// The two draft features this export must never be built with.
pub const REFUSED_FEATURES: [&str; 2] = ["unstable_protocol_v2", "unstable_mcp_over_acp"];

/// The schema's latest **stable** protocol version.
///
/// This constant is load-bearing at compile time.  `ProtocolVersion::LATEST`
/// exists in the pinned schema only under `#[cfg(not(feature =
/// "unstable_protocol_v2"))]` — upstream removes it when the draft is enabled
/// so that callers must choose `V1` or `V2` explicitly.  If anything in this
/// workspace turns that feature on, cargo's feature unification reaches this
/// crate and this line stops compiling.
pub const LATEST_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::LATEST;

/// The same fact as a `const` assertion, so it is checked even if the constant
/// above were only referenced from a test that someone deleted.
const _: () = assert!(LATEST_PROTOCOL_VERSION.as_u16() == crate::PROTOCOL_VERSION_V1);

/// The member names of the compiled `ClientMethodNames` table.
///
/// This reads the **built artifact** rather than a list written here: the
/// struct's `mcp_connect`, `mcp_message` and `mcp_disconnect` members exist
/// only under `unstable_mcp_over_acp`, so their absence here is an observation
/// that the feature is off in this build, not an assumption.
#[must_use]
pub fn enabled_client_method_keys() -> Vec<String> {
    keys_of(&agent_client_protocol::v1::schema::CLIENT_METHOD_NAMES)
}

/// The member names of the compiled `AgentMethodNames` table, for the same
/// reason: `mcp_message`, the `providers_*` set, `session_fork` and the `nes_*`
/// set are each behind their own unstable feature.
#[must_use]
pub fn enabled_agent_method_keys() -> Vec<String> {
    keys_of(&agent_client_protocol::v1::schema::AGENT_METHOD_NAMES)
}

fn keys_of<T: serde::Serialize>(value: &T) -> Vec<String> {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| match value {
            serde_json::Value::Object(map) => Some(map.keys().cloned().collect()),
            _ => None,
        })
        .unwrap_or_default()
}

/// Whether the compiled schema exposes MCP-over-ACP methods.
///
/// Must be `false`.  `docs/acp.md` puts MCP-over-ACP outside the first ACP
/// milestone, and upstream gates it behind a feature, so "outside the
/// milestone" means *not enabled* rather than *not mentioned*.
#[must_use]
pub fn mcp_over_acp_enabled() -> bool {
    enabled_client_method_keys()
        .iter()
        .any(|key| key.starts_with("mcp_"))
        || enabled_agent_method_keys()
            .iter()
            .any(|key| key.starts_with("mcp_"))
}

#[cfg(test)]
#[path = "pin_tests.rs"]
mod tests;
