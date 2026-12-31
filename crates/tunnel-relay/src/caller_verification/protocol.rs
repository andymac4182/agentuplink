//! Version 1 of the local verifier protocol. Each connection carries one
//! length-prefixed JSON request and one reply. See docs/caller-verification.md.
//! A verifier checks the original credentials against its own trust policy.
//! The request's audience, mechanism and kind describe what the relay needs,
//! and are never evidence that the caller supplied it.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Maximum request payload in bytes, excluding the big-endian u32 prefix.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Maximum reply payload in bytes, excluding the big-endian u32 prefix.
pub const MAX_REPLY_BYTES: usize = 16 * 1024;

/// Where the credential came from. The relay selects this from configuration.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Verify the original bearer token.
    Bearer,
    /// Redeem a handoff from an authenticated, pinned proxy.
    Proxy,
}

/// The identity required by a route. The caller cannot select this.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Service,
    Delegated,
    Staff,
}

/// Secrets are deliberately excluded from diagnostics. A verifier can
/// deserialize this borrowed request directly from a bounded frame.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request<'a> {
    pub version: u8,
    pub request_id: Uuid,
    pub route: &'a str,
    /// Exact operation chosen by the relay, e.g. `echo:invoke`.
    pub operation: &'a str,
    /// Whether this request upgrades the connection.
    pub is_upgrade: bool,
    /// Original public URL path, without a query string. Mount-aware callers
    /// may use this to authorize one path before the relay strips route
    /// prefixes for the device origin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<&'a str>,
    pub mode: Mode,
    pub kind: Kind,
    pub mechanism: &'a str,
    pub audience: &'a str,
    /// The value after the Bearer scheme, or a proxy handoff reference.
    pub credential: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_context: Option<&'a str>,
    /// Obtained from the actual mTLS session. Present only in proxy mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_spki_sha256: Option<&'a str>,
}

/// The authenticated actor. Times are integral Unix seconds, with exclusive
/// expiry. A service is identified by its issuer and never by a claimed user.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    pub issuer: String,
    pub subject: String,
    pub not_before: i64,
    pub expires_at: i64,
    pub scopes: Vec<String>,
}

/// A separately verified context, bound to a specific service and audience.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub issuer: String,
    pub subject: String,
    pub not_before: i64,
    pub expires_at: i64,
    pub scopes: Vec<String>,
    pub audience: String,
    pub delegated_by: String,
}

/// Positive reply. A denial can close the socket or return only version,
/// request_id and accepted=false. No error text travels back to the caller.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub version: u8,
    pub request_id: Uuid,
    pub accepted: bool,
    pub mode: Mode,
    pub mechanism: String,
    pub audience: String,
    pub actor: Actor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
}
