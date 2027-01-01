//! `http-forward/1` over the real relay path (implementation gate 3 of
//! docs/http-forwarding.md).
//!
//! ```text
//! consumer ─HTTP─▶ ingress Axum route ─bridge `forward`─▶ handoff
//!     ─▶ peer HTTP/3 hop (credited) ─▶ owner handoff ─▶ owner actor stream
//!     ─▶ device data WebSocket ─▶ connector `serve` ─▶ in-process handler
//! ```
//!
//! * The public route verifies the consumer's bearer token and grant for the
//!   `http-forward` export exactly as the echo routes do, then removes
//!   `authorization` and `cookie` before the head is normalized.  Every
//!   other credential, forwarded-identity or `x-agent-tunnel-*` field still
//!   fails closed in the codec. The authenticated peer envelope carries only
//!   verified caller context. The owner reapplies its route and catalog policy.
//! * An owner-local ingress drives the owner actor stream directly
//!   ([`ActorWriter`] / [`ActorReader`]).  A non-owner ingress opens the
//!   existing `/internal/v1/streams` peer route with the HTTP grant scope and
//!   carries tunnel DATA/FIN/RESET inside `ConsumerChunk` records.  That hop
//!   has its own byte and record credit ([`PEER_HOP_WINDOW_BYTES`],
//!   [`PEER_HOP_WINDOW_RECORDS`]): a sender never has more encoded bytes in
//!   flight than the receiver has consumed plus the window, and each side
//!   reads continuously, so CREDIT and RESET are never stuck behind a slow
//!   body.
//! * The owner relays the peer hop and its actor stream through two
//!   handoffs.  It assigns every tunnel sequence and applies credit, and it
//!   re-validates both record directions against its own copy of the export
//!   profile before forwarding a chunk ([`owner_relay`]); the ingress and the
//!   device validate independently.
//! * Gate 4: a public request whose head fails normalization is refused
//!   before any route, peer stream or tunnel stream is opened; the owner
//!   relays its rotation freeze to the ingress over the hop (`PAUSE`), so
//!   both bridge adapters' progress budgets pause for exactly that freeze;
//!   and every HTTP hop to one peer shares a per-direction aggregate byte
//!   bound ([`aggregate`]).
//! * A RESET carries the protocol's registered reason code.  The device's
//!   bounded `RESULT_STATUS` detail is correlated on the owner and carried to
//!   the ingress in the peer RESET record, so the ingress gateway status and
//!   execution knowledge match the device's authoritative record.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{FutureExt as _, future::Either};
use http_body_util::BodyExt as _;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tunnel_http_bridge::{
    Addressed, BodyZstdAnswer, BridgeConfig, CarrierClosed, CarrierEvent, CarrierReader,
    CarrierWriter, ChannelBody, ExchangeReport, Execution, FrameSender, GatewayError,
    HANDOFF_CAPACITY, InboundEnd, Origin, OutboundEnd, Outcome, PauseController, PauseSignal,
    PendingHead, PlainBodies, Profile, QueueStats, ResetDetail, ResetNotifier, ResetSignal,
    SignaledReset, begin_normalized, channel, detail_from_reason, detail_from_status,
    gateway_status, normalize::IngressRequest, pump_inbound, pump_outbound, rejection_response,
    reset_reason_for, reset_signal_pair,
};
use tunnel_http_forward::HttpErrorCode;
use tunnel_protocol::{ResultDetail, reset_reason};

use tunnel_http_forward::proxy;

use super::exit_load::{Behind, CallWatch};
use super::exit_node_group::{Ask, Choice, GroupRead, Named, Prefetched, Selection, identify};
use super::exit_wait::{ExitWait, Target, WaitOutcome};
use super::waiting::WaitRefusal;
use super::*;
use crate::actor::{
    HttpDispatch, HttpOpening, HttpPeerReset, HttpRead, HttpRoute, HttpStreamRegistration,
};
use crate::body_zstd::{AskBodyZstd, HopOutcome, RefusedCall, exchange_label, log_refused_call};
use crate::http_forward_diagnostics::{
    HopBytePair, HopLivePair, HttpExchangeRecord, HttpForwardDiagnostics,
};
use crate::peer_runtime::{ForwardHints, OwnerReadAt, PeerBodyZstd, PeerExchange};

mod actor_carrier;
mod aggregate;
pub(crate) mod authorization;
mod connect;
mod early_rejection;
#[cfg(test)]
mod early_rejection_tests;
mod exports;
mod hold;
mod open_retry;
mod owner_relay;
mod peer_hop;
mod proxy_admission;
mod remote;
mod rewind;
mod websocket;

pub use super::embedded_mount::EmbeddedHttpMount;

#[allow(unused_imports)]
use actor_carrier::*;
#[allow(unused_imports)]
pub(crate) use actor_carrier::{
    ActorReader, ActorWriter, actor_carriers, actor_carriers_without_refusal_reset,
};
pub use exports::{
    HTTP_FORWARD_PROFILE_CAPABILITY, HttpForwardExport, HttpForwardExports, HttpProxyMount,
    MAX_HTTP_PROXY_MOUNTS, MAX_PROFILE_ID_LEN,
};
#[cfg(test)]
pub(crate) use peer_hop::unshared_aggregate;
#[allow(unused_imports)]
use peer_hop::*;
#[allow(unused_imports)]
pub(crate) use peer_hop::{
    HopPauser, PeerHop, PeerHopReader, PeerHopWriter, PeerRecvHalf, PeerSendHalf, spawn_peer_hop,
};
#[allow(unused_imports)]
use proxy_admission::*;
pub(super) use proxy_admission::{connects, forwards_workload, proxy_group_capability_matches};
#[allow(unused_imports)]
pub(crate) use proxy_admission::{
    has_http_proxy_headers, http_forward_route, http_proxy_group_mount_route,
    http_proxy_health_gate, http_proxy_mount_health_gate, http_proxy_mount_route, http_proxy_route,
    is_http_proxy_only,
};
#[allow(unused_imports)]
use remote::*;
#[allow(unused_imports)]
pub(crate) use remote::{handle_peer_http_stream, open_refusal_response};

use aggregate::EarlyRoom;
pub use aggregate::HOP_AGGREGATE_BYTES;
pub(crate) use aggregate::{HopAggregate, HopAggregates};
pub(crate) use connect::Places;
pub use hold::{HttpRelayHoldPoint, HttpRelayInterposer};
use open_retry::{
    Held, OpenRefusal, Opened, OpenedRemote, Refused, RemoteHop, RequestStart, Retry,
    UnansweredHop, open_exchange,
};
use owner_relay::{OwnerRequestWriter, OwnerResponseWriter, OwnerVerdict};

/// The peer hop's per-direction window, in encoded record bytes: three
/// maximum records, inside the 256 KiB per-stream peer budget.
pub const PEER_HOP_WINDOW_BYTES: usize = 196_608;
/// The peer hop's per-direction window, in records.
pub const PEER_HOP_WINDOW_RECORDS: usize = 64;
/// How long a reader waits for the device's `RESULT_STATUS` after its RESET
/// arrived first on the other socket.
pub(crate) const RESULT_STATUS_GRACE: Duration = Duration::from_millis(500);
/// How long the other direction may keep draining after one direction of a
/// relayed exchange reset or lost its carrier.
const RELAY_TERMINAL_GRACE: Duration = Duration::from_secs(2);
/// The eight-byte peer record prefix charged with each hop record.
const PEER_PREFIX_LEN: usize = 8;
const MAX_HOP_DATA: usize = MAX_CONSUMER_PEER_BODY - 1;

const TAG_DATA: u8 = 1;
const TAG_FIN: u8 = 2;
const TAG_RESET: u8 = 3;
const TAG_CREDIT: u8 = 4;
const TAG_PAUSE: u8 = 5;
/// The owner's connector refused the stream's OPEN (task row M6-C213).
const TAG_REFUSED: u8 = 6;

/// The consumer-facing refusal codes a `TAG_REFUSED` hop record can carry,
/// by index: exactly the codes `connector_open_refusal_code` publishes.  An
/// index outside this table does not decode, and the receiving relay treats
/// the hop as lost, which answers its consumer `unknown` as before M6-C213.
///
/// The last one goes only to an ingress that said it reopens such a call. Any
/// other gets the `DEVICE_REJECTED` that it knows (task row WAIT-05).
const HOP_REFUSAL_CODES: [&str; 4] = [
    crate::actor::ROTATION_FREEZE_ECHO_CODE,
    "RESOURCE_EXHAUSTED",
    "DEVICE_REJECTED",
    crate::actor::OFFER_EXPIRED_CODE,
];

// ---------------------------------------------------------------------------
// Public ingress route.

fn outcome_label(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Complete => "complete",
        Outcome::Aborted => "aborted",
        Outcome::Released => "released",
        Outcome::Pending => "pending",
    }
}

/// Measure the next interval only for an HTTP proxy request. Keep every
/// interval on the task until a local origin response head is available.
fn proxy_stage_us(start: &mut Option<Instant>) -> u64 {
    let Some(previous) = start else {
        return 0;
    };
    let now = Instant::now();
    let duration = now.saturating_duration_since(*previous);
    *previous = now;
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

/// The raw path after `/v1/devices/{device}/services/{service}/http`, taken
/// from the undecoded request target so the codec sees exactly what the
/// consumer sent.
fn export_path(uri: &http::Uri) -> Option<String> {
    let path = uri.path();
    let mut segments = path.splitn(7, '/');
    let (Some(""), Some("v1"), Some("devices"), Some(_), Some("services"), Some(_), Some(rest)) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return None;
    };
    let rest = rest.strip_prefix("http")?;
    rest.starts_with('/').then(|| rest.to_owned())
}

/// Remove the public-layer credentials after verification.  The token
/// profile verifies `authorization`; `cookie` is never an accepted
/// credential here, so it is removed without being honored.  Any other
/// credential or internal field is left for the codec to reject.
///
/// A proxied service whose operator opted in does get the cookies: they are
/// for its origin, as they are anywhere behind a reverse proxy.
fn strip_public_credentials(
    headers: &mut http::HeaderMap,
    policy: &tunnel_http_forward::HeaderPolicy,
) {
    headers.remove(header::AUTHORIZATION);
    headers.remove("user-context");
    if !policy.allows("cookie") {
        headers.remove(header::COOKIE);
        return;
    }
    join_cookies(headers);
}

/// What a client says about where it comes from.  A service that gets every
/// header as it was sent may believe it, so only a proxy may say it.
fn strip_client_claims(headers: &mut http::HeaderMap) {
    let claims: Vec<http::HeaderName> = headers
        .keys()
        .filter(|name| tunnel_http_forward::validate::is_forwarded_identity_header(name.as_str()))
        .cloned()
        .collect();
    for name in claims {
        headers.remove(name);
    }
}

fn join_cookies(headers: &mut http::HeaderMap) {
    // HTTP/2 may send a cookie field in pieces (RFC 9113, section 8.2.3).
    let pieces: Vec<&[u8]> = headers
        .get_all(header::COOKIE)
        .iter()
        .map(http::HeaderValue::as_bytes)
        .collect();
    if pieces.len() > 1
        && let Ok(mut joined) = http::HeaderValue::from_bytes(&pieces.join(&b"; "[..]))
    {
        joined.set_sensitive(true);
        headers.insert(header::COOKIE, joined);
    }
}

/// Request headers every stock HTTP client sends by default that carry no
/// authority and that no pinned profile forwards (task row M6-C58).
///
/// `user-agent` identifies the consumer's HTTP stack, which the export has no
/// use for and the tunnel has no reason to disclose to a device.
/// `accept-encoding` asks for a content coding the tunnel never applies: the
/// device always asks its backend for `identity` and refuses any other
/// response coding (`docs/mcp.md`), and `identity` is acceptable to every
/// client whatever it sent.  Dropping either therefore changes nothing the
/// export or the consumer can observe, while refusing them -- the behaviour
/// before M6-C58 -- failed every stock client's first request with an
/// `HTTP_INVALID_HEAD` that did not say which header to remove.
///
/// Node's built-in `fetch` (undici; measured on the wire with Node 24.21.0,
/// undici 7.29.1) also sends `accept-language: *` and `sec-fetch-mode: cors`
/// on every request.  `accept-language` is a content-negotiation hint no
/// export acts on, and `sec-fetch-mode` is advisory Fetch Metadata with no
/// routing or credential authority; neither is forwarded.  A browser, which
/// browser-capable endpoints would need, is still refused: it also sends
/// `origin` (and `sec-fetch-site`/`sec-fetch-dest`), which stay unlisted.
/// Python `httpx`'s defaults (`accept`, `accept-encoding`, `connection:
/// keep-alive`, `user-agent`; `BaseClient.headers` in `httpx/_client.py`) are
/// covered by the first two entries, the profiles' own `accept`, and the
/// bridge's consumption of HTTP/1.1 `connection: keep-alive`.
///
/// `accept` joins them for the profiles that do not allowlist it (task row
/// M5-C26): `computer-v1` carries JSON both ways and negotiates nothing, and
/// every stock client -- curl's `*/*`, httpx's `*/*` -- sends one, so without
/// this its first request was refused `HTTP_INVALID_HEAD`. MCP and ACP
/// allowlist `accept` and still receive it unchanged.
///
/// `cache-control` (task row M3-46) is what the official MCP Python SDK
/// (mcp 2.2.0) adds, as `no-store`, to the 2025-11-25 standalone GET stream
/// through httpx2's SSE helper; refusing it failed that stream on every
/// Python client.  Like every entry here it is dropped for **every**
/// http-forward profile -- `mcp-2025-11-25`, `mcp-2026-07-28` and
/// `acp-http-v1` alike -- unless that profile allowlists it (none does).  A
/// request cache directive has no authority, the relay and the device cache
/// nothing, and each profile's backend serves its responses uncached whatever
/// the request said, so dropping it changes nothing the export or the
/// consumer can observe.
const DROPPED_CLIENT_HEADERS: [http::HeaderName; 6] = [
    header::USER_AGENT,
    header::ACCEPT_ENCODING,
    header::ACCEPT_LANGUAGE,
    http::HeaderName::from_static("sec-fetch-mode"),
    header::ACCEPT,
    header::CACHE_CONTROL,
];

/// Drop [`DROPPED_CLIENT_HEADERS`] unless the selected profile allowlists
/// them, in which case they are forwarded as that profile says.  Every other
/// unlisted header is still refused by the codec, as `docs/http-forwarding.md`
/// requires.
pub(crate) fn strip_default_client_headers(
    headers: &mut http::HeaderMap,
    policy: &tunnel_http_forward::HeaderPolicy,
) {
    for name in DROPPED_CLIENT_HEADERS {
        if !policy.allows(name.as_str()) {
            headers.remove(name);
        }
    }
}

/// Transport fields the bridge consumes itself rather than forwarding, and
/// `content-encoding`, which it screens by value; none of them is ever the
/// header an allowlist refusal is about.
const CONSUMED_REQUEST_FIELDS: [&str; 7] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "expect",
    "content-encoding",
];

/// The first request header the profile does not allowlist, for naming it in
/// the refusal (task row M6-C58).  Header names are bounded, lowercase HTTP
/// tokens by the time they get here, and the name is returned only to the
/// consumer that sent it; the value is never read.
pub(crate) fn first_unlisted_request_header(
    headers: &http::HeaderMap,
    policy: &tunnel_http_forward::HeaderPolicy,
) -> Option<String> {
    headers
        .keys()
        .map(http::HeaderName::as_str)
        .filter(|name| !CONSUMED_REQUEST_FIELDS.contains(name))
        // The first *nameable* unlisted header: one over the bound is skipped
        // rather than leaving the refusal unnamed.
        .find(|name| name.len() <= 128 && !policy.allows(name))
        .map(str::to_owned)
}

/// The ingress refusal of a request head the codec refused.  For a header
/// the profile does not allowlist, the body names it (M6-C58):
/// `{"error":{"code":"HTTP_INVALID_HEAD","execution":"not_dispatched",
/// "header":"x-example"}}`; every other refusal keeps the documented
/// two-field body.
fn ingress_head_rejection(
    error: tunnel_http_bridge::NormalizeError,
    headers: &http::HeaderMap,
    policy: &tunnel_http_forward::HeaderPolicy,
) -> Response {
    let named = match error {
        tunnel_http_bridge::NormalizeError::Codec(
            tunnel_http_forward::CodecError::InvalidHeader(
                tunnel_http_forward::HeaderRule::NotAllowed
                | tunnel_http_forward::HeaderRule::Forbidden
                | tunnel_http_forward::HeaderRule::Unsupported,
            ),
        ) => first_unlisted_request_header(headers, policy),
        _ => None,
    };
    let Some(name) = named else {
        return rejection_response(error).map(axum::body::Body::new);
    };
    let body = serde_json::json!({
        "error": {
            "code": error.code().as_str(),
            "execution": "not_dispatched",
            "header": name,
        }
    });
    let mut response = (error.status(), axum::Json(body)).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response
}

/// A declared over-limit body is refused before an owner or tunnel stream is
/// opened. For HTTP/1.1, consume only a small, already bounded amount of that
/// body before sending the 413 so a caller that has finished a typical
/// `http-proxy-v1` upload can read the response without the server closing on
/// unread request bytes. A slow, larger, or `Expect: 100-continue` request is
/// answered without waiting for the body and gets an explicit close instead.
const EARLY_413_DRAIN_TIMEOUT: Duration = Duration::from_millis(100);

async fn finish_early_413_response(
    body: &mut axum::body::Body,
    mut response: Response,
    version: http::Version,
    declared_length: Option<u64>,
    expect_continue: bool,
) -> Response {
    if response.status() != StatusCode::PAYLOAD_TOO_LARGE || version != http::Version::HTTP_11 {
        return response;
    }

    let drained = if early_rejection::can_drain(declared_length, expect_continue) {
        tokio::time::timeout(EARLY_413_DRAIN_TIMEOUT, drain_rejected_body(body))
            .await
            .unwrap_or(false)
    } else {
        false
    };
    if !drained {
        response
            .headers_mut()
            .insert(header::CONNECTION, http::HeaderValue::from_static("close"));
    }
    response
}

/// Discard request frames without collecting or forwarding their bytes.
async fn drain_rejected_body(body: &mut axum::body::Body) -> bool {
    let mut consumed = 0_u64;
    loop {
        match body.frame().await {
            None => return true,
            Some(Err(_)) => return false,
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    let length = u64::try_from(data.len()).unwrap_or(u64::MAX);
                    let Some(next) = early_rejection::count_frame(consumed, length) else {
                        return false;
                    };
                    consumed = next;
                }
            }
        }
    }
}

/// The typed name of the relay-only principal binding header.  The literal
/// is a valid lowercase HTTP token, which `tunnel_mcp`'s profile tables also
/// prove by building their policies from it.
pub(crate) fn principal_binding_header() -> http::HeaderName {
    http::HeaderName::from_static(tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING)
}

/// Task row M3-16: whether the owner watches a consumer's authorization on
/// this export so the device can end its protocol sessions on revocation.
/// Exactly the profiles that carry a principal binding hold sessions keyed
/// by one.
fn watches_principal_sessions(export: &HttpForwardExport) -> bool {
    export
        .profile
        .request
        .headers
        .allows(tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING)
}

/// The refusal for a consumer request that presents the relay-only principal
/// binding itself, or `None` when it presents none.
///
/// This is the whole basis of the unkeyed design (M3-04): because a consumer
/// can never supply the header, the value's integrity does not depend on the
/// digest being secret.  It is refused, not stripped and overwritten, so a
/// forged binding can never be confused with a derived one, and the refusal
/// is a plain `400 HTTP_INVALID_HEAD` `not_dispatched` that says nothing
/// about the header, the profile or the session.
///
/// Header names are already lowercased by the HTTP parser, so one predicate
/// covers every spelling, and `HeaderMap::contains_key` covers repeats.
pub(crate) fn refuse_consumer_principal_binding(headers: &http::HeaderMap) -> Option<Response> {
    headers.contains_key(principal_binding_header()).then(|| {
        error_response(
            StatusCode::BAD_REQUEST,
            "HTTP_INVALID_HEAD",
            "invalid request head",
            "not_dispatched",
        )
    })
}

/// The derived binding as a header value.  The digest is lowercase hex, which
/// is always a valid visible-ASCII header value, so this cannot fail; the
/// `expect` documents the invariant rather than hiding a fallible conversion
/// behind a consumer-visible 500.
fn principal_binding_value(binding: &str) -> http::HeaderValue {
    debug_assert!(binding.bytes().all(|byte| byte.is_ascii_hexdigit()));
    http::HeaderValue::from_str(binding).expect("a hex digest is a valid header value")
}

/// The domain separator of the principal binding digest.  Changing it
/// invalidates every live protocol session, which is why it is versioned.
const PRINCIPAL_BINDING_DOMAIN: &[u8] = b"agent-tunnel/mcp-principal-binding/1";
/// Digest bytes carried in the binding value (128 bits, hex encoded).
const PRINCIPAL_BINDING_BYTES: usize = 16;

/// Derive the opaque per-principal binding an ingress sets on a request whose
/// profile allowlists [`tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING`].
///
/// The value is a one-way SHA-256 digest over a domain separator and the
/// tenant, principal, device and service identifiers, truncated to 128 bits.
/// It is therefore:
///
/// * **stable** — every relay in the cluster derives the same value for the
///   same authenticated consumer on the same export, so a session opened
///   through one ingress is usable through another;
/// * **non-identifying to the device** — it carries no issuer, subject, name
///   or identifier, and it is scoped to one device and service, so the same
///   principal presents unrelated values on unrelated exports;
/// * **unforgeable in practice** — not because the digest is keyed, but
///   because a consumer can never supply the header: the ingress refuses any
///   request that carries it (see [`http_forward_handler`]).
pub(crate) fn principal_binding(
    tenant_id: Uuid,
    principal_id: Uuid,
    device_id: Uuid,
    service_id: Uuid,
) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(PRINCIPAL_BINDING_DOMAIN);
    for id in [tenant_id, principal_id, device_id, service_id] {
        hasher.update(id.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(PRINCIPAL_BINDING_BYTES * 2);
    for byte in &digest[..PRINCIPAL_BINDING_BYTES] {
        use std::fmt::Write as _;
        // Infallible: writing into a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Which relay owns the exit. `None` on a relay without peers.
type ForwardRoute = Option<(Arc<PeerRuntime>, OwnerRoute)>;

/// A trusted in-process host supplies the relay bearer for an addressed
/// service. Any public Authorization then belongs to the application. It
/// cannot select a caller policy or supplement that internal bearer.
fn forward_credentials<'a>(
    headers: &'a HeaderMap,
    addressed_bearer: Option<&'a str>,
) -> Result<CallerCredentials<'a>, CallerAuthError> {
    let Some(bearer) = addressed_bearer else {
        return caller_credentials(headers);
    };
    for name in [
        "authorization",
        tunnel_http_forward::proxy::WORKLOAD_AUTHORIZATION,
    ] {
        let value = singleton_proxy_header(headers, name)
            .map_err(|_| CallerAuthError::AmbiguousCredential)?;
        if value.is_some_and(|value| credential_value(value) == credential_value(bearer)) {
            return Err(CallerAuthError::AmbiguousCredential);
        }
    }
    if headers.get_all("user-context").iter().nth(1).is_some() {
        return Err(CallerAuthError::AmbiguousCredential);
    }
    Ok(CallerCredentials {
        authorization: Some(bearer),
        user_context: None,
    })
}

fn credential_value(value: &str) -> &str {
    let value = value.trim();
    value
        .split_once(' ')
        .map_or(value, |(_, token)| token.trim())
}

fn request_is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(header::SEC_WEBSOCKET_KEY)
        || headers
            .get(header::UPGRADE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
}

fn caller_route_for(target: &PublicForwardTarget, headers: &HeaderMap) -> CallerRoute {
    match target {
        PublicForwardTarget::FixedHttpProxy {
            exit_node_group_id: Some(_),
            ..
        } => CallerRoute::ExitGroup,
        PublicForwardTarget::HttpProxy
            if headers.contains_key(tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID) =>
        {
            CallerRoute::ExitGroup
        }
        _ => CallerRoute::HttpForward,
    }
}

/// A wait can never change the principal whose grants and capacity the
/// request holds. A reusable proof must still establish the same identity
/// and permissions. Retain the original deadline even on a longer renewal.
struct WaitingCaller<'a> {
    verified: &'a VerifiedCaller,
    validated: &'a tunnel_catalog::ValidatedAccessToken,
    route: CallerRoute,
    operation: &'a str,
    original_path: Option<&'a str>,
}

impl WaitingCaller<'_> {
    async fn recheck(
        &self,
        state: &HttpState,
        catalog: &dyn tunnel_catalog::Catalog,
        headers: &HeaderMap,
        extensions: &Extensions,
        addressed: Option<&Addressed>,
    ) -> Result<(), CallerAuthError> {
        let route = self.route;
        let operation = self.operation;
        let original = self.verified;
        if !original.is_live_at(Utc::now()) {
            return Err(CallerAuthError::Expired);
        }
        if !state.caller_auth.policy_for(route).single_use_credentials() {
            let bearer = addressed.map(|target| format!("Bearer {}", target.bearer));
            let credentials = forward_credentials(headers, bearer.as_deref())?;
            let extensions = caller_request_extensions(extensions);
            let fresh = state
                .caller_auth
                .verify(
                    credentials,
                    CallerRequestContext {
                        route,
                        operation,
                        is_upgrade: request_is_upgrade(headers),
                        original_path: self.original_path,
                        transport_identity: extensions.transport_identity,
                    },
                    extensions.trusted_context.as_ref(),
                )
                .await?;
            if fresh.actor != original.actor
                || fresh.delegated_user != original.delegated_user
                || fresh.expires_at < original.expires_at
                || !original
                    .effective_permissions
                    .is_subset(&fresh.effective_permissions)
            {
                return Err(CallerAuthError::InvalidContext);
            }
        }
        let access = state
            .caller_auth
            .resolve_for_scope(catalog, original.clone(), None, route, operation)
            .await?;
        if access.consumer != self.validated.consumer {
            return Err(CallerAuthError::UnknownConsumer);
        }
        Ok(())
    }
}

/// `read` is the owner that came with the caller's grant, where it did.
async fn owner_route(
    state: &HttpState,
    scope: OwnerScope,
    read: Option<OwnerReadAt>,
) -> Result<ForwardRoute, PeerRuntimeError> {
    let Some(peer) = state.peer.clone() else {
        return Ok(None);
    };
    let route = super::consumer_route(state, &peer, scope, read).await?;
    Ok(Some((peer, route)))
}

/// M3-11: a refused credential names the protected-resource metadata, so a
/// standard MCP client can discover how to authenticate. The refusal itself is
/// the one every route gives.
fn refused_credential(
    error: &tunnel_catalog::CallerAuthError,
    exports: &HttpForwardExports,
    caller_auth: &tunnel_catalog::CallerAuth,
    route: CallerRoute,
    headers: &HeaderMap,
    uri: &axum::http::Uri,
) -> Response {
    let route_label = match route {
        CallerRoute::ExitGroup => "exit-group",
        _ => "http-forward",
    };
    let response = caller_authentication_response(error, route_label);
    // Advertise a protected-resource URL only for a provider that actually
    // publishes it. A local handoff has no OAuth authorization server.
    if caller_auth.metadata_for(route).is_none() {
        return response;
    }
    authorization::with_bearer_challenge(
        response,
        exports,
        headers,
        uri,
        error,
        &authorization::scopes_supported_for_caller_auth(caller_auth, route),
    )
}

/// On the answer of a call that the exit refused because its offer had ended.
/// Nothing of the call ran.
#[derive(Clone, Copy, Default)]
struct OfferExpired {
    // A second OPEN shares the original clock on this ingress.
    first_wait: Option<tokio::time::Instant>,
}

/// On a call that is opened once more, now without an offer.
#[derive(Clone, Copy)]
struct WithoutOffer;

/// Forward one call. A read whose offer reached the exit too late is opened
/// once more in the ordinary way (task row WAIT-05). It has no body, and the
/// exit said that it admitted nothing. The second time starts from the
/// caller's own head, so the token, the grant and the owner are read again.
///
/// Not an `async fn`: a call that waits for its place is held in one, and
/// that would keep room for the request twice.
fn http_forward_route_inner(
    state: HttpState,
    request: Request,
    target: PublicForwardTarget,
) -> impl Future<Output = Response> {
    let read = matches!(*request.method(), http::Method::GET | http::Method::HEAD)
        && target.is_http_proxy()
        && state.limits.http_open_reservations
        && http_body::Body::is_end_stream(request.body());
    let (request, again) = if read {
        let (parts, body) = request.into_parts();
        let mut again = Box::new((state.clone(), parts.clone(), target.clone()));
        again.1.extensions.insert(WithoutOffer);
        (Request::from_parts(parts, body), Some(again))
    } else {
        (request, None)
    };
    forward_once(state, request, target, None).then(move |response| {
        let Some((again, expired)) = again.zip(response.extensions().get::<OfferExpired>()) else {
            return Either::Right(std::future::ready(response));
        };
        tracing::debug!(phase = "http_forward_offer_expired_reopen");
        let (state, parts, target) = *again;
        let request = Request::from_parts(parts, axum::body::Body::empty());
        Either::Left(Box::pin(forward_once(
            state,
            request,
            target,
            expired.first_wait,
        )))
    })
}

async fn forward_once(
    state: HttpState,
    mut request: Request,
    target: PublicForwardTarget,
    mut first_wait: Option<tokio::time::Instant>,
) -> Response {
    let stage_start = target.is_http_proxy().then(Instant::now);
    if !crate::relay_beacon::ROLLING_UPDATE
        && let Some(response) = cluster_unready_response(&state)
    {
        return response;
    }
    let Some(exports) = state.http_forward.clone() else {
        return error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "not found",
            "not_dispatched",
        );
    };
    let proxy_only = is_http_proxy_only(&exports);
    if proxy_only != target.is_http_proxy() {
        return error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "not found",
            "not_dispatched",
        );
    }
    let Some(_) = state.catalog.as_ref() else {
        return gateway_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "AUTHORIZATION_UNAVAILABLE",
            "not_dispatched",
        );
    };
    // Axum's nested router strips its mount from `Request::uri()` before this
    // handler runs. Keep the original public path for provider policy; the
    // fixed mount separately rewrites only its configured prefixes for the
    // device request.
    let original_public_path = request
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(
            || request.uri().path().to_owned(),
            |original| original.0.path().to_owned(),
        );
    let fixed_mount_request = matches!(&target, PublicForwardTarget::FixedHttpProxy { .. });
    // Only this process can have attached one: see `Addressed`.
    let addressed = request.extensions_mut().remove::<Addressed>();
    // Nor can a CONNECT come here from outside: `connect::serve` makes it.
    let connects = request.method() == http::Method::CONNECT
        && (addressed.is_some() || request.extensions().get::<connect::Opening>().is_some());
    let headers = request.headers();
    // A selector on an ordinary request chooses its policy even if it
    // is malformed. An addressed request's service is already fixed.
    let caller_route = if addressed.is_some() {
        CallerRoute::HttpForward
    } else {
        caller_route_for(&target, headers)
    };
    let bearer = addressed
        .as_ref()
        .map(|target| format!("Bearer {}", target.bearer));
    let credentials = match forward_credentials(headers, bearer.as_deref()) {
        Ok(credentials) => credentials,
        Err(error) => {
            return refused_credential(
                &error,
                &exports,
                &state.caller_auth,
                caller_route,
                headers,
                request.uri(),
            );
        }
    };
    let extensions = caller_request_extensions(request.extensions());
    let context = CallerRequestContext {
        route: caller_route,
        operation: if connects {
            crate::HTTP_CONNECT_OPERATION
        } else {
            crate::HTTP_FORWARD_OPERATION
        },
        is_upgrade: request_is_upgrade(headers),
        original_path: fixed_mount_request.then_some(original_public_path.as_str()),
        transport_identity: extensions.transport_identity,
    };
    // Check the token before taking a bounded place for a broken route.
    // Reusable credentials are authenticated again after the wait.
    let mut retained = None;
    if crate::relay_beacon::ROLLING_UPDATE && !cluster_is_ready(&state) {
        match state
            .caller_auth
            .verify(credentials, context, extensions.trusted_context.as_ref())
            .await
        {
            Ok(caller) => {
                retained = super::RetainedCaller::for_wait(&state.caller_auth, caller_route, caller)
            }
            Err(error) => {
                return refused_credential(
                    &error,
                    &exports,
                    &state.caller_auth,
                    caller_route,
                    headers,
                    request.uri(),
                );
            }
        }
        // Only initial selection may spend the host's discovery allowance.
        // An expired offer never earns a new discovery window.
        let discovery = if first_wait.is_none() {
            target.owner_discovery()
        } else {
            Duration::ZERO
        };
        let began = *first_wait.get_or_insert_with(tokio::time::Instant::now);
        if let Some(response) = open_retry::still_unready(&state, began, discovery).await {
            return response;
        }
    }
    // The caller is known before the call takes a place here, so a request
    // without a valid token never holds one.
    let (claims, permit) = match state
        .enter_after_precheck(
            credentials,
            context,
            extensions.trusted_context.as_ref(),
            request.extensions().get(),
            retained,
        )
        .await
    {
        Ok(entered) => entered,
        Err(NotEntered::Full) => return admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS),
        Err(NotEntered::Unready) => return cluster_unready_error(),
        Err(NotEntered::Refused(error)) => {
            return refused_credential(
                &error,
                &exports,
                &state.caller_auth,
                caller_route,
                headers,
                request.uri(),
            );
        }
    };
    // What a running call needs is large, and a waiting one does without it.
    let known = KnownCall {
        exports,
        target,
        addressed,
        connects,
        caller_route,
        caller: claims,
        permit,
        stage_start,
        first_wait,
    };
    Box::pin(forward_with_place(state, request, known)).await
}

/// A call whose caller is known and which has one of the relay's places.
struct KnownCall {
    exports: Arc<HttpForwardExports>,
    target: PublicForwardTarget,
    addressed: Option<Addressed>,
    connects: bool,
    caller_route: CallerRoute,
    caller: VerifiedCaller,
    permit: OwnedSemaphorePermit,
    stage_start: Option<Instant>,
    first_wait: Option<tokio::time::Instant>,
}

/// Forward one call and tell its exit's counts, where calls are counted, how
/// it was answered.
async fn forward_with_place(state: HttpState, request: Request, known: KnownCall) -> Response {
    let mut watch = None;
    let connects = known.connects;
    let response = forward_known_call(state, request, known, &mut watch).await;
    if let Some(watch) = watch {
        let status = response.status().as_u16();
        let of_target = connects
            && missed(status)
            && response
                .extensions()
                .get::<tunnel_http_bridge::FromDevice>()
                .is_some();
        if of_target {
            watch.answered_of_target();
        } else {
            watch.answered(failed(status));
        }
    }
    response
}

async fn forward_known_call(
    state: HttpState,
    request: Request,
    known: KnownCall,
    watch: &mut Option<Arc<CallWatch>>,
) -> Response {
    let KnownCall {
        exports,
        target,
        addressed,
        connects,
        caller_route,
        caller,
        mut permit,
        mut stage_start,
        first_wait,
    } = known;
    let Some(catalog) = state.catalog.as_ref() else {
        return failure_outcome("AUTHORIZATION_UNAVAILABLE", "not_dispatched");
    };
    let original_public_path = request
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(
            || request.uri().path().to_owned(),
            |original| original.0.path().to_owned(),
        );
    let proxy_only = is_http_proxy_only(&exports);
    let headers = request.headers();
    // Parse the selector once. Keep malformed-target errors behind the
    // bearer challenge. Only a scoped and verified request can combine the
    // identity and selection reads.
    let proxy = if let Some(addressed) = &addressed {
        addressed_target(addressed, request.version(), request.uri())
            .ok()
            .map(|target| (target, if connects { Ask::Connect } else { Ask::Http }))
    } else if connects {
        selected_target(request.version(), request.uri(), headers)
            .ok()
            .map(|target| (target, Ask::Connect))
    } else if let PublicForwardTarget::FixedHttpProxy {
        mount,
        exit_node_group_id,
        path_and_query,
    } = &target
    {
        Some((
            HttpProxyTarget {
                selector: exit_node_group_id.map_or_else(
                    || HttpProxySelector::ExitNode(mount.device_id()),
                    HttpProxySelector::Group,
                ),
                service_id: mount.service_id(),
                path_and_query: path_and_query.clone(),
            },
            Ask::Http,
        ))
    } else if proxy_only {
        validate_proxy_credentials(headers)
            .ok()
            .and_then(|workload| {
                parse_http_proxy_target(request.method(), request.version(), request.uri(), headers)
                    .ok()
                    .map(|target| (target, if workload { Ask::Workload } else { Ask::Http }))
            })
    } else {
        None
    };
    // A request that names one device and one service by identifier reads both
    // with the consumer's identity.  That read says nothing about the owner,
    // so it is the same read on a relay with peers.
    let pinned_target = match (&proxy, &target) {
        (Some((target, _)), _) => match target.selector {
            HttpProxySelector::ExitNode(device_id) => Some((device_id, target.service_id)),
            HttpProxySelector::Group(_) => None,
        },
        (None, PublicForwardTarget::ServicePath { device, service }) => {
            match (parse_uuid(device), ServiceTarget::parse(service)) {
                (Ok(device_id), ServiceTarget::Id(service_id)) => Some((device_id, service_id)),
                _ => None,
            }
        }
        (None, PublicForwardTarget::HttpProxy | PublicForwardTarget::FixedHttpProxy { .. }) => None,
    };
    let asked = match &proxy {
        Some((_, ask)) => *ask,
        None if connects => Ask::Connect,
        None => Ask::Http,
    };
    // The time to choose begins with the read of the caller, also when that
    // read brings no group. An exit from a kept list is chosen before it.
    let (mut prefetched, mut chosen) = (None, None);
    // Discovering a route to the cluster and then an owner within it
    // share the same deadline, even across an expired offer.
    let selection_started = first_wait.unwrap_or_else(tokio::time::Instant::now);
    let mut read_start = crate::routing::AuthorityReadStart::here();
    let verified_caller = caller.clone();
    let authentication = match (&proxy, pinned_target) {
        (_, Some((device_id, service_id))) => {
            let query = tunnel_catalog::ServiceQuery::Device {
                device_id,
                service_id,
                operation: asked.operation(),
                owner: state.peer.is_some(),
            };
            state
                .caller_auth
                .resolve_for_service(&**catalog, caller.clone(), None, caller_route, query)
                .await
        }
        (
            Some((
                HttpProxyTarget {
                    selector: HttpProxySelector::Group(group),
                    service_id,
                    ..
                },
                ask,
            )),
            None,
        ) => {
            let budget =
                super::exit_node_group::SelectionBudget::new(state.limits.operation_timeout);
            let named = Named {
                group: *group,
                service: *service_id,
                ask: *ask,
            };
            let identify = identify(
                &state,
                &state.caller_auth,
                &**catalog,
                caller.clone(),
                named,
            );
            match budget.run(identify).await {
                Ok(admitted) => admitted.map(|it| {
                    read_start = it.since;
                    let read = match it.read {
                        GroupRead::Exit(selection) => {
                            chosen = Some(selection);
                            None
                        }
                        GroupRead::All(read) => read.map(|read| (read, it.since)),
                    };
                    prefetched = Some(Prefetched { budget, read });
                    (it.caller, None)
                }),
                Err(response) => return response,
            }
        }
        _ => state
            .caller_auth
            .resolve_for_scope(
                &**catalog,
                caller.clone(),
                None,
                caller_route,
                asked.operation(),
            )
            .await
            .map(|v| (v, None)),
    };
    let (validated, read) = match authentication {
        Ok(value) => value,
        Err(error) => {
            return refused_credential(
                &error,
                &exports,
                &state.caller_auth,
                caller_route,
                headers,
                request.uri(),
            );
        }
    };
    let mut pinned = match read {
        None => None,
        Some(tunnel_catalog::ServiceRead::Device(snapshot)) if pinned_target.is_some() => {
            Some(snapshot)
        }
        Some(_) => return failure_outcome("AUTHORIZATION_UNAVAILABLE", "not_dispatched"),
    };
    let identity_us = proxy_stage_us(&mut stage_start);
    // Set for a call that waited. It ends once the owner answers the OPEN.
    let mut wait: Option<ExitWait> = None;
    let mut discovered = false;
    let fixed_mount = matches!(&target, PublicForwardTarget::FixedHttpProxy { .. });
    let owner_discovery = target.owner_discovery();
    let (device_id, service, proxy_path, group, ask) = match target {
        PublicForwardTarget::ServicePath { device, service } => {
            let Ok(id) = parse_uuid(&device) else {
                return error_response(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "not found",
                    "not_dispatched",
                );
            };
            (id, service, None, None, Ask::Http)
        }
        PublicForwardTarget::HttpProxy | PublicForwardTarget::FixedHttpProxy { .. } => {
            let Some((target, ask)) = proxy else {
                return proxy_target_error();
            };
            let (device_id, group) = match target.selector {
                HttpProxySelector::ExitNode(id) => (id, None),
                HttpProxySelector::Group(group_id) => {
                    let choice = match chosen.take() {
                        Some(selection) => Ok(Choice::Selected(selection)),
                        None => {
                            super::exit_node_group::select_device(
                                &state,
                                &validated.consumer,
                                group_id,
                                target.service_id,
                                ask,
                                None,
                                prefetched.take(),
                            )
                            .await
                        }
                    };
                    let choice = match choice {
                        Err(response)
                            if !owner_discovery.is_zero()
                                && response
                                    .extensions()
                                    .get::<super::exit_node_group::OwnerPending>()
                                    .is_some() =>
                        {
                            let named = Named {
                                group: group_id,
                                service: target.service_id,
                                ask,
                            };
                            match discover_owner(
                                &state,
                                permit,
                                &validated.consumer,
                                named,
                                selection_started
                                    + owner_discovery.min(state.limits.operation_timeout),
                                response,
                            )
                            .await
                            {
                                Ok((resumed, choice)) => {
                                    permit = resumed;
                                    discovered = true;
                                    Ok(choice)
                                }
                                Err(response) => return response,
                            }
                        }
                        other => other,
                    };
                    let mut selection = match choice {
                        Ok(Choice::Selected(selection)) => selection,
                        // The exact service and grant are read after this wait.
                        Ok(Choice::Full { scope, exits }) => {
                            match wait_for_group(&state, permit, &validated.consumer, scope, exits)
                                .await
                            {
                                Ok(waited) => {
                                    permit = waited.permit;
                                    wait = Some(waited.wait);
                                    waited.selection
                                }
                                Err(response) => return response,
                            }
                        }
                        Err(response) => return response,
                    };
                    pinned = selection.read.take();
                    (selection.device, Some((group_id, selection.permit)))
                }
            };
            (
                device_id,
                target.service_id.to_string(),
                Some(target.path_and_query),
                group,
                ask,
            )
        }
    };
    let selection_us = proxy_stage_us(&mut stage_start);
    // A WebSocket is asked for with `upgrade`, and only where it is allowed.
    let opens_websocket = request.extensions().get::<websocket::Opening>().is_some();
    let names_websocket = request.headers().contains_key(header::SEC_WEBSOCKET_KEY);
    let websocket = match (opens_websocket, names_websocket) {
        _ if !proxy_only => WebsocketAsk::No,
        (true, true) => WebsocketAsk::Opens,
        (false, false) => WebsocketAsk::No,
        _ => WebsocketAsk::Malformed,
    };
    let mut target = ForwardTarget {
        exports: &exports,
        validated: &validated,
        device_id,
        service: &service,
        group: group.as_ref().map(|(id, _)| *id),
        ask,
        websocket,
        addressed: addressed.is_some(),
        fixed_mount,
    };
    // Read with the grant and used only once that grant is judged.
    let mut owner_read = pinned
        .as_mut()
        .and_then(|read| read.owner.take())
        .map(|owner| (owner, read_start));
    let waiting_caller = WaitingCaller {
        verified: &verified_caller,
        validated: &validated,
        route: caller_route,
        operation: ask.operation(),
        original_path: fixed_mount.then_some(original_public_path.as_str()),
    };
    let headers = request.headers();
    let extensions = request.extensions();
    let uri = request.uri();
    // Both exit-group selection and an individual exit can make a call
    // wait. Recheck the caller before judging the grant, inside the same
    // dispatch deadline. A one-use identity is never redeemed again.
    let authorize = async |read, waited: bool| {
        if waited {
            waiting_caller
                .recheck(&state, &**catalog, headers, extensions, addressed.as_ref())
                .await
                .map_err(|error| {
                    refused_credential(
                        &error,
                        &exports,
                        &state.caller_auth,
                        caller_route,
                        headers,
                        uri,
                    )
                })?;
        }
        authorize_forward(&state, &target, read).await
    };
    let grant = authorize(pinned, discovered || wait.is_some());
    let mut authorized =
        match open_retry::before_dispatch(open_retry::slot_deadline(wait.as_ref()), grant).await {
            Some(Ok(value)) => value,
            Some(Err(response)) => {
                if let Some(wait) = &mut wait {
                    wait.refused(response.status());
                }
                return response;
            }
            None => return open_retry::expired(wait.as_mut()),
        };
    // An address has its own count of them, by account.
    let caller = (authorized.grant.tenant_id, validated.consumer.principal_id);
    let place = |exit| {
        if !connects || addressed.is_some() {
            return Ok(None);
        }
        match state.connects.take(&state.limits, caller, exit) {
            Some(place) => Ok(Some(Arc::new(place))),
            None => Err(admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS)),
        }
    };
    let mut held_place = match place(device_id) {
        Ok(place) => place,
        Err(response) => {
            if let Some(wait) = &mut wait {
                wait.refused(response.status());
            }
            return response;
        }
    };
    let grant_us = proxy_stage_us(&mut stage_start);
    let mut scope_permit = match group {
        Some((_, permit)) => permit,
        None => {
            let tenant = authorized.grant.tenant_id;
            match state
                .scoped_admission
                .try_call(
                    Behind {
                        exit: OwnerScope::new(tenant, device_id),
                        service: authorized.service_id,
                    },
                    validated.consumer.principal_id,
                )
                .await
            {
                Some(permit) => permit,
                None if proxy_path.is_some() => {
                    let waited = wait_for_exit(
                        &state,
                        permit,
                        &validated.consumer,
                        device_id,
                        authorized.service_id,
                    )
                    .await;
                    let Waited {
                        permit: relay,
                        selection,
                        wait: mut waited,
                    } = match waited {
                        Ok(waited) => waited,
                        Err(response) => return response,
                    };
                    permit = relay;
                    // The grant above is as old as the wait. Read it again.
                    let deadline = open_retry::slot_deadline(Some(&waited));
                    let grant = authorize(None, true);
                    authorized = match open_retry::before_dispatch(deadline, grant).await {
                        Some(Ok(value)) => value,
                        Some(Err(response)) => {
                            waited.refused(response.status());
                            return response;
                        }
                        None => return open_retry::expired(Some(&mut waited)),
                    };
                    wait = Some(waited);
                    // The owner above is as old as the wait, too.
                    owner_read = None;
                    selection.permit
                }
                None => return admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS),
            }
        }
    };
    let (mut parts, mut body) = request.into_parts();
    let request_version = parts.version;
    let declared_body_length = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    let expect_continue = parts.headers.contains_key(header::EXPECT);
    let is_http_proxy = proxy_path.is_some();
    let mut retry = Retry::new(first_wait);
    let mut known_route = None;
    let mut admission_us = 0;
    // For whoever carries the connection, to ask whether it may go on.
    let admitted = |prepared: &PreparedForward, place| {
        connects.then(|| connect::Admitted {
            consumer: validated.consumer.clone(),
            device_id: prepared.scope.device_id,
            service_id: prepared.service_id,
            place,
        })
    };
    // Nothing has left the caller's body until this loop ends. Only a call
    // that waited for its slot, or whose exit is on its way to another relay,
    // runs it more than once. The loop can end before a remote owner has
    // answered. Its refusal then comes further down.
    let (prepared, registration, opening) = loop {
        // A call that moved to another exit leaves a refusal behind.
        if let Some(left) = std::mem::replace(watch, scope_permit.watch.clone())
            && !watch.as_ref().is_some_and(|now| Arc::ptr_eq(now, &left))
        {
            left.answered(true);
        }
        let spare = (wait.is_some() || state.peer.is_some()).then(|| parts.clone());
        let (prepared, grant) =
            match prepare_forward(&state, &target, proxy_path.as_deref(), parts, authorized) {
                Ok(prepared) => prepared,
                Err(response) => {
                    if let Some(wait) = &mut wait {
                        wait.head_refused(response.status());
                    }
                    return finish_early_413_response(
                        &mut body,
                        response,
                        request_version,
                        declared_body_length,
                        expect_continue,
                    )
                    .await;
                }
            };
        let dispatch_by = retry
            .until()
            .filter(|_| crate::relay_beacon::ROLLING_UPDATE)
            .or_else(|| open_retry::slot_deadline(wait.as_ref()));
        let route = match known_route.take() {
            Some(route) => route,
            None => {
                let lookup = owner_route(&state, prepared.scope, owner_read.take());
                let Some(route) = open_retry::before_dispatch(dispatch_by, lookup).await else {
                    return open_retry::expired(wait.as_mut());
                };
                route
            }
        };
        // The owner can have changed since the sender chose this way for it.
        if let Ok(Some((_, route @ OwnerRoute::Remote { .. }))) = &route
            && let Some(relays) = addressed.as_ref().and_then(|it| it.relays.as_ref())
        {
            let takes = relays.take_it(route.node_id(), route.boot_id());
            // The answer can take longer than a call that waits has left, and
            // no further try begins after that.
            let tried = retry.until();
            let until = tried.or_else(|| wait.as_ref().map(ExitWait::deadline));
            let takes = match until {
                Some(deadline) => tokio::time::timeout_at(deadline, takes)
                    .await
                    .ok()
                    .filter(|_| tried.is_none() || tokio::time::Instant::now() < deadline),
                None => Some(takes.await),
            };
            if takes != Some(true) {
                let response = gateway_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "PEER_UNAVAILABLE",
                    "not_dispatched",
                );
                match (&mut wait, takes) {
                    (Some(wait), None) => wait.end(WaitOutcome::ExitNotReady),
                    (Some(wait), Some(_)) => wait.refused(response.status()),
                    (None, _) => {}
                }
                return response;
            }
        }
        admission_us += proxy_stage_us(&mut stage_start);
        let scope = prepared.scope;
        let owner = match &route {
            Ok(Some((_, route))) => Some(route.owner_token().clone()),
            _ => None,
        };
        let opened = match route {
            Ok(route) => {
                open_exchange(
                    &state,
                    route,
                    &prepared,
                    grant,
                    prepared.opening(is_http_proxy, &body),
                    &validated,
                    &verified_caller,
                    caller_route,
                    // A call that waited may move to another exit when its
                    // owner refuses, so its body stays here until the owner
                    // has answered.
                    if wait.is_some() {
                        RequestStart::Admitted
                    } else {
                        RequestStart::AtOnce
                    },
                    watch.as_ref(),
                    dispatch_by,
                )
                .await
            }
            Err(error) => Err(OpenRefusal::Peer(error)),
        };
        let (refusal, unsent) = match opened {
            Ok(opened) => {
                if let Some(wait) = &mut wait {
                    wait.end(WaitOutcome::Admitted);
                }
                let remote = match opened {
                    Opened::Local {
                        registration,
                        opening,
                    } => break (prepared, registration, opening),
                    Opened::Remote(remote) => remote,
                };
                let permits = (permit, scope_permit);
                let admitted = admitted(&prepared, held_place.clone());
                let sent = forward_remote(&state, remote, prepared, body, permits).await;
                let unread = match sent {
                    Ok(response) => {
                        return connect::admit(retry.carry_offer_clock(response), admitted);
                    }
                    Err(unread) => *unread,
                };
                (body, permit, scope_permit) = (unread.body, unread.relay, unread.slot);
                (unread.refusal, false)
            }
            Err(OpenRefusal::WaitExpired) => return open_retry::expired(wait.as_mut()),
            // The request follows only an open that succeeded.
            Err(refusal) => (refusal, true),
        };
        let Some(spare) = spare else {
            return refusal.into_response();
        };
        let refused = Refused {
            scope,
            owner,
            refusal,
            unsent,
        };
        let held = Held {
            relay: permit,
            slot: &mut scope_permit,
        };
        match retry
            .again(&state, &mut target, held, &mut wait, refused)
            .await
        {
            Ok(next) => {
                permit = next.permit;
                if crate::relay_beacon::ROLLING_UPDATE
                    && let Err(error) = waiting_caller
                        .recheck(
                            &state,
                            &**catalog,
                            &spare.headers,
                            &spare.extensions,
                            addressed.as_ref(),
                        )
                        .await
                {
                    return refused_credential(
                        &error,
                        &exports,
                        &state.caller_auth,
                        caller_route,
                        &spare.headers,
                        &spare.uri,
                    );
                }
                // A group's call can go on at another exit.
                if target.device_id != scope.device_id {
                    drop(held_place.take());
                    held_place = match place(target.device_id) {
                        Ok(place) => place,
                        Err(response) => return response,
                    };
                }
                (authorized, known_route) = (next.authorized, Some(next.route));
            }
            Err(response) => return response,
        }
        parts = spare;
    };
    let admitted = admitted(&prepared, held_place);
    let (from_device_tx, from_device_rx, response_handoff) = channel(HANDOFF_CAPACITY);

    let PreparedForward {
        parts,
        scope: OwnerScope {
            tenant_id,
            device_id: _,
        },
        service_id,
        ask: _,
        export,
        config,
        ingress,
        websocket: _,
        exchange_deadline: _,
    } = prepared;
    let write_mode = ActorWriteMode::for_request(is_http_proxy, ingress.head.body_length);
    let request = http::Request::from_parts(parts, body);
    let diagnostics = state.handle.http_forward_diagnostics().clone();

    let mut registration = *registration;
    let watch = watches_principal_sessions(&export).then_some(validated.consumer);
    let bodyless_reply = request.method() == http::Method::HEAD;
    let open_us = proxy_stage_us(&mut stage_start);
    if let Some(consumer) = watch {
        state.handle.watch_principal_sessions(
            registration.base.key.clone(),
            consumer,
            service_id,
            tenant_id,
        );
    }
    let key = registration.base.key.clone();
    let stream_id = registration.base.stream_id;
    let operation_id = registration.base.operation_id.clone();
    let growth = (key.clone(), operation_id.clone());
    let mut cleanup = state.handle.echo_cleanup_guard(
        key.clone(),
        stream_id,
        operation_id.clone(),
        registration.base.place.take(),
        None,
    );
    let open_refusal = registration.base.open_refusal_handle();
    let result_status = registration.result_status.clone();
    let body_zstd = registration.body_zstd;
    let (to_device_tx, to_device_rx, request_handoff) =
        channel(registration.request_handoff_capacity);
    let (writer, reader, signal_task, freeze) = carriers(&state.handle, registration, write_mode);
    let outbound = tokio::spawn(pump_outbound(to_device_rx, writer));
    let inbound = tokio::spawn(pump_inbound(reader, from_device_tx));
    let (exchange, head) = begin_normalized(
        ingress,
        request,
        export.profile,
        config.with_body_zstd(body_zstd),
        to_device_tx,
        from_device_rx,
        freeze,
    );
    // As for the remote route: recorded even if the consumer leaves
    // before any response head (M3-14).
    let (body_stats_tx, body_stats_rx) = tokio::sync::oneshot::channel();
    let handle = state.handle.clone();
    let abandoned = state.scoped_admission.abandoned();
    tokio::spawn(async move {
        // The exit's slot stays taken until the exchange is over there.
        let relay_wide = (permit, scope_permit.take_share());
        let _slot = scope_permit;
        let Ended {
            report,
            outbound: outbound_end,
            inbound: inbound_end,
            _place,
        } = until_over(exchange, (outbound, inbound), abandoned, relay_wide).await;
        if report.error.is_some() && crate::http_forward_diagnostics::exchange_log_enabled() {
            // M6-C190: how each carrier pump ended, beside the
            // exchange record logged by `record_exchange`.
            tracing::warn!(
                target: "tunnel_relay::http_forward_exchange",
                phase = "http_forward_exchange_pumps",
                stream_id,
                outbound = ?outbound_end,
                inbound = ?inbound_end,
            );
        }
        let body_stats: std::sync::Arc<QueueStats> = body_stats_rx.await.unwrap_or_default();
        signal_task.abort();
        if let Some(refusal) = report.body_zstd {
            let call = RefusedCall {
                role: "ingress_local",
                direction: "response",
                tenant_id: key.tenant_id,
                device_id: key.device_id,
                session: Some((&key, stream_id)),
                request_id: None,
            };
            log_refused_call(&call, refusal);
        }
        if matches!(
            timeout(
                Duration::from_secs(5),
                handle.close_echo_stream_with_cause(key, stream_id, operation_id, None),
            )
            .await,
            Ok(true)
        ) {
            cleanup.disarm();
        }
        record_exchange(
            &diagnostics,
            "ingress_local",
            None,
            Some(stream_id),
            &request_handoff,
            &response_handoff,
            &body_stats,
            None,
            report,
            body_zstd,
        );
    });
    let response = head.await;
    let _ = body_stats_tx.send(response.body().stats());
    if let Some(explained) = explain_interruption(
        &response,
        matches!(opening, HttpOpening::FixedPost(_)),
        &open_refusal,
        &result_status,
    )
    .await
    {
        return retry.carry_offer_clock(explained);
    }
    if is_http_proxy
        && !bodyless_reply
        && let Some(declared) = large_reply_length(&response)
    {
        let (key, operation_id) = growth;
        state
            .handle
            .grow_http_response(key, stream_id, operation_id, declared);
    }
    // A bridge failure has a GatewayError extension. Count only
    // completed origin heads, including application error statuses.
    if is_http_proxy && response.extensions().get::<GatewayError>().is_none() {
        state
            .handle
            .http_forward_diagnostics()
            .record_http_proxy_local_head([
                identity_us,
                selection_us,
                grant_us,
                admission_us,
                open_us,
                proxy_stage_us(&mut stage_start),
            ]);
    }
    connect::admit(response.map(axum::body::Body::new), admitted)
}

#[cfg(test)]
mod tests;
