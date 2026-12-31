//! Path, query, and header validation plus caller-supplied policies.
//!
//! Policies are trusted configuration built by the selected service profile.
//! The codec enforces them: unknown headers and query keys are rejected, not
//! dropped.

use crate::error::{CodecError, HeaderRule, PathRule, PolicyError, QueryRule};
use crate::head::{HeaderField, HttpVersion, Method, RequestHead, ResponseHead};

pub const MAX_PATH_LEN: usize = 1024;
pub const MAX_QUERY_LEN: usize = 2 * 1024;
pub const MAX_QUERY_PAIRS: usize = 32;
pub const MAX_HEADER_NAME_LEN: usize = 128;
pub const MAX_HEADER_VALUE_LEN: usize = 4 * 1024;
pub const MAX_HEADER_FIELDS: usize = 32;
pub const MAX_HEADER_TOTAL_BYTES: usize = 8 * 1024;
/// The hard ceiling on any configured cumulative body limit (1 TiB).  There
/// is no unlimited sentinel: a policy above this ceiling cannot be built.
pub const MAX_BODY_LIMIT: u64 = 1 << 40;

/// Header names that never cross this array, in either direction, regardless
/// of policy: routing, framing, credentials, forwarded identity, and internal
/// metadata.  `connection` is itself forbidden, so any field it nominates can
/// never be accompanied by a valid `connection` field.
pub const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "content-length",
    "authorization",
    "proxy-authorization",
    "proxy-authenticate",
    "cookie",
    "set-cookie",
    "client-cert",
    "client-cert-chain",
    "user-context",
    "x-agent-uplink-gateway-credential",
    "x-agent-uplink-gateway-credential-denial",
    "forwarded",
    "via",
    "x-real-ip",
    "x-client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "x-remote-user",
    "remote-user",
    "remote-groups",
    "x-auth-user",
    "x-user",
    "x-groups",
    "x-roles",
    "x-proxy-user",
    "x-proxy-groups",
    "x-ms-client-principal",
];

/// Forbidden name prefixes.
pub const FORBIDDEN_HEADER_PREFIXES: &[&str] = &[
    "x-forwarded-",
    "x-agent-tunnel-",
    "agent-uplink-",
    "x-auth-request-",
    "x-authenticated-",
    "x-identity-",
    "x-amzn-oidc-",
    "x-goog-authenticated-user-",
    "x-ms-client-principal-",
    "x-ms-token-aad-",
];

/// What never crosses even a service that passes requests through as they
/// come: the framing of one connection, and the names that the relay and the
/// device use between themselves.
const FRAMING_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "content-length",
    "proxy-authorization",
    "proxy-authenticate",
];

fn is_workload_header(name: &str) -> bool {
    matches!(name, "authorization" | "cookie" | "set-cookie")
}

/// Whether a normalized HTTP header carries a proxy or caller assertion.
/// Use the same reserved names at ingress and at both ends of the tunnel.
/// Framing and internal tunnel fields are checked separately and may cause
/// rejection. Workload credentials still require the selected service policy.
#[must_use]
pub fn is_forwarded_identity_header(name: &str) -> bool {
    header_forbidden(name) == Some(HeaderRule::Forbidden)
        && !is_workload_header(name)
        && !FRAMING_HEADERS.contains(&name)
        && !name.starts_with("x-agent-tunnel-")
}

/// A WebSocket needs [`RequestPolicy::allow_websockets`] in any case.
const WEBSOCKET_PREFIX: &str = "sec-websocket-";

/// The limits of a service that passes requests through.  The whole head
/// still has to fit in one record.
const PASSED_HEADER_FIELDS: usize = 128;
const PASSED_HEADER_BYTES: usize = 16 * 1024;
const PASSED_PATH_LEN: usize = 8 * 1024;
const PASSED_QUERY_LEN: usize = 8 * 1024;

/// Hop-by-hop features this profile does not support.  They are forbidden
/// like the list above but map to `HTTP_UNSUPPORTED_FEATURE`.
pub const UNSUPPORTED_HEADERS: &[&str] =
    &["transfer-encoding", "te", "trailer", "upgrade", "expect"];

/// In a request, what makes it a WebSocket opening.
pub const WEBSOCKET_KEY: &str = "sec-websocket-key";
/// In a response, what says that the WebSocket is open.
pub const WEBSOCKET_ACCEPT: &str = "sec-websocket-accept";

/// Query parameter names treated as credential-bearing, compared
/// ASCII-case-insensitively after decoding.  They cannot be allowlisted.
pub const CREDENTIAL_QUERY_PARAMETERS: &[&str] = &[
    "access_token",
    "id_token",
    "refresh_token",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "key",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "auth",
    "authorization",
    "x-authorization",
    "x_authorization",
    "session_token",
    "x-amz-security-token",
    "x-amz-signature",
    "sig",
    "signature",
];

/// Whether a header or query key may occur more than once.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Occurrence {
    Singleton,
    Repeatable,
}

/// One route advertised by the export.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Route {
    pub method: Method,
    pub path: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct NameRule {
    name: String,
    occurrence: Occurrence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PassThrough {
    Request,
    Response,
}

/// A direction-specific header allowlist.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HeaderPolicy {
    rules: Vec<NameRule>,
    /// Name-prefix rules (for example MCP's `mcp-param-{name}` family).  The
    /// occurrence applies to each complete name separately.
    prefixes: Vec<NameRule>,
    /// The one forbidden name a profile may let through, for services whose
    /// operator opted in: `cookie` or `set-cookie`.
    cookie: Option<&'static str>,
    /// Everything but [`FRAMING_HEADERS`] and what is like them.
    passthrough: Option<PassThrough>,
}

impl HeaderPolicy {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rules: Vec::new(),
            prefixes: Vec::new(),
            cookie: None,
            passthrough: None,
        }
    }

    /// Let every end-to-end header through, in any number, as it was sent.
    ///
    /// This is reserved for the HTTP proxy profile, and only for a service
    /// whose operator asked for it on both sides.
    pub(crate) fn pass_through(&mut self) {
        self.passthrough = Some(PassThrough::Request);
    }

    pub(crate) fn pass_response_through(&mut self) {
        self.passthrough = Some(PassThrough::Response);
    }

    /// Whether headers pass as they were sent, content codings and bytes
    /// outside ASCII included.
    #[must_use]
    pub const fn passes_through(&self) -> bool {
        self.passthrough.is_some()
    }

    /// Let this direction's cookie field through.
    ///
    /// This is reserved for the HTTP proxy profile, and only for a service
    /// whose operator asked for it on both sides.
    pub(crate) fn allow_cookie(&mut self, name: &'static str, occurrence: Occurrence) {
        if self.cookie.replace(name).is_none() {
            self.rules.push(NameRule {
                name: name.to_owned(),
                occurrence,
            });
        }
    }

    fn forbids(&self, name: &str) -> Option<HeaderRule> {
        if let Some(direction) = self.passthrough {
            // Only the public edge synthesizes these three routing fields
            // after all inbound assertions have been discarded. The exit
            // uses a reserved response field to report an unreachable origin.
            if is_workload_header(name)
                || (direction == PassThrough::Request
                    && matches!(
                        name,
                        "x-forwarded-for" | "x-forwarded-proto" | "x-forwarded-host"
                    ))
                || (direction == PassThrough::Response && name == crate::proxy::PASSED_ERROR)
            {
                return None;
            }
            if name.starts_with("tunnel-") {
                return Some(HeaderRule::Forbidden);
            }
            return header_forbidden(name);
        }
        header_forbidden(name).filter(|_| self.cookie != Some(name))
    }

    /// Allow every header name that starts with `prefix` and has at least
    /// one further byte.  The occurrence applies to each complete name.
    ///
    /// A prefix must be a valid lowercase token ending in `-`, and it can
    /// neither cover nor be covered by a forbidden or unsupported name or
    /// prefix, so a prefix rule never widens the fixed forbidden lists.
    ///
    /// # Errors
    /// Rejects an invalid prefix, one overlapping the forbidden or
    /// unsupported lists, and a duplicate.
    pub fn allow_prefix(
        &mut self,
        prefix: &str,
        occurrence: Occurrence,
    ) -> Result<(), PolicyError> {
        if validate_header_name(prefix).is_err() || !prefix.ends_with('-') {
            return Err(PolicyError::InvalidHeaderName);
        }
        let overlaps = |name: &str| name.starts_with(prefix) || prefix.starts_with(name);
        if UNSUPPORTED_HEADERS.iter().any(|name| overlaps(name)) {
            return Err(PolicyError::UnsupportedHeader);
        }
        if FORBIDDEN_HEADERS.iter().any(|name| overlaps(name))
            || FORBIDDEN_HEADER_PREFIXES.iter().any(|name| overlaps(name))
        {
            return Err(PolicyError::ForbiddenHeader);
        }
        if self.prefixes.iter().any(|rule| rule.name == prefix) {
            return Err(PolicyError::DuplicateEntry);
        }
        self.prefixes.push(NameRule {
            name: prefix.to_owned(),
            occurrence,
        });
        Ok(())
    }

    /// Whether `name` is allowed by an exact or prefix rule.  Forbidden and
    /// unsupported names are never allowed.
    #[must_use]
    pub fn allows(&self, name: &str) -> bool {
        self.forbids(name).is_none() && self.occurrence(name).is_some()
    }

    /// Allow a header name.
    ///
    /// # Errors
    /// Rejects invalid, forbidden, unsupported, or duplicate names.
    pub fn allow(&mut self, name: &str, occurrence: Occurrence) -> Result<(), PolicyError> {
        if validate_header_name(name).is_err() {
            return Err(PolicyError::InvalidHeaderName);
        }
        match header_forbidden(name) {
            Some(HeaderRule::Unsupported) => return Err(PolicyError::UnsupportedHeader),
            Some(_) => return Err(PolicyError::ForbiddenHeader),
            None => {}
        }
        if self.rules.iter().any(|rule| rule.name == name) {
            return Err(PolicyError::DuplicateEntry);
        }
        self.rules.push(NameRule {
            name: name.to_owned(),
            occurrence,
        });
        Ok(())
    }

    fn has_rule(&self, name: &str) -> bool {
        self.rules.iter().any(|rule| rule.name == name)
    }

    fn occurrence(&self, name: &str) -> Option<Occurrence> {
        if self.passes_through() && !name.starts_with(WEBSOCKET_PREFIX) {
            return Some(Occurrence::Repeatable);
        }
        self.rules
            .iter()
            .find(|rule| rule.name == name)
            .or_else(|| {
                self.prefixes
                    .iter()
                    .find(|rule| name.len() > rule.name.len() && name.starts_with(&rule.name))
            })
            .map(|rule| rule.occurrence)
    }
}

/// The query parameter allowlist.  Empty means the query must be empty.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct QueryPolicy {
    rules: Vec<NameRule>,
    allow_any_noncredential: bool,
    all: bool,
}

impl QueryPolicy {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rules: Vec::new(),
            allow_any_noncredential: false,
            all: false,
        }
    }

    /// Let any query through as it was sent.  Reserved for the HTTP proxy
    /// profile.
    pub(crate) fn pass_through(&mut self) {
        self.all = true;
    }

    /// Allow literal query keys other than the fixed credential-bearing set.
    ///
    /// This is reserved for the HTTP proxy profile.  Values are still
    /// validated by [`validate_query`], and credential-shaped keys remain
    /// rejected regardless of this setting.
    pub(crate) fn allow_any_noncredential(&mut self) {
        self.allow_any_noncredential = true;
    }

    /// Allow a literal query key.
    ///
    /// # Errors
    /// Rejects keys outside the literal key alphabet, credential-bearing
    /// names, and duplicates.
    pub fn allow(&mut self, key: &str, occurrence: Occurrence) -> Result<(), PolicyError> {
        if key.is_empty() || !key.bytes().all(is_literal_query_key_byte) {
            return Err(PolicyError::InvalidQueryKey);
        }
        if is_credential_parameter(key) {
            return Err(PolicyError::CredentialQueryParameter);
        }
        if self.rules.iter().any(|rule| rule.name == key) {
            return Err(PolicyError::DuplicateEntry);
        }
        self.rules.push(NameRule {
            name: key.to_owned(),
            occurrence,
        });
        Ok(())
    }

    fn occurrence(&self, key: &str) -> Option<Occurrence> {
        self.rules
            .iter()
            .find(|rule| rule.name == key)
            .map(|rule| rule.occurrence)
    }
}

/// The owner→device request policy for one selected export profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestPolicy {
    routes: Vec<Route>,
    http_versions: Vec<HttpVersion>,
    origin_form: bool,
    origin_form_methods: Vec<Method>,
    pub query: QueryPolicy,
    pub headers: HeaderPolicy,
    body_limit: u64,
    websockets: bool,
    connect: bool,
}

impl RequestPolicy {
    /// A policy with no routes, no versions, no query keys, no headers, and
    /// the given finite cumulative request body limit.
    ///
    /// # Errors
    /// [`PolicyError::BodyLimitAboveCeiling`] above [`MAX_BODY_LIMIT`].
    pub const fn new(body_limit: u64) -> Result<Self, PolicyError> {
        if body_limit > MAX_BODY_LIMIT {
            return Err(PolicyError::BodyLimitAboveCeiling);
        }
        Ok(Self {
            routes: Vec::new(),
            http_versions: Vec::new(),
            origin_form: false,
            origin_form_methods: Vec::new(),
            query: QueryPolicy::new(),
            headers: HeaderPolicy::new(),
            body_limit,
            websockets: false,
            connect: false,
        })
    }

    /// Accept [`Method::Connect`] at any path in origin form.
    ///
    /// This is reserved for the HTTP proxy profile.
    pub(crate) fn allow_connect(&mut self) {
        self.origin_form = true;
        self.connect = true;
    }

    /// Whether this policy accepts [`Method::Connect`].
    #[must_use]
    pub const fn connects(&self) -> bool {
        self.connect
    }

    /// Accept WebSocket openings: a `GET` with a `sec-websocket-key`, whose
    /// body is then what the consumer sends on the socket.  The relay and the
    /// device consume `upgrade` and `connection` themselves.
    ///
    /// This is reserved for the HTTP proxy profile.
    pub(crate) fn allow_websockets(&mut self) {
        self.websockets = true;
    }

    /// Whether this policy accepts WebSocket openings.
    #[must_use]
    pub const fn websockets(&self) -> bool {
        self.websockets
    }

    /// Whether a head that this policy accepted opens a WebSocket.
    #[must_use]
    pub fn opens_websocket(&self, head: &RequestHead) -> bool {
        self.websockets && has_field(&head.headers, WEBSOCKET_KEY)
    }

    /// The cumulative body limit for one accepted head.  A WebSocket has
    /// none of its own: it lasts as long as both ends keep it.
    #[must_use]
    pub fn body_limit_for(&self, head: &RequestHead) -> u64 {
        if self.opens_websocket(head) || head.method == Method::Connect {
            MAX_BODY_LIMIT
        } else {
            self.body_limit
        }
    }

    /// Advertise a method/path pair.
    ///
    /// # Errors
    /// Rejects a non-canonical path or a duplicate route.
    pub fn allow_route(&mut self, method: Method, path: &str) -> Result<(), PolicyError> {
        validate_path(path).map_err(PolicyError::InvalidRoutePath)?;
        if self
            .routes
            .iter()
            .any(|route| route.method == method && route.path == path)
        {
            return Err(PolicyError::DuplicateEntry);
        }
        self.routes.push(Route {
            method,
            path: path.to_owned(),
        });
        Ok(())
    }

    /// Accept a consumer HTTP version.
    pub fn allow_http_version(&mut self, version: HttpVersion) {
        if !self.http_versions.contains(&version) {
            self.http_versions.push(version);
        }
    }

    /// Permit origin-form paths for the supplied methods.
    ///
    /// This is crate-private because only a built-in profile with an explicit
    /// path policy may opt out of exact route matching.  Existing callers that
    /// construct policies continue to use [`Self::allow_route`].
    pub(crate) fn allow_origin_form_methods(&mut self, methods: &[Method]) {
        self.origin_form = true;
        for method in methods {
            if !self.origin_form_methods.contains(method) {
                self.origin_form_methods.push(*method);
            }
        }
    }

    #[must_use]
    pub const fn body_limit(&self) -> u64 {
        self.body_limit
    }

    /// Reserved for the HTTP proxy profile, which keeps `limit` in range.
    pub(crate) fn set_body_limit(&mut self, limit: u64) {
        self.body_limit = limit.min(MAX_BODY_LIMIT);
    }

    pub(crate) fn route_allowed(&self, method: Method, path: &str) -> bool {
        if method == Method::Connect {
            self.connect
        } else if self.origin_form {
            self.origin_form_methods.contains(&method)
        } else {
            self.routes
                .iter()
                .any(|route| route.method == method && route.path == path)
        }
    }

    /// Let requests through as they were sent.  What a path or a query means
    /// is the origin's to say, as behind any reverse proxy.
    ///
    /// This is reserved for the HTTP proxy profile.
    pub(crate) fn pass_through(&mut self) {
        self.query.pass_through();
        self.headers.pass_through();
    }

    pub(crate) fn validate_request_path(&self, path: &str) -> Result<(), PathRule> {
        if self.origin_form && self.headers.passes_through() {
            validate_passed_path(path)
        } else if self.origin_form {
            validate_origin_form_path(path)
        } else {
            validate_path(path)
        }
    }

    pub(crate) fn version_allowed(&self, version: HttpVersion) -> bool {
        self.http_versions.contains(&version)
    }
}

/// The device→owner response policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResponsePolicy {
    pub headers: HeaderPolicy,
    body_limit: u64,
    websockets: bool,
    connect: bool,
}

impl ResponsePolicy {
    /// A policy with no headers and the given finite cumulative body limit.
    ///
    /// # Errors
    /// [`PolicyError::BodyLimitAboveCeiling`] above [`MAX_BODY_LIMIT`].
    pub const fn new(body_limit: u64) -> Result<Self, PolicyError> {
        if body_limit > MAX_BODY_LIMIT {
            return Err(PolicyError::BodyLimitAboveCeiling);
        }
        Ok(Self {
            headers: HeaderPolicy::new(),
            body_limit,
            websockets: false,
            connect: false,
        })
    }

    pub(crate) fn allow_connect(&mut self) {
        self.connect = true;
    }

    /// Whether a response that this policy accepted says that the connection
    /// is open.
    #[must_use]
    pub fn connected(&self, head: &ResponseHead, request_method: Method) -> bool {
        self.connect && request_method == Method::Connect && head.status == 200
    }

    #[must_use]
    pub const fn body_limit(&self) -> u64 {
        self.body_limit
    }

    /// Reserved for the HTTP proxy profile, which keeps `limit` in range.
    pub(crate) fn set_body_limit(&mut self, limit: u64) {
        self.body_limit = limit.min(MAX_BODY_LIMIT);
    }

    /// Accept the answer to a WebSocket opening: a 200 with a
    /// `sec-websocket-accept`, whose body is then what the origin sends on
    /// the socket.
    pub(crate) fn allow_websockets(&mut self) {
        self.websockets = true;
    }

    /// Whether a head that this policy accepted opened a WebSocket.
    #[must_use]
    pub fn opened_websocket(&self, head: &ResponseHead) -> bool {
        self.websockets && has_field(&head.headers, WEBSOCKET_ACCEPT)
    }

    /// The cumulative body limit for one accepted head.
    #[must_use]
    pub fn body_limit_for(&self, head: &ResponseHead, request_method: Method) -> u64 {
        if self.opened_websocket(head) || self.connected(head, request_method) {
            MAX_BODY_LIMIT
        } else {
            self.body_limit
        }
    }
}

fn has_field(headers: &[HeaderField], name: &str) -> bool {
    headers.iter().any(|field| field.name == name)
}

/// A WebSocket opening is a `GET` without a declared length.
pub(crate) fn validate_websocket_request(
    head: &RequestHead,
    policy: &RequestPolicy,
) -> Result<(), CodecError> {
    if policy.opens_websocket(head) && (head.method != Method::Get || head.body_length.is_some()) {
        return Err(header_error(HeaderRule::NotAllowed));
    }
    Ok(())
}

/// Only a 200 without a declared length can say that a WebSocket is open.
/// A CONNECT has a path and nothing else: nobody else's headers belong to the
/// connection.
pub(crate) fn validate_connect_request(head: &RequestHead) -> Result<(), CodecError> {
    if head.method != Method::Connect {
        return Ok(());
    }
    if !head.query.is_empty() {
        return Err(CodecError::InvalidQuery(QueryRule::NotPermitted));
    }
    if !head.headers.is_empty() {
        return Err(header_error(HeaderRule::NotAllowed));
    }
    if head.body_length.is_some() {
        return Err(CodecError::InvalidBodyLength);
    }
    Ok(())
}

pub(crate) fn validate_websocket_response(
    head: &ResponseHead,
    policy: &ResponsePolicy,
) -> Result<(), CodecError> {
    if policy.opened_websocket(head) && (head.status != 200 || head.body_length.is_some()) {
        return Err(header_error(HeaderRule::NotAllowed));
    }
    Ok(())
}

/// Validate a canonical export path.
///
/// # Errors
/// Returns the first violated [`PathRule`].
pub fn validate_path(path: &str) -> Result<(), PathRule> {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Err(PathRule::Empty);
    }
    if bytes.len() > MAX_PATH_LEN {
        return Err(PathRule::TooLong);
    }
    for &byte in bytes {
        match byte {
            b'/' | b'-' | b'.' | b'_' | b'~' => {}
            byte if byte.is_ascii_alphanumeric() => {}
            0 => return Err(PathRule::Nul),
            b'%' => return Err(PathRule::PercentEscape),
            b'\\' => return Err(PathRule::Backslash),
            b'?' | b'#' => return Err(PathRule::QueryOrFragmentDelimiter),
            _ => return Err(PathRule::DisallowedCharacter),
        }
    }
    if bytes[0] != b'/' {
        return Err(PathRule::MissingLeadingSlash);
    }
    if path == "/" {
        return Ok(());
    }
    for segment in path[1..].split('/') {
        match segment {
            "" => return Err(PathRule::EmptySegment),
            "." | ".." => return Err(PathRule::DotSegment),
            _ => {}
        }
    }
    Ok(())
}

/// Validate a path that passes as it was sent: only what could end the path,
/// or the line it is written in, is refused.
fn validate_passed_path(path: &str) -> Result<(), PathRule> {
    let bytes = path.as_bytes();
    match bytes.first() {
        None => return Err(PathRule::Empty),
        Some(b'/') => {}
        Some(_) => return Err(PathRule::MissingLeadingSlash),
    }
    if bytes.len() > PASSED_PATH_LEN {
        return Err(PathRule::TooLong);
    }
    for byte in bytes {
        match byte {
            b'?' | b'#' => return Err(PathRule::QueryOrFragmentDelimiter),
            0x21..=0x7e => {}
            _ => return Err(PathRule::DisallowedCharacter),
        }
    }
    Ok(())
}

/// Validate an origin-form path for the HTTP proxy profile.
///
/// The raw path is retained on the wire.  Percent escapes are inspected once
/// only to reject bytes that could become a delimiter, traversal segment,
/// backslash, or control character for a downstream HTTP implementation.
/// Safe escaped octets remain untouched by the caller.
pub(crate) fn validate_origin_form_path(path: &str) -> Result<(), PathRule> {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Err(PathRule::Empty);
    }
    if bytes.len() > MAX_PATH_LEN {
        return Err(PathRule::TooLong);
    }
    if bytes[0] != b'/' {
        return Err(PathRule::MissingLeadingSlash);
    }
    // A second leading slash is authority-form-like and is never accepted as
    // an origin-form path.  The split check below rejects interior doubles.
    if bytes.get(1) == Some(&b'/') {
        return Err(PathRule::EmptySegment);
    }
    if path == "/" {
        return Ok(());
    }

    let segments: Vec<&str> = path[1..].split('/').collect();
    for (index, segment) in segments.iter().enumerate() {
        // A single trailing slash is normal origin-form syntax.  Empty
        // interior segments, including the one before a second trailing slash,
        // are ambiguous and remain forbidden.
        if segment.is_empty() {
            if index + 1 == segments.len() {
                continue;
            }
            return Err(PathRule::EmptySegment);
        }
        let mut decoded = Vec::with_capacity(segment.len());
        let segment_bytes = segment.as_bytes();
        let mut offset = 0;
        while offset < segment_bytes.len() {
            let byte = segment_bytes[offset];
            if byte == b'%' {
                let (Some(high), Some(low)) = (
                    segment_bytes
                        .get(offset + 1)
                        .and_then(|byte| hex_value(*byte)),
                    segment_bytes
                        .get(offset + 2)
                        .and_then(|byte| hex_value(*byte)),
                ) else {
                    return Err(PathRule::PercentEscape);
                };
                let decoded_byte = (high << 4) | low;
                match decoded_byte {
                    b'/' => return Err(PathRule::PercentEscape),
                    b'\\' => return Err(PathRule::Backslash),
                    b'?' | b'#' => return Err(PathRule::QueryOrFragmentDelimiter),
                    0 => return Err(PathRule::Nul),
                    0x01..=0x1f | 0x7f => return Err(PathRule::DisallowedCharacter),
                    _ => decoded.push(decoded_byte),
                }
                offset += 3;
                continue;
            }
            match byte {
                b'-' | b'.' | b'_' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => {
                    decoded.push(byte);
                }
                b'\\' => return Err(PathRule::Backslash),
                b'?' | b'#' => return Err(PathRule::QueryOrFragmentDelimiter),
                0 => return Err(PathRule::Nul),
                _ => return Err(PathRule::DisallowedCharacter),
            }
            offset += 1;
        }
        if decoded == b"." || decoded == b".." {
            return Err(PathRule::DotSegment);
        }
    }
    Ok(())
}

/// Validate a query against its policy, decoding percent escapes exactly once
/// for the policy decision.  Returns the decoded pairs; forwarding must use
/// the original query bytes, never these values.  A query that passes as it was
/// sent has none.
///
/// # Errors
/// Returns the first violated [`QueryRule`].
pub fn validate_query(
    query: &str,
    policy: &QueryPolicy,
) -> Result<Vec<(String, String)>, QueryRule> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    if policy.all {
        // Nothing is decided by it here, so nothing is decoded.
        return if query.len() > PASSED_QUERY_LEN {
            Err(QueryRule::TooLong)
        } else if query
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'#')
        {
            Ok(Vec::new())
        } else {
            Err(QueryRule::DisallowedCharacter)
        };
    }
    if policy.rules.is_empty() && !policy.allow_any_noncredential {
        return Err(QueryRule::NotPermitted);
    }
    if query.len() > MAX_QUERY_LEN {
        return Err(QueryRule::TooLong);
    }
    if !query.bytes().all(is_raw_query_byte) {
        return Err(QueryRule::DisallowedCharacter);
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (index, pair) in query.split('&').enumerate() {
        if index >= MAX_QUERY_PAIRS {
            return Err(QueryRule::TooManyPairs);
        }
        if pair.is_empty() {
            return Err(QueryRule::EmptyPair);
        }
        let (raw_key, raw_value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        if raw_key.is_empty() {
            return Err(QueryRule::EmptyKey);
        }
        let key = percent_decode_once(raw_key)?;
        if key != raw_key {
            // Keys are literal so no downstream decode can disagree on them.
            if is_credential_parameter(&key) {
                return Err(QueryRule::CredentialParameter);
            }
            return Err(QueryRule::EncodedKey);
        }
        let value = percent_decode_once(raw_value)?;
        if is_credential_parameter(&key) {
            return Err(QueryRule::CredentialParameter);
        }
        if policy.allow_any_noncredential {
            // The proxy's open key set is deliberately still bounded by the
            // same raw query grammar and credential denylist.  Repeated
            // ordinary keys are preserved as repeatable query pairs.
            if !key.bytes().all(is_literal_query_key_byte) {
                return Err(QueryRule::UnrecognizedKey);
            }
        } else {
            let Some(occurrence) = policy.occurrence(&key) else {
                return Err(QueryRule::UnrecognizedKey);
            };
            if occurrence == Occurrence::Singleton && pairs.iter().any(|(seen, _)| *seen == key) {
                return Err(QueryRule::DuplicateKey);
            }
        }
        pairs.push((key, value));
    }
    Ok(pairs)
}

fn percent_decode_once(raw: &str) -> Result<String, QueryRule> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let (Some(high), Some(low)) = (
                bytes.get(index + 1).and_then(|b| hex_value(*b)),
                bytes.get(index + 2).and_then(|b| hex_value(*b)),
            ) else {
                return Err(QueryRule::InvalidPercentEscape);
            };
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    let text = String::from_utf8(decoded).map_err(|_| QueryRule::InvalidUtf8)?;
    if text.chars().any(char::is_control) {
        return Err(QueryRule::DecodedControl);
    }
    Ok(text)
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// RFC 3986 query characters, excluding `+` (form-decoding ambiguity) and
/// `;` (legacy pair separator ambiguity).
const fn is_raw_query_byte(byte: u8) -> bool {
    matches!(byte,
        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9'
        | b'-' | b'.' | b'_' | b'~'
        | b'%' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b','
        | b'=' | b':' | b'@' | b'/' | b'?')
}

const fn is_literal_query_key_byte(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~')
}

fn is_credential_parameter(key: &str) -> bool {
    CREDENTIAL_QUERY_PARAMETERS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(key))
}

const fn is_tchar_lower(byte: u8) -> bool {
    matches!(byte,
        b'a'..=b'z' | b'0'..=b'9'
        | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
        | b'^' | b'_' | b'`' | b'|' | b'~')
}

fn validate_header_name(name: &str) -> Result<(), HeaderRule> {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_LEN {
        return Err(HeaderRule::NameLength);
    }
    if !name.bytes().all(is_tchar_lower) {
        return Err(HeaderRule::NameCharacter);
    }
    Ok(())
}

fn header_forbidden(name: &str) -> Option<HeaderRule> {
    if UNSUPPORTED_HEADERS.contains(&name) {
        return Some(HeaderRule::Unsupported);
    }
    if FORBIDDEN_HEADERS.contains(&name)
        || FORBIDDEN_HEADER_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
    {
        return Some(HeaderRule::Forbidden);
    }
    None
}

fn validate_header_value(value: &str, passes: bool) -> Result<(), HeaderRule> {
    let most = if passes {
        PASSED_HEADER_BYTES
    } else {
        MAX_HEADER_VALUE_LEN
    };
    if value.len() > most {
        return Err(HeaderRule::ValueTooLong);
    }
    // A byte outside ASCII is the character of the same number.
    if !value.chars().all(|c| {
        matches!(c, '\t' | '\u{20}'..='\u{7e}') || (passes && matches!(c, '\u{80}'..='\u{ff}'))
    }) {
        return Err(HeaderRule::ValueCharacter);
    }
    let bytes = value.as_bytes();
    let boundary = |byte: Option<&u8>| matches!(byte, Some(b' ' | b'\t'));
    if boundary(bytes.first()) || boundary(bytes.last()) {
        return Err(HeaderRule::ValueBoundaryWhitespace);
    }
    Ok(())
}

/// Validate a header array against the direction's policy.
///
/// # Errors
/// Returns the first violated [`HeaderRule`].
pub fn validate_headers(headers: &[HeaderField], policy: &HeaderPolicy) -> Result<(), HeaderRule> {
    let passes = policy.passes_through();
    let (most_fields, most_bytes) = if passes {
        (PASSED_HEADER_FIELDS, PASSED_HEADER_BYTES)
    } else {
        (MAX_HEADER_FIELDS, MAX_HEADER_TOTAL_BYTES)
    };
    if headers.len() > most_fields {
        return Err(HeaderRule::TooManyFields);
    }
    let mut total = 0usize;
    for (index, field) in headers.iter().enumerate() {
        validate_header_name(&field.name)?;
        validate_header_value(&field.value, passes)?;
        total = total
            .checked_add(field.name.len())
            .and_then(|sum| sum.checked_add(field.value.len()))
            .ok_or(HeaderRule::TotalBytes)?;
        if total > most_bytes {
            return Err(HeaderRule::TotalBytes);
        }
        if let Some(rule) = policy.forbids(&field.name) {
            return Err(rule);
        }
        let Some(occurrence) = policy.occurrence(&field.name) else {
            return Err(HeaderRule::NotAllowed);
        };
        // Without a rule of its own it is a header like any other.
        if field.name == crate::proxy::WORKLOAD_AUTHORIZATION
            && policy.has_rule(&field.name)
            && !crate::proxy::valid_workload_authorization(&field.value)
        {
            return Err(HeaderRule::ValueCharacter);
        }
        if occurrence == Occurrence::Singleton
            && headers[..index].iter().any(|seen| seen.name == field.name)
        {
            return Err(HeaderRule::RepeatedSingleton);
        }
    }
    Ok(())
}

pub(crate) fn header_error(rule: HeaderRule) -> CodecError {
    CodecError::InvalidHeader(rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a policy that bypasses `HeaderPolicy::allow`, so the runtime
    /// guard in `validate_headers` is the only thing that can reject.
    fn permissive(names: &[&str]) -> HeaderPolicy {
        HeaderPolicy {
            prefixes: Vec::new(),
            cookie: None,
            passthrough: None,
            rules: names
                .iter()
                .map(|name| NameRule {
                    name: (*name).to_owned(),
                    occurrence: Occurrence::Repeatable,
                })
                .collect(),
        }
    }

    #[test]
    fn a_prefix_rule_admits_its_family_only_and_never_widens_the_forbidden_list() {
        let mut policy = HeaderPolicy::new();
        policy
            .allow_prefix("mcp-param-", Occurrence::Singleton)
            .unwrap();
        assert_eq!(
            policy.allow_prefix("mcp-param-", Occurrence::Singleton),
            Err(PolicyError::DuplicateEntry)
        );
        let ok = [HeaderField::new("mcp-param-region", "us-west1")];
        assert_eq!(validate_headers(&ok, &policy), Ok(()));
        // The bare prefix is not a member of its own family.
        let bare = [HeaderField::new("mcp-param-", "x")];
        assert_eq!(
            validate_headers(&bare, &policy),
            Err(HeaderRule::NotAllowed)
        );
        let neighbour = [HeaderField::new("mcp-params", "x")];
        assert_eq!(
            validate_headers(&neighbour, &policy),
            Err(HeaderRule::NotAllowed)
        );
        // Singleton per complete name; distinct names may each occur once.
        let repeated = [
            HeaderField::new("mcp-param-a", "1"),
            HeaderField::new("mcp-param-a", "2"),
        ];
        assert_eq!(
            validate_headers(&repeated, &policy),
            Err(HeaderRule::RepeatedSingleton)
        );
        let distinct = [
            HeaderField::new("mcp-param-a", "1"),
            HeaderField::new("mcp-param-b", "2"),
        ];
        assert_eq!(validate_headers(&distinct, &policy), Ok(()));
        // A prefix overlapping a forbidden or unsupported name/prefix, or not
        // ending in `-`, cannot be configured.
        for (prefix, error) in [
            ("x-", PolicyError::ForbiddenHeader),
            ("x-forwarded-for-", PolicyError::ForbiddenHeader),
            ("x-agent-tunnel-extra-", PolicyError::ForbiddenHeader),
            ("proxy-", PolicyError::ForbiddenHeader),
            ("te-", PolicyError::UnsupportedHeader),
            ("mcp-param", PolicyError::InvalidHeaderName),
            ("Mcp-", PolicyError::InvalidHeaderName),
        ] {
            assert_eq!(
                HeaderPolicy::new().allow_prefix(prefix, Occurrence::Singleton),
                Err(error),
                "{prefix}"
            );
        }
        assert!(policy.allows("mcp-param-x"));
        assert!(!policy.allows("mcp-name"));
    }

    #[test]
    fn runtime_guard_rejects_forbidden_headers_even_when_allowlisted() {
        let mut names: Vec<&str> = FORBIDDEN_HEADERS.to_vec();
        names.extend([
            "x-forwarded-for",
            "x-agent-tunnel-tenant",
            "x-agent-uplink-gateway-credential",
            "agent-uplink-caller",
            "x-auth-request-user",
            "x-authenticated-groups",
            "x-identity-subject",
            "x-amzn-oidc-data",
            "x-goog-authenticated-user-email",
            "x-ms-client-principal-id",
            "x-ms-token-aad-id-token",
        ]);
        let policy = permissive(&names);
        for name in &names {
            let fields = [HeaderField::new(*name, "x")];
            assert_eq!(
                validate_headers(&fields, &policy),
                Err(HeaderRule::Forbidden),
                "{name}"
            );
        }
        let policy = permissive(UNSUPPORTED_HEADERS);
        for name in UNSUPPORTED_HEADERS {
            let fields = [HeaderField::new(*name, "x")];
            assert_eq!(
                validate_headers(&fields, &policy),
                Err(HeaderRule::Unsupported),
                "{name}"
            );
        }
        // Control: an ordinary allowlisted name passes the same path.
        let policy = permissive(&["accept"]);
        assert_eq!(
            validate_headers(&[HeaderField::new("accept", "x")], &policy),
            Ok(())
        );
    }

    #[test]
    fn only_the_expected_direction_carries_proxy_generated_fields() {
        let mut request = HeaderPolicy::new();
        let mut response = HeaderPolicy::new();
        request.pass_through();
        response.pass_response_through();
        for name in ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"] {
            assert!(is_forwarded_identity_header(name));
            assert!(request.allows(name));
            assert!(!response.allows(name));
        }
        assert!(!request.allows(crate::proxy::PASSED_ERROR));
        assert!(response.allows(crate::proxy::PASSED_ERROR));
        for name in [
            "client-cert",
            "user-context",
            "x-agent-uplink-gateway-credential",
            "agent-uplink-actor",
        ] {
            assert!(!request.allows(name));
            assert!(!response.allows(name));
        }
    }

    #[test]
    fn pass_through_keeps_explicit_workload_authorization_but_blocks_identity_claims() {
        let mut policy = HeaderPolicy::new();
        policy.pass_through();
        for name in [
            "client-cert",
            "client-cert-chain",
            "x-agent-uplink-gateway-credential",
            "agent-uplink-actor",
            "user-context",
            "x-auth-request-user",
            "x-authenticated-groups",
            "x-amzn-oidc-data",
            "x-ms-client-principal",
            "x-forwarded-user",
        ] {
            assert!(is_forwarded_identity_header(name), "{name}");
            assert_eq!(
                HeaderPolicy::new().allow(name, Occurrence::Singleton),
                Err(PolicyError::ForbiddenHeader),
                "{name}"
            );
            assert_eq!(
                validate_headers(&[HeaderField::new(name, "alice")], &policy),
                Err(HeaderRule::Forbidden),
                "{name}"
            );
        }
        assert_eq!(
            validate_headers(
                &[HeaderField::new("x-authorization", "Bearer app")],
                &policy
            ),
            Ok(())
        );
    }
}
