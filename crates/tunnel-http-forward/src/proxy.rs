//! The bounded HTTP-only reverse-proxy profile.
//!
//! The profile carries an origin-form request to one device-configured
//! service. Service and consumer identifiers are consumed by the relay before
//! this profile reaches the device; neither identifier is an HTTP header on
//! the forwarded wire.

use crate::{
    HeaderPolicy, HttpVersion, Method, Occurrence, Profile, RequestPolicy, ResponsePolicy,
};

/// The stable profile identifier used by the HTTP reverse proxy.
pub const PROFILE_ID: &str = "http-proxy-v1";
/// The default cumulative request-body limit.
pub const DEFAULT_REQUEST_BYTES: u64 = 1 << 20;
/// The default cumulative response-body limit.
pub const DEFAULT_RESPONSE_BYTES: u64 = 16 << 20;

/// Relay-consumed service identifier; never admitted as a forwarded header.
pub const SERVICE_ID: &str = "x-service-id";
/// Relay-consumed device identifier; never admitted as a forwarded header.
pub const EXIT_NODE_ID: &str = "x-exit-node-id";
/// Relay-consumed active-active client-group identifier; never admitted as a
/// forwarded header.
pub const EXIT_NODE_GROUP_ID: &str = "x-exit-node-group-id";

/// A separate application credential. Only an opted-in device may translate
/// it into Authorization. Never include this field in `REQUEST_HEADERS`.
pub const WORKLOAD_AUTHORIZATION: &str = "x-authorization";

/// A pass-through exit sets this on its own synthetic service failure.
pub const PASSED_ERROR: &str = "agent-uplink-error";

/// Permit one scheme and a single token68 credential. Do not interpret
/// the token here. The destination is responsible for authenticating it.
pub fn valid_workload_authorization(value: &str) -> bool {
    if value.len() > crate::MAX_HEADER_VALUE_LEN {
        return false;
    }
    let Some((scheme, credential)) = value.split_once(' ') else {
        return false;
    };
    let token = credential.trim_end_matches('=');
    scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
        && !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
}

/// The most a service's [`Options`] can allow in either direction.  Bodies
/// stream, so this is not memory.
pub const MAX_BODY_BYTES: u64 = 1024 * 1024 * 1024;
/// The longest a service's [`Options`] can let one exchange take.
pub const MAX_TIMEOUT_SECONDS: u32 = 24 * 60 * 60;
/// The most header names one direction's list may add.
pub const MAX_EXTRA_HEADERS: usize = 24;

/// What a service lets through beyond the defaults of this profile.
///
/// The relay reads it from the service's catalog record and the device from
/// its export, and each enforces its own.  The defaults are the profile as it
/// is without options.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(default, deny_unknown_fields))]
pub struct Options {
    /// Pass requests and answers as they are: every end-to-end header with
    /// any content coding, cookies, any path and query, and bodies of any
    /// size unless a limit below says otherwise.  For an origin that decides
    /// itself whom it serves.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "core::ops::Not::not"))]
    pub pass_through: bool,
    /// Carry WebSockets.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "core::ops::Not::not"))]
    pub websockets: bool,
    /// Open connections to where a caller says, as far as the device's owner
    /// allows ([`connect_policies`]).  A grant for `http:connect` is needed
    /// too: one for HTTP requests opens nothing.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "core::ops::Not::not"))]
    pub connect: bool,
    /// Carry `Cookie` and `Set-Cookie`.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "core::ops::Not::not"))]
    pub cookies: bool,
    /// More request headers, by lower-case name.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Vec::is_empty"))]
    pub request_headers: Vec<String>,
    /// More response headers, by lower-case name.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Vec::is_empty"))]
    pub response_headers: Vec<String>,
    /// The largest request body.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub request_body_bytes: Option<u64>,
    /// The largest response body.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub response_body_bytes: Option<u64>,
    /// How long one exchange may take, and wait for its first answer.  Not
    /// for a WebSocket.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub timeout_seconds: Option<u32>,
}

/// Request names with a meaning of their own on this path.
const RESERVED_REQUEST_HEADERS: &[&str] = &[
    SERVICE_ID,
    EXIT_NODE_ID,
    EXIT_NODE_GROUP_ID,
    WORKLOAD_AUTHORIZATION,
    "x-destination-host",
    "x-destination-scheme",
    "x-client-id",
    "x-client-group-id",
    "accept-encoding",
    "content-encoding",
];

/// Response names with a meaning of their own on this path.
const RESERVED_RESPONSE_HEADERS: &[&str] = &["content-encoding"];

/// Prefixes that belong to the relay, or to [`Options::websockets`].
const RESERVED_PREFIXES: &[&str] = &["sec-websocket-", "tunnel-", "agent-uplink-"];

impl Options {
    /// Whether cookies cross.
    #[must_use]
    pub const fn carries_cookies(&self) -> bool {
        self.cookies || self.pass_through
    }

    /// Whether these are the defaults.
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Check every option.
    ///
    /// # Errors
    /// Says which option is wrong.
    pub fn validate(&self) -> Result<(), &'static str> {
        self.widen(&mut policies(
            DEFAULT_REQUEST_BYTES,
            DEFAULT_RESPONSE_BYTES,
        )?)?;
        if self
            .timeout_seconds
            .is_some_and(|seconds| !(1..=MAX_TIMEOUT_SECONDS).contains(&seconds))
        {
            return Err("timeout_seconds must be 1..=86400");
        }
        Ok(())
    }

    /// Let through what these options add to `profile`.
    ///
    /// # Errors
    /// An option [`Self::validate`] refuses.
    pub fn widen(&self, profile: &mut Profile) -> Result<(), &'static str> {
        let (request, response) = (&mut profile.request, &mut profile.response);
        if self.pass_through {
            request.pass_through();
            response.headers.pass_response_through();
            request.set_body_limit(crate::MAX_BODY_LIMIT);
            response.set_body_limit(crate::MAX_BODY_LIMIT);
        }
        if let Some(limit) = self.request_body_bytes {
            if !(1..=MAX_BODY_BYTES).contains(&limit) {
                return Err("request_body_bytes must be 1..=1073741824");
            }
            request.set_body_limit(limit);
        }
        if let Some(limit) = self.response_body_bytes {
            if !(1..=MAX_BODY_BYTES).contains(&limit) {
                return Err("response_body_bytes must be 1..=1073741824");
            }
            response.set_body_limit(limit);
        }
        allow_extra(
            &mut request.headers,
            &self.request_headers,
            RESERVED_REQUEST_HEADERS,
            "request_headers names a header that this proxy cannot pass on, or already does",
        )?;
        allow_extra(
            &mut response.headers,
            &self.response_headers,
            RESERVED_RESPONSE_HEADERS,
            "response_headers names a header that this proxy cannot pass on, or already does",
        )?;
        if self.cookies {
            request
                .headers
                .allow_cookie("cookie", Occurrence::Singleton);
            response
                .headers
                .allow_cookie("set-cookie", Occurrence::Repeatable);
        }
        if self.websockets {
            allow_headers(
                &mut request.headers,
                // An origin tells other sites' pages apart by `origin`.
                &["sec-websocket-key", "sec-websocket-version", "origin"],
            )?;
            allow_headers(
                &mut response.headers,
                &["sec-websocket-accept", "sec-websocket-protocol"],
            )?;
            for headers in [&mut request.headers, &mut response.headers] {
                headers
                    .allow("sec-websocket-extensions", Occurrence::Repeatable)
                    .map_err(|_| "proxy header policy contains an invalid name")?;
            }
            request
                .headers
                .allow("sec-websocket-protocol", Occurrence::Repeatable)
                .map_err(|_| "proxy header policy contains an invalid name")?;
            request.allow_websockets();
            response.allow_websockets();
        }
        if self.connect {
            request.allow_connect();
            response.allow_connect();
        }
        Ok(())
    }
}

fn allow_extra(
    policy: &mut HeaderPolicy,
    names: &[String],
    reserved: &[&str],
    refusal: &'static str,
) -> Result<(), &'static str> {
    if names.len() > MAX_EXTRA_HEADERS {
        return Err("a header list may add at most 24 names");
    }
    for name in names {
        let is_reserved = reserved.contains(&name.as_str())
            || RESERVED_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix));
        if is_reserved || policy.allow(name, Occurrence::Repeatable).is_err() {
            return Err(refusal);
        }
    }
    Ok(())
}

const MAX_REQUEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024 * 1024;

/// Request headers the device can copy to the configured origin.
pub const REQUEST_HEADERS: &[&str] = &[
    "accept",
    "content-type",
    "accept-language",
    "if-modified-since",
    "if-none-match",
    "range",
];

/// Response headers the device can return through the tunnel.
pub const RESPONSE_HEADERS: &[&str] = &[
    "content-type",
    "content-language",
    "etag",
    "last-modified",
    "accept-ranges",
    "content-range",
    "cache-control",
    "retry-after",
];

/// Build the HTTP-only reverse-proxy profile.
///
/// Request paths use strict origin-form validation and retain their raw path
/// and query bytes.  Every supported method and both consumer HTTP versions
/// are admitted; service authorization remains outside this pure codec
/// profile.
pub fn policies(
    request_body_bytes: u64,
    response_body_bytes: u64,
) -> Result<Profile, &'static str> {
    if !(1..=MAX_REQUEST_BYTES).contains(&request_body_bytes) {
        return Err("proxy request body limit is outside 1..=16 MiB");
    }
    if !(1..=MAX_RESPONSE_BYTES).contains(&response_body_bytes) {
        return Err("proxy response body limit is outside 1..=1 GiB");
    }

    let mut request = RequestPolicy::new(request_body_bytes)
        .map_err(|_| "proxy request body limit is outside the codec ceiling")?;
    request.allow_origin_form_methods(&Method::ALL);
    request.allow_http_version(HttpVersion::Http11);
    request.allow_http_version(HttpVersion::Http2);
    request.query.allow_any_noncredential();
    allow_headers(&mut request.headers, REQUEST_HEADERS)?;

    let mut response = ResponsePolicy::new(response_body_bytes)
        .map_err(|_| "proxy response body limit is outside the codec ceiling")?;
    allow_headers(&mut response.headers, RESPONSE_HEADERS)?;

    Ok(Profile { request, response })
}

/// The profile of a CONNECT alone, for a relay that has checked that the
/// caller may open connections: nothing else passes under that check.
///
/// The head has the method `CONNECT`, the path
/// `/.well-known/masque/{tcp|udp}/{host}/{port}/` and nothing else.  The
/// device answers 200 once it has the connection, and from then on the two
/// bodies are its two directions.
///
/// # Errors
/// Never for these constants; the setters are fallible.
pub fn connect_policies() -> Result<Profile, &'static str> {
    let mut request = RequestPolicy::new(1).map_err(|_| "proxy connect profile is invalid")?;
    request.allow_connect();
    request.allow_http_version(HttpVersion::Http11);
    let mut response = ResponsePolicy::new(1).map_err(|_| "proxy connect profile is invalid")?;
    response.allow_connect();
    Ok(Profile { request, response })
}

/// Opt a specific service into the singleton application credential.
/// Call on both the owner and the device after checking local policy.
///
/// # Errors
/// Fails on a conflicting or duplicate header rule.
pub fn allow_workload_authorization(request: &mut RequestPolicy) -> Result<(), &'static str> {
    allow_headers(&mut request.headers, &[WORKLOAD_AUTHORIZATION])
}

fn allow_headers(policy: &mut HeaderPolicy, names: &[&str]) -> Result<(), &'static str> {
    for name in names {
        policy
            .allow(name, Occurrence::Singleton)
            .map_err(|_| "proxy header policy contains an invalid name")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CodecError, HeaderField, RequestHead, RequestPolicy, ResponseHead, parse_request_head,
        parse_response_head, request_head_json, response_head_json,
    };

    fn request(
        profile: &Profile,
        method: Method,
        path: &str,
        query: &str,
        headers: &[(&str, &str)],
        version: HttpVersion,
    ) -> Result<RequestHead, CodecError> {
        let head = RequestHead {
            method,
            path: path.to_owned(),
            query: query.to_owned(),
            http_version: version,
            headers: headers
                .iter()
                .map(|(name, value)| HeaderField::new(*name, *value))
                .collect(),
            body_length: None,
        };
        parse_request_head(request_head_json(&head).as_bytes(), &profile.request)
    }

    fn response(profile: &Profile, headers: &[(&str, &str)]) -> Result<ResponseHead, CodecError> {
        let head = ResponseHead {
            status: 200,
            headers: headers
                .iter()
                .map(|(name, value)| HeaderField::new(*name, *value))
                .collect(),
            body_length: None,
        };
        parse_response_head(
            response_head_json(&head).as_bytes(),
            &profile.response,
            Method::Get,
        )
    }

    #[test]
    fn a_connect_needs_its_option_and_carries_nothing_but_its_path() {
        let path = "/.well-known/masque/tcp/%3A%3A1/5900/";
        let ask = |profile: &Profile, method, headers: &[(&str, &str)], query| {
            request(profile, method, path, query, headers, HttpVersion::Http11)
        };
        let plain = policies(1, 1).unwrap();
        assert!(ask(&plain, Method::Connect, &[], "").is_err());
        let mut passes = plain.clone();
        let options = Options {
            pass_through: true,
            websockets: true,
            ..Options::default()
        };
        options.widen(&mut passes).unwrap();
        assert!(ask(&passes, Method::Connect, &[], "").is_err());

        let mut both = plain;
        let options = Options {
            connect: true,
            ..Options::default()
        };
        options.widen(&mut both).unwrap();
        assert!(ask(&both, Method::Get, &[], "").is_ok());
        let alone = connect_policies().unwrap();
        assert!(ask(&alone, Method::Get, &[], "").is_err());
        for profile in [&both, &alone] {
            let head = ask(profile, Method::Connect, &[], "").unwrap();
            assert_eq!(profile.request.body_limit_for(&head), crate::MAX_BODY_LIMIT);
            assert!(ask(profile, Method::Connect, &[], "a=b").is_err());
            assert!(ask(profile, Method::Connect, &[("accept", "a")], "").is_err());
            let mut open = ResponseHead {
                status: 200,
                headers: Vec::new(),
                body_length: None,
            };
            let limit = |head: &ResponseHead, method| profile.response.body_limit_for(head, method);
            assert_eq!(limit(&open, Method::Connect), crate::MAX_BODY_LIMIT);
            assert_ne!(limit(&open, Method::Get), crate::MAX_BODY_LIMIT);
            open.status = 403;
            assert_ne!(limit(&open, Method::Connect), crate::MAX_BODY_LIMIT);
        }
        // What was written before there was such an option says the same.
        assert!(!Options::default().connect);
    }

    #[test]
    fn proxy_limits_are_bounded_and_defaults_are_inside_the_profile() {
        let profile = policies(DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES).unwrap();
        assert_eq!(profile.request.body_limit(), DEFAULT_REQUEST_BYTES);
        assert_eq!(profile.response.body_limit(), DEFAULT_RESPONSE_BYTES);
        assert!(policies(0, 1).is_err());
        assert!(policies(MAX_REQUEST_BYTES + 1, 1).is_err());
        assert!(policies(1, MAX_RESPONSE_BYTES + 1).is_err());
        assert!(policies(MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES).is_ok());
    }

    #[test]
    fn proxy_accepts_all_methods_versions_and_preserves_origin_form_bytes() {
        let profile = policies(DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES).unwrap();
        for method in Method::ALL {
            for version in [HttpVersion::Http11, HttpVersion::Http2] {
                let parsed = request(
                    &profile,
                    method,
                    "/nested/safe%20data/leaf/",
                    "filter=one%20two&filter=two&sort=asc",
                    &[("accept", "application/json")],
                    version,
                )
                .unwrap();
                assert_eq!(parsed.method, method);
                assert_eq!(parsed.path, "/nested/safe%20data/leaf/");
                assert_eq!(parsed.query, "filter=one%20two&filter=two&sort=asc");
                assert_eq!(parsed.http_version, version);
            }
        }
    }

    #[test]
    fn proxy_rejects_ambiguous_paths_and_credential_queries() {
        let profile = policies(DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES).unwrap();
        for path in [
            "",
            "relative/path",
            "http://evil.example/path",
            "//evil.example/path",
            "/a//b",
            "/a/./b",
            "/a/%2e%2e/b",
            "/a%2fb",
            "/a%3fb",
            "/a%23b",
            "/a%5cb",
            "/a%00b",
            "/a%0ab",
            "/a%2",
            "/a\\b",
            "/a?b",
            "/a#b",
        ] {
            assert!(
                request(&profile, Method::Get, path, "", &[], HttpVersion::Http11).is_err(),
                "accepted ambiguous path {path:?}"
            );
        }
        for query in [
            "token=secret",
            "ACCESS_TOKEN=secret",
            "X-Authorization=secret",
            "x%5Fauthorization=secret",
            "api_key=secret",
            "%74oken=x",
        ] {
            assert!(
                request(&profile, Method::Get, "/", query, &[], HttpVersion::Http11).is_err(),
                "accepted credential query {query:?}"
            );
        }
    }

    #[test]
    fn proxy_header_allowlists_are_direction_specific_and_singleton() {
        let profile = policies(DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES).unwrap();
        let request_headers = [
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("accept-language", "en"),
            ("if-modified-since", "today"),
            ("if-none-match", "etag"),
            ("range", "bytes=0-1"),
        ];
        assert!(
            request(
                &profile,
                Method::Get,
                "/",
                "",
                &request_headers,
                HttpVersion::Http11
            )
            .is_ok()
        );
        assert!(
            request(
                &profile,
                Method::Get,
                "/",
                "",
                &[("user-agent", "curl")],
                HttpVersion::Http11
            )
            .is_err()
        );
        for name in [
            SERVICE_ID,
            EXIT_NODE_ID,
            EXIT_NODE_GROUP_ID,
            "x-destination-host",
            "x-destination-scheme",
        ] {
            assert!(
                request(
                    &profile,
                    Method::Get,
                    "/",
                    "",
                    &[(name, "value")],
                    HttpVersion::Http11
                )
                .is_err(),
                "relay-only header {name} crossed the profile"
            );
        }
        let response_headers = [
            ("content-type", "application/json"),
            ("content-language", "en"),
            ("etag", "etag"),
            ("last-modified", "today"),
            ("accept-ranges", "bytes"),
            ("content-range", "bytes 0-1/2"),
            ("cache-control", "no-store"),
            ("retry-after", "1"),
        ];
        assert!(response(&profile, &response_headers).is_ok());
        assert!(response(&profile, &[("location", "https://evil.example")]).is_err());
        assert!(response(&profile, &[("content-type", "a"), ("content-type", "b")]).is_err());
    }

    #[test]
    fn workload_credential_is_a_singleton_and_never_a_copy_through_header() {
        let mut profile = policies(DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES).unwrap();
        assert!(!profile.request.headers.allows(WORKLOAD_AUTHORIZATION));
        allow_workload_authorization(&mut profile.request).unwrap();
        let send = |headers: &[(&str, &str)]| {
            request(&profile, Method::Get, "/", "", headers, HttpVersion::Http11)
        };
        let field = (WORKLOAD_AUTHORIZATION, "Bearer test.workload.value");
        let head = send(&[field]).unwrap();
        assert!(!format!("{head:?}").contains("test.workload.value"));
        assert!(!REQUEST_HEADERS.contains(&WORKLOAD_AUTHORIZATION));
        assert!(send(&[field, field]).is_err());
        assert!(send(&[(WORKLOAD_AUTHORIZATION, "bad")]).is_err());
        assert!(send(&[("authorization", field.1)]).is_err());
        assert!(send(&[("x-authentication", field.1)]).is_err());
        assert!(response(&profile, &[field]).is_err());
        assert!(response(&profile, &[("authorization", field.1)]).is_err());
    }

    #[test]
    fn accepts_exactly_one_token_credential() {
        for good in [
            "Bearer synthetic.test.jwt",
            "Basic dGVzdA==",
            "Demo-2 A/+-~_.=",
        ] {
            assert!(valid_workload_authorization(good));
        }
        for bad in [
            "",
            "a",
            "a ",
            " Bearer token",
            "Bearer  token",
            "Bearer a b",
            "Bearer a, Bearer b",
            "Bearer a,b",
            "Basic ==",
            "Basic a=b",
            "Bearer a\r\n",
            "Bearer a\t",
            "Bearer hé",
            "1 a",
            "Bearer: a",
            "Bearer\tfoo",
        ] {
            assert!(!valid_workload_authorization(bad));
        }
        let longest = format!("Bearer {}", "a".repeat(crate::MAX_HEADER_VALUE_LEN - 7));
        assert!(valid_workload_authorization(&longest));
        assert!(!valid_workload_authorization(&(longest + "b")));
    }

    fn widened(options: &Options) -> Profile {
        let mut profile = policies(DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES).unwrap();
        options.widen(&mut profile).unwrap();
        profile
    }

    #[test]
    fn without_options_the_profile_is_unchanged() {
        let options = Options::default();
        assert!(options.is_default() && options.validate().is_ok());
        let before = policies(DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES).unwrap();
        let after = widened(&options);
        assert_eq!(before.request, after.request);
        assert_eq!(before.response, after.response);
        let send = |headers: &[(&str, &str)]| {
            request(&after, Method::Get, "/", "", headers, HttpVersion::Http11)
        };
        for name in ["cookie", "origin", "sec-websocket-key"] {
            assert!(send(&[(name, "a")]).is_err(), "{name}");
        }
        for name in ["set-cookie", "location", "sec-websocket-accept"] {
            assert!(response(&after, &[(name, "a")]).is_err(), "{name}");
        }
    }

    #[test]
    fn options_let_through_what_they_name_and_nothing_else() {
        let profile = widened(&Options {
            cookies: true,
            request_headers: vec!["origin".into(), "x-api-version".into()],
            response_headers: vec!["location".into()],
            request_body_bytes: Some(5),
            response_body_bytes: Some(MAX_BODY_BYTES),
            ..Options::default()
        });
        let send = |headers: &[(&str, &str)]| {
            request(&profile, Method::Get, "/", "", headers, HttpVersion::Http2)
        };
        assert!(send(&[("cookie", "a=b; c=d"), ("origin", "https://a.test")]).is_ok());
        assert!(send(&[("cookie", "a=b"), ("cookie", "c=d")]).is_err());
        for name in ["set-cookie", "location", "x-other", "authorization", "host"] {
            assert!(send(&[(name, "a")]).is_err(), "{name}");
        }
        let cookies = [
            ("set-cookie", "a=b"),
            ("set-cookie", "c=d"),
            ("location", "/"),
        ];
        assert!(response(&profile, &cookies).is_ok());
        for name in ["cookie", "origin", "x-other", "proxy-authenticate"] {
            assert!(response(&profile, &[(name, "a")]).is_err(), "{name}");
        }
        assert_eq!(profile.request.body_limit(), 5);
        assert_eq!(profile.response.body_limit(), MAX_BODY_BYTES);
    }

    #[test]
    fn a_service_that_passes_requests_through_gets_them_as_they_were_sent() {
        let profile = widened(&Options {
            pass_through: true,
            ..Options::default()
        });
        let send = |path: &str, query: &str, headers: &[(&str, &str)]| {
            request(
                &profile,
                Method::Get,
                path,
                query,
                headers,
                HttpVersion::Http11,
            )
        };
        for path in [
            "/a%2Fb//c",
            "/@vite/client",
            "/x:y;z=1,(2)",
            "/../a",
            "/%zz",
        ] {
            assert_eq!(send(path, "", &[]).unwrap().path, path);
        }
        for path in ["", "a", "/a b", "/a#b", "/a?b", "/\u{e9}"] {
            assert!(send(path, "", &[]).is_err(), "{path:?}");
        }
        let query = "token=t&a+b;c=%zz&&=";
        assert_eq!(send("/", query, &[]).unwrap().query, query);
        assert!(send("/", "a#b", &[]).is_err());
        let headers = [
            ("authorization", "DPoP a.b.c"),
            ("authorization", "Digest a=\"b\", c=d"),
            ("content-encoding", "gzip"),
            ("cookie", "a=b"),
            ("x-forwarded-for", "192.0.2.1"),
            ("x-authorization", "anything at all"),
            ("x-name", "caf\u{e9}"),
        ];
        let head = send("/", "", &headers).unwrap();
        assert_eq!(head.headers.len(), headers.len());
        // What belongs to a connection or to the tunnel never crosses, and
        // nobody opens a WebSocket where none are allowed.
        for name in [
            "host",
            "connection",
            "content-length",
            "transfer-encoding",
            "upgrade",
            "proxy-authorization",
            "tunnel-principal-binding",
            "x-agent-tunnel-tenant",
            "sec-websocket-key",
        ] {
            assert!(send("/", "", &[(name, "a")]).is_err(), "{name}");
            assert!(response(&profile, &[(name, "a")]).is_err(), "{name}");
        }
        assert!(send("/", "", &[("x-name", "\u{100}")]).is_err());
        let long = "a".repeat(10 * 1024);
        assert!(send("/", "", &[("cookie", &long)]).is_ok());
        let answer = [("set-cookie", "a"), ("set-cookie", "b"), ("vary", "origin")];
        assert!(response(&profile, &answer).is_ok());
        assert_eq!(profile.request.body_limit(), crate::MAX_BODY_LIMIT);
        assert_eq!(profile.response.body_limit(), crate::MAX_BODY_LIMIT);
        let limited = widened(&Options {
            pass_through: true,
            request_body_bytes: Some(5),
            ..Options::default()
        });
        assert_eq!(limited.request.body_limit(), 5);
    }

    #[test]
    fn options_cannot_name_what_the_proxy_owns() {
        for name in [
            "Origin",
            "",
            "a b",
            "accept",
            "host",
            "connection",
            "upgrade",
            "cookie",
            "authorization",
            "x-authorization",
            "x-forwarded-for",
            "x-service-id",
            "x-exit-node-id",
            "x-destination-host",
            "accept-encoding",
            "sec-websocket-key",
            "tunnel-principal-binding",
            "x-agent-tunnel-anything",
        ] {
            let options = Options {
                request_headers: vec![name.into()],
                ..Options::default()
            };
            assert!(options.validate().is_err(), "{name:?}");
        }
        for name in [
            "set-cookie",
            "etag",
            "content-encoding",
            "transfer-encoding",
        ] {
            let options = Options {
                response_headers: vec![name.into()],
                ..Options::default()
            };
            assert!(options.validate().is_err(), "{name:?}");
        }
        let twice = Options {
            request_headers: vec!["origin".into(), "origin".into()],
            ..Options::default()
        };
        assert!(twice.validate().is_err());
        let many = Options {
            request_headers: (0..=MAX_EXTRA_HEADERS).map(|n| format!("x-{n}")).collect(),
            ..Options::default()
        };
        assert!(many.validate().is_err());
        for options in [
            Options {
                request_body_bytes: Some(0),
                ..Options::default()
            },
            Options {
                response_body_bytes: Some(MAX_BODY_BYTES + 1),
                ..Options::default()
            },
            Options {
                timeout_seconds: Some(0),
                ..Options::default()
            },
            Options {
                timeout_seconds: Some(MAX_TIMEOUT_SECONDS + 1),
                ..Options::default()
            },
        ] {
            assert!(options.validate().is_err(), "{options:?}");
        }
    }

    #[test]
    fn a_websocket_opening_has_a_shape_of_its_own() {
        let profile = widened(&Options {
            websockets: true,
            request_body_bytes: Some(1),
            response_body_bytes: Some(1),
            ..Options::default()
        });
        let key = ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
        let open = |method, headers: &[(&str, &str)]| {
            request(&profile, method, "/ws", "", headers, HttpVersion::Http11)
        };
        let head = open(Method::Get, &[key, ("sec-websocket-version", "13")]).unwrap();
        assert!(profile.request.opens_websocket(&head));
        assert_eq!(profile.request.body_limit_for(&head), crate::MAX_BODY_LIMIT);
        assert!(open(Method::Post, &[key]).is_err());
        assert!(open(Method::Get, &[("upgrade", "websocket"), key]).is_err());
        let plain = open(Method::Get, &[]).unwrap();
        assert_eq!(profile.request.body_limit_for(&plain), 1);

        let accept = ("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let opened = response(&profile, &[accept]).unwrap();
        assert!(profile.response.opened_websocket(&opened));
        assert_eq!(
            profile.response.body_limit_for(&opened, Method::Get),
            crate::MAX_BODY_LIMIT
        );
        let refused = ResponseHead {
            status: 403,
            ..opened
        };
        assert!(
            parse_response_head(
                response_head_json(&refused).as_bytes(),
                &profile.response,
                Method::Get
            )
            .is_err()
        );
    }

    #[test]
    fn existing_exact_route_profiles_remain_exact_and_percent_strict() {
        let mut request_policy = RequestPolicy::new(1024).unwrap();
        request_policy.allow_route(Method::Get, "/exact").unwrap();
        request_policy.allow_http_version(HttpVersion::Http11);
        let profile = Profile {
            request: request_policy,
            response: ResponsePolicy::new(1024).unwrap(),
        };
        assert!(
            request(
                &profile,
                Method::Get,
                "/exact",
                "",
                &[],
                HttpVersion::Http11
            )
            .is_ok()
        );
        assert!(
            request(
                &profile,
                Method::Get,
                "/exact/",
                "",
                &[],
                HttpVersion::Http11
            )
            .is_err()
        );
        assert!(
            request(
                &profile,
                Method::Get,
                "/safe%20data",
                "",
                &[],
                HttpVersion::Http11
            )
            .is_err()
        );
    }
}
