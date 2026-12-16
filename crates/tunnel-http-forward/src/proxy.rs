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
pub const CLIENT_ID: &str = "x-client-id";
/// Relay-consumed active-active client-group identifier; never admitted as a
/// forwarded header.
pub const CLIENT_GROUP_ID: &str = "x-client-group-id";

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
            CLIENT_ID,
            CLIENT_GROUP_ID,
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
