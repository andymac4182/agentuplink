//! Admission and direct dialing for the device-configured HTTP proxy origin(s).
//!
//! The origin set is fixed in the device profile.  No request header can select
//! another host, port or scheme.  This module owns the only DNS lookup and TCP
//! dial; it deliberately contains no HTTP or TLS code.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    time::Duration,
};

use http::uri::{Authority, Uri};
use tokio::{
    net::{TcpStream, lookup_host},
    time::{Instant, timeout_at},
};

const HTTP_SCHEME: &str = "http";
const HTTPS_SCHEME: &str = "https";
const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;

const MAX_UPSTREAM_BYTES: usize = 512;
const MAX_RESOLUTION_RESULTS: usize = 16;
const RESOLUTION_TIMEOUT: Duration = Duration::from_secs(2);

const INVALID_UPSTREAM: &str = "http proxy upstream is invalid";
const INVALID_UPSTREAM_POOL: &str = "http proxy upstream pool is invalid";
const UNSAFE_UPSTREAM: &str = "http proxy upstream resolves to an unsafe address";
const INVALID_HOST_HEADER: &str = "http proxy host header is invalid";
const UNSAFE_AUTHORIZATION_UPSTREAM: &str =
    "http proxy credential and cookie forwarding requires https or loopback http";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ParsedUpstream {
    pub(super) scheme: &'static str,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) authority: Authority,
    pub(super) literal: Option<IpAddr>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResolutionClass {
    Public,
    Private,
}

/// Validate the device-configured HTTP upstream without resolving it.
///
/// The configuration is an absolute `http` or `https` URI with an authority,
/// and an optional root path (`/`).  Credentials, queries, fragments and
/// non-root paths are not part of this profile.
pub(super) fn validate(config: &super::HttpProxyConfig) -> Result<(), &'static str> {
    pool(config).map(|_| ())
}

/// Parse and validate the fixed origin set.  A scalar `upstream` is one
/// candidate; `upstreams` is an alternative active-active pool.
pub(super) fn pool(config: &super::HttpProxyConfig) -> Result<Vec<ParsedUpstream>, &'static str> {
    let origins = if config.upstreams.is_empty() {
        vec![parse_upstream(config)?]
    } else {
        if !config.upstream.is_empty() || !(2..=8).contains(&config.upstreams.len()) {
            return Err(INVALID_UPSTREAM_POOL);
        }
        config
            .upstreams
            .iter()
            .map(|upstream| parse_upstream_value(upstream))
            .collect::<Result<Vec<_>, _>>()?
    };
    if let Some(host_header) = config.host_header.as_deref() {
        parse_host_header(host_header)?;
    }
    let scheme = origins[0].scheme;
    for (index, origin) in origins.iter().enumerate() {
        if origin.scheme != scheme
            || origins[..index]
                .iter()
                .any(|previous| same_origin(previous, origin))
        {
            return Err(INVALID_UPSTREAM_POOL);
        }
        if let Some(address) = origin.literal {
            classify_ip(address).ok_or(UNSAFE_UPSTREAM)?;
            if config.carries_credentials()
                && origin.scheme == HTTP_SCHEME
                && !address.is_loopback()
            {
                return Err(UNSAFE_AUTHORIZATION_UPSTREAM);
            }
        }
    }
    Ok(origins)
}

fn same_origin(left: &ParsedUpstream, right: &ParsedUpstream) -> bool {
    left.scheme == right.scheme && left.host == right.host && left.port == right.port
}

/// Return the HTTP `Host` authority independently of the dial/TLS origin.
/// Without an override, use the candidate that the caller selected for this
/// request (including after a pre-handoff pool fallback).
pub(super) fn request_host(
    config: &super::HttpProxyConfig,
    fallback: &ParsedUpstream,
) -> Result<http::uri::Authority, &'static str> {
    config
        .host_header
        .as_deref()
        .map(parse_host_header)
        .transpose()
        .map(|host| host.unwrap_or_else(|| fallback.authority.clone()))
}

/// Proof of a fresh, complete address-policy check for one candidate.
/// Reuse is allowed only for a socket in this result. Dialing consumes
/// exactly these addresses and cannot trigger a second DNS lookup.
pub(super) struct ApprovedAddresses(Vec<SocketAddr>);

pub(super) async fn approve(
    config: &super::HttpProxyConfig,
    upstream: &ParsedUpstream,
    deadline: Instant,
) -> Result<ApprovedAddresses, crate::http_forward::HttpHandlerError> {
    let addresses = resolve_once_until(upstream, deadline)
        .await
        .map_err(|_| crate::http_forward::HttpHandlerError)?;
    validate_resolved(
        &addresses,
        config.carries_credentials() && upstream.scheme == HTTP_SCHEME,
    )
    .map_err(|_| crate::http_forward::HttpHandlerError)?;
    Ok(ApprovedAddresses(addresses))
}

// The tunnel bounds application credit, but a loopback server can fill
// a much larger kernel receive queue on every concurrent HTTP connection.
// Set an explicit read-ahead hint before the handshake on macOS, where
// concurrent replies competed for buffers with tunnel writes (M6-C483).
// Darwin can still resize SO_RCVBUF during connect and as data arrives.
#[cfg(target_os = "macos")]
fn tune_loopback_origin(socket: &tokio::net::TcpSocket) -> std::io::Result<()> {
    socket.set_recv_buffer_size(128 * 1024)
}

async fn connect_origin(address: SocketAddr) -> std::io::Result<TcpStream> {
    #[cfg(target_os = "macos")]
    if address.ip().is_loopback() {
        use tokio::net::TcpSocket;

        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        tune_loopback_origin(&socket)?;
        return socket.connect(address).await;
    }
    TcpStream::connect(address).await
}

impl ApprovedAddresses {
    pub(super) fn contains(&self, address: SocketAddr) -> bool {
        self.0.contains(&address)
    }

    pub(super) async fn dial(
        self,
        deadline: Instant,
    ) -> Result<(TcpStream, SocketAddr), crate::http_forward::HttpHandlerError> {
        for address in self.0 {
            if Instant::now() >= deadline {
                break;
            }
            if let Ok(Ok(stream)) = timeout_at(deadline, connect_origin(address)).await {
                stream
                    .set_nodelay(true)
                    .map_err(|_| crate::http_forward::HttpHandlerError)?;
                return Ok((stream, address));
            }
        }
        Err(crate::http_forward::HttpHandlerError)
    }
}

fn parse_upstream(config: &super::HttpProxyConfig) -> Result<ParsedUpstream, &'static str> {
    parse_upstream_value(&config.upstream)
}

fn parse_upstream_value(value: &str) -> Result<ParsedUpstream, &'static str> {
    if !(value.starts_with("http://") || value.starts_with("https://"))
        || value.contains('#')
        || value.is_empty()
        || value.len() > MAX_UPSTREAM_BYTES
        || value
            .chars()
            .any(|character| character.is_ascii_control() || character.is_ascii_whitespace())
    {
        return Err(INVALID_UPSTREAM);
    }

    let uri = value.parse::<Uri>().map_err(|_| INVALID_UPSTREAM)?;
    let scheme = match uri.scheme_str() {
        Some(HTTP_SCHEME) => HTTP_SCHEME,
        Some(HTTPS_SCHEME) => HTTPS_SCHEME,
        _ => return Err(INVALID_UPSTREAM),
    };
    let authority = uri.authority().ok_or(INVALID_UPSTREAM)?.clone();
    if authority.as_str().is_empty()
        || authority.as_str().contains('@')
        || authority
            .as_str()
            .chars()
            .any(|character| character.is_ascii_control() || character.is_ascii_whitespace())
    {
        return Err(INVALID_UPSTREAM);
    }
    if let Some(path_and_query) = uri.path_and_query()
        && path_and_query.as_str() != "/"
    {
        return Err(INVALID_UPSTREAM);
    }

    let (host, explicit_port) = split_authority(authority.as_str())?;
    let host = canonical_host(host)?;
    let port = explicit_port.unwrap_or(default_port(scheme));
    if port == 0 {
        return Err(INVALID_UPSTREAM);
    }
    let literal = IpAddr::from_str(&host).ok();
    Ok(ParsedUpstream {
        scheme,
        host,
        port,
        authority,
        literal,
    })
}

fn parse_host_header(value: &str) -> Result<Authority, &'static str> {
    if value.is_empty()
        || value.len() > MAX_UPSTREAM_BYTES
        || value.contains('@')
        || value.chars().any(|character| {
            character.is_ascii_control()
                || character.is_ascii_whitespace()
                || matches!(character, '/' | '\\' | '?' | '#')
        })
    {
        return Err(INVALID_HOST_HEADER);
    }
    let (host, explicit_port) = split_authority(value).map_err(|_| INVALID_HOST_HEADER)?;
    let host = canonical_host(host).map_err(|_| INVALID_HOST_HEADER)?;
    let authority = format_authority(&host, explicit_port);
    authority
        .parse::<Authority>()
        .map_err(|_| INVALID_HOST_HEADER)
}

fn format_authority(host: &str, port: Option<u16>) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

fn split_authority(authority: &str) -> Result<(&str, Option<u16>), &'static str> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']').ok_or(INVALID_UPSTREAM)?;
        let host = &rest[..close];
        let suffix = &rest[close + 1..];
        if host.is_empty() {
            return Err(INVALID_UPSTREAM);
        }
        let port = if suffix.is_empty() {
            None
        } else {
            let port = suffix.strip_prefix(':').ok_or(INVALID_UPSTREAM)?;
            parse_port(port)?
        };
        if !suffix.is_empty() && !suffix.starts_with(':') {
            return Err(INVALID_UPSTREAM);
        }
        return Ok((host, port));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(INVALID_UPSTREAM);
    }
    if authority.matches(':').count() > 1 {
        // IPv6 literals must use the bracketed URI authority form.
        return Err(INVALID_UPSTREAM);
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return Err(INVALID_UPSTREAM);
        }
        Ok((host, parse_port(port)?))
    } else if authority.is_empty() {
        Err(INVALID_UPSTREAM)
    } else {
        Ok((authority, None))
    }
}

fn parse_port(port: &str) -> Result<Option<u16>, &'static str> {
    if port.is_empty() {
        return Err(INVALID_UPSTREAM);
    }
    let port = port.parse::<u16>().map_err(|_| INVALID_UPSTREAM)?;
    if port == 0 {
        return Err(INVALID_UPSTREAM);
    }
    Ok(Some(port))
}

fn canonical_host(host: &str) -> Result<String, &'static str> {
    if host.is_empty() || host.len() > 253 || host.contains('%') {
        return Err(INVALID_UPSTREAM);
    }
    if let Ok(address) = IpAddr::from_str(host) {
        return Ok(match address {
            IpAddr::V4(address) => address.to_string(),
            IpAddr::V6(address) => address.to_string(),
        });
    }

    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(INVALID_UPSTREAM);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(INVALID_UPSTREAM);
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(INVALID_UPSTREAM);
        }
    }
    Ok(host.to_ascii_lowercase())
}

fn default_port(scheme: &str) -> u16 {
    match scheme {
        HTTP_SCHEME => HTTP_PORT,
        HTTPS_SCHEME => HTTPS_PORT,
        _ => unreachable!("scheme checked by parse_upstream"),
    }
}

async fn resolve_once_until(
    upstream: &ParsedUpstream,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, ()> {
    if let Some(address) = upstream.literal {
        return Ok(vec![SocketAddr::new(address, upstream.port)]);
    }
    let resolution_deadline = std::cmp::min(deadline, Instant::now() + RESOLUTION_TIMEOUT);
    let resolved = timeout_at(
        resolution_deadline,
        lookup_host((upstream.host.as_str(), upstream.port)),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    let mut addresses = Vec::new();
    for address in resolved {
        if !addresses.contains(&address) {
            addresses.push(address);
            if addresses.len() > MAX_RESOLUTION_RESULTS {
                return Err(());
            }
        }
    }
    if addresses.is_empty() {
        return Err(());
    }
    Ok(addresses)
}

fn validate_resolved(addresses: &[SocketAddr], loopback_only: bool) -> Result<(), &'static str> {
    if addresses.is_empty() {
        return Err(UNSAFE_UPSTREAM);
    }
    let mut class = None;
    for address in addresses {
        if loopback_only && !address.ip().is_loopback() {
            return Err(UNSAFE_AUTHORIZATION_UPSTREAM);
        }
        let current = classify_ip(address.ip()).ok_or(UNSAFE_UPSTREAM)?;
        if let Some(previous) = class {
            if previous != current {
                return Err(UNSAFE_UPSTREAM);
            }
        } else {
            class = Some(current);
        }
    }
    Ok(())
}

fn classify_ip(address: IpAddr) -> Option<ResolutionClass> {
    match address {
        IpAddr::V4(address) => classify_ipv4(address),
        IpAddr::V6(address) => classify_ipv6(address),
    }
}

fn classify_ipv4(address: Ipv4Addr) -> Option<ResolutionClass> {
    let octets = address.octets();
    let value = u32::from_be_bytes(octets);
    let private = address.is_private() || address.is_loopback();
    let special = address.is_unspecified()
        || address.is_link_local()
        || address.is_broadcast()
        || address.is_multicast()
        || octets[0] == 0
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && (18..=19).contains(&octets[1]))
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 192 && octets[1] == 31 && octets[2] == 196)
        || (octets[0] == 192 && octets[1] == 52 && octets[2] == 193)
        || (octets[0] == 192 && octets[1] == 175 && octets[2] == 48)
        || octets[0] >= 224
        || value == u32::from_be_bytes([169, 254, 169, 254])
        || value == u32::from_be_bytes([169, 254, 170, 2]);
    if special {
        None
    } else if private {
        Some(ResolutionClass::Private)
    } else {
        Some(ResolutionClass::Public)
    }
}

fn classify_ipv6(address: Ipv6Addr) -> Option<ResolutionClass> {
    let segments = address.segments();
    let mapped = segments[..5].iter().all(|segment| *segment == 0) && segments[5] == 0xffff;
    let private = address.is_loopback() || segments[0] & 0xfe00 == 0xfc00;
    let special = address.is_unspecified()
        || address.is_multicast()
        || (segments[0] & 0xffc0 == 0xfe80)
        || mapped
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || (segments[0] == 0x2001 && segments[1] == 0x0000)
        || (segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0)
        || (segments[0] == 0x2001 && (segments[1] & 0xfff0) == 0x0010)
        || (segments[0] == 0x2001 && (segments[1] & 0xfff0) == 0x0020)
        || segments[0] == 0x2002
        || (segments[0] == 0x0064
            && segments[1] == 0xff9b
            && segments[2..6].iter().all(|segment| *segment == 0))
        || (segments[0] == 0x0064
            && segments[1] == 0xff9b
            && segments[2] == 1
            && segments[3..6].iter().all(|segment| *segment == 0))
        || (segments[0] == 0x0100 && segments[1..4].iter().all(|segment| *segment == 0))
        || (segments == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]);
    if special {
        None
    } else if private {
        Some(ResolutionClass::Private)
    } else {
        Some(ResolutionClass::Public)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(upstream: &str) -> super::super::HttpProxyConfig {
        super::super::HttpProxyConfig {
            upstream: upstream.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn fixed_upstream_must_be_enabled_and_http_only() {
        assert_eq!(validate(&config("")), Err(INVALID_UPSTREAM));
        assert_eq!(
            validate(&config("http://169.254.169.254:80")),
            Err(UNSAFE_UPSTREAM)
        );
        assert_eq!(
            validate(&config("ftp://example.test")),
            Err(INVALID_UPSTREAM)
        );
        assert_eq!(
            validate(&config("https://example.test/path")),
            Err(INVALID_UPSTREAM)
        );
        assert_eq!(
            validate(&config("https://user@example.test")),
            Err(INVALID_UPSTREAM)
        );
        assert_eq!(
            validate(&config("https://example.test?query=1")),
            Err(INVALID_UPSTREAM)
        );
        assert!(validate(&config("https://api.example.com")).is_ok());
        assert!(validate(&config("http://127.0.0.1:3000/")).is_ok());
    }

    #[test]
    fn origin_returns_only_the_configured_authority() {
        let authority = pool(&config("https://api.example.com/"))
            .expect("valid origin")
            .remove(0)
            .authority;
        assert_eq!(authority.as_str(), "api.example.com");
        let authority = pool(&config("http://127.0.0.1:3000"))
            .expect("valid origin")
            .remove(0)
            .authority;
        assert_eq!(authority.as_str(), "127.0.0.1:3000");
    }

    #[test]
    fn host_header_is_an_independent_dns_or_ip_authority() {
        let mut config = config("https://upstream.example.com:8443");
        let fallback = pool(&config).expect("valid fallback");
        config.host_header = Some("Envoy.internal:9443".to_owned());
        assert_eq!(
            request_host(&config, &fallback[0])
                .expect("valid host header")
                .as_str(),
            "envoy.internal:9443"
        );
        config.host_header = Some("[2001:db8::10]:9443".to_owned());
        assert_eq!(
            request_host(&config, &fallback[0])
                .expect("valid IPv6 host header")
                .as_str(),
            "[2001:db8::10]:9443"
        );
        config.host_header = None;
        assert_eq!(
            request_host(&config, &fallback[0])
                .expect("default host header")
                .as_str(),
            "upstream.example.com:8443"
        );
    }

    #[test]
    fn host_header_rejects_credentials_paths_and_malformed_authorities() {
        for host_header in [
            "",
            "user@example.com",
            "example.com/path",
            "example.com?query=1",
            "example.com#fragment",
            "example.com:bad",
            "example.com:0",
            "example.com:",
            "[::1",
            "::1",
            "example .com",
            "example.com\n",
        ] {
            let mut config = config("https://upstream.example.com");
            config.host_header = Some(host_header.to_owned());
            assert_eq!(
                validate(&config),
                Err(INVALID_HOST_HEADER),
                "accepted host header {host_header:?}"
            );
        }
    }

    #[test]
    fn credential_forwarding_requires_tls_or_literal_loopback_http() {
        let mut config = config("http://127.0.0.1:3000");
        config.forward_authorization = true;
        assert!(validate(&config).is_ok());

        config.upstream = "http://10.0.0.1:3000".to_owned();
        assert_eq!(validate(&config), Err(UNSAFE_AUTHORIZATION_UPSTREAM));

        config.upstream = "https://10.0.0.1:443".to_owned();
        assert!(validate(&config).is_ok());
    }

    #[test]
    fn upstream_pool_is_bounded_same_scheme_and_distinct() {
        let mut config = config("");
        config.upstreams = vec![
            "http://127.0.0.1:10000".to_owned(),
            "http://127.0.0.1:10001".to_owned(),
        ];
        assert!(validate(&config).is_ok());

        config.upstream = "http://127.0.0.1:10002".to_owned();
        assert_eq!(validate(&config), Err(INVALID_UPSTREAM_POOL));

        config.upstream.clear();
        config.upstreams.pop();
        assert_eq!(validate(&config), Err(INVALID_UPSTREAM_POOL));

        config.upstreams = vec![
            "http://127.0.0.1:10000".to_owned(),
            "https://127.0.0.1:10001".to_owned(),
        ];
        assert_eq!(validate(&config), Err(INVALID_UPSTREAM_POOL));

        config.upstreams = vec![
            "http://EXAMPLE.test".to_owned(),
            "http://example.test:80".to_owned(),
        ];
        assert_eq!(validate(&config), Err(INVALID_UPSTREAM_POOL));
    }

    #[test]
    fn upstream_pool_rejects_more_than_eight_members() {
        let mut config = config("");
        config.upstreams = (0..9)
            .map(|port| format!("http://127.0.0.1:{}", 10_000 + port))
            .collect();
        assert_eq!(validate(&config), Err(INVALID_UPSTREAM_POOL));
    }

    #[test]
    fn authority_syntax_is_strict() {
        for upstream in [
            "https://",
            "https://example.com:bad",
            "https://example.com:0",
            "https://example.com/path",
            "https://example.com/?query=1",
            "https://*.example.com",
            "https://-bad.example.com",
            "https://bad_.example.com",
            "https://[::1",
            "https://::1",
            "HTTPS://example.com",
            "https://example.com#fragment",
        ] {
            assert!(
                validate(&config(upstream)).is_err(),
                "accepted {upstream:?}"
            );
        }
    }

    #[test]
    fn explicit_private_and_loopback_addresses_are_allowed_but_specials_are_not() {
        assert_eq!(
            classify_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            Some(ResolutionClass::Private)
        );
        assert_eq!(
            classify_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            Some(ResolutionClass::Private)
        );
        for address in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
            IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 1, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 1)),
        ] {
            assert_eq!(classify_ip(address), None, "accepted unsafe {address}");
        }
        assert_eq!(
            classify_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            Some(ResolutionClass::Private)
        );
        for address in [
            Ipv4Addr::new(192, 0, 1, 1),
            Ipv4Addr::new(192, 1, 2, 3),
            Ipv4Addr::new(198, 51, 99, 1),
            Ipv4Addr::new(203, 0, 1, 1),
        ] {
            assert_eq!(
                classify_ip(IpAddr::V4(address)),
                Some(ResolutionClass::Public),
                "over-rejected public address {address}"
            );
        }
        assert_eq!(
            classify_ip(IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 2, 0, 0, 0, 0, 1))),
            Some(ResolutionClass::Public)
        );
        assert_eq!(
            classify_ip(IpAddr::V6(Ipv6Addr::new(0x0100, 0, 0, 1, 0, 0, 0, 1))),
            Some(ResolutionClass::Public)
        );
    }

    #[test]
    fn mixed_public_and_private_resolution_is_rejected() {
        let private = SocketAddr::from(([10, 0, 0, 1], 443));
        let public = SocketAddr::from(([93, 184, 216, 34], 443));
        assert!(validate_resolved(&[private, public], false).is_err());
        assert!(validate_resolved(&[public, public], false).is_ok());
        assert!(validate_resolved(&[private, private], false).is_ok());
    }

    #[test]
    fn loopback_only_resolution_checks_every_answer() {
        let ipv4 = SocketAddr::from(([127, 0, 0, 1], 3000));
        let ipv6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 3000);
        let private = SocketAddr::from(([10, 0, 0, 1], 3000));
        assert!(validate_resolved(&[ipv4, ipv6], true).is_ok());
        assert!(validate_resolved(&[ipv4, private], true).is_err());
        assert!(validate_resolved(&[ipv4, ipv6, private], true).is_err());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn loopback_origin_limits_initial_read_ahead_and_preserves_the_approved_address() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Check the hint before connect. A connected socket reports an
        // OS-selected size which varies with the interface and timing.
        let probe = tokio::net::TcpSocket::new_v4().expect("probe");
        probe
            .set_recv_buffer_size(256 * 1024)
            .expect("larger default");
        tune_loopback_origin(&probe).expect("receive buffer hint");
        assert_eq!(probe.recv_buffer_size().expect("SO_RCVBUF"), 128 * 1024);

        for local in ["127.0.0.1:0", "[::1]:0"] {
            let listener = tokio::net::TcpListener::bind(local)
                .await
                .expect("loopback");
            let address = listener.local_addr().expect("bound address");
            let deadline = Instant::now() + Duration::from_secs(5);
            let (mut socket, chosen) = ApprovedAddresses(vec![address])
                .dial(deadline)
                .await
                .expect("dial local origin");
            assert_eq!(chosen, address);
            assert_eq!(socket.peer_addr().expect("peer"), address);
            assert!(socket.nodelay().expect("TCP_NODELAY"));
            let (mut origin, _) = listener.accept().await.expect("accept");
            let bytes = vec![0x5a; 512 * 1024];
            let mut read = vec![0; bytes.len()];
            timeout_at(deadline, async {
                tokio::try_join!(origin.write_all(&bytes), socket.read_exact(&mut read))
                    .expect("transfer over the receive window");
            })
            .await
            .expect("bounded transfer time");
            assert!(bytes == read, "the local response must arrive intact");
        }
    }

    #[tokio::test]
    async fn literal_resolution_does_not_perform_a_dns_lookup() {
        let config = config("http://127.0.0.1:3000");
        let upstream = parse_upstream(&config).expect("valid loopback upstream");
        let addresses = resolve_once_until(&upstream, Instant::now() + RESOLUTION_TIMEOUT)
            .await
            .expect("literal resolution");
        assert_eq!(addresses, vec![SocketAddr::from(([127, 0, 0, 1], 3000))]);
        assert!(validate_resolved(&addresses, true).is_ok());
    }

    #[tokio::test]
    async fn unsafe_literal_is_rejected_before_network_io() {
        assert_eq!(
            validate(&config("http://169.254.169.254:80")),
            Err(UNSAFE_UPSTREAM)
        );
    }
}
