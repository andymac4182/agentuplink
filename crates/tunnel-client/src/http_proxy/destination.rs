//! Admission and direct dialing for the device-configured HTTP proxy upstream.
//!
//! The upstream is fixed in the device profile.  No request header can select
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
    time::{Instant, timeout, timeout_at},
};

const HTTP_SCHEME: &str = "http";
const HTTPS_SCHEME: &str = "https";
const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;

const MAX_UPSTREAM_BYTES: usize = 512;
const MAX_RESOLUTION_RESULTS: usize = 16;
const RESOLUTION_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

const INVALID_UPSTREAM: &str = "http proxy upstream is invalid";
const UNSAFE_UPSTREAM: &str = "http proxy upstream resolves to an unsafe address";

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedUpstream {
    scheme: &'static str,
    host: String,
    port: u16,
    authority: Authority,
    literal: Option<IpAddr>,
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
    let upstream = parse_upstream(config)?;
    if let Some(address) = upstream.literal {
        classify_ip(address).ok_or(UNSAFE_UPSTREAM)?;
    }
    Ok(())
}

/// Return the fixed upstream authority for the h2 dispatcher's request target.
pub(super) fn origin(
    config: &super::HttpProxyConfig,
) -> Result<http::uri::Authority, &'static str> {
    let upstream = parse_upstream(config)?;
    if let Some(address) = upstream.literal {
        classify_ip(address).ok_or(UNSAFE_UPSTREAM)?;
    }
    Ok(upstream.authority)
}

/// Resolve the fixed upstream once and connect directly to one checked address.
///
/// The returned stream is connected to a `SocketAddr`, never to a hostname.
/// Callers must not perform another lookup or follow an upstream redirect.
pub(super) async fn connect(
    config: &super::HttpProxyConfig,
) -> Result<TcpStream, crate::http_forward::HttpHandlerError> {
    let upstream = parse_upstream(config).map_err(|_| crate::http_forward::HttpHandlerError)?;
    let addresses = resolve_once(&upstream)
        .await
        .map_err(|_| crate::http_forward::HttpHandlerError)?;
    validate_resolved(&addresses).map_err(|_| crate::http_forward::HttpHandlerError)?;

    let deadline = Instant::now() + CONNECT_TIMEOUT;
    for address in addresses {
        if Instant::now() >= deadline {
            break;
        }
        if let Ok(Ok(stream)) = timeout_at(deadline, TcpStream::connect(address)).await {
            return Ok(stream);
        }
    }
    Err(crate::http_forward::HttpHandlerError)
}

fn parse_upstream(config: &super::HttpProxyConfig) -> Result<ParsedUpstream, &'static str> {
    let value = config.upstream.as_str();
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

async fn resolve_once(upstream: &ParsedUpstream) -> Result<Vec<SocketAddr>, ()> {
    if let Some(address) = upstream.literal {
        return Ok(vec![SocketAddr::new(address, upstream.port)]);
    }
    let resolved = timeout(
        RESOLUTION_TIMEOUT,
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

fn validate_resolved(addresses: &[SocketAddr]) -> Result<(), &'static str> {
    if addresses.is_empty() {
        return Err(UNSAFE_UPSTREAM);
    }
    let mut class = None;
    for address in addresses {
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
        let authority = origin(&config("https://api.example.com/")).expect("valid origin");
        assert_eq!(authority.as_str(), "api.example.com");
        let authority = origin(&config("http://127.0.0.1:3000")).expect("valid origin");
        assert_eq!(authority.as_str(), "127.0.0.1:3000");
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
        assert!(validate_resolved(&[private, public]).is_err());
        assert!(validate_resolved(&[public, public]).is_ok());
        assert!(validate_resolved(&[private, private]).is_ok());
    }

    #[tokio::test]
    async fn literal_resolution_does_not_perform_a_dns_lookup() {
        let config = config("http://127.0.0.1:3000");
        let upstream = parse_upstream(&config).expect("valid loopback upstream");
        let addresses = resolve_once(&upstream).await.expect("literal resolution");
        assert_eq!(addresses, vec![SocketAddr::from(([127, 0, 0, 1], 3000))]);
        assert!(validate_resolved(&addresses).is_ok());
    }

    #[tokio::test]
    async fn unsafe_literal_is_rejected_before_network_io() {
        assert!(connect(&config("http://169.254.169.254:80")).await.is_err());
    }
}
