//! One GET reserves a request-scoped UDP endpoint on the authenticated
//! connection. The following extended CONNECT must name exactly that offer.
//! This keeps destination selection and ticket redemption in separate steps.

use crate::{
    CAPSULE, Error, FLOW_HEADER, FLOW_LARGE, OFFER, PROFILE, Role, TARGET_PORT, WindowProfile,
    is_capsule, single, target,
};
use http::{Method, Request, Response, StatusCode, header};

pub(crate) fn offer_request(authority: &str) -> Result<Request<()>, Error> {
    Request::get(format!("https://{authority}{OFFER}"))
        .header(header::CACHE_CONTROL, "no-store")
        .body(())
        .map_err(|_| Error::Protocol)
}

pub(crate) fn offer_authority(request: &Request<()>) -> Result<String, Error> {
    if request.method() != Method::GET
        || request.uri().scheme_str() != Some("https")
        || request.uri().path_and_query().map(|part| part.as_str()) != Some(OFFER)
        || request.headers().contains_key(header::AUTHORIZATION)
        || request.headers().contains_key(header::TRANSFER_ENCODING)
        || request.headers().contains_key(header::CONTENT_LENGTH)
    {
        return Err(Error::Protocol);
    }
    let authority = request.uri().authority().ok_or(Error::Protocol)?;
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return Err(Error::Protocol);
    }
    Ok(authority.to_string())
}

pub(crate) fn offer_response(port: u16) -> Response<()> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CACHE_CONTROL, "no-store")
        .header(TARGET_PORT, port)
        .body(())
        .expect("static offer and numeric port")
}

fn refused(response: &Response<()>) -> Error {
    let retry_after_ms = single(response.headers(), "retry-after")
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|s| s.parse::<u64>().ok())
        .and_then(|s| s.checked_mul(1000));
    Error::Refused {
        status: response.status().as_u16(),
        retry_after_ms,
    }
}

pub(crate) fn parse_offer(response: &Response<()>) -> Result<u16, Error> {
    match response.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND
        | StatusCode::METHOD_NOT_ALLOWED
        | StatusCode::NOT_IMPLEMENTED
        | StatusCode::UPGRADE_REQUIRED => return Err(Error::Unavailable),
        _ => return Err(refused(response)),
    }
    single(response.headers(), TARGET_PORT)
        .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| text.parse::<u16>().ok())
        .filter(|&port| port != 0)
        .ok_or(Error::Protocol)
}

#[cfg(test)]
pub(crate) fn request(
    authority: &str,
    port: u16,
    role: Role,
    ticket: Option<&str>,
) -> Result<Request<()>, Error> {
    request_with_profile(authority, port, role, ticket, WindowProfile::Standard)
}

pub(crate) fn request_with_profile(
    authority: &str,
    port: u16,
    role: Role,
    ticket: Option<&str>,
    profile: WindowProfile,
) -> Result<Request<()>, Error> {
    let mut builder = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://{authority}{}", target(port)))
        .header(CAPSULE, "?1")
        .header(PROFILE, role.protocol());
    if profile.is_large() {
        builder = builder.header(FLOW_HEADER, FLOW_LARGE);
    }
    match (role, ticket) {
        (Role::Control, None) => {}
        (Role::Data, Some(value)) if valid_ticket(value) => {
            let mut token = http::HeaderValue::from_str(&format!("Bearer {value}"))
                .map_err(|_| Error::Protocol)?;
            token.set_sensitive(true);
            builder = builder.header(header::AUTHORIZATION, token);
        }
        _ => return Err(Error::Protocol),
    }
    builder.body(()).map_err(|_| Error::Protocol)
}

pub(crate) fn large_flow_requested(headers: &http::HeaderMap) -> bool {
    single(headers, FLOW_HEADER) == Some(FLOW_LARGE)
}

pub(crate) fn large_flow_acknowledged(response: &Response<()>) -> bool {
    response.status() == StatusCode::OK
        && single(response.headers(), FLOW_HEADER) == Some(FLOW_LARGE)
}

fn valid_ticket(ticket: &str) -> bool {
    !ticket.is_empty()
        && ticket.len() <= tunnel_protocol::MAX_CONTROL_MESSAGE_BYTES - 7
        && ticket.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) fn admit(
    request: &Request<()>,
    authority: &str,
    port: u16,
) -> Result<(Role, Option<String>), Error> {
    if request.method() != Method::CONNECT
        || request.uri().scheme_str() != Some("https")
        || request.uri().authority().map(|a| a.as_str()) != Some(authority)
        || request.uri().path_and_query().map(|p| p.as_str()) != Some(target(port).as_str())
        || !is_capsule(request.headers())
    {
        return Err(Error::Protocol);
    }
    let headers = request.headers();
    match single(headers, PROFILE) {
        Some(profile)
            if profile == Role::Control.protocol()
                && !headers.contains_key(header::AUTHORIZATION) =>
        {
            Ok((Role::Control, None))
        }
        Some(profile) if profile == Role::Data.protocol() => {
            let ticket = single(headers, "authorization")
                .and_then(|value| value.strip_prefix("Bearer "))
                .filter(|value| valid_ticket(value))
                .ok_or(Error::Refused {
                    status: 401,
                    retry_after_ms: None,
                })?;
            Ok((Role::Data, Some(ticket.to_owned())))
        }
        _ => Err(Error::Protocol),
    }
}

pub(crate) fn accepted(response: &Response<()>, role: Role) -> Result<(), Error> {
    if !response.status().is_success() {
        return Err(refused(response));
    }
    if response.status() != StatusCode::OK
        || !is_capsule(response.headers())
        || single(response.headers(), PROFILE) != Some(role.protocol())
    {
        return Err(Error::Protocol);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const AUTH: &str = "relay.example:8443";

    #[test]
    fn offers_only_authorize_the_reserved_target_on_the_same_origin() {
        let offer = offer_request(AUTH).unwrap();
        let authority = offer_authority(&offer).unwrap();
        let port = parse_offer(&offer_response(43210)).unwrap();
        let mut request = request(AUTH, port, Role::Control, None).unwrap();
        assert_eq!(
            admit(&request, &authority, port).unwrap(),
            (Role::Control, None)
        );
        assert!(admit(&request, &authority, port - 1).is_err());
        assert!(admit(&request, "other.example:8443", port).is_err());
        *request.uri_mut() = "https://relay.example:8443/.well-known/masque/udp/192.0.2.1/43210/"
            .parse()
            .unwrap();
        assert!(admit(&request, &authority, port).is_err());
    }

    #[test]
    fn a_data_ticket_is_mandatory_unique_and_absent_from_control() {
        assert!(request(AUTH, 2, Role::Data, None).is_err());
        assert!(request(AUTH, 2, Role::Control, Some("ticket")).is_err());
        let mut data = request(AUTH, 2, Role::Data, Some("fixture")).unwrap();
        assert!(data.headers()[header::AUTHORIZATION].is_sensitive());
        assert_eq!(admit(&data, AUTH, 2).unwrap().0, Role::Data);
        data.headers_mut()
            .append(header::AUTHORIZATION, "Bearer second".parse().unwrap());
        assert!(admit(&data, AUTH, 2).is_err());
    }

    #[test]
    fn large_flow_requires_an_exact_single_header_and_acknowledgement() {
        let standard = request(AUTH, 2, Role::Control, None).unwrap();
        assert!(!large_flow_requested(standard.headers()));

        let large =
            request_with_profile(AUTH, 2, Role::Control, None, WindowProfile::Large).unwrap();
        assert!(large_flow_requested(large.headers()));

        let response = Response::builder()
            .status(StatusCode::OK)
            .header(CAPSULE, "?1")
            .header(PROFILE, Role::Control.protocol())
            .header(FLOW_HEADER, FLOW_LARGE)
            .body(())
            .unwrap();
        assert!(large_flow_acknowledged(&response));

        let mut duplicate = response.clone();
        duplicate
            .headers_mut()
            .append(FLOW_HEADER, FLOW_LARGE.parse().unwrap());
        assert!(!large_flow_acknowledged(&duplicate));
    }

    #[test]
    fn an_error_after_connect_never_allows_protocol_fallback() {
        for code in [401, 403, 404, 429, 500, 503] {
            let r = Response::builder().status(code).body(()).unwrap();
            assert!(
                matches!(accepted(&r,Role::Data),Err(Error::Refused{status,..}) if status==code)
            );
            assert_eq!(
                matches!(parse_offer(&r), Err(Error::Unavailable)),
                code == 404
            );
        }
        let mut r = Response::builder()
            .status(200)
            .header(CAPSULE, "?1")
            .header(PROFILE, Role::Control.protocol())
            .body(())
            .unwrap();
        assert!(accepted(&r, Role::Control).is_ok());
        assert!(accepted(&r, Role::Data).is_err());
        r.headers_mut().append(CAPSULE, "?1".parse().unwrap());
        assert!(accepted(&r, Role::Control).is_err());
    }
}
