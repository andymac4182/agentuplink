//! People who open an address that is not for everyone.
//!
//! The address is an app of its tenant's own sign-in, and keeps nothing but a
//! cookie of its own.  The service behind it never sees that cookie, and
//! neither do the other addresses: they are neighbours a browser calls the
//! same site, so what they send along with a person's cookie is refused.

use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts};
use serde::{Deserialize, Serialize};
use tunnel_catalog::{AddressAccess, PublicAddress};
use uuid::Uuid;

use crate::{
    config::Place,
    digest::{base64url, sha256},
    edge::mark_error,
    grants::random_id,
    identity::AccessError,
    pages::message,
    signin,
    store::Record,
    tenant::Tenant,
};

/// The client every address is at its tenant's sign-in.
pub const CLIENT_ID: &str = "agentuplink-address";
/// Paths below this are never the service's.
const OWN_PATHS: &str = "/.agentuplink/";
const CALLBACK: &str = "/.agentuplink/callback";
const COOKIE: &str = "__Host-agentuplink";
const VISIT_COOKIE: &str = "__Host-agentuplink-visit";
const VISIT_SECONDS: i64 = 10 * 60;
const DAY_SECONDS: i64 = 24 * 60 * 60;
/// A longer path is not worth coming back to.
const MAX_PATH: usize = 2048;

/// A browser on its way through the sign-in.
#[derive(Deserialize, Serialize)]
struct Visit {
    browser: String,
    verifier: String,
    path: String,
    device: Uuid,
}

impl Record for Visit {
    const KIND: &'static str = "visit";
}

/// A person signed in to one address.
#[derive(Deserialize, Serialize)]
struct Session {
    account: String,
    /// When the person showed who they are.
    signed_in_at: i64,
    device: Uuid,
    generation: u32,
}

impl Record for Session {
    const KIND: &'static str = "visitor";
}

fn redirect_uri(tenant: &Tenant, name: &str) -> String {
    format!("https://{}{CALLBACK}", tenant.public_host(name))
}

/// Whether this is the callback of an address that wants people signed in.
pub async fn may_answer_at(tenant: &Tenant, uri: &str) -> Result<bool, AccessError> {
    let name = uri
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', ':']).next())
        .and_then(|host| tenant.service.config.place(host))
        .and_then(|place| match place {
            Place::Address { name, .. } => Some(name),
            Place::Tenant(_) => None,
        });
    let Some(name) = name.filter(|name| redirect_uri(tenant, name) == uri) else {
        return Ok(false);
    };
    let address = tenant.address(name).await?;
    Ok(address.is_some_and(|address| address.access != AddressAccess::Service))
}

fn cookie<'a>(headers: &'a HeaderMap, wanted: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .find(|(name, _)| *name == wanted)
        .map(|(_, value)| value)
}

/// Take this module's cookies out of what the service gets.
pub fn hide_cookies(headers: &mut HeaderMap) {
    let is_own = |cookie: &str| {
        let name = cookie.trim().split('=').next().unwrap_or_default();
        matches!(name, COOKIE | VISIT_COOKIE)
    };
    let kept: Vec<HeaderValue> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| {
            let Ok(text) = value.to_str() else {
                // Bytes a browser may send; none of the own cookies has any,
                // but one may stand beside them.
                let parts: Vec<&[u8]> = value
                    .as_bytes()
                    .split(|byte| *byte == b';')
                    .filter(|part| std::str::from_utf8(part).map_or(true, |part| !is_own(part)))
                    .collect();
                return HeaderValue::from_bytes(parts.join(&b';').trim_ascii()).ok();
            };
            let others: Vec<&str> = text.split(';').filter(|part| !is_own(part)).collect();
            HeaderValue::try_from(others.join(";").trim()).ok()
        })
        .filter(|value| !value.is_empty())
        .collect();
    headers.remove(header::COOKIE);
    for value in kept {
        headers.append(header::COOKIE, value);
    }
}

fn set_cookie(name: &str, value: &str, seconds: i64) -> String {
    format!("{name}={value}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Lax")
}

fn unavailable() -> Response {
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

fn ended() -> Response {
    message(
        StatusCode::BAD_REQUEST,
        "This sign-in has ended",
        "It took too long, was already used, or began in another browser. Open the address again.",
    )
}

/// Let a request through to an address that wants people signed in, or answer
/// it.
pub async fn admit(
    tenant: &Tenant,
    address: &PublicAddress,
    request: &mut Parts,
) -> Result<(), Response> {
    if request.uri.path() == CALLBACK {
        return Err(returned(tenant, address, request).await);
    }
    if request.uri.path().starts_with(OWN_PATHS) {
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    let session = match cookie(&request.headers, COOKIE) {
        Some(id) => tenant.store.read::<Session>(id).await.map_err(|error| {
            tracing::warn!("public: visitor: {error}");
            unavailable()
        })?,
        None => None,
    };
    let session = session.filter(|session| {
        session.device == address.device_id && session.generation == address.generation
    });
    let Some(session) = session else {
        return Err(send_to_sign_in(tenant, address, request).await);
    };
    if !from_here(tenant, address, request) {
        return Err(refused(
            StatusCode::FORBIDDEN,
            "other_origin",
            "another site sent this request",
        ));
    }
    match may_enter(tenant, address, &session.account, session.signed_in_at).await {
        Ok(true) => {
            hide_cookies(&mut request.headers);
            Ok(())
        }
        // They may enter, and have been signed out since.
        Ok(false)
            if may_enter(tenant, address, &session.account, i64::MAX)
                .await
                .unwrap_or(false) =>
        {
            Err(send_to_sign_in(tenant, address, request).await)
        }
        Ok(false) => Err(not_shared()),
        Err(_) => Err(unavailable()),
    }
}

/// The browser session behind a request of a page of this address, and its
/// account, if that may be here now.  The address may not be for everyone:
/// one that is has no sessions.
pub async fn visitor(
    tenant: &Tenant,
    address: &PublicAddress,
    request: &Parts,
) -> Result<Option<(String, String)>, AccessError> {
    let Some(id) = cookie(&request.headers, COOKIE) else {
        return Ok(None);
    };
    // A page of a neighbour sends the cookie too, and always says who it is.
    if !request.headers.contains_key(header::ORIGIN) || !from_here(tenant, address, request) {
        return Ok(None);
    }
    let account = account_of(tenant, address, id).await?;
    Ok(account.map(|account| (id.to_owned(), account)))
}

/// The account of a browser session, as long as it may be at this address.
pub async fn account_of(
    tenant: &Tenant,
    address: &PublicAddress,
    id: &str,
) -> Result<Option<String>, AccessError> {
    let session = tenant.store.read::<Session>(id).await?;
    let Some(session) = session.filter(|session| {
        address.access != AddressAccess::Service
            && session.device == address.device_id
            && session.generation == address.generation
    }) else {
        return Ok(None);
    };
    let enters = may_enter(tenant, address, &session.account, session.signed_in_at).await?;
    Ok(enters.then_some(session.account))
}

/// Whether a page of this very address sent the request, or a person opened
/// it.  A browser names the origin of everything else that could do harm.
fn from_here(tenant: &Tenant, address: &PublicAddress, request: &Parts) -> bool {
    let headers = &request.headers;
    let own = format!("https://{}", tenant.public_host(&address.name));
    let named = headers
        .get(header::ORIGIN)
        .is_none_or(|origin| origin.as_bytes() == own.as_bytes());
    let site = headers
        .get("sec-fetch-site")
        .map(HeaderValue::as_bytes)
        .unwrap_or_default();
    let opened = headers
        .get("sec-fetch-mode")
        .is_some_and(|mode| mode.as_bytes() == b"navigate")
        // In a tab, and not in a frame of another site's page.
        && headers
            .get("sec-fetch-dest")
            .is_none_or(|place| place.as_bytes() == b"document")
        && matches!(request.method, Method::GET | Method::HEAD);
    named && (matches!(site, b"" | b"same-origin" | b"none") || opened)
}

async fn may_enter(
    tenant: &Tenant,
    address: &PublicAddress,
    account: &str,
    signed_in_at: i64,
) -> Result<bool, AccessError> {
    let shared = match address.access {
        AddressAccess::Owner => account == address.account,
        AddressAccess::Members | AddressAccess::Service => true,
    };
    Ok(shared
        && tenant
            .identity
            .is_allowed_since(account, signed_in_at)
            .await?)
}

/// Not a redirect: signing in again would bring the same person back.
fn not_shared() -> Response {
    let mut response = message(
        StatusCode::FORBIDDEN,
        "This address is not shared with you",
        "Its owner can share it. To use another account, open the address again.",
    );
    // Opening it again asks who it is.
    if let Ok(forget) = HeaderValue::try_from(set_cookie(COOKIE, "", 0)) {
        response.headers_mut().insert(header::SET_COOKIE, forget);
    }
    response
}

fn refused(status: StatusCode, code: &'static str, text: &'static str) -> Response {
    let mut response = (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        format!("{text}\n"),
    )
        .into_response();
    mark_error(response.headers_mut(), code);
    response
}

/// Whether a person waits for a page, and not a program for data.
fn wants_page(request: &Parts) -> bool {
    let accepts = request
        .headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"));
    request.method == Method::GET && accepts
}

async fn send_to_sign_in(tenant: &Tenant, address: &PublicAddress, request: &Parts) -> Response {
    if !wants_page(request) {
        return refused(
            StatusCode::UNAUTHORIZED,
            "sign_in_required",
            "open this address in a browser to sign in",
        );
    }
    // One browser may have several addresses open on their way.
    let browser = cookie(&request.headers, VISIT_COOKIE)
        .filter(|value| value.len() == random_id().len() && value.is_ascii())
        .map_or_else(random_id, str::to_owned);
    let (state, verifier) = (random_id(), random_id());
    let path = request.uri.path_and_query().map(|path| path.as_str());
    let visit = Visit {
        browser: base64url(&sha256(browser.as_bytes())),
        path: path
            .filter(|path| path.len() <= MAX_PATH && path.starts_with('/'))
            .unwrap_or("/")
            .to_owned(),
        device: address.device_id,
        verifier: verifier.clone(),
    };
    let saved = tenant.store.save(&state, &visit, Some(VISIT_SECONDS));
    if let Err(error) = saved.await {
        tracing::warn!("public: visitor: {error}");
        return unavailable();
    }
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", CLIENT_ID)
        .append_pair("redirect_uri", &redirect_uri(tenant, &address.name))
        .append_pair("scope", "openid")
        .append_pair("state", &state)
        .append_pair("code_challenge", &base64url(&sha256(verifier.as_bytes())))
        .append_pair("code_challenge_method", "S256")
        .finish();
    (
        StatusCode::FOUND,
        [
            (
                header::LOCATION,
                format!("{}/oauth/authorize?{query}", tenant.origin),
            ),
            (
                header::SET_COOKIE,
                set_cookie(VISIT_COOKIE, &browser, VISIT_SECONDS),
            ),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
    )
        .into_response()
}

#[derive(Default, Deserialize)]
struct Answer {
    #[serde(default)]
    state: String,
    #[serde(default)]
    iss: String,
    #[serde(default)]
    code: Option<String>,
}

/// The sign-in's answer.
async fn returned(tenant: &Tenant, address: &PublicAddress, request: &Parts) -> Response {
    let query = request.uri.query().unwrap_or_default();
    let answer: Answer = serde_urlencoded::from_str(query).unwrap_or_default();
    let visit = match tenant.store.take::<Visit>(&answer.state).await {
        Ok(visit) => visit,
        Err(error) => {
            tracing::warn!("public: visitor: {error}");
            return unavailable();
        }
    };
    let browser = cookie(&request.headers, VISIT_COOKIE).unwrap_or_default();
    let visit = visit.filter(|visit| {
        visit.device == address.device_id
            && visit.browser == base64url(&sha256(browser.as_bytes()))
            && answer.iss == tenant.origin
    });
    let Some(visit) = visit else {
        return ended();
    };
    let Some(code) = answer.code else {
        return message(
            StatusCode::FORBIDDEN,
            "You are not signed in",
            "Open the address again to sign in.",
        );
    };
    let grant = signin::grant_of_code(
        tenant,
        code,
        CLIENT_ID,
        redirect_uri(tenant, &address.name),
        visit.verifier,
    );
    let (account, signed_in_at) = match grant.await {
        Ok(Some(grant)) => (grant.account, grant.created_at),
        Ok(None) => return ended(),
        Err(_) => return unavailable(),
    };
    match may_enter(tenant, address, &account, signed_in_at).await {
        Ok(true) => {}
        Ok(false) => return not_shared(),
        Err(_) => return unavailable(),
    }
    let id = random_id();
    let seconds = i64::from(tenant.settings.session_days) * DAY_SECONDS;
    let session = Session {
        account,
        signed_in_at,
        device: address.device_id,
        generation: address.generation,
    };
    if let Err(error) = tenant.store.save(&id, &session, Some(seconds)).await {
        tracing::warn!("public: visitor: {error}");
        return unavailable();
    }
    // Whole, so that a path like `//elsewhere` stays here.
    let back = format!(
        "https://{}{}",
        tenant.public_host(&address.name),
        visit.path
    );
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, back),
            (header::SET_COOKIE, set_cookie(COOKIE, &id, seconds)),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_never_sees_the_relays_cookies() {
        let mut headers = HeaderMap::new();
        for value in [
            "a=1; __Host-agentuplink=secret; b=2",
            "__Host-agentuplink-visit=secret",
            "__Host-agentuplink-other=kept",
        ] {
            headers.append(header::COOKIE, HeaderValue::from_static(value));
        }
        headers.append(
            header::COOKIE,
            HeaderValue::from_bytes(b"n=\xff; __Host-agentuplink=secret").unwrap(),
        );
        assert_eq!(
            cookie(&headers, COOKIE),
            Some("secret"),
            "found among others"
        );
        hide_cookies(&mut headers);
        let left: Vec<&[u8]> = headers
            .get_all(header::COOKIE)
            .iter()
            .map(HeaderValue::as_bytes)
            .collect();
        assert_eq!(
            left,
            [
                &b"a=1; b=2"[..],
                b"__Host-agentuplink-other=kept",
                b"n=\xff"
            ]
        );
    }
}
