//! Webhooks for environments: `/v1/hooks/<endpoint>/<hook>/<token>`.
//!
//! The token in the path is the environment's to check.  The relay's own
//! queue (`tunnel_public::held`) carries, bounds and keeps the request; what
//! is T3's is the path and the proof on each delivery.

use std::net::IpAddr;

use axum::{
    body::Body,
    response::{IntoResponse, Json, Response},
};
use chrono::Utc;
use http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, header};
use serde_json::json;
use tunnel_catalog::PublicAddress;
use tunnel_public::{
    Tenant,
    held::{self, Incoming},
    identity::AccessError,
    store::HeldRequest,
};
use uuid::Uuid;

use crate::{
    app::{App, mint_key},
    contract::{
        base64url,
        claims::{HookDelivery, environment_principal},
        error::ApiError,
        jwt::HOOK_DELIVERY_TYP,
        sha256,
        time::iso,
    },
    records::{EnvironmentOwner, Records},
};

/// Outlives the longest hold, so a clock that runs fast still accepts it.
const PROOF_SECONDS: i64 = 25 * 60 * 60;
/// Only this server says anything under these names.
const OWN_HEADERS: &str = "x-t3-relay-";
const DELIVERY_PROOF: HeaderName = HeaderName::from_static("x-t3-relay-delivery");
const DELIVERY_ID: HeaderName = HeaderName::from_static("x-t3-relay-delivery-id");
const RECEIVED_AT: HeaderName = HeaderName::from_static("x-t3-relay-received-at");

/// What the sender's path says.
struct HookPath<'a> {
    endpoint_key: &'a str,
    /// `<hook>/<token>` and any query, byte for byte as sent.
    path_and_query: &'a str,
    hook_id: String,
    token: String,
}

/// Whether a name has the form of those that environments get.
pub(crate) fn is_endpoint_key(name: &str) -> bool {
    name.len() == 16
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse(uri: &str) -> Option<HookPath<'_>> {
    let rest = uri.strip_prefix("/v1/hooks/")?;
    let (endpoint_key, path_and_query) = rest.split_once('/')?;
    let path = path_and_query.split('?').next()?;
    let (hook, token) = path.split_once('/')?;
    if !is_endpoint_key(endpoint_key) || hook.is_empty() || token.is_empty() || token.contains('/')
    {
        return None;
    }
    Some(HookPath {
        endpoint_key,
        path_and_query,
        hook_id: percent_decode(hook)?,
        token: percent_decode(token)?,
    })
}

fn percent_decode(segment: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(segment.len());
    let mut rest = segment.bytes();
    while let Some(byte) = rest.next() {
        if byte == b'%' {
            let digit = |byte: Option<u8>| char::from(byte?).to_digit(16);
            let value = digit(rest.next())? * 16 + digit(rest.next())?;
            bytes.push(u8::try_from(value).ok()?);
        } else {
            bytes.push(byte);
        }
    }
    String::from_utf8(bytes).ok()
}

fn error(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({ "error": error }))).into_response()
}

pub(crate) async fn receive(app: &App, client: IpAddr, mut request: Request<Body>) -> Response {
    if !held::is_method(request.method()) {
        let mut refused = error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        refused.headers_mut().insert(
            header::ALLOW,
            HeaderValue::from_static("GET, POST, PUT, PATCH"),
        );
        return refused;
    }
    let uri = request.uri().to_string();
    let Some(hook) = parse(&uri) else {
        return error(StatusCode::NOT_FOUND, "hook_not_found");
    };
    drop_own_headers(request.headers_mut());
    match accept(app, client, hook, request).await {
        Ok(response) => response,
        Err(failure) => {
            tracing::warn!("t3-connect: webhook: {failure:?}");
            error(StatusCode::SERVICE_UNAVAILABLE, "relay_unavailable")
        }
    }
}

fn drop_own_headers(headers: &mut HeaderMap) {
    let forged: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with(OWN_HEADERS))
        .cloned()
        .collect();
    for name in forged {
        headers.remove(name);
    }
}

async fn accept(
    app: &App,
    client: IpAddr,
    hook: HookPath<'_>,
    request: Request<Body>,
) -> Result<Response, ApiError> {
    let sender = base64url(&sha256(
        format!(
            "{}:{}{}:{}{}",
            hook.endpoint_key,
            hook.hook_id.len(),
            hook.hook_id,
            hook.token.len(),
            hook.token
        )
        .as_bytes(),
    ));
    if let Some(refused) = held::over_limit(app, hook.endpoint_key, &sender).await? {
        return Ok(refused);
    }
    let Some((owner, environment)) = app.environment_at(hook.endpoint_key).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "hook_not_found"));
    };
    // None while the host is shut down.  The link stays, and so may what is
    // sent to it.
    let address = app
        .address(hook.endpoint_key)
        .await?
        .filter(|address| address.account == owner.user_id);
    let incoming = Incoming {
        name: hook.endpoint_key,
        account: &owner.user_id,
        // Its device is another one after each shutdown.
        owner: owner.user_id.clone(),
        path_and_query: format!("/api/hooks/{}", hook.path_and_query),
        group: hook.hook_id,
        hold: environment.hold_webhooks,
    };
    Ok(held::receive(app, client, address.as_ref(), incoming, request).await)
}

/// What proves to an environment that a delivery is this server's.
pub(crate) async fn seal(
    tenant: &Tenant,
    address: &PublicAddress,
    request: &HeldRequest,
) -> Result<Option<HeaderMap>, AccessError> {
    let records = Records(tenant.store.clone());
    let environment = records.environment_at(&address.name).await?;
    let Some((owner, _)) = environment.filter(|(owner, _)| owner.user_id == address.account) else {
        // Not an environment's address.
        return Ok(None);
    };
    let now = Utc::now().timestamp();
    let received_at = iso(request.received_at);
    let proof = mint_key(tenant)
        .map_err(|_| AccessError::Internal)?
        .sign(
            HOOK_DELIVERY_TYP,
            &HookDelivery {
                iss: tenant.origin.clone(),
                aud: environment_principal(&owner.environment_id),
                sub: owner.environment_id.clone(),
                jti: Uuid::new_v4().to_string(),
                iat: now,
                exp: now + PROOF_SECONDS,
                environment_id: owner.environment_id,
                delivery_id: request.delivery_id.clone(),
                received_at: received_at.clone(),
                hook_id: request.group.clone(),
            },
        )
        .map_err(|_| AccessError::Internal)?;
    let mut headers = HeaderMap::new();
    for (name, value) in [
        (DELIVERY_PROOF, proof),
        (DELIVERY_ID, request.delivery_id.clone()),
        (RECEIVED_AT, received_at),
    ] {
        let value = HeaderValue::try_from(value).map_err(|_| AccessError::Internal)?;
        headers.insert(name, value);
    }
    Ok(Some(headers))
}

/// An environment says it is back.  `true` when requests wait for it; they
/// are on their way then.
pub(crate) async fn wake(app: &App, owner: &EnvironmentOwner) -> Result<bool, ApiError> {
    let endpoint_key = app.endpoint_key(&owner.user_id, &owner.environment_id);
    Ok(held::wake(app, &endpoint_key).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hook_path_has_exactly_three_parts() {
        let hook = parse("/v1/hooks/0123456789abcdef/a%20b/t%2Fk?x=1").unwrap();
        assert_eq!(hook.endpoint_key, "0123456789abcdef");
        assert_eq!(hook.path_and_query, "a%20b/t%2Fk?x=1");
        assert_eq!((hook.hook_id.as_str(), hook.token.as_str()), ("a b", "t/k"));
        for bad in [
            "/v1/hooks/0123456789abcdef/a",
            "/v1/hooks/0123456789abcdef/a/",
            "/v1/hooks/0123456789abcdef/a/b/c",
            "/v1/hooks/0123456789ABCDEF/a/b",
            "/v1/hooks/short/a/b",
            "/v1/hooks/0123456789abcdef/a/%zz",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_sender_cannot_forge_what_the_relay_says() {
        let mut headers = HeaderMap::new();
        for name in ["x-t3-relay-delivery", "x-t3-relay-other", "x-hub-signature"] {
            headers.insert(name, HeaderValue::from_static("x"));
        }
        drop_own_headers(&mut headers);
        assert_eq!(headers.keys().collect::<Vec<_>>(), ["x-hub-signature"]);
    }
}
