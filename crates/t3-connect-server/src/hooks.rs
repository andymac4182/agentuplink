//! Webhooks for environments: `/v1/hooks/<endpoint>/<hook>/<token>`.
//!
//! The token in the path is the environment's to check.  This server only
//! carries the request, bounds it, and keeps it for a day when the
//! environment is offline and asked for that.

use std::{collections::HashSet, net::IpAddr, sync::Arc, time::Duration};

use axum::{
    body::Body,
    response::{IntoResponse, Json, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use chrono::Utc;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use serde_json::json;
use t3_connect_core::{
    base64url,
    claims::{HookDelivery, environment_principal},
    error::ApiError,
    jwt::HOOK_DELIVERY_TYP,
    sha256,
    time::iso,
};
use t3_connect_store::{Environment, EnvironmentOwner, HeldHook, HoldOutcome, TunnelOwner};
use tokio::{task::JoinSet, time::Instant};
use uuid::Uuid;

use crate::{api::App, edge::strip_hop_by_hop, tunnels::TunnelError};

const MAX_BODY: usize = 1024 * 1024;
const MAX_ANSWER: usize = 64 * 1024;
const PER_HOOK_PER_MINUTE: u32 = 60;
const PER_ENDPOINT_PER_MINUTE: u32 = 600;
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(8);
const BODY_TIMEOUT: Duration = Duration::from_secs(8);
/// How often held requests are tried without being asked for.
const DRAIN_INTERVAL: Duration = Duration::from_secs(60);
/// Environments drained at once, and how long one may take of a round.
const DRAINS: usize = 8;
const DRAIN_BUDGET: Duration = Duration::from_secs(60);
/// Outlives the longest hold, so a clock that runs fast still accepts it.
const PROOF_SECONDS: i64 = 25 * 60 * 60;
const DELIVERY_PROOF: HeaderName = HeaderName::from_static("x-t3-relay-delivery");

/// What the sender's path says.
struct HookPath<'a> {
    endpoint_key: &'a str,
    /// `<hook>/<token>` and any query, byte for byte as sent.
    path_and_query: &'a str,
    hook_id: String,
    token: String,
}

fn parse(uri: &str) -> Option<HookPath<'_>> {
    let rest = uri.strip_prefix("/v1/hooks/")?;
    let (endpoint_key, path_and_query) = rest.split_once('/')?;
    let path = path_and_query.split('?').next()?;
    let (hook, token) = path.split_once('/')?;
    let endpoint_is_valid = endpoint_key.len() == 16
        && endpoint_key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !endpoint_is_valid || hook.is_empty() || token.is_empty() || token.contains('/') {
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

/// Headers an environment may see from a stranger.
fn forwarded(mut headers: HeaderMap) -> Vec<(String, String)> {
    strip_hop_by_hop(&mut headers);
    headers
        .iter()
        .filter(|(name, _)| {
            let name = name.as_str();
            let dropped = matches!(
                name,
                "host"
                    | "content-length"
                    | "cookie"
                    | "x-real-ip"
                    | "traceparent"
                    | "tracestate"
                    | "b3"
                    | "forwarded"
            ) || [
                "proxy-",
                "cf-",
                "x-agent-uplink-",
                "x-forwarded-",
                "x-b3-",
                "x-t3-relay-",
            ]
            .iter()
            .any(|prefix| name.starts_with(prefix));
            !dropped
        })
        .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_owned())))
        .collect()
}

pub(crate) async fn receive(app: &App, client: IpAddr, request: Request<Body>) -> Response {
    let (parts, body) = request.into_parts();
    if !matches!(
        parts.method,
        Method::GET | Method::POST | Method::PUT | Method::PATCH
    ) {
        let mut refused = error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        refused.headers_mut().insert(
            header::ALLOW,
            HeaderValue::from_static("GET, POST, PUT, PATCH"),
        );
        return refused;
    }
    let uri = parts.uri.to_string();
    let Some(hook) = parse(&uri) else {
        return error(StatusCode::NOT_FOUND, "hook_not_found");
    };
    match accept(app, client, &hook, parts.method, parts.headers, body).await {
        Ok(response) => response,
        Err(failure) => {
            tracing::warn!("t3-connect: webhook: {failure:?}");
            error(StatusCode::SERVICE_UNAVAILABLE, "relay_unavailable")
        }
    }
}

async fn accept(
    app: &App,
    client: IpAddr,
    hook: &HookPath<'_>,
    method: Method,
    headers: HeaderMap,
    body: Body,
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
    let within = app
        .store
        .within_rate(
            "hook-endpoint",
            hook.endpoint_key,
            PER_ENDPOINT_PER_MINUTE,
            60,
        )
        .await?
        && app
            .store
            .within_rate("hook", &sender, PER_HOOK_PER_MINUTE, 60)
            .await?;
    if !within {
        let mut refused = error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
        refused
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return Ok(refused);
    }
    let Some((owner, environment)) = app.environment_at(hook.endpoint_key).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "hook_not_found"));
    };
    let Some(tunnel) = &environment.tunnel else {
        return Ok(error(StatusCode::NOT_FOUND, "hook_not_found"));
    };
    let held = app
        .service
        .shares
        .stream(client, app.tenant, &owner.user_id, tunnel.id);
    let Some(_held) = held else {
        return Ok(error(StatusCode::SERVICE_UNAVAILABLE, "relay_busy"));
    };
    let body = if method == Method::GET {
        Bytes::new()
    } else {
        let body = Limited::new(body, MAX_BODY).collect();
        match tokio::time::timeout(BODY_TIMEOUT, body).await {
            Ok(Ok(body)) => body.to_bytes(),
            Ok(Err(failure)) if failure.is::<http_body_util::LengthLimitError>() => {
                return Ok(error(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"));
            }
            Ok(Err(_)) => return Ok(error(StatusCode::BAD_REQUEST, "invalid_body")),
            Err(_) => return Ok(error(StatusCode::REQUEST_TIMEOUT, "body_timeout")),
        }
    };
    let held = HeldHook {
        delivery_id: Uuid::new_v4().to_string(),
        received_at: Utc::now(),
        method: method.to_string(),
        path_and_query: hook.path_and_query.to_owned(),
        hook_id: hook.hook_id.clone(),
        headers: forwarded(headers),
        body: URL_SAFE_NO_PAD.encode(&body),
    };
    let (status, reason) = match deliver(app, &owner, &environment, &held).await {
        Ok(response) => return Ok(response),
        Err(TunnelError::Timeout) => (StatusCode::GATEWAY_TIMEOUT, "environment_timeout"),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "environment_unavailable"),
    };
    if !environment.hold_webhooks {
        return Ok(error(status, reason));
    }
    Ok(match app.store.hold_hook(hook.endpoint_key, &held).await? {
        HoldOutcome::Held => {
            (StatusCode::ACCEPTED, Json(json!({ "queued": true }))).into_response()
        }
        HoldOutcome::Full => error(StatusCode::SERVICE_UNAVAILABLE, "inbox_full"),
    })
}

/// Send one request to its environment.  An error means the environment did
/// not get it, or may not have.
async fn deliver(
    app: &App,
    owner: &TunnelOwner,
    environment: &Environment,
    hook: &HeldHook,
) -> Result<Response, TunnelError> {
    let tunnel = environment
        .tunnel
        .as_ref()
        .filter(|tunnel| !tunnel.released)
        .ok_or(TunnelError::Down)?;
    let now = Utc::now().timestamp();
    let received_at = iso(hook.received_at);
    // Signed for each attempt, so a held request never carries an old proof.
    let proof = app
        .keys
        .mint
        .sign(
            HOOK_DELIVERY_TYP,
            &HookDelivery {
                iss: app.origin.clone(),
                aud: environment_principal(&owner.environment_id),
                sub: owner.environment_id.clone(),
                jti: Uuid::new_v4().to_string(),
                iat: now,
                exp: now + PROOF_SECONDS,
                environment_id: owner.environment_id.clone(),
                delivery_id: hook.delivery_id.clone(),
                received_at: received_at.clone(),
                hook_id: hook.hook_id.clone(),
            },
        )
        .map_err(|_| TunnelError::Down)?;
    let mut request = Request::builder()
        .method(hook.method.as_str())
        .uri(format!("/api/hooks/{}", hook.path_and_query))
        .header(header::HOST, app.public_host(&tunnel.endpoint_key));
    for (name, value) in &hook.headers {
        request = request.header(name, value);
    }
    let body = URL_SAFE_NO_PAD
        .decode(&hook.body)
        .map_err(|_| TunnelError::Down)?;
    let request = request
        .header(DELIVERY_PROOF, proof)
        .header("x-t3-relay-delivery-id", &hook.delivery_id)
        .header("x-t3-relay-received-at", received_at)
        .header("x-forwarded-proto", "https")
        .header(crate::edge::REQUEST_ID, &hook.delivery_id)
        .body(Body::from(body))
        .map_err(|_| TunnelError::Down)?;
    let exchange = async {
        let response = app.edge.send(tunnel.id, request).await?;
        let status = response.status();
        if matches!(status.as_u16(), 502..=504) {
            return Err(TunnelError::OriginUnreachable);
        }
        let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
        let body = Limited::new(response.into_body(), MAX_ANSWER)
            .collect()
            .await
            .map_err(|_| TunnelError::OriginUnreachable)?
            .to_bytes();
        // The answer is served from this server's own origin, so nothing in
        // it may render or run there.
        let mut answer = Response::new(Body::from(body));
        *answer.status_mut() = status;
        let headers = answer.headers_mut();
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox; default-src 'none'"),
        );
        if let Some(content_type) = content_type {
            headers.insert(header::CONTENT_TYPE, content_type);
        }
        Ok(answer)
    };
    tokio::time::timeout(DELIVERY_TIMEOUT, exchange)
        .await
        .unwrap_or(Err(TunnelError::Timeout))
}

/// An environment says it is back.  `true` when requests wait for it; they
/// are on their way then.
pub(crate) async fn wake(app: &Arc<App>, owner: &EnvironmentOwner) -> Result<bool, ApiError> {
    let Some(endpoint_key) = app
        .store
        .environment(&owner.user_id, &owner.environment_id)
        .await?
        .and_then(|environment| environment.tunnel)
        .map(|tunnel| tunnel.endpoint_key)
    else {
        return Ok(false);
    };
    let pending = app
        .store
        .held_hook(&endpoint_key, 0, Utc::now())
        .await?
        .is_some();
    if pending {
        let app = Arc::clone(app);
        tokio::spawn(async move { drain(&app, &endpoint_key).await });
    }
    Ok(pending)
}

/// Deliver what is held for every environment that answers, again and again.
pub(crate) async fn keep_draining(app: Arc<App>) {
    loop {
        tokio::time::sleep(DRAIN_INTERVAL).await;
        let endpoints = match app.store.holding().await {
            Ok(endpoints) => endpoints,
            Err(error) => {
                tracing::warn!("t3-connect: held webhooks: {error}");
                continue;
            }
        };
        let mut drains = JoinSet::new();
        for endpoint_key in endpoints {
            if drains.len() >= DRAINS {
                drains.join_next().await;
            }
            let app = app.clone();
            drains.spawn(async move { drain(&app, &endpoint_key).await });
        }
        while drains.join_next().await.is_some() {}
    }
}

/// Deliver in order until the queue is empty or the environment is gone.
/// Two drains may overlap; the environment recognises a delivery id it saw.
async fn drain(app: &App, endpoint_key: &str) {
    let started = Instant::now();
    // T3 Code is there but has no room for these webhooks now.  They keep
    // their place, and the ones behind them are for other webhooks.
    let mut later = HashSet::new();
    let mut index = 0;
    while started.elapsed() < DRAIN_BUDGET {
        let next = async {
            let queued = app.store.held_hook(endpoint_key, index, Utc::now()).await?;
            let target = app.environment_at(endpoint_key).await?;
            Ok::<_, t3_connect_store::StoreError>(queued.zip(target))
        };
        let (queued, (owner, environment)) = match next.await {
            Ok(Some(next)) => next,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!("t3-connect: held webhooks: {error}");
                return;
            }
        };
        if later.contains(&queued.hook.hook_id) {
            index += 1;
            continue;
        }
        let Ok(answer) = deliver(app, &owner, &environment, &queued.hook).await else {
            return;
        };
        if matches!(answer.status().as_u16(), 429 | 500) {
            later.insert(queued.hook.hook_id);
            index += 1;
            continue;
        }
        if let Err(error) = app.store.hook_done(endpoint_key, &queued).await {
            tracing::warn!("t3-connect: held webhooks: {error}");
            return;
        }
    }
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
        for (name, value) in [
            ("x-t3-relay-delivery", "forged"),
            ("cookie", "a=b"),
            ("x-agent-uplink-request", "x"),
            ("x-hub-signature-256", "sha256=1"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        assert_eq!(
            forwarded(headers),
            [("x-hub-signature-256".to_owned(), "sha256=1".to_owned())]
        );
    }
}
