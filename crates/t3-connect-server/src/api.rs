//! The relay API's routes: who may call each, and what it answers.

use std::{net::IpAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Extension, FromRequestParts, Path, State},
    middleware::{Next, from_fn, from_fn_with_state},
    response::{IntoResponse, Json, Response},
    routing::{any, delete, get, post},
};
use chrono::Utc;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header, request::Parts};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use t3_connect_core::{
    claims::{ALL_SCOPES, SCOPE_CONNECT, SCOPE_MOBILE, SCOPE_STATUS, TunnelAction},
    dpop::{self, ProofRequest},
    error::{ApiError, AuthReason},
    time::iso,
    wire::{
        ACCESS_TOKEN_TYPE, ApproveHostRequest, ConnectRequest, DeviceNotifications, DeviceRecord,
        DeviceRegistration, Enabled, EnvironmentRecord, JWT_TOKEN_TYPE, LinkCapabilities,
        LinkChallengeResponse, LinkPreferences, LinkRequest, LiveActivityPreference,
        LiveActivityRegistration, ManagedEndpoint, MintKeyReadiness, Platform, ProofBody,
        PublishRequest, TOKEN_EXCHANGE_GRANT, TokenRequest, TokenResponse, TunnelRecoveryRequest,
        TunnelRegistrationRequest,
    },
};
use t3_connect_store::{Environment, EnvironmentOwner, Store, StoreError, Tunnel, TunnelOwner};
use tokio::sync::Notify;
use tunnel_connector::{DeviceRequest, ENROLL_PATH, EnrollRequest, enrollment_bearer};
use uuid::Uuid;

use crate::{
    activity,
    clerk::OPAQUE_PREFIX,
    config::TUNNEL_PREFIX,
    edge::Edge,
    environment, hooks, host_requests,
    identity::Identity,
    keys::Keys,
    link::{self, TunnelClaim, authenticate_environment},
    openapi, pages,
    passkeys::Passkeys,
    provider::Provider,
    service::Shared,
    signin::{self, within_rate},
    tenant::TenantSettings,
    tokens,
    tunnels::{EnrollError, Tunnels},
};

const DEADLINE: Duration = Duration::from_secs(9);
const MAX_BODY: usize = 256 * 1024;
/// Anyone may send one, and it is kept for weeks.
const MAX_HOST_REQUEST: usize = 16 * 1024;

/// Everything a request to one tenant needs.  A request finds its tenant by
/// the address it was sent to, and from there on nothing else.
pub(crate) struct App {
    pub(crate) service: Arc<Shared>,
    pub(crate) settings: TenantSettings,
    pub(crate) tenant: Uuid,
    /// The tenant's address: the relay URL, and the issuer of its tokens.
    pub(crate) origin: String,
    pub(crate) keys: Arc<Keys>,
    /// Holds this tenant's records and cannot name another's.
    pub(crate) store: Store,
    pub(crate) identity: Identity,
    pub(crate) provider: Option<Provider>,
    pub(crate) passkeys: Option<Passkeys>,
    pub(crate) tunnels: Arc<Tunnels>,
    pub(crate) edge: Edge,
    /// Woken when a tunnel waits to be revoked.
    pub(crate) teardown: Notify,
}

/// 8 hex characters that name a tenant in its tunnels' host names.
pub(crate) fn tag_of(tenant: Uuid) -> String {
    tenant.simple().to_string()[..8].to_owned()
}

/// The tenant tag and the endpoint key in a tunnel's label.
pub(crate) fn tunnel_label(label: &str) -> Option<(&str, &str)> {
    let (tag, key) = label.strip_prefix(TUNNEL_PREFIX)?.split_once('-')?;
    (tag.len() == 8 && key.len() == 16).then_some((tag, key))
}

impl App {
    /// A tunnel's DNS label.  T3 Code reads the endpoint key back from what
    /// follows the last hyphen, for webhook addresses.
    pub(crate) fn label(&self, endpoint_key: &str) -> String {
        format!("{TUNNEL_PREFIX}{}-{endpoint_key}", tag_of(self.tenant))
    }

    /// The host, and the port if clients need one, of a tunnel.
    pub(crate) fn public_host(&self, endpoint_key: &str) -> String {
        let origin = self.service.config.origin(&self.label(endpoint_key));
        origin.trim_start_matches("https://").to_owned()
    }

    /// Whether a tunnel is of the tenant's present keys.  Its host must be
    /// linked again when it is not.
    pub(crate) fn is_current(&self, user_id: &str, environment_id: &str, tunnel: &Tunnel) -> bool {
        tunnel.endpoint_key == self.keys.endpoint_key(user_id, environment_id)
    }

    /// The environment behind a tunnel's host name.  A user taken off the
    /// operator's list has none.
    pub(crate) async fn environment_at(
        &self,
        endpoint_key: &str,
    ) -> Result<Option<(TunnelOwner, Environment)>, StoreError> {
        let found = self.store.environment_at(endpoint_key).await?;
        match found {
            Some((owner, _))
                if self
                    .keys
                    .endpoint_key(&owner.user_id, &owner.environment_id)
                    != endpoint_key
                    || !self.identity.is_allowed(&owner.user_id).await? =>
            {
                Ok(None)
            }
            found => Ok(found),
        }
    }

    pub(crate) fn endpoint(&self, endpoint_key: &str) -> Result<ManagedEndpoint, ApiError> {
        ManagedEndpoint::for_hostname(&self.public_host(endpoint_key)).ok_or(ApiError::Internal)
    }
}

/// Who a connection comes from, as far as this server can tell.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClientAddress(pub(crate) IpAddr);

/// The id errors name, from the caller's trace when it has one.
#[derive(Clone, Debug)]
pub(crate) struct TraceId(pub(crate) String);

impl TraceId {
    pub(crate) fn of(headers: &HeaderMap) -> Self {
        let from_caller = headers
            .get("traceparent")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split('-').nth(1))
            .filter(|id| {
                id.len() == 32
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && id.bytes().any(|b| b != b'0')
            });
        Self(from_caller.map_or_else(|| Uuid::new_v4().simple().to_string(), str::to_owned))
    }
}

type AppState = State<Arc<App>>;

/// An [`ApiError`] as a response.  The trace id is added on the way out.
#[derive(Debug)]
pub(crate) struct Failure(ApiError);

impl From<ApiError> for Failure {
    fn from(error: ApiError) -> Self {
        Self(error)
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response = status.into_response();
        if let ApiError::PublishRateLimited {
            retry_after_seconds,
        } = self.0
        {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, retry_after_seconds.into());
        }
        response.extensions_mut().insert(self.0);
        response
    }
}

type ApiResult<T> = Result<Json<T>, Failure>;

/// A JSON body, whatever its `content-type` says.
struct Payload<T>(T);

impl<T: DeserializeOwned> axum::extract::FromRequest<Arc<App>> for Payload<T> {
    type Rejection = Response;

    async fn from_request(request: Request<Body>, app: &Arc<App>) -> Result<Self, Response> {
        let body = Bytes::from_request(request, app)
            .await
            .map_err(IntoResponse::into_response)?;
        serde_json::from_slice(&body)
            .map(Self)
            .map_err(|_| invalid_request())
    }
}

fn invalid_request() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": "invalid_request" })),
    )
        .into_response()
}

fn authorization<'a>(headers: &'a HeaderMap, scheme: &str) -> Option<&'a str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (given, token) = value.split_once(' ')?;
    given
        .eq_ignore_ascii_case(scheme)
        .then_some(token.trim())
        .filter(|token| !token.is_empty())
}

fn bearer(headers: &HeaderMap) -> Result<&str, ApiError> {
    if !headers.contains_key(header::AUTHORIZATION) {
        return Err(ApiError::Auth(AuthReason::MissingBearer));
    }
    authorization(headers, "bearer").ok_or(ApiError::Auth(AuthReason::InvalidBearer))
}

/// How often one network may show a token that only Clerk's API can check.
const OPAQUE_TOKENS_PER_WINDOW: u32 = 100;

/// A signed-in user.
struct User(String);

impl FromRequestParts<Arc<App>> for User {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Failure> {
        let token = bearer(&parts.headers)?;
        // Every one of these is a question to Clerk's API, junk included.
        if token.starts_with(OPAQUE_PREFIX)
            && let Some(client) = parts.extensions.get::<ClientAddress>()
            && !within_rate(app, "opaque-token", *client, OPAQUE_TOKENS_PER_WINDOW)
                .await
                .map_err(ApiError::from)?
        {
            return Err(ApiError::Upstream.into());
        }
        Ok(Self(app.identity.authenticate(token).await?))
    }
}

/// A client that proved it holds the key its access token is bound to.
struct Client {
    user_id: String,
    thumbprint: String,
    scopes: Vec<String>,
}

impl Client {
    fn require(&self, scope: &str) -> Result<(), ApiError> {
        if self.scopes.iter().any(|granted| granted == scope) {
            Ok(())
        } else {
            Err(ApiError::Dpop(dpop::FailureReason::InvalidProof))
        }
    }
}

impl FromRequestParts<Arc<App>> for Client {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Failure> {
        if !parts.headers.contains_key(header::AUTHORIZATION) {
            return Err(ApiError::Auth(AuthReason::MissingBearer).into());
        }
        let token = authorization(&parts.headers, "dpop")
            .ok_or(ApiError::Auth(AuthReason::InvalidBearer))?;
        let now = Utc::now();
        let claims = tokens::verify_access_token(&app.keys.mint, &app.origin, token, now)
            .ok_or(ApiError::Auth(AuthReason::InvalidBearer))?;
        let verified = check_proof(
            app,
            &parts.method,
            &parts.uri,
            &parts.headers,
            Some((&claims.cnf.jkt, token)),
        )
        .await?;
        // The token was allowed when it was issued; the operator may have
        // put the user out since.
        let allowed = app.identity.is_allowed_since(&claims.sub, claims.iat).await;
        if !allowed.map_err(ApiError::from)? {
            return Err(ApiError::Auth(AuthReason::NotAuthorized).into());
        }
        Ok(Self {
            user_id: claims.sub,
            thumbprint: verified.thumbprint,
            scopes: claims.scope.split(' ').map(str::to_owned).collect(),
        })
    }
}

/// Verify a DPoP proof for this request and spend it.
async fn check_proof(
    app: &App,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    bound: Option<(&str, &str)>,
) -> Result<dpop::VerifiedProof, ApiError> {
    let now = Utc::now().timestamp();
    let mut proofs = headers.get_all("dpop").iter();
    let proof = match (proofs.next(), proofs.next()) {
        (Some(proof), None) => proof.to_str().ok(),
        _ => None,
    };
    let verified = dpop::verify(&ProofRequest {
        proof,
        method: method.as_str(),
        // The configured origin, not the `Host` a client could choose.
        url: &format!("{}{}", app.origin, uri.path()),
        now_seconds: now,
        thumbprint: bound.map(|(thumbprint, _)| thumbprint),
        access_token: bound.map(|(_, token)| token),
    })
    .map_err(ApiError::Dpop)?;
    let fresh = app
        .store
        .consume(
            &format!("dpop:{}", verified.thumbprint),
            &verified.jti,
            verified.replay_expires_at(),
            now,
        )
        .await?;
    if fresh {
        Ok(verified)
    } else {
        Err(ApiError::Dpop(dpop::FailureReason::Replay))
    }
}

/// An environment that presented the credential of the link in the path.
struct LinkedEnvironment(EnvironmentOwner);

impl FromRequestParts<Arc<App>> for LinkedEnvironment {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Failure> {
        let Path(params) =
            Path::<std::collections::HashMap<String, String>>::from_request_parts(parts, app)
                .await
                .map_err(|_| ApiError::Auth(AuthReason::NotAuthorized))?;
        let environment_id = params
            .get("environment_id")
            .ok_or(ApiError::Auth(AuthReason::NotAuthorized))?;
        let token = bearer(&parts.headers)?;
        Ok(Self(
            authenticate_environment(app, token, environment_id).await?,
        ))
    }
}

pub(crate) fn router(app: Arc<App>) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/v1/cloud-mint-keys", get(no_manifests))
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource),
        )
        .route("/v1/client/dpop-token", post(exchange_token))
        .route("/v1/environments", get(list_environments))
        .route(
            "/v1/client/environment-link-challenges",
            post(create_challenge),
        )
        .route("/v1/client/environment-links", post(link_environment))
        .route(
            "/v1/client/environment-links/{environment_id}",
            delete(unlink_environment),
        )
        .route(
            "/v1/client/environment-links/{environment_id}/tunnel",
            delete(release_tunnel),
        )
        .route("/v1/client/devices", get(list_ios_devices))
        .route("/v2/client/devices", get(list_devices))
        .route("/v1/client/host-requests", get(list_host_requests))
        .route(
            "/v1/client/host-requests/{request_id}/approve",
            post(approve_host_request),
        )
        .route(
            "/v1/client/host-requests/{request_id}/reject",
            post(reject_host_request),
        )
        .route(
            "/v1/client/t3chat-link",
            get(t3chat_link).delete(unlink_t3chat),
        )
        .route("/v1/client/t3chat-link-requests", post(link_t3chat))
        .route("/v1/environments/{environment_id}/connect", post(connect))
        .route("/v1/environments/{environment_id}/status", post(status))
        .route("/v1/mobile/devices", post(register_device))
        .route("/v1/mobile/devices/{device_id}", delete(unregister_device))
        .route("/v1/mobile/live-activities", post(register_live_activity))
        .route("/v1/mobile/agent-activity", get(activity_snapshot))
        .route(
            "/v1/environments/{environment_id}/tunnel/recovery",
            post(register_tunnel),
        )
        .route(
            "/v1/environments/{environment_id}/tunnel",
            post(recover_tunnel),
        )
        .route(
            "/v1/environments/{environment_id}/threads/{thread_id}/agent-activity",
            post(publish_activity),
        )
        .route(
            "/v1/environments/{environment_id}/link-preferences",
            post(link_preferences),
        )
        .route(
            "/v1/environments/{environment_id}/live-activity-preference",
            post(live_activity_preference),
        )
        .route(
            "/v1/environments/{environment_id}/mint-key-readiness",
            post(mint_key_readiness),
        )
        .route(
            "/v1/environments/{environment_id}/hooks/wake",
            post(wake_hooks),
        )
        .route(
            "/v1/host-requests",
            post(create_host_request).layer(DefaultBodyLimit::max(MAX_HOST_REQUEST)),
        )
        .route(
            "/v1/host-requests/{request_id}/poll",
            post(poll_host_request),
        )
        .route(
            "/v1/host-requests/{request_id}/cancel",
            post(cancel_host_request),
        )
        .route(
            "/v1/host-requests/{request_id}/link",
            post(link_host_request),
        )
        .route(
            "/v1/mobile/observe/{project_id}/v1/{signal}",
            post(not_supported),
        )
        .route("/v1/webhooks/clerk", post(not_supported))
        .route("/openapi.json", get(openapi_document))
        .layer(DefaultBodyLimit::max(MAX_BODY));
    // The tokens' routes are fetched like the rest; the pages are visited.
    let (api, pages) = if app.provider.is_some() || app.passkeys.is_some() {
        (api.merge(signin::token_routes()), signin::page_routes())
    } else {
        (api, Router::new())
    };
    // Webhooks have their own limits and no CORS: no browser sends one.
    Router::new()
        .route("/v1/hooks/{*path}", any(receive_hook))
        .route(
            &format!("{ENROLL_PATH}/{{tunnel_id}}"),
            post(enroll_connector),
        )
        .route("/", get(front_page))
        .merge(pages)
        .merge(api.layer(from_fn(finish)))
        .fallback(elsewhere)
        .with_state(app.clone())
        .layer(from_fn_with_state(app, trace))
}

async fn trace(State(_): AppState, mut request: Request<Body>, next: Next) -> Response {
    let trace = TraceId::of(request.headers());
    request.extensions_mut().insert(trace.clone());
    let mut response = next.run(request).await;
    if let Some(error) = response.extensions_mut().remove::<ApiError>() {
        if response.status().is_server_error() {
            tracing::warn!("t3-connect: {}: {error:?}", trace.0);
        }
        let (mut parts, _) = response.into_parts();
        parts.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        parts.headers.remove(header::CONTENT_LENGTH);
        response = Response::from_parts(parts, Body::from(error.body(&trace.0).to_string()));
    }
    response
}

/// CORS, the deadline, and headers every answer has.
async fn finish(request: Request<Body>, next: Next) -> Response {
    let preflight = request.method() == Method::OPTIONS;
    let wants_dpop = request.headers().contains_key("dpop")
        || authorization(request.headers(), "dpop").is_some();
    let mut response = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        tokio::time::timeout(DEADLINE, next.run(request))
            .await
            .unwrap_or_else(|_| {
                (
                    StatusCode::GATEWAY_TIMEOUT,
                    Json(json!({ "error": "relay_request_deadline_exceeded" })),
                )
                    .into_response()
            })
    };
    let unauthorized = response.status() == StatusCode::UNAUTHORIZED;
    let headers = response.headers_mut();
    if unauthorized && wants_dpop {
        headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("DPoP"));
    }
    // Every caller authenticates by a header no browser adds by itself, so
    // any origin may ask.
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("traceparent, www-authenticate"),
    );
    if preflight {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(
                "authorization, b3, traceparent, tracestate, content-type, dpop",
            ),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("86400"),
        );
    } else {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }
    response
}

async fn front_page(State(app): AppState) -> Response {
    pages::message(
        StatusCode::OK,
        &app.settings.name,
        "This is a T3 Connect server on Agent Uplink. Enter this page's address in a T3 Code app to use it.",
    )
}

/// T3 Code links to pages of its hosted app at this address.  A tenant with
/// a web app has them there.
async fn elsewhere(State(app): AppState, method: Method, uri: Uri) -> Response {
    let page = signin::hosted_page(app.settings.web_app_url.as_deref(), &uri);
    match page.filter(|_| method == Method::GET) {
        Some(page) => (StatusCode::FOUND, [(header::LOCATION, page)]).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response(),
    }
}

async fn openapi_document(State(app): AppState) -> Json<Value> {
    Json(openapi::document(&app.origin))
}

async fn health(State(app): AppState) -> Result<Json<Value>, Failure> {
    app.store.ping().await.map_err(ApiError::from)?;
    if !app.tunnels.catalog_answers().await {
        return Err(ApiError::Store.into());
    }
    Ok(Json(json!({ "ok": true, "service": "relay" })))
}

/// One mint key, so there is no manifest to follow.
async fn no_manifests() -> Json<Value> {
    Json(json!({ "manifests": [] }))
}

async fn authorization_server(State(app): AppState) -> Json<Value> {
    let issuer = &app.origin;
    Json(json!({
        "issuer": issuer,
        "token_endpoint": format!("{issuer}/v1/client/dpop-token"),
        "grant_types_supported": [TOKEN_EXCHANGE_GRANT],
        "token_endpoint_auth_methods_supported": ["none"],
        "dpop_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ALL_SCOPES,
    }))
}

async fn protected_resource(State(app): AppState) -> Json<Value> {
    let issuer = &app.origin;
    Json(json!({
        "resource": issuer,
        "authorization_servers": [issuer],
        "scopes_supported": ALL_SCOPES,
        "dpop_bound_access_tokens_required": true,
        "dpop_signing_alg_values_supported": ["ES256"],
    }))
}

async fn exchange_token(
    State(app): AppState,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let Ok(request) = serde_urlencoded::from_bytes::<TokenRequest>(&body) else {
        return Ok(invalid_request());
    };
    let is_exchange = request.grant_type == TOKEN_EXCHANGE_GRANT
        && request.subject_token_type == JWT_TOKEN_TYPE
        && request.requested_token_type == ACCESS_TOKEN_TYPE;
    if !is_exchange {
        return Ok(invalid_request());
    }
    // Before the sign-in is looked at: whoever is put out from here on is.
    let now = Utc::now();
    // The proof is spent last: spending writes, and until here the caller
    // may be anyone.
    let user_id = app
        .identity
        .authenticate_app(&request.subject_token, &request.client_id)
        .await?;
    if t3_connect_core::jwt::normalize_issuer(&request.resource) != app.origin {
        return Err(ApiError::Auth(AuthReason::NotAuthorized).into());
    }
    let scope = tokens::grant_scope(&request.client_id, &request.scope)
        .ok_or(ApiError::Auth(AuthReason::NotAuthorized))?;
    let proof = check_proof(&app, &method, &uri, &headers, None).await?;
    let access_token = tokens::issue_access_token(
        &app.keys.mint,
        &app.origin,
        &user_id,
        &request.client_id,
        &scope,
        &proof.thumbprint,
        now,
    )?;
    Ok(Json(TokenResponse {
        access_token,
        issued_token_type: ACCESS_TOKEN_TYPE,
        token_type: "DPoP",
        expires_in: tokens::ACCESS_TOKEN_SECONDS,
        scope,
    })
    .into_response())
}

async fn list_environments(State(app): AppState, User(user_id): User) -> ApiResult<Value> {
    let account = app.store.account(&user_id).await.map_err(ApiError::from)?;
    let environments: Vec<EnvironmentRecord> = account
        .environments
        .into_iter()
        .map(|(environment_id, environment)| EnvironmentRecord {
            environment_id,
            label: environment.label,
            endpoint: environment.endpoint,
            linked_at: iso(environment.linked_at),
        })
        .collect();
    Ok(Json(json!({ "environments": environments })))
}

async fn create_challenge(
    State(app): AppState,
    User(user_id): User,
    Payload(wanted): Payload<LinkCapabilities>,
) -> ApiResult<LinkChallengeResponse> {
    let (challenge, expires_at) =
        tokens::issue_challenge(&app.keys.mint, &app.origin, &user_id, wanted, Utc::now())?;
    Ok(Json(LinkChallengeResponse {
        challenge,
        expires_at: iso(expires_at),
    }))
}

async fn link_environment(
    State(app): AppState,
    User(user_id): User,
    Payload(request): Payload<LinkRequest>,
) -> ApiResult<impl Serialize> {
    Ok(Json(
        link::link(&app, &user_id, &request.proof, request.capabilities).await?,
    ))
}

async fn unlink_environment(
    State(app): AppState,
    User(user_id): User,
    Path(environment_id): Path<String>,
) -> ApiResult<Value> {
    let unlinked = app
        .store
        .unlink(&user_id, &environment_id)
        .await
        .map_err(ApiError::from)?;
    app.teardown.notify_one();
    Ok(Json(json!({ "ok": unlinked.is_some() })))
}

async fn release_tunnel(
    State(app): AppState,
    User(user_id): User,
    Path(environment_id): Path<String>,
) -> ApiResult<Value> {
    link::release_tunnel(&app, &user_id, &environment_id).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn device_records(app: &App, user_id: &str) -> Result<Vec<DeviceRecord>, ApiError> {
    Ok(app
        .store
        .devices(user_id)
        .await?
        .into_iter()
        .map(|device| DeviceRecord {
            device_id: device.device_id,
            label: device.label,
            platform: device.platform,
            ios_major_version: device.ios_major_version,
            android_api_level: device.android_api_level,
            app_version: device.app_version,
            notifications: DeviceNotifications {
                // Nothing is pushed from here, whatever the phone prefers.
                enabled: false,
                notify_on_approval: device.preferences.notify_on_approval,
                notify_on_input: device.preferences.notify_on_input,
                notify_on_completion: device.preferences.notify_on_completion,
                notify_on_failure: device.preferences.notify_on_failure,
            },
            live_activities: Enabled {
                enabled: device.preferences.live_activities_enabled,
            },
            updated_at: iso(device.updated_at),
        })
        .collect())
}

async fn list_devices(State(app): AppState, User(user_id): User) -> ApiResult<Value> {
    let devices = device_records(&app, &user_id).await?;
    Ok(Json(json!({ "devices": devices })))
}

/// Installed clients decode this version as iOS only.
async fn list_ios_devices(State(app): AppState, User(user_id): User) -> ApiResult<Value> {
    let mut devices = device_records(&app, &user_id).await?;
    devices.retain(|device| device.platform == Platform::Ios && device.ios_major_version.is_some());
    Ok(Json(json!({ "devices": devices })))
}

async fn list_host_requests(State(app): AppState, User(user_id): User) -> ApiResult<Value> {
    let requests = host_requests::list(&app, &user_id).await?;
    Ok(Json(json!({ "requests": requests })))
}

async fn approve_host_request(
    State(app): AppState,
    User(user_id): User,
    Path(request_id): Path<String>,
    Payload(approval): Payload<ApproveHostRequest>,
) -> ApiResult<impl Serialize> {
    let thumbprint = &approval.host_key_thumbprint;
    Ok(Json(
        host_requests::approve(&app, &user_id, &request_id, thumbprint).await?,
    ))
}

async fn reject_host_request(
    State(app): AppState,
    User(user_id): User,
    Path(request_id): Path<String>,
) -> ApiResult<impl Serialize> {
    Ok(Json(
        host_requests::reject(&app, &user_id, &request_id).await?,
    ))
}

/// Clients hide T3 Chat when it is not available.  They read their account's
/// tunnel limit here too, and assume T3's own when there is none.
async fn t3chat_link(State(app): AppState, _: User) -> Json<Value> {
    Json(json!({
        "available": false,
        "link": null,
        "maxTunnelsOverride": app.settings.max_tunnels_per_user,
    }))
}

async fn unlink_t3chat(_: User) -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn link_t3chat(_: User) -> Failure {
    ApiError::Internal.into()
}

async fn connect(
    State(app): AppState,
    client: Client,
    Path(environment_id): Path<String>,
    Payload(request): Payload<ConnectRequest>,
) -> ApiResult<impl Serialize> {
    client.require(SCOPE_CONNECT)?;
    // A client may name its key; it cannot have a credential for another.
    let named = request
        .client_proof_key_thumbprint
        .or(request.client_key_thumbprint);
    if named.is_some_and(|named| named.as_str() != client.thumbprint) {
        return Err(ApiError::Dpop(dpop::FailureReason::KeyMismatch).into());
    }
    Ok(Json(
        environment::connect(
            &app,
            &client.user_id,
            &environment_id,
            request.device_id.map(String::from),
            &client.thumbprint,
        )
        .await?,
    ))
}

async fn status(
    State(app): AppState,
    client: Client,
    Path(environment_id): Path<String>,
    Extension(trace): Extension<TraceId>,
) -> ApiResult<impl Serialize> {
    client.require(SCOPE_STATUS)?;
    Ok(Json(
        environment::status(&app, &client.user_id, &environment_id, &trace.0).await?,
    ))
}

async fn register_device(
    State(app): AppState,
    client: Client,
    Payload(device): Payload<DeviceRegistration>,
) -> ApiResult<Value> {
    client.require(SCOPE_MOBILE)?;
    app.store
        .register_device(&client.user_id, &device, Utc::now())
        .await
        .map_err(ApiError::from)?;
    Ok(Json(json!({ "ok": true })))
}

async fn unregister_device(
    State(app): AppState,
    client: Client,
    Path(device_id): Path<String>,
) -> ApiResult<Value> {
    client.require(SCOPE_MOBILE)?;
    app.store
        .unregister_device(&client.user_id, &device_id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(json!({ "ok": true })))
}

/// Accepted so the app keeps working; the card is never updated from here.
async fn register_live_activity(
    State(app): AppState,
    client: Client,
    Payload(registration): Payload<LiveActivityRegistration>,
) -> ApiResult<Value> {
    client.require(SCOPE_MOBILE)?;
    let known = app
        .store
        .has_device(&client.user_id, &registration.device_id)
        .await
        .map_err(ApiError::from)?;
    if !known {
        return Err(ApiError::DeviceNotRegistered.into());
    }
    Ok(Json(json!({ "ok": true })))
}

async fn activity_snapshot(State(app): AppState, client: Client) -> ApiResult<Value> {
    client.require(SCOPE_MOBILE)?;
    let aggregate = activity::snapshot(&app, &client.user_id).await?;
    Ok(Json(json!({ "aggregate": aggregate })))
}

async fn register_tunnel(
    State(app): AppState,
    LinkedEnvironment(owner): LinkedEnvironment,
    Payload(request): Payload<TunnelRegistrationRequest>,
) -> ApiResult<Value> {
    let ready = link::register_tunnel(
        &app,
        &owner,
        &TunnelClaim {
            action: TunnelAction::Register,
            cloud_user_id: &request.cloud_user_id,
            tunnel_id: Some(&request.tunnel_id),
            origin: &request.origin,
            proof: &request.proof,
        },
    )
    .await?;
    let status = if ready { "ready" } else { "recovery_required" };
    Ok(Json(json!({ "status": status })))
}

async fn recover_tunnel(
    State(app): AppState,
    LinkedEnvironment(owner): LinkedEnvironment,
    Payload(request): Payload<TunnelRecoveryRequest>,
) -> ApiResult<impl Serialize> {
    let claim = TunnelClaim {
        action: TunnelAction::Recover,
        cloud_user_id: &request.cloud_user_id,
        tunnel_id: None,
        origin: &request.origin,
        proof: &request.proof,
    };
    Ok(Json(link::recover_tunnel(&app, &owner, &claim).await?))
}

async fn publish_activity(
    State(app): AppState,
    LinkedEnvironment(owner): LinkedEnvironment,
    Path((_, thread_id)): Path<(String, String)>,
    Payload(request): Payload<PublishRequest>,
) -> ApiResult<Value> {
    activity::publish(&app, &owner, &thread_id, request).await?;
    Ok(Json(json!({ "ok": true, "deliveries": [] })))
}

async fn link_preferences(
    State(app): AppState,
    LinkedEnvironment(owner): LinkedEnvironment,
    Payload(preferences): Payload<LinkPreferences>,
) -> ApiResult<LinkPreferences> {
    let hold = preferences.hold_webhooks_while_offline;
    app.store
        .update_environment(&owner.user_id, &owner.environment_id, |environment| {
            std::mem::replace(&mut environment.hold_webhooks, hold) != hold
        })
        .await
        .map_err(ApiError::from)?;
    Ok(Json(preferences))
}

async fn live_activity_preference(
    State(app): AppState,
    LinkedEnvironment(owner): LinkedEnvironment,
    Payload(preference): Payload<LiveActivityPreference>,
) -> ApiResult<Value> {
    if preference.cloud_user_id != owner.user_id {
        return Ok(Json(json!({ "ok": false })));
    }
    let enabled = preference.live_activities_enabled;
    let updated = app
        .store
        .update_environment(&owner.user_id, &owner.environment_id, |environment| {
            std::mem::replace(&mut environment.live_activities, enabled) != enabled
        })
        .await
        .map_err(ApiError::from)?;
    Ok(Json(json!({ "ok": updated.is_some() })))
}

async fn mint_key_readiness(
    _: LinkedEnvironment,
    Payload(readiness): Payload<MintKeyReadiness>,
) -> Response {
    if readiness.generation == 0 || !(2..=8).contains(&readiness.keys.len()) {
        return invalid_request();
    }
    no_manifests().await.into_response()
}

async fn wake_hooks(
    State(app): AppState,
    LinkedEnvironment(owner): LinkedEnvironment,
) -> ApiResult<Value> {
    let pending = hooks::wake(&app, &owner).await?;
    Ok(Json(json!({ "pending": pending })))
}

async fn create_host_request(
    State(app): AppState,
    Extension(ClientAddress(client)): Extension<ClientAddress>,
    Payload(body): Payload<ProofBody>,
) -> ApiResult<impl Serialize> {
    Ok(Json(
        host_requests::create(&app, client, &body.proof).await?,
    ))
}

async fn poll_host_request(
    State(app): AppState,
    Path(request_id): Path<String>,
    Payload(body): Payload<ProofBody>,
) -> ApiResult<impl Serialize> {
    Ok(Json(
        host_requests::poll(&app, &request_id, &body.proof).await?,
    ))
}

async fn cancel_host_request(
    State(app): AppState,
    Path(request_id): Path<String>,
    Payload(body): Payload<ProofBody>,
) -> ApiResult<impl Serialize> {
    Ok(Json(
        host_requests::cancel(&app, &request_id, &body.proof).await?,
    ))
}

async fn link_host_request(
    State(app): AppState,
    Path(request_id): Path<String>,
    Payload(body): Payload<ProofBody>,
) -> ApiResult<impl Serialize> {
    Ok(Json(
        host_requests::link(&app, &request_id, &body.proof).await?,
    ))
}

async fn receive_hook(
    State(app): AppState,
    Extension(ClientAddress(client)): Extension<ClientAddress>,
    request: Request<Body>,
) -> Response {
    hooks::receive(&app, client, request).await
}

/// App telemetry and Clerk account events, which this server has no use for.
async fn not_supported() -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({ "error": "not_supported" })),
    )
        .into_response()
}

/// A connector exchanges the secret in its token for what it needs to open
/// its session.  401, 409 and 410 tell it that only a new token helps.
async fn enroll_connector(
    State(app): AppState,
    Extension(ClientAddress(client)): Extension<ClientAddress>,
    Path(tunnel_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let expected = enrollment_bearer(&app.keys.connector_secret(tunnel_id));
    let presented = authorization(&headers, "bearer").unwrap_or_default();
    if aws_lc_rs::constant_time::verify_slices_are_equal(presented.as_bytes(), expected.as_bytes())
        .is_err()
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let request = serde_json::from_slice::<EnrollRequest>(&body)
        .ok()
        .and_then(|request| DeviceRequest::verify(tunnel_id, &request.csr).ok());
    let Some(request) = request else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let failed = |error: &dyn std::fmt::Display| {
        tracing::warn!("t3-connect: enroll {tunnel_id}: {error}");
        StatusCode::SERVICE_UNAVAILABLE.into_response()
    };
    let found = match app.store.environment_of_tunnel(tunnel_id).await {
        Ok(found) => found.and_then(|(owner, environment)| {
            let tunnel = environment.tunnel.filter(|tunnel| !tunnel.released)?;
            Some((owner.user_id, tunnel))
        }),
        Err(error) => return failed(&error),
    };
    let Some((account, tunnel)) = found else {
        return StatusCode::GONE.into_response();
    };
    match app.identity.is_allowed(&account).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::GONE.into_response(),
        Err(error) => return failed(&error),
    }
    let enrolled = app
        .tunnels
        .enroll(
            &app.service.state,
            &app.keys,
            &account,
            &tunnel,
            &request,
            (
                app.public_host(&tunnel.endpoint_key),
                app.service.config.control_url(),
            ),
        )
        .await;
    let configuration = match enrolled {
        Ok(configuration) => configuration,
        Err(EnrollError::KeyReplaced) => return StatusCode::CONFLICT.into_response(),
        Err(EnrollError::Failed(error)) => return failed(&error),
    };
    // An unlink in the meantime found no device to revoke.
    match app.store.environment_of_tunnel(tunnel_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            if let Err(error) = app.tunnels.revoke(tunnel_id).await {
                return failed(&error);
            }
            return StatusCode::GONE.into_response();
        }
        Err(error) => return failed(&error),
    }
    app.service.shares.enrolled(client);
    Json(configuration).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trace_id_is_the_callers_or_new() {
        let mut headers = HeaderMap::new();
        assert_eq!(TraceId::of(&headers).0.len(), 32);
        let id = "0af7651916cd43dd8448eb211c80319c";
        headers.insert(
            "traceparent",
            HeaderValue::try_from(format!("00-{id}-b7ad6b7169203331-01")).unwrap(),
        );
        assert_eq!(TraceId::of(&headers).0, id);
        headers.insert("traceparent", HeaderValue::from_static("00-<x>-1-01"));
        assert_ne!(TraceId::of(&headers).0, "<x>");
    }

    #[test]
    fn a_scheme_is_matched_without_case() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            bearer(&headers),
            Err(ApiError::Auth(AuthReason::MissingBearer))
        );
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("bearer t"));
        assert_eq!(bearer(&headers), Ok("t"));
        assert_eq!(authorization(&headers, "dpop"), None);
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer "));
        assert_eq!(
            bearer(&headers),
            Err(ApiError::Auth(AuthReason::InvalidBearer))
        );
    }
}
