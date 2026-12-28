//! The relay API's routes: who may call each, and what it answers.

use std::{sync::Arc, time::Duration};

use crate::contract::{
    claims::{ALL_SCOPES, SCOPE_CONNECT, SCOPE_MOBILE, SCOPE_STATUS, TunnelAction},
    dpop::{self, ProofRequest},
    error::{ApiError, AuthReason},
    time::iso,
    wire::{
        ACCESS_TOKEN_TYPE, ApproveHostRequest, ConnectRequest, DeviceNotifications, DeviceRecord,
        DeviceRegistration, Enabled, EnvironmentRecord, JWT_TOKEN_TYPE, LinkCapabilities,
        LinkChallengeResponse, LinkPreferences, LinkRequest, LiveActivityPreference,
        LiveActivityRegistration, MintKeyReadiness, Platform, ProofBody, PublishRequest,
        TOKEN_EXCHANGE_GRANT, TokenRequest, TokenResponse, TunnelRecoveryRequest,
        TunnelRegistrationRequest, WEB_CLIENT_ID,
    },
};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Extension, FromRequestParts, Path, State},
    middleware::{Next, from_fn},
    response::{IntoResponse, Json, Response},
    routing::{any, delete, get, post},
};
use chrono::Utc;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header, request::Parts};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::time::Instant;
use tunnel_public::{
    identity::AccessError,
    managed::{self, Enrollment},
    tenant::{ClientAddress, TraceId, authorization},
};

use crate::{
    activity,
    app::App,
    apps, environment, hooks, host_requests,
    link::{self, TunnelClaim, authenticate_credential, authenticate_environment},
    machines, openapi,
    records::EnvironmentOwner,
    sealed_push::{self, SealedPush},
    tokens,
};

const DEADLINE: Duration = Duration::from_secs(9);
const SPARE: Duration = Duration::from_secs(1);
const MAX_BODY: usize = 256 * 1024;
/// Anyone may send one, and it is kept for weeks.
const MAX_HOST_REQUEST: usize = 16 * 1024;

type AppState = State<Arc<App>>;

/// An [`ApiError`] as a response.  The trace id is added on the way out.
#[derive(Debug)]
pub(crate) struct Failure(ApiError);

impl From<ApiError> for Failure {
    fn from(error: ApiError) -> Self {
        Self(error)
    }
}

impl From<AccessError> for Failure {
    fn from(error: AccessError) -> Self {
        Self(error.into())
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

pub(crate) fn bearer(headers: &HeaderMap) -> Result<&str, ApiError> {
    if !headers.contains_key(header::AUTHORIZATION) {
        return Err(ApiError::Auth(AuthReason::MissingBearer));
    }
    authorization(headers, "bearer").ok_or(ApiError::Auth(AuthReason::InvalidBearer))
}

/// A signed-in user.
struct User(String);

impl FromRequestParts<Arc<App>> for User {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Failure> {
        let token = bearer(&parts.headers)?;
        Ok(Self(app.identity.authenticate(token).await?))
    }
}

/// A client that proved it holds the key its access token is bound to.
pub(crate) struct Client {
    pub(crate) user_id: String,
    pub(crate) thumbprint: String,
    client_id: String,
    issued_at: i64,
    pub(crate) expires_at: i64,
    scopes: Vec<String>,
}

impl Client {
    /// Check the mutable parts of admission again after waiting for a machine.
    /// The proof was spent at admission and must never be presented twice.
    pub(crate) async fn check_access(&self, app: &App) -> Result<(), ApiError> {
        if !app
            .identity
            .is_allowed_since(&self.user_id, self.issued_at)
            .await?
        {
            return Err(ApiError::Auth(AuthReason::NotAuthorized));
        }
        require_managed(app, &self.client_id, &self.thumbprint).await
    }

    pub(crate) fn require(&self, scope: &str) -> Result<(), ApiError> {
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
        let claims = tokens::verify_access_token(&app.mint, &app.origin, token, now)
            .ok_or(ApiError::Auth(AuthReason::InvalidBearer))?;
        let verified = check_proof(
            app,
            &parts.method,
            &parts.uri,
            &parts.headers,
            Some((&claims.cnf.jkt, token)),
        )
        .await?;
        let client = Self {
            user_id: claims.sub,
            thumbprint: verified.thumbprint,
            client_id: claims.client_id,
            issued_at: claims.iat,
            expires_at: claims.exp,
            scopes: claims.scope.split(' ').map(str::to_owned).collect(),
        };
        client.check_access(app).await?;
        Ok(client)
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

/// As [`LinkedEnvironment`], for a route that does not name the machine.
struct CredentialedEnvironment(EnvironmentOwner);

impl FromRequestParts<Arc<App>> for CredentialedEnvironment {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Failure> {
        let token = bearer(&parts.headers)?;
        Ok(Self(authenticate_credential(app, token).await?))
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
        .route("/v1/client/managed-device", post(enroll_device))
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
            "/v1/sealed-push/messages",
            post(send_sealed_push).layer(DefaultBodyLimit::max(sealed_push::MAX_BODY)),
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
    // Webhooks have their own limits and no CORS: no browser sends one.
    Router::new()
        .route("/v1/hooks/{*path}", any(receive_hook))
        .route("/connect", get(apps::connect_page))
        .merge(api.layer(from_fn(finish)))
        .merge(machines::router())
        .fallback(elsewhere)
        .with_state(app)
        .layer(from_fn(trace))
}

async fn trace(mut request: Request<Body>, next: Next) -> Response {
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

async fn finish(mut request: Request<Body>, next: Next) -> Response {
    let deadline = Instant::now() + DEADLINE;
    // Start before extraction, including authentication and the request body.
    request
        .extensions_mut()
        .insert(environment::ConnectBudget::until(deadline - SPARE));
    finish_by(deadline, request, next).await
}

/// As [`finish`], for requests that the machine manager answers in its time.
pub(crate) async fn finish_machines(request: Request<Body>, next: Next) -> Response {
    // Its own limit comes first, and says what did not answer.
    let deadline = Instant::now() + tunnel_public::machines::DEADLINE + SPARE;
    finish_by(deadline, request, next).await
}

/// CORS, the deadline, and headers every answer has.
async fn finish_by(deadline: Instant, request: Request<Body>, next: Next) -> Response {
    let preflight = request.method() == Method::OPTIONS;
    let wants_dpop = request.headers().contains_key("dpop")
        || authorization(request.headers(), "dpop").is_some();
    let mut response = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        tokio::time::timeout_at(deadline, next.run(request))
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
            HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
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

/// T3 Code links to pages of its hosted app at this address.  A tenant with
/// a web app has them there.
async fn elsewhere(State(app): AppState, method: Method, uri: Uri) -> Response {
    let page = apps::hosted_page(app.web_app_url.as_deref(), &uri);
    match page.filter(|_| method == Method::GET) {
        Some(page) => (StatusCode::FOUND, [(header::LOCATION, page)]).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response(),
    }
}

async fn openapi_document(State(app): AppState) -> Json<openapi::Document> {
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
        .authenticate_app(&request.subject_token, |signed_in| {
            apps::may_act_as(signed_in, &request.client_id)
        })
        .await?;
    if crate::contract::jwt::normalize_issuer(&request.resource) != app.origin {
        return Err(ApiError::Auth(AuthReason::NotAuthorized).into());
    }
    let scope = tokens::grant_scope(&request.client_id, &request.scope)
        .ok_or(ApiError::Auth(AuthReason::NotAuthorized))?;
    let proof = check_proof(&app, &method, &uri, &headers, None).await?;
    require_managed(&app, &request.client_id, &proof.thumbprint).await?;
    let access_token = tokens::issue_access_token(
        &app.mint,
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

/// Refuse a key that no managed device has, where the tenant wants one.
/// Every route that leads to a host asks, whichever app the caller says it is.
async fn require_managed(app: &App, client_id: &str, thumbprint: &str) -> Result<(), ApiError> {
    let refusal = managed::refusal(app, client_id == WEB_CLIENT_ID, thumbprint).await?;
    refusal.map_or(Ok(()), |reason| Err(ApiError::Device(reason)))
}

/// The one-time token a device's management gave it.
#[derive(serde::Deserialize)]
struct EnrollDevice {
    token: String,
}

/// Tie the token to the key that proves itself here.  An app may ask on every
/// start: a key that is enrolled stays so.
async fn enroll_device(
    State(app): AppState,
    User(user_id): User,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Payload(shown): Payload<EnrollDevice>,
) -> ApiResult<Value> {
    let proof = check_proof(&app, &method, &uri, &headers, None).await?;
    let enrollment = managed::enroll(&app, &shown.token, &proof.thumbprint, &user_id)
        .await
        .map_err(ApiError::from)?;
    let status = match enrollment {
        Enrollment::NotRequired => "not_required",
        Enrollment::Enrolled => "enrolled",
        Enrollment::Refused(reason) => return Err(ApiError::Device(reason).into()),
    };
    Ok(Json(json!({ "status": status })))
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
            cloud_machine_id: environment.machine,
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
        tokens::issue_challenge(&app.mint, &app.origin, &user_id, wanted, Utc::now())?;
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
    let unlinked = link::unlink(&app, &user_id, &environment_id).await?;
    Ok(Json(json!({ "ok": unlinked })))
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
    Extension(budget): Extension<environment::ConnectBudget>,
    Extension(trace): Extension<TraceId>,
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
            &client,
            budget,
            &trace.0,
            &environment_id,
            request.device_id.map(String::from),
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
    // The host does not wait for the machine manager.
    tokio::spawn(machines::worked(app, owner));
    Ok(Json(json!({ "ok": true, "deliveries": [] })))
}

/// The request names no machine, so its credential says which one it is.
async fn send_sealed_push(
    State(app): AppState,
    CredentialedEnvironment(owner): CredentialedEnvironment,
    Payload(message): Payload<SealedPush>,
) -> Response {
    let Some(gateway) = &app.sealed_push else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response();
    };
    if !message.is_well_formed() {
        return invalid_request();
    }
    match sealed_push::forward(&app, gateway, &owner, &message).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(error) => Failure(error).into_response(),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_token_is_not_a_bad_one() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            bearer(&headers),
            Err(ApiError::Auth(AuthReason::MissingBearer))
        );
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("bearer t"));
        assert_eq!(bearer(&headers), Ok("t"));
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer "));
        assert_eq!(
            bearer(&headers),
            Err(ApiError::Auth(AuthReason::InvalidBearer))
        );
    }
}
