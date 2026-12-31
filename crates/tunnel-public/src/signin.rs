//! Signing in: the relay is an OAuth server to apps and a client of the
//! tenant's own provider.
//!
//! ```text
//! app -> /oauth/authorize -> provider -> /oauth/callback -> consent -> app
//! terminal -> /oauth/device_authorization, person -> /device -> provider ...
//! ```
//!
//! A tenant with passkeys has a page of its own in the provider's place, which
//! also leads to the provider when there is one ([`passkey`]).
//!
//! The apps never see the provider, so none of them needs its settings, and
//! whatever the provider lacks (a device flow, public clients, OpenID) is
//! made up for here.  Every app is a public client with PKCE, and every
//! answer goes to an address this file knows.

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Form, Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Query, State, rejection::QueryRejection},
    middleware::{Next, from_fn, map_response},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tunnel_connector::{JOIN_RESULT_PATH, JOINS_PATH, JoinAnswer, JoinRequest, NATIVE_JOINS_PATH};

mod passkey;

use crate::{
    connect,
    digest::{base64url, from_base64url, sha256},
    grants::{ACCESS_SECONDS, Grant, Issued, random_id},
    identity::{AccessError, Person},
    join::{self, Join},
    pages::{Page, escape, message, source_of},
    passkeys,
    provider::{Attempt, Provider},
    refusals::{Reason, because},
    store::{Change, Record, StoreError},
    tenant::{ClientAddress, Tenant, authorization},
    visit,
};

/// An app that signs people in.  Every one is a public client with PKCE.
#[derive(Clone, Debug)]
pub struct Client {
    pub id: &'static str,
    /// What the consent page calls it.  Its own origin without one.
    pub name: Option<&'static str>,
    pub answers: Vec<AnswerAt>,
    /// Whether it may show a code instead (RFC 8628).
    pub device: bool,
}

/// Where an app may be answered.
#[derive(Clone, Debug)]
pub enum AnswerAt {
    /// `http://<host>:<port><path>`.  The port is the app's own choice
    /// (RFC 8252, 7.3).
    Loopback {
        host: &'static str,
        path: &'static str,
    },
    Exactly(String),
}

impl AnswerAt {
    #[must_use]
    pub fn allows(&self, redirect_uri: &str) -> bool {
        match self {
            Self::Exactly(known) => known == redirect_uri,
            Self::Loopback { host, path } => redirect_uri
                .strip_prefix("http://")
                .and_then(|rest| rest.strip_prefix(host))
                .and_then(|rest| rest.strip_prefix(':'))
                .and_then(|rest| rest.strip_suffix(path))
                .is_some_and(|port| {
                    !port.starts_with('0')
                        && port.bytes().all(|b| b.is_ascii_digit())
                        && port.parse::<u16>().is_ok()
                }),
        }
    }
}

fn client(tenant: &Tenant, id: &str) -> Option<Client> {
    if id == connect::CLIENT_ID && tenant.service.config.connect.is_some() {
        return Some(connect::client());
    }
    let clients = tenant.adapter.as_ref()?.clients();
    clients.into_iter().find(|client| client.id == id)
}

/// Whether this app may be answered there.
async fn may_answer_at(
    tenant: &Tenant,
    client_id: &str,
    redirect_uri: &str,
) -> Result<bool, AccessError> {
    if client_id == visit::CLIENT_ID {
        return visit::may_answer_at(tenant, redirect_uri).await;
    }
    Ok(client(tenant, client_id)
        .is_some_and(|client| client.answers.iter().any(|at| at.allows(redirect_uri))))
}

/// The `paths` and `tags` of an OpenAPI document: what apps fetch or open here.
pub const OPENAPI: &str = include_str!("signin.openapi.json");

const SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// From the first page to the last.
const ATTEMPT_SECONDS: i64 = 10 * 60;
const CODE_SECONDS: i64 = 60;
const DEVICE_SECONDS: i64 = 15 * 60;
const DEVICE_INTERVAL: i64 = 5;
/// No vowels, so no words, and nothing that looks like something else.
const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
const COOKIE: &str = "__Host-agentuplink-sign-in";
const MAX_BODY: usize = 16 * 1024;
const FORM_TIMEOUT: Duration = Duration::from_secs(9);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(9);

/// Per network and five minutes.  A code from a terminal is one of 20^8.
const ATTEMPTS_PER_WINDOW: u32 = 60;
const USER_CODES_PER_WINDOW: u32 = 20;

/// Whom a sign-in is for.
#[derive(Clone, Debug, Deserialize, Serialize)]
enum Purpose {
    App {
        client_id: String,
        redirect_uri: String,
        state: String,
        challenge: String,
        nonce: Option<String>,
        scope: String,
    },
    Device {
        id: String,
        user_code: String,
        /// The app that waits; none for a device that joins.
        #[serde(default)]
        client_id: String,
        #[serde(default)]
        join: Option<Join>,
    },
}

/// A browser that was sent to the provider.
#[derive(Debug, Deserialize, Serialize)]
struct Sent {
    browser: String,
    nonce: String,
    verifier: String,
    purpose: Purpose,
}

/// A person who came back and is asked whether to go on.
#[derive(Debug, Deserialize, Serialize)]
struct Asked {
    browser: String,
    person: Person,
    purpose: Purpose,
    /// When the person showed who they are.
    #[serde(default = "now")]
    at: i64,
}

fn now() -> i64 {
    Utc::now().timestamp()
}

#[derive(Debug, Deserialize, Serialize)]
struct Code {
    client_id: String,
    redirect_uri: String,
    challenge: String,
    nonce: Option<String>,
    scope: String,
    account: String,
    #[serde(default = "now")]
    signed_in_at: i64,
    /// Set by the first use.  A second one ends that sign-in.
    grant: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct Device {
    client_id: String,
    scope: String,
    user_code: String,
    expires_at: i64,
    interval: i64,
    asked_at: i64,
    answer: Option<Answer>,
    /// When the person who answered showed who they are.
    #[serde(default = "now")]
    signed_in_at: i64,
    /// A device that joins, and not an app that signs in.
    #[serde(default)]
    join: Option<Join>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
enum Answer {
    Approved(String),
    /// Approved, and the device that joins came for its address.
    Joined(String),
    Denied,
    /// Approved, and there was no address to have.
    Refused(String),
}

/// What a person types leads to the device that shows it.
#[derive(Debug, Deserialize, Serialize)]
struct UserCode {
    device: String,
}

macro_rules! records {
    ($($record:ty => $kind:literal),*) => {$(
        impl Record for $record { const KIND: &'static str = $kind; }
    )*};
}
records!(Sent => "sent", Asked => "asked", Code => "code", Device => "device-code", UserCode => "user-code");

/// An OAuth error (RFC 6749, 5.2).
#[derive(Debug)]
struct Refusal(StatusCode, &'static str);

impl From<StoreError> for Refusal {
    fn from(error: StoreError) -> Self {
        tracing::warn!("public: sign-in: {error}");
        Self(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let answer = (self.0, Json(json!({ "error": self.1 })));
        match self.1 {
            // A device asks until the person has answered.
            "authorization_pending" => because(None, answer),
            "slow_down" => because(Reason::TooMany, answer),
            "expired_token" => because(Reason::Ended, answer),
            "access_denied" => because(Reason::SaidNo, answer),
            "invalid_grant" => because(Reason::Credential, answer),
            _ => answer.into_response(),
        }
    }
}

impl From<AccessError> for Refusal {
    fn from(error: AccessError) -> Self {
        match error {
            AccessError::Store => Self(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
            _ => Self(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
        }
    }
}

const fn refusal(error: &'static str) -> Refusal {
    Refusal(StatusCode::BAD_REQUEST, error)
}

/// What apps fetch.  Nothing there is authenticated by a cookie, so any web
/// page may ask; what it needs to know is what it does not have.
pub fn token_routes() -> Router<Arc<Tenant>> {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/oauth/jwks", get(keys))
        .route("/oauth/token", post(token))
        .route("/oauth/revoke", post(revoke))
        .route("/oauth/userinfo", get(user_information))
        .route("/oauth/device_authorization", post(device_authorization))
        .route(JOINS_PATH, post(ask_to_join))
        .route(NATIVE_JOINS_PATH, post(ask_native_to_join))
        .route(JOIN_RESULT_PATH, post(join_result))
        .layer(DefaultBodyLimit::max(MAX_BODY))
}

/// CORS for what apps fetch, and no copies of the answers.
pub async fn for_any_page(request: Request<Body>, next: Next) -> Response {
    let preflight = request.method() == Method::OPTIONS;
    let mut response = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        tokio::time::timeout(ANSWER_TIMEOUT, next.run(request))
            .await
            .unwrap_or_else(|_| StatusCode::GATEWAY_TIMEOUT.into_response())
    };
    let headers = response.headers_mut();
    let mut set = |name, value| headers.insert(name, HeaderValue::from_static(value));
    set(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");
    set(header::ACCESS_CONTROL_EXPOSE_HEADERS, "www-authenticate");
    if preflight {
        set(header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS");
        set(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            "authorization, b3, traceparent, tracestate, content-type",
        );
        set(header::ACCESS_CONTROL_MAX_AGE, "86400");
    } else {
        set(header::CACHE_CONTROL, "no-store");
        set(header::PRAGMA, "no-cache");
    }
    response
}

/// What people visit.
pub fn page_routes() -> Router<Arc<Tenant>> {
    Router::new()
        .route("/oauth/authorize", get(authorize))
        .route("/oauth/callback", get(callback))
        .route("/oauth/consent", post(consent))
        .route(
            "/device",
            get(device_page)
                .post(device_submit)
                .layer(map_response(alone)),
        )
        .merge(passkey::routes())
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(from_fn(read_form))
}

/// Cut a page off from whoever opened it, who could otherwise swap it under
/// someone's finger.  Not for `/oauth/authorize`: a web app may open that in a
/// window that has to find its way back.
async fn alone(mut response: Response) -> Response {
    let name = HeaderName::from_static("cross-origin-opener-policy");
    let value = HeaderValue::from_static("same-origin");
    response.headers_mut().insert(name, value);
    response
}

/// Have the whole form before anything is done with it, or give up on
/// whoever sends it.  The pages have no other deadline: the provider's answers
/// take the time they take.
async fn read_form(request: Request<Body>, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let body = tokio::time::timeout(FORM_TIMEOUT, axum::body::to_bytes(body, MAX_BODY));
    match body.await {
        Ok(Ok(body)) => next.run(Request::from_parts(parts, body.into())).await,
        Ok(Err(_)) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    }
}

type AppState = State<Arc<Tenant>>;

async fn discovery(State(app): AppState) -> Json<Value> {
    let issuer = &app.origin;
    let mut document = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "device_authorization_endpoint": format!("{issuer}/oauth/device_authorization"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "userinfo_endpoint": format!("{issuer}/oauth/userinfo"),
        "jwks_uri": format!("{issuer}/oauth/jwks"),
        "scopes_supported": SCOPES,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", DEVICE_GRANT],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
        "claims_supported": ["sub", "email", "email_verified", "name", "preferred_username", "picture"],
    });
    if let (Some(adapter), Some(document)) = (&app.adapter, document.as_object_mut()) {
        document.extend(adapter.discovery(&app.settings));
    }
    Json(document)
}

async fn keys(State(app): AppState) -> Json<Value> {
    let key = &app.keys.sign_in;
    Json(json!({ "keys": [{
        "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
        "kid": key.key_id(), "x": key.public().x(),
    }] }))
}

/// The scopes to grant, or `None` for one that does not exist.
fn scopes(asked: Option<&str>) -> Option<String> {
    let asked = asked.unwrap_or_default();
    if asked
        .split_whitespace()
        .any(|scope| !SCOPES.contains(&scope))
    {
        return None;
    }
    if asked.trim().is_empty() {
        return Some(SCOPES.join(" "));
    }
    let granted = SCOPES
        .into_iter()
        .filter(|scope| asked.split_whitespace().any(|wanted| wanted == *scope));
    Some(granted.collect::<Vec<_>>().join(" "))
}

fn is_challenge(text: &str) -> bool {
    text.len() == 43 && from_base64url(text).is_some_and(|digest| digest.len() == 32)
}

fn is_verifier(text: &str) -> bool {
    (43..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

#[derive(Deserialize)]
struct AuthorizeRequest {
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    response_mode: Option<String>,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
}

fn try_again() -> Response {
    let page = message(
        StatusCode::BAD_REQUEST,
        "This sign-in has ended",
        "It took too long, was already used, or began in another browser. Go back to the app and start again.",
    );
    because(Reason::Ended, page)
}

fn too_many() -> Response {
    message(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many attempts",
        "Wait a few minutes and start again.",
    )
}

fn unavailable() -> Response {
    message(
        StatusCode::SERVICE_UNAVAILABLE,
        "Signing in does not work right now",
        "Start again in a minute. If it goes on, whoever runs this server can see the reason in its log.",
    )
}

fn store_failed(error: &StoreError) -> Response {
    tracing::warn!("public: sign-in: {error}");
    unavailable()
}

/// The provider, on a route that exists only with one.
fn provider(app: &Tenant) -> Result<&Provider, Response> {
    app.provider
        .as_ref()
        .ok_or_else(|| StatusCode::NOT_FOUND.into_response())
}

fn provider_name(app: &Tenant) -> String {
    app.provider
        .as_ref()
        .map(Provider::name)
        .unwrap_or_default()
}

async fn authorize(
    State(app): AppState,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    query: Result<Query<AuthorizeRequest>, QueryRejection>,
) -> Response {
    let refused = |text: &str| {
        let title = "This app cannot sign in here";
        because(
            Reason::UnknownApp,
            message(StatusCode::BAD_REQUEST, title, text),
        )
    };
    let Ok(Query(asked)) = query else {
        return refused("Its request cannot be read.");
    };
    // Until these two are known to belong together, nobody is sent anywhere.
    let known = may_answer_at(&app, &asked.client_id, &asked.redirect_uri).await;
    let Ok(known) = known else {
        return unavailable();
    };
    if !known {
        let address: String = asked.redirect_uri.chars().take(200).collect();
        return refused(&format!(
            "It wants its answer at {address}, which this server does not allow. Whoever runs the server decides which apps it knows."
        ));
    }
    let answer = |error| {
        let back = back_to_app(&app, &asked.redirect_uri, &asked.state, &[("error", error)]);
        because(Reason::Invalid, back)
    };
    if asked.response_type != "code"
        || asked
            .response_mode
            .as_deref()
            .is_some_and(|mode| mode != "query")
    {
        return answer("unsupported_response_type");
    }
    if asked.state.is_empty()
        || asked.state.len() > 1024
        || asked.nonce.as_ref().is_some_and(|nonce| nonce.len() > 1024)
        || asked.code_challenge_method != "S256"
        || !is_challenge(&asked.code_challenge)
    {
        return answer("invalid_request");
    }
    let Some(scope) = scopes(asked.scope.as_deref()) else {
        return answer("invalid_scope");
    };
    let prompt = match asked.prompt.as_deref() {
        Some("none") => return answer("login_required"),
        prompt => prompt.filter(|prompt| matches!(*prompt, "login" | "select_account")),
    };
    match app
        .within_rate("sign-in", client, ATTEMPTS_PER_WINDOW)
        .await
    {
        Ok(true) => {}
        Ok(false) => return too_many(),
        Err(error) => return store_failed(&error),
    }
    let purpose = Purpose::App {
        client_id: asked.client_id,
        redirect_uri: asked.redirect_uri,
        state: asked.state,
        challenge: asked.code_challenge,
        nonce: asked.nonce,
        scope,
    };
    let browser = this_browser(&headers);
    if app.passkeys.is_some() {
        return passkey::ask(&app, &browser, purpose, prompt, None).await;
    }
    match send_to_provider(&app, &browser, purpose, prompt).await {
        Ok(url) => (
            StatusCode::FOUND,
            [
                (header::LOCATION, url),
                (header::SET_COOKIE, cookie_for(&browser)),
            ],
        )
            .into_response(),
        Err(response) => response,
    }
}

/// The secret that names a browser, new for one that has none.  One browser
/// may have several attempts open.
fn this_browser(headers: &HeaderMap) -> String {
    browser(headers).map_or_else(random_id, str::to_owned)
}

fn cookie_for(browser: &str) -> String {
    format!("{COOKIE}={browser}; Path=/; Secure; HttpOnly; SameSite=Lax")
}

fn with_cookie(mut response: Response, browser: &str) -> Response {
    if let Ok(cookie) = HeaderValue::try_from(cookie_for(browser)) {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    response
}

/// Remember an attempt and say where its browser goes.
async fn send_to_provider(
    app: &Tenant,
    browser: &str,
    purpose: Purpose,
    prompt: Option<&str>,
) -> Result<String, Response> {
    let provider = provider(app)?;
    let (state, nonce, verifier) = (random_id(), random_id(), random_id());
    let url = provider
        .authorization_url(
            &Attempt {
                redirect_uri: &callback_address(app),
                state: &state,
                nonce: &nonce,
                verifier: &verifier,
            },
            prompt,
        )
        .await
        .map_err(|error| {
            tracing::warn!("public: {}: sign-in: {error}", app.settings.label);
            unavailable()
        })?;
    let sent = Sent {
        browser: base64url(&sha256(browser.as_bytes())),
        nonce,
        verifier,
        purpose,
    };
    app.store
        .save(&state, &sent, Some(ATTEMPT_SECONDS))
        .await
        .map_err(|error| store_failed(&error))?;
    Ok(url)
}

pub fn callback_address(app: &Tenant) -> String {
    format!("{}/oauth/callback", app.origin)
}

/// The secret that names a browser, from its cookie.
fn browser(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .find(|(name, value)| *name == COOKIE && value.len() == random_id().len())
        .map(|(_, value)| value)
}

fn is_same_browser(headers: &HeaderMap, digest: &str) -> bool {
    browser(headers).is_some_and(|browser| base64url(&sha256(browser.as_bytes())) == digest)
}

/// Whether a form was sent by a page of this very origin.  The other tenants
/// are neighbours a cookie rule does not keep out.
fn is_own_form(app: &Tenant, headers: &HeaderMap) -> bool {
    let is = |name: &str, wanted: &str| {
        headers
            .get(name)
            .is_none_or(|value| value.as_bytes() == wanted.as_bytes())
    };
    let named = headers.contains_key(header::ORIGIN) || headers.contains_key("sec-fetch-site");
    named && is("origin", &app.origin) && is("sec-fetch-site", "same-origin")
}

fn back_to_app(app: &Tenant, redirect_uri: &str, state: &str, answer: &[(&str, &str)]) -> Response {
    let location = answer_address(app, redirect_uri, state, answer);
    (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response()
}

fn answer_address(
    app: &Tenant,
    redirect_uri: &str,
    state: &str,
    answer: &[(&str, &str)],
) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(answer)
        .append_pair("state", state)
        .append_pair("iss", &app.origin)
        .finish();
    format!("{redirect_uri}?{query}")
}

#[derive(Deserialize)]
struct ProviderAnswer {
    #[serde(default)]
    state: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    iss: Option<String>,
}

async fn callback(
    State(app): AppState,
    headers: HeaderMap,
    query: Result<Query<ProviderAnswer>, QueryRejection>,
) -> Response {
    let provider = match provider(&app) {
        Ok(provider) => provider,
        Err(response) => return response,
    };
    let Ok(Query(answer)) = query else {
        return try_again();
    };
    let sent = match app.store.take::<Sent>(&answer.state).await {
        Ok(Some(sent)) => sent,
        Ok(None) => return try_again(),
        Err(error) => return store_failed(&error),
    };
    // Someone else's answer in this browser would sign this person in as
    // them.
    if !is_same_browser(&headers, &sent.browser) {
        return try_again();
    }
    let failed = |reason: &dyn std::fmt::Display| {
        tracing::warn!("public: {}: sign-in: {reason}", app.settings.label);
    };
    match provider.answered(answer.iss.as_deref()).await {
        Ok(true) => {}
        Ok(false) => {
            failed(&"the answer names another provider");
            return try_again();
        }
        Err(error) => {
            failed(&error);
            return unavailable();
        }
    }
    let Some(code) = answer.code else {
        let error = answer.error.unwrap_or_default();
        failed(&format!("the provider said {}", error.escape_debug()));
        return decline(&app, sent.purpose, error == "access_denied").await;
    };
    let attempt = Attempt {
        redirect_uri: &callback_address(&app),
        state: &answer.state,
        nonce: &sent.nonce,
        verifier: &sent.verifier,
    };
    let person = match provider.person(&code, &attempt).await {
        Ok(person) => person,
        Err(error) => {
            failed(&error);
            return unavailable();
        }
    };
    if !app.identity.admits(&person) {
        // What an operator needs to let the person in.
        failed(&format!(
            "{} {} is not let in",
            person.subject.escape_debug(),
            person.email.as_deref().unwrap_or_default().escape_debug()
        ));
        return not_let_in(&app, &person, sent.purpose).await;
    }
    ask(&app, person, sent.browser, sent.purpose, now()).await
}

fn describe(person: &Person) -> String {
    let who = person.email.as_ref().or(person.name.as_ref());
    escape(who.unwrap_or(&person.subject))
}

/// The page that says who signs in to what, and waits for a yes.
async fn ask(app: &Tenant, person: Person, browser: String, purpose: Purpose, at: i64) -> Response {
    let who = describe(&person);
    let server = escape(&app.settings.name);
    let (what, leads_to) = match &purpose {
        Purpose::App {
            client_id,
            redirect_uri,
            ..
        } => {
            let server = escape(&app.settings.name);
            let at = escape(&source_of(redirect_uri).unwrap_or_default());
            let text = if client_id == visit::CLIENT_ID {
                format!(
                    "<p>Open <b>{at}</b> as <b>{who}</b>? It learns nothing else about you.</p>"
                )
            } else {
                let known = client(app, client_id).and_then(|client| client.name);
                let client = known.map_or(at, escape);
                format!(
                    "<p>Sign in to <b>{client}</b> as <b>{who}</b>? It can then reach the machines linked to your account on {server}.</p>"
                )
            };
            (text, source_of(redirect_uri))
        }
        Purpose::Device {
            user_code,
            join: Some(join),
            ..
        } => (join.describe(app, &who, user_code), None),
        Purpose::Device {
            user_code,
            client_id,
            ..
        } if client_id == connect::CLIENT_ID => (
            format!(
                "<p>Let a computer connect through your machines on {server} as <b>{who}</b>?</p>\
                 <p>It can then reach whatever those machines allow, such as their screens.</p>\
                 <p>Its terminal shows this code:</p><p class=\"code\">{}</p>\
                 <p><small>If someone sent you this code, or you did not start this, choose No.</small></p>",
                escape(user_code)
            ),
            None,
        ),
        Purpose::Device { user_code, .. } => (
            format!(
                "<p>Sign a machine in as <b>{who}</b>? It becomes part of your account on {server}.</p>\
                 <p>Its terminal shows this code:</p><p class=\"code\">{}</p>\
                 <p><small>If someone sent you this code, or you did not start this, choose No.</small></p>",
                escape(user_code)
            ),
            None,
        ),
    };
    let id = random_id();
    let asked = Asked {
        browser,
        person,
        purpose,
        at,
    };
    if let Err(error) = app.store.save(&id, &asked, Some(ATTEMPT_SECONDS)).await {
        return store_failed(&error);
    }
    Page {
        title: "Sign in",
        body: format!(
            "{what}<form method=\"post\" action=\"/oauth/consent\">\
             <input type=\"hidden\" name=\"id\" value=\"{id}\"><div class=\"actions\">\
             <button class=\"main\" name=\"answer\" value=\"yes\">Yes, sign in</button>\
             <button name=\"answer\" value=\"no\">No</button></div></form>"
        ),
        form_leads_to: leads_to.as_deref(),
        ..Page::default()
    }
    .into_response()
}

async fn not_let_in(app: &Tenant, person: &Person, purpose: Purpose) -> Response {
    let mut body = format!(
        "<p><b>{}</b> may not use {}. Whoever runs this server can let you in.</p>",
        describe(person),
        escape(&app.settings.name)
    );
    match purpose {
        Purpose::App {
            redirect_uri,
            state,
            ..
        } => {
            let address = answer_address(app, &redirect_uri, &state, &[("error", "access_denied")]);
            body += &format!(
                "<div class=\"actions\"><a class=\"button\" href=\"{}\">Back to the app</a></div>",
                escape(&address)
            );
        }
        Purpose::Device { id, .. } => {
            if let Err(error) = answer_device(app, &id, Answer::Denied, now()).await {
                return store_failed(&error);
            }
        }
    }
    let page = Page {
        status: StatusCode::FORBIDDEN,
        title: "This account is not let in",
        body,
        ..Page::default()
    };
    because(Reason::NotLetIn, page)
}

async fn decline(app: &Tenant, purpose: Purpose, by_person: bool) -> Response {
    let reason = if by_person {
        Reason::SaidNo
    } else {
        Reason::Unavailable
    };
    let answer = match purpose {
        Purpose::App {
            redirect_uri,
            state,
            ..
        } => {
            let error = if by_person {
                "access_denied"
            } else {
                "server_error"
            };
            back_to_app(app, &redirect_uri, &state, &[("error", error)])
        }
        Purpose::Device { id, .. } => match answer_device(app, &id, Answer::Denied, now()).await {
            Ok(_) => message(
                StatusCode::OK,
                "Nothing was signed in",
                "You can close this page.",
            ),
            Err(error) => return store_failed(&error),
        },
    };
    because(reason, answer)
}

#[derive(Deserialize)]
struct Consent {
    id: String,
    answer: String,
}

async fn consent(State(app): AppState, headers: HeaderMap, Form(form): Form<Consent>) -> Response {
    if !is_own_form(&app, &headers) {
        return try_again();
    }
    let asked = match app.store.take::<Asked>(&form.id).await {
        Ok(Some(asked)) if is_same_browser(&headers, &asked.browser) => asked,
        Ok(_) => return try_again(),
        Err(error) => return store_failed(&error),
    };
    if form.answer != "yes" {
        return decline(&app, asked.purpose, true).await;
    }
    // The settings may have changed while the page was open.
    match app.identity.still_admits(&asked.person, asked.at).await {
        Ok(true) => {}
        Ok(false) => return not_let_in(&app, &asked.person, asked.purpose).await,
        Err(error) => return store_failed(&error),
    }
    match approve(&app, asked).await {
        Ok(response) => response,
        Err(_) => unavailable(),
    }
}

async fn approve(app: &Tenant, asked: Asked) -> Result<Response, AccessError> {
    let account = app.identity.account_of(&asked.person);
    app.identity.remember(&account, &asked.person).await?;
    match asked.purpose {
        Purpose::App {
            client_id,
            redirect_uri,
            state,
            challenge,
            nonce,
            scope,
        } => {
            let code = random_id();
            let record = Code {
                client_id,
                redirect_uri: redirect_uri.clone(),
                challenge,
                nonce,
                scope,
                account,
                signed_in_at: asked.at,
                grant: None,
            };
            app.store.save(&code, &record, Some(CODE_SECONDS)).await?;
            Ok(back_to_app(app, &redirect_uri, &state, &[("code", &code)]))
        }
        Purpose::Device {
            id,
            join: Some(join),
            ..
        } => {
            // The address is made when the device comes for it, so one that
            // has given up leaves nothing behind.
            let refused = join.problem(app, &account).await?;
            let answer = match &refused {
                Some(problem) => Answer::Refused(problem.clone()),
                None => Answer::Approved(account.clone()),
            };
            if !answer_device(app, &id, answer, asked.at).await? {
                // They may have said yes in another tab.
                let device = app.store.read::<Device>(&id).await?;
                let agreed = device.and_then(|device| device.answer).is_some_and(
                    |answer| matches!(answer, Answer::Approved(by) | Answer::Joined(by) if by == account),
                );
                if !agreed {
                    return Ok(try_again());
                }
            }
            Ok(match refused {
                None => message(
                    StatusCode::OK,
                    "The device may join",
                    "Go back to its terminal. You can close this page.",
                ),
                Some(problem) => because(
                    Reason::NoAddress,
                    message(StatusCode::CONFLICT, "The device cannot join", &problem),
                ),
            })
        }
        Purpose::Device { id, .. } => {
            if answer_device(app, &id, Answer::Approved(account), asked.at).await? {
                Ok(message(
                    StatusCode::OK,
                    "The machine is signed in",
                    "Go back to its terminal. You can close this page.",
                ))
            } else {
                Ok(try_again())
            }
        }
    }
}

/// Answer a waiting machine once.
async fn answer_device(
    app: &Tenant,
    id: &str,
    answer: Answer,
    signed_in_at: i64,
) -> Result<bool, StoreError> {
    let now = Utc::now().timestamp();
    let answered = app
        .store
        .change(id, |device: &mut Device| {
            if device.answer.is_some() || device.expires_at <= now {
                return (Change::Keep, false);
            }
            device.answer = Some(answer.clone());
            device.signed_in_at = signed_in_at;
            (Change::Write(device.expires_at - now), true)
        })
        .await?;
    Ok(answered.unwrap_or(false))
}

/// A form body with one of each member.
fn form<T: DeserializeOwned>(body: &Bytes) -> Result<T, Refusal> {
    serde_urlencoded::from_bytes(body).map_err(|_| refusal("invalid_request"))
}

#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    code_verifier: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    device_code: String,
}

async fn token(State(app): AppState, body: Bytes) -> Result<Json<Value>, Refusal> {
    let request: TokenRequest = form(&body)?;
    let (issued, nonce) = match request.grant_type.as_str() {
        "authorization_code" => redeem_code(&app, &request).await?,
        "refresh_token" => {
            let refreshed = app
                .identity
                .grants()
                .refresh(&request.refresh_token, &request.client_id)
                .await?;
            (refreshed.ok_or(refusal("invalid_grant"))?, None)
        }
        DEVICE_GRANT => (redeem_device(&app, &request).await?, None),
        _ => return Err(refusal("unsupported_grant_type")),
    };
    let person = app.identity.person_behind(&issued.grant).await?;
    let person = person.ok_or(refusal("invalid_grant"))?;
    let has = |scope: &str| {
        issued
            .grant
            .scope
            .split(' ')
            .any(|granted| granted == scope)
    };
    let mut answer = json!({
        "access_token": issued.access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_SECONDS,
        "scope": issued.grant.scope,
    });
    if has("offline_access") {
        answer["refresh_token"] = issued.refresh_token.into();
    }
    if has("openid") {
        let now = Utc::now().timestamp();
        let mut claims = describe_person(&issued.grant.account, &issued.grant.scope, &person);
        claims["iss"] = app.origin.clone().into();
        claims["aud"] = issued.grant.client_id.clone().into();
        claims["iat"] = now.into();
        claims["exp"] = (now + ACCESS_SECONDS).into();
        claims["auth_time"] = issued.grant.created_at.into();
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        let token = app
            .keys
            .sign_in
            .sign("JWT", &claims)
            .map_err(|_| Refusal(StatusCode::INTERNAL_SERVER_ERROR, "server_error"))?;
        answer["id_token"] = token.into();
    }
    Ok(Json(answer))
}

fn describe_person(account: &str, scope: &str, person: &Person) -> Value {
    let has = |scope_name: &str| scope.split(' ').any(|granted| granted == scope_name);
    let mut claims = json!({ "sub": account });
    if has("email")
        && let Some(email) = &person.email
    {
        claims["email"] = email.clone().into();
        claims["email_verified"] = person.verified.contains(&email.to_ascii_lowercase()).into();
    }
    if has("profile") {
        for (name, value) in [("name", &person.name), ("picture", &person.picture)] {
            if let Some(value) = value {
                claims[name] = value.clone().into();
            }
        }
        // T3 Code's command line says who signed in, and would say the
        // account's id without an address or this.
        if person.issuer == passkeys::ISSUER
            && let Some(name) = &person.name
        {
            claims["preferred_username"] = name.clone().into();
        }
    }
    claims
}

async fn redeem_code(
    app: &Tenant,
    request: &TokenRequest,
) -> Result<(Issued, Option<String>), Refusal> {
    if !is_verifier(&request.code_verifier) {
        return Err(refusal("invalid_grant"));
    }
    let meant = |code: &Code| {
        code.client_id == request.client_id
            && code.redirect_uri == request.redirect_uri
            && base64url(&sha256(request.code_verifier.as_bytes())) == code.challenge
    };
    // The sign-in is there before the code says so, so that a second use of
    // the code always finds one to end.
    let id = random_id();
    let code = app.store.read::<Code>(&request.code).await?;
    let made = match code.filter(|code| code.grant.is_none() && meant(code)) {
        Some(code) => Some(
            app.identity
                .grants()
                .create(
                    &id,
                    code.account,
                    code.client_id,
                    code.scope,
                    code.signed_in_at,
                )
                .await?,
        ),
        None => None,
    };
    let redeemed = app
        .store
        .change(&request.code, |code: &mut Code| {
            if let Some(earlier) = &code.grant {
                return (Change::Delete, Err(Some(earlier.clone())));
            }
            if !meant(code) || made.is_none() {
                return (Change::Delete, Err(None));
            }
            code.grant = Some(id.clone());
            (Change::Write(CODE_SECONDS), Ok(code.nonce.clone()))
        })
        .await?;
    let earlier = match (redeemed, made) {
        (Some(Ok(nonce)), Some(issued)) => return Ok((issued, nonce)),
        (Some(Err(earlier)), _) => earlier,
        _ => None,
    };
    app.identity.grants().end(&id).await?;
    // Whoever came first may not have been the app.
    if let Some(earlier) = earlier {
        app.identity.grants().end(&earlier).await?;
    }
    Err(refusal("invalid_grant"))
}

async fn redeem_device(app: &Tenant, request: &TokenRequest) -> Result<Issued, Refusal> {
    enum Next {
        Wait(&'static str),
        Go(String, String, i64),
    }
    let now = Utc::now().timestamp();
    let next = app
        .store
        .change(&request.device_code, |device: &mut Device| {
            // A device that joins gets a connector token, and never this.
            if device.join.is_some() || device.client_id != request.client_id {
                return (Change::Keep, Next::Wait("invalid_grant"));
            }
            let left = device.expires_at - now;
            if left <= 0 {
                return (Change::Delete, Next::Wait("expired_token"));
            }
            match device.answer.clone() {
                Some(Answer::Approved(account) | Answer::Joined(account)) => {
                    let next = Next::Go(account, device.scope.clone(), device.signed_in_at);
                    (Change::Delete, next)
                }
                Some(Answer::Denied | Answer::Refused(_)) => {
                    (Change::Delete, Next::Wait("access_denied"))
                }
                None => {
                    let early = now - device.asked_at < device.interval;
                    device.asked_at = now;
                    let error = if early {
                        device.interval += DEVICE_INTERVAL;
                        "slow_down"
                    } else {
                        "authorization_pending"
                    };
                    (Change::Write(left), Next::Wait(error))
                }
            }
        })
        .await?;
    match next {
        Some(Next::Go(account, scope, signed_in_at)) => Ok(app
            .identity
            .grants()
            .create(
                &random_id(),
                account,
                request.client_id.clone(),
                scope,
                signed_in_at,
            )
            .await?),
        Some(Next::Wait(error)) => Err(refusal(error)),
        None => Err(refusal("expired_token")),
    }
}

async fn revoke(State(app): AppState, body: Bytes) -> Result<StatusCode, Refusal> {
    #[derive(Deserialize)]
    struct Revocation {
        token: String,
    }
    let request: Revocation = form(&body)?;
    app.identity.grants().revoke(&request.token).await?;
    Ok(StatusCode::OK)
}

async fn user_information(State(app): AppState, headers: HeaderMap) -> Response {
    let token = authorization(&headers, "bearer").unwrap_or_default();
    let found = async {
        let grant = app.identity.grants().by_access_token(token).await?;
        let Some(grant) = grant.filter(|grant| grant.client_id != connect::CLIENT_ID) else {
            return Ok(None);
        };
        let person = app.identity.person_behind(&grant).await?;
        Ok::<_, StoreError>(
            person.map(|person| describe_person(&grant.account, &grant.scope, &person)),
        )
    };
    match found.await {
        Ok(Some(claims)) => Json(claims).into_response(),
        Ok(None) => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")],
        )
            .into_response(),
        Err(error) => Refusal::from(error).into_response(),
    }
}

async fn device_authorization(
    State(app): AppState,
    Extension(address): Extension<ClientAddress>,
    body: Bytes,
) -> Result<Json<Value>, Refusal> {
    #[derive(Deserialize)]
    struct DeviceRequest {
        #[serde(default)]
        client_id: String,
        #[serde(default)]
        scope: Option<String>,
    }
    let request: DeviceRequest = form(&body)?;
    if !client(&app, &request.client_id).is_some_and(|client| client.device) {
        return Err(refusal("unauthorized_client"));
    }
    let scope = scopes(request.scope.as_deref()).ok_or(refusal("invalid_scope"))?;
    let (id, user_code) = show_code(&app, address, request.client_id, scope, None).await?;
    Ok(Json(code_shown(&app, &id, &user_code)))
}

/// Keep a request that a person answers with the code it shows.  Returns what
/// the device asks with and the code.
async fn show_code(
    app: &Tenant,
    client: ClientAddress,
    client_id: String,
    scope: String,
    join: Option<Join>,
) -> Result<(String, String), Refusal> {
    if !app
        .within_rate("device-sign-in", client, ATTEMPTS_PER_WINDOW)
        .await?
    {
        return Err(Refusal(StatusCode::TOO_MANY_REQUESTS, "slow_down"));
    }
    let id = random_id();
    let now = Utc::now().timestamp();
    let pointer = UserCode { device: id.clone() };
    let mut user_code = new_user_code();
    while !app
        .store
        .save_new(&user_code, &pointer, Some(DEVICE_SECONDS))
        .await?
    {
        user_code = new_user_code();
    }
    let device = Device {
        client_id,
        scope,
        user_code: user_code.clone(),
        expires_at: now + DEVICE_SECONDS,
        interval: DEVICE_INTERVAL,
        asked_at: 0,
        answer: None,
        signed_in_at: now,
        join,
    };
    app.store.save(&id, &device, Some(DEVICE_SECONDS)).await?;
    Ok((id, user_code))
}

fn code_shown(app: &Tenant, id: &str, user_code: &str) -> Value {
    let address = format!("{}/device", app.origin);
    json!({
        "device_code": id,
        "user_code": user_code,
        "verification_uri": address,
        "verification_uri_complete": format!("{address}?user_code={user_code}"),
        "expires_in": DEVICE_SECONDS,
        "interval": DEVICE_INTERVAL,
    })
}

/// A device that wants an address asks for a person's approval.
async fn ask_to_join(
    State(app): AppState,
    Extension(client): Extension<ClientAddress>,
    body: Bytes,
) -> Result<Json<Value>, Response> {
    let request: JoinRequest =
        serde_json::from_slice(&body).map_err(|_| join::problem("the request cannot be read"))?;
    let join = Join::check(request).map_err(|problem| join::problem(&problem))?;
    let adapter = app.adapter.as_ref();
    if adapter.is_some_and(|adapter| adapter.keeps_name(&join.name)) {
        return Err(join::problem(
            "names of this form are given out by the server; choose another with --name",
        ));
    }
    let fingerprint = join.fingerprint.clone();
    let shown = show_code(&app, client, String::new(), String::new(), Some(join)).await;
    let (id, user_code) = shown.map_err(IntoResponse::into_response)?;
    let mut shown = code_shown(&app, &id, &user_code);
    shown["fingerprint"] = fingerprint.into();
    Ok(Json(shown))
}

/// Authorize a native device directly through the host's trusted policy.
/// This path never creates or approves a passkey device-code request.
async fn ask_native_to_join(
    State(app): AppState,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<JoinAnswer>, Response> {
    let Some(adapter) = app.adapter.as_ref() else {
        return Err(native_enrollment_disabled());
    };
    let Some(policy) = adapter.native_enrollment_policy() else {
        return Err(native_enrollment_disabled());
    };
    let Some(bearer) = native_bearer(&headers) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_token" })),
        )
            .into_response());
    };
    let request: JoinRequest = serde_json::from_slice(&body)
        .map_err(|_| join::problem("the request cannot be read").into_response())?;
    let join = Join::check(request).map_err(|problem| join::problem(&problem).into_response())?;
    if adapter.keeps_name(&join.name) {
        return Err(join::problem(
            "names of this form are given out by the server; choose another with --name",
        )
        .into_response());
    }

    let authorization = match policy
        .authorize(bearer, join.native_enrollment_request())
        .await
    {
        Ok(authorization) => authorization,
        Err(crate::adapter::NativeEnrollmentError::Rejected) => {
            return Err(native_policy_error(
                crate::adapter::NativeEnrollmentError::Rejected,
            ));
        }
        Err(crate::adapter::NativeEnrollmentError::Unavailable) => {
            return Err(native_policy_error(
                crate::adapter::NativeEnrollmentError::Unavailable,
            ));
        }
    };

    let trusted_issuer = policy.trusted_issuer();
    if trusted_issuer.is_empty()
        || trusted_issuer == passkeys::ISSUER
        || authorization.person.issuer != trusted_issuer
        || authorization.person.seen_at <= 0
        || !join.matches_native_authorization(&authorization)
        || !app.identity.admits(&authorization.person)
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "access_denied" })),
        )
            .into_response());
    }

    // Native enrollment may use only an already remembered, currently allowed
    // non-passkey identity. Do not call `remember` here: doing so could restore
    // a person that was signed out, revoked, or forgotten after this bearer
    // was issued.
    let account = app.identity.account_of(&authorization.person);
    let current = app
        .identity
        .person(&account)
        .await
        .map_err(|error| Refusal::from(error).into_response())?;
    let Some(current) = current else {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "access_denied" })),
        )
            .into_response());
    };
    if current.issuer != trusted_issuer
        || current.subject != authorization.person.subject
        || !app.identity.admits(&current)
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "access_denied" })),
        )
            .into_response());
    }
    let allowed = app
        .identity
        .is_allowed_since(&account, authorization.person.seen_at)
        .await
        .map_err(|error| Refusal::from(error).into_response())?;
    if !allowed {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "access_denied" })),
        )
            .into_response());
    }

    match join
        .reserve(&app, &account)
        .await
        .map_err(|error| Refusal::from(error).into_response())?
    {
        Ok(()) => Ok(Json(JoinAnswer::Approved {
            token: app.connector_token(join.device),
            hostname: app.public_host(&join.name),
        })),
        Err(problem) => Ok(Json(JoinAnswer::Refused { problem })),
    }
}

fn native_bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.is_empty()
        || token.len() > 8192
        || token.contains(',')
        || token.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return None;
    }
    Some(token)
}

fn native_enrollment_disabled() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": "native_enrollment_disabled" })),
    )
        .into_response()
}

fn native_policy_error(error: crate::adapter::NativeEnrollmentError) -> Response {
    let (status, code) = match error {
        crate::adapter::NativeEnrollmentError::Rejected => {
            (StatusCode::UNAUTHORIZED, "invalid_token")
        }
        crate::adapter::NativeEnrollmentError::Unavailable => {
            (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
    };
    (status, Json(json!({ "error": code }))).into_response()
}

/// Give a device that was approved its address, once.
async fn collect(app: &Tenant, id: &str) -> Result<(), Refusal> {
    let Some(device) = app.store.read::<Device>(id).await? else {
        return Ok(());
    };
    let (Some(join), Some(Answer::Approved(account))) = (device.join, device.answer) else {
        return Ok(());
    };
    // Whoever approved it may have been put out since.
    let identity = &app.identity;
    let answer = if identity
        .is_allowed_since(&account, device.signed_in_at)
        .await?
    {
        match join.reserve(app, &account).await? {
            Ok(()) => Answer::Joined(account),
            Err(problem) => Answer::Refused(problem),
        }
    } else {
        Answer::Denied
    };
    let now = Utc::now().timestamp();
    app.store
        .change(id, |device: &mut Device| {
            if !matches!(device.answer, Some(Answer::Approved(_))) || device.expires_at <= now {
                return (Change::Keep, ());
            }
            device.answer = Some(answer.clone());
            (Change::Write(device.expires_at - now), ())
        })
        .await?;
    Ok(())
}

/// The device asks what the person said.
async fn join_result(State(app): AppState, body: Bytes) -> Result<Response, Refusal> {
    #[derive(Deserialize)]
    struct Question {
        device_code: String,
    }
    let question: Question =
        serde_json::from_slice(&body).map_err(|_| refusal("invalid_request"))?;
    collect(&app, &question.device_code).await?;
    let now = Utc::now().timestamp();
    let answer = app
        .store
        .change(&question.device_code, |device: &mut Device| {
            let Some(join) = &device.join else {
                return (Change::Keep, JoinAnswer::Expired);
            };
            if device.expires_at <= now {
                return (Change::Delete, JoinAnswer::Expired);
            }
            let answer = match &device.answer {
                // Approved since the look above, or not to be had just now.
                None | Some(Answer::Approved(_)) => JoinAnswer::Pending,
                // It stays until it runs out: the device may not have got it.
                Some(Answer::Joined(_)) => JoinAnswer::Approved {
                    token: app.connector_token(join.device),
                    hostname: app.public_host(&join.name),
                },
                Some(Answer::Denied) => JoinAnswer::Denied,
                Some(Answer::Refused(problem)) => JoinAnswer::Refused {
                    problem: problem.clone(),
                },
            };
            (Change::Keep, answer)
        })
        .await?;
    let answer = answer.unwrap_or(JoinAnswer::Expired);
    let reason = match &answer {
        JoinAnswer::Pending | JoinAnswer::Approved { .. } => None,
        JoinAnswer::Denied => Some(Reason::SaidNo),
        JoinAnswer::Refused { .. } => Some(Reason::NoAddress),
        JoinAnswer::Expired => Some(Reason::Ended),
    };
    Ok(because(reason, Json(answer)))
}

fn new_user_code() -> String {
    let random = uuid::Uuid::new_v4().as_u128();
    let base = USER_CODE_ALPHABET.len() as u128;
    // The bits of a UUID that are fixed are above the ones used here.
    let mut rest = (random & ((1 << 62) - 1)) | ((random >> 80) << 62);
    let mut code = String::with_capacity(9);
    for at in 0..8 {
        if at == 4 {
            code.push('-');
        }
        code.push(char::from(
            USER_CODE_ALPHABET[usize::try_from(rest % base).unwrap_or(0)],
        ));
        rest /= base;
    }
    code
}

/// A code as it was shown, however it was typed.
fn read_user_code(typed: &str) -> Option<String> {
    let letters: String = typed
        .chars()
        .filter(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (letters.len() == 8).then(|| format!("{}-{}", &letters[..4], &letters[4..]))
}

#[derive(Deserialize)]
struct DeviceForm {
    #[serde(default)]
    user_code: String,
}

async fn device_page(query: Result<Query<DeviceForm>, QueryRejection>) -> Response {
    let typed = query.map(|Query(form)| form.user_code).unwrap_or_default();
    code_page(&read_user_code(&typed).unwrap_or_default(), None)
}

fn code_page(user_code: &str, problem: Option<&str>) -> Response {
    let problem = problem
        .map(|problem| format!("<p><b>{}</b></p>", escape(problem)))
        .unwrap_or_default();
    Page {
        title: "Sign a machine in",
        body: format!(
            "{problem}<p>Enter the code that the terminal of the machine shows.</p>\
             <form method=\"post\" action=\"/device\"><input type=\"text\" name=\"user_code\" \
             value=\"{}\" autocomplete=\"off\" autocapitalize=\"characters\" spellcheck=\"false\" \
             aria-label=\"Code\" required><div class=\"actions\">\
             <button class=\"main\">Go on</button></div></form>",
            escape(user_code)
        ),
        ..Page::default()
    }
    .into_response()
}

async fn device_submit(
    State(app): AppState,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    Form(form): Form<DeviceForm>,
) -> Response {
    if !is_own_form(&app, &headers) {
        return try_again();
    }
    let unknown = || {
        let page = code_page("", Some("That code is not known here, or it has run out."));
        because(Reason::UnknownCode, page)
    };
    let Some(user_code) = read_user_code(&form.user_code) else {
        return unknown();
    };
    let found = async {
        if !app
            .within_rate("user-code", client, USER_CODES_PER_WINDOW)
            .await?
        {
            return Ok(Err(too_many()));
        }
        let Some(pointer) = app.store.read::<UserCode>(&user_code).await? else {
            return Ok(Err(unknown()));
        };
        let device = app.store.read::<Device>(&pointer.device).await?;
        Ok::<_, StoreError>(match device {
            Some(device) if device.answer.is_none() => {
                Ok((pointer.device, device.client_id, device.join))
            }
            _ => Err(unknown()),
        })
    };
    let (id, client_id, join) = match found.await {
        Ok(Ok(found)) => found,
        Ok(Err(response)) => return response,
        Err(error) => return store_failed(&error),
    };
    let purpose = Purpose::Device {
        id,
        user_code,
        client_id,
        join,
    };
    let browser = this_browser(&headers);
    if app.passkeys.is_some() {
        return passkey::ask(&app, &browser, purpose, None, None).await;
    }
    match send_to_provider(&app, &browser, purpose, None).await {
        Ok(url) => {
            // A redirect would hold the provider's own redirects to this
            // page's form policy.
            let page = Page {
                title: "Sign in",
                body: format!(
                    "<p><a class=\"button main\" href=\"{}\">Go on to {}</a></p>",
                    escape(&url),
                    escape(&provider_name(&app))
                ),
                go_on_to: Some(&url),
                ..Page::default()
            };
            with_cookie(page.into_response(), &browser)
        }
        Err(response) => response,
    }
}

/// Trade a code for the account it was given for, and leave no sign-in.
pub(crate) async fn grant_of_code(
    app: &Tenant,
    code: String,
    client_id: &str,
    redirect_uri: String,
    code_verifier: String,
) -> Result<Option<Grant>, AccessError> {
    let request = TokenRequest {
        grant_type: String::new(),
        client_id: client_id.to_owned(),
        code,
        redirect_uri,
        code_verifier,
        refresh_token: String::new(),
        device_code: String::new(),
    };
    match redeem_code(app, &request).await {
        Ok((issued, _)) => {
            app.identity.grants().revoke(&issued.access_token).await?;
            Ok(Some(issued.grant))
        }
        Err(Refusal(status, _)) if status.is_server_error() => Err(AccessError::Store),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loopback_port_is_free_and_nothing_else() {
        let at = AnswerAt::Loopback {
            host: "127.0.0.1",
            path: "/callback",
        };
        assert!(at.allows("http://127.0.0.1:34338/callback"));
        for other in [
            "http://127.0.0.1/callback",
            "http://127.0.0.1:/callback",
            "http://127.0.0.1:99999/callback",
            concat!("http://127.0.0.1:80", "@evil.test/callback"),
            "http://127.0.0.1:80/x/callback",
            "http://127.0.0.1:80/callback?x=1",
            "http://localhost:80/callback",
            "https://127.0.0.1:80/callback",
        ] {
            assert!(!at.allows(other), "{other}");
        }
        let at = AnswerAt::Exactly("app:/done".to_owned());
        assert!(at.allows("app:/done") && !at.allows("app:/done#x"));
    }

    #[test]
    fn a_code_is_read_however_it_was_typed() {
        let code = new_user_code();
        assert_eq!(code.len(), 9);
        let typed = code.replace('-', " ").to_lowercase();
        assert_eq!(read_user_code(&typed), Some(code.clone()));
        assert_ne!(code, new_user_code());
        assert_eq!(read_user_code("BCDF"), None);
        assert_eq!(read_user_code("éééé-BCDF"), None);
    }

    #[test]
    fn a_scope_is_known_or_refused() {
        assert_eq!(scopes(None).unwrap(), SCOPES.join(" "));
        assert_eq!(scopes(Some("email openid email")).unwrap(), "openid email");
        assert!(scopes(Some("openid admin")).is_none());
    }

    #[test]
    fn native_enrollment_rejects_missing_or_ambiguous_bearers() {
        let mut headers = HeaderMap::new();
        assert!(native_bearer(&headers).is_none());
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert!(native_bearer(&headers).is_none());
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer one"),
        );
        headers.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer two"),
        );
        assert!(native_bearer(&headers).is_none());
    }

    #[test]
    fn native_enrollment_refuses_by_default_and_rejects_policy_auth() {
        struct DefaultOpened;
        impl crate::adapter::Opened for DefaultOpened {
            fn welcome(&self) -> String {
                String::new()
            }

            fn router(&self, _tenant: &Arc<Tenant>) -> Result<Router, String> {
                Ok(Router::new())
            }
        }

        assert!(crate::adapter::Opened::native_enrollment_policy(&DefaultOpened).is_none());
        assert_eq!(native_enrollment_disabled().status(), StatusCode::FORBIDDEN);
        assert_eq!(
            native_policy_error(crate::adapter::NativeEnrollmentError::Rejected).status(),
            StatusCode::UNAUTHORIZED
        );
    }
}
