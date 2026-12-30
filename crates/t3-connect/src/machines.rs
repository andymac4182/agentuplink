//! Cloud machines (docs/cloud-machines.md).  T3 Code's contract knows nothing
//! of them.  An app's request goes on to the machine manager with who asks,
//! which is checked here, and a machine's link is told to it.

use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    body::{Body, Bytes, HttpBody},
    extract::{DefaultBodyLimit, Path, State},
    middleware::from_fn,
    response::{IntoResponse, Response},
    routing::{any, delete, get, post, put},
};
use chrono::{DateTime, Utc};
use http::{HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Limited};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tunnel_public::{
    machines::{Asker, MachinePass, Machines},
    store::Record,
};

use crate::{
    api::{Client, Failure, bearer, finish_machines},
    app::App,
    contract::{activity::is_working, claims::SCOPE_CONNECT, error::ApiError, time::iso},
    link,
    records::{EnvironmentIdentity, EnvironmentOwner},
};

/// As much as the manager takes.
const MAX_BODY: usize = 256 * 1024;
const CHANGES_PER_MINUTE: u32 = 120;

/// What the manager says when it has deleted a machine that had joined.
#[derive(Deserialize)]
struct Ended {
    ended: String,
}

/// What a machine shows for its tokens.
#[derive(Deserialize)]
struct Shown {
    ticket: String,
}

/// As much as Anthropic takes in one request.
const MAX_AI_BODY: usize = 32 * 1024 * 1024;

/// The machine that an environment runs on, by the environment's identity.
#[derive(Deserialize, Serialize)]
struct RunsOn {
    machine: String,
}

impl Record for RunsOn {
    const KIND: &'static str = "runs-on-machine";
}

/// The environment that showed a machine's pass first, by the machine.
#[derive(Deserialize, Eq, PartialEq, Serialize)]
struct Joined {
    identity: String,
}

impl Record for Joined {
    const KIND: &'static str = "machine-joined";
}

pub(crate) fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/v1/machine-options", get(pass_on))
        .route("/v1/machine-size", post(pass_on))
        .route("/v1/machines", get(pass_on).post(pass_on))
        .route("/v1/machines/changes", get(pass_on))
        .route("/v1/machines/{machine}", delete(one))
        .route("/v1/machines/{machine}/pause", post(one))
        .route("/v1/machines/{machine}/resume", post(one))
        .route("/v1/machines/{machine}/extend", post(one))
        .route("/v1/machines/{machine}/setup", post(one))
        .route("/v1/unknown-machines", get(pass_on))
        .route("/v1/unknown-machines/{machine}", delete(one))
        .route("/v1/unknown-machines/{machine}/keep", post(one))
        .route("/v1/machine-settings", get(pass_on).put(pass_on))
        .route("/v1/machine-provider", put(pass_on).delete(pass_on))
        .route(
            "/v1/machine-github",
            get(pass_on).put(pass_on).delete(pass_on),
        )
        .route("/v1/machine-ai-keys/{provider}", put(ai_key).delete(ai_key))
        .route("/v1/machine-ended", post(ended))
        .route("/v1/machine-access", post(access))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(from_fn(finish_machines))
        // An answer goes on for minutes, and no browser asks for one.
        .route("/v1/machine-ai/{*path}", any(ai))
}

fn refusal(status: StatusCode, error: &str, message: &str) -> Response {
    let body = json!({ "error": error, "message": message });
    (status, Json(body)).into_response()
}

async fn nothing() -> Response {
    refusal(StatusCode::NOT_FOUND, "not_found", "There is nothing here.")
}

fn manager(app: &App) -> Option<&Machines> {
    app.service.machines.as_ref().filter(|it| it.has_manager())
}

async fn one(
    state: State<Arc<App>>,
    client: Client,
    Path(machine): Path<String>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Result<Response, Failure> {
    // As the manager writes them, so that no path leads anywhere else.
    if machine.len() != 20 || !machine.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(nothing().await);
    }
    pass_on(state, client, method, uri, body).await
}

async fn ai_key(
    state: State<Arc<App>>,
    client: Client,
    Path(provider): Path<String>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Result<Response, Failure> {
    let plain = |it: u8| it.is_ascii_lowercase() || it.is_ascii_digit() || it == b'-';
    if !provider.bytes().all(plain) {
        return Ok(nothing().await);
    }
    pass_on(state, client, method, uri, body).await
}

async fn pass_on(
    State(app): State<Arc<App>>,
    client: Client,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Result<Response, Failure> {
    client.require(SCOPE_CONNECT)?;
    let (Some(settings), Some(manager)) = (&app.settings.machines, manager(&app)) else {
        return Ok(nothing().await);
    };
    let account = &client.user_id;
    let reads = method == Method::GET;
    let within = reads
        || app
            .store
            .within_rate("machine-changes", account, CHANGES_PER_MINUTE, 60)
            .await
            .map_err(ApiError::from)?;
    if !within {
        return Ok(refusal(
            StatusCode::TOO_MANY_REQUESTS,
            "unavailable",
            "Too many requests. Try again in a minute.",
        ));
    }
    let asker = Asker {
        tenant: app.id,
        origin: &app.origin,
        account,
        admin: app.identity.is_named(account, &settings.admins).await?,
    };
    let target = uri.path_and_query().map_or(uri.path(), |it| it.as_str());
    Ok(answer_of(manager, asker, method, target, body).await)
}

async fn answer_of(
    manager: &Machines,
    asker: Asker<'_>,
    method: Method,
    target: &str,
    body: Bytes,
) -> Response {
    let (status, body) = match manager.ask(asker, method, target, body).await {
        // It would be about the relay's secret, and sign the app out.
        Ok((StatusCode::UNAUTHORIZED, _)) => {
            tracing::warn!("t3-connect: the machine manager does not know this relay's secret");
            return unavailable();
        }
        Ok(answer) => answer,
        Err(error) => {
            tracing::warn!("t3-connect: {error}");
            return unavailable();
        }
    };
    let json = HeaderValue::from_static("application/json");
    (status, [(header::CONTENT_TYPE, json)], body).into_response()
}

fn unavailable() -> Response {
    refusal(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "Cloud machines cannot be reached now. Try again.",
    )
}

/// Tell the manager something about a machine.
async fn report(app: &App, account: &str, machine: &str, what: &Value) -> Result<(), String> {
    let Some(manager) = manager(app) else {
        return Ok(());
    };
    let asker = Asker {
        tenant: app.id,
        origin: &app.origin,
        account,
        admin: false,
    };
    let target = format!("/internal/machines/{machine}/report");
    let body = what.to_string().into();
    match manager.ask(asker, Method::POST, &target, body).await {
        Ok((status, _)) if status.is_success() => Ok(()),
        // It is gone, and there is nobody to tell.
        Ok((StatusCode::NOT_FOUND, _)) => Ok(()),
        Ok((status, _)) => Err(format!("the machine manager answered {status}")),
        Err(error) => Err(error.to_string()),
    }
}

/// A machine showed its pass.  `false` if another key showed it before.  Can
/// be repeated by the same one, when something after it failed.
pub(crate) async fn join(
    app: &App,
    pass: &MachinePass,
    identity: EnvironmentIdentity<'_>,
    now: DateTime<Utc>,
) -> Result<bool, ApiError> {
    let digest = identity.digest();
    let joined = Joined {
        identity: digest.clone(),
    };
    // As long as the pass could be shown.
    let seconds = (pass.expires_at - now.timestamp()).max(1);
    let is_first = app
        .store
        .save_new(&pass.machine, &joined, Some(seconds))
        .await?;
    if !is_first && app.store.read::<Joined>(&pass.machine).await? != Some(joined) {
        return Ok(false);
    }
    let runs_on = RunsOn {
        machine: pass.machine.clone(),
    };
    app.store.save(&digest, &runs_on, None).await?;
    // So that an app can open the machine from its list.
    let what = json!({ "environmentId": identity.environment_id });
    report(app, &pass.account, &pass.machine, &what)
        .await
        .map_err(|error| {
            tracing::warn!("t3-connect: a machine that joins: {error}");
            ApiError::Upstream
        })?;
    Ok(true)
}

/// The machine that an environment runs on, if it is one of the manager's.
pub(crate) async fn runs_on(app: &App, identity: EnvironmentIdentity<'_>) -> Option<String> {
    manager(app)?;
    let found = app.store.read::<RunsOn>(&identity.digest()).await;
    found
        .inspect_err(|error| tracing::warn!("t3-connect: {error}"))
        .ok()
        .flatten()
        .map(|it| it.machine)
}

/// An environment said what its agents do.  A machine on which one works is
/// not idle.
pub(crate) async fn worked(app: Arc<App>, owner: EnvironmentOwner) {
    let identity = EnvironmentIdentity {
        environment_id: &owner.environment_id,
        public_key: &owner.public_key,
    };
    let Some(machine) = runs_on(&app, identity).await else {
        return;
    };
    let told = match app.store.activity([identity]).await {
        Ok(states) => {
            let what = json!({ "busy": is_working(&states, Utc::now()) });
            report(&app, &owner.user_id, &machine, &what).await
        }
        Err(error) => Err(error.to_string()),
    };
    if let Err(error) = told {
        tracing::warn!("t3-connect: a machine at work: {error}");
    }
}

/// Take a machine that no longer exists off its person's list.  The manager
/// comes in by the front door, so it signs what it says.
async fn ended(State(app): State<Arc<App>>, body: Bytes) -> Result<Response, Failure> {
    let said = serde_json::from_slice::<Ended>(&body).ok().and_then(|it| {
        let machines = app.service.machines.as_ref()?;
        machines.read_ended(&app.origin, &it.ended, Utc::now().timestamp())
    });
    let Some(said) = said else {
        return Ok(refusal(
            StatusCode::FORBIDDEN,
            "forbidden",
            "This is not the machine manager.",
        ));
    };
    let account = app.store.account(&said.account).await;
    let account = account.map_err(ApiError::from)?;
    if let Some(environment) = account.environments.get(&said.environment) {
        let identity = EnvironmentIdentity {
            environment_id: &said.environment,
            public_key: &environment.public_key,
        };
        // Someone may have linked another host under this id since.
        if runs_on(&app, identity).await == Some(said.machine) {
            let linked_at = iso(environment.linked_at);
            link::unlink(&app, &said.account, &said.environment, Some(&linked_at)).await?;
        }
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// A machine swaps a ticket for its tokens.  Nobody is signed
/// in: the manager signed the ticket, gave it to that machine and takes it once.
async fn access(State(app): State<Arc<App>>, body: Bytes) -> Response {
    let shown = serde_json::from_slice::<Shown>(&body).ok().and_then(|it| {
        let machines = app.service.machines.as_ref()?;
        machines.read_access(&app.origin, &it.ticket, Utc::now().timestamp())
    });
    let (Some(shown), Some(manager)) = (shown, manager(&app)) else {
        return refusal(
            StatusCode::FORBIDDEN,
            "forbidden",
            "This ticket is not good, or not any more.",
        );
    };
    let asker = Asker {
        tenant: app.id,
        origin: &app.origin,
        account: &shown.account,
        admin: false,
    };
    let target = format!("/internal/machines/{}/access", shown.machine);
    let body = json!({ "ticket": shown.ticket }).to_string().into();
    answer_of(manager, asker, Method::POST, &target, body).await
}

/// A machine's agent asks an AI provider something.  The manager puts the
/// customer's own key to it, which no machine ever gets.
async fn ai(
    State(app): State<Arc<App>>,
    Path(path): Path<String>,
    request: Request<Body>,
) -> Response {
    let token = bearer(request.headers()).ok().and_then(|token| {
        let machines = app.service.machines.as_ref()?;
        machines.read_ai(&app.origin, token, Utc::now().timestamp())
    });
    let (Some(token), Some(manager)) = (token, manager(&app)) else {
        read_out(request.into_body()).await;
        // Claude Code asks for another token then, and tries again.
        return ai_refusal(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "This machine's token is not good, or not any more.",
        );
    };
    let plain = |it: u8| it.is_ascii_alphanumeric() || b"/-_.".contains(&it);
    if !path.bytes().all(plain)
        || path
            .split('/')
            .any(|it| it.is_empty() || it.starts_with('.'))
    {
        return ai_refusal(
            StatusCode::NOT_FOUND,
            "not_found_error",
            "There is nothing here.",
        );
    }
    let asker = Asker {
        tenant: app.id,
        origin: &app.origin,
        account: &token.account,
        admin: false,
    };
    let query = request
        .uri()
        .query()
        .map_or(String::new(), |it| format!("?{it}"));
    let target = format!("/internal/machines/{}/ai/{path}{query}", token.machine);
    let (parts, body) = request.into_parts();
    let asks = parts.method == Method::POST;
    // Nothing says where such a body ends on its way to the provider, and what
    // follows it there would pass for someone else's request.
    if !asks && !body.is_end_stream() {
        read_out(body).await;
        return ai_refusal(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "There can be nothing in this request.",
        );
    }
    let body = if asks { body } else { Body::empty() };
    let mut passed = Request::new(Limited::new(body, MAX_AI_BODY));
    *passed.method_mut() = parts.method;
    *passed.uri_mut() = match target.parse() {
        Ok(target) => target,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    *passed.headers_mut() = parts
        .headers
        .into_iter()
        .filter_map(|(name, value)| name.map(|name| (name, value)))
        .filter(|(name, _)| goes_to_ai(name.as_str()))
        .collect();
    match manager.stream(asker, token.run, passed).await {
        Ok(answer) => answer.map(Body::new),
        Err(error) => {
            tracing::warn!("t3-connect: {error}");
            // Claude Code waits and tries again.
            ai_refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "overloaded_error",
                "The server cannot reach the AI provider now. Try again.",
            )
        }
    }
}

/// Whoever still sends their question does not listen for the answer.
async fn read_out(body: Body) {
    let mut body = Limited::new(body, MAX_AI_BODY);
    let read = async { while let Some(Ok(_)) = body.frame().await {} };
    let _ = tokio::time::timeout(Duration::from_secs(10), read).await;
}

/// Neither the machine's token nor what is about the connection to the relay.
fn goes_to_ai(name: &str) -> bool {
    // How long the body is, hyper says from the body itself.
    matches!(name, "accept" | "content-type" | "user-agent")
        || name.starts_with("anthropic-")
        || name.starts_with("x-claude-code-")
}

/// As Anthropic's API says it, since its own clients read this.
fn ai_refusal(status: StatusCode, kind: &str, message: &str) -> Response {
    let body = json!({ "type": "error", "error": { "type": kind, "message": message } });
    (status, Json(body)).into_response()
}

/// An environment is linked to nobody any more.
pub(crate) async fn unlinked(app: &App, identity: EnvironmentIdentity<'_>) -> Result<(), ApiError> {
    if manager(app).is_some() {
        app.store.forget::<RunsOn>(&identity.digest()).await?;
    }
    Ok(())
}
