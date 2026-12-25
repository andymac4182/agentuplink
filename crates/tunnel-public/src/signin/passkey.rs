//! The pages of a tenant's own passkeys.
//!
//! ```text
//! /oauth/authorize or /device -> asked for a passkey -> /oauth/passkey -> consent
//! /passkey#SECRET -> POST /passkey -> asked to make one -> POST /passkey/add
//! ```
//!
//! What a browser needs to know is in the page, and its answer comes back in
//! a form, so these have the same rules as every other form: this very
//! origin, the browser that was asked, once.

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Form, Router,
    extract::State,
    middleware::map_response,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use http::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;
use webauthn_rs::prelude::{DiscoverableAuthentication, PasskeyRegistration, WebauthnError};

use super::{
    ATTEMPT_SECONDS, ATTEMPTS_PER_WINDOW, AppState, Purpose, alone, is_own_form, is_same_browser,
    not_let_in, now, provider_name, send_to_provider, store_failed, this_browser, too_many,
    try_again, unavailable, with_cookie,
};
use crate::{
    digest::{base64url, sha256},
    grants::random_id,
    pages::{INVITATION_SCRIPT, PASSKEY_SCRIPT, Page, escape, message},
    passkeys::{Passkeys, Refused},
    refusals::{Reason, because},
    store::{Record, StoreError},
    tenant::{ClientAddress, Tenant},
};

/// How long the page waits for the provider beside the passkeys.
const PROVIDER_WAIT: Duration = Duration::from_secs(2);

/// A browser that was asked for a passkey.
#[derive(Deserialize, Serialize)]
struct Challenged {
    browser: String,
    state: DiscoverableAuthentication,
    purpose: Purpose,
    /// What the app wants of the provider, for when that is asked again.
    prompt: Option<String>,
}

/// A browser that was asked to make one.
#[derive(Deserialize, Serialize)]
struct Offered {
    browser: String,
    state: PasskeyRegistration,
    person: Uuid,
    /// The invitation's digest.
    invitation: String,
}

/// What a browser is asked with, for that browser alone.
trait Question: Record {
    fn browser(&self) -> &str;
}

impl Record for Challenged {
    const KIND: &'static str = "passkey-asked";
}
impl Record for Offered {
    const KIND: &'static str = "passkey-offered";
}
impl Question for Challenged {
    fn browser(&self) -> &str {
        &self.browser
    }
}
impl Question for Offered {
    fn browser(&self) -> &str {
        &self.browser
    }
}

pub(super) fn routes() -> Router<Arc<Tenant>> {
    Router::new().route("/oauth/passkey", post(answer)).merge(
        Router::new()
            .route("/passkey", get(invitation).post(accept))
            .route("/passkey/add", post(add))
            .layer(map_response(alone)),
    )
}

fn passkeys(app: &Tenant) -> Result<&Passkeys, Response> {
    app.passkeys
        .as_ref()
        .ok_or_else(|| StatusCode::NOT_FOUND.into_response())
}

fn cannot_ask(error: &WebauthnError) -> Response {
    tracing::warn!("public: passkeys: {error}");
    unavailable()
}

/// A form the script on its page completes.
fn passkey_form(action: &str, does: &str, options: &Value, id: &str, buttons: &str) -> String {
    format!(
        "<form method=\"post\" action=\"{action}\" id=\"passkey\" data-does=\"{does}\" \
         data-options=\"{}\"><input type=\"hidden\" name=\"id\" value=\"{id}\">\
         <input type=\"hidden\" name=\"credential\" value=\"\"><div class=\"actions\">{buttons}\
         </div></form><p id=\"problem\" role=\"alert\"></p>\
         <noscript><p>A passkey needs JavaScript.</p></noscript>",
        escape(&options.to_string())
    )
}

fn say(problem: Option<&str>) -> String {
    problem
        .map(|problem| format!("<p><b>{}</b></p>", escape(problem)))
        .unwrap_or_default()
}

/// The page that signs people in with a passkey, or leads to the provider if
/// the tenant has one too.
pub(super) async fn ask(
    app: &Tenant,
    browser: &str,
    purpose: Purpose,
    prompt: Option<&str>,
    problem: Option<&str>,
) -> Response {
    let passkeys = match passkeys(app) {
        Ok(passkeys) => passkeys,
        Err(response) => return response,
    };
    let mut buttons = "<button class=\"main\">Use a passkey</button>".to_owned();
    if app.provider.is_some() {
        // Without its answer soon there is still the passkey.
        let url = send_to_provider(app, browser, purpose.clone(), prompt);
        if let Ok(Ok(url)) = tokio::time::timeout(PROVIDER_WAIT, url).await {
            buttons += &format!(
                "<a class=\"button\" href=\"{}\">Go on to {}</a>",
                escape(&url),
                escape(&provider_name(app))
            );
        }
    }
    let (options, state) = match passkeys.ask() {
        Ok(asked) => asked,
        Err(error) => return cannot_ask(&error),
    };
    let id = random_id();
    let challenged = Challenged {
        browser: base64url(&sha256(browser.as_bytes())),
        state,
        purpose,
        prompt: prompt.map(str::to_owned),
    };
    let saved = app.store.save(&id, &challenged, Some(ATTEMPT_SECONDS));
    if let Err(error) = saved.await {
        return store_failed(&error);
    }
    let page = Page {
        title: "Sign in",
        body: format!(
            "{}<p>Sign in to <b>{}</b>.</p>{}",
            say(problem),
            escape(&app.settings.name),
            passkey_form("/oauth/passkey", "get", &options, &id, &buttons)
        ),
        script: Some(PASSKEY_SCRIPT),
        ..Page::default()
    };
    with_cookie(page.into_response(), browser)
}

#[derive(Deserialize)]
struct PasskeyForm {
    id: String,
    #[serde(default)]
    credential: String,
}

fn log(app: &Tenant, what: &str, refused: &Refused) {
    tracing::warn!("public: {}: {what}: {refused}", app.settings.label);
}

/// Take what a browser was asked with, once, if this is that browser.
async fn asked<Q: Question>(
    app: &Tenant,
    client: ClientAddress,
    headers: &HeaderMap,
    id: &str,
) -> Result<Q, Response> {
    if !is_own_form(app, headers) {
        return Err(try_again());
    }
    let found = async {
        if !app
            .within_rate("passkey", client, ATTEMPTS_PER_WINDOW)
            .await?
        {
            return Ok(Err(too_many()));
        }
        let question = app.store.take::<Q>(id).await?;
        Ok::<_, StoreError>(
            question
                .filter(|question| is_same_browser(headers, question.browser()))
                .ok_or_else(try_again),
        )
    };
    found
        .await
        .unwrap_or_else(|error| Err(store_failed(&error)))
}

async fn answer(
    State(app): AppState,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    Form(form): Form<PasskeyForm>,
) -> Response {
    let passkeys = match passkeys(&app) {
        Ok(passkeys) => passkeys,
        Err(response) => return response,
    };
    let challenged = match asked::<Challenged>(&app, client, &headers, &form.id).await {
        Ok(challenged) => challenged,
        Err(response) => return response,
    };
    // Before the passkey is looked at: whoever is put out from here on is.
    let at = now();
    let person = match passkeys.person(&form.credential, &challenged.state).await {
        Ok(Ok(person)) => person,
        Ok(Err(refused)) => {
            log(&app, "sign-in", &refused);
            let page = ask(
                &app,
                &this_browser(&headers),
                challenged.purpose,
                challenged.prompt.as_deref(),
                Some("That passkey is not known here, or it could not be checked."),
            )
            .await;
            return because(Reason::PasskeyRefused, page);
        }
        Err(error) => return store_failed(&error),
    };
    if !app.identity.admits(&person) {
        return not_let_in(&app, &person, challenged.purpose).await;
    }
    super::ask(&app, person, challenged.browser, challenged.purpose, at).await
}

/// Where an invitation leads.  What makes it one follows the `#`, which no
/// server sees, nor whoever only looks at the link.
async fn invitation(State(app): AppState) -> Response {
    if let Err(response) = passkeys(&app) {
        return response;
    }
    Page {
        title: "Add a passkey",
        body: "<form method=\"post\" action=\"/passkey\" id=\"invitation\">\
               <input type=\"hidden\" name=\"secret\" value=\"\"></form>\
               <p>This page needs JavaScript and the whole link you were given.</p>"
            .to_owned(),
        script: Some(INVITATION_SCRIPT),
        ..Page::default()
    }
    .into_response()
}

#[derive(Deserialize)]
struct Acceptance {
    secret: String,
}

fn not_invited() -> Response {
    let page = message(
        StatusCode::BAD_REQUEST,
        "This invitation has ended",
        "It was used, a newer one replaced it, or it is older than an hour. If you added a passkey, sign in with it. Otherwise ask whoever runs this server for another invitation.",
    );
    because(Reason::InvitationEnded, page)
}

async fn accept(
    State(app): AppState,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    Form(form): Form<Acceptance>,
) -> Response {
    if !is_own_form(&app, &headers) {
        return try_again();
    }
    let passkeys = match passkeys(&app) {
        Ok(passkeys) => passkeys,
        Err(response) => return response,
    };
    let found = async {
        if !app
            .within_rate("passkey", client, ATTEMPTS_PER_WINDOW)
            .await?
        {
            return Ok(Err(too_many()));
        }
        let invitation = passkeys.invitation(&form.secret).await?;
        Ok::<_, StoreError>(invitation.ok_or_else(not_invited))
    };
    match found.await {
        Ok(Ok((person, invitation))) => {
            offer(&app, &this_browser(&headers), person, invitation, None).await
        }
        Ok(Err(response)) => response,
        Err(error) => store_failed(&error),
    }
}

/// The page that asks an invited person to make a passkey.  Nothing is spent
/// until one is made.
async fn offer(
    app: &Tenant,
    browser: &str,
    person: Uuid,
    invitation: String,
    problem: Option<&str>,
) -> Response {
    let passkeys = match passkeys(app) {
        Ok(passkeys) => passkeys,
        Err(response) => return response,
    };
    let member = match passkeys.invited(person, &invitation).await {
        Ok(Some(member)) => member,
        Ok(None) => return not_invited(),
        Err(error) => return store_failed(&error),
    };
    let (options, state) = match passkeys.offer(person, &member) {
        Ok(offered) => offered,
        Err(error) => return cannot_ask(&error),
    };
    let id = random_id();
    let offered = Offered {
        browser: base64url(&sha256(browser.as_bytes())),
        state,
        person,
        invitation,
    };
    let saved = app.store.save(&id, &offered, Some(ATTEMPT_SECONDS));
    if let Err(error) = saved.await {
        return store_failed(&error);
    }
    let button = "<button class=\"main\">Add a passkey</button>";
    let page = Page {
        title: "Add a passkey",
        body: format!(
            "{}<p>Add a passkey for <b>{}</b> on <b>{}</b>. Whoever has it can sign in as \
             them.</p>{}",
            say(problem),
            escape(&member.name),
            escape(&app.settings.name),
            passkey_form("/passkey/add", "create", &options, &id, button)
        ),
        script: Some(PASSKEY_SCRIPT),
        ..Page::default()
    };
    with_cookie(page.into_response(), browser)
}

async fn add(
    State(app): AppState,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    Form(form): Form<PasskeyForm>,
) -> Response {
    let passkeys = match passkeys(&app) {
        Ok(passkeys) => passkeys,
        Err(response) => return response,
    };
    let offered = match asked::<Offered>(&app, client, &headers, &form.id).await {
        Ok(offered) => offered,
        Err(response) => return response,
    };
    let kept = passkeys.keep(
        offered.person,
        &offered.invitation,
        &form.credential,
        &offered.state,
    );
    match kept.await {
        Ok(Ok(())) => message(
            StatusCode::OK,
            "Your passkey is added",
            &format!(
                "Sign in to {} with it, there or in an app. You can close this page.",
                app.origin.trim_start_matches("https://")
            ),
        ),
        Ok(Err(Refused::NotInvited)) => not_invited(),
        Ok(Err(refused)) => {
            log(&app, "invitation", &refused);
            let problem = Some("That passkey could not be checked. Try once more.");
            let browser = this_browser(&headers);
            let page = offer(&app, &browser, offered.person, offered.invitation, problem).await;
            because(Reason::PasskeyRefused, page)
        }
        Err(error) => store_failed(&error),
    }
}
