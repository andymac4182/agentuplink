//! People a tenant lets in by itself, with a software authenticator that does
//! as a test says.

use std::{collections::BTreeMap, time::Duration};

use futures_util::StreamExt;
use http::{Request, StatusCode, header};
use passkey_authenticator::{Authenticator, UiHint, UserCheck, UserValidationMethod};
use passkey_crypto::AvailableBackend;
use passkey_types::{
    Passkey,
    ctap2::{Aaguid, Ctap2Error, get_assertion, make_credential},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use t3_connect::contract::{
    base64url,
    jwt::{HOST_REQUEST_TYP, decode_unverified},
    sha256,
};
use tokio_tungstenite::tungstenite::Message;
use tunnel_public::store::Record;
use uuid::Uuid;

use crate::{
    addresses::ask,
    failures::{Gate, Redis, until_redis_answers},
    links::{App, WEB_SCOPES, connector, hostname, link},
    sign_in::{Attempt, CLI, DESKTOP, MOBILE, WEB, cookie_of, location, member, sign_in, text},
    support::{Answer, DOMAIN, Deployment, ENVIRONMENT_ID, Host, Tenant},
};

struct Finger {
    verified: bool,
}

#[async_trait::async_trait]
impl UserValidationMethod for Finger {
    type PasskeyItem = Passkey;

    async fn check_user<'a>(
        &self,
        _: UiHint<'a, Passkey>,
        _: bool,
        _: bool,
    ) -> Result<UserCheck, Ctap2Error> {
        Ok(UserCheck {
            presence: true,
            verification: self.verified,
        })
    }

    fn is_presence_enabled(&self) -> bool {
        true
    }

    fn is_verification_enabled(&self) -> Option<bool> {
        Some(true)
    }
}

/// A browser and the one passkey it can use.  Unlike a real one it signs
/// whatever it is told to, for any site.
pub struct Phone {
    passkey: Option<Passkey>,
    counts: bool,
    cookie: String,
    /// Set by a test to lie.
    verified: bool,
    origin: Option<String>,
    site: Option<String>,
    kind: Option<&'static str>,
    challenge: Option<String>,
}

fn unescape(text: &str) -> String {
    text.replace("&quot;", "\"").replace("&amp;", "&")
}

/// What a page asks the browser for.
fn options(page: &Answer) -> Value {
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let text = page.text();
    let options = text.split("data-options=\"").nth(1).expect("options");
    let options = options.split('"').next().expect("an end");
    serde_json::from_str(&unescape(options)).expect("JSON")
}

fn hidden(page: &Answer, name: &str) -> String {
    let text = page.text();
    let field = text.split(&format!("name=\"{name}\" value=\"")).nth(1);
    let value = field.expect("a field").split('"').next();
    value.expect("an end").to_owned()
}

impl Phone {
    fn new() -> Self {
        Self {
            passkey: None,
            counts: false,
            cookie: String::new(),
            verified: true,
            origin: None,
            site: None,
            kind: None,
            challenge: None,
        }
    }

    fn authenticator(&self) -> Authenticator<Option<Passkey>, Finger, AvailableBackend> {
        let finger = Finger {
            verified: self.verified,
        };
        let mut authenticator = Authenticator::new(
            Aaguid::new_empty(),
            self.passkey.clone(),
            finger,
            AvailableBackend,
        );
        authenticator.set_make_credentials_with_signature_counter(self.counts);
        authenticator
    }

    fn client_data(&self, tenant: &Tenant<'_>, kind: &str, options: &Value) -> String {
        let challenge = self.challenge.clone();
        json!({
            "type": self.kind.unwrap_or(kind),
            "challenge": challenge.unwrap_or_else(|| text(options, "challenge")),
            "origin": self.origin.as_ref().unwrap_or(&tenant.relay_url),
            "crossOrigin": false,
        })
        .to_string()
    }

    /// `navigator.credentials.create()` for a page's options.
    async fn make(&mut self, tenant: &Tenant<'_>, page: &Answer) -> String {
        let options = options(page);
        assert_eq!(options["rp"]["id"], tenant.host, "whom the passkey is for");
        assert_eq!(options["authenticatorSelection"]["residentKey"], "required");
        assert_eq!(
            options["authenticatorSelection"]["userVerification"],
            "required"
        );
        let data = self.client_data(tenant, "webauthn.create", &options);
        let mut authenticator = self.authenticator();
        let made = authenticator
            .make_credential(make_credential::Request {
                client_data_hash: sha256(data.as_bytes()).to_vec().into(),
                rp: make_credential::PublicKeyCredentialRpEntity {
                    id: self.site.clone().unwrap_or_else(|| tenant.host.clone()),
                    name: None,
                },
                user: serde_json::from_value(options["user"].clone()).expect("a user"),
                pub_key_cred_params: serde_json::from_value(options["pubKeyCredParams"].clone())
                    .expect("algorithms"),
                exclude_list: None,
                extensions: None,
                options: make_credential::Options {
                    rk: true,
                    up: true,
                    uv: self.verified,
                },
                pin_auth: None,
                pin_protocol: None,
            })
            .await
            .expect("a passkey");
        self.passkey = authenticator.store().clone();
        let id = &self.passkey.as_ref().expect("it is kept").credential_id;
        json!({
            "id": base64url(id), "rawId": base64url(id), "type": "public-key",
            "response": {
                "clientDataJSON": base64url(data.as_bytes()),
                "attestationObject": base64url(&made.as_webauthn_bytes()),
            },
        })
        .to_string()
    }

    /// `navigator.credentials.get()` for a page's options.
    async fn use_it(&mut self, tenant: &Tenant<'_>, page: &Answer) -> String {
        let options = options(page);
        assert_eq!(options["rpId"], tenant.host, "whom the passkey is for");
        assert_eq!(options["userVerification"], "required");
        assert_eq!(options["allowCredentials"], json!([]), "nobody is named");
        let data = self.client_data(tenant, "webauthn.get", &options);
        let mut authenticator = self.authenticator();
        let signed = authenticator
            .get_assertion(get_assertion::Request {
                rp_id: self.site.clone().unwrap_or_else(|| tenant.host.clone()),
                client_data_hash: sha256(data.as_bytes()).to_vec().into(),
                allow_list: None,
                extensions: None,
                options: get_assertion::Options {
                    up: true,
                    uv: self.verified,
                },
                pin_auth: None,
                pin_protocol: None,
            })
            .await
            .expect("an answer");
        self.passkey = authenticator.store().clone();
        let id = signed.credential.expect("which one").id;
        json!({
            "id": base64url(&id), "rawId": base64url(&id), "type": "public-key",
            "response": {
                "clientDataJSON": base64url(data.as_bytes()),
                "authenticatorData": base64url(&signed.auth_data.to_vec()),
                "signature": base64url(&signed.signature),
                "userHandle": base64url(&signed.user.expect("whose").id),
            },
        })
        .to_string()
    }

    /// Follow an invitation up to the page that asks for a passkey.
    async fn open(&mut self, tenant: &Tenant<'_>, link: &str) -> Answer {
        let secret = link.split("/passkey#").nth(1).expect("a link").trim();
        let page = submit(tenant, "", "/passkey", &[("secret", secret)]).await;
        if page.headers.contains_key(header::SET_COOKIE) {
            self.cookie = cookie_of(&page);
        }
        page
    }

    async fn add(&mut self, tenant: &Tenant<'_>, page: &Answer) -> Answer {
        let credential = self.make(tenant, page).await;
        let form = [("id", &*hidden(page, "id")), ("credential", &credential)];
        submit(tenant, &self.cookie, "/passkey/add", &form).await
    }

    /// With a passkey for a person who was invited just now.
    pub async fn invited(tenant: &Tenant<'_>, label: &str, person: &str) -> Self {
        let mut phone = Self::new();
        let page = phone
            .open(tenant, &invite(tenant.deployment, label, person).await)
            .await;
        let added = phone.add(tenant, &page).await;
        assert_eq!(added.status, StatusCode::OK, "{}", added.text());
        assert!(added.text().contains("Your passkey is added"));
        phone
    }

    /// What the server says to the passkey at a sign-in.
    async fn answer(&mut self, tenant: &Tenant<'_>, cookie: &str, page: &Answer) -> Answer {
        let credential = self.use_it(tenant, page).await;
        let form = [("id", &*hidden(page, "id")), ("credential", &credential)];
        submit(tenant, cookie, "/oauth/passkey", &form).await
    }

    pub async fn tries(&mut self, tenant: &Tenant<'_>) -> Answer {
        let (attempt, page) = Attempt::begin_here(tenant, WEB).await;
        self.answer(tenant, &attempt.cookie, &page).await
    }

    pub async fn signs_in(
        &mut self,
        tenant: &Tenant<'_>,
        client: (&'static str, &'static str),
    ) -> Value {
        let (attempt, page) = Attempt::begin_here(tenant, client).await;
        let question = self.answer(tenant, &attempt.cookie, &page).await;
        let code = attempt.agree(&question).await;
        attempt.redeem_at(tenant, &code).await.ok()
    }

    pub async fn session(&mut self, tenant: &Tenant<'_>) -> String {
        text(&self.signs_in(tenant, WEB).await, "access_token")
    }
}

/// A form as a page of the tenant's own sends it.
async fn submit(tenant: &Tenant<'_>, cookie: &str, path: &str, form: &[(&str, &str)]) -> Answer {
    submit_from(tenant, &tenant.relay_url, cookie, path, form).await
}

async fn submit_from(
    tenant: &Tenant<'_>,
    origin: &str,
    cookie: &str,
    path: &str,
    form: &[(&str, &str)],
) -> Answer {
    let request = Request::post(path)
        .header(header::ORIGIN, origin)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    let form = serde_urlencoded::to_string(form).expect("form");
    tenant.send(request, &form).await
}

async fn invite(deployment: &Deployment, label: &str, person: &str) -> String {
    let invited = deployment.operator.invite(label, person, None).await;
    invited.expect("an invitation")
}

/// A tenant's file with passkeys alone.
pub fn file(label: &str) -> String {
    format!(
        "label = \"{label}\"\nname = \"The {label} server\"\n\
         [adapter]\nkind = \"t3-connect\"\nweb_origins = [\"https://app.example.test\"]\n[passkeys]\n"
    )
}

async fn with_passkeys(labels: &[&str]) -> Deployment {
    let deployment = Deployment::empty().await;
    for label in labels {
        deployment.add_file(label, &file(label)).await;
    }
    deployment
}

pub fn is_consent(answer: &Answer) -> bool {
    answer.status == StatusCode::OK && answer.text().contains("action=\"/oauth/consent\"")
}

/// The first passkey `people` names.
pub(super) fn first_passkey(people: &str) -> &str {
    let after = people.split("passkey ").nth(1).expect("a passkey");
    after.split_whitespace().next().expect("an id")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_invited_person_signs_in_everywhere_with_a_passkey() {
    let deployment = with_passkeys(&["home"]).await;
    let home = deployment.tenant("home");
    let mut phone = Phone::invited(&home, "home", "andy").await;

    let mut accounts = Vec::new();
    for client in [WEB, CLI, MOBILE, DESKTOP] {
        let signed_in = phone.signs_in(&home, client).await;
        let identity: Value = decode_unverified(&text(&signed_in, "id_token")).expect("ID token");
        assert_eq!(identity["name"], "andy");
        // What T3 Code's command line prints.
        assert_eq!(identity["preferred_username"], "andy");
        assert!(identity["email"].is_null());
        let session = text(&signed_in, "access_token");
        assert_eq!(home.lists(&session).await, StatusCode::OK);
        assert_eq!(home.account(&session).await, identity["sub"]);
        accounts.push(text(&identity, "sub"));
    }
    let session = phone.session(&home).await;
    App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;

    // Another device of the same person, and a name in another case.
    let mut laptop = Phone::invited(&home, "home", "Andy").await;
    let session = laptop.session(&home).await;
    accounts.push(home.account(&session).await);
    phone.session(&home).await;
    accounts.dedup();
    assert_eq!(accounts.len(), 1, "one person is one account");
    let people = deployment.operator.list_people("home").await;
    let people = people.expect("a list");
    assert_eq!(people.matches("passkey ").count(), 2, "{people}");

    // A machine without a browser, from the phone.
    let client = [("client_id", "t3-code-cli")];
    let device = home.form("/oauth/device_authorization", &client).await.ok();
    let code = text(&device, "user_code");
    let page = submit(&home, "", "/device", &[("user_code", &code)]).await;
    let cookie = cookie_of(&page);
    let question = phone.answer(&home, &cookie, &page).await;
    assert!(is_consent(&question) && question.text().contains(&code));
    let id = hidden(&question, "id");
    let yes = [("id", &*id), ("answer", "yes")];
    let done = submit(&home, &cookie, "/oauth/consent", &yes).await;
    assert!(done.text().contains("The machine is signed in"));
    let poll = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("client_id", "t3-code-cli"),
        ("device_code", &text(&device, "device_code")),
    ];
    let signed_in = home.form("/oauth/token", &poll).await.ok();
    let session = text(&signed_in, "access_token");
    assert_eq!(home.account(&session).await, accounts[0]);

    // The pages run one script each, and nobody may frame them.
    let link = home.get("/passkey").await;
    for page in [&page, &link] {
        let policy = page.headers["content-security-policy"].to_str();
        let policy = policy.expect("text");
        assert!(policy.contains("script-src 'sha256-"), "{policy}");
        assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
        assert!(!policy.contains("unsafe"), "{policy}");
    }
    deployment.stop().await;
}

/// Machines are asked for by address, so an operator can vouch for one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_operator_vouches_for_an_address() {
    let deployment = with_passkeys(&["home"]).await;
    let home = deployment.tenant("home");
    let operator = &deployment.operator;
    let mut phone = Phone::invited(&home, "home", "ann").await;
    let link = operator.invite("home", "ann", Some("Ann@Example.test"));
    let known = link.await.expect("an invitation");
    assert!(known.contains("ann is here already, with 1 passkey"));
    let signed_in = phone.signs_in(&home, WEB).await;
    let identity: Value = decode_unverified(&text(&signed_in, "id_token")).expect("ID token");
    assert_eq!(identity["email"], "ann@example.test");
    assert_eq!(identity["email_verified"], true);

    for (name, email) in [
        ("", None),
        ("<b>", None),
        ("ann\nbob", None),
        ("bob", Some("nowhere")),
    ] {
        assert!(operator.invite("home", name, email).await.is_err());
    }
    assert!(operator.invite("work", "ann", None).await.is_err());
    let people = operator.list_people("home").await.expect("a list");
    assert!(!people.contains("bob"), "{people}");
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_invitation_is_spent_by_one_passkey() {
    let deployment = with_passkeys(&["home"]).await;
    let home = deployment.tenant("home");
    let ended = |answer: &Answer| {
        answer.status == StatusCode::BAD_REQUEST
            && answer.text().contains("This invitation has ended")
    };
    let link = invite(&deployment, "home", "andy").await;
    assert!(!home.get("/passkey").await.text().contains("data-options"));

    // Looking at it, and passkeys that are not what was asked for.
    let mut phone = Phone::new();
    phone.open(&home, &link).await;
    type Lie = fn(&mut Phone);
    let lies: [Lie; 7] = [
        |phone| phone.verified = false,
        |phone| phone.origin = Some(format!("https://{DOMAIN}")),
        |phone| phone.origin = Some(format!("https://t3-00000000-0000000000000000.{DOMAIN}")),
        |phone| phone.origin = Some(format!("https://home.{DOMAIN}")),
        |phone| phone.site = Some(DOMAIN.to_owned()),
        |phone| phone.kind = Some("webauthn.get"),
        |phone| phone.challenge = Some(base64url(&[7; 32])),
    ];
    for lie in lies {
        let mut liar = Phone::new();
        let page = liar.open(&home, &link).await;
        lie(&mut liar);
        let refused = liar.add(&home, &page).await;
        assert!(refused.text().contains("could not be checked"));
        // It asks once more, with another challenge.
        assert_ne!(options(&refused)["challenge"], options(&page)["challenge"]);
    }
    let junk = Phone::new().open(&home, &link).await;
    let form = [("id", &*hidden(&junk, "id")), ("credential", "{}")];
    let refused = submit(&home, &cookie_of(&junk), "/passkey/add", &form).await;
    assert!(refused.text().contains("could not be checked"));

    // Another page, another browser, or the same question twice.
    let page = phone.open(&home, &link).await;
    let credential = phone.make(&home, &page).await;
    let form = [("id", &*hidden(&page, "id")), ("credential", &credential)];
    let path = "/passkey/add";
    let foreign = format!("https://work.{DOMAIN}");
    let refused = submit_from(&home, &foreign, &phone.cookie, path, &form).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let other = submit(&home, "", path, &form).await;
    assert_eq!(other.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        submit(&home, &phone.cookie, path, &form).await.status,
        StatusCode::BAD_REQUEST
    );

    // Two browsers at once: one of them gets in.
    let (mut one, mut two) = (Phone::new(), Phone::new());
    let first = one.open(&home, &link).await;
    let second = two.open(&home, &link).await;
    let (first, second) = tokio::join!(one.add(&home, &first), two.add(&home, &second));
    assert!(ended(&first) != ended(&second), "one, and only one");
    assert!(ended(&phone.open(&home, &link).await), "it is spent");
    let mut winner = if ended(&first) { two } else { one };
    winner.session(&home).await;

    // A newer one replaces it, also for a page that is open already.
    let old = invite(&deployment, "home", "andy").await;
    let page = phone.open(&home, &old).await;
    let new = invite(&deployment, "home", "andy").await;
    assert!(ended(&phone.add(&home, &page).await));
    assert!(ended(&phone.open(&home, &old).await));
    let page = phone.open(&home, &new).await;
    assert_eq!(
        options(&page)["excludeCredentials"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(ended(&phone.open(&home, "x/passkey#").await));
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_passkey_answers_one_question_of_one_address() {
    let deployment = with_passkeys(&["home", "work"]).await;
    let (home, work) = (deployment.tenant("home"), deployment.tenant("work"));
    let mut phone = Phone::invited(&home, "home", "andy").await;
    let refused = |answer: &Answer| answer.text().contains("is not known here");

    type Lie = fn(&mut Phone);
    let lies: [Lie; 8] = [
        |phone| phone.verified = false,
        |phone| phone.origin = Some(format!("https://{DOMAIN}")),
        |phone| phone.origin = Some(format!("https://t3-00000000-0000000000000000.{DOMAIN}")),
        |phone| phone.origin = Some(format!("https://home.{DOMAIN}")),
        |phone| phone.origin = Some(format!("https://work.{DOMAIN}")),
        |phone| phone.site = Some(DOMAIN.to_owned()),
        |phone| phone.kind = Some("webauthn.create"),
        |phone| phone.challenge = Some(base64url(&[7; 32])),
    ];
    for lie in lies {
        let mut liar = Phone::new();
        liar.passkey.clone_from(&phone.passkey);
        lie(&mut liar);
        assert!(refused(&liar.tries(&home).await));
    }
    assert!(is_consent(&phone.tries(&home).await));

    // One answer, twice, from another page, and from another browser.
    let (attempt, page) = Attempt::begin_here(&home, WEB).await;
    let credential = phone.use_it(&home, &page).await;
    let form = [("id", &*hidden(&page, "id")), ("credential", &credential)];
    let path = "/oauth/passkey";
    let foreign = submit_from(&home, &work.relay_url, &attempt.cookie, path, &form).await;
    assert_eq!(foreign.status, StatusCode::BAD_REQUEST);
    assert!(is_consent(
        &submit(&home, &attempt.cookie, path, &form).await
    ));
    let again = submit(&home, &attempt.cookie, path, &form).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    let (_, page) = Attempt::begin_here(&home, WEB).await;
    let form = [("id", &*hidden(&page, "id")), ("credential", &credential)];
    let other = submit(&home, &attempt.cookie, path, &form).await;
    assert_eq!(other.status, StatusCode::BAD_REQUEST);
    let (attempt, page) = Attempt::begin_here(&home, WEB).await;
    let form = [("id", &*hidden(&page, "id")), ("credential", &credential)];
    assert!(refused(&submit(&home, &attempt.cookie, path, &form).await));

    // Everything of one tenant's at the other, where the same name was
    // invited too.
    let mut there = Phone::invited(&work, "work", "andy").await;
    let session = phone.session(&home).await;
    assert_eq!(work.lists(&session).await, StatusCode::UNAUTHORIZED);
    let session = there.session(&work).await;
    assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
    // The passkey, made to sign for the other address as no browser would.
    assert!(refused(&phone.tries(&work).await));
    assert!(refused(&there.tries(&home).await));
    let (attempt, page) = Attempt::begin_here(&home, WEB).await;
    let credential = phone.use_it(&home, &page).await;
    let form = [("id", &*hidden(&page, "id")), ("credential", &credential)];
    let elsewhere = submit(&work, &attempt.cookie, path, &form).await;
    assert_eq!(elsewhere.status, StatusCode::BAD_REQUEST);
    let link = invite(&deployment, "home", "ann").await;
    let elsewhere = Phone::new().open(&work, &link).await;
    assert!(elsewhere.text().contains("This invitation has ended"));
    let mut anns = Phone::new();
    let page = anns.open(&home, &link).await;
    let credential = anns.make(&home, &page).await;
    let form = [("id", &*hidden(&page, "id")), ("credential", &credential)];
    let elsewhere = submit(&work, &anns.cookie, "/passkey/add", &form).await;
    assert_eq!(elsewhere.status, StatusCode::BAD_REQUEST);

    // A passkey that counts, and a copy of it that fell behind.
    let mut key = Phone::new();
    key.counts = true;
    let page = key
        .open(&home, &invite(&deployment, "home", "key").await)
        .await;
    key.add(&home, &page).await;
    let mut copy = Phone::new();
    copy.passkey.clone_from(&key.passkey);
    assert!(is_consent(&key.tries(&home).await));
    assert!(is_consent(&key.tries(&home).await));
    assert!(refused(&copy.tries(&home).await));
    assert!(is_consent(&key.tries(&home).await));
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn whoever_is_put_out_is_out_at_once() {
    let deployment = with_passkeys(&["home"]).await;
    let home = deployment.tenant("home");
    let operator = &deployment.operator;
    let mut phone = Phone::invited(&home, "home", "andy").await;
    let mut anns = Phone::invited(&home, "home", "ann").await;
    let ann = anns.session(&home).await;
    let signed_in = phone.signs_in(&home, WEB).await;
    let session = text(&signed_in, "access_token");
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let running = connector(&home, &linked);
    running.ready().await;
    let name = hostname(&linked);
    let open = async || {
        let stream = deployment.dial(&name).await;
        let socket = tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream);
        socket.await.expect("WebSocket").0
    };
    let status = format!("/v1/environments/{ENVIRONMENT_ID}/status");

    // A lost phone: its passkey and every sign-in go, the machine stays.
    let mut socket = open().await;
    let (waiting, page) = Attempt::begin_here(&home, WEB).await;
    let question = phone.answer(&home, &waiting.cookie, &page).await;
    let people = operator.list_people("home").await.expect("a list");
    // In the order of the names, so Ann's is before it.
    let andys = people.split("andy\t").nth(1).expect("Andy").to_owned();
    let lost = first_passkey(&andys).to_owned();
    let wrong = operator.remove_passkey("home", "ann", &lost).await;
    assert!(wrong.is_err(), "it is not Ann's");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let removed = operator.remove_passkey("home", "andy", &lost).await;
    removed.expect("it is removed");
    assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
    let renewal = text(&signed_in, "refresh_token");
    let refused = home.refresh("t3-web", &renewal).await;
    assert_eq!(refused.refused(400)["error"], "invalid_grant");
    let refused = app.call(&home, "POST", &status, json!({})).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    let refused = waiting.answer(&question, "yes").await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(phone.tries(&home).await.text().contains("not known here"));
    assert_eq!(home.lists(&ann).await, StatusCode::OK);
    let ended = tokio::time::timeout(Duration::from_secs(10), socket.next()).await;
    let ended = ended.expect("the socket ends");
    assert!(!matches!(ended, Some(Ok(Message::Binary(_)))), "{ended:?}");
    let seen = deployment.send(&name, Request::get("/seen"), "").await;
    assert_eq!(seen.status, StatusCode::OK, "the machine is still linked");

    // The same person again, with their machine.
    // A sign-in counts from the second after the one that ended the others.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut phone = Phone::invited(&home, "home", "andy").await;
    let session = phone.session(&home).await;
    let machines = home.api("GET", "/v1/environments", &session, json!({}));
    let machines = machines.await.ok();
    assert_eq!(machines["environments"].as_array().unwrap().len(), 1);
    let account = home.account(&session).await;

    // Nobody who opened these pages has a hold on them.
    for path in ["/passkey", "/device"] {
        let alone = &home.get(path).await.headers["cross-origin-opener-policy"];
        assert_eq!(alone, "same-origin", "{path}");
    }

    // Out altogether, with everything that was open.
    let mut socket = open().await;
    let link = invite(&deployment, "home", "andy").await;
    let mut tablet = Phone::new();
    let offered = tablet.open(&home, &link).await;
    let said = operator.remove_person("home", "ANDY").await;
    assert!(said.expect("it is done").contains("1 address"));
    assert!(operator.remove_person("home", "andy").await.is_err());
    assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
    assert!(phone.tries(&home).await.text().contains("not known here"));
    let refused = tablet.add(&home, &offered).await;
    assert!(refused.text().contains("This invitation has ended"));
    let gone = deployment.send(&name, Request::get("/seen"), "").await;
    assert_eq!(gone.status, StatusCode::SERVICE_UNAVAILABLE);
    let ended = tokio::time::timeout(Duration::from_secs(10), socket.next()).await;
    let ended = ended.expect("the socket ends");
    assert!(!matches!(ended, Some(Ok(Message::Binary(_)))), "{ended:?}");
    assert_eq!(home.lists(&ann).await, StatusCode::OK);

    // Someone else of that name is someone else.
    let mut other = Phone::invited(&home, "home", "andy").await;
    let session = other.session(&home).await;
    assert_ne!(home.account(&session).await, account);

    // The settings keep people out by name, and by having no passkeys.
    let blocked = format!("{}[access]\nblocked = [\"ANDY\"]\n", file("home"));
    deployment.update(&blocked).await;
    assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
    assert_eq!(home.lists(&ann).await, StatusCode::OK);
    deployment.update(&deployment.settings("home", "")).await;
    assert_eq!(home.lists(&ann).await, StatusCode::UNAUTHORIZED);
    let page = home.get("/passkey").await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    assert!(operator.invite("home", "ann", None).await.is_err());
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

/// The names of a tenant's people, as the relay keeps them.
#[derive(Deserialize, Serialize)]
struct Names {
    people: BTreeMap<String, Uuid>,
}

impl Record for Names {
    const KIND: &'static str = "member-names";
}

/// One of them.
#[derive(Deserialize, Serialize)]
struct Member {}

impl Record for Member {
    const KIND: &'static str = "member";
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_removal_that_was_interrupted_is_finished_first() {
    let deployment = with_passkeys(&["home"]).await;
    let home = deployment.tenant("home");
    let operator = &deployment.operator;
    let mut phone = Phone::invited(&home, "home", "andy").await;
    let session = phone.session(&home).await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;

    // As a removal leaves it that stopped after its first write.
    let store = deployment.store_of("home").await;
    let names = store.read::<Names>("all").await.expect("Redis");
    let id = names.expect("the names").people["andy"].to_string();
    store.forget::<Member>(&id).await.expect("Redis");
    assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
    let refused = operator.invite("home", "andy", None).await.unwrap_err();
    assert!(refused.contains("remove-person again"), "{refused}");
    let people = operator.list_people("home").await.expect("a list");
    assert!(people.contains("interrupted"), "{people}");

    let said = operator.remove_person("home", "andy").await;
    assert!(said.expect("it is done").contains("1 address"));
    let gone = deployment
        .send(&hostname(&linked), Request::get("/seen"), "")
        .await;
    assert_eq!(gone.status, StatusCode::SERVICE_UNAVAILABLE);
    invite(&deployment, "home", "andy").await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_approval_ends_with_the_sign_in_it_came_from() {
    let deployment = with_passkeys(&["home"]).await;
    let home = deployment.tenant("home");
    let operator = &deployment.operator;
    let link = operator.invite("home", "ann", Some("ann@example.test"));
    let mut phone = Phone::new();
    let page = phone.open(&home, &link.await.expect("an invitation")).await;
    phone.add(&home, &page).await;
    let session = phone.session(&home).await;
    let host = Host::start(&home.relay_url).await;
    let send = async |path: &str, proof: String| {
        let request = Request::post(path).header("content-type", "application/json");
        home.send(request, &json!({ "proof": proof }).to_string())
            .await
    };
    let ask = host.claims(json!({
        "action": "create", "address": "ann@example.test", "managedTunnelsEnabled": true,
        "environmentPublicKey": host.key.public().to_pem(),
        "reported": {"hostName": "box", "platform": "linux", "arch": "x64", "version": "1"},
    }));
    let created = send("/v1/host-requests", host.sign(HOST_REQUEST_TYP, &ask)).await;
    let id = created.ok()["requestId"].as_str().expect("id").to_owned();
    let list = "/v1/client/host-requests";
    let seen = home.api("GET", list, &session, json!({})).await.ok();
    let approval = json!({ "hostKeyThumbprint": seen["requests"][0]["hostKeyThumbprint"] });
    let approve = format!("{list}/{id}/approve");
    home.api("POST", &approve, &session, approval).await.ok();
    let poll = async || {
        let claims = host.claims(json!({ "action": "poll", "requestId": id }));
        let proof = host.sign(HOST_REQUEST_TYP, &claims);
        send(&format!("/v1/host-requests/{id}/poll"), proof)
            .await
            .ok()
    };
    let challenge = poll().await["challenge"].as_str().expect("one").to_owned();

    // Whoever approved it may have had Ann's phone.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let people = operator.list_people("home").await.expect("a list");
    let removed = operator.remove_passkey("home", "ann", first_passkey(&people));
    assert!(
        removed
            .await
            .expect("it is removed")
            .contains("remove-person")
    );
    assert_eq!(poll().await["challenge"], Value::Null);
    let proof = host.link_proof(&challenge);
    let refused = send(&format!("/v1/host-requests/{id}/link"), proof).await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn passkeys_stand_beside_a_provider() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    // Ann signs in with the provider before and after there are passkeys.
    let ann = home.session("ann").await;
    let file = deployment.settings("home", "[passkeys]");
    deployment.update(&file).await;
    assert_eq!(home.lists(&ann).await, StatusCode::OK);

    let (mut attempt, page) = Attempt::begin_here(&home, WEB).await;
    let text_of = page.text();
    let provider = text_of
        .split("<a class=\"button\" href=\"")
        .nth(1)
        .expect("a link to the provider");
    attempt.sent_to = unescape(provider.split('"').next().expect("an end"));
    assert!(member(&attempt.sent_to, "code_challenge").is_some());
    let code = attempt.code_for("ann").await;
    let again = attempt.redeem_at(&home, &code).await.ok();
    let again = text(&again, "access_token");
    let account = home.account(&ann).await;
    assert_eq!(home.account(&again).await, account);

    // The same name with a passkey is another person.
    let mut phone = Phone::invited(&home, "home", "ann").await;
    let session = phone.session(&home).await;
    assert_ne!(home.account(&session).await, account);

    // Being invited does not let anyone in by the provider.
    let (mut attempt, page) = Attempt::begin_here(&home, WEB).await;
    let _ = Phone::invited(&home, "home", "eve").await;
    let text_of = page.text();
    let provider = text_of.split("<a class=\"button\" href=\"").nth(1).unwrap();
    attempt.sent_to = unescape(provider.split('"').next().unwrap());
    let refused = attempt.come_back(&attempt.approved_by("eve")).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // A provider that does not answer leaves the passkeys.
    let issuer = &deployment.provider.issuer;
    let gone = deployment.settings("gone", "[passkeys]");
    let gone = gone.replace(issuer, "https://localhost:1");
    deployment.add_file("gone", &gone).await;
    let there = deployment.tenant("gone");
    let (_, page) = Attempt::begin_here(&there, WEB).await;
    assert!(!page.text().contains("<a class=\"button\""));
    Phone::invited(&there, "gone", "ann")
        .await
        .session(&there)
        .await;

    // With the provider alone everything is as it was.
    deployment.update(&deployment.settings("home", "")).await;
    sign_in(&home, WEB, "ann").await;
    assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
    deployment.stop().await;
}

/// None of this needs an adapter either.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_lost_passkey_opens_no_address_any_more() {
    let deployment = Deployment::empty().await;
    let native = "label = \"home\"\nname = \"Home\"\n[passkeys]\n";
    deployment.add_file("home", native).await;
    let home = deployment.tenant("home");
    let mut phone = Phone::invited(&home, "home", "andy").await;
    let host = Host::start(&home.relay_url).await;

    // A device asks, and the phone approves.
    let approve = async |asked: tunnel_exit_node::connector::Asked| {
        let page = submit(&home, "", "/device", &[("user_code", &asked.user_code)]).await;
        let cookie = cookie_of(&page);
        let question = phone.answer(&home, &cookie, &page).await;
        assert!(question.text().contains(&asked.fingerprint));
        let yes = [("id", &*hidden(&question, "id")), ("answer", "yes")];
        submit(&home, &cookie, "/oauth/consent", &yes).await;
    };
    let joined = ask(&home, &host, ("laptop", "owner", None), approve).await;
    let (token, _) = joined.expect("an address");
    let running = deployment.connect_host(&token);
    running.ready().await;

    let name = format!("laptop--home.{DOMAIN}");
    let at = async |path: &str, cookie: &str| {
        let request = Request::get(path)
            .header(header::ACCEPT, "text/html")
            .header(header::COOKIE, cookie);
        deployment.send(&name, request, "").await
    };
    // The address in a new browser, up to the session it gets.
    let open = async |phone: &mut Phone| {
        let sent = at("/seen", "").await;
        assert_eq!(sent.status, StatusCode::FOUND, "{}", sent.text());
        let authorize = location(&sent).strip_prefix(&home.relay_url);
        let page = home.get(authorize.expect("the tenant's own sign-in")).await;
        let browser = Attempt::sent(&home, &page, "");
        let question = phone.answer(&home, &browser.cookie, &page).await;
        let back = browser.answer(&question, "yes").await;
        let callback = location(&back).split(&name).nth(1).expect("the address");
        let callback = callback.trim_start_matches(|at| at != '/');
        let entered = at(callback, &cookie_of(&sent)).await;
        assert_eq!(entered.status, StatusCode::SEE_OTHER, "{}", entered.text());
        cookie_of(&entered)
    };
    let session = open(&mut phone).await;
    assert_eq!(at("/seen", &session).await.status, StatusCode::OK);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let operator = &deployment.operator;
    let people = operator.list_people("home").await.expect("a list");
    let lost = first_passkey(&people).to_owned();
    let removed = operator.remove_passkey("home", "andy", &lost).await;
    removed.expect("it is removed");
    let out = at("/seen", &session).await;
    assert_eq!(out.status, StatusCode::FOUND, "they have to sign in again");

    // The address is still theirs, until they are gone altogether.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut phone = Phone::invited(&home, "home", "andy").await;
    let session = open(&mut phone).await;
    assert_eq!(at("/seen", &session).await.status, StatusCode::OK);
    let said = operator.remove_person("home", "andy").await;
    assert!(said.expect("it is done").contains("1 address"));
    let gone = at("/seen", &session).await;
    assert_eq!(gone.status, StatusCode::SERVICE_UNAVAILABLE);

    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_passkey_is_added_although_redis_fails() {
    let mut deployment = with_passkeys(&["home"]).await;
    let gate = Gate::before(&mut deployment).await;
    let home = deployment.tenant("home");
    // The second one is written, and nobody hears of it.
    for (person, during, added) in [
        ("ann", Redis::Gone, false),
        ("bob", Redis::SilentAfter("\"passkeys\":[{"), true),
    ] {
        let link = invite(&deployment, "home", person).await;
        let mut phone = Phone::new();
        let page = phone.open(&home, &link).await;
        gate.set(during);
        let failed = phone.add(&home, &page).await;
        assert_eq!(
            failed.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            failed.text()
        );
        gate.set(Redis::Answers);
        until_redis_answers(&home).await;

        let mut page = phone.open(&home, &link).await;
        if added {
            assert_eq!(page.status, StatusCode::BAD_REQUEST);
            let says = "If you added a passkey, sign in with it";
            assert!(page.text().contains(says), "{}", page.text());
        } else {
            page = phone.add(&home, &page).await;
            assert_eq!(page.status, StatusCode::OK, "{}", page.text());
        }
        let session = phone.session(&home).await;
        assert_eq!(home.lists(&session).await, StatusCode::OK, "{person}");
    }
    deployment.stop().await;
}
