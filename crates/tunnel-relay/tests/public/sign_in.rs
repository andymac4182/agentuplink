//! Signing in through a tenant's provider, as each app does it.

use http::{Request, StatusCode, header};
use serde_json::{Value, json};
use t3_connect::contract::{base64url, jwt::decode_unverified, sha256};
use tunnel_public::store::{Change, Record, Store};
use url::Url;
use uuid::Uuid;

use crate::{
    provider::Behaviour,
    support::{Answer, DOMAIN, Deployment, Tenant},
};

pub const WEB: (&str, &str) = ("t3-web", "https://app.example.test/connect/callback");
pub const CLI: (&str, &str) = ("t3-code-cli", "http://127.0.0.1:34338/callback");
pub const MOBILE: (&str, &str) = ("t3-mobile", "dev.agentuplink.t3code:/oauth/callback");
pub const DESKTOP: (&str, &str) = ("t3-desktop", "http://127.0.0.1:50123/callback");
const DEVICE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// An app that waits for its answer, and the browser it opened.
pub struct Attempt<'a> {
    tenant: Tenant<'a>,
    client: (&'static str, &'static str),
    verifier: String,
    pub cookie: String,
    /// Where the browser was sent.
    pub sent_to: String,
}

fn verifier() -> String {
    base64url(&sha256(Uuid::new_v4().as_bytes()))
}

pub fn cookie_of(answer: &Answer) -> String {
    let cookie = answer.headers[header::SET_COOKIE].to_str().expect("text");
    for attribute in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
        assert!(cookie.contains(attribute), "{cookie}");
    }
    cookie.split(';').next().expect("a cookie").to_owned()
}

pub fn location(answer: &Answer) -> &str {
    answer.headers[header::LOCATION].to_str().expect("text")
}

/// One member of a redirect's query.
pub fn member(address: &str, name: &str) -> Option<String> {
    Url::parse(address)
        .expect("an address")
        .query_pairs()
        .find(|(known, _)| known == name)
        .map(|(_, value)| value.into_owned())
}

fn authorize_path(client: (&str, &str), changes: &[(&str, &str)], verifier: &str) -> String {
    let challenge = base64url(&sha256(verifier.as_bytes()));
    let mut query = vec![
        ("response_type", "code"),
        ("client_id", client.0),
        ("redirect_uri", client.1),
        ("state", "app-state"),
        ("nonce", "app-nonce"),
        ("scope", "openid profile email offline_access"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ];
    for change in changes {
        query.retain(|(name, _)| *name != change.0);
        query.push(*change);
    }
    let query = serde_urlencoded::to_string(query).expect("query");
    format!("/oauth/authorize?{query}")
}

impl<'a> Attempt<'a> {
    /// A browser that types the code a device shows.
    pub async fn for_device(tenant: &Tenant<'a>, user_code: &str) -> Self {
        let request = Request::post("/device")
            .header(header::ORIGIN, &tenant.relay_url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        let answer = tenant
            .send(request, &format!("user_code={user_code}"))
            .await;
        let sent_to = answer.headers[header::REFRESH].to_str().expect("text");
        Self::sent(
            tenant,
            &answer,
            sent_to.strip_prefix("0;url=").expect("an address"),
        )
    }

    /// A browser that a server sent to the provider with this answer.
    pub fn sent(tenant: &Tenant<'a>, answer: &Answer, sent_to: &str) -> Self {
        Self {
            tenant: tenant.clone(),
            client: CLI,
            verifier: String::new(),
            cookie: cookie_of(answer),
            sent_to: sent_to.to_owned(),
        }
    }

    pub async fn begin(tenant: &Tenant<'a>, client: (&'static str, &'static str)) -> Self {
        let verifier = verifier();
        let answer = tenant.get(&authorize_path(client, &[], &verifier)).await;
        assert_eq!(answer.status, StatusCode::FOUND, "{:?}", answer.body);
        Self {
            tenant: tenant.clone(),
            client,
            verifier,
            cookie: cookie_of(&answer),
            sent_to: location(&answer).to_owned(),
        }
    }

    /// Begin at a tenant that asks for a passkey itself.
    pub async fn begin_here(
        tenant: &Tenant<'a>,
        client: (&'static str, &'static str),
    ) -> (Self, Answer) {
        let verifier = verifier();
        let page = tenant.get(&authorize_path(client, &[], &verifier)).await;
        let attempt = Self {
            tenant: tenant.clone(),
            client,
            verifier,
            cookie: cookie_of(&page),
            sent_to: String::new(),
        };
        (attempt, page)
    }

    pub fn approved_by(&self, person: &str) -> String {
        self.tenant
            .deployment
            .provider
            .approve(&self.sent_to, person)
    }

    pub async fn come_back(&self, path: &str) -> Answer {
        let request = Request::get(path).header(header::COOKIE, &self.cookie);
        self.tenant.send(request, "").await
    }

    pub async fn answer(&self, page: &Answer, answer: &str) -> Answer {
        self.answer_from(page, answer, &self.tenant.relay_url).await
    }

    async fn answer_from(&self, page: &Answer, answer: &str, origin: &str) -> Answer {
        assert_eq!(page.status, StatusCode::OK, "{}", page.text());
        let id = page.text();
        let id = id.split("name=\"id\" value=\"").nth(1).expect("a form");
        let id = id.split('"').next().expect("an id");
        let request = Request::post("/oauth/consent")
            .header(header::COOKIE, &self.cookie)
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        self.tenant
            .send(request, &format!("id={id}&answer={answer}"))
            .await
    }

    /// The code the app gets once a person has signed in and said yes.
    pub async fn code_for(&self, person: &str) -> String {
        let page = self.come_back(&self.approved_by(person)).await;
        self.agree(&page).await
    }

    /// Say yes on the last page: the code the app gets.
    pub async fn agree(&self, page: &Answer) -> String {
        let back = self.answer(page, "yes").await;
        assert_eq!(back.status, StatusCode::SEE_OTHER);
        let back = location(&back);
        assert!(back.starts_with(self.client.1), "{back}");
        assert_eq!(member(back, "state").as_deref(), Some("app-state"));
        assert_eq!(member(back, "iss"), Some(self.tenant.relay_url.clone()));
        member(back, "code").expect("a code")
    }

    pub async fn redeem_at(&self, tenant: &Tenant<'_>, code: &str) -> Answer {
        tenant
            .form(
                "/oauth/token",
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", self.client.0),
                    ("redirect_uri", self.client.1),
                    ("code", code),
                    ("code_verifier", &self.verifier),
                ],
            )
            .await
    }
}

/// Everything one sign-in gives an app.
pub async fn sign_in(
    tenant: &Tenant<'_>,
    client: (&'static str, &'static str),
    person: &str,
) -> Value {
    let attempt = Attempt::begin(tenant, client).await;
    let code = attempt.code_for(person).await;
    attempt.redeem_at(tenant, &code).await.ok()
}

impl Tenant<'_> {
    /// The token of a person who signed in to the web app.
    pub async fn session(&self, person: &str) -> String {
        text(&sign_in(self, WEB, person).await, "access_token")
    }

    /// The account behind a session.
    pub async fn account(&self, session: &str) -> String {
        let answer = self.api("GET", "/oauth/userinfo", session, json!({}));
        text(&answer.await.ok(), "sub")
    }

    pub async fn refresh(&self, client_id: &str, token: &str) -> Answer {
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", token),
        ];
        self.form("/oauth/token", &form).await
    }

    pub async fn lists(&self, token: &str) -> StatusCode {
        let answer = self.api("GET", "/v1/environments", token, json!({}));
        answer.await.status
    }
}

pub fn text(value: &Value, name: &str) -> String {
    value[name]
        .as_str()
        .unwrap_or_else(|| panic!("no {name} in {value}"))
        .to_owned()
}

/// What `/v1/client/dpop-token` says to a signed-in app.
async fn exchange(tenant: &Tenant<'_>, session: &str, client: &str, scope: &str) -> StatusCode {
    let key = crate::support::Dpop::new();
    crate::links::App::exchange(tenant, session, client, scope, &key)
        .await
        .status
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn every_app_signs_in_with_the_tenants_provider() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let mut accounts = Vec::new();
    for client in [WEB, CLI, MOBILE, DESKTOP] {
        let signed_in = sign_in(&home, client, "ann").await;
        assert_eq!(signed_in["token_type"], "Bearer");
        let identity: Value = decode_unverified(&text(&signed_in, "id_token")).expect("ID token");
        assert_eq!(identity["iss"], home.relay_url);
        assert_eq!(identity["aud"], client.0);
        assert_eq!(identity["nonce"], "app-nonce");
        assert_eq!(identity["email"], "ann@Example.test");
        assert_eq!(identity["email_verified"], true);
        accounts.push(text(&identity, "sub"));

        let session = text(&signed_in, "access_token");
        assert_eq!(home.lists(&session).await, StatusCode::OK);
        let user = home
            .api("GET", "/oauth/userinfo", &session, json!({}))
            .await;
        assert_eq!(user.ok()["sub"], identity["sub"]);
        // Which client of T3 Connect's own contract each may become.
        let web = exchange(&home, &session, "t3-web", "environment:status").await;
        let mobile = exchange(&home, &session, "t3-mobile", "mobile:registration").await;
        let expected = match client.0 {
            "t3-web" | "t3-desktop" => (StatusCode::OK, StatusCode::UNAUTHORIZED),
            "t3-mobile" => (StatusCode::UNAUTHORIZED, StatusCode::OK),
            _ => (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
        };
        assert_eq!((web, mobile), expected, "{}", client.0);
    }
    accounts.dedup();
    assert_eq!(accounts.len(), 1, "one person is one account");

    // The provider signs with whatever it likes, and the ID token still has
    // to be about this very sign-in.
    for algorithm in ["ES256", "EdDSA"] {
        deployment.provider.behave(Behaviour {
            algorithm,
            ..Behaviour::default()
        });
        sign_in(&home, WEB, "ann").await;
    }
    let wrong = |id_token: Value| Behaviour {
        id_token,
        ..Behaviour::default()
    };
    for behaviour in [
        wrong(json!({ "nonce": "another" })),
        wrong(json!({ "nonce": null })),
        wrong(json!({ "aud": "another" })),
        wrong(json!({ "aud": ["agentuplink", "another"] })),
        wrong(json!({ "aud": ["agentuplink", "another"], "azp": "another" })),
        wrong(json!({ "iss": "https://another.test" })),
        wrong(json!({ "exp": 1 })),
        Behaviour {
            algorithm: "none",
            ..Behaviour::default()
        },
        Behaviour {
            algorithm: "HS256",
            ..Behaviour::default()
        },
        Behaviour {
            information_about: Some("bob"),
            ..Behaviour::default()
        },
    ] {
        deployment.provider.behave(behaviour);
        let attempt = Attempt::begin(&home, WEB).await;
        let page = attempt.come_back(&attempt.approved_by("ann")).await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    }
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_answer_goes_only_to_an_app_the_server_knows() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    for (client, redirect) in [
        ("t3-web", "https://evil.test/connect/callback"),
        ("t3-web", "https://app.example.test/connect/callback?x"),
        (
            "t3-web",
            "https://app.example.test.evil.test/connect/callback",
        ),
        ("t3-web", "http://app.example.test/connect/callback"),
        (
            "t3-web",
            concat!("http://127.0.0.1:1", "@evil.test/connect/callback"),
        ),
        ("t3-code-cli", "http://localhost:34338/callback"),
        ("t3-code-cli", "http://127.0.0.1:034338/callback"),
        ("t3-code-cli", "http://127.0.0.1:99999/callback"),
        ("t3-mobile", "dev.other.app:/oauth/callback"),
        ("another", "http://127.0.0.1:34338/callback"),
    ] {
        let path = authorize_path((client, redirect), &[], &verifier());
        let answer = home.get(&path).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{client} {redirect}"
        );
        assert!(!answer.headers.contains_key(header::LOCATION));
    }
    // What is wrong otherwise is told to the app.
    for (name, value, error) in [
        ("response_type", "token", "unsupported_response_type"),
        ("response_mode", "fragment", "unsupported_response_type"),
        ("code_challenge_method", "plain", "invalid_request"),
        ("code_challenge", "short", "invalid_request"),
        ("state", "", "invalid_request"),
        ("scope", "openid admin", "invalid_scope"),
        ("prompt", "none", "login_required"),
    ] {
        let answer = home
            .get(&authorize_path(WEB, &[(name, value)], &verifier()))
            .await;
        let back = location(&answer);
        assert!(back.starts_with(WEB.1), "{back}");
        assert_eq!(member(back, "error").as_deref(), Some(error), "{name}");
    }
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_sign_in_stays_in_the_browser_and_app_that_began_it() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let ended = StatusCode::BAD_REQUEST;

    // The provider's answer in another browser, twice, or from elsewhere.
    let one = Attempt::begin(&home, WEB).await;
    let other = Attempt::begin(&home, WEB).await;
    let answer = one.approved_by("ann");
    assert_eq!(other.come_back(&answer).await.status, ended);
    assert_eq!(one.come_back(&answer).await.status, ended, "it was used");
    let one = Attempt::begin(&home, WEB).await;
    let mixed = format!("{}&iss=https%3A%2F%2Fanother.test", one.approved_by("ann"));
    assert_eq!(one.come_back(&mixed).await.status, ended);

    // A yes that another page or another browser says.
    for origin in [
        "https://evil.test",
        "null",
        &format!("https://work.{DOMAIN}"),
    ] {
        let one = Attempt::begin(&home, WEB).await;
        let page = one.come_back(&one.approved_by("ann")).await;
        assert_eq!(one.answer_from(&page, "yes", origin).await.status, ended);
    }
    let one = Attempt::begin(&home, WEB).await;
    let page = one.come_back(&one.approved_by("ann")).await;
    assert_eq!(other.answer(&page, "yes").await.status, ended);
    let one = Attempt::begin(&home, WEB).await;
    let page = one.come_back(&one.approved_by("ann")).await;
    let policy = page.headers["content-security-policy"]
        .to_str()
        .expect("text");
    assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
    assert!(
        policy.contains("form-action 'self' https://app.example.test"),
        "{policy}"
    );
    let declined = one.answer(&page, "no").await;
    assert_eq!(
        member(location(&declined), "error").as_deref(),
        Some("access_denied")
    );

    // Someone who is not on the list.
    let one = Attempt::begin(&home, WEB).await;
    let page = one.come_back(&one.approved_by("eve")).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);

    // A code without the verifier, for another client, and used twice.
    let grant = StatusCode::BAD_REQUEST;
    let thief = Attempt::begin(&home, WEB).await;
    let one = Attempt::begin(&home, WEB).await;
    let code = one.code_for("ann").await;
    assert_eq!(thief.redeem_at(&home, &code).await.status, grant);
    assert_eq!(
        one.redeem_at(&home, &code).await.status,
        grant,
        "it is spent"
    );
    let one = Attempt::begin(&home, WEB).await;
    let code = one.code_for("ann").await;
    let first = one.redeem_at(&home, &code).await.ok();
    let session = text(&first, "access_token");
    assert_eq!(home.lists(&session).await, StatusCode::OK);
    assert_eq!(one.redeem_at(&home, &code).await.status, grant);
    assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_session_is_renewed_and_ended() {
    let mut deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let signed_in = sign_in(&home, MOBILE, "ann").await;
    let first = text(&signed_in, "refresh_token");
    let renewed = home.refresh("t3-mobile", &first).await.ok();
    let second = text(&renewed, "refresh_token");
    assert_ne!(first, second);
    // The answer may have been lost, so the one before still works a while.
    let again = home.refresh("t3-mobile", &first).await.ok();
    let third = text(&again, "refresh_token");
    let refused = home.refresh("t3-web", &third).await;
    assert_eq!(refused.refused(400)["error"], "invalid_grant");

    // Two turns back is a copy: whoever has it, the sign-in ends.
    let newest = text(
        &home.refresh("t3-mobile", &third).await.ok(),
        "refresh_token",
    );
    let copied = home.refresh("t3-mobile", &first).await;
    assert_eq!(copied.refused(400)["error"], "invalid_grant");
    let ended = home.refresh("t3-mobile", &newest).await;
    assert_eq!(ended.refused(400)["error"], "invalid_grant");

    // Signing out ends the access token too, whichever token is given.
    for name in ["access_token", "refresh_token"] {
        let signed_in = sign_in(&home, WEB, "ann").await;
        let session = text(&signed_in, "access_token");
        let form = [("token", signed_in[name].as_str().expect("token"))];
        let answer = home.form("/oauth/revoke", &form).await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
    }

    // Everything survives a restart, and nobody who is taken off the list
    // keeps what they had.
    let (ann, bob) = (home.session("ann").await, sign_in(&home, WEB, "bob").await);
    let bobs = text(&bob, "access_token");
    assert_eq!(home.lists(&bobs).await, StatusCode::OK);
    deployment.restart().await;
    let home = deployment.tenant("home");
    assert_eq!(home.lists(&bobs).await, StatusCode::OK);
    let without = deployment.settings("home", "").replace(", \"bob\"", "");
    deployment.update(&without).await;
    assert_eq!(home.lists(&ann).await, StatusCode::OK);
    assert_eq!(home.lists(&bobs).await, StatusCode::UNAUTHORIZED);
    let refused = home.refresh("t3-web", &text(&bob, "refresh_token")).await;
    assert_eq!(refused.refused(400)["error"], "invalid_grant");
    deployment.stop().await;
}

/// A sign-in as Redis holds it.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
struct SignIn(Value);

impl Record for SignIn {
    const KIND: &'static str = "sign-in";
}

/// Let a day pass since the refresh token of a sign-in last changed.
async fn a_day_passes(store: &Store, refresh_token: &str) {
    let id = refresh_token
        .trim_start_matches("aurt_")
        .split('.')
        .next()
        .expect("an id");
    let aged = store
        .change(id, |SignIn(sign_in): &mut SignIn| {
            let turned_at = sign_in["turned_at"].as_i64().expect("a time");
            sign_in["turned_at"] = json!(turned_at - 24 * 60 * 60);
            (Change::Write(60), ())
        })
        .await;
    assert_eq!(aged.expect("store"), Some(()));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_phone_that_missed_the_answer_stays_signed_in() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let store = deployment.store_of("home").await;
    let first = text(&sign_in(&home, MOBILE, "ann").await, "refresh_token");

    // The phone goes offline before the answer reaches it.
    home.refresh("t3-mobile", &first).await.ok();
    a_day_passes(&store, &first).await;
    let renewed = home.refresh("t3-mobile", &first).await.ok();
    let session = text(&renewed, "access_token");
    assert_eq!(home.lists(&session).await, StatusCode::OK);

    // It used what it got, so from now on the one before is a copy.
    a_day_passes(&store, &first).await;
    let copied = home.refresh("t3-mobile", &first).await;
    assert_eq!(copied.refused(400)["error"], "invalid_grant");
    assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_without_a_browser_signs_in_from_another() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let begin = async || {
        let form = [
            ("client_id", "t3-code-cli"),
            ("scope", "openid offline_access"),
        ];
        home.form("/oauth/device_authorization", &form).await.ok()
    };
    let poll = async |code: &str| {
        let form = [
            ("grant_type", DEVICE),
            ("client_id", "t3-code-cli"),
            ("device_code", code),
        ];
        home.form("/oauth/token", &form).await
    };
    // The person types the code and signs in, all in one browser.
    let visit = async |user_code: &str| {
        let request = Request::post("/device")
            .header(header::ORIGIN, &home.relay_url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        home.send(request, &format!("user_code={user_code}")).await
    };
    let sent = |answer: &Answer| Attempt {
        tenant: home.clone(),
        client: CLI,
        verifier: String::new(),
        cookie: cookie_of(answer),
        sent_to: answer.headers[header::REFRESH]
            .to_str()
            .expect("text")
            .strip_prefix("0;url=")
            .expect("an address")
            .to_owned(),
    };

    let device = begin().await;
    assert_eq!(
        device["verification_uri"],
        format!("{}/device", home.relay_url)
    );
    let (code, shown) = (text(&device, "device_code"), text(&device, "user_code"));
    assert_eq!(
        poll(&code).await.refused(400)["error"],
        "authorization_pending"
    );
    assert_eq!(poll(&code).await.refused(400)["error"], "slow_down");
    let wrong = visit("BBBB-BBBB").await;
    assert!(!wrong.headers.contains_key(header::REFRESH));
    // However it is typed.
    let typed = shown.to_lowercase().replace('-', " ");
    let browser = sent(&visit(&typed.replace(' ', "+")).await);
    let page = browser.come_back(&browser.approved_by("ann")).await;
    assert!(page.text().contains(&shown), "the page repeats the code");
    assert_eq!(browser.answer(&page, "yes").await.status, StatusCode::OK);
    let signed_in = poll(&code).await.ok();
    let session = text(&signed_in, "access_token");
    assert_eq!(home.lists(&session).await, StatusCode::OK);
    assert_eq!(poll(&code).await.refused(400)["error"], "expired_token");

    // A no is a no, for whoever sent the code too.
    let device = begin().await;
    let browser = sent(&visit(&text(&device, "user_code")).await);
    let page = browser.come_back(&browser.approved_by("ann")).await;
    assert_eq!(browser.answer(&page, "no").await.status, StatusCode::OK);
    let refused = poll(&text(&device, "device_code")).await;
    assert_eq!(refused.refused(400)["error"], "access_denied");
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_provider_without_openid_is_enough() {
    let deployment = Deployment::empty().await;
    let issuer = &deployment.provider.issuer;
    let provider = format!(
        r#"
issuer = "{issuer}"
client_id = "agentuplink"
client_secret_file = "client"
ca_file = "ca.pem"
scopes = ["read:user", "user:email"]
authorization_endpoint = "{issuer}/authorize"
token_endpoint = "{issuer}/token"
userinfo_endpoint = "{issuer}/user"
subject_claim = "id"
"#
    );
    let tenant = |label: &str, more: &str, access: &str| {
        format!(
            "label = \"{label}\"\nname = \"Plain\"\n[provider]{provider}{more}\n[access]\n{access}\n[adapter]\nkind = \"t3-connect\"\nweb_origins = [\"https://app.example.test\"]"
        )
    };
    let addresses = format!("emails_endpoint = \"{issuer}/user/emails\"");
    let only_ann = "emails = [\"Ann@example.test\"]";
    deployment
        .add_file("plain", &tenant("plain", &addresses, only_ann))
        .await;
    let plain = deployment.tenant("plain");
    let signed_in = sign_in(&plain, WEB, "ann").await;
    let identity: Value = decode_unverified(&text(&signed_in, "id_token")).expect("ID token");
    assert_eq!(identity["email"], "ann@example.test");
    let attempt = Attempt::begin(&plain, WEB).await;
    assert!(member(&attempt.sent_to, "nonce").is_none());
    let page = attempt.come_back(&attempt.approved_by("someone")).await;
    // `someone@example.test` is verified for this one and not on the list.
    assert_eq!(page.status, StatusCode::FORBIDDEN);

    // An address the provider does not vouch for lets nobody in ...
    let anyone = "emails = [\"someone@example.test\"]";
    deployment
        .add_file("unverified", &tenant("unverified", "", anyone))
        .await;
    let unverified = deployment.tenant("unverified");
    let attempt = Attempt::begin(&unverified, WEB).await;
    let page = attempt.come_back(&attempt.approved_by("mallory")).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    // ... unless the operator says that nobody can choose it.
    let trusted = tenant("trusted", "trust_unverified_email = true", anyone);
    deployment.add_file("trusted", &trusted).await;
    sign_in(&deployment.tenant("trusted"), WEB, "mallory").await;
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn clerk_is_one_provider_among_others() {
    let deployment = Deployment::empty().await;
    let file = format!(
        "label = \"clerk\"\nname = \"Clerk\"\n[adapter]\nkind = \"t3-connect\"\n[adapter.clerk]\nissuer = \"{}\"\nca_file = \"ca.pem\"\n\
         oauth_client_ids = [\"cli\"]\nusers = [\"user_ann\"]",
        deployment.provider.issuer
    );
    deployment.add_file("clerk", &file).await;
    let clerk = deployment.tenant("clerk");
    let token = |typ: &str, claims: Value| deployment.provider.clerk_token(typ, &claims);
    let session = |user: &str| token("JWT", json!({ "sub": user, "aud": "t3-code-relay" }));

    assert_eq!(clerk.lists(&session("user_ann")).await, StatusCode::OK);
    let scope = "environment:status";
    assert_eq!(
        exchange(&clerk, &session("user_ann"), "t3-web", scope).await,
        StatusCode::OK
    );
    // The command line's token lists machines and cannot become an app's.
    let cli = token("at+jwt", json!({ "sub": "user_ann", "client_id": "cli" }));
    assert_eq!(clerk.lists(&cli).await, StatusCode::OK);
    assert_eq!(
        exchange(&clerk, &cli, "t3-web", scope).await,
        StatusCode::UNAUTHORIZED
    );
    for wrong in [
        session("user_eve"),
        token("JWT", json!({ "sub": "user_ann", "aud": "other" })),
        token("at+jwt", json!({ "sub": "user_ann", "client_id": "other" })),
        token(
            "JWT",
            json!({ "sub": "user_ann", "aud": "t3-code-relay", "exp": 1 }),
        ),
        token(
            "JWT",
            json!({ "sub": "user_ann", "aud": "t3-code-relay", "iss": "https://a.test" }),
        ),
    ] {
        assert_eq!(clerk.lists(&wrong).await, StatusCode::UNAUTHORIZED);
    }
    // A tenant with nothing but Clerk signs nobody in itself.
    let answer = clerk.get(&authorize_path(WEB, &[], &verifier())).await;
    assert!(!answer.headers.contains_key(header::LOCATION));

    // And Clerk's tokens are nothing to a tenant that does not have it.
    deployment.add("home", "").await;
    let home = deployment.tenant("home");
    assert_eq!(home.lists(&session("ann")).await, StatusCode::UNAUTHORIZED);
    deployment.stop().await;
}

/// Every request asks the settings of that moment, whatever let the person in.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_person_is_out_when_the_reason_to_let_them_in_is_gone() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let settings = |provider: &str, access: &str| {
        deployment
            .settings("home", "")
            .replace("[access]", &format!("{provider}\n[access]"))
            .replace("subjects = [\"ann\", \"bob\"]", access)
    };
    // The provider does not vouch for Mallory's address.
    let by_address = "emails = [\"mallory@example.test\"]";
    let trusting = settings("trust_unverified_email = true", by_address);
    deployment.update(&trusting).await;
    let session = home.session("mallory").await;
    assert_eq!(home.lists(&session).await, StatusCode::OK);
    deployment.update(&settings("", by_address)).await;
    assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);

    let everyone = settings("", "any_user = true");
    deployment.update(&everyone).await;
    let ann = home.session("ann").await;
    assert_eq!(home.lists(&session).await, StatusCode::OK);
    for blocked in ["mallory", "Mallory@example.test"] {
        let but_one = format!("any_user = true\nblocked = [\"{blocked}\"]");
        deployment.update(&settings("", &but_one)).await;
        assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
        assert_eq!(home.lists(&ann).await, StatusCode::OK);
    }
    deployment.stop().await;
}
