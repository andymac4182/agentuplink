//! A tenant that lets only devices its operator manages reach hosts.

use http::{Request, StatusCode};
use serde_json::{Value, json};

use crate::{
    links::{App, WEB_SCOPES},
    sign_in::{DESKTOP, MOBILE, sign_in, text},
    support::{Answer, Deployment, Dpop, Tenant},
};

const MANAGED: &str = "[managed_devices]\n";
const MOBILE_SCOPES: &str = "environment:connect environment:status mobile:registration";
const PATH: &str = "/v1/client/managed-device";

impl Deployment {
    /// Tokens for devices, as the operator's CSV has them.
    async fn device_tokens(&self, label: &str, names: &[&str]) -> Vec<String> {
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let csv = self.operator.issue_device_tokens(label, &names).await;
        let csv = csv.expect("tokens");
        let mut lines = csv.lines();
        assert_eq!(lines.next(), Some("device,token,expires"));
        let tokens = lines.zip(&names).map(|(line, name)| {
            let mut fields = line.split(',');
            assert_eq!(fields.next(), Some(name.as_str()));
            fields.next().expect("a token").to_owned()
        });
        tokens.collect()
    }

    pub(super) async fn device_token(&self, label: &str, name: &str) -> String {
        self.device_tokens(label, &[name]).await.remove(0)
    }
}

pub(super) async fn enroll(tenant: &Tenant<'_>, session: &str, key: &Dpop, token: &str) -> Answer {
    let url = format!("{}{PATH}", tenant.relay_url);
    let request = Request::post(PATH)
        .header("authorization", format!("Bearer {session}"))
        .header("dpop", key.proof("POST", &url, None));
    tenant
        .send(request, &json!({ "token": token }).to_string())
        .await
}

async fn exchange(tenant: &Tenant<'_>, session: &str, key: &Dpop) -> Answer {
    App::exchange(tenant, session, "t3-mobile", MOBILE_SCOPES, key).await
}

#[track_caller]
fn refused(answer: &Answer, reason: &str) {
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    let body = answer.json();
    assert_eq!(body["_tag"], "RelayAuthInvalidError");
    // What an app that knows nothing of managed devices reads.
    assert_eq!(body["reason"], "not_authorized");
    assert_eq!(body["deviceFailureReason"], reason);
}

async fn phone_session(tenant: &Tenant<'_>, person: &str) -> String {
    text(&sign_in(tenant, MOBILE, person).await, "access_token")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_phone_gets_in_with_its_token_and_a_copy_does_not() {
    let deployment = Deployment::empty().await;
    deployment.add("work", MANAGED).await;
    let work = deployment.tenant("work");
    let discovery = work.get("/.well-known/openid-configuration").await.ok();
    assert_eq!(discovery["t3_connect"]["managed_devices"], true);
    let session = phone_session(&work, "ann").await;
    let phone = Dpop::new();
    refused(&exchange(&work, &session, &phone).await, "not_enrolled");

    let token = deployment.device_token("work", "C39X").await;
    refused(
        &enroll(&work, &session, &phone, "t3md_guess").await,
        "token_unknown",
    );
    // As an MDM may pad it, and again after a lost answer.
    for shown in [format!(" {token}\n"), token.clone()] {
        let answer = enroll(&work, &session, &phone, &shown).await.ok();
        assert_eq!(answer["status"], "enrolled");
    }
    let access = exchange(&work, &session, &phone).await.ok();
    assert_eq!(access["token_type"], "DPoP");

    // Restored to another phone, with everything but the key.
    let copy = Dpop::new();
    refused(&enroll(&work, &session, &copy, &token).await, "token_used");
    refused(&exchange(&work, &session, &copy).await, "not_enrolled");
    // A shared phone is as good for whoever signs in next.
    let bob = phone_session(&work, "bob").await;
    assert_eq!(
        enroll(&work, &bob, &phone, &token).await.ok()["status"],
        "enrolled"
    );
    exchange(&work, &bob, &phone).await.ok();

    let list = deployment
        .operator
        .list_devices("work")
        .await
        .expect("list");
    assert!(list.starts_with("C39X\tenrolled "), "{list}");
    assert!(!list.contains(&token), "{list}");
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn one_of_many_keys_gets_a_token() {
    let deployment = Deployment::empty().await;
    deployment.add("work", MANAGED).await;
    let work = deployment.tenant("work");
    let session = phone_session(&work, "ann").await;
    let token = deployment.device_token("work", "C39X").await;
    let keys: Vec<Dpop> = (0..8).map(|_| Dpop::new()).collect();
    let answers =
        futures_util::future::join_all(keys.iter().map(|key| enroll(&work, &session, key, &token)))
            .await;
    let mut enrolled = 0;
    for (answer, key) in answers.iter().zip(&keys) {
        if answer.status == StatusCode::OK {
            enrolled += 1;
            exchange(&work, &session, key).await.ok();
        } else {
            refused(answer, "token_used");
            refused(&exchange(&work, &session, key).await, "not_enrolled");
        }
    }
    assert_eq!(enrolled, 1);
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_token_counts_in_its_own_tenant_and_time() {
    let deployment = Deployment::empty().await;
    deployment.add("work", MANAGED).await;
    deployment.add("other", MANAGED).await;
    deployment.add("open", "").await;
    let (work, other, open) = (
        deployment.tenant("work"),
        deployment.tenant("other"),
        deployment.tenant("open"),
    );
    let token = deployment.device_token("work", "C39X").await;
    let phone = Dpop::new();
    let elsewhere = phone_session(&other, "ann").await;
    refused(
        &enroll(&other, &elsewhere, &phone, &token).await,
        "token_unknown",
    );
    let session = phone_session(&work, "ann").await;
    // Another tenant's session does not spend it either.
    assert_eq!(
        enroll(&work, &elsewhere, &phone, &token).await.status,
        StatusCode::UNAUTHORIZED
    );
    let store = deployment.store_of("work").await;
    let digest = t3_connect::contract::base64url(&t3_connect::contract::sha256(b"t3md_old"));
    assert!(
        store
            .issue_managed_token("old", &digest, 2, 1)
            .await
            .unwrap()
    );
    refused(
        &enroll(&work, &session, &phone, "t3md_old").await,
        "token_expired",
    );
    enroll(&work, &session, &phone, &token).await.ok();

    // A server that takes any device says so, and an app may always ask.
    let anywhere = phone_session(&open, "ann").await;
    let answer = enroll(&open, &anywhere, &phone, &token).await.ok();
    assert_eq!(answer["status"], "not_required");
    exchange(&open, &anywhere, &Dpop::new()).await.ok();
    let names = ["C39X".to_owned()];
    let none = deployment
        .operator
        .issue_device_tokens("open", &names)
        .await;
    assert!(none.unwrap_err().contains("[managed_devices]"));
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_new_token_replaces_a_phone_only_when_it_is_used() {
    let deployment = Deployment::empty().await;
    deployment.add("work", MANAGED).await;
    let work = deployment.tenant("work");
    let session = phone_session(&work, "ann").await;
    let tokens = deployment.device_tokens("work", &["C39X", "D40Y"]).await;
    let (phone, spare) = (Dpop::new(), Dpop::new());
    enroll(&work, &session, &phone, &tokens[0]).await.ok();

    // One spelling of a name is one device.
    let next = deployment.device_token("work", "c39x").await;
    exchange(&work, &session, &phone).await.ok();
    // The phone still has the token before.
    enroll(&work, &session, &phone, &tokens[0]).await.ok();
    refused(
        &enroll(&work, &session, &spare, &tokens[0]).await,
        "token_unknown",
    );
    // Installed again, so with a new key.
    let again = Dpop::new();
    enroll(&work, &session, &again, &next).await.ok();
    exchange(&work, &session, &again).await.ok();
    refused(&exchange(&work, &session, &phone).await, "not_enrolled");

    // A key that enrolls as another device is no longer the first one's.
    enroll(&work, &session, &again, &tokens[1]).await.ok();
    let list = deployment
        .operator
        .list_devices("work")
        .await
        .expect("list");
    assert!(list.contains("c39x\tnot enrolled"), "{list}");
    assert!(list.contains("D40Y\tenrolled"), "{list}");
    deployment
        .operator
        .remove_device("work", "C39X")
        .await
        .expect("removed");
    exchange(&work, &session, &again).await.ok();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_removed_phone_is_out_at_once() {
    let deployment = Deployment::empty().await;
    deployment.add("work", MANAGED).await;
    let work = deployment.tenant("work");
    let session = phone_session(&work, "ann").await;
    let token = deployment.device_token("work", "C39X").await;
    let key = Dpop::new();
    enroll(&work, &session, &key, &token).await.ok();
    let access = exchange(&work, &session, &key).await.ok();
    let snapshot = async || {
        let path = "/v1/mobile/agent-activity";
        let url = format!("{}{path}", work.relay_url);
        let access = text(&access, "access_token");
        let request = Request::get(path)
            .header("authorization", format!("DPoP {access}"))
            .header("dpop", key.proof("GET", &url, Some(&access)));
        work.send(request, "").await
    };
    snapshot().await.ok();
    deployment
        .operator
        .remove_device("work", " c39x ")
        .await
        .expect("removed");
    // The token it holds is good for half an hour more, and no longer enough.
    refused(&snapshot().await, "not_enrolled");
    refused(
        &enroll(&work, &session, &key, &token).await,
        "token_unknown",
    );
    assert!(
        deployment
            .operator
            .remove_device("work", "C39X")
            .await
            .is_err()
    );
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn no_app_gets_around_it_by_its_name() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let desktop: Value = sign_in(&home, DESKTOP, "ann").await;
    let session = text(&desktop, "access_token");
    let as_web = async || App::exchange(&home, &session, "t3-web", WEB_SCOPES, &Dpop::new()).await;
    as_web().await.ok();
    // First the devices enroll, and nobody is kept out.
    let begun = "[managed_devices]\nrequired = false\n";
    deployment.update(&deployment.settings("home", begun)).await;
    as_web().await.ok();
    let enrolled = Dpop::new();
    let token = deployment.device_token("home", "C39X").await;
    enroll(&home, &session, &enrolled, &token).await.ok();
    let discovery = home.get("/.well-known/openid-configuration").await.ok();
    assert_eq!(discovery["t3_connect"]["managed_devices"], false);
    // Required while people are signed in.
    deployment
        .update(&deployment.settings("home", MANAGED))
        .await;
    refused(&as_web().await, "not_enrolled");
    App::exchange(&home, &session, "t3-web", WEB_SCOPES, &enrolled)
        .await
        .ok();
    let allowed = "[managed_devices]\nallow_web_and_desktop = true\n";
    deployment
        .update(&deployment.settings("home", allowed))
        .await;
    as_web().await.ok();
    let phone = phone_session(&home, "ann").await;
    refused(&exchange(&home, &phone, &Dpop::new()).await, "not_enrolled");
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_phone_removed_during_a_return_cannot_mint() {
    use crate::{
        links::{connector, link},
        returning::{address_lookup, disconnected},
        support::{ENVIRONMENT_ID, Host},
    };
    let deployment = Deployment::forwarding("device_return_seconds = 5").await;
    deployment.add("home", MANAGED).await;
    let home = deployment.tenant("home");
    let session = phone_session(&home, "ann").await;
    let token = deployment.device_token("home", "C39X").await;
    let key = Dpop::new();
    enroll(&home, &session, &key, &token).await.ok();
    let app = App::sign_in_with(&home, &session, "t3-mobile", MOBILE_SCOPES, key).await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let running = connector(&home, &linked);
    running.ready().await;
    disconnected(&deployment, running).await;
    let read = address_lookup(&deployment).await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    let revoke = async {
        read.await;
        // Remove the enrollment before the operator's separate put-out
        // notification. The access recheck itself must reject this phone.
        let removed = deployment
            .store_of("home")
            .await
            .remove_managed_device("C39X")
            .await
            .expect("store");
        assert!(removed.is_some());
        let running = connector(&home, &linked);
        running.ready().await;
        running
    };
    let (answer, running) = tokio::join!(app.call(&home, "POST", &path, json!({})), revoke);
    refused(&answer, "not_enrolled");
    assert_eq!(*host.calls.borrow(), (0, 0));
    running.stop().await;
    host.stop();
    deployment.stop().await;
}
