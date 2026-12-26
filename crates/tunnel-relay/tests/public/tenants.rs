//! Tenants of one relay: what one has is nothing to another, and an operator
//! changes them while the relay serves.

use std::time::Duration;

use futures_util::StreamExt;
use http::{Request, StatusCode, header};
use serde_json::{Value, json};
use t3_connect::contract::jwt::{ACTIVITY_PUBLISH_TYP, HOST_REQUEST_TYP, TUNNEL_RECOVERY_TYP};
use tunnel_connector::ConnectorToken;
use tunnel_exit_node::connector::Rejection;

use crate::{
    links::{App, WEB_SCOPES, capabilities, challenge, connector, hostname, link},
    sign_in::{Attempt, MOBILE, WEB, sign_in, text},
    support::{DOMAIN, Deployment, Dpop, ENVIRONMENT_ID, Host, Tenant},
};

const LINKS: &str = "/v1/client/environment-links";

async fn environments(tenant: &Tenant<'_>, session: &str) -> usize {
    let answer = tenant.api("GET", "/v1/environments", session, json!({}));
    let answer = answer.await.ok();
    answer["environments"].as_array().expect("a list").len()
}

/// Both tenants have the same provider and let the same people in, so
/// nothing but the relay keeps them apart.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_sign_in_at_one_tenant_is_nothing_at_another() {
    let deployment = Deployment::start().await;
    deployment.add("work", "").await;
    let (home, work) = (deployment.tenant("home"), deployment.tenant("work"));
    let signed_in = sign_in(&home, WEB, "ann").await;
    let session = text(&signed_in, "access_token");
    assert_eq!(home.lists(&session).await, StatusCode::OK);
    assert_eq!(work.lists(&session).await, StatusCode::UNAUTHORIZED);
    let user = work.api("GET", "/oauth/userinfo", &session, json!({}));
    assert_eq!(user.await.status, StatusCode::UNAUTHORIZED);
    let renewal = text(&signed_in, "refresh_token");
    let refused = work.refresh("t3-web", &renewal).await;
    assert_eq!(refused.refused(400)["error"], "invalid_grant");
    let refused = App::exchange(&work, &session, "t3-web", WEB_SCOPES, &Dpop::new()).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    // Signing out at the wrong address signs nobody out.
    work.form("/oauth/revoke", &[("token", &session)]).await;
    assert_eq!(home.lists(&session).await, StatusCode::OK);

    // Every step of a sign-in belongs to where it began.
    let attempt = Attempt::begin(&home, WEB).await;
    let answer = Request::get(attempt.approved_by("ann")).header(header::COOKIE, &attempt.cookie);
    assert_eq!(work.send(answer, "").await.status, StatusCode::BAD_REQUEST);
    let attempt = Attempt::begin(&home, WEB).await;
    let code = attempt.code_for("ann").await;
    let refused = attempt.redeem_at(&work, &code).await;
    assert_eq!(refused.refused(400)["error"], "invalid_grant");
    attempt.redeem_at(&home, &code).await.ok();
    let client = [("client_id", "t3-code-cli")];
    let device = home.form("/oauth/device_authorization", &client).await.ok();
    let request = Request::post("/device")
        .header(header::ORIGIN, &work.relay_url)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    let typed = format!("user_code={}", text(&device, "user_code"));
    let page = work.send(request, &typed).await;
    assert!(!page.headers.contains_key(header::REFRESH));

    // An access token for one, with a proof for either address.
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/status");
    for origin in [&home.relay_url, &work.relay_url] {
        let proof = app
            .key
            .proof("POST", &format!("{origin}{path}"), Some(&app.token));
        let request = Request::post(path.as_str())
            .header(header::AUTHORIZATION, format!("DPoP {}", app.token))
            .header("dpop", proof);
        let answer = work.send(request, "{}").await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }

    // Keys, and with them everything the two sign.
    let (one, other) = (home.get("/oauth/jwks"), work.get("/oauth/jwks"));
    let (one, other) = (one.await.ok(), other.await.ok());
    assert_ne!(one["keys"][0]["x"], other["keys"][0]["x"]);

    // Somebody who wears out one tenant's patience has all of the other's.
    let wear_out = async |tenant: &Tenant<'_>| {
        for _ in 0..70 {
            let form = [("client_id", "t3-code-cli")];
            let answer = tenant.form("/oauth/device_authorization", &form).await;
            if answer.status == StatusCode::TOO_MANY_REQUESTS {
                return true;
            }
        }
        false
    };
    assert!(wear_out(&home).await);
    work.form("/oauth/device_authorization", &client).await.ok();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_host_linked_to_one_tenant_is_nothing_at_another() {
    let deployment = Deployment::start().await;
    deployment.add("work", "").await;
    let (home, work) = (deployment.tenant("home"), deployment.tenant("work"));
    let (ann, worker) = (home.session("ann").await, work.session("ann").await);
    let host = Host::start(&home.relay_url).await;

    // What it takes to link, taken elsewhere.
    let submit = async |tenant: &Tenant<'_>, session: &str, proof: String| {
        let mut body = capabilities(true);
        body["proof"] = proof.into();
        tenant.api("POST", LINKS, session, body).await.status
    };
    let foreign = challenge(&home, &ann, true).await;
    let proof = Host::with_key(&work.relay_url, host.key.clone())
        .await
        .link_proof(&foreign);
    assert_eq!(submit(&work, &worker, proof).await, StatusCode::BAD_REQUEST);
    let proof = host.link_proof(&challenge(&work, &worker, true).await);
    assert_eq!(submit(&work, &worker, proof).await, StatusCode::BAD_REQUEST);

    let linked = link(&home, &ann, &host).await;
    let running = connector(&home, &linked);
    running.ready().await;
    let name = hostname(&linked);
    let seen = async |name: &str| {
        let answer = deployment.send(name, Request::get("/seen"), "").await;
        answer.status.as_u16()
    };
    assert_eq!(seen(&name).await, 200);

    // The same person sees nothing of it, and reaches nothing.
    assert_eq!(environments(&home, &ann).await, 1);
    assert_eq!(environments(&work, &worker).await, 0);
    let app = App::sign_in(&work, &worker, "t3-web", WEB_SCOPES).await;
    for action in ["status", "connect"] {
        let path = format!("/v1/environments/{ENVIRONMENT_ID}/{action}");
        let answer = app.call(&work, "POST", &path, json!({})).await;
        assert!(answer.status.is_client_error(), "{action}: {answer:?}");
    }
    let path = format!("{LINKS}/{ENVIRONMENT_ID}");
    work.api("DELETE", &path, &worker, json!({})).await;
    assert_eq!(environments(&home, &ann).await, 1);
    assert_eq!(seen(&name).await, 200);

    // The host's own credential.
    let credential = text(&linked, "environmentCredential");
    let account = home.account(&ann).await;
    let tunnel_id = &linked["endpointRuntime"]["tunnelId"];
    let recover = host.claims(json!({
        "action": "register", "cloudUserId": account, "tunnelId": tunnel_id,
        "origin": host.origin(),
    }));
    let activity = host.claims(json!({ "threadId": "t1", "state": null }));
    for (path, body) in [
        (
            "tunnel/recovery",
            json!({ "cloudUserId": account, "tunnelId": tunnel_id, "origin": host.origin(),
                "proof": host.sign(TUNNEL_RECOVERY_TYP, &recover) }),
        ),
        (
            "threads/t1/agent-activity",
            json!({ "state": null, "proof": host.sign(ACTIVITY_PUBLISH_TYP, &activity) }),
        ),
        ("hooks/wake", json!({})),
        (
            "link-preferences",
            json!({ "holdWebhooksWhileOffline": true }),
        ),
    ] {
        let path = format!("/v1/environments/{ENVIRONMENT_ID}/{path}");
        let answer = work.api("POST", &path, &credential, body).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
    }

    // The connector's token, which names the server it is for.
    let token = text(&linked["endpointRuntime"], "connectorToken");
    let mut moved = ConnectorToken::decode(&token).expect("a token");
    moved.server.clone_from(&work.relay_url);
    let mut lost = deployment.connect_host(&moved.encode());
    lost.rejected(Rejection::TokenUnknown).await;
    lost.stop().await;

    // A name under the other tenant's label, and a webhook at its address.
    let elsewhere = Host::with_key(&work.relay_url, host.key.clone()).await;
    let there = link(&work, &worker, &elsewhere).await;
    assert_ne!(linked["cloudMintPublicKey"], there["cloudMintPublicKey"]);
    let key = &name[..16];
    assert_eq!(name, format!("{key}--home.{DOMAIN}"));
    assert_eq!(seen(&format!("{key}--work.{DOMAIN}")).await, 503);
    let hook = format!("/v1/hooks/{key}/build/token");
    let answer = work.send(Request::post(hook.as_str()), "").await;
    assert_eq!(answer.refused(404)["error"], "hook_not_found");

    // One host may be linked to both, and each link ends by itself.
    let there_running = connector(&work, &there);
    there_running.ready().await;
    assert_eq!(seen(&hostname(&there)).await, 200);
    let unlinked = work.api("DELETE", &path, &worker, json!({})).await;
    assert_eq!(unlinked.ok()["ok"], true);
    assert_eq!(seen(&hostname(&there)).await, 503);
    assert_eq!(seen(&name).await, 200);
    there_running.stop().await;
    running.stop().await;
    host.stop();
    elsewhere.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn requests_and_phones_of_one_tenant_are_unknown_at_another() {
    let deployment = Deployment::start().await;
    deployment.add("work", "").await;
    let (home, work) = (deployment.tenant("home"), deployment.tenant("work"));
    let (ann, worker) = (home.session("ann").await, work.session("ann").await);
    let host = Host::start(&home.relay_url).await;
    let send = async |tenant: &Tenant<'_>, path: &str, claims: Value| {
        let proof = host.sign(HOST_REQUEST_TYP, &host.claims(claims));
        let request = Request::post(path).header(header::CONTENT_TYPE, "application/json");
        tenant
            .send(request, &json!({ "proof": proof }).to_string())
            .await
    };
    let ask = json!({
        "action": "create", "address": "ann@example.test", "managedTunnelsEnabled": true,
        "environmentPublicKey": host.key.public().to_pem(),
        "reported": {"hostName": "box", "platform": "linux", "arch": "x64", "version": "1"},
    });
    // Its proof is for one server.
    let refused = send(&work, "/v1/host-requests", ask.clone()).await;
    assert!(refused.status.is_client_error());
    let created = send(&home, "/v1/host-requests", ask).await.ok();
    let id = text(&created, "requestId");
    let list = "/v1/client/host-requests";
    let waiting = async |tenant: &Tenant<'_>, session: &str| {
        let answer = tenant.api("GET", list, session, json!({})).await.ok();
        answer["requests"].as_array().expect("a list").clone()
    };
    let seen = waiting(&home, &ann).await;
    assert_eq!(seen.len(), 1);
    assert!(waiting(&work, &worker).await.is_empty());
    let approval = json!({ "hostKeyThumbprint": seen[0]["hostKeyThumbprint"] });
    let approve = format!("{list}/{id}/approve");
    let refused = work.api("POST", &approve, &worker, approval).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
    let poll = json!({ "action": "poll", "requestId": id });
    let path = format!("/v1/host-requests/{id}/poll");
    assert!(
        send(&work, &path, poll.clone())
            .await
            .status
            .is_client_error()
    );
    assert_eq!(send(&home, &path, poll).await.ok()["status"], "pending");

    let phone = text(&sign_in(&home, MOBILE, "ann").await, "access_token");
    let phone = App::sign_in(&home, &phone, "t3-mobile", "mobile:registration").await;
    let device = json!({"deviceId": "d1", "label": "Phone", "platform": "ios",
        "iosMajorVersion": 20, "preferences": {
            "liveActivitiesEnabled": true, "notificationsEnabled": true, "notifyOnApproval": true,
            "notifyOnInput": true, "notifyOnCompletion": true, "notifyOnFailure": true}});
    phone
        .call(&home, "POST", "/v1/mobile/devices", device)
        .await
        .ok();
    let phones = async |tenant: &Tenant<'_>, session: &str| {
        let answer = tenant.api("GET", "/v2/client/devices", session, json!({}));
        let answer = answer.await.ok();
        answer["devices"].as_array().expect("a list").len()
    };
    assert_eq!(phones(&home, &ann).await, 1);
    assert_eq!(phones(&work, &worker).await, 0);
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_operator_changes_tenants_while_the_relay_serves() {
    let deployment = Deployment::empty().await;
    let operator = &deployment.operator;
    let unknown = deployment.tenant("home");
    let answer = unknown.get("/health").await;
    let refused = answer.refused(421);
    assert_eq!(refused["error"], "tenant_unknown");

    // The next request already finds a tenant that was just added.
    let added = operator.add(&deployment.settings("home", "")).await;
    let added = added.expect("add");
    assert_eq!(unknown.get("/").await.status, StatusCode::OK);
    assert!(added.contains("/oauth/callback"), "{added}");
    assert!(added.contains("T3CODE_RELAY_URL=https://home."), "{added}");
    assert!(!added.contains("Warning"), "{added}");
    deployment.until_status("home", StatusCode::OK).await;
    let twice = operator.add(&deployment.settings("home", "")).await;
    assert!(twice.expect_err("a label is unique").contains("already"));
    let file = deployment
        .settings("other", "")
        .replace("\"client\"", "\"missing\"");
    assert!(
        operator.add(&file).await.is_err(),
        "a file that is not there"
    );
    let refused = operator.remove("home").await.expect_err("it is served");
    assert!(refused.contains("Suspend it first"), "{refused}");

    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let running = connector(&home, &linked);
    running.ready().await;
    let name = hostname(&linked);
    let open = async || {
        let stream = deployment.dial(&name).await;
        tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream).await
    };
    let ends = async |mut socket: tokio_tungstenite::WebSocketStream<_>| {
        let ended = async { while let Some(Ok(_)) = socket.next().await {} };
        tokio::time::timeout(Duration::from_secs(10), ended)
            .await
            .expect("the open connection ends");
    };

    // Suspended, it answers what a host's link survives.
    let (socket, _) = open().await.expect("a socket");
    operator.suspend("home").await.expect("suspend");
    deployment
        .until_status("home", StatusCode::SERVICE_UNAVAILABLE)
        .await;
    ends(socket).await;
    assert!(open().await.is_err());
    assert!(operator.list().await.expect("list").0.contains("suspended"));
    operator.resume("home").await.expect("resume");
    deployment.until_status("home", StatusCode::OK).await;
    assert_eq!(home.lists(&session).await, StatusCode::OK);
    let (mut socket, _) = open().await.expect("the link is as it was");

    // A change that takes nothing from anyone leaves connections alone, and
    // one that does ends them.
    let renamed = deployment
        .settings("home", "")
        .replace("The home", "Another");
    deployment.update(&renamed).await;
    let page = home.get("/.well-known/openid-configuration").await.ok();
    assert_eq!(page["t3_connect"]["name"], "Another server");
    let quiet = tokio::time::timeout(Duration::from_millis(200), socket.next()).await;
    assert!(quiet.is_err(), "still open");
    let without = deployment.settings("home", "").replace("\"ann\", ", "");
    deployment.update(&without).await;
    ends(socket).await;
    assert!(open().await.is_err(), "its owner is not let in any more");
    assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
    deployment.update(&deployment.settings("home", "")).await;
    let (socket, _) = open().await.expect("a socket");

    // Removed, nothing of it is left for a namesake.
    operator.suspend("home").await.expect("suspend");
    operator.remove("home").await.expect("remove");
    ends(socket).await;
    deployment
        .until_status("home", StatusCode::MISDIRECTED_REQUEST)
        .await;
    assert!(operator.remove("home").await.is_err());
    deployment.add("home", "").await;
    assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
    let session = home.session("ann").await;
    assert_eq!(environments(&home, &session).await, 0);
    assert_eq!(
        deployment
            .send(&name, Request::get("/seen"), "")
            .await
            .status
            .as_u16(),
        503
    );
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

/// For when a key may have leaked: whoever has it reaches nothing any more,
/// and the hosts come back once they are linked again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn new_keys_end_every_tunnel_until_its_host_is_linked_again() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let before = link(&home, &home.session("ann").await, &host).await;
    let old = connector(&home, &before);
    old.ready().await;
    let seen = async |name: &str| {
        let answer = deployment.send(name, Request::get("/seen"), "").await;
        answer.status.as_u16()
    };
    assert_eq!(seen(&hostname(&before)).await, 200);

    deployment
        .update(&deployment.settings("home", "key_generation = 2"))
        .await;
    assert_eq!(seen(&hostname(&before)).await, 503);
    let session = home.session("ann").await;
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    assert_eq!(app.status(&home).await["status"], "offline");
    let account = home.account(&session).await;
    let tunnel_id = &before["endpointRuntime"]["tunnelId"];
    let proof = host.claims(json!({
        "action": "recover", "cloudUserId": account, "tunnelId": tunnel_id,
        "origin": host.origin(),
    }));
    let body = json!({ "cloudUserId": account, "tunnelId": tunnel_id, "origin": host.origin(),
        "proof": host.sign(TUNNEL_RECOVERY_TYP, &proof) });
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/tunnel/recovery");
    let credential = text(&before, "environmentCredential");
    let refused = home.api("POST", &path, &credential, body).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);

    // The old connector still runs, as a thief's would.
    let after = link(&home, &session, &host).await;
    assert_ne!(&after["endpointRuntime"]["tunnelId"], tunnel_id);
    assert_ne!(hostname(&after), hostname(&before));
    assert_eq!(seen(&hostname(&after)).await, 503);
    let new = connector(&home, &after);
    new.ready().await;
    assert_eq!(seen(&hostname(&after)).await, 200);
    assert_eq!(seen(&hostname(&before)).await, 503);
    old.stop().await;
    new.stop().await;
    host.stop();
    deployment.stop().await;
}

/// What an earlier key made is looked for once for each key, and not again
/// whenever something else in the tenant's file changes.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn only_a_new_key_has_every_address_read() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    link(&home, &home.session("ann").await, &host).await;
    let index = format!("{}:idx:addresses:", deployment.config.redis_namespace);
    let mut commands = deployment.watch_redis(&index).await;
    let mut reads = || {
        std::iter::from_fn(|| commands.try_recv().ok())
            .filter(|line| line.contains("\"SMEMBERS\""))
            .count()
    };
    let on = deployment.settings("home", "");
    let off = format!("http_body_zstd = false\n{on}");
    for file in [off.as_str(), on.as_str(), off.as_str()] {
        deployment.update(file).await;
        assert_eq!(reads(), 0);
    }
    let settings = deployment.settings("home", "key_generation = 2");
    deployment.update(&settings).await;
    assert_eq!(reads(), 1);
    host.stop();
    deployment.stop().await;
}

/// An update can take a setting away that a tenant still has in Redis.  The
/// operator hears of it before the update, and the relay says it at its start.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_tenant_this_version_cannot_open_is_named() {
    let mut deployment = Deployment::start().await;
    let other = deployment.settings("other", "");
    deployment.operator.add(&other).await.expect("add");
    deployment.until_status("other", StatusCode::OK).await;
    let said = deployment.operator.check_stored().await.expect("all open");
    assert!(said.ends_with("There are 2."), "{said}");
    assert!(deployment.left_out().is_empty());

    for (planted, reason) in [
        (
            json!({ "clerk": { "issuer": "https://clerk.t3.test" } }),
            "[adapter.clerk]",
        ),
        (json!({ "planted": 1 }), "planted"),
        // What a value is does not show, whatever type it has now.
        (
            json!({ "web_origins": "canary-7f3a" }),
            "[adapter]: web_origins: expected a sequence",
        ),
    ] {
        deployment
            .stored("home", |settings| {
                for (name, value) in planted.as_object().expect("a table") {
                    settings["adapter"][name] = value.clone();
                }
            })
            .await;
        deployment
            .until_status("home", StatusCode::SERVICE_UNAVAILABLE)
            .await;
        let (listed, left_out) = deployment.operator.list().await.expect("list");
        let states: Vec<_> = listed
            .lines()
            .map(|line| line.split('\t').take(2).collect::<Vec<_>>())
            .collect();
        assert_eq!(states, [["home", "not-open"], ["other", "active"]]);
        assert_eq!(left_out.len(), 1, "{left_out:?}");
        assert!(left_out[0].starts_with("home cannot be opened: "));
        assert!(left_out[0].contains(reason), "{left_out:?}");
        let said = deployment.operator.check_stored().await.unwrap_err();
        assert!(said.contains("1 of 2 tenants"), "{said}");
        assert!(said.ends_with(&left_out[0]), "{said}");
        assert!(!said.contains("canary"), "{said}");

        deployment.restart().await;
        assert_eq!(deployment.left_out(), ["home"]);
        deployment.until_status("other", StatusCode::OK).await;

        // Its file as this version wants it brings it back.
        let home = deployment.settings("home", "");
        deployment.update(&home).await;
        deployment.until_status("home", StatusCode::OK).await;
        deployment.operator.check_stored().await.expect("all open");
    }

    // One that is suspended would stay out when it is resumed.
    deployment
        .stored("home", |settings| settings["planted"] = json!(1))
        .await;
    deployment.operator.suspend("home").await.expect("suspend");
    let (listed, left_out) = deployment.operator.list().await.expect("list");
    assert!(listed.starts_with("home\tsuspended\t"), "{listed}");
    assert!(
        left_out[0].contains("unknown field `planted`"),
        "{left_out:?}"
    );
    assert!(deployment.operator.check_stored().await.is_err());
}
