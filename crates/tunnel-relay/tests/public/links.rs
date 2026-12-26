//! A linked host, reached through the relay.

use std::time::Duration;

use aws_lc_rs::hmac;
use futures_util::{SinkExt, StreamExt};
use http::{Request, StatusCode};
use serde_json::{Value, json};
use t3_connect::contract::{
    jwt::{ACTIVITY_PUBLISH_TYP, HOST_REQUEST_TYP, LINK_PROOF_TYP, TUNNEL_RECOVERY_TYP},
    time::iso,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;
use tunnel_exit_node::connector::Rejection;
use tunnel_public::digest::base64url;

use crate::sign_in::{MOBILE, sign_in, text};
use crate::support::{Answer, Connector, DOMAIN, Deployment, Dpop, ENVIRONMENT_ID, Host, Tenant};

const TUNNELS: &str = "managedTunnelsEnabled";

pub fn capabilities(tunnels: bool) -> Value {
    json!({"notificationsEnabled": true, "liveActivitiesEnabled": true, TUNNELS: tunnels})
}

pub async fn challenge(tenant: &Tenant<'_>, session: &str, tunnels: bool) -> String {
    let answer = tenant
        .api(
            "POST",
            "/v1/client/environment-link-challenges",
            session,
            capabilities(tunnels),
        )
        .await
        .ok();
    answer["challenge"].as_str().expect("challenge").to_owned()
}

pub async fn link(tenant: &Tenant<'_>, session: &str, host: &Host) -> Value {
    let challenge = challenge(tenant, session, true).await;
    let mut body = capabilities(true);
    body["proof"] = host.link_proof(&challenge).into();
    tenant
        .api("POST", "/v1/client/environment-links", session, body)
        .await
        .ok()
}

pub fn hostname(linked: &Value) -> String {
    let url = linked["endpoint"]["httpBaseUrl"].as_str().expect("url");
    url.strip_prefix("https://")
        .and_then(|url| url.split(':').next())
        .expect("an https origin")
        .to_owned()
}

pub fn connector(tenant: &Tenant<'_>, linked: &Value) -> Connector {
    tenant.deployment.connect_host(
        linked["endpointRuntime"]["connectorToken"]
            .as_str()
            .expect("token"),
    )
}

/// A signed-in app with its own key.
pub struct App {
    pub key: Dpop,
    pub token: String,
    relay_url: String,
}

impl App {
    pub async fn sign_in(tenant: &Tenant<'_>, session: &str, client: &str, scope: &str) -> Self {
        let key = Dpop::new();
        let answer = Self::exchange(tenant, session, client, scope, &key).await;
        let answer = answer.ok();
        assert_eq!(answer["token_type"], "DPoP");
        assert_eq!(answer["scope"], scope);
        Self {
            key,
            token: answer["access_token"].as_str().expect("token").to_owned(),
            relay_url: tenant.relay_url.clone(),
        }
    }

    pub async fn exchange(
        tenant: &Tenant<'_>,
        session: &str,
        client: &str,
        scope: &str,
        key: &Dpop,
    ) -> Answer {
        let url = format!("{}/v1/client/dpop-token", tenant.relay_url);
        let body = serde_urlencoded::to_string([
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", session),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
            (
                "requested_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("resource", &tenant.relay_url),
            ("scope", scope),
            ("client_id", client),
        ])
        .expect("form");
        let request = Request::post("/v1/client/dpop-token")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("dpop", key.proof("POST", &url, None));
        tenant.send(request, &body).await
    }

    fn request(&self, method: &str, path: &str) -> http::request::Builder {
        let url = format!("{}{path}", self.relay_url);
        Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("DPoP {}", self.token))
            .header("dpop", self.key.proof(method, &url, Some(&self.token)))
            .header("content-type", "application/json")
    }

    pub async fn call(&self, tenant: &Tenant<'_>, method: &str, path: &str, body: Value) -> Answer {
        tenant
            .send(self.request(method, path), &body.to_string())
            .await
    }

    pub async fn status(&self, tenant: &Tenant<'_>) -> Value {
        let path = format!("/v1/environments/{ENVIRONMENT_ID}/status");
        self.call(tenant, "POST", &path, json!({})).await.ok()
    }
}

pub const WEB_SCOPES: &str = "environment:connect environment:status";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_linked_host_is_reached_through_its_tunnel() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    assert!(name.ends_with(DOMAIN));
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;

    // Linked, and nothing is connected yet.
    let offline = app.status(&home).await;
    assert_eq!(offline["status"], "offline");
    assert_eq!(offline["endpointFailure"], "tunnel_down");
    let direct = deployment.send(&name, Request::get("/seen"), "").await;
    assert_eq!(direct.status.as_u16(), 503);
    assert_eq!(direct.headers["agent-uplink-error"], "device_offline");
    assert_eq!(direct.headers["x-t3-relay-error"], "device_offline");

    let connector = connector(&home, &linked);
    connector.ready().await;
    let online = app.status(&home).await;
    assert_eq!(online["status"], "online");
    assert_eq!(online["descriptor"]["label"], "Ann's laptop");
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    let connected = app.call(&home, "POST", &path, json!({})).await.ok();
    assert_eq!(connected["credential"], "minted");
    assert_eq!(connected["endpoint"], linked["endpoint"]);

    // What T3 Code sees of a request.
    let request = Request::post("/seen?a=1")
        .header("x-forwarded-for", "127.0.0.1")
        .header("cf-connecting-ip", "127.0.0.1")
        .header("x-agent-uplink-request", "mine")
        .header("x-t3-relay-request", "mine")
        .header("cookie", "session=1");
    let seen = deployment.send(&name, request, "hello").await.ok();
    assert_eq!(seen["uri"], "/seen?a=1");
    assert_eq!(seen["body"], "hello");
    assert_eq!(
        seen["headers"]["host"],
        name.clone() + home.relay_url.trim_start_matches("https://home.t3.test")
    );
    assert_eq!(seen["headers"]["x-forwarded-for"], "127.0.0.1");
    assert_eq!(seen["headers"]["x-forwarded-proto"], "https");
    assert_eq!(seen["headers"]["cookie"], "session=1");
    assert!(seen["headers"]["cf-connecting-ip"].is_null());
    let id = &seen["headers"]["x-agent-uplink-request"];
    assert!(id.is_string() && id != "mine", "{id}");
    assert_eq!(&seen["headers"]["x-t3-relay-request"], id);

    // More than any buffer on the way.
    let large = "x".repeat(8 * 1024 * 1024);
    let echoed = deployment
        .send(&name, Request::post("/large"), &large)
        .await;
    assert_eq!(echoed.body.len(), large.len());

    // T3 Code's own protocol is a WebSocket.
    let stream = deployment.dial(&name).await;
    let (mut socket, _) = tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream)
        .await
        .expect("WebSocket");
    for size in [1, 1000, 300_000] {
        let message = Message::binary(vec![7_u8; size]);
        socket.send(message.clone()).await.expect("send");
        let back = tokio::time::timeout(Duration::from_secs(10), socket.next()).await;
        assert_eq!(
            back.expect("in time").expect("open").expect("frame"),
            message
        );
    }

    // Unlinking ends the connection that is open now.
    let path = format!("/v1/client/environment-links/{ENVIRONMENT_ID}");
    let unlinked = home.api("DELETE", &path, &session, json!({})).await.ok();
    assert_eq!(unlinked["ok"], true);
    let ended = tokio::time::timeout(Duration::from_secs(20), socket.next())
        .await
        .expect("the socket ends");
    assert!(!matches!(ended, Some(Ok(Message::Binary(_)))), "{ended:?}");
    let gone = deployment.send(&name, Request::get("/seen"), "").await;
    assert_eq!(gone.status.as_u16(), 503);
    let mut connector = connector;
    connector.rejected(Rejection::DeviceRevoked).await;
    connector.stop().await;
    host.stop();
    deployment.stop().await;
}

/// A token joins one device.  Whoever joins with it last is that device, and
/// a machine it displaced does not take it back.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn the_newest_key_is_the_devices() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let token = text(&linked["endpointRuntime"], "connectorToken");
    let seen = async || {
        let name = hostname(&linked);
        let answer = deployment.send(&name, Request::get("/seen"), "").await;
        answer.status
    };
    let first = deployment.connect_machine(&token, "first");
    first.ready().await;
    first.stop().await;
    // The same machine is the same device.
    let mut first = deployment.connect_machine(&token, "first");
    first.ready().await;

    let second = deployment.connect_machine(&token, "second");
    first.rejected(Rejection::KeyReplaced).await;
    second.ready().await;
    assert_eq!(seen().await, StatusCode::OK);
    first.stop().await;
    let mut first = deployment.connect_machine(&token, "first");
    first.rejected(Rejection::KeyReplaced).await;
    assert_eq!(seen().await, StatusCode::OK);
    first.stop().await;
    second.stop().await;
    host.stop();
    deployment.stop().await;
}

/// Link `host` as if it were another of the same person's machines.
pub async fn link_as(
    tenant: &Tenant<'_>,
    session: &str,
    host: &Host,
    environment_id: &str,
) -> Answer {
    let challenge = challenge(tenant, session, true).await;
    let mut claims = host.link_claims(&challenge);
    claims["iss"] = format!("t3-env:{environment_id}").into();
    for id in ["sub", "environmentId"] {
        claims[id] = environment_id.into();
    }
    claims["descriptor"]["environmentId"] = environment_id.into();
    let mut body = capabilities(true);
    body["proof"] = host.sign(LINK_PROOF_TYP, &claims).into();
    tenant
        .api("POST", "/v1/client/environment-links", session, body)
        .await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_app_is_told_the_limit_that_links_are_held_to() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let told = async || {
        home.api("GET", "/v1/client/t3chat-link", &session, json!({}))
            .await
            .ok()
    };

    let answer = told().await;
    assert_eq!(
        answer,
        json!({"available": false, "link": null, "maxTunnelsOverride": 2})
    );
    link(&home, &session, &host).await;
    link_as(&home, &session, &host, "env-second").await.ok();
    let refused = link_as(&home, &session, &host, "env-third")
        .await
        .refused(403);
    assert_eq!(refused["maxTunnels"], answer["maxTunnelsOverride"]);

    // An operator raises it while the relay runs.
    let file = deployment.settings("home", "");
    let raised = file.replace("max_tunnels_per_user = 2", "max_tunnels_per_user = 3");
    deployment.update(&raised).await;
    assert_eq!(told().await["maxTunnelsOverride"], 3);
    link_as(&home, &session, &host, "env-third").await.ok();

    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_host_that_restarts_keeps_its_name() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let credential = linked["environmentCredential"]
        .as_str()
        .expect("credential")
        .to_owned();
    let running = connector(&home, &linked);
    running.ready().await;
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;

    // T3 Code is gone and the connector is not.
    let key = host.key.clone();
    host.stop();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let answer = deployment.send(&name, Request::get("/seen"), "").await;
    assert_eq!(answer.status, StatusCode::BAD_GATEWAY);
    assert_eq!(answer.headers["agent-uplink-error"], "service_unreachable");
    assert_eq!(
        app.status(&home).await["endpointFailure"],
        "origin_unreachable"
    );

    // It comes back on another port and says so.
    let host = Host::with_key(&home.relay_url, key).await;
    let account = home.account(&session).await;
    let tunnel_id = linked["endpointRuntime"]["tunnelId"].clone();
    let register = |host: &Host| {
        let claims = json!({"action": "register", "cloudUserId": account, "tunnelId": tunnel_id,
            "origin": host.origin()});
        json!({"cloudUserId": account, "tunnelId": tunnel_id, "origin": host.origin(),
            "proof": host.sign(TUNNEL_RECOVERY_TYP, &host.claims(claims))})
    };
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/tunnel/recovery");
    let body = register(&host);
    let registered = home
        .api("POST", &path, &credential, body.clone())
        .await
        .ok();
    assert_eq!(registered["status"], "ready");
    let replayed = home.api("POST", &path, &credential, body).await;
    assert_eq!(replayed.refused(401)["reason"], "not_authorized");
    let moved = async {
        while deployment
            .send(&name, Request::get("/seen"), "")
            .await
            .status
            != StatusCode::OK
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), moved)
        .await
        .expect("the connector learns the new port");

    // It shuts down and gives the tunnel back, then starts again.
    running.stop().await;
    let release = format!("/v1/client/environment-links/{ENVIRONMENT_ID}/tunnel");
    let released = home.api("DELETE", &release, &session, json!({})).await;
    assert_eq!(released.ok()["ok"], true);
    assert_eq!(app.status(&home).await["offlineReason"], "tunnel_released");
    let registered = home
        .api("POST", &path, &credential, register(&host))
        .await
        .ok();
    assert_eq!(registered["status"], "recovery_required");
    let claims = json!({"action": "recover", "cloudUserId": account, "origin": host.origin()});
    let body = json!({"cloudUserId": account, "origin": host.origin(),
        "proof": host.sign(TUNNEL_RECOVERY_TYP, &host.claims(claims))});
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/tunnel");
    let recovered = home.api("POST", &path, &credential, body).await.ok();
    assert_eq!(recovered["endpoint"], linked["endpoint"]);
    // The name is the same, and the old token is of no use.
    assert_ne!(recovered["endpointRuntime"]["tunnelId"], tunnel_id);
    let mut outdated = connector(&home, &linked);
    outdated.rejected(Rejection::DeviceRevoked).await;
    outdated.stop().await;
    let running = connector(&home, &recovered);
    running.ready().await;
    assert_eq!(app.status(&home).await["status"], "online");
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn links_need_a_fresh_challenge_and_an_allowed_user() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let (ann, bob) = (home.session("ann").await, home.session("bob").await);
    let host = Host::start(&home.relay_url).await;
    let links = "/v1/client/environment-links";
    let submit = |session: String, proof: String, tunnels: bool| {
        let mut body = capabilities(tunnels);
        body["proof"] = proof.into();
        let home = &home;
        async move { home.api("POST", links, &session, body).await }
    };

    // Someone else's challenge, and one that did not include a tunnel.
    let for_ann = challenge(&home, &ann, true).await;
    let refused = submit(bob.clone(), host.link_proof(&for_ann), true).await;
    assert_eq!(refused.refused(400)["reason"], "challenge_invalid");
    let without = challenge(&home, &ann, false).await;
    let refused = submit(ann.clone(), host.link_proof(&without), true).await;
    assert_eq!(refused.refused(400)["reason"], "challenge_invalid");

    // A tunnel must not lead anywhere but the host itself.
    let mut elsewhere = host.link_claims(&challenge(&home, &ann, true).await);
    elsewhere["origin"]["localHttpHost"] = "192.168.0.1".into();
    let proof = host.sign("t3-env-link+jwt", &elsewhere);
    let refused = submit(ann.clone(), proof, true).await;
    assert_eq!(refused.refused(400)["reason"], "origin_not_allowed");

    // A proof works once, and so does a challenge.
    let proof = host.link_proof(&for_ann);
    submit(ann.clone(), proof.clone(), true).await.ok();
    let refused = submit(ann.clone(), proof, true).await;
    assert_eq!(refused.refused(400)["reason"], "replayed_nonce");
    let refused = submit(ann.clone(), host.link_proof(&for_ann), true).await;
    assert_eq!(refused.refused(400)["reason"], "challenge_invalid");

    // The id under another key is not this environment.
    let impostor = Host::start(&home.relay_url).await;
    let proof = impostor.link_proof(&challenge(&home, &ann, true).await);
    let refused = submit(ann.clone(), proof, true).await;
    assert_eq!(refused.refused(400)["reason"], "environment_key_mismatch");

    // A list is one person's.
    let list = |token: String| {
        let home = &home;
        async move { home.api("GET", "/v1/environments", &token, json!({})).await }
    };
    assert_eq!(
        list(ann.clone()).await.ok()["environments"][0]["label"],
        "Ann's laptop"
    );
    assert_eq!(
        list(bob).await.ok()["environments"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );
    host.stop();
    impostor.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_client_must_prove_its_key_for_every_request() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    link(&home, &session, &host).await;
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/status");

    let url = format!("{}{path}", home.relay_url);
    let proof = app.key.proof("POST", &url, Some(&app.token));
    let send = |proof: String, token: String| {
        let request = Request::post(path.as_str())
            .header("authorization", format!("DPoP {token}"))
            .header("dpop", proof);
        let home = &home;
        async move { home.send(request, "{}").await }
    };
    send(proof.clone(), app.token.clone()).await.ok();
    let replayed = send(proof, app.token.clone()).await;
    assert_eq!(replayed.headers["www-authenticate"], "DPoP");
    assert_eq!(replayed.refused(401)["dpopFailureReason"], "replay");
    let stolen = Dpop::new().proof("POST", &url, Some(&app.token));
    let refused = send(stolen, app.token.clone()).await.refused(401);
    assert_eq!(refused["dpopFailureReason"], "key_mismatch");

    // The web client has no scope for a phone's routes.
    let refused = app
        .call(&home, "GET", "/v1/mobile/agent-activity", json!({}))
        .await;
    assert_eq!(refused.refused(401)["reason"], "invalid_dpop");
    let refused = App::exchange(
        &home,
        &session,
        "t3-web",
        "mobile:registration",
        &Dpop::new(),
    )
    .await;
    assert_eq!(refused.refused(401)["reason"], "not_authorized");

    // Browsers ask first.
    let preflight = Request::builder()
        .method("OPTIONS")
        .uri(path.as_str())
        .header("origin", "https://app.example.test");
    let answer = home.send(preflight, "").await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
    assert_eq!(answer.headers["access-control-allow-origin"], "*");
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_phone_sees_what_agents_do() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let credential = linked["environmentCredential"].as_str().expect("token");
    let state = json!({
        "environmentId": ENVIRONMENT_ID, "threadId": "t1", "projectTitle": "Project",
        "threadTitle": "Fix it", "phase": "waiting_for_input", "headline": "Input needed",
        "modelTitle": "Model", "updatedAt": iso(chrono::Utc::now()), "deepLink": "/t1",
    });
    let claims = host.claims(json!({"threadId": "t1", "state": state}));
    let proof = host.sign(ACTIVITY_PUBLISH_TYP, &claims);
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/threads/t1/agent-activity");
    let body = json!({"state": state, "proof": proof});
    home.api("POST", &path, credential, body.clone()).await.ok();
    let replayed = home.api("POST", &path, credential, body).await;
    assert_eq!(replayed.refused(401)["reason"], "replayed_nonce");
    let mut altered = state.clone();
    altered["threadTitle"] = "Something else".into();
    let body = json!({"state": altered, "proof": host.sign(ACTIVITY_PUBLISH_TYP, &claims)});
    let refused = home.api("POST", &path, credential, body).await;
    assert_eq!(
        refused.refused(401)["reason"],
        "invalid_signature_or_payload"
    );

    let phone = text(&sign_in(&home, MOBILE, "ann").await, "access_token");
    let phone = App::sign_in(&home, &phone, "t3-mobile", "mobile:registration").await;
    let snapshot = phone
        .call(&home, "GET", "/v1/mobile/agent-activity", json!({}))
        .await
        .ok();
    assert_eq!(snapshot["aggregate"]["activeCount"], 1);
    assert_eq!(snapshot["aggregate"]["activities"][0]["status"], "Input");
    let device = json!({"deviceId": "d1", "label": "Phone", "platform": "ios",
        "iosMajorVersion": 20, "pushToken": "secret-push-token", "preferences": {
            "liveActivitiesEnabled": true, "notificationsEnabled": true, "notifyOnApproval": true,
            "notifyOnInput": true, "notifyOnCompletion": true, "notifyOnFailure": true}});
    let activity = json!({"deviceId": "d1", "activityPushToken": "x"});
    let live = "/v1/mobile/live-activities";
    let early = phone.call(&home, "POST", live, activity.clone()).await;
    assert_eq!(early.refused(404)["code"], "mobile_device_not_registered");
    phone
        .call(&home, "POST", "/v1/mobile/devices", device)
        .await
        .ok();
    phone.call(&home, "POST", live, activity).await.ok();
    let devices = home
        .api("GET", "/v2/client/devices", &session, json!({}))
        .await
        .ok();
    assert_eq!(devices["devices"][0]["label"], "Phone");
    assert_eq!(devices["devices"][0]["notifications"]["enabled"], false);
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_without_an_account_is_approved_from_another() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let (ann, bob) = (home.session("ann").await, home.session("bob").await);
    let host = Host::start(&home.relay_url).await;
    let ask = |address: &str| {
        host.sign(
            HOST_REQUEST_TYP,
            &host.claims(json!({
                "action": "create", "address": address, "managedTunnelsEnabled": true,
                "environmentPublicKey": host.key.public().to_pem(),
                "reported": {"hostName": "build box", "platform": "linux", "arch": "x64", "version": "1"},
            })),
        )
    };
    let send = |path: String, proof: String| {
        let home = &home;
        async move {
            let request = Request::post(path).header("content-type", "application/json");
            let body = json!({ "proof": proof }).to_string();
            home.send(request, &body).await
        }
    };
    let requests = "/v1/host-requests".to_owned();
    let refused = send(requests.clone(), ask("nobody")).await;
    assert_eq!(refused.refused(400)["reason"], "invalid_address");
    // Anyone may ask, so a request is small and kept small.
    let mut padded = host.claims(json!({
        "action": "create", "address": "ann@example.test", "managedTunnelsEnabled": true,
        "environmentPublicKey": host.key.public().to_pem() + &" ".repeat(1000),
        "reported": {"hostName": "build box", "platform": "linux", "arch": "x64", "version": "1"},
    }));
    send(requests.clone(), host.sign(HOST_REQUEST_TYP, &padded))
        .await
        .ok();
    let seen = home
        .api("GET", "/v1/client/host-requests", &ann, json!({}))
        .await
        .ok();
    assert_eq!(
        seen["requests"][0]["environmentPublicKey"],
        host.key.public().to_pem()
    );
    padded["environmentPublicKey"] = (host.key.public().to_pem() + &" ".repeat(20_000)).into();
    let refused = send(requests.clone(), host.sign(HOST_REQUEST_TYP, &padded)).await;
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);

    let created = send(requests, ask("ann@Example.test")).await.ok();
    let id = created["requestId"].as_str().expect("id").to_owned();
    assert_eq!(created["status"], "pending");

    let list = "/v1/client/host-requests";
    let seen = home.api("GET", list, &ann, json!({})).await.ok();
    assert_eq!(seen["requests"][0]["reported"]["hostName"], "buildbox");
    let thumbprint = seen["requests"][0]["hostKeyThumbprint"].clone();
    let seen = home.api("GET", list, &bob, json!({})).await.ok();
    assert_eq!(seen["requests"].as_array().map(Vec::len), Some(0));
    let approve = format!("{list}/{id}/approve");
    let approval = json!({ "hostKeyThumbprint": thumbprint });
    let refused = home.api("POST", &approve, &bob, approval.clone()).await;
    assert_eq!(refused.refused(404)["code"], "host_request_not_found");
    let other = json!({"hostKeyThumbprint": "other"});
    let refused = home.api("POST", &approve, &ann, other).await;
    assert_eq!(refused.refused(400)["reason"], "key_mismatch");
    home.api("POST", &approve, &ann, approval.clone())
        .await
        .ok();
    let refused = home.api("POST", &approve, &ann, approval).await;
    assert_eq!(refused.refused(409)["status"], "approved");

    let poll = host.sign(
        HOST_REQUEST_TYP,
        &host.claims(json!({"action": "poll", "requestId": id})),
    );
    let polled = send(format!("/v1/host-requests/{id}/poll"), poll)
        .await
        .ok();
    assert_eq!(polled["status"], "approved");
    let proof = host.link_proof(polled["challenge"].as_str().expect("challenge"));
    let linked = send(format!("/v1/host-requests/{id}/link"), proof.clone())
        .await
        .ok();
    assert_eq!(linked["cloudUserId"], home.account(&ann).await);
    let again = send(format!("/v1/host-requests/{id}/link"), proof).await;
    assert_eq!(again.refused(409)["status"], "linked");
    let running = connector(&home, &linked);
    running.ready().await;
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_webhook_waits_for_a_host_that_asked_for_it() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let credential = linked["environmentCredential"].as_str().expect("token");
    let name = hostname(&linked);
    let key = &name[..16];
    let hook = format!("/v1/hooks/{key}/build/tok%2Fen?ref=main");
    let send = || {
        let request = Request::post(hook.as_str())
            .header("x-hub-signature-256", "sha256=1")
            .header("x-t3-relay-delivery", "forged");
        home.send(request, "payload")
    };
    let refused = send().await;
    assert_eq!(refused.refused(503)["error"], "device_unavailable");
    let preferences = format!("/v1/environments/{ENVIRONMENT_ID}/link-preferences");
    let hold = json!({"holdWebhooksWhileOffline": true});
    home.api("POST", &preferences, credential, hold).await.ok();
    let held = send().await;
    assert_eq!(held.status, StatusCode::ACCEPTED);

    let running = connector(&home, &linked);
    running.ready().await;
    let wake = format!("/v1/environments/{ENVIRONMENT_ID}/hooks/wake");
    // Many say at once that the host is back, and it still arrives once.
    let wakes = (0..20).map(|_| home.api("POST", &wake, credential, json!({})));
    for woken in futures_util::future::join_all(wakes).await {
        woken.ok();
    }
    let drained = async {
        loop {
            let again = home.api("POST", &wake, credential, json!({})).await;
            if again.ok()["pending"] == false {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), drained)
        .await
        .expect("the held request is delivered");
    assert_eq!(*host.hooks.borrow(), ["build"]);

    let direct = send().await;
    assert!(
        direct.headers["content-security-policy"]
            .to_str()
            .expect("text")
            .starts_with("sandbox")
    );
    let seen = direct.ok();
    assert_eq!(seen["uri"], "/api/hooks/build/tok%2Fen?ref=main");
    assert_eq!(seen["headers"]["x-hub-signature-256"], "sha256=1");
    assert_ne!(seen["headers"]["x-t3-relay-delivery"], "forged");
    assert_eq!(seen["body"], "payload");

    // One webhook T3 Code has no room for keeps its place and no other's.
    running.stop().await;
    let hold = |id: &str| {
        let request = Request::post(format!("/v1/hooks/{key}/{id}/token"));
        home.send(request, "")
    };
    assert_eq!(hold("busy").await.status, StatusCode::ACCEPTED);
    assert_eq!(hold("after").await.status, StatusCode::ACCEPTED);
    let running = connector(&home, &linked);
    running.ready().await;
    home.api("POST", &wake, credential, json!({})).await.ok();
    let mut hooks = host.hooks.subscribe();
    let after = hooks.wait_for(|hooks| hooks.iter().any(|id| id == "after"));
    tokio::time::timeout(Duration::from_secs(10), after)
        .await
        .expect("the other webhook arrives")
        .expect("host");
    let waiting = home.api("POST", &wake, credential, json!({})).await;
    assert_eq!(waiting.ok()["pending"], true);
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_stranger_leaves_room_for_everyone_else() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);

    // Sockets that pretend to be connectors and prove nothing.
    let mut silent = Vec::new();
    for _ in 0..40 {
        let relay = format!("relay.{DOMAIN}");
        let stream = deployment.dial(&relay).await;
        let url = format!("wss://{relay}/v1/tunnel/control");
        silent.push(tokio_tungstenite::client_async(url, stream).await);
    }
    let running = connector(&home, &linked);
    tokio::time::timeout(Duration::from_secs(5), running.ready())
        .await
        .expect("a real connector still connects");

    // One client's sockets to one host.
    let open = || async {
        let stream = deployment.dial(&name).await;
        tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream).await
    };
    let mut sockets = Vec::new();
    while let Ok((socket, _)) = open().await {
        sockets.push(socket);
        assert!(sockets.len() < 64, "no limit");
    }
    let refused = deployment.send(&name, Request::get("/seen"), "").await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    assert_eq!(app.status(&home).await["status"], "online");
    drop(sockets);
    let freed = async {
        while open().await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), freed)
        .await
        .expect("what was closed is free again");

    // The host sees the name that was routed, whatever the client says.
    let mut raw = deployment.dial(&name).await;
    let request =
        format!("GET https://{name}/seen HTTP/1.1\r\nhost: evil.test\r\nconnection: close\r\n\r\n");
    raw.write_all(request.as_bytes()).await.expect("write");
    let mut answer = Vec::new();
    let _ = raw.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(!answer.contains("evil.test"), "{answer}");
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn every_documented_operation_answers() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let get = |path| home.api("GET", path, "none", Value::Null);
    let document = get("/openapi.json").await.ok();
    let paths = document["paths"].as_object().expect("paths");
    assert!(!paths.is_empty());
    for (path, operations) in paths {
        let operations = operations.as_object().expect("operations");
        for method in operations.keys() {
            let path = path.replace(['{', '}'], "");
            let method = method.to_uppercase();
            let answer = home.api(&method, &path, "none", json!({})).await;
            // The router's own refusals have no body.
            let status = answer.status.as_u16();
            assert!(
                status != 405 && !(status == 404 && answer.body.is_empty()),
                "{method} {path}: {}",
                answer.status
            );
        }
    }
    deployment.stop().await;
}

/// Without a key, a socket at the connectors' address is an ordinary
/// connection, and a form that never ends is given up.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn idle_strangers_do_not_keep_connectors_out() {
    // Places for the sockets of one connector and 16 more.
    let deployment = Deployment::with("max_devices = 1").await;
    deployment.add("home", "").await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &home.session("ann").await, &host).await;
    let running = connector(&home, &linked);
    running.ready().await;
    let relay = format!("relay.{DOMAIN}");
    let mut idle = Vec::new();
    for _ in 0..2 {
        for _ in 0..12 {
            let mut stream = deployment.dial(&relay).await;
            let request = format!("GET /v1/tunnel/control HTTP/1.1\r\nhost: {relay}\r\n\r\n");
            stream.write_all(request.as_bytes()).await.expect("write");
            let mut status = [0; 12];
            stream.read_exact(&mut status).await.expect("an answer");
            assert_ne!(&status, b"HTTP/1.1 503");
            idle.push(stream);
        }
        // Until the relay stops waiting for a key.
        tokio::time::sleep(Duration::from_secs(11)).await;
    }
    running.stop().await;
    let running = connector(&home, &linked);
    running.ready().await;
    drop(idle);

    let mut stream = deployment.dial(&home.host).await;
    let request = format!(
        "POST /device HTTP/1.1\r\nhost: {}\r\ncontent-type: \
         application/x-www-form-urlencoded\r\ncontent-length: 20\r\n\r\nuser",
        home.host
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut status = [0; 12];
    let answer = stream.read_exact(&mut status);
    tokio::time::timeout(Duration::from_secs(12), answer)
        .await
        .expect("an end")
        .expect("an answer");
    assert_eq!(&status, b"HTTP/1.1 408");
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

/// As the machine manager makes one.
fn machine_pass(secret: &str, origin: &str, account: &str, machine: &str, seconds: i64) -> String {
    let expires_at = chrono::Utc::now().timestamp() + seconds;
    let pass = json!({"account": account, "machine": machine, "expires_at": expires_at});
    let payload = base64url(pass.to_string().as_bytes());
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let signed = format!("agentuplink-machine-pass-v1\n{origin}\n{payload}");
    let signature = base64url(hmac::sign(&key, signed.as_bytes()).as_ref());
    format!("{payload}.{signature}@machine.invalid")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_cloud_machine_joins_once_with_its_pass() {
    const SECRET: &str = "a secret of the relay and its machine manager";
    let file = std::env::temp_dir().join(format!("machines-{}", uuid::Uuid::new_v4()));
    std::fs::write(&file, SECRET).expect("secret");
    let deployment = Deployment::with_machines(&file).await;
    let home = deployment.tenant("home");
    let (ann, bob) = (home.session("ann").await, home.session("bob").await);
    let account = home.account(&ann).await;
    let ask = async |host: &Host, address: &str| {
        let claims = host.claims(json!({
            "action": "create", "address": address, "managedTunnelsEnabled": true,
            "environmentPublicKey": host.key.public().to_pem(),
            "reported": {"hostName": "machine", "platform": "linux", "arch": "x64", "version": "1"},
        }));
        let body = json!({ "proof": host.sign(HOST_REQUEST_TYP, &claims) }).to_string();
        let request = Request::post("/v1/host-requests").header("content-type", "application/json");
        home.send(request, &body).await
    };
    let origin = &home.relay_url;
    let pass = |machine: &str| machine_pass(SECRET, origin, &account, machine, 60);
    let status = |answer: Answer| answer.ok()["status"].as_str().map(str::to_owned);

    // An address like any other: it waits for someone who has it.
    let host = Host::start(origin).await;
    for (what, other) in [
        (
            "secret",
            machine_pass(&SECRET.replace('a', "b"), origin, &account, "m1", 60),
        ),
        (
            "server",
            machine_pass(SECRET, "https://work.example", &account, "m1", 60),
        ),
        ("time", machine_pass(SECRET, origin, &account, "m1", -1)),
    ] {
        let answer = ask(&host, &other).await;
        assert_eq!(status(answer).as_deref(), Some("pending"), "{what}");
    }
    let nobody = machine_pass(SECRET, origin, "acct_nobody", "m1", 60);
    assert_eq!(
        ask(&host, &nobody).await.refused(400)["reason"],
        "invalid_address"
    );

    let mine = pass("m1");
    let asked = ask(&host, &mine).await.ok();
    assert_eq!(asked["status"], "approved");
    // Its answer was lost.
    let again = ask(&host, &mine).await.ok();
    assert_eq!(
        (&again["status"], &again["requestId"]),
        (&asked["status"], &asked["requestId"])
    );
    // Whoever copied it comes too late, and so does another pass of the machine.
    let thief = Host::start(origin).await;
    for late in [mine, machine_pass(SECRET, origin, &account, "m1", 90)] {
        assert_eq!(
            ask(&thief, &late).await.refused(400)["reason"],
            "invalid_address"
        );
    }

    let id = asked["requestId"].as_str().expect("id");
    let send = async |step: &str, proof: String| {
        let request = Request::post(format!("/v1/host-requests/{id}/{step}"))
            .header("content-type", "application/json");
        home.send(request, &json!({ "proof": proof }).to_string())
            .await
            .ok()
    };
    let poll = host.claims(json!({"action": "poll", "requestId": id}));
    let polled = send("poll", host.sign(HOST_REQUEST_TYP, &poll)).await;
    let challenge = polled["challenge"].as_str().expect("challenge");
    send("link", host.link_proof(challenge)).await;
    let machines = async |session: &str| {
        let listed = home
            .api("GET", "/v1/environments", session, json!({}))
            .await
            .ok();
        listed["environments"].as_array().map(Vec::len)
    };
    assert_eq!(
        (machines(&ann).await, machines(&bob).await),
        (Some(1), Some(0))
    );

    // More of them than one network may ask for without a pass.
    for number in 0..30 {
        let host = Host::start(origin).await;
        let answer = ask(&host, &pass(&format!("more-{number}"))).await;
        assert_eq!(status(answer).as_deref(), Some("approved"), "{number}");
        host.stop();
    }
    host.stop();
    thief.stop();
    deployment.stop().await;
    std::fs::remove_file(file).expect("remove");
}
