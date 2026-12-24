//! A linked host reached through the server, end to end, over real sockets.
//! T3 Code's side is a stand-in here; `scripts/t3-connect` runs the same
//! flows with T3 Code itself.

mod support;

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http::{Request, StatusCode};
use serde_json::{Value, json};
use support::{Connector, Deployment, Dpop, ENVIRONMENT_ID, Host, TUNNEL_DOMAIN};
use t3_connect_core::{
    jwt::{ACTIVITY_PUBLISH_TYP, HOST_REQUEST_TYP, TUNNEL_RECOVERY_TYP},
    time::iso,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;

const TUNNELS: &str = "managedTunnelsEnabled";

fn capabilities(tunnels: bool) -> Value {
    json!({"notificationsEnabled": true, "liveActivitiesEnabled": true, TUNNELS: tunnels})
}

async fn challenge(deployment: &Deployment, session: &str, tunnels: bool) -> String {
    let answer = deployment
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

async fn link(deployment: &Deployment, session: &str, host: &Host) -> Value {
    let challenge = challenge(deployment, session, true).await;
    let mut body = capabilities(true);
    body["proof"] = host.link_proof(&challenge).into();
    deployment
        .api("POST", "/v1/client/environment-links", session, body)
        .await
        .ok()
}

fn hostname(linked: &Value) -> String {
    let url = linked["endpoint"]["httpBaseUrl"].as_str().expect("url");
    url.strip_prefix("https://")
        .and_then(|url| url.strip_suffix('/'))
        .expect("an https origin")
        .to_owned()
}

fn connector(deployment: &Deployment, linked: &Value) -> Connector {
    deployment.connect_host(
        linked["endpointRuntime"]["connectorToken"]
            .as_str()
            .expect("token"),
    )
}

/// A signed-in app with its own key.
struct App {
    key: Dpop,
    token: String,
    relay_url: String,
}

impl App {
    async fn sign_in(deployment: &Deployment, session: &str, client: &str, scope: &str) -> Self {
        let key = Dpop::new();
        let answer = Self::exchange(deployment, session, client, scope, &key).await;
        let answer = answer.ok();
        assert_eq!(answer["token_type"], "DPoP");
        assert_eq!(answer["scope"], scope);
        Self {
            key,
            token: answer["access_token"].as_str().expect("token").to_owned(),
            relay_url: deployment.relay_url.clone(),
        }
    }

    async fn exchange(
        deployment: &Deployment,
        session: &str,
        client: &str,
        scope: &str,
        key: &Dpop,
    ) -> support::Answer {
        let url = format!("{}/v1/client/dpop-token", deployment.relay_url);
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
            ("resource", &deployment.relay_url),
            ("scope", scope),
            ("client_id", client),
        ])
        .expect("form");
        let request = Request::post("/v1/client/dpop-token")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("dpop", key.proof("POST", &url, None));
        deployment.send("localhost", request, &body).await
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

    async fn call(
        &self,
        deployment: &Deployment,
        method: &str,
        path: &str,
        body: Value,
    ) -> support::Answer {
        deployment
            .send("localhost", self.request(method, path), &body.to_string())
            .await
    }

    async fn status(&self, deployment: &Deployment) -> Value {
        let path = format!("/v1/environments/{ENVIRONMENT_ID}/status");
        self.call(deployment, "POST", &path, json!({})).await.ok()
    }
}

const WEB_SCOPES: &str = "environment:connect environment:status";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_linked_host_is_reached_through_its_tunnel() {
    let deployment = Deployment::start().await;
    let session = deployment.session("ann");
    let host = Host::start(&deployment.relay_url).await;
    let linked = link(&deployment, &session, &host).await;
    let name = hostname(&linked);
    assert!(name.ends_with(TUNNEL_DOMAIN));
    let app = App::sign_in(&deployment, &session, "t3-web", WEB_SCOPES).await;

    // Linked, and nothing is connected yet.
    let offline = app.status(&deployment).await;
    assert_eq!(offline["status"], "offline");
    assert_eq!(offline["endpointFailure"], "tunnel_down");
    let direct = deployment.send(&name, Request::get("/seen"), "").await;
    assert_eq!(direct.status.as_u16(), 530);
    assert_eq!(direct.body, "error code: 1033");

    let connector = connector(&deployment, &linked);
    connector.ready().await;
    let online = app.status(&deployment).await;
    assert_eq!(online["status"], "online");
    assert_eq!(online["descriptor"]["label"], "Ann's laptop");
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    let connected = app.call(&deployment, "POST", &path, json!({})).await.ok();
    assert_eq!(connected["credential"], "minted");
    assert_eq!(connected["endpoint"], linked["endpoint"]);

    // What T3 Code sees of a request.
    let request = Request::post("/seen?a=1")
        .header("x-forwarded-for", "127.0.0.1")
        .header("cf-connecting-ip", "127.0.0.1")
        .header("cookie", "session=1");
    let seen = deployment.send(&name, request, "hello").await.ok();
    assert_eq!(seen["uri"], "/seen?a=1");
    assert_eq!(seen["body"], "hello");
    assert_eq!(seen["headers"]["host"], name);
    assert_eq!(seen["headers"]["x-forwarded-for"], "127.0.0.1");
    assert_eq!(seen["headers"]["x-forwarded-proto"], "https");
    assert_eq!(seen["headers"]["cookie"], "session=1");
    assert!(seen["headers"]["cf-connecting-ip"].is_null());
    assert!(seen["headers"]["cf-ray"].is_string());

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
    let unlinked = deployment
        .api("DELETE", &path, &session, json!({}))
        .await
        .ok();
    assert_eq!(unlinked["ok"], true);
    let ended = tokio::time::timeout(Duration::from_secs(20), socket.next())
        .await
        .expect("the socket ends");
    assert!(!matches!(ended, Some(Ok(Message::Binary(_)))), "{ended:?}");
    let gone = deployment.send(&name, Request::get("/seen"), "").await;
    assert_eq!(gone.status.as_u16(), 530);
    let mut connector = connector;
    connector
        .logged("Unauthorized: Invalid tunnel secret")
        .await;
    connector.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_host_that_restarts_keeps_its_name() {
    let deployment = Deployment::start().await;
    let session = deployment.session("ann");
    let host = Host::start(&deployment.relay_url).await;
    let linked = link(&deployment, &session, &host).await;
    let name = hostname(&linked);
    let credential = linked["environmentCredential"]
        .as_str()
        .expect("credential")
        .to_owned();
    let running = connector(&deployment, &linked);
    running.ready().await;
    let app = App::sign_in(&deployment, &session, "t3-web", WEB_SCOPES).await;

    // T3 Code is gone and the connector is not.
    let key = host.key.clone();
    host.stop();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let answer = deployment.send(&name, Request::get("/seen"), "").await;
    assert_eq!(answer.status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        app.status(&deployment).await["endpointFailure"],
        "origin_unreachable"
    );

    // It comes back on another port and says so.
    let host = Host::with_key(&deployment.relay_url, key).await;
    let tunnel_id = linked["endpointRuntime"]["tunnelId"].clone();
    let register = |host: &Host| {
        let claims = json!({"action": "register", "cloudUserId": "ann", "tunnelId": tunnel_id,
            "origin": host.origin()});
        json!({"cloudUserId": "ann", "tunnelId": tunnel_id, "origin": host.origin(),
            "proof": host.sign(TUNNEL_RECOVERY_TYP, &host.claims(claims))})
    };
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/tunnel/recovery");
    let body = register(&host);
    let registered = deployment
        .api("POST", &path, &credential, body.clone())
        .await
        .ok();
    assert_eq!(registered["status"], "ready");
    let replayed = deployment.api("POST", &path, &credential, body).await;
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
    let released = deployment
        .api("DELETE", &release, &session, json!({}))
        .await;
    assert_eq!(released.ok()["ok"], true);
    assert_eq!(
        app.status(&deployment).await["offlineReason"],
        "tunnel_released"
    );
    let registered = deployment
        .api("POST", &path, &credential, register(&host))
        .await
        .ok();
    assert_eq!(registered["status"], "recovery_required");
    let claims = json!({"action": "recover", "cloudUserId": "ann", "origin": host.origin()});
    let body = json!({"cloudUserId": "ann", "origin": host.origin(),
        "proof": host.sign(TUNNEL_RECOVERY_TYP, &host.claims(claims))});
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/tunnel");
    let recovered = deployment.api("POST", &path, &credential, body).await.ok();
    assert_eq!(recovered["endpoint"], linked["endpoint"]);
    // The name is the same, and the old token is of no use.
    assert_ne!(recovered["endpointRuntime"]["tunnelId"], tunnel_id);
    let mut outdated = connector(&deployment, &linked);
    outdated.logged("Unauthorized: Invalid tunnel secret").await;
    outdated.stop().await;
    let running = connector(&deployment, &recovered);
    running.ready().await;
    assert_eq!(app.status(&deployment).await["status"], "online");
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn links_need_a_fresh_challenge_and_an_allowed_user() {
    let deployment = Deployment::start().await;
    let (ann, bob) = (deployment.session("ann"), deployment.session("bob"));
    let host = Host::start(&deployment.relay_url).await;
    let links = "/v1/client/environment-links";
    let submit = |session: String, proof: String, tunnels: bool| {
        let mut body = capabilities(tunnels);
        body["proof"] = proof.into();
        let deployment = &deployment;
        async move { deployment.api("POST", links, &session, body).await }
    };

    // Someone else's challenge, and one that did not include a tunnel.
    let for_ann = challenge(&deployment, &ann, true).await;
    let refused = submit(bob.clone(), host.link_proof(&for_ann), true).await;
    assert_eq!(refused.refused(400)["reason"], "challenge_invalid");
    let without = challenge(&deployment, &ann, false).await;
    let refused = submit(ann.clone(), host.link_proof(&without), true).await;
    assert_eq!(refused.refused(400)["reason"], "challenge_invalid");

    // A tunnel must not lead anywhere but the host itself.
    let mut elsewhere = host.link_claims(&challenge(&deployment, &ann, true).await);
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
    let impostor = Host::start(&deployment.relay_url).await;
    let proof = impostor.link_proof(&challenge(&deployment, &ann, true).await);
    let refused = submit(ann.clone(), proof, true).await;
    assert_eq!(refused.refused(400)["reason"], "environment_key_mismatch");

    // Tokens of the wrong kind, audience or person.
    let list = |token: String| {
        let deployment = &deployment;
        async move {
            deployment
                .api("GET", "/v1/environments", &token, json!({}))
                .await
        }
    };
    let header = |typ: &str| json!({"alg": "RS256", "typ": typ, "kid": "one"});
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
    for (token, reason) in [
        (deployment.session("eve"), "not_authorized"),
        (
            deployment.token(header("JWT"), json!({"sub": "ann", "aud": "other"})),
            "invalid_bearer",
        ),
        (
            deployment.token(
                header("at+jwt"),
                json!({"sub": "ann", "client_id": "other"}),
            ),
            "invalid_bearer",
        ),
        (
            deployment.token(
                header("JWT"),
                json!({"sub": "ann", "aud": "t3-code-relay", "exp": 1}),
            ),
            "invalid_bearer",
        ),
    ] {
        assert_eq!(list(token).await.refused(401)["reason"], reason);
    }
    let cli = deployment.token(header("at+jwt"), json!({"sub": "ann", "client_id": "cli"}));
    list(cli.clone()).await.ok();
    // The CLI's token lists environments, and cannot become a client's.
    let refused = App::exchange(&deployment, &cli, "t3-web", WEB_SCOPES, &Dpop::new()).await;
    assert_eq!(refused.refused(401)["reason"], "invalid_bearer");
    host.stop();
    impostor.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_client_must_prove_its_key_for_every_request() {
    let deployment = Deployment::start().await;
    let session = deployment.session("ann");
    let host = Host::start(&deployment.relay_url).await;
    link(&deployment, &session, &host).await;
    let app = App::sign_in(&deployment, &session, "t3-web", WEB_SCOPES).await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/status");

    let url = format!("{}{path}", deployment.relay_url);
    let proof = app.key.proof("POST", &url, Some(&app.token));
    let send = |proof: String, token: String| {
        let request = Request::post(path.as_str())
            .header("authorization", format!("DPoP {token}"))
            .header("dpop", proof);
        let deployment = &deployment;
        async move { deployment.send("localhost", request, "{}").await }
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
        .call(&deployment, "GET", "/v1/mobile/agent-activity", json!({}))
        .await;
    assert_eq!(refused.refused(401)["reason"], "invalid_dpop");
    let refused = App::exchange(
        &deployment,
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
    let answer = deployment.send("localhost", preflight, "").await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
    assert_eq!(answer.headers["access-control-allow-origin"], "*");
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_phone_sees_what_agents_do() {
    let deployment = Deployment::start().await;
    let session = deployment.session("ann");
    let host = Host::start(&deployment.relay_url).await;
    let linked = link(&deployment, &session, &host).await;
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
    deployment
        .api("POST", &path, credential, body.clone())
        .await
        .ok();
    let replayed = deployment.api("POST", &path, credential, body).await;
    assert_eq!(replayed.refused(401)["reason"], "replayed_nonce");
    let mut altered = state.clone();
    altered["threadTitle"] = "Something else".into();
    let body = json!({"state": altered, "proof": host.sign(ACTIVITY_PUBLISH_TYP, &claims)});
    let refused = deployment.api("POST", &path, credential, body).await;
    assert_eq!(
        refused.refused(401)["reason"],
        "invalid_signature_or_payload"
    );

    let phone = App::sign_in(&deployment, &session, "t3-mobile", "mobile:registration").await;
    let snapshot = phone
        .call(&deployment, "GET", "/v1/mobile/agent-activity", json!({}))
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
    let early = phone
        .call(&deployment, "POST", live, activity.clone())
        .await;
    assert_eq!(early.refused(404)["code"], "mobile_device_not_registered");
    phone
        .call(&deployment, "POST", "/v1/mobile/devices", device)
        .await
        .ok();
    phone.call(&deployment, "POST", live, activity).await.ok();
    let devices = deployment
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
    let (ann, bob) = (deployment.session("ann"), deployment.session("bob"));
    let host = Host::start(&deployment.relay_url).await;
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
        let deployment = &deployment;
        async move {
            let request = Request::post(path).header("content-type", "application/json");
            let body = json!({ "proof": proof }).to_string();
            deployment.send("localhost", request, &body).await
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
    let seen = deployment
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
    let seen = deployment.api("GET", list, &ann, json!({})).await.ok();
    assert_eq!(seen["requests"][0]["reported"]["hostName"], "buildbox");
    let thumbprint = seen["requests"][0]["hostKeyThumbprint"].clone();
    let seen = deployment.api("GET", list, &bob, json!({})).await.ok();
    assert_eq!(seen["requests"].as_array().map(Vec::len), Some(0));
    let approve = format!("{list}/{id}/approve");
    let approval = json!({ "hostKeyThumbprint": thumbprint });
    let refused = deployment
        .api("POST", &approve, &bob, approval.clone())
        .await;
    assert_eq!(refused.refused(404)["code"], "host_request_not_found");
    let other = json!({"hostKeyThumbprint": "other"});
    let refused = deployment.api("POST", &approve, &ann, other).await;
    assert_eq!(refused.refused(400)["reason"], "key_mismatch");
    deployment
        .api("POST", &approve, &ann, approval.clone())
        .await
        .ok();
    let refused = deployment.api("POST", &approve, &ann, approval).await;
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
    assert_eq!(linked["cloudUserId"], "ann");
    let again = send(format!("/v1/host-requests/{id}/link"), proof).await;
    assert_eq!(again.refused(409)["status"], "linked");
    let running = connector(&deployment, &linked);
    running.ready().await;
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_webhook_waits_for_a_host_that_asked_for_it() {
    let deployment = Deployment::start().await;
    let session = deployment.session("ann");
    let host = Host::start(&deployment.relay_url).await;
    let linked = link(&deployment, &session, &host).await;
    let credential = linked["environmentCredential"].as_str().expect("token");
    let name = hostname(&linked);
    let key = &name[3..19];
    let hook = format!("/v1/hooks/{key}/build/tok%2Fen?ref=main");
    let send = || {
        let request = Request::post(hook.as_str())
            .header("x-hub-signature-256", "sha256=1")
            .header("x-t3-relay-delivery", "forged");
        deployment.send("localhost", request, "payload")
    };
    let refused = send().await;
    assert_eq!(refused.refused(503)["error"], "environment_unavailable");
    let preferences = format!("/v1/environments/{ENVIRONMENT_ID}/link-preferences");
    let hold = json!({"holdWebhooksWhileOffline": true});
    deployment
        .api("POST", &preferences, credential, hold)
        .await
        .ok();
    let held = send().await;
    assert_eq!(held.status, StatusCode::ACCEPTED);

    let running = connector(&deployment, &linked);
    running.ready().await;
    let wake = format!("/v1/environments/{ENVIRONMENT_ID}/hooks/wake");
    let woken = deployment.api("POST", &wake, credential, json!({})).await;
    assert_eq!(woken.ok()["pending"], true);
    let drained = async {
        loop {
            let again = deployment.api("POST", &wake, credential, json!({})).await;
            if again.ok()["pending"] == false {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), drained)
        .await
        .expect("the held request is delivered");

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
        deployment.send("localhost", request, "")
    };
    assert_eq!(hold("busy").await.status, StatusCode::ACCEPTED);
    assert_eq!(hold("after").await.status, StatusCode::ACCEPTED);
    let running = connector(&deployment, &linked);
    running.ready().await;
    deployment
        .api("POST", &wake, credential, json!({}))
        .await
        .ok();
    let mut hooks = host.hooks.subscribe();
    let after = hooks.wait_for(|hooks| hooks.iter().any(|id| id == "after"));
    tokio::time::timeout(Duration::from_secs(10), after)
        .await
        .expect("the other webhook arrives")
        .expect("host");
    let waiting = deployment.api("POST", &wake, credential, json!({})).await;
    assert_eq!(waiting.ok()["pending"], true);
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_stranger_leaves_room_for_everyone_else() {
    let deployment = Deployment::start().await;
    let session = deployment.session("ann");
    let host = Host::start(&deployment.relay_url).await;
    let linked = link(&deployment, &session, &host).await;
    let name = hostname(&linked);

    // Sockets that pretend to be connectors and prove nothing.
    let mut silent = Vec::new();
    for _ in 0..40 {
        let stream = deployment.dial("localhost").await;
        let url = "wss://localhost/agentuplink/v1/tunnel/control";
        silent.push(tokio_tungstenite::client_async(url, stream).await);
    }
    let running = connector(&deployment, &linked);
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
    let app = App::sign_in(&deployment, &session, "t3-web", WEB_SCOPES).await;
    assert_eq!(app.status(&deployment).await["status"], "online");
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
    let get = |path| deployment.api("GET", path, "none", Value::Null);
    let document = get("/openapi.json").await.ok();
    let paths = document["paths"].as_object().expect("paths");
    assert!(!paths.is_empty());
    for (path, operations) in paths {
        let operations = operations.as_object().expect("operations");
        for method in operations.keys().filter(|key| *key != "parameters") {
            let path = path.replace(['{', '}'], "");
            let method = method.to_uppercase();
            let answer = deployment.api(&method, &path, "none", json!({})).await;
            // The router's own refusals have no body.
            assert!(
                answer.status.as_u16() != 405 && !answer.body.is_empty(),
                "{method} {path}: {}",
                answer.status
            );
        }
    }
    deployment.stop().await;
}
