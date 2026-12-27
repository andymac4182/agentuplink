//! Cloud machines: what the relay passes on to the machine manager, and what
//! the two tell each other.  The manager here only writes down what it hears.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use aws_lc_rs::hmac;
use axum::{Router, body::Bytes, extract::State};
use http::{HeaderMap, Method, Request, StatusCode, Uri};
use serde_json::{Value, json};
use t3_connect::contract::{
    jwt::{ACTIVITY_PUBLISH_TYP, HOST_REQUEST_TYP},
    time::iso,
};
use tokio::sync::watch;
use tunnel_public::digest::base64url;

use crate::{
    links::{App, WEB_SCOPES},
    passkeys::{self, Phone},
    support::{Answer, Deployment, ENVIRONMENT_ID, Host, Tenant},
};

pub const SECRET: &str = "a secret of the relay and its machine manager";
pub const MACHINE: &str = "0123456789abcdef0123";
pub const ADMINS: &str = "[machines]\nadmins = [\"Ann@example.test\"]";

pub fn secret() -> PathBuf {
    let file = std::env::temp_dir().join(format!("machines-{}", uuid::Uuid::new_v4()));
    std::fs::write(&file, SECRET).expect("secret");
    file
}

pub fn signed(secret: &str, purpose: &str, origin: &str, what: &Value) -> String {
    let payload = base64url(what.to_string().as_bytes());
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let text = format!("{purpose}\n{origin}\n{payload}");
    let signature = base64url(hmac::sign(&key, text.as_bytes()).as_ref());
    format!("{payload}.{signature}")
}

/// As the machine manager makes one.
fn machine_pass(secret: &str, origin: &str, account: &str, machine: &str, seconds: i64) -> String {
    let expires_at = chrono::Utc::now().timestamp() + seconds;
    let pass = json!({"account": account, "machine": machine, "expires_at": expires_at});
    let signed = signed(secret, "agentuplink-machine-pass-v1", origin, &pass);
    format!("{signed}@machine.invalid")
}

/// `t3 connect --for` an address.
async fn ask(home: &Tenant<'_>, host: &Host, address: &str) -> Answer {
    let claims = host.claims(json!({
        "action": "create", "address": address, "managedTunnelsEnabled": true,
        "environmentPublicKey": host.key.public().to_pem(),
        "reported": {"hostName": "machine", "platform": "linux", "arch": "x64", "version": "1"},
    }));
    let body = json!({ "proof": host.sign(HOST_REQUEST_TYP, &claims) }).to_string();
    let request = Request::post("/v1/host-requests").header("content-type", "application/json");
    home.send(request, &body).await
}

/// Link a host whose request was approved.
async fn finish(home: &Tenant<'_>, host: &Host, asked: &Value) -> Value {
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
    send("link", host.link_proof(challenge)).await
}

async fn environments(home: &Tenant<'_>, session: &str) -> usize {
    let listed = home
        .api("GET", "/v1/environments", session, json!({}))
        .await
        .ok();
    listed["environments"].as_array().expect("a list").len()
}

struct Heard {
    method: Method,
    target: String,
    headers: HeaderMap,
    body: Value,
}

/// A manager that answers what it is told to.
#[derive(Clone)]
struct Manager {
    heard: watch::Sender<Vec<Heard>>,
    answer: watch::Sender<(StatusCode, Value)>,
}

impl Manager {
    async fn start() -> (Self, SocketAddr) {
        let manager = Self {
            heard: watch::Sender::new(Vec::new()),
            answer: watch::Sender::new((StatusCode::OK, json!({}))),
        };
        let app = Router::new()
            .fallback(Self::hear)
            .with_state(manager.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        let listener = listener.expect("listener");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move { axum::serve(listener, app).await });
        (manager, address)
    }

    async fn hear(
        State(manager): State<Self>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> (StatusCode, String) {
        let target = uri.to_string();
        let heard = Heard {
            method,
            target,
            headers,
            body: serde_json::from_slice(&body).unwrap_or_default(),
        };
        manager.heard.send_modify(|all| all.push(heard));
        let (status, answer) = manager.answer.borrow().clone();
        (status, answer.to_string())
    }

    fn answers(&self, status: StatusCode, body: Value) {
        self.answer.send_replace((status, body));
    }

    /// The next thing it hears, which may still be on its way.
    async fn next(&self) -> Heard {
        let mut all = self.heard.subscribe();
        let some = all.wait_for(|all| !all.is_empty());
        let some = tokio::time::timeout(Duration::from_secs(5), some).await;
        drop(some.expect("the manager hears of it"));
        let mut next = None;
        self.heard.send_modify(|all| next = Some(all.remove(0)));
        next.expect("what it heard")
    }

    async fn hears_nothing(&self) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let heard = self.heard.borrow();
        let targets: Vec<_> = heard.iter().map(|it| &it.target).collect();
        assert!(targets.is_empty(), "{targets:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_apps_requests_go_to_the_manager_with_who_asks() {
    let (manager, address) = Manager::start().await;
    let file = secret();
    let deployment = Deployment::with_machines(&file, Some(address)).await;
    deployment.add("home", ADMINS).await;
    deployment.add("work", "").await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let ann = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let account = home.account(&session).await;
    let page = home.get("/.well-known/openid-configuration").await.ok();
    assert_eq!(page["t3_connect"]["cloud_machines"], true);

    manager.answers(StatusCode::ACCEPTED, json!({"id": MACHINE}));
    let wanted = json!({"requestId": "one", "size": "standard"});
    let made = ann
        .call(&home, "POST", "/v1/machines", wanted.clone())
        .await;
    assert_eq!(
        (made.status, made.json()),
        (StatusCode::ACCEPTED, json!({"id": MACHINE}))
    );
    let heard = manager.next().await;
    assert_eq!(
        (heard.method, heard.target.as_str(), heard.body),
        (Method::POST, "/v1/machines", wanted)
    );
    let said = |name: &str| heard.headers.get(name).map(|it| it.to_str().expect("text"));
    let store = deployment.shared().await.1;
    let tenant = store.directory().await.expect("directory").tenants["home"].id;
    assert_eq!(
        said("authorization"),
        Some(format!("Bearer {SECRET}").as_str())
    );
    assert_eq!(said("x-agentuplink-tenant"), Some(&*tenant.to_string()));
    assert_eq!(said("x-agentuplink-origin"), Some(&*home.relay_url));
    assert_eq!(said("x-agentuplink-account"), Some(&*account));
    assert_eq!(said("x-agentuplink-admin"), Some("1"));
    assert_eq!(said("dpop"), None, "what an app sends stays here");

    // Every call, with its query, and what the manager refuses.
    manager.answers(StatusCode::CONFLICT, json!({"error": "busy"}));
    let one = format!("/v1/machines/{MACHINE}");
    for (method, path) in [
        ("GET", "/v1/machine-options".to_owned()),
        ("POST", "/v1/machine-size".to_owned()),
        ("GET", "/v1/machines?everyone=1".to_owned()),
        ("GET", "/v1/machines/changes?after=7".to_owned()),
        ("POST", format!("{one}/pause?version=3&confirm=busy")),
        ("POST", format!("{one}/resume")),
        ("POST", format!("{one}/extend")),
        ("POST", format!("{one}/setup")),
        ("DELETE", format!("{one}?confirm=busy,unsaved_work")),
        ("GET", "/v1/unknown-machines".to_owned()),
        ("POST", format!("/v1/unknown-machines/{MACHINE}/keep")),
        (
            "DELETE",
            format!("/v1/unknown-machines/{MACHINE}?confirm=unsaved_work"),
        ),
        ("GET", "/v1/machine-settings".to_owned()),
        ("PUT", "/v1/machine-settings".to_owned()),
        ("PUT", "/v1/machine-provider".to_owned()),
        ("DELETE", "/v1/machine-provider".to_owned()),
        ("GET", "/v1/machine-github".to_owned()),
        ("PUT", "/v1/machine-github".to_owned()),
        ("DELETE", "/v1/machine-github".to_owned()),
        ("PUT", "/v1/machine-ai-keys/anthropic".to_owned()),
        ("DELETE", "/v1/machine-ai-keys/anthropic".to_owned()),
    ] {
        let answer = ann.call(&home, method, &path, json!({})).await;
        assert_eq!(answer.refused(409)["error"], "busy", "{method} {path}");
        let heard = manager.next().await;
        assert_eq!((heard.method.as_str(), heard.target), (method, path));
    }

    // Nobody says who they are or gets anywhere else.
    let session = home.session("bob").await;
    let bob = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    bob.call(&home, "GET", "/v1/machines", json!({})).await;
    let heard = manager.next().await;
    assert_eq!(heard.headers.get("x-agentuplink-admin"), None);
    for path in [
        "/internal/person-left".to_owned(),
        "/v1/machines/other/pause".to_owned(),
        format!("/v1/machines/{MACHINE}/report"),
        format!("/internal/machines/{MACHINE}/report"),
        format!("/internal/machines/{MACHINE}/access"),
    ] {
        let answer = bob.call(&home, "POST", &path, json!({})).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
    }
    let unsigned = Request::get("/v1/machines").header("x-agentuplink-admin", "1");
    assert_eq!(
        home.send(unsigned, "").await.status,
        StatusCode::UNAUTHORIZED
    );
    let answer = home.api("GET", "/v1/machines", &session, json!({})).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    // A tenant that was not given any has none.
    let work = deployment.tenant("work");
    let session = work.session("ann").await;
    let there = App::sign_in(&work, &session, "t3-web", WEB_SCOPES).await;
    let answer = there.call(&work, "GET", "/v1/machine-options", json!({}));
    assert_eq!(answer.await.status, StatusCode::NOT_FOUND);
    let page = work.get("/.well-known/openid-configuration").await.ok();
    assert_eq!(page["t3_connect"].get("cloud_machines"), None);
    manager.hears_nothing().await;

    // A manager that knows another secret must not sign the app out.
    manager.answers(StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"}));
    let answer = ann.call(&home, "GET", "/v1/machines", json!({})).await;
    assert_eq!(answer.refused(503)["error"], "unavailable");
    deployment.stop().await;
    std::fs::remove_file(file).expect("remove");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_cloud_machine_link_is_visible_before_its_first_open_can_succeed() {
    for wait in [false, true] {
        let (manager, address) = Manager::start().await;
        manager.answers(StatusCode::NO_CONTENT, Value::Null);
        let file = secret();
        let extra = if wait { "wait_for_ready = true" } else { "" };
        let deployment = Deployment::with_machine_settings(&file, Some(address), extra).await;
        deployment.add("home", ADMINS).await;
        let home = deployment.tenant("home");
        let session = home.session("ann").await;
        let account = home.account(&session).await;
        let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
        let host = Host::start(&home.relay_url).await;
        let pass = machine_pass(SECRET, &home.relay_url, &account, MACHINE, 60);
        let asked = ask(&home, &host, &pass).await.ok();
        assert_eq!(manager.next().await.body["environmentId"], ENVIRONMENT_ID);
        assert_eq!(environments(&home, &session).await, 0);
        let linked = finish(&home, &host, &asked).await;
        assert_eq!(environments(&home, &session).await, 1);
        assert_eq!(app.status(&home).await["endpointFailure"], "tunnel_down");

        let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
        let open = || app.call(&home, "POST", &path, json!({}));
        if !wait {
            // Reproduce step 6 deterministically by withholding the connector.
            let error = open().await.refused(502);
            assert_eq!(error["_tag"], "RelayEnvironmentEndpointUnavailableError");
            assert_eq!(error["reason"], "endpoint_request_failed");
            assert_eq!(error["endpointFailure"], "tunnel_down");
        }
        assert_eq!(*host.calls.borrow(), (0, 0));
        let start = async {
            let connector = crate::links::connector(&home, &linked);
            connector.ready().await;
            connector
        };
        let (result, connector) = if wait {
            // One client request, concurrent with startup. The unit test
            // controls the exact offline -> online sequence on a paused clock.
            tokio::join!(biased; open(), start)
        } else {
            let connector = start.await;
            (open().await, connector)
        };
        assert_eq!(result.ok()["credential"], "minted");
        assert_eq!(*host.calls.borrow(), (u32::from(wait), 1));
        connector.stop().await;
        host.stop();
        deployment.stop().await;
        std::fs::remove_file(file).expect("remove");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn the_manager_hears_of_a_machine_and_ends_its_link() {
    let (manager, address) = Manager::start().await;
    let file = secret();
    let deployment = Deployment::with_machines(&file, Some(address)).await;
    deployment.add("home", ADMINS).await;
    let home = deployment.tenant("home");
    let origin = &home.relay_url;
    let session = home.session("ann").await;
    let account = home.account(&session).await;
    let host = Host::start(origin).await;
    let pass = machine_pass(SECRET, origin, &account, MACHINE, 60);
    let report = format!("/internal/machines/{MACHINE}/report");

    // The app could not open it, so it asks again until the manager knows.
    manager.answers(StatusCode::SERVICE_UNAVAILABLE, json!({}));
    let refused = ask(&home, &host, &pass).await;
    assert!(refused.status.is_server_error(), "{}", refused.status);
    manager.next().await;
    manager.answers(StatusCode::NO_CONTENT, Value::Null);
    let asked = ask(&home, &host, &pass).await.ok();
    assert_eq!(asked["status"], "approved");
    let heard = manager.next().await;
    assert_eq!(
        (heard.target, heard.body),
        (report.clone(), json!({"environmentId": ENVIRONMENT_ID}))
    );
    assert_eq!(heard.headers["x-agentuplink-account"], account.as_str());
    let thief = Host::start(origin).await;
    ask(&home, &thief, &pass).await.refused(400);
    thief.stop();
    manager.hears_nothing().await;

    let linked = finish(&home, &host, &asked).await;
    let listed = home
        .api("GET", "/v1/environments", &session, json!({}))
        .await
        .ok();
    assert_eq!(listed["environments"][0]["cloudMachineId"], MACHINE);
    let credential = linked["environmentCredential"].as_str().expect("token");
    let publish = async |thread: &str, phase: &str| {
        let state = json!({
            "environmentId": ENVIRONMENT_ID, "threadId": thread, "projectTitle": "Project",
            "threadTitle": "Fix it", "phase": phase, "headline": "At it", "modelTitle": "Model",
            "updatedAt": iso(chrono::Utc::now()), "deepLink": "/t1",
        });
        let claims = host.claims(json!({"threadId": thread, "state": state}));
        let body = json!({"state": state, "proof": host.sign(ACTIVITY_PUBLISH_TYP, &claims)});
        let path = format!("/v1/environments/{ENVIRONMENT_ID}/threads/{thread}/agent-activity");
        home.api("POST", &path, credential, body).await.ok();
        let heard = manager.next().await;
        assert_eq!(heard.target, report);
        heard.body["busy"].as_bool().expect("a report")
    };
    assert!(publish("t1", "running").await);
    assert!(
        publish("t2", "waiting_for_approval").await,
        "t1 still works"
    );
    assert!(!publish("t1", "completed").await);

    // Only the manager can say that it is gone, of this machine alone.
    let ended = async |secret: &str, machine: &str, seconds: i64| {
        let what = json!({
            "account": account, "machine": machine, "environment": ENVIRONMENT_ID,
            "expires_at": chrono::Utc::now().timestamp() + seconds,
        });
        let said = signed(secret, "agentuplink-machine-ended-v1", origin, &what);
        let request = Request::post("/v1/machine-ended").header("content-type", "application/json");
        let answer = home
            .send(request, &json!({ "ended": said }).to_string())
            .await;
        (answer.status, environments(&home, &session).await)
    };
    assert_eq!(
        ended(&SECRET.replace('a', "b"), MACHINE, 60).await,
        (StatusCode::FORBIDDEN, 1)
    );
    assert_eq!(ended(SECRET, MACHINE, -1).await, (StatusCode::FORBIDDEN, 1));
    assert_eq!(
        ended(SECRET, "another", 60).await,
        (StatusCode::NO_CONTENT, 1)
    );
    for _ in 0..2 {
        assert_eq!(
            ended(SECRET, MACHINE, 60).await,
            (StatusCode::NO_CONTENT, 0)
        );
    }
    host.stop();
    deployment.stop().await;
    std::fs::remove_file(file).expect("remove");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_shows_a_ticket_of_the_manager_for_its_repository() {
    let (manager, address) = Manager::start().await;
    let file = secret();
    let deployment = Deployment::with_machines(&file, Some(address)).await;
    deployment.add("home", ADMINS).await;
    deployment.add("work", "").await;
    let (home, work) = (deployment.tenant("home"), deployment.tenant("work"));
    let show = async |tenant: &Tenant<'_>, secret: &str, purpose: &str, seconds: i64| {
        let what = json!({
            "account": "acct_ann", "machine": MACHINE, "ticket": "once",
            "expires_at": chrono::Utc::now().timestamp() + seconds,
        });
        let ticket = signed(secret, purpose, &home.relay_url, &what);
        let request =
            Request::post("/v1/machine-access").header("content-type", "application/json");
        tenant
            .send(request, &json!({ "ticket": ticket }).to_string())
            .await
    };
    const GIT: &str = "agentuplink-machine-access-v1";

    manager.answers(StatusCode::OK, json!({"token": "for one repository"}));
    let answer = show(&home, SECRET, GIT, 60).await;
    assert_eq!(answer.json(), json!({"token": "for one repository"}));
    let heard = manager.next().await;
    assert_eq!(heard.target, format!("/internal/machines/{MACHINE}/access"));
    assert_eq!(heard.body, json!({"ticket": "once"}));
    assert_eq!(heard.headers["x-agentuplink-account"], "acct_ann");
    assert_eq!(heard.headers["x-agentuplink-origin"], *home.relay_url);
    assert!(!heard.headers.contains_key("x-agentuplink-admin"));

    // The manager says that it was used.
    manager.answers(StatusCode::FORBIDDEN, json!({"error": "forbidden"}));
    assert_eq!(
        show(&home, SECRET, GIT, 60).await.refused(403)["error"],
        "forbidden"
    );
    manager.next().await;

    let other = SECRET.replace('a', "b");
    for (tenant, secret, purpose, seconds) in [
        (&home, other.as_str(), GIT, 60),
        (&home, SECRET, "agentuplink-machine-ended-v1", 60),
        (&home, SECRET, GIT, -1),
        (&work, SECRET, GIT, 60),
    ] {
        let answer = show(tenant, secret, purpose, seconds).await;
        assert_eq!(answer.refused(403)["error"], "forbidden");
    }
    manager.hears_nothing().await;
    deployment.stop().await;
    std::fs::remove_file(file).expect("remove");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_operator_leaves_no_machine_behind() {
    let (manager, address) = Manager::start().await;
    let file = secret();
    let deployment = Deployment::with_machines(&file, Some(address)).await;
    // Someone with a passkey is an admin by the name they were invited under.
    let settings = passkeys::file("home") + "[machines]\nadmins = [\"ANDY\"]\n";
    deployment.add_file("home", &settings).await;
    let home = deployment.tenant("home");
    let mut account = String::new();
    for (person, is_admin) in [("andy", true), ("mandy", false)] {
        let mut phone = Phone::invited(&home, "home", person).await;
        let session = phone.session(&home).await;
        let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
        app.call(&home, "GET", "/v1/machines", json!({})).await;
        let heard = manager.next().await;
        assert_eq!(
            heard.headers.contains_key("x-agentuplink-admin"),
            is_admin,
            "{person}"
        );
        account = home.account(&session).await;
    }

    let operator = &deployment.operator;
    manager.answers(StatusCode::NO_CONTENT, Value::Null);
    let said = operator.remove_person("home", "mandy").await;
    let said = said.expect("removed");
    assert!(!said.contains("Warning"), "{said}");
    let heard = manager.next().await;
    assert_eq!(heard.target, "/internal/person-left");
    assert_eq!(heard.headers["x-agentuplink-account"], account.as_str());
    manager.answers(StatusCode::SERVICE_UNAVAILABLE, json!({}));
    let said = operator.remove_person("home", "andy").await;
    assert!(said.expect("removed").contains("until they are idle"));
    manager.next().await;

    operator.suspend("home").await.expect("suspend");
    operator.remove("home").await.expect_err("it cannot tell");
    let list = json!({"machines": [{"state": "paused"}, {"state": "deleted"}], "cursor": 1});
    manager.answers(StatusCode::OK, list);
    // One in the list, and one that only the provider knows.
    let refused = operator.remove("home").await.expect_err("one is left");
    assert!(refused.contains("2 cloud machine"), "{refused}");
    // They cannot go along to another server.
    let refused = operator.export("home").await.expect_err("one is left");
    assert!(refused.contains("2 cloud machine"), "{refused}");
    // Nothing was begun.
    operator.resume("home").await.expect("resume");
    operator.suspend("home").await.expect("suspend");
    manager.answers(StatusCode::OK, json!({"machines": [], "cursor": 1}));
    operator.remove("home").await.expect("remove");
    deployment.stop().await;
    std::fs::remove_file(file).expect("remove");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_cloud_machine_joins_once_with_its_pass() {
    // Without a manager to tell of it.
    let file = secret();
    let deployment = Deployment::with_machines(&file, None).await;
    deployment.add("home", "").await;
    let home = deployment.tenant("home");
    let (ann, bob) = (home.session("ann").await, home.session("bob").await);
    let account = home.account(&ann).await;
    let ask = async |host: &Host, address: &str| ask(&home, host, address).await;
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
