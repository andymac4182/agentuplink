//! `[public.http_forward] device_return_seconds`: an app that is faster than
//! its machine waits for it.

use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use http::Request;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Error, Message},
};

use crate::{
    links::{App, WEB_SCOPES, connector, hostname, link},
    support::{Connector, Deployment, ENVIRONMENT_ID, Host},
};

type Socket = WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

/// Connector shutdown joins the local task. The relay still has to observe
/// the transport close before a new request can exercise the return path.
pub(crate) async fn disconnected(deployment: &Deployment, running: Connector) {
    running.stop().await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while !deployment
            .relay()
            .snapshot()
            .await
            .expect("snapshot")
            .sessions
            .is_empty()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the relay observed this device leaving");
}

/// Open a WebSocket at an address, or say with what it was refused.
async fn open(deployment: &Deployment, name: &str) -> Result<Socket, u16> {
    let stream = deployment.dial(name).await;
    match tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream).await {
        Ok((socket, _)) => Ok(socket),
        Err(Error::Http(answer)) => {
            assert_eq!(answer.headers()["agent-uplink-error"], "device_offline");
            Err(answer.status().as_u16())
        }
        Err(error) => panic!("{error}"),
    }
}

async fn echoes(socket: &mut Socket) {
    let message = Message::text("still here");
    socket.send(message.clone()).await.expect("send");
    let back = tokio::time::timeout(Duration::from_secs(10), socket.next()).await;
    assert_eq!(
        back.expect("in time").expect("open").expect("frame"),
        message
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_app_waits_for_a_machine_that_is_on_its_way() {
    let mut deployment = Deployment::forwarding("device_return_seconds = 5").await;
    deployment.add("home", "").await;
    let connect = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    let at_once = Duration::from_secs(1);
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let running = connector(&home, &linked);
    running.ready().await;
    echoes(&mut open(&deployment, &name).await.expect("it is here")).await;

    disconnected(&deployment, running).await;
    let left = Instant::now();
    // What T3 Code asks on its way back, both halves of it.
    let credential = async {
        let answer = app.call(&home, "POST", &connect, json!({})).await;
        (answer.ok()["credential"].clone(), left.elapsed())
    };
    let socket = async {
        let mut socket = open(&deployment, &name).await.expect("it came back");
        echoes(&mut socket).await;
        left.elapsed()
    };
    // Everything else says what is so now.
    let others = async {
        let page = deployment.send(&name, Request::get("/seen"), "").await;
        assert_eq!(page.status.as_u16(), 503);
        assert_eq!(app.status(&home).await["status"], "offline");
        assert!(left.elapsed() < at_once, "{:?}", left.elapsed());
        tokio::time::sleep(Duration::from_millis(1500).saturating_sub(left.elapsed())).await;
        let running = connector(&home, &linked);
        running.ready().await;
        running
    };
    let ((credential, minted), opened, running) = tokio::join!(credential, socket, others);
    assert_eq!(credential, "minted");
    for took in [minted, opened] {
        let took = took.as_millis();
        assert!((1500..5000).contains(&took), "{took} ms");
    }

    // A machine of which 16 are waited for takes no place from anybody, and
    // the seventeenth hears what it would have heard.
    disconnected(&deployment, running).await;
    let left = Instant::now();
    let many = futures_util::future::join_all((0..20).map(|_| async {
        let opened = open(&deployment, &name).await;
        (opened, left.elapsed())
    }));
    let back = async {
        tokio::time::sleep(at_once).await;
        let running = connector(&home, &linked);
        running.ready().await;
        running
    };
    let (many, running) = tokio::join!(many, back);
    let (came, refused): (Vec<_>, Vec<_>) = many.into_iter().partition(|(it, _)| it.is_ok());
    assert_eq!((came.len(), refused.len()), (16, 4));
    assert!(refused.iter().all(|(_, took)| *took < at_once));
    drop(came);

    // One that stays away is waited for once, and not for long.
    disconnected(&deployment, running).await;
    let left = Instant::now();
    assert_eq!(open(&deployment, &name).await.err(), Some(503));
    let waited = left.elapsed();
    assert!((4..7).contains(&waited.as_secs()), "{waited:?}");
    let asked = Instant::now();
    assert_eq!(open(&deployment, &name).await.err(), Some(503));
    let refused = app.call(&home, "POST", &connect, json!({})).await;
    assert!(!refused.status.is_success());
    assert!(asked.elapsed() < at_once, "{:?}", asked.elapsed());

    // A new relay does not know yet who is only late.
    deployment.restart().await;
    let started = Instant::now();
    let home = deployment.tenant("home");
    let late = async {
        tokio::time::sleep(at_once).await;
        let running = connector(&home, &linked);
        running.ready().await;
        running
    };
    let (opened, running) = tokio::join!(open(&deployment, &name), late);
    echoes(&mut opened.expect("it came")).await;
    assert!(started.elapsed() >= at_once);

    // A relay that stops does not wait for those that wait.
    disconnected(&deployment, running).await;
    let stream = deployment.dial(&name).await;
    let url = format!("wss://{name}/ws");
    let waits = tokio::spawn(async move {
        let opened = tokio_tungstenite::client_async(url, stream).await;
        opened.is_ok()
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waits.is_finished());
    let stopping = Instant::now();
    deployment.stop_relay().await;
    assert!(!waits.await.expect("join"));
    assert!(
        stopping.elapsed() < Duration::from_secs(3),
        "{:?}",
        stopping.elapsed()
    );
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn without_the_setting_no_app_waits() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let running = connector(&home, &linked);
    running.ready().await;
    disconnected(&deployment, running).await;
    let left = Instant::now();
    assert_eq!(open(&deployment, &name).await.err(), Some(503));
    assert!(
        left.elapsed() < Duration::from_secs(1),
        "{:?}",
        left.elapsed()
    );
    host.stop();
    deployment.stop().await;
}

/// Start observing before the request, then resume the fixture when its
/// original link has been read, before the actor can announce the return.
pub(crate) async fn address_lookup(deployment: &Deployment) -> impl Future<Output = ()> + use<> {
    let index = format!("{}:idx:address:", deployment.config.redis_namespace);
    let mut reads = deployment.watch_redis(&index).await;
    async move {
        tokio::time::timeout(Duration::from_secs(3), async {
            while !reads
                .recv()
                .await
                .expect("catalog command")
                .contains("\"GET\"")
            {}
        })
        .await
        .expect("the request looked up its address");
    }
}

/// Wait for the address lookup in the synthetic fixture so that unlinking
/// happens after the original link was read and before the wait expires.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_held_credential_request_rechecks_an_unlinked_environment() {
    let deployment = Deployment::forwarding("device_return_seconds = 3").await;
    deployment.add("home", "").await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let running = connector(&home, &linked);
    running.ready().await;
    disconnected(&deployment, running).await;
    let read = address_lookup(&deployment).await;
    let connect = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    let unlink = async {
        read.await;
        let path = format!("/v1/client/environment-links/{ENVIRONMENT_ID}");
        let removed = home.api("DELETE", &path, &session, json!({})).await.ok();
        assert_eq!(removed["ok"], true);
    };
    let (answer, ()) = tokio::join!(app.call(&home, "POST", &connect, json!({})), unlink);
    assert_eq!(answer.refused(403)["reason"], "environment_link_not_found");
    assert_eq!(*host.calls.borrow(), (0, 0));
    host.stop();
    deployment.stop().await;
}

/// Reissue the synthetic fixture's grant with a short life. No production
/// token settings or verifier clock need to change for this test.
async fn expire_soon(deployment: &Deployment, app: &mut App) -> chrono::DateTime<chrono::Utc> {
    use chrono::{TimeZone, Utc};
    use t3_connect::contract::jwt::{ACCESS_TOKEN_TYP, decode_unverified};
    let (_, store) = deployment.shared().await;
    let directory = store.directory().await.expect("fixture tenant");
    let entry = &directory.tenants["home"];
    let state = tunnel_public::State::load(&deployment.directory.join("state")).unwrap();
    let keys = state.tenant(entry.id, 1, None).expect("fresh tenant");
    let key = keys.signing_key("t3-connect-mint").expect("fixture signer");
    let mut claims: Value = decode_unverified(&app.token).unwrap();
    let expires = Utc.timestamp_opt(Utc::now().timestamp() + 3, 0).unwrap();
    claims["exp"] = expires.timestamp().into();
    app.token = key.sign(ACCESS_TOKEN_TYP, &claims).unwrap();
    expires
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_client_that_expires_during_a_return_cannot_mint() {
    let deployment = Deployment::forwarding("device_return_seconds = 5").await;
    deployment.add("home", "").await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let mut app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let running = connector(&home, &linked);
    running.ready().await;
    disconnected(&deployment, running).await;
    let read = address_lookup(&deployment).await;
    let expires = expire_soon(&deployment, &mut app).await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    let back = async {
        read.await;
        while let Ok(left) = (expires - chrono::Utc::now()).to_std() {
            tokio::time::sleep(left).await;
        }
        let running = connector(&home, &linked);
        running.ready().await;
        running
    };
    let (answer, running) = tokio::join!(app.call(&home, "POST", &path, json!({})), back);
    assert_eq!(answer.refused(401)["reason"], "invalid_bearer");
    assert_eq!(*host.calls.borrow(), (0, 0));
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_signed_out_client_cannot_mint_when_its_machine_returns() {
    use crate::passkeys::{Phone, file};
    let deployment = Deployment::forwarding("device_return_seconds = 5").await;
    deployment.add_file("home", &file("home")).await;
    let home = deployment.tenant("home");
    let mut phone = Phone::invited(&home, "home", "ann").await;
    let session = phone.session(&home).await;
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let people = deployment.operator.list_people("home").await.unwrap();
    let key = crate::passkeys::first_passkey(&people);
    let running = connector(&home, &linked);
    running.ready().await;
    disconnected(&deployment, running).await;
    let read = address_lookup(&deployment).await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    let revoke = async {
        read.await;
        deployment
            .operator
            .remove_passkey("home", "ann", key)
            .await
            .unwrap();
        let running = connector(&home, &linked);
        running.ready().await;
        running
    };
    let (answer, running) = tokio::join!(app.call(&home, "POST", &path, json!({})), revoke);
    // A tenant reload can end the old streams before the access check runs.
    match answer.status.as_u16() {
        401 => assert_eq!(answer.refused(401)["reason"], "not_authorized"),
        502 => assert_eq!(answer.refused(502)["endpointFailure"], "tunnel_down"),
        504 => assert_eq!(
            answer.refused(504)["code"],
            "environment_endpoint_timed_out"
        ),
        status => panic!("unexpected status {status}"),
    }
    assert_eq!(*host.calls.borrow(), (0, 0));
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_new_port_on_the_same_device_can_answer_a_held_mint() {
    use t3_connect::contract::jwt::TUNNEL_RECOVERY_TYP;
    let deployment = Deployment::forwarding("device_return_seconds = 5").await;
    deployment.add("home", "").await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let account = home.account(&session).await;
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let old = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &old).await;
    let running = connector(&home, &linked);
    running.ready().await;
    disconnected(&deployment, running).await;
    let host = Host::with_key(&home.relay_url, old.key.clone()).await;
    assert_ne!(old.port, host.port);
    let read = address_lookup(&deployment).await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    let change = async {
        read.await;
        let tunnel_id = &linked["endpointRuntime"]["tunnelId"];
        let claims = json!({"action": "register", "cloudUserId": account, "tunnelId": tunnel_id,
            "origin": host.origin()});
        let body = json!({"cloudUserId": account, "tunnelId": tunnel_id, "origin": host.origin(),
            "proof": host.sign(TUNNEL_RECOVERY_TYP, &host.claims(claims))});
        let path = format!("/v1/environments/{ENVIRONMENT_ID}/tunnel/recovery");
        let credential = linked["environmentCredential"].as_str().unwrap();
        let registered = home.api("POST", &path, credential, body).await.ok();
        assert_eq!(registered["status"], "ready");
        let running = connector(&home, &linked);
        running.ready().await;
        running
    };
    let (answer, running) = tokio::join!(app.call(&home, "POST", &path, json!({})), change);
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let answer = answer.ok();
    let credential = answer["credential"].as_str().expect("credential");
    let name = crate::links::hostname(&linked);
    let public = linked["endpoint"]["httpBaseUrl"]
        .as_str()
        .expect("endpoint");
    let url = format!("{}/first-open", public.trim_end_matches('/'));
    let mut request = url
        .replacen("https://", "wss://", 1)
        .into_client_request()
        .unwrap();
    let headers = request.headers_mut();
    headers.insert(
        "authorization",
        format!("DPoP {credential}").parse().unwrap(),
    );
    headers.insert(
        "dpop",
        app.key
            .proof("GET", &url, Some(credential))
            .parse()
            .unwrap(),
    );
    let stream = deployment.dial(&name).await;
    let (mut socket, _) = tokio_tungstenite::client_async(request, stream)
        .await
        .expect("authenticated socket");
    echoes(&mut socket).await;
    drop(socket);
    assert_eq!(*old.calls.borrow(), (0, 0));
    assert_eq!(*host.calls.borrow(), (0, 1));
    running.stop().await;
    old.stop();
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn losing_the_mint_response_never_causes_a_second_mint() {
    let deployment = Deployment::forwarding("device_return_seconds = 5").await;
    deployment.add("home", "").await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let running = connector(&home, &linked);
    running.ready().await;
    disconnected(&deployment, running).await;
    let read = address_lookup(&deployment).await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    host.hold_mint.send_replace(true);
    let back = async {
        read.await;
        let running = connector(&home, &linked);
        running.ready().await;
        let mut calls = host.calls.clone();
        drop(
            tokio::time::timeout(
                Duration::from_secs(5),
                calls.wait_for(|(_, mints)| *mints == 1),
            )
            .await
            .expect("host issued a credential")
            .unwrap(),
        );
        disconnected(&deployment, running).await;
        host.hold_mint.send_replace(false);
    };
    let (answer, ()) = tokio::join!(app.call(&home, "POST", &path, json!({})), back);
    assert!(answer.status.is_server_error());
    assert_eq!(*host.calls.borrow(), (0, 1));
    host.stop();
    deployment.stop().await;
}
