//! `[public.http_forward] device_return_seconds`: an app that is faster than
//! its machine waits for it.

use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use http::Request;
use serde_json::json;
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
async fn disconnected(deployment: &Deployment, running: Connector) {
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
    let index = format!("{}:idx:address:", deployment.config.redis_namespace);
    let mut reads = deployment.watch_redis(&index).await;
    let connect = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    let unlink = async {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !reads
                .recv()
                .await
                .expect("catalog command")
                .contains("\"GET\"")
            {}
        })
        .await
        .expect("the mint request looked up its address");
        drop(reads);
        let path = format!("/v1/client/environment-links/{ENVIRONMENT_ID}");
        let removed = home.api("DELETE", &path, &session, json!({})).await.ok();
        assert_eq!(removed["ok"], true);
    };
    let (answer, ()) = tokio::join!(app.call(&home, "POST", &connect, json!({})), unlink);
    assert_eq!(answer.refused(403)["reason"], "environment_link_not_found");
    host.stop();
    deployment.stop().await;
}
