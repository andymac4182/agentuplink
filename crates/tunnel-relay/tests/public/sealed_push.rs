//! Encrypted alerts on their way to a push gateway, which can be told to
//! misbehave.

use std::{io::Write, sync::mpsc, time::Duration};

use axum::{Router, body::Bytes, extract::State, http::HeaderMap, response::IntoResponse};
use http::{StatusCode, Uri, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::watch};

use crate::links::link;
use crate::support::{Answer, Deployment, Host, Tenant};

const PATH: &str = "/v1/sealed-push/messages";
const ADDRESS: &str = "canary-address-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SEALED: &str = "canary-sealed-alert";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Behaviour {
    Answer(u16),
    Redirect,
    /// Closes the connection before TLS.
    Reset,
    Silent,
}

struct Received {
    path: String,
    headers: HeaderMap,
    body: Value,
}

struct Gateway {
    origin: String,
    behaviour: watch::Sender<Behaviour>,
    received: mpsc::Receiver<Received>,
}

impl Gateway {
    async fn start(deployment: &Deployment) -> Self {
        let read = |name: &str| std::fs::read(deployment.directory.join(name)).expect("read");
        let tls = tunnel_identity::load_server_config_from_pem_with_alpn(
            &read("server.pem"),
            &read("server-key.pem"),
            None,
            &[b"http/1.1"],
        )
        .expect("gateway TLS");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let behaviour = watch::Sender::new(Behaviour::Answer(200));
        let (sender, received) = mpsc::channel();
        let app = Router::new()
            // What `tunnel-relay public tenant` asks before it says all is well.
            .route("/health", axum::routing::get(async || "{}"))
            .fallback(answer)
            .with_state((behaviour.subscribe(), sender));
        let behaves = behaviour.subscribe();
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.expect("accept");
                if *behaves.borrow() == Behaviour::Reset {
                    continue;
                }
                let (tls, app) = (tls.clone(), app.clone());
                tokio::spawn(async move {
                    if let Ok(stream) = tokio_rustls::TlsAcceptor::from(tls).accept(socket).await {
                        let service = hyper_util::service::TowerToHyperService::new(app);
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    }
                });
            }
        });
        Self {
            origin: format!("https://localhost:{port}"),
            behaviour,
            received,
        }
    }

    fn table(&self) -> String {
        format!(
            "[adapter.sealed_push]\ngateway = \"{}/\"\nca_file = \"ca.pem\"",
            self.origin
        )
    }

    fn behave(&self, behaviour: Behaviour) {
        self.behaviour.send_replace(behaviour);
    }
}

async fn answer(
    State((behaviour, sender)): State<(watch::Receiver<Behaviour>, mpsc::Sender<Received>)>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let _ = sender.send(Received {
        path: uri.path().to_owned(),
        headers,
        body: serde_json::from_slice(&body).unwrap_or_default(),
    });
    let behaviour = *behaviour.borrow();
    match behaviour {
        // A gateway that says what it was sent must not get that logged.
        Behaviour::Answer(status) => (
            StatusCode::from_u16(status).expect("status"),
            json!({ "error": ADDRESS }).to_string(),
        )
            .into_response(),
        Behaviour::Redirect => (
            StatusCode::TEMPORARY_REDIRECT,
            [(header::LOCATION, "/elsewhere")],
        )
            .into_response(),
        Behaviour::Reset => StatusCode::NO_CONTENT.into_response(),
        Behaviour::Silent => std::future::pending().await,
    }
}

/// The credential of a machine that is linked to `tenant`.
async fn credential(tenant: &Tenant<'_>, host: &Host) -> String {
    let session = tenant.session("ann").await;
    let linked = link(tenant, &session, host).await;
    linked["environmentCredential"]
        .as_str()
        .expect("credential")
        .to_owned()
}

async fn send(tenant: &Tenant<'_>, credential: &str) -> Answer {
    let message = json!({ "address": ADDRESS, "sealed": SEALED });
    tenant.api("POST", PATH, credential, message).await
}

#[derive(Clone)]
struct Log(mpsc::Sender<Vec<u8>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.send(bytes.to_vec());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_linked_machine_has_its_alert_passed_on_unread() {
    let (log, logged) = mpsc::channel();
    let log = Log(log);
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || log.clone())
        .init();
    let deployment = Deployment::empty().await;
    let gateway = Gateway::start(&deployment).await;
    deployment.add("home", &gateway.table()).await;
    deployment.add("away", &gateway.table()).await;
    let (home, away) = (deployment.tenant("home"), deployment.tenant("away"));

    let document = home.get("/.well-known/openid-configuration").await.ok();
    assert_eq!(
        document["t3_connect"]["sealed_push_gateway"],
        gateway.origin.as_str()
    );

    let host = Host::start(&home.relay_url).await;
    let credential = credential(&home, &host).await;
    assert_eq!(send(&home, &credential).await.ok(), json!({ "ok": true }));
    let received = gateway.received.try_recv().expect("the alert");
    assert_eq!(received.path, PATH);
    assert_eq!(
        received.body,
        json!({ "address": ADDRESS, "sealed": SEALED })
    );
    let mut names: Vec<_> = received
        .headers
        .keys()
        .map(header::HeaderName::as_str)
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "accept",
            "content-length",
            "content-type",
            "host",
            "user-agent"
        ],
        "the gateway is told who sent it"
    );

    // Only a machine that is linked here may.
    let person = home.session("ann").await;
    for refused in ["none", person.as_str()] {
        send(&home, refused).await.refused(401);
    }
    send(&away, &credential).await.refused(401);
    for message in [
        json!({ "address": ADDRESS }),
        json!({ "address": "short", "sealed": SEALED }),
        json!({ "address": ADDRESS, "sealed": "not base64url!" }),
        json!({ "address": ADDRESS, "sealed": SEALED, "gateway": "https://evil.test" }),
    ] {
        let refused = home.api("POST", PATH, &credential, message).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    }
    let large = json!({ "address": ADDRESS, "sealed": "x".repeat(5_000) });
    let refused = home.api("POST", PATH, &credential, large).await;
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(gateway.received.try_recv().is_err(), "a refused alert left");

    // What the machine is told decides whether it tries again.
    for (behaviour, status, code) in [
        (Behaviour::Answer(410), 410, "sealed_push_address_gone"),
        (Behaviour::Answer(429), 429, "sealed_push_rate_limited"),
        (Behaviour::Answer(500), 500, "internal_error"),
        (Behaviour::Answer(404), 500, "internal_error"),
        (Behaviour::Redirect, 500, "internal_error"),
        (Behaviour::Reset, 500, "internal_error"),
        (Behaviour::Silent, 500, "internal_error"),
    ] {
        gateway.behave(behaviour);
        let answer = send(&home, &credential).await;
        assert_eq!(answer.status.as_u16(), status, "{behaviour:?}");
        assert_eq!(answer.json()["code"], code, "{behaviour:?}");
    }
    gateway.behave(Behaviour::Answer(200));
    send(&home, &credential).await.ok();
    assert!(
        gateway.received.try_iter().all(|seen| seen.path == PATH),
        "a redirect was followed"
    );

    // Unlinking the machine ends it.
    home.api(
        "DELETE",
        &format!(
            "/v1/client/environment-links/{}",
            crate::support::ENVIRONMENT_ID
        ),
        &person,
        json!({}),
    )
    .await
    .ok();
    send(&home, &credential).await.refused(401);

    host.stop();
    deployment.stop().await;
    let log = String::from_utf8(logged.try_iter().flatten().collect()).expect("text");
    assert!(log.contains("does not take alerts: answered 500"), "{log}");
    assert!(log.contains("takes alerts again"), "{log}");
    for secret in ["canary-address", "canary-sealed"] {
        assert!(!log.contains(secret), "{secret} is in the log");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_that_sends_too_many_alerts_waits() {
    let deployment = Deployment::empty().await;
    let gateway = Gateway::start(&deployment).await;
    deployment.add("home", &gateway.table()).await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let credential = credential(&home, &host).await;
    send(&home, &credential).await.ok();
    gateway.received.try_recv().expect("the first alert");

    // The rest of the minute's, without the time they would take.
    let machine = credential.rsplit('_').nth(1).expect("the machine's digest");
    let store = deployment.store_of("home").await;
    for _ in 0..120 {
        store
            .within_rate("sealed-push", machine, 120, 60)
            .await
            .expect("count");
    }
    let refused = send(&home, &credential).await.refused(429);
    assert_eq!(refused["_tag"], "RelaySealedPushRateLimitedError");
    assert!(gateway.received.try_recv().is_err(), "it was passed on");
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_tenant_without_a_gateway_says_so_until_it_has_one() {
    let deployment = Deployment::start().await;
    let gateway = Gateway::start(&deployment).await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let credential = credential(&home, &host).await;
    let named = async || {
        let document = home.get("/.well-known/openid-configuration").await.ok();
        document["t3_connect"]["sealed_push_gateway"].clone()
    };
    assert_eq!(named().await, Value::Null);
    assert_eq!(send(&home, &credential).await.status, StatusCode::NOT_FOUND);

    // The machine stays linked when the operator adds one.
    deployment
        .update(&deployment.settings("home", &gateway.table()))
        .await;
    assert_eq!(named().await, gateway.origin.as_str());
    send(&home, &credential).await.ok();
    gateway
        .received
        .recv_timeout(Duration::from_secs(1))
        .expect("the alert");
    host.stop();
    deployment.stop().await;
}
