//! A machine's requests to an AI provider, on their way through the relay to
//! the machine manager, which puts the customer's key to them.

use std::{net::SocketAddr, time::Duration};

use axum::{Router, body::Body, extract::State};
use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{sync::mpsc, task::JoinHandle};

use crate::{
    machines::{ADMINS, MACHINE, SECRET, secret, signed},
    support::{Answer, Deployment, Tenant},
};

const AI: &str = "agentuplink-machine-ai-v1";
const MESSAGES: &str = "/v1/machine-ai/anthropic/v1/messages?beta=true";

struct Heard {
    parts: http::request::Parts,
    sha256: Vec<u8>,
    /// What is sent here goes out as a part of the answer.
    says: mpsc::Sender<&'static str>,
}

/// A manager that streams what the test says.
async fn manager() -> (SocketAddr, mpsc::Receiver<Heard>) {
    let (tell, heard) = mpsc::channel(8);
    let app = Router::new().fallback(hear).with_state(tell);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
    let listener = listener.expect("listener");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (address, heard)
}

async fn hear(
    State(tell): State<mpsc::Sender<Heard>>,
    request: Request<Body>,
) -> http::Response<Body> {
    let (parts, mut body) = request.into_parts();
    let mut hash = Sha256::new();
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            return http::Response::new(Body::empty());
        };
        if let Ok(data) = frame.into_data() {
            hash.update(&data);
        }
    }
    let (says, mut said) = mpsc::channel(1);
    let sha256 = hash.finalize().to_vec();
    let heard = Heard {
        parts,
        sha256,
        says,
    };
    tell.send(heard).await.expect("someone listens");
    let parts = futures_util::stream::poll_fn(move |context| {
        said.poll_recv(context)
            .map(|part| part.map(Ok::<_, std::convert::Infallible>))
    });
    http::Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(parts))
        .expect("response")
}

fn token(secret: &str, purpose: &str, origin: &str, seconds: i64) -> String {
    let what = json!({
        "account": "acct_ann", "machine": MACHINE, "run": 1_798_000_000_000_u64,
        "expires_at": chrono::Utc::now().timestamp() + seconds,
    });
    signed(secret, purpose, origin, &what)
}

async fn ask(home: &Tenant<'_>, path: &str, token: &str, body: Value) -> Answer {
    home.api("POST", path, token, body).await
}

/// An answer whose parts are read one by one.
async fn open(
    deployment: &Deployment,
    home: &Tenant<'_>,
    request: http::request::Builder,
    body: Vec<u8>,
) -> (http::Response<Incoming>, JoinHandle<hyper::Result<()>>) {
    let stream = TokioIo::new(deployment.dial_at(deployment.address, &home.host).await);
    let handshake = hyper::client::conn::http1::handshake(stream).await;
    let (mut sender, connection) = handshake.expect("HTTP");
    let driver = tokio::spawn(connection);
    let request = request.header(header::HOST, &home.host);
    let request = request.body(Full::new(Bytes::from(body))).expect("request");
    let response = sender.send_request(request).await.expect("response");
    (response, driver)
}

async fn part(response: &mut http::Response<Incoming>) -> Bytes {
    let frame = tokio::time::timeout(Duration::from_secs(5), response.frame());
    let frame = frame.await.expect("a part in time").expect("a part");
    frame.expect("a part").into_data().expect("data")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_asks_an_ai_provider_by_way_of_the_manager() {
    let (address, mut ears) = manager().await;
    let file = secret();
    let deployment = Deployment::with_machines(&file, Some(address)).await;
    deployment.add("home", ADMINS).await;
    let home = deployment.tenant("home");

    let question = b"\xf0\x9f\x99\x82{".repeat(1024 * 1024);
    let request = Request::post(MESSAGES)
        .header(
            "authorization",
            format!("Bearer {}", token(SECRET, AI, &home.relay_url, 60)),
        )
        .header("x-api-key", token(SECRET, AI, &home.relay_url, 60))
        .header("anthropic-beta", "one,two")
        .header("x-claude-code-session-id", "s")
        .header("cookie", "a=b")
        // None of this is for a machine to say.
        .header("x-agentuplink-admin", "1")
        .header("x-agentuplink-account", "acct_bob")
        .header("x-agentuplink-run", "7")
        .header("x-forwarded-for", "10.0.0.1");
    let answering = open(&deployment, &home, request, question.clone());
    let (answered, heard) = tokio::join!(answering, ears.recv());
    let ((mut response, driver), heard) = (answered, heard.expect("heard"));
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let target = format!("/internal/machines/{MACHINE}/ai/anthropic/v1/messages?beta=true");
    assert_eq!(heard.parts.uri.to_string(), target);
    assert_eq!(heard.parts.method, Method::POST);
    assert_eq!(heard.sha256, Sha256::digest(&question).to_vec());
    let headers = &heard.parts.headers;
    assert_eq!(headers["content-length"], question.len().to_string());
    assert!(!headers.contains_key("transfer-encoding"));
    assert_eq!(headers["anthropic-beta"], "one,two");
    assert_eq!(headers["x-claude-code-session-id"], "s");
    assert_eq!(headers["authorization"], format!("Bearer {SECRET}"));
    assert_eq!(headers["x-agentuplink-account"], "acct_ann");
    assert_eq!(headers["x-agentuplink-origin"], *home.relay_url);
    assert_eq!(headers["x-agentuplink-run"], "1798000000000");
    assert_eq!(headers.get_all("x-agentuplink-account").iter().count(), 1);
    for name in [
        "x-agentuplink-admin",
        "x-api-key",
        "cookie",
        "x-forwarded-for",
    ] {
        assert!(!headers.contains_key(name), "{name}");
    }

    // Each part comes when it is said, and not at the end.
    heard.says.send("data: one\n\n").await.expect("say");
    assert_eq!(part(&mut response).await, "data: one\n\n");
    heard.says.send("data: two\n\n").await.expect("say");
    assert_eq!(part(&mut response).await, "data: two\n\n");
    // The manager hears that the machine has gone, and stops asking.
    drop(response);
    driver.abort();
    let left = tokio::time::timeout(Duration::from_secs(5), heard.says.closed());
    left.await.expect("the manager knows");

    deployment.stop().await;
    std::fs::remove_file(file).expect("remove");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn no_other_token_and_no_other_path_leads_to_an_ai_provider() {
    let (address, mut ears) = manager().await;
    let file = secret();
    let deployment = Deployment::with_machines(&file, Some(address)).await;
    deployment.add("home", ADMINS).await;
    deployment.add("work", ADMINS).await;
    let (home, work) = (deployment.tenant("home"), deployment.tenant("work"));

    let other = SECRET.replace('a', "b");
    let good = token(SECRET, AI, &home.relay_url, 60);
    let (payload, signature) = good.split_once('.').expect("two parts");
    for (tenant, shown) in [
        (&work, good.clone()),
        (&home, token(&other, AI, &home.relay_url, 60)),
        (
            &home,
            token(SECRET, "agentuplink-machine-access-v1", &home.relay_url, 60),
        ),
        (&home, token(SECRET, AI, &home.relay_url, -1)),
        (&home, token(SECRET, AI, &home.relay_url, 25 * 60 * 60)),
        (&home, SECRET.to_owned()),
        (&home, payload.to_owned()),
        (&home, format!("{payload}.")),
        (&home, format!("{payload}x.{signature}")),
        (&home, String::new()),
    ] {
        let answer = ask(tenant, MESSAGES, &shown, json!({})).await;
        assert_eq!(answer.refused(401)["error"]["type"], "authentication_error");
    }
    for path in [
        "/v1/machine-ai/../machines",
        "/v1/machine-ai/anthropic/../../../report",
        "/v1/machine-ai/anthropic/%2e%2e/%2e%2e/token",
        "/v1/machine-ai/anthropic/v1/..%2f..%2ftoken",
        "/v1/machine-ai/anthropic//v1/messages",
        "/v1/machine-ai/anthropic/v1/messages/",
        "/v1/machine-ai/anthropic/v1/messages%3fx",
        "/v1/machine-ai/anthropic/v1/messages%0d%0ax:%20y",
        "/v1/machine-ai/",
        "/v1/machine-ai",
    ] {
        let answer = ask(&home, path, &good, json!({})).await;
        assert!(answer.status.is_client_error(), "{path}: {}", answer.status);
    }
    for (method, path) in [
        ("GET", "/v1/machine-ai/anthropic/v1/models"),
        ("DELETE", MESSAGES),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {good}"));
        let answering = open(&deployment, &home, request, b"POST /hidden".to_vec());
        let answered = tokio::time::timeout(Duration::from_secs(5), answering);
        let (response, driver) = answered.await.expect("it is refused");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{method}");
        driver.abort();
    }
    assert!(ears.try_recv().is_err(), "the manager heard one");

    // Without a manager there is nothing to break off, and it can be tried again.
    deployment.stop().await;
    let nobody = Some(SocketAddr::from(([127, 0, 0, 1], 1)));
    let deployment = Deployment::with_machines(&file, nobody).await;
    deployment.add("home", ADMINS).await;
    let home = deployment.tenant("home");
    let good = token(SECRET, AI, &home.relay_url, 60);
    let answer = ask(&home, MESSAGES, &good, json!({})).await;
    assert_eq!(answer.refused(503)["error"]["type"], "overloaded_error");
    deployment.stop().await;
    std::fs::remove_file(file).expect("remove");
}
