//! `[http_proxy]`: a tenant whose devices are services of the relay's HTTP
//! proxy.  `T3_CONNECT_TEST_HTTP_PROXY=1` runs every other test that way too.

use std::time::Duration;

use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    response::Response,
};
use futures_util::{SinkExt, StreamExt};
use http::{Method, Request, StatusCode, header};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_tungstenite::tungstenite::Message;

use crate::{
    addresses,
    support::{DOMAIN, Deployment, HTTP_PROXY, Host},
};

type Seen = (String, Vec<(String, Vec<u8>)>, Bytes);

/// Not text, and no HTTP library has to understand it on the way.
const GZIPPED: &[u8] = b"\x1f\x8b\x08\0\xff\xfe\0\r\n\r\n0\r\n\r\n";

/// Remembers what it was asked, and answers like a program with a reverse
/// proxy in mind.
async fn origin(
    State(seen): State<mpsc::UnboundedSender<Seen>>,
    request: Request<Body>,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20).await.expect("body");
    let headers = parts.headers.iter();
    let headers = headers.map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()));
    let uri = parts.uri.to_string();
    let _ = seen.send((uri.clone(), headers.collect(), body));
    let answer = Response::builder()
        .header("set-cookie", "a=1; HttpOnly")
        .header("set-cookie", "b=2")
        .header("www-authenticate", "DPoP error=\"use_dpop_nonce\"")
        .header("dpop-nonce", "n")
        .header("agent-uplink-error", "mine")
        .header("x-t3-relay-error", "mine");
    let answer = match uri.as_str() {
        "/not-modified" => answer
            .status(304)
            .header("etag", "\"1\"")
            .body(Body::empty()),
        "/named" => answer
            .header("connection", "x-private")
            .header("x-private", "1")
            .body(Body::empty()),
        _ => answer
            .header("content-encoding", "gzip")
            .body(Body::from(GZIPPED)),
    };
    answer.expect("answer")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_service_behind_the_proxy_gets_what_a_client_sent() {
    let deployment = Deployment::empty().await;
    let file = deployment.settings("home", "").replace(HTTP_PROXY, "");
    let (native, _) = file.split_once("[adapter]").expect("an adapter");
    let with_proxy = format!("{native}\n{HTTP_PROXY}");
    deployment.add_file("home", &with_proxy).await;
    let home = deployment.tenant("home");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mut host = Host::start(&home.relay_url).await;
    host.port = listener.local_addr().expect("address").port();
    let (sender, mut seen) = mpsc::unbounded_channel();
    let app = Router::new().fallback(origin).with_state(sender);
    let serving = tokio::spawn(async move { axum::serve(listener, app).await });
    let asked = ("app", "service", None);
    let (token, _) = addresses::join(&home, &host, asked, ("ann", "yes"))
        .await
        .expect("an address");
    let running = deployment.connect_host(&token);
    running.ready().await;

    let name = format!("app--home.{DOMAIN}");
    let path = "/a%2Fb//@c/d:e;f=1?token=t&wsTicket=%2B+x;y&&z";
    let mut request = Request::builder()
        .method(Method::PUT)
        .uri(path)
        .header("authorization", "DPoP a.b.c")
        .header("dpop", "d.e.f")
        .header("cookie", "one=1")
        .header("cookie", "two=2")
        .header("content-encoding", "zstd")
        .header("x-authorization", "whatever it says")
        .header("x-exit-node-id", "not one of ours")
        .header("x-forwarded-for", "192.0.2.1")
        .header("agent-uplink-anything", "1")
        .header("x-t3-relay-request", "mine")
        .header(
            "x-latin",
            http::HeaderValue::from_bytes(b"caf\xe9").unwrap(),
        );
    for index in 0..60 {
        request = request.header(format!("x-many-{index}"), "v");
    }
    let answer = deployment.send(&name, request, "body").await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    assert_eq!(answer.body, GZIPPED);
    assert_eq!(answer.headers["content-encoding"], "gzip");
    assert_eq!(answer.headers["dpop-nonce"], "n");
    assert!(answer.headers.contains_key(header::WWW_AUTHENTICATE));
    assert_eq!(answer.headers.get_all("set-cookie").iter().count(), 2);
    for name in ["agent-uplink-error", "x-t3-relay-error"] {
        assert!(!answer.headers.contains_key(name), "{name}");
    }

    let (uri, headers, body) = seen.try_recv().expect("a request");
    assert_eq!(uri, path);
    assert_eq!(body, "body");
    let all = |name: &str| -> Vec<&[u8]> {
        let named = headers.iter().filter(|(own, _)| own == name);
        named.map(|(_, value)| value.as_slice()).collect()
    };
    let port = deployment.address.port();
    let host_name = format!("{name}:{port}");
    for (name, value) in [
        ("host", host_name.as_bytes()),
        ("x-forwarded-host", host_name.as_bytes()),
        ("x-forwarded-proto", b"https"),
        ("x-forwarded-for", b"127.0.0.1"),
        ("authorization", b"DPoP a.b.c"),
        ("dpop", b"d.e.f"),
        ("content-encoding", b"zstd"),
        ("content-length", b"4"),
        ("x-authorization", b"whatever it says"),
        ("x-exit-node-id", b"not one of ours"),
        ("x-latin", b"caf\xe9"),
        ("x-many-59", b"v"),
    ] {
        assert_eq!(all(name), [value], "{name}");
    }
    assert_eq!(all("cookie").join(&b"; "[..]), b"one=1; two=2");
    assert_eq!(all("x-t3-relay-request"), all("x-agent-uplink-request"));
    // Nothing of the relay's own on the way.
    let internal = |name: &str| name.starts_with("tunnel-") || name.starts_with("x-agent-tunnel-");
    assert!(!headers.iter().any(|(name, _)| internal(name)));

    let head = Request::builder().method(Method::HEAD).uri("/");
    let head = home.at("app", head).await;
    assert!(head.body.is_empty());
    assert_eq!(
        head.headers[header::CONTENT_LENGTH],
        GZIPPED.len().to_string()
    );
    let unchanged = home.at("app", Request::get("/not-modified")).await;
    assert_eq!(unchanged.status, StatusCode::NOT_MODIFIED);
    assert_eq!(unchanged.headers["etag"], "\"1\"");
    // What an answer says is for its connection stays there.
    let named = home.at("app", Request::get("/named")).await;
    assert_eq!(named.status, StatusCode::OK);
    assert!(!named.headers.contains_key("x-private"));
    // More than one record holds is refused here and harms nobody.
    let huge = Request::get("/").header("x-huge", "x".repeat(20 * 1024));
    let huge = home.at("app", huge).await;
    assert!(huge.status.is_client_error(), "{}", huge.status);
    assert_eq!(
        home.at("app", Request::get("/")).await.status,
        StatusCode::OK
    );

    // The service is gone and the device is not.
    serving.abort();
    let _ = serving.await;
    let upload = "x".repeat(3 * 1024 * 1024);
    for (request, body) in [
        (Request::get("/"), ""),
        (Request::post("/"), "small"),
        (Request::post("/"), upload.as_str()),
        (
            Request::get("/")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            "",
        ),
    ] {
        let gone = deployment.send(&name, request, body).await;
        assert_eq!(gone.status, StatusCode::BAD_GATEWAY);
        for name in ["agent-uplink-error", "x-t3-relay-error"] {
            assert_eq!(gone.headers[name], "service_unreachable");
        }
    }

    running.stop().await;
    host.stop();
    deployment.stop().await;
}

/// Whether requests to `app` go through the HTTP proxy.  Only a byte stream
/// carries an upgrade to a protocol that nobody here knows.
async fn is_proxied(deployment: &Deployment) -> bool {
    let request = Request::get("/seen")
        .header("connection", "upgrade")
        .header("upgrade", "a-protocol");
    let seen = deployment.tenant("home").at("app", request).await.ok();
    seen["headers"]["upgrade"].is_null()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn devices_move_to_the_proxy_and_back_without_joining_anew() {
    let deployment = Deployment::empty().await;
    let file = deployment.settings("home", "").replace(HTTP_PROXY, "");
    let (native, _) = file.split_once("[adapter]").expect("an adapter");
    let with = |table: &str| format!("{native}\n{table}");
    deployment.add_file("home", native).await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let asked = ("app", "service", None);
    let (token, _) = addresses::join(&home, &host, asked, ("ann", "yes"))
        .await
        .expect("an address");
    let first = deployment.connect_host(&token);
    first.ready().await;
    assert!(!is_proxied(&deployment).await);
    let name = format!("app--home.{DOMAIN}");
    let open = async || {
        let stream = deployment.dial(&name).await;
        let (socket, _) = tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream)
            .await
            .expect("WebSocket");
        socket
    };
    let mut socket = open().await;

    // A device that is connected has not taken the new service.  Nothing of
    // its is cut off, and it goes on as before.
    deployment.update(&with(HTTP_PROXY)).await;
    assert!(!is_proxied(&deployment).await);
    let message = Message::text("still here");
    socket.send(message.clone()).await.expect("send");
    assert_eq!(socket.next().await.expect("open").expect("frame"), message);
    first.stop().await;

    // It takes it when it connects again, with the token it has.
    let second = deployment.connect_host(&token);
    second.ready().await;
    assert!(is_proxied(&deployment).await);
    let mut socket = open().await;

    // Other settings are another service, which this device has not taken.
    let limited = format!("{HTTP_PROXY}\nrequest_body_bytes = 3");
    deployment.update(&with(&limited)).await;
    assert!(!is_proxied(&deployment).await);
    second.stop().await;
    let third = deployment.connect_host(&token);
    third.ready().await;
    assert!(is_proxied(&deployment).await);
    let long = deployment
        .send(&name, Request::post("/large"), "four")
        .await;
    assert_eq!(long.status, StatusCode::PAYLOAD_TOO_LARGE);
    let closed = tokio::time::timeout(Duration::from_secs(20), socket.next());
    assert!(!matches!(
        closed.await.expect("closed"),
        Some(Ok(Message::Text(_)))
    ));

    // And without the table every device is back at once.
    deployment.update(native).await;
    assert!(!is_proxied(&deployment).await);
    let long = deployment
        .send(&name, Request::post("/large"), "four")
        .await;
    assert_eq!(long.status, StatusCode::OK);
    third.stop().await;
    host.stop();
    deployment.stop().await;
}

/// Streams of HTTP proxy services that this deployment's relay opened, by
/// whether their service allows compressed bodies.  The device here is so near
/// that a body can stay plain even so.
async fn proxy_streams(deployment: &Deployment) -> (u64, u64) {
    let request = Request::get("/metrics").body(Body::empty()).unwrap();
    let answer = tower::ServiceExt::oneshot(deployment.relay().metrics_router(), request)
        .await
        .expect("metrics");
    let text = axum::body::to_bytes(answer.into_body(), 1 << 22).await;
    let text = String::from_utf8(text.unwrap().to_vec()).unwrap();
    let count = |outcome: &str| -> u64 {
        let name = format!("tunnel_relay_http_body_zstd_streams_total{{outcome=\"{outcome}\"}} ");
        let line = text.lines().find_map(|line| line.strip_prefix(&name));
        line.expect("the series").parse().expect("a count")
    };
    (count("selected") + count("near_exit"), count("not_allowed"))
}

/// An upload and a coded answer arrive as they were sent, compressed on the
/// way unless the tenant's file refuses it.  A byte stream never is.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn bodies_of_the_proxy_are_compressed_unless_the_tenant_refuses() {
    let upload = "{\"name\":\"a file\",\"lines\":[\"one\",\"two\"]}\n".repeat(4096);
    for (first_line, table, compresses) in [
        ("", HTTP_PROXY, true),
        ("http_body_zstd = false\n", HTTP_PROXY, false),
        ("http_body_zstd = true\n", HTTP_PROXY, true),
        ("", "", false),
    ] {
        let deployment = Deployment::empty().await;
        let file = deployment.settings("home", "").replace(HTTP_PROXY, "");
        let (native, _) = file.split_once("[adapter]").expect("an adapter");
        let file = format!("{first_line}{native}\n{table}");
        deployment.add_file("home", &file).await;
        let home = deployment.tenant("home");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mut host = Host::start(&home.relay_url).await;
        host.port = listener.local_addr().expect("address").port();
        let (sender, mut seen) = mpsc::unbounded_channel();
        let app = Router::new().fallback(origin).with_state(sender);
        let serving = tokio::spawn(async move { axum::serve(listener, app).await });
        let asked = ("app", "service", None);
        let (token, _) = addresses::join(&home, &host, asked, ("ann", "yes"))
            .await
            .expect("an address");
        let running = deployment.connect_host(&token);
        running.ready().await;

        let name = format!("app--home.{DOMAIN}");
        let request = Request::post("/upload").header("content-type", "application/json");
        let answer = deployment.send(&name, request, upload.as_str()).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
        assert_eq!(answer.body, GZIPPED, "a coded answer is left alone");
        assert_eq!(answer.headers["content-encoding"], "gzip");
        let (_, _, body) = seen.try_recv().expect("a request");
        assert!(body == upload, "the upload changed");
        let (allowed, refused) = proxy_streams(&deployment).await;
        assert_eq!(
            allowed > 0,
            compresses,
            "{first_line:?} {table:?}: {allowed}"
        );
        assert_eq!(
            refused > 0,
            !compresses,
            "{first_line:?} {table:?}: {refused}"
        );

        serving.abort();
        running.stop().await;
        host.stop();
        deployment.stop().await;
    }
}

/// The services that this deployment's edge may call, by their records.
async fn active_services(deployment: &Deployment) -> Vec<String> {
    let script = "local found = {}
for _, key in ipairs(redis.call('KEYS', ARGV[1])) do
  if redis.call('HGET', key, 'active') == '1' then
    local constraints = redis.call('HGET', key, 'constraints')
    found[#found + 1] = redis.call('HGET', key, 'service_id') .. ' ' .. constraints
  end
end
return table.concat(found, '\\n')";
    let pattern = format!(
        "tunnel-catalog:{}:grant:*",
        deployment.config.redis_namespace
    );
    let parts = ["EVAL", script, "0", &pattern];
    let mut command = format!("*{}\r\n", parts.len());
    for part in parts {
        command.push_str(&format!("${}\r\n{part}\r\n", part.len()));
    }
    let address = deployment.redis.trim_start_matches("redis://");
    let stream = TcpStream::connect(address.trim_end_matches('/'));
    let mut stream = tokio::io::BufReader::new(stream.await.expect("Redis"));
    stream.write_all(command.as_bytes()).await.expect("write");
    let mut head = String::new();
    stream.read_line(&mut head).await.expect("read");
    let len = head.trim().strip_prefix('$').expect(&head).parse::<usize>();
    let mut found = vec![0; len.expect("a length")];
    stream.read_exact(&mut found).await.expect("read");
    let found = String::from_utf8(found).expect("text");
    let mut found: Vec<_> = found.lines().map(str::to_owned).collect();
    found.sort();
    found
}

/// The next call follows the tenant's file.  The device stays connected and
/// keeps its service, so nothing is left behind.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn compression_is_switched_on_and_off_between_two_calls() {
    let deployment = Deployment::empty().await;
    let file = deployment.settings("home", "").replace(HTTP_PROXY, "");
    let (native, _) = file.split_once("[adapter]").expect("an adapter");
    let with = |line: &str| format!("{line}{native}\n{HTTP_PROXY}");
    deployment.add_file("home", &with("")).await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let asked = ("app", "service", None);
    let (token, _) = addresses::join(&home, &host, asked, ("ann", "yes"))
        .await
        .expect("an address");
    let running = deployment.connect_host(&token);
    running.ready().await;
    let services = active_services(&deployment).await;
    assert_eq!(services.len(), 2, "{services:?}");
    let name = format!("app--home.{DOMAIN}");
    let mut before = proxy_streams(&deployment).await;
    for round in 0..6 {
        let on = round % 2 == 1;
        let line = if on { "" } else { "http_body_zstd = false\n" };
        deployment.update(&with(line)).await;
        assert!(is_proxied(&deployment).await, "round {round}");
        let answer = deployment.send(&name, Request::get("/seen"), "").await;
        assert_eq!(answer.status, StatusCode::OK, "round {round}");
        let now = proxy_streams(&deployment).await;
        assert_eq!(now.0 > before.0, on, "round {round}: allowed");
        assert_eq!(now.1 > before.1, !on, "round {round}: refused");
        before = now;
        assert_eq!(active_services(&deployment).await, services);
    }
    running.stop().await;
    host.stop();
    deployment.stop().await;
}
