//! Devices as services of the relay's HTTP proxy.  T3 Connect's are unless
//! `[http_proxy]` says no, so every other test runs that way too, and with
//! `T3_CONNECT_TEST_BYTE_STREAMS=1` the other way.

use std::{net::SocketAddr, time::Duration};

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
    forwarding::windows,
    support::{BYTE_STREAMS, DOMAIN, Deployment, HTTP_PROXY, Host},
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
    let file = deployment.settings("home", "").replace(BYTE_STREAMS, "");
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
        .header("x-forwarded-user", "untrusted")
        .header("x-auth-request-user", "untrusted")
        .header("user-context", "synthetic-context")
        .header("client-cert", "synthetic-viewer")
        .header("client-cert-chain", "synthetic-chain")
        .header("x-agent-uplink-gateway-credential", "synthetic-gateway")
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
    for name in [
        "agent-uplink-anything",
        "x-forwarded-user",
        "x-auth-request-user",
        "user-context",
        "client-cert",
        "client-cert-chain",
        "x-agent-uplink-gateway-credential",
    ] {
        assert!(all(name).is_empty(), "{name}");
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
/// carries an upgrade to a protocol that nobody here knows.  CloudFront takes
/// it off the request, so this asks the relay itself.
pub async fn is_proxied(deployment: &Deployment) -> bool {
    !upgrade_arrives(deployment, deployment.origin()).await
}

/// Whether `app` sees that a client at `address` wants another protocol.
async fn upgrade_arrives(deployment: &Deployment, address: SocketAddr) -> bool {
    let name = format!("app--home.{DOMAIN}");
    let request = Request::get("/seen")
        .header(header::HOST, &name)
        .header("connection", "upgrade")
        .header("upgrade", "a-protocol");
    let seen = deployment.send_to(address, &name, request, "").await.ok();
    !seen["headers"]["upgrade"].is_null()
}

type Socket = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

async fn open(deployment: &Deployment) -> Socket {
    let name = format!("app--home.{DOMAIN}");
    let stream = deployment.dial(&name).await;
    let (socket, _) = tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream)
        .await
        .expect("WebSocket");
    socket
}

/// Whether what is sent comes back.
async fn echoes(socket: &mut Socket, text: &str) -> bool {
    let message = Message::text(text);
    if socket.send(message.clone()).await.is_err() {
        return false;
    }
    let back = tokio::time::timeout(Duration::from_secs(20), socket.next());
    matches!(back.await.expect("an echo or an end"), Some(Ok(back)) if back == message)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn apps_that_are_only_open_leave_a_transfer_its_whole_window() {
    let deployment = Deployment::empty().await;
    deployment
        .add_file("home", &default_file(&deployment))
        .await;
    let (host, token) = join_app(&deployment).await;
    let running = deployment.connect_host(&token);
    running.ready().await;
    let mut apps = Vec::new();
    for _ in 0..8 {
        apps.push(open(&deployment).await);
    }
    let [narrow, small, half, whole] = windows(&deployment).await;
    let name = format!("app--home.{DOMAIN}");
    let seen = deployment.send(&name, Request::get("/seen"), "").await;
    assert_eq!(seen.status, StatusCode::OK);
    assert_eq!(windows(&deployment).await, [narrow, small, half, whole + 1]);
    assert!(small >= 8, "{small}");
    for app in &mut apps {
        assert!(echoes(app, "still open").await);
    }
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

/// The file of a tenant with T3 Connect that says nothing about the proxy.
pub fn default_file(deployment: &Deployment) -> String {
    deployment.settings("home", "").replace(BYTE_STREAMS, "")
}

async fn join_app(deployment: &Deployment) -> (Host, String) {
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let asked = ("app", "service", None);
    let (token, _) = addresses::join(&home, &host, asked, ("ann", "yes"))
        .await
        .expect("an address");
    (host, token)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn t3_connects_devices_are_behind_the_proxy_until_one_line_says_no() {
    let deployment = Deployment::empty().await;
    let file = default_file(&deployment);
    let off = file.replace("[adapter]", &format!("{BYTE_STREAMS}\n[adapter]"));
    deployment.add_file("home", &file).await;
    let (host, token) = join_app(&deployment).await;
    let first = deployment.connect_host(&token);
    first.ready().await;
    assert!(is_proxied(&deployment).await, "it needs no setting");
    let mut before = open(&deployment).await;

    // Off is at once, for a device that stays connected, and on again too.
    // What is open goes on either way.
    deployment.update(&off).await;
    assert!(!is_proxied(&deployment).await);
    // Not even now does CloudFront carry another protocol than WebSockets.
    let arrives = upgrade_arrives(&deployment, deployment.address).await;
    assert_eq!(arrives, deployment.edge.is_none());
    assert!(echoes(&mut before, "opened through the proxy").await);
    let mut between = open(&deployment).await;
    deployment.update(&file).await;
    assert!(is_proxied(&deployment).await);
    assert!(echoes(&mut before, "still").await);
    assert!(echoes(&mut between, "opened as a byte stream").await);
    first.stop().await;

    // One that joins while it is off takes nothing, and does when it is back.
    deployment.update(&off).await;
    let second = deployment.connect_host(&token);
    second.ready().await;
    deployment.update(&file).await;
    assert!(!is_proxied(&deployment).await);
    second.stop().await;
    let third = deployment.connect_host(&token);
    third.ready().await;
    assert!(is_proxied(&deployment).await);
    third.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_tenant_without_an_adapter_chooses_the_proxy_and_its_settings() {
    let deployment = Deployment::empty().await;
    let file = default_file(&deployment);
    let (native, _) = file.split_once("[adapter]").expect("an adapter");
    let with = |table: &str| format!("{native}\n{table}");
    let name = format!("app--home.{DOMAIN}");
    deployment.add_file("home", native).await;
    let (host, token) = join_app(&deployment).await;
    let first = deployment.connect_host(&token);
    first.ready().await;
    assert!(!is_proxied(&deployment).await);
    let mut socket = open(&deployment).await;

    // A device that is connected has not taken the new service.  Nothing of
    // its is cut off, and it goes on as before.
    deployment.update(&with(HTTP_PROXY)).await;
    assert!(!is_proxied(&deployment).await);
    assert!(echoes(&mut socket, "still here").await);
    first.stop().await;

    // It takes it when it connects again, with the token it has.
    let second = deployment.connect_host(&token);
    second.ready().await;
    assert!(is_proxied(&deployment).await);
    let mut socket = open(&deployment).await;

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

/// Many chats and large uploads at once while the switch goes back and forth
/// and then the relay restarts.  Nothing may arrive changed, stop, or stay
/// broken.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn chats_and_uploads_go_on_while_the_path_changes_under_them() {
    // With the uploads, what one client may hold of one device but for two.
    const CHATS: usize = 24;
    const UPLOADS: usize = 6;
    let mut deployment = Deployment::empty().await;
    let file = default_file(&deployment);
    let off = file.replace("[adapter]", &format!("{BYTE_STREAMS}\n[adapter]"));
    let name = format!("app--home.{DOMAIN}");
    deployment.add_file("home", &file).await;
    let (host, token) = join_app(&deployment).await;
    let running = deployment.connect_host(&token);
    running.ready().await;

    let chats = futures_util::future::join_all((0..CHATS).map(|_| open(&deployment))).await;
    let stop = tokio_util::sync::CancellationToken::new();
    let chatting: Vec<_> = (0..)
        .zip(chats)
        .map(|(chat, mut socket): (usize, _)| {
            let stop = stop.clone();
            tokio::spawn(async move {
                let mut said = 0_usize;
                let mut slowest = Duration::ZERO;
                while !stop.is_cancelled() {
                    let text = format!("{chat}:{said}:{}", "x".repeat(said * 997 % 20_000));
                    let asked = std::time::Instant::now();
                    assert!(echoes(&mut socket, &text).await, "chat {chat} broke");
                    slowest = slowest.max(asked.elapsed());
                    said += 1;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                (said, slowest, socket)
            })
        })
        .collect();
    let uploading = async {
        let bodies = (0..UPLOADS).map(async |upload| {
            for round in 0..6 {
                let piece = format!("{upload}/{round}/");
                let body = piece.repeat(8 * 1024 * 1024 / piece.len());
                let answer = deployment.send(&name, Request::post("/large"), &body);
                let answer = answer.await;
                assert_eq!(answer.status, StatusCode::OK);
                assert!(answer.body == body.as_bytes(), "{upload}/{round} changed");
            }
        });
        futures_util::future::join_all(bodies).await;
    };
    let switching = async {
        for settings in [&off, &file, &off, &file] {
            deployment.update(settings).await;
        }
    };
    tokio::join!(uploading, switching);
    stop.cancel();
    let mut sockets = Vec::new();
    for chat in chatting {
        let (said, slowest, socket) = chat.await.expect("a chat");
        assert!(said > 20, "only {said} messages");
        assert!(
            slowest < Duration::from_secs(5),
            "{slowest:?} for one message"
        );
        sockets.push(socket);
    }
    assert!(is_proxied(&deployment).await);

    // The relay restarts under them.  Each ends, and none hangs.
    let started = std::time::Instant::now();
    deployment.restart().await;
    let ends = sockets.into_iter().map(async |mut socket| {
        let end = tokio::time::timeout(Duration::from_secs(10), socket.next());
        assert!(!matches!(
            end.await.expect("an end"),
            Some(Ok(Message::Text(_)))
        ));
    });
    futures_util::future::join_all(ends).await;
    deployment.until_status("home", StatusCode::OK).await;
    let answers = async {
        while deployment
            .send(&name, Request::get("/seen"), "")
            .await
            .status
            != StatusCode::OK
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), answers)
        .await
        .expect("the device is back");
    println!("back {:?} after the restart began", started.elapsed());
    assert!(is_proxied(&deployment).await);
    assert!(echoes(&mut open(&deployment).await, "and again").await);
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

/// Streams of HTTP proxy services that this deployment's relay opened, by
/// whether their service allows compressed bodies.  The device here is so near,
/// and the test machine can be so busy, that a body can stay plain even so.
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
    let allowed = ["selected", "near_exit", "busy_relay"].map(count);
    (allowed.iter().sum(), count("not_allowed"))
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
        // T3 Connect needs no table for either.
        ("", "[adapter]\nkind = \"t3-connect\"", true),
        (
            "http_body_zstd = false\n",
            "[adapter]\nkind = \"t3-connect\"",
            false,
        ),
    ] {
        let deployment = Deployment::empty().await;
        let file = deployment.settings("home", "").replace(BYTE_STREAMS, "");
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

/// The switch acts on the next request of a device that stays connected, and
/// however often it is used, the catalog holds the same two services.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn compression_goes_on_and_off_without_the_device() {
    let deployment = Deployment::empty().await;
    let on = default_file(&deployment);
    let off = format!("http_body_zstd = false\n{on}");
    deployment.add_file("home", &on).await;
    let (host, token) = join_app(&deployment).await;
    let running = deployment.connect_host(&token);
    running.ready().await;
    let mut chat = open(&deployment).await;
    let services = active_services(&deployment).await;
    assert_eq!(services.len(), 2, "{services:?}");

    let name = format!("app--home.{DOMAIN}");
    let body = "the same line again and again\n".repeat(4096);
    let mut before = proxy_streams(&deployment).await;
    for compresses in [true, false, true, false, false, true] {
        deployment.update(if compresses { &on } else { &off }).await;
        assert!(is_proxied(&deployment).await);
        let answer = deployment.send(&name, Request::post("/large"), &body).await;
        assert!(answer.body == body.as_bytes(), "the body changed");
        let now = proxy_streams(&deployment).await;
        let (allowed, refused) = (now.0 > before.0, now.1 > before.1);
        assert_eq!((allowed, refused), (compresses, !compresses));
        assert!(echoes(&mut chat, "still here").await);
        before = now;
    }
    // Joining again under the other setting makes nothing new either.
    deployment.update(&off).await;
    running.stop().await;
    let again = deployment.connect_host(&token);
    again.ready().await;
    assert!(is_proxied(&deployment).await);
    assert_eq!(active_services(&deployment).await, services);
    again.stop().await;
    host.stop();
    deployment.stop().await;
}
