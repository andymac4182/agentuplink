//! T3 Connect behind CloudFront: a stand-in that treats requests as AWS
//! documents it, and what must hold because of it.
//! `T3_CONNECT_TEST_CLOUDFRONT=1` puts every other test behind it as well.

use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use axum::body::Body;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_tungstenite::tungstenite::Message;
use tunnel_identity::{
    load_client_config_from_pem_with_alpn, load_server_auth_client_config_from_pem_with_alpn,
    load_server_config_from_pem_with_alpn, spki_sha256_from_der,
};

use crate::{
    links::{App, WEB_SCOPES, connector, hostname, link},
    support::{DOMAIN, Deployment, Host},
};

/// The name the distribution knows the relay by, under the same wildcard.
const ORIGIN: &str = "t3-origin";
const HTTP1: &[&[u8]] = &[b"http/1.1"];
/// CloudFront's setting for a silent origin, and its limit for a WebSocket
/// the origin sends nothing on.  Both are minutes there.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);
pub const SOCKET_IDLE: Duration = Duration::from_secs(25);
const MAX_HEAD: usize = 32_768;

/// The distribution's client certificates, and the relay's table for them.
pub struct Origin {
    table: String,
    pub cloudfront: Arc<rustls::ClientConfig>,
    /// For a change of keys.
    pub next: Arc<rustls::ClientConfig>,
    /// Signed by the same authority, and not CloudFront's.
    pub other: Arc<rustls::ClientConfig>,
}

impl Origin {
    pub fn new(directory: &Path, server_ca: &str) -> Self {
        let ca_key = rcgen::KeyPair::generate().expect("key");
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca.self_signed(&ca_key).expect("CA");
        let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).expect("issuer");
        std::fs::write(directory.join("origin-ca.pem"), ca.pem()).expect("write");
        let [(cloudfront, pin), (next, next_pin), (other, _)] = std::array::from_fn(|_| {
            let key = rcgen::KeyPair::generate().expect("key");
            let mut leaf =
                rcgen::CertificateParams::new(vec!["cloudfront.invalid".to_owned()]).expect("name");
            leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            let leaf = leaf.signed_by(&key, &issuer).expect("certificate");
            let (certificate, key) = (leaf.pem(), key.serialize_pem());
            let tls = load_client_config_from_pem_with_alpn(
                certificate.as_bytes(),
                key.as_bytes(),
                server_ca.as_bytes(),
                HTTP1,
            )
            .expect("client TLS");
            (tls, spki_sha256_from_der(leaf.der()).expect("pin").to_hex())
        });
        let table = format!(
            "[public.cloudfront]\norigin_client_ca = \"{}/origin-ca.pem\"\n\
             origin_client_spki_sha256 = [\"{pin}\", \"{next_pin}\"]\n",
            directory.display()
        );
        Self {
            table,
            cloudfront,
            next,
            other,
        }
    }

    pub fn table(&self) -> &str {
        &self.table
    }
}

/// Serve viewers at `listener` from the relay at `origin`.  Requests come
/// from `viewer`, or from where they really do.
pub fn distribute(
    listener: TcpListener,
    certificate: (&str, &str),
    tls: Arc<rustls::ClientConfig>,
    origin: SocketAddr,
    viewer: watch::Receiver<Option<IpAddr>>,
) {
    let (chain, key) = certificate;
    let server =
        load_server_config_from_pem_with_alpn(chain.as_bytes(), key.as_bytes(), None, HTTP1)
            .expect("viewer TLS");
    let acceptor = tokio_rustls::TlsAcceptor::from(server);
    tokio::spawn(async move {
        while let Ok((socket, peer)) = listener.accept().await {
            let _ = socket.set_nodelay(true);
            let (acceptor, tls, viewer) = (acceptor.clone(), tls.clone(), viewer.clone());
            tokio::spawn(async move {
                let stream = acceptor.accept(socket).await?;
                let service = service_fn(move |request| {
                    let viewer = viewer.borrow().unwrap_or(peer.ip());
                    let tls = tls.clone();
                    async move {
                        let answer = forward(request, viewer, tls, origin).await;
                        Ok::<_, std::convert::Infallible>(answer.unwrap_or_else(status))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .max_buf_size(2 * MAX_HEAD)
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades()
                    .await;
                std::io::Result::Ok(())
            });
        }
    });
}

fn status(code: u16) -> Response<Body> {
    let mut answer = Response::new(Body::empty());
    *answer.status_mut() = StatusCode::from_u16(code).expect("status");
    answer
}

/// What CloudFront changes about a viewer's headers under `AllViewer`.
fn rewrite(headers: &mut HeaderMap, viewer: IpAddr, upgrade: bool) {
    for name in ["x-forwarded-proto", "x-real-ip", "te", "trailer", "expect"] {
        headers.remove(name);
    }
    let mut chain: Vec<_> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| Some(value.to_str().ok()?.to_owned()))
        .collect();
    chain.push(viewer.to_string());
    let chain = HeaderValue::try_from(chain.join(", ")).expect("header");
    headers.insert("x-forwarded-for", chain);
    let id = HeaderValue::from_static("stand-in");
    headers.insert("x-amz-cf-id", id);
    let connection = if upgrade { "Upgrade" } else { "Keep-Alive" };
    headers.insert(header::CONNECTION, HeaderValue::from_static(connection));
    if !upgrade {
        headers.remove(header::UPGRADE);
    }
}

async fn forward(
    mut request: Request<Incoming>,
    viewer: IpAddr,
    tls: Arc<rustls::ClientConfig>,
    origin: SocketAddr,
) -> Result<Response<Body>, u16> {
    let head: usize = request
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 4)
        .sum();
    if head + request.uri().to_string().len() > MAX_HEAD {
        return Err(494);
    }
    if request.method() == Method::GET && !hyper::body::Body::is_end_stream(request.body()) {
        return Err(403);
    }
    let upgrade = request
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"));
    rewrite(request.headers_mut(), viewer, upgrade);
    // The origin gets a path, and the authority a viewer wrote as `Host`.
    if let Some(authority) = request.uri().authority() {
        let host = HeaderValue::try_from(authority.as_str()).map_err(|_| 400_u16)?;
        request.headers_mut().insert(header::HOST, host);
    }
    let path = request.uri().path_and_query().cloned().ok_or(400_u16)?;
    *request.uri_mut() = path.into();
    let viewer_side = upgrade.then(|| hyper::upgrade::on(&mut request));

    let tcp = TcpStream::connect(origin).await.map_err(|_| 502_u16)?;
    let _ = tcp.set_nodelay(true);
    let name = format!("{ORIGIN}.{DOMAIN}").try_into().expect("name");
    let stream = tokio_rustls::TlsConnector::from(tls)
        .connect(name, tcp)
        .await
        .map_err(|_| 502_u16)?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| 502_u16)?;
    tokio::spawn(connection.with_upgrades());
    let mut response = tokio::time::timeout(RESPONSE_TIMEOUT, sender.send_request(request))
        .await
        .map_err(|_| 504_u16)?
        .map_err(|_| 502_u16)?;
    if let (StatusCode::SWITCHING_PROTOCOLS, Some(viewer_side)) = (response.status(), viewer_side) {
        let origin_side = hyper::upgrade::on(&mut response);
        tokio::spawn(async move {
            let (viewer, origin) = tokio::try_join!(viewer_side, origin_side)?;
            let (mut from_viewer, mut to_viewer) = tokio::io::split(TokioIo::new(viewer));
            let (mut from_origin, mut to_origin) = tokio::io::split(TokioIo::new(origin));
            let down = async {
                let mut buffer = vec![0; 16 * 1024];
                while let Ok(Ok(length @ 1..)) =
                    tokio::time::timeout(SOCKET_IDLE, from_origin.read(&mut buffer)).await
                {
                    if to_viewer.write_all(&buffer[..length]).await.is_err()
                        || to_viewer.flush().await.is_err()
                    {
                        return;
                    }
                }
            };
            tokio::select! {
                () = down => {}
                _ = tokio::io::copy(&mut from_viewer, &mut to_origin) => {}
            }
            Ok::<_, hyper::Error>(())
        });
    } else {
        response.headers_mut().remove(header::CONNECTION);
    }
    Ok(response.map(Body::new))
}

/// Ask the relay's own listener, as whoever finds its address could.
async fn direct(
    deployment: &Deployment,
    tls: &Arc<rustls::ClientConfig>,
) -> std::io::Result<String> {
    let tcp = TcpStream::connect(deployment.origin()).await?;
    let name = format!("{ORIGIN}.{DOMAIN}").try_into().expect("name");
    let mut stream = tokio_rustls::TlsConnector::from(tls.clone())
        .connect(name, tcp)
        .await?;
    let request =
        format!("GET /health HTTP/1.1\r\nhost: home.{DOMAIN}\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await?;
    Ok(answer)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn only_cloudfront_gets_an_answer_from_the_listener() {
    let mut deployment = Deployment::behind_cloudfront().await;
    deployment.add("home", "").await;
    let edge = deployment.edge.take().expect("behind CloudFront");
    for (key, tls) in [("current", &edge.cloudfront), ("next", &edge.next)] {
        let answer = direct(&deployment, tls).await.expect(key);
        assert!(answer.starts_with("HTTP/1.1 200"), "{key}: {answer}");
    }
    let ca = std::fs::read(deployment.directory.join("ca.pem")).expect("CA");
    let nobody = load_server_auth_client_config_from_pem_with_alpn(&ca, HTTP1).expect("TLS");
    let stranger = Origin::new(
        &std::env::temp_dir(),
        std::str::from_utf8(&ca).expect("PEM"),
    );
    for (who, tls) in [
        ("without a certificate", &nobody),
        ("another key of the same authority", &edge.other),
        ("another authority", &stranger.cloudfront),
    ] {
        let answer = direct(&deployment, tls).await.unwrap_or_default();
        assert_eq!(answer, "", "{who}");
    }

    // More connections than one address may have at an open listener.
    let mut open = Vec::new();
    for _ in 0..300 {
        let tcp = TcpStream::connect(deployment.origin()).await.expect("dial");
        let name = format!("{ORIGIN}.{DOMAIN}").try_into().expect("name");
        let connector = tokio_rustls::TlsConnector::from(edge.cloudfront.clone());
        open.push(connector.connect(name, tcp).await.expect("TLS"));
    }
    let home = deployment.tenant("home");
    assert_eq!(home.get("/health").await.status, StatusCode::OK);
    drop(open);
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_is_linked_and_used_through_cloudfront() {
    let mut deployment = Deployment::behind_cloudfront().await;
    deployment.add("home", "").await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;
    let linked = link(&home, &session, &host).await;
    let name = hostname(&linked);
    let running = connector(&home, &linked);
    running.ready().await;
    let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    assert_eq!(app.status(&home).await["status"], "online");

    // The address is the viewer's, whatever the viewer says it is.
    deployment.viewer("203.0.113.7");
    let forged = [
        ("x-forwarded-for", "127.0.0.1"),
        ("x-forwarded-for", "10.0.0.1, 100.64.0.1"),
        ("cloudfront-viewer-address", "127.0.0.1:1"),
        ("cf-connecting-ip", "127.0.0.1"),
        ("x-real-ip", "127.0.0.1"),
        ("x-forwarded-proto", "http"),
        ("x-forwarded-host", "evil.test"),
        ("origin", "https://app.example.test"),
        ("sec-fetch-site", "cross-site"),
        ("cookie", "session=1"),
    ];
    let request = forged
        .iter()
        .fold(Request::post("/seen?a=1"), |request, (name, value)| {
            request.header(*name, *value)
        });
    let seen = deployment.send(&name, request, "hello").await.ok();
    assert_eq!(
        (&seen["uri"], &seen["body"]),
        (&json!("/seen?a=1"), &json!("hello"))
    );
    let headers = &seen["headers"];
    assert_eq!(headers["x-forwarded-for"], "203.0.113.7");
    assert_eq!(headers["x-forwarded-proto"], "https");
    assert!(
        headers["x-forwarded-host"]
            .as_str()
            .expect("host")
            .starts_with(&name)
    );
    assert!(headers["cf-connecting-ip"].is_null() && headers["x-real-ip"].is_null());
    assert_eq!(headers["origin"], "https://app.example.test");
    assert_eq!(headers["sec-fetch-site"], "cross-site");
    assert_eq!(headers["cookie"], "session=1");

    // T3 Code's protocol is a WebSocket.
    let stream = deployment.dial(&name).await;
    let (mut socket, _) = tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream)
        .await
        .expect("WebSocket");
    socket.send(Message::text("hello")).await.expect("send");
    let back = socket.next().await.expect("open").expect("frame");
    assert_eq!(back, Message::text("hello"));
    // A host that says nothing loses its socket; the relay's pings keep the
    // connector's.
    let ended = tokio::time::timeout(SOCKET_IDLE + Duration::from_secs(5), socket.next()).await;
    assert!(!matches!(ended.expect("an end"), Some(Ok(_))));
    assert!(running.is_connected());
    assert_eq!(app.status(&home).await["status"], "online");

    // One viewer's requests are counted together, and no one else's.
    let mut open = Vec::new();
    loop {
        let stream = deployment.dial(&name).await;
        match tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream).await {
            Ok((socket, _)) => open.push(socket),
            Err(_) => break,
        }
        assert!(open.len() < 64, "no limit");
    }
    let refused = deployment.send(&name, Request::get("/seen"), "").await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    deployment.viewer("203.0.113.8");
    deployment.send(&name, Request::get("/seen"), "").await.ok();
    drop(open);

    // Names that nobody has, and a relay that is away for a moment.
    let unknown = deployment
        .send(&format!("none.{DOMAIN}"), Request::get("/health"), "")
        .await;
    assert_eq!(unknown.status, StatusCode::MISDIRECTED_REQUEST);
    deployment.restart().await;
    running.ready().await;
    deployment.send(&name, Request::get("/seen"), "").await.ok();
    running.stop().await;
    host.stop();
    deployment.stop().await;
}
