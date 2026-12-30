//! What an `http-proxy-v1` service can be set to let through
//! (docs/http-proxy.md, "Settings of a service"): one service with every
//! setting and one with none, both in front of the same local origin.

use std::{collections::BTreeSet, convert::Infallible, net::SocketAddr, time::Duration};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1 as server_http1, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        self, Message, client::IntoClientRequest, handshake::derive_accept_key, protocol::Role,
    },
};
use tunnel_catalog::{Catalog, GrantSpec, PermissionSet, ServiceSpec};
use tunnel_exit_node::{HttpProxyConfig, LimitsConfig};
use tunnel_http_forward::proxy::{EXIT_NODE_ID, Options, SERVICE_ID};
use tunnel_relay::{HttpForwardExports, HttpForwardServeConfig};
use uuid::Uuid;

use super::{
    IO_TIMEOUT, PROXY_PROFILE, ProxyRequest, ProxySelector, SCENARIO_TIMEOUT, STARTUP_TIMEOUT,
    connect_consumer_tls, connect_proxies, request_once,
};
use crate::{HarnessError, OidcTokenOptions, Result, RunningHarness};

/// Shorter than the WebSocket below stays open, which it must not end.
const TIME_LIMIT_SECONDS: u32 = 3;
/// More than the 1 MiB that a service takes by default.
const BODY_BYTES: usize = 2 * 1024 * 1024;
const COOKIE: &str = "session=synthetic-cookie; theme=dark";
const APP_ORIGIN: &str = "https://app.synthetic";
const REFUSAL: &[u8] = b"websocket-refused-by-the-origin";

/// The relay's side of the profile, with room for [`BODY_BYTES`].
pub(crate) fn relay_exports() -> Result<HttpForwardExports> {
    HttpForwardServeConfig {
        profiles: vec![PROXY_PROFILE.to_owned()],
        request_body_bytes: None,
        response_body_bytes: None,
        deadline_seconds: None,
        public_url: None,
        mounts: Vec::new(),
    }
    .exports()
    .map_err(|error| HarnessError::InvalidInput(format!("HTTP proxy exports: {error}")))
}

fn options() -> Options {
    Options {
        pass_through: false,
        websockets: true,
        connect: false,
        cookies: true,
        request_headers: vec!["x-app-build".to_owned()],
        response_headers: vec!["x-app-version".to_owned()],
        request_body_bytes: Some(BODY_BYTES as u64),
        response_body_bytes: None,
        timeout_seconds: Some(TIME_LIMIT_SECONDS),
    }
}

/// Connect a device at `device_addr` and use both services at each of
/// `consumer_addrs`.
pub(crate) async fn exercise(
    harness: &RunningHarness,
    device_addr: SocketAddr,
    consumer_addrs: &[SocketAddr],
) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(HarnessError::Io)?;
    let upstream = format!(
        "http://{}",
        listener.local_addr().map_err(HarnessError::Io)?
    );
    // Dropping the set ends the origin.
    let mut origin = JoinSet::new();
    origin.spawn(serve_origin(listener));

    let device = &harness.topology.devices_a[0];
    let with_settings = add_service(harness, Some(options())).await?;
    let plain = add_service(harness, None).await?;
    let proxy = |options| HttpProxyConfig {
        upstream: upstream.clone(),
        options,
        ..HttpProxyConfig::default()
    };
    let proxies = vec![
        (with_settings, proxy(options())),
        (plain, proxy(Options::default())),
    ];
    let connected = connect_proxies(
        harness,
        device,
        proxies,
        device_addr,
        LimitsConfig::default(),
    )
    .await?;
    let result = async {
        for address in consumer_addrs {
            let consumer = Consumer {
                harness,
                address: *address,
                device_id: device.id,
            };
            consumer.wait_for_route(plain).await?;
            consumer.uses_every_setting(with_settings).await?;
            consumer.gets_the_defaults(plain).await?;
        }
        Ok(())
    }
    .await;
    let stopped = connected.shutdown().await;
    result.and(stopped)
}

async fn add_service(harness: &RunningHarness, options: Option<Options>) -> Result<Uuid> {
    let device = &harness.topology.devices_a[0];
    let service_id = Uuid::new_v4();
    let mut capabilities = serde_json::json!({
        "operations": ["http:invoke"],
        "http_forward_profile": PROXY_PROFILE,
    });
    if let Some(options) = options {
        capabilities["proxy_options"] = serde_json::to_value(options)
            .map_err(|error| HarnessError::InvalidInput(error.to_string()))?;
    }
    let catalog = harness.production_catalog()?;
    let failed = |error| HarnessError::Redis(format!("adding a proxied service: {error}"));
    catalog
        .add_service(&ServiceSpec {
            tenant_id: device.tenant_id,
            device_id: device.id,
            service_id,
            service_type: "http-forward".to_owned(),
            display_name: "Synthetic HTTP proxy settings".to_owned(),
            capabilities,
            version: 1,
            active: true,
        })
        .await
        .map_err(failed)?;
    catalog
        .upsert_grant(&GrantSpec {
            tenant_id: device.tenant_id,
            principal_id: harness.topology.consumers_a[0].id,
            device_id: device.id,
            service_id,
            permissions: PermissionSet {
                operations: BTreeSet::from(["http:invoke".to_owned()]),
            },
            constraints: serde_json::json!({}),
            expires_at: None,
            active: true,
        })
        .await
        .map_err(failed)?;
    Ok(service_id)
}

struct Consumer<'a> {
    harness: &'a RunningHarness,
    address: SocketAddr,
    device_id: Uuid,
}

impl Consumer<'_> {
    async fn send(
        &self,
        service_id: Uuid,
        method: Method,
        target: &str,
        body: &[u8],
    ) -> Result<super::ConsumerResponse> {
        let headers = [("cookie", COOKIE), ("x-app-build", "42")];
        self.send_with(service_id, method, target, body, &headers)
            .await
    }

    async fn send_with(
        &self,
        service_id: Uuid,
        method: Method,
        target: &str,
        body: &[u8],
        extra_headers: &[(&str, &str)],
    ) -> Result<super::ConsumerResponse> {
        request_once(
            self.harness,
            self.address,
            &self.harness.topology.consumers_a[0].name,
            ProxyRequest {
                selector: ProxySelector::Device(self.device_id),
                service_id: Some(service_id),
                method,
                target,
                body,
                extra_headers,
            },
        )
        .await
    }

    /// Open a WebSocket, or return the status of the refusal.
    async fn open(
        &self,
        service_id: Uuid,
        target: &str,
    ) -> Result<
        std::result::Result<
            WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
            StatusCode,
        >,
    > {
        let token = self.token()?;
        let mut request = format!("wss://localhost{target}")
            .into_client_request()
            .map_err(|error| HarnessError::Http(format!("WebSocket request: {error}")))?;
        for (name, value) in [
            (header::AUTHORIZATION.as_str(), format!("Bearer {token}")),
            (EXIT_NODE_ID, self.device_id.to_string()),
            (SERVICE_ID, service_id.to_string()),
            ("cookie", COOKIE.to_owned()),
            ("sec-websocket-protocol", "synthetic.v1".to_owned()),
            ("origin", APP_ORIGIN.to_owned()),
        ] {
            let value = value
                .parse()
                .map_err(|error| HarnessError::Http(format!("{name}: {error}")))?;
            request.headers_mut().insert(
                http::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|error| HarnessError::Http(format!("{name}: {error}")))?,
                value,
            );
        }
        let ca = &self.harness.pki.server_ca.certificate_der;
        let tls = connect_consumer_tls(self.address, ca).await?;
        match timeout(IO_TIMEOUT, tokio_tungstenite::client_async(request, tls))
            .await
            .map_err(|_| HarnessError::Timeout("opening a WebSocket".into()))?
        {
            Ok((socket, response)) => {
                expect(
                    response.headers().get("sec-websocket-protocol")
                        == Some(&http::HeaderValue::from_static("synthetic.v1")),
                    "the origin's choice of subprotocol was lost",
                )?;
                Ok(Ok(socket))
            }
            Err(tungstenite::Error::Http(response)) => Ok(Err(response.status())),
            Err(error) => Err(HarnessError::Http(format!("opening a WebSocket: {error}"))),
        }
    }

    async fn wait_for_route(&self, service_id: Uuid) -> Result<()> {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            let response = self
                .send_with(service_id, Method::GET, "/seen", &[], &[])
                .await?;
            if response.status == StatusCode::OK {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(HarnessError::Timeout(format!(
                    "no route to the proxied device: {}",
                    response.status
                )));
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    async fn uses_every_setting(&self, service_id: Uuid) -> Result<()> {
        let seen = self.send(service_id, Method::GET, "/seen", &[]).await?;
        expect_status(seen.status, StatusCode::OK, "a request with a cookie")?;
        expect(
            seen.body == format!("cookie={COOKIE} build=42 credentials=false").as_bytes(),
            "the origin did not get the cookie and the extra header alone",
        )?;
        expect(
            cookies(&seen.headers) == ["a=1; Path=/", "b=2; HttpOnly"]
                && seen.headers.get("x-app-version").is_some_and(|v| v == "7"),
            "the consumer did not get both cookies and the extra header",
        )?;

        let body = vec![0x5a; BODY_BYTES];
        let echo = self.send(service_id, Method::POST, "/echo", &body).await?;
        expect_status(echo.status, StatusCode::OK, "a larger body")?;
        expect(echo.body == body, "a larger body was not echoed exactly")?;

        let started = Instant::now();
        let late = self.send(service_id, Method::GET, "/never", &[]).await?;
        expect(
            late.status.is_server_error() && started.elapsed() < Duration::from_secs(8),
            "the service's own time limit did not end a late answer",
        )?;

        // Not with `open`: tungstenite keeps only what came with the head.
        let upgrade = "connection: upgrade\r\nupgrade: websocket\r\n\
                       sec-websocket-version: 13\r\n\
                       sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        let refused = self
            .answer(service_id, "GET /refused", upgrade, REFUSAL)
            .await?;
        expect(
            refused.starts_with(b"HTTP/1.1 403 "),
            "the origin's refusal of a WebSocket did not reach the consumer",
        )?;

        let mut socket = self
            .open(service_id, "/socket")
            .await?
            .map_err(|status| HarnessError::Http(format!("WebSocket refused: {status}")))?;
        let exchange = async {
            for message in [
                Message::text("first"),
                Message::binary(vec![0xa5; 300 * 1024]),
            ] {
                echoes(&mut socket, message).await?;
            }
            // Longer than the service's time limit for ordinary requests.
            sleep(Duration::from_secs(u64::from(TIME_LIMIT_SECONDS) + 1)).await;
            echoes(&mut socket, Message::text("after a pause")).await?;
            // The origin says goodbye, and both ends of the tunnel let go.
            let bye = Message::text("bye");
            socket.send(bye).await.map_err(websocket_error)?;
            while let Some(message) = socket.next().await {
                message.map_err(websocket_error)?;
            }
            Ok(())
        };
        timeout(IO_TIMEOUT, exchange)
            .await
            .map_err(|_| HarnessError::Timeout("using a WebSocket".into()))?
    }

    /// Take a complete answer and leave without finishing the upload.  This
    /// once ended the device's session a few seconds later, which the checks
    /// that follow would notice.
    async fn leaves_an_upload_unfinished(&self, service_id: Uuid) -> Result<()> {
        self.answer(
            service_id,
            "POST /seen",
            "transfer-encoding: chunked\r\n\r\n5\r\nfirst\r\n",
            b"credentials=false",
        )
        .await
        .map(drop)
    }

    /// What comes back on a connection until `end` has arrived.
    async fn answer(
        &self,
        service_id: Uuid,
        request: &str,
        rest: &str,
        end: &[u8],
    ) -> Result<Vec<u8>> {
        let token = self.token()?;
        let ca = &self.harness.pki.server_ca.certificate_der;
        let mut tls = connect_consumer_tls(self.address, ca).await?;
        let head = format!(
            "{request} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\
             {EXIT_NODE_ID}: {}\r\n{SERVICE_ID}: {service_id}\r\n{rest}",
            self.device_id
        );
        tls.write_all(head.as_bytes())
            .await
            .map_err(HarnessError::Io)?;
        let mut answer = Vec::new();
        while !answer.windows(end.len()).any(|part| part == end) {
            let read = timeout(IO_TIMEOUT, tls.read_buf(&mut answer))
                .await
                .map_err(|_| HarnessError::Timeout(format!("the answer to {request}")))?
                .map_err(HarnessError::Io)?;
            expect(read > 0, "an answer was cut short")?;
        }
        Ok(answer)
    }

    fn token(&self) -> Result<String> {
        self.harness.oidc.issue_with(
            &self.harness.topology.consumers_a[0].name,
            OidcTokenOptions {
                expires_in: SCENARIO_TIMEOUT,
                scope: Some("echo:invoke http:invoke".to_owned()),
                ..OidcTokenOptions::default()
            },
        )
    }

    async fn gets_the_defaults(&self, service_id: Uuid) -> Result<()> {
        let refused = self.send(service_id, Method::GET, "/seen", &[]).await?;
        expect_status(
            refused.status,
            StatusCode::BAD_REQUEST,
            "a header that is not allowed",
        )?;
        let cookie = [("cookie", COOKIE)];
        let seen = self
            .send_with(service_id, Method::GET, "/seen", &[], &cookie)
            .await?;
        expect_status(seen.status, StatusCode::OK, "a request without settings")?;
        expect(
            seen.body == b"cookie=none build=none credentials=false"
                && cookies(&seen.headers).is_empty()
                && !seen.headers.contains_key("x-app-version"),
            "a service without settings let more through than before",
        )?;
        self.leaves_an_upload_unfinished(service_id).await?;
        // The relay refuses on the declared length and closes. A caller still
        // sending then may get a broken pipe before it reads the answer, so
        // declare the larger body and send none of it.
        let large = format!("content-length: {BODY_BYTES}\r\n\r\n");
        let large = self
            .answer(service_id, "POST /echo", &large, b"\r\n\r\n")
            .await?;
        expect(
            large.starts_with(b"HTTP/1.1 413 "),
            "a larger body was not refused as too large",
        )?;
        let opened = self.open(service_id, "/socket").await?;
        expect(
            opened.is_err_and(|status| status == StatusCode::BAD_REQUEST),
            "a service without settings did not refuse a WebSocket",
        )
    }
}

fn expect(holds: bool, problem: &str) -> Result<()> {
    if holds {
        Ok(())
    } else {
        Err(HarnessError::Http(format!(
            "HTTP proxy settings: {problem}"
        )))
    }
}

fn expect_status(actual: StatusCode, expected: StatusCode, what: &str) -> Result<()> {
    expect(
        actual == expected,
        &format!("{what} was answered {actual} and not {expected}"),
    )
}

fn cookies(headers: &HeaderMap) -> Vec<&str> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect()
}

fn websocket_error(error: tungstenite::Error) -> HarnessError {
    HarnessError::Http(format!("WebSocket: {error}"))
}

async fn echoes<S>(socket: &mut WebSocketStream<S>, message: Message) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let sent = message.clone();
    socket.send(message).await.map_err(websocket_error)?;
    let received = socket
        .next()
        .await
        .ok_or_else(|| HarnessError::Http("WebSocket ended early".into()))?
        .map_err(websocket_error)?;
    expect(
        received == sent,
        "a WebSocket message was not echoed exactly",
    )
}

async fn serve_origin(listener: TcpListener) {
    let mut connections = JoinSet::new();
    while let Ok((stream, _)) = listener.accept().await {
        connections.spawn(async move {
            let _ = server_http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service_fn(answer))
                .with_upgrades()
                .await;
        });
    }
}

async fn answer(
    mut request: Request<Incoming>,
) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    let headers = request.headers().clone();
    let value = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("none")
    };
    let mut response = Response::builder();
    let mut body = Bytes::new();
    match request.uri().path() {
        "/socket" if value("origin") == APP_ORIGIN => {
            let upgrade = hyper::upgrade::on(&mut request);
            tokio::spawn(async move {
                if let Ok(upgraded) = upgrade.await {
                    echo_messages(TokioIo::new(upgraded)).await;
                }
            });
            let key = headers.get("sec-websocket-key");
            let accept = derive_accept_key(key.map_or(b"", |key| key.as_bytes()));
            response = response
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .header("sec-websocket-protocol", value("sec-websocket-protocol"))
                .header("sec-websocket-accept", accept);
        }
        "/refused" => {
            response = response.status(StatusCode::FORBIDDEN);
            body = Bytes::from_static(REFUSAL);
        }
        "/never" => sleep(SCENARIO_TIMEOUT).await,
        "/echo" => {
            if let Ok(received) = request.into_body().collect().await {
                body = received.to_bytes();
            }
        }
        _ => {
            let credentials = [header::AUTHORIZATION.as_str(), EXIT_NODE_ID, SERVICE_ID]
                .iter()
                .any(|name| headers.contains_key(*name));
            body = format!(
                "cookie={} build={} credentials={credentials}",
                value("cookie"),
                value("x-app-build")
            )
            .into();
            response = response
                .header(header::SET_COOKIE, "a=1; Path=/")
                .header(header::SET_COOKIE, "b=2; HttpOnly")
                .header("x-app-version", "7");
        }
    }
    Ok(response.body(Full::new(body)).expect("valid response"))
}

async fn echo_messages<S>(io: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut socket = WebSocketStream::from_raw_socket(io, Role::Server, None).await;
    while let Some(Ok(message)) = socket.next().await {
        if message == Message::text("bye") {
            let _ = socket.close(None).await;
        } else if (message.is_text() || message.is_binary()) && socket.send(message).await.is_err()
        {
            break;
        }
    }
}
