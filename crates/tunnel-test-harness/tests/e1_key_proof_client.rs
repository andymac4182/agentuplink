//! Task row E1-06: the client library against a relay behind a TLS
//! terminator.
//!
//! The deployment under test is the embedded one in miniature.  A TLS
//! listener with **no** client authentication stands where the load balancer
//! does; it hands each decrypted connection to the relay's
//! `EmbeddedIngress::serve_io`, as the host web server does.  No client
//! certificate can reach the relay, so the real `tunnel_exit_node::connect`
//! must prove the device key in the protocol, on the control socket and on
//! the data socket, before the session reaches ready.
//!
//! One relay, the memory catalog, no peer listener: this is the client's
//! half.  Sockets landing on different instances are the three-instance
//! harness's (E1-10).
//!
//! Every certificate and key is generated at test time.

// The fixtures this drives are Unix-only, like the rest of this crate.
#![cfg(unix)]

use std::{
    future::pending,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    WebSocketStream, client_async,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};
use tower::ServiceExt;
use tunnel_catalog::{ApprovedJwk, Catalog, MemoryCatalog, OidcConfig, OidcVerifier};
use tunnel_exit_node::{
    ClientError, ConnectConfig, ConnectOptions, ConnectionConfig, CredentialConfig, DeviceAuth,
    GatewayCredential, GatewayCredentialError, GatewayCredentialFuture, GatewayCredentialProvider,
    GatewayHandshakeRequest, GatewaySocketRole, LocalExport, LocalExportKind,
    credentials::{CredentialError, PinnedCredentials},
};
use tunnel_protocol::frame::{Frame, FrameKind};
use tunnel_relay::{
    DeviceKeyProofConfig, EmbeddedIngress, EmbeddedOptions, ListenerSocketOptions, Relay,
    RelayOptions, RunningRelay,
};
use tunnel_test_harness::{DeviceFixture, FixturePki, FixtureTopology, OidcFixture};

#[path = "e1_key_proof_client/mounted_http.rs"]
mod mounted_http;
#[path = "e1_key_proof_client/viewer_mtls.rs"]
mod viewer_mtls;
#[path = "e1_key_proof_client/warm.rs"]
mod warm;

const BUDGET: Duration = Duration::from_secs(20);
const CANARY: &str = "e1-06-canary:";
const PREFIX: &str = "/tunnel";

struct Deployment {
    running: RunningRelay,
    ingress: EmbeddedIngress,
    /// The TLS terminator's address: what a device dials.
    terminator: SocketAddr,
    catalog: Arc<MemoryCatalog>,
    pki: FixturePki,
    topology: FixtureTopology,
    oidc: OidcFixture,
}

#[derive(Clone)]
struct GatewayProxyState {
    requests: mpsc::UnboundedSender<GatewayRequest>,
    denied: Arc<AtomicBool>,
    cuts: watch::Sender<u64>,
}

#[derive(Debug)]
struct GatewayRequest {
    path: String,
    credential_count: usize,
    credential_serial: Option<u64>,
    authorized: bool,
    has_attachment_authorization: bool,
    keyproof_subprotocol: bool,
}

struct GatewayDeployment {
    deployment: Deployment,
    requests: mpsc::UnboundedReceiver<GatewayRequest>,
    denied: Arc<AtomicBool>,
    cuts: watch::Sender<u64>,
    upstream: mpsc::UnboundedReceiver<Seen>,
}

/// Start an embedded relay that accepts key proofs bound to `hostnames`,
/// behind a TLS terminator on loopback.
async fn deploy(hostnames: &[&str]) -> Deployment {
    deploy_tapped(hostnames, None).await
}

/// [`deploy`], with the terminator reporting what crosses each device
/// connection to `tap` when one is given.
async fn deploy_tapped(hostnames: &[&str], tap: Option<mpsc::UnboundedSender<Seen>>) -> Deployment {
    deploy_with(hostnames, tap, None).await
}

/// [`deploy_tapped`], with the device's control socket passing through a
/// [`held_path`] when a `hold` is given.
async fn deploy_with(
    hostnames: &[&str],
    tap: Option<mpsc::UnboundedSender<Seen>>,
    hold: Option<ControlHold>,
) -> Deployment {
    deploy_configured(hostnames, tap, hold, |_| {}).await
}

/// [`deploy_with`], with the relay's options changed by `configure`.
async fn deploy_configured(
    hostnames: &[&str],
    tap: Option<mpsc::UnboundedSender<Seen>>,
    hold: Option<ControlHold>,
    configure: impl FnOnce(&mut RelayOptions),
) -> Deployment {
    deploy_configured_with_gateway(hostnames, tap, hold, configure, None).await
}

async fn deploy_gateway(
    hostnames: &[&str],
    configure: impl FnOnce(&mut RelayOptions),
) -> GatewayDeployment {
    let (request_sender, requests) = mpsc::unbounded_channel();
    let (tap, upstream) = mpsc::unbounded_channel();
    let denied = Arc::new(AtomicBool::new(false));
    let (cuts, _) = watch::channel(0);
    let gateway = GatewayProxyState {
        requests: request_sender,
        denied: Arc::clone(&denied),
        cuts: cuts.clone(),
    };
    let deployment =
        deploy_configured_with_gateway(hostnames, Some(tap), None, configure, Some(gateway)).await;
    GatewayDeployment {
        deployment,
        requests,
        denied,
        cuts,
        upstream,
    }
}

async fn deploy_configured_with_gateway(
    hostnames: &[&str],
    tap: Option<mpsc::UnboundedSender<Seen>>,
    hold: Option<ControlHold>,
    configure: impl FnOnce(&mut RelayOptions),
    gateway: Option<GatewayProxyState>,
) -> Deployment {
    deploy_with_listener(hostnames, tap, hold, configure, gateway, |_, _| {
        ListenerSocketOptions::default()
    })
    .await
}

async fn deploy_with_listener(
    hostnames: &[&str],
    tap: Option<mpsc::UnboundedSender<Seen>>,
    hold: Option<ControlHold>,
    configure: impl FnOnce(&mut RelayOptions),
    gateway: Option<GatewayProxyState>,
    listener: impl FnOnce(
        &FixtureTopology,
        &mut tunnel_catalog::CatalogFixture,
    ) -> ListenerSocketOptions,
) -> Deployment {
    let pki = FixturePki::new().expect("PKI");
    let topology = FixtureTopology::new(&pki).expect("topology");
    let oidc = OidcFixture::new("https://issuer.e1.test/", "agent-tunnel-e1").expect("OIDC");
    let catalog = Arc::new(MemoryCatalog::new());
    let mut fixture = topology.catalog_fixture(&oidc).expect("catalog fixture");
    let listener_options = listener(&topology, &mut fixture);
    catalog.seed_fixture(&fixture).await.expect("seed catalog");
    let verifier = Arc::new(
        OidcVerifier::new(
            OidcConfig::new(
                oidc.issuer.clone(),
                [oidc.audience.clone()],
                vec![
                    ApprovedJwk::from_rsa_pem(
                        oidc.key_id.clone(),
                        oidc.public_key_pem().as_bytes(),
                    )
                    .expect("approved key"),
                ],
            )
            .expect("OIDC config"),
        )
        .expect("verifier"),
    );
    let mut options = RelayOptions::new(verifier);
    configure(&mut options);
    let running = Relay::start_embedded(
        options,
        catalog.clone(),
        None,
        listener_options,
        EmbeddedOptions {
            device_key_proof: DeviceKeyProofConfig::new(
                pki.device_ca.certificate_pem.as_bytes(),
                hostnames,
            )
            .expect("key proof configuration"),
            path_prefix: Some(PREFIX.to_owned()),
            max_connections: 64,
            drop_request_headers: Vec::new(),
        },
    )
    .await
    .expect("embedded relay");
    let ingress = running.embedded().expect("ingress").clone();

    // The TLS terminator: a server certificate, and no client authentication
    // at all -- a client certificate offered here goes nowhere.
    let server = pki.issue_server("localhost").expect("server certificate");
    let tls = tunnel_transport::load_server_config_from_pem(
        server.certificate_pem.as_bytes(),
        server.private_key_pem.as_bytes(),
        None,
    )
    .expect("terminator TLS");
    let acceptor = TlsAcceptor::from(tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let terminator = listener.local_addr().expect("address");
    let handed = ingress.clone();
    tokio::spawn(async move {
        let mut connection = 0_usize;
        while let Ok((stream, _)) = listener.accept().await {
            connection += 1;
            let acceptor = acceptor.clone();
            let ingress = handed.clone();
            let tap = tap.clone();
            let hold = hold.clone();
            let gateway = gateway.clone();
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(stream).await {
                    assert!(
                        stream.get_ref().1.peer_certificates().is_none(),
                        "the terminator must not have received a client certificate"
                    );
                    if let Some(gateway) = gateway {
                        serve_gateway_proxy(stream, ingress, connection, tap, gateway).await;
                        return;
                    }
                    let _ = match (tap, hold) {
                        (Some(seen), Some(hold)) => {
                            ingress
                                .serve_io(Tapped::new(held_path(stream, hold), connection, seen))
                                .await
                        }
                        (Some(seen), None) => {
                            ingress
                                .serve_io(Tapped::new(stream, connection, seen))
                                .await
                        }
                        (None, Some(hold)) => ingress.serve_io(held_path(stream, hold)).await,
                        (None, None) => ingress.serve_io(stream).await,
                    };
                }
            });
        }
    });
    Deployment {
        running,
        ingress,
        terminator,
        catalog,
        pki,
        topology,
        oidc,
    }
}

/// Synthetic TLS-terminating gateway for credential acceptance tests. It
/// validates the custom header, strips it, then hands the request to the
/// real embedded relay. Only redacted facts about the credential are kept.
async fn serve_gateway_proxy(
    mut client: tokio_rustls::server::TlsStream<TcpStream>,
    ingress: EmbeddedIngress,
    connection: usize,
    tap: Option<mpsc::UnboundedSender<Seen>>,
    gateway: GatewayProxyState,
) {
    let mut cut = gateway.cuts.subscribe();
    let head = timeout(BUDGET, read_gateway_head(&mut client))
        .await
        .ok()
        .and_then(Result::ok);
    let Some(head) = head.and_then(|head| String::from_utf8(head).ok()) else {
        return;
    };
    let Some((request, forwarded)) = inspect_and_strip_gateway_header(&head) else {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        return;
    };
    let authorized = request.authorized;
    let denied = gateway.denied.load(Ordering::Acquire);
    let _ = gateway.requests.send(request);
    if denied || !authorized {
        let _ = client
            .write_all(
                b"HTTP/1.1 403 Forbidden\r\nx-agent-uplink-gateway-credential-denial: rejected\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        return;
    }

    let (mut upstream, relay_side) = duplex(64 * 1024);
    tokio::spawn(async move {
        match tap {
            Some(seen) => {
                let tapped = Tapped::new(relay_side, connection, seen);
                let _ = ingress.serve_io(tapped).await;
            }
            None => {
                let _ = ingress.serve_io(relay_side).await;
            }
        }
    });
    if upstream.write_all(forwarded.as_bytes()).await.is_err() {
        return;
    }
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
        _ = cut.changed() => {}
    }
}

async fn read_gateway_head<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Vec<u8>> {
    const MAX_HEAD_BYTES: usize = 16 * 1024;
    let mut head = Vec::with_capacity(1024);
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "synthetic gateway request head exceeded its bound",
            ));
        }
        head.push(stream.read_u8().await?);
    }
    Ok(head)
}

fn inspect_and_strip_gateway_header(head: &str) -> Option<(GatewayRequest, String)> {
    let mut lines = head.trim_end_matches("\r\n").split("\r\n");
    let request_line = lines.next()?;
    let path = request_line.split_whitespace().nth(1)?.to_owned();
    let mut forwarded = vec![request_line];
    let mut gateway_values = Vec::new();
    let mut has_attachment_authorization = false;
    let mut keyproof_subprotocol = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            forwarded.push(line);
            continue;
        };
        if name.eq_ignore_ascii_case("x-agent-uplink-gateway-credential") {
            gateway_values.push(value.trim());
            continue;
        }
        if name.eq_ignore_ascii_case("authorization") {
            has_attachment_authorization = true;
        }
        if name.eq_ignore_ascii_case("sec-websocket-protocol") {
            keyproof_subprotocol = value.contains("+keyproof");
        }
        forwarded.push(line);
    }
    let credential_count = gateway_values.len();
    let credential_serial = gateway_values.first().and_then(|value| {
        value
            .strip_prefix("Bearer synthetic-gateway-")
            .and_then(|suffix| suffix.parse::<u64>().ok())
    });
    let authorized = credential_count == 1 && credential_serial.is_some();
    let request = GatewayRequest {
        path,
        credential_count,
        credential_serial,
        authorized,
        has_attachment_authorization,
        keyproof_subprotocol,
    };
    let mut forwarded = forwarded.join("\r\n");
    forwarded.push_str("\r\n\r\n");
    Some((request, forwarded))
}

#[derive(Debug)]
struct IssuedHandshake {
    origin: String,
    path: String,
    role: GatewaySocketRole,
}

struct SyntheticGatewayProvider {
    calls: AtomicUsize,
    before_retry: Option<Arc<tokio::sync::Notify>>,
    requests: mpsc::UnboundedSender<IssuedHandshake>,
    fail_at: Option<usize>,
    expired: bool,
    stall: bool,
}

impl SyntheticGatewayProvider {
    fn new(
        fail_at: Option<usize>,
        expired: bool,
        stall: bool,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<IssuedHandshake>) {
        let (requests, receiver) = mpsc::unbounded_channel();
        (
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                before_retry: None,
                requests,
                fail_at,
                expired,
                stall,
            }),
            receiver,
        )
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

impl GatewayCredentialProvider for SyntheticGatewayProvider {
    fn issue(&self, request: GatewayHandshakeRequest) -> GatewayCredentialFuture<'_> {
        let call = self.calls.fetch_add(1, Ordering::AcqRel);
        let _ = self.requests.send(IssuedHandshake {
            origin: request.origin().to_owned(),
            path: request.path().to_owned(),
            role: request.role(),
        });
        let fail = self.fail_at == Some(call);
        let before_retry = self.before_retry.clone();
        let expired = self.expired;
        let stall = self.stall;
        Box::pin(async move {
            if stall {
                return pending::<Result<GatewayCredential, GatewayCredentialError>>().await;
            }
            if fail {
                return Err(GatewayCredentialError::Unavailable);
            }
            if call == 3
                && let Some(permit) = before_retry
            {
                permit.notified().await;
            }
            let expires_at = if expired {
                SystemTime::now()
                    .checked_sub(Duration::from_secs(30))
                    .expect("test clock is after the Unix epoch")
            } else {
                SystemTime::now() + Duration::from_secs(60)
            };
            GatewayCredential::new(format!("Bearer synthetic-gateway-{call}"), expires_at)
        })
    }
}

async fn wait_for_gateway_calls(provider: &SyntheticGatewayProvider, minimum: usize) {
    timeout(BUDGET, async {
        while provider.calls() < minimum {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("credential provider call in time");
}

async fn assert_gateway_and_forwarded_heads(
    gateway: &mut GatewayDeployment,
    count: usize,
) -> Vec<GatewayRequest> {
    let mut proxy_requests = Vec::with_capacity(count);
    while proxy_requests.len() < count {
        proxy_requests.push(
            timeout(BUDGET, gateway.requests.recv())
                .await
                .expect("gateway proxy request in time")
                .expect("gateway proxy remains open"),
        );
    }
    assert!(proxy_requests.iter().all(|request| {
        request.credential_count == 1
            && request.credential_serial.is_some()
            && request.authorized
            && request.keyproof_subprotocol
            && request.path.starts_with("/tunnel/v1/tunnel/")
            && request.has_attachment_authorization == request.path.ends_with("/data")
    }));

    let mut forwarded = 0;
    while forwarded < count {
        let seen = timeout(BUDGET, gateway.upstream.recv())
            .await
            .expect("forwarded proxy head in time")
            .expect("upstream tap remains open");
        if let Wire::Head {
            request_line,
            gateway_header_count,
            ..
        } = seen.wire
            && seen.from_device
            && request_line.starts_with("GET /tunnel/v1/tunnel/")
        {
            assert_eq!(
                gateway_header_count, 0,
                "the gateway header is stripped upstream"
            );
            forwarded += 1;
        }
    }
    proxy_requests
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn origin_scoped_gateway_credentials_cover_pair_rotation_and_reconnect() {
    let mut gateway = deploy_gateway(&["localhost"], |options| {
        options.rotation.interval_seconds = 6;
        options.rotation.handshake_timeout_seconds = 4;
        options.rotation.overlap_seconds = 5;
    })
    .await;
    let (provider, mut issued) = SyntheticGatewayProvider::new(None, false, false);
    let config = gateway.deployment.client(key_proof());
    let mut handle = timeout(
        BUDGET,
        tunnel_exit_node::connect_with_extensions(
            ConnectOptions::new(config.clone()),
            tunnel_exit_node::ClientExtensions::default()
                .with_gateway_credential_provider(provider.clone()),
        ),
    )
    .await
    .expect("first connection in time")
    .expect("gateway and key-proof authentication succeeds");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("first session becomes ready")
        .expect("ready");

    let (status, body) = gateway
        .deployment
        .echo(b"synthetic gateway credential stays out of exports")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        expected_echo(b"synthetic gateway credential stays out of exports")
    );
    assert!(!String::from_utf8_lossy(&body).contains("synthetic-gateway-"));

    timeout(BUDGET, async {
        while handle.status_snapshot().rotations_completed == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("replacement data socket is rotated in");
    wait_for_gateway_calls(&provider, 3).await;
    for _ in 0..3 {
        let target = timeout(BUDGET, issued.recv())
            .await
            .expect("credential context in time")
            .expect("credential context remains open");
        assert_eq!(
            target.origin,
            format!("wss://localhost:{}", gateway.deployment.terminator.port())
        );
        assert!(target.path.ends_with("/control") || target.path.ends_with("/data"));
        assert_eq!(
            target.role,
            if target.path.ends_with("/control") {
                GatewaySocketRole::Control
            } else {
                GatewaySocketRole::Data
            }
        );
    }
    let mut proxy_requests = assert_gateway_and_forwarded_heads(&mut gateway, 3).await;

    handle.shutdown().await.expect("first client shutdown");
    let mut reconnected = timeout(
        BUDGET,
        tunnel_exit_node::connect_with_extensions(
            ConnectOptions::new(config),
            tunnel_exit_node::ClientExtensions::default()
                .with_gateway_credential_provider(provider.clone()),
        ),
    )
    .await
    .expect("reconnect in time")
    .expect("reconnect obtains new credentials");
    timeout(BUDGET, reconnected.wait_ready())
        .await
        .expect("reconnected session becomes ready")
        .expect("ready");
    wait_for_gateway_calls(&provider, 5).await;
    proxy_requests.extend(assert_gateway_and_forwarded_heads(&mut gateway, 2).await);
    let mut credential_serials: Vec<u64> = proxy_requests
        .iter()
        .filter_map(|request| request.credential_serial)
        .collect();
    credential_serials.sort_unstable();
    assert_eq!(credential_serials.len(), 5);
    assert!(credential_serials.windows(2).all(|pair| pair[0] != pair[1]));
    reconnected.shutdown().await.expect("reconnected shutdown");
    gateway
        .deployment
        .running
        .shutdown()
        .await
        .expect("relay shutdown");
}

struct Sessions(watch::Sender<Option<String>>);

impl tunnel_exit_node::supervisor::Observer for Sessions {
    fn event(&mut self, event: tunnel_exit_node::supervisor::Event<'_>) {
        if let tunnel_exit_node::supervisor::Event::Ready { session_id, .. } = event {
            self.0.send_replace(Some(session_id.to_owned()));
        }
    }
}

fn supervised_options(config: ConnectConfig) -> tunnel_exit_node::supervisor::SupervisorOptions {
    use tunnel_exit_node::supervisor::{
        OfflineStop, Resilience, SupervisorIpcMode, SupervisorOptions,
    };
    SupervisorOptions {
        config,
        reconnect: true,
        cua_opt_in: false,
        ipc: SupervisorIpcMode::Disabled,
        offline_stop: OfflineStop::Ordered,
        owner_busy_startup_grace: true,
        resilience: Resilience::Published,
        reconnect_now: Default::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_broker_survives_supervised_reconnect_and_refuses_a_second_source() {
    use tunnel_exit_node::supervisor::{self, Cause, TokenStop};
    let mut gateway = deploy_gateway(&["localhost"], |_| {}).await;
    let (provider, _issued) = SyntheticGatewayProvider::new(None, false, false);
    let cancel = tokio_util::sync::CancellationToken::new();
    let mut stop = TokenStop::new(cancel.clone());
    let (events, mut ready) = watch::channel(None);
    let mut sessions = Sessions(events);
    let config = gateway.deployment.client(key_proof());
    let mut ambiguous = config.clone();
    ambiguous.gateway_credential_file = Some("/nonexistent/gateway.json".into());
    let error = supervisor::run_with_gateway_credential_provider(
        supervised_options(ambiguous),
        provider.clone(),
        &mut stop,
        &mut sessions,
    )
    .await
    .expect_err("two sources must fail before any issuance");
    assert_eq!(error.cause, Cause::ConfigError);
    assert!(!error.retryable);
    assert_eq!(provider.calls(), 0);

    let supervisor = supervisor::run_with_gateway_credential_provider(
        supervised_options(config),
        provider.clone(),
        &mut stop,
        &mut sessions,
    );
    tokio::pin!(supervisor);
    let exercise = async {
        let mut previous = None;
        let mut serials = std::collections::BTreeSet::new();
        for payload in [b"before cut".as_slice(), b"after cut"] {
            let current = ready
                .wait_for(|id| id.is_some() && *id != previous)
                .await
                .expect("observer remains active")
                .clone();
            let echo = gateway.deployment.echo(payload).await;
            assert_eq!(echo, (StatusCode::OK, expected_echo(payload)));
            let count = provider.calls() - serials.len();
            assert!(count >= 2, "fresh control and data credentials");
            let requests = assert_gateway_and_forwarded_heads(&mut gateway, count).await;
            assert!(requests.iter().any(|r| r.path.ends_with("/control")));
            assert!(requests.iter().any(|r| r.path.ends_with("/data")));
            for request in requests {
                assert!(serials.insert(request.credential_serial.expect("credential serial")));
            }
            if previous.is_none() {
                previous = current;
                gateway.cuts.send_modify(|generation| *generation += 1);
            }
        }
    };
    tokio::select! {
        result = timeout(BUDGET * 3, exercise) => result.expect("supervised reconnect in time"),
        result = &mut supervisor => panic!("early supervisor exit: {result:?}"),
    }
    cancel.cancel();
    timeout(BUDGET, supervisor)
        .await
        .expect("shutdown in time")
        .expect("ordered stop");
    gateway
        .deployment
        .running
        .shutdown()
        .await
        .expect("relay shutdown");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_broker_file_checks_origin_and_refreshes_for_data_rotation() {
    use std::os::unix::fs::PermissionsExt;

    let mut gateway = deploy_gateway(&["localhost"], |options| {
        options.rotation.interval_seconds = 6;
        options.rotation.handshake_timeout_seconds = 4;
        options.rotation.overlap_seconds = 5;
    })
    .await;
    let directory = tempfile::tempdir().expect("private broker directory");
    let path = directory.path().join("broker.json");
    let publish = |origin: &str, serial: u64| {
        let value = serde_json::json!({
            "origin": origin,
            "value": format!("Bearer synthetic-gateway-{serial}"),
            "expires_at_unix_seconds": SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() + 90,
        });
        let temp = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();
        serde_json::to_writer(temp.as_file(), &value).unwrap();
        temp.persist(&path).expect("atomic broker publication");
    };
    let mut config = gateway.deployment.client(key_proof());
    config.gateway_credential_file = Some(path.clone());
    publish("wss://other.example.test", 1);
    let error = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(config.clone())),
    )
    .await
    .expect("origin check in time")
    .expect_err("broker value bound to another origin");
    assert!(matches!(error, ClientError::Invalid(_)));
    assert!(!format!("{error:?}").contains("synthetic-gateway-"));
    assert!(gateway.requests.try_recv().is_err());

    let origin = format!("wss://localhost:{}", gateway.deployment.terminator.port());
    publish(&origin, 2);
    let handle = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(config.clone())),
    )
    .await
    .expect("first pair in time")
    .expect("owner-only file is accepted");
    publish(&origin, 3);
    let requests = assert_gateway_and_forwarded_heads(&mut gateway, 3).await;
    assert_eq!(requests[0].credential_serial, Some(2));
    assert_eq!(requests[1].credential_serial, Some(2));
    assert!(requests[2].path.ends_with("/data"));
    assert_eq!(requests[2].credential_serial, Some(3));
    timeout(BUDGET, async {
        while handle.status_snapshot().rotations_completed == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("rotation commits with refreshed broker file");
    let echo = gateway.deployment.echo(b"after file refresh").await;
    assert_eq!(echo, (StatusCode::OK, expected_echo(b"after file refresh")));
    assert!(
        !serde_json::to_string(&config)
            .unwrap()
            .contains("synthetic-gateway-")
    );
    assert!(!format!("{:?}", handle.status_snapshot()).contains("synthetic-gateway-"));
    handle.shutdown().await.expect("exit shutdown");
    gateway
        .deployment
        .running
        .shutdown()
        .await
        .expect("relay shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_provider_outage_aborts_replacement_and_keeps_echo_working() {
    exercise_failed_replacement(ReplacementFailure::BrokerOutage).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_denied_replacement_keeps_the_old_carrier_until_a_fresh_rotation() {
    exercise_failed_replacement(ReplacementFailure::GatewayDenial).await;
}

enum ReplacementFailure {
    BrokerOutage,
    GatewayDenial,
}

/// Seeing a broker call or a denied upgrade precedes the connector learning
/// the result. New OPENs can still be frozen until the owner's final reply.
async fn wait_for_gateway_abort(gateway: &mut GatewayDeployment, old_connection_id: &str) {
    timeout(BUDGET, async {
        while let Some(seen) = gateway.upstream.recv().await {
            if !seen.from_device
                && let Wire::Text(text) = seen.wire
                && let Ok(tunnel_protocol::ControlMessage::RotateAborted(reply)) =
                    tunnel_protocol::decode_control(text.as_bytes())
            {
                assert_eq!(reply.attempt.old_connection_id, old_connection_id);
                return;
            }
        }
        panic!("upstream tap closed before the owner confirmed the abort");
    })
    .await
    .expect("the owner confirms release of the failed candidate");
}

async fn exercise_failed_replacement(failure: ReplacementFailure) {
    let mut gateway = deploy_gateway(&["localhost"], |options| {
        options.rotation.interval_seconds = 6;
        options.rotation.handshake_timeout_seconds = 4;
        options.rotation.overlap_seconds = 5;
    })
    .await;
    let fail_at = matches!(failure, ReplacementFailure::BrokerOutage).then_some(2);
    let (mut provider, _issued) = SyntheticGatewayProvider::new(fail_at, false, false);
    // Keep the retry from committing before we have checked the old carrier.
    let retry = Arc::new(tokio::sync::Notify::new());
    Arc::get_mut(&mut provider).unwrap().before_retry = Some(retry.clone());
    let mut handle = timeout(
        BUDGET,
        tunnel_exit_node::connect_with_extensions(
            ConnectOptions::new(gateway.deployment.client(key_proof())),
            tunnel_exit_node::ClientExtensions::default()
                .with_gateway_credential_provider(provider.clone()),
        ),
    )
    .await
    .expect("connect in time")
    .expect("initial control/data sockets authenticate");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");

    let initial = handle.status_snapshot();
    let old = initial
        .active_connection_id
        .as_deref()
        .expect("initial data socket");
    assert_gateway_and_forwarded_heads(&mut gateway, 2).await;
    let mut stream = gateway.deployment.echo_stream().await;
    let before = b"before the failed replacement";
    assert_eq!(
        stream_round_trip(&mut stream, before).await,
        expected_echo(before)
    );
    match failure {
        ReplacementFailure::BrokerOutage => wait_for_gateway_calls(&provider, 3).await,
        ReplacementFailure::GatewayDenial => {
            // The proxy samples the denial flag before publishing the head.
            gateway.denied.store(true, Ordering::Release);
            let denied = timeout(BUDGET, gateway.requests.recv())
                .await
                .expect("candidate reaches gateway")
                .expect("gateway is running");
            assert!(denied.path.ends_with("/data"));
            assert!(denied.authorized && denied.has_attachment_authorization);
            assert_eq!(denied.credential_serial, Some(2));
            gateway.denied.store(false, Ordering::Release);
        }
    }
    wait_for_gateway_abort(&mut gateway, old).await;
    let mut statuses = handle.status();
    timeout(BUDGET, statuses.wait_for(|s| s.phase == "active"))
        .await
        .expect("the connector resumes admission")
        .expect("the original session stays connected");
    assert_eq!(
        handle.status_snapshot().rotations_completed,
        0,
        "the unavailable candidate must not commit"
    );
    let resumed = b"on the original stream after the abort";
    assert_eq!(
        stream_round_trip(&mut stream, resumed).await,
        expected_echo(resumed)
    );
    let (status, body) = gateway.deployment.echo(b"old carrier remains live").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, expected_echo(b"old carrier remains live"));
    assert_eq!(
        handle.status_snapshot().active_connection_id,
        initial.active_connection_id
    );
    retry.notify_one();

    timeout(BUDGET, statuses.wait_for(|s| s.rotations_completed > 0))
        .await
        .expect("a later fresh credential permits a rotation")
        .expect("the original session stays connected");
    assert!(provider.calls() >= 4);
    let fresh = assert_gateway_and_forwarded_heads(&mut gateway, 1).await;
    assert!(fresh[0].path.ends_with("/data"));
    assert!(fresh[0].credential_serial.is_some_and(|n| n >= 3));
    let rotated = handle.status_snapshot();
    assert_eq!(rotated.session_id, initial.session_id);
    assert_ne!(rotated.active_connection_id, initial.active_connection_id);
    let after = b"on the original stream after rotation";
    assert_eq!(
        stream_round_trip(&mut stream, after).await,
        expected_echo(after)
    );
    stream.close(None).await.expect("close the stream");
    handle.shutdown().await.expect("client shutdown");
    gateway
        .deployment
        .running
        .shutdown()
        .await
        .expect("relay shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_provider_expiry_outage_cancellation_and_denial_are_bounded() {
    let gateway = deploy_gateway(&["localhost"], |_| {}).await;

    let (expired, _expired_requests) = SyntheticGatewayProvider::new(None, true, false);
    let expired_error = timeout(
        BUDGET,
        tunnel_exit_node::connect_with_extensions(
            ConnectOptions::new(gateway.deployment.client(key_proof())),
            tunnel_exit_node::ClientExtensions::default().with_gateway_credential_provider(expired),
        ),
    )
    .await
    .expect("expired credential rejected in time")
    .expect_err("expired credential cannot open a socket");
    assert!(matches!(&expired_error, ClientError::Transport { .. }));
    assert!(
        expired_error
            .to_string()
            .contains("gateway credential source failed")
    );

    let (unavailable, _unavailable_requests) = SyntheticGatewayProvider::new(Some(0), false, false);
    let unavailable_error = timeout(
        BUDGET,
        tunnel_exit_node::connect_with_extensions(
            ConnectOptions::new(gateway.deployment.client(key_proof())),
            tunnel_exit_node::ClientExtensions::default()
                .with_gateway_credential_provider(unavailable),
        ),
    )
    .await
    .expect("provider outage rejected in time")
    .expect_err("provider outage cannot fall back to anonymous access");
    assert!(matches!(&unavailable_error, ClientError::Transport { .. }));
    assert!(
        unavailable_error
            .to_string()
            .contains("gateway credential source failed")
    );

    let (stalled, _stalled_requests) = SyntheticGatewayProvider::new(None, false, true);
    let cancellation = tokio_util::sync::CancellationToken::new();
    let mut options = ConnectOptions::new(gateway.deployment.client(key_proof()));
    options.cancellation = cancellation.clone();
    let extensions = tunnel_exit_node::ClientExtensions::default()
        .with_gateway_credential_provider(stalled.clone());
    let connect = tokio::spawn(tunnel_exit_node::connect_with_extensions(
        options, extensions,
    ));
    wait_for_gateway_calls(&stalled, 1).await;
    cancellation.cancel();
    let cancelled = timeout(BUDGET, connect)
        .await
        .expect("cancelled provider call joins in time")
        .expect("connect task did not panic")
        .expect_err("cancellation ends provider issuance");
    assert!(matches!(cancelled, ClientError::Cancelled));

    gateway.denied.store(true, Ordering::Release);
    let (denied, _denied_requests) = SyntheticGatewayProvider::new(None, false, false);
    let denial = timeout(
        BUDGET,
        tunnel_exit_node::connect_with_extensions(
            ConnectOptions::new(gateway.deployment.client(key_proof())),
            tunnel_exit_node::ClientExtensions::default().with_gateway_credential_provider(denied),
        ),
    )
    .await
    .expect("gateway denial in time")
    .expect_err("explicit gateway denial is terminal");
    assert!(matches!(&denial, ClientError::GatewayCredentialDenied));
    assert_eq!(denial.code(), "CREDENTIAL_ERROR");
    assert!(!denial.retryable());
    assert!(!denial.to_string().contains("synthetic-gateway-"));
    assert!(!format!("{denial:?}").contains("synthetic-gateway-"));

    gateway
        .deployment
        .running
        .shutdown()
        .await
        .expect("relay shutdown");
}

#[tokio::test]
async fn gateway_credential_does_not_replace_device_mtls_or_key_proof() {
    let mut gateway = deploy_gateway(&["localhost"], |_| {}).await;
    let (provider, _issued) = SyntheticGatewayProvider::new(None, false, false);
    let error = timeout(
        BUDGET,
        tunnel_exit_node::connect_with_extensions(
            ConnectOptions::new(gateway.deployment.client(ConnectionConfig::default())),
            tunnel_exit_node::ClientExtensions::default()
                .with_gateway_credential_provider(provider),
        ),
    )
    .await
    .expect("device authentication rejection in time")
    .expect_err("gateway credential alone cannot authenticate the device");
    assert!(!matches!(error, ClientError::GatewayCredentialDenied));
    let request = timeout(BUDGET, gateway.requests.recv())
        .await
        .expect("gateway saw the device handshake")
        .expect("gateway fixture is live");
    assert_eq!(request.credential_count, 1);
    assert!(request.authorized);
    assert!(!request.keyproof_subprotocol);
    let (status, _) = gateway.deployment.echo(b"must not attach").await;
    assert_ne!(status, StatusCode::OK);
    gateway
        .deployment
        .running
        .shutdown()
        .await
        .expect("relay shutdown");
}

impl Deployment {
    fn device(&self) -> &DeviceFixture {
        &self.topology.devices_a[0]
    }

    fn service(&self) -> uuid::Uuid {
        self.topology.service_ids[&self.device().id]
    }

    /// A client profile whose credentials exist only in memory.
    fn client(&self, connection: ConnectionConfig) -> ConnectConfig {
        let device = self.device();
        let pinned = PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            device.certificate.private_key_pem.as_bytes(),
            self.pki.server_ca.certificate_pem.as_bytes(),
        )
        .expect("in-memory credentials");
        let config = ConnectConfig {
            device_id: device.id.to_string(),
            relay_url: format!(
                "wss://localhost:{}{PREFIX}/v1/tunnel/control",
                self.terminator.port()
            ),
            credentials: CredentialConfig {
                pinned: Some(pinned),
                // Paths that name nothing: a pinned profile reads no file.
                client_certificate: "/nonexistent/e1-06/device-cert.pem".into(),
                client_key: "/nonexistent/e1-06/device-key.pem".into(),
                server_ca: "/nonexistent/e1-06/server-ca.pem".into(),
                key_policy: Default::default(),
            },
            exports: [(
                self.service().to_string(),
                LocalExport {
                    kind: LocalExportKind::Echo,
                    device_canary: Some(CANARY.to_owned()),
                    mcp: None,
                    acp: None,
                    cua: None,
                    fs: None,
                    proxy: None,
                },
            )]
            .into_iter()
            .collect(),
            connection,
            ..ConnectConfig::default()
        };
        config.validate().expect("valid client profile");
        config
    }

    /// One consumer echo through the relay's router, as the host forwards a
    /// plain request.  Returns the status and body.
    async fn echo(&self, body: &'static [u8]) -> (StatusCode, Vec<u8>) {
        let token = self
            .oidc
            .issue(&self.topology.consumers_a[0].name)
            .expect("consumer token");
        let request = Request::builder()
            .method("POST")
            .uri(format!(
                "{PREFIX}/v1/devices/{}/services/{}/echo",
                self.device().id,
                self.service()
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body))
            .expect("request");
        let response = timeout(BUDGET, self.ingress.router().oneshot(request))
            .await
            .expect("echo answered in time")
            .expect("the router is infallible");
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        (status, body)
    }
}

/// The public echo stream subprotocol.
const ECHO_STREAM_SUBPROTOCOL: &str = "agent-tunnel.echo.v1";

impl Deployment {
    /// Open one consumer echo stream on a connection handed to the relay, as
    /// the host hands in an upgrade.
    async fn echo_stream(&self) -> WebSocketStream<DuplexStream> {
        let token = self
            .oidc
            .issue(&self.topology.consumers_a[0].name)
            .expect("consumer token");
        let (host_side, relay_side) = tokio::io::duplex(64 * 1024);
        let ingress = self.ingress.clone();
        tokio::spawn(async move { ingress.serve_io(relay_side).await });
        let mut request = format!(
            "ws://localhost{PREFIX}/v1/devices/{}/services/{}/stream",
            self.device().id,
            self.service()
        )
        .into_client_request()
        .expect("request");
        request.headers_mut().insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {token}")).expect("bearer"),
        );
        request.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_static(ECHO_STREAM_SUBPROTOCOL),
        );
        let (stream, response) = timeout(BUDGET, client_async(request, host_side))
            .await
            .expect("stream upgrade answered in time")
            .expect("stream upgrade accepted");
        assert_eq!(response.status().as_u16(), 101);
        stream
    }
}

/// Send one length-prefixed echo record on a consumer stream and return the
/// body of the record that comes back.
async fn stream_round_trip(stream: &mut WebSocketStream<DuplexStream>, body: &[u8]) -> Vec<u8> {
    let mut record = u32::try_from(body.len())
        .expect("record length")
        .to_be_bytes()
        .to_vec();
    record.extend_from_slice(body);
    stream
        .send(Message::Binary(record.into()))
        .await
        .expect("send the record");
    let mut answer = Vec::new();
    timeout(BUDGET, async {
        loop {
            match stream.next().await.expect("stream open").expect("frame") {
                Message::Binary(bytes) => {
                    answer.extend_from_slice(&bytes);
                    if answer.len() >= 4 {
                        let declared =
                            u32::from_be_bytes([answer[0], answer[1], answer[2], answer[3]]);
                        if answer.len() - 4 >= declared as usize {
                            assert_eq!(answer.len() - 4, declared as usize, "one whole record");
                            return;
                        }
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("expected the echoed record, got {other:?}"),
            }
        }
    })
    .await
    .expect("the record is echoed in time");
    answer.split_off(4)
}

/// What the terminator saw cross one device connection, in the order the
/// relay read or wrote it.
#[derive(Debug)]
struct Seen {
    connection: usize,
    from_device: bool,
    wire: Wire,
}

#[derive(Debug)]
enum Wire {
    /// Redacted facts about the upgrade request or response head.
    Head {
        request_line: String,
        gateway_header_count: usize,
        authorization_header_count: usize,
    },
    Ping,
    Pong,
    Binary(Vec<u8>),
    /// A text frame: a control message, or part of the key proof.
    Text(String),
    /// Any other WebSocket frame: the closing handshake.
    Other,
}

/// One direction of a WebSocket connection, parsed just far enough to name
/// each frame: the HTTP head, then unfragmented frames, unmasked.
#[derive(Default)]
struct WireParser {
    head_done: bool,
    buffer: Vec<u8>,
}

impl WireParser {
    fn push(&mut self, bytes: &[u8]) -> Vec<Wire> {
        self.buffer.extend_from_slice(bytes);
        let mut seen = Vec::new();
        if !self.head_done {
            let Some(end) = self.buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
                return seen;
            };
            let head: Vec<u8> = self.buffer.drain(..end + 4).collect();
            let head_text = String::from_utf8_lossy(&head);
            let mut lines = head_text.split("\r\n");
            let request_line = lines.next().unwrap_or_default().to_owned();
            let mut gateway_header_count = 0;
            let mut authorization_header_count = 0;
            for name in lines.filter_map(|line| line.split_once(':').map(|(name, _)| name)) {
                if name.eq_ignore_ascii_case("x-agent-uplink-gateway-credential") {
                    gateway_header_count += 1;
                }
                if name.eq_ignore_ascii_case("authorization") {
                    authorization_header_count += 1;
                }
            }
            seen.push(Wire::Head {
                request_line,
                gateway_header_count,
                authorization_header_count,
            });
            self.head_done = true;
        }
        loop {
            let available = self.buffer.len();
            if available < 2 {
                return seen;
            }
            let (first, second) = (self.buffer[0], self.buffer[1]);
            assert_eq!(first & 0x80, 0x80, "the tap expects unfragmented frames");
            let masked = second & 0x80 != 0;
            let (length, mut offset) = match second & 0x7f {
                126 if available >= 4 => (
                    u16::from_be_bytes([self.buffer[2], self.buffer[3]]) as usize,
                    4,
                ),
                127 if available >= 10 => {
                    let mut wide = [0_u8; 8];
                    wide.copy_from_slice(&self.buffer[2..10]);
                    (
                        usize::try_from(u64::from_be_bytes(wide)).expect("length"),
                        10,
                    )
                }
                126 | 127 => return seen,
                short => (short as usize, 2),
            };
            let mask = if masked {
                if available < offset + 4 {
                    return seen;
                }
                let mut mask = [0_u8; 4];
                mask.copy_from_slice(&self.buffer[offset..offset + 4]);
                offset += 4;
                Some(mask)
            } else {
                None
            };
            if available < offset + length {
                return seen;
            }
            let mut payload: Vec<u8> = self.buffer.drain(..offset + length).skip(offset).collect();
            if let Some(mask) = mask {
                for (index, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[index % 4];
                }
            }
            seen.push(match first & 0x0f {
                0x1 => Wire::Text(String::from_utf8_lossy(&payload).into_owned()),
                0x2 => Wire::Binary(payload),
                0x9 => Wire::Ping,
                0xA => Wire::Pong,
                _ => Wire::Other,
            });
        }
    }
}

/// A device connection as the terminator hands it to the relay, reporting
/// every frame the relay reads from it or writes to it.
struct Tapped<S> {
    inner: S,
    connection: usize,
    from_device: WireParser,
    from_relay: WireParser,
    seen: mpsc::UnboundedSender<Seen>,
}

impl<S> Tapped<S> {
    fn new(inner: S, connection: usize, seen: mpsc::UnboundedSender<Seen>) -> Self {
        Self {
            inner,
            connection,
            from_device: WireParser::default(),
            from_relay: WireParser::default(),
            seen,
        }
    }

    fn observe(&mut self, from_device: bool, bytes: &[u8]) {
        let parser = if from_device {
            &mut self.from_device
        } else {
            &mut self.from_relay
        };
        for wire in parser.push(bytes) {
            // The test may have finished; a closed tap is not an error.
            let _ = self.seen.send(Seen {
                connection: self.connection,
                from_device,
                wire,
            });
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tapped<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) {
            let read = buf.filled()[before..].to_vec();
            this.observe(true, &read);
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tapped<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = poll {
            this.observe(false, &buf[..written]);
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// A switch on the device's control socket, device to relay only: while
/// `held` is true nothing the device sends on that socket reaches the relay,
/// and everything it sent is delivered in order when `held` clears.  The
/// data socket and the relay's own control messages are not delayed.  This
/// is two sockets with different latency, which is all the E1-27 race needs.
#[derive(Clone)]
struct ControlHold {
    held: tokio::sync::watch::Receiver<bool>,
    /// One entry for each `AUTHORIZATION_CHALLENGE` the device sent: whether
    /// it is being held (true) or went straight through, and its challenge
    /// id.
    challenges: mpsc::UnboundedSender<(bool, String)>,
    /// The relay's answer to each challenge, by challenge id.
    answers: mpsc::UnboundedSender<(String, ChallengeAnswer)>,
}

/// How the relay answered one authorization challenge.
#[derive(Debug, Eq, PartialEq)]
enum ChallengeAnswer {
    Confirmed,
    /// `AUTHORIZATION_INVALIDATED`, with its reason.
    Refused(String),
}

/// The `type` and `challenge_id` of a control message, and its `reason`.
fn control_fields(text: &str) -> Option<(String, String, String)> {
    let message: serde_json::Value = serde_json::from_str(text).ok()?;
    let field = |name: &str| message.get(name)?.as_str().map(str::to_owned);
    Some((
        field("type")?,
        field("challenge_id")?,
        field("reason").unwrap_or_default(),
    ))
}

/// The relay's end of a path from `device` that applies `hold`.
fn held_path<S>(device: S, mut hold: ControlHold) -> DuplexStream
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (relay_side, path_side) = tokio::io::duplex(64 * 1024);
    let (mut from_device, mut to_device) = tokio::io::split(device);
    let (mut from_relay, mut to_relay) = tokio::io::split(path_side);
    let answers = hold.answers.clone();
    tokio::spawn(async move {
        // Relay to device: never delayed, only read for the relay's answers.
        let mut parser = WireParser::default();
        let mut buffer = vec![0_u8; 16 * 1024];
        while let Ok(read) = from_relay.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            for wire in parser.push(&buffer[..read]) {
                let Wire::Text(text) = wire else { continue };
                let Some((kind, challenge_id, reason)) = control_fields(&text) else {
                    continue;
                };
                let answer = match kind.as_str() {
                    "AUTHORIZATION_CONFIRMED" => ChallengeAnswer::Confirmed,
                    "AUTHORIZATION_INVALIDATED" => ChallengeAnswer::Refused(reason),
                    _ => continue,
                };
                let _ = answers.send((challenge_id, answer));
            }
            if to_device.write_all(&buffer[..read]).await.is_err() {
                break;
            }
        }
        let _ = to_device.shutdown().await;
    });
    tokio::spawn(async move {
        let mut parser = WireParser::default();
        let mut control = false;
        // Set when the switch is gone: nothing is held any more.
        let mut released = false;
        let mut waiting: std::collections::VecDeque<Vec<u8>> = Default::default();
        let mut buffer = vec![0_u8; 16 * 1024];
        loop {
            tokio::select! {
                read = from_device.read(&mut buffer) => {
                    let Ok(read) = read else { return };
                    if read == 0 {
                        for chunk in waiting.drain(..) {
                            let _ = to_relay.write_all(&chunk).await;
                        }
                        let _ = to_relay.shutdown().await;
                        return;
                    }
                    let chunk = buffer[..read].to_vec();
                    // Decided once for the chunk, so what is reported is
                    // what happens to it.
                    let frames = parser.push(&chunk);
                    for wire in &frames {
                        if let Wire::Head { request_line, .. } = wire {
                            control = request_line.contains("/v1/tunnel/control");
                        }
                    }
                    let holding = control && !released && *hold.held.borrow();
                    for wire in &frames {
                        if let Wire::Text(text) = wire
                            && control
                            && let Some((kind, challenge_id, _)) = control_fields(text)
                            && kind == "AUTHORIZATION_CHALLENGE"
                        {
                            let _ = hold.challenges.send((holding, challenge_id));
                        }
                    }
                    waiting.push_back(chunk);
                    if holding {
                        continue;
                    }
                }
                changed = hold.held.changed(), if !released => {
                    if changed.is_err() {
                        released = true;
                    } else if *hold.held.borrow() {
                        continue;
                    }
                }
            }
            for chunk in waiting.drain(..) {
                if to_relay.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        }
    });
    relay_side
}

/// One frame on the device's data socket.
#[derive(Debug)]
enum DataWire {
    Ping,
    Pong,
    Frame(Frame),
}

/// The data socket's frames in order, read from the terminator's tap.
struct DataSocketLog {
    seen: mpsc::UnboundedReceiver<Seen>,
    connection: Option<usize>,
    /// How many data-socket upgrades the terminator saw.
    attachments: usize,
    /// `(from_device, frame)`.
    log: Vec<(bool, DataWire)>,
    cursor: usize,
}

impl DataSocketLog {
    fn new(seen: mpsc::UnboundedReceiver<Seen>) -> Self {
        Self {
            seen,
            connection: None,
            attachments: 0,
            log: Vec::new(),
            cursor: 0,
        }
    }

    fn record(&mut self, seen: Seen) {
        if let Wire::Head { request_line, .. } = &seen.wire {
            if seen.from_device && request_line.contains("/v1/tunnel/data") {
                self.connection = Some(seen.connection);
                self.attachments += 1;
            }
            return;
        }
        if self.connection != Some(seen.connection) {
            return;
        }
        let wire = match seen.wire {
            Wire::Ping => DataWire::Ping,
            Wire::Pong => DataWire::Pong,
            Wire::Binary(bytes) => DataWire::Frame(Frame::decode(&bytes).expect("a tunnel frame")),
            // The key proof's text messages and the closing handshake.
            Wire::Head { .. } | Wire::Text(_) | Wire::Other => return,
        };
        self.log.push((seen.from_device, wire));
    }

    /// The next frame at or after the cursor that `wanted` accepts, waiting
    /// up to `budget` for it; the cursor moves past it.  Panics with `what`
    /// when none arrives.
    async fn next(
        &mut self,
        what: &str,
        budget: Duration,
        wanted: impl Fn(bool, &DataWire) -> bool,
    ) -> usize {
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            while self.cursor < self.log.len() {
                let index = self.cursor;
                self.cursor += 1;
                let (from_device, wire) = &self.log[index];
                if wanted(*from_device, wire) {
                    return index;
                }
            }
            match tokio::time::timeout_at(deadline, self.seen.recv()).await {
                Ok(Some(seen)) => self.record(seen),
                Ok(None) => panic!("{what}: the tap closed\n{}", self.dump()),
                Err(_) => panic!("{what}: not seen within {budget:?}\n{}", self.dump()),
            }
        }
    }

    /// The whole log in order, one frame a line, with the cursor marked:
    /// direction, kind, stream, sequence and acknowledgement.  No payload.
    fn dump(&self) -> String {
        use std::fmt::Write as _;
        let mut out = format!(
            "data socket log: {} frames, cursor {}, attachments {}, connection {:?}\n",
            self.log.len(),
            self.cursor,
            self.attachments,
            self.connection
        );
        for (index, (from_device, wire)) in self.log.iter().enumerate() {
            let direction = if *from_device {
                "device->relay"
            } else {
                "relay->device"
            };
            let _ = match wire {
                DataWire::Ping => writeln!(out, "  [{index}] {direction} Ping"),
                DataWire::Pong => writeln!(out, "  [{index}] {direction} Pong"),
                DataWire::Frame(frame) => writeln!(
                    out,
                    "  [{index}] {direction} {:?} stream={:?} sequence={} ack={} payload_len={}",
                    frame.kind,
                    frame.stream_id,
                    frame.sequence,
                    frame.ack,
                    frame.payload.len()
                ),
            };
            if index + 1 == self.cursor {
                let _ = writeln!(out, "  ---- cursor ----");
            }
        }
        out
    }

    fn frame(&self, index: usize) -> &Frame {
        match &self.log[index].1 {
            DataWire::Frame(frame) => frame,
            other => panic!("expected a tunnel frame, got {other:?}"),
        }
    }
}

fn key_proof() -> ConnectionConfig {
    ConnectionConfig {
        masque_congestion: Default::default(),
        tcp_congestion: Default::default(),
        follow_network: false,
        tcp_slow_start: Default::default(),
        tcp_start_state: Default::default(),
        transport: Default::default(),
        device_auth: DeviceAuth::KeyProof,
        proxy: None,
        tls_client_certificate: None,
        tls_client_key: None,
        attachment_ticket_header: None,
    }
}

fn expected_echo(body: &[u8]) -> Vec<u8> {
    let mut expected = CANARY.as_bytes().to_vec();
    expected.extend_from_slice(body);
    expected
}

#[tokio::test]
async fn the_client_reaches_ready_by_key_proof_and_serves_an_echo() {
    let deployment = deploy(&["localhost"]).await;
    let mut handle = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("connect in time")
    .expect("the key-proof profile connects through a TLS terminator");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");

    // Ready means both sockets attached: the echo crosses the data socket,
    // which was admitted by a second proof bound to its attachment ticket.
    let (status, body) = deployment.echo(b"through the terminator").await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body, expected_echo(b"through the terminator"));

    handle.shutdown().await.expect("client shutdown");
    deployment.running.shutdown().await.expect("relay shutdown");
}

/// Task row E1-13: a keepalive Ping and its Pong on the data socket, between
/// two records of one open stream, do not disturb that stream's sequencing.
///
/// The real client holds the data socket; the terminator's tap names every
/// frame the relay reads from it and writes to it, in order.  One consumer
/// echo stream carries a record before the relay's keepalive Ping and one
/// after the device's Pong, then ends.
#[tokio::test]
async fn a_keepalive_pong_between_stream_records_does_not_disturb_sequencing() {
    const INTERVAL: Duration = tunnel_protocol::DEVICE_CONTROL_PING_INTERVAL;
    let (tap, seen) = mpsc::unbounded_channel();
    let mut log = DataSocketLog::new(seen);
    let deployment = deploy_tapped(&["localhost"], Some(tap)).await;
    let mut handle = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("connect in time")
    .expect("the key-proof profile connects through a TLS terminator");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");

    let relay_data = |from_device: bool, wire: &DataWire| {
        !from_device && matches!(wire, DataWire::Frame(frame) if frame.kind == FrameKind::Data)
    };
    let device_data = |from_device: bool, wire: &DataWire| {
        from_device && matches!(wire, DataWire::Frame(frame) if frame.kind == FrameKind::Data)
    };

    let mut stream = deployment.echo_stream().await;
    let before = stream_round_trip(&mut stream, b"before the keepalive").await;
    assert_eq!(before, expected_echo(b"before the keepalive"));
    let relay_first = log
        .next("the first record to the device", BUDGET, relay_data)
        .await;
    let device_first = log
        .next("the first record from the device", BUDGET, device_data)
        .await;

    // The stream stays open and idle until the relay's next keepalive.
    let keepalive = log
        .next(
            "a keepalive Ping on the data socket after the first record",
            INTERVAL + Duration::from_secs(5),
            |from_device, wire| !from_device && matches!(wire, DataWire::Ping),
        )
        .await;
    log.next(
        "the device's Pong to the keepalive",
        BUDGET,
        |from_device, wire| from_device && matches!(wire, DataWire::Pong),
    )
    .await;

    let after = stream_round_trip(&mut stream, b"after the keepalive").await;
    assert_eq!(after, expected_echo(b"after the keepalive"));
    let relay_second = log
        .next("the second record to the device", BUDGET, relay_data)
        .await;
    let device_second = log
        .next("the second record from the device", BUDGET, device_data)
        .await;

    // Task row E1-28: the device answers a keepalive Ping with exactly one
    // Pong.  The WebSocket layer answers a Ping by itself, before it reads
    // the next frame; a second Pong sent by the client on top of that one
    // reached the relay too.  The device reads a Ping that precedes the
    // relay's second record before it reads that record, so every Pong owed
    // by then is on the wire before the device's own second record.  A Ping
    // that lands between those two records may or may not be answered yet,
    // so the count is held between the two.
    let count = |from: usize, to: usize, device: bool, pong: bool| {
        log.log[from..to]
            .iter()
            .filter(|(from_device, wire)| {
                *from_device == device
                    && match wire {
                        DataWire::Ping => !pong,
                        DataWire::Pong => pong,
                        DataWire::Frame(_) => false,
                    }
            })
            .count()
    };
    let pongs = count(keepalive, device_second, true, true);
    let pings_owed = count(keepalive, relay_second, false, false);
    let pings_seen = count(keepalive, device_second, false, false);
    assert!(pings_owed >= 1, "the keepalive is in the window");
    assert!(
        (pings_owed..=pings_seen).contains(&pongs),
        "one Pong for each keepalive Ping: {pongs} Pong(s) for {pings_owed} Ping(s) \
         ({pings_seen} by the device's second record)\n{}",
        log.dump()
    );

    // The consumer ends the stream; it completes with a FIN each way and the
    // relay's closing handshake.
    stream.close(None).await.expect("close the stream");
    let closed = timeout(BUDGET, async {
        loop {
            match stream.next().await {
                Some(Ok(Message::Close(_))) | None => return true,
                Some(Ok(_)) => {}
                Some(Err(_)) => return false,
            }
        }
    })
    .await
    .expect("the stream closes in time");
    assert!(closed, "the consumer stream must end with a clean close");
    let relay_fin = log
        .next("the relay's FIN", BUDGET, |from_device, wire| {
            !from_device && matches!(wire, DataWire::Frame(frame) if frame.kind == FrameKind::Fin)
        })
        .await;
    // The device's FIN can precede the relay's on the wire only if it
    // answered before being asked; search from the relay's FIN.
    let device_fin = log
        .next("the device's FIN", BUDGET, |from_device, wire| {
            from_device && matches!(wire, DataWire::Frame(frame) if frame.kind == FrameKind::Fin)
        })
        .await;

    // Each direction numbers its records without a gap or a repeat across
    // the keepalive, and each acknowledges exactly what it had received.
    let (relay_first, device_first) = (log.frame(relay_first), log.frame(device_first));
    let (relay_second, device_second) = (log.frame(relay_second), log.frame(device_second));
    let (relay_fin, device_fin) = (log.frame(relay_fin), log.frame(device_fin));
    let stream_id = relay_first.stream_id;
    for frame in [
        device_first,
        relay_second,
        device_second,
        relay_fin,
        device_fin,
    ] {
        assert_eq!(frame.stream_id, stream_id, "one stream throughout");
    }
    assert_eq!(
        (relay_first.sequence, device_first.sequence),
        (1, 1),
        "the first record each way"
    );
    assert_eq!(device_first.ack, 1, "the device had the first record");
    assert_eq!(
        (relay_second.sequence, relay_second.ack),
        (2, 1),
        "the relay's record after the Pong"
    );
    assert_eq!(
        (device_second.sequence, device_second.ack),
        (2, 2),
        "the device's record after the Pong"
    );
    assert_eq!(
        (relay_fin.sequence, relay_fin.ack),
        (3, 2),
        "the relay's FIN"
    );
    assert_eq!(
        (device_fin.sequence, device_fin.ack),
        (3, 3),
        "the device's FIN"
    );
    // Nothing sequenced was sent twice or out of order anywhere on the
    // socket, and the session never re-attached its data socket.
    for from_device in [false, true] {
        let sequenced: Vec<u64> = log
            .log
            .iter()
            .filter_map(|(direction, wire)| match wire {
                DataWire::Frame(frame)
                    if *direction == from_device
                        && matches!(frame.kind, FrameKind::Data | FrameKind::Fin) =>
                {
                    Some(frame.sequence)
                }
                _ => None,
            })
            .collect();
        assert_eq!(sequenced, [1, 2, 3], "from_device={from_device}");
    }
    assert_eq!(log.attachments, 1, "one data socket for the whole stream");

    handle.shutdown().await.expect("client shutdown");
    deployment.running.shutdown().await.expect("relay shutdown");
}

/// Task row E1-27, over real sockets with a real client and a real relay: a
/// refresh for a stream the relay has already ended cleanly is answered on
/// its merits.
///
/// The device re-challenges a long-lived stream's authorization and holds
/// every frame that arrives meanwhile behind the outstanding challenge.  Here
/// the challenge is in flight on the control socket (held by
/// [`ControlHold`]) when the consumer closes, so the relay ends its stream
/// and puts its FIN on the data socket before the challenge reaches it, and
/// the device holds that FIN behind a refresh the relay has not seen.
///
/// Before the fix the relay refused such a challenge as `stream closed` only
/// because its stream was terminal.  Now it reads the catalog as for an open
/// stream and confirms it, and the device ends the stream with its FIN under
/// a real confirmation.
///
/// What this cannot drive is the record half of the row.  The public echo
/// stream handler takes no further consumer message, and so no close, while
/// a record's answer is outstanding, so on a single relay a consumer cannot
/// leave a record and the FIN behind one refresh; that needs a forwarded
/// ingress, whose owner side ends the stream while a write is outstanding.
/// The record half is proven end to end across three relays in
/// `production_cluster::e1_27_forwarded_clean_close`, and at the two ends of
/// the same wire message: the relay confirms with a record dispatched and
/// unanswered (`actor_clean_close_refresh_tests.rs`), and the connector
/// dispatches held records in order on that confirmation (`m2_runtime.rs`,
/// `e1_27_`).
#[tokio::test]
async fn a_refresh_that_reaches_the_relay_after_a_clean_close_is_confirmed() {
    let (tap, seen) = mpsc::unbounded_channel();
    let mut log = DataSocketLog::new(seen);
    let (hold, held) = tokio::sync::watch::channel(false);
    let (challenges, mut challenged) = mpsc::unbounded_channel();
    let (answers, mut answered) = mpsc::unbounded_channel();
    let deployment = deploy_with(
        &["localhost"],
        Some(tap),
        Some(ControlHold {
            held,
            challenges,
            answers,
        }),
    )
    .await;
    let mut handle = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("connect in time")
    .expect("the key-proof profile connects");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");

    // A confirmed stream that has already carried a record each way.
    let mut stream = deployment.echo_stream().await;
    let first = stream_round_trip(&mut stream, b"E1-27 first record").await;
    assert_eq!(first, expected_echo(b"E1-27 first record"));
    let relay_first = log
        .next(
            "the first record to the device",
            BUDGET,
            |from_device, wire| {
                !from_device
                    && matches!(wire, DataWire::Frame(frame) if frame.kind == FrameKind::Data)
            },
        )
        .await;
    let stream_id = log.frame(relay_first).stream_id;
    let on_stream = move |wire: &DataWire, kinds: &[FrameKind]| {
        matches!(wire, DataWire::Frame(frame)
            if frame.stream_id == stream_id && kinds.contains(&frame.kind))
    };
    let device_first = log
        .next(
            "the first record from the device",
            BUDGET,
            |from_device, wire| from_device && on_stream(wire, &[FrameKind::Data]),
        )
        .await;

    // From here the device's next refresh challenge stays on the wire.
    hold.send_replace(true);
    let challenge_id = timeout(BUDGET, async {
        loop {
            let (held, challenge_id) = challenged.recv().await.expect("the path is up");
            if held {
                return challenge_id;
            }
        }
    })
    .await
    .expect("the device refreshes a long-lived stream's authorization");

    // The consumer closes cleanly; the relay ends its stream with a FIN.
    stream.close(None).await.expect("close the stream");
    let relay_fin = log
        .next("the relay's FIN", BUDGET, |from_device, wire| {
            !from_device && on_stream(wire, &[FrameKind::Fin, FrameKind::Reset])
        })
        .await;
    assert_eq!(
        log.frame(relay_fin).kind,
        FrameKind::Fin,
        "the consumer closed cleanly\n{}",
        log.dump()
    );
    // The race is set: the FIN is on the data socket and the relay has not
    // seen the challenge.  A device that was not holding the FIN behind its
    // refresh would have answered it by now.
    tokio::time::sleep(Duration::from_millis(300)).await;
    while let Ok(seen) = log.seen.try_recv() {
        log.record(seen);
    }
    assert!(
        !log.log[device_first + 1..]
            .iter()
            .any(|(from_device, wire)| {
                *from_device && on_stream(wire, &[FrameKind::Fin, FrameKind::Reset])
            }),
        "the device must be holding the FIN behind its refresh\n{}",
        log.dump()
    );

    // The challenge reaches the relay, whose stream is already terminal.
    hold.send_replace(false);
    let answer = timeout(BUDGET, async {
        loop {
            let (answered_id, answer) = answered.recv().await.expect("the path is up");
            if answered_id == challenge_id {
                return answer;
            }
        }
    })
    .await
    .expect("the relay answers the held challenge");
    assert_eq!(
        answer,
        ChallengeAnswer::Confirmed,
        "a still-valid authorization is confirmed for a cleanly closed stream, not refused \
         because the stream is closed"
    );
    let device_end = log
        .next(
            "the device's terminal frame",
            BUDGET,
            |from_device, wire| from_device && on_stream(wire, &[FrameKind::Fin, FrameKind::Reset]),
        )
        .await;
    assert_eq!(
        log.frame(device_end).kind,
        FrameKind::Fin,
        "the device answers the clean close with FIN\n{}",
        log.dump()
    );
    // Each direction numbered its frames without a gap or a repeat.
    for device in [false, true] {
        let sequenced: Vec<u64> = log
            .log
            .iter()
            .filter_map(|(from_device, wire)| match wire {
                DataWire::Frame(frame)
                    if *from_device == device
                        && frame.stream_id == stream_id
                        && matches!(frame.kind, FrameKind::Data | FrameKind::Fin) =>
                {
                    Some(frame.sequence)
                }
                _ => None,
            })
            .collect();
        assert_eq!(sequenced, [1, 2], "from_device={device}\n{}", log.dump());
    }

    // The session is intact: nothing was fenced, and the device still serves.
    assert_eq!(log.attachments, 1, "one data socket throughout");
    let (status, body) = deployment.echo(b"after the close").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, expected_echo(b"after the close"));
    handle.shutdown().await.expect("client shutdown");
    deployment.running.shutdown().await.expect("relay shutdown");
}

#[tokio::test]
async fn the_mtls_profile_cannot_attach_through_a_tls_terminator() {
    let deployment = deploy(&["localhost"]).await;
    // The same credentials, offered as a client certificate the terminator
    // does not ask for and cannot forward.
    let error = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(
            deployment.client(ConnectionConfig::default()),
        )),
    )
    .await
    .expect("refused in time")
    .expect_err("no TLS identity reaches the relay, so the mTLS profile is refused");
    assert!(
        !matches!(error, ClientError::Cancelled),
        "unexpected {error:?}"
    );
    let (status, _) = deployment.echo(b"nobody home").await;
    assert_ne!(status, StatusCode::OK, "no device may have attached");
}

#[tokio::test]
async fn a_proof_for_a_host_the_relay_is_not_configured_for_is_terminal() {
    // The relay answers to another name; the device dials `localhost` and
    // binds its proof to that.
    let deployment = deploy(&["relay.example.test"]).await;
    let error = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("refused in time")
    .expect_err("a wrong-host proof is refused");
    assert!(
        matches!(
            error,
            ClientError::Credential(CredentialError::RelayRefusedKeyProof)
        ),
        "unexpected {error:?}"
    );
    assert!(!error.retryable(), "a refused proof must not be retried");
    assert_eq!(error.code(), "CREDENTIAL_ERROR");
}

#[tokio::test]
async fn a_revoked_device_is_refused_on_its_next_proof() {
    let deployment = deploy(&["localhost"]).await;
    let device = deployment.device();
    deployment
        .catalog
        .revoke_device(device.tenant_id, device.id, chrono::Utc::now())
        .await
        .expect("revoke device");
    let error = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("refused in time")
    .expect_err("a revoked device does not attach");
    // The key still signs and the certificate still chains, so the proof is
    // accepted; the catalog then refuses the device, typed and terminal.
    assert!(
        matches!(
            error,
            ClientError::Credential(CredentialError::RelayRefusedIdentity)
        ),
        "unexpected {error:?}"
    );
    assert!(!error.retryable());
}

/// A minimal HTTP proxy: answers one `CONNECT` per connection with `status`
/// and, for a 200, pipes bytes both ways.  Reports each `CONNECT` target.
async fn proxy(status: u16) -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let address = listener.local_addr().expect("proxy address");
    let (targets, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let targets = targets.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    match client.read_u8().await {
                        Ok(byte) => head.push(byte),
                        Err(_) => return,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let mut request_line = head.lines().next().unwrap_or_default().split(' ');
                let (Some("CONNECT"), Some(target)) = (request_line.next(), request_line.next())
                else {
                    return;
                };
                let _ = targets.send(target.to_owned());
                if status != 200 {
                    let _ = client
                        .write_all(format!("HTTP/1.1 {status} Refused\r\n\r\n").as_bytes())
                        .await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (address, seen)
}

#[tokio::test]
async fn the_client_dials_through_a_connect_proxy_when_one_is_configured() {
    let deployment = deploy(&["localhost"]).await;
    let (proxy_address, mut seen) = proxy(200).await;
    let mut handle = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(deployment.client(ConnectionConfig {
            masque_congestion: Default::default(),
            tcp_congestion: Default::default(),
            follow_network: false,
            tcp_slow_start: Default::default(),
            tcp_start_state: Default::default(),
            transport: Default::default(),
            device_auth: DeviceAuth::KeyProof,
            proxy: Some(format!("http://{proxy_address}")),
            tls_client_certificate: None,
            tls_client_key: None,
            attachment_ticket_header: None,
        }))),
    )
    .await
    .expect("connect in time")
    .expect("connect through the proxy");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");

    // Both device sockets went through the proxy, each as a CONNECT naming
    // the relay's host and port and nothing else.
    let relay_authority = format!("localhost:{}", deployment.terminator.port());
    for socket in ["control", "data"] {
        let target = timeout(BUDGET, seen.recv())
            .await
            .expect("the proxy saw a CONNECT")
            .expect("proxy alive");
        assert_eq!(target, relay_authority, "{socket} socket");
    }
    let (status, body) = deployment.echo(b"through the proxy").await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body, expected_echo(b"through the proxy"));
    handle.shutdown().await.expect("client shutdown");
}

#[tokio::test]
async fn a_proxy_that_refuses_connect_is_a_retryable_transport_error() {
    let deployment = deploy(&["localhost"]).await;
    let (proxy_address, mut seen) = proxy(403).await;
    let error = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(deployment.client(ConnectionConfig {
            masque_congestion: Default::default(),
            tcp_congestion: Default::default(),
            follow_network: false,
            tcp_slow_start: Default::default(),
            tcp_start_state: Default::default(),
            transport: Default::default(),
            device_auth: DeviceAuth::KeyProof,
            proxy: Some(format!("http://{proxy_address}")),
            tls_client_certificate: None,
            tls_client_key: None,
            attachment_ticket_header: None,
        }))),
    )
    .await
    .expect("refused in time")
    .expect_err("the proxy refused");
    assert!(
        matches!(
            error,
            ClientError::Transport {
                scope: "proxy connect",
                ..
            }
        ),
        "unexpected {error:?}"
    );
    assert!(error.retryable());
    assert!(seen.recv().await.is_some(), "the proxy was asked");
    // Nothing was dialled directly behind the proxy's back.
    let (status, _) = deployment.echo(b"nobody home").await;
    assert_ne!(status, StatusCode::OK);
}

/// A proxy that demands authentication can never be satisfied: this client
/// sends no proxy credentials.  Retrying would only hammer the proxy, so the
/// answer is a terminal configuration error with a fixed message.
#[tokio::test]
async fn a_proxy_that_requires_authentication_is_a_terminal_configuration_error() {
    let deployment = deploy(&["localhost"]).await;
    let (proxy_address, mut seen) = proxy(407).await;
    let error = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(deployment.client(ConnectionConfig {
            masque_congestion: Default::default(),
            tcp_congestion: Default::default(),
            follow_network: false,
            tcp_slow_start: Default::default(),
            tcp_start_state: Default::default(),
            transport: Default::default(),
            device_auth: DeviceAuth::KeyProof,
            proxy: Some(format!("http://{proxy_address}")),
            tls_client_certificate: None,
            tls_client_key: None,
            attachment_ticket_header: None,
        }))),
    )
    .await
    .expect("refused in time")
    .expect_err("the proxy demanded authentication");
    assert!(
        matches!(error, ClientError::Config(_)),
        "unexpected {error:?}"
    );
    assert!(!error.retryable(), "a 407 must not be retried");
    assert_eq!(error.code(), "INVALID_CONFIG");
    assert_eq!(
        error.to_string(),
        "connection.proxy requires proxy authentication (HTTP 407), which this client does not support"
    );
    assert!(seen.recv().await.is_some(), "the proxy was asked");
}

/// A TLS endpoint that answers every ClientHello with a fatal
/// `protocol_version` alert: what a load balancer limited to TLS 1.2 sends
/// a client that offers only TLS 1.3.
async fn tls_1_2_only_terminator() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hello = [0u8; 4096];
                if client.read(&mut hello).await.is_err() {
                    return;
                }
                // Alert record, TLS 1.2 record version, fatal(2),
                // protocol_version(70).
                let _ = client
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                    .await;
                let _ = client.shutdown().await;
            });
        }
    });
    address
}

/// The key-proof profile is TLS 1.3 only.  A terminator without TLS 1.3 is
/// reported with a fixed reason under its own code, and is **retryable**
/// (second E1 review): what answered may be a proxy or a portal in the path
/// rather than the relay's terminator, and a terminator's TLS policy is
/// changed without touching the device, so it must not end an unattended
/// client.  It was a terminal `PROTOCOL_ERROR` before that review; a
/// supervisor now retries it at its maximum delay (`e1_client_addon`), and
/// `tunnel-exit-node connect` keeps the terminal classification it published.
/// The mTLS profile's classification of the same alert is unchanged.
#[tokio::test]
async fn a_terminator_without_tls_1_3_is_named_and_retryable_under_key_proof_only() {
    let deployment = deploy(&["localhost"]).await;
    let terminator = tls_1_2_only_terminator().await;
    let attempt = |device_auth| {
        let mut config = deployment.client(ConnectionConfig {
            masque_congestion: Default::default(),
            tcp_congestion: Default::default(),
            follow_network: false,
            tcp_slow_start: Default::default(),
            tcp_start_state: Default::default(),
            transport: Default::default(),
            device_auth,
            proxy: None,
            tls_client_certificate: None,
            tls_client_key: None,
            attachment_ticket_header: None,
        });
        config.relay_url = format!(
            "wss://localhost:{}{PREFIX}/v1/tunnel/control",
            terminator.port()
        );
        async move {
            timeout(
                BUDGET,
                tunnel_exit_node::connect(ConnectOptions::new(config)),
            )
            .await
            .expect("refused in time")
            .expect_err("no TLS version in common")
        }
    };

    let error = attempt(DeviceAuth::KeyProof).await;
    assert!(
        matches!(error, ClientError::TlsVersionUnsupported),
        "unexpected {error:?}"
    );
    assert!(
        error.retryable(),
        "a TLS version mismatch must not end an unattended device"
    );
    assert_eq!(error.code(), "TLS_VERSION_UNSUPPORTED");
    assert_eq!(
        error.to_string(),
        "the relay's TLS endpoint does not support TLS 1.3, which the key-proof profile requires"
    );
    // The CLI's published classification of it is unchanged; an unattended
    // host retries it under its own code.
    let cause = tunnel_exit_node::supervisor::Cause::from_client(&error);
    assert_eq!(cause.code(), "TLS_VERSION_UNSUPPORTED");

    let error = attempt(DeviceAuth::Mtls).await;
    assert!(
        matches!(
            error,
            ClientError::Transport {
                scope: "websocket handshake",
                ..
            }
        ),
        "the mTLS profile's classification changed: {error:?}"
    );
    assert!(error.retryable());
}

/// A TCP path to `upstream` that can be frozen: from then on nothing is
/// forwarded in either direction and no connection is closed -- what a
/// laptop that slept, a NAT that forgot the flow or a changed network
/// leaves behind.  New connections are accepted and held, answering nothing.
async fn freezable_path(upstream: SocketAddr) -> (SocketAddr, tokio::sync::watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let (freeze, frozen) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        while let Ok((mut device, _)) = listener.accept().await {
            let mut frozen = frozen.clone();
            tokio::spawn(async move {
                if *frozen.borrow() {
                    // Held open and silent for the rest of the test.
                    std::future::pending::<()>().await;
                }
                let Ok(mut relay) = TcpStream::connect(upstream).await else {
                    return;
                };
                let (mut from_device, mut to_device) = device.split();
                let (mut from_relay, mut to_relay) = relay.split();
                let freeze = async {
                    loop {
                        if *frozen.borrow() {
                            return;
                        }
                        if frozen.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                };
                tokio::select! {
                    _ = tokio::io::copy(&mut from_device, &mut to_relay) => {}
                    _ = tokio::io::copy(&mut from_relay, &mut to_device) => {}
                    () = freeze => {
                        // Both sockets stay open; nothing more crosses.
                        std::future::pending::<()>().await;
                    }
                }
            });
        }
    });
    (address, freeze)
}

/// Second E1 review, item 7: a session whose path went dead without a close
/// -- the relay's keepalive Pings stop arriving, and nothing else does -- is
/// ended by the client's own receive deadline (2.5 keepalive intervals), so
/// a supervisor reconnects.  Before it the client read both sockets with no
/// deadline and stayed "ready" on a dead path until something tried to
/// write and the kernel gave up, which for an idle device is never.
#[tokio::test]
async fn a_path_that_goes_silent_ends_the_session_by_the_receive_deadline() {
    const INTERVAL: Duration = tunnel_protocol::DEVICE_CONTROL_PING_INTERVAL;
    let deployment = deploy(&["localhost"]).await;
    let (path, freeze) = freezable_path(deployment.terminator).await;
    let mut config = deployment.client(key_proof());
    config.relay_url = format!("wss://localhost:{}{PREFIX}/v1/tunnel/control", path.port());
    let mut handle = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(config)),
    )
    .await
    .expect("connect in time")
    .expect("connected through the path");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");
    let (status, _) = deployment.echo(b"before the freeze").await;
    assert_eq!(status, StatusCode::OK);

    // Past the relay's first keepalive on both sockets, which is what arms
    // the deadline: a relay that sends none is never timed out.
    tokio::time::sleep(INTERVAL + Duration::from_secs(2)).await;
    assert!(
        matches!(
            *handle.readiness().borrow(),
            tunnel_exit_node::Readiness::Ready(_)
        ),
        "an idle session with keepalives stays ready"
    );
    assert_eq!(handle.status_snapshot().socket_receive_timeouts, 0);

    freeze.send_replace(true);
    let frozen_at = tokio::time::Instant::now();
    let mut readiness = handle.readiness();
    let closed = timeout(
        INTERVAL * 4,
        readiness.wait_for(|state| matches!(state, tunnel_exit_node::Readiness::Closed { .. })),
    )
    .await
    .expect("the session ended within four keepalive intervals of the path going silent")
    .expect("readiness channel")
    .clone();
    let noticed = frozen_at.elapsed();
    let tunnel_exit_node::Readiness::Closed { reason } = closed else {
        unreachable!("waited for Closed");
    };
    // Not before two keepalives were missed, and not after the bound: the
    // last frame arrived at most one interval before the freeze.
    assert!(
        noticed >= INTERVAL * 3 / 2 && noticed <= INTERVAL * 5 / 2 + Duration::from_secs(3),
        "noticed after {noticed:?}: {reason}"
    );
    assert!(reason.contains("no frame"), "{reason}");
    assert!(
        handle.status_snapshot().socket_receive_timeouts >= 1,
        "the timeout is counted apart from other closes"
    );
    let error = handle.stop().await.expect_err("the session failed");
    assert!(
        matches!(
            error,
            ClientError::Transport {
                scope: tunnel_exit_node::DEVICE_SOCKET_SILENT_SCOPE,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(error.retryable());
    assert_eq!(error.code(), "TRANSPORT_ERROR");
    deployment.running.shutdown().await.expect("relay shutdown");
}

#[test]
fn in_memory_credentials_are_checked_when_pinned() {
    let pki = FixturePki::new().expect("PKI");
    let topology = FixtureTopology::new(&pki).expect("topology");
    let device = &topology.devices_a[0];
    let other = &topology.devices_a[1];
    let ca = pki.server_ca.certificate_pem.as_bytes();
    assert!(
        PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            device.certificate.private_key_pem.as_bytes(),
            ca,
        )
        .is_ok()
    );
    // Another device's key is not this certificate's.
    assert!(
        PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            other.certificate.private_key_pem.as_bytes(),
            ca,
        )
        .is_err()
    );
    assert!(PinnedCredentials::from_pem(b"", b"", ca).is_err());
    assert!(
        PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            device.certificate.private_key_pem.as_bytes(),
            b"not a bundle",
        )
        .is_err()
    );
    // The key never appears in debug output.
    let pinned = PinnedCredentials::from_pem(
        device.certificate.certificate_pem.as_bytes(),
        device.certificate.private_key_pem.as_bytes(),
        ca,
    )
    .expect("pinned");
    assert!(format!("{pinned:?}").contains("<redacted>"));
    // Handing the key's buffer over pins the same credentials, and applies
    // the same checks.
    let owning = PinnedCredentials::from_pem_owning_key(
        device.certificate.certificate_pem.as_bytes(),
        device.certificate.private_key_pem.clone().into_bytes(),
        ca,
    )
    .expect("pinned from an owned key buffer");
    assert_eq!(owning, pinned);
    assert!(
        PinnedCredentials::from_pem_owning_key(
            device.certificate.certificate_pem.as_bytes(),
            other.certificate.private_key_pem.clone().into_bytes(),
            ca,
        )
        .is_err()
    );
}
