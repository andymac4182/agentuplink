//! Synthetic end-to-end coverage for an embedded fixed HTTP mount.
//!
//! A real exit client reaches a local fixed origin through the embedded relay.
//! Its WebSocket connection proves the device with a separate ML-DSA key proof
//! while the host requires the companion viewer certificate at TLS. Consumers
//! use a custom bearer verifier at the mount.

#[path = "embedded_http_mount/oauth.rs"]
mod oauth;

use std::{
    collections::BTreeSet,
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderName, HeaderValue, Method, Request, StatusCode, header},
    middleware::{self, Next},
    response::Response,
    routing::any,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::{net::TcpListener, time::timeout};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{
    CallerAuthenticator, Catalog, CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec,
    MembershipRecord, MembershipRole, MemoryCatalog, OidcVerifier, PermissionSet,
    PrincipalIdentity, ServiceSpec, TenantRecord, UserRecord, VerifiedCaller,
};
use tunnel_exit_node::oauth::AccessTokenProvider;
use tunnel_exit_node::{
    ClientExtensions, ConnectConfig, ConnectOptions, GatewayHandshakeRole, HttpExchangeSummary,
    HttpHandlerFuture, HttpObservation, ViewerTlsIdentity,
};
use tunnel_relay::{
    DeviceKeyProofConfig, EmbeddedHttpMount, EmbeddedIngress, EmbeddedOptions,
    HttpForwardServeConfig, ListenerSocketOptions, Relay, RelayOptions,
};
use tunnel_test_harness::FixturePki;
use tunnel_transport::{AcceptedSocketOptions, KeyProofVerifier, VerifiedOrigin};
use uuid::Uuid;

const ISSUER: &str = "https://issuer.example.test";
const AUDIENCE: &str = "relay";
const CALLER_TOKEN: &str = "opaque-fixture";
const MOUNT_PATH: &str = "/fixed";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
struct FixtureAuthenticator;

impl CallerAuthenticator for FixtureAuthenticator {
    fn verify(&self, token: &str, issuer: &str, audience: &str) -> Option<VerifiedCaller> {
        if issuer != ISSUER || audience != AUDIENCE {
            return None;
        }
        let subject = match token {
            CALLER_TOKEN => "my-subject",
            "opaque-ungranted" => "ungranted-subject",
            _ => return None,
        };
        Some(VerifiedCaller::new(
            subject,
            ["http:invoke".to_owned()],
            Utc::now() + ChronoDuration::minutes(2),
        ))
    }
}

#[derive(Default)]
struct Origin {
    requests: AtomicUsize,
    leaked: AtomicBool,
    nonce: std::sync::OnceLock<Uuid>,
}

async fn synthetic_origin(
    State(origin): State<Arc<Origin>>,
    request: Request<Body>,
) -> Response<Body> {
    origin.requests.fetch_add(1, Ordering::SeqCst);
    let leaked = [
        "authorization",
        "x-private-fixture",
        "cookie",
        "proxy-authorization",
        "x-authorization",
        "x-example-attachment",
        "x-example-gateway",
        "client-cert",
        "client-cert-chain",
    ]
    .iter()
    .any(|name| request.headers().contains_key(*name));
    origin.leaked.fetch_or(leaked, Ordering::SeqCst);
    let method = request.method().to_string();
    let path = request
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), ToString::to_string);
    let body = to_bytes(request.into_body(), 4096)
        .await
        .expect("synthetic origin request body is bounded");
    if method == Method::POST.as_str() {
        Response::builder()
            .status(StatusCode::CREATED)
            .body(Body::from(body))
            .expect("synthetic origin response")
    } else {
        let nonce = origin.nonce.get_or_init(Uuid::new_v4);
        Response::new(Body::from(format!("{method} {path} {nonce}")))
    }
}

#[derive(Clone)]
struct ForwardedViewerCertificate(String);

async fn inject_forwarded_viewer_certificate(
    State(viewer): State<ForwardedViewerCertificate>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    if request.extensions().get::<VerifiedOrigin>().is_some() {
        request.headers_mut().remove("client-cert");
        request.headers_mut().remove("client-cert-chain");
        request.headers_mut().insert(
            HeaderName::from_static("client-cert"),
            HeaderValue::from_str(&viewer.0).expect("generated RFC 9440 field is valid"),
        );
    }
    next.run(request).await
}

async fn send(
    sender: &mut SendRequest<Full<Bytes>>,
    method: Method,
    path: &str,
    bearer: Option<&str>,
    private_header: bool,
    extra_header: Option<(&str, &str)>,
    body: &[u8],
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::copy_from_slice(body)))
        .expect("synthetic request");
    if let Some(token) = bearer {
        request.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).expect("synthetic bearer is valid"),
        );
    }
    if private_header {
        request.headers_mut().insert(
            HeaderName::from_static("x-private-fixture"),
            HeaderValue::from_static("should-not-reach-origin"),
        );
    }
    if let Some((name, value)) = extra_header {
        request.headers_mut().insert(
            HeaderName::from_bytes(name.as_bytes()).expect("synthetic header name"),
            HeaderValue::from_str(value).expect("synthetic header value"),
        );
    }
    // Collecting the last body does not guarantee that Hyper has made the
    // HTTP/1 connection ready again. Keep both waits under one deadline.
    let response = timeout(CONNECT_TIMEOUT, async {
        sender.ready().await?;
        sender.send_request(request).await
    })
    .await
    .expect("HTTP response head arrives")
    .expect("HTTP request completes");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("HTTP response body completes")
        .to_bytes()
        .to_vec();
    (status, body)
}

fn write_fixture_file(directory: &tempfile::TempDir, name: &str, contents: &[u8]) -> String {
    let path = directory.path().join(name);
    fs::write(&path, contents).expect("write synthetic credential file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .expect("restrict synthetic credential file");
    }
    // Quote the path as a TOML basic string, including Windows separators.
    serde_json::to_string(&path).expect("temporary fixture path is valid UTF-8")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixed_mount_uses_viewer_mtls_custom_bearer_and_real_exit_proxy() {
    exercise_mount(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_memory_client_extensions_use_the_same_exit_and_relay() {
    exercise_mount(true).await;
}

struct ObservedExchange {
    operation: Option<Uuid>,
    instrumented: AtomicBool,
    finished: tokio::sync::mpsc::Sender<(Option<Uuid>, HttpExchangeSummary)>,
}

impl HttpObservation for ObservedExchange {
    fn instrument(&self, handler: HttpHandlerFuture) -> HttpHandlerFuture {
        assert!(!self.instrumented.swap(true, Ordering::SeqCst));
        handler
    }

    fn finish(&self, summary: HttpExchangeSummary) {
        assert!(self.instrumented.load(Ordering::SeqCst));
        self.finished.try_send((self.operation, summary)).unwrap();
    }
}

async fn exercise_mount(programmatic: bool) {
    let tenant_id = Uuid::from_u128(0xE133_0000_0000_0000_0000_0000_0000_0001);
    let user_id = Uuid::from_u128(0xE133_0000_0000_0000_0000_0000_0000_0002);
    let device_id = Uuid::from_u128(0xE133_0000_0000_0000_0000_0000_0000_0003);
    let service_id = Uuid::from_u128(0xE133_0000_0000_0000_0000_0000_0000_0004);
    let ungranted_user_id = Uuid::from_u128(0xE133_0000_0000_0000_0000_0000_0000_0005);
    let now = Utc::now();

    // The device proves possession with its independent ML-DSA certificate.
    let device_pki = FixturePki::new().expect("synthetic device PKI");
    let device = device_pki
        .issue_device(tenant_id, device_id)
        .expect("synthetic device proof certificate");
    // The host-facing viewer identity is a separate classical mTLS identity.
    let viewer_pki = FixturePki::new_classical().expect("synthetic viewer PKI");
    let viewer = viewer_pki
        .issue_device(tenant_id, device_id)
        .expect("synthetic viewer certificate");
    let host = viewer_pki
        .issue_server("embedded-mount-host")
        .expect("synthetic host certificate");

    let caller_verifier = Arc::new(
        OidcVerifier::from_authenticator(ISSUER, AUDIENCE, FixtureAuthenticator)
            .expect("custom caller verifier"),
    );
    let catalog = Arc::new(MemoryCatalog::new());
    let device_identity = tunnel_transport::leaf_identity_from_der(&device.certificate_der)
        .expect("device certificate identity");
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: "synthetic mount tenant".to_owned(),
                active: true,
            }],
            users: vec![
                UserRecord {
                    user_id,
                    display_name: "synthetic mount user".to_owned(),
                },
                UserRecord {
                    user_id: ungranted_user_id,
                    display_name: "synthetic ungranted user".to_owned(),
                },
            ],
            identities: vec![
                PrincipalIdentity {
                    issuer: ISSUER.to_owned(),
                    subject: "my-subject".to_owned(),
                    user_id,
                },
                PrincipalIdentity {
                    issuer: ISSUER.to_owned(),
                    subject: "ungranted-subject".to_owned(),
                    user_id: ungranted_user_id,
                },
            ],
            memberships: vec![
                MembershipRecord {
                    tenant_id,
                    user_id,
                    role: MembershipRole::Member,
                    active: true,
                },
                MembershipRecord {
                    tenant_id,
                    user_id: ungranted_user_id,
                    role: MembershipRole::Member,
                    active: true,
                },
            ],
            devices: vec![FixtureDevice {
                tenant_id,
                device_id,
                owner_user_id: user_id,
                display_name: "synthetic HTTP exit".to_owned(),
                active: true,
                last_seen_at: Some(now),
            }],
            credentials: vec![CredentialRecord {
                tenant_id,
                device_id,
                credential_id: Uuid::new_v4(),
                spki_fingerprint: tunnel_transport::spki_sha256_from_der(&device.certificate_der)
                    .expect("device SPKI")
                    .to_hex(),
                serial: Some(device_identity.certificate_serial().to_owned()),
                not_before: now - ChronoDuration::minutes(1),
                expires_at: now + ChronoDuration::hours(1),
                revoked_at: None,
                active: true,
            }],
            services: vec![ServiceSpec {
                tenant_id,
                device_id,
                service_id,
                service_type: "http-forward".to_owned(),
                display_name: "synthetic fixed origin".to_owned(),
                capabilities: serde_json::json!({
                    tunnel_relay::HTTP_FORWARD_PROFILE_CAPABILITY: "http-proxy-v1"
                }),
                version: 1,
                active: true,
            }],
            grants: vec![GrantSpec {
                tenant_id,
                principal_id: user_id,
                device_id,
                service_id,
                permissions: PermissionSet {
                    operations: BTreeSet::from(["http:invoke".to_owned()]),
                },
                constraints: serde_json::json!({}),
                expires_at: Some(now + ChronoDuration::minutes(5)),
                active: true,
            }],
        })
        .await
        .expect("seed synthetic catalog");
    let shared_catalog: Arc<dyn Catalog> = catalog.clone();

    let origin = Arc::new(Origin::default());
    let origin_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind synthetic fixed origin");
    let origin_address = origin_listener.local_addr().expect("origin address");
    let origin_router = Router::new()
        .fallback(any(synthetic_origin))
        .with_state(origin.clone());
    let origin_task = tokio::spawn(async move {
        axum::serve(origin_listener, origin_router)
            .await
            .expect("synthetic fixed origin server");
    });

    let mount = EmbeddedHttpMount::new_with_caller_auth(
        MOUNT_PATH,
        device_id,
        service_id,
        Arc::new(tunnel_catalog::CallerAuth::oidc(Arc::clone(&caller_verifier)).unwrap()),
    )
    .expect("fixed mount config");
    let exports = HttpForwardServeConfig {
        profiles: vec!["http-proxy-v1".to_owned()],
        request_body_bytes: None,
        response_body_bytes: None,
        deadline_seconds: Some(20),
        public_url: None,
        mounts: Vec::new(),
    }
    .exports()
    .expect("http proxy profile")
    .with_embedded_http_mounts(vec![mount])
    .expect("fixed mount set");
    let running = Relay::start_embedded(
        RelayOptions::new(Arc::clone(&caller_verifier)),
        shared_catalog,
        None,
        ListenerSocketOptions {
            http_forward: Some(exports),
            ..ListenerSocketOptions::default()
        },
        EmbeddedOptions {
            device_key_proof: DeviceKeyProofConfig::new(
                device_pki.device_ca.certificate_pem.as_bytes(),
                ["localhost"],
            )
            .expect("embedded device proof config"),
            path_prefix: Some("/tunnel".to_owned()),
            max_connections: 32,
            drop_request_headers: Vec::new(),
        },
    )
    .await
    .expect("embedded relay");

    let viewer_verifier = Arc::new(
        KeyProofVerifier::from_client_ca_pem(viewer_pki.device_ca.certificate_pem.as_bytes())
            .expect("viewer certificate verifier"),
    );
    let expected_device_id = device_id.to_string();
    let ingress = running
        .embedded()
        .expect("relay exposes embedded ingress")
        .clone()
        .with_attachment_ticket_header("x-example-attachment")
        .unwrap()
        .with_request_filter(move |parts| {
            if parts.extensions.get::<VerifiedOrigin>().is_none() {
                return Err(StatusCode::FORBIDDEN);
            }
            if programmatic {
                let expected = match parts.uri.path() {
                    "/tunnel/v1/tunnel/control" => Some("control-fixture"),
                    "/tunnel/v1/tunnel/data" => Some("data-fixture"),
                    _ => None,
                };
                let field = parts.headers.remove("x-example-gateway");
                if field.as_ref().and_then(|v| v.to_str().ok()) != expected {
                    return Err(StatusCode::FORBIDDEN);
                }
            }
            let Ok(chain) = EmbeddedIngress::parse_rfc9440_viewer_certificate_chain(&parts.headers)
            else {
                return Err(StatusCode::FORBIDDEN);
            };
            let Ok(identity) =
                viewer_verifier.verify_device_certificate_chain(&chain, SystemTime::now())
            else {
                return Err(StatusCode::FORBIDDEN);
            };
            if !identity.role().is_device() || identity.role().id() != expected_device_id {
                return Err(StatusCode::FORBIDDEN);
            }
            // The host completed viewer verification. Consume its authenticated
            // hop marker before dispatch to the independent key-proof listener.
            parts.extensions.remove::<VerifiedOrigin>();
            EmbeddedIngress::remove_rfc9440_viewer_certificate_headers(&mut parts.headers);
            Ok(())
        });

    // The host's trusted mTLS edge pins this one synthetic viewer. Its
    // forwarded RFC 9440 field is reconstructed from the authenticated peer
    // identity before the embedded request filter runs.
    let viewer_field = format!(":{}:", STANDARD.encode(&viewer.certificate_der));
    let host_router = ingress.router().layer(middleware::from_fn_with_state(
        ForwardedViewerCertificate(viewer_field),
        inject_forwarded_viewer_certificate,
    ));
    let host_router = host_router.merge(oauth::issuer());
    let host_tls = tunnel_transport::load_server_config_from_pem_with_alpn(
        host.certificate_pem.as_bytes(),
        host.private_key_pem.as_bytes(),
        Some(viewer_pki.device_ca.certificate_pem.as_bytes()),
        &[b"http/1.1"],
    )
    .expect("local mTLS host config");
    let viewer_pin =
        tunnel_transport::spki_sha256_from_der(&viewer.certificate_der).expect("viewer SPKI");
    let host_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind embedded mTLS host");
    let host_address = host_listener.local_addr().expect("host address");
    let host_cancel = CancellationToken::new();
    let host_cancel_task = host_cancel.clone();
    let host_task = tokio::spawn(async move {
        tunnel_transport::serve_with_pinned_origin(
            host_listener,
            host_router,
            host_tls,
            host_cancel_task,
            AcceptedSocketOptions::default(),
            Arc::from([viewer_pin]),
        )
        .await
        .expect("serve embedded relay behind local mTLS host");
    });

    let files = tempfile::tempdir().expect("synthetic credential directory");
    let device_certificate =
        write_fixture_file(&files, "device.pem", device.certificate_pem.as_bytes());
    let device_key =
        write_fixture_file(&files, "device-key.pem", device.private_key_pem.as_bytes());
    let viewer_certificate =
        write_fixture_file(&files, "viewer.pem", viewer.certificate_pem.as_bytes());
    let viewer_key =
        write_fixture_file(&files, "viewer-key.pem", viewer.private_key_pem.as_bytes());
    let server_ca = write_fixture_file(
        &files,
        "server-ca.pem",
        viewer_pki.server_ca.certificate_pem.as_bytes(),
    );
    let config_text = format!(
        r#"
device_id = "{device_id}"
relay_url = "wss://localhost:{}/tunnel/v1/tunnel/control"

[credentials]
client_certificate = {}
private_key = {}
server_ca = {}

[connection]
device_auth = "key-proof"
tls_client_certificate = {}
tls_client_key = {}
attachment_ticket_header = "x-example-attachment"

[exports."{}"]
kind = "http-forward"

[exports."{}".proxy]
upstream = "http://{}"
"#,
        host_address.port(),
        device_certificate,
        device_key,
        server_ca,
        viewer_certificate,
        viewer_key,
        service_id,
        service_id,
        origin_address,
    );
    let client_tls = tunnel_transport::load_client_config_from_pem_with_alpn(
        viewer.certificate_pem.as_bytes(),
        viewer.private_key_pem.as_bytes(),
        viewer_pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .expect("viewer mTLS client config");
    let mut config = ConnectConfig::parse(&config_text).expect("validated exit profile");
    let (finished, mut observations) = tokio::sync::mpsc::channel(4);
    let mut exit = timeout(CONNECT_TIMEOUT, async {
        if !programmatic {
            if cfg!(unix) {
                return tunnel_exit_node::connect(ConnectOptions::new(config)).await;
            }
            // The file loader must fail closed without owner-only permission
            // checks. Still exercise the built-in proxy with a host identity.
            let file_result = tunnel_exit_node::connect(ConnectOptions::new(config.clone())).await;
            assert!(matches!(
                file_result,
                Err(tunnel_exit_node::ClientError::Credential(
                    tunnel_exit_node::credentials::CredentialError::UnsupportedPlatform(_)
                ))
            ));
            config.connection.tls_client_certificate = None;
            config.connection.tls_client_key = None;
            let identity = ViewerTlsIdentity::new(client_tls.clone());
            return tunnel_exit_node::connect_with_extensions(
                ConnectOptions::new(config),
                ClientExtensions::default().with_viewer_identity(identity),
            )
            .await;
        }
        let viewer_identity = ViewerTlsIdentity::new(client_tls.clone());
        let extensions = ClientExtensions::default()
            .with_viewer_identity(viewer_identity)
            .with_http_observer(move |operation| {
                Box::new(ObservedExchange {
                    operation,
                    instrumented: AtomicBool::new(false),
                    finished: finished.clone(),
                })
            })
            .with_gateway_credential_callback(Arc::new(|_, role| {
                let value = match role {
                    GatewayHandshakeRole::Control => "control-fixture",
                    GatewayHandshakeRole::Data => "data-fixture",
                };
                Some(("x-example-gateway".into(), value.into()))
            }));
        // A file profile and in-memory viewer must never compete.
        let conflict = tunnel_exit_node::connect_with_extensions(
            ConnectOptions::new(config.clone()),
            extensions.clone(),
        )
        .await;
        assert!(matches!(
            conflict,
            Err(tunnel_exit_node::ClientError::Invalid(_))
        ));
        config.connection.tls_client_certificate = None;
        config.connection.tls_client_key = None;
        let service = service_id.to_string();
        // Neither an unknown service nor a built-in proxy may be replaced.
        // In both cases validation must happen before invoking any factory.
        for name in ["undeclared-service", service.as_str()] {
            let invalid = extensions
                .clone()
                .with_http_export(name, || panic!("a rejected HTTP factory must never run"))?;
            let result = tunnel_exit_node::connect_with_extensions(
                ConnectOptions::new(config.clone()),
                invalid,
            )
            .await;
            assert!(matches!(
                result,
                Err(tunnel_exit_node::ClientError::Invalid(_))
            ));
        }
        let proxy = config
            .exports
            .get_mut(&service)
            .unwrap()
            .proxy
            .take()
            .unwrap();
        let unavailable = extensions.clone().with_http_export(&service, || None)?;
        assert!(
            unavailable
                .clone()
                .with_http_export(&service, || None)
                .is_err()
        );
        let result = tunnel_exit_node::connect_with_extensions(
            ConnectOptions::new(config.clone()),
            unavailable,
        )
        .await;
        assert!(matches!(
            result,
            Err(tunnel_exit_node::ClientError::Invalid(_))
        ));
        let extensions = extensions.with_http_export(service, move || proxy.export().ok())?;
        tunnel_exit_node::connect_with_extensions(ConnectOptions::new(config), extensions).await
    })
    .await
    .expect("exit client connects")
    .expect("exit client starts");
    timeout(CONNECT_TIMEOUT, exit.wait_ready())
        .await
        .expect("exit client becomes ready")
        .expect("control and data sockets attach using separate device proof");

    let resource = format!("https://localhost:{}", host_address.port());
    let mut session = if programmatic {
        Some(
            timeout(
                Duration::from_secs(25),
                oauth::sign_in(&resource, client_tls.clone()),
            )
            .await
            .expect("bounded device flow"),
        )
    } else {
        None
    };

    // The TLS client cert is pinned by the host, and the exit only becomes
    // ready after the separate protocol-level device proof succeeds.
    let stream = tokio::net::TcpStream::connect(host_address)
        .await
        .expect("connect consumer to embedded host");
    let tls = TlsConnector::from(client_tls)
        .connect(
            ServerName::try_from("localhost").expect("TLS server name"),
            stream,
        )
        .await
        .expect("consumer viewer mTLS succeeds");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("consumer HTTP connection");
    let connection_task = tokio::spawn(async move {
        connection.await.expect("consumer HTTP connection task");
    });

    let (status, _) = send(
        &mut sender,
        Method::GET,
        "/tunnel/livez",
        None,
        false,
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let access = if let Some(auth) = session.as_mut() {
        let first = auth.access_token(&resource, false).await.unwrap();
        let (status, _) = send(
            &mut sender,
            Method::GET,
            "/tunnel/fixed/read?fixture=one",
            Some(first.expose()),
            false,
            None,
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(origin.requests.load(Ordering::SeqCst), 0);
        Some(
            auth.access_token(&resource, true)
                .await
                .expect("refresh on rejection"),
        )
    } else {
        None
    };
    let caller = access
        .as_ref()
        .map_or(CALLER_TOKEN, |access| access.expose());
    let (status, body) = send(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/read?fixture=one",
        Some(caller),
        true,
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        format!(
            "GET /read?fixture=one {}",
            origin.nonce.get().expect("origin produced a nonce")
        )
        .as_bytes()
    );

    let nonce = Uuid::new_v4();
    let mut post_body = b"synthetic-binary\0".to_vec();
    post_body.extend_from_slice(nonce.as_bytes());
    post_body.extend_from_slice(&[0xff, 0x00, 0x7f]);
    let (status, body) = send(
        &mut sender,
        Method::POST,
        "/tunnel/fixed/write",
        Some(caller),
        false,
        None,
        &post_body,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body, post_body);

    let (status, _) = send(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/denied",
        Some("wrong-fixture-token"),
        false,
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = send(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/denied",
        Some("opaque-ungranted"),
        false,
        None,
        b"",
    )
    .await;
    // Unavailable grants deliberately hide the target from this caller.
    assert_eq!(status, StatusCode::NOT_FOUND);

    for (name, value) in [
        ("cookie", "synthetic-cookie"),
        ("x-authorization", "synthetic-workload-token"),
        ("proxy-authorization", "synthetic-proxy-credential"),
    ] {
        let (status, _) = send(
            &mut sender,
            Method::GET,
            "/tunnel/fixed/denied",
            Some(caller),
            false,
            Some((name, value)),
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name} is refused");
    }

    let (status, _) = send(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/denied",
        Some(caller),
        false,
        Some(("x-destination-host", "attacker.example.test")),
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    for path in [
        "/tunnel/fixed/%2e%2e/escape",
        "/tunnel/fixed//wrong.example",
        "/tunnel/fixed/a%2fb",
    ] {
        let (status, _) = send(
            &mut sender,
            Method::GET,
            path,
            Some(caller),
            false,
            None,
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, _) = send(
        &mut sender,
        Method::GET,
        "/tunnel/other",
        Some(caller),
        false,
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let principal = catalog
        .resolve_consumer(ISSUER, "my-subject", None)
        .await
        .expect("query caller membership")
        .expect("caller remains a tenant member");
    catalog
        .revoke_grant(tenant_id, user_id, device_id, service_id, Utc::now())
        .await
        .expect("revoke synthetic HTTP grant");
    assert!(
        catalog
            .authorize(&principal, device_id, service_id, Utc::now(), Utc::now())
            .await
            .expect("query revoked grant")
            .is_none(),
        "catalog query observes the revocation"
    );
    let (status, _) = send(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/revoked",
        Some(caller),
        false,
        None,
        b"",
    )
    .await;
    // Unavailable grants deliberately hide the target from this caller.
    assert_eq!(status, StatusCode::NOT_FOUND);

    assert_eq!(origin.requests.load(Ordering::SeqCst), 2);
    assert!(!origin.leaked.load(Ordering::SeqCst));

    if let Some(session) = session {
        oauth::invalid_grant(&resource, session).await;
    }
    if programmatic {
        let mut operations = BTreeSet::new();
        let mut statuses = BTreeSet::new();
        for _ in 0..2 {
            let (operation, summary) = timeout(CONNECT_TIMEOUT, observations.recv())
                .await
                .expect("bounded observation")
                .expect("exchange observed");
            assert!(operations.insert(operation.expect("relay operation UUID")));
            statuses.insert(summary.status.expect("local HTTP status"));
            assert!(summary.request_bytes > 0);
            assert!(summary.response_bytes > 0);
            assert_eq!(summary.error, None);
            assert!(!summary.cancelled);
            assert_eq!(summary.execution, Some("dispatched"));
        }
        assert_eq!(statuses, BTreeSet::from([200, 201]));
    }
    exit.shutdown().await.expect("stop real exit client");
    assert!(observations.try_recv().is_err());
    connection_task.abort();
    host_cancel.cancel();
    host_task.await.expect("mTLS host task joins");
    running.shutdown().await.expect("stop embedded relay");
    origin_task.abort();
}
