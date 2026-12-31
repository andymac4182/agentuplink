use std::{
    collections::HashMap,
    error::Error,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use axum::{
    Form, Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderName, HeaderValue, Method, Request, StatusCode, header},
    middleware::{self, Next},
    response::Response,
    routing::{any, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, SignatureAlgorithm,
};
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::Command,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{
    CallerAuthenticator, Catalog, CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec,
    MembershipRecord, MembershipRole, MemoryCatalog, OidcVerifier, PermissionSet,
    PrincipalIdentity, ServiceSpec, TenantRecord, UserRecord, VerifiedCaller,
};
use tunnel_exit_node::oauth::{AccessTokenProvider, AuthError, DeviceCodeClient};
use tunnel_relay::{
    DeviceKeyProofConfig, EmbeddedHttpMount, EmbeddedIngress, EmbeddedOptions,
    HttpForwardServeConfig, ListenerSocketOptions, Relay, RelayOptions,
};
use tunnel_transport::{AcceptedSocketOptions, KeyProofVerifier, VerifiedOrigin};
use uuid::Uuid;

const ISSUER: &str = "https://issuer.consumer-smoke.example.test";
const AUDIENCE: &str = "consumer-smoke-relay";
const MOUNT_PATH: &str = "/fixed";
const DEADLINE: Duration = Duration::from_secs(20);

#[derive(Clone, Copy)]
struct SyntheticCaller;

impl CallerAuthenticator for SyntheticCaller {
    fn verify(&self, token: &str, issuer: &str, audience: &str) -> Option<VerifiedCaller> {
        if issuer != ISSUER || audience != AUDIENCE {
            return None;
        }
        let subject = match token {
            "opaque-fixture" => "granted-subject",
            "opaque-ungranted" => "ungranted-subject",
            _ => return None,
        };
        Some(VerifiedCaller::new(
            subject,
            ["http:invoke".to_owned()],
            Utc::now() + ChronoDuration::minutes(5),
        ))
    }
}

#[derive(Default)]
struct OriginState {
    requests: AtomicUsize,
    leaked_credentials: AtomicBool,
}

async fn origin(State(state): State<Arc<OriginState>>, request: Request<Body>) -> Response<Body> {
    state.requests.fetch_add(1, Ordering::SeqCst);
    let leaked = [
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-authorization",
        "x-api-key",
    ]
    .iter()
    .any(|name| request.headers().contains_key(*name));
    state.leaked_credentials.fetch_or(leaked, Ordering::SeqCst);

    let method = request.method().clone();
    let path = request
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), ToString::to_string);
    if method == Method::POST {
        let body = to_bytes(request.into_body(), 16 * 1024)
            .await
            .expect("synthetic POST body is bounded");
        return Response::builder()
            .status(StatusCode::CREATED)
            .body(Body::from(body))
            .expect("synthetic POST response");
    }
    Response::new(Body::from(format!("{} {path}", method.as_str())))
}

#[derive(Clone)]
struct ForwardedViewerCertificate(String);

async fn inject_viewer_certificate(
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

fn oauth_issuer() -> Router {
    let polls = Arc::new(AtomicUsize::new(0));
    Router::new()
        .route(
            "/issuer/start",
            post(|Form(fields): Form<HashMap<String, String>>| async move {
                assert_eq!(
                    fields.get("client_id").map(String::as_str),
                    Some("local-client")
                );
                assert_eq!(
                    fields.get("audience").map(String::as_str),
                    Some("consumer-smoke-service")
                );
                assert_eq!(
                    fields.get("scope").map(String::as_str),
                    Some("offline_access http:invoke")
                );
                assert_eq!(fields.len(), 3);
                Json(serde_json::json!({
                    "user_code": "SMOKE-CODE",
                    "device_code": "synthetic-device-code",
                    "verification_uri": "https://localhost/issuer/check",
                    "expires_in": 60,
                    "interval": 1
                }))
            }),
        )
        .route(
            "/issuer/token",
            post(move |Form(fields): Form<HashMap<String, String>>| {
                let polls = Arc::clone(&polls);
                async move {
                    assert_eq!(
                        fields.get("client_id").map(String::as_str),
                        Some("local-client")
                    );
                    match fields.get("grant_type").map(String::as_str) {
                        Some("urn:ietf:params:oauth:grant-type:device_code") => {
                            assert_eq!(
                                fields.get("device_code").map(String::as_str),
                                Some("synthetic-device-code")
                            );
                            assert_eq!(fields.len(), 3);
                            match polls.fetch_add(1, Ordering::SeqCst) {
                                0 => (
                                    StatusCode::OK,
                                    Json(serde_json::json!({
                                        "access_token": "first-token",
                                        "token_type": "Bearer",
                                        "expires_in": 300,
                                        "refresh_token": "refresh-one",
                                        "scope": "http:invoke"
                                    })),
                                ),
                                _ => panic!("unexpected repeated device-code grant"),
                            }
                        }
                        Some("refresh_token") => {
                            assert_eq!(fields.len(), 3);
                            match fields.get("refresh_token").map(String::as_str) {
                                Some("refresh-one") => (
                                    StatusCode::OK,
                                    Json(serde_json::json!({
                                        "access_token": "opaque-fixture",
                                        "token_type": "Bearer",
                                        "expires_in": 300,
                                        "refresh_token": "refresh-two",
                                        "scope": "http:invoke"
                                    })),
                                ),
                                Some("refresh-two") => (
                                    StatusCode::BAD_REQUEST,
                                    Json(serde_json::json!({"error": "invalid_grant"})),
                                ),
                                _ => (
                                    StatusCode::BAD_REQUEST,
                                    Json(serde_json::json!({"error": "invalid_grant"})),
                                ),
                            }
                        }
                        _ => (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": "invalid_request"})),
                        ),
                    }
                }
            }),
        )
}

struct Authority {
    key: KeyPair,
    certificate: Certificate,
}

struct Leaf {
    key: KeyPair,
    certificate: Certificate,
}

fn authority(algorithm: &'static SignatureAlgorithm, common_name: &str) -> Authority {
    let key = KeyPair::generate_for(algorithm).expect("synthetic CA key");
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key).expect("synthetic CA certificate");
    Authority { key, certificate }
}

fn leaf(
    issuer: &Authority,
    algorithm: &'static SignatureAlgorithm,
    common_name: &str,
    role: ExtendedKeyUsagePurpose,
    uri: Option<String>,
    server_name: bool,
) -> Leaf {
    let key = KeyPair::generate_for(algorithm).expect("synthetic leaf key");
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![role];
    if let Some(uri) = uri {
        params.subject_alt_names.push(SanType::URI(
            uri.try_into().expect("synthetic URI SAN is valid"),
        ));
    }
    if server_name {
        params.subject_alt_names.push(SanType::DnsName(
            "localhost".try_into().expect("synthetic DNS SAN is valid"),
        ));
    }
    let issuer = Issuer::from_ca_cert_der(issuer.certificate.der(), &issuer.key)
        .expect("synthetic CA issuer");
    let certificate = params
        .signed_by(&key, &issuer)
        .expect("synthetic leaf certificate");
    Leaf { key, certificate }
}

async fn request(
    sender: &mut SendRequest<Full<Bytes>>,
    method: Method,
    path: &str,
    bearer: Option<&str>,
    extra_header: Option<(&str, &str)>,
    body: &[u8],
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::copy_from_slice(body)))
        .expect("synthetic consumer request");
    if let Some(token) = bearer {
        request.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).expect("synthetic bearer is valid"),
        );
    }
    if let Some((name, value)) = extra_header {
        request.headers_mut().insert(
            HeaderName::from_bytes(name.as_bytes()).expect("synthetic header name is valid"),
            HeaderValue::from_str(value).expect("synthetic header value is valid"),
        );
    }
    let response = timeout(DEADLINE, sender.send_request(request))
        .await
        .expect("consumer response arrives")
        .expect("consumer HTTP exchange succeeds");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("consumer response body completes")
        .to_bytes()
        .to_vec();
    (status, body)
}

fn write_credential(directory: &tempfile::TempDir, name: &str, pem: &str) -> String {
    let path = directory.path().join(name);
    std::fs::write(&path, pem).expect("write synthetic credential");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict synthetic credential permissions");
    }
    path.to_string_lossy().into_owned()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = std::env::args_os().collect::<Vec<_>>();
    let cli_path = args
        .get(1)
        .ok_or("usage: consumer-smoke-thin-relay <exit-cli-path>")?;

    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let ungranted_user_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let service_id = Uuid::new_v4();
    let now = Utc::now();

    // The exit device proof and viewer mTLS identities use separate roots and
    // algorithms. The device chain is ML-DSA-65; the viewer chain is P-256.
    let device_ca = authority(&rcgen::PKCS_ML_DSA_65, "consumer smoke device CA");
    let device = leaf(
        &device_ca,
        &rcgen::PKCS_ML_DSA_65,
        "consumer smoke exit device",
        ExtendedKeyUsagePurpose::ClientAuth,
        Some(format!("urn:agent-tunnel:device:{device_id}")),
        false,
    );
    let viewer_ca = authority(&rcgen::PKCS_ECDSA_P256_SHA256, "consumer smoke viewer CA");
    let viewer = leaf(
        &viewer_ca,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        "consumer smoke viewer",
        ExtendedKeyUsagePurpose::ClientAuth,
        Some(format!("urn:agent-tunnel:device:{device_id}")),
        false,
    );
    let server_ca = authority(&rcgen::PKCS_ECDSA_P256_SHA256, "consumer smoke server CA");
    let server = leaf(
        &server_ca,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        "consumer smoke host",
        ExtendedKeyUsagePurpose::ServerAuth,
        None,
        true,
    );

    let caller_verifier = Arc::new(
        OidcVerifier::from_authenticator(ISSUER, AUDIENCE, SyntheticCaller)
            .expect("synthetic bearer verifier"),
    );
    let catalog = Arc::new(MemoryCatalog::new());
    let device_identity = tunnel_transport::leaf_identity_from_der(device.certificate.der())
        .expect("device certificate identity");
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: "consumer smoke tenant".to_owned(),
                active: true,
            }],
            users: vec![
                UserRecord {
                    user_id,
                    display_name: "consumer smoke caller".to_owned(),
                },
                UserRecord {
                    user_id: ungranted_user_id,
                    display_name: "consumer smoke ungranted caller".to_owned(),
                },
            ],
            identities: vec![
                PrincipalIdentity {
                    issuer: ISSUER.to_owned(),
                    subject: "granted-subject".to_owned(),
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
                display_name: "consumer smoke exit".to_owned(),
                active: true,
                last_seen_at: Some(now),
            }],
            credentials: vec![CredentialRecord {
                tenant_id,
                device_id,
                credential_id: Uuid::new_v4(),
                spki_fingerprint: tunnel_transport::spki_sha256_from_der(device.certificate.der())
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
                display_name: "consumer smoke fixed origin".to_owned(),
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
                    operations: ["http:invoke".to_owned()].into_iter().collect(),
                },
                constraints: serde_json::json!({}),
                expires_at: Some(now + ChronoDuration::minutes(5)),
                active: true,
            }],
        })
        .await?;

    let origin_state = Arc::new(OriginState::default());
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_address = origin_listener.local_addr()?;
    let origin_router = Router::new()
        .fallback(any(origin))
        .with_state(Arc::clone(&origin_state));
    let origin_task = tokio::spawn(async move {
        axum::serve(origin_listener, origin_router)
            .await
            .expect("serve disposable local origin");
    });

    let mount = EmbeddedHttpMount::new(
        MOUNT_PATH,
        device_id,
        service_id,
        Arc::clone(&caller_verifier),
    )?;
    let exports = HttpForwardServeConfig {
        profiles: vec!["http-proxy-v1".to_owned()],
        request_body_bytes: None,
        response_body_bytes: None,
        deadline_seconds: Some(20),
        public_url: None,
        mounts: Vec::new(),
    }
    .exports()?
    .with_embedded_http_mounts(vec![mount])?;
    let running = Relay::start_embedded(
        RelayOptions::new(Arc::clone(&caller_verifier)),
        catalog.clone(),
        None,
        ListenerSocketOptions {
            http_forward: Some(exports),
            ..ListenerSocketOptions::default()
        },
        EmbeddedOptions {
            device_key_proof: DeviceKeyProofConfig::new(
                device_ca.certificate.pem().as_bytes(),
                ["localhost"],
            )?,
            path_prefix: Some("/tunnel".to_owned()),
            max_connections: 32,
            drop_request_headers: Vec::new(),
        },
    )
    .await?;

    let viewer_verifier = Arc::new(KeyProofVerifier::from_client_ca_pem(
        viewer_ca.certificate.pem().as_bytes(),
    )?);
    let expected_device_id = device_id.to_string();
    let ingress = running
        .embedded()
        .ok_or("embedded relay did not expose ingress")?
        .clone()
        .with_attachment_ticket_header("x-consumer-smoke-attachment")?;
    let ingress = ingress.with_request_filter(move |parts| {
        if parts.extensions.get::<VerifiedOrigin>().is_none() {
            return Err(StatusCode::FORBIDDEN);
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

    let viewer_header = format!(":{}:", STANDARD.encode(viewer.certificate.der()));
    let host_router = ingress.router().layer(middleware::from_fn_with_state(
        ForwardedViewerCertificate(viewer_header),
        inject_viewer_certificate,
    ));
    let host_router = host_router.merge(oauth_issuer());
    let host_tls = tunnel_transport::load_server_config_from_pem_with_alpn(
        server.certificate.pem().as_bytes(),
        server.key.serialize_pem().as_bytes(),
        Some(viewer_ca.certificate.pem().as_bytes()),
        &[b"http/1.1"],
    )?;
    let viewer_pin = tunnel_transport::spki_sha256_from_der(viewer.certificate.der())?;
    let host_listener = TcpListener::bind("127.0.0.1:0").await?;
    let host_address = host_listener.local_addr()?;
    let host_cancel = CancellationToken::new();
    let host_task = tokio::spawn(tunnel_transport::serve_with_pinned_origin(
        host_listener,
        host_router,
        host_tls,
        host_cancel.clone(),
        AcceptedSocketOptions::default(),
        Arc::from([viewer_pin]),
    ));

    let files = tempfile::tempdir()?;
    let device_certificate = write_credential(&files, "device.pem", &device.certificate.pem());
    let device_key = write_credential(&files, "device-key.pem", &device.key.serialize_pem());
    let viewer_certificate = write_credential(&files, "viewer.pem", &viewer.certificate.pem());
    let viewer_key = write_credential(&files, "viewer-key.pem", &viewer.key.serialize_pem());
    let server_ca_path = write_credential(&files, "server-ca.pem", &server_ca.certificate.pem());
    let config_path = files.path().join("exit.toml");
    let config = format!(
        r#"
device_id = "{device_id}"
relay_url = "wss://localhost:{}/tunnel/v1/tunnel/control"

[credentials]
client_certificate = "{device_certificate}"
private_key = "{device_key}"
server_ca = "{server_ca_path}"

[connection]
device_auth = "key-proof"
tls_client_certificate = "{viewer_certificate}"
tls_client_key = "{viewer_key}"
attachment_ticket_header = "x-consumer-smoke-attachment"

[exports."{service_id}"]
kind = "http-forward"

[exports."{service_id}".proxy]
upstream = "http://{}"
"#,
        host_address.port(),
        origin_address
    );
    std::fs::write(&config_path, config)?;

    let mut child = Command::new(cli_path)
        .arg(&config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child.stdout.take().ok_or("exit CLI has no stdout")?;
    let mut ready = String::new();
    timeout(DEADLINE, BufReader::new(stdout).read_line(&mut ready)).await??;
    if ready.trim() != "READY" {
        let status = child.wait().await?;
        return Err(format!("exit CLI failed before ready: {status}").into());
    }

    let viewer_tls = tunnel_transport::load_client_config_from_pem_with_alpn(
        viewer.certificate.pem().as_bytes(),
        viewer.key.serialize_pem().as_bytes(),
        server_ca.certificate.pem().as_bytes(),
        &[b"http/1.1"],
    )?;
    let tcp = tokio::net::TcpStream::connect(host_address).await?;
    let tls = TlsConnector::from(Arc::clone(&viewer_tls))
        .connect(ServerName::try_from("localhost")?, tcp)
        .await?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    let connection_task = tokio::spawn(async move { connection.await });

    let resource = format!("https://localhost:{}", host_address.port());
    let mut oauth = DeviceCodeClient::with_tls(
        &format!("{resource}/issuer/start"),
        &format!("{resource}/issuer/token"),
        "local-client",
        viewer_tls,
    )?
    .with_scope("offline_access http:invoke")?
    .with_audience("consumer-smoke-service")?
    .sign_in(&resource, |_| {})
    .await?;
    let initial_access = oauth.access_token(&resource, false).await?;

    let get_nonce = Uuid::new_v4();
    let get_path = format!("/tunnel/fixed/read?nonce={get_nonce}");
    let (status, _body) = request(
        &mut sender,
        Method::GET,
        &get_path,
        Some(initial_access.expose()),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(origin_state.requests.load(Ordering::SeqCst), 0);
    let accepted_access = oauth.access_token(&resource, true).await?;
    assert_eq!(accepted_access.expose(), "opaque-fixture");
    let (status, body) = request(
        &mut sender,
        Method::GET,
        &get_path,
        Some(accepted_access.expose()),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, format!("GET /read?nonce={get_nonce}").as_bytes());

    let mut post_body = b"consumer-smoke\0binary\xff".to_vec();
    post_body.extend_from_slice(Uuid::new_v4().as_bytes());
    post_body.extend_from_slice(&[0x00, 0x7f, 0xfe]);
    let (status, body) = request(
        &mut sender,
        Method::POST,
        "/tunnel/fixed/write",
        Some(accepted_access.expose()),
        None,
        &post_body,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body, post_body);

    let before_denials = origin_state.requests.load(Ordering::SeqCst);
    let (status, _) = request(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/denied",
        Some("wrong-token"),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = request(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/denied",
        Some("opaque-ungranted"),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for (name, value) in [
        ("cookie", "synthetic-cookie"),
        ("x-authorization", "synthetic-workload-token"),
        ("proxy-authorization", "synthetic-proxy-token"),
    ] {
        let (status, _) = request(
            &mut sender,
            Method::GET,
            "/tunnel/fixed/denied",
            Some("opaque-fixture"),
            Some((name, value)),
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name} is refused");
    }
    let (status, _) = request(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/denied",
        Some("opaque-fixture"),
        Some(("x-destination-host", "invalid.example.test")),
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(origin_state.requests.load(Ordering::SeqCst), before_denials);

    let principal = catalog
        .resolve_consumer(ISSUER, "granted-subject", None)
        .await?
        .ok_or("synthetic caller was not in the catalog")?;
    catalog
        .revoke_grant(tenant_id, user_id, device_id, service_id, Utc::now())
        .await?;
    assert!(
        catalog
            .authorize(&principal, device_id, service_id, Utc::now(), Utc::now())
            .await?
            .is_none(),
        "catalog query observes grant revocation"
    );
    let (status, _) = request(
        &mut sender,
        Method::GET,
        "/tunnel/fixed/revoked",
        Some("opaque-fixture"),
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(origin_state.requests.load(Ordering::SeqCst), 2);
    assert!(
        !origin_state.leaked_credentials.load(Ordering::SeqCst),
        "caller credentials never reach the fixed origin"
    );
    assert_eq!(
        oauth.access_token(&resource, true).await.unwrap_err(),
        AuthError::SignedOut,
        "the synthetic issuer refuses the rotated refresh token"
    );
    assert!(oauth.access_token(&resource, false).await.is_err());

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(b"stop\n").await?;
        stdin.shutdown().await?;
    }
    let status = timeout(DEADLINE, child.wait()).await??;
    assert!(status.success(), "exit CLI shut down cleanly");
    connection_task.abort();
    host_cancel.cancel();
    let _ = host_task.await?;
    running.shutdown().await?;
    origin_task.abort();

    println!(
        "consumer smoke passed: real exit CLI, fixed HTTP mount, viewer mTLS, bearer auth, denial, revocation"
    );
    Ok(())
}
