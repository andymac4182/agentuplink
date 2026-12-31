use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Form, Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderName, HeaderValue, Method, Request, StatusCode, header},
    middleware::Next,
    response::Response,
    routing::post,
};
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::SendRequest;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, SignatureAlgorithm,
};
use tokio::time::timeout;
use tunnel_catalog::{CallerAuthenticator, VerifiedCaller};
use tunnel_transport::VerifiedOrigin;

mod redis_cluster;
mod three_relay;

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
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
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
        if path == "/in-flight" {
            state.started.notify_one();
            timeout(DEADLINE, state.release.notified())
                .await
                .expect("test released the POST");
        }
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
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    timeout(Duration::from_secs(150), three_relay::run()).await?
}
