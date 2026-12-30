//! Task rows M6-C53 and M6-C52: a consumer credential refusal gets one
//! status and one truthful message per cause on every consumer route, and
//! the relay logs one payload-free line naming the stage.
//!
//! The dogfood run measured the opposite: the filesystem route answered a
//! validly signed token for an unknown `sub`, and an expired token, with "a
//! consumer access token is required" -- false, a token was sent -- while the
//! echo route said "consumer authentication failed" for the same faults, a
//! token lacking the route's scope got `401` where `403` says the token
//! itself is fine, and the relay logged nothing at all.
//!
//! Every request here crosses the real consumer router on a loopback socket:
//! `devices`, `services`, `echo`, `stream`, `http-forward` and both `fs`
//! entry points. M6-C94 also asserts the complete challenge and its cardinality.
//! Each route keeps its
//! documented code vocabulary -- the flat body's `UNAUTHORIZED`/`FORBIDDEN`,
//! the filesystem contract's `UNAUTHENTICATED`/`ACCESS_DENIED`
//! (`docs/filesystem-api.md`) -- and the status and message are asserted
//! equal across all of them.  The tokens are synthetic, signed by a key made
//! for the test.

use std::{
    io::Write as _,
    sync::{Arc, mpsc},
    time::Duration,
};

use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rcgen::KeyPair;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Barrier, Semaphore},
    time::timeout,
};
use tunnel_catalog::{
    ApprovedJwk, Catalog, CatalogFixture, MembershipRecord, MembershipRole, MemoryCatalog,
    OidcConfig, OidcVerifier, PrincipalIdentity, TenantRecord, UserRecord,
};
use uuid::Uuid;

use super::{CONSUMER_TOKEN_REFUSED, consumer_router_with_peer_and_barriers};
use crate::{
    actor::RelayHandle,
    config::{RelayLimits, RelayOptions},
};

const ISSUER: &str = "https://consumer-refusal-issuer.example";
const AUDIENCE: &str = "consumer-refusal-audience";
const KID: &str = "consumer-refusal";
const KNOWN_SUBJECT: &str = "consumer-refusal-member";
const BUDGET: Duration = Duration::from_secs(5);
const CALLER_COUNT: usize = 900;
const MAX_SIMULTANEOUS_CONNECTS: usize = 64;

const MISSING_MESSAGE: &str = "a consumer access token is required";
const SCOPE_MESSAGE: &str = "the consumer access token does not grant this route's scope";

#[derive(serde::Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    exp: i64,
    scope: &'a str,
}

struct Signer {
    key: KeyPair,
}

impl Signer {
    fn token(&self, subject: &str, expires_in: i64, scope: &str) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(KID.to_owned());
        encode(
            &header,
            &Claims {
                iss: ISSUER,
                sub: subject,
                aud: AUDIENCE,
                exp: Utc::now().timestamp() + expires_in,
                scope,
            },
            &EncodingKey::from_ed_der(self.key.serialized_der()),
        )
        .expect("synthetic token")
    }
}

/// A `MakeWriter` sending the relay's log lines to the test's
/// [`CapturedLog`], which collects them for the assertions below.
#[derive(Clone)]
struct Captured(mpsc::Sender<Vec<u8>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // The log is gone once the test has finished; the line is then moot.
        let _ = self.0.send(bytes.to_vec());
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// The receiving end of [`Captured`], owned by the test.
struct CapturedLog {
    written: mpsc::Receiver<Vec<u8>>,
    buffer: Vec<u8>,
}

impl CapturedLog {
    fn new() -> (Captured, Self) {
        let (writer, written) = mpsc::channel();
        (
            Captured(writer),
            Self {
                written,
                buffer: Vec::new(),
            },
        )
    }

    /// Collect everything written so far.
    fn drain(&mut self) {
        for bytes in self.written.try_iter() {
            self.buffer.extend_from_slice(&bytes);
        }
    }

    fn text(&mut self) -> String {
        self.drain();
        String::from_utf8_lossy(&self.buffer).into_owned()
    }

    /// Discard everything written so far.
    fn clear(&mut self) {
        self.drain();
        self.buffer.clear();
    }
}

async fn start() -> (std::net::SocketAddr, Signer) {
    start_with(RelayLimits::default()).await
}

async fn start_with(limits: RelayLimits) -> (std::net::SocketAddr, Signer) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("OIDC signing key");
    let approved = ApprovedJwk::from_ed25519_der(KID, key.public_key_raw()).expect("approved key");
    let config = OidcConfig::new(ISSUER, [AUDIENCE.to_owned()], vec![approved]).expect("config");
    let oidc = Arc::new(OidcVerifier::new(config).expect("verifier"));

    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let catalog = Arc::new(MemoryCatalog::new());
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: "consumer-refusal tenant".to_owned(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id,
                display_name: "consumer-refusal member".to_owned(),
            }],
            identities: vec![PrincipalIdentity {
                issuer: ISSUER.to_owned(),
                subject: KNOWN_SUBJECT.to_owned(),
                user_id,
            }],
            memberships: vec![MembershipRecord {
                tenant_id,
                user_id,
                role: MembershipRole::Member,
                active: true,
            }],
            ..CatalogFixture::default()
        })
        .await
        .expect("seed catalog");
    let options = RelayOptions::new(oidc.clone());
    let handle = RelayHandle::spawn(options, catalog.clone());
    let router = consumer_router_with_peer_and_barriers(
        handle.clone(),
        catalog,
        oidc,
        limits.clone(),
        None,
        None,
        None,
        Some(crate::http::forward::HttpForwardExports::new()),
        crate::health::ReadinessChecks::default(),
    )
    .merge(super::device_router(handle, limits));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        axum::serve(listener, router.into_make_service())
            .await
            .expect("consumer router");
    });
    (address, Signer { key })
}

/// Every consumer authentication boundary as `(label, request line and headers)`.
fn routes() -> Vec<(&'static str, String)> {
    let device = Uuid::new_v4();
    let service = Uuid::new_v4();
    let base = format!("/v1/devices/{device}/services/{service}");
    vec![
        ("devices", "GET /v1/devices HTTP/1.1\r\n".to_owned()),
        (
            "services",
            format!("GET /v1/devices/{device}/services HTTP/1.1\r\n"),
        ),
        (
            "echo",
            format!("POST {base}/echo HTTP/1.1\r\nContent-Length: 0\r\n"),
        ),
        (
            "stream",
            format!(
                "GET {base}/stream HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Protocol: {}\r\n",
                super::ECHO_STREAM_SUBPROTOCOL
            ),
        ),
        (
            "http-forward",
            format!(
                "POST {base}/http/mcp HTTP/1.1\r\nContent-Type: application/json\r\n\
                 Content-Length: 2\r\n"
            ),
        ),
        ("fs", format!("GET {base}/fs HTTP/1.1\r\n")),
        (
            "fs-upgrade",
            format!(
                "GET {base}/fs HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Protocol: {}\r\n",
                tunnel_fs_core::TRANSPORT_SUBPROTOCOL
            ),
        ),
    ]
}

/// Read every challenge, not just the first: duplicate headers can make
/// otherwise correct credentials look like distinct authentication schemes.
async fn send(
    address: std::net::SocketAddr,
    head: &str,
    authorization: Option<&str>,
) -> (u16, serde_json::Value, Vec<String>) {
    let socket = connect(address).await;
    send_on_socket(socket, head, authorization).await
}

async fn connect(address: std::net::SocketAddr) -> TcpStream {
    // macOS resets a connection that finds 128 others waiting to be accepted.
    // The relay has not seen it, so it may be opened again.
    timeout(BUDGET, async {
        loop {
            match TcpStream::connect(address).await {
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                opened => break opened.expect("connect"),
            }
        }
    })
    .await
    .expect("accepted in time")
}

async fn send_on_socket(
    mut socket: TcpStream,
    head: &str,
    authorization: Option<&str>,
) -> (u16, serde_json::Value, Vec<String>) {
    let mut request = format!("{head}Host: 127.0.0.1\r\nConnection: close\r\n");
    if head.contains("Upgrade: websocket") {
        request = format!("{head}Host: 127.0.0.1\r\n");
    }
    if let Some(value) = authorization {
        request.push_str(&format!("Authorization: {value}\r\n"));
    }
    request.push_str("\r\n");
    if head.contains("Content-Length: 2") {
        request.push_str("{}");
    }
    socket.write_all(request.as_bytes()).await.expect("write");
    timeout(BUDGET, async {
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let read = socket.read(&mut byte).await.expect("read head");
            assert_eq!(read, 1, "closed before answering");
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).expect("UTF-8 head");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("status");
        let challenges = head
            .lines()
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("www-authenticate")
                    .then(|| value.trim().to_owned())
            })
            .collect();
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        let mut body = vec![0_u8; length];
        socket.read_exact(&mut body).await.expect("read body");
        let body = if body.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&body).expect("JSON body")
        };
        (status, body, challenges)
    })
    .await
    .expect("answered in time")
}

/// The code and message of either body shape.
fn code_and_message(body: &serde_json::Value) -> (String, String) {
    let detail = body.get("error").unwrap_or(body);
    (
        detail["code"].as_str().unwrap_or_default().to_owned(),
        detail["message"].as_str().unwrap_or_default().to_owned(),
    )
}

#[tokio::test]
async fn every_route_gives_each_refusal_cause_one_status_and_one_truthful_message() {
    // The subscriber is process-global, not thread-scoped: a scoped one lost
    // events to callsite-interest caching when other tests in this binary had
    // already hit the same callsites on threads with no subscriber.  No other
    // test in the crate installs one.  Lines from concurrent tests may land in
    // the buffer too, so each check below looks for the exact route, stage
    // and status triple among the lines its own request produced, and the
    // unit tests that call the same functions use a route label no request
    // here uses.
    let (writer, mut captured) = CapturedLog::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(writer)
        .with_ansi(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .expect("no other test in this crate installs a global subscriber");
    let (address, signer) = start().await;

    let garbage = "Bearer not-a-jwt";
    let unknown = format!(
        "Bearer {}",
        signer.token(
            "consumer-refusal-stranger",
            300,
            "echo:invoke http:invoke fs:connect"
        )
    );
    let expired = format!(
        "Bearer {}",
        signer.token(KNOWN_SUBJECT, -600, "echo:invoke http:invoke fs:connect")
    );
    let unscoped = format!(
        "Bearer {}",
        signer.token(KNOWN_SUBJECT, 300, "devices:read")
    );
    // An unknown consumer whose token also lacks the scope is refused as an
    // unknown consumer (`401`), never told its token is fine (`403`): the
    // verifier checks scope only after the identity lookup.
    let unknown_unscoped = format!(
        "Bearer {}",
        signer.token("consumer-refusal-stranger", 300, "devices:read")
    );
    // (label, Authorization, expected status, expected message, stage)
    let causes: [(&str, Option<&str>, u16, &str, &str); 6] = [
        ("no token", None, 401, MISSING_MESSAGE, "bearer"),
        (
            "unknown sub without the scope",
            Some(&unknown_unscoped),
            401,
            CONSUMER_TOKEN_REFUSED,
            "identity",
        ),
        (
            "garbage token",
            Some(garbage),
            401,
            CONSUMER_TOKEN_REFUSED,
            "token",
        ),
        (
            "unknown sub",
            Some(&unknown),
            401,
            CONSUMER_TOKEN_REFUSED,
            "identity",
        ),
        (
            "expired",
            Some(&expired),
            401,
            CONSUMER_TOKEN_REFUSED,
            "claims",
        ),
        ("wrong scope", Some(&unscoped), 403, SCOPE_MESSAGE, "scope"),
    ];
    let mut all_logs = String::new();
    for (cause, authorization, status, message, stage) in causes {
        for (route, head) in routes() {
            // Discovery asks for no route scope: a token lacking one is fine.
            if matches!(route, "devices" | "services") && cause == "wrong scope" {
                continue;
            }
            captured.clear();
            let (got, body, challenges) = send(address, &head, authorization).await;
            let (code, got_message) = code_and_message(&body);
            assert_eq!(got, status, "{route}/{cause}: {body}");
            assert_eq!(got_message, message, "{route}/{cause}: {body}");
            let expected_code = match (route, status) {
                ("fs" | "fs-upgrade", 401) => "UNAUTHENTICATED",
                ("fs" | "fs-upgrade", _) => "ACCESS_DENIED",
                (_, 401) => "UNAUTHORIZED",
                _ => "FORBIDDEN",
            };
            assert_eq!(code, expected_code, "{route}/{cause}: {body}");
            let error = match cause {
                "no token" => None,
                "wrong scope" => Some("insufficient_scope"),
                _ => Some("invalid_token"),
            };
            let mut parameters = Vec::new();
            if let Some(error) = error {
                parameters.push(format!("error=\"{error}\""));
            }
            if route == "http-forward" {
                let path = head.split_whitespace().nth(1).expect("resource path");
                parameters.push(format!(
                    "resource_metadata=\"https://127.0.0.1/.well-known/oauth-protected-resource{path}\""
                ));
                parameters.push("scope=\"http:invoke\"".to_owned());
            }
            let expected_challenge = if parameters.is_empty() {
                "Bearer".to_owned()
            } else {
                format!("Bearer {}", parameters.join(", "))
            };
            assert_eq!(challenges, [expected_challenge], "{route}/{cause}");
            if matches!(route, "fs" | "fs-upgrade") {
                assert!(body.get("execution").is_none(), "FS contract: {body}");
                assert!(body["error"]["requestId"].is_string());
            } else {
                assert_eq!(body["execution"], "not_dispatched");
            }
            let logs = captured.text();
            let log_route = if route == "fs-upgrade" { "fs" } else { route };
            assert!(
                logs.lines()
                    .any(|line| line.contains("consumer request refused")
                        && line.contains(&format!("route=\"{log_route}\""))
                        && line.contains(&format!("stage=\"{stage}\""))
                        && line.contains(&format!("status={status}"))),
                "{route}/{cause}: no refusal line naming route, stage and status in {logs}"
            );
            all_logs.push_str(&logs);
        }
    }
    // M6-C52: payload-free and credential-free -- no token, and no part of
    // one, in anything the relay logged for any of the requests above.
    let logs = all_logs;
    for token in [&unknown, &expired, &unscoped, &unknown_unscoped] {
        let token = token.trim_start_matches("Bearer ");
        for part in token.split('.') {
            assert!(!logs.contains(part), "a token segment reached the log");
        }
    }
    assert!(!logs.contains("not-a-jwt"));

    // Review of M6-C52: the credential stages are reachable with no
    // credential at all, so a flood of them is rate limited per stage.  Sixty
    // requests with no token are each refused, and at most the limiter's
    // burst of lines is written for the `bearer` stage in its window (some of
    // which the loop above already used).
    captured.clear();
    for _ in 0..60 {
        let (status, _, _) = send(address, "GET /v1/devices HTTP/1.1\r\n", None).await;
        assert_eq!(status, 401);
    }
    let flood = captured.text();
    let bearer_lines = flood
        .lines()
        .filter(|line| {
            line.contains("consumer request refused") && line.contains("stage=\"bearer\"")
        })
        .count();
    assert!(
        bearer_lines <= tunnel_transport::log_limit::DEFAULT_REFUSAL_LOG_BURST as usize,
        "{bearer_lines} bearer-stage lines for 60 unauthenticated requests"
    );
    assert!(
        !logs.contains("consumer-refusal-stranger"),
        "claims are not logged"
    );

    // A valid credential that reaches discovery or export resolution is not
    // challenged merely because the requested device/service is absent.
    let valid = format!(
        "Bearer {}",
        signer.token(KNOWN_SUBJECT, 300, "echo:invoke http:invoke fs:connect")
    );
    for (route, head) in routes() {
        let (status, _, challenges) = send(address, &head, Some(&valid)).await;
        assert_eq!(
            status,
            if route == "devices" { 200 } else { 404 },
            "{route}"
        );
        assert!(challenges.is_empty(), "{route}: {challenges:?}");
    }

    // A device socket's 401 describes mTLS, not the consumer Bearer scheme.
    for (path, protocol) in [
        ("control", super::CONTROL_SUBPROTOCOL),
        ("data", super::DATA_SUBPROTOCOL),
    ] {
        let head = format!(
            "GET /v1/tunnel/{path} HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Protocol: {protocol}\r\n"
        );
        let (status, body, challenges) = send(address, &head, None).await;
        assert_eq!(status, 401, "{path}: {body}");
        assert_eq!(body["code"], "DEVICE_MTLS_REQUIRED");
        assert!(challenges.is_empty(), "{path}: {challenges:?}");
    }
    let _ = std::io::stderr().flush();
    a_request_without_a_valid_token_takes_no_place_on_the_relay().await;
    new_callers_are_never_refused_for_the_number_of_checks().await;
}

/// Review of M6-C53: a verifier configuration fault is the relay's, not the
/// consumer's, so it is `503`, never a `401` that blames the token.
#[test]
fn a_verifier_configuration_fault_is_unavailable_not_a_refused_token() {
    let refusal =
        super::classify_caller_refusal(&tunnel_catalog::OidcError::InvalidConfiguration.into());
    assert_eq!(refusal.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert_ne!(refusal.message, CONSUMER_TOKEN_REFUSED);
}

/// The OIDC adapter and catalog errors share one classifier. Only the
/// operator gets a diagnostic stage, even for an unrecognized signing key.
#[test]
fn oidc_refusals_preserve_the_stage_without_disclosing_the_cause() {
    use tunnel_catalog::{CallerAuthError, OidcError};

    for (error, stage) in [
        (OidcError::InvalidToken, "token"),
        (OidcError::DisallowedAlgorithm, "algorithm"),
        (OidcError::MissingKeyId, "kid"),
        (OidcError::UnknownKey, "kid"),
        (OidcError::ClaimsRejected, "claims"),
    ] {
        let error = CallerAuthError::Verification(error.into());
        let refusal = super::classify_caller_refusal(&error);
        assert_eq!(refusal.stage, stage);
        assert_eq!(refusal.status, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(refusal.message, CONSUMER_TOKEN_REFUSED);
        assert_eq!(refusal.challenge, Some("Bearer error=\"invalid_token\""));
    }
}

/// Review of M6-C52: the limiter the relay's credential-stage lines go
/// through admits its burst per stage and no more, and stages are separate.
#[test]
fn credential_stage_refusal_lines_are_rate_limited_per_stage() {
    let limiter = tunnel_transport::log_limit::RefusalLogLimiter::new(4, Duration::from_secs(60));
    let bearer = super::classify_caller_refusal(&tunnel_catalog::OidcError::MissingBearer.into());
    let token = super::classify_caller_refusal(&tunnel_catalog::OidcError::InvalidToken.into());
    let written = (0..200)
        .filter(|_| super::log_consumer_refusal_with(&limiter, "unit", &bearer))
        .count();
    assert_eq!(written, 4);
    assert!(super::log_consumer_refusal_with(&limiter, "unit", &token));
}

/// A relay with no place left still tells a request without a valid token so.
/// It means that such a request never takes a place, and never stands in line
/// for one: only a caller whose token is signed is told that the relay is full.
///
/// It runs at the end of the test above, not beside it: refusal lines are
/// limited for the whole process, and that test reads each of its own.
async fn a_request_without_a_valid_token_takes_no_place_on_the_relay() {
    let (address, signer) = start_with(RelayLimits {
        max_pending_operations: 0,
        max_waiting_calls: 0,
        ..RelayLimits::default()
    })
    .await;
    let bearer = |subject, expires_in| {
        format!(
            "Bearer {}",
            signer.token(subject, expires_in, "echo:invoke http:invoke fs:connect")
        )
    };
    let known = bearer(KNOWN_SUBJECT, 300);
    let expired = bearer(KNOWN_SUBJECT, -600);
    let mut forged = known.clone().into_bytes();
    let middle = forged.len() - 20;
    forged[middle] = if forged[middle] == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).expect("ASCII token");
    for (route, head) in routes() {
        for (cause, authorization) in [
            ("no token", None),
            ("garbage", Some("Bearer not-a-jwt")),
            ("forged", Some(forged.as_str())),
            ("expired", Some(expired.as_str())),
        ] {
            let (status, body, challenges) = send(address, &head, authorization).await;
            assert_eq!(status, 401, "{route}/{cause}: {body}");
            assert_eq!(challenges.len(), 1, "{route}/{cause}: {challenges:?}");
        }
        // Twice: the second time this token is remembered.
        for _ in 0..2 {
            let (status, body, challenges) = send(address, &head, Some(&known)).await;
            let (code, _) = code_and_message(&body);
            assert_eq!(status, 429, "{route}: {body}");
            assert!(
                matches!(code.as_str(), "ADMISSION_LIMIT" | "RESOURCE_EXHAUSTED"),
                "{route}: {body}"
            );
            assert!(challenges.is_empty(), "{route}: {challenges:?}");
        }
    }
}

/// Many callers the relay has never seen come at once, with forged tokens
/// among them. Each valid one is known at once: none is turned away for what
/// the others cost.
///
/// It runs at the end of the first test too: its 300 forged tokens use up the
/// refusal lines that the test reads.
async fn new_callers_are_never_refused_for_the_number_of_checks() {
    let (address, signer) = start_with(RelayLimits {
        max_pending_operations: 4_096,
        ..RelayLimits::default()
    })
    .await;
    let head = "GET /v1/devices HTTP/1.1\r\n";
    let mut calls = tokio::task::JoinSet::new();
    // On macOS, kern.ipc.somaxconn is 128. A 900-way burst of TCP handshakes
    // can overflow that OS accept queue before Axum sees any HTTP request.
    // Limit connection setup, hold all 900 connected sockets, then release
    // every request together so the verifier and admission checks still see
    // the complete concurrent caller burst.
    let connect_slots = Arc::new(Semaphore::new(MAX_SIMULTANEOUS_CONNECTS));
    let mut connecting = tokio::task::JoinSet::new();
    for _ in 0..CALLER_COUNT {
        let connect_slots = connect_slots.clone();
        connecting.spawn(async move {
            let _connect_slot = connect_slots
                .acquire_owned()
                .await
                .expect("connection gate remains open");
            connect(address).await
        });
    }
    let mut sockets = Vec::with_capacity(CALLER_COUNT);
    while let Some(socket) = connecting.join_next().await {
        sockets.push(socket.expect("caller connected before sending its request"));
    }
    assert_eq!(sockets.len(), CALLER_COUNT);

    let request_barrier = Arc::new(Barrier::new(CALLER_COUNT));
    for call in 0..CALLER_COUNT {
        // Every token is new: they differ in their expiry.
        let expires_in = 300 + i64::try_from(call).expect("caller count fits token expiry");
        let mut token = signer.token(KNOWN_SUBJECT, expires_in, "devices:read");
        let forged = call % 3 == 0;
        if forged {
            token.replace_range(token.len() - 8.., "AAAAAAAA");
        }
        let socket = sockets.pop().expect("one socket per caller");
        let request_barrier = request_barrier.clone();
        calls.spawn(async move {
            request_barrier.wait().await;
            let authorization = format!("Bearer {token}");
            let (status, body, _) = send_on_socket(socket, head, Some(&authorization)).await;
            assert_eq!(status, if forged { 401 } else { 200 }, "{body}");
        });
    }
    while let Some(call) = calls.join_next().await {
        call.expect("the right answer");
    }
}
