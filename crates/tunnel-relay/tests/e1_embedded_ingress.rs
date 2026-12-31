//! Task row E1-05: a relay with no public listener, served by its host.
//!
//! The host terminates TLS and owns the listener.  It hands each upgrade
//! connection to [`EmbeddedIngress::serve_io`] as a byte stream and each
//! plain request to [`EmbeddedIngress::router`] as a tower service.  These
//! tests are the host: an in-memory duplex stands in for the socket it would
//! pipe, and no stream carries a TLS identity.
//!
//! One relay, the memory catalog and no peer listener.  The cluster start
//! with the peer listener is exercised by the three-instance harness
//! (E1-10), not here.
//!
//! Every certificate and key is generated at test time.

use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{io::DuplexStream, task::JoinHandle, time::timeout};
use tokio_tungstenite::{
    WebSocketStream, client_async,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};
use tower::ServiceExt;
use tunnel_catalog::{
    ApprovedJwk, Catalog, CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec,
    MembershipRecord, MembershipRole, MemoryCatalog, OidcConfig, OidcVerifier, PermissionSet,
    PrincipalIdentity, ServiceSpec, TenantRecord, UserRecord,
};
use tunnel_protocol::{
    ControlMessage, Hello, decode_control,
    device_proof::MAX_DEVICE_PROOF_MESSAGE_BYTES,
    device_proof::{
        CONTROL_KEY_PROOF_SUBPROTOCOL, DATA_KEY_PROOF_SUBPROTOCOL, DeviceProof, DeviceProofMessage,
        DeviceProofRole, DeviceProofTranscript, decode_device_proof_message,
        encode_device_proof_message,
    },
    encode_control,
};
use tunnel_relay::{
    DeviceKeyProofConfig, EmbeddedIngress, EmbeddedOptions, EmbeddedServeError,
    HttpForwardServeConfig, HttpProxyMount, ListenerSocketOptions, Relay, RelayOptions,
    RunningRelay,
};
use tunnel_transport::{sign_key_proof, spki_sha256_from_der};
use uuid::Uuid;

const HOSTNAME: &str = "relay.example.test";
const PREFIX: &str = "/tunnel";
const BUDGET: Duration = Duration::from_secs(5);
const MAJOR: u16 = 1;

type Socket = WebSocketStream<DuplexStream>;

struct Device {
    device_id: Uuid,
    der: CertificateDer<'static>,
    key: KeyPair,
}

struct Fixture {
    running: RunningRelay,
    device: Device,
}

fn tenant_id() -> Uuid {
    Uuid::from_u128(0xE105_0000_0000_0000_0000_0000_0000_0001)
}

fn user_id() -> Uuid {
    Uuid::from_u128(0xE105_0000_0000_0000_0000_0000_0000_0002)
}

fn oidc() -> Arc<OidcVerifier> {
    let jwk = ApprovedJwk::from_ed25519_der("e1-05", &[0_u8; 32]).expect("test OIDC key");
    let config = OidcConfig::new("https://issuer.example", ["audience".to_owned()], vec![jwk])
        .expect("test OIDC config");
    Arc::new(OidcVerifier::new(config).expect("verifier"))
}

/// A device authority, one device certificate, and the key-proof
/// configuration that trusts the authority.
fn device_and_proof_config() -> (Device, DeviceKeyProofConfig) {
    let authority_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("authority key");
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "E1-05 device authority");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let authority = params
        .self_signed(&authority_key)
        .expect("authority certificate");

    let device_id = Uuid::new_v4();
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("device key");
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "E1-05 device");
    params.subject_alt_names.push(SanType::URI(
        format!("urn:agent-tunnel:device:{device_id}")
            .try_into()
            .expect("role URI"),
    ));
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let issuer =
        rcgen::Issuer::from_ca_cert_der(authority.der(), &authority_key).expect("authority issuer");
    let certificate = params.signed_by(&key, &issuer).expect("device certificate");
    let config = DeviceKeyProofConfig::new(authority.pem().as_bytes(), [HOSTNAME])
        .expect("key proof configuration");
    (
        Device {
            device_id,
            der: certificate.der().clone(),
            key,
        },
        config,
    )
}

async fn start(path_prefix: Option<&str>, max_connections: usize) -> Fixture {
    start_with(
        path_prefix,
        max_connections,
        ListenerSocketOptions::default(),
    )
    .await
}

/// Listener options serving one pinned `http-forward` profile.
fn http_forward_options() -> ListenerSocketOptions {
    ListenerSocketOptions {
        http_forward: Some(
            HttpForwardServeConfig {
                profiles: vec!["mcp-2026-07-28".to_owned()],
                request_body_bytes: None,
                response_body_bytes: None,
                deadline_seconds: None,
                public_url: None,
                mounts: Vec::new(),
            }
            .exports()
            .expect("a pinned profile"),
        ),
        ..ListenerSocketOptions::default()
    }
}

async fn start_with(
    path_prefix: Option<&str>,
    max_connections: usize,
    listener_options: ListenerSocketOptions,
) -> Fixture {
    let (device, device_key_proof) = device_and_proof_config();
    let now = Utc::now();
    let catalog = Arc::new(MemoryCatalog::new());
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id: tenant_id(),
                display_name: "E1-05 tenant".to_owned(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id: user_id(),
                display_name: "E1-05 owner".to_owned(),
            }],
            memberships: vec![MembershipRecord {
                tenant_id: tenant_id(),
                user_id: user_id(),
                role: MembershipRole::Member,
                active: true,
            }],
            devices: vec![FixtureDevice {
                tenant_id: tenant_id(),
                device_id: device.device_id,
                owner_user_id: user_id(),
                display_name: "E1-05 device".to_owned(),
                active: true,
                last_seen_at: Some(now),
            }],
            credentials: vec![CredentialRecord {
                tenant_id: tenant_id(),
                device_id: device.device_id,
                credential_id: Uuid::new_v4(),
                spki_fingerprint: spki_sha256_from_der(device.der.as_ref())
                    .expect("device SPKI")
                    .to_hex(),
                serial: Some("e1-05-device".to_owned()),
                not_before: now - ChronoDuration::seconds(1),
                expires_at: now + ChronoDuration::minutes(5),
                revoked_at: None,
                active: true,
            }],
            ..CatalogFixture::default()
        })
        .await
        .expect("seed catalog");
    let running = Relay::start_embedded(
        RelayOptions::new(oidc()),
        catalog,
        None,
        listener_options,
        EmbeddedOptions {
            device_key_proof,
            path_prefix: path_prefix.map(str::to_owned),
            max_connections,
            drop_request_headers: Vec::new(),
        },
    )
    .await
    .expect("embedded relay");
    Fixture { running, device }
}

fn ingress(fixture: &Fixture) -> EmbeddedIngress {
    fixture
        .running
        .embedded()
        .expect("an embedded relay exposes its ingress")
        .clone()
}

/// What the host does with one upgrade connection: hand the relay one end of
/// the bytes.  Returns the other end and the serving task.
fn hand_in(
    ingress: &EmbeddedIngress,
) -> (DuplexStream, JoinHandle<Result<(), EmbeddedServeError>>) {
    let (host_side, relay_side) = tokio::io::duplex(64 * 1024);
    let ingress = ingress.clone();
    let served = tokio::spawn(async move { ingress.serve_io(relay_side).await });
    (host_side, served)
}

async fn upgrade(
    io: DuplexStream,
    path: &str,
) -> Result<Socket, tokio_tungstenite::tungstenite::Error> {
    let mut request = format!("ws://{HOSTNAME}{path}")
        .into_client_request()
        .expect("request");
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(CONTROL_KEY_PROOF_SUBPROTOCOL),
    );
    let (socket, _response) = timeout(BUDGET, client_async(request, io))
        .await
        .expect("upgrade answered")?;
    Ok(socket)
}

async fn next(socket: &mut Socket) -> Message {
    timeout(BUDGET, socket.next())
        .await
        .expect("relay answered in time")
        .expect("socket still open")
        .expect("frame")
}

/// Complete the key proof and HELLO on a freshly upgraded control socket and
/// return the WELCOME.
async fn prove_and_register(socket: &mut Socket, device: &Device) -> tunnel_protocol::Welcome {
    prove(socket, device, DeviceProofRole::Control, None).await;
    let connector_id = device.device_id.to_string();
    let mut hello = Hello::new("hello-1", connector_id, MAJOR, 0);
    hello.features = vec!["echo".to_owned()];
    let bytes = encode_control(&ControlMessage::Hello(hello)).expect("encode HELLO");
    socket
        .send(Message::Text(
            String::from_utf8(bytes).expect("UTF-8").into(),
        ))
        .await
        .expect("send HELLO");
    match next(socket).await {
        Message::Text(text) => match decode_control(text.as_bytes()) {
            Ok(ControlMessage::Welcome(welcome)) => welcome,
            other => panic!("expected WELCOME, got {other:?}"),
        },
        other => panic!("expected WELCOME, got {other:?}"),
    }
}

/// Complete the key proof for `role` on a freshly upgraded device socket.
async fn prove(socket: &mut Socket, device: &Device, role: DeviceProofRole, ticket: Option<&str>) {
    let challenge = match next(socket).await {
        Message::Text(text) => match decode_device_proof_message(text.as_bytes()) {
            Ok(DeviceProofMessage::DeviceProofChallenge(challenge)) => challenge,
            other => panic!("expected a challenge, got {other:?}"),
        },
        other => panic!("expected a challenge, got {other:?}"),
    };
    let connector_id = device.device_id.to_string();
    let transcript = DeviceProofTranscript {
        nonce: &challenge.nonce_bytes().expect("nonce"),
        connector_id: &connector_id,
        relay_hostname: HOSTNAME,
        role,
        protocol_major: MAJOR,
        attachment_ticket: ticket,
    }
    .to_bytes();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(device.key.serialize_der()));
    let (scheme, signature) = sign_key_proof(key, &transcript).expect("sign");
    let proof = DeviceProof::new(
        "proof-1",
        challenge.message_id.clone(),
        connector_id.clone(),
        HOSTNAME,
        role,
        MAJOR,
        &[device.der.as_ref()],
        scheme,
        &signature,
    );
    let bytes =
        encode_device_proof_message(&DeviceProofMessage::DeviceProof(proof)).expect("encode");
    socket
        .send(Message::Text(
            String::from_utf8(bytes).expect("UTF-8").into(),
        ))
        .await
        .expect("send proof");
    match next(socket).await {
        Message::Text(text) => match decode_device_proof_message(text.as_bytes()) {
            Ok(DeviceProofMessage::DeviceProofAccepted(accepted)) => {
                assert_eq!(accepted.reply_to, "proof-1");
            }
            other => panic!("expected DEVICE_PROOF_ACCEPTED, got {other:?}"),
        },
        other => panic!("expected DEVICE_PROOF_ACCEPTED, got {other:?}"),
    }
}

fn refused_status(error: tokio_tungstenite::tungstenite::Error) -> u16 {
    match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => response.status().as_u16(),
        other => panic!("expected an HTTP refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_device_registers_through_a_handed_in_stream_under_the_prefix() {
    let fixture = start(Some(PREFIX), 8).await;
    let ingress = ingress(&fixture);

    let (io, _served) = hand_in(&ingress);
    let mut control = upgrade(io, "/tunnel/v1/tunnel/control")
        .await
        .expect("upgrade under the prefix");
    let welcome = prove_and_register(&mut control, &fixture.device).await;
    assert_eq!(welcome.reply_to, "hello-1");
    assert!(!welcome.attachment_ticket.is_empty());

    // The relay's routes exist only under the prefix.
    let (io, _served) = hand_in(&ingress);
    let error = upgrade(io, "/v1/tunnel/control")
        .await
        .expect_err("the unprefixed path is not the relay's");
    assert_eq!(refused_status(error), 404);
}

#[tokio::test]
async fn without_a_prefix_the_routes_are_at_the_root() {
    let fixture = start(None, 8).await;
    let (io, _served) = hand_in(&ingress(&fixture));
    let mut control = upgrade(io, "/v1/tunnel/control").await.expect("upgrade");
    let welcome = prove_and_register(&mut control, &fixture.device).await;
    assert_eq!(welcome.reply_to, "hello-1");
}

#[tokio::test]
async fn plain_requests_reach_the_router_as_a_service() {
    let fixture = start(Some(PREFIX), 8).await;
    let router = ingress(&fixture).router();
    let status = |path: &'static str| {
        let router = router.clone();
        async move {
            router
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("the router is infallible")
                .status()
        }
    };

    assert_eq!(status("/tunnel/livez").await, StatusCode::OK);
    assert_eq!(status("/tunnel/readyz").await, StatusCode::OK);
    // A consumer route, reached and refused for want of a token.
    assert_eq!(status("/tunnel/v1/devices").await, StatusCode::UNAUTHORIZED);
    // A device route without an upgrade is still the relay's own answer.
    assert_ne!(
        status("/tunnel/v1/tunnel/control").await,
        StatusCode::NOT_FOUND
    );
    // Outside the prefix nothing is the relay's.
    assert_eq!(status("/livez").await, StatusCode::NOT_FOUND);
    assert_eq!(status("/v1/devices").await, StatusCode::NOT_FOUND);
}

/// The running relay says where it is mounted and which path family outside
/// its prefix is its own, so a host need not write either a second time, and
/// those are the paths its router answers.
#[tokio::test]
async fn the_ingress_names_its_prefix_and_its_metadata_path() {
    let prefixed = start_with(Some(PREFIX), 8, http_forward_options()).await;
    let ingress_prefixed = ingress(&prefixed);
    assert_eq!(ingress_prefixed.path_prefix(), "/tunnel");
    assert_eq!(
        ingress_prefixed.protected_resource_metadata_path(),
        "/.well-known/oauth-protected-resource/tunnel"
    );
    let rooted = start_with(None, 8, http_forward_options()).await;
    let ingress_rooted = ingress(&rooted);
    assert_eq!(ingress_rooted.path_prefix(), "");
    assert_eq!(
        ingress_rooted.protected_resource_metadata_path(),
        "/.well-known/oauth-protected-resource"
    );
    // Both are the router's own mount points, not a second copy of them.
    for ingress in [ingress_prefixed, ingress_rooted] {
        let status = |path: String| {
            let router = ingress.router();
            async move {
                router
                    .oneshot(
                        Request::builder()
                            .uri(path)
                            .body(Body::empty())
                            .expect("request"),
                    )
                    .await
                    .expect("the router is infallible")
                    .status()
            }
        };
        assert_eq!(
            status(format!("{}/livez", ingress.path_prefix())).await,
            StatusCode::OK
        );
        // The metadata route is there, under the path the ingress names.
        let metadata = ingress
            .router()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "{}/v1/devices/{}/services/{}/http/mcp",
                        ingress.protected_resource_metadata_path(),
                        Uuid::new_v4(),
                        Uuid::new_v4()
                    ))
                    .header("host", HOSTNAME)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("the router is infallible");
        assert_eq!(metadata.status(), StatusCode::OK);
    }
}

/// `RunningRelay::readiness` is the decision `/readyz` answers, from the
/// running relay (`clock_offset_tests` follows the two through a fault).
#[tokio::test]
async fn the_readiness_handle_answers_what_readyz_answers() {
    let fixture = start(Some(PREFIX), 8).await;
    let readiness = fixture.running.readiness();
    let status = ingress(&fixture)
        .router()
        .oneshot(
            Request::builder()
                .uri("/tunnel/readyz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router is infallible")
        .status();
    assert_eq!(status, StatusCode::OK);
    assert!(readiness.is_ready());
}

/// The host keeps one listener open for callers, health and device routes.
/// Routers and readiness handles cloned before draining must see the change.
#[tokio::test]
async fn an_embedded_drain_closes_device_admission_and_lets_the_exit_go() {
    let fixture = start(Some(PREFIX), 8).await;
    let ingress = ingress(&fixture);
    let router = ingress.router();
    let readiness = fixture.running.readiness();
    let status = async |path: &str| {
        router
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    };
    for invalid in [Duration::ZERO, Duration::from_secs(31)] {
        assert!(fixture.running.drain_exits(invalid).await.is_err());
        assert!(readiness.is_ready());
        assert!(fixture.running.drain_progress().is_none());
    }

    let (io, _control_served) = hand_in(&ingress);
    let mut control = upgrade(io, "/tunnel/v1/tunnel/control").await.unwrap();
    let welcome = prove_and_register(&mut control, &fixture.device).await;
    let (io, _data_served) = hand_in(&ingress);
    let mut request = format!("ws://{HOSTNAME}/tunnel/v1/tunnel/data")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(DATA_KEY_PROOF_SUBPROTOCOL),
    );
    request.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}", welcome.attachment_ticket)).unwrap(),
    );
    let (mut data, _) = timeout(BUDGET, client_async(request, io))
        .await
        .unwrap()
        .unwrap();
    prove(
        &mut data,
        &fixture.device,
        DeviceProofRole::Data,
        Some(&welcome.attachment_ticket),
    )
    .await;
    let Message::Text(ready) = next(&mut control).await else {
        panic!("DATA_READY expected");
    };
    assert!(matches!(
        decode_control(ready.as_bytes()),
        Ok(ControlMessage::DataReady(_))
    ));

    let window = Duration::from_secs(2);
    let mut drain = Box::pin(fixture.running.drain_exits(window));
    tokio::select! {
        biased;
        result = &mut drain => panic!("exit still connected: {result:?}"),
        () = std::future::ready(()) => {}
    }
    assert!(!readiness.is_ready(), "first poll withdraws readiness");
    assert_eq!(
        status("/tunnel/readyz").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(status("/tunnel/livez").await, StatusCode::OK);
    assert!(fixture.running.drain_exits(window).await.is_err());
    for path in ["/tunnel/v1/tunnel/control", "/tunnel/v1/tunnel/data"] {
        let (io, _served) = hand_in(&ingress);
        assert_eq!(refused_status(upgrade(io, path).await.unwrap_err()), 503);
    }

    let report = timeout(BUDGET, drain).await.unwrap().unwrap();
    assert!(report.all_gone && report.elapsed < window);
    assert_eq!((report.idle, report.cut), (1, 0));
    let progress = fixture.running.drain_progress().unwrap();
    assert_eq!((progress.initial, progress.remaining), (1, 0));
    assert_eq!((progress.idle, progress.cut), (1, 0));
    let Message::Text(text) = next(&mut control).await else {
        panic!("LET_GO expected");
    };
    assert!(
        matches!(decode_control(text.as_bytes()), Ok(ControlMessage::Rejected(message)) if message.code == "LET_GO")
    );
    assert!(
        fixture
            .running
            .snapshot()
            .await
            .unwrap()
            .sessions
            .is_empty()
    );
    assert_eq!(status("/tunnel/livez").await, StatusCode::OK);
    assert_eq!(
        status("/tunnel/readyz").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    timeout(BUDGET, fixture.running.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert!(!readiness.is_ready());
}

#[tokio::test]
async fn abandoning_an_embedded_drain_does_not_reopen_admission() {
    let fixture = start(None, 8).await;
    let ingress = ingress(&fixture);
    {
        let mut drain = Box::pin(fixture.running.drain_exits(Duration::from_secs(1)));
        tokio::select! {
            biased;
            result = &mut drain => panic!("actor should not have run yet: {result:?}"),
            () = std::future::ready(()) => {}
        }
    }
    assert!(!fixture.running.readiness().is_ready());
    assert!(
        fixture
            .running
            .drain_exits(Duration::from_secs(1))
            .await
            .is_err()
    );
    let (io, _served) = hand_in(&ingress);
    assert_eq!(
        refused_status(upgrade(io, "/v1/tunnel/control").await.unwrap_err()),
        503
    );
    timeout(BUDGET, fixture.running.shutdown())
        .await
        .unwrap()
        .unwrap();
}

/// A relay serving `http-forward` exports, with one service of `profile`, a
/// grant for it and a consumer token the relay accepts.
struct ForwardFixture {
    fixture: Fixture,
    token: String,
    /// The export's public path under the prefix, without the export's own
    /// path (`/mcp`, `/acp`).
    route: String,
}

const FORWARD_ISSUER: &str = "https://issuer.example";
const FORWARD_AUDIENCE: &str = "audience";
const FORWARD_SUBJECT: &str = "e1-forward-consumer";

#[derive(serde::Serialize)]
struct ForwardClaims {
    iss: &'static str,
    sub: &'static str,
    aud: &'static str,
    exp: i64,
    scope: &'static str,
}

struct OriginalPathVerifier {
    expected: String,
    observed: Arc<OnceLock<String>>,
}

impl tunnel_catalog::CallerIdentityProvider for OriginalPathVerifier {
    fn verify<'a>(
        &'a self,
        request: tunnel_catalog::CallerVerificationRequest<'a>,
    ) -> tunnel_catalog::CallerVerificationFuture<'a> {
        Box::pin(async move {
            let path = request
                .context
                .original_path
                .ok_or(tunnel_catalog::CallerVerificationError::Rejected)?;
            let _ = self.observed.set(path.to_owned());
            if path != self.expected
                || request.context.route != tunnel_catalog::CallerRoute::HttpForward
                || request.context.operation != tunnel_relay::HTTP_FORWARD_OPERATION
                || request.credentials.authorization.is_none()
            {
                return Err(tunnel_catalog::CallerVerificationError::Rejected);
            }
            let actor = tunnel_catalog::CallerPrincipal::new(
                tunnel_catalog::CallerKind::User,
                FORWARD_ISSUER,
                FORWARD_SUBJECT,
            )
            .map_err(|_| tunnel_catalog::CallerVerificationError::Rejected)?;
            tunnel_catalog::VerifiedCallerContext::new(
                actor,
                None,
                [tunnel_relay::HTTP_FORWARD_OPERATION.to_owned()].into(),
                Utc::now() + ChronoDuration::minutes(1),
            )
            .map_err(|_| tunnel_catalog::CallerVerificationError::Rejected)
        })
    }
}

async fn start_http_forward(profile: &str, drop_request_headers: &[&str]) -> ForwardFixture {
    start_http_forward_with_options(profile, drop_request_headers, RelayOptions::new).await
}

async fn start_http_forward_with_options(
    profile: &str,
    drop_request_headers: &[&str],
    options: impl FnOnce(Arc<OidcVerifier>) -> RelayOptions,
) -> ForwardFixture {
    start_http_forward_with_options_and_mount(profile, drop_request_headers, options, None, None)
        .await
}

async fn start_http_forward_with_options_and_mount(
    profile: &str,
    drop_request_headers: &[&str],
    options: impl FnOnce(Arc<OidcVerifier>) -> RelayOptions,
    mount_path_prefix: Option<&str>,
    mount_caller_auth: Option<Arc<tunnel_catalog::CallerAuth>>,
) -> ForwardFixture {
    let signing = KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("OIDC signing key");
    let jwk = ApprovedJwk::from_ed25519_der("e1-forward", signing.public_key_raw())
        .expect("OIDC verification key");
    let config = OidcConfig::new(FORWARD_ISSUER, [FORWARD_AUDIENCE.to_owned()], vec![jwk])
        .expect("OIDC config");
    let verifier = Arc::new(OidcVerifier::new(config).expect("verifier"));
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
    header.kid = Some("e1-forward".to_owned());
    let token = jsonwebtoken::encode(
        &header,
        &ForwardClaims {
            iss: FORWARD_ISSUER,
            sub: FORWARD_SUBJECT,
            aud: FORWARD_AUDIENCE,
            exp: Utc::now().timestamp() + 60,
            scope: tunnel_relay::HTTP_FORWARD_OPERATION,
        },
        &jsonwebtoken::EncodingKey::from_ed_der(signing.serialized_der()),
    )
    .expect("consumer token");
    start_http_forward_fixture(
        profile,
        drop_request_headers,
        verifier,
        token,
        options,
        mount_path_prefix,
        mount_caller_auth,
    )
    .await
}

async fn start_http_forward_with_verifier(
    profile: &str,
    drop_request_headers: &[&str],
    verifier: Arc<OidcVerifier>,
    token: String,
) -> ForwardFixture {
    start_http_forward_fixture(
        profile,
        drop_request_headers,
        verifier,
        token,
        RelayOptions::new,
        None,
        None,
    )
    .await
}

async fn start_http_forward_fixture(
    profile: &str,
    drop_request_headers: &[&str],
    verifier: Arc<OidcVerifier>,
    token: String,
    options: impl FnOnce(Arc<OidcVerifier>) -> RelayOptions,
    mount_path_prefix: Option<&str>,
    mount_caller_auth: Option<Arc<tunnel_catalog::CallerAuth>>,
) -> ForwardFixture {
    let (device, device_key_proof) = device_and_proof_config();
    let service_id = Uuid::new_v4();
    let now = Utc::now();
    let catalog = Arc::new(MemoryCatalog::new());
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id: tenant_id(),
                display_name: "E1 forward tenant".to_owned(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id: user_id(),
                display_name: "E1 forward owner".to_owned(),
            }],
            identities: vec![PrincipalIdentity {
                issuer: FORWARD_ISSUER.to_owned(),
                subject: FORWARD_SUBJECT.to_owned(),
                user_id: user_id(),
            }],
            memberships: vec![MembershipRecord {
                tenant_id: tenant_id(),
                user_id: user_id(),
                role: MembershipRole::Member,
                active: true,
            }],
            devices: vec![FixtureDevice {
                tenant_id: tenant_id(),
                device_id: device.device_id,
                owner_user_id: user_id(),
                display_name: "E1 forward device".to_owned(),
                active: true,
                last_seen_at: Some(now),
            }],
            services: vec![ServiceSpec {
                tenant_id: tenant_id(),
                device_id: device.device_id,
                service_id,
                service_type: tunnel_relay::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
                display_name: "E1 forward export".to_owned(),
                capabilities: serde_json::json!({
                    tunnel_relay::HTTP_FORWARD_PROFILE_CAPABILITY: profile,
                }),
                version: 1,
                active: true,
            }],
            grants: vec![GrantSpec {
                tenant_id: tenant_id(),
                principal_id: user_id(),
                device_id: device.device_id,
                service_id,
                permissions: PermissionSet {
                    operations: std::collections::BTreeSet::from([
                        tunnel_relay::HTTP_FORWARD_OPERATION.to_owned(),
                    ]),
                },
                constraints: serde_json::json!({}),
                expires_at: Some(now + ChronoDuration::minutes(5)),
                active: true,
            }],
            ..CatalogFixture::default()
        })
        .await
        .expect("seed catalog");
    let running = Relay::start_embedded(
        options(verifier),
        catalog,
        None,
        ListenerSocketOptions {
            http_forward: Some({
                let mut exports = HttpForwardServeConfig {
                    profiles: vec![profile.to_owned()],
                    request_body_bytes: None,
                    response_body_bytes: None,
                    deadline_seconds: None,
                    public_url: None,
                    mounts: Vec::new(),
                }
                .exports()
                .expect("a pinned profile");
                if let Some(path_prefix) = mount_path_prefix {
                    let mount = HttpProxyMount::new(path_prefix, device.device_id, service_id)
                        .expect("safe fixed proxy mount");
                    let mount = match mount_caller_auth {
                        Some(auth) => mount.with_caller_auth(auth),
                        None => mount,
                    };
                    exports = exports
                        .with_proxy_mount(mount)
                        .expect("fixed proxy mount belongs to proxy profile");
                }
                exports
            }),
            ..ListenerSocketOptions::default()
        },
        EmbeddedOptions {
            device_key_proof,
            path_prefix: Some(PREFIX.to_owned()),
            max_connections: 8,
            drop_request_headers: drop_request_headers
                .iter()
                .map(|name| (*name).to_owned())
                .collect(),
        },
    )
    .await
    .expect("embedded relay");
    let route = mount_path_prefix.map_or_else(
        || {
            format!(
                "{PREFIX}/v1/devices/{}/services/{service_id}/http",
                device.device_id
            )
        },
        |prefix| format!("{PREFIX}{prefix}"),
    );
    ForwardFixture {
        fixture: Fixture { running, device },
        token,
        route,
    }
}

/// Exercise the same extension boundary an embedding host uses, including
/// routing under a prefix and identity resolution in the tenant catalog.
#[tokio::test]
async fn trusted_host_discovery_accepts_only_a_typed_context_for_a_catalog_member() {
    use tunnel_catalog::{
        CallerAuth, CallerAuthPolicy, CallerKind, CallerPrincipal, CallerRoute, DeviceSummary,
        TrustedCallerContext, VerifiedCallerContext as VerifiedCaller,
    };

    let host = start_http_forward_with_options("mcp-2026-07-28", &[], |oidc| {
        let policy = CallerAuthPolicy::trusted_context_only([CallerKind::User].into())
            .with_actor_issuer_namespaces([FORWARD_ISSUER.to_owned()])
            .with_principal_issuer_namespaces([FORWARD_ISSUER.to_owned()])
            .with_required_permissions(["inventory:read".to_owned()]);
        let auth = CallerAuth::oidc(oidc)
            .expect("default OIDC policy")
            .with_route_policy(CallerRoute::Discovery, policy)
            .expect("host discovery policy");
        RelayOptions::new_with_caller_auth(Arc::new(auth))
    })
    .await;
    let router = ingress(&host.fixture).router();
    let discover = |request: axum::http::request::Builder| {
        let router = router.clone();
        async move {
            let request = request
                .uri("/tunnel/v1/devices")
                .body(Body::empty())
                .expect("discovery request");
            router
                .oneshot(request)
                .await
                .expect("infallible embedded router")
        }
    };
    let verified = |subject: &str, permission: &str| {
        let actor = CallerPrincipal::new(CallerKind::User, FORWARD_ISSUER, subject).expect("user");
        let caller = VerifiedCaller::new(
            actor,
            None,
            [permission.to_owned()].into(),
            Utc::now() + ChronoDuration::minutes(1),
        )
        .expect("verified caller");
        Request::builder().extension(TrustedCallerContext::new(caller).expect("host context"))
    };
    let member = || verified(FORWARD_SUBJECT, "inventory:read");
    let response = discover(member()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .expect("bounded response");
    let devices: Vec<DeviceSummary> = serde_json::from_slice(&bytes).expect("device list");
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].device_id, host.fixture.device.device_id);
    assert_eq!(devices[0].tenant_id, tenant_id());

    // A different request on this router must supply its own trusted value.
    let asserted = Request::builder().header("x-authenticated-user", FORWARD_SUBJECT);
    assert_eq!(
        discover(asserted).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let bearer = format!("Bearer {}", host.token);
    for request in [
        Request::builder().header("authorization", bearer.as_str()),
        member().header("authorization", bearer.as_str()),
        member().header("user-context", "synthetic"),
        verified("unprovisioned", "inventory:read"),
    ] {
        assert_eq!(discover(request).await.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        discover(verified(FORWARD_SUBJECT, "echo:invoke"))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    // The same bearer is still valid on the OIDC forwarding route. Its
    // device is provisioned but has no live socket in this fixture.
    let (status, body) = mcp_request(&host, &[]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "DEVICE_OFFLINE", "{body}");
    host.fixture.running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn fixed_proxy_mount_auth_sees_original_public_path_under_outer_prefix() {
    use tunnel_catalog::{CallerAuth, CallerAuthLimits, CallerAuthPolicy, CallerKind, CallerRoute};

    let mount_path = "/internal/services/";
    let expected_path = format!("{PREFIX}{mount_path}records/item");
    let observed = Arc::new(OnceLock::new());
    let provider = Arc::new(OriginalPathVerifier {
        expected: expected_path.clone(),
        observed: Arc::clone(&observed),
    });
    let policy = CallerAuthPolicy::provider(provider)
        .with_actor_kinds([CallerKind::User].into())
        .with_actor_issuer_namespaces([FORWARD_ISSUER.to_owned()])
        .with_principal_issuer_namespaces([FORWARD_ISSUER.to_owned()])
        .with_required_permissions([tunnel_relay::HTTP_FORWARD_OPERATION.to_owned()]);
    let auth = CallerAuth::deny_by_default(CallerAuthLimits::default())
        .expect("deny-by-default caller policy")
        .with_route_policy(CallerRoute::HttpForward, policy)
        .expect("fixed mount caller route");
    let forward = start_http_forward_with_options_and_mount(
        tunnel_http_forward::proxy::PROFILE_ID,
        &[],
        RelayOptions::new,
        Some(mount_path),
        Some(Arc::new(auth)),
    )
    .await;
    let router = ingress(&forward.fixture).router();
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "{}records/item?synthetic=kept-for-origin",
                    forward.route
                ))
                .header("authorization", "Bearer synthetic-mount-token")
                .body(Body::empty())
                .expect("mounted request"),
        )
        .await
        .expect("infallible embedded router");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        observed.get().map(String::as_str),
        Some(expected_path.as_str())
    );

    let refused_override = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{}records/item", forward.route))
                .header("authorization", "Bearer synthetic-mount-token")
                .header(
                    tunnel_http_forward::proxy::SERVICE_ID,
                    Uuid::new_v4().to_string(),
                )
                .body(Body::empty())
                .expect("overridden mounted request"),
        )
        .await
        .expect("infallible embedded router");
    assert_eq!(refused_override.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        observed.get().map(String::as_str),
        Some(expected_path.as_str())
    );

    let outside_mount = router
        .oneshot(
            Request::builder()
                .uri(format!("{PREFIX}/unmounted/records"))
                .body(Body::empty())
                .expect("outside request"),
        )
        .await
        .expect("infallible embedded router");
    assert_eq!(outside_mount.status(), StatusCode::NOT_FOUND);
    forward.fixture.running.shutdown().await.expect("shutdown");
}

/// One MCP 2026-07-28 request through the embedded router, with `extra`
/// headers on top of what the profile lists.  The answer's status and its
/// JSON body.
async fn mcp_request(
    forward: &ForwardFixture,
    extra: &[(&str, &str)],
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("{}/mcp", forward.route))
        .header("host", HOSTNAME)
        .header("authorization", format!("Bearer {}", forward.token))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/list")
        .header("content-length", "2");
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    let response = timeout(
        BUDGET,
        ingress(&forward.fixture)
            .router()
            .oneshot(request.body(Body::from("{}")).expect("request")),
    )
    .await
    .expect("answered in time")
    .expect("the router is infallible");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let body = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (status, body)
}

/// What a TLS-terminating load balancer, a tracing proxy and a host
/// framework add to a request on its way to the embedded relay.  Synthetic
/// values.
const INFRASTRUCTURE_HEADERS: [(&str, &str); 7] = [
    ("x-forwarded-for", "192.0.2.10"),
    ("x-forwarded-proto", "https"),
    ("x-request-id", "5f0c1c2e-0000-4000-8000-000000000001"),
    ("via", "1.1 balancer"),
    ("forwarded", "for=192.0.2.10;proto=https"),
    (
        "traceparent",
        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
    ),
    ("tracestate", "vendor=synthetic"),
];

/// The gap: an `http-forward` route refuses any request header its profile
/// does not list, and a host behind a load balancer cannot avoid the ones
/// the balancer adds.  Each one alone makes an otherwise admitted MCP
/// request `400 HTTP_INVALID_HEAD`, named in the body.
#[tokio::test]
async fn infrastructure_headers_fail_an_mcp_request_unless_configured_dropped() {
    let strict = start_http_forward("mcp-2026-07-28", &[]).await;
    // The same request without them is past the head: no device is attached
    // here, so the relay's answer is about the device, not the request.
    let (admitted_status, admitted_body) = mcp_request(&strict, &[]).await;
    assert_ne!(admitted_status, StatusCode::BAD_REQUEST, "{admitted_body}");
    assert_ne!(admitted_status, StatusCode::UNAUTHORIZED, "{admitted_body}");
    assert_ne!(admitted_status, StatusCode::FORBIDDEN, "{admitted_body}");
    assert_ne!(admitted_status, StatusCode::NOT_FOUND, "{admitted_body}");
    for (name, value) in INFRASTRUCTURE_HEADERS {
        let (status, body) = mcp_request(&strict, &[(name, value)]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert_eq!(body["error"]["code"], "HTTP_INVALID_HEAD", "{name}: {body}");
        assert_eq!(body["error"]["header"], name, "{body}");
    }
    strict.fixture.running.shutdown().await.expect("shutdown");

    // With every one of them listed, the request with all of them is
    // answered exactly as the request without any.
    let names: Vec<&str> = INFRASTRUCTURE_HEADERS
        .iter()
        .map(|(name, _)| *name)
        .collect();
    let dropping = start_http_forward("mcp-2026-07-28", &names).await;
    let (status, body) = mcp_request(&dropping, &INFRASTRUCTURE_HEADERS).await;
    assert_eq!(
        (status, &body["code"], &body["error"]["code"]),
        (
            admitted_status,
            &admitted_body["code"],
            &admitted_body["error"]["code"]
        ),
        "{body}"
    );
    // Only the names listed are dropped: any other unlisted header is still
    // refused, and so is a browser's `origin`, which cannot be listed.
    for (name, value) in [
        ("x-envoy-attempt-count", "1"),
        ("origin", "https://app.example.test"),
    ] {
        let mut headers = INFRASTRUCTURE_HEADERS.to_vec();
        headers.push((name, value));
        let (status, body) = mcp_request(&dropping, &headers).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert_eq!(body["error"]["header"], name, "{body}");
    }
    dropping.fixture.running.shutdown().await.expect("shutdown");
}

/// The drop list is explicit and narrow: names the relay reads or decides
/// on are refused before anything starts, and so is a list that is not
/// bounded lower-case names.
#[tokio::test]
async fn a_drop_list_naming_what_the_relay_decides_on_is_refused_at_startup() {
    let many: Vec<String> = (0..33).map(|index| format!("x-drop-{index}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let long = "x".repeat(65);
    let refused: Vec<Vec<&str>> = vec![
        vec!["authorization"],
        vec!["host"],
        vec!["cookie"],
        vec!["origin"],
        vec!["accept"],
        vec!["content-type"],
        vec!["content-length"],
        vec!["mcp-method"],
        vec!["mcp-param-x"],
        vec!["last-event-id"],
        vec!["tunnel-principal-binding"],
        vec!["x-agent-tunnel-anything"],
        vec!["connection"],
        vec!["upgrade"],
        vec!["sec-websocket-protocol"],
        vec!["proxy-authorization"],
        vec!["X-Forwarded-For"],
        vec![""],
        vec!["x forwarded"],
        vec!["x-forwarded-for:"],
        vec![long.as_str()],
        vec!["x-request-id", "x-request-id"],
        many,
    ];
    for names in refused {
        let (_device, device_key_proof) = device_and_proof_config();
        let result = Relay::start_embedded(
            RelayOptions::new(oidc()),
            Arc::new(MemoryCatalog::new()),
            None,
            ListenerSocketOptions::default(),
            EmbeddedOptions {
                device_key_proof,
                path_prefix: None,
                max_connections: 8,
                drop_request_headers: names.iter().map(|name| (*name).to_owned()).collect(),
            },
        )
        .await;
        assert!(result.is_err(), "{names:?} must be refused");
    }
}

/// The gap: `acp-http-v1` admits HTTP/2 consumers only, and the request's
/// version is whatever the host hands in.  A host that builds every plain
/// request as HTTP/1.1 gets `501 HTTP_UNSUPPORTED_FEATURE` for ACP whatever
/// its own consumer spoke; the same request marked HTTP/2 is past the head.
#[tokio::test]
async fn an_acp_request_is_admitted_only_with_the_http_2_version_the_host_passes() {
    let forward = start_http_forward("acp-http-v1", &[]).await;
    let request = |version: axum::http::Version| {
        let router = ingress(&forward.fixture).router();
        let request = Request::builder()
            .method("POST")
            .version(version)
            .uri(format!("{}/acp", forward.route))
            .header("host", HOSTNAME)
            .header("authorization", format!("Bearer {}", forward.token))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("content-length", "2")
            .body(Body::from("{}"))
            .expect("request");
        async move {
            let response = timeout(BUDGET, router.oneshot(request))
                .await
                .expect("answered in time")
                .expect("the router is infallible");
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("body");
            let body: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
            (status, body)
        }
    };

    let (status, body) = request(axum::http::Version::HTTP_11).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{body}");
    assert_eq!(body["error"]["code"], "HTTP_UNSUPPORTED_FEATURE", "{body}");
    assert_eq!(body["error"]["execution"], "not_dispatched", "{body}");

    // Past the head: no device is attached, so the answer is about that.
    let (status, body) = request(axum::http::Version::HTTP_2).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "DEVICE_OFFLINE", "{body}");
    forward.fixture.running.shutdown().await.expect("shutdown");
}

/// An embedded relay has no metrics listener (`metrics_bind` is refused
/// beside `[embedded]`): the host serves the scrape from
/// [`RunningRelay::metrics_router`].  It is the executable's private
/// listener's router, so the same series from the same counters, and it is
/// not part of the public routes the host forwards.
#[tokio::test]
async fn the_host_can_scrape_an_embedded_relays_metrics_off_the_public_routes() {
    let fixture = start(Some(PREFIX), 8).await;
    let get = |router: axum::Router, path: &'static str| async move {
        let response = timeout(
            BUDGET,
            router.oneshot(
                Request::builder()
                    .uri(path)
                    .body(Body::empty())
                    .expect("request"),
            ),
        )
        .await
        .expect("answered in time")
        .expect("the router is infallible");
        let status = response.status();
        let content_type = response
            .headers()
            .get("content-type")
            .map(|value| value.to_str().expect("ASCII").to_owned());
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("a bounded body");
        (
            status,
            content_type,
            String::from_utf8(body.to_vec()).expect("text"),
        )
    };

    let (status, content_type, text) = get(fixture.running.metrics_router(), "/metrics").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        content_type.as_deref(),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    for series in [
        "tunnel_relay_build_info{",
        "tunnel_relay_ready ",
        "tunnel_relay_device_sessions ",
    ] {
        assert!(
            text.lines().any(|line| line.starts_with(series)),
            "{series} is missing from the scrape:\n{text}"
        );
    }
    // Nothing else is served there.
    let (status, _, _) = get(fixture.running.metrics_router(), "/").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The routes the host forwards never answer a scrape.
    let public = ingress(&fixture).router();
    for path in ["/metrics", "/tunnel/metrics", "/tunnel/v1/metrics"] {
        let (status, _, text) = get(public.clone(), path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(!text.contains("tunnel_relay_"), "{path}: {text}");
    }
    fixture.running.shutdown().await.expect("shutdown");
}

/// E1-12: RFC 9728 puts the metadata for the resource `{prefix}/v1/...` at
/// `/.well-known/oauth-protected-resource{prefix}/v1/...`, outside the
/// prefix.  The embedded router answers there, names the resource with its
/// prefix, and the challenge on the resource points at that same location.
#[tokio::test]
async fn protected_resource_metadata_is_served_at_the_origin_root_for_a_prefixed_relay() {
    let fixture = start_with(Some(PREFIX), 8, http_forward_options()).await;
    let router = ingress(&fixture).router();
    let get = |path: String| {
        let router = router.clone();
        async move {
            let response = router
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header("host", HOSTNAME)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("the router is infallible");
            let status = response.status();
            let challenge = response
                .headers()
                .get("www-authenticate")
                .map(|value| value.to_str().expect("ASCII").to_owned());
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("body");
            (status, challenge, body)
        }
    };
    let route = format!(
        "/v1/devices/{}/services/{}/http/mcp",
        Uuid::new_v4(),
        Uuid::new_v4()
    );
    let resource = format!("https://{HOSTNAME}{PREFIX}{route}");
    let metadata_path = format!("/.well-known/oauth-protected-resource{PREFIX}{route}");

    // The resource, without a token: the challenge names the root location.
    let (status, challenge, _) = get(format!("{PREFIX}{route}")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let challenge = challenge.expect("a bearer challenge");
    assert!(
        challenge.contains(&format!(
            "resource_metadata=\"https://{HOSTNAME}{metadata_path}\""
        )),
        "{challenge}"
    );

    // The location the challenge names answers, and names the same resource.
    let (status, _, body) = get(metadata_path.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let document: serde_json::Value = serde_json::from_slice(&body).expect("JSON metadata");
    assert_eq!(document["resource"], serde_json::json!(resource));

    // Only the mounted prefix is the relay's at the root: the unprefixed
    // resource does not exist, and neither does another prefix.
    for absent in [
        format!("/.well-known/oauth-protected-resource{route}"),
        format!("/.well-known/oauth-protected-resource/other{route}"),
        format!("/.well-known/oauth-protected-resource{PREFIX}"),
        format!("/.well-known/oauth-protected-resource{PREFIX}x{route}"),
    ] {
        let (status, _, _) = get(absent.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{absent}");
    }
}

/// Without a prefix nothing changes: the resource is named at the root.
#[tokio::test]
async fn an_unprefixed_embedded_relay_names_resources_at_the_root() {
    let fixture = start_with(None, 8, http_forward_options()).await;
    let route = format!(
        "/v1/devices/{}/services/{}/http/mcp",
        Uuid::new_v4(),
        Uuid::new_v4()
    );
    let response = ingress(&fixture)
        .router()
        .oneshot(
            Request::builder()
                .uri(format!("/.well-known/oauth-protected-resource{route}"))
                .header("host", HOSTNAME)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let document: serde_json::Value = serde_json::from_slice(&body).expect("JSON metadata");
    assert_eq!(
        document["resource"],
        serde_json::json!(format!("https://{HOSTNAME}{route}"))
    );
}

/// The root metadata location of a prefixed relay answers every method as
/// the unprefixed route does: `GET` and `HEAD` are served (`HEAD` with the
/// same headers and no body), and any other method, `OPTIONS` included, is
/// the route's own `405` naming the methods it allows.
#[tokio::test]
async fn the_prefixed_root_metadata_route_answers_methods_as_the_unprefixed_one_does() {
    let prefixed = start_with(Some(PREFIX), 8, http_forward_options()).await;
    let unprefixed = start_with(None, 8, http_forward_options()).await;
    let route = format!(
        "/v1/devices/{}/services/{}/http/mcp",
        Uuid::new_v4(),
        Uuid::new_v4()
    );
    let ask = |fixture: &Fixture, method: &'static str, path: String| {
        let router = ingress(fixture).router();
        async move {
            let response = router
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header("host", HOSTNAME)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("the router is infallible");
            let status = response.status();
            let header = |name: &str| {
                response
                    .headers()
                    .get(name)
                    .map(|value| value.to_str().expect("ASCII").to_owned())
            };
            let allow = header("allow");
            let content_type = header("content-type");
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("body");
            (status, allow, content_type, body.len())
        }
    };
    for method in ["GET", "HEAD", "OPTIONS", "POST", "DELETE"] {
        let at_root = ask(
            &unprefixed,
            method,
            format!("/.well-known/oauth-protected-resource{route}"),
        )
        .await;
        let under_prefix = ask(
            &prefixed,
            method,
            format!("/.well-known/oauth-protected-resource{PREFIX}{route}"),
        )
        .await;
        // The resource identifier in the metadata carries the prefix, so
        // the two `GET` bodies differ in length by exactly the prefix; every
        // other answer is the same size.
        let (status, allow, content_type, length) = under_prefix.clone();
        let expected_length = if method == "GET" {
            at_root.3 + PREFIX.len()
        } else {
            at_root.3
        };
        assert_eq!(
            (status, allow, content_type, length),
            (
                at_root.0,
                at_root.1.clone(),
                at_root.2.clone(),
                expected_length
            ),
            "{method}: unprefixed {at_root:?}, prefixed {under_prefix:?}"
        );
        match method {
            "GET" => {
                assert_eq!(status, StatusCode::OK);
                assert!(length > 0);
            }
            "HEAD" => {
                assert_eq!(status, StatusCode::OK);
                assert_eq!(length, 0, "HEAD carries no body");
            }
            _ => {
                assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
                assert_eq!(under_prefix.1.as_deref(), Some("GET,HEAD"), "{method}");
                assert!(length > 0, "{method}: the relay's typed error body");
            }
        }
    }
}

/// E1-13, owner path: an idle data socket is sent a Ping every
/// `DEVICE_CONTROL_PING_INTERVAL` by the relay that holds it, and answering
/// one changes nothing: the socket stays open, carries no other frame, and
/// the next Ping arrives on schedule.
#[tokio::test]
async fn an_idle_data_socket_is_pinged_and_a_pong_leaves_it_open() {
    const INTERVAL: Duration = tunnel_protocol::DEVICE_CONTROL_PING_INTERVAL;
    let fixture = start(Some(PREFIX), 8).await;
    let ingress = ingress(&fixture);

    let (io, _control_served) = hand_in(&ingress);
    let mut control = upgrade(io, "/tunnel/v1/tunnel/control")
        .await
        .expect("control upgrade");
    let welcome = prove_and_register(&mut control, &fixture.device).await;
    // Keep the control socket answered so its idle deadline never ends the
    // session under the data socket being measured.
    let control_drain = tokio::spawn(async move {
        while let Some(Ok(_)) = control.next().await {
            if control.flush().await.is_err() {
                break;
            }
        }
    });

    let (io, _data_served) = hand_in(&ingress);
    let mut request = format!("ws://{HOSTNAME}/tunnel/v1/tunnel/data")
        .into_client_request()
        .expect("request");
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(DATA_KEY_PROOF_SUBPROTOCOL),
    );
    request.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}", welcome.attachment_ticket)).expect("ticket"),
    );
    let (mut data, _response) = timeout(BUDGET, client_async(request, io))
        .await
        .expect("upgrade answered")
        .expect("data upgrade");
    prove(
        &mut data,
        &fixture.device,
        DeviceProofRole::Data,
        Some(&welcome.attachment_ticket),
    )
    .await;

    let attached = tokio::time::Instant::now();
    let mut pings = Vec::new();
    while pings.len() < 2 {
        let frame = timeout(INTERVAL * 2, data.next())
            .await
            .expect("a Ping within two intervals")
            .expect("the idle data socket is still open")
            .expect("frame");
        match frame {
            Message::Ping(_) => {
                pings.push(attached.elapsed());
                // tungstenite queued the Pong on read; send it now.
                data.flush().await.expect("answer the Ping");
            }
            other => panic!("an idle data socket carries only Pings, got {other:?}"),
        }
    }
    // The first Ping is one interval after the socket was admitted, not
    // sooner, and the second follows the answered first by one interval.
    let slack = Duration::from_secs(3);
    assert!(pings[0] + slack >= INTERVAL, "first Ping at {:?}", pings[0]);
    assert!(pings[0] <= INTERVAL + slack, "first Ping at {:?}", pings[0]);
    let gap = pings[1] - pings[0];
    assert!(
        gap + slack >= INTERVAL && gap <= INTERVAL + slack,
        "second Ping {gap:?} after the first"
    );
    control_drain.abort();
}

#[tokio::test]
async fn one_stream_over_the_limit_is_refused_not_queued() {
    let fixture = start(None, 1).await;
    let ingress = ingress(&fixture);

    // A stream that has sent no request yet holds the one permit.
    let (idle_io, idle) = hand_in(&ingress);
    tokio::task::yield_now().await;
    let (_io, second) = hand_in(&ingress);
    let refused = timeout(BUDGET, second)
        .await
        .expect("a refusal does not wait for a permit")
        .expect("serve task");
    assert!(matches!(refused, Err(EmbeddedServeError::ConnectionLimit)));

    // The permit returns when that stream ends.
    drop(idle_io);
    timeout(BUDGET, idle)
        .await
        .expect("the idle stream ends when its peer closes")
        .expect("serve task")
        .expect("a clean end");

    // An upgraded socket has left the HTTP phase and holds no permit, as on
    // the relay's own listeners: a second stream is served beside it.
    let (io, upgraded) = hand_in(&ingress);
    let mut control = upgrade(io, "/v1/tunnel/control").await.expect("upgrade");
    prove_and_register(&mut control, &fixture.device).await;
    timeout(BUDGET, upgraded)
        .await
        .expect("serving returns once the connection is upgraded")
        .expect("serve task")
        .expect("a clean hand-off");
    let (io, _served) = hand_in(&ingress);
    let error = upgrade(io, "/v1/missing")
        .await
        .expect_err("served, and answered by the router");
    assert_eq!(refused_status(error), 404);
    // The upgraded socket is still the relay's: it answers a ping.
    control
        .send(Message::Ping(Vec::new().into()))
        .await
        .expect("ping");
    loop {
        if matches!(next(&mut control).await, Message::Pong(_)) {
            break;
        }
    }
}

/// Plain requests the host forwards as service calls are bounded with the
/// handed-in streams, by the same permits: the limit is on what the relay is
/// serving in its HTTP phase, however it arrived.
#[tokio::test]
async fn plain_requests_share_the_connection_limit_with_streams() {
    let fixture = start(None, 2).await;
    let ingress = ingress(&fixture);
    let livez = |request: &tunnel_relay::EmbeddedRequest| {
        let router = request.router();
        async move {
            router
                .oneshot(
                    Request::builder()
                        .uri("/livez")
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("the router is infallible")
                .status()
        }
    };

    // Two requests in flight hold both permits, answered or not.
    let first = ingress.admit_request().expect("first request");
    let second = ingress.admit_request().expect("second request");
    assert_eq!(livez(&first).await, StatusCode::OK);
    assert!(matches!(
        ingress.admit_request(),
        Err(EmbeddedServeError::ConnectionLimit)
    ));
    // A stream is refused by the same limit.
    let (_io, refused) = hand_in(&ingress);
    let refused = timeout(BUDGET, refused)
        .await
        .expect("a refusal does not wait for a permit")
        .expect("serve task");
    assert!(matches!(refused, Err(EmbeddedServeError::ConnectionLimit)));

    // A request that is over returns its permit...
    drop(first);
    let third = ingress.admit_request().expect("a permit returned");
    assert_eq!(livez(&third).await, StatusCode::OK);
    drop(third);
    // ...and a stream holding one refuses a request.
    let (idle_io, idle) = hand_in(&ingress);
    tokio::task::yield_now().await;
    assert!(matches!(
        ingress.admit_request(),
        Err(EmbeddedServeError::ConnectionLimit)
    ));
    drop(idle_io);
    timeout(BUDGET, idle)
        .await
        .expect("the idle stream ends when its peer closes")
        .expect("serve task")
        .expect("a clean end");
    drop(second);

    // A relay that is shutting down admits nothing.
    timeout(BUDGET, fixture.running.shutdown())
        .await
        .expect("shutdown is bounded")
        .expect("orderly shutdown");
    assert!(matches!(
        ingress.admit_request(),
        Err(EmbeddedServeError::Shutdown)
    ));
}

/// A handed-in stream is the one upgrade request the host chose to pass on.
/// When the relay refuses that upgrade, the stream must not become an
/// HTTP/1.1 keep-alive connection: a second request written on the same
/// bytes never passed the host's own routing, authentication or limits.
#[tokio::test]
async fn a_refused_upgrade_ends_the_handed_in_stream_after_one_answer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let fixture = start(None, 1).await;
    let ingress = ingress(&fixture);
    let (mut io, served) = hand_in(&ingress);
    // An upgrade for a route the relay does not have, then a second request
    // the host never saw.
    io.write_all(
        b"GET /v1/missing HTTP/1.1\r\nHost: relay.example.test\r\nConnection: Upgrade\r\n\
          Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n\
          GET /livez HTTP/1.1\r\nHost: relay.example.test\r\n\r\n",
    )
    .await
    .expect("write both requests");

    // The relay answers once and closes the stream.
    let mut answered = Vec::new();
    let read = timeout(BUDGET, io.read_to_end(&mut answered)).await;
    let answered = String::from_utf8_lossy(&answered).into_owned();
    assert!(
        read.is_ok(),
        "the stream stayed open after the refusal; answered so far: {answered}"
    );
    assert!(answered.starts_with("HTTP/1.1 404"), "{answered}");
    assert_eq!(
        answered.matches("HTTP/1.1 ").count(),
        1,
        "the second request was answered: {answered}"
    );
    timeout(BUDGET, served)
        .await
        .expect("serving ends with the one answer")
        .expect("serve task")
        .expect("a clean end");

    // The one connection permit is back: the next stream is served, and a
    // real upgrade on it still works.
    let (io, _served) = hand_in(&ingress);
    let mut control = upgrade(io, "/v1/tunnel/control").await.expect("upgrade");
    prove_and_register(&mut control, &fixture.device).await;
}

#[tokio::test]
async fn shutdown_ends_served_streams_and_refuses_new_ones() {
    let fixture = start(None, 8).await;
    let ingress = ingress(&fixture);
    let (io, served) = hand_in(&ingress);
    let mut control = upgrade(io, "/v1/tunnel/control").await.expect("upgrade");
    prove_and_register(&mut control, &fixture.device).await;

    timeout(BUDGET, fixture.running.shutdown())
        .await
        .expect("shutdown is bounded")
        .expect("orderly shutdown");
    // The device sees its socket end.
    let ended = timeout(BUDGET, async {
        while let Some(Ok(message)) = control.next().await {
            if matches!(message, Message::Close(_)) {
                break;
            }
        }
    })
    .await;
    assert!(ended.is_ok(), "the control socket did not end on shutdown");
    drop(control);
    timeout(BUDGET, served)
        .await
        .expect("the served stream ended")
        .expect("serve task")
        .expect("a clean end");

    let (_io, late) = hand_in(&ingress);
    let refused = timeout(BUDGET, late)
        .await
        .expect("a refusal is immediate")
        .expect("serve task");
    assert!(matches!(refused, Err(EmbeddedServeError::Shutdown)));
}

#[tokio::test]
async fn invalid_embedded_options_are_refused_before_anything_starts() {
    for (prefix, max_connections) in [
        (Some("/"), 8),
        (Some("tunnel"), 8),
        (Some("/tunnel/"), 8),
        (Some("/a//b"), 8),
        (Some("/a/../b"), 8),
        (Some("/has space"), 8),
        (None, 0),
        (None, 8193),
    ] {
        let (_device, device_key_proof) = device_and_proof_config();
        let result = Relay::start_embedded(
            RelayOptions::new(oidc()),
            Arc::new(MemoryCatalog::new()),
            None,
            ListenerSocketOptions::default(),
            EmbeddedOptions {
                device_key_proof,
                path_prefix: prefix.map(str::to_owned),
                max_connections,
                drop_request_headers: Vec::new(),
            },
        )
        .await;
        assert!(
            result.is_err(),
            "prefix {prefix:?} with {max_connections} connections must be refused"
        );
    }
}

/// A `DEVICE_PROOF` may be as large as `MAX_DEVICE_PROOF_MESSAGE_BYTES`, and
/// the control socket's message limit is fixed at the upgrade, before the
/// proof.  A control limit below that bound would make the relay drop proofs
/// it should read, so an embedded relay (which always runs the key proof)
/// refuses to start with one, rather than widening the control limit behind
/// the operator's back.
#[tokio::test]
async fn a_control_limit_below_the_key_proof_bound_is_refused_at_startup() {
    let start = |max_control_bytes: usize| async move {
        let (_device, device_key_proof) = device_and_proof_config();
        let mut options = RelayOptions::new(oidc());
        options.limits.max_control_bytes = max_control_bytes;
        Relay::start_embedded(
            options,
            Arc::new(MemoryCatalog::new()),
            None,
            ListenerSocketOptions::default(),
            EmbeddedOptions {
                device_key_proof,
                path_prefix: None,
                max_connections: 8,
                drop_request_headers: Vec::new(),
            },
        )
        .await
    };
    let Err(error) = start(MAX_DEVICE_PROOF_MESSAGE_BYTES - 1).await else {
        panic!("a relay that cannot read a full key proof started");
    };
    let message = error.to_string();
    assert!(message.contains("max_control_bytes"), "{message}");
    assert!(
        message.contains(&MAX_DEVICE_PROOF_MESSAGE_BYTES.to_string()),
        "{message}"
    );
    // The bound itself is enough.
    let running = start(MAX_DEVICE_PROOF_MESSAGE_BYTES)
        .await
        .unwrap_or_else(|error| panic!("the bound itself must start: {error}"));
    running.shutdown().await.expect("shutdown");
}

/// Benchmark, not a check: what one key proof costs through a handed-in
/// stream, and whether a storm of them delays other work on the same
/// runtime.  Run with
/// `cargo test --release --locked -p tunnel-relay --test e1_embedded_ingress -- --ignored --nocapture key_proof_cost`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: prints timings, asserts nothing about them"]
async fn key_proof_cost() {
    use std::time::Instant;

    fn summary(mut micros: Vec<u128>) -> String {
        micros.sort_unstable();
        let at = |fraction: f64| {
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                clippy::cast_precision_loss
            )]
            let index = ((micros.len() - 1) as f64 * fraction) as usize;
            micros[index]
        };
        format!(
            "p50 {} us, p90 {} us, p99 {} us, max {} us (n={})",
            at(0.5),
            at(0.9),
            at(0.99),
            at(1.0),
            micros.len()
        )
    }

    async fn one_proof(ingress: &EmbeddedIngress, device: &Device) -> (u128, u128) {
        let (io, _served) = hand_in(ingress);
        let started = Instant::now();
        let mut control = upgrade(io, "/tunnel/v1/tunnel/control")
            .await
            .expect("upgrade");
        let upgraded = started.elapsed().as_micros();
        let started = Instant::now();
        prove(&mut control, device, DeviceProofRole::Control, None).await;
        (upgraded, started.elapsed().as_micros())
    }

    async fn livez_latencies(ingress: &EmbeddedIngress, count: usize) -> Vec<u128> {
        let router = ingress.router();
        let mut micros = Vec::with_capacity(count);
        for _ in 0..count {
            let started = Instant::now();
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/tunnel/livez")
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("the router is infallible");
            assert_eq!(response.status(), StatusCode::OK);
            micros.push(started.elapsed().as_micros());
            tokio::time::sleep(Duration::from_micros(200)).await;
        }
        micros
    }

    let fixture = Arc::new(start(Some(PREFIX), 256).await);
    let ingress = ingress(&fixture);

    // The device's own half, for scale: one signature.
    let transcript = [0x5a_u8; 128];
    let started = Instant::now();
    for _ in 0..200 {
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fixture.device.key.serialize_der()));
        let _ = sign_key_proof(key, &transcript).expect("sign");
    }
    println!(
        "device-side sign: {} us each",
        started.elapsed().as_micros() / 200
    );

    for _ in 0..20 {
        one_proof(&ingress, &fixture.device).await;
    }
    let mut upgrades = Vec::new();
    let mut proofs = Vec::new();
    for _ in 0..300 {
        let (upgraded, proved) = one_proof(&ingress, &fixture.device).await;
        upgrades.push(upgraded);
        proofs.push(proved);
    }
    println!("sequential upgrade:           {}", summary(upgrades));
    println!(
        "sequential proof (challenge, sign, verify, accepted): {}",
        summary(proofs)
    );

    println!(
        "livez, runtime otherwise idle:    {}",
        summary(livez_latencies(&ingress, 2000).await)
    );
    let storm = (0..32)
        .map(|_| {
            let fixture = Arc::clone(&fixture);
            let ingress = ingress.clone();
            tokio::spawn(async move {
                let mut proofs = Vec::new();
                loop {
                    proofs.push(one_proof(&ingress, &fixture.device).await.1);
                    if proofs.len() == 150 {
                        return proofs;
                    }
                }
            })
        })
        .collect::<Vec<_>>();
    let started = Instant::now();
    let during = livez_latencies(&ingress, 2000).await;
    let still_storming = storm.iter().filter(|task| !task.is_finished()).count();
    println!(
        "livez, during 32 concurrent proof loops ({still_storming} still running at the end): {}",
        summary(during)
    );
    let mut all = Vec::new();
    for task in storm {
        all.extend(task.await.expect("proof loop"));
    }
    println!(
        "32 concurrent loops: {} proofs in {:?}; each {}",
        all.len(),
        started.elapsed(),
        summary(all)
    );
}

#[tokio::test]
async fn verified_host_context_uses_the_real_http_admission_path() {
    use tunnel_catalog::{RequestCredentials, VerifiedCaller};

    // Only the host can install this extension after verifying its peer.
    #[derive(Clone)]
    struct Peer(&'static str);
    let (credentials, verifier) =
        RequestCredentials::new(FORWARD_ISSUER, FORWARD_AUDIENCE).unwrap();
    let forward =
        start_http_forward_with_verifier("mcp-2026-07-28", &[], Arc::new(verifier), String::new())
            .await;
    let router = ingress(&forward.fixture)
        .with_caller_context(credentials, |mut head| async move {
            let Peer(scope) = head
                .extensions
                .remove::<Peer>()
                .ok_or(StatusCode::UNAUTHORIZED)?;
            Ok((
                head,
                Some(VerifiedCaller::new(
                    FORWARD_SUBJECT,
                    [scope.to_owned()],
                    Utc::now() + ChronoDuration::seconds(30),
                )),
            ))
        })
        .router();
    let send = async |scope: Option<&'static str>, extra: &[(&str, &str)]| {
        let mut request = Request::builder()
            .method("POST")
            .uri(format!("{}/mcp", forward.route))
            .header("host", HOSTNAME)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2026-07-28")
            .header("mcp-method", "tools/list")
            .header("content-length", "2");
        if let Some(scope) = scope {
            request = request.extension(Peer(scope));
        }
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        timeout(
            BUDGET,
            router
                .clone()
                .oneshot(request.body(Body::from("{}")).unwrap()),
        )
        .await
        .unwrap()
        .unwrap()
        .status()
    };
    let allowed = Some(tunnel_relay::HTTP_FORWARD_OPERATION);
    assert_eq!(
        send(None, &[("x-user", FORWARD_SUBJECT)]).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(send(Some("devices:read"), &[]).await, StatusCode::FORBIDDEN);
    for name in ["authorization", "proxy-authorization", "cookie"] {
        assert_eq!(
            send(allowed, &[(name, "unexpected")]).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        send(
            allowed,
            &[("authorization", "one"), ("authorization", "two")]
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    // The request passed the admission and profile gates. No exit is attached.
    assert_eq!(send(allowed, &[]).await, StatusCode::SERVICE_UNAVAILABLE);
    forward.fixture.running.shutdown().await.unwrap();
}

#[tokio::test]
async fn custom_ticket_field_is_exclusive_and_only_for_the_data_upgrade() {
    let fixture = start(Some(PREFIX), 8).await;
    for reserved in [
        "authorization",
        "cookie",
        "x-forwarded-for",
        "X-Real-IP",
        "x-user",
        "x-other\n",
    ] {
        assert!(
            ingress(&fixture)
                .with_attachment_ticket_header(reserved)
                .is_err()
        );
    }
    const FIELD: &str = "x-example-attachment";
    // An identity installed by the host transport must not select
    // direct mTLS or bypass key proof on either embedded socket.
    let peer = tunnel_transport::leaf_identity_from_der(fixture.device.der.as_ref()).unwrap();
    let ingress = ingress(&fixture)
        .with_attachment_ticket_header(FIELD)
        .unwrap()
        .with_request_filter(move |head| {
            head.extensions.insert(peer.clone());
            Ok(())
        });
    let (io, _served) = hand_in(&ingress);
    let mut control = upgrade(io, "/tunnel/v1/tunnel/control").await.unwrap();
    let welcome = prove_and_register(&mut control, &fixture.device).await;
    let ticket = HeaderValue::from_str(&format!("Bearer {}", welcome.attachment_ticket)).unwrap();
    let connect = async |names: &[&'static str]| {
        let (io, _served) = hand_in(&ingress);
        let mut request = format!("ws://{HOSTNAME}/tunnel/v1/tunnel/data")
            .into_client_request()
            .unwrap();
        request.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_static(DATA_KEY_PROOF_SUBPROTOCOL),
        );
        for name in names {
            request.headers_mut().append(*name, ticket.clone());
        }
        timeout(BUDGET, client_async(request, io)).await.unwrap()
    };
    for names in [
        &[][..],
        &["authorization"],
        &[FIELD, FIELD],
        &[FIELD, "authorization"],
    ] {
        assert_eq!(refused_status(connect(names).await.unwrap_err()), 401);
    }
    let response = ingress
        .router()
        .oneshot(
            Request::builder()
                .uri("/tunnel/livez")
                .header(FIELD, "unexpected")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let (mut data, _) = connect(&[FIELD]).await.unwrap();
    prove(
        &mut data,
        &fixture.device,
        DeviceProofRole::Data,
        Some(&welcome.attachment_ticket),
    )
    .await;
}
