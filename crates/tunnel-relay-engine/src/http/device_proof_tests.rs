//! Task row E1-04: key proof in protocol on the device routes.
//!
//! The first group drives [`IssuedChallenge::verify`] directly, one refusal
//! per signed field.  The second group crosses the real device router on a
//! loopback socket that carries no TLS identity, which is what the relay sees
//! when TLS is terminated before it.
//!
//! Every certificate and key is generated at test time.

use std::{net::SocketAddr, sync::Arc, time::Duration, time::SystemTime};

use axum::Extension;
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{Message as ClientMessage, client::IntoClientRequest, http::HeaderValue},
};
use tunnel_catalog::{
    ApprovedJwk, Catalog, CatalogFixture, CredentialRecord, FixtureDevice, MembershipRecord,
    MembershipRole, MemoryCatalog, OidcConfig, OidcVerifier, TenantRecord, UserRecord,
};
use tunnel_protocol::{
    ControlMessage, Hello,
    device_proof::{
        CONTROL_KEY_PROOF_SUBPROTOCOL, DATA_KEY_PROOF_SUBPROTOCOL,
        DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE,
        DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON, DEVICE_PROOF_INCOMPLETE_CLOSE_CODE,
        DEVICE_PROOF_INCOMPLETE_CLOSE_REASON, DEVICE_PROOF_REJECTED_CLOSE_CODE,
        DEVICE_PROOF_REJECTED_CLOSE_REASON, DEVICE_PROOF_SOCKET_LIMIT_CLOSE_CODE,
        DEVICE_PROOF_SOCKET_LIMIT_CLOSE_REASON, DEVICE_PROOF_TIMEOUT, DeviceProof,
        DeviceProofChallenge, DeviceProofMessage, DeviceProofRole, DeviceProofTranscript,
        decode_device_proof_message, encode_device_proof_message,
    },
    rotation_control::{DataAttachmentPurpose, RotatePrepare, RotateRequest},
};
use tunnel_transport::{sign_key_proof, spki_sha256_from_der};
use uuid::Uuid;

const MAX_ROTATION_SOCKET_OVERLAP: usize = crate::actor::MAX_SCHEDULED_ROTATIONS_PREPARING;

fn device_permit(
    admission: &Arc<Semaphore>,
    role: DeviceProofRole,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    try_device_socket_permit(admission, role, MAX_ROTATION_SOCKET_OVERLAP)
}

use super::{
    DeviceKeyProofConfig, ExpectedDeviceId, IssuedChallenge, MAX_PENDING_DEVICE_PROOFS,
    ProofRefusal, identity_matches_expected_device, try_device_socket_permit,
};
use crate::{
    actor::RelayHandle,
    config::{RelayLimits, RelayOptions},
    http::{CONTROL_SUBPROTOCOL, DATA_SUBPROTOCOL},
};

const HOSTNAME: &str = "relay.example.test";
const OTHER_HOSTNAME: &str = "other.example.test";
const BUDGET: Duration = Duration::from_secs(5);
const MAJOR: u16 = crate::PROTOCOL_MAJOR as u16;

fn tenant_id() -> Uuid {
    Uuid::from_u128(0xE104_0000_0000_0000_0000_0000_0000_0001)
}

fn user_id() -> Uuid {
    Uuid::from_u128(0xE104_0000_0000_0000_0000_0000_0000_0002)
}

fn credential_id() -> Uuid {
    Uuid::from_u128(0xE104_0000_0000_0000_0000_0000_0000_0003)
}

/// A calendar day: year, month, day.
type Day = (i32, u8, u8);

struct Authority {
    certificate: rcgen::Certificate,
    key: KeyPair,
}

impl Authority {
    fn new() -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("authority key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "E1-04 device authority");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let certificate = params.self_signed(&key).expect("authority certificate");
        Self { certificate, key }
    }

    fn config(&self) -> DeviceKeyProofConfig {
        DeviceKeyProofConfig::new(self.certificate.pem().as_bytes(), [HOSTNAME])
            .expect("key proof configuration")
    }

    fn issue(&self, device_id: Uuid) -> Device {
        self.issue_valid(device_id, None)
    }

    /// A device certificate valid only inside `window` (`notBefore`,
    /// `notAfter`, each a year, month and day); `None` is rcgen's default,
    /// 1975 to 4096.
    fn issue_valid(&self, device_id: Uuid, window: Option<(Day, Day)>) -> Device {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("device key");
        let mut params = CertificateParams::default();
        if let Some(((from_year, from_month, from_day), (to_year, to_month, to_day))) = window {
            params.not_before = rcgen::date_time_ymd(from_year, from_month, from_day);
            params.not_after = rcgen::date_time_ymd(to_year, to_month, to_day);
        }
        params
            .distinguished_name
            .push(DnType::CommonName, "E1-04 device");
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:device:{device_id}")
                .try_into()
                .expect("role URI"),
        ));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let certificate = params
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(self.certificate.der(), &self.key)
                    .expect("synthetic certificate authority"),
            )
            .expect("device certificate");
        Device {
            device_id,
            der: certificate.der().clone(),
            key,
        }
    }
}

struct Device {
    device_id: Uuid,
    der: CertificateDer<'static>,
    key: KeyPair,
}

/// What a device signs.  Each field can be bent away from the truth to make
/// one refusal case.
struct Signed<'a> {
    nonce: [u8; 32],
    reply_to: String,
    hostname: &'a str,
    role: DeviceProofRole,
    protocol_major: u16,
    ticket: Option<&'a str>,
}

impl Device {
    fn connector_id(&self) -> String {
        self.device_id.to_string()
    }

    fn spki(&self) -> String {
        spki_sha256_from_der(self.der.as_ref())
            .expect("device SPKI")
            .to_hex()
    }

    fn prove(&self, signed: &Signed<'_>) -> DeviceProof {
        let transcript = DeviceProofTranscript {
            nonce: &signed.nonce,
            connector_id: &self.connector_id(),
            relay_hostname: signed.hostname,
            role: signed.role,
            protocol_major: signed.protocol_major,
            attachment_ticket: signed.ticket,
        }
        .to_bytes();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.serialize_der()));
        let (scheme, signature) = sign_key_proof(key, &transcript).expect("sign");
        DeviceProof::new(
            Uuid::new_v4().to_string(),
            signed.reply_to.clone(),
            self.connector_id(),
            signed.hostname,
            signed.role,
            signed.protocol_major,
            &[self.der.as_ref()],
            scheme,
            &signature,
        )
    }
}

fn truthful<'a>(challenge: &IssuedChallenge, role: DeviceProofRole) -> Signed<'a> {
    Signed {
        nonce: challenge.nonce,
        reply_to: challenge.message_id.clone(),
        hostname: HOSTNAME,
        role,
        protocol_major: MAJOR,
        ticket: None,
    }
}

fn issued() -> IssuedChallenge {
    IssuedChallenge::generate().expect("the system random source")
}

fn device_id() -> Uuid {
    Uuid::new_v4()
}

#[test]
fn a_truthful_control_proof_yields_the_device_identity() {
    let authority = Authority::new();
    let device = authority.issue(device_id());
    let challenge = issued();
    let proof = device.prove(&truthful(&challenge, DeviceProofRole::Control));

    let identity = challenge
        .verify(
            &authority.config(),
            DeviceProofRole::Control,
            None,
            &proof,
            SystemTime::now(),
        )
        .expect("truthful proof");

    assert_eq!(identity.role_id(), device.connector_id());
    assert_eq!(identity.spki_sha256().to_hex(), device.spki());
    // The same identity the mTLS listener would extract from this leaf.
    assert_eq!(
        identity,
        tunnel_transport::leaf_identity_from_der(device.der.as_ref()).expect("leaf identity")
    );
}

#[test]
fn an_expected_device_id_binds_the_proof_without_requiring_the_viewer_key() {
    let authority = Authority::new();
    let expected_device_id = device_id();
    let device = authority.issue(expected_device_id);
    let viewer = authority.issue(device_id());
    assert_ne!(device.spki(), viewer.spki());

    let challenge = issued();
    let proof = device.prove(&truthful(&challenge, DeviceProofRole::Control));
    let identity = challenge
        .verify(
            &authority.config(),
            DeviceProofRole::Control,
            None,
            &proof,
            SystemTime::now(),
        )
        .expect("truthful device proof");

    assert!(identity_matches_expected_device(
        &identity,
        Some(ExpectedDeviceId(expected_device_id)),
    ));
    assert!(!identity_matches_expected_device(
        &identity,
        Some(ExpectedDeviceId(device_id())),
    ));
    assert!(identity_matches_expected_device(&identity, None));
}

#[test]
fn a_truthful_data_proof_is_bound_to_its_ticket() {
    let authority = Authority::new();
    let device = authority.issue(device_id());
    let config = authority.config();

    let challenge = issued();
    let mut signed = truthful(&challenge, DeviceProofRole::Data);
    signed.ticket = Some("ticket-a");
    let proof = device.prove(&signed);
    challenge
        .verify(
            &config,
            DeviceProofRole::Data,
            Some("ticket-a"),
            &proof,
            SystemTime::now(),
        )
        .expect("ticket-bound proof");

    // The same signature shape offered with another ticket on the upgrade.
    let challenge = issued();
    let mut signed = truthful(&challenge, DeviceProofRole::Data);
    signed.ticket = Some("ticket-a");
    let proof = device.prove(&signed);
    assert_eq!(
        challenge.verify(
            &config,
            DeviceProofRole::Data,
            Some("ticket-b"),
            &proof,
            SystemTime::now(),
        ),
        Err(ProofRefusal::Unverified)
    );

    // A proof that signed no ticket at all.
    let challenge = issued();
    let proof = device.prove(&truthful(&challenge, DeviceProofRole::Data));
    assert_eq!(
        challenge.verify(
            &config,
            DeviceProofRole::Data,
            Some("ticket-a"),
            &proof,
            SystemTime::now(),
        ),
        Err(ProofRefusal::Unverified)
    );
}

#[test]
fn a_proof_made_for_another_challenge_is_refused() {
    let authority = Authority::new();
    let device = authority.issue(device_id());
    let config = authority.config();
    let first = issued();
    let recorded = device.prove(&truthful(&first, DeviceProofRole::Control));

    // Replayed verbatim on a later socket: it answers a challenge this
    // socket never issued.
    let second = issued();
    assert_eq!(
        second.verify(
            &config,
            DeviceProofRole::Control,
            None,
            &recorded,
            SystemTime::now(),
        ),
        Err(ProofRefusal::WrongChallenge)
    );

    // Replayed with `reply_to` rewritten to the new challenge: the signature
    // still covers the old nonce.
    let third = issued();
    let mut rewritten = recorded;
    rewritten.reply_to = third.message_id.clone();
    assert_eq!(
        third.verify(
            &config,
            DeviceProofRole::Control,
            None,
            &rewritten,
            SystemTime::now(),
        ),
        Err(ProofRefusal::Unverified)
    );
}

/// Every nonce byte is random.  A nonce assembled from version-4 UUIDs has
/// six fixed bits in each 16-byte half (the version nibble and the variant
/// bits), which is 244 random bits where the protocol says 256.
#[test]
fn every_nonce_bit_is_random() {
    let nonces = (0..64).map(|_| issued().nonce).collect::<Vec<_>>();
    for half in [0, 16] {
        assert!(
            nonces.iter().any(|nonce| nonce[half + 6] >> 4 != 4),
            "byte {} always carries the UUID version nibble",
            half + 6
        );
        assert!(
            nonces.iter().any(|nonce| nonce[half + 8] >> 6 != 2),
            "byte {} always carries the UUID variant bits",
            half + 8
        );
    }
}

#[test]
fn a_proof_for_another_hostname_is_refused() {
    let authority = Authority::new();
    let device = authority.issue(device_id());
    let config = authority.config();

    // Honestly made for a relay this one is not.
    let challenge = issued();
    let mut signed = truthful(&challenge, DeviceProofRole::Control);
    signed.hostname = OTHER_HOSTNAME;
    let proof = device.prove(&signed);
    assert_eq!(
        challenge.verify(
            &config,
            DeviceProofRole::Control,
            None,
            &proof,
            SystemTime::now(),
        ),
        Err(ProofRefusal::WrongHostname)
    );

    // Signed for the other relay, relabelled with this relay's hostname.
    let challenge = issued();
    let mut signed = truthful(&challenge, DeviceProofRole::Control);
    signed.hostname = OTHER_HOSTNAME;
    let mut proof = device.prove(&signed);
    proof.relay_hostname = HOSTNAME.to_owned();
    assert_eq!(
        challenge.verify(
            &config,
            DeviceProofRole::Control,
            None,
            &proof,
            SystemTime::now(),
        ),
        Err(ProofRefusal::Unverified)
    );
}

#[test]
fn a_proof_for_the_other_role_or_protocol_is_refused() {
    let authority = Authority::new();
    let device = authority.issue(device_id());
    let config = authority.config();

    let challenge = issued();
    let proof = device.prove(&truthful(&challenge, DeviceProofRole::Data));
    assert_eq!(
        challenge.verify(
            &config,
            DeviceProofRole::Control,
            None,
            &proof,
            SystemTime::now(),
        ),
        Err(ProofRefusal::WrongRole)
    );

    // Signed as a data proof, relabelled control.
    let challenge = issued();
    let mut proof = device.prove(&truthful(&challenge, DeviceProofRole::Data));
    proof.role = DeviceProofRole::Control;
    assert_eq!(
        challenge.verify(
            &config,
            DeviceProofRole::Control,
            None,
            &proof,
            SystemTime::now(),
        ),
        Err(ProofRefusal::Unverified)
    );

    let challenge = issued();
    let mut signed = truthful(&challenge, DeviceProofRole::Control);
    signed.protocol_major = MAJOR + 1;
    let proof = device.prove(&signed);
    assert_eq!(
        challenge.verify(
            &config,
            DeviceProofRole::Control,
            None,
            &proof,
            SystemTime::now(),
        ),
        Err(ProofRefusal::WrongProtocol)
    );
}

#[test]
fn a_proof_naming_another_device_or_authority_is_refused() {
    let authority = Authority::new();
    let device = authority.issue(device_id());
    let config = authority.config();

    // The certificate's device signs a transcript naming another device.
    let challenge = issued();
    let other = device_id().to_string();
    let transcript = DeviceProofTranscript {
        nonce: &challenge.nonce,
        connector_id: &other,
        relay_hostname: HOSTNAME,
        role: DeviceProofRole::Control,
        protocol_major: MAJOR,
        attachment_ticket: None,
    }
    .to_bytes();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(device.key.serialize_der()));
    let (scheme, signature) = sign_key_proof(key, &transcript).expect("sign");
    let proof = DeviceProof::new(
        "mismatch",
        challenge.message_id.clone(),
        other,
        HOSTNAME,
        DeviceProofRole::Control,
        MAJOR,
        &[device.der.as_ref()],
        scheme,
        &signature,
    );
    assert_eq!(
        challenge.verify(
            &config,
            DeviceProofRole::Control,
            None,
            &proof,
            SystemTime::now(),
        ),
        Err(ProofRefusal::DeviceMismatch)
    );

    // A device certificate from an authority this relay does not trust.
    let stranger = Authority::new().issue(device_id());
    let challenge = issued();
    let proof = stranger.prove(&truthful(&challenge, DeviceProofRole::Control));
    assert_eq!(
        challenge.verify(
            &config,
            DeviceProofRole::Control,
            None,
            &proof,
            SystemTime::now(),
        ),
        Err(ProofRefusal::Unverified)
    );
}

#[test]
fn configuration_refuses_bad_hostnames() {
    let authority = Authority::new();
    let pem = authority.certificate.pem();
    assert!(DeviceKeyProofConfig::new(pem.as_bytes(), Vec::<String>::new()).is_err());
    assert!(DeviceKeyProofConfig::new(pem.as_bytes(), ["relay.example.test:443"]).is_err());
    assert!(DeviceKeyProofConfig::new(b"not a certificate", [HOSTNAME]).is_err());
    let config =
        DeviceKeyProofConfig::new(pem.as_bytes(), ["Relay.Example.Test.", HOSTNAME]).expect("ok");
    assert_eq!(config.relay_hostnames(), [HOSTNAME.to_owned()]);
}

// ---------------------------------------------------------------------------
// The real device router, reached with no TLS identity.
// ---------------------------------------------------------------------------

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Relay {
    address: SocketAddr,
    mtls_admission: Arc<Semaphore>,
    /// The actor behind the router, for a test that puts a second set of
    /// device routes in front of the same owner.
    handle: RelayHandle,
    catalog: Arc<MemoryCatalog>,
    authority: Authority,
    device: Device,
}

fn oidc() -> Arc<OidcVerifier> {
    let jwk = ApprovedJwk::from_ed25519_der("e1-04", &[0_u8; 32]).expect("test OIDC key");
    let config = OidcConfig::new("https://issuer.example", ["audience".to_owned()], vec![jwk])
        .expect("test OIDC config");
    Arc::new(OidcVerifier::new(config).expect("verifier"))
}

/// Task row E1-24.  The control socket's message limit is fixed at the
/// upgrade and also bounds the proof, so a router that accepts key proofs
/// under a limit below the proof bound would drop every proof that large.
/// The constructor refuses it, as the embedded start does; without a key
/// proof the same limit is nobody's business but the operator's.
#[tokio::test]
async fn a_key_proof_router_refuses_a_control_limit_too_small_for_a_proof() {
    use tunnel_protocol::device_proof::MAX_DEVICE_PROOF_MESSAGE_BYTES;

    let build = |max_control_bytes: usize, key_proof: bool| {
        let limits = RelayLimits {
            max_control_bytes,
            ..RelayLimits::default()
        };
        let handle = RelayHandle::spawn(RelayOptions::new(oidc()), Arc::new(MemoryCatalog::new()));
        crate::http::device_router_with_key_proof(
            handle,
            None,
            limits,
            None,
            None,
            key_proof.then(|| Authority::new().config()),
        )
    };

    let Err(error) = build(MAX_DEVICE_PROOF_MESSAGE_BYTES - 1, true) else {
        panic!("a router that cannot read a full key proof was built");
    };
    assert!(
        matches!(error, crate::RelayError::Config(_)),
        "a configuration error: {error:?}"
    );
    let message = error.to_string();
    assert!(message.contains("max_control_bytes"), "{message}");
    assert!(
        message.contains(&MAX_DEVICE_PROOF_MESSAGE_BYTES.to_string()),
        "{message}"
    );
    assert!(
        message.contains(&(MAX_DEVICE_PROOF_MESSAGE_BYTES - 1).to_string()),
        "{message}"
    );

    // The bound itself is enough, and the rule is about key proofs only.
    assert!(build(MAX_DEVICE_PROOF_MESSAGE_BYTES, true).is_ok());
    assert!(build(MAX_DEVICE_PROOF_MESSAGE_BYTES - 1, false).is_ok());
}

/// Start a relay whose device router has no TLS identity to offer.
/// `key_proof` decides whether the profile is configured; `tls_identity`
/// stands in for the mTLS listener's extension on the unchanged path.
async fn start(key_proof: bool, tls_identity: bool) -> Relay {
    start_with(key_proof, tls_identity, RelayLimits::default()).await
}

async fn start_with(key_proof: bool, tls_identity: bool, limits: RelayLimits) -> Relay {
    start_with_expected_device(key_proof, tls_identity, limits, None, None).await
}

async fn start_with_device_policy(
    key_proof: bool,
    tls_identity: bool,
    limits: RelayLimits,
    device_id: Uuid,
    expected_device_id: Uuid,
) -> Relay {
    start_with_expected_device(
        key_proof,
        tls_identity,
        limits,
        Some(device_id),
        Some(expected_device_id),
    )
    .await
}

async fn start_with_expected_device(
    key_proof: bool,
    tls_identity: bool,
    limits: RelayLimits,
    fixture_device_id: Option<Uuid>,
    expected_device_id: Option<Uuid>,
) -> Relay {
    let authority = Authority::new();
    let device = authority.issue(fixture_device_id.unwrap_or_else(device_id));
    let now = Utc::now();
    let catalog = Arc::new(MemoryCatalog::new());
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id: tenant_id(),
                display_name: "E1-04 tenant".to_owned(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id: user_id(),
                display_name: "E1-04 owner".to_owned(),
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
                display_name: "E1-04 device".to_owned(),
                active: true,
                last_seen_at: Some(now),
            }],
            credentials: vec![CredentialRecord {
                tenant_id: tenant_id(),
                device_id: device.device_id,
                credential_id: credential_id(),
                spki_fingerprint: device.spki(),
                serial: Some("e1-04-device".to_owned()),
                not_before: now - ChronoDuration::seconds(1),
                expires_at: now + ChronoDuration::minutes(5),
                revoked_at: None,
                active: true,
            }],
            ..CatalogFixture::default()
        })
        .await
        .expect("seed catalog");
    let handle = RelayHandle::spawn(RelayOptions::new(oidc()), catalog.clone());
    if key_proof {
        crate::http::require_key_proof_control_limit(&limits)
            .expect("the test limits can read a key proof");
    }
    let (mut router, state) = crate::http::device_routes_and_state(
        handle.clone(),
        None,
        limits,
        None,
        None,
        key_proof.then(|| authority.config()),
    );
    if tls_identity {
        router = router.layer(Extension(
            tunnel_transport::leaf_identity_from_der(device.der.as_ref()).expect("leaf identity"),
        ));
    }
    if let Some(expected_device_id) = expected_device_id {
        router = router.layer(Extension(ExpectedDeviceId(expected_device_id)));
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        axum::serve(listener, router.into_make_service())
            .await
            .expect("device router");
    });
    Relay {
        address,
        mtls_admission: state.admission.clone(),
        handle,
        catalog,
        authority,
        device,
    }
}

/// Add one independently enrolled device to the in-memory authority after the
/// relay itself is listening.  This keeps the ordinary one-device fixture
/// small while allowing a capacity test to keep a healthy sibling pair live
/// during another device's rotation.
async fn seed_sibling(relay: &Relay) -> Device {
    let sibling = relay.authority.issue(device_id());
    let now = Utc::now();
    relay
        .catalog
        .seed_fixture(&CatalogFixture {
            devices: vec![FixtureDevice {
                tenant_id: tenant_id(),
                device_id: sibling.device_id,
                owner_user_id: user_id(),
                display_name: "E1-04 sibling".to_owned(),
                active: true,
                last_seen_at: Some(now),
            }],
            credentials: vec![CredentialRecord {
                tenant_id: tenant_id(),
                device_id: sibling.device_id,
                credential_id: Uuid::new_v4(),
                spki_fingerprint: sibling.spki(),
                serial: Some("e1-04-sibling".to_owned()),
                not_before: now - ChronoDuration::seconds(1),
                expires_at: now + ChronoDuration::minutes(5),
                revoked_at: None,
                active: true,
            }],
            ..CatalogFixture::default()
        })
        .await
        .expect("seed sibling");
    sibling
}

async fn open(
    relay: &Relay,
    path: &str,
    subprotocol: &str,
    ticket: Option<&str>,
) -> Result<Socket, tokio_tungstenite::tungstenite::Error> {
    open_at(relay.address, path, subprotocol, ticket).await
}

async fn open_at(
    address: SocketAddr,
    path: &str,
    subprotocol: &str,
    ticket: Option<&str>,
) -> Result<Socket, tokio_tungstenite::tungstenite::Error> {
    let mut request = format!("ws://{address}{path}")
        .into_client_request()
        .expect("request");
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(subprotocol).expect("subprotocol"),
    );
    if let Some(ticket) = ticket {
        request.headers_mut().insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {ticket}")).expect("ticket"),
        );
    }
    let (socket, response) = timeout(BUDGET, connect_async(request))
        .await
        .expect("upgrade answered")?;
    assert_eq!(
        response
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|value| value.to_str().ok()),
        Some(subprotocol),
        "the relay must select the offered profile"
    );
    Ok(socket)
}

async fn next(socket: &mut Socket) -> ClientMessage {
    timeout(BUDGET, socket.next())
        .await
        .expect("relay answered in time")
        .expect("socket still open")
        .expect("frame")
}

async fn challenge(socket: &mut Socket) -> DeviceProofChallenge {
    match next(socket).await {
        ClientMessage::Text(text) => match decode_device_proof_message(text.as_bytes()) {
            Ok(DeviceProofMessage::DeviceProofChallenge(challenge)) => challenge,
            other => panic!("expected a challenge, got {other:?}"),
        },
        other => panic!("expected a challenge, got {other:?}"),
    }
}

/// The relay's answer to a proof it accepted, naming that proof.
async fn accepted(socket: &mut Socket, proof_id: &str) {
    match next(socket).await {
        ClientMessage::Text(text) => match decode_device_proof_message(text.as_bytes()) {
            Ok(DeviceProofMessage::DeviceProofAccepted(accepted)) => {
                assert_eq!(accepted.reply_to, proof_id);
            }
            other => panic!("expected DEVICE_PROOF_ACCEPTED, got {other:?}"),
        },
        other => panic!("expected DEVICE_PROOF_ACCEPTED, got {other:?}"),
    }
}

async fn send_proof(socket: &mut Socket, proof: DeviceProof) {
    let bytes =
        encode_device_proof_message(&DeviceProofMessage::DeviceProof(proof)).expect("encode");
    socket
        .send(ClientMessage::Text(
            String::from_utf8(bytes).expect("UTF-8").into(),
        ))
        .await
        .expect("send proof");
}

fn answer<'a>(
    challenge: &DeviceProofChallenge,
    role: DeviceProofRole,
    ticket: Option<&'a str>,
) -> Signed<'a> {
    Signed {
        nonce: challenge.nonce_bytes().expect("nonce"),
        reply_to: challenge.message_id.clone(),
        hostname: HOSTNAME,
        role,
        protocol_major: MAJOR,
        ticket,
    }
}

async fn hello_as(socket: &mut Socket, device: &Device, message_id: &str) {
    let mut hello = Hello::new(message_id, device.connector_id(), MAJOR, 0);
    hello.features = vec!["echo".to_owned()];
    let hello = ControlMessage::Hello(hello);
    let text = crate::wire::encode_control_message(&hello).expect("encode HELLO");
    socket
        .send(ClientMessage::Text(text.into()))
        .await
        .expect("send HELLO");
}

async fn hello(socket: &mut Socket, device: &Device) {
    hello_as(socket, device, "hello-1").await;
}

async fn welcome(socket: &mut Socket) -> tunnel_protocol::Welcome {
    match next(socket).await {
        ClientMessage::Text(text) => match crate::wire::parse_control(text.as_bytes()) {
            Ok(ControlMessage::Welcome(welcome)) => welcome,
            other => panic!("expected WELCOME, got {other:?}"),
        },
        other => panic!("expected WELCOME, got {other:?}"),
    }
}

fn assert_close(message: ClientMessage, code: u16, reason: &str) {
    match message {
        ClientMessage::Close(Some(frame)) => {
            assert_eq!(u16::from(frame.code), code);
            assert_eq!(frame.reason.as_str(), reason);
        }
        other => panic!("expected close {code} {reason}, got {other:?}"),
    }
}

/// Prove on a fresh control socket and register; returns the socket and its
/// WELCOME.
async fn registered(relay: &Relay) -> (Socket, tunnel_protocol::Welcome) {
    registered_as(relay, &relay.device).await
}

/// Prove on a fresh control socket for an explicitly selected enrolled
/// device.  The regular helper above keeps existing tests on the primary
/// fixture; capacity tests use this to keep a sibling session alive.
async fn registered_as(relay: &Relay, device: &Device) -> (Socket, tunnel_protocol::Welcome) {
    let mut socket = open(
        relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut socket).await;
    let proof = device.prove(&answer(&issued, DeviceProofRole::Control, None));
    let proof_id = proof.message_id.clone();
    send_proof(&mut socket, proof).await;
    accepted(&mut socket, &proof_id).await;
    hello_as(&mut socket, device, "hello-1").await;
    let welcome = welcome(&mut socket).await;
    (socket, welcome)
}

/// Prove and register a control socket with the ordered-rotation profile so a
/// test can ask the real actor for an authorized candidate ticket.
async fn registered_rotation(relay: &Relay) -> (Socket, tunnel_protocol::Welcome) {
    registered_rotation_as(relay, &relay.device).await
}

async fn registered_rotation_as(
    relay: &Relay,
    device: &Device,
) -> (Socket, tunnel_protocol::Welcome) {
    let mut socket = open(
        relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut socket).await;
    let proof = device.prove(&answer(&issued, DeviceProofRole::Control, None));
    let proof_id = proof.message_id.clone();
    send_proof(&mut socket, proof).await;
    accepted(&mut socket, &proof_id).await;
    let welcome = rotation_hello(&mut socket, device).await;
    (socket, welcome)
}

async fn rotation_hello(socket: &mut Socket, device: &Device) -> tunnel_protocol::Welcome {
    let mut hello = Hello::new("hello-rotation", device.connector_id(), MAJOR, 0);
    hello.features = vec![
        "echo".to_owned(),
        crate::wire::ORDERED_ROTATION_FEATURE.to_owned(),
    ];
    let hello = ControlMessage::Hello(hello);
    let text = crate::wire::encode_control_message(&hello).expect("encode rotation HELLO");
    socket
        .send(ClientMessage::Text(text.into()))
        .await
        .expect("send rotation HELLO");
    welcome(socket).await
}

/// Ask the owner to start one real rotation and return its opaque candidate
/// ticket.  This is the same authorized control path used by a connector's
/// scheduled request; the test deliberately stops after PREPARE so the old
/// carrier remains live while the candidate attaches.
async fn request_rotation(
    control: &mut Socket,
    welcome: &tunnel_protocol::Welcome,
) -> RotatePrepare {
    let request = ControlMessage::RotateRequest(RotateRequest {
        message_id: "rotation-request".to_owned(),
        reply_to: String::new(),
        session_id: welcome.session_id.clone(),
        epoch: welcome.epoch,
        owner_id: welcome.owner_id.clone().expect("rotation owner"),
        generation: welcome.generation,
        connection_id: welcome.connection_id.clone(),
        desired_interval_ms: None,
        reason: Some("scheduled_test".to_owned()),
    });
    let text = crate::wire::encode_control_message(&request).expect("encode rotation request");
    control
        .send(ClientMessage::Text(text.into()))
        .await
        .expect("send rotation request");
    loop {
        match next(control).await {
            ClientMessage::Text(text) => match crate::wire::parse_control(text.as_bytes()) {
                Ok(ControlMessage::RotatePrepare(prepare)) => return prepare,
                Ok(ControlMessage::OwnerFence(_)) | Ok(ControlMessage::Ping(_)) => {}
                Ok(other) => panic!("expected ROTATE_PREPARE, got {other:?}"),
                Err(error) => panic!("invalid rotation response: {error}"),
            },
            ClientMessage::Ping(_) | ClientMessage::Pong(_) => {}
            other => panic!("expected ROTATE_PREPARE, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_proven_control_socket_registers_without_a_tls_identity() {
    let relay = start(true, false).await;
    let (_socket, welcome) = registered(&relay).await;
    assert_eq!(welcome.reply_to, "hello-1");
    assert!(!welcome.attachment_ticket.is_empty());
}

#[tokio::test]
async fn expected_device_policy_rejects_another_control_proof_before_acceptance() {
    let device_id = device_id();
    let relay = start_with_device_policy(
        true,
        false,
        RelayLimits::default(),
        device_id,
        Uuid::new_v4(),
    )
    .await;
    let mut socket = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut socket).await;
    send_proof(
        &mut socket,
        relay
            .device
            .prove(&answer(&issued, DeviceProofRole::Control, None)),
    )
    .await;
    assert_close(
        next(&mut socket).await,
        DEVICE_PROOF_REJECTED_CLOSE_CODE,
        DEVICE_PROOF_REJECTED_CLOSE_REASON,
    );
}

#[tokio::test]
async fn expected_device_policy_rejects_another_data_proof_before_acceptance() {
    const TICKET: &str = "request-scoped-data-ticket";
    let device_id = device_id();
    let relay = start_with_device_policy(
        true,
        false,
        RelayLimits::default(),
        device_id,
        Uuid::new_v4(),
    )
    .await;
    let mut socket = open(
        &relay,
        "/v1/tunnel/data",
        DATA_KEY_PROOF_SUBPROTOCOL,
        Some(TICKET),
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut socket).await;
    send_proof(
        &mut socket,
        relay
            .device
            .prove(&answer(&issued, DeviceProofRole::Data, Some(TICKET))),
    )
    .await;
    assert_close(
        next(&mut socket).await,
        DEVICE_PROOF_REJECTED_CLOSE_CODE,
        DEVICE_PROOF_REJECTED_CLOSE_REASON,
    );
}

#[tokio::test]
async fn a_proven_data_socket_attaches_with_its_ticket_in_the_proof() {
    let relay = start(true, false).await;
    let (mut control, welcome) = registered(&relay).await;
    let ticket = welcome.attachment_ticket.as_str();

    // A proof that did not sign the ticket is refused before any attach.
    let mut unbound = open(
        &relay,
        "/v1/tunnel/data",
        DATA_KEY_PROOF_SUBPROTOCOL,
        Some(ticket),
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut unbound).await;
    let proof = relay
        .device
        .prove(&answer(&issued, DeviceProofRole::Data, None));
    send_proof(&mut unbound, proof).await;
    assert_close(
        next(&mut unbound).await,
        DEVICE_PROOF_REJECTED_CLOSE_CODE,
        DEVICE_PROOF_REJECTED_CLOSE_REASON,
    );

    // The refused socket did not spend the ticket: a truthful proof attaches.
    let mut data = open(
        &relay,
        "/v1/tunnel/data",
        DATA_KEY_PROOF_SUBPROTOCOL,
        Some(ticket),
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut data).await;
    let proof = relay
        .device
        .prove(&answer(&issued, DeviceProofRole::Data, Some(ticket)));
    let proof_id = proof.message_id.clone();
    send_proof(&mut data, proof).await;
    accepted(&mut data, &proof_id).await;
    match next(&mut control).await {
        ClientMessage::Text(text) => match crate::wire::parse_control(text.as_bytes()) {
            Ok(ControlMessage::DataReady(_)) => {}
            other => panic!("expected DATA_READY, got {other:?}"),
        },
        other => panic!("expected DATA_READY, got {other:?}"),
    }
}

/// With one device's steady control/data pair already resident, the real
/// ordered-rotation path can attach its authorized candidate on the bounded
/// third socket.  The overlap is data-only: a fourth control proof still gets
/// the typed socket-limit close.
#[tokio::test]
async fn an_authorized_rotation_candidate_uses_the_bounded_third_socket() {
    let relay = start_with(true, false, one_device()).await;
    let (mut control, welcome) = registered_rotation(&relay).await;
    let _old_data = attach_data(&relay, &mut control, &welcome.attachment_ticket).await;
    let prepare = request_rotation(&mut control, &welcome).await;
    assert_eq!(
        prepare.attachment_purpose,
        DataAttachmentPurpose::RotationCandidate
    );

    // The base semaphore is full (control + old data), so this candidate can
    // succeed only through the post-proof overlap permit.
    let _candidate = attach_data(&relay, &mut control, &prepare.attachment_ticket).await;

    let mut extra_control = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("the overlap must not be spent by the control route");
    let issued = challenge(&mut extra_control).await;
    let proof = relay
        .device
        .prove(&answer(&issued, DeviceProofRole::Control, None));
    send_proof(&mut extra_control, proof).await;
    assert_close(
        next(&mut extra_control).await,
        DEVICE_PROOF_SOCKET_LIMIT_CLOSE_CODE,
        DEVICE_PROOF_SOCKET_LIMIT_CLOSE_REASON,
    );
}

/// A skewed ingress can use the shared data headroom while a healthy sibling
/// still owns its ordinary pair.  Once that headroom is occupied, a control
/// proof is refused before actor admission rather than consuming capacity the
/// sibling or the rotating device needs.
#[tokio::test]
async fn skewed_rotation_ingress_preserves_a_healthy_sibling_pair() {
    let relay = start_with(
        true,
        false,
        RelayLimits {
            max_devices: 2,
            ..RelayLimits::default()
        },
    )
    .await;
    let sibling = seed_sibling(&relay).await;

    let (mut rotating_control, rotating_welcome) = registered_rotation(&relay).await;
    let (mut sibling_control, sibling_welcome) = registered_as(&relay, &sibling).await;
    let _rotating_data = attach_data(
        &relay,
        &mut rotating_control,
        &rotating_welcome.attachment_ticket,
    )
    .await;
    let _sibling_data = attach_data_as(
        &relay,
        &sibling,
        &mut sibling_control,
        &sibling_welcome.attachment_ticket,
    )
    .await;

    let prepare = request_rotation(&mut rotating_control, &rotating_welcome).await;
    assert_eq!(
        prepare.attachment_purpose,
        DataAttachmentPurpose::RotationCandidate
    );
    let _candidate = attach_data(&relay, &mut rotating_control, &prepare.attachment_ticket).await;

    // Four steady sockets plus one authorized candidate leave seven of the
    // eight data-headroom permits.  A control needs nine permits atomically,
    // so skewed data cannot admit a third control and silently exceed the
    // steady ceiling.
    let mut extra_control = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("the proof upgrade itself does not spend device capacity");
    let issued = challenge(&mut extra_control).await;
    let proof = relay
        .device
        .prove(&answer(&issued, DeviceProofRole::Control, None));
    send_proof(&mut extra_control, proof).await;
    assert_close(
        next(&mut extra_control).await,
        DEVICE_PROOF_SOCKET_LIMIT_CLOSE_CODE,
        DEVICE_PROOF_SOCKET_LIMIT_CLOSE_REASON,
    );
}

/// A data proof signs the ticket its socket carried.  Replayed on a real
/// socket whose `Authorization` carries another ticket, it is refused on its
/// merits, whether it is replayed verbatim or re-signed for the new socket's
/// challenge over the old ticket; and the socket never reaches the attach.
#[tokio::test]
async fn a_data_proof_is_refused_on_a_socket_carrying_another_ticket() {
    let relay = start(true, false).await;
    let (mut control, welcome) = registered(&relay).await;
    let ticket = welcome.attachment_ticket.as_str();
    let other_ticket = "e104-another-synthetic-ticket";

    // Recorded on a socket that carried `other_ticket` and proved for it.
    // The ticket is not this device's, so the socket is closed at the attach
    // (after a valid proof); the proof is what an observer keeps.
    let mut first = open(
        &relay,
        "/v1/tunnel/data",
        DATA_KEY_PROOF_SUBPROTOCOL,
        Some(other_ticket),
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut first).await;
    let recorded = relay
        .device
        .prove(&answer(&issued, DeviceProofRole::Data, Some(other_ticket)));
    send_proof(&mut first, recorded.clone()).await;
    accepted(&mut first, &recorded.message_id).await;
    drop(first);

    for resign in [false, true] {
        // The socket carries the device's real ticket.
        let mut socket = open(
            &relay,
            "/v1/tunnel/data",
            DATA_KEY_PROOF_SUBPROTOCOL,
            Some(ticket),
        )
        .await
        .expect("upgrade");
        let fresh = challenge(&mut socket).await;
        let proof = if resign {
            // A fresh signature over this socket's nonce, but over the
            // ticket of the other socket.
            relay
                .device
                .prove(&answer(&fresh, DeviceProofRole::Data, Some(other_ticket)))
        } else {
            let mut replay = recorded.clone();
            replay.reply_to = fresh.message_id.clone();
            replay
        };
        send_proof(&mut socket, proof).await;
        assert_close(
            next(&mut socket).await,
            DEVICE_PROOF_REJECTED_CLOSE_CODE,
            DEVICE_PROOF_REJECTED_CLOSE_REASON,
        );
    }

    // Neither refused socket spent the real ticket.
    let _data = attach_data(&relay, &mut control, ticket).await;
}

#[tokio::test]
async fn a_replayed_proof_is_refused_on_the_next_socket() {
    let relay = start(true, false).await;
    let mut first = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut first).await;
    let recorded = relay
        .device
        .prove(&answer(&issued, DeviceProofRole::Control, None));
    send_proof(&mut first, recorded.clone()).await;
    accepted(&mut first, &recorded.message_id).await;
    hello(&mut first, &relay.device).await;
    welcome(&mut first).await;
    drop(first);

    for rewrite_reply in [false, true] {
        let mut second = open(
            &relay,
            "/v1/tunnel/control",
            CONTROL_KEY_PROOF_SUBPROTOCOL,
            None,
        )
        .await
        .expect("upgrade");
        let fresh = challenge(&mut second).await;
        assert_ne!(fresh.nonce, issued.nonce, "every socket gets its own nonce");
        let mut replay = recorded.clone();
        if rewrite_reply {
            replay.reply_to = fresh.message_id.clone();
        }
        send_proof(&mut second, replay).await;
        assert_close(
            next(&mut second).await,
            DEVICE_PROOF_REJECTED_CLOSE_CODE,
            DEVICE_PROOF_REJECTED_CLOSE_REASON,
        );
    }
}

#[tokio::test]
async fn a_wrong_host_proof_is_refused() {
    let relay = start(true, false).await;
    let mut socket = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut socket).await;
    let mut signed = answer(&issued, DeviceProofRole::Control, None);
    signed.hostname = OTHER_HOSTNAME;
    send_proof(&mut socket, relay.device.prove(&signed)).await;
    assert_close(
        next(&mut socket).await,
        DEVICE_PROOF_REJECTED_CLOSE_CODE,
        DEVICE_PROOF_REJECTED_CLOSE_REASON,
    );
}

/// A frame that is not a `DEVICE_PROOF` message is not a proof the relay
/// judged: it is answered with the non-terminal close, never with the
/// terminal `DEVICE_PROOF_REJECTED`.
#[tokio::test]
async fn a_frame_that_is_not_a_proof_gets_the_non_terminal_close() {
    let (mut captured, _guard) = capture();
    let relay = start(true, false).await;
    let mut socket = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    challenge(&mut socket).await;
    // HELLO where the proof belongs.
    hello(&mut socket, &relay.device).await;
    assert_close(
        next(&mut socket).await,
        DEVICE_PROOF_INCOMPLETE_CLOSE_CODE,
        DEVICE_PROOF_INCOMPLETE_CLOSE_REASON,
    );

    // A binary frame is no proof either.
    let mut socket = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    challenge(&mut socket).await;
    socket
        .send(ClientMessage::Binary(vec![0_u8; 8].into()))
        .await
        .expect("send");
    assert_close(
        next(&mut socket).await,
        DEVICE_PROOF_INCOMPLETE_CLOSE_CODE,
        DEVICE_PROOF_INCOMPLETE_CLOSE_REASON,
    );
    let text = captured.text();
    assert_eq!(
        text.matches("refusal=\"proof_not_a_proof_message\"")
            .count(),
        2,
        "{text}"
    );
}

/// A socket that sends nothing is closed at the proof deadline with the
/// non-terminal close: a link stall between challenge and proof must not
/// read as a refused credential.
#[tokio::test]
async fn a_silent_socket_gets_the_non_terminal_close_at_the_deadline() {
    let (mut captured, _guard) = capture();
    let relay = start(true, false).await;
    let mut socket = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    challenge(&mut socket).await;
    let opened = std::time::Instant::now();
    let closed = timeout(DEVICE_PROOF_TIMEOUT + BUDGET, socket.next())
        .await
        .expect("closed at the proof deadline")
        .expect("a close frame")
        .expect("frame");
    assert!(
        opened.elapsed() >= DEVICE_PROOF_TIMEOUT - Duration::from_millis(500),
        "closed after {:?}",
        opened.elapsed()
    );
    assert_close(
        closed,
        DEVICE_PROOF_INCOMPLETE_CLOSE_CODE,
        DEVICE_PROOF_INCOMPLETE_CLOSE_REASON,
    );
    let text = captured.text();
    assert!(text.contains("refusal=\"proof_not_received\""), "{text}");
}

/// A WebSocket Ping (or an unsolicited Pong) is not the proof and is not a
/// refusal: the relay answers it and keeps waiting, inside the same deadline.
#[tokio::test]
async fn a_ping_before_the_proof_does_not_end_the_exchange() {
    let relay = start(true, false).await;
    let mut socket = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut socket).await;
    socket
        .send(ClientMessage::Ping(b"e1".to_vec().into()))
        .await
        .expect("ping");
    socket
        .send(ClientMessage::Pong(Vec::new().into()))
        .await
        .expect("pong");
    match next(&mut socket).await {
        ClientMessage::Pong(payload) => assert_eq!(payload.as_ref(), b"e1"),
        other => panic!("expected the Pong, got {other:?}"),
    }
    let proof = relay
        .device
        .prove(&answer(&issued, DeviceProofRole::Control, None));
    let proof_id = proof.message_id.clone();
    send_proof(&mut socket, proof).await;
    accepted(&mut socket, &proof_id).await;
    hello(&mut socket, &relay.device).await;
    assert_eq!(welcome(&mut socket).await.reply_to, "hello-1");
}

/// A device that closes before proving is not refused: its Close is echoed,
/// no rejected close is sent, and the log names the cause.
#[tokio::test]
async fn a_close_before_the_proof_is_not_a_rejection() {
    let (mut captured, _guard) = capture();
    let relay = start(true, false).await;
    let mut socket = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    challenge(&mut socket).await;
    socket.close(None).await.expect("close");
    // Whatever arrives until the socket ends, none of it is the terminal
    // rejection.
    while let Some(Ok(frame)) = timeout(BUDGET, socket.next())
        .await
        .expect("the socket ends")
    {
        if let ClientMessage::Close(Some(frame)) = &frame {
            assert_ne!(frame.reason.as_str(), DEVICE_PROOF_REJECTED_CLOSE_REASON);
        }
    }
    // The handler runs on this thread; let it log.
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    let text = captured.text();
    assert!(text.contains("refusal=\"proof_peer_closed\""), "{text}");
}

/// A certificate outside its validity window on the relay's clock is the
/// one chain failure with a close of its own, so the device can apply the
/// rule it applies to the mTLS listener's `certificate_expired` alert: a
/// certificate stamped `notBefore = now` by an issuer whose clock is ahead of
/// the relay's is retried, not ended as a bad credential.
#[tokio::test]
async fn a_certificate_outside_its_validity_gets_the_not_current_close() {
    let (mut captured, _guard) = capture();
    let relay = start(true, false).await;
    for window in [
        // Not yet valid.
        ((2090, 1, 1), (2091, 1, 1)),
        // Expired.
        ((2001, 1, 1), (2002, 1, 1)),
    ] {
        let device = relay.authority.issue_valid(device_id(), Some(window));
        let mut socket = open(
            &relay,
            "/v1/tunnel/control",
            CONTROL_KEY_PROOF_SUBPROTOCOL,
            None,
        )
        .await
        .expect("upgrade");
        let issued = challenge(&mut socket).await;
        send_proof(
            &mut socket,
            device.prove(&answer(&issued, DeviceProofRole::Control, None)),
        )
        .await;
        assert_close(
            next(&mut socket).await,
            DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE,
            DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON,
        );
    }
    let text = captured.text();
    assert_eq!(
        text.matches("refusal=\"proof_certificate_not_current\"")
            .count(),
        2,
        "{text}"
    );

    // The verifier judges validity before the issuer, as it does in the
    // mTLS handshake (it is the same rustls client-certificate verifier), so
    // an expired certificate from an authority this relay does not trust
    // gets the same answer the alert would give it.  The close therefore
    // says "this certificate's dates are outside the relay's clock" and
    // nothing about who issued it.
    let stranger = Authority::new();
    let device = stranger.issue_valid(device_id(), Some(((2001, 1, 1), (2002, 1, 1))));
    let mut socket = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut socket).await;
    send_proof(
        &mut socket,
        device.prove(&answer(&issued, DeviceProofRole::Control, None)),
    )
    .await;
    assert_close(
        next(&mut socket).await,
        DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE,
        DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON,
    );
}

/// Every other chain or signature failure keeps the terminal close: the
/// validity close must not tell an unauthenticated caller more than the
/// mTLS alert does.
#[tokio::test]
async fn other_chain_and_signature_failures_keep_the_terminal_close() {
    let relay = start(true, false).await;
    let stranger = Authority::new();
    for case in ["bad signature", "unknown issuer", "another device named"] {
        let mut socket = open(
            &relay,
            "/v1/tunnel/control",
            CONTROL_KEY_PROOF_SUBPROTOCOL,
            None,
        )
        .await
        .expect("upgrade");
        let issued = challenge(&mut socket).await;
        let signed = answer(&issued, DeviceProofRole::Control, None);
        let proof = match case {
            "bad signature" => {
                // Signed over another nonce: the chain is fine, the
                // signature is not this socket's.
                let mut other = answer(&issued, DeviceProofRole::Control, None);
                other.nonce = [0x5a; 32];
                relay.device.prove(&other)
            }
            "unknown issuer" => stranger.issue(device_id()).prove(&signed),
            // A current certificate of this authority under a `connector_id`
            // that is not the certificate's (and that the signature did not
            // cover).
            _ => {
                let mut proof = relay.device.prove(&signed);
                proof.connector_id = device_id().to_string();
                proof
            }
        };
        send_proof(&mut socket, proof).await;
        match next(&mut socket).await {
            ClientMessage::Close(Some(frame)) => {
                assert_eq!(
                    frame.reason.as_str(),
                    DEVICE_PROOF_REJECTED_CLOSE_REASON,
                    "{case}"
                );
                assert_eq!(u16::from(frame.code), DEVICE_PROOF_REJECTED_CLOSE_CODE);
            }
            other => panic!("{case}: expected the rejected close, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_revoked_credential_is_refused_after_a_valid_proof() {
    let relay = start(true, false).await;
    relay
        .catalog
        .revoke_credential(
            tenant_id(),
            relay.device.device_id,
            credential_id(),
            Utc::now(),
        )
        .await
        .expect("revoke");
    let mut socket = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut socket).await;
    let proof = relay
        .device
        .prove(&answer(&issued, DeviceProofRole::Control, None));
    let proof_id = proof.message_id.clone();
    send_proof(&mut socket, proof).await;
    // The proof is cryptographically fine, and is answered as such; the
    // catalog then refuses the key, with the typed close the mTLS path gives.
    accepted(&mut socket, &proof_id).await;
    hello(&mut socket, &relay.device).await;
    assert_close(
        next(&mut socket).await,
        tunnel_protocol::CONTROL_IDENTITY_REJECTED_CLOSE_CODE,
        tunnel_protocol::CONTROL_IDENTITY_REJECTED_CLOSE_REASON,
    );
}

fn refused_status(error: tokio_tungstenite::tungstenite::Error) -> (u16, String) {
    match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => (
            response.status().as_u16(),
            String::from_utf8_lossy(response.body().as_deref().unwrap_or_default()).into_owned(),
        ),
        other => panic!("expected an HTTP refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn the_profile_is_refused_unless_the_relay_is_configured_for_it() {
    // Not configured: the key-proof subprotocol buys nothing.
    let relay = start(false, false).await;
    for subprotocol in [CONTROL_KEY_PROOF_SUBPROTOCOL, CONTROL_SUBPROTOCOL] {
        let error = open(&relay, "/v1/tunnel/control", subprotocol, None)
            .await
            .expect_err("no TLS identity and no key proof profile");
        let (status, body) = refused_status(error);
        assert_eq!(status, 401);
        assert!(body.contains("DEVICE_MTLS_REQUIRED"), "{body}");
    }

    // Configured: the ordinary subprotocol still needs a TLS identity.
    let relay = start(true, false).await;
    let error = open(&relay, "/v1/tunnel/control", CONTROL_SUBPROTOCOL, None)
        .await
        .expect_err("the mTLS profile without a TLS identity");
    let (status, body) = refused_status(error);
    assert_eq!(status, 401);
    assert!(body.contains("DEVICE_MTLS_REQUIRED"), "{body}");
}

#[tokio::test]
async fn the_mtls_profile_is_unchanged_when_key_proof_is_configured() {
    let relay = start(true, true).await;
    let mut socket = open(&relay, "/v1/tunnel/control", CONTROL_SUBPROTOCOL, None)
        .await
        .expect("upgrade");
    // No challenge: the first relay frame answers HELLO.
    hello(&mut socket, &relay.device).await;
    let welcome = welcome(&mut socket).await;
    assert_eq!(welcome.reply_to, "hello-1");

    // A TLS-authenticated socket is never moved to the key-proof profile.
    let error = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect_err("a TLS identity with only the key-proof subprotocol");
    assert_eq!(refused_status(error).0, 426);
}

/// A `MakeWriter` sending every log write to the test's [`Captured`].
#[derive(Clone)]
struct CapturedWriter(std::sync::mpsc::Sender<Vec<u8>>);

impl std::io::Write for CapturedWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.send(bytes.to_vec());
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedWriter {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// The log lines this thread wrote, read by the one test that owns it.
struct Captured(std::sync::mpsc::Receiver<Vec<u8>>);

impl Captured {
    fn text(&mut self) -> String {
        let bytes = self.0.try_iter().flatten().collect::<Vec<_>>();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// Capture this thread's log lines.  `#[tokio::test]` runs the relay's tasks
/// on the test's own thread, so the socket handlers' lines are captured too.
fn capture() -> (Captured, tracing::subscriber::DefaultGuard) {
    let (sender, receiver) = std::sync::mpsc::channel();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(CapturedWriter(sender))
        .with_env_filter("info")
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (Captured(receiver), guard)
}

/// The device a refused proof names is the device's own claim: nothing
/// verified it.  The log says so, under a field of its own, and never under
/// the field that carries a certificate's verified identifier.
#[tokio::test]
async fn a_refused_proof_logs_the_claimed_device_as_unverified() {
    let (mut captured, _guard) = capture();
    let relay = start(true, false).await;
    let mut socket = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut socket).await;
    let mut signed = answer(&issued, DeviceProofRole::Control, None);
    signed.hostname = OTHER_HOSTNAME;
    send_proof(&mut socket, relay.device.prove(&signed)).await;
    assert_close(
        next(&mut socket).await,
        DEVICE_PROOF_REJECTED_CLOSE_CODE,
        DEVICE_PROOF_REJECTED_CLOSE_REASON,
    );
    let text = captured.text();
    let line = text
        .lines()
        .find(|line| line.contains("proof_wrong_hostname"))
        .unwrap_or_else(|| panic!("no refusal line in {text}"));
    assert!(
        line.contains(&format!(
            "claimed_device_unverified={}",
            relay.device.device_id
        )),
        "{line}"
    );
    assert!(!line.contains("certificate_device"), "{line}");
}

/// A claimed identifier that is not a device identifier is not logged at
/// all: no field, and none of its text.
#[tokio::test]
async fn a_claimed_device_that_is_not_an_identifier_is_not_logged() {
    const CLAIM: &str = "e104-synthetic-claim-not-a-device-id";
    let (mut captured, _guard) = capture();
    let relay = start(true, false).await;
    let mut socket = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("upgrade");
    let issued = challenge(&mut socket).await;
    let mut proof = relay
        .device
        .prove(&answer(&issued, DeviceProofRole::Control, None));
    proof.connector_id = CLAIM.to_owned();
    send_proof(&mut socket, proof).await;
    assert_close(
        next(&mut socket).await,
        DEVICE_PROOF_REJECTED_CLOSE_CODE,
        DEVICE_PROOF_REJECTED_CLOSE_REASON,
    );
    let text = captured.text();
    let line = text
        .lines()
        .find(|line| line.contains("device session refused"))
        .unwrap_or_else(|| panic!("no refusal line in {text}"));
    assert!(line.contains("refusal=\"proof_unverified\""), "{line}");
    assert!(!text.contains(CLAIM), "{text}");
    assert!(!line.contains("claimed_device_unverified"), "{line}");
    assert!(!line.contains("certificate_device"), "{line}");
}

/// A relay with room for one device: two device socket permits.
fn one_device() -> RelayLimits {
    RelayLimits {
        max_devices: 1,
        ..RelayLimits::default()
    }
}

/// The key-proof aggregate has two steady permits plus the existing
/// eight-preparation data headroom. Controls stop at the two-socket ceiling,
/// while data can consume and release all eight headroom permits in multiple
/// waves. This deliberately does not infer candidate status from the opaque
/// ticket; the actor remains authoritative for initial/candidate kind.
#[test]
fn rotation_overlap_is_bounded_and_data_only() {
    let admission = Arc::new(Semaphore::new(
        2usize.saturating_add(MAX_ROTATION_SOCKET_OVERLAP),
    ));
    let control =
        device_permit(&admission, DeviceProofRole::Control).expect("the first steady socket");
    let data = device_permit(&admission, DeviceProofRole::Data).expect("the second steady socket");
    assert_eq!(admission.available_permits(), MAX_ROTATION_SOCKET_OVERLAP);

    assert!(device_permit(&admission, DeviceProofRole::Control).is_none());

    for wave in 0..2 {
        let mut candidates = Vec::with_capacity(MAX_ROTATION_SOCKET_OVERLAP);
        for index in 0..MAX_ROTATION_SOCKET_OVERLAP {
            candidates.push(
                device_permit(&admission, DeviceProofRole::Data)
                    .unwrap_or_else(|| panic!("wave {wave} data permit {index} unavailable")),
            );
        }
        assert_eq!(admission.available_permits(), 0);
        assert!(
            device_permit(&admission, DeviceProofRole::Data).is_none(),
            "the eight-preparation data bound must not be exceeded"
        );
        assert!(
            device_permit(&admission, DeviceProofRole::Control).is_none(),
            "controls must stop while data consumes the reserved headroom"
        );
        drop(candidates);
        assert_eq!(admission.available_permits(), MAX_ROTATION_SOCKET_OVERLAP);
    }

    drop(data);
    let second_control = device_permit(&admission, DeviceProofRole::Control)
        .expect("a released steady data permit admits the second control");
    assert_eq!(admission.available_permits(), MAX_ROTATION_SOCKET_OVERLAP);
    assert!(device_permit(&admission, DeviceProofRole::Control).is_none());
    drop(second_control);
    drop(control);
}

/// A released steady data socket must not make room for a control while an
/// authenticated overlap socket is still live.  The control path reserves
/// one socket plus all eight data-headroom permits atomically; this is the
/// reduced-capacity regression for the former split-pool admission bug.
#[test]
fn a_released_steady_socket_cannot_bypass_live_overlap() {
    let admission = Arc::new(Semaphore::new(
        2usize.saturating_add(MAX_ROTATION_SOCKET_OVERLAP),
    ));
    let control =
        device_permit(&admission, DeviceProofRole::Control).expect("the steady control socket");
    let old_data =
        device_permit(&admission, DeviceProofRole::Data).expect("the steady data socket");
    let candidate =
        device_permit(&admission, DeviceProofRole::Data).expect("the authorized overlap socket");

    drop(old_data);
    assert_eq!(admission.available_permits(), MAX_ROTATION_SOCKET_OVERLAP);
    assert!(
        device_permit(&admission, DeviceProofRole::Control).is_none(),
        "a live overlap socket must keep controls below the shared admission floor"
    );

    drop(candidate);
    let replacement = device_permit(&admission, DeviceProofRole::Control)
        .expect("released overlap capacity admits a later control");
    // Each control retains exactly one permit after the atomic reservation.
    assert_eq!(admission.available_permits(), MAX_ROTATION_SOCKET_OVERLAP);
    assert!(device_permit(&admission, DeviceProofRole::Control).is_none());
    drop(replacement);
    drop(control);
    assert_eq!(
        admission.available_permits(),
        MAX_ROTATION_SOCKET_OVERLAP + 2
    );
}

/// Attach a data socket for `ticket` by key proof and wait for the relay's
/// DATA_READY on the device's control socket.
async fn attach_data(relay: &Relay, control: &mut Socket, ticket: &str) -> Socket {
    attach_data_as(relay, &relay.device, control, ticket).await
}

async fn attach_data_as(
    relay: &Relay,
    device: &Device,
    control: &mut Socket,
    ticket: &str,
) -> Socket {
    let mut data = open(
        relay,
        "/v1/tunnel/data",
        DATA_KEY_PROOF_SUBPROTOCOL,
        Some(ticket),
    )
    .await
    .expect("data upgrade");
    let issued = challenge(&mut data).await;
    let proof = device.prove(&answer(&issued, DeviceProofRole::Data, Some(ticket)));
    let proof_id = proof.message_id.clone();
    send_proof(&mut data, proof).await;
    accepted(&mut data, &proof_id).await;
    loop {
        match next(control).await {
            ClientMessage::Text(text) => match crate::wire::parse_control(text.as_bytes()) {
                Ok(ControlMessage::DataReady(_)) => return data,
                other => panic!("expected DATA_READY, got {other:?}"),
            },
            ClientMessage::Ping(_) | ClientMessage::Pong(_) => {}
            other => panic!("expected DATA_READY, got {other:?}"),
        }
    }
}

/// Sockets that offer the key proof and then say nothing hold no device
/// socket permit.  They are bounded by their own budget, each is closed at
/// the proof deadline, and while they wait a real device still attaches.
///
/// The relay here has two device socket permits.  Before the pending budget
/// existed every upgraded socket took one of them before proving anything,
/// so the third silent socket, and every real device after it, was refused
/// `429 SOCKET_LIMIT`.
#[tokio::test]
async fn silent_proof_sockets_do_not_spend_device_socket_permits() {
    let relay = start_with(true, false, one_device()).await;
    let silent = |index: usize| {
        let relay = &relay;
        async move {
            let mut socket = open(
                relay,
                "/v1/tunnel/control",
                CONTROL_KEY_PROOF_SUBPROTOCOL,
                None,
            )
            .await
            .unwrap_or_else(|error| panic!("silent socket {index} was refused: {error:?}"));
            challenge(&mut socket).await;
            socket
        }
    };

    // All but one slot of the pending budget, far more than the two device
    // socket permits, held by sockets that never prove.
    let mut waiting = Vec::new();
    for index in 0..MAX_PENDING_DEVICE_PROOFS - 1 {
        waiting.push(silent(index).await);
    }

    // A real device attaches beside them, with both of its sockets: WELCOME
    // on control, then DATA_READY for its data socket.  Those are the
    // relay's two device socket permits.
    let (mut control, welcome) = registered(&relay).await;
    assert_eq!(welcome.reply_to, "hello-1");
    let _data = attach_data(&relay, &mut control, &welcome.attachment_ticket).await;

    // The budget's last slot, then one over: refused before the upgrade with
    // the typed 429, and nothing the device holds is disturbed.
    waiting.push(silent(MAX_PENDING_DEVICE_PROOFS - 1).await);
    let error = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect_err("one unauthenticated socket over the pending budget");
    let (status, body) = refused_status(error);
    assert_eq!(status, 429);
    assert!(body.contains("SOCKET_LIMIT"), "{body}");

    // Each silent socket is closed at the proof deadline, with the
    // non-terminal close.
    for mut socket in waiting {
        let closed = timeout(DEVICE_PROOF_TIMEOUT + BUDGET, socket.next())
            .await
            .expect("closed at the proof deadline")
            .expect("a close frame")
            .expect("frame");
        assert_close(
            closed,
            DEVICE_PROOF_INCOMPLETE_CLOSE_CODE,
            DEVICE_PROOF_INCOMPLETE_CLOSE_REASON,
        );
    }

    // Their slots are free again.
    silent(MAX_PENDING_DEVICE_PROOFS).await;
}

/// The device socket permit is taken after the proof, so a proven device
/// can find none left.  It is told so with the typed non-terminal close in
/// place of `DEVICE_PROOF_ACCEPTED`, and the permit it did not get is not
/// leaked: when capacity returns, the same device attaches.
#[tokio::test]
async fn a_proven_device_over_capacity_gets_the_typed_non_terminal_close() {
    let (mut captured, _guard) = capture();
    let relay = start_with(true, false, one_device()).await;
    let (mut control, welcome) = registered(&relay).await;
    let data = attach_data(&relay, &mut control, &welcome.attachment_ticket).await;

    // Both permits are held.  A third socket proves its key and is refused
    // for capacity, not for its proof.
    let mut third = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("the upgrade spends no device permit");
    let issued = challenge(&mut third).await;
    send_proof(
        &mut third,
        relay
            .device
            .prove(&answer(&issued, DeviceProofRole::Control, None)),
    )
    .await;
    assert_close(
        next(&mut third).await,
        DEVICE_PROOF_SOCKET_LIMIT_CLOSE_CODE,
        DEVICE_PROOF_SOCKET_LIMIT_CLOSE_REASON,
    );
    let text = captured.text();
    assert!(text.contains("refusal=\"proof_socket_limit\""), "{text}");

    // Capacity returns when the device's sockets end; nothing leaked.
    drop(data);
    drop(control);
    let reattached = timeout(BUDGET * 2, async {
        loop {
            let mut socket = open(
                &relay,
                "/v1/tunnel/control",
                CONTROL_KEY_PROOF_SUBPROTOCOL,
                None,
            )
            .await
            .expect("upgrade");
            let issued = challenge(&mut socket).await;
            let proof = relay
                .device
                .prove(&answer(&issued, DeviceProofRole::Control, None));
            send_proof(&mut socket, proof).await;
            match next(&mut socket).await {
                ClientMessage::Text(_) => break socket,
                ClientMessage::Close(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                other => panic!("unexpected {other:?}"),
            }
        }
    })
    .await;
    assert!(reattached.is_ok(), "device capacity never returned");
}

/// The local-ingress diagnostic counts only authenticated device permits:
/// pending key proofs do not increment it, a proof refused for capacity does
/// not increment it, and both accepted carriers release it with their socket.
#[tokio::test]
async fn device_ingress_permit_counter_tracks_keyproof_refusal_and_release() {
    let relay = start_with(true, false, one_device()).await;
    let held = relay.handle.device_ingress_permits();
    assert_eq!(held.snapshot(), (0, 0));

    let (mut control, welcome) = registered(&relay).await;
    assert_eq!(held.snapshot(), (1, 1));
    let data = attach_data(&relay, &mut control, &welcome.attachment_ticket).await;
    assert_eq!(held.snapshot(), (2, 2));

    // An upgraded socket still in its proof exchange has only a pending-proof
    // slot, not a device ingress permit.
    let mut third = open(
        &relay,
        "/v1/tunnel/control",
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        None,
    )
    .await
    .expect("pending proof upgrade");
    assert_eq!(held.snapshot(), (2, 2));
    let issued = challenge(&mut third).await;
    send_proof(
        &mut third,
        relay
            .device
            .prove(&answer(&issued, DeviceProofRole::Control, None)),
    )
    .await;
    assert_close(
        next(&mut third).await,
        DEVICE_PROOF_SOCKET_LIMIT_CLOSE_CODE,
        DEVICE_PROOF_SOCKET_LIMIT_CLOSE_REASON,
    );
    assert_eq!(held.snapshot(), (2, 2));

    drop(third);
    drop(data);
    drop(control);
    timeout(BUDGET * 2, async {
        loop {
            if held.snapshot().0 == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("device ingress permits release with both sockets");
    assert_eq!(held.snapshot(), (0, 2));
}

/// At a full ingress the owner can still prepare a replacement. The
/// candidate shares the bounded data reserve and cannot admit a control.
#[tokio::test]
async fn full_mtls_ingress_allows_a_rotation_candidate_but_no_extra_control() {
    let relay = start_with(false, true, one_device()).await;
    let held = relay.handle.device_ingress_permits();
    let mut control = open(&relay, "/v1/tunnel/control", CONTROL_SUBPROTOCOL, None)
        .await
        .expect("control");
    let registered = rotation_hello(&mut control, &relay.device).await;
    let _old = open(
        &relay,
        "/v1/tunnel/data",
        DATA_SUBPROTOCOL,
        Some(&registered.attachment_ticket),
    )
    .await
    .expect("steady data");
    data_ready(&mut control).await;
    assert_eq!(
        relay.mtls_admission.available_permits(),
        MAX_ROTATION_SOCKET_OVERLAP
    );
    assert_eq!(held.snapshot(), (2, 2));
    let prepare = request_rotation(&mut control, &registered).await;
    assert_eq!(
        prepare.attachment_purpose,
        DataAttachmentPurpose::RotationCandidate
    );
    assert_eq!(held.snapshot(), (2, 2));
    let _candidate = open(
        &relay,
        "/v1/tunnel/data",
        DATA_SUBPROTOCOL,
        Some(&prepare.attachment_ticket),
    )
    .await
    .expect("candidate data");
    data_ready(&mut control).await;
    assert_eq!(
        relay.mtls_admission.available_permits(),
        MAX_ROTATION_SOCKET_OVERLAP - 1
    );
    assert_eq!(held.snapshot(), (3, 3));
    let denied = open(&relay, "/v1/tunnel/control", CONTROL_SUBPROTOCOL, None)
        .await
        .expect_err("data headroom cannot admit a control");
    let (status, body) = refused_status(denied);
    assert_eq!(status, 429);
    assert!(body.contains("SOCKET_LIMIT"), "{body}");
    assert_eq!(held.snapshot(), (3, 3));
}

/// The mTLS permit is taken before the upgrade,
/// and a socket over capacity is refused `429 SOCKET_LIMIT` there.
#[tokio::test]
async fn the_mtls_profile_still_takes_its_permit_before_the_upgrade() {
    let relay = start_with(true, true, one_device()).await;
    let _first = open(&relay, "/v1/tunnel/control", CONTROL_SUBPROTOCOL, None)
        .await
        .expect("first");
    let _second = open(&relay, "/v1/tunnel/control", CONTROL_SUBPROTOCOL, None)
        .await
        .expect("second");
    let error = open(&relay, "/v1/tunnel/control", CONTROL_SUBPROTOCOL, None)
        .await
        .expect_err("a third mTLS socket over two permits");
    let (status, body) = refused_status(error);
    assert_eq!(status, 429);
    assert!(body.contains("SOCKET_LIMIT"), "{body}");
}

// ---------------------------------------------------------------------------
// Task row E1-62, item 3: a data dial refused before the upgrade leaves its
// attachment ticket unredeemed.
//
// The connector redials a rotation candidate answered `429` or `503` with
// the same ticket, and keeps admitting streams when those redials give up,
// because no relay can have attached that candidate (`tunnel-exit-node`
// `candidate_redial::DialFailure::RefusedBeforeUpgrade`, task row E1-34).
// Both rest on the relay not touching the ticket before it refuses.  The
// handler only ever sees a bearer ticket, so the session's first attachment
// ticket stands in for a candidate's here: the refusals below are given
// before the relay knows which kind it was offered.
// ---------------------------------------------------------------------------

/// Register an mTLS device and return its control socket and attachment
/// ticket.
async fn mtls_registered(relay: &Relay) -> (Socket, String) {
    let mut control = open(relay, "/v1/tunnel/control", CONTROL_SUBPROTOCOL, None)
        .await
        .expect("control upgrade");
    hello(&mut control, &relay.device).await;
    let welcome = welcome(&mut control).await;
    assert!(!welcome.attachment_ticket.is_empty());
    (control, welcome.attachment_ticket)
}

/// Nothing but keep-alives reaches the device's control socket for `within`:
/// in particular no DATA_READY, which is what redeeming the ticket sends.
async fn nothing_on_control(control: &mut Socket, within: Duration) {
    let until = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(until, control.next()).await {
            Err(_) => return,
            Ok(Some(Ok(ClientMessage::Ping(_) | ClientMessage::Pong(_)))) => {}
            Ok(other) => panic!("the refused dial reached the owner: {other:?}"),
        }
    }
}

/// The relay's DATA_READY for the attached data socket.
async fn data_ready(control: &mut Socket) {
    loop {
        match next(control).await {
            ClientMessage::Text(text) => match crate::wire::parse_control(text.as_bytes()) {
                Ok(ControlMessage::DataReady(_)) => return,
                other => panic!("expected DATA_READY, got {other:?}"),
            },
            ClientMessage::Ping(_) | ClientMessage::Pong(_) => {}
            other => panic!("expected DATA_READY, got {other:?}"),
        }
    }
}

/// `429 SOCKET_LIMIT`: with every device socket permit taken, a data dial is
/// refused before the upgrade, twice with the same ticket, and nothing
/// reaches the owner.  When a permit returns, that same ticket attaches.
#[tokio::test]
async fn a_data_dial_refused_429_leaves_its_ticket_unredeemed() {
    let relay = start_with(true, true, one_device()).await;
    let (mut control, ticket) = mtls_registered(&relay).await;
    // Keep the last steady permit and all simultaneous data overlap
    // permits occupied for both refusals. No fake ticket reaches the owner.
    let holder = relay
        .mtls_admission
        .clone()
        .try_acquire_many_owned(u32::try_from(MAX_ROTATION_SOCKET_OVERLAP + 1).unwrap())
        .expect("all remaining steady and rotation permits");

    for dial in 1..=2 {
        let error = open(&relay, "/v1/tunnel/data", DATA_SUBPROTOCOL, Some(&ticket))
            .await
            .expect_err("a data dial over the socket limit");
        let (status, body) = refused_status(error);
        assert_eq!(status, 429, "dial {dial}: {body}");
        assert!(body.contains("SOCKET_LIMIT"), "dial {dial}: {body}");
        assert!(body.contains("not_dispatched"), "dial {dial}: {body}");
    }
    nothing_on_control(&mut control, Duration::from_millis(300)).await;

    // Capacity returns; the redial carries the ticket the refusals carried.
    drop(holder);
    let _data = timeout(BUDGET, async {
        loop {
            match open(&relay, "/v1/tunnel/data", DATA_SUBPROTOCOL, Some(&ticket)).await {
                Ok(data) => break data,
                Err(error) => {
                    assert_eq!(refused_status(error).0, 429, "only the limit may refuse");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    })
    .await
    .expect("the device socket permit returned");
    data_ready(&mut control).await;
}

/// A peer runtime that is not ready: it has no approved peer keys, which is
/// one of the three things `PeerRuntime::is_ready` requires.  Nothing is
/// ever dialled through it.
pub(in crate::http) fn unready_peer(
    catalog: Arc<MemoryCatalog>,
) -> Arc<crate::peer_runtime::PeerRuntime> {
    use crate::peer_runtime::{PeerRuntime, PeerRuntimeError};
    use crate::routing::{OwnerRouter, RelayIdentity};

    #[cfg(feature = "http3")]
    let client = {
        let endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("peer client endpoint");
        tunnel_transport::PeerClient::new_with_pin_provider(
            endpoint,
            tunnel_transport::SharedPeerPins::empty(),
            tunnel_transport::PeerTransportLimits::default(),
        )
    };
    #[cfg(not(feature = "http3"))]
    let client = tunnel_transport::PeerClient::new_http2_with_pin_provider(
        tunnel_transport::SharedPeerPins::empty(),
        tunnel_transport::PeerTransportLimits::default(),
        None,
    );
    let client = client.expect("peer client");
    let catalog: Arc<dyn Catalog> = catalog;
    let identity = RelayIdentity::new("e1-62-deployment", "unready-relay", "unready-boot")
        .expect("relay identity");
    let router: Arc<OwnerRouter<dyn Catalog>> =
        Arc::new(OwnerRouter::new(catalog, identity).expect("owner router"));
    let no_peers = |_node: &str, _boot: &str, _now: chrono::DateTime<Utc>| async {
        Err(PeerRuntimeError::Membership(
            "this fixture has no peers".to_owned(),
        ))
    };
    let peer = Arc::new(PeerRuntime::new(
        client,
        router,
        Arc::new(no_peers),
        "unready-relay",
        "unready-boot",
    ));
    assert!(!peer.is_ready(), "the fixture relay must be unready");
    peer
}

/// `503 CLUSTER_UNREADY`: a load balancer hands the data dial to a relay
/// that is not ready.  It refuses before the upgrade, twice with the same
/// ticket, and nothing reaches the owner; the same ticket then attaches
/// through a ready relay.
///
/// Both sets of device routes stand in front of one actor, so a ticket the
/// unready routes redeemed would be spent for the ready ones too.
#[tokio::test]
async fn a_data_dial_refused_503_by_an_unready_relay_leaves_its_ticket_unredeemed() {
    let relay = start_with(true, true, RelayLimits::default()).await;
    let (mut control, ticket) = mtls_registered(&relay).await;

    let unready = crate::http::device_router_with_peer(
        relay.handle.clone(),
        None,
        RelayLimits::default(),
        Some(unready_peer(Arc::clone(&relay.catalog))),
    )
    .layer(Extension(
        tunnel_transport::leaf_identity_from_der(relay.device.der.as_ref()).expect("leaf identity"),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let unready_address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        axum::serve(listener, unready.into_make_service())
            .await
            .expect("unready device router");
    });

    for dial in 1..=2 {
        let error = open_at(
            unready_address,
            "/v1/tunnel/data",
            DATA_SUBPROTOCOL,
            Some(&ticket),
        )
        .await
        .expect_err("a data dial at an unready relay");
        let (status, body) = refused_status(error);
        assert_eq!(status, 503, "dial {dial}: {body}");
        assert!(body.contains("CLUSTER_UNREADY"), "dial {dial}: {body}");
        assert!(body.contains("not_dispatched"), "dial {dial}: {body}");
    }
    nothing_on_control(&mut control, Duration::from_millis(300)).await;

    // The redial reaches a ready relay with the ticket the refusals carried.
    let _data = open(&relay, "/v1/tunnel/data", DATA_SUBPROTOCOL, Some(&ticket))
        .await
        .expect("the ready relay upgrades the redial");
    data_ready(&mut control).await;
}

#[path = "warm_tests.rs"]
mod warm_tests;
