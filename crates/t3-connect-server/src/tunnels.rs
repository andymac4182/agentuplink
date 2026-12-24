//! The embedded Agent Uplink relay and the byte streams it carries.
//!
//! In the relay's terms there is one tenant.  Each T3 Connect account is a
//! user that owns its hosts, and one more user, the edge, is the only
//! consumer.  Which account may reach which host is decided before a stream
//! is opened, from the T3 Connect state; the catalog only has to say that a
//! device is genuine and not revoked.

use std::{collections::BTreeSet, fmt, sync::Arc, time::Duration};

use axum::{Router, body::Body};
use bytes::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::json;
use t3_connect_core::wire::Origin;
use t3_connect_store::Tunnel;
use t3_connect_tunnel::{
    ConnectorConfiguration, LoopbackOrigin, ORIGIN_PATH, PROFILE_ID, SERVER_PATH_PREFIX,
    STREAM_PATH, TunnelIo, bridge_config, certificate_pem, profile, write_channel,
};
use tokio::sync::watch;
use tower::ServiceExt;
use tunnel_catalog::{
    ApprovedJwk, Catalog, CatalogError, CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec,
    MembershipRecord, MembershipRole, OidcConfig, OidcVerifier, PermissionSet, PrincipalIdentity,
    RedisCatalog, ServiceSpec, TenantRecord, UserRecord,
};
use tunnel_relay::{
    DeviceKeyProofConfig, EmbeddedIngress, EmbeddedOptions, HTTP_FORWARD_PROFILE_CAPABILITY,
    HTTP_OPEN_SMALL_256_PENDING_OPERATIONS, HTTP_OPEN_SMALL_256_PENDING_PER_OWNER,
    HTTP_OPEN_SMALL_256_STREAMS, HttpForwardExport, HttpForwardExports, HttpOpenProfile,
    HttpWindow, ListenerSocketOptions, Relay, RelayLimits, RelayOptions, RunningRelay,
};
use uuid::Uuid;

use crate::keys::Keys;

const TENANT: Uuid = Uuid::from_u128(0x7433_636f_6e6e_4563_8000_0000_0000_0001);
const EDGE_USER: Uuid = Uuid::from_u128(0x7433_636f_6e6e_4563_8000_0000_0000_0002);
const EDGE_ISSUER: &str = "https://edge.t3-connect.invalid";
/// Accounts sign in to T3 Connect, never to the relay; the verifier does
/// not know this issuer.
const ACCOUNT_ISSUER: &str = "https://accounts.t3-connect.invalid";
const EDGE_SUBJECT: &str = "edge";
const EDGE_AUDIENCE: &str = "t3-connect-relay";
const EDGE_KEY_ID: &str = "edge";
const OPERATION: &str = "http:invoke";
const SERVICE_TYPE: &str = "http-forward";

/// A stream outlives the token it was opened with only until the token's
/// expiry, so a token must outlast the longest stream by its own refresh.
const TOKEN_HOURS: i64 = 25;
const TOKEN_REFRESH_MINUTES: i64 = 30;
/// Until the connector has dialed T3 Code.  Its own dial gives up at five
/// seconds.
const OPEN_TIMEOUT: Duration = Duration::from_secs(7);
/// Device connections at once in their HTTP phase.
const MAX_CONNECTIONS: usize = 256;
const CREDENTIAL_YEARS: i64 = 30;
/// The most the relay takes.
pub(crate) const MAX_TUNNELS_PER_USER: usize = 64;

/// Why no stream to a host could be opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TunnelError {
    /// No connector is connected, or it was revoked.
    Down,
    /// The connector is there and T3 Code behind it does not accept.
    OriginUnreachable,
    Timeout,
    /// Someone holds every stream this request could have had.
    Busy,
}

impl fmt::Display for TunnelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Down => "the host is not connected",
            Self::OriginUnreachable => "T3 Code on the host does not answer",
            Self::Timeout => "the host did not answer in time",
            Self::Busy => "too many connections",
        })
    }
}

impl std::error::Error for TunnelError {}

pub(crate) struct Tunnels {
    catalog: Arc<RedisCatalog>,
    ingress: EmbeddedIngress,
    router: Router,
    signer: EncodingKey,
    token: watch::Sender<Option<(Arc<str>, DateTime<Utc>)>>,
}

/// What a fresh catalog namespace starts with.
pub(crate) fn initial_records() -> CatalogFixture {
    CatalogFixture {
        tenants: vec![TenantRecord {
            tenant_id: TENANT,
            display_name: "T3 Connect".to_owned(),
            active: true,
        }],
        users: vec![UserRecord {
            user_id: EDGE_USER,
            display_name: "T3 Connect edge".to_owned(),
        }],
        identities: vec![PrincipalIdentity {
            issuer: EDGE_ISSUER.to_owned(),
            subject: EDGE_SUBJECT.to_owned(),
            user_id: EDGE_USER,
        }],
        memberships: vec![MembershipRecord {
            tenant_id: TENANT,
            user_id: EDGE_USER,
            role: MembershipRole::Member,
            active: true,
        }],
        ..CatalogFixture::default()
    }
}

impl Tunnels {
    pub(crate) async fn start(
        catalog: Arc<RedisCatalog>,
        keys: &Keys,
        relay_host: &str,
    ) -> Result<(Self, RunningRelay), Box<dyn std::error::Error + Send + Sync>> {
        // The edge's key lives and dies with this process: nothing outside
        // it ever sees a token.
        let edge_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        let jwk = ApprovedJwk::from_ed25519_der(EDGE_KEY_ID, edge_key.public_key_raw())?;
        let verifier = OidcVerifier::new(OidcConfig::new(
            EDGE_ISSUER,
            [EDGE_AUDIENCE.to_owned()],
            vec![jwk],
        )?)?;
        let mut options = RelayOptions::new(Arc::new(verifier));
        options.deployment_incarnation.clone_from(&keys.incarnation);
        // The profile for 512 streams on one relay, which comes with these
        // window sizes.  A connector does not ask for its other half, so a
        // host stays at 64.
        options.limits = RelayLimits {
            max_devices_per_user: MAX_TUNNELS_PER_USER,
            max_streams_per_device: HTTP_OPEN_SMALL_256_STREAMS,
            max_pending_operations: HTTP_OPEN_SMALL_256_PENDING_OPERATIONS,
            max_pending_operations_per_owner: HTTP_OPEN_SMALL_256_PENDING_PER_OWNER,
            max_queue_messages: 512,
            max_queue_bytes: HttpWindow::RELAY_QUEUE_BYTES,
            http_window_kib: HttpWindow::MiB1,
            http_window_large_pool: true,
            http_open_reservations: true,
            http_open_profile: HttpOpenProfile::Small256,
            ..RelayLimits::default()
        };
        let profile = profile().map_err(|error| format!("tunnel profile: {error:?}"))?;
        let config = bridge_config().map_err(|error| format!("tunnel limits: {error:?}"))?;
        let running = Relay::start_embedded(
            options,
            catalog.clone(),
            None,
            ListenerSocketOptions {
                http_forward: Some(HttpForwardExports::new().with_profile(
                    PROFILE_ID,
                    HttpForwardExport::new(Arc::new(profile), config),
                )?),
                ..ListenerSocketOptions::default()
            },
            EmbeddedOptions {
                device_key_proof: DeviceKeyProofConfig::new(
                    keys.device_ca_pem.as_bytes(),
                    [relay_host],
                )?,
                path_prefix: Some(SERVER_PATH_PREFIX.to_owned()),
                max_connections: MAX_CONNECTIONS,
                drop_request_headers: Vec::new(),
            },
        )
        .await?;
        let ingress = running
            .embedded()
            .ok_or("the relay did not start embedded")?
            .clone();
        let tunnels = Self {
            catalog,
            router: ingress.router(),
            ingress,
            signer: EncodingKey::from_ed_der(&edge_key.serialize_der()),
            token: watch::Sender::new(None),
        };
        Ok((tunnels, running))
    }

    pub(crate) fn ingress(&self) -> &EmbeddedIngress {
        &self.ingress
    }

    /// Whether the relay can authorize against its catalog.
    pub(crate) async fn catalog_answers(&self) -> bool {
        self.catalog.ensure_provisioned().await.is_ok()
    }

    /// Make a tunnel's device known to the relay and describe it to its
    /// connector.  Safe to repeat; of two at once one may fail, and its
    /// connector tries again.
    pub(crate) async fn enroll(
        &self,
        keys: &Keys,
        account: &str,
        tunnel: &Tunnel,
        hostname: String,
    ) -> Result<ConnectorConfiguration, Box<dyn std::error::Error + Send + Sync>> {
        let now = Utc::now();
        let certificate = keys.device_certificate(tunnel.id, now)?;
        match self.catalog.device_active(TENANT, tunnel.id).await? {
            Some(true) => {}
            Some(false) => return Err("the tunnel was revoked".into()),
            None => {
                let owner = self.owner(keys, account).await?;
                let fingerprint = tunnel_identity::spki_sha256_from_der(certificate.der())?;
                self.catalog
                    .add_device(
                        &FixtureDevice {
                            tenant_id: TENANT,
                            device_id: tunnel.id,
                            owner_user_id: owner,
                            display_name: "T3 Code host".to_owned(),
                            active: true,
                            last_seen_at: None,
                        },
                        &CredentialRecord {
                            tenant_id: TENANT,
                            device_id: tunnel.id,
                            credential_id: tunnel.id,
                            spki_fingerprint: fingerprint.to_hex(),
                            serial: None,
                            not_before: now - ChronoDuration::minutes(5),
                            expires_at: now + ChronoDuration::days(CREDENTIAL_YEARS * 365),
                            revoked_at: None,
                            active: true,
                        },
                    )
                    .await?;
            }
        }
        let service = self.catalog.read_service(TENANT, tunnel.id, tunnel.id);
        if service.await?.is_none() {
            let mut capabilities = serde_json::Map::new();
            capabilities.insert(HTTP_FORWARD_PROFILE_CAPABILITY.into(), PROFILE_ID.into());
            self.catalog
                .add_service(&ServiceSpec {
                    tenant_id: TENANT,
                    device_id: tunnel.id,
                    service_id: tunnel.id,
                    service_type: SERVICE_TYPE.to_owned(),
                    display_name: "T3 Code".to_owned(),
                    capabilities: capabilities.into(),
                    version: 1,
                    active: true,
                })
                .await?;
        }
        self.catalog
            .upsert_grant(&GrantSpec {
                tenant_id: TENANT,
                principal_id: EDGE_USER,
                device_id: tunnel.id,
                service_id: tunnel.id,
                permissions: PermissionSet {
                    operations: BTreeSet::from([OPERATION.to_owned()]),
                },
                constraints: json!({}),
                expires_at: None,
                active: true,
            })
            .await?;
        Ok(ConnectorConfiguration {
            device_id: tunnel.id,
            service_id: tunnel.id,
            certificate_pem: certificate_pem(certificate.der()),
            control_path: format!("{SERVER_PATH_PREFIX}/v1/tunnel/control"),
            hostname,
            origin: loopback(&tunnel.origin).ok_or("the tunnel's origin is not loopback")?,
        })
    }

    /// The catalog's user for an account, added when it is new.  The catalog
    /// never learns the account's own id.
    async fn owner(&self, keys: &Keys, account: &str) -> Result<Uuid, CatalogError> {
        let digest = keys.derive("catalog-user", account);
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        let user_id = uuid::Builder::from_custom_bytes(id).into_uuid();
        let added = self
            .catalog
            .add_user(
                &UserRecord {
                    user_id,
                    display_name: "T3 Connect account".to_owned(),
                },
                &PrincipalIdentity {
                    issuer: ACCOUNT_ISSUER.to_owned(),
                    subject: user_id.to_string(),
                    user_id,
                },
                &MembershipRecord {
                    tenant_id: TENANT,
                    user_id,
                    role: MembershipRole::Member,
                    active: true,
                },
            )
            .await;
        match added {
            // Known already.  Were it anything else, adding the device for
            // this user is what fails.
            Ok(()) | Err(CatalogError::Conflict(_)) => Ok(user_id),
            Err(error) => Err(error),
        }
    }

    /// End a tunnel for good.  Its sessions and streams end with it.
    pub(crate) async fn revoke(&self, tunnel_id: Uuid) -> Result<(), CatalogError> {
        match self
            .catalog
            .revoke_device(TENANT, tunnel_id, Utc::now())
            .await
        {
            // The host never enrolled.
            Ok(_) | Err(CatalogError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Open one byte stream to T3 Code on a host.
    pub(crate) async fn open(&self, tunnel_id: Uuid) -> Result<TunnelIo, TunnelError> {
        let (sender, body) = write_channel();
        let response = self.call(tunnel_id, STREAM_PATH, Body::new(body)).await?;
        if response.status() == StatusCode::OK {
            return Ok(TunnelIo::new(response.into_body(), sender));
        }
        Err(refusal(tunnel_id, response).await)
    }

    /// Tell a connected host where T3 Code listens now.  A host that is not
    /// connected learns it when it enrolls.
    pub(crate) async fn move_origin(
        &self,
        tunnel_id: Uuid,
        origin: &Origin,
    ) -> Result<(), TunnelError> {
        let origin = loopback(origin).ok_or(TunnelError::OriginUnreachable)?;
        let body = serde_json::to_vec(&origin).map_err(|_| TunnelError::OriginUnreachable)?;
        let response = self
            .call(
                tunnel_id,
                ORIGIN_PATH,
                Body::new(Full::new(Bytes::from(body))),
            )
            .await?;
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(());
        }
        Err(refusal(tunnel_id, response).await)
    }

    async fn call(
        &self,
        tunnel_id: Uuid,
        path: &str,
        body: Body,
    ) -> Result<http::Response<Body>, TunnelError> {
        let token = self.token().ok_or(TunnelError::Down)?;
        let request = Request::post(format!(
            "{SERVER_PATH_PREFIX}/v1/devices/{tunnel_id}/services/{tunnel_id}/http{path}"
        ))
        .header(header::HOST, "relay")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(body)
        .map_err(|_| TunnelError::Down)?;
        match tokio::time::timeout(OPEN_TIMEOUT, self.router.clone().oneshot(request)).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(never)) => match never {},
            Err(_) => Err(TunnelError::Timeout),
        }
    }

    fn token(&self) -> Option<Arc<str>> {
        let now = Utc::now();
        if let Some((token, issued)) = &*self.token.borrow()
            && now - *issued < ChronoDuration::minutes(TOKEN_REFRESH_MINUTES)
        {
            return Some(token.clone());
        }
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(EDGE_KEY_ID.to_owned());
        let claims = json!({
            "iss": EDGE_ISSUER,
            "aud": EDGE_AUDIENCE,
            "sub": EDGE_SUBJECT,
            "scope": OPERATION,
            "iat": now.timestamp(),
            "nbf": now.timestamp(),
            "exp": (now + ChronoDuration::hours(TOKEN_HOURS)).timestamp(),
        });
        let token: Arc<str> = jsonwebtoken::encode(&header, &claims, &self.signer)
            .ok()?
            .into();
        self.token.send_replace(Some((token.clone(), now)));
        Some(token)
    }
}

/// The relay answers its own refusals with a JSON code; the connector
/// answers with a bare status.
async fn refusal(tunnel_id: Uuid, response: http::Response<Body>) -> TunnelError {
    let status = response.status();
    let body = Limited::new(response.into_body(), 4096)
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();
    if status == StatusCode::BAD_GATEWAY && body.is_empty() {
        return TunnelError::OriginUnreachable;
    }
    let code = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|body| {
            let code = body.get("code").or_else(|| body.pointer("/error/code"))?;
            code.as_str().map(str::to_owned)
        })
        .unwrap_or_default();
    if matches!(code.as_str(), "ADMISSION_LIMIT" | "STREAM_LIMIT") {
        return TunnelError::Busy;
    }
    // A tunnel no connector has used yet is not in the catalog.
    if !matches!(code.as_str(), "DEVICE_OFFLINE" | "DEVICE_NOT_FOUND") {
        eprintln!("t3-connect-server: tunnel {tunnel_id}: relay refused {status} {code}");
    }
    TunnelError::Down
}

/// An origin the connector will dial.
pub(crate) fn loopback(origin: &Origin) -> Option<LoopbackOrigin> {
    LoopbackOrigin::new(&origin.local_http_host, origin.local_http_port.get()).ok()
}
