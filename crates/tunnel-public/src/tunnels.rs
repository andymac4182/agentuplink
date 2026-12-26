//! The relay's side of a tunnel, and the byte streams it carries.
//!
//! Each account of a tenant is a user of the relay's catalog that owns its
//! devices, and one more user, the tenant's edge, is the only consumer.  Who
//! may reach which address is decided before a stream is opened; the catalog
//! says that a device is genuine, not revoked and of this tenant.
//!
//! The edge calls the relay's own consumer routes in this process, with a
//! token only this process and its peers can make and only those routes take.

use std::{collections::BTreeSet, fmt, sync::Arc, time::Duration};

use axum::{Router, body::Body};
use bytes::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use serde_json::json;
use tokio::sync::watch;
use tower::ServiceExt;
use tunnel_catalog::{
    ApprovedJwk, Catalog, CatalogError, CredentialRecord, DeviceKeyReplacement, FixtureDevice,
    GrantSpec, MembershipRecord, MembershipRole, OidcConfig, OidcVerifier, PermissionSet,
    PrincipalIdentity, PublicAddress, RedisCatalog, ServiceSpec, TenantRecord, UserRecord,
};
use tunnel_connector::{
    CONNECT_PATH, ConnectorConfiguration, DeviceRequest, LoopbackOrigin, ORIGIN_PATH, PROFILE_ID,
    STREAM_PATH, TARGET_HEADER, Target, TunnelIo, bridge_config, certificate_pem, profile,
    write_channel,
};
use tunnel_http_bridge::BridgeConfig;
use tunnel_http_forward::Profile;
use uuid::Uuid;

use crate::{
    digest::sha256,
    jwt::SigningKey,
    keys::{Keys, State},
};

const EDGE_ISSUER: &str = "https://edge.public.invalid";
/// Accounts sign in to their tenant, never to the relay; no verifier knows
/// this issuer.
const ACCOUNT_ISSUER: &str = "https://accounts.public.invalid";
const EDGE_AUDIENCE: &str = "public-relay";
const OPERATION: &str = "http:invoke";
const SERVICE_TYPE: &str = "http-forward";
/// The capability by which a service of the relay names its profile.
const PROFILE_CAPABILITY: &str = "http_forward_profile";

/// The relay's device sockets, and the one a connector opens first.
pub const DEVICE_SOCKETS: &str = "/v1/tunnel/";
pub const CONTROL_PATH: &str = "/v1/tunnel/control";

/// A stream outlives the token it was opened with only until the token's
/// expiry, so a token must outlast the longest stream by its own refresh.
const TOKEN_HOURS: i64 = 25;
const TOKEN_REFRESH_MINUTES: i64 = 30;
const CREDENTIAL_YEARS: i64 = 30;
/// The most the relay takes.
pub const MAX_TUNNELS_PER_USER: usize = 64;

/// Why no stream to a host could be opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TunnelError {
    /// No connector is connected, or it was revoked.
    Down,
    /// The connector is there and the service behind it does not accept.
    OriginUnreachable,
    Timeout,
    /// Someone holds every stream this request could have had.
    Busy,
}

impl fmt::Display for TunnelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Down => "the device is not connected",
            Self::OriginUnreachable => "the service on the device does not answer",
            Self::Timeout => "the device did not answer in time",
            Self::Busy => "too many connections",
        })
    }
}

impl std::error::Error for TunnelError {}

/// Why a device opened no connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectError {
    Tunnel(TunnelError),
    /// The device's owner has no rule for the target.
    NotAllowed,
    /// The device's program is older than this.
    TooOld,
}

/// Why a connector could not join.
#[derive(Debug)]
pub enum EnrollError {
    /// The device has a newer key.
    KeyReplaced,
    Failed(Box<dyn std::error::Error + Send + Sync>),
}

impl<E: Into<Box<dyn std::error::Error + Send + Sync>>> From<E> for EnrollError {
    fn from(error: E) -> Self {
        Self::Failed(error.into())
    }
}

/// The verifier for the token the edge calls the relay's consumer routes
/// with.  It knows no other issuer, and no other verifier knows this one.
///
/// # Errors
/// Keys that cannot be used.
pub fn edge_verifier(state: &State) -> Result<OidcVerifier, String> {
    let key = state.edge_key().map_err(|error| error.to_string())?;
    let jwk = ApprovedJwk::from_ed25519_der(key.key_id(), key.public().as_bytes())
        .map_err(|error| error.to_string())?;
    OidcConfig::new(EDGE_ISSUER, [EDGE_AUDIENCE.to_owned()], vec![jwk])
        .and_then(OidcVerifier::new)
        .map_err(|error| error.to_string())
}

/// The `http-forward/1` profile the relay's consumer routes must serve.
///
/// # Errors
/// Never for the profile as it is written.
pub fn edge_profile() -> Result<(&'static str, Profile, BridgeConfig), String> {
    let policies = profile().map_err(|error| format!("tunnel profile: {error:?}"))?;
    let config = bridge_config().map_err(|error| format!("tunnel limits: {error:?}"))?;
    Ok((PROFILE_ID, policies, config))
}

/// What every tenant's edge shares of the relay.
pub struct Relay {
    pub catalog: Arc<RedisCatalog>,
    /// Consumer routes that take [`edge_verifier`]'s tokens.
    pub consumer: Router,
    pub edge_key: SigningKey,
    /// Until the connector has dialed the service.
    pub open_timeout: Duration,
}

/// One tenant's view of the relay.  Nothing here can name another tenant.
pub struct Tunnels {
    relay: Arc<Relay>,
    tenant: Uuid,
    token: watch::Sender<Option<(Arc<str>, DateTime<Utc>)>>,
}

/// The catalog's user for a tenant's edge.
fn edge_user(tenant: Uuid) -> Uuid {
    let digest = sha256(format!("public-edge:{tenant}").as_bytes());
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(id).into_uuid()
}

/// Make a tenant known to the relay's catalog.
pub async fn add_tenant(
    catalog: &RedisCatalog,
    tenant: Uuid,
    name: &str,
) -> Result<(), CatalogError> {
    let user_id = edge_user(tenant);
    catalog
        .add_tenant(
            &TenantRecord {
                tenant_id: tenant,
                display_name: name.to_owned(),
                active: true,
            },
            &UserRecord {
                user_id,
                display_name: "Public edge".to_owned(),
            },
            &PrincipalIdentity {
                issuer: EDGE_ISSUER.to_owned(),
                subject: tenant.to_string(),
                user_id,
            },
            &MembershipRecord {
                tenant_id: tenant,
                user_id,
                role: MembershipRole::Member,
                active: true,
            },
        )
        .await
}

/// The catalog's user for an account, added when it is new.  The catalog
/// never learns the account's own id.
async fn owner(
    catalog: &RedisCatalog,
    tenant: Uuid,
    keys: &Keys,
    account: &str,
) -> Result<Uuid, CatalogError> {
    let digest = keys.derive("catalog-user", account);
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    let user_id = uuid::Builder::from_custom_bytes(id).into_uuid();
    let added = catalog
        .add_user(
            &UserRecord {
                user_id,
                display_name: "Public account".to_owned(),
            },
            &PrincipalIdentity {
                issuer: ACCOUNT_ISSUER.to_owned(),
                subject: user_id.to_string(),
                user_id,
            },
            &MembershipRecord {
                tenant_id: tenant,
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

/// The record of a key that a device has.
fn credential(tenant: Uuid, device: Uuid, fingerprint: &str) -> CredentialRecord {
    let now = Utc::now();
    CredentialRecord {
        tenant_id: tenant,
        device_id: device,
        credential_id: Uuid::new_v4(),
        spki_fingerprint: fingerprint.to_owned(),
        serial: None,
        not_before: now - ChronoDuration::minutes(5),
        expires_at: now + ChronoDuration::days(CREDENTIAL_YEARS * 365),
        revoked_at: None,
        active: true,
    }
}

async fn add_device(
    catalog: &RedisCatalog,
    keys: &Keys,
    address: &PublicAddress,
    credential: &CredentialRecord,
) -> Result<(), CatalogError> {
    let owner = owner(catalog, address.tenant_id, keys, &address.account).await?;
    catalog
        .add_device(
            &FixtureDevice {
                tenant_id: address.tenant_id,
                device_id: address.device_id,
                owner_user_id: owner,
                display_name: "Public device".to_owned(),
                active: true,
                last_seen_at: None,
            },
            credential,
        )
        .await
}

/// Know a device that joined elsewhere by the keys it had there, in the order
/// it had them.  An earlier one is refused here as it was there.
pub async fn receive(
    catalog: &RedisCatalog,
    keys: &Keys,
    address: &PublicAddress,
    fingerprints: &[String],
) -> Result<(), CatalogError> {
    let (tenant, device) = (address.tenant_id, address.device_id);
    if catalog.public_address(tenant, device).await?.is_none() {
        catalog.add_public_address(address, u32::MAX).await?;
    }
    for fingerprint in fingerprints {
        let credential = credential(tenant, device, fingerprint);
        if catalog.device_active(tenant, device).await?.is_none() {
            add_device(catalog, keys, address, &credential).await?;
        } else {
            catalog.replace_device_key(&credential).await?;
        }
    }
    Ok(())
}

/// End a tunnel for good.  Its sessions and streams end with it.
pub async fn revoke(
    catalog: &RedisCatalog,
    tenant: Uuid,
    tunnel_id: Uuid,
) -> Result<(), CatalogError> {
    match catalog.revoke_device(tenant, tunnel_id, Utc::now()).await {
        // The host never enrolled.
        Ok(_) | Err(CatalogError::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

impl Tunnels {
    pub fn new(relay: Arc<Relay>, tenant: Uuid) -> Self {
        Self {
            relay,
            tenant,
            token: watch::Sender::new(None),
        }
    }

    /// The relay's catalog.  Callers name this tenant's records only.
    pub fn catalog(&self) -> &RedisCatalog {
        &self.relay.catalog
    }

    /// Whether the relay can authorize against its catalog.
    pub async fn catalog_answers(&self) -> bool {
        self.relay.catalog.ensure_provisioned().await.is_ok()
    }

    /// Make a tunnel's device known to the relay and describe it to its
    /// connector.  Safe to repeat; of two at once one may fail, and its
    /// connector tries again.
    pub async fn enroll(
        &self,
        state: &State,
        keys: &Keys,
        address: &PublicAddress,
        request: &DeviceRequest,
        (hostname, control_url): (String, String),
    ) -> Result<ConnectorConfiguration, EnrollError> {
        let now = Utc::now();
        let certificate = state.device_certificate(request, address.device_id, now)?;
        let credential = credential(self.tenant, address.device_id, &request.fingerprint);
        match self
            .relay
            .catalog
            .device_active(self.tenant, address.device_id)
            .await?
        {
            Some(true) => {
                let replaced = self.relay.catalog.replace_device_key(&credential).await?;
                if replaced == DeviceKeyReplacement::Superseded {
                    return Err(EnrollError::KeyReplaced);
                }
            }
            Some(false) => return Err(EnrollError::Failed("the tunnel was revoked".into())),
            None => {
                add_device(&self.relay.catalog, keys, address, &credential).await?;
            }
        }
        let service =
            self.relay
                .catalog
                .read_service(self.tenant, address.device_id, address.device_id);
        if service.await?.is_none() {
            let mut capabilities = serde_json::Map::new();
            capabilities.insert(PROFILE_CAPABILITY.into(), PROFILE_ID.into());
            self.relay
                .catalog
                .add_service(&ServiceSpec {
                    tenant_id: self.tenant,
                    device_id: address.device_id,
                    service_id: address.device_id,
                    service_type: SERVICE_TYPE.to_owned(),
                    display_name: "Public service".to_owned(),
                    capabilities: capabilities.into(),
                    version: 1,
                    active: true,
                })
                .await?;
        }
        self.relay
            .catalog
            .upsert_grant(&GrantSpec {
                tenant_id: self.tenant,
                principal_id: edge_user(self.tenant),
                device_id: address.device_id,
                service_id: address.device_id,
                permissions: PermissionSet {
                    operations: BTreeSet::from([OPERATION.to_owned()]),
                },
                constraints: json!({}),
                expires_at: None,
                active: true,
            })
            .await?;
        Ok(ConnectorConfiguration {
            device_id: address.device_id,
            service_id: address.device_id,
            certificate_pem: certificate_pem(certificate.der()),
            control_url,
            hostname,
            origin: LoopbackOrigin::new(&address.origin_host, address.origin_port)?,
        })
    }

    /// End a tunnel for good.
    pub async fn revoke(&self, tunnel_id: Uuid) -> Result<(), CatalogError> {
        revoke(&self.relay.catalog, self.tenant, tunnel_id).await
    }

    /// Open one byte stream to the service on a device.
    pub async fn open(&self, tunnel_id: Uuid) -> Result<TunnelIo, TunnelError> {
        let (sender, body) = write_channel();
        let request = Request::post(STREAM_PATH);
        let response = self.call(tunnel_id, request, Body::new(body)).await?;
        if response.status() == StatusCode::OK {
            return Ok(TunnelIo::new(response.into_body(), sender));
        }
        Err(refusal(
            tunnel_id,
            response.status(),
            code_of(response).await,
        ))
    }

    /// Tell a connected device where its service listens now.  One that is not
    /// connected learns it when it enrolls.
    pub async fn move_origin(
        &self,
        tunnel_id: Uuid,
        origin: &LoopbackOrigin,
    ) -> Result<(), TunnelError> {
        let body = serde_json::to_vec(origin).map_err(|_| TunnelError::OriginUnreachable)?;
        let body = Body::new(Full::new(Bytes::from(body)));
        let response = self
            .call(tunnel_id, Request::post(ORIGIN_PATH), body)
            .await?;
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(());
        }
        Err(refusal(
            tunnel_id,
            response.status(),
            code_of(response).await,
        ))
    }

    /// Have a device open a connection of its own to `target`.
    pub async fn connect(
        &self,
        tunnel_id: Uuid,
        target: &Target,
    ) -> Result<TunnelIo, ConnectError> {
        let (sender, body) = write_channel();
        let request = Request::post(CONNECT_PATH).header(TARGET_HEADER, target.to_string());
        let response = self
            .call(tunnel_id, request, Body::new(body))
            .await
            .map_err(ConnectError::Tunnel)?;
        let status = response.status();
        if status == StatusCode::OK {
            return Ok(TunnelIo::new(response.into_body(), sender));
        }
        let code = code_of(response).await;
        Err(match (status, &code) {
            (StatusCode::FORBIDDEN, None) => ConnectError::NotAllowed,
            (StatusCode::GATEWAY_TIMEOUT, None) => ConnectError::Tunnel(TunnelError::Timeout),
            (StatusCode::SERVICE_UNAVAILABLE, None) => ConnectError::Tunnel(TunnelError::Busy),
            // A device from before there was such a request knows no such path.
            (_, Some(code)) if code == INVALID_HEAD => ConnectError::TooOld,
            _ => ConnectError::Tunnel(refusal(tunnel_id, status, code)),
        })
    }

    /// Send a request with only a path to a device.
    async fn call(
        &self,
        tunnel_id: Uuid,
        request: http::request::Builder,
        body: Body,
    ) -> Result<http::Response<Body>, TunnelError> {
        let token = self.token().ok_or(TunnelError::Down)?;
        let path = request.uri_ref().map(http::Uri::path).unwrap_or_default();
        let path = format!("/v1/devices/{tunnel_id}/services/{tunnel_id}/http{path}");
        let request = request
            .uri(path)
            .header(header::HOST, "relay")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(body)
            .map_err(|_| TunnelError::Down)?;
        match tokio::time::timeout(
            self.relay.open_timeout,
            self.relay.consumer.clone().oneshot(request),
        )
        .await
        {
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
        let claims = json!({
            "iss": EDGE_ISSUER,
            "aud": EDGE_AUDIENCE,
            "sub": self.tenant.to_string(),
            "scope": OPERATION,
            "iat": now.timestamp(),
            "nbf": now.timestamp(),
            "exp": (now + ChronoDuration::hours(TOKEN_HOURS)).timestamp(),
        });
        let token: Arc<str> = self.relay.edge_key.sign("JWT", &claims).ok()?.into();
        self.token.send_replace(Some((token.clone(), now)));
        Some(token)
    }
}

/// `http-forward/1`'s code for a request its receiver does not take.
const INVALID_HEAD: &str = "HTTP_INVALID_HEAD";

/// The code in a refusal of the relay's own.  The connector answers with a
/// bare status, which has none.
async fn code_of(response: http::Response<Body>) -> Option<String> {
    let body = Limited::new(response.into_body(), 4096)
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();
    if body.is_empty() {
        return None;
    }
    let code = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|body| {
            let code = body.get("code").or_else(|| body.pointer("/error/code"))?;
            code.as_str().map(str::to_owned)
        });
    Some(code.unwrap_or_default())
}

fn refusal(tunnel_id: Uuid, status: StatusCode, code: Option<String>) -> TunnelError {
    if status == StatusCode::BAD_GATEWAY && code.is_none() {
        return TunnelError::OriginUnreachable;
    }
    let code = code.unwrap_or_default();
    if matches!(code.as_str(), "ADMISSION_LIMIT" | "STREAM_LIMIT") {
        return TunnelError::Busy;
    }
    // A tunnel no connector has used yet is not in the catalog.
    if !matches!(code.as_str(), "DEVICE_OFFLINE" | "DEVICE_NOT_FOUND") {
        tracing::warn!("public: tunnel {tunnel_id}: relay refused {status} {code}");
    }
    TunnelError::Down
}
