//! The relay's side of a tunnel, and the byte streams it carries.
//!
//! A T3 Connect tenant is a tenant of the relay's catalog.  Each account is
//! a user there that owns its hosts, and one more user, the tenant's edge,
//! is the only consumer.  Which account may reach which host is decided
//! before a stream is opened, from the T3 Connect state; the catalog says
//! that a device is genuine, not revoked and of this tenant.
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
use t3_connect_core::{jwt::SigningKey, sha256, wire::Origin};
use t3_connect_store::Tunnel;
use tokio::sync::watch;
use tower::ServiceExt;
use tunnel_catalog::{
    ApprovedJwk, Catalog, CatalogError, CredentialRecord, DeviceKeyReplacement, FixtureDevice,
    GrantSpec, MembershipRecord, MembershipRole, OidcConfig, OidcVerifier, PermissionSet,
    PrincipalIdentity, RedisCatalog, ServiceSpec, TenantRecord, UserRecord,
};
use tunnel_connector::{
    ConnectorConfiguration, DeviceRequest, LoopbackOrigin, ORIGIN_PATH, PROFILE_ID, STREAM_PATH,
    TunnelIo, bridge_config, certificate_pem, profile, write_channel,
};
use tunnel_http_bridge::BridgeConfig;
use tunnel_http_forward::Profile;
use uuid::Uuid;

use crate::keys::{Keys, State};

const EDGE_ISSUER: &str = "https://edge.t3-connect.invalid";
/// Accounts sign in to T3 Connect, never to the relay; no verifier knows
/// this issuer.
const ACCOUNT_ISSUER: &str = "https://accounts.t3-connect.invalid";
const EDGE_AUDIENCE: &str = "t3-connect-relay";
const OPERATION: &str = "http:invoke";
const SERVICE_TYPE: &str = "http-forward";
/// The capability by which a service of the relay names its profile.
const PROFILE_CAPABILITY: &str = "http_forward_profile";

/// The relay's device sockets, and the one a connector opens first.
pub(crate) const DEVICE_SOCKETS: &str = "/v1/tunnel/";
pub(crate) const CONTROL_PATH: &str = "/v1/tunnel/control";

/// A stream outlives the token it was opened with only until the token's
/// expiry, so a token must outlast the longest stream by its own refresh.
const TOKEN_HOURS: i64 = 25;
const TOKEN_REFRESH_MINUTES: i64 = 30;
/// Until the connector has dialed T3 Code.  Its own dial gives up at five
/// seconds.
const OPEN_TIMEOUT: Duration = Duration::from_secs(7);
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
            Self::Down => "the device is not connected",
            Self::OriginUnreachable => "the service on the device does not answer",
            Self::Timeout => "the device did not answer in time",
            Self::Busy => "too many connections",
        })
    }
}

impl std::error::Error for TunnelError {}

/// Why a connector could not join.
#[derive(Debug)]
pub(crate) enum EnrollError {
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
pub(crate) struct Relay {
    pub(crate) catalog: Arc<RedisCatalog>,
    /// Consumer routes that take [`edge_verifier`]'s tokens.
    pub(crate) consumer: Router,
    pub(crate) edge_key: SigningKey,
}

/// One tenant's view of the relay.  Nothing here can name another tenant.
pub(crate) struct Tunnels {
    relay: Arc<Relay>,
    tenant: Uuid,
    token: watch::Sender<Option<(Arc<str>, DateTime<Utc>)>>,
}

/// The catalog's user for a tenant's edge.
fn edge_user(tenant: Uuid) -> Uuid {
    let digest = sha256(format!("t3-connect-edge:{tenant}").as_bytes());
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(id).into_uuid()
}

/// Make a tenant known to the relay's catalog.
pub(crate) async fn add_tenant(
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
                display_name: "T3 Connect edge".to_owned(),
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

/// End a tunnel for good.  Its sessions and streams end with it.
pub(crate) async fn revoke(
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
    pub(crate) fn new(relay: Arc<Relay>, tenant: Uuid) -> Self {
        Self {
            relay,
            tenant,
            token: watch::Sender::new(None),
        }
    }

    /// Whether the relay can authorize against its catalog.
    pub(crate) async fn catalog_answers(&self) -> bool {
        self.relay.catalog.ensure_provisioned().await.is_ok()
    }

    /// Make a tunnel's device known to the relay and describe it to its
    /// connector.  Safe to repeat; of two at once one may fail, and its
    /// connector tries again.
    pub(crate) async fn enroll(
        &self,
        state: &State,
        keys: &Keys,
        account: &str,
        tunnel: &Tunnel,
        request: &DeviceRequest,
        (hostname, control_url): (String, String),
    ) -> Result<ConnectorConfiguration, EnrollError> {
        let now = Utc::now();
        let certificate = state.device_certificate(request, tunnel.id, now)?;
        let credential = CredentialRecord {
            tenant_id: self.tenant,
            device_id: tunnel.id,
            credential_id: Uuid::new_v4(),
            spki_fingerprint: request.fingerprint.clone(),
            serial: None,
            not_before: now - ChronoDuration::minutes(5),
            expires_at: now + ChronoDuration::days(CREDENTIAL_YEARS * 365),
            revoked_at: None,
            active: true,
        };
        match self
            .relay
            .catalog
            .device_active(self.tenant, tunnel.id)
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
                let owner = self.owner(keys, account).await?;
                self.relay
                    .catalog
                    .add_device(
                        &FixtureDevice {
                            tenant_id: self.tenant,
                            device_id: tunnel.id,
                            owner_user_id: owner,
                            display_name: "T3 Code host".to_owned(),
                            active: true,
                            last_seen_at: None,
                        },
                        &credential,
                    )
                    .await?;
            }
        }
        let service = self
            .relay
            .catalog
            .read_service(self.tenant, tunnel.id, tunnel.id);
        if service.await?.is_none() {
            let mut capabilities = serde_json::Map::new();
            capabilities.insert(PROFILE_CAPABILITY.into(), PROFILE_ID.into());
            self.relay
                .catalog
                .add_service(&ServiceSpec {
                    tenant_id: self.tenant,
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
        self.relay
            .catalog
            .upsert_grant(&GrantSpec {
                tenant_id: self.tenant,
                principal_id: edge_user(self.tenant),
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
            control_url,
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
            .relay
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
                    tenant_id: self.tenant,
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

    /// End a tunnel for good.
    pub(crate) async fn revoke(&self, tunnel_id: Uuid) -> Result<(), CatalogError> {
        revoke(&self.relay.catalog, self.tenant, tunnel_id).await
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
            "/v1/devices/{tunnel_id}/services/{tunnel_id}/http{path}"
        ))
        .header(header::HOST, "relay")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(body)
        .map_err(|_| TunnelError::Down)?;
        match tokio::time::timeout(OPEN_TIMEOUT, self.relay.consumer.clone().oneshot(request)).await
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
        tracing::warn!("t3-connect: tunnel {tunnel_id}: relay refused {status} {code}");
    }
    TunnelError::Down
}

/// An origin the connector will dial.
pub(crate) fn loopback(origin: &Origin) -> Option<LoopbackOrigin> {
    LoopbackOrigin::new(&origin.local_http_host, origin.local_http_port.get()).ok()
}
