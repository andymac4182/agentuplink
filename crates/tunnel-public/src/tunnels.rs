//! The relay's side of a tunnel, and the byte streams it carries.
//!
//! Each account of a tenant is a user of the relay's catalog that owns its
//! devices, and one more user, the tenant's edge, is the only consumer.  Who
//! may reach which address is decided before a stream is opened; the catalog
//! says that a device is genuine, not revoked and of this tenant.
//!
//! The edge calls the relay's own consumer routes in this process, with a
//! token only this process and its peers can make and only those routes take.

use std::{
    any::Any,
    collections::{BTreeSet, HashMap},
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Body,
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use serde_json::json;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tunnel_catalog::{
    ApprovedJwk, AuthenticatedConsumer, Catalog, CatalogError, CredentialRecord,
    DeviceKeyReplacement, FixtureDevice, GrantSpec, MembershipRecord, MembershipRole, OidcConfig,
    OidcVerifier, PermissionSet, PrincipalIdentity, PublicAddress, RedisCatalog, ServiceSpec,
    TenantRecord, UserRecord,
};
use tunnel_connect::Refusal;
use tunnel_connector::{
    CONNECT_PATH, ConnectorConfiguration, DeviceRequest, HTTP_PROXY, HttpProxyService,
    LoopbackOrigin, ORIGIN_PATH, PROFILE_ID, STREAM_PATH, TARGET_HEADER, Target, TunnelIo,
    WriteBody, bridge_config, certificate_pem, profile, write_channel,
};
use tunnel_http_bridge::{
    Addressed, BridgeConfig, Execution, FromDevice, GatewayError, HttpErrorCode, PlainBodies,
    Relays,
};
use tunnel_http_forward::{Profile, proxy};
use uuid::Uuid;

use crate::{
    cluster::{Cluster, Connections},
    digest::sha256,
    jwt::SigningKey,
    keys::{Keys, State},
    returning::Returning,
};

const EDGE_ISSUER: &str = "https://edge.public.invalid";
/// Accounts sign in to their tenant, never to the relay; no verifier knows
/// this issuer.
const ACCOUNT_ISSUER: &str = "https://accounts.public.invalid";
const EDGE_AUDIENCE: &str = "public-relay";
const OPERATION: &str = "http:invoke";
/// The one that a CONNECT through a service needs instead.
const CONNECT_OPERATION: &str = "http:connect";
const SERVICE_TYPE: &str = "http-forward";
/// The capability by which a service of the relay names its profile.
const PROFILE_CAPABILITY: &str = "http_forward_profile";
/// The capability that holds the settings of an `http-proxy-v1` service.
const PROXY_OPTIONS_CAPABILITY: &str = "proxy_options";
/// In the constraints of the grant for a device's byte streams: the
/// `http-proxy-v1` service that the device took when it last joined.  Whoever
/// writes that grant without it, an older relay for one, ends its use.
const PROXY_SERVICE_CONSTRAINT: &str = "http_proxy_service";
/// Beside it: the service that connects through the device.
const CONNECT_SERVICE_CONSTRAINT: &str = "connect_service";
/// How long another relay may go on with what a device took before.
const PROXY_SERVICE_KNOWN: Duration = Duration::from_secs(5);
/// How often a request that waits for its device looks for it at the other
/// relays of a cluster, which takes a read of Redis.
const LOOK_ELSEWHERE: Duration = Duration::from_secs(1);

/// The relay's device sockets, and the one a connector opens first.
pub const DEVICE_SOCKETS: &str = "/v1/tunnel/";
pub const CONTROL_PATH: &str = "/v1/tunnel/control";

/// A stream outlives the token it was opened with only until the token's
/// expiry, so a token must outlast the longest stream by its own refresh.
const TOKEN_HOURS: i64 = 25;
const TOKEN_REFRESH_MINUTES: i64 = 30;
const CREDENTIAL_YEARS: i64 = 30;
/// The most that a tenant's settings can give one account: as many as the
/// relay's `max_devices` can be.
pub const MAX_TUNNELS_PER_USER: usize = 1_000_000;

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

/// The services that a device took beside its byte streams.
#[derive(Clone, Copy, Debug, Default)]
struct Taken {
    http_proxy: Option<Uuid>,
    connect: Option<Uuid>,
}

impl From<TunnelError> for Refusal {
    fn from(error: TunnelError) -> Self {
        match error {
            TunnelError::Down => Self::Offline,
            TunnelError::OriginUnreachable => Self::Unreachable,
            TunnelError::Timeout => Self::Timeout,
            TunnelError::Busy => Self::Busy,
        }
    }
}

/// A device's `http-proxy-v1` service.
#[derive(Clone, Copy, Debug)]
pub struct HttpProxyTarget {
    pub device_id: Uuid,
    pub service_id: Uuid,
    pub websockets: bool,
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

/// The profile of the relay's HTTP proxy, which each service widens with its
/// own settings.
///
/// # Errors
/// Never for the profile as it is written.
pub fn proxy_profile() -> Result<(&'static str, Profile, BridgeConfig), String> {
    let policies = proxy::policies(proxy::DEFAULT_REQUEST_BYTES, proxy::DEFAULT_RESPONSE_BYTES)?;
    Ok((proxy::PROFILE_ID, policies, BridgeConfig::default()))
}

/// What every tenant's edge shares of the relay.
pub struct Relay {
    pub catalog: Arc<RedisCatalog>,
    /// Consumer routes that take [`edge_verifier`]'s tokens.
    pub consumer: Router,
    /// The routes of a dedicated HTTP proxy, which take them too.
    pub proxy: Router,
    pub edge_key: SigningKey,
    /// Until the connector has dialed the service.
    pub open_timeout: Duration,
    /// The other relays of the cluster, if there is one.
    pub cluster: Option<Arc<Cluster>>,
    /// Which devices may be back in a moment, if anything waits for them.
    pub returning: Option<Arc<Returning>>,
    /// Cancelled when the relay stops.
    pub stopping: CancellationToken,
}

/// One tenant's view of the relay.  Nothing here can name another tenant.
pub struct Tunnels {
    relay: Arc<Relay>,
    tenant: Uuid,
    token: watch::Sender<Option<(Arc<str>, DateTime<Utc>)>>,
    /// The settings of the devices' services, if they are HTTP proxies.
    http_proxy: Option<proxy::Options>,
    /// Whether the bodies of the proxy services may be compressed.  Asked for
    /// with each call, so a change needs no new service and no device to
    /// connect again.
    body_zstd: bool,
    /// Whether people may connect through their devices.
    connects: bool,
    /// Which services each device took, as last read.
    taken: watch::Sender<HashMap<Uuid, (Taken, Instant)>>,
}

/// The first half of a digest as an identifier.
fn derived(text: &str) -> Uuid {
    let digest = sha256(text.as_bytes());
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(id).into_uuid()
}

/// The catalog's user for a tenant's edge.
#[must_use]
pub fn edge_user(tenant: Uuid) -> Uuid {
    derived(&format!("public-edge:{tenant}"))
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
    pub fn new(
        relay: Arc<Relay>,
        tenant: Uuid,
        http_proxy: Option<proxy::Options>,
        body_zstd: bool,
        connects: bool,
    ) -> Self {
        Self {
            relay,
            tenant,
            token: watch::Sender::new(None),
            http_proxy,
            body_zstd,
            connects,
            taken: watch::Sender::default(),
        }
    }

    /// The service a device has to take to be an HTTP proxy with the tenant's
    /// settings.  Its record is never changed: other settings make another.
    fn proxy_service(&self, device_id: Uuid) -> Option<HttpProxyService> {
        let options = self.http_proxy.clone()?;
        let settings = serde_json::to_string(&options).ok()?;
        Some(HttpProxyService {
            service_id: derived(&format!("public-proxy:{device_id}:{settings}")),
            options,
        })
    }

    /// The service a device has to take to be connected through.
    fn connect_service(&self, device_id: Uuid) -> Option<HttpProxyService> {
        self.connects.then(|| HttpProxyService {
            service_id: derived(&format!("public-connect:{device_id}")),
            options: proxy::Options {
                connect: true,
                ..proxy::Options::default()
            },
        })
    }

    /// The services that `device_id` took when it last joined.
    async fn taken(&self, device_id: Uuid) -> Option<Taken> {
        let known = self.taken.borrow().get(&device_id).copied();
        Some(match known {
            Some((taken, read)) if read.elapsed() < PROXY_SERVICE_KNOWN => taken,
            _ => {
                let edge = AuthenticatedConsumer {
                    tenant_id: self.tenant,
                    principal_id: edge_user(self.tenant),
                };
                let now = Utc::now();
                let grant = self
                    .relay
                    .catalog
                    .authorize(&edge, device_id, device_id, now, now)
                    .await
                    // The byte stream meets the same trouble, and says so.
                    .ok()?;
                let named = |constraint| {
                    let id = grant.as_ref()?.constraints.get(constraint)?.as_str()?;
                    id.parse().ok()
                };
                let taken = Taken {
                    http_proxy: named(PROXY_SERVICE_CONSTRAINT),
                    connect: named(CONNECT_SERVICE_CONSTRAINT),
                };
                self.took(device_id, taken);
                taken
            }
        })
    }

    fn took(&self, device_id: Uuid, taken: Taken) {
        self.taken.send_modify(|known| {
            known.retain(|_, (_, read)| read.elapsed() < PROXY_SERVICE_KNOWN);
            known.insert(device_id, (taken, Instant::now()));
        });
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
        (request, http_proxy, connect): (&DeviceRequest, u32, bool),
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
        let http_proxy = self
            .proxy_service(address.device_id)
            .filter(|_| http_proxy >= HTTP_PROXY);
        let connect = self.connect_service(address.device_id).filter(|_| connect);
        let mut constraints = json!({});
        for (service, operation, constraint) in [
            (&http_proxy, OPERATION, PROXY_SERVICE_CONSTRAINT),
            (&connect, CONNECT_OPERATION, CONNECT_SERVICE_CONSTRAINT),
        ] {
            let Some(service) = service else { continue };
            let mut capabilities = json!({ PROFILE_CAPABILITY: proxy::PROFILE_ID });
            capabilities[PROXY_OPTIONS_CAPABILITY] = serde_json::to_value(&service.options)?;
            self.serve(
                address.device_id,
                service.service_id,
                operation,
                capabilities,
                json!({}),
            )
            .await?;
            constraints[constraint] = json!(service.service_id);
        }
        // Last, because this is what sends requests to the other one.
        self.serve(
            address.device_id,
            address.device_id,
            OPERATION,
            json!({ PROFILE_CAPABILITY: PROFILE_ID }),
            constraints,
        )
        .await?;
        let id = |service: &Option<HttpProxyService>| service.as_ref().map(|it| it.service_id);
        let taken = Taken {
            http_proxy: id(&http_proxy),
            connect: id(&connect),
        };
        self.took(address.device_id, taken);
        Ok(ConnectorConfiguration {
            device_id: address.device_id,
            service_id: address.device_id,
            certificate_pem: certificate_pem(certificate.der()),
            control_url,
            hostname,
            origin: LoopbackOrigin::new(&address.origin_host, address.origin_port)?,
            http_proxy,
            connect,
        })
    }

    /// Make a service of a device known, and let the edge call it.
    async fn serve(
        &self,
        device_id: Uuid,
        service_id: Uuid,
        operation: &str,
        capabilities: serde_json::Value,
        constraints: serde_json::Value,
    ) -> Result<(), CatalogError> {
        let catalog = &self.relay.catalog;
        let known = catalog.read_service(self.tenant, device_id, service_id);
        if known.await?.is_none() {
            catalog
                .add_service(&ServiceSpec {
                    tenant_id: self.tenant,
                    device_id,
                    service_id,
                    service_type: SERVICE_TYPE.to_owned(),
                    display_name: "Public service".to_owned(),
                    capabilities,
                    version: 1,
                    active: true,
                })
                .await?;
        }
        catalog
            .upsert_grant(&GrantSpec {
                tenant_id: self.tenant,
                principal_id: edge_user(self.tenant),
                device_id,
                service_id,
                permissions: PermissionSet {
                    operations: BTreeSet::from([operation.to_owned()]),
                },
                constraints,
                expires_at: None,
                active: true,
            })
            .await?;
        Ok(())
    }

    /// End a tunnel for good.
    pub async fn revoke(&self, tunnel_id: Uuid) -> Result<(), CatalogError> {
        revoke(&self.relay.catalog, self.tenant, tunnel_id).await
    }

    /// Open one byte stream to the service on a device.
    pub async fn open(&self, tunnel_id: Uuid) -> Result<TunnelIo, TunnelError> {
        let (sender, body) = write_channel();
        let answer = self.answer_to_open(tunnel_id, body).await?;
        Ok(TunnelIo::new(answer, sender))
    }

    /// As [`Self::open`], for a caller that has something to write already.
    ///
    /// What is written goes along instead of waiting for the device's answer.
    /// The device passes none of it on before it has checked the request and
    /// reached its service.  A [`TunnelError`] comes out of the first read or write that sees it.
    pub(crate) fn open_ahead(self: &Arc<Self>, tunnel_id: Uuid) -> TunnelIo {
        let (sender, body) = write_channel();
        let tunnels = Arc::clone(self);
        let answer = async move { Ok(tunnels.answer_to_open(tunnel_id, body).await?) };
        TunnelIo::opening(answer, sender)
    }

    async fn answer_to_open(&self, tunnel_id: Uuid, body: WriteBody) -> Result<Body, TunnelError> {
        let request = Request::post(STREAM_PATH);
        let response = self.call(tunnel_id, request, Body::new(body)).await?;
        let status = response.status();
        if status == StatusCode::OK {
            return Ok(response.into_body());
        }
        Err(refusal(tunnel_id, status, code_of(response).await))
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

    /// Whether requests to a device go through the relay's HTTP proxy, and to
    /// which service.  `None` means a byte stream for each connection.
    pub async fn http_proxy(&self, tunnel_id: Uuid) -> Option<HttpProxyTarget> {
        let wanted = self.proxy_service(tunnel_id)?.service_id;
        let taken = self.taken(tunnel_id).await?.http_proxy;
        let service_id = taken.filter(|taken| *taken == wanted)?;
        if let Some(cluster) = &self.relay.cluster
            && !cluster.can_proxy(self.tenant, tunnel_id).await
        {
            return None;
        }
        Some(HttpProxyTarget {
            device_id: tunnel_id,
            service_id,
            websockets: self.http_proxy.as_ref()?.websockets,
        })
    }

    /// Wait for a device that left a moment ago, or that has not been here
    /// since this relay started a moment ago. A request held here must
    /// recheck its destination and permissions before it can proceed.
    pub(crate) async fn wait_for_return(
        &self,
        device_id: Uuid,
        streams: &CancellationToken,
    ) -> Result<bool, TunnelError> {
        let returning = self.relay.returning.as_ref();
        let Some(wait) = returning.and_then(|it| it.wait_for(self.tenant, device_id)) else {
            return Ok(false);
        };
        let elsewhere = async {
            let Some(cluster) = &self.relay.cluster else {
                return std::future::pending().await;
            };
            while !cluster.ready_elsewhere(self.tenant, device_id).await {
                tokio::time::sleep(LOOK_ELSEWHERE).await;
            }
        };
        if wait
            .outcome(&self.relay.stopping, streams, elsewhere)
            .await?
        {
            crate::edge::count_waited_for();
        }
        Ok(true)
    }

    /// Send a request through the relay's HTTP proxy, as any consumer with
    /// the edge's token could, but for the headers that name the service.
    /// A WebSocket that it opens ends with `ended`, and drops `held` then.
    pub async fn proxy(
        &self,
        target: HttpProxyTarget,
        mut request: Request<Body>,
        ended: CancellationToken,
        held: Option<Arc<dyn Any + Send + Sync>>,
    ) -> Result<Response, Unanswered> {
        let unanswered = |error| Unanswered { error, lost: None };
        let (device_id, service_id) = (target.device_id, target.service_id);
        let relays = self.relay.cluster.clone().map(|it| it as Arc<dyn Relays>);
        self.address(&mut request, device_id, service_id, &ended, held, relays)
            .map_err(unanswered)?;
        if !self.body_zstd {
            request.extensions_mut().insert(PlainBodies);
        }
        let answer = tokio::select! {
            biased;
            () = ended.cancelled() => return Err(unanswered(TunnelError::Down)),
            answer = self.relay.proxy.clone().oneshot(request) => answer,
        };
        let Ok(response) = answer;
        if response.extensions().get::<FromDevice>().is_some() {
            return Ok(response);
        }
        let status = response.status();
        // The answer to a HEAD request has no body to read this in.
        let gateway = response.extensions().get::<GatewayError>().copied();
        let (code, execution) = match gateway {
            Some(GatewayError { code, execution }) => {
                (code.as_str().to_owned(), execution.as_str().to_owned())
            }
            None => said_in(response).await.unwrap_or_default(),
        };
        let error = match code.as_str() {
            // The request itself cannot cross: a head or a body over the
            // limit, most likely.
            _ if code.starts_with("HTTP_") && status.is_client_error() => {
                return Ok((status, "the request was refused\n").into_response());
            }
            "HTTP_DEADLINE_EXCEEDED" => TunnelError::Timeout,
            // The device was there when the request went out.
            _ if code.starts_with("HTTP_") && status == StatusCode::BAD_GATEWAY => {
                TunnelError::OriginUnreachable
            }
            _ => {
                // It may have joined through another relay in the meantime.
                self.taken
                    .send_if_modified(|known| known.remove(&device_id).is_some());
                refused(device_id, status, &code)
            }
        };
        let lost = (code == HttpErrorCode::StreamInterrupted.as_str()).then_some(
            if execution == Execution::NotDispatched.as_str() {
                Lost::Untouched
            } else {
                Lost::Perhaps
            },
        );
        Err(Unanswered { error, lost })
    }

    /// Say which service a request is for, and in whose name.
    fn address(
        &self,
        request: &mut Request<Body>,
        device_id: Uuid,
        service_id: Uuid,
        ended: &CancellationToken,
        held: Option<Arc<dyn Any + Send + Sync>>,
        relays: Option<Arc<dyn Relays>>,
    ) -> Result<(), TunnelError> {
        request.extensions_mut().insert(Addressed {
            device_id: device_id.to_string(),
            service_id: service_id.to_string(),
            bearer: self.token().ok_or(TunnelError::Down)?,
            ended: ended.clone(),
            held,
            relays,
        });
        Ok(())
    }

    /// Have a device open a connection of its own to `target`, through the
    /// relay's HTTP proxy.
    pub async fn connect(&self, device_id: Uuid, target: &Target) -> Result<TunnelIo, Refusal> {
        let taken = self.taken(device_id).await.ok_or(Refusal::Unavailable)?;
        let cluster = self.relay.cluster.as_ref();
        let service = match (taken.connect.filter(|_| self.connects), cluster) {
            (Some(_), Some(cluster)) if !cluster.can_connect(self.tenant, device_id).await => None,
            (service, _) => service,
        };
        let Some(service_id) = service else {
            return self.connect_as_before(device_id, target).await;
        };
        let (sender, body) = write_channel();
        let mut request = Request::connect(target.path())
            .body(Body::new(body))
            .map_err(|_| Refusal::BadTarget)?;
        // What ends the connection is for its carrier to see to.
        let ended = CancellationToken::new();
        let relays = cluster.map(|it| Arc::new(Connections(it.clone())) as Arc<dyn Relays>);
        self.address(&mut request, device_id, service_id, &ended, None, relays)?;
        let proxy = self.relay.proxy.clone();
        let opened = tokio::time::timeout(self.relay.open_timeout, proxy.oneshot(request)).await;
        let Ok(response) = opened.map_err(|_| Refusal::Timeout)?;
        let status = response.status();
        if response.extensions().get::<FromDevice>().is_some() {
            return if status == StatusCode::OK {
                Ok(TunnelIo::new(response.into_body(), sender))
            } else {
                Err(Refusal::of_device(status))
            };
        }
        let code = code_of(response).await.unwrap_or_default();
        if code == "HTTP_DEADLINE_EXCEEDED" {
            return Err(Refusal::Timeout);
        }
        Err(refused(device_id, status, &code).into())
    }

    /// The same among the byte streams, for a device or its relay from before
    /// connections went through the proxy.
    async fn connect_as_before(
        &self,
        device_id: Uuid,
        target: &Target,
    ) -> Result<TunnelIo, Refusal> {
        let (sender, body) = write_channel();
        let request = Request::post(CONNECT_PATH).header(TARGET_HEADER, target.to_string());
        let response = self.call(device_id, request, Body::new(body)).await?;
        let status = response.status();
        if status == StatusCode::OK {
            return Ok(TunnelIo::new(response.into_body(), sender));
        }
        Err(match code_of(response).await {
            None => Refusal::of_device(status),
            // One from before there was any CONNECT knows no such path.
            Some(code) if code == INVALID_HEAD => Refusal::TooOld,
            Some(code) => refused(device_id, status, &code).into(),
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
            "scope": format!("{OPERATION} {CONNECT_OPERATION}"),
            "iat": now.timestamp(),
            "nbf": now.timestamp(),
            "exp": (now + ChronoDuration::hours(TOKEN_HOURS)).timestamp(),
        });
        let token: Arc<str> = self.relay.edge_key.sign("JWT", &claims).ok()?.into();
        self.token.send_replace(Some((token.clone(), now)));
        Some(token)
    }
}

/// A request that the relay's HTTP proxy brought no answer for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unanswered {
    pub error: TunnelError,
    /// Set when the device's connection ended with the request on its way.
    pub lost: Option<Lost>,
}

/// How far a request came whose connection to the device ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lost {
    /// The service has not seen it.
    Untouched,
    /// The service may have acted on it.
    Perhaps,
}

/// `http-forward/1`'s code for a request that its receiver does not take.
const INVALID_HEAD: &str = "HTTP_INVALID_HEAD";

/// The code in a refusal of the relay's own.  The connector answers with a
/// bare status, which has none.
async fn code_of(response: http::Response<Body>) -> Option<String> {
    said_in(response).await.map(|(code, _)| code)
}

/// The same, with what the refusal says of whether the request was carried
/// out.
async fn said_in(response: http::Response<Body>) -> Option<(String, String)> {
    let body = Limited::new(response.into_body(), 4096)
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();
    if body.is_empty() {
        return None;
    }
    let body = serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default();
    let said = |name| {
        let value = body.get(name).or_else(|| body.get("error")?.get(name));
        value
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Some((said("code"), said("execution")))
}

fn refusal(tunnel_id: Uuid, status: StatusCode, code: Option<String>) -> TunnelError {
    if status == StatusCode::BAD_GATEWAY && code.is_none() {
        return TunnelError::OriginUnreachable;
    }
    refused(tunnel_id, status, &code.unwrap_or_default())
}

fn refused(tunnel_id: Uuid, status: StatusCode, code: &str) -> TunnelError {
    if matches!(code, "ADMISSION_LIMIT" | "STREAM_LIMIT") {
        return TunnelError::Busy;
    }
    // A tunnel no connector has used yet is not in the catalog.
    if !matches!(code, "DEVICE_OFFLINE" | "DEVICE_NOT_FOUND") {
        tracing::warn!("public: tunnel {tunnel_id}: relay refused {status} {code}");
    }
    TunnelError::Down
}
