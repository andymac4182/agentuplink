//! Webhooks: requests that anyone may send to one path of an address, and
//! that wait for a day when its device is away.
//!
//! Whether a sender may is the service's to check.  The relay only carries
//! the request, bounds it and keeps it.

use std::{collections::HashSet, net::IpAddr, sync::Arc, time::Duration};

use axum::{
    body::Body,
    response::{IntoResponse, Json, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use chrono::Utc;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use serde_json::json;
use tokio::{sync::Semaphore, task::JoinSet, time::Instant};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tunnel_catalog::PublicAddress;
use uuid::Uuid;

use crate::{
    digest::{base64url, sha256},
    edge::{is_relays_own, mark_request, strip_hop_by_hop},
    identity::AccessError,
    store::{HeldRequest, HoldOutcome, StoreError},
    tenant::Tenant,
    tunnels::TunnelError,
    visit::hide_cookies,
};

const MAX_BODY: usize = 1024 * 1024;
const MAX_ANSWER: usize = 64 * 1024;
const PER_GROUP_PER_MINUTE: u32 = 60;
const PER_ADDRESS_PER_MINUTE: u32 = 600;
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(8);
const BODY_TIMEOUT: Duration = Duration::from_secs(8);
/// How often held requests are tried without being asked for.
const DRAIN_INTERVAL: Duration = Duration::from_secs(60);
/// Addresses drained at once, and how long one may take of a round.
const DRAINS: usize = 8;
const DRAIN_BUDGET: Duration = Duration::from_secs(60);
/// How often a drain looks again at a request that another one delivers.
const CLAIM_POLL: Duration = Duration::from_millis(200);
const MAX_PREFIX: usize = 128;
/// The same for every attempt at one request.
pub const DELIVERY_ID: &str = "x-agent-uplink-delivery";
pub const RECEIVED_AT: &str = "x-agent-uplink-received-at";

/// One webhook as it came in.
pub struct Incoming<'a> {
    /// The address it is for, by name.
    pub name: &'a str,
    pub account: &'a str,
    /// Who may still get it later: the address's device, or its account.
    pub owner: String,
    /// What has a share of the queue.
    pub group: String,
    /// As the service gets it.
    pub path_and_query: String,
    /// Whether it waits when the device is away.
    pub hold: bool,
}

/// Whether requests with this method can be webhooks.
#[must_use]
pub fn is_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::POST | Method::PUT | Method::PATCH
    )
}

/// A path whose every spelling is this one, so that what is let in under it
/// cannot mean another place to the service.
fn is_plain(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && !path.contains('\\')
        && !path.contains(';')
        && !path.split('/').any(|segment| matches!(segment, "." | ".."))
        && !["%2e", "%2f", "%5c", "%25", "%00"]
            .iter()
            .any(|hidden| path.to_ascii_lowercase().contains(hidden))
}

/// Whether webhooks may be let in below this path.
#[must_use]
pub fn is_prefix(path: &str) -> bool {
    (2..=MAX_PREFIX).contains(&path.len())
        && !path.ends_with('/')
        && is_plain(path)
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
}

/// Whether a request is a webhook of an address.
#[must_use]
pub fn is_webhook(address: &PublicAddress, request: &Request<Body>) -> bool {
    let path = request.uri().path();
    !address.hold.is_empty()
        && *request.method() != Method::GET
        && is_method(request.method())
        && !request.headers().contains_key(header::UPGRADE)
        && is_plain(path)
        && path
            .strip_prefix(address.hold.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn error(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({ "error": error }))).into_response()
}

/// The answer to one of too many, or `None`.
///
/// # Errors
/// Redis.
pub async fn over_limit(
    tenant: &Tenant,
    name: &str,
    sender: &str,
) -> Result<Option<Response>, StoreError> {
    let store = &tenant.store;
    let within = store
        .within_rate("webhooks", name, PER_ADDRESS_PER_MINUTE, 60)
        .await?
        && store
            .within_rate("webhook", sender, PER_GROUP_PER_MINUTE, 60)
            .await?;
    if within {
        return Ok(None);
    }
    let mut refused = error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    refused
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    Ok(Some(refused))
}

/// Headers a service may see from a stranger.
fn forwarded(mut headers: HeaderMap) -> Vec<(String, String)> {
    strip_hop_by_hop(&mut headers);
    hide_cookies(&mut headers);
    headers
        .iter()
        .filter(|(name, _)| {
            let name = name.as_str();
            let dropped = is_relays_own(name)
                || matches!(
                    name,
                    "host" | "content-length" | "cookie" | "traceparent" | "tracestate" | "b3"
                )
                || name.starts_with("proxy-")
                || name.starts_with("x-b3-");
            !dropped
        })
        .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_owned())))
        .collect()
}

/// Read a webhook whole, deliver it, and keep it if that fails and it may
/// wait.  `address` is `None` for a name whose device has given up its place
/// for now.
pub async fn receive(
    tenant: &Tenant,
    client: IpAddr,
    address: Option<&PublicAddress>,
    incoming: Incoming<'_>,
    request: Request<Body>,
) -> Response {
    // Those without a device have a share of their own too.
    let device = address.map_or_else(|| stand_in(incoming.name), |address| address.device_id);
    let shares = &tenant.service.shares;
    let Some(_held) = shares.stream(client, tenant.id, incoming.account, device) else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "relay_busy");
    };
    let (parts, body) = request.into_parts();
    let body = if parts.method == Method::GET {
        Bytes::new()
    } else {
        let body = Limited::new(body, MAX_BODY).collect();
        match tokio::time::timeout(BODY_TIMEOUT, body).await {
            Ok(Ok(body)) => body.to_bytes(),
            Ok(Err(failure)) if failure.is::<http_body_util::LengthLimitError>() => {
                return error(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
            }
            Ok(Err(_)) => return error(StatusCode::BAD_REQUEST, "invalid_body"),
            Err(_) => return error(StatusCode::REQUEST_TIMEOUT, "body_timeout"),
        }
    };
    let request = HeldRequest {
        owner: incoming.owner,
        delivery_id: Uuid::new_v4().to_string(),
        received_at: Utc::now(),
        method: parts.method.to_string(),
        path_and_query: incoming.path_and_query,
        group: incoming.group,
        headers: forwarded(parts.headers),
        body: URL_SAFE_NO_PAD.encode(&body),
    };
    let (status, reason) = match deliver(tenant, address, &request).await {
        Ok(response) if !is_away(response.status()) => return response,
        Ok(_) => (StatusCode::SERVICE_UNAVAILABLE, "device_unavailable"),
        Err(TunnelError::Timeout) => (StatusCode::GATEWAY_TIMEOUT, "device_timeout"),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "device_unavailable"),
    };
    if !incoming.hold {
        return error(status, reason);
    }
    match tenant.store.hold(incoming.name, &request).await {
        Ok(HoldOutcome::Held) => {
            (StatusCode::ACCEPTED, Json(json!({ "queued": true }))).into_response()
        }
        Ok(HoldOutcome::Full) => error(StatusCode::SERVICE_UNAVAILABLE, "inbox_full"),
        Err(failure) => {
            tracing::warn!("public: webhook: {failure}");
            error(StatusCode::SERVICE_UNAVAILABLE, "relay_unavailable")
        }
    }
}

/// A proxy on the device says so when the service behind it is away.
fn is_away(status: StatusCode) -> bool {
    matches!(status.as_u16(), 502..=504)
}

/// The first part of a path below an address's prefix, with the prefix.
fn webhook_of(path: &str, prefix: &str) -> String {
    let rest = path.strip_prefix(prefix).unwrap_or_default();
    let first = rest.trim_start_matches('/').split('/').next();
    format!("{prefix}/{}", first.unwrap_or_default())
}

fn stand_in(name: &str) -> Uuid {
    let mut id = [0; 16];
    id.copy_from_slice(&sha256(name.as_bytes())[..16]);
    uuid::Builder::from_custom_bytes(id).into_uuid()
}

/// A webhook of an address that keeps them itself.
pub async fn receive_at(
    tenant: &Tenant,
    client: IpAddr,
    address: &PublicAddress,
    request: Request<Body>,
) -> Response {
    let path = request.uri().path().to_owned();
    let webhook = webhook_of(&path, &address.hold);
    let sender = base64url(&sha256(format!("{}:{webhook}", address.name).as_bytes()));
    match over_limit(tenant, &address.name, &sender).await {
        Ok(None) => {}
        Ok(Some(refused)) => return refused,
        Err(failure) => {
            tracing::warn!("public: webhook: {failure}");
            return error(StatusCode::SERVICE_UNAVAILABLE, "relay_unavailable");
        }
    }
    let path_and_query = request
        .uri()
        .path_and_query()
        .map_or(path.clone(), ToString::to_string);
    let incoming = Incoming {
        name: &address.name,
        account: &address.account,
        owner: address.device_id.to_string(),
        group: webhook,
        path_and_query,
        hold: true,
    };
    receive(tenant, client, Some(address), incoming, request).await
}

/// Send one request to its device.  An error means the service did not get
/// it, or may not have.  Once it answers it has, whatever comes of the rest of
/// the answer.
async fn deliver(
    tenant: &Tenant,
    address: Option<&PublicAddress>,
    held: &HeldRequest,
) -> Result<Response, TunnelError> {
    let address = address.ok_or(TunnelError::Down)?;
    // Sealed for each attempt, so that what waited never has an old proof.
    let sealed = match &tenant.adapter {
        Some(adapter) => adapter
            .seal(tenant, address, held)
            .await
            .map_err(|_| TunnelError::Down)?,
        None => None,
    };
    let mut request = Request::builder()
        .method(held.method.as_str())
        .uri(&held.path_and_query)
        .header(header::HOST, tenant.public_host(&address.name));
    for (name, value) in &held.headers {
        request = request.header(name, value);
    }
    let body = URL_SAFE_NO_PAD
        .decode(&held.body)
        .map_err(|_| TunnelError::Down)?;
    let mut request = request
        .header(DELIVERY_ID, &held.delivery_id)
        .header(RECEIVED_AT, held.received_at.to_rfc3339())
        .header("x-forwarded-proto", "https")
        .body(Body::from(body))
        .map_err(|_| TunnelError::Down)?;
    mark_request(request.headers_mut(), &held.delivery_id);
    request.headers_mut().extend(sealed.unwrap_or_default());
    let until = Instant::now() + DELIVERY_TIMEOUT;
    let response = tokio::time::timeout_at(until, tenant.edge.send(address.device_id, request))
        .await
        .unwrap_or(Err(TunnelError::Timeout))?;
    let status = response.status();
    let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
    let body = Limited::new(response.into_body(), MAX_ANSWER).collect();
    let body = match tokio::time::timeout_at(until, body).await {
        Ok(Ok(body)) => body.to_bytes(),
        // Too long or too slow, which only its sender would have cared about.
        Ok(Err(_)) | Err(_) => Bytes::new(),
    };
    // The answer may be served from the tenant's own origin, so nothing in it
    // may render or run there.
    let mut answer = Response::new(Body::from(body));
    *answer.status_mut() = status;
    let headers = answer.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    if let Some(content_type) = content_type {
        headers.insert(header::CONTENT_TYPE, content_type);
    }
    Ok(answer)
}

/// Immediate retries share the periodic pass's tenant budget and lifetime.
/// A wake is a hint. Under pressure the durable queue stays with Redis for
/// the next pass, without spawning another waiter for a delivery claim.
pub(crate) struct Drains {
    slots: Arc<Semaphore>,
    stop: CancellationToken,
    tasks: TaskTracker,
}

impl Drains {
    pub(crate) fn new(stop: CancellationToken, tasks: TaskTracker) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(DRAINS)),
            stop,
            tasks,
        }
    }

    fn try_start(&self, work: impl Future<Output = ()> + Send + 'static) {
        let Ok(slot) = self.slots.clone().try_acquire_owned() else {
            return;
        };
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            let _slot = slot;
            tokio::select! {
                biased;
                () = stop.cancelled() => {}
                () = work => {}
            }
        });
    }
}

/// A device says it is back. Returns `true` when requests wait for it.
/// If all drains are busy, the periodic pass will retry them.
///
/// # Errors
/// Redis.
pub async fn wake(tenant: &Arc<Tenant>, name: &str) -> Result<bool, StoreError> {
    let pending = tenant.store.held_at(name, 0, Utc::now()).await?.is_some();
    if pending {
        let (owner, name) = (Arc::clone(tenant), name.to_owned());
        tenant
            .drains
            .try_start(async move { drain(&owner, &name).await });
    }
    Ok(pending)
}

/// Deliver what is held for every device that answers, again and again.
pub(crate) async fn keep_draining(tenant: Arc<Tenant>) {
    loop {
        tokio::time::sleep(DRAIN_INTERVAL).await;
        let names = match tenant.store.holding().await {
            Ok(names) => names,
            Err(error) => {
                tracing::warn!("public: held webhooks: {error}");
                continue;
            }
        };
        let mut drains = JoinSet::new();
        for name in names {
            if drains.len() >= DRAINS {
                drains.join_next().await;
            }
            let Ok(slot) = tenant.drains.slots.clone().acquire_owned().await else {
                return;
            };
            let tenant = tenant.clone();
            drains.spawn(async move {
                let _slot = slot;
                drain(&tenant, &name).await;
            });
        }
        while drains.join_next().await.is_some() {}
    }
}

/// Resolve the current address only for a queued request. A missing slot
/// also ends a pass that has skipped a group until the next drain.
async fn for_delivery<T>(
    queued: Result<Option<T>, StoreError>,
    address: impl Future<Output = Result<Option<PublicAddress>, AccessError>>,
) -> Result<Option<(T, PublicAddress)>, AccessError> {
    let Some(queued) = queued? else {
        return Ok(None);
    };
    Ok(address.await?.map(|address| (queued, address)))
}

/// Deliver in order until the queue is empty or the device is gone.  Two
/// drains may overlap, on two relays too: each request is claimed by one.  The
/// other waits for the outcome, because its connection may be the newer one.
async fn drain(tenant: &Tenant, name: &str) {
    let started = Instant::now();
    // The service is there but does not take these webhooks now.  They keep
    // their place, and the ones behind them are for other webhooks.
    let mut later = HashSet::new();
    let mut index = 0;
    while started.elapsed() < DRAIN_BUDGET {
        // held_at also expires stale rows and cleans up empty queues.
        let next = tenant.store.held_at(name, index, Utc::now()).await;
        let Ok(Some((queued, address))) = for_delivery(next, tenant.address(name)).await else {
            return;
        };
        if later.contains(&queued.request.group) {
            index += 1;
            continue;
        }
        let owner = &queued.request.owner;
        let is_theirs = *owner == address.account || *owner == address.device_id.to_string();
        // What came for whoever had the name before is not for this one.
        if is_theirs {
            match tenant.store.claim_held(name, &queued).await {
                Ok(true) => {}
                Ok(false) => {
                    tokio::time::sleep(CLAIM_POLL).await;
                    continue;
                }
                Err(_) => return,
            }
            let answer = deliver(tenant, Some(&address), &queued.request).await;
            let keeps = match &answer {
                Ok(answer) => {
                    is_away(answer.status()) || matches!(answer.status().as_u16(), 429 | 500)
                }
                Err(_) => true,
            };
            if keeps {
                if let Err(error) = tenant.store.unclaim_held(name, &queued).await {
                    tracing::warn!("public: held webhooks: {error}");
                }
                if !matches!(answer, Ok(_) | Err(TunnelError::Timeout)) {
                    return;
                }
                later.insert(queued.request.group);
                index += 1;
                continue;
            }
        }
        if let Err(error) = tenant.store.held_done(name, &queued).await {
            tracing::warn!("public: held webhooks: {error}");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use tunnel_catalog::AddressAccess;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn immediate_drains_share_capacity_and_end_with_the_tenant() {
        let stop = CancellationToken::new();
        let tasks = TaskTracker::new();
        let drains = Drains::new(stop.clone(), tasks.clone());
        let periodic = drains.slots.clone().acquire_owned().await.unwrap();
        for _ in 1..DRAINS {
            drains.try_start(std::future::pending());
        }
        drains.try_start(std::future::pending());
        assert_eq!(tasks.len(), DRAINS - 1);
        drop(periodic);
        drains.try_start(std::future::pending());
        assert_eq!(tasks.len(), DRAINS);
        tasks.close();
        stop.cancel();
        tokio::time::timeout(CLAIM_POLL, tasks.wait())
            .await
            .unwrap();
        assert_eq!(drains.slots.available_permits(), DRAINS);
    }

    #[test]
    fn a_sender_cannot_forge_what_the_relay_says() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("x-agent-uplink-delivery", "forged"),
            ("cookie", "a=b"),
            ("x-forwarded-for", "127.0.0.1"),
            ("cf-connecting-ip", "127.0.0.1"),
            ("x-hub-signature-256", "sha256=1"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        assert_eq!(
            forwarded(headers),
            [("x-hub-signature-256".to_owned(), "sha256=1".to_owned())]
        );
    }

    fn hook_address() -> PublicAddress {
        PublicAddress {
            tenant_id: Uuid::nil(),
            device_id: Uuid::nil(),
            name: "a".into(),
            account: "a".into(),
            origin_host: "127.0.0.1".into(),
            origin_port: 1,
            access: AddressAccess::Owner,
            hold: "/hooks".into(),
            generation: 1,
        }
    }

    #[tokio::test]
    async fn only_a_queued_request_resolves_its_address() {
        let reads = std::cell::Cell::new(0);
        let resolve = async |reply| {
            reads.set(reads.get() + 1);
            reply
        };

        let empty = for_delivery(Ok(None::<u8>), resolve(Ok(Some(hook_address())))).await;
        assert_eq!(empty, Ok(None));
        let failed = for_delivery::<u8>(Err(StoreError::Contended), resolve(Ok(None))).await;
        assert_eq!(failed, Err(AccessError::Store));
        assert_eq!(reads.get(), 0);

        let queued = for_delivery(Ok(Some(1)), resolve(Ok(Some(hook_address())))).await;
        assert_eq!(queued, Ok(Some((1, hook_address()))));
        let gone = for_delivery(Ok(Some(2)), resolve(Ok(None))).await;
        assert_eq!(gone, Ok(None));
        let offline = for_delivery(Ok(Some(3)), resolve(Err(AccessError::Store))).await;
        assert_eq!(offline, Err(AccessError::Store));
        assert_eq!(reads.get(), 3);
    }

    #[test]
    fn what_is_open_to_anyone_is_only_what_it_says() {
        let address = hook_address();
        let is = |method: &str, uri: &str| {
            let request = Request::builder().method(method).uri(uri);
            is_webhook(&address, &request.body(Body::empty()).unwrap())
        };
        assert!(is("POST", "/hooks"));
        assert!(is("PUT", "/hooks/build?x=../1"));
        for (method, uri) in [
            ("GET", "/hooks/build"),
            ("DELETE", "/hooks/build"),
            ("POST", "/hooksmith"),
            ("POST", "/admin"),
            ("POST", "/hooks/../admin"),
            ("POST", "/hooks/%2E%2e/admin"),
            ("POST", "/hooks/..%2fadmin"),
            ("POST", "/hooks/%252e%252e/admin"),
            ("POST", "/hooks/..;/admin"),
            ("POST", "//hooks/x"),
        ] {
            assert!(!is(method, uri), "{method} {uri}");
        }
        for path in ["/hooks/build", "/hooks/build/", "/hooks/build/token"] {
            assert_eq!(webhook_of(path, "/hooks"), "/hooks/build", "{path}");
        }
        assert_eq!(webhook_of("/hooks", "/hooks"), "/hooks/");
        assert!(is_prefix("/hooks") && is_prefix("/api/hooks"));
        for bad in ["", "/", "/hooks/", "hooks", "/a/../b", "/a b", "/%2e"] {
            assert!(!is_prefix(bad), "{bad}");
        }
    }
}
