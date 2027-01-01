use super::*;

pub(super) fn gateway_error(
    status: StatusCode,
    code: &'static str,
    execution: &'static str,
) -> Response {
    error_response(status, code, "http forwarding is unavailable", execution)
}

/// The public target shape accepted by one consumer router.  Normal
/// `http-forward/1` routes carry the device and service in the path; the
/// HTTP-only proxy profile carries a service and either an exact device or an
/// active-active client-group identifier in headers.
#[derive(Clone)]
pub(super) enum PublicForwardTarget {
    ServicePath {
        device: String,
        service: String,
    },
    HttpProxy,
    FixedHttpProxy {
        mount: HttpProxyMount,
        exit_node_group_id: Option<Uuid>,
        path_and_query: String,
    },
}

impl PublicForwardTarget {
    pub(super) fn owner_discovery(&self) -> Duration {
        match self {
            Self::FixedHttpProxy {
                mount,
                exit_node_group_id: Some(_),
                ..
            } => mount.owner_discovery,
            _ => Duration::ZERO,
        }
    }

    pub(super) fn is_http_proxy(&self) -> bool {
        matches!(self, Self::HttpProxy | Self::FixedHttpProxy { .. })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HttpProxySelector {
    ExitNode(Uuid),
    Group(Uuid),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct HttpProxyTarget {
    pub(super) selector: HttpProxySelector,
    pub(super) service_id: Uuid,
    /// The origin-form path and query, preserved byte-for-byte from the
    /// consumer request target.
    pub(super) path_and_query: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HttpProxyTargetError {
    MissingHeader,
    DuplicateHeader,
    MalformedHeader,
    InvalidTarget,
}

/// Whether the configured export set is exactly the HTTP-only proxy profile.
/// Mixed profiles deliberately do not enter this router mode; startup rejects
/// those combinations, while this predicate keeps library callers fail-closed
/// without changing normal profile routing.
pub(crate) fn is_http_proxy_only(exports: &HttpForwardExports) -> bool {
    let mut profiles = exports.profile_ids();
    profiles.next() == Some(tunnel_http_forward::proxy::PROFILE_ID) && profiles.next().is_none()
}

/// Whether a request carries one of the proxy-only routing headers.  Health
/// endpoints use this to distinguish an ordinary health probe from a request
/// that should be dispatched through the proxy fallback.
pub(crate) fn has_http_proxy_headers(headers: &http::HeaderMap) -> bool {
    [
        tunnel_http_forward::proxy::EXIT_NODE_ID,
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        tunnel_http_forward::proxy::SERVICE_ID,
        tunnel_http_forward::proxy::WORKLOAD_AUTHORIZATION,
        // These names were never a supported relay target.  Keep them in the
        // proxy-header gate so an attempted override cannot accidentally make
        // a health request look like an ordinary probe.
        "x-destination-host",
        "x-destination-scheme",
        // A request using retired selectors must not receive a health 200.
        "x-client-id",
        "x-client-group-id",
    ]
    .into_iter()
    .any(|name| headers.contains_key(name))
}

pub(super) fn singleton_proxy_header<'a>(
    headers: &'a http::HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, HttpProxyTargetError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(HttpProxyTargetError::DuplicateHeader);
    }
    value
        .to_str()
        .map(Some)
        .map_err(|_| HttpProxyTargetError::MalformedHeader)
}

/// A workload credential never authenticates the caller to the relay.
/// Reject a second copy of the caller's own token, even under another scheme.
pub(super) fn validate_proxy_credentials(
    headers: &http::HeaderMap,
) -> Result<bool, HttpProxyTargetError> {
    use tunnel_http_forward::proxy::{WORKLOAD_AUTHORIZATION, valid_workload_authorization};
    let caller = singleton_proxy_header(headers, "authorization")?;
    let delegated = singleton_proxy_header(headers, "user-context")?;
    let Some(value) = singleton_proxy_header(headers, WORKLOAD_AUTHORIZATION)? else {
        return Ok(false);
    };
    if !valid_workload_authorization(value)
        || [caller, delegated]
            .into_iter()
            .flatten()
            .any(|proof| credential_value(value) == credential_value(proof))
    {
        return Err(HttpProxyTargetError::MalformedHeader);
    }
    Ok(true)
}

pub(in crate::http) fn forwards_workload(capabilities: &serde_json::Value) -> bool {
    crate::service_capabilities::opted_in(
        capabilities,
        crate::service_capabilities::FORWARD_AUTHORIZATION_CAPABILITY,
    )
}

/// Whether a service record allows connections.
pub(in crate::http) fn connects(capabilities: &serde_json::Value) -> bool {
    let is_proxy = capabilities
        .get(HTTP_FORWARD_PROFILE_CAPABILITY)
        .and_then(serde_json::Value::as_str)
        == Some(proxy::PROFILE_ID);
    let connect = capabilities
        .get(crate::service_capabilities::PROXY_OPTIONS_CAPABILITY)
        .and_then(|options| options.get("connect"));
    is_proxy && connect == Some(&serde_json::Value::Bool(true))
}

pub(super) fn proxy_target_error() -> Response {
    error_response(
        StatusCode::BAD_REQUEST,
        "HTTP_INVALID_HEAD",
        "invalid request target",
        "not_dispatched",
    )
}

pub(super) fn origin_path_and_query(
    version: http::Version,
    uri: &http::Uri,
) -> Result<String, HttpProxyTargetError> {
    // Hyper represents HTTP/2's :scheme and :authority pseudo-fields on the
    // request URI.  They identify the consumer-facing request, not the
    // upstream: the selected device service owns that configuration, so both
    // fields are intentionally ignored before the device head is built.  In
    // HTTP/1, however, scheme/authority means absolute-form, which is not a
    // valid public proxy target.
    if version != http::Version::HTTP_2 && (uri.scheme().is_some() || uri.authority().is_some()) {
        return Err(HttpProxyTargetError::InvalidTarget);
    }
    let path = uri
        .path_and_query()
        .map(http::uri::PathAndQuery::as_str)
        .ok_or(HttpProxyTargetError::InvalidTarget)?;
    if !path.starts_with('/') || path == "*" {
        return Err(HttpProxyTargetError::InvalidTarget);
    }
    Ok(path.to_owned())
}

pub(super) fn parse_http_proxy_target(
    method: &http::Method,
    version: http::Version,
    uri: &http::Uri,
    headers: &http::HeaderMap,
) -> Result<HttpProxyTarget, HttpProxyTargetError> {
    if *method == http::Method::CONNECT
        || headers.contains_key(http::header::UPGRADE)
        || headers
            .get_all(http::header::CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    {
        return Err(HttpProxyTargetError::InvalidTarget);
    }
    selected_target(version, uri, headers)
}

/// The service that a request's headers select.
pub(super) fn selected_target(
    version: http::Version,
    uri: &http::Uri,
    headers: &http::HeaderMap,
) -> Result<HttpProxyTarget, HttpProxyTargetError> {
    if [
        "x-destination-host",
        "x-destination-scheme",
        "x-client-id",
        "x-client-group-id",
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
    {
        return Err(HttpProxyTargetError::InvalidTarget);
    }
    let service_id = singleton_proxy_header(headers, tunnel_http_forward::proxy::SERVICE_ID)?
        .ok_or(HttpProxyTargetError::MissingHeader)?;
    let service_id = parse_uuid(service_id).map_err(|()| HttpProxyTargetError::MalformedHeader)?;
    let exit_node_id = singleton_proxy_header(headers, tunnel_http_forward::proxy::EXIT_NODE_ID)?;
    let exit_node_group_id =
        singleton_proxy_header(headers, tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID)?;
    let selector = match (exit_node_id, exit_node_group_id) {
        (Some(_), Some(_)) => return Err(HttpProxyTargetError::InvalidTarget),
        (None, None) => return Err(HttpProxyTargetError::MissingHeader),
        (Some(exit_node_id), None) => HttpProxySelector::ExitNode(
            parse_uuid(exit_node_id).map_err(|()| HttpProxyTargetError::MalformedHeader)?,
        ),
        (None, Some(exit_node_group_id)) => {
            let exit_node_group_id = parse_uuid(exit_node_group_id)
                .map_err(|()| HttpProxyTargetError::MalformedHeader)?;
            if exit_node_group_id.is_nil() {
                return Err(HttpProxyTargetError::InvalidTarget);
            }
            HttpProxySelector::Group(exit_node_group_id)
        }
    };
    Ok(HttpProxyTarget {
        selector,
        service_id,
        path_and_query: origin_path_and_query(version, uri)?,
    })
}

/// The target of a request whose service this process looked up itself.
pub(super) fn addressed_target(
    addressed: &Addressed,
    version: http::Version,
    uri: &http::Uri,
) -> Result<HttpProxyTarget, HttpProxyTargetError> {
    let id = |id| parse_uuid(id).map_err(|()| HttpProxyTargetError::MalformedHeader);
    Ok(HttpProxyTarget {
        selector: HttpProxySelector::ExitNode(id(&addressed.device_id)?),
        service_id: id(&addressed.service_id)?,
        path_and_query: origin_path_and_query(version, uri)?,
    })
}

pub(super) fn strip_proxy_selectors(headers: &mut http::HeaderMap) {
    for name in [
        tunnel_http_forward::proxy::EXIT_NODE_ID,
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        tunnel_http_forward::proxy::SERVICE_ID,
    ] {
        headers.remove(name);
    }
}

pub(in crate::http) fn proxy_group_capability_matches(
    capabilities: &serde_json::Value,
    group_id: Uuid,
) -> bool {
    let expected_group_id = group_id.to_string();
    capabilities
        .get(crate::service_capabilities::EXIT_NODE_GROUP_ID_CAPABILITY)
        .and_then(serde_json::Value::as_str)
        == Some(expected_group_id.as_str())
        && capabilities
            .get(HTTP_FORWARD_PROFILE_CAPABILITY)
            .and_then(serde_json::Value::as_str)
            == Some(tunnel_http_forward::proxy::PROFILE_ID)
}

/// The health-router middleware used by proxy-only mode.  A request without
/// proxy routing headers reaches the existing redacted health handler.  A
/// request with any proxy header is dispatched through the same fallback as
/// every other path, so `/readyz` and `/livez` cannot become an adapter bypass.
pub(crate) async fn http_proxy_health_gate(
    State(state): State<HttpState>,
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    if has_http_proxy_headers(request.headers()) {
        return http_proxy_route(State(state), request).await;
    }
    next.run(request).await
}

/// Health routes are reserved while fixed mounts are enabled. Target and
/// workload-credential headers are refused here instead of entering the
/// dedicated proxy's selector path.
pub(crate) async fn http_proxy_mount_health_gate(
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    if has_http_proxy_headers(request.headers()) {
        return proxy_target_error();
    }
    next.run(request).await
}

/// `ANY /v1/devices/{device}/services/{service}/http/{*path}`.
pub(crate) async fn http_forward_route(
    State(state): State<HttpState>,
    Path((device, service, _path)): Path<(String, String, String)>,
    request: Request,
) -> Response {
    http_forward_route_inner(
        state,
        request,
        PublicForwardTarget::ServicePath { device, service },
    )
    .await
}

/// `ANY /*path` in the HTTP-only proxy router.
pub(crate) async fn http_proxy_route(State(state): State<HttpState>, request: Request) -> Response {
    let request = match connect::asked(request) {
        Ok((asked, parts)) => return Box::pin(connect::serve(state, asked, parts)).await,
        Err(request) => request,
    };
    if websocket::is_opening(&request) {
        return Box::pin(websocket::open(state, request)).await;
    }
    http_forward_route_inner(state, request, PublicForwardTarget::HttpProxy).await
}

/// One operator-selected path mount. The route's extension is installed at
/// router construction, and the target never comes from request headers.
pub(crate) async fn http_proxy_mount_route(
    State(state): State<HttpState>,
    Extension(mount): Extension<HttpProxyMount>,
    request: Request,
) -> Response {
    http_proxy_fixed_mount_route(State(state), Extension(mount), None, request).await
}

pub(crate) async fn http_proxy_group_mount_route(
    State(state): State<HttpState>,
    Extension(mount): Extension<HttpProxyMount>,
    exit_node_group_id: Uuid,
    request: Request,
) -> Response {
    http_proxy_fixed_mount_route(
        State(state),
        Extension(mount),
        Some(exit_node_group_id),
        request,
    )
    .await
}

async fn http_proxy_fixed_mount_route(
    State(state): State<HttpState>,
    Extension(mount): Extension<HttpProxyMount>,
    exit_node_group_id: Option<Uuid>,
    request: Request,
) -> Response {
    let path_and_query = match fixed_mount_path(&mount, &request) {
        Ok(path_and_query) => path_and_query,
        Err(()) => return proxy_target_error(),
    };
    let state = mount.caller_auth().map_or(state.clone(), |auth| {
        state.with_caller_auth(Arc::clone(auth))
    });
    http_forward_route_inner(
        state,
        request,
        PublicForwardTarget::FixedHttpProxy {
            mount,
            exit_node_group_id,
            path_and_query,
        },
    )
    .await
}

pub(super) fn fixed_mount_path(mount: &HttpProxyMount, request: &Request) -> Result<String, ()> {
    let headers = request.headers();
    if *request.method() == http::Method::CONNECT
        || request.extensions().get::<Addressed>().is_some()
        || headers.contains_key(http::header::UPGRADE)
        || headers.contains_key("sec-websocket-key")
        || headers
            .get_all(http::header::CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        || [
            tunnel_http_forward::proxy::EXIT_NODE_ID,
            tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
            tunnel_http_forward::proxy::SERVICE_ID,
            tunnel_http_forward::proxy::WORKLOAD_AUTHORIZATION,
            "x-destination-host",
            "x-destination-scheme",
            "x-client-id",
            "x-client-group-id",
            "proxy-authorization",
        ]
        .into_iter()
        .any(|name| headers.contains_key(name))
    {
        return Err(());
    }
    let path_and_query = origin_path_and_query(request.version(), request.uri()).map_err(|_| ())?;
    let path = path_and_query
        .split_once('?')
        .map_or(path_and_query.as_str(), |(path, _)| path);
    let suffix = if path == mount.path_prefix().trim_end_matches('/') {
        ""
    } else {
        path.strip_prefix(mount.path_prefix()).ok_or(())?
    };
    if !safe_mount_suffix(suffix) {
        return Err(());
    }
    let mut upstream = if suffix.is_empty() {
        "/".to_owned()
    } else {
        format!("/{suffix}")
    };
    if let Some((_, query)) = path_and_query.split_once('?') {
        upstream.push('?');
        upstream.push_str(query);
    }
    Ok(upstream)
}

/// Reject path spellings that commonly change meaning after a proxy or
/// origin decodes or normalizes them. The accepted bytes are left untouched
/// so ordinary encoded path and query data still arrive exactly as requested.
fn safe_mount_suffix(suffix: &str) -> bool {
    if suffix.contains('\\') {
        return false;
    }
    let segments = suffix.strip_suffix('/').unwrap_or(suffix);
    if segments.is_empty() {
        return true;
    }
    segments.split('/').all(|segment| {
        if segment.is_empty() {
            return false;
        }
        let Some(decoded) = decode_mount_segment(segment.as_bytes()) else {
            return false;
        };
        decoded != b"."
            && decoded != b".."
            // Encoded percent can turn into another escape at an origin that
            // decodes twice, so reject it before later decoders see the path.
            && !decoded.contains(&b'%')
            && !decoded.iter().any(|byte| {
                *byte == b'/' || *byte == b'\\' || *byte < b' ' || *byte == 0x7f
            })
    })
}

fn decode_mount_segment(segment: &[u8]) -> Option<Vec<u8>> {
    let mut decoded = Vec::with_capacity(segment.len());
    let mut index = 0;
    while index < segment.len() {
        if segment[index] != b'%' {
            decoded.push(segment[index]);
            index += 1;
            continue;
        }
        let high = *segment.get(index + 1)?;
        let low = *segment.get(index + 2)?;
        decoded.push(hex_nibble(high)? << 4 | hex_nibble(low)?);
        index += 3;
    }
    Some(decoded)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Whether an answer says that its exit, or the service behind it, had better
/// not get the next call.
pub(super) fn failed(status: u16) -> bool {
    status == 429 || (500..600).contains(&status)
}

/// Whether an exit's answer to a CONNECT says that it could not reach the
/// target. Anyone who may connect can name one that is not there, and that must
/// not take the exit away from the calls of others.
pub(super) fn missed(status: u16) -> bool {
    matches!(status, 502 | 504)
}

/// One authenticated call and the exact device and service it names.
pub(super) struct ForwardTarget<'a> {
    pub(super) exports: &'a HttpForwardExports,
    pub(super) validated: &'a tunnel_catalog::ValidatedAccessToken,
    pub(super) device_id: Uuid,
    pub(super) service: &'a str,
    pub(super) group: Option<Uuid>,
    pub(super) ask: Ask,
    pub(super) websocket: WebsocketAsk,
    /// Fixed mounts use the strict non-credential proxy policy even when the
    /// catalog service opts into wider dedicated-proxy behavior.
    pub(super) fixed_mount: bool,
    /// This process named the service itself: see [`Addressed`].
    pub(super) addressed: bool,
}

/// How a call asks for a WebSocket.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WebsocketAsk {
    /// It does not.
    No,
    /// With `upgrade`, as an HTTP/1.1 caller must.
    Opens,
    /// With a WebSocket key but no `upgrade`, or the other way round.
    Malformed,
}

pub(super) struct AuthorizedForward {
    pub(super) service_id: Uuid,
    pub(super) grant: tunnel_catalog::GrantSnapshot,
    pub(super) export: HttpForwardExport,
}

/// Check the exact service, its grant and the caller's token expiry. Without
/// `read` this is a fresh catalog read.
pub(super) async fn authorize_forward(
    state: &HttpState,
    target: &ForwardTarget<'_>,
    read: Option<Box<tunnel_catalog::DeviceService>>,
) -> Result<AuthorizedForward, Response> {
    let &ForwardTarget {
        exports,
        validated,
        device_id,
        service,
        group,
        ask,
        websocket,
        fixed_mount,
        addressed: _,
    } = target;
    let not_found = || {
        error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "not found",
            "not_dispatched",
        )
    };
    let (service_id, mut grant, capabilities) = service_and_grant_from_read(
        state,
        &validated.consumer,
        device_id,
        service,
        crate::HTTP_FORWARD_SERVICE_TYPE,
        read,
    )
    .await?;
    if group.is_some_and(|id| !proxy_group_capability_matches(&capabilities, id)) {
        return Err(not_found());
    }
    let now = Utc::now();
    // A live caller can expire during the catalog read or an OPEN retry.
    // This is a credential refusal even when the export grant is unchanged.
    if validated.expires_at <= now {
        return Err(refused_consumer_token_response(
            "consumer token expired before dispatch",
        ));
    }
    if !grant.permits(
        &validated.consumer,
        device_id,
        service_id,
        ask.operation(),
        now,
    ) || !ask.is_served(&capabilities)
    {
        crate::http::log_consumer_grant_refusal(
            "http-forward",
            &validated.consumer,
            device_id,
            Some(service_id),
        );
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "http export is not authorized",
            "not_dispatched",
        ));
    }
    grant.valid_until = grant.valid_until.min(validated.expires_at);
    // Gate 5: the authorized service's catalog record selects the profile.
    // A service naming no profile this relay serves is not an HTTP export
    // here; nothing is normalized, routed or opened for it.
    let export = if fixed_mount {
        exports.select_fixed_proxy(&capabilities)
    } else if ask == Ask::Connect {
        exports.select_connect(&capabilities)
    } else {
        exports.select(&capabilities)
    };
    let Some(export) = export else {
        state
            .handle
            .http_forward_diagnostics()
            .record_ingress_rejection();
        return Err(not_found());
    };
    // Checked with the grant, so a service that stops allowing WebSockets
    // while a call waits for a full exit does not get one.
    if websocket == WebsocketAsk::Malformed
        || (websocket == WebsocketAsk::Opens && !export.profile.request.websockets())
    {
        return Err(proxy_target_error());
    }
    Ok(AuthorizedForward {
        service_id,
        grant,
        export,
    })
}

/// How one call ended, and the place that it still holds.
pub(super) struct Ended<P> {
    pub(super) report: ExchangeReport,
    pub(super) outbound: Option<OutboundEnd>,
    pub(super) inbound: Option<InboundEnd>,
    /// Held until the caller of [`until_over`] is done with the call.
    pub(super) _place: Result<OwnedSemaphorePermit, P>,
}

/// Wait until a call is over at the exit too, and give its relay-wide permits
/// back as soon as nobody waits for it any more.
///
/// A call to an exit that has gone silent stays open until its deadline after
/// its caller has left. Two such exits used to hold every permit of a relay
/// with the default limits, and calls to all others were refused (LOSS-08).
///
/// What the call still holds then counts against `abandoned`. With no place
/// left there, the call keeps the permits that it has.
pub(super) async fn until_over<P>(
    exchange: tunnel_http_bridge::ExchangeHandle,
    (outbound, inbound): (JoinHandle<OutboundEnd>, JoinHandle<InboundEnd>),
    abandoned: Arc<Semaphore>,
    permits: P,
) -> Ended<P> {
    let settled = exchange.settled();
    let release = async move {
        settled.await;
        abandoned.try_acquire_owned().map_err(|_| permits)
    };
    let (report, outbound, inbound, _place) =
        tokio::join!(exchange.report(), outbound, inbound, release);
    Ended {
        report,
        outbound: outbound.ok(),
        inbound: inbound.ok(),
        _place,
    }
}

/// A call that has its slot and its relay-wide permit back.
pub(super) struct Waited {
    pub(super) permit: OwnedSemaphorePermit,
    pub(super) selection: Selection,
    pub(super) wait: ExitWait,
}

/// Wait briefly for a slot on a full exit instead of refusing at once (task
/// row M6-C824). Nothing has been read from the body or sent to an exit. The
/// relay-wide permit is given back for the wait, so a waiting call does not
/// use up the capacity of other exits or tenants. The caller must check the
/// grant again before it dispatches.
///
/// The returned wait is still open. The caller ends it once the exit's owner
/// has answered the OPEN, see [`open_retry`].
///
/// The wait has a set length and a set number of places. When either is zero,
/// or no place is left, the call is refused at once.
pub(super) async fn wait_for_exit(
    state: &HttpState,
    relay_permit: OwnedSemaphorePermit,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device: Uuid,
    service: Uuid,
) -> Result<Waited, Response> {
    let tenant = consumer.tenant_id;
    drop(relay_permit);
    let mut wait = ExitWait::begin(
        state.handle.http_forward_diagnostics(),
        Target {
            tenant,
            exit: Some(device),
            group: None,
        },
        state.limits.exit_wait(),
    );
    let selection = state
        .scoped_admission
        .wait(
            consumer.into(),
            vec![device],
            service,
            None,
            wait.deadline(),
        )
        .await
        .map_err(|refusal| wait_refused(&mut wait, refusal))?;
    wait.slot();
    resume_after_wait(state, selection, wait).await
}

/// Wait only on an authenticated initial group selection, never on a
/// response from OPEN. No body, peer exchange or selected exit exists yet.
pub(super) async fn discover_owner(
    state: &HttpState,
    permit: OwnedSemaphorePermit,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    named: Named,
    deadline: tokio::time::Instant,
    refusal: Response,
) -> Result<(OwnedSemaphorePermit, Choice), Response> {
    use super::super::exit_node_group::{OwnerPending, select_device};
    let Some(peer) = state.peer.as_ref() else {
        return Err(refusal);
    };
    let Some(_place) = peer.waiting_place_for_a_way() else {
        return Err(refusal);
    };
    drop(permit);
    let mut last = refusal;
    let discover = async {
        let mut delay = Duration::from_millis(100);
        loop {
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(1));
            let permit = open_retry::relay_permit(state).await;
            if !peer.reports_ready() {
                return Err(cluster_unready_error());
            }
            let choice = select_device(
                state,
                consumer,
                named.group,
                named.service,
                named.ask,
                None,
                None,
            )
            .await;
            match choice {
                Ok(choice) if peer.reports_ready() => return Ok((permit, choice)),
                Ok(_) => return Err(cluster_unready_error()),
                Err(response) if response.extensions().get::<OwnerPending>().is_some() => {
                    last = response
                }
                Err(response) => return Err(response),
            }
        }
    };
    let result = tokio::select! {
        biased;
        () = peer.stops() => None,
        found = open_retry::before_dispatch(Some(deadline), discover) => found,
    };
    result.unwrap_or(Err(last))
}

/// As [`wait_for_exit`] for the first free slot in a group. An exit that has
/// since gone offline or lost its grant is passed over, as in a new selection.
pub(super) async fn wait_for_group(
    state: &HttpState,
    relay_permit: OwnedSemaphorePermit,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    scope: super::exit_node_group::Scope,
    mut exits: Vec<Uuid>,
) -> Result<Waited, Response> {
    use super::exit_node_group::{select_device, still_available};

    drop(relay_permit);
    let mut wait = ExitWait::begin(
        state.handle.http_forward_diagnostics(),
        Target {
            tenant: scope.tenant,
            exit: None,
            group: Some(scope.group),
        },
        state.limits.exit_wait(),
    );
    loop {
        let selection = state
            .scoped_admission
            .wait(
                consumer.into(),
                exits,
                scope.service,
                Some(scope),
                wait.deadline(),
            )
            .await
            .map_err(|refusal| wait_refused(&mut wait, refusal))?;
        wait.slot();
        let available = still_available(state, consumer, scope, selection.device)
            .await
            .inspect_err(|response| wait.refused(response.status()))?;
        if available {
            return resume_after_wait(state, selection, wait).await;
        }
        drop(selection);
        // The caller's share is judged here as for a new call, which has a
        // relay-wide permit already. This one takes its own in `resume`, so its
        // caller can have one more call than its share until then.
        let choice = select_device(
            state,
            consumer,
            scope.group,
            scope.service,
            scope.ask,
            None,
            None,
        )
        .await
        .inspect_err(|response| wait.refused(response.status()))?;
        match choice {
            Choice::Selected(selection) => {
                return resume_after_wait(state, selection, wait).await;
            }
            Choice::Full { exits: full, .. } => {
                wait.requeue();
                exits = full;
            }
        }
    }
}

pub(super) fn wait_refused(wait: &mut ExitWait, refusal: WaitRefusal) -> Response {
    wait.end(refusal);
    admission_limit_message(ADMISSION_LIMIT_RETRY_AFTER_MS, refusal.message())
}

/// Take a relay-wide permit again, see [`super::ScopedAdmission::resume`].
pub(super) async fn resume_after_wait(
    state: &HttpState,
    mut selection: Selection,
    mut wait: ExitWait,
) -> Result<Waited, Response> {
    let permit = state
        .scoped_admission
        .resume(&mut selection, wait.deadline())
        .await
        .map_err(|refusal| wait_refused(&mut wait, refusal))?;
    // The relay may have lost its cluster membership during the wait.
    if let Some(response) = cluster_unready_response(state) {
        wait.refused(response.status());
        return Err(response);
    }
    Ok(Waited {
        permit,
        selection,
        wait,
    })
}

/// A checked call whose head may go to the exit.
pub(super) struct PreparedForward {
    pub(super) parts: http::request::Parts,
    pub(super) scope: OwnerScope,
    pub(super) service_id: Uuid,
    pub(super) ask: Ask,
    pub(super) export: HttpForwardExport,
    pub(super) config: BridgeConfig,
    /// What the exit gets of `parts`, which stay as they are from here on.
    pub(super) ingress: IngressRequest,
    pub(super) websocket: bool,
    pub(super) exchange_deadline: tokio::time::Instant,
}

impl PreparedForward {
    /// The body length the head declares.
    const fn declared(&self) -> Option<u64> {
        self.ingress.head.body_length
    }

    pub(super) fn opening(&self, is_http_proxy: bool, body: &axum::body::Body) -> HttpOpening {
        match (is_http_proxy, &self.parts.method, self.declared()) {
            (false, _, _) => HttpOpening::Ordinary,
            (true, &http::Method::CONNECT, _) => HttpOpening::Connect,
            _ if self.websocket => HttpOpening::WebSocket,
            _ if self.parts.extensions.get::<WithoutOffer>().is_some() => HttpOpening::Proxy,
            (true, &http::Method::GET | &http::Method::HEAD, None | Some(0))
                if http_body::Body::is_end_stream(body) =>
            {
                HttpOpening::BodylessRead
            }
            (true, &http::Method::POST, Some(len @ 1..)) => HttpOpening::FixedPost(len),
            _ => HttpOpening::Proxy,
        }
    }
}

/// Turn the caller's head into the one the exit gets, or refuse it.
pub(super) fn prepare_forward(
    state: &HttpState,
    target: &ForwardTarget<'_>,
    proxy_path: Option<&str>,
    mut parts: http::request::Parts,
    authorized: AuthorizedForward,
) -> Result<(PreparedForward, tunnel_catalog::GrantSnapshot), Response> {
    let AuthorizedForward {
        service_id,
        grant,
        mut export,
    } = authorized;
    let &ForwardTarget {
        exports,
        validated,
        device_id,
        ask,
        websocket,
        addressed,
        ..
    } = target;

    // Verified: remove the public credentials and map the public target onto
    // the export's own path before anything is normalized or forwarded.
    let is_http_proxy = proxy_path.is_some();
    let path = match proxy_path {
        Some(path_and_query) => path_and_query.to_owned(),
        None => {
            let Some(path) = export_path(&parts.uri) else {
                return Err(error_response(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "not found",
                    "not_dispatched",
                ));
            };
            match parts.uri.query() {
                Some(query) => format!("{path}?{query}"),
                None => path,
            }
        }
    };
    let Ok(uri) = http::Uri::try_from(path) else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "HTTP_INVALID_HEAD",
            "invalid request target",
            "not_dispatched",
        ));
    };
    parts.uri = uri;
    if addressed {
        // Its credentials are for the service, and it named no selector.
        parts.headers.remove("user-context");
        join_cookies(&mut parts.headers);
    } else {
        strip_public_credentials(&mut parts.headers, &export.profile.request.headers);
    }
    if target.fixed_mount || export.profile.request.headers.passes_through() {
        strip_client_claims(&mut parts.headers);
        if addressed
            && let Some(origin) = parts
                .extensions
                .get::<tunnel_http_bridge::ForwardedOrigin>()
        {
            origin.write_headers(&mut parts.headers);
        }
    }
    if is_http_proxy && !addressed {
        strip_proxy_selectors(&mut parts.headers);
        if let Some(value) = parts
            .headers
            .get_mut(tunnel_http_forward::proxy::WORKLOAD_AUTHORIZATION)
        {
            value.set_sensitive(true);
        }
    }
    strip_default_client_headers(&mut parts.headers, &export.profile.request.headers);
    // M3-04: the device cannot see the authenticated principal, so the
    // ingress — the only endpoint that verified the consumer credential —
    // hands it an opaque per-principal binding.  A consumer that presents the
    // header itself is refused here: the value is never taken from the
    // request, and never merely overwritten, so a forged binding can neither
    // reach the device nor be confused with a derived one.
    if let Some(refusal) = refuse_consumer_principal_binding(&parts.headers) {
        state
            .handle
            .http_forward_diagnostics()
            .record_ingress_rejection();
        return Err(refusal);
    }
    if export
        .profile
        .request
        .headers
        .allows(tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING)
    {
        let binding = principal_binding(
            grant.tenant_id,
            validated.consumer.principal_id,
            device_id,
            service_id,
        );
        parts.headers.insert(
            principal_binding_header(),
            principal_binding_value(&binding),
        );
    }
    // A head the bridge would refuse is refused here, before any owner
    // route, peer stream or tunnel stream exists: a malformed or forbidden
    // head must not amplify into peer→owner→device admission work.
    let ingress = match tunnel_http_bridge::normalize::request_head(&parts, &export.profile.request)
    {
        Ok(ingress) => ingress,
        Err(error) => {
            state
                .handle
                .http_forward_diagnostics()
                .record_ingress_rejection();
            return Err(ingress_head_rejection(
                error,
                &parts.headers,
                &export.profile.request.headers,
            ));
        }
    };

    // The exchange never outlives the consumer's verified token.
    let token_remaining = (validated.expires_at - Utc::now())
        .to_std()
        .unwrap_or_default();
    let limits = if websocket == WebsocketAsk::Opens {
        tunnel_http_bridge::websocket::bridge_config(export.config)
            .map_err(|_| proxy_target_error())?
    } else {
        export.config
    };
    let config = if token_remaining < limits.deadline() {
        match limits.with_deadline(token_remaining) {
            Ok(config) => config,
            Err(_) => {
                return Err(super::refused_credential(
                    &tunnel_catalog::CallerAuthError::Expired,
                    exports,
                    &state.caller_auth,
                    if target.group.is_some() {
                        CallerRoute::ExitGroup
                    } else {
                        CallerRoute::HttpForward
                    },
                    &parts.headers,
                    &parts.uri,
                ));
            }
        }
    } else {
        limits
    };
    let exchange_deadline = tokio::time::Instant::now() + config.discard_bound();
    // Whoever sends the call can want plain bodies too, not only the service.
    export.body_zstd &= parts.extensions.get::<PlainBodies>().is_none();
    let prepared = PreparedForward {
        parts,
        scope: OwnerScope::new(grant.tenant_id, device_id),
        service_id,
        ask,
        export,
        config,
        ingress,
        websocket: websocket == WebsocketAsk::Opens,
        exchange_deadline,
    };
    Ok((prepared, grant))
}
