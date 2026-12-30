use super::*;

pub(super) async fn list_devices(
    State(state): State<HttpState>,
    connection: Connection,
    headers: HeaderMap,
    extensions: CallerRequestExtensions,
) -> Response {
    let (caller, _permit) = match enter(
        &state,
        &headers,
        connection.as_deref(),
        CallerRoute::Discovery,
        "devices:list",
        "devices",
        &extensions,
    )
    .await
    {
        Ok(entered) => entered,
        Err(response) => return response,
    };
    let principal = match resolve(&state, caller, "devices").await {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Some(catalog) = state.catalog.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "AUTHORIZATION_UNAVAILABLE",
            "catalog unavailable",
            "not_dispatched",
        );
    };
    match catalog
        .list_devices_filtered(&principal, &DeviceListFilter::default(), Utc::now())
        .await
    {
        Ok(devices) => Json(devices).into_response(),
        Err(error) => catalog_error(error),
    }
}

pub(super) async fn list_services(
    State(state): State<HttpState>,
    connection: Connection,
    headers: HeaderMap,
    extensions: CallerRequestExtensions,
    Path(device): Path<String>,
) -> Response {
    let (caller, _permit) = match enter(
        &state,
        &headers,
        connection.as_deref(),
        CallerRoute::Discovery,
        "services:list",
        "services",
        &extensions,
    )
    .await
    {
        Ok(entered) => entered,
        Err(response) => return response,
    };
    let principal = match resolve(&state, caller, "services").await {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let device_id = match parse_uuid(&device) {
        Ok(value) => value,
        Err(()) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "not found",
                "not_dispatched",
            );
        }
    };
    let filter = DeviceListFilter {
        service_id: None,
        owner_user_id: None,
        include_inactive: false,
    };
    let Some(catalog) = state.catalog.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "AUTHORIZATION_UNAVAILABLE",
            "catalog unavailable",
            "not_dispatched",
        );
    };
    match catalog
        .list_devices_filtered(&principal, &filter, Utc::now())
        .await
    {
        Ok(devices) => devices
            .into_iter()
            .find(|summary| summary.device_id == device_id)
            .map(|summary| Json(summary.services).into_response())
            .unwrap_or_else(|| {
                error_response(
                    StatusCode::NOT_FOUND,
                    "DEVICE_NOT_FOUND",
                    "not found",
                    "not_dispatched",
                )
            }),
        Err(error) => catalog_error(error),
    }
}

pub(super) async fn service_and_grant(
    state: &HttpState,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service: &str,
) -> Result<(Uuid, tunnel_catalog::GrantSnapshot), Response> {
    service_and_grant_of_type(
        state,
        consumer,
        device_id,
        service,
        crate::ECHO_SERVICE_TYPE,
    )
    .await
    .map(|(service_id, grant, _)| (service_id, grant))
}

pub(crate) async fn service_and_grant_of_type(
    state: &HttpState,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service: &str,
    service_type: &str,
) -> Result<(Uuid, tunnel_catalog::GrantSnapshot, serde_json::Value), Response> {
    service_and_grant_from_read(state, consumer, device_id, service, service_type, None).await
}

// Only the pinned HTTP proxy has a device before authenticating the
// consumer. It may carry this request's indexed read across that boundary.
// Group selection always calls with None, after taking the owner permit.
pub(super) async fn service_and_grant_from_read(
    state: &HttpState,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service: &str,
    service_type: &str,
    read: Option<Box<tunnel_catalog::DeviceService>>,
) -> Result<(Uuid, tunnel_catalog::GrantSnapshot, serde_json::Value), Response> {
    let Some(catalog) = state.catalog.as_ref() else {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "AUTHORIZATION_UNAVAILABLE",
            "catalog unavailable",
            "not_dispatched",
        ));
    };
    let target = ServiceTarget::parse(service);
    // Re-read the selected device even after group selection. The full
    // visible service list is necessary to reject ambiguous labels.
    let resolve = |device: Option<tunnel_catalog::DeviceSummary>| {
        let device = device
            .filter(|device| {
                device.tenant_id == consumer.tenant_id && device.device_id == device_id
            })
            .ok_or_else(|| {
                error_response(
                    StatusCode::NOT_FOUND,
                    "DEVICE_NOT_FOUND",
                    "not found",
                    "not_dispatched",
                )
            })?;
        // The shared resolver decides identifier-versus-label, existence and
        // ambiguity for every path; this route only maps its typed outcome onto
        // the public response and never selects a first match itself.
        let service_id = crate::routing::resolve_service(&device.services, target, service_type)
            .map_err(service_resolution_response)?;
        let capabilities = device
            .services
            .iter()
            .find(|candidate| candidate.service_id == service_id)
            .map_or(serde_json::Value::Null, |candidate| {
                candidate.capabilities.clone()
            });
        Ok::<_, Response>((service_id, capabilities))
    };
    let ((service_id, capabilities), grant) = match target {
        ServiceTarget::Id(id) if service_type == crate::HTTP_FORWARD_SERVICE_TYPE => {
            let (device, grant) = match read {
                Some(snapshot) if snapshot.device_id == device_id && snapshot.service_id == id => {
                    (snapshot.device, snapshot.grant)
                }
                Some(_) => {
                    return Err(failure_outcome(
                        "AUTHORIZATION_UNAVAILABLE",
                        "not_dispatched",
                    ));
                }
                None => catalog
                    .visible_device_and_grant(consumer, device_id, id, Utc::now())
                    .await
                    .map_err(catalog_error)?,
            };
            (resolve(device)?, grant)
        }
        _ => {
            let device = catalog
                .visible_device(consumer, device_id, Utc::now())
                .await
                .map_err(catalog_error)?;
            let found = resolve(device)?;
            let read_started = Utc::now();
            let grant = catalog
                .authorize(consumer, device_id, found.0, read_started, Utc::now())
                .await
                .map_err(catalog_error)?;
            (found, grant)
        }
    };
    let grant = grant.ok_or_else(|| {
        log_consumer_grant_refusal(service_type, consumer, device_id, Some(service_id));
        error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "service is not authorized",
            "not_dispatched",
        )
    })?;
    Ok((service_id, grant, capabilities))
}

/// Who sent the request, and its place on the relay.
pub(super) async fn enter(
    state: &HttpState,
    headers: &HeaderMap,
    connection: Option<&tunnel_transport::ConnectionStanding>,
    route: CallerRoute,
    operation: &'static str,
    route_label: &'static str,
    extensions: &CallerRequestExtensions,
) -> Result<(VerifiedCaller, OwnedSemaphorePermit), Response> {
    if state.catalog.is_none() {
        return Err(catalog_missing_response());
    }
    let credentials = caller_credentials(headers)
        .map_err(|error| caller_authentication_response(&error, route_label))?;
    let context = CallerRequestContext {
        route,
        operation,
        is_upgrade: matches!(
            route,
            CallerRoute::Streaming | CallerRoute::WebSocketUpgrade
        ),
        transport_identity: extensions.transport_identity,
    };
    state
        .enter(
            credentials,
            context,
            extensions.trusted_context.as_ref(),
            connection,
        )
        .await
        .map_err(|refused| refused.response(route_label))
}

pub(super) fn caller_credentials(
    headers: &HeaderMap,
) -> Result<CallerCredentials<'_>, CallerAuthError> {
    fn unique<'a>(
        headers: &'a HeaderMap,
        name: &'static str,
    ) -> Result<Option<&'a str>, CallerAuthError> {
        let mut values = headers.get_all(name).iter();
        let Some(value) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() || value.as_bytes().contains(&b',') {
            return Err(CallerAuthError::AmbiguousCredential);
        }
        let value = value.to_str().map_err(|_| {
            CallerAuthError::Verification(CallerVerificationError::InvalidCredential)
        })?;
        Ok(Some(value))
    }

    Ok(CallerCredentials {
        authorization: unique(headers, "authorization")?,
        user_context: unique(headers, "user-context")?,
    })
}

/// Resolve the verified caller's effective user through the authoritative
/// tenant catalog. A request never supplies the tenant as authority.
pub(super) async fn resolve(
    state: &HttpState,
    caller: VerifiedCaller,
    route: &'static str,
) -> Result<tunnel_catalog::AuthenticatedConsumer, Response> {
    let Some(catalog) = state.catalog.as_ref() else {
        return Err(catalog_missing_response());
    };
    state
        .caller_auth
        .resolve(&**catalog, caller, None, CallerRoute::Discovery)
        .await
        .map_err(|error| caller_authentication_response(&error, route))
}

/// Resolve one required operation permission and the service in one
/// catalog-authoritative read where the backend supports it.
pub(super) async fn resolve_for_service(
    state: &HttpState,
    caller: VerifiedCaller,
    route: CallerRoute,
    query: tunnel_catalog::ServiceQuery<'_>,
    route_label: &'static str,
) -> Result<
    (
        tunnel_catalog::ValidatedAccessToken,
        Option<tunnel_catalog::ServiceRead>,
    ),
    Response,
> {
    let Some(catalog) = state.catalog.as_ref() else {
        return Err(catalog_missing_response());
    };
    state
        .caller_auth
        .resolve_for_service(&**catalog, caller, None, route, query)
        .await
        .map_err(|error| caller_authentication_response(&error, route_label))
}

pub(super) async fn resolve_for_scope(
    state: &HttpState,
    caller: VerifiedCaller,
    route: CallerRoute,
    operation: &str,
    route_label: &'static str,
) -> Result<tunnel_catalog::ValidatedAccessToken, Response> {
    let Some(catalog) = state.catalog.as_ref() else {
        return Err(catalog_missing_response());
    };
    state
        .caller_auth
        .resolve_for_scope(&**catalog, caller, None, route, operation)
        .await
        .map_err(|error| caller_authentication_response(&error, route_label))
}

/// The connection a request came on, where the listener makes room.
pub(super) type Connection = Option<Extension<tunnel_transport::ConnectionStanding>>;

/// A token was good, so the connection keeps its place from now on (M6-C946).
/// `false` if the listener has just given the place away: the caller will never
/// see an answer, so nothing may be started for it.
pub(super) fn keeps_its_place(connection: Option<&tunnel_transport::ConnectionStanding>) -> bool {
    connection.is_none_or(tunnel_transport::ConnectionStanding::has_shown_who_it_is)
}

pub(super) fn catalog_missing_response() -> Response {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "AUTHORIZATION_UNAVAILABLE",
        "catalog unavailable",
        "not_dispatched",
    )
}

/// One consumer credential refusal, classified once for every route (task
/// rows M6-C53 and M6-C52).
///
/// `status` and `message` are what the consumer is told; each route renders
/// them in its own documented code vocabulary (the flat body's
/// `UNAUTHORIZED`/`FORBIDDEN`/`AUTHORIZATION_UNAVAILABLE`, the filesystem
/// contract's `UNAUTHENTICATED`/`ACCESS_DENIED`/`BACKEND_UNAVAILABLE`), so the
/// same cause gets the same status and the same message on every route.
/// `stage` is logged by the relay and never sent: the consumer is not told
/// which check failed.
/// `challenge` describes only the credential verdict; a grant denial and an
/// unavailable verifier are never labelled as an insufficient token scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConsumerRefusal {
    pub(crate) status: StatusCode,
    pub(crate) message: &'static str,
    pub(crate) stage: &'static str,
    pub(super) challenge: Option<&'static str>,
}

impl ConsumerRefusal {
    pub(super) fn with_bearer_challenge(self, mut response: Response) -> Response {
        if let Some(challenge) = self.challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
        }
        response
    }
}

/// The message for every presented-but-refused credential.  It is true of
/// each such cause and names none of them.
pub(crate) const CONSUMER_TOKEN_REFUSED: &str = "the consumer access token was not accepted";

/// Classify one consumer authentication failure.
///
/// * No bearer credential at all is `401` "a consumer access token is
///   required" -- and only that; before M6-C53 the filesystem route said so
///   of every refused token, including a validly signed one.
/// * A presented credential the relay evaluated and refused -- malformed,
///   badly signed, unknown key, refused claims, unknown consumer -- is `401`
///   with one message that does not say which check failed.
/// * A credential whose signature, claims and consumer all passed but that
///   lacks the route's scope is `403`: the token is fine, the route is not
///   in it (RFC 6750 section 3.1, `insufficient_scope`).  The verifier checks
///   scope only after the identity lookup, so this is never said of an
///   unknown consumer.
/// * A catalog the relay could not reach is `503`: the credential was never
///   evaluated, and reporting a rejection would tell a consumer holding good
///   credentials that they were refused.
pub(crate) fn classify_consumer_refusal(error: &OidcError) -> ConsumerRefusal {
    let refused = |stage| ConsumerRefusal {
        status: StatusCode::UNAUTHORIZED,
        message: CONSUMER_TOKEN_REFUSED,
        stage,
        challenge: Some("Bearer error=\"invalid_token\""),
    };
    match error {
        OidcError::Catalog(_) => ConsumerRefusal {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "consumer authorization is unavailable",
            stage: "identity_lookup_unavailable",
            challenge: None,
        },
        OidcError::MissingBearer => ConsumerRefusal {
            status: StatusCode::UNAUTHORIZED,
            message: "a consumer access token is required",
            stage: "bearer",
            challenge: Some("Bearer"),
        },
        OidcError::InvalidToken => refused("token"),
        OidcError::DisallowedAlgorithm => refused("algorithm"),
        OidcError::MissingKeyId | OidcError::UnknownKey => refused("kid"),
        OidcError::ClaimsRejected => refused("claims"),
        OidcError::UnknownConsumer => refused("identity"),
        // The relay's own verifier configuration, not the consumer's token:
        // a server-side fault, so the consumer is told it is unavailable.
        OidcError::InvalidConfiguration => ConsumerRefusal {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "consumer authorization is unavailable",
            stage: "verifier_configuration",
            challenge: None,
        },
        OidcError::InsufficientScope => ConsumerRefusal {
            status: StatusCode::FORBIDDEN,
            message: "the consumer access token does not grant this route's scope",
            stage: "scope",
            challenge: Some("Bearer error=\"insufficient_scope\""),
        },
    }
}

/// The process-wide limit on credential-stage `consumer request refused`
/// lines.  Every such stage is reachable before the consumer is identified --
/// no token at all is one -- so anyone who can reach the consumer listener
/// could otherwise set the growth rate of the relay's `info` log (review of
/// M6-C52).  `grant` refusals, which follow authentication, are not limited.
pub(super) static CONSUMER_REFUSAL_LOG: std::sync::LazyLock<
    tunnel_transport::log_limit::RefusalLogLimiter,
> = std::sync::LazyLock::new(tunnel_transport::log_limit::RefusalLogLimiter::with_defaults);

/// Task row M6-C52: one bounded, payload-free line per refused consumer
/// request, rate limited per stage.  Every field is a fixed label, a status,
/// a count or an identifier the relay resolved itself; the token, its claims,
/// the request path and the body are never logged.
pub(crate) fn log_consumer_refusal(route: &'static str, refusal: &ConsumerRefusal) {
    crate::metrics::count_consumer_refusal(route, refusal.stage);
    log_consumer_refusal_with(&CONSUMER_REFUSAL_LOG, route, refusal);
}

/// [`log_consumer_refusal`] against an explicit limiter; returns whether the
/// line was written.  An admitted line carries `suppressed`, the number of
/// lines for its stage dropped since the previous one.
pub(crate) fn log_consumer_refusal_with(
    limiter: &tunnel_transport::log_limit::RefusalLogLimiter,
    route: &'static str,
    refusal: &ConsumerRefusal,
) -> bool {
    let Some(suppressed) = limiter.admit(refusal.stage) else {
        return false;
    };
    tracing::info!(
        phase = "consumer_refused",
        route,
        stage = refusal.stage,
        status = refusal.status.as_u16(),
        suppressed,
        "consumer request refused"
    );
    true
}

/// Task row M6-C52: an authenticated consumer refused by its grant.  The
/// tenant, device and service are catalog identifiers already resolved for
/// this principal.
pub(crate) fn log_consumer_grant_refusal(
    route: &str,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Option<Uuid>,
) {
    crate::metrics::count_consumer_refusal(crate::metrics::route_label(route), "grant");
    tracing::info!(
        phase = "consumer_refused",
        route,
        stage = "grant",
        status = StatusCode::FORBIDDEN.as_u16(),
        tenant_id = %consumer.tenant_id,
        device_id = %device_id,
        service_id = ?service_id,
        "consumer request refused"
    );
}

/// Map a consumer authentication failure onto the flat-body routes' public
/// response, and log it (M6-C52).  Every outcome remains `not_dispatched`:
/// none reaches an owner.
pub(super) fn consumer_authentication_response(error: &OidcError, route: &'static str) -> Response {
    let refusal = classify_consumer_refusal(error);
    log_consumer_refusal(route, &refusal);
    let code = match refusal.status {
        StatusCode::SERVICE_UNAVAILABLE => "AUTHORIZATION_UNAVAILABLE",
        StatusCode::FORBIDDEN => "FORBIDDEN",
        _ => "UNAUTHORIZED",
    };
    refusal.with_bearer_challenge(error_response(
        refusal.status,
        code,
        refusal.message,
        "not_dispatched",
    ))
}

/// Render provider-neutral caller refusals without including provider error
/// text, credentials, or identity claims in responses or logs.
pub(super) fn caller_authentication_response(
    error: &CallerAuthError,
    route: &'static str,
) -> Response {
    let refusal = classify_caller_refusal(error);
    log_consumer_refusal(route, &refusal);
    let code = match refusal.status {
        StatusCode::SERVICE_UNAVAILABLE => "AUTHORIZATION_UNAVAILABLE",
        StatusCode::FORBIDDEN => "FORBIDDEN",
        _ => "UNAUTHORIZED",
    };
    refusal.with_bearer_challenge(error_response(
        refusal.status,
        code,
        refusal.message,
        "not_dispatched",
    ))
}

pub(super) fn classify_caller_refusal(error: &CallerAuthError) -> ConsumerRefusal {
    let (status, message, stage, challenge) = match error {
        CallerAuthError::Catalog(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "consumer authorization is unavailable",
            "identity_lookup_unavailable",
            None,
        ),
        CallerAuthError::CapacityExhausted | CallerAuthError::VerificationTimedOut => (
            StatusCode::SERVICE_UNAVAILABLE,
            "consumer authorization is unavailable",
            "verification_capacity",
            None,
        ),
        CallerAuthError::Verification(CallerVerificationError::Unavailable)
        | CallerAuthError::InvalidPolicy
        | CallerAuthError::RouteNotConfigured => (
            StatusCode::SERVICE_UNAVAILABLE,
            "consumer authorization is unavailable",
            "verifier_unavailable",
            None,
        ),
        CallerAuthError::MissingCredential => (
            StatusCode::UNAUTHORIZED,
            "a consumer access token is required",
            "credential_missing",
            Some("Bearer"),
        ),
        CallerAuthError::InsufficientPermission => (
            StatusCode::FORBIDDEN,
            "the consumer identity does not grant this route's permission",
            "permission",
            Some("Bearer error=\"insufficient_scope\""),
        ),
        CallerAuthError::ActorNotAllowed
        | CallerAuthError::DelegationNotAllowed
        | CallerAuthError::IssuerNotAllowed
        | CallerAuthError::PermissionOutsideCeiling
        | CallerAuthError::UpgradeMismatch => (
            StatusCode::FORBIDDEN,
            "the consumer identity is not allowed on this route",
            "identity_kind",
            None,
        ),
        CallerAuthError::MissingTrustedContext => (
            StatusCode::SERVICE_UNAVAILABLE,
            "consumer authorization is unavailable",
            "trusted_context_missing",
            None,
        ),
        CallerAuthError::UnexpectedCredential
        | CallerAuthError::AmbiguousCredential
        | CallerAuthError::InvalidContext
        | CallerAuthError::Expired
        | CallerAuthError::UnknownConsumer
        | CallerAuthError::Verification(_) => (
            StatusCode::UNAUTHORIZED,
            CONSUMER_TOKEN_REFUSED,
            "credential_refused",
            Some("Bearer error=\"invalid_token\""),
        ),
    };
    ConsumerRefusal {
        status,
        message,
        stage,
        challenge,
    }
}

/// A token accepted at ingress was refused before dispatch. Keep this
/// boundary's existing message while publishing the same safe challenge as
/// the initial verifier, without manufacturing another refusal log event.
pub(super) fn refused_consumer_token_response(message: &'static str) -> Response {
    classify_consumer_refusal(&OidcError::InvalidToken).with_bearer_challenge(error_response(
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
        message,
        "not_dispatched",
    ))
}

pub(super) fn parse_uuid(value: &str) -> Result<Uuid, ()> {
    Uuid::parse_str(value).map_err(|_| ())
}
