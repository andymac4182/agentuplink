use super::*;

pub(super) fn owner_busy_close() -> Message {
    Message::Close(Some(CloseFrame {
        code: CONTROL_OWNER_BUSY_CLOSE_CODE,
        reason: CONTROL_OWNER_BUSY_CLOSE_REASON.into(),
    }))
}

pub(super) fn identity_rejected_close() -> Message {
    Message::Close(Some(CloseFrame {
        code: CONTROL_IDENTITY_REJECTED_CLOSE_CODE,
        reason: CONTROL_IDENTITY_REJECTED_CLOSE_REASON.into(),
    }))
}

pub(super) fn protocol_unsupported_close() -> Message {
    Message::Close(Some(CloseFrame {
        code: CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE,
        reason: CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON.into(),
    }))
}

/// The typed close, and the bounded refusal label logged with it, for a
/// control registration the owner-local path refused.  `None` for a refusal
/// that may heal (catalog, capacity, shutdown), which keeps its untyped close
/// and is retried by the device.
pub(super) fn control_refusal_close(error: &RelayError) -> Option<(Message, &'static str)> {
    match error {
        RelayError::OwnerBusy => Some((owner_busy_close(), "owner_busy")),
        RelayError::Unauthorized => Some((identity_rejected_close(), "identity_rejected")),
        RelayError::UnsupportedProtocolMajor => {
            Some((protocol_unsupported_close(), "protocol_major_unsupported"))
        }
        _ => None,
    }
}

/// The HTTP status an owner answers a forwarded control registration's
/// refusal with.  The ingress turns exactly these three back into the typed
/// closes of [`control_refusal_close`] (see [`remote_control_refusal_close`]),
/// so a device reaching a non-owner relay is told the same thing as one
/// reaching the owner.  Every other refusal -- catalog, capacity, shutdown --
/// may heal and is `503`, which the ingress keeps as an untyped close.
///
/// **The statuses are chosen so a mixed-version cluster is safe during a
/// rolling upgrade (review of M6-C38).**  An owner from before M6-C38 answers
/// `409` for owner busy and `403` for *every* other refusal, a catalog outage
/// included.  A refused identity is therefore `401` here, a status an older
/// owner never sends for a control registration, and the ingress treats `403`
/// as that older owner's catch-all: an untyped, retried close, exactly as
/// before M6-C38.  So no new ingress can turn an old owner's transient
/// refusal into a terminal exit, and the only cost of the mix is that an old
/// owner's genuine identity refusal is still retried until it is upgraded.
/// The protocol-major refusal (`426`) is likewise never sent by an old owner.
pub(super) fn forwarded_control_refusal_status(error: &RelayError) -> StatusCode {
    match error {
        RelayError::OwnerBusy => StatusCode::CONFLICT,
        RelayError::Unauthorized => StatusCode::UNAUTHORIZED,
        RelayError::UnsupportedProtocolMajor => StatusCode::UPGRADE_REQUIRED,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// The ingress half of [`forwarded_control_refusal_status`].
pub(super) fn remote_control_refusal_close(
    error: &PeerRuntimeError,
) -> Option<(Message, &'static str)> {
    match error {
        PeerRuntimeError::RemoteStatus(StatusCode::CONFLICT) => {
            Some((owner_busy_close(), "owner_busy"))
        }
        PeerRuntimeError::RemoteStatus(StatusCode::UNAUTHORIZED) => {
            Some((identity_rejected_close(), "identity_rejected"))
        }
        // `403` is only ever an owner from before M6-C38, whose `403` also
        // covers refusals that heal: keep it retryable (see above).
        PeerRuntimeError::RemoteStatus(StatusCode::UPGRADE_REQUIRED) => {
            Some((protocol_unsupported_close(), "protocol_major_unsupported"))
        }
        _ => None,
    }
}

/// Task row M6-C52: one bounded, payload-free line per refused device
/// session.  `stage` and `refusal` are fixed labels; `certificate_device` is
/// the identifier in the TLS-verified certificate's role SAN, never anything
/// the device sent in its HELLO, and nothing else about the device, the
/// session or its credential is logged.
pub(super) fn log_device_refusal(
    stage: &'static str,
    refusal: &'static str,
    certificate_device: &str,
) {
    // The role SAN is a bounded identifier the verifier already parsed, but
    // it is still certificate content: log it only when it is a UUID.
    let certificate_device = certificate_device
        .parse::<Uuid>()
        .map_or_else(|_| "not_a_uuid".to_owned(), |id| id.to_string());
    tracing::info!(
        phase = "device_refused",
        stage,
        refusal,
        certificate_device = %certificate_device,
        "device session refused"
    );
}

pub(super) fn peer_transport_diagnostic_outcome(
    error: &PeerRuntimeError,
) -> PeerTransportDiagnosticOutcome {
    match error {
        PeerRuntimeError::Transport(error) | PeerRuntimeError::NotReached(error) => match error {
            PeerTransportError::Timeout | PeerTransportError::Silent => {
                PeerTransportDiagnosticOutcome::TimedOut
            }
            PeerTransportError::GoAway => PeerTransportDiagnosticOutcome::GoAway,
            PeerTransportError::Cancelled => PeerTransportDiagnosticOutcome::Cancelled,
            PeerTransportError::H3(_) => PeerTransportDiagnosticOutcome::H3Error,
            PeerTransportError::Quic(_) => PeerTransportDiagnosticOutcome::QuicError,
            _ => PeerTransportDiagnosticOutcome::Other,
        },
        PeerRuntimeError::MembershipExpired => PeerTransportDiagnosticOutcome::TrustExpired,
        PeerRuntimeError::Closed => PeerTransportDiagnosticOutcome::Closed,
        PeerRuntimeError::Envelope(_)
        | PeerRuntimeError::Frame(_)
        | PeerRuntimeError::UnexpectedRecord(_) => PeerTransportDiagnosticOutcome::ProtocolError,
        _ => PeerTransportDiagnosticOutcome::Other,
    }
}

pub(super) fn peer_consumer_diagnostic_outcome(
    error: &PeerRuntimeError,
) -> (
    PeerTransportDiagnosticOutcome,
    Option<PeerConsumerDiagnosticH3Code>,
) {
    let outcome = peer_transport_diagnostic_outcome(error);
    let h3_code = match error {
        PeerRuntimeError::Transport(PeerTransportError::H3(message)) => {
            Some(classify_h3_code(message))
        }
        _ => None,
    };
    (outcome, h3_code)
}

pub(super) fn catalog_error(error: tunnel_catalog::CatalogError) -> Response {
    let _ = error;
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "AUTHORIZATION_UNAVAILABLE",
        "authorization catalog unavailable",
        "not_dispatched",
    )
}

/// The unary echo route's answer for an actor failure.  A unary echo held
/// across a rotation freeze past its bound, or refused because the hold was
/// full (task row M3-15), answers the same distinct body as a held stream
/// OPEN; every other failure keeps [`failure_outcome`].
/// The unary echo route's answer for a failure from this relay's own actor.
/// A `ROTATION_FREEZE` refusal is counted under route `echo`.
pub(super) fn echo_failure_response(code: &'static str, execution: &'static str) -> Response {
    // Counted apart from the answer, which `scripts/m3-guard-deletion.py`
    // deletes by its exact text.
    if code == crate::actor::ROTATION_FREEZE_ECHO_CODE {
        crate::metrics::count_local_rotation_freeze("echo");
    }
    if code == crate::actor::ROTATION_FREEZE_ECHO_CODE {
        return rotation_freeze_response(crate::actor::ROTATION_FREEZE_RETRY_AFTER_MS);
    }
    // A capacity refusal before dispatch is retryable, and says when (task
    // row M6-C120): the device's session is untouched, only this request was
    // refused, so a consumer should back off and retry rather than treat the
    // device as gone.
    if code == "RESOURCE_EXHAUSTED" && execution == "not_dispatched" {
        return echo_capacity_response();
    }
    // A challenge read that found this relay no longer owns the device, or
    // an owner lease inside its safety margin (task row M6-C214): the answer
    // admission gives an owner that is not ready, retryable with its hint.
    if code == crate::actor::OWNER_UNAVAILABLE_CODE && execution == "not_dispatched" {
        return retryable_peer_failure_response(OWNER_NOT_READY_RETRY_AFTER_MS);
    }
    failure_outcome(code, execution)
}

/// The unary echo's answer when the owner's per-device capacity refused the
/// request before dispatch (task row M6-C120): `503 RESOURCE_EXHAUSTED`,
/// `not_dispatched`, retryable, with a bounded `Retry-After`.
pub(super) fn echo_capacity_response() -> Response {
    let retry_after_ms = ECHO_CAPACITY_RETRY_AFTER_MS;
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: "RESOURCE_EXHAUSTED",
            execution: "not_dispatched",
            message: "reverse channel operation did not complete",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

pub(super) fn failure_outcome(code: &'static str, execution: &'static str) -> Response {
    let status = if execution == "not_dispatched" && code == "FORBIDDEN" {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    error_response(
        status,
        code,
        "reverse channel operation did not complete",
        execution,
    )
}

pub(super) fn peer_failure_response(error: PeerRuntimeError) -> Response {
    // M6-C147: the authoritative owner lookup found no live owner for the
    // device, which in a cluster is what "the device has no session" looks
    // like from an ingress.  Every caller of this mapper has already
    // authenticated the consumer, resolved the service and checked the grant
    // (the owner lookup is keyed by the grant's tenant), so the answer is the
    // single relay's for the same state: `503 DEVICE_OFFLINE`,
    // `not_dispatched`.  It tells an authorized caller nothing the echo route
    // does not, and an unauthorized one never reaches it.  Only this routing
    // failure is "offline"; a catalog failure or an owner record this relay
    // will not trust keeps its code below.
    if is_no_live_owner(&error) {
        return failure_outcome("DEVICE_OFFLINE", "not_dispatched");
    }
    // E1-34: `PEER_UNTRUSTED` covers three different failures, and the
    // response cannot say which.  The variant name only: the errors carry text.
    let untrusted_cause = match &error {
        PeerRuntimeError::PeerIdentityMismatch => Some("peer_identity_mismatch"),
        PeerRuntimeError::Membership(_) => Some("membership"),
        PeerRuntimeError::Routing(_) => Some("routing"),
        _ => None,
    };
    if let Some(cause) = untrusted_cause {
        tracing::debug!(phase = "peer_untrusted_refusal", cause);
    }
    let (status, code, execution) = match error {
        PeerRuntimeError::RemoteStatus(status) if status == StatusCode::UNAUTHORIZED => {
            (StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "not_dispatched")
        }
        PeerRuntimeError::RemoteStatus(status) if status == StatusCode::FORBIDDEN => {
            (StatusCode::FORBIDDEN, "FORBIDDEN", "not_dispatched")
        }
        PeerRuntimeError::PeerIdentityMismatch
        | PeerRuntimeError::Membership(_)
        | PeerRuntimeError::Routing(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PEER_UNTRUSTED",
            "not_dispatched",
        ),
        PeerRuntimeError::NotReached(_)
        | PeerRuntimeError::Transport(PeerTransportError::GoAway) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PEER_UNAVAILABLE",
            "not_dispatched",
        ),
        // Every site that raises transport capacity does so strictly before
        // anything is written to the owner: acquiring a connection permit,
        // acquiring a stream permit on an existing connection, and the dial
        // pool's destination bound.  The request cannot have reached the
        // owner, so this is `not_dispatched`, and reporting it as `unknown`
        // denied a consumer a retry it is entitled to make for a safe request.
        // It stays `PEER_UNAVAILABLE`: from the consumer's side this ingress
        // could not reach the owner at all.
        PeerRuntimeError::Transport(PeerTransportError::Capacity) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PEER_UNAVAILABLE",
            "not_dispatched",
        ),
        // This relay currently publishes no approved peer trust evidence, so
        // the dial was refused by its own verifier before a socket was opened
        // or a certificate examined: nothing reached any owner, which makes
        // this `not_dispatched` rather than the `unknown` the generic
        // transport arm below gives.  Reporting it as `unknown` denied a
        // consumer the retry it is entitled to make for a safe request, which
        // is what `verify-m3-mcp-isolation` saw a request issued just after a
        // membership re-sign receive (M7-C83).  The condition is this relay's
        // own transient state and its membership coordinator republishes on a
        // bounded schedule, so the answer carries the retry hint too.
        PeerRuntimeError::Transport(PeerTransportError::PinsUnavailable) => {
            return peer_trust_unavailable_response();
        }
        PeerRuntimeError::OwnerNotReady { retry_after_ms } => {
            return retryable_peer_failure_response(retry_after_ms);
        }
        PeerRuntimeError::PeerAbsent { retry_after_ms } => {
            return peer_absent_response(retry_after_ms);
        }
        PeerRuntimeError::RotationFreeze { retry_after_ms } => {
            return rotation_freeze_response(retry_after_ms);
        }
        PeerRuntimeError::Capacity { retry_after_ms } => {
            return stream_limit_response(retry_after_ms);
        }
        PeerRuntimeError::OwnerChanged { retry_after_ms } => {
            return owner_changed_response(retry_after_ms);
        }
        PeerRuntimeError::RemoteStatus(_)
        | PeerRuntimeError::Transport(_)
        | PeerRuntimeError::Envelope(_)
        | PeerRuntimeError::Frame(_)
        | PeerRuntimeError::InvalidEndpoint(_)
        | PeerRuntimeError::InvalidRoute(_)
        | PeerRuntimeError::UnexpectedRecord(_)
        | PeerRuntimeError::MembershipExpired
        | PeerRuntimeError::Closed => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PEER_UNAVAILABLE",
            "unknown",
        ),
    };
    let mut response = error_response(status, code, "owner forwarding did not complete", execution);
    // This mapper is used only by consumer echo, stream and HTTP forwarding.
    // The peer gives us a status, not its credential verdict: challenge a
    // 401 without inventing an error, and never call an opaque 403 a scope
    // failure (it can be an envelope or grant-policy refusal).
    if status == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}

/// The consumer answer for a refusal from this relay's own actor, as the
/// device's owner.  `route` is the fixed metrics label of the public route;
/// a `ROTATION_FREEZE` refusal is counted under it (M6-C24's
/// `consumer_refusals_total`, stage `rotation_freeze`).
pub(super) fn local_consumer_admission_response(
    route: &'static str,
    error: RelayError,
) -> Response {
    // Counted apart from the answer, which `scripts/m3-guard-deletion.py`
    // deletes by its exact text.
    if matches!(error, RelayError::RotationFreeze) {
        crate::metrics::count_local_rotation_freeze(route);
    }
    match error {
        RelayError::OwnerNotReady => {
            retryable_peer_failure_response(OWNER_NOT_READY_RETRY_AFTER_MS)
        }
        RelayError::RotationFreeze => {
            rotation_freeze_response(crate::actor::ROTATION_FREEZE_RETRY_AFTER_MS)
        }
        RelayError::StreamLimit => stream_limit_response(STREAM_LIMIT_RETRY_AFTER_MS),
        RelayError::Forbidden => error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "echo stream is not authorized",
            "not_dispatched",
        ),
        RelayError::NotFound => error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "device or service was not found",
            "not_dispatched",
        ),
        // M6-C144: the same answer as the echo route's for the same state.
        // Only reached after the route authorized the consumer for this
        // service, so it reveals nothing a grant does not already show.
        RelayError::DeviceOffline => failure_outcome("DEVICE_OFFLINE", "not_dispatched"),
        _ => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "REVERSE_CHANNEL_UNAVAILABLE",
            "reverse channel operation did not complete",
            "unknown",
        ),
    }
}

/// How long a consumer should wait before retrying a request refused because
/// this relay publishes no approved peer trust evidence.
///
/// The membership coordinator republishes the pin set on its own bounded
/// refresh tick, which the cluster configuration caps at five seconds, so this
/// is that cap rather than the much shorter owner-readiness hint: a consumer
/// that retried in 250 ms would simply be refused again.
pub(super) const PEER_TRUST_UNAVAILABLE_RETRY_AFTER_MS: u64 = 5_000;

/// The typed answer for a dial refused before it left this relay because no
/// approved peer trust evidence is currently published.
///
/// Distinct from [`retryable_peer_failure_response`] in its hint and its
/// message only: both are `PEER_UNAVAILABLE` / `not_dispatched` / retryable,
/// because in both cases nothing reached the owner and the condition clears
/// on its own.
pub(super) fn peer_trust_unavailable_response() -> Response {
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: "PEER_UNAVAILABLE",
            execution: "not_dispatched",
            message: "no approved peer trust evidence is published; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(PEER_TRUST_UNAVAILABLE_RETRY_AFTER_MS),
        }),
    )
        .into_response();
    let retry_after_seconds = PEER_TRUST_UNAVAILABLE_RETRY_AFTER_MS.div_ceil(1_000);
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The answer for a request whose owner relay is excused as absent (task row
/// E1-14).  Nothing was dialled: `PEER_UNAVAILABLE` / `not_dispatched` /
/// retryable.  The hint is one route refresh interval; by then either the
/// relay has returned and been probed, or its lease is closer to letting the
/// device establish a fresh owner.
pub(super) fn peer_absent_response(retry_after_ms: u64) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, crate::peer_runtime::ABSENT_PEER_RETRY_AFTER_MS);
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: "PEER_UNAVAILABLE",
            execution: "not_dispatched",
            message: "the device's owner relay is not running; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.div_ceil(1_000);
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

pub(super) fn retryable_peer_failure_response(retry_after_ms: u64) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, OWNER_NOT_READY_RETRY_AFTER_MS.max(1));
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: "PEER_UNAVAILABLE",
            execution: "not_dispatched",
            message: "selected owner is not ready; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The answer for a request the selected peer refused because it no longer
/// holds the owner token this relay resolved (task row M7-C110).  Nothing was
/// dispatched and this relay has dropped its cached route, so a consumer
/// retry performs a fresh authoritative owner lookup (docs/cluster.md: the
/// relay never reselects an owner itself).  `OWNER_CHANGED` exists only as
/// the internal peer admission marker; consumers never receive it.  The
/// public answer keeps the consumer vocabulary's retryable
/// `PEER_UNAVAILABLE` / `not_dispatched`, as for an owner that is not ready.
/// Only the ingress fault record names `owner_changed`; the owner records
/// its refusal as `membership`.
pub(super) fn owner_changed_response(retry_after_ms: u64) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, OWNER_NOT_READY_RETRY_AFTER_MS.max(1));
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: "PEER_UNAVAILABLE",
            execution: "not_dispatched",
            message: "the device's owner relay changed; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The consumer code for a request refused because the device's scheduled
/// data-rotation freeze outlasted the owner's bounded admission hold, or the
/// hold was full (task row M3-15).
pub(crate) const ROTATION_FREEZE_CODE: &str = "ROTATION_FREEZE";

/// The answer for a request the owner held across a scheduled data-rotation
/// freeze past its bound (task row M3-15).
///
/// Deliberately **not** [`retryable_peer_failure_response`]: that body is the
/// relay's answer to every owner-not-ready fault state (no active carrier, an
/// unfenced owner, an unknown owner write), during which a consumer cannot
/// know what an earlier request is doing.  This one is the scheduled case,
/// with its own code, so a consumer or gateway can retry it and only it.  Its
/// retry hint and `Retry-After` are derived the same way from the same
/// owner-not-ready hint.
pub(super) fn rotation_freeze_response(retry_after_ms: u64) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, OWNER_NOT_READY_RETRY_AFTER_MS.max(1));
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: ROTATION_FREEZE_CODE,
            execution: "not_dispatched",
            message: "device data rotation is in progress; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The typed consumer admission refusal, used for both the relay-global and
/// the per-owner bound.  Both are capacity, both are `not_dispatched`, and both
/// clear as soon as an in-flight operation completes, so the existing closed
/// refusal vocabulary already covers them: reusing `ADMISSION_LIMIT` with the
/// bounded retry hint keeps one typed outcome instead of inventing a second
/// code for the same condition.
pub(super) fn admission_limit_response(retry_after_ms: u64) -> Response {
    admission_limit_message(retry_after_ms, "request capacity exhausted")
}

/// [`admission_limit_response`] with a message that says which limit it was.
pub(super) fn admission_limit_message(retry_after_ms: u64, message: &'static str) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, MAX_ADMISSION_LIMIT_RETRY_AFTER_MS);
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(ErrorBody {
            code: "ADMISSION_LIMIT",
            execution: "not_dispatched",
            message,
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

pub(super) fn stream_limit_response(retry_after_ms: u64) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, STREAM_LIMIT_RETRY_AFTER_MS.max(1));
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(ErrorBody {
            code: "STREAM_LIMIT",
            execution: "not_dispatched",
            message: "selected owner stream capacity is exhausted; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

#[derive(Serialize)]
pub(super) struct ErrorBody<'a> {
    pub(super) code: &'a str,
    pub(super) execution: &'a str,
    pub(super) message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) retryable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) retry_after_ms: Option<u64>,
}

/// The single public mapping of a shared service-resolution outcome.  Every
/// consumer route that names a service reports the same code for the same
/// decision, so a duplicate label is `409 SERVICE_AMBIGUOUS` on the echo route
/// and on the stream upgrade alike.
pub(super) fn service_resolution_response(error: ServiceResolutionError) -> Response {
    match error {
        ServiceResolutionError::NotFound => error_response(
            StatusCode::NOT_FOUND,
            "SERVICE_NOT_FOUND",
            "not found",
            "not_dispatched",
        ),
        ServiceResolutionError::Ambiguous => error_response(
            StatusCode::CONFLICT,
            "SERVICE_AMBIGUOUS",
            "service label matches more than one active service",
            "not_dispatched",
        ),
    }
}

/// A known public path reached with a method it does not serve.  The relay
/// performs no automatic reselection on any method, so a GET, HEAD or OPTIONS
/// shaped request at the POST-only echo route ends here with a typed
/// `not_dispatched` outcome before authentication, owner selection or any
/// body read.
pub(super) async fn method_not_allowed() -> Response {
    error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "METHOD_NOT_ALLOWED",
        "method is not served on this route",
        "not_dispatched",
    )
}

pub(super) fn error_response(
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    execution: &'static str,
) -> Response {
    (
        status,
        Json(ErrorBody {
            code,
            execution,
            message,
            retryable: None,
            retry_after_ms: None,
        }),
    )
        .into_response()
}
