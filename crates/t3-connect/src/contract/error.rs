//! The tagged error bodies clients decode, with their HTTP statuses.

use serde_json::{Map, Value, json};
use tunnel_public::{StoreError, identity::AccessError, managed::Refusal};

use crate::contract::{
    dpop,
    wire::{EndpointFailure, HostRequestStatus},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthReason {
    MissingBearer,
    InvalidBearer,
    InvalidDpop,
    NotAuthorized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkProofReason {
    InvalidSignatureOrScope,
    DescriptorMismatch,
    ReplayedNonce,
    ChallengeInvalid,
    OriginNotAllowed,
    EnvironmentKeyMismatch,
    LinkRemoved,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectReason {
    EnvironmentLinkNotFound,
    EndpointProviderNotManaged,
    ManagedEndpointAllocationNotFound,
    ManagedEndpointAllocationNotReady,
    ManagedEndpointMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostRequestReason {
    InvalidProof,
    InvalidAddress,
    KeyMismatch,
}

/// Everything the API can refuse with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApiError {
    Auth(AuthReason),
    Dpop(dpop::FailureReason),
    Device(Refusal),
    LinkProofExpired,
    LinkProofInvalid(LinkProofReason),
    LinkLimit {
        max_tunnels: u32,
    },
    ConnectNotAuthorized(ConnectReason),
    /// The environment could not be reached.
    EndpointRequestFailed {
        failure: EndpointFailure,
        status: Option<u16>,
    },
    /// The environment answered something it did not sign.
    EndpointResponseInvalid,
    EndpointTimedOut,
    PublishProofExpired,
    PublishProofInvalid {
        replayed: bool,
    },
    PublishRateLimited {
        retry_after_seconds: u32,
    },
    DeviceNotRegistered,
    HostRequestInvalid(HostRequestReason),
    HostRequestNotFound,
    HostRequestConflict(HostRequestStatus),
    HostRequestRateLimited,
    /// A phone no longer takes alerts at this address.
    SealedPushAddressGone,
    SealedPushRateLimited,
    /// Redis did not answer or refused.
    Store,
    /// Another server this one depends on, such as an identity provider or a
    /// push gateway, did not answer.
    Upstream,
    Internal,
}

impl ApiError {
    pub fn status(self) -> u16 {
        match self {
            Self::Auth(_)
            | Self::Dpop(_)
            | Self::Device(_)
            | Self::LinkProofExpired
            | Self::PublishProofExpired
            | Self::PublishProofInvalid { .. } => 401,
            Self::LinkProofInvalid(_) | Self::HostRequestInvalid(_) => 400,
            Self::LinkLimit { .. } | Self::ConnectNotAuthorized(_) => 403,
            Self::EndpointRequestFailed { .. } | Self::EndpointResponseInvalid => 502,
            Self::EndpointTimedOut => 504,
            Self::PublishRateLimited { .. }
            | Self::HostRequestRateLimited
            | Self::SealedPushRateLimited => 429,
            Self::SealedPushAddressGone => 410,
            Self::DeviceNotRegistered | Self::HostRequestNotFound => 404,
            Self::HostRequestConflict(_) => 409,
            Self::Store | Self::Upstream | Self::Internal => 500,
        }
    }

    pub fn body(self, trace_id: &str) -> Value {
        let (tag, code, fields) = self.parts();
        let mut body = Map::new();
        body.insert("_tag".into(), tag.into());
        body.insert("code".into(), code.into());
        if let Value::Object(fields) = fields {
            body.extend(fields);
        }
        body.insert("traceId".into(), trace_id.into());
        Value::Object(body)
    }

    fn parts(self) -> (&'static str, &'static str, Value) {
        const AUTH: (&str, &str) = ("RelayAuthInvalidError", "auth_invalid");
        const LINK: (&str, &str) = (
            "RelayEnvironmentLinkProofInvalidError",
            "environment_link_proof_invalid",
        );
        const ENDPOINT: (&str, &str) = (
            "RelayEnvironmentEndpointUnavailableError",
            "environment_endpoint_unavailable",
        );
        const HOST: (&str, &str) = ("RelayHostRequestInvalidError", "host_request_invalid");
        const INTERNAL: (&str, &str) = ("RelayInternalError", "internal_error");
        let ((tag, code), fields) = match self {
            Self::Auth(reason) => (
                AUTH,
                json!({"reason": match reason {
                    AuthReason::MissingBearer => "missing_bearer",
                    AuthReason::InvalidBearer => "invalid_bearer",
                    AuthReason::InvalidDpop => "invalid_dpop",
                    AuthReason::NotAuthorized => "not_authorized",
                }}),
            ),
            Self::Dpop(reason) => (
                AUTH,
                json!({"reason": "invalid_dpop", "dpopFailureReason": reason}),
            ),
            // An app that does not know the second reason reads the first.
            Self::Device(reason) => (
                AUTH,
                json!({"reason": "not_authorized", "deviceFailureReason": match reason {
                    Refusal::NotEnrolled => "not_enrolled",
                    Refusal::TokenUnknown => "token_unknown",
                    Refusal::TokenExpired => "token_expired",
                    Refusal::TokenUsed => "token_used",
                }}),
            ),
            Self::LinkProofExpired => (
                (
                    "RelayEnvironmentLinkProofExpiredError",
                    "environment_link_proof_expired",
                ),
                Value::Null,
            ),
            Self::LinkProofInvalid(reason) => (
                LINK,
                json!({"reason": match reason {
                    LinkProofReason::InvalidSignatureOrScope => "invalid_signature_or_scope",
                    LinkProofReason::DescriptorMismatch => "descriptor_mismatch",
                    LinkProofReason::ReplayedNonce => "replayed_nonce",
                    LinkProofReason::ChallengeInvalid => "challenge_invalid",
                    LinkProofReason::OriginNotAllowed => "origin_not_allowed",
                    LinkProofReason::EnvironmentKeyMismatch => "environment_key_mismatch",
                    LinkProofReason::LinkRemoved => "link_removed",
                }}),
            ),
            Self::LinkLimit { max_tunnels } => (
                (
                    "RelayEnvironmentLinkLimitExceededError",
                    "environment_link_limit_exceeded",
                ),
                json!({"maxTunnels": max_tunnels}),
            ),
            Self::ConnectNotAuthorized(reason) => (
                (
                    "RelayEnvironmentConnectNotAuthorizedError",
                    "environment_connect_not_authorized",
                ),
                json!({"reason": match reason {
                    ConnectReason::EnvironmentLinkNotFound => "environment_link_not_found",
                    ConnectReason::EndpointProviderNotManaged => "endpoint_provider_not_managed",
                    ConnectReason::ManagedEndpointAllocationNotFound =>
                        "managed_endpoint_allocation_not_found",
                    ConnectReason::ManagedEndpointAllocationNotReady =>
                        "managed_endpoint_allocation_not_ready",
                    ConnectReason::ManagedEndpointMismatch => "managed_endpoint_mismatch",
                }}),
            ),
            Self::EndpointRequestFailed { failure, status } => {
                let mut fields =
                    json!({"reason": "endpoint_request_failed", "endpointFailure": failure});
                if let Some(status) = status {
                    fields["endpointStatus"] = status.into();
                }
                (ENDPOINT, fields)
            }
            Self::EndpointResponseInvalid => {
                (ENDPOINT, json!({"reason": "endpoint_response_invalid"}))
            }
            Self::EndpointTimedOut => (
                (
                    "RelayEnvironmentEndpointTimedOutError",
                    "environment_endpoint_timed_out",
                ),
                Value::Null,
            ),
            Self::PublishProofExpired => (
                (
                    "RelayAgentActivityPublishProofExpiredError",
                    "agent_activity_publish_proof_expired",
                ),
                Value::Null,
            ),
            Self::PublishProofInvalid { replayed } => (
                (
                    "RelayAgentActivityPublishProofInvalidError",
                    "agent_activity_publish_proof_invalid",
                ),
                json!({"reason": if replayed { "replayed_nonce" } else { "invalid_signature_or_payload" }}),
            ),
            Self::PublishRateLimited {
                retry_after_seconds,
            } => (
                (
                    "RelayAgentActivityPublishRateLimitedError",
                    "agent_activity_publish_rate_limited",
                ),
                json!({"retryAfterSeconds": retry_after_seconds}),
            ),
            Self::DeviceNotRegistered => (
                (
                    "RelayMobileDeviceNotRegisteredError",
                    "mobile_device_not_registered",
                ),
                Value::Null,
            ),
            Self::HostRequestInvalid(reason) => (
                HOST,
                json!({"reason": match reason {
                    HostRequestReason::InvalidProof => "invalid_proof",
                    HostRequestReason::InvalidAddress => "invalid_address",
                    HostRequestReason::KeyMismatch => "key_mismatch",
                }}),
            ),
            Self::HostRequestNotFound => (
                ("RelayHostRequestNotFoundError", "host_request_not_found"),
                Value::Null,
            ),
            Self::HostRequestConflict(status) => (
                ("RelayHostRequestConflictError", "host_request_conflict"),
                json!({"status": status}),
            ),
            Self::HostRequestRateLimited => (
                (
                    "RelayHostRequestRateLimitedError",
                    "host_request_rate_limited",
                ),
                Value::Null,
            ),
            Self::SealedPushAddressGone => (
                (
                    "RelaySealedPushAddressGoneError",
                    "sealed_push_address_gone",
                ),
                Value::Null,
            ),
            Self::SealedPushRateLimited => (
                (
                    "RelaySealedPushRateLimitedError",
                    "sealed_push_rate_limited",
                ),
                Value::Null,
            ),
            Self::Store => (INTERNAL, json!({"reason": "persistence_failed"})),
            Self::Upstream => (INTERNAL, json!({"reason": "upstream_unavailable"})),
            Self::Internal => (INTERNAL, json!({"reason": "internal_error"})),
        };
        (tag, code, fields)
    }
}

/// The cause goes to the log and nowhere else.
impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        tracing::warn!("t3-connect: {error}");
        Self::Store
    }
}

impl From<AccessError> for ApiError {
    fn from(error: AccessError) -> Self {
        match error {
            AccessError::Invalid => Self::Auth(AuthReason::InvalidBearer),
            AccessError::NotAuthorized => Self::Auth(AuthReason::NotAuthorized),
            AccessError::Store => Self::Store,
            AccessError::Internal => Self::Internal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_carry_the_tag_the_code_and_the_trace() {
        assert_eq!(
            ApiError::Dpop(dpop::FailureReason::TimeWindow).body("t"),
            json!({"_tag": "RelayAuthInvalidError", "code": "auth_invalid", "reason": "invalid_dpop",
                "dpopFailureReason": "time_window", "traceId": "t"})
        );
        assert_eq!(
            ApiError::Device(Refusal::TokenUsed).body("t"),
            json!({"_tag": "RelayAuthInvalidError", "code": "auth_invalid", "reason": "not_authorized",
                "deviceFailureReason": "token_used", "traceId": "t"})
        );
        assert_eq!(
            ApiError::LinkProofExpired.body("t"),
            json!({"_tag": "RelayEnvironmentLinkProofExpiredError",
                "code": "environment_link_proof_expired", "traceId": "t"})
        );
        assert_eq!(
            ApiError::LinkProofInvalid(LinkProofReason::LinkRemoved).body("t"),
            json!({"_tag": "RelayEnvironmentLinkProofInvalidError",
                "code": "environment_link_proof_invalid", "reason": "link_removed", "traceId": "t"})
        );
        let failed = ApiError::EndpointRequestFailed {
            failure: EndpointFailure::TunnelDown,
            status: Some(503),
        };
        assert_eq!(failed.status(), 502);
        assert_eq!(failed.body("t")["endpointFailure"], "tunnel_down");
        assert_eq!(failed.body("t")["endpointStatus"], 503);
    }
}
