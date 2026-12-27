//! Asking an environment, through its tunnel, how it is or for a credential.
//!
//! The environment trusts a request because this server's mint key signed
//! it, and this server trusts an answer because the key the environment was
//! linked with signed it.  The tunnel in between is trusted with neither.

use std::time::Duration;

use crate::contract::{
    claims::{
        Confirmation, HealthRequest, HealthResponseProof, MintRequest, MintResponseProof,
        SCOPE_CONNECT, SCOPE_STATUS, environment_principal,
    },
    error::{ApiError, ConnectReason},
    jwt::{
        Expected, HEALTH_REQUEST_TYP, HEALTH_RESPONSE_TYP, MAX_TOKEN_AGE_SECONDS, MINT_REQUEST_TYP,
        MINT_RESPONSE_TYP, PublicKey, verify,
    },
    time::{iso, parse_iso},
    wire::{
        ConnectResponse, EndpointFailure, HealthResponse, MintResponse, ProviderKind,
        StatusResponse,
    },
};
use axum::body::Body;
use bytes::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use http::{Request, header};
use http_body_util::{BodyExt, Limited};
use serde::de::DeserializeOwned;
use serde_json::json;
use tunnel_catalog::PublicAddress;
use tunnel_public::{edge::mark_request, tunnels::TunnelError};
use uuid::Uuid;

use crate::{app::App, records::Environment};

const HEALTH_PATH: &str = "/api/t3-connect/health";
const MINT_PATH: &str = "/api/t3-connect/mint-credential";
/// Below the API's own deadline, so the client hears which part was slow.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_ANSWER: usize = 256 * 1024;
const REQUEST_MINUTES: i64 = 2;
const CHECKED_AT_TOLERANCE_SECONDS: i64 = 60;

/// A linked environment whose traffic this server carries.
struct Managed {
    environment: Environment,
    /// None while its host is shut down.
    address: Option<PublicAddress>,
}

async fn managed(app: &App, user_id: &str, environment_id: &str) -> Result<Managed, ApiError> {
    let refused = |reason| Err(ApiError::ConnectNotAuthorized(reason));
    let Some(environment) = app.store.environment(user_id, environment_id).await? else {
        return refused(ConnectReason::EnvironmentLinkNotFound);
    };
    if environment.endpoint.provider_kind != ProviderKind::T3Relay {
        return refused(ConnectReason::EndpointProviderNotManaged);
    }
    let Some(endpoint_key) = &environment.endpoint_key else {
        return refused(ConnectReason::ManagedEndpointAllocationNotFound);
    };
    // After the operator changes the domain, a link made before still names the old host, and its environment expects that one.
    if environment.endpoint != app.endpoint(endpoint_key)? {
        return refused(ConnectReason::ManagedEndpointMismatch);
    }
    let address = app.address(endpoint_key).await?;
    Ok(Managed {
        environment,
        address,
    })
}

/// Why an environment gave no usable answer.
enum CallError {
    Failed {
        failure: EndpointFailure,
        status: Option<u16>,
    },
    TimedOut,
}

impl From<TunnelError> for CallError {
    fn from(error: TunnelError) -> Self {
        match error {
            TunnelError::Down => Self::Failed {
                failure: EndpointFailure::TunnelDown,
                status: None,
            },
            TunnelError::OriginUnreachable => Self::Failed {
                failure: EndpointFailure::OriginUnreachable,
                status: None,
            },
            TunnelError::Timeout | TunnelError::Busy => Self::TimedOut,
        }
    }
}

impl From<CallError> for ApiError {
    fn from(error: CallError) -> Self {
        match error {
            CallError::Failed { failure, status } => {
                Self::EndpointRequestFailed { failure, status }
            }
            CallError::TimedOut => Self::EndpointTimedOut,
        }
    }
}

async fn call<T: DeserializeOwned>(
    app: &App,
    address: &PublicAddress,
    path: &str,
    proof: String,
) -> Result<T, CallError> {
    let mut request = Request::post(path)
        .header(header::HOST, app.public_host(&address.name))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json")
        .header("x-forwarded-proto", "https")
        .body(Body::from(json!({ "proof": proof }).to_string()))
        .map_err(|_| CallError::from(TunnelError::Down))?;
    mark_request(
        request.headers_mut(),
        &address.device_id.simple().to_string(),
    );
    let response = app.edge.send(address.device_id, request).await?;
    let status = response.status().as_u16();
    let failed = |failure, status| CallError::Failed { failure, status };
    if !response.status().is_success() {
        return Err(failed(EndpointFailure::InvalidResponse, Some(status)));
    }
    let body: Bytes = Limited::new(response.into_body(), MAX_ANSWER)
        .collect()
        .await
        .map_err(|_| failed(EndpointFailure::InvalidResponse, Some(status)))?
        .to_bytes();
    serde_json::from_slice(&body)
        .map_err(|_| failed(EndpointFailure::InvalidResponse, Some(status)))
}

fn answer<T: DeserializeOwned>(
    app: &App,
    managed: &Managed,
    environment_id: &str,
    typ: &str,
    proof: &str,
    now: DateTime<Utc>,
) -> Result<T, ApiError> {
    let key = PublicKey::from_pem(&managed.environment.public_key)
        .map_err(|_| ApiError::EndpointResponseInvalid)?;
    verify(
        proof,
        &Expected {
            key,
            typ,
            issuer: &environment_principal(environment_id),
            audience: &app.origin,
            max_age_seconds: Some(MAX_TOKEN_AGE_SECONDS),
            now_seconds: now.timestamp(),
        },
    )
    .map_err(|_| ApiError::EndpointResponseInvalid)
}

/// Have an environment mint a credential that only the client's key can use.
pub(crate) async fn connect(
    app: &App,
    user_id: &str,
    environment_id: &str,
    device_id: Option<String>,
    thumbprint: &str,
) -> Result<ConnectResponse, ApiError> {
    let linked = managed(app, user_id, environment_id).await?;
    let address = linked
        .address
        .as_ref()
        .ok_or(ApiError::ConnectNotAuthorized(
            ConnectReason::ManagedEndpointAllocationNotReady,
        ))?;
    let now = Utc::now();
    let nonce = Uuid::new_v4().to_string();
    let proof = app
        .mint
        .sign(
            MINT_REQUEST_TYP,
            &MintRequest {
                iss: app.origin.clone(),
                aud: environment_principal(environment_id),
                sub: user_id.to_owned(),
                jti: Uuid::new_v4().to_string(),
                iat: now.timestamp(),
                exp: (now + ChronoDuration::minutes(REQUEST_MINUTES)).timestamp(),
                environment_id: environment_id.to_owned(),
                client_proof_key_thumbprint: thumbprint.to_owned(),
                cnf: Confirmation {
                    jkt: thumbprint.to_owned(),
                },
                device_id,
                nonce: nonce.clone(),
                scope: [SCOPE_CONNECT],
            },
        )
        .map_err(|_| ApiError::Internal)?;
    // Hold only a credential request and keep the existing overall budget.
    // A user may unlink or replace the environment while its device is away.
    let send = async {
        if app
            .edge
            .wait_for_return(address.device_id)
            .await
            .map_err(CallError::from)?
        {
            let current = managed(app, user_id, environment_id).await?;
            if current.address.as_ref() != Some(address)
                || current.environment.public_key != linked.environment.public_key
                || current.environment.linked_at != linked.environment.linked_at
            {
                return Err(ApiError::ConnectNotAuthorized(
                    ConnectReason::ManagedEndpointMismatch,
                ));
            }
        }
        call(app, address, MINT_PATH, proof)
            .await
            .map_err(ApiError::from)
    };
    let response: MintResponse = tokio::time::timeout(ANSWER_TIMEOUT, send)
        .await
        .map_err(|_| ApiError::EndpointTimedOut)??;
    let signed: MintResponseProof = answer(
        app,
        &linked,
        environment_id,
        MINT_RESPONSE_TYP,
        &response.proof,
        Utc::now(),
    )?;
    let expires_at = parse_iso(&response.expires_at).map(|at| at.timestamp());
    if signed.sub.as_str() != environment_id
        || signed.environment_id.as_str() != environment_id
        || signed.request_nonce.as_str() != nonce
        || signed.client_proof_key_thumbprint.as_str() != thumbprint
        || signed.credential != response.credential
        || Some(signed.exp) != expires_at
    {
        return Err(ApiError::EndpointResponseInvalid);
    }
    Ok(ConnectResponse {
        environment_id: environment_id.to_owned(),
        endpoint: linked.environment.endpoint,
        credential: response.credential.into_string(),
        expires_at: response.expires_at.into_string(),
    })
}

/// Ask an environment how it is.  One that cannot be reached is an answer,
/// "offline", and not an error.
pub(crate) async fn status(
    app: &App,
    user_id: &str,
    environment_id: &str,
    trace_id: &str,
) -> Result<StatusResponse, ApiError> {
    let managed = managed(app, user_id, environment_id).await?;
    let now = Utc::now();
    let offline = |error: &str, failure, status, reason| StatusResponse {
        environment_id: environment_id.to_owned(),
        endpoint: managed.environment.endpoint.clone(),
        status: "offline",
        checked_at: iso(Utc::now()),
        descriptor: None,
        error: Some(error.to_owned()),
        endpoint_failure: failure,
        endpoint_status: status,
        offline_reason: reason,
        trace_id: Some(trace_id.to_owned()),
    };
    let Some(address) = &managed.address else {
        return Ok(offline(
            "The environment shut down and released its tunnel.",
            Some(EndpointFailure::TunnelDown),
            None,
            Some("tunnel_released"),
        ));
    };
    let nonce = Uuid::new_v4().to_string();
    let proof = app
        .mint
        .sign(
            HEALTH_REQUEST_TYP,
            &HealthRequest {
                iss: app.origin.clone(),
                aud: environment_principal(environment_id),
                sub: user_id.to_owned(),
                jti: Uuid::new_v4().to_string(),
                iat: now.timestamp(),
                exp: (now + ChronoDuration::minutes(REQUEST_MINUTES)).timestamp(),
                environment_id: environment_id.to_owned(),
                nonce: nonce.clone(),
                scope: [SCOPE_STATUS],
            },
        )
        .map_err(|_| ApiError::Internal)?;
    let send = call(app, address, HEALTH_PATH, proof);
    let response: HealthResponse = match tokio::time::timeout(ANSWER_TIMEOUT, send)
        .await
        .unwrap_or(Err(CallError::TimedOut))
    {
        Ok(response) => response,
        Err(CallError::TimedOut) => {
            return Ok(offline(
                "The environment did not answer in time.",
                Some(EndpointFailure::Timeout),
                None,
                None,
            ));
        }
        Err(CallError::Failed { failure, status }) => {
            let error = match failure {
                EndpointFailure::TunnelDown => "The environment is not connected.",
                EndpointFailure::OriginUnreachable => {
                    "The environment's connector is up, but T3 Code does not answer."
                }
                _ => "The environment answered unexpectedly.",
            };
            return Ok(offline(error, Some(failure), status, None));
        }
    };
    let signed: HealthResponseProof = answer(
        app,
        &managed,
        environment_id,
        HEALTH_RESPONSE_TYP,
        &response.proof,
        Utc::now(),
    )?;
    let checked_recently = parse_iso(&response.checked_at)
        .is_some_and(|at| (Utc::now() - at).num_seconds().abs() <= CHECKED_AT_TOLERANCE_SECONDS);
    if signed.sub.as_str() != environment_id
        || signed.environment_id.as_str() != environment_id
        || response.environment_id.as_str() != environment_id
        || response.descriptor.environment_id.as_str() != environment_id
        || signed.request_nonce.as_str() != nonce
        || signed.status.as_str() != "online"
        || response.status != signed.status
        || response.checked_at != signed.checked_at
        || response.descriptor.raw != signed.descriptor
        || !checked_recently
    {
        return Err(ApiError::EndpointResponseInvalid);
    }
    Ok(StatusResponse {
        environment_id: environment_id.to_owned(),
        endpoint: managed.environment.endpoint,
        status: "online",
        checked_at: response.checked_at.into_string(),
        descriptor: Some(response.descriptor.raw),
        error: None,
        endpoint_failure: None,
        endpoint_status: None,
        offline_reason: None,
        trace_id: None,
    })
}
