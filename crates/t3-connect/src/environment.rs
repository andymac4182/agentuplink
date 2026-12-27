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

use crate::{api::Client, app::App, records::Environment};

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
    let send = async {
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
    };
    tokio::time::timeout(ANSWER_TIMEOUT, send)
        .await
        .unwrap_or(Err(CallError::TimedOut))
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

/// A link is visible before the host starts its connector. Only retry the
/// side-effect-free, signed health exchange, never a request to mint. Leave
/// time for the latter inside the existing eight-second answer budget.
async fn wait_for_machine(
    mut health: impl AsyncFnMut() -> Result<(), ApiError>,
) -> Result<(), ApiError> {
    const PERIOD: Duration = Duration::from_millis(250);
    let wait = async {
        let mut checks = tokio::time::interval_at(tokio::time::Instant::now() + PERIOD, PERIOD);
        checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut result = health().await;
        for attempt in 1..20 {
            let Err(ApiError::EndpointRequestFailed {
                failure:
                    failure @ (EndpointFailure::TunnelDown | EndpointFailure::OriginUnreachable),
                status: None,
            }) = result
            else {
                break;
            };
            tracing::debug!(attempt, ?failure, "t3-connect: waiting for machine health");
            checks.tick().await;
            result = health().await;
        }
        result
    };
    tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .unwrap_or(Err(ApiError::EndpointTimedOut))
}

/// Have an environment mint a credential that only the client's key can use.
pub(crate) async fn connect(
    app: &App,
    client: &Client,
    environment_id: &str,
    device_id: Option<String>,
) -> Result<ConnectResponse, ApiError> {
    let target = managed(app, &client.user_id, environment_id).await?;
    let address = target
        .address
        .as_ref()
        .ok_or(ApiError::ConnectNotAuthorized(
            ConnectReason::ManagedEndpointAllocationNotReady,
        ))?;
    let check = target.environment.machine.is_some()
        && app.settings.machines.is_some()
        && app
            .service
            .config
            .machines
            .as_ref()
            .is_some_and(|options| options.wait_for_ready);
    if !check {
        return mint(app, &target, address, client, environment_id, device_id).await;
    }

    let open = async {
        let mismatch = ApiError::ConnectNotAuthorized(ConnectReason::ManagedEndpointMismatch);
        if address.account != client.user_id {
            return Err(mismatch);
        }
        wait_for_machine(async || {
            health(app, &target, address, &client.user_id, environment_id)
                .await
                .map(drop)
        })
        .await?;
        // Registering the service can change its local port on the same device.
        // An unlink, replacement or revocation must not authorize another target.
        let current = managed(app, &client.user_id, environment_id).await?;
        let now = current.address.as_ref().ok_or(mismatch)?;
        if now.device_id != address.device_id
            || now.account != client.user_id
            || current.environment.endpoint != target.environment.endpoint
            || current.environment.public_key != target.environment.public_key
            || current.environment.machine != target.environment.machine
            || current.environment.linked_at != target.environment.linked_at
        {
            return Err(mismatch);
        }
        client.check_access(app).await?;
        client.check_expiry()?;
        mint(app, &current, now, client, environment_id, device_id).await
    };
    tokio::time::timeout(ANSWER_TIMEOUT, open)
        .await
        .unwrap_or(Err(ApiError::EndpointTimedOut))
}

async fn mint(
    app: &App,
    managed: &Managed,
    address: &PublicAddress,
    client: &Client,
    environment_id: &str,
    device_id: Option<String>,
) -> Result<ConnectResponse, ApiError> {
    let user_id = client.user_id.as_str();
    let thumbprint = client.thumbprint.as_str();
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
    let response: MintResponse = call(app, address, MINT_PATH, proof).await?;
    let signed: MintResponseProof = answer(
        app,
        managed,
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
        endpoint: managed.environment.endpoint.clone(),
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
    let response = match health(app, &managed, address, user_id, environment_id).await {
        Ok(response) => response,
        Err(ApiError::EndpointTimedOut) => {
            return Ok(offline(
                "The environment did not answer in time.",
                Some(EndpointFailure::Timeout),
                None,
                None,
            ));
        }
        Err(ApiError::EndpointRequestFailed { failure, status }) => {
            let error = match failure {
                EndpointFailure::TunnelDown => "The environment is not connected.",
                EndpointFailure::OriginUnreachable => {
                    "The environment's connector is up, but T3 Code does not answer."
                }
                _ => "The environment answered unexpectedly.",
            };
            return Ok(offline(error, Some(failure), status, None));
        }
        Err(error) => return Err(error),
    };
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

/// Only an authenticated answer from this host establishes readiness.
async fn health(
    app: &App,
    managed: &Managed,
    address: &PublicAddress,
    user_id: &str,
    environment_id: &str,
) -> Result<HealthResponse, ApiError> {
    let now = Utc::now();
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
    let response: HealthResponse = call(app, address, HEALTH_PATH, proof).await?;
    let signed: HealthResponseProof = answer(
        app,
        managed,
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
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offline(failure: EndpointFailure) -> ApiError {
        ApiError::EndpointRequestFailed {
            failure,
            status: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_cloud_machine_can_be_linked_before_its_tunnel_and_origin_answer() {
        let mut replies = [
            Err(offline(EndpointFailure::TunnelDown)),
            Err(offline(EndpointFailure::OriginUnreachable)),
            Ok(()),
        ]
        .into_iter();
        wait_for_machine(async || replies.next().expect("no check after online"))
            .await
            .expect("the first open can proceed");
        assert_eq!(replies.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_ready_cloud_machine_or_a_definitive_failure_never_waits() {
        for reply in [
            Ok(()),
            Err(ApiError::EndpointResponseInvalid),
            Err(ApiError::EndpointRequestFailed {
                failure: EndpointFailure::InvalidResponse,
                status: Some(503),
            }),
            Err(ApiError::EndpointTimedOut),
            Err(ApiError::Store),
        ] {
            let start = tokio::time::Instant::now();
            let mut once = Some(reply);
            assert_eq!(
                wait_for_machine(async || once.take().expect("one check")).await,
                reply
            );
            assert_eq!(start.elapsed(), Duration::ZERO);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_a_cloud_machine_is_bounded_even_when_the_host_never_answers() {
        let mut calls = 0;
        let down = offline(EndpointFailure::TunnelDown);
        let result = wait_for_machine(async || {
            calls += 1;
            Err(down)
        })
        .await;
        assert_eq!(result, Err(down));
        assert_eq!(calls, 20);
        let start = tokio::time::Instant::now();
        let result = wait_for_machine(std::future::pending).await;
        assert_eq!(result, Err(ApiError::EndpointTimedOut));
        assert_eq!(start.elapsed(), Duration::from_secs(5));
    }
}
