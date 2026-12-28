//! Asking an environment, through its tunnel, how it is or for a credential.
//!
//! The environment trusts a request because this server's mint key signed
//! it, and this server trusts an answer because the key the environment was
//! linked with signed it.  The tunnel in between is trusted with neither.

use std::{future::poll_fn, time::Duration};

use crate::contract::{
    claims::{
        Confirmation, HealthRequest, HealthResponseProof, MintRequest, MintResponseProof,
        SCOPE_CONNECT, SCOPE_STATUS, environment_principal,
    },
    error::{ApiError, AuthReason, ConnectReason},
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
use tokio::time::Instant;
use tunnel_catalog::PublicAddress;
use tunnel_public::{
    edge::{mark_request, same_destination},
    tunnels::TunnelError,
};
use uuid::Uuid;

use crate::{api::Client, app::App, records::Environment};

const HEALTH_PATH: &str = "/api/t3-connect/health";
const MINT_PATH: &str = "/api/t3-connect/mint-credential";
/// Below the API's own deadline, so the client hears which part was slow.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_ANSWER: usize = 256 * 1024;
const REQUEST_MINUTES: i64 = 2;
const CHECKED_AT_TOLERANCE_SECONDS: i64 = 60;

/// One clock for every pre-mint wait on a connect. The API starts it
/// before admitting the caller. Leave the last three seconds for checking
/// access again, signing and getting the single mint reply.
#[derive(Clone, Copy)]
pub(crate) struct ConnectBudget {
    ready_by: Instant,
    answer_by: Instant,
}

impl ConnectBudget {
    pub(crate) fn until(answer_by: Instant) -> Self {
        Self {
            ready_by: answer_by - Duration::from_secs(3),
            answer_by,
        }
    }

    /// A return window can be longer than the connect budget. Keep a final
    /// second for signed health when a cluster report is late or absent.
    /// Expiry restores ordinary routing, but cancellation is terminal.
    async fn wait_for_return(
        self,
        check_health: bool,
        wait: impl Future<Output = Result<bool, TunnelError>>,
    ) -> Result<bool, ApiError> {
        let until = if check_health {
            self.ready_by - Duration::from_secs(1)
        } else {
            self.ready_by
        };
        tokio::time::timeout_at(until, wait)
            .await
            .unwrap_or(Ok(true))
            .map_err(|error| CallError::from(error).into())
    }
}

fn check_time(by: Instant) -> Result<(), ApiError> {
    if Instant::now() >= by {
        return Err(ApiError::EndpointTimedOut);
    }
    Ok(())
}

/// Tokio's timeout polls its inner future first. Do not resume work on an
/// overdue wakeup or accept a result that crossed the boundary in one poll.
async fn before<T>(
    by: Instant,
    work: impl Future<Output = Result<T, ApiError>>,
) -> Result<T, ApiError> {
    let mut work = std::pin::pin!(work);
    let timely = poll_fn(|cx| {
        check_time(by)?;
        let result = work.as_mut().poll(cx);
        check_time(by)?;
        result
    });
    tokio::time::timeout_at(by, timely)
        .await
        .unwrap_or(Err(ApiError::EndpointTimedOut))
}

/// The API has already validated the trace ID or generated a new one.
/// A caller can reuse a trace across retries, so identify this POST separately.
/// Neither ID is a credential, a proof nonce or an authorization decision.
#[derive(Clone, Copy)]
struct OpenTrace<'a> {
    trace_id: &'a str,
    open_id: Uuid,
}

impl<'a> OpenTrace<'a> {
    fn new(trace_id: &'a str) -> Self {
        Self {
            trace_id,
            open_id: Uuid::new_v4(),
        }
    }
}

/// Ordinary connects and /status retain the original per-call timeout.
#[derive(Clone, Copy)]
enum Dispatch<'a> {
    Immediate,
    Probe(Instant),
    Mint {
        by: Instant,
        expires_at: i64,
        trace: OpenTrace<'a>,
    },
}

impl Dispatch<'_> {
    fn check(self, app: &App) -> Result<(), ApiError> {
        if matches!(self, Self::Immediate) {
            return Ok(());
        }
        self.check_at(app.streams_are_closed(), Utc::now().timestamp())
    }

    fn check_at(self, closed: bool, now: i64) -> Result<(), ApiError> {
        let by = match self {
            Self::Immediate => return Ok(()),
            Self::Probe(by) | Self::Mint { by, .. } => by,
        };
        if closed {
            return Err(ApiError::EndpointTimedOut);
        }
        check_time(by)?;
        if let Self::Mint { expires_at, .. } = self
            && now >= expires_at
        {
            return Err(ApiError::Auth(AuthReason::InvalidBearer));
        }
        Ok(())
    }
}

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
    dispatch: Dispatch<'_>,
) -> Result<T, ApiError> {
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
        // Signing and building a request can also consume the remaining
        // time. This is the last check before handing it to the edge.
        dispatch.check(app)?;
        let response = app
            .edge
            .send(address.device_id, request)
            .await
            .map_err(CallError::from)?;
        let status = response.status().as_u16();
        let failed = |failure, status| CallError::Failed { failure, status };
        if !response.status().is_success() {
            return Err(failed(EndpointFailure::InvalidResponse, Some(status)).into());
        }
        let body: Bytes = Limited::new(response.into_body(), MAX_ANSWER)
            .collect()
            .await
            .map_err(|_| failed(EndpointFailure::InvalidResponse, Some(status)))?
            .to_bytes();
        serde_json::from_slice(&body)
            .map_err(|_| ApiError::from(failed(EndpointFailure::InvalidResponse, Some(status))))
    };
    match dispatch {
        Dispatch::Immediate => tokio::time::timeout(ANSWER_TIMEOUT, send)
            .await
            .unwrap_or(Err(ApiError::EndpointTimedOut)),
        // The enclosing connect owns both absolute deadlines.
        Dispatch::Probe(_) | Dispatch::Mint { .. } => send.await,
    }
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
async fn wait_for_machine<F: Future<Output = Result<(), ApiError>>>(
    ready_by: Instant,
    trace: OpenTrace<'_>,
    mut health: impl FnMut() -> F,
) -> Result<(), ApiError> {
    const PERIOD: Duration = Duration::from_millis(250);
    let wait = async {
        let mut checks = tokio::time::interval_at(Instant::now() + PERIOD, PERIOD);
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
            tracing::debug!(
                trace_id = trace.trace_id,
                open_id = %trace.open_id.simple(),
                attempt,
                ?failure,
                "t3-connect: waiting for machine health"
            );
            checks.tick().await;
            check_time(ready_by)?;
            result = health().await;
        }
        result
    };
    before(ready_by, wait).await
}

/// Have an environment mint a credential that only the client's key can use.
pub(crate) async fn connect(
    app: &App,
    client: &Client,
    budget: ConnectBudget,
    trace_id: &str,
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
    let waited = budget
        .wait_for_return(check, app.edge.wait_for_return(address.device_id))
        .await?;
    if !check && !waited {
        return mint(
            app,
            &target,
            address,
            client,
            environment_id,
            device_id,
            Dispatch::Immediate,
        )
        .await;
    }

    let open = async {
        let mismatch = ApiError::ConnectNotAuthorized(ConnectReason::ManagedEndpointMismatch);
        if address.account != client.user_id {
            return Err(mismatch);
        }
        let trace = OpenTrace::new(trace_id);
        if check {
            let probe = Dispatch::Probe(budget.ready_by);
            wait_for_machine(budget.ready_by, trace, || async {
                if Utc::now().timestamp() >= client.expires_at {
                    return Err(ApiError::Auth(AuthReason::InvalidBearer));
                }
                health(
                    app,
                    &target,
                    address,
                    &client.user_id,
                    environment_id,
                    probe,
                )
                .await
                .map(drop)
            })
            .await?;
        }
        // Registering the service can change its local port on the same device.
        // An unlink, replacement or revocation must not authorize another target.
        let current = managed(app, &client.user_id, environment_id).await?;
        let now = current.address.as_ref().ok_or(mismatch)?;
        if !same_destination(address, now)
            || current.environment.endpoint_key != target.environment.endpoint_key
            || current.environment.endpoint != target.environment.endpoint
            || current.environment.public_key != target.environment.public_key
            || current.environment.machine != target.environment.machine
            || current.environment.linked_at != target.environment.linked_at
        {
            return Err(mismatch);
        }
        client.check_access(app).await?;
        let dispatch = Dispatch::Mint {
            by: budget.answer_by,
            expires_at: client.expires_at,
            trace,
        };
        mint(
            app,
            &current,
            now,
            client,
            environment_id,
            device_id,
            dispatch,
        )
        .await
    };
    tokio::select! {
        biased;
        () = app.streams_ended() => Err(ApiError::EndpointTimedOut),
        result = before(budget.answer_by, open) => result,
    }
}

async fn mint(
    app: &App,
    managed: &Managed,
    address: &PublicAddress,
    client: &Client,
    environment_id: &str,
    device_id: Option<String>,
    dispatch: Dispatch<'_>,
) -> Result<ConnectResponse, ApiError> {
    dispatch.check(app)?;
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
    if let Dispatch::Mint { trace, .. } = dispatch {
        tracing::debug!(
            trace_id = trace.trace_id,
            open_id = %trace.open_id.simple(),
            "t3-connect: machine mint prepared"
        );
    }
    let response: MintResponse = call(app, address, MINT_PATH, proof, dispatch).await?;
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
    if let Dispatch::Mint { trace, .. } = dispatch {
        tracing::debug!(
            trace_id = trace.trace_id,
            open_id = %trace.open_id.simple(),
            "t3-connect: machine mint verified"
        );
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
    let response = match health(
        app,
        &managed,
        address,
        user_id,
        environment_id,
        Dispatch::Immediate,
    )
    .await
    {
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
    dispatch: Dispatch<'_>,
) -> Result<HealthResponse, ApiError> {
    dispatch.check(app)?;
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
    let response: HealthResponse = call(app, address, HEALTH_PATH, proof, dispatch).await?;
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

    fn trace() -> OpenTrace<'static> {
        OpenTrace::new("0af7651916cd43dd8448eb211c80319c")
    }

    #[test]
    fn retries_on_one_trace_have_distinct_opens() {
        let first = trace();
        let retry = trace();
        assert_eq!(first.trace_id, retry.trace_id);
        assert_ne!(first.open_id, retry.open_id);
    }

    fn budget() -> ConnectBudget {
        ConnectBudget::until(Instant::now() + ANSWER_TIMEOUT)
    }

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
        wait_for_machine(budget().ready_by, trace(), || {
            std::future::ready(replies.next().expect("no check after online"))
        })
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
                wait_for_machine(budget().ready_by, trace(), || std::future::ready(
                    once.take().expect("one check")
                ))
                .await,
                reply
            );
            assert_eq!(start.elapsed(), Duration::ZERO);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_a_cloud_machine_is_bounded_even_when_the_host_never_answers() {
        let mut calls = 0;
        let down = offline(EndpointFailure::TunnelDown);
        let result = wait_for_machine(budget().ready_by, trace(), || {
            calls += 1;
            std::future::ready(Err(down))
        })
        .await;
        assert_eq!(result, Err(down));
        assert_eq!(calls, 20);
        let start = tokio::time::Instant::now();
        let result = wait_for_machine(budget().ready_by, trace(), std::future::pending).await;
        assert_eq!(result, Err(ApiError::EndpointTimedOut));
        assert_eq!(start.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn admission_and_earlier_waits_cannot_restart_the_readiness_clock() {
        let started = Instant::now();
        let budget = budget();
        tokio::time::advance(Duration::from_millis(4900)).await;
        let mut calls = 0;
        let result = wait_for_machine(budget.ready_by, trace(), || {
            calls += 1;
            std::future::ready(Err(offline(EndpointFailure::TunnelDown)))
        })
        .await;
        assert_eq!(result, Err(ApiError::EndpointTimedOut));
        assert_eq!(calls, 1);
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        let late = wait_for_machine(budget.ready_by, trace(), || {
            calls += 1;
            std::future::ready(Ok(()))
        })
        .await;
        assert_eq!(late, Err(ApiError::EndpointTimedOut));
        assert_eq!(calls, 1, "no late probe");
        assert_eq!(budget.answer_by - Instant::now(), Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn a_ready_answer_loses_a_tie_with_its_deadline() {
        let budget = budget();
        let result = wait_for_machine(budget.ready_by, trace(), || async {
            tokio::time::sleep_until(budget.ready_by).await;
            Ok(())
        })
        .await;
        assert_eq!(result, Err(ApiError::EndpointTimedOut));
        let result = before(budget.answer_by, async {
            tokio::time::sleep_until(budget.answer_by).await;
            Ok("late mint reply")
        })
        .await;
        assert_eq!(result, Err(ApiError::EndpointTimedOut));
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_executor_does_not_resume_an_overdue_dispatch() {
        let budget = budget();
        let dispatched = std::cell::Cell::new(false);
        let work = async {
            tokio::task::yield_now().await;
            dispatched.set(true);
            Ok(())
        };
        let mut open = std::pin::pin!(before(budget.answer_by, work));
        tokio::select! {
            biased;
            _ = &mut open => panic!("expected a pending request"),
            () = std::future::ready(()) => {}
        }
        tokio::time::advance(ANSWER_TIMEOUT + Duration::from_secs(1)).await;
        assert_eq!(open.await, Err(ApiError::EndpointTimedOut));
        assert!(!dispatched.get());
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_or_cancellation_after_readiness_prevents_mint() {
        let budget = budget();
        let dispatch = Dispatch::Mint {
            by: budget.answer_by,
            expires_at: 101,
            trace: trace(),
        };
        dispatch.check_at(false, 100).expect("admitted");
        wait_for_machine(budget.ready_by, trace(), || async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok(())
        })
        .await
        .expect("ready");
        assert_eq!(
            dispatch.check_at(false, 101),
            Err(ApiError::Auth(AuthReason::InvalidBearer))
        );
        assert_eq!(
            dispatch.check_at(true, 100),
            Err(ApiError::EndpointTimedOut)
        );
        tokio::time::advance(Duration::from_secs(7)).await;
        assert_eq!(
            dispatch.check_at(false, 100),
            Err(ApiError::EndpointTimedOut)
        );
        assert_eq!(Dispatch::Immediate.check_at(false, 101), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_return_wait_never_consumes_the_mint_budget_and_cancellation_is_terminal() {
        for health in [false, true] {
            let budget = budget();
            let result = budget
                .wait_for_return(health, async { Err(TunnelError::Down) })
                .await;
            assert_eq!(result, Err(offline(EndpointFailure::TunnelDown)));
            assert!(
                !budget
                    .wait_for_return(health, async { Ok(false) })
                    .await
                    .unwrap()
            );
            assert!(
                budget
                    .wait_for_return(health, std::future::pending())
                    .await
                    .unwrap()
            );
            if health {
                assert_eq!(budget.ready_by - Instant::now(), Duration::from_secs(1));
                let probe = wait_for_machine(budget.ready_by, trace(), std::future::pending).await;
                assert_eq!(probe, Err(ApiError::EndpointTimedOut));
            }
            assert_eq!(budget.answer_by - Instant::now(), Duration::from_secs(3));
        }
    }
}
