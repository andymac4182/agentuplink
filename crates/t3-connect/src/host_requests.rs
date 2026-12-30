//! Host requests: a machine without an account token asks an address for
//! approval, and whoever owns the address approves its exact key.

use std::net::IpAddr;

use crate::contract::{
    base64url,
    claims::{HostRequestActionProof, HostRequestCreateProof, LinkProof, environment_principal},
    error::{ApiError, HostRequestReason},
    host_request::{
        LIFETIME_DAYS, address_digest, is_address, is_request_id, key_thumbprint,
        reported_is_valid, sanitize,
    },
    jwt::{
        Expected, HOST_REQUEST_TYP, LINK_PROOF_TYP, MAX_TOKEN_AGE_SECONDS, PublicKey,
        decode_unverified, verify,
    },
    time::iso,
    wire::{HostRequestRecord, HostRequestStatus, HostRequestView, LinkCapabilities, LinkResponse},
};
use crate::records::{
    CreateOutcome, EnvironmentIdentity, HostRequest, NewHostRequest, TransitionOutcome,
};
use chrono::{DateTime, Duration, Utc};
use serde::de::DeserializeOwned;

use tunnel_public::{machines::MachinePass, share::Network, store::StoreError};

use crate::{
    app::App,
    link::{self, MAX_ENVIRONMENT_ID, replay_horizon},
    machines, tokens,
};

const CREATES_PER_MINUTE: u32 = 20;
const CREATES_PER_DAY: u32 = 100;
/// Bounds what strangers can make the server keep.
const CREATES_IN_TOTAL_PER_DAY: u32 = 5000;
const DAY: u32 = 24 * 60 * 60;
const INVALID_PROOF: ApiError = ApiError::HostRequestInvalid(HostRequestReason::InvalidProof);
const INVALID_ADDRESS: ApiError = ApiError::HostRequestInvalid(HostRequestReason::InvalidAddress);
const KEY_MISMATCH: ApiError = ApiError::HostRequestInvalid(HostRequestReason::KeyMismatch);

pub(crate) async fn create(
    app: &App,
    client: IpAddr,
    proof: &str,
) -> Result<HostRequestView, ApiError> {
    let network = Network::of(client).to_string();
    let limits = [
        ("host-request", CREATES_PER_MINUTE, 60),
        ("host-request-day", CREATES_PER_DAY, DAY),
    ];
    let now = Utc::now();
    let claimed = decode_unverified::<HostRequestCreateProof>(proof).map_err(|_| INVALID_PROOF);
    // Many cloud machines share one network, and nobody but the manager makes
    // passes.
    let pass = claimed
        .as_ref()
        .ok()
        .and_then(|claimed| machine_pass(app, &claimed.address, now));
    if pass.is_none() {
        for (limiter, limit, seconds) in limits {
            if !app
                .store
                .within_rate(limiter, &network, limit, seconds)
                .await?
            {
                return Err(ApiError::HostRequestRateLimited);
            }
        }
    }
    let claimed = claimed?;
    let proof: HostRequestCreateProof = verified(
        app,
        proof,
        HOST_REQUEST_TYP,
        &claimed.environment_public_key,
        &claimed.environment_id,
        now,
    )?;
    let public_key = PublicKey::from_pem(&proof.environment_public_key)
        .map_err(|_| INVALID_PROOF)?
        .to_pem();
    let thumbprint = key_thumbprint(&public_key).ok_or(INVALID_PROOF)?;
    if proof.sub != proof.environment_id
        || proof.environment_id.len() > MAX_ENVIRONMENT_ID
        || proof.action.as_str() != "create"
        || !reported_is_valid(&proof.reported)
    {
        return Err(INVALID_PROOF);
    }
    spend(app, &thumbprint, &proof.jti, proof.iat, proof.exp, now).await?;
    if proof.address.len() > 320 || !is_address(&proof.address) {
        return Err(INVALID_ADDRESS);
    }
    if let Some(pass) = &pass
        && !app.identity.is_allowed(&pass.account).await?
    {
        return Err(INVALID_ADDRESS);
    }
    // Counted here, so only well-formed requests use it up.
    if pass.is_none()
        && !app
            .store
            .within_rate("host-request-total", "", CREATES_IN_TOTAL_PER_DAY, DAY)
            .await?
    {
        tracing::warn!("t3-connect: refusing host requests: too many in one day");
        return Err(ApiError::HostRequestRateLimited);
    }
    let address_digest = address_digest(&proof.address);
    let mut id = [0_u8; 16];
    aws_lc_rs::rand::fill(&mut id).map_err(|_| ApiError::Internal)?;
    let outcome = app
        .store
        .create_host_request(
            &NewHostRequest {
                request_id: format!("hr_{}", base64url(&id)),
                environment_id: &proof.environment_id,
                environment_public_key: &public_key,
                key_thumbprint: thumbprint,
                network_digest: base64url(&app.keys.derive(
                    "host-request-network",
                    &format!("{address_digest}:{network}"),
                )),
                address_digest,
                managed_tunnels: proof.managed_tunnels_enabled,
                reported: sanitize(proof.reported),
            },
            now,
        )
        .await?;
    let request = match outcome {
        CreateOutcome::Request(request) => *request,
        CreateOutcome::RateLimited => return Err(ApiError::HostRequestRateLimited),
    };
    match pass {
        Some(pass) => admit(app, &pass, request, now).await,
        None => Ok(view(&request, now, None)),
    }
}

fn machine_pass(app: &App, address: &str, now: DateTime<Utc>) -> Option<MachinePass> {
    let passes = app.service.machines.as_ref()?;
    passes.read(&app.origin, address, now.timestamp())
}

/// Approve the request of a machine that showed its pass, as the person it
/// was started for.  The first key to show a pass is the machine's.
async fn admit(
    app: &App,
    pass: &MachinePass,
    request: HostRequest,
    now: DateTime<Utc>,
) -> Result<HostRequestView, ApiError> {
    let identity = EnvironmentIdentity {
        environment_id: &request.environment_id,
        public_key: &request.environment_public_key,
    };
    if !machines::join(app, pass, identity, now).await? {
        return Err(INVALID_ADDRESS);
    }
    // Its answer was lost, and it asks again.
    if request.approver.as_ref() == Some(&pass.account) {
        return Ok(view(&request, now, None));
    }
    approve_as(app, &pass.account, &request.request_id, now)
        .await
        .map(|request| view(&request, now, None))
}

/// Whether an approval still counts: not if its giver was signed out of
/// everything since, because it may not have been them.
async fn approval_counts(
    app: &App,
    request: &HostRequest,
    approver: &str,
) -> Result<bool, StoreError> {
    let Some(approved_at) = request.decided_at else {
        return Ok(false);
    };
    app.identity
        .is_allowed_since(approver, approved_at.timestamp())
        .await
}

/// The host asks where its request stands.  An approval comes with the
/// challenge the host links with.
pub(crate) async fn poll(
    app: &App,
    request_id: &str,
    proof: &str,
) -> Result<HostRequestView, ApiError> {
    let now = Utc::now();
    let request = authorize_host(app, request_id, proof, "poll", now).await?;
    app.store
        .change_host_request(request_id, now, |request| {
            request.last_seen_at = now;
            true
        })
        .await?;
    let challenge = match &request.approver {
        Some(approver)
            if request.status_at(now) == HostRequestStatus::Approved
                && approval_counts(app, &request, approver).await? =>
        {
            let (challenge, _) = tokens::issue_challenge(
                &app.mint,
                &app.origin,
                approver,
                capabilities(&request),
                now,
            )?;
            Some(challenge)
        }
        _ => None,
    };
    Ok(view(&request, now, challenge))
}

pub(crate) async fn cancel(
    app: &App,
    request_id: &str,
    proof: &str,
) -> Result<HostRequestView, ApiError> {
    let now = Utc::now();
    authorize_host(app, request_id, proof, "cancel", now).await?;
    let outcome = app
        .store
        .change_host_request(request_id, now, |request| {
            request.status = HostRequestStatus::Cancelled;
            request.decided_at = Some(now);
            true
        })
        .await?;
    match outcome {
        TransitionOutcome::Moved(request) | TransitionOutcome::Refused(request) => {
            Ok(view(&request, now, None))
        }
        TransitionOutcome::NotFound => Err(ApiError::HostRequestNotFound),
    }
}

/// Spend the approval once and link the host as the account that gave it.  A
/// failure after that does not reopen the request.
pub(crate) async fn link(
    app: &App,
    request_id: &str,
    proof: &str,
) -> Result<LinkResponse, ApiError> {
    let request = find(app, request_id).await?;
    let now = Utc::now();
    let status = request.status_at(now);
    let Some(approver) = request
        .approver
        .clone()
        .filter(|_| status == HostRequestStatus::Approved)
    else {
        return Err(ApiError::HostRequestConflict(status));
    };
    if !approval_counts(app, &request, &approver).await? {
        return Err(ApiError::HostRequestConflict(status));
    }
    // Everything the claim rests on is checked before it is spent, so a
    // stranger who knows the request id cannot burn the approval.
    let claimed: LinkProof = decode_unverified(proof).map_err(|_| INVALID_PROOF)?;
    if claimed.environment_id.as_str() != request.environment_id
        || key_thumbprint(&claimed.environment_public_key).as_ref() != Some(&request.key_thumbprint)
    {
        return Err(KEY_MISMATCH);
    }
    let signed: LinkProof = verified(
        app,
        proof,
        LINK_PROOF_TYP,
        &request.environment_public_key,
        &request.environment_id,
        now,
    )?;
    let wanted = capabilities(&request);
    tokens::verify_challenge(
        &app.mint,
        &app.origin,
        &signed.challenge,
        &approver,
        wanted,
        now,
    )
    .ok_or(INVALID_PROOF)?;
    let outcome = app
        .store
        .change_host_request(request_id, now, |current| {
            let approved = current.status == HostRequestStatus::Approved
                && current.approver.as_ref() == Some(&approver);
            if approved {
                current.status = HostRequestStatus::Linked;
            }
            approved
        })
        .await?;
    moved(outcome, now)?;
    link::link(app, &approver, proof, wanted, false).await
}

pub(crate) async fn list(app: &App, user_id: &str) -> Result<Vec<HostRequestRecord>, ApiError> {
    let addresses = digests(app, user_id).await?;
    let now = Utc::now();
    Ok(app
        .store
        .active_host_requests(&addresses, now)
        .await?
        .iter()
        .map(|request| record(request, now))
        .collect())
}

pub(crate) async fn approve(
    app: &App,
    user_id: &str,
    request_id: &str,
    key_thumbprint: &str,
) -> Result<HostRequestRecord, ApiError> {
    let request = owned(app, user_id, request_id).await?;
    if request.key_thumbprint != key_thumbprint {
        return Err(KEY_MISMATCH);
    }
    let now = Utc::now();
    let approved = approve_as(app, user_id, request_id, now).await?;
    Ok(record(&approved, now))
}

async fn approve_as(
    app: &App,
    user_id: &str,
    request_id: &str,
    now: DateTime<Utc>,
) -> Result<HostRequest, ApiError> {
    let outcome = app
        .store
        .change_host_request(request_id, now, |request| {
            if request.status != HostRequestStatus::Pending {
                return false;
            }
            request.status = HostRequestStatus::Approved;
            request.approver = Some(user_id.to_owned());
            request.decided_at = Some(now);
            // A host that is off for a while can still link.
            request.expires_at = now + Duration::days(LIFETIME_DAYS);
            true
        })
        .await?;
    moved(outcome, now)
}

/// Refuse a request, or take back an approval that was not used yet.
pub(crate) async fn reject(
    app: &App,
    user_id: &str,
    request_id: &str,
) -> Result<HostRequestRecord, ApiError> {
    owned(app, user_id, request_id).await?;
    let now = Utc::now();
    let outcome = app
        .store
        .change_host_request(request_id, now, |request| {
            request.status = HostRequestStatus::Rejected;
            request.decided_at = Some(now);
            true
        })
        .await?;
    Ok(record(&moved(outcome, now)?, now))
}

/// Digests of the addresses that are proven to be an account's.
async fn digests(app: &App, user_id: &str) -> Result<Vec<String>, ApiError> {
    let addresses = app.identity.addresses(user_id).await?;
    Ok(addresses.iter().map(|it| address_digest(it)).collect())
}

fn moved(outcome: TransitionOutcome, now: DateTime<Utc>) -> Result<HostRequest, ApiError> {
    match outcome {
        TransitionOutcome::Moved(request) => Ok(*request),
        TransitionOutcome::Refused(request) => {
            Err(ApiError::HostRequestConflict(request.status_at(now)))
        }
        TransitionOutcome::NotFound => Err(ApiError::HostRequestNotFound),
    }
}

async fn find(app: &App, request_id: &str) -> Result<HostRequest, ApiError> {
    if !is_request_id(request_id) {
        return Err(ApiError::HostRequestNotFound);
    }
    app.store
        .host_request(request_id)
        .await?
        .ok_or(ApiError::HostRequestNotFound)
}

/// A request sent to one of the user's own addresses.  Any other is "not
/// found", so nobody learns who was asked.
async fn owned(app: &App, user_id: &str, request_id: &str) -> Result<HostRequest, ApiError> {
    let request = find(app, request_id).await?;
    let addresses = digests(app, user_id).await?;
    if addresses.contains(&request.address_digest) {
        Ok(request)
    } else {
        Err(ApiError::HostRequestNotFound)
    }
}

/// Check a poll or cancel proof against the key the request was made with.
async fn authorize_host(
    app: &App,
    request_id: &str,
    proof: &str,
    action: &str,
    now: DateTime<Utc>,
) -> Result<HostRequest, ApiError> {
    let request = find(app, request_id).await?;
    let proof: HostRequestActionProof = verified(
        app,
        proof,
        HOST_REQUEST_TYP,
        &request.environment_public_key,
        &request.environment_id,
        now,
    )?;
    if proof.sub.as_str() != request.environment_id
        || proof.environment_id.as_str() != request.environment_id
        || proof.action.as_str() != action
        || proof.request_id.as_str() != request_id
    {
        return Err(INVALID_PROOF);
    }
    spend(
        app,
        &request.key_thumbprint,
        &proof.jti,
        proof.iat,
        proof.exp,
        now,
    )
    .await?;
    Ok(request)
}

fn verified<T: DeserializeOwned>(
    app: &App,
    proof: &str,
    typ: &str,
    public_key: &str,
    environment_id: &str,
    now: DateTime<Utc>,
) -> Result<T, ApiError> {
    verify(
        proof,
        &Expected {
            key: PublicKey::from_pem(public_key).map_err(|_| INVALID_PROOF)?,
            typ,
            issuer: &environment_principal(environment_id),
            audience: &app.origin,
            max_age_seconds: Some(MAX_TOKEN_AGE_SECONDS),
            now_seconds: now.timestamp(),
        },
    )
    .map_err(|_| INVALID_PROOF)
}

async fn spend(
    app: &App,
    thumbprint: &str,
    jti: &str,
    iat: i64,
    exp: i64,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    let fresh = app
        .store
        .consume(
            &format!("host-request:{thumbprint}"),
            jti,
            replay_horizon(iat, exp),
            now.timestamp(),
        )
        .await?;
    if fresh { Ok(()) } else { Err(INVALID_PROOF) }
}

/// An approval covers everything a link can do but the tunnel, which the
/// host asked for or did not.
fn capabilities(request: &HostRequest) -> LinkCapabilities {
    LinkCapabilities {
        notifications_enabled: true,
        live_activities_enabled: true,
        managed_tunnels_enabled: request.managed_tunnels,
    }
}

fn view(request: &HostRequest, now: DateTime<Utc>, challenge: Option<String>) -> HostRequestView {
    HostRequestView {
        request_id: request.request_id.clone(),
        status: request.status_at(now),
        expires_at: iso(request.expires_at),
        challenge,
    }
}

fn record(request: &HostRequest, now: DateTime<Utc>) -> HostRequestRecord {
    HostRequestRecord {
        request_id: request.request_id.clone(),
        status: request.status_at(now),
        environment_id: request.environment_id.clone(),
        environment_public_key: request.environment_public_key.clone(),
        host_key_thumbprint: request.key_thumbprint.clone(),
        managed_tunnels_enabled: request.managed_tunnels,
        reported: request.reported.clone(),
        observed: None,
        created_at: iso(request.created_at),
        last_seen_at: iso(request.last_seen_at),
        expires_at: iso(request.expires_at),
        decided_at: request.decided_at.map(iso),
    }
}
