//! Linking an environment to an account, and what an environment does with
//! its own link afterwards.

use crate::contract::{
    base64url,
    claims::{Capability, LinkProof, TunnelAction, TunnelProof, environment_principal},
    error::{ApiError, AuthReason, LinkProofReason},
    host_request::key_thumbprint,
    jwt::{
        CLOCK_TOLERANCE_SECONDS, Expected, LINK_PROOF_TYP, MAX_TOKEN_AGE_SECONDS, PublicKey,
        TUNNEL_RECOVERY_TYP, decode_unverified, verify,
    },
    sha256,
    time::iso,
    wire::{
        EndpointRuntime, LinkCapabilities, LinkResponse, ManagedEndpoint, Origin, ProviderKind,
        TunnelRecoveryResponse,
    },
};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use chrono::{DateTime, Utc};
use tunnel_catalog::{AddressAccess, PublicAddress};
use tunnel_connector::LoopbackOrigin;
use tunnel_public::tenant::{Reserved, Wanted};

use crate::{
    app::App,
    machines,
    records::{
        Credential, EnvironmentIdentity, EnvironmentOwner, LinkChange, LinkMode, LinkOutcome,
        UnlinkOutcome,
    },
    tokens,
};

const CREDENTIAL_PREFIX: &str = "t3env_";
const CREDENTIAL_SECRET_BYTES: usize = 48;
/// T3 Code's own ids are UUIDs.
pub(crate) const MAX_ENVIRONMENT_ID: usize = 128;

fn refused(reason: LinkProofReason) -> ApiError {
    ApiError::LinkProofInvalid(reason)
}

/// An origin the connector will dial.
fn loopback(origin: &Origin) -> Option<LoopbackOrigin> {
    LoopbackOrigin::new(&origin.local_http_host, origin.local_http_port.get()).ok()
}

/// The address of an environment.  T3 Code signs its own people in, so
/// everyone reaches it.
async fn reserve(
    app: &App,
    user_id: &str,
    endpoint_key: &str,
    origin: LoopbackOrigin,
) -> Result<PublicAddress, ApiError> {
    let wanted = Wanted {
        name: endpoint_key,
        account: user_id,
        origin,
        access: AddressAccess::Service,
        hold: "",
        device: None,
    };
    match app.reserve(&wanted).await? {
        Reserved::Address(address) => Ok(address),
        Reserved::Limit => Err(ApiError::LinkLimit {
            max_tunnels: app.settings.max_tunnels_per_user,
        }),
        // The name is a digest of this account and environment.
        Reserved::Taken => Err(ApiError::Internal),
    }
}

/// When a proof can no longer pass its checks, so its replay record may go.
pub(crate) fn replay_horizon(iat: i64, exp: i64) -> i64 {
    exp.min(iat + MAX_TOKEN_AGE_SECONDS) + CLOCK_TOLERANCE_SECONDS + 1
}

/// Link the environment that signed `proof` to the user who was given the
/// challenge inside it.
pub(crate) async fn link(
    app: &App,
    user_id: &str,
    proof: &str,
    wanted: LinkCapabilities,
    renew_only: bool,
) -> Result<LinkResponse, ApiError> {
    let now = Utc::now();
    let issuer = &app.origin;
    let bad_proof = |_| refused(LinkProofReason::InvalidSignatureOrScope);
    // The key is in the proof itself.  What makes it this user's machine is
    // the challenge, which only this user was given.
    let claimed: LinkProof = decode_unverified(proof).map_err(bad_proof)?;
    if claimed.exp <= now.timestamp() {
        return Err(ApiError::LinkProofExpired);
    }
    let key = PublicKey::from_pem(&claimed.environment_public_key).map_err(bad_proof)?;
    // One spelling, so that one key is one identity.
    let public_key = key.to_pem();
    let proof: LinkProof = verify(
        proof,
        &Expected {
            key,
            typ: LINK_PROOF_TYP,
            issuer: &environment_principal(&claimed.environment_id),
            audience: issuer,
            max_age_seconds: Some(MAX_TOKEN_AGE_SECONDS),
            now_seconds: now.timestamp(),
        },
    )
    .map_err(bad_proof)?;
    let publishes = wanted.notifications_enabled || wanted.live_activities_enabled;
    if proof.sub != proof.environment_id
        || proof.environment_id.len() > MAX_ENVIRONMENT_ID
        || (publishes
            && !proof
                .scopes
                .contains(&Capability::AgentActivityNotifications))
        || (wanted.managed_tunnels_enabled && !proof.scopes.contains(&Capability::ManagedTunnels))
    {
        return Err(refused(LinkProofReason::InvalidSignatureOrScope));
    }
    if proof.descriptor.environment_id != proof.environment_id {
        return Err(refused(LinkProofReason::DescriptorMismatch));
    }
    let challenge =
        tokens::verify_challenge(&app.mint, issuer, &proof.challenge, user_id, wanted, now)
            .ok_or(refused(LinkProofReason::ChallengeInvalid))?;
    let identity = EnvironmentIdentity {
        environment_id: &proof.environment_id,
        public_key: &public_key,
    };
    let seconds = now.timestamp();
    if !app
        .store
        .consume(
            &format!("link:{}", identity.digest()),
            &proof.jti,
            replay_horizon(proof.iat, proof.exp),
            seconds,
        )
        .await?
    {
        return Err(refused(LinkProofReason::ReplayedNonce));
    }
    if !app
        .store
        .consume(
            "link-challenge",
            &challenge.jti,
            challenge.exp + CLOCK_TOLERANCE_SECONDS + 1,
            seconds,
        )
        .await?
    {
        return Err(refused(LinkProofReason::ChallengeInvalid));
    }
    let origin = if wanted.managed_tunnels_enabled {
        let origin = loopback(&proof.origin).ok_or(refused(LinkProofReason::OriginNotAllowed))?;
        Some(origin)
    } else {
        None
    };
    let endpoint_key = app.endpoint_key(user_id, &proof.environment_id);
    let renewal_address = if renew_only && origin.is_none() {
        app.named_address(&endpoint_key).await?
    } else {
        None
    };
    let present = app
        .store
        .environment(user_id, &proof.environment_id)
        .await?;
    if present
        .as_ref()
        .is_some_and(|link| link.public_key != public_key)
    {
        return Err(refused(LinkProofReason::EnvironmentKeyMismatch));
    }
    let mode = if renew_only {
        let Some(existing) = &present else {
            return Err(refused(LinkProofReason::LinkRemoved));
        };
        LinkMode::Renew {
            linked_at: existing.linked_at,
        }
    } else {
        LinkMode::Ordinary
    };

    let (address, endpoint) = match origin {
        Some(origin) => (
            Some(reserve(app, user_id, &endpoint_key, origin).await?),
            app.endpoint(&endpoint_key)?,
        ),
        None => {
            if let Some(address) = renewal_address {
                app.end(address.device_id).await?;
            } else if !renew_only {
                app.end_named(&endpoint_key).await?;
            }
            (None, proof.endpoint.clone())
        }
    };
    // The machine leaves the account it was linked to.  Its address there
    // ends before the record of it does, so that nothing is left behind.
    if !renew_only
        && let Some(owner) = app.store.environment_owner(&identity.digest()).await?
        && owner.user_id != user_id
    {
        app.end_named(&app.endpoint_key(&owner.user_id, &owner.environment_id))
            .await?;
    }
    let (credential, stored) = new_credential(&identity)?;
    let outcome = app
        .store
        .link(&LinkChange {
            user_id,
            identity,
            label: &proof.descriptor.label,
            capabilities: wanted,
            endpoint: &endpoint,
            endpoint_key: address.as_ref().map(|address| address.name.as_str()),
            machine: machines::runs_on(app, identity).await,
            credential: stored,
            now,
            mode,
        })
        .await?;
    let environment = match outcome {
        LinkOutcome::Linked {
            environment,
            taken_from,
        } => {
            // Another account may have linked it since it was looked up.
            if let Some(other) = taken_from {
                app.end_named(&app.endpoint_key(&other, &proof.environment_id))
                    .await?;
            }
            environment
        }
        LinkOutcome::OtherKey => return Err(refused(LinkProofReason::EnvironmentKeyMismatch)),
        LinkOutcome::LinkRemoved => return Err(refused(LinkProofReason::LinkRemoved)),
    };
    Ok(LinkResponse {
        ok: true,
        cloud_user_id: user_id.to_owned(),
        environment_id: proof.environment_id.into_string(),
        endpoint_runtime: address
            .as_ref()
            .map(|address| endpoint_runtime(app, address)),
        endpoint: environment.endpoint,
        relay_issuer: issuer.clone(),
        environment_credential: credential,
        cloud_mint_public_key: app.mint.public().to_pem(),
    })
}

/// Unlink an environment. A conditional unlink captures its current tunnel,
/// removes the link with the account CAS, then ends that captured device only
/// when the CAS succeeds.
pub(crate) async fn unlink(
    app: &App,
    user_id: &str,
    environment_id: &str,
    linked_at: Option<&str>,
) -> Result<bool, ApiError> {
    let endpoint_key = app.endpoint_key(user_id, environment_id);
    let captured_address = if let Some(expected) = linked_at {
        let current = app.store.environment(user_id, environment_id).await?;
        if !current
            .as_ref()
            .is_some_and(|environment| iso(environment.linked_at) == expected)
        {
            return Ok(false);
        }
        app.named_address(&endpoint_key).await?
    } else {
        // Keep the legacy unlink's endpoint and cleanup ordering intact.
        app.end_named(&endpoint_key).await?;
        None
    };
    match app.store.unlink(user_id, environment_id, linked_at).await? {
        UnlinkOutcome::Unlinked(environment) => {
            if let Some(address) = captured_address {
                // Do not resolve the name again after the account CAS: a
                // relink may already have installed a successor under it.
                app.end(address.device_id).await?;
            } else if linked_at.is_none() {
                // The host may have asked for its address back in between.
                app.end_named(&endpoint_key).await?;
            }
            let identity = EnvironmentIdentity {
                environment_id,
                public_key: &environment.public_key,
            };
            machines::unlinked(app, identity).await?;
            Ok(true)
        }
        UnlinkOutcome::NotLinked => {
            if linked_at.is_none() {
                // Keep cleanup for the unconditional legacy unlink path.
                app.end_named(&endpoint_key).await?;
            }
            Ok(false)
        }
        // A relink can win after the preflight read. The store leaves it and
        // the captured endpoint in place.
        UnlinkOutcome::Stale => Ok(false),
    }
}

/// What the host starts its connector with.  T3 Code reads the endpoint key
/// back from the name, for webhook addresses.
fn endpoint_runtime(app: &App, address: &PublicAddress) -> EndpointRuntime {
    EndpointRuntime {
        provider_kind: ProviderKind::T3Relay,
        connector_token: app.connector_token(address.device_id),
        tunnel_id: address.device_id.to_string(),
        tunnel_name: address.name.clone(),
    }
}

/// `t3env_<identity digest>_<secret>`, and what is kept of it.
fn new_credential(identity: &EnvironmentIdentity<'_>) -> Result<(String, Credential), ApiError> {
    let mut secret = [0_u8; CREDENTIAL_SECRET_BYTES];
    aws_lc_rs::rand::fill(&mut secret).map_err(|_| ApiError::Internal)?;
    let secret: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
    let stored = Credential(base64url(&sha256(secret.as_bytes())));
    Ok((
        format!("{CREDENTIAL_PREFIX}{}_{secret}", identity.digest()),
        stored,
    ))
}

/// The linked environment a credential was issued to.
pub(crate) async fn authenticate_environment(
    app: &App,
    token: &str,
    environment_id: &str,
) -> Result<EnvironmentOwner, ApiError> {
    let owner = authenticate_credential(app, token).await?;
    if owner.environment_id != environment_id {
        return Err(ApiError::Auth(AuthReason::NotAuthorized));
    }
    Ok(owner)
}

/// The machine that a credential was given to, whichever it is.
pub(crate) async fn authenticate_credential(
    app: &App,
    token: &str,
) -> Result<EnvironmentOwner, ApiError> {
    let invalid = ApiError::Auth(AuthReason::InvalidBearer);
    let (digest, secret) = token
        .strip_prefix(CREDENTIAL_PREFIX)
        .and_then(|rest| rest.split_once('_'))
        .filter(|(digest, _)| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(invalid)?;
    let owner = app.store.environment_owner(digest).await?.ok_or(invalid)?;
    let presented = base64url(&sha256(secret.as_bytes()));
    verify_slices_are_equal(presented.as_bytes(), owner.credential.0.as_bytes())
        .map_err(|_| invalid)?;
    if !app.identity.is_allowed(&owner.user_id).await? {
        return Err(ApiError::Auth(AuthReason::NotAuthorized));
    }
    Ok(owner)
}

/// The claims a tunnel proof must repeat from its request.
pub(crate) struct TunnelClaim<'a> {
    pub(crate) action: TunnelAction,
    pub(crate) cloud_user_id: &'a str,
    pub(crate) tunnel_id: Option<&'a str>,
    pub(crate) origin: &'a Origin,
    pub(crate) proof: &'a str,
}

/// Check that the environment itself, not only its credential, asks about
/// its tunnel.
async fn verify_tunnel_claim(
    app: &App,
    owner: &EnvironmentOwner,
    claim: &TunnelClaim<'_>,
    now: DateTime<Utc>,
) -> Result<LoopbackOrigin, ApiError> {
    const DENIED: ApiError = ApiError::Auth(AuthReason::NotAuthorized);
    let proof: TunnelProof = verify(
        claim.proof,
        &Expected {
            key: PublicKey::from_pem(&owner.public_key).map_err(|_| DENIED)?,
            typ: TUNNEL_RECOVERY_TYP,
            issuer: &environment_principal(&owner.environment_id),
            audience: &app.origin,
            max_age_seconds: Some(MAX_TOKEN_AGE_SECONDS),
            now_seconds: now.timestamp(),
        },
    )
    .map_err(|_| DENIED)?;
    if proof.sub.as_str() != owner.environment_id
        || proof.environment_id.as_str() != owner.environment_id
        || proof.action != claim.action
        || proof.cloud_user_id.as_str() != claim.cloud_user_id
        || proof.tunnel_id.as_deref() != claim.tunnel_id
        || proof.origin != *claim.origin
        || claim.cloud_user_id != owner.user_id
    {
        return Err(DENIED);
    }
    let origin = loopback(claim.origin).ok_or(DENIED)?;
    let thumbprint = key_thumbprint(&owner.public_key).ok_or(DENIED)?;
    let fresh = app
        .store
        .consume(
            &format!("tunnel:{thumbprint}"),
            &proof.jti,
            replay_horizon(proof.iat, proof.exp),
            now.timestamp(),
        )
        .await?;
    if fresh { Ok(origin) } else { Err(DENIED) }
}

/// The link an environment still has, when this server carries its traffic
/// under the name it would get today.
async fn managed_link(
    app: &App,
    owner: &EnvironmentOwner,
) -> Result<Option<(String, ManagedEndpoint)>, ApiError> {
    let link = app
        .store
        .environment(&owner.user_id, &owner.environment_id)
        .await?;
    let endpoint_key = app.endpoint_key(&owner.user_id, &owner.environment_id);
    let endpoint = app.endpoint(&endpoint_key)?;
    Ok(link
        .filter(|link| link.public_key == owner.public_key && link.endpoint == endpoint)
        .map(|link| (endpoint_key, link.endpoint)))
}

/// A host that starts up says which tunnel it still has.  `true` when it
/// can use it as it is.
pub(crate) async fn register_tunnel(
    app: &App,
    owner: &EnvironmentOwner,
    claim: &TunnelClaim<'_>,
) -> Result<bool, ApiError> {
    let origin = verify_tunnel_claim(app, owner, claim, Utc::now()).await?;
    let Some((endpoint_key, _)) = managed_link(app, owner).await? else {
        return Ok(false);
    };
    let address = app.address(&endpoint_key).await?;
    let claimed =
        address.filter(|address| Some(address.device_id.to_string().as_str()) == claim.tunnel_id);
    match claimed {
        Some(mut address) => Ok(app.move_to(&mut address, origin).await?),
        None => Ok(false),
    }
}

/// A host whose tunnel was released, or whose token was refused, gets it
/// back under the same host name.
pub(crate) async fn recover_tunnel(
    app: &App,
    owner: &EnvironmentOwner,
    claim: &TunnelClaim<'_>,
) -> Result<TunnelRecoveryResponse, ApiError> {
    const DENIED: ApiError = ApiError::Auth(AuthReason::NotAuthorized);
    let origin = verify_tunnel_claim(app, owner, claim, Utc::now()).await?;
    let (endpoint_key, endpoint) = managed_link(app, owner).await?.ok_or(DENIED)?;
    let address = reserve(app, &owner.user_id, &endpoint_key, origin).await?;
    // Whoever unlinked it in the meantime found no address to end.
    if managed_link(app, owner).await?.is_none() {
        app.end(address.device_id).await?;
        return Err(DENIED);
    }
    Ok(TunnelRecoveryResponse {
        endpoint,
        endpoint_runtime: endpoint_runtime(app, &address),
    })
}

/// A host that shuts down gives its address back, and its token with it.  The
/// link stays, and with it the name.
pub(crate) async fn release_tunnel(
    app: &App,
    user_id: &str,
    environment_id: &str,
) -> Result<(), ApiError> {
    app.end_named(&app.endpoint_key(user_id, environment_id))
        .await
}
