//! Linking an environment to an account, and what an environment does with
//! its own link afterwards.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use chrono::{DateTime, Utc};
use t3_connect_core::{
    base64url,
    claims::{Capability, LinkProof, TunnelAction, TunnelProof, environment_principal},
    error::{ApiError, AuthReason, LinkProofReason},
    host_request::key_thumbprint,
    jwt::{
        CLOCK_TOLERANCE_SECONDS, Expected, LINK_PROOF_TYP, MAX_TOKEN_AGE_SECONDS, PublicKey,
        TUNNEL_RECOVERY_TYP, decode_unverified, verify,
    },
    sha256,
    wire::{
        EndpointRuntime, LinkCapabilities, LinkResponse, Origin, ProviderKind,
        TunnelRecoveryResponse,
    },
};
use t3_connect_store::{
    Credential, EnvironmentIdentity, EnvironmentOwner, LinkChange, LinkOutcome, LinkTunnel, Tunnel,
};
use t3_connect_tunnel::ConnectorToken;

use crate::{api::App, tokens, tunnels::loopback};

const CREDENTIAL_PREFIX: &str = "t3env_";
const CREDENTIAL_SECRET_BYTES: usize = 48;
/// T3 Code's own ids are UUIDs.
pub(crate) const MAX_ENVIRONMENT_ID: usize = 128;

fn refused(reason: LinkProofReason) -> ApiError {
    ApiError::LinkProofInvalid(reason)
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
    let challenge = tokens::verify_challenge(
        &app.keys.mint,
        issuer,
        &proof.challenge,
        user_id,
        wanted,
        now,
    )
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
    if wanted.managed_tunnels_enabled && loopback(&proof.origin).is_none() {
        return Err(refused(LinkProofReason::OriginNotAllowed));
    }

    let endpoint_key = app.keys.endpoint_key(user_id, &proof.environment_id);
    let endpoint = app.endpoint(&endpoint_key)?;
    let (credential, stored) = new_credential(&identity)?;
    let outcome = app
        .store
        .link(&LinkChange {
            user_id,
            identity,
            label: &proof.descriptor.label,
            capabilities: wanted,
            own_endpoint: &proof.endpoint,
            tunnel: wanted.managed_tunnels_enabled.then_some(LinkTunnel {
                endpoint_key: &endpoint_key,
                endpoint: &endpoint,
                origin: &proof.origin,
            }),
            credential: stored,
            now,
            max_tunnels: app.settings.max_tunnels_per_user,
        })
        .await?;
    // An account switch or a link without a tunnel leaves one to revoke.
    app.teardown.notify_one();
    let environment = match outcome {
        LinkOutcome::Linked(environment) => environment,
        LinkOutcome::OtherKey => return Err(refused(LinkProofReason::EnvironmentKeyMismatch)),
        LinkOutcome::TunnelLimit => {
            return Err(ApiError::LinkLimit {
                max_tunnels: app.settings.max_tunnels_per_user,
            });
        }
    };
    if let Some(tunnel) = &environment.tunnel {
        announce_origin(app, tunnel.clone());
    }
    Ok(LinkResponse {
        ok: true,
        cloud_user_id: user_id.to_owned(),
        environment_id: proof.environment_id.into_string(),
        endpoint_runtime: environment
            .tunnel
            .as_ref()
            .map(|tunnel| endpoint_runtime(app, tunnel)),
        endpoint: environment.endpoint,
        relay_issuer: issuer.clone(),
        environment_credential: credential,
        cloud_mint_public_key: app.keys.mint.public().to_pem(),
    })
}

/// What the host starts its connector with.
fn endpoint_runtime(app: &App, tunnel: &Tunnel) -> EndpointRuntime {
    EndpointRuntime {
        provider_kind: ProviderKind::CloudflareTunnel,
        connector_token: ConnectorToken {
            server: app.origin.clone(),
            tunnel_id: tunnel.id,
            secret: app.keys.connector_secret(tunnel.id),
        }
        .encode(),
        tunnel_id: tunnel.id.to_string(),
        tunnel_name: app.label(&tunnel.endpoint_key),
    }
}

/// A connected connector learns of a new origin at once; any other learns it
/// when it enrolls.
fn announce_origin(app: &App, tunnel: Tunnel) {
    let tunnels = app.tunnels.clone();
    tokio::spawn(async move {
        let _ = tunnels.move_origin(tunnel.id, &tunnel.origin).await;
    });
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
    if owner.environment_id != environment_id || !app.identity.is_allowed(&owner.user_id).await? {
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
) -> Result<(), ApiError> {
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
        || loopback(claim.origin).is_none()
    {
        return Err(DENIED);
    }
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
    if fresh { Ok(()) } else { Err(DENIED) }
}

/// A host that starts up says which tunnel it still has.  `true` when it
/// can use it as it is.
pub(crate) async fn register_tunnel(
    app: &App,
    owner: &EnvironmentOwner,
    claim: &TunnelClaim<'_>,
) -> Result<bool, ApiError> {
    verify_tunnel_claim(app, owner, claim, Utc::now()).await?;
    let mut ready = false;
    let environment = app
        .store
        .update_environment(&owner.user_id, &owner.environment_id, |environment| {
            let current = environment.tunnel.as_mut().filter(|tunnel| {
                !tunnel.released
                    && app.is_current(&owner.user_id, &owner.environment_id, tunnel)
                    && Some(tunnel.id.to_string().as_str()) == claim.tunnel_id
            });
            ready = current.is_some();
            match current {
                Some(tunnel) if tunnel.origin != *claim.origin => {
                    tunnel.origin = claim.origin.clone();
                    true
                }
                _ => false,
            }
        })
        .await?
        .ok_or(ApiError::Auth(AuthReason::NotAuthorized))?;
    if ready && let Some(tunnel) = environment.tunnel {
        announce_origin(app, tunnel);
    }
    Ok(ready)
}

/// A host whose tunnel was released, or whose token was refused, gets it
/// back under the same host name.
pub(crate) async fn recover_tunnel(
    app: &App,
    owner: &EnvironmentOwner,
    claim: &TunnelClaim<'_>,
) -> Result<TunnelRecoveryResponse, ApiError> {
    verify_tunnel_claim(app, owner, claim, Utc::now()).await?;
    let is_current =
        |tunnel: &Tunnel| app.is_current(&owner.user_id, &owner.environment_id, tunnel);
    let environment = app
        .store
        .update_environment(&owner.user_id, &owner.environment_id, |environment| {
            let Some(tunnel) = environment.tunnel.as_mut().filter(|it| is_current(it)) else {
                return false;
            };
            let changed = tunnel.released || tunnel.origin != *claim.origin;
            tunnel.released = false;
            tunnel.origin = claim.origin.clone();
            changed
        })
        .await?
        .ok_or(ApiError::Auth(AuthReason::NotAuthorized))?;
    let tunnel = environment
        .tunnel
        .filter(is_current)
        .ok_or(ApiError::Auth(AuthReason::NotAuthorized))?;
    announce_origin(app, tunnel.clone());
    Ok(TunnelRecoveryResponse {
        endpoint: environment.endpoint,
        endpoint_runtime: endpoint_runtime(app, &tunnel),
    })
}

/// A host that shuts down gives its tunnel back, and its token with it.
pub(crate) async fn release_tunnel(
    app: &App,
    user_id: &str,
    environment_id: &str,
) -> Result<(), ApiError> {
    app.store.release_tunnel(user_id, environment_id).await?;
    app.teardown.notify_one();
    Ok(())
}
