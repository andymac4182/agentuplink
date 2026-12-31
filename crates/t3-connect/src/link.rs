//! Linking an environment to an account, and what an environment does with
//! its own link afterwards.

mod address;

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
    wire::{
        EndpointRuntime, LinkCapabilities, LinkResponse, ManagedEndpoint, Origin, ProviderKind,
        TunnelRecoveryResponse,
    },
};
use address::AddressChange;
use aws_lc_rs::constant_time::verify_slices_are_equal;
use chrono::{DateTime, Utc};
use tunnel_catalog::PublicAddress;
use tunnel_connector::LoopbackOrigin;
use tunnel_public::{StoreError, store::Batch};

use crate::{
    app::App,
    machines,
    records::{
        Credential, Endpoint, EnvironmentIdentity, EnvironmentOwner, LinkChange, LinkMode,
        LinkOutcome, Removal, UnlinkOutcome,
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
    let mut observed = app.observe(user_id, &proof.environment_id).await?;
    let present = &observed.link;
    if present
        .as_ref()
        .is_some_and(|link| link.public_key != public_key)
    {
        return Err(refused(LinkProofReason::EnvironmentKeyMismatch));
    }
    let mode = if renew_only {
        let Some(existing) = present else {
            return Err(refused(LinkProofReason::LinkRemoved));
        };
        LinkMode::Renew {
            linked_at: existing.linked_at,
        }
    } else {
        LinkMode::Ordinary
    };

    let mut batch = Batch::default();
    let owner = app
        .store
        .watch_owner(&identity.digest(), &mut batch)
        .await?;
    if renew_only && !owner.as_ref().is_some_and(|o| o.user_id == user_id) {
        return Err(refused(LinkProofReason::LinkRemoved));
    }
    // Bind an account switch to the same owner and previous device that the
    // account CAS will remove. A later switch back gets its own device.
    let previous = if let Some(previous) = owner.filter(|o| o.user_id != user_id) {
        let old = app
            .observe(&previous.user_id, &previous.environment_id)
            .await?;
        old.watch(&mut batch);
        if old
            .link
            .as_ref()
            .is_some_and(|l| l.public_key == public_key)
        {
            app.device_for(&previous.user_id, &old.name).await?
        } else {
            None
        }
    } else {
        None
    };
    let endpoint = if origin.is_some() {
        app.endpoint(&observed.name)?
    } else {
        proof.endpoint.clone()
    };
    let (credential, stored) = new_credential(&identity)?;
    let machine = if !renew_only && machines::enabled(app) {
        app.store
            .watch_machine(&identity.digest(), &mut batch)
            .await?
    } else {
        None
    };
    let plan = match AddressChange::plan(app, user_id, &mut observed, origin, &mut batch).await {
        Err(ApiError::Store)
            if renew_only
                && !same_generation(app, user_id, identity.environment_id, &observed).await? =>
        {
            return Err(refused(LinkProofReason::LinkRemoved));
        }
        result => result?,
    };
    let outcome = app
        .store
        .link_in(
            &LinkChange {
                user_id,
                identity,
                label: &proof.descriptor.label,
                capabilities: wanted,
                endpoint: &endpoint,
                endpoint_key: origin.map(|_| observed.name.as_str()),
                machine: machine.as_ref().map(|join| join.machine.clone()),
                credential: stored,
                now,
                mode,
            },
            Some(batch),
            machine.and_then(|join| join.generation),
        )
        .await;
    let environment = match outcome {
        Ok(LinkOutcome::Linked { environment, .. }) => environment,
        Ok(LinkOutcome::OtherKey) => {
            plan.discard(app, &observed).await?;
            return Err(refused(LinkProofReason::EnvironmentKeyMismatch));
        }
        Ok(LinkOutcome::LinkRemoved) => {
            plan.discard(app, &observed).await?;
            return Err(refused(LinkProofReason::LinkRemoved));
        }
        Err(StoreError::Contended) => {
            plan.discard(app, &observed).await?;
            if renew_only
                && !same_generation(app, user_id, identity.environment_id, &observed).await?
            {
                return Err(refused(LinkProofReason::LinkRemoved));
            }
            return Err(ApiError::Store);
        }
        Err(error) => return Err(error.into()),
    };
    if let Some(address) = previous {
        app.end(address.device_id).await?;
    }
    let address = plan.apply(app).await?;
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

async fn same_generation(
    app: &App,
    user: &str,
    environment: &str,
    before: &Endpoint,
) -> Result<bool, ApiError> {
    let after = app.store.environment(user, environment).await?;
    Ok(
        after.as_ref().map(|link| link.linked_at)
            == before.link.as_ref().map(|link| link.linked_at),
    )
}

/// Remove the link and its device assignment together. No cleanup path
/// resolves the name again after the account changes.
pub(crate) async fn unlink(
    app: &App,
    user_id: &str,
    environment_id: &str,
    removal: Removal<'_>,
) -> Result<bool, ApiError> {
    let observed = app.observe(user_id, environment_id).await?;
    if removal.conditional()
        && !observed
            .link
            .as_ref()
            .is_some_and(|link| removal.matches(link))
    {
        return Ok(false);
    }
    let address = app.device_for(user_id, &observed.name).await?;
    let mut batch = Batch::default();
    observed.forget(&mut batch);
    if observed.link.is_none() {
        // Legacy unconditional cleanup can remove an orphan only while
        // the name is still unlinked and its reservation is unchanged.
        if let Some(address) = address
            && app.store.commit(batch).await?
        {
            app.end(address.device_id).await?;
        }
        return Ok(false);
    }
    match app
        .store
        .unlink_in(user_id, environment_id, removal, Some(batch))
        .await
    {
        Ok(UnlinkOutcome::Unlinked(_)) => {
            if let Some(address) = address {
                app.end(address.device_id).await?;
            }
            Ok(true)
        }
        Ok(UnlinkOutcome::NotLinked | UnlinkOutcome::Stale) => Ok(false),
        Err(StoreError::Contended)
            if removal.conditional()
                && !same_generation(app, user_id, environment_id, &observed).await? =>
        {
            Ok(false)
        }
        Err(error) => Err(error.into()),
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
    batch: &mut Batch,
) -> Result<Option<(Endpoint, ManagedEndpoint)>, ApiError> {
    let identity = EnvironmentIdentity {
        environment_id: &owner.environment_id,
        public_key: &owner.public_key,
    };
    let current = app.store.watch_owner(&identity.digest(), batch).await?;
    if !current.is_some_and(|current| {
        current.user_id == owner.user_id && current.credential == owner.credential
    }) {
        return Ok(None);
    }
    let observed = app.observe(&owner.user_id, &owner.environment_id).await?;
    let endpoint = app.endpoint(&observed.name)?;
    let matches = observed.link.as_ref().is_some_and(|link| {
        link.public_key == owner.public_key
            && link.endpoint == endpoint
            && link.endpoint_key.as_ref() == Some(&observed.name)
    });
    Ok(matches.then_some((observed, endpoint)))
}

/// A host that starts up says which tunnel it still has.  `true` when it
/// can use it as it is.
pub(crate) async fn register_tunnel(
    app: &App,
    owner: &EnvironmentOwner,
    claim: &TunnelClaim<'_>,
) -> Result<bool, ApiError> {
    let origin = verify_tunnel_claim(app, owner, claim, Utc::now()).await?;
    let mut batch = Batch::default();
    let Some((observed, _)) = managed_link(app, owner, &mut batch).await? else {
        return Ok(false);
    };
    let Some(mut address) = app.address(&observed.name).await? else {
        return Ok(false);
    };
    if address.account != owner.user_id
        || !observed.owns(address.device_id)
        || Some(address.device_id.to_string().as_str()) != claim.tunnel_id
    {
        return Ok(false);
    }
    observed.assign(&mut batch, Some(address.device_id))?;
    if !app.store.commit(batch).await? {
        return Ok(false);
    }
    Ok(app.move_to(&mut address, origin).await?)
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
    let mut batch = Batch::default();
    let (mut observed, endpoint) = managed_link(app, owner, &mut batch).await?.ok_or(DENIED)?;
    let plan =
        AddressChange::plan(app, &owner.user_id, &mut observed, Some(origin), &mut batch).await?;
    if !app.store.commit(batch).await? {
        plan.discard(app, &observed).await?;
        return Err(DENIED);
    }
    let address = plan.apply(app).await?.ok_or(ApiError::Internal)?;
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
    let observed = app.observe(user_id, environment_id).await?;
    let address = app.device_for(user_id, &observed.name).await?;
    let mut batch = Batch::default();
    if observed
        .link
        .as_ref()
        .is_some_and(|l| l.endpoint_key.as_ref() == Some(&observed.name))
    {
        observed.assign(&mut batch, None)?;
    } else {
        observed.forget(&mut batch);
    }
    if !app.store.commit(batch).await? {
        return Err(ApiError::Store);
    }
    if let Some(address) = address {
        app.end(address.device_id).await?;
    }
    Ok(())
}
