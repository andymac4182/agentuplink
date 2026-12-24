//! What agents are doing, as environments publish it.  It is kept for the
//! phones that ask; this server has no push credentials to send it with.

use chrono::Utc;
use t3_connect_core::{
    activity::aggregate,
    claims::{ActivityProof, environment_principal},
    error::ApiError,
    jwt::{
        ACTIVITY_PUBLISH_TYP, Expected, MAX_TOKEN_AGE_SECONDS, PublicKey, decode_unverified, verify,
    },
    wire::{ActivityAggregate, PublishRequest},
};
use t3_connect_store::{EnvironmentIdentity, EnvironmentOwner};

use crate::{api::App, link::replay_horizon};

const PUBLISHES_PER_MINUTE: u32 = 120;
const MAX_JTI: usize = 255;

pub(crate) async fn publish(
    app: &App,
    owner: &EnvironmentOwner,
    thread_id: &str,
    request: PublishRequest,
) -> Result<(), ApiError> {
    const INVALID: ApiError = ApiError::PublishProofInvalid { replayed: false };
    let identity = EnvironmentIdentity {
        environment_id: &owner.environment_id,
        public_key: &owner.public_key,
    };
    if !app
        .store
        .within_rate("activity", &identity.digest(), PUBLISHES_PER_MINUTE, 60)
        .await?
    {
        return Err(ApiError::PublishRateLimited {
            retry_after_seconds: 60,
        });
    }
    let now = Utc::now();
    let claimed: serde_json::Value = decode_unverified(&request.proof).map_err(|_| INVALID)?;
    if claimed["exp"]
        .as_i64()
        .is_some_and(|exp| exp <= now.timestamp())
    {
        return Err(ApiError::PublishProofExpired);
    }
    let proof: ActivityProof = verify(
        &request.proof,
        &Expected {
            key: PublicKey::from_pem(&owner.public_key).map_err(|_| INVALID)?,
            typ: ACTIVITY_PUBLISH_TYP,
            issuer: &environment_principal(&owner.environment_id),
            audience: &app.config.relay_url,
            max_age_seconds: Some(MAX_TOKEN_AGE_SECONDS),
            now_seconds: now.timestamp(),
        },
    )
    .map_err(|_| INVALID)?;
    let state_is_its_own = request.state.as_ref().is_none_or(|state| {
        state.environment_id.as_str() == owner.environment_id
            && state.thread_id.as_str() == thread_id
    });
    if proof.sub.as_str() != owner.environment_id
        || proof.environment_id.as_str() != owner.environment_id
        || proof.thread_id.as_str() != thread_id
        || proof.jti.len() > MAX_JTI
        || proof.state != request.state
        || !state_is_its_own
    {
        return Err(INVALID);
    }
    let stored = app
        .store
        .publish_activity(
            identity,
            thread_id,
            request.state.as_ref(),
            &proof.jti,
            replay_horizon(proof.iat, proof.exp),
            now,
        )
        .await?;
    if stored {
        Ok(())
    } else {
        Err(ApiError::PublishProofInvalid { replayed: true })
    }
}

/// Everything an account's environments may show on its phones.
pub(crate) async fn snapshot(
    app: &App,
    user_id: &str,
) -> Result<Option<ActivityAggregate>, ApiError> {
    let mut states = Vec::new();
    for (environment_id, environment) in app.store.account(user_id).await?.environments {
        if !environment.notifications && !environment.live_activities {
            continue;
        }
        let identity = EnvironmentIdentity {
            environment_id: &environment_id,
            public_key: &environment.public_key,
        };
        states.extend(app.store.activity(identity).await?);
    }
    Ok(aggregate(&states, Utc::now()))
}
