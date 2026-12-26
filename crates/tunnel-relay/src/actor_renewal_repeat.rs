//! An open stream renews its permission with one read of the catalog. When
//! that read gets no answer, it is repeated while the permission that the
//! stream already has lasts (T3C-67, `docs/redis-gap.md`).
//!
//! No permission lasts longer by this. Each repeat is a new read with a start
//! of its own, judged like the first, and the window of the challenge goes on
//! from when it arrived. Whatever is an answer, a refusal too, is final. The
//! first permission of a stream is not repeated: nothing was sent yet, and
//! its caller is told so.

use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{AuthenticatedConsumer, CatalogError, SharedCatalog};
use uuid::Uuid;

use super::{
    ActorLoad, ChallengeAuthorizationResult, DeviceChallenge, OWNER_LEASE_SAFETY_MARGIN,
    RelayActor, SessionKey,
};

/// Between two reads for a stream; up to a quarter more is left to chance.
const PAUSE: Duration = Duration::from_millis(100);
/// Repeats under way at once, of all streams. The first reads need no turn.
pub(super) const REPEATS_IN_FLIGHT: usize = 64;

/// The one read that decides a challenge.
pub(super) struct ChallengeRead {
    pub(super) catalog: SharedCatalog,
    pub(super) consumer: AuthenticatedConsumer,
    pub(super) device_id: Uuid,
    pub(super) service_id: Uuid,
    pub(super) spki: String,
}

/// How long, and with which turns, the read may be repeated.
pub(super) struct Repeats {
    until: Instant,
    shutdown: CancellationToken,
    turns: Arc<Semaphore>,
    load: Arc<ActorLoad>,
}

type Answer = Result<super::ChallengeAuthority, CatalogError>;

impl ChallengeRead {
    /// Read the grant, owner and identity in one snapshot, anchored at
    /// `read_started_at` even on a cold script cache. The first read of a call
    /// holds the call up. Later ones have time to be read with others.
    async fn once(&self, read_started_at: DateTime<Utc>, renews: bool) -> Answer {
        let started = Instant::now();
        let at = tunnel_catalog::wall_clock_since(read_started_at);
        let Self {
            catalog,
            consumer,
            spki,
            ..
        } = self;
        let (device, service) = (self.device_id, self.service_id);
        let read = if renews {
            catalog.renew_device_challenge(consumer, device, service, spki, read_started_at, at)
        } else {
            catalog.authorize_device_challenge(consumer, device, service, spki, read_started_at, at)
        };
        let Some(snapshot) = read.await? else {
            return Ok((None, None, None, None));
        };
        let owner_deadline = snapshot.owner.as_ref().and_then(|claim| {
            // Neither queueing nor a wall clock adjustment during the read
            // may extend the owner's usable lease.
            let deadline = |anchor: Instant, wall: DateTime<Utc>| {
                (claim.lease_expires_at - wall)
                    .to_std()
                    .ok()?
                    .checked_sub(OWNER_LEASE_SAFETY_MARGIN)
                    .and_then(|remaining| anchor.checked_add(remaining))
            };
            Some(deadline(started, at)?.min(deadline(Instant::now(), Utc::now())?))
        });
        Ok((
            Some(snapshot.grant),
            snapshot.owner,
            snapshot.identity,
            owner_deadline,
        ))
    }

    pub(super) async fn answer(
        &self,
        read_started_at: DateTime<Utc>,
        repeats: Option<Repeats>,
    ) -> ChallengeAuthorizationResult {
        let first = self.once(read_started_at, repeats.is_some()).await;
        let result = match (first, repeats) {
            (Err(error), Some(repeats)) if error.is_no_answer() => {
                repeats
                    .load
                    .renewals_unanswered
                    .fetch_add(1, Ordering::Relaxed);
                let result = self.repeat(error, &repeats).await;
                if result.is_ok() {
                    repeats
                        .load
                        .renewals_answered_late
                        .fetch_add(1, Ordering::Relaxed);
                }
                result
            }
            (first, _) => first,
        };
        result.map_err(|error| error.to_string())
    }

    /// Read again until there is an answer or no time. A repeat that is under
    /// way when the time is up counts as unanswered.
    async fn repeat(&self, mut unanswered: CatalogError, repeats: &Repeats) -> Answer {
        let until = repeats.until.into();
        loop {
            let chance = f64::from(Uuid::new_v4().as_bytes()[0]) / 1_024.0;
            let next = Instant::now() + PAUSE.mul_f64(1.0 + chance);
            if next >= repeats.until {
                return Err(unanswered);
            }
            tokio::time::sleep_until(next.into()).await;
            let read = async {
                let _turn = repeats.turns.acquire().await;
                self.once(Utc::now(), true).await
            };
            let read = tokio::time::timeout_at(until, read);
            match repeats.shutdown.run_until_cancelled(read).await {
                Some(Ok(Err(error))) if error.is_no_answer() => unanswered = error,
                Some(Ok(answer)) => return answer,
                Some(Err(_)) | None => return Err(unanswered),
            }
        }
    }
}

impl RelayActor {
    /// Until when the read for a challenge may be repeated: to the end of the
    /// permission that its stream has, and of the window of the challenge.
    pub(super) fn renewal_repeats(
        &self,
        key: &SessionKey,
        challenge: &DeviceChallenge,
    ) -> Option<Repeats> {
        let session = self.session_for(key)?;
        // A unary echo is no stream and has no permission to renew.
        if session.pending.contains_key(&challenge.stream_id) {
            return None;
        }
        let authorized_until = session
            .streams
            .get(&challenge.stream_id)?
            .authorized_until?;
        Some(Repeats {
            until: authorized_until.min(challenge.received_at + challenge.lifetime),
            shutdown: self.options.shutdown.clone(),
            turns: Arc::clone(&self.renewal_repeat_turns),
            load: Arc::clone(&self.actor_load),
        })
    }
}
