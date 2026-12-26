//! An idle device whose lookup got no answer (too late, no connection, or a
//! Redis that still reads its data) is checked again, with all admission
//! stopped, until Redis answers or its confirmed lease is about to end. It has
//! given its maintenance slot back by then, so that renewals of busy devices
//! have all of them; the checks of all held devices share a few turns of their
//! own. There is no write or lease extension here.
//!
//! An idle session has no stream and gets none, so that it stays connected
//! gives a revoked device nothing. Ending it made it join again, which costs
//! a slow Redis more than the check (M6-C894).
//!
//! A session with streams is held as well (M6-C906). Its streams go on as far
//! as the permissions that Redis gave, and then the relay ends them itself
//! (`end_streams_without_permission`). That needs a catalog with a device
//! change number, by which the relay notices the silence.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use tokio::sync::Semaphore;
use tunnel_catalog::{DeviceIdentity, OwnerClaim, SharedCatalog};

use super::{
    AUTHORITY_UNAVAILABLE, Command, DeviceSession, LeaseEvent, LeaseMaintenance,
    MaintenanceAuthorityCategory, MaintenanceAuthorityFailure, MaintenanceAuthorityOperation,
    OWNER_LEASE_SAFETY_MARGIN, OWNER_LEASE_SAFETY_MARGIN_WALL, RelayActor, SessionKey,
    send_background_command,
};

/// The limit of one check.
const RECHECK_LIMIT: Duration = Duration::from_secs(2);
/// Between two checks of a device: at first, and at most. It doubles, and a
/// quarter of it is up to chance.
const RECHECK_PAUSE: Duration = Duration::from_millis(250);
const LONGEST_PAUSE: Duration = Duration::from_secs(2);
/// Checks under way at once, of all held devices.
pub(super) const RECHECKS_IN_FLIGHT: usize = 16;

pub(super) struct Confirmation {
    identity: DeviceIdentity,
    owner: OwnerClaim,
}

pub(super) enum Refusal {
    Revoked,
    Fenced,
    Unavailable(MaintenanceAuthorityFailure),
}

pub(super) type ReadResult = Result<Confirmation, Refusal>;

/// Check until Redis answers. Only silence is worth another check.
pub(super) async fn read_until(
    catalog: &SharedCatalog,
    key: &SessionKey,
    spki: &str,
    deadline: Instant,
    turns: &Semaphore,
) -> ReadResult {
    let mut pause = RECHECK_PAUSE;
    loop {
        let turn = tokio::time::timeout_at(deadline.into(), turns.acquire());
        let Ok(Ok(turn)) = turn.await else {
            return Err(Refusal::Unavailable(timed_out(
                MaintenanceAuthorityOperation::ResolveDevice,
                Duration::ZERO,
            )));
        };
        let limit = deadline.min(Instant::now() + RECHECK_LIMIT);
        let result = read(catalog, key, spki, limit).await;
        drop(turn);
        let silence = matches!(
            &result,
            Err(Refusal::Unavailable(failure)) if failure.category.is_silence()
        );
        let chance = f64::from(uuid::Uuid::new_v4().as_bytes()[0]) / 1_024.0;
        let next = pause.mul_f64(0.75 + chance);
        if !silence || Instant::now() + next >= deadline {
            return result;
        }
        tokio::time::sleep(next).await;
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
}

/// Read in order under a single absolute deadline. This keeps the
/// concurrency bound at one authority operation per maintenance slot.
async fn read(
    catalog: &SharedCatalog,
    key: &SessionKey,
    spki: &str,
    deadline: Instant,
) -> ReadResult {
    let identity = lookup(
        MaintenanceAuthorityOperation::ResolveDevice,
        deadline,
        catalog.resolve_device(spki, Utc::now()),
    )
    .await?
    .ok_or(Refusal::Revoked)?;
    let owner = lookup(
        MaintenanceAuthorityOperation::CurrentOwner,
        deadline,
        catalog.current_owner(key.tenant_id, key.device_id, Utc::now()),
    )
    .await?
    .ok_or(Refusal::Fenced)?;
    Ok(Confirmation { identity, owner })
}

fn timed_out(
    operation: MaintenanceAuthorityOperation,
    elapsed: Duration,
) -> MaintenanceAuthorityFailure {
    MaintenanceAuthorityFailure {
        operation,
        category: MaintenanceAuthorityCategory::Timeout,
        elapsed_ms: elapsed.as_millis().min(u128::from(u64::MAX)) as u64,
        unknown_cause: None,
    }
}

async fn lookup<T>(
    operation: MaintenanceAuthorityOperation,
    deadline: Instant,
    request: impl Future<Output = Result<T, tunnel_catalog::CatalogError>>,
) -> Result<T, Refusal> {
    let started = Instant::now();
    if started >= deadline {
        return Err(Refusal::Unavailable(timed_out(operation, Duration::ZERO)));
    }
    match tokio::time::timeout_at(deadline.into(), request).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(Refusal::Unavailable(
            MaintenanceAuthorityFailure::from_catalog(operation, &error, started.elapsed()),
        )),
        Err(_) => Err(Refusal::Unavailable(timed_out(
            operation,
            started.elapsed(),
        ))),
    }
}

impl RelayActor {
    fn may_hold_idle_session(
        &self,
        session: &DeviceSession,
        through: Instant,
        valid_until: DateTime<Utc>,
    ) -> bool {
        !self.options.shutdown.is_cancelled()
            && !self.node_fence.is_fenced()
            && (session.only_authority_due(through)
                || self.device_watch.notices_silence()
                    && session.only_authority_or_streams_due(through))
            && !self.owner_forgets.contains_key(&session.key)
            && !self.http_maintenance.is_writer_held_session(&session.key)
            && !session.control_tx.is_closed()
            && session
                .active_carrier
                .as_ref()
                .is_some_and(|carrier| carrier.accepts_open_for(session))
            && session.identity.credential_not_before <= Utc::now()
            && session.identity.expires_at > valid_until
            && through.saturating_duration_since(session.last_lease_renewal)
                < self
                    .options
                    .owner_lease
                    .saturating_sub(OWNER_LEASE_SAFETY_MARGIN)
    }

    /// The last moment to which an idle session may be held without an answer:
    /// before its lease, its credential or its data connection is due.
    fn idle_hold_deadline(&self, session: &DeviceSession) -> Instant {
        let lease = self
            .options
            .owner_lease
            .saturating_sub(OWNER_LEASE_SAFETY_MARGIN);
        let now = Instant::now();
        let mut deadline = session.last_lease_renewal + lease;
        let credential = (session.identity.expires_at - Utc::now())
            .to_std()
            .unwrap_or_default();
        if let Some(expires) = now.checked_add(credential) {
            deadline = deadline.min(expires);
        }
        if let Some(rotation) = &session.rotation {
            let interval = Duration::from_millis(rotation.state.config().rotation_interval_ms);
            deadline = deadline.min(session.last_rotation + interval);
        }
        // Strictly before each of them.
        deadline
            .checked_sub(Duration::from_millis(1))
            .unwrap_or(now)
            .max(now)
    }

    /// Called for an ordinary round, which has returned its slot already. The
    /// checks end with the session. If the round's renewal was sent and lost
    /// its answer, they tell the lease that it left.
    pub(super) fn start_idle_identity_recheck(
        &mut self,
        key: &SessionKey,
        failure: MaintenanceAuthorityFailure,
    ) -> bool {
        if failure.operation != MaintenanceAuthorityOperation::ResolveDevice
            || !failure.category.is_silence()
        {
            return false;
        }
        let Some(session) = self.session_for(key) else {
            return false;
        };
        let deadline = self.idle_hold_deadline(session);
        let Ok(hold) =
            chrono::Duration::from_std(deadline.saturating_duration_since(Instant::now()))
        else {
            return false;
        };
        let expires = Utc::now() + hold;
        if !matches!(session.lease_maintenance, LeaseMaintenance::RoundInFlight)
            || !self.may_hold_idle_session(session, deadline, expires)
        {
            return false;
        }
        let spki = session.identity.spki_fingerprint.clone();
        let ends = self.options.shutdown.child_token();
        let session = self.session_mut(key).expect("checked session");
        if session
            .lease_maintenance
            .on_event(LeaseEvent::RecheckIdentity { deadline })
            .is_err()
        {
            return false;
        }
        session.identity_recheck = Some(ends.clone().drop_guard());
        self.actor_load.record_maintenance_identity_lookup_error(
            failure.category == MaintenanceAuthorityCategory::Timeout,
        );
        let key = key.clone();
        let catalog = self.catalog.clone();
        let command_tx = self.command_tx.clone();
        let turns = Arc::clone(&self.idle_rechecks);
        self.spawn_background(async move {
            let checks = read_until(&catalog, &key, &spki, deadline, &turns);
            let Some(read) = ends.run_until_cancelled(checks).await else {
                return;
            };
            let read = Box::new(read);
            send_background_command(
                &ends,
                &command_tx,
                Command::IdentityRechecked {
                    key,
                    deadline,
                    read,
                },
            )
            .await;
        });
        true
    }

    pub(super) async fn finish_idle_identity_recheck(
        &mut self,
        key: SessionKey,
        deadline: Instant,
        read: ReadResult,
    ) {
        if let Some(session) = self.session_for(&key)
            && session.lease_maintenance.identity_recheck_deadline() == Some(deadline)
        {
            let now = Instant::now();
            let wall = Utc::now();
            let checked = read.and_then(|fresh| fresh.validate(session, wall));
            let close = match checked {
                Err(Refusal::Revoked) => Some("AUTHORIZATION_REVOKED"),
                Err(Refusal::Fenced) => Some("OWNER_FENCED"),
                Err(Refusal::Unavailable(failure)) => {
                    if failure.operation == MaintenanceAuthorityOperation::ResolveDevice {
                        self.actor_load.record_maintenance_identity_lookup_error(
                            failure.category == MaintenanceAuthorityCategory::Timeout,
                        );
                    }
                    Some(AUTHORITY_UNAVAILABLE)
                }
                Ok(_) if now >= deadline || !self.may_hold_idle_session(session, now, wall) => {
                    Some(AUTHORITY_UNAVAILABLE)
                }
                Ok(remaining) => {
                    // A read can shorten the local lease, never renew it.
                    let consumed = self.options.owner_lease.saturating_sub(remaining);
                    let session = self.session_mut(&key).expect("checked session");
                    if let Some(anchor) = now.checked_sub(consumed)
                        && session
                            .lease_maintenance
                            .on_event(LeaseEvent::IdentityConfirmed)
                            .is_ok()
                    {
                        session.last_lease_renewal = session.last_lease_renewal.min(anchor);
                        session.identity_recheck = None;
                        None
                    } else {
                        Some(AUTHORITY_UNAVAILABLE)
                    }
                }
            };
            if let Some(reason) = close {
                self.close_idle_identity_recheck(&key, reason).await;
            }
        }
        self.pump_maintenance();
    }

    pub(super) async fn close_idle_identity_recheck(
        &mut self,
        key: &SessionKey,
        reason: &'static str,
    ) {
        let reason = if self.node_fence.is_fenced() {
            crate::node_fence::NODE_FENCED
        } else {
            self.actor_load
                .record_maintenance_authority_session_closure();
            reason
        };
        tracing::warn!(
            device_id = %key.device_id,
            session_id = %key.session_id,
            epoch = key.epoch,
            reason,
            phase = "idle_identity_recheck_failed",
        );
        self.close_session(key, reason).await;
    }
}

impl Confirmation {
    fn validate(self, session: &DeviceSession, wall: DateTime<Utc>) -> Result<Duration, Refusal> {
        let current = self.identity;
        let previous = &session.identity;
        if current.tenant_id != session.key.tenant_id
            || current.device_id != session.key.device_id
            || current.device_version != previous.device_version
            || current.owner_user_id != previous.owner_user_id
            || current.credential_id != previous.credential_id
            || current.spki_fingerprint != previous.spki_fingerprint
            || !current.device_active
            || !current.credential_active
            || current.credential_revoked_at.is_some()
            // Redis shifts both endpoints by the server-to-reader time
            // difference on each lookup. Preserve the validity interval's
            // length and check freshness on the new projection.
            || current.expires_at - current.credential_not_before
                != previous.expires_at - previous.credential_not_before
            || current.credential_not_before > wall
            || current.expires_at <= wall + chrono::Duration::from_std(RECHECK_LIMIT).expect("short timeout")
        {
            return Err(Refusal::Revoked);
        }
        if self.owner.token != session.owner
            || current.owner_epoch != session.owner.epoch
            || self.owner.lease_expires_at <= wall + OWNER_LEASE_SAFETY_MARGIN_WALL
        {
            return Err(Refusal::Fenced);
        }
        (self.owner.lease_expires_at - wall)
            .to_std()
            .map_err(|_| Refusal::Fenced)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        CarrierKey, HttpGroupAvailability, RotationStart, RuntimeProfile,
        fleet_maintenance_tests::{identity, key},
        stream_identity_tests::admitted_control_actor,
    };
    use super::*;
    use tokio::sync::mpsc;

    fn fresh(session: &DeviceSession, wall: DateTime<Utc>) -> Confirmation {
        Confirmation {
            identity: session.identity.clone(),
            owner: OwnerClaim {
                token: session.owner.clone(),
                lease_expires_at: wall + chrono::Duration::seconds(30),
            },
        }
    }

    #[tokio::test]
    async fn confirmation_requires_the_whole_credential_and_fenced_owner() {
        let key = key(0);
        let (actor, _registration) = admitted_control_actor(identity(&key, 0), key.clone());
        let session = &actor.sessions[&key.scope()];
        let wall = Utc::now();
        assert!(
            matches!(fresh(session, wall).validate(session, wall), Ok(d) if d == Duration::from_secs(30))
        );

        let mut translated = fresh(session, wall);
        let delay = chrono::Duration::microseconds(719);
        translated.identity.credential_not_before -= delay;
        translated.identity.expires_at -= delay;
        assert!(translated.validate(session, wall).is_ok());
        let mut near_expiry = fresh(session, wall);
        let shift = near_expiry.identity.expires_at - wall - chrono::Duration::seconds(1);
        near_expiry.identity.credential_not_before -= shift;
        near_expiry.identity.expires_at -= shift;
        assert!(matches!(
            near_expiry.validate(session, wall),
            Err(Refusal::Revoked)
        ));

        let changes: [fn(&mut DeviceIdentity); 11] = [
            |d| d.tenant_id = uuid::Uuid::nil(),
            |d| d.device_id = uuid::Uuid::nil(),
            |d| d.owner_user_id = uuid::Uuid::nil(),
            |d| d.credential_id = uuid::Uuid::nil(),
            |d| d.spki_fingerprint.clear(),
            |d| d.device_version += 1,
            |d| d.credential_revoked_at = Some(Utc::now()),
            |d| d.device_active = false,
            |d| d.credential_active = false,
            |d| d.credential_not_before = d.expires_at,
            |d| d.expires_at -= chrono::Duration::seconds(1),
        ];
        for change in changes {
            let mut changed = fresh(session, wall);
            change(&mut changed.identity);
            assert!(matches!(
                changed.validate(session, wall),
                Err(Refusal::Revoked)
            ));
        }
        let mut expired = fresh(session, wall);
        expired.identity.expires_at = wall;
        assert!(matches!(
            expired.validate(session, wall),
            Err(Refusal::Revoked)
        ));

        let mut stale = fresh(session, wall);
        stale.owner.token.boot_id.push('x');
        assert!(matches!(
            stale.validate(session, wall),
            Err(Refusal::Fenced)
        ));
        let mut newer = fresh(session, wall);
        newer.identity.owner_epoch += 1;
        assert!(matches!(
            newer.validate(session, wall),
            Err(Refusal::Fenced)
        ));
        let mut short = fresh(session, wall);
        short.owner.lease_expires_at = wall + OWNER_LEASE_SAFETY_MARGIN_WALL;
        assert!(matches!(
            short.validate(session, wall),
            Err(Refusal::Fenced)
        ));
    }

    #[tokio::test]
    async fn group_and_rotation_stay_fenced_until_the_exact_confirmation() {
        let key = key(0);
        let (mut actor, _registration) = admitted_control_actor(identity(&key, 0), key.clone());
        let (tx, _rx) = mpsc::channel(2);
        let session = actor.session_mut(&key).unwrap();
        session.attach_data_for_test(tx);
        session.profile = RuntimeProfile::M2;
        let owner = session.owner.clone();
        assert_eq!(
            actor.http_group_availability(&owner),
            HttpGroupAvailability::Ready
        );
        let deadline = Instant::now() + RECHECK_LIMIT;
        actor.session_mut(&key).unwrap().lease_maintenance =
            LeaseMaintenance::RecheckingIdentity { deadline };
        let current = fresh(actor.session_for(&key).unwrap(), Utc::now());
        assert_eq!(
            actor.http_group_availability(&owner),
            HttpGroupAvailability::Offline
        );
        assert!(matches!(
            actor.start_rotation(&key, None, "policy_timer", None),
            RotationStart::Failed(AUTHORITY_UNAVAILABLE)
        ));
        actor.tick().await;
        assert_eq!(actor.maintenance_in_flight, 0);
        assert!(actor.maintenance_backlog.is_empty());
        actor
            .finish_idle_identity_recheck(key.clone(), deadline, Ok(current))
            .await;
        assert_eq!(actor.maintenance_in_flight, 0);
        assert_eq!(
            actor.http_group_availability(&owner),
            HttpGroupAvailability::Ready
        );
    }

    #[tokio::test]
    async fn a_late_success_cannot_restore_dispatch_with_or_without_a_prior_tick() {
        for tick in [false, true] {
            let key = key(0);
            let (mut actor, _registration) = admitted_control_actor(identity(&key, 0), key.clone());
            let deadline = Instant::now();
            let (tx, _rx) = mpsc::channel(2);
            let session = actor.session_mut(&key).unwrap();
            session.attach_data_for_test(tx);
            let current = fresh(session, Utc::now());
            session.lease_maintenance = LeaseMaintenance::RecheckingIdentity { deadline };
            if tick {
                actor.tick().await;
                assert!(actor.session_for(&key).is_none());
                assert_eq!(actor.maintenance_in_flight, 0);
            }
            actor
                .finish_idle_identity_recheck(key.clone(), deadline, Ok(current))
                .await;
            assert!(actor.session_for(&key).is_none());
            assert_eq!(actor.maintenance_in_flight, 0);
            assert_eq!(
                actor
                    .actor_load
                    .maintenance_authority_session_closures
                    .load(std::sync::atomic::Ordering::Relaxed),
                1
            );
        }
    }

    #[tokio::test]
    async fn a_lost_carrier_during_confirmation_cannot_start_recovery() {
        let key = key(0);
        let (mut actor, _registration) = admitted_control_actor(identity(&key, 0), key.clone());
        let (tx, _rx) = mpsc::channel(2);
        let session = actor.session_mut(&key).unwrap();
        session.attach_data_for_test(tx);
        session.profile = RuntimeProfile::M2;
        session.lease_maintenance = LeaseMaintenance::RecheckingIdentity {
            deadline: Instant::now() + RECHECK_LIMIT,
        };
        let mut carrier = CarrierKey {
            session: key.clone(),
            generation: session.generation,
            connection_id: session.connection_id.clone(),
        };
        carrier.generation += 1;
        actor.disconnect_data(carrier.clone()).await;
        assert!(actor.session_for(&key).is_some());
        carrier.generation -= 1;
        actor.disconnect_data(carrier).await;
        assert!(actor.session_for(&key).is_none());
        assert_eq!(
            actor.session_terminal_events.back().unwrap().reason,
            AUTHORITY_UNAVAILABLE
        );
    }
}
