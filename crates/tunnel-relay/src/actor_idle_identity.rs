//! An idle device whose lookup got no answer (too late, no connection, or a
//! Redis that still reads its data) is held, with all admission stopped, until
//! Redis answers or its confirmed lease is about to end. It has given its
//! maintenance slot back by then, so that renewals of busy devices have all of
//! them. There is no write or lease extension here.
//!
//! While Redis is silent, one group of held devices asks for all of them.
//! With the first answer the others follow, a group in each read, so that a
//! relay's worth of devices is confirmed in a fraction of a second: their
//! leases go on running (`Catalog::device_standings`).
//!
//! An idle session has no stream and gets none, so that it stays connected
//! gives a revoked device nothing. Ending it made it join again, which costs
//! a slow Redis more than the check (M6-C894).
//!
//! A session with streams is held as well (M6-C906). Its streams go on as far
//! as the permissions that Redis gave, and then the relay ends them itself
//! (`end_streams_without_permission`). That needs a catalog with a device
//! change number, by which the relay notices the silence. A rotation that
//! falls due meanwhile waits: it starts after the hold.

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use tunnel_catalog::{
    CatalogError, DeviceIdentity, DeviceQuery, DeviceStanding, MAX_DEVICE_STANDINGS, OwnerClaim,
    SharedCatalog,
};

use super::{
    AUTHORITY_UNAVAILABLE, Command, DeviceScope, DeviceSession, HttpMaintenanceScope, LeaseEvent,
    LeaseMaintenance, MaintenanceAuthorityCategory, MaintenanceAuthorityFailure,
    MaintenanceAuthorityOperation, OWNER_LEASE_SAFETY_MARGIN, OWNER_LEASE_SAFETY_MARGIN_WALL,
    RelayActor, SessionKey, send_background_command,
};

/// The limit of one read.
const RECHECK_LIMIT: Duration = Duration::from_secs(2);
/// Between two reads of a group without an answer: at first, and at most. It
/// doubles, and a quarter of it is up to chance.
const RECHECK_PAUSE: Duration = Duration::from_millis(100);
const LONGEST_PAUSE: Duration = Duration::from_millis(500);
/// Groups under way at once when Redis answers.
const GROUPS_IN_FLIGHT: usize = 8;

/// The held devices, and who asks for them.
#[derive(Debug, Default)]
pub(super) struct HeldChecks {
    /// Those that no group has taken, the first to end first.
    waiting: BTreeMap<(Instant, DeviceScope), SessionKey>,
    in_flight: usize,
    /// Redis answered the last group. Until it does, one group is enough.
    answering: bool,
}

#[derive(Debug)]
pub(crate) struct HeldDevice {
    pub(super) key: SessionKey,
    /// When its hold ends without an answer, which also names the hold.
    pub(super) deadline: Instant,
    query: DeviceQuery,
}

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
/// One result for each device of a group, or the error of all.
pub(super) type GroupRead =
    Result<Vec<Result<DeviceStanding, CatalogError>>, MaintenanceAuthorityFailure>;

/// Read the group until Redis answers, or the last of its holds is about to
/// end. Only silence is worth another read.
async fn read_group(catalog: &SharedCatalog, group: &[HeldDevice]) -> GroupRead {
    let queries: Vec<_> = group.iter().map(|device| device.query.clone()).collect();
    let last = group.iter().map(|device| device.deadline).max();
    let last = last.unwrap_or_else(Instant::now);
    let mut pause = RECHECK_PAUSE;
    loop {
        let started = Instant::now();
        let limit = last.min(started + RECHECK_LIMIT);
        let read = catalog.device_standings(&queries, Utc::now());
        let failure = match tokio::time::timeout_at(limit.into(), read).await {
            Ok(Ok(standings)) => return Ok(standings),
            Ok(Err(error)) => MaintenanceAuthorityFailure::from_catalog(
                MaintenanceAuthorityOperation::ResolveDevice,
                &error,
                started.elapsed(),
            ),
            Err(_) => timed_out(started.elapsed()),
        };
        let chance = f64::from(uuid::Uuid::new_v4().as_bytes()[0]) / 1_024.0;
        let next = pause.mul_f64(0.75 + chance);
        if !failure.category.is_silence() || Instant::now() + next >= last {
            return Err(failure);
        }
        tokio::time::sleep(next).await;
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
}

fn timed_out(elapsed: Duration) -> MaintenanceAuthorityFailure {
    MaintenanceAuthorityFailure {
        operation: MaintenanceAuthorityOperation::ResolveDevice,
        category: MaintenanceAuthorityCategory::Timeout,
        elapsed_ms: elapsed.as_millis().min(u128::from(u64::MAX)) as u64,
        unknown_cause: None,
    }
}

fn confirmation(standing: Result<DeviceStanding, CatalogError>) -> ReadResult {
    let standing = standing.map_err(|error| {
        Refusal::Unavailable(MaintenanceAuthorityFailure::from_catalog(
            MaintenanceAuthorityOperation::ResolveDevice,
            &error,
            Duration::ZERO,
        ))
    })?;
    Ok(Confirmation {
        identity: standing.identity.ok_or(Refusal::Revoked)?,
        owner: standing.owner.ok_or(Refusal::Fenced)?,
    })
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
            && (session.only_authority_or_rotation_due()
                || self.device_watch.notices_silence()
                    && session.only_authority_streams_or_rotation_due())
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
    /// before its lease or its credential ends.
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
        // Strictly before both.
        deadline
            .checked_sub(Duration::from_millis(1))
            .unwrap_or(now)
            .max(now)
    }

    /// Called for an ordinary round, which has returned its slot already. If
    /// the round's renewal was sent and lost its answer, the read tells the
    /// lease that it left.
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
        let session = self.session_mut(key).expect("checked session");
        if session
            .lease_maintenance
            .on_event(LeaseEvent::RecheckIdentity { deadline })
            .is_err()
        {
            return false;
        }
        self.actor_load.record_maintenance_identity_lookup_error(
            failure.category == MaintenanceAuthorityCategory::Timeout,
        );
        let place = (deadline, key.scope());
        self.held_checks.waiting.insert(place, key.clone());
        self.pump_held_checks();
        true
    }

    /// One group while Redis is silent, and more when it answers.
    fn pump_held_checks(&mut self) {
        while self.held_checks.in_flight
            < if self.held_checks.answering {
                GROUPS_IN_FLIGHT
            } else {
                1
            }
        {
            let group = self.next_held_group();
            if group.is_empty() {
                break;
            }
            self.held_checks.in_flight += 1;
            let catalog = self.catalog.clone();
            let command_tx = self.command_tx.clone();
            let ends = self.options.shutdown.clone();
            self.spawn_background(async move {
                let read = read_group(&catalog, &group);
                let Some(read) = ends.run_until_cancelled(read).await else {
                    return;
                };
                let command = Command::HeldDevicesRead {
                    group,
                    read: Box::new(read),
                };
                send_background_command(&ends, &command_tx, command).await;
            });
        }
        if self.held_checks.in_flight == 0 {
            self.held_checks.answering = false;
        }
    }

    /// The next devices to end that are still held.
    fn next_held_group(&mut self) -> Vec<HeldDevice> {
        let mut group = Vec::new();
        while group.len() < MAX_DEVICE_STANDINGS
            && let Some(((deadline, _), key)) = self.held_checks.waiting.pop_first()
        {
            if let Some(session) = self.session_for(&key)
                && session.lease_maintenance.identity_recheck_deadline() == Some(deadline)
            {
                let query = DeviceQuery {
                    tenant_id: key.tenant_id,
                    device_id: key.device_id,
                    spki_fingerprint: session.identity.spki_fingerprint.clone(),
                };
                group.push(HeldDevice {
                    key,
                    deadline,
                    query,
                });
            }
        }
        group
    }

    pub(super) async fn finish_held_devices_read(
        &mut self,
        group: Vec<HeldDevice>,
        read: GroupRead,
    ) {
        let checks = &mut self.held_checks;
        checks.in_flight = checks.in_flight.saturating_sub(1);
        checks.answering = !matches!(&read, Err(failure) if failure.category.is_silence());
        // The others do not wait until these are dealt with.
        self.pump_held_checks();
        let mut standings = read.map(Vec::into_iter);
        for HeldDevice { key, deadline, .. } in group {
            let read = match &mut standings {
                Ok(rows) => rows.next().map_or_else(
                    || Err(Refusal::Unavailable(timed_out(Duration::ZERO))),
                    confirmation,
                ),
                Err(failure) => Err(Refusal::Unavailable(*failure)),
            };
            let scope = key.scope();
            self.finish_idle_identity_recheck(key, deadline, read).await;
            self.after_command_http_maintenance(HttpMaintenanceScope::Session(scope))
                .await;
        }
        self.pump_maintenance();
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
