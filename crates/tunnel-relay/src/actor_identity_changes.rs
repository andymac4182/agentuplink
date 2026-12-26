//! Learn from the catalog's log which devices were revoked, in place of asking
//! about a quarter of all of them every half second.
//!
//! The log is a hint.  Ownership and authorization stay with the round that
//! renews each lease and reads each identity every ten seconds.  Whenever the
//! log can't be trusted, the sweep goes on as without it.
use std::time::{Duration, Instant};

use chrono::Utc;
use tunnel_catalog::{CatalogError, IdentityChanges};

use super::{Command, DeviceScope, DeviceSession, RelayActor, send_background_command};
use crate::config::IdentityChecks;

/// The part of a lease that a check out of turn counts as having waited.  That
/// is ahead of renewals in their own time, which start at a third, and behind
/// any that is late: many devices that join at once must not keep a renewal
/// waiting until its lease ends.
fn out_of_turn(owner_lease: Duration) -> Duration {
    owner_lease / 2
}

/// How long a read of the log counts for what was not in it.
const TRUSTED: Duration = Duration::from_secs(3);

#[derive(Debug, Default)]
pub(super) struct IdentityLog {
    /// The authority's clock at the last read.
    after: Option<u64>,
    reading: bool,
    trusted_until: Option<Instant>,
    /// Until then a change may be known to nobody: everyone is swept.
    sweep_until: Option<Instant>,
}

impl IdentityLog {
    /// Whether the devices that are not in the log need no extra check.
    fn covers_everyone(&self, now: Instant) -> bool {
        self.trusted_until.is_some_and(|until| now < until)
            && self.sweep_until.is_none_or(|until| now >= until)
    }

    /// `rounds` is how long it takes until every lease was renewed once.
    fn read(
        &mut self,
        started: Instant,
        now: Instant,
        rounds: Duration,
        changes: Result<IdentityChanges, CatalogError>,
    ) -> Vec<DeviceScope> {
        self.reading = false;
        // The next read starts where the last good one did.
        let Ok(changes) = changes else {
            return Vec::new();
        };
        self.after = Some(changes.read_at);
        self.trusted_until = Some(started + TRUSTED);
        let Some(devices) = changes.devices else {
            self.sweep_until = Some(now + rounds);
            return Vec::new();
        };
        devices
            .into_iter()
            .map(|(tenant_id, device_id)| DeviceScope {
                tenant_id,
                device_id,
            })
            .collect()
    }
}

impl RelayActor {
    pub(super) fn reads_identity_log(&self) -> bool {
        self.options.limits.identity_checks == IdentityChecks::OnChange
    }

    /// Whether the sweep can be left out of this tick.
    pub(super) fn identity_log_covers_everyone(&self) -> bool {
        self.reads_identity_log() && self.identity_log.covers_everyone(Instant::now())
    }

    /// When a session's next round counts as having been due, if it can't
    /// wait: the log named its device, it is new, or its credential ended.
    pub(super) fn identity_check_due(
        &self,
        session: &DeviceSession,
        now: Instant,
    ) -> Option<Instant> {
        let due = session.check_identity_now
            || self.reads_identity_log() && session.identity.expires_at <= Utc::now();
        due.then(|| now.checked_sub(out_of_turn(self.options.owner_lease)))
            .flatten()
            // One that is late for its renewal keeps its older place.
            .map(|due| due.min(session.last_lease_renewal))
    }

    pub(super) fn read_identity_log(&mut self) {
        if !self.reads_identity_log() || self.sessions.is_empty() || self.identity_log.reading {
            return;
        }
        self.identity_log.reading = true;
        let after = self.identity_log.after;
        let catalog = self.catalog.clone();
        let command_tx = self.command_tx.clone();
        let cancel = self.options.shutdown.clone();
        self.spawn_background(async move {
            let started = Instant::now();
            let changes = catalog.identity_changes(after).await;
            let command = Command::IdentityLogRead { started, changes };
            send_background_command(&cancel, &command_tx, command).await;
        });
    }

    pub(super) fn finish_identity_log_read(
        &mut self,
        started: Instant,
        changes: Result<IdentityChanges, CatalogError>,
    ) {
        let now = Instant::now();
        let rounds = self.options.owner_lease / 3 + TRUSTED;
        let changed = self.identity_log.read(started, now, rounds, changes);
        let capacity = self.maintenance_backlog_capacity();
        for scope in changed {
            let Some(session) = self.sessions.get_mut(&scope) else {
                continue;
            };
            // It stays set while a round that may have read too early is out.
            session.check_identity_now = true;
            let (key, renewed) = (session.key.clone(), session.last_lease_renewal);
            let due = now
                .checked_sub(out_of_turn(self.options.owner_lease))
                .map_or(renewed, |due| due.min(renewed));
            self.maintenance_backlog.enqueue_due(key, due, capacity);
        }
        self.pump_maintenance();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    const ROUNDS: Duration = Duration::from_secs(13);

    fn found(read_at: u64, devices: Option<Vec<u128>>) -> Result<IdentityChanges, CatalogError> {
        let devices = devices.map(|devices| {
            let device = |id| (Uuid::from_u128(1), Uuid::from_u128(id));
            devices.into_iter().map(device).collect()
        });
        Ok(IdentityChanges { read_at, devices })
    }

    #[test]
    fn the_sweep_stops_only_while_the_log_is_read_and_complete() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut log = IdentityLog::default();
        assert!(!log.covers_everyone(start));

        // The first read knows nothing of before.  Everyone is asked once.
        assert!(log.read(start, start, ROUNDS, found(7, None)).is_empty());
        assert_eq!(log.after, Some(7));
        assert!(!log.covers_everyone(at(1)));
        assert!(
            log.read(at(12), at(12), ROUNDS, found(8, Some(vec![])))
                .is_empty()
        );
        assert!(!log.covers_everyone(at(12)));
        assert!(log.covers_everyone(at(13)));

        let changed = log.read(at(13), at(14), ROUNDS, found(9, Some(vec![5])));
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].device_id, Uuid::from_u128(5));
        assert!(log.covers_everyone(at(15)));

        // A failed read moves nothing on, and soon the sweep is back.
        let failed = Err(CatalogError::InvalidInput("the read failed"));
        assert!(log.read(at(15), at(15), ROUNDS, failed).is_empty());
        assert_eq!(log.after, Some(9));
        assert!(!log.covers_everyone(at(16)));

        // So it is when there were more changes than an answer holds.
        assert!(log.read(at(17), at(17), ROUNDS, found(10, None)).is_empty());
        assert!(!log.covers_everyone(at(18)));
    }
}
