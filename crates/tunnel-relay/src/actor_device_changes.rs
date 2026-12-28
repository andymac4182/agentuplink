//! One small read for the whole relay in place of a read for each idle device
//! (M6-C900).
//!
//! Every half-second round asks the catalog for its device change number
//! ([`tunnel_catalog::Catalog::device_changes`]). A session whose device was
//! read once and matched is *settled*, and is not read again while the number
//! says that no known device changed. When it moves, the devices that the
//! answer names are read at once, before anything else. If it does not name
//! them all, every session is unsettled, and they take turns as they did before
//! there was a number: a quarter of them in each round, the first with the
//! answer. So the last is read at most three rounds after the answer, and two
//! seconds after the change, as before.
//!
//! Nothing here depends on a message that could be lost, and nothing is taken
//! for true when the catalog does not answer. A session is unsettled, and read
//! in turn as if there were no number, when
//!
//! * the last answer was asked for more than [`FRESH`] ago,
//! * the credential that was read runs out,
//! * its own read is [`READ_AGAIN`] old, for a record that something other
//!   than the catalog's writers changed.
//!
//! So a revoked device's session ends at the first round after the change that
//! gets an answer. A device's record is always asked for after the number that
//! it is settled under, so a change between the two is found by the read
//! itself, and one after it moves the next number.

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use tunnel_catalog::{CatalogError, DeviceChangeMark, DeviceChanges, DeviceIdentity};
use uuid::Uuid;

use super::{
    Command, DeviceScope, MaintenanceEpochKey, RelayActor, SessionKey, maintenance_recheck_target,
    send_background_command,
};

/// How long an answer holds, from when it was asked for: two rounds and a
/// little more.
const FRESH: Duration = Duration::from_millis(1_250);
/// How old the read of a device may be, and what chance adds to that, so that
/// devices that came together are not read together.
const READ_AGAIN: Duration = Duration::from_secs(45);
const READ_AGAIN_SPREAD: Duration = Duration::from_secs(30);
pub(super) type Answer = Result<Option<DeviceChanges>, CatalogError>;

/// What the relay knows of the number.
#[derive(Debug, Default)]
pub(super) struct DeviceWatch {
    last: Option<DeviceChangeMark>,
    /// When the last answer that left nothing to read was asked for.
    answered: Option<Instant>,
    asking: bool,
    /// Which sessions are settled: those of the present era.
    era: u64,
    /// How many devices this round has taken for a read in their turn.
    pub(super) taken: usize,
}

/// Where things stood when a session's device was asked for. The answer
/// settles it only if nothing unsettled it since.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ReadUnder {
    era: u64,
    unsettled: u64,
}

/// A session's part.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Settled {
    /// The era in which the device was read and matched, and until when that
    /// read holds.
    read: Option<(u64, Instant, DateTime<Utc>)>,
    /// How often it was unsettled by name.
    unsettled: u64,
    /// Of the maintenance round under way.
    asked: ReadUnder,
}

impl DeviceWatch {
    fn begin_poll(&mut self, has_sessions: bool, tracks_group_restart: bool) -> bool {
        if self.asking || !(has_sessions || tracks_group_restart) {
            return false;
        }
        self.asking = true;
        true
    }

    fn is_fresh(&self, now: Instant) -> bool {
        self.answered
            .is_some_and(|asked| now.saturating_duration_since(asked) < FRESH)
    }

    /// Whether Redis fell silent: it has answered with a number, and the last
    /// answer is too old. Never true of a catalog that has no number.
    pub(super) fn is_silent(&self, now: Instant) -> bool {
        self.last.is_some() && !self.is_fresh(now)
    }

    /// Whether this relay would notice silence.
    pub(super) fn notices_silence(&self) -> bool {
        self.last.is_some()
    }

    /// The only place that decides what an answer unsettles: the devices that
    /// this returns, or with `None` all of them, in a new era.
    fn observe(&mut self, changes: DeviceChanges, asked: Instant) -> Option<Vec<(Uuid, Uuid)>> {
        if !changes.more {
            self.answered = Some(asked);
        }
        self.last = Some(changes.mark);
        if changes.devices.is_none() {
            // Also with the first answer: a read under way may be from before
            // it.
            self.era += 1;
        }
        changes.devices
    }

    fn read_under(&self, session: &Settled) -> ReadUnder {
        ReadUnder {
            era: self.era,
            unsettled: session.unsettled,
        }
    }

    /// The session's device is about to be read.
    pub(super) fn ask(&self, session: &mut Settled) {
        session.asked = self.read_under(session);
    }

    /// Whether the session's device needs no read now.
    pub(super) fn is_settled(&self, session: &Settled, now: Instant, wall: DateTime<Utc>) -> bool {
        self.is_fresh(now)
            && session.read.is_some_and(|(era, until, expires)| {
                era == self.era && now < until && wall < expires
            })
    }

    /// The device that [`Self::ask`] was called for is what the session was
    /// admitted with.
    pub(super) fn settle(&self, session: &mut Settled, device: &DeviceIdentity) {
        if self.read_under(session) == session.asked && self.last.is_some() {
            let chance = f64::from(Uuid::new_v4().as_bytes()[0]) / 256.0;
            let until = Instant::now() + READ_AGAIN + READ_AGAIN_SPREAD.mul_f64(chance);
            session.read = Some((self.era, until, device.expires_at));
        }
    }
}

impl Settled {
    pub(super) fn unsettle(&mut self) {
        self.read = None;
        self.unsettled += 1;
    }
}

impl RelayActor {
    /// Ask for the number, unless an answer is still due.  Once in a round.
    pub(super) fn ask_for_device_changes(&mut self) {
        // Only a relay that opted into group restart maintains the
        // generation floor while idle. Ordinary and embedded relays do
        // no extra polling.
        if !self.device_watch.begin_poll(
            !self.sessions.is_empty(),
            self.catalog.tracks_group_restart(),
        ) {
            return;
        }
        let after = self.device_watch.last.clone();
        let catalog = self.catalog.clone();
        let command_tx = self.command_tx.clone();
        let cancel = self.options.shutdown.clone();
        self.spawn_background(async move {
            let asked = Instant::now();
            let answer = Box::new(catalog.device_changes(after.as_ref()).await);
            let command = Command::DeviceChanges { asked, answer };
            send_background_command(&cancel, &command_tx, command).await;
        });
    }

    /// An error changes nothing here: the last answer runs out, and then every
    /// session's device is read, or found to be unreadable, by itself.
    pub(super) fn finish_device_changes(&mut self, asked: Instant, answer: Answer) {
        self.device_watch.asking = false;
        let Ok(Some(changes)) = answer else {
            return;
        };
        let more = changes.more;
        let now = Instant::now();
        let Some(devices) = self.device_watch.observe(changes, asked) else {
            self.recheck_from_now();
            return;
        };
        let capacity = self.maintenance_backlog_capacity();
        for (tenant_id, device_id) in devices {
            let scope = DeviceScope {
                tenant_id,
                device_id,
            };
            let Some(session) = self.sessions.get_mut(&scope) else {
                continue;
            };
            session.settled.unsettle();
            let key: SessionKey = session.key.clone();
            // Before renewals in their own time, which start at a third of
            // the lease, and after any that is late.
            let first = now
                .checked_sub(self.options.owner_lease / 2)
                .map_or(session.last_lease_renewal, |due| {
                    due.min(session.last_lease_renewal)
                });
            self.maintenance_backlog.enqueue_due(key, first, capacity);
        }
        if more {
            self.ask_for_device_changes();
        }
        self.pump_maintenance();
    }

    /// Any device may have changed: a quarter starts now and not with the next
    /// round, so that this and three more rounds read all. If the round took a
    /// whole quarter already, that was asked for after the change, and counts.
    fn recheck_from_now(&mut self) {
        let rechecks: Vec<_> = self
            .sessions
            .values()
            .filter(|session| {
                let lease = &session.lease_maintenance;
                !lease.is_in_flight()
                    && !lease.is_outcome_unknown()
                    && lease.identity_recheck_deadline().is_none()
            })
            .map(|session| MaintenanceEpochKey {
                scope: session.key.scope(),
                last_lease_renewal: session.last_lease_renewal,
                owner_write_unknown: false,
                settled: false,
            })
            .collect();
        let quarter = maintenance_recheck_target(self.sessions.len(), rechecks.len());
        if self.device_watch.taken < quarter {
            self.start_rechecks(rechecks, quarter, true);
        }
        self.pump_maintenance();
    }
}

#[cfg(test)]
mod tests {
    use super::super::fleet_maintenance_tests::{identity, key};
    use super::*;

    #[test]
    fn only_opted_in_group_members_poll_while_idle_and_never_overlap() {
        for (sessions, opted_in, expected) in [
            (false, false, false),
            (false, true, true),
            (true, false, true),
            (true, true, true),
        ] {
            let mut watch = DeviceWatch::default();
            assert_eq!(watch.begin_poll(sessions, opted_in), expected);
            assert_eq!(watch.asking, expected);
            assert!(!watch.begin_poll(sessions, opted_in));
        }
    }

    /// An answer that names some devices, or says that it may be any.
    fn answer(number: u64, devices: Option<&[u128]>) -> DeviceChanges {
        DeviceChanges {
            mark: DeviceChangeMark {
                redis_run: "run".into(),
                number,
            },
            devices: devices.map(|devices| devices.iter().map(|&id| device(id)).collect()),
            more: false,
        }
    }

    fn device(index: u128) -> (Uuid, Uuid) {
        (Uuid::from_u128(1), Uuid::from_u128(index))
    }

    fn observe(watch: &mut DeviceWatch, changes: DeviceChanges) -> Option<Vec<(Uuid, Uuid)>> {
        watch.observe(changes, Instant::now())
    }

    #[test]
    fn an_answer_unsettles_the_devices_it_names_or_all() {
        let mut watch = DeviceWatch::default();
        assert_eq!(observe(&mut watch, answer(5, None)), None);
        assert_eq!(observe(&mut watch, answer(5, Some(&[]))), Some(vec![]));
        assert_eq!(watch.era, 1, "a read from before the first answer");
        let named = observe(&mut watch, answer(7, Some(&[2, 1])));
        assert_eq!(named, Some(vec![device(2), device(1)]));
        assert_eq!(watch.era, 1);
        assert_eq!(observe(&mut watch, answer(9, None)), None);
        assert_eq!(watch.era, 2);
        assert_eq!(watch.last.as_ref().unwrap().number, 9);
    }

    #[test]
    fn an_answer_with_more_to_come_is_not_the_last_word() {
        let mut watch = DeviceWatch::default();
        let start = Instant::now();
        let mut part = answer(300, Some(&[1]));
        watch.observe(answer(1, None), start);
        assert!(watch.is_fresh(start));
        let later = start + FRESH;
        part.more = true;
        watch.observe(part.clone(), later);
        assert!(!watch.is_fresh(later));
        part.more = false;
        watch.observe(part, later);
        assert!(watch.is_fresh(later));
        // One that took too long says nothing of now.
        watch.observe(answer(300, Some(&[])), later);
        assert!(!watch.is_fresh(later + FRESH));
    }

    #[test]
    fn a_session_is_settled_only_by_a_read_that_nothing_overtook() {
        let device = identity(&key(1), 1);
        let (now, wall) = (Instant::now(), Utc::now());
        let mut watch = DeviceWatch::default();
        let mut session = Settled::default();
        // No answer yet: no read settles anything.
        watch.ask(&mut session);
        watch.settle(&mut session, &device);
        assert!(!watch.is_settled(&session, now, wall));

        observe(&mut watch, answer(1, None));
        watch.ask(&mut session);
        assert!(!watch.is_settled(&session, now, wall));
        watch.settle(&mut session, &device);
        assert!(watch.is_settled(&session, now, wall));
        // It runs out with the answer, the credential and its own age.
        assert!(!watch.is_settled(&session, now + FRESH * 2, wall));
        assert!(!watch.is_settled(&session, now, device.expires_at));
        let late = now + READ_AGAIN + READ_AGAIN_SPREAD + Duration::from_secs(1);
        watch.answered = Some(late);
        assert!(!watch.is_settled(&session, late, wall));
        watch.answered = Some(now);

        // The device changes while it is read.
        watch.ask(&mut session);
        session.unsettle();
        assert!(!watch.is_settled(&session, now, wall));
        watch.settle(&mut session, &device);
        assert!(!watch.is_settled(&session, now, wall));
        // Any may have changed while it is read.
        watch.ask(&mut session);
        observe(&mut watch, answer(5, None));
        watch.settle(&mut session, &device);
        assert!(!watch.is_settled(&session, now, wall));
        watch.ask(&mut session);
        watch.settle(&mut session, &device);
        assert!(watch.is_settled(&session, now, wall));
    }
}
