//! Opt-in relay_groups observation, in the same actor turn as the ordinary
//! connected count. No HTTP stream, queue, grant or reservation is consulted.

use std::time::{Duration, Instant};

use super::{DeviceSession, OWNER_LEASE_SAFETY_MARGIN, RelayActor, RotationPhase};

pub(super) struct Sample {
    at: Instant,
    safe_lease: Duration,
    fenced: bool,
    pub(super) usable: u64,
}

impl Sample {
    pub(super) fn for_process(actor: &RelayActor) -> Option<Self> {
        std::env::var("TUNNEL_RELAY_SHARD_SAMPLES")
            .is_ok_and(|mode| mode == "1")
            .then(|| Self::new(actor))
    }

    fn new(actor: &RelayActor) -> Self {
        Self {
            at: Instant::now(),
            safe_lease: actor
                .options
                .owner_lease
                .saturating_sub(OWNER_LEASE_SAFETY_MARGIN),
            fenced: actor.node_fence.is_fenced(),
            usable: 0,
        }
    }

    pub(super) fn record(&mut self, session: &DeviceSession) {
        // Keep the session-level exclusions of http_group_availability,
        // without its HTTP-specific full/hold decision. An attached writer
        // may already be leaving, or may belong to a previous generation.
        let usable = !self.fenced
            && !session.closed
            && session.told_ready
            && session.profile.supports_rotation()
            && session.owner_fencing.is_settled()
            && !session.lease_maintenance.blocks_admission()
            && self
                .at
                .saturating_duration_since(session.last_lease_renewal)
                < self.safe_lease
            && session.identity.tenant_id == session.owner.tenant_id
            && session.identity.device_id == session.owner.device_id
            && session.key.tenant_id == session.owner.tenant_id
            && session.key.device_id == session.owner.device_id
            && session.key.session_id == session.owner.session_id
            && session.key.epoch == session.owner.epoch
            && !session.control_tx.is_closed()
            && session
                .active_carrier
                .as_ref()
                .is_some_and(|carrier| carrier.accepts_open_for(session))
            && session.rotation.as_ref().is_none_or(|rotation| {
                rotation.state.phase() == RotationPhase::Active
                    && rotation.candidate.is_none()
                    && rotation.recovery.is_none()
                    && rotation.pending_recovery.is_none()
                    && !rotation.owes_final_aborted()
            });
        self.usable += u64::from(usable);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::actor::{LeaseMaintenance, stream_identity_tests::actor_with_a_rotation_due};

    fn count(actor: &RelayActor) -> u64 {
        let mut sample = Sample::new(actor);
        for session in actor.sessions.values() {
            sample.record(session);
        }
        sample.usable
    }

    #[tokio::test]
    async fn identity_recheck_blocks_a_connected_session_without_an_unknown_write() {
        let (mut actor, _control, key, _data) =
            actor_with_a_rotation_due("shard-identity", 1_000, 2_000).await;
        assert_eq!(count(&actor), 1);
        let session = actor.sessions.get_mut(&key.scope()).unwrap();
        session.lease_maintenance = LeaseMaintenance::RecheckingIdentity {
            deadline: Instant::now() + Duration::from_secs(1),
        };
        assert!(!session.lease_maintenance.is_outcome_unknown());
        assert_eq!(session.attached_sockets(), 2);
        assert_eq!(count(&actor), 0);
        actor
            .sessions
            .get_mut(&key.scope())
            .unwrap()
            .lease_maintenance = LeaseMaintenance::RoundInFlight;
        assert_eq!(count(&actor), 1);
    }

    #[tokio::test]
    async fn closing_or_closed_writers_do_not_count_while_still_attached() {
        let (actor, _control, key, data) =
            actor_with_a_rotation_due("shard-writer", 1_000, 2_000).await;
        let session = &actor.sessions[&key.scope()];
        let writer = session.active_carrier.as_ref().unwrap();
        assert_eq!(count(&actor), 1);
        writer.disconnecting.store(true, Ordering::Release);
        assert!(!writer.tx.is_closed());
        assert_eq!(count(&actor), 0);
        writer.disconnecting.store(false, Ordering::Release);
        drop(data);
        assert_eq!(session.attached_sockets(), 2);
        assert_eq!(count(&actor), 0);
    }

    #[tokio::test]
    async fn a_closed_control_writer_also_excludes_a_connected_session() {
        let (actor, control, key, _data) =
            actor_with_a_rotation_due("shard-control", 1_000, 2_000).await;
        assert_eq!(count(&actor), 1);
        drop(control);
        assert_eq!(actor.sessions[&key.scope()].attached_sockets(), 2);
        assert_eq!(count(&actor), 0);
    }

    #[tokio::test]
    async fn stale_generation_and_expired_lease_are_not_usable() {
        let (mut actor, _control, key, _data) =
            actor_with_a_rotation_due("shard-stale", 1_000, 2_000).await;
        let mut sample = Sample::new(&actor);
        let session = actor.sessions.get_mut(&key.scope()).unwrap();
        sample.at = session.last_lease_renewal + sample.safe_lease;
        sample.record(session);
        assert_eq!(sample.usable, 0);
        session.generation += 1;
        assert_eq!(count(&actor), 0);
    }
}
