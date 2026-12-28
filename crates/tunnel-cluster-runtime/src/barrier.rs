//! One-shot deterministic fixture barriers shared across relay admission seams.

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::time::timeout;
use uuid::Uuid;

use crate::routing::OwnerRoute;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BarrierPhase {
    Idle = 0,
    Armed = 1,
    Held = 2,
    Released = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BarrierEvent {
    /// The fixture selects the one request to intercept.
    Arm,
    /// The selected handler reached the seam.
    Hit,
    /// The fixture (or the handler's own bounded fallback) lets it go.
    Release,
}

impl BarrierPhase {
    const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Idle,
            1 => Self::Armed,
            2 => Self::Held,
            _ => Self::Released,
        }
    }

    /// The transition table.  `None` is a refused event: a second arm, a hit
    /// on a barrier that is not armed, or a release with nothing to release.
    #[must_use]
    pub const fn on_event(self, event: BarrierEvent) -> Option<Self> {
        match (self, event) {
            (Self::Idle, BarrierEvent::Arm) => Some(Self::Armed),
            (Self::Armed, BarrierEvent::Hit) => Some(Self::Held),
            (Self::Armed | Self::Held, BarrierEvent::Release) => Some(Self::Released),
            _ => None,
        }
    }
}

/// The shared state of one one-shot barrier.
#[derive(Debug)]
pub struct BarrierCore {
    phase: AtomicU8,
    hits: AtomicU64,
    reached: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl Default for BarrierCore {
    fn default() -> Self {
        Self::new()
    }
}

impl BarrierCore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            phase: AtomicU8::new(BarrierPhase::Idle as u8),
            hits: AtomicU64::new(0),
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        }
    }

    #[must_use]
    pub fn phase(&self) -> BarrierPhase {
        BarrierPhase::from_u8(self.phase.load(Ordering::Acquire))
    }

    /// Apply `event`: the only place the phase changes.  Returns the phase
    /// entered, or the phase that refused the event.
    pub fn apply(&self, event: BarrierEvent) -> Result<BarrierPhase, BarrierPhase> {
        let mut current = self.phase();
        loop {
            let next = current.on_event(event).ok_or(current)?;
            match self.phase.compare_exchange(
                current as u8,
                next as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next),
                Err(observed) => current = BarrierPhase::from_u8(observed),
            }
        }
    }

    pub fn arm(&self) -> bool {
        self.apply(BarrierEvent::Arm).is_ok()
    }

    /// The release is sticky, so a cancellation/reordering race cannot strand
    /// the handler.
    pub fn release(&self) {
        if self.apply(BarrierEvent::Release).is_ok() {
            self.reached.notify_waiters();
            self.release.notify_waiters();
        }
    }

    #[must_use]
    pub fn hit_count(&self) -> u64 {
        self.hits.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn is_held(&self) -> bool {
        self.phase() == BarrierPhase::Held
    }

    /// Returns once the seam was hit or the barrier was released, whichever
    /// comes first.  The caller tells the two apart with `hit_count`.
    pub async fn wait_reached(&self) {
        loop {
            if self.reached_or_released() {
                return;
            }
            let notified = self.reached.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.reached_or_released() {
                return;
            }
            notified.await;
        }
    }

    fn reached_or_released(&self) -> bool {
        self.hit_count() != 0 || self.phase() == BarrierPhase::Released
    }

    /// Count the hit and tell the fixture the seam was reached.
    pub fn mark_reached(&self) {
        self.hits.fetch_add(1, Ordering::AcqRel);
        self.reached.notify_waiters();
    }

    /// Hold until released.  Returns `false` if `budget` ran out first, in
    /// which case the barrier released itself: a bounded fallback prevents a
    /// fixture bug or shutdown race from holding a handler forever.
    pub async fn wait_released(&self, budget: Duration) -> bool {
        let notified = self.release.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.phase() != BarrierPhase::Released
            && timeout(budget, notified.as_mut()).await.is_err()
        {
            self.release();
            return false;
        }
        true
    }

    /// The pass-through hold shared by the consumer-upgrade and
    /// control-attach barriers: a barrier that is not armed is not a barrier.
    pub async fn hold_if_armed(&self, budget: Duration) {
        if self.apply(BarrierEvent::Hit).is_err() {
            return;
        }
        self.mark_reached();
        self.wait_released(budget).await;
    }
}

/// Exact identity selected by the authenticated public request before the
/// remote H3 admission attempt. This is payload-free and includes the full
/// owner fencing token, so a fixture cannot release a different request or
/// route after a planned drain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerAdmissionScope {
    tenant_id: Uuid,
    device_id: Uuid,
    service_id: Uuid,
    deployment_incarnation: String,
    node_id: String,
    boot_id: String,
    session_id: String,
    epoch: u64,
}

impl PeerAdmissionScope {
    #[must_use]
    pub fn for_owner(owner: &tunnel_catalog::OwnerToken, service_id: Uuid) -> Self {
        Self {
            tenant_id: owner.tenant_id,
            device_id: owner.device_id,
            service_id,
            deployment_incarnation: owner.deployment_incarnation.clone(),
            node_id: owner.node_id.clone(),
            boot_id: owner.boot_id.clone(),
            session_id: owner.session_id.clone(),
            epoch: owner.epoch,
        }
    }

    #[must_use]
    pub fn from_route(route: &OwnerRoute, service_id: Uuid) -> Option<Self> {
        match route {
            OwnerRoute::Remote { owner, .. } => Some(Self::for_owner(&owner.token, service_id)),
            OwnerRoute::Local { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerAdmissionBarrierError {
    ScopeMismatch,
    ReleasedBeforeHit,
    TimedOut,
}

/// One-shot fixture seam immediately after public authentication, readiness,
/// and owner-route resolution, but before the remote HTTP/3 admission call.
/// It is disabled unless explicitly armed by a harness fixture and carries no
/// request payload or credential material.
#[derive(Clone, Debug)]
pub struct PeerAdmissionBarrier {
    state: Arc<PeerAdmissionBarrierState>,
}

#[derive(Debug)]
struct PeerAdmissionBarrierState {
    core: BarrierCore,
    /// The scope the barrier was armed with.  It is written exactly once, by
    /// the arm that then takes the barrier out of `Idle`, so it is present in
    /// every phase from `Armed` on and absent in `Idle`.
    expected: OnceLock<PeerAdmissionScope>,
    /// The scope of the request the barrier held.  Written exactly once, by
    /// the one handler that took the barrier from `Armed` to `Held`.
    observed: OnceLock<PeerAdmissionScope>,
}

impl Default for PeerAdmissionBarrier {
    fn default() -> Self {
        Self {
            state: Arc::new(PeerAdmissionBarrierState {
                core: BarrierCore::new(),
                expected: OnceLock::new(),
                observed: OnceLock::new(),
            }),
        }
    }
}

impl PeerAdmissionBarrier {
    /// Arm exactly one request with its full owner/service scope.
    pub fn arm(&self, scope: PeerAdmissionScope) -> bool {
        self.state.expected.set(scope).is_ok() && self.state.core.arm()
    }

    /// Wait until the selected request reaches the pre-H3-admission seam.
    pub async fn wait_reached(&self) {
        self.state.core.wait_reached().await;
    }

    pub fn release(&self) {
        self.state.core.release();
    }

    #[must_use]
    pub fn hit_count(&self) -> u64 {
        self.state.core.hit_count()
    }

    #[must_use]
    pub fn observed_scope(&self) -> Option<PeerAdmissionScope> {
        self.state.observed.get().cloned()
    }

    pub async fn wait_before_peer_admission(
        &self,
        scope: PeerAdmissionScope,
        budget: Duration,
    ) -> Result<bool, PeerAdmissionBarrierError> {
        if let Err(phase) = self.state.core.apply(BarrierEvent::Hit) {
            return match phase {
                BarrierPhase::Idle => Ok(false),
                BarrierPhase::Armed | BarrierPhase::Held | BarrierPhase::Released => {
                    Err(PeerAdmissionBarrierError::ReleasedBeforeHit)
                }
            };
        }
        if self.state.expected.get() != Some(&scope) {
            self.release();
            return Err(PeerAdmissionBarrierError::ScopeMismatch);
        }
        let _ = self.state.observed.set(scope);
        self.state.core.mark_reached();
        if !self.state.core.wait_released(budget).await {
            return Err(PeerAdmissionBarrierError::TimedOut);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer_admission_test_scope(epoch: u64) -> PeerAdmissionScope {
        PeerAdmissionScope::for_owner(
            &tunnel_catalog::OwnerToken {
                tenant_id: Uuid::from_u128(1),
                device_id: Uuid::from_u128(2),
                deployment_incarnation: "barrier-test".to_owned(),
                node_id: "relay-a".to_owned(),
                boot_id: "boot-a".to_owned(),
                session_id: "session-a".to_owned(),
                epoch,
            },
            Uuid::from_u128(3),
        )
    }

    #[tokio::test]
    async fn peer_admission_barrier_release_before_wait_notifies_both_waiters() {
        let barrier = PeerAdmissionBarrier::default();
        let scope = peer_admission_test_scope(70);
        assert!(barrier.arm(scope.clone()));

        let reached = barrier.state.core.reached.notified();
        tokio::pin!(reached);
        reached.as_mut().enable();
        let released = barrier.state.core.release.notified();
        tokio::pin!(released);
        released.as_mut().enable();

        barrier.release();
        tokio::time::timeout(Duration::from_secs(1), reached)
            .await
            .expect("release should notify reached waiters");
        tokio::time::timeout(Duration::from_secs(1), released)
            .await
            .expect("release should notify admission waiters");
        assert_eq!(
            barrier
                .wait_before_peer_admission(scope, Duration::from_secs(1))
                .await,
            Err(PeerAdmissionBarrierError::ReleasedBeforeHit)
        );
    }

    /// The one transition table every fixture barrier shares.
    #[test]
    fn the_barrier_phase_transition_table_is_exact() {
        use BarrierEvent::{Arm, Hit, Release};
        use BarrierPhase::{Armed, Held, Idle, Released};
        let table = [
            (Idle, Arm, Some(Armed)),
            (Idle, Hit, None),
            (Idle, Release, None),
            (Armed, Arm, None),
            (Armed, Hit, Some(Held)),
            (Armed, Release, Some(Released)),
            (Held, Arm, None),
            (Held, Hit, None),
            (Held, Release, Some(Released)),
            (Released, Arm, None),
            (Released, Hit, None),
            (Released, Release, None),
        ];
        for (phase, event, next) in table {
            assert_eq!(phase.on_event(event), next, "{phase:?} {event:?}");
            assert_eq!(BarrierPhase::from_u8(phase as u8), phase);
            let core = BarrierCore::new();
            core.phase.store(phase as u8, Ordering::Release);
            assert_eq!(core.apply(event), next.ok_or(phase), "{phase:?} {event:?}");
            assert_eq!(core.phase(), next.unwrap_or(phase));
        }
    }

    /// The armed scope exists from `Armed` on and the observed scope only
    /// once a handler was held: neither can be seen in a phase without it.
    #[tokio::test]
    async fn the_peer_admission_scopes_exist_only_in_the_phases_that_own_them() {
        let barrier = PeerAdmissionBarrier::default();
        assert_eq!(barrier.state.expected.get(), None);
        assert_eq!(barrier.observed_scope(), None);
        assert_eq!(
            barrier
                .wait_before_peer_admission(peer_admission_test_scope(80), Duration::from_secs(1),)
                .await,
            Ok(false)
        );
        assert_eq!(barrier.observed_scope(), None);
        let scope = peer_admission_test_scope(81);
        assert!(barrier.arm(scope.clone()));
        assert_eq!(barrier.state.expected.get(), Some(&scope));
        assert_eq!(barrier.observed_scope(), None);
        assert!(!barrier.arm(peer_admission_test_scope(82)));
        assert_eq!(barrier.state.expected.get(), Some(&scope));
        assert_eq!(barrier.state.core.phase(), BarrierPhase::Armed);
        let held = {
            let barrier = barrier.clone();
            let scope = scope.clone();
            tokio::spawn(async move {
                barrier
                    .wait_before_peer_admission(scope, Duration::from_secs(30))
                    .await
            })
        };
        barrier.wait_reached().await;
        assert_eq!(barrier.state.core.phase(), BarrierPhase::Held);
        assert_eq!(barrier.observed_scope(), Some(scope.clone()));
        assert_eq!(
            barrier
                .wait_before_peer_admission(scope, Duration::from_secs(1))
                .await,
            Err(PeerAdmissionBarrierError::ReleasedBeforeHit)
        );
        barrier.release();
        assert_eq!(held.await.expect("held request"), Ok(true));
        assert_eq!(barrier.hit_count(), 1);
    }
}
