//! Focused coverage for active-active HTTP group member readiness.
//!
//! The readiness query is intentionally only a local, read-only hint.  These
//! tests use the same synthetic admitted-control fixture as the stream tests,
//! then exercise both the bounded actor command and every local state that
//! must fail closed before final HTTP admission runs.

use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tunnel_catalog::{DeviceIdentity, OwnerToken};
use tunnel_protocol::rotation::{RecoveryReason, RotationPhase};
use tunnel_protocol::rotation_control::RotationAttemptIdentity;
use uuid::Uuid;

use super::HttpGroupAvailability;
use super::stream_identity_tests::admitted_control_actor;
use super::{
    CarrierKey, Command, ControlOutbound, ControlRegistration, DataCarrier, DataOutbound,
    LeaseMaintenance, OwnerFencing, RelayActor, RelayError, RelayHandle, RuntimeProfile,
    SessionKey, UnknownOwnerWrite,
};

struct ActorFixture {
    actor: RelayActor,
    key: SessionKey,
    owner: OwnerToken,
    control_tx: mpsc::Sender<ControlOutbound>,
    data_tx: mpsc::Sender<DataOutbound>,
    _control: ControlRegistration,
    _data_rx: mpsc::Receiver<DataOutbound>,
}

impl ActorFixture {
    fn new() -> Self {
        let now = chrono::Utc::now();
        let tenant_id = Uuid::from_u128(0x7a11);
        let device_id = Uuid::from_u128(0x7a12);
        let identity = DeviceIdentity {
            tenant_id,
            device_id,
            owner_user_id: Uuid::from_u128(0x7a13),
            credential_id: Uuid::from_u128(0x7a14),
            spki_fingerprint: "http-group-ready-spki".to_owned(),
            credential_not_before: now - chrono::Duration::minutes(1),
            expires_at: now + chrono::Duration::minutes(1),
            credential_revoked_at: None,
            device_active: true,
            credential_active: true,
            device_version: 1,
            owner_epoch: 1,
            last_seen_at: Some(now),
        };
        let key = SessionKey {
            tenant_id,
            device_id,
            session_id: "http-group-ready".to_owned(),
            epoch: 1,
        };
        let (mut actor, control) = admitted_control_actor(identity, key.clone());
        let (data_tx, data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
        let (owner, control_tx) = {
            let session = actor
                .sessions
                .get_mut(&key.scope())
                .expect("fixture session");
            session.profile = RuntimeProfile::M2;
            session.active_carrier = Some(DataCarrier {
                disconnecting: Default::default(),
                context: CarrierKey {
                    session: key.clone(),
                    generation: session.generation,
                    connection_id: session.connection_id.clone(),
                }
                .context(),
                tx: data_tx.clone(),
            });
            (session.owner.clone(), session.control_tx.clone())
        };
        Self {
            actor,
            key,
            owner,
            control_tx,
            data_tx,
            _control: control,
            _data_rx: data_rx,
        }
    }

    fn ready(&self) -> bool {
        self.actor.http_group_availability(&self.owner) == HttpGroupAvailability::Ready
    }

    fn restore_carrier(&mut self) {
        let key = self.key.clone();
        let data_tx = self.data_tx.clone();
        let session = self
            .actor
            .sessions
            .get_mut(&key.scope())
            .expect("fixture session");
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierKey {
                session: key,
                generation: session.generation,
                connection_id: session.connection_id.clone(),
            }
            .context(),
            tx: data_tx,
        });
    }
}

/// A real bounded actor command must answer the same pure read as the direct
/// helper, and a mismatched complete owner token must never select the member.
#[tokio::test]
async fn handle_queries_the_actor_without_opening_a_stream() -> Result<(), RelayError> {
    let mut fixture = ActorFixture::new();
    let owner = fixture.owner.clone();
    let key = fixture.key.clone();
    let options = fixture.actor.options.clone();
    let _control = fixture._control;
    let _data_rx = fixture._data_rx;
    let session = fixture
        .actor
        .sessions
        .remove(&key.scope())
        .expect("fixture session");
    let handle = RelayHandle::spawn(
        options,
        std::sync::Arc::new(tunnel_catalog::MemoryCatalog::new()),
    );

    let (done_tx, done_rx) = oneshot::channel();
    handle
        .tx
        .send(Command::TestMutate(Box::new(move |actor| {
            actor.sessions.insert(key.scope(), session);
            let _ = done_tx.send(());
        })))
        .await
        .expect("actor accepts fixture session");
    done_rx.await.expect("fixture session inserted");

    assert_eq!(
        handle.http_group_availability(owner.clone()).await?,
        HttpGroupAvailability::Ready
    );
    assert_eq!(
        handle
            .http_group_availability(OwnerToken {
                epoch: owner.epoch + 1,
                ..owner
            })
            .await?,
        HttpGroupAvailability::Offline
    );
    // Keep the transport halves alive until after the actor replies.  The
    // variables also make the test explicit about using synthetic channels,
    // not a real device socket.
    handle.shutdown().await
}

#[test]
fn readiness_fails_closed_for_each_live_session_exclusion() {
    let mut fixture = ActorFixture::new();
    assert!(fixture.ready(), "an admitted M2 session is ready");

    let mut wrong_tenant = fixture.owner.clone();
    wrong_tenant.tenant_id = Uuid::from_u128(0x7aff);
    assert_eq!(
        fixture.actor.http_group_availability(&wrong_tenant),
        HttpGroupAvailability::Offline
    );
    let mut wrong_epoch = fixture.owner.clone();
    wrong_epoch.epoch += 1;
    assert_eq!(
        fixture.actor.http_group_availability(&wrong_epoch),
        HttpGroupAvailability::Offline
    );

    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .profile = RuntimeProfile::M1;
    assert!(!fixture.ready(), "M1 has no ordered HTTP data carrier");
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .profile = RuntimeProfile::M2;

    let (session_key, session_owner) = {
        let session = fixture
            .actor
            .sessions
            .get(&fixture.key.scope())
            .expect("fixture session");
        (session.key.clone(), session.owner.clone())
    };
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .owner_fencing = OwnerFencing::awaiting_ack_for_test(&session_key, &session_owner);
    assert!(!fixture.ready(), "an unfinished owner fence is not usable");
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .owner_fencing = OwnerFencing::fenced_for_test(&session_key, &session_owner);
    assert!(fixture.ready(), "an acknowledged owner fence is settled");
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .owner_fencing = OwnerFencing::NotRequired;

    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .lease_maintenance = LeaseMaintenance::OutcomeUnknown(UnknownOwnerWrite {
        since: Instant::now(),
        cause: None,
    });
    assert!(!fixture.ready(), "an unknown renewal outcome is not usable");
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .lease_maintenance = LeaseMaintenance::Idle;

    // Use an invalid zero lease only inside this direct, synthetic actor
    // fixture.  That makes the expiry branch deterministic even on a freshly
    // booted host whose monotonic clock cannot be backdated by 30 seconds.
    fixture.actor.options.owner_lease = Duration::ZERO;
    assert!(
        !fixture.ready(),
        "an expired local owner lease is not usable"
    );
    fixture.actor.options.owner_lease = Duration::from_secs(30);

    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .active_carrier = None;
    assert!(
        !fixture.ready(),
        "a session without a data carrier is not usable"
    );
    fixture.restore_carrier();

    assert!(fixture.ready());
    fixture.actor.sessions[&fixture.key.scope()]
        .active_carrier
        .as_ref()
        .expect("carrier")
        .disconnecting
        .store(true, std::sync::atomic::Ordering::Release);
    assert!(
        !fixture.ready(),
        "the data task announced closure before dropping the receiver"
    );
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("session")
        .active_carrier = None;
    fixture.restore_carrier();
    assert!(fixture.ready());

    let (closed_tx, closed_rx) = mpsc::channel(1);
    drop(closed_rx);
    let control_tx = fixture.control_tx.clone();
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .active_carrier
        .as_mut()
        .expect("carrier")
        .tx = closed_tx;
    assert!(!fixture.ready(), "a closed data carrier is not usable");
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .active_carrier = None;
    fixture.restore_carrier();

    let (closed_tx, closed_rx) = mpsc::channel(1);
    drop(closed_rx);
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .control_tx = closed_tx;
    assert!(!fixture.ready(), "a closed control carrier is not usable");
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .control_tx = control_tx;

    let attempt = RotationAttemptIdentity::new(
        fixture.key.session_id.clone(),
        fixture.key.epoch,
        "http-group-ready-owner",
        "http-group-ready-recovery",
        1,
        2,
        "test-data",
        "recovery-data",
    );
    let mut rotation = super::stream_identity_tests::test_rotation_runtime(0, attempt.clone(), 100);
    rotation
        .state
        .transport_lost(&attempt, 1, RecoveryReason::ControlLost)
        .expect("fixture enters recovery");
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .rotation = Some(rotation);
    assert_eq!(
        fixture
            .actor
            .sessions
            .get(&fixture.key.scope())
            .expect("fixture session")
            .rotation
            .as_ref()
            .expect("recovery rotation")
            .state
            .phase(),
        RotationPhase::Recovering
    );
    assert!(
        !fixture.ready(),
        "a stalled recovery cannot receive new HTTP work"
    );
}

/// The renewal may free a retired attempt without releasing a live OPEN
/// or making a recovering member eligible for a group call.
#[tokio::test]
async fn idle_journal_reclaim_needs_an_exact_renewal_and_preserves_group_state() {
    use tunnel_protocol::http_open;

    use super::stream_identity_tests::{
        session_attempt, test_recovery_runtime, test_rotation_runtime,
    };

    // Initialize the shared origin before constructing deterministic renewal times.
    let _ = super::monotonic_millis();
    let at = Instant::now() + Duration::from_millis(2);
    let deadline = super::runtime::monotonic_millis_at(at);
    for expected in [
        HttpGroupAvailability::Ready,
        HttpGroupAvailability::ProxyHold,
        HttpGroupAvailability::Offline,
    ] {
        let recovering = expected == HttpGroupAvailability::Offline;
        let mut fixture = ActorFixture::new();
        let key = fixture.key.clone();
        let owner = super::runtime::owner_id(&fixture.owner);
        let prior = session_attempt(&key, &owner, "prior", 1);
        let mut past = test_rotation_runtime(0, prior.clone(), deadline);
        past.journal.observe("retired", b"request", 0).unwrap();
        past.journal.complete("retired", b"complete", 0).unwrap();
        assert!(RelayActor::retain_rotation_tombstone(&mut past));

        let mut next = session_attempt(&key, &owner, "next", prior.new_generation);
        next.old_connection_id.clone_from(&prior.new_connection_id);
        let recovery = test_recovery_runtime(deadline - 1, 1);
        let end = recovery.episode_deadline_ms;
        let mut rotation = test_rotation_runtime(0, next.clone(), end);
        rotation.tombstones = past.tombstones;
        if recovering {
            rotation
                .state
                .transport_lost(&next, deadline - 1, RecoveryReason::OldTransportLost)
                .unwrap();
            rotation.recovery = Some(Box::new(recovery));
            rotation
                .journal
                .observe("resume", b"active", deadline - 1)
                .unwrap();
            rotation
                .journal
                .complete("resume", b"ready", deadline - 1)
                .unwrap();
        } else {
            rotation.attempt = None;
            rotation.attempt_deadline_ms = None;
            rotation.journal = RelayActor::placeholder_journal();
            rotation.completed_rotation_diagnostics = Some(super::RelayRotationSnapshot {
                attempt: Some(prior.clone()),
                old_socket_closed: [true, true],
                ..Default::default()
            });
        }
        let session = fixture.actor.session_mut(&key).unwrap();
        session.generation = prior.new_generation;
        session.connection_id.clone_from(&prior.new_connection_id);
        session.rotation = Some(rotation);
        if expected == HttpGroupAvailability::ProxyHold {
            session.http_openings = super::Reservations::negotiated_profile(true, true);
            session.http_reclaim =
                super::ReclaimWindow::negotiate(true, &[http_open::RECLAIM_FEATURE.to_owned()]);
            for id in 1..=http_open::MAX_RECLAIM_PENDING as u64 {
                session.http_reclaim.retire(id);
            }
        }
        fixture.restore_carrier();
        let mut stale = key.clone();
        stale.epoch += 1;
        let mut other_session = key.clone();
        other_session.session_id.push_str("-previous");
        for (target, asked, due) in [
            (stale, Some(at), false),
            (other_session, Some(at), false),
            (key.clone(), None, false),
            (key.clone(), Some(at - Duration::from_millis(1)), false),
            (key.clone(), Some(at), true),
        ] {
            if target == key {
                let session = fixture.actor.session_mut(&key).unwrap();
                session
                    .lease_maintenance
                    .on_event(super::LeaseEvent::RoundStarted)
                    .unwrap();
            }
            fixture.actor.maintenance_in_flight += 1;
            let renewal = asked.map(|start| (start, Ok(true)));
            let identity = asked.is_none().then(|| {
                Ok(Some(
                    fixture.actor.session_for(&key).unwrap().identity.clone(),
                ))
            });
            fixture
                .actor
                .finish_maintenance_round(target, renewal, identity)
                .await;
            let reclaimed = cfg!(feature = "idle-journal-reclaim") && due;
            let session = fixture.actor.session_for(&key).unwrap();
            let rotation = session.rotation.as_ref().unwrap();
            assert_eq!(rotation.tombstones.is_empty(), reclaimed);
            assert_eq!(rotation.tombstones.capacity() == 0, reclaimed);
            assert_eq!(
                fixture.actor.http_group_availability(&fixture.owner),
                expected
            );
        }
        if recovering {
            let session = fixture.actor.session_mut(&key).unwrap();
            let rotation = session.rotation.as_mut().unwrap();
            assert_eq!(rotation.state.phase(), RotationPhase::Recovering);
            assert_eq!(rotation.attempt.as_ref(), Some(&next));
            assert_eq!(rotation.recovery.as_ref().unwrap().episode_deadline_ms, end);
            assert_eq!(
                rotation.journal.response("resume", deadline).unwrap(),
                Some(b"ready".as_slice())
            );
        } else {
            let view = fixture.actor.snapshot();
            let proof = view.sessions[0].rotation_diagnostics.as_ref().unwrap();
            assert_eq!(proof.attempt.as_ref(), Some(&prior));
            assert_eq!(proof.old_socket_closed, [true, true]);
        }
    }
}

#[tokio::test]
async fn full_exit_journal_is_only_a_bounded_fallback_for_group_selection() {
    use tunnel_protocol::http_open;
    let mut fixture = ActorFixture::new();
    let session = fixture.actor.session_mut(&fixture.key).unwrap();
    session.http_openings = super::Reservations::negotiated_profile(true, true);
    session.http_reclaim =
        super::ReclaimWindow::negotiate(true, &[http_open::RECLAIM_FEATURE.to_owned()]);
    for id in 1..=http_open::MAX_RECLAIM_PENDING as u64 {
        session.http_reclaim.retire(id);
    }
    assert_eq!(
        fixture.actor.http_group_availability(&fixture.owner),
        HttpGroupAvailability::ProxyHold
    );
    fixture.actor.enter_rotation_freeze_for_test(&fixture.key);
    let session = fixture.actor.session_mut(&fixture.key).unwrap();
    assert!(session.http_reclaim.full(0));
    assert_eq!(session.http_reclaim.release(&[4]), 1);
    assert!(!session.http_reclaim.full(0));
    assert_eq!(
        fixture.actor.http_group_availability(&fixture.owner),
        HttpGroupAvailability::ProxyHold,
        "a release notice cannot unfreeze rotation"
    );
}

#[tokio::test]
async fn scheduled_rotation_is_a_distinct_bounded_admission_hint() {
    let mut fixture = ActorFixture::new();
    assert!(fixture.ready());
    fixture.actor.enter_rotation_freeze_for_test(&fixture.key);
    assert_eq!(
        fixture.actor.http_group_availability(&fixture.owner),
        HttpGroupAvailability::ScheduledFreeze
    );
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .unwrap()
        .http_openings = super::Reservations::negotiated_profile(true, true);
    assert_eq!(
        fixture.actor.http_group_availability(&fixture.owner),
        HttpGroupAvailability::ProxyHold
    );
    let mut stale = fixture.owner.clone();
    stale.epoch += 1;
    assert_eq!(
        fixture.actor.http_group_availability(&stale),
        HttpGroupAvailability::Offline
    );
}

/// Group overflow must make the same decision as the owner's hold.
/// A high-profile relay talking to an older exit keeps the legacy hint.
#[tokio::test]
async fn only_a_matched_bulk_session_offers_group_overflow_during_rotation() {
    use super::http_stream::HttpWindows;
    use tunnel_protocol::HttpWindow;

    let mut fixture = ActorFixture::new();
    let features = [
        tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned(),
        HttpWindow::MiB1.feature().unwrap().to_owned(),
        tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE.to_owned(),
    ];
    let session = fixture.actor.session_mut(&fixture.key).unwrap();
    session.http_windows = HttpWindows::negotiate_configured_with_pool(
        &session.queue_budget,
        &features,
        HttpWindow::MiB1,
        true,
        false,
    );
    session.http_openings = super::Reservations::negotiated(true);
    assert!(fixture.ready());
    fixture.actor.enter_rotation_freeze_for_test(&fixture.key);
    assert_eq!(
        fixture.actor.http_group_availability(&fixture.owner),
        HttpGroupAvailability::ProxyHold
    );
    fixture.actor.options.limits.http_open_profile = crate::HttpOpenProfile::Small256;
    assert_eq!(
        fixture.actor.http_group_availability(&fixture.owner),
        HttpGroupAvailability::ScheduledFreeze,
        "a partial small-256 negotiation cannot expand the hold"
    );
    fixture.actor.options.limits.http_open_profile = crate::HttpOpenProfile::Standard;
    fixture
        .actor
        .session_mut(&fixture.key)
        .unwrap()
        .http_openings = super::Reservations::negotiated(false);
    assert_eq!(
        fixture.actor.http_group_availability(&fixture.owner),
        HttpGroupAvailability::ScheduledFreeze,
        "large windows alone do not expand the hold"
    );
}
