//! Streams and their sessions while Redis is silent (M6-C906).

use std::time::Instant;

use super::*;
use crate::actor::{
    AUTHORITY_UNAVAILABLE, Command, MaintenanceAuthorityCategory, MaintenanceAuthorityFailure,
    MaintenanceAuthorityOperation,
};
use tunnel_catalog::{DeviceChangeMark, DeviceChanges};

const SECOND: StdDuration = StdDuration::from_secs(1);

fn ago(age: StdDuration) -> Instant {
    Instant::now().checked_sub(age).unwrap()
}

impl HttpFixture {
    /// The last answer of Redis was asked for this long ago.
    fn redis_answered(&mut self, age: StdDuration) {
        let mark = DeviceChangeMark {
            redis_run: "run".into(),
            number: 1,
        };
        let changes = DeviceChanges {
            mark,
            devices: Some(Vec::new()),
            more: false,
        };
        self.actor
            .finish_device_changes(ago(age), Ok(Some(changes)));
    }

    fn permit(&mut self, stream_id: u64, until: Option<Instant>) {
        let session = self.actor.session_mut(&self.key).unwrap();
        session
            .streams
            .get_mut(&stream_id)
            .unwrap()
            .authorized_until = until;
    }

    fn ended(&self, stream_id: u64) -> bool {
        self.stream(stream_id).terminal
    }

    /// The check of the device gets no answer.
    async fn check_is_unanswered(&mut self) {
        let failure = MaintenanceAuthorityFailure {
            operation: MaintenanceAuthorityOperation::ResolveDevice,
            category: MaintenanceAuthorityCategory::RedisIo,
            elapsed_ms: 1,
            unknown_cause: None,
        };
        let session = self.actor.session_mut(&self.key).unwrap();
        session
            .lease_maintenance
            .on_event(crate::actor::LeaseEvent::RoundStarted)
            .unwrap();
        self.actor.maintenance_in_flight = 1;
        self.actor
            .finish_maintenance(self.key.clone(), None, Err(failure))
            .await;
    }

    fn next_attempt(&self) -> crate::actor::RotationAttemptIdentity {
        crate::actor::RotationAttemptIdentity::new(
            self.key.session_id.clone(),
            self.key.epoch,
            "owner",
            "attempt",
            GENERATION,
            GENERATION + 1,
            self.carrier.connection_id.clone(),
            "next",
        )
    }

    /// Of a session that rotates every ten seconds, with no attempt under way.
    fn idle_rotation(&self) -> crate::actor::RotationRuntime {
        use tunnel_protocol::rotation::RotationConfig;
        let attempt = self.next_attempt();
        let config = RotationConfig::new(10_000, 2_000, 5_000).expect("a policy");
        let mut rotation = super::super::stream_identity_tests::test_rotation_runtime_with_config(
            0, attempt, 100, config,
        );
        rotation.attempt = None;
        rotation.attempt_deadline_ms = None;
        rotation
    }

    fn held_until(&self) -> Option<Instant> {
        self.actor
            .session_for(&self.key)
            .and_then(|session| session.lease_maintenance.identity_recheck_deadline())
    }

    async fn answer_of_the_hold(&mut self) -> Command {
        loop {
            let command = tokio::time::timeout(SECOND * 3, self.actor.rx.recv())
                .await
                .expect("the hold reports")
                .unwrap();
            if matches!(command, Command::HeldDevicesRead { .. }) {
                return command;
            }
        }
    }

    fn last_reason(&self) -> Option<&'static str> {
        let last = self.actor.session_terminal_events.back();
        last.map(|event| event.reason)
    }
}

/// One stream that ran out, one within the grace, one with time left.
#[tokio::test]
async fn only_silence_ends_a_stream_whose_permission_ran_out() {
    let silent = Some(SECOND * 2);
    for (answered, ends) in [(None, false), (Some(SECOND / 10), false), (silent, true)] {
        let mut fixture = HttpFixture::new(3).await;
        fixture.drain_data();
        if let Some(age) = answered {
            fixture.redis_answered(age);
        }
        fixture.permit(1, Some(ago(SECOND)));
        fixture.permit(2, Some(ago(SECOND * 3 / 10)));
        fixture.permit(3, Some(Instant::now() + SECOND));
        fixture.actor.tick().await;
        let ended = [1, 2, 3].map(|stream| fixture.ended(stream));
        assert_eq!(ended, [ends, false, false], "{answered:?}");
        let resets: Vec<_> = fixture
            .drain_data()
            .into_iter()
            .filter(|frame| frame.kind == FrameKind::Reset)
            .map(|frame| frame.stream_id)
            .collect();
        assert_eq!(resets, if ends { vec![1] } else { vec![] });
        if ends {
            // The caller hears that it may ask again.
            let reset = fixture.registrations[0].peer_reset.borrow().unwrap();
            assert_eq!(reset.reason, reset_reason::AUTHORIZATION_STALE);
            let session = fixture.actor.session_for(&fixture.key).unwrap();
            assert!(!session.terminal_fin_failure_deadline.is_armed());
        }
    }
}

/// The session is held with its streams, takes nothing new, does its work for
/// the streams, and goes on when Redis answers.
#[tokio::test]
async fn a_session_with_streams_outlives_silence() {
    let mut fixture = HttpFixture::new(2).await;
    fixture.redis_answered(SECOND * 2);
    fixture.permit(1, Some(Instant::now() + SECOND * 60));
    fixture.permit(2, Some(ago(SECOND)));
    fixture.check_is_unanswered().await;
    assert!(fixture.held_until().is_some());
    fixture.actor.tick().await;
    assert_eq!([1, 2].map(|stream| fixture.ended(stream)), [false, true]);
    assert!(fixture.held_until().is_some());
    let reset = fixture.drain_data();
    assert!(matches!(&reset[..], [frame] if frame.stream_id == 2));
    // What the device still sends on the open stream is taken.
    let frames = fixture.response_data(1, 1, b"still here").await;
    assert!(!frames.iter().any(|frame| frame.kind == FrameKind::Reset));
    let answer = fixture.answer_of_the_hold().await;
    fixture.actor.handle(answer).await;
    assert!(fixture.held_until().is_none());
    let session = fixture.actor.session_for(&fixture.key).unwrap();
    assert!(!session.lease_maintenance.blocks_admission());
    assert!(!fixture.ended(1));
}

/// A stream that never had a permission waits for one that can't come.
#[tokio::test]
async fn a_stream_without_any_permission_ends_with_the_hold() {
    let mut fixture = HttpFixture::new(1).await;
    fixture.redis_answered(SECOND * 2);
    fixture.permit(1, None);
    fixture.actor.tick().await;
    assert!(!fixture.ended(1));
    let mut fixture = HttpFixture::new(1).await;
    fixture.redis_answered(SECOND * 2);
    fixture.permit(1, None);
    fixture.check_is_unanswered().await;
    fixture.actor.tick().await;
    assert!(fixture.ended(1));
    assert!(fixture.held_until().is_some());
}

/// Without a number nothing would end the streams, so the session ends.
#[tokio::test]
async fn a_catalog_without_a_number_holds_no_session_with_streams() {
    let mut fixture = HttpFixture::new(1).await;
    fixture.check_is_unanswered().await;
    assert!(fixture.actor.sessions.is_empty());
    assert_eq!(fixture.last_reason(), Some(AUTHORITY_UNAVAILABLE));
}

/// Revoked in the gap: the stream ends with its permission, and the session
/// with the first answer. If there is none, it ends with its lease.
#[tokio::test]
async fn a_device_revoked_in_the_gap_ends_with_the_first_answer() {
    let mut fixture = HttpFixture::new(1).await;
    let (tenant, device) = (fixture.key.tenant_id, fixture.key.device_id);
    fixture
        .actor
        .catalog
        .revoke_device(tenant, device, Utc::now())
        .await
        .unwrap();
    fixture.redis_answered(SECOND * 2);
    fixture.check_is_unanswered().await;
    fixture.permit(1, Some(ago(SECOND)));
    fixture.actor.tick().await;
    assert!(fixture.ended(1));
    let answer = fixture.answer_of_the_hold().await;
    fixture.actor.handle(answer).await;
    assert!(fixture.actor.sessions.is_empty());
    assert_eq!(fixture.last_reason(), Some("AUTHORIZATION_REVOKED"));

    let mut fixture = HttpFixture::new(1).await;
    fixture.redis_answered(SECOND * 2);
    let margin = crate::actor::OWNER_LEASE_SAFETY_MARGIN;
    let left = StdDuration::from_millis(200);
    let age = fixture.actor.options.owner_lease - margin - left;
    let session = fixture.actor.session_mut(&fixture.key).unwrap();
    session.last_lease_renewal = ago(age);
    fixture.check_is_unanswered().await;
    let until = fixture.held_until().unwrap();
    assert!(until <= Instant::now() + left);
    tokio::time::sleep_until(until.into()).await;
    fixture.actor.tick().await;
    assert!(fixture.actor.sessions.is_empty());
    assert_eq!(fixture.last_reason(), Some(AUTHORITY_UNAVAILABLE));
}

/// No session outlives its lease, whatever is under way for it, and no
/// renewal starts for a lease that has ended.
#[tokio::test]
async fn a_session_ends_with_its_lease_whatever_is_under_way() {
    use crate::actor::{LeaseEvent, UnknownOwnerWrite};
    let lost = || LeaseEvent::RoundFinished {
        lost_reply: Some(UnknownOwnerWrite {
            since: Instant::now(),
            cause: None,
        }),
    };
    let states: [Vec<LeaseEvent>; 4] = [
        vec![],
        vec![LeaseEvent::RoundStarted],
        vec![LeaseEvent::RoundStarted, lost()],
        vec![LeaseEvent::RoundStarted, lost(), LeaseEvent::RoundStarted],
    ];
    for (state, events) in states.into_iter().enumerate() {
        for (left, ends) in [(SECOND, false), (StdDuration::ZERO, true)] {
            let mut fixture = HttpFixture::new(1).await;
            fixture.redis_answered(SECOND * 2);
            let lease = fixture.actor.options.owner_lease;
            let session = fixture.actor.session_mut(&fixture.key).unwrap();
            session.last_lease_renewal = ago(lease - left);
            for event in events.clone() {
                session.lease_maintenance.on_event(event).unwrap();
            }
            if ends {
                let key = fixture.key.clone();
                let asked = session.last_lease_renewal;
                fixture.actor.maintenance_backlog.enqueue_due(key, asked, 8);
                let before = fixture.actor.maintenance_in_flight;
                fixture.actor.pump_maintenance();
                assert_eq!(fixture.actor.maintenance_in_flight, before, "{state}");
            }
            fixture.actor.tick().await;
            let gone = fixture.actor.session_for(&fixture.key).is_none();
            assert_eq!(gone, ends, "{state}, {left:?} left");
            if ends {
                assert_eq!(fixture.last_reason(), Some(AUTHORITY_UNAVAILABLE));
            }
        }
    }
}

/// The data connection is due for its rotation in the middle of a hold. That
/// waits until Redis has answered, and ends nothing.
#[tokio::test]
async fn a_rotation_that_falls_due_waits_for_the_end_of_the_hold() {
    for streams in [0, 1] {
        let mut fixture = HttpFixture::new(streams).await;
        fixture.redis_answered(SECOND * 2);
        for stream in 1..=streams as u64 {
            fixture.permit(stream, Some(Instant::now() + SECOND * 60));
        }
        let rotation = fixture.idle_rotation();
        let session = fixture.actor.session_mut(&fixture.key).unwrap();
        let rotation = session.rotation.insert(rotation);
        let interval = StdDuration::from_millis(rotation.state.config().rotation_interval_ms);
        session.last_rotation = ago(interval);
        fixture.check_is_unanswered().await;
        let held = fixture.held_until().expect("held");
        for _ in 0..3 {
            fixture.actor.tick().await;
            assert_eq!(fixture.held_until(), Some(held), "{streams} streams");
            let session = fixture.actor.session_for(&fixture.key).unwrap();
            assert!(session.rotation.as_ref().unwrap().attempt.is_none());
        }
    }
}

/// A data connection is just being replaced when the check gets no answer.
/// The session goes on and is asked again: until its lease ends, or, with
/// streams, only where the relay notices silence. Between rotations it is
/// held.
#[tokio::test]
async fn a_session_in_the_middle_of_a_rotation_is_asked_again() {
    for (streams, number, left, stays) in [
        (0, true, SECOND, true),
        (0, false, SECOND, true),
        (1, true, SECOND, true),
        (1, false, SECOND, false),
        (0, true, StdDuration::ZERO, false),
    ] {
        let case = format!("{streams} streams, number {number}, {left:?} left");
        let mut fixture = HttpFixture::new(streams).await;
        if number {
            fixture.redis_answered(SECOND * 2);
        }
        let mut rotation = fixture.idle_rotation();
        rotation.attempt = Some(fixture.next_attempt());
        let margin = crate::actor::OWNER_LEASE_SAFETY_MARGIN;
        let age = fixture.actor.options.owner_lease - margin - left;
        let session = fixture.actor.session_mut(&fixture.key).unwrap();
        session.last_lease_renewal = ago(age);
        session.rotation = Some(rotation);
        fixture.check_is_unanswered().await;
        assert_eq!(fixture.actor.sessions.len(), usize::from(stays), "{case}");
        if !stays {
            assert_eq!(fixture.last_reason(), Some(AUTHORITY_UNAVAILABLE));
            continue;
        }
        assert!(fixture.held_until().is_none(), "{case}");
        let (now, wall) = (Instant::now(), Utc::now());
        let session = fixture.actor.session_for(&fixture.key).unwrap();
        assert!(!session.lease_maintenance.is_in_flight());
        let watch = &fixture.actor.device_watch;
        assert!(!watch.is_settled(&session.settled, now, wall));

        let session = fixture.actor.session_mut(&fixture.key).unwrap();
        session.rotation.as_mut().unwrap().attempt = None;
        fixture.check_is_unanswered().await;
        assert!(fixture.held_until().is_some(), "{case}");
    }
}

/// A rotation that waits for its turn, or for a relay that takes it, has not
/// begun: the session is held like any other.
#[tokio::test]
async fn a_rotation_that_was_put_off_lets_its_session_be_held() {
    for unready in [false, true] {
        let mut fixture = HttpFixture::new(0).await;
        let rotation = fixture.idle_rotation();
        let session = fixture.actor.session_mut(&fixture.key).unwrap();
        session.rotation = Some(rotation);
        session.rotation_deferred_since = Some(Instant::now());
        session.rotation_unready_since = unready.then(Instant::now);
        fixture.check_is_unanswered().await;
        assert!(fixture.held_until().is_some());
    }
}
