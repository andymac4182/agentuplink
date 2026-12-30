//! Opt-in idle-parked data socket (`idle-data-park-v1`).
//!
//! Default sessions keep one control and one data socket. When the relay
//! selects the feature, an idle session may retire its data socket and later
//! wake it with a fresh attachment ticket. The state machine below is the
//! only place a session's park phase changes.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use chrono::{Duration as ChronoDuration, Utc};

use super::freeze_hold::HeldKind;
use super::{
    DeviceSession, DispatchRequest, EchoOutcome, IssuedSet, RelayActor, RelayError, SessionKey,
    StreamAdmissionReply, StreamOpenContext, Ticket, TicketAuthority, TicketKind, TicketPhase,
};
use tunnel_catalog::AuthenticatedConsumer;
use tunnel_protocol::rotation::{RotationConfig, RotationPhase, RotationState};
use uuid::Uuid;

pub(super) fn hello_selects_idle_park(hello: &tunnel_protocol::Hello, park_seconds: u64) -> bool {
    park_seconds > 0
        && hello
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::IDLE_DATA_PARK_FEATURE)
}

pub(super) fn hello_selects_idle_park_lazy(
    hello: &tunnel_protocol::Hello,
    park_seconds: u64,
) -> bool {
    hello_selects_idle_park(hello, park_seconds)
        && hello
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::IDLE_DATA_PARK_LAZY_FEATURE)
        && hello
            .features
            .iter()
            .any(|feature| feature == crate::wire::ORDERED_ROTATION_FEATURE)
}

/// Longest idle window an operator may configure, matching the rotation
/// interval ceiling.
#[allow(dead_code)]
pub(super) const MAX_IDLE_DATA_PARK_SECONDS: u64 = 86_400;
/// Held OPENs and unary echoes waiting for one wake. Matches the ordinary
/// per-device stream ceiling so a parked exit cannot accumulate unbounded
/// admission state.
pub(super) const MAX_HELD_PARK_WAKE: usize = 64;

/// One session's park phase. Changed only by [`SessionPark::on_event`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum ParkPhase {
    /// Feature not selected: two sockets stay attached.
    #[default]
    Disabled,
    /// Feature selected and a data socket is attached.
    Active,
    /// DATA_PARK was sent; the data socket is closing.
    Parking,
    /// Control socket only.
    Parked,
    /// DATA_WAKE was sent; waiting for the data socket.
    Waking,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ParkEvent {
    Select,
    SelectLazy,
    BeginPark,
    Parked,
    BeginWake,
    Woke,
    WakeFailed,
    ParkFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct IllegalParkTransition {
    pub phase: ParkPhase,
    pub event: ParkEvent,
}

impl ParkPhase {
    pub(super) fn on_event(self, event: ParkEvent) -> Result<Self, IllegalParkTransition> {
        match (self, event) {
            (Self::Disabled, ParkEvent::Select) => Ok(Self::Active),
            (Self::Disabled, ParkEvent::SelectLazy) => Ok(Self::Parked),
            (Self::Active, ParkEvent::BeginPark) => Ok(Self::Parking),
            (Self::Parking, ParkEvent::Parked) => Ok(Self::Parked),
            (Self::Parked, ParkEvent::BeginWake) => Ok(Self::Waking),
            (Self::Waking, ParkEvent::Woke) => Ok(Self::Active),
            (Self::Waking, ParkEvent::WakeFailed) => Ok(Self::Parked),
            (Self::Parking, ParkEvent::ParkFailed) => Ok(Self::Active),
            (phase, event) => Err(IllegalParkTransition { phase, event }),
        }
    }
}

/// Per-session park state. Holds are bounded by [`MAX_HELD_PARK_WAKE`].
#[derive(Default)]
pub(super) struct SessionPark {
    pub(super) phase: ParkPhase,
    pub(super) idle_since: Option<Instant>,
    pub(super) park_message_id: String,
    pub(super) wake_deadline: Option<Instant>,
    pub(super) held: VecDeque<HeldKind>,
}

impl SessionPark {
    pub(super) fn selected(enabled: bool) -> Self {
        let mut park = Self::default();
        if enabled {
            let _ = park.transition(ParkEvent::Select);
        }
        park
    }

    pub(super) fn selected_lazy() -> Self {
        let mut park = Self::default();
        let _ = park.transition(ParkEvent::SelectLazy);
        park
    }

    pub(super) fn is_selected(&self) -> bool {
        !matches!(self.phase, ParkPhase::Disabled)
    }

    pub(super) fn parked_or_waking(&self) -> bool {
        matches!(
            self.phase,
            ParkPhase::Parking | ParkPhase::Parked | ParkPhase::Waking
        )
    }

    pub(super) fn parking_or_parked(&self) -> bool {
        matches!(
            self.phase,
            ParkPhase::Parking | ParkPhase::Parked | ParkPhase::Waking
        )
    }

    pub(super) fn transition(&mut self, event: ParkEvent) -> Result<(), IllegalParkTransition> {
        self.phase = self.phase.on_event(event)?;
        Ok(())
    }

    // Call at admission too: the work may be reclaimed before the next sample.
    pub(super) fn note_busy(&mut self) {
        self.idle_since = None;
    }

    pub(super) fn note_idle(&mut self, now: Instant) {
        if self.idle_since.is_none() {
            self.idle_since = Some(now);
        }
    }

    pub(super) fn idle_for(&self, now: Instant, park_after: std::time::Duration) -> bool {
        self.phase == ParkPhase::Active
            && self
                .idle_since
                .is_some_and(|since| now.saturating_duration_since(since) >= park_after)
    }
}

/// Compact rotation facts retained while `session.rotation` is `None`.
#[derive(Clone, Debug)]
pub(super) struct ParkedRotation {
    pub(super) config: RotationConfig,
    pub(super) generation: u64,
    pub(super) connection_id: String,
    pub(super) generation_high_watermark: u64,
    pub(super) used_connection_ids: std::collections::BTreeSet<String>,
    pub(super) max_roster_entries: usize,
}

impl ParkedRotation {
    pub(super) fn from_runtime(rotation: &super::RotationRuntime) -> Self {
        Self {
            config: rotation.state.config(),
            generation: rotation.state.active_generation(),
            connection_id: rotation.state.active_connection_id().to_owned(),
            generation_high_watermark: rotation.state.generation_high_watermark(),
            used_connection_ids: rotation.state.used_connection_ids().clone(),
            max_roster_entries: rotation.max_roster_entries,
        }
    }

    pub(super) fn handshake_timeout_ms(&self) -> u64 {
        self.config.handshake_timeout_ms
    }
}

fn session_idle_for_park(session: &DeviceSession) -> bool {
    session.idle_park.phase == ParkPhase::Active
        && session.told_ready
        && session.data_tx().is_some()
        && session.streams.is_empty()
        && session.pending.is_empty()
        && session.unary_tombstones.is_empty()
        && session.owed_acks.is_empty()
        && session.queued_bytes == 0
        && session.rotation.as_ref().is_some_and(|rotation| {
            rotation.state.phase() == RotationPhase::Active
                && rotation.attempt.is_none()
                && rotation.candidate.is_none()
                && rotation.recovery.is_none()
        })
}

pub(super) fn rotation_droppable_while_parked(rotation: &super::RotationRuntime) -> bool {
    rotation.state.phase() == RotationPhase::Active
        && rotation.attempt.is_none()
        && rotation.candidate.is_none()
        && rotation.recovery.is_none()
}

impl RelayActor {
    pub(super) fn park_hold_needed(session: &DeviceSession) -> bool {
        session.idle_park.parked_or_waking()
    }

    pub(super) fn hold_park_echo(
        &mut self,
        request: DispatchRequest,
    ) -> super::freeze_hold::Admission {
        let scope = super::DeviceScope::new(request.consumer.tenant_id, request.device_id);
        let Some(session) = self.sessions.get_mut(&scope) else {
            let _ = request.response.send(EchoOutcome::Failure {
                code: "DEVICE_OFFLINE",
                execution: "not_dispatched",
            });
            return super::freeze_hold::Admission::Refused;
        };
        if session.idle_park.held.len() >= MAX_HELD_PARK_WAKE {
            let _ = request.response.send(EchoOutcome::Failure {
                code: "RESOURCE_EXHAUSTED",
                execution: "not_dispatched",
            });
            return super::freeze_hold::Admission::Refused;
        }
        let key = session.key.clone();
        let start_wake = session.idle_park.phase == ParkPhase::Parked;
        session.idle_park.held.push_back(HeldKind::Echo(request));
        session.idle_park.note_busy();
        if start_wake {
            self.begin_park_wake(&key);
        }
        super::freeze_hold::Admission::Held
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn hold_park_stream(
        &mut self,
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        context: StreamOpenContext,
        consumer_expires_at: chrono::DateTime<Utc>,
        request_id: Option<String>,
        response: StreamAdmissionReply,
    ) -> super::freeze_hold::Admission {
        let scope = super::DeviceScope::new(consumer.tenant_id, device_id);
        let Some(session) = self.sessions.get_mut(&scope) else {
            let _ = response.send(Err(RelayError::DeviceOffline));
            return super::freeze_hold::Admission::Refused;
        };
        if session.idle_park.held.len() >= MAX_HELD_PARK_WAKE {
            let _ = response.send(Err(RelayError::Overloaded("parked wake hold is full")));
            return super::freeze_hold::Admission::Refused;
        }
        let key = session.key.clone();
        let start_wake = session.idle_park.phase == ParkPhase::Parked;
        session.idle_park.held.push_back(HeldKind::Stream {
            consumer,
            device_id,
            service_id,
            context,
            consumer_expires_at,
            request_id,
            response,
        });
        session.idle_park.note_busy();
        if start_wake {
            self.begin_park_wake(&key);
        }
        super::freeze_hold::Admission::Held
    }

    /// Sample the fleet once per tick. The actor handles no admissions during
    /// this pass, so the same instant applies to every session. Park directly
    /// on the borrowed session, without copying every session ID or looking
    /// the session up again.
    pub(super) fn maintain_idle_parks(&mut self, now: Instant) {
        let park_after = Duration::from_secs(self.options.idle_data_park_seconds);
        if park_after.is_zero() {
            return;
        }
        let mut expired = IssuedSet::default();
        for session in self.sessions.values_mut() {
            match session.idle_park.phase {
                ParkPhase::Active => {
                    if !session_idle_for_park(session) {
                        session.idle_park.note_busy();
                    } else if session.idle_park.idle_for(now, park_after) {
                        Self::begin_idle_park(session);
                    } else {
                        session.idle_park.note_idle(now);
                    }
                }
                ParkPhase::Waking
                    if session
                        .idle_park
                        .wake_deadline
                        .is_some_and(|deadline| now >= deadline) =>
                {
                    Self::fail_waking_session(session, "DEVICE_OFFLINE");
                    expired.insert((session.key.session_id.as_str(), session.key.epoch));
                }
                ParkPhase::Disabled
                | ParkPhase::Parking
                | ParkPhase::Parked
                | ParkPhase::Waking => {}
            }
        }
        // A burst of wake timeouts costs one ticket scan. No other command
        // can redeem a ticket until this synchronous pass has returned.
        if !expired.is_empty() {
            self.tickets.retain(|_, ticket| {
                ticket.kind != TicketKind::Wake
                    || !expired.contains(&(ticket.session_id.as_str(), ticket.epoch))
            });
        }
    }

    fn begin_idle_park(session: &mut DeviceSession) {
        let message = crate::wire::data_park(
            &session.key.session_id,
            session.key.epoch,
            session.generation,
            &session.connection_id,
        );
        let encoded = match crate::wire::encode_control_message(&message) {
            Ok(encoded) => encoded,
            Err(_) => return,
        };
        if session.idle_park.transition(ParkEvent::BeginPark).is_err() {
            return;
        }
        session.idle_park.park_message_id = message.message_id().to_owned();
        if super::queue_control(&session.control_tx, &session.queue_budget, encoded).is_err() {
            // The carrier is still attached, so a later idle window can retry.
            let _ = session.idle_park.transition(ParkEvent::ParkFailed);
            return;
        }
        session.idle_park.note_busy();
    }

    fn drop_parked_rotation(session: &mut DeviceSession) {
        let Some(rotation) = session.rotation.as_ref() else {
            return;
        };
        if !rotation_droppable_while_parked(rotation) {
            return;
        }
        session.parked_rotation = Some(ParkedRotation::from_runtime(rotation));
        session.rotation = None;
    }

    pub(super) fn materialize_parked_rotation(&mut self, key: &SessionKey) -> bool {
        let max_queue_bytes = self.options.limits.max_queue_bytes.min(4 * 1024 * 1024);
        let Some(session) = self.session_mut(key) else {
            return false;
        };
        if session.rotation.is_some() {
            return true;
        }
        let Some(parked) = session.parked_rotation.clone() else {
            return false;
        };
        let owner_id = crate::runtime::owner_id(&session.owner);
        let mut state = match RotationState::new(
            session.key.session_id.clone(),
            owner_id,
            session.key.epoch,
            parked.generation,
            parked.connection_id.clone(),
            parked.config,
        ) {
            Ok(state) => state,
            Err(_) => return false,
        };
        if state
            .restore_parked_idle(
                parked.generation_high_watermark,
                parked.used_connection_ids.clone(),
            )
            .is_err()
        {
            return false;
        }
        let overlap_timeout_ms = parked.config.overlap_timeout_ms;
        session.rotation = Some(Box::new(super::RotationRuntime {
            state,
            max_roster_entries: parked.max_roster_entries,
            attempt: None,
            attempt_deadline_ms: None,
            snapshot_id: String::new(),
            barrier_rx: None,
            candidate: None,
            old_connection_id: parked.connection_id,
            prepare_message_id: String::new(),
            last_message_id: String::new(),
            abort: crate::actor::AbortExchange::NotSent,
            peer_message_id: String::new(),
            quiesce_message_id: String::new(),
            frozen_message_id: String::new(),
            commit_message_id: String::new(),
            retire_message_id: String::new(),
            peer_pins: crate::actor::PeerPhasePins::default(),
            tombstones: VecDeque::new(),
            fences: crate::actor::RotationFences::default(),
            replayed_frames: 0,
            refused_control_bytes: None,
            pending_ticket: None,
            journal: tunnel_protocol::control_journal::ControlJournal::new(
                tunnel_protocol::control_journal::MAX_JOURNAL_ENTRIES,
                max_queue_bytes,
                crate::runtime::monotonic_millis(),
                crate::runtime::monotonic_millis().saturating_add(overlap_timeout_ms),
            )
            .expect("validated rotation journal bounds"),
            pending_recovery: None,
            recovery: None,
            completed_rotation_diagnostics: None,
        }));
        true
    }

    fn begin_park_wake(&mut self, key: &SessionKey) {
        if self
            .session_for(key)
            .is_some_and(|session| !session.owner_fencing.is_settled())
        {
            return;
        }
        if !self.materialize_parked_rotation(key)
            && self.session_for(key).is_some_and(|session| {
                session.rotation.is_none() && session.parked_rotation.is_some()
            })
        {
            return;
        }
        let handshake_ms = self
            .session_for(key)
            .and_then(|session| {
                session
                    .rotation
                    .as_ref()
                    .map(|rotation| rotation.state.config().handshake_timeout_ms)
                    .or_else(|| {
                        session
                            .parked_rotation
                            .as_ref()
                            .map(ParkedRotation::handshake_timeout_ms)
                    })
            })
            .unwrap_or(10_000);
        let issued = {
            let Some(session) = self.session_mut(key) else {
                return;
            };
            if session.idle_park.phase != ParkPhase::Parked {
                return;
            }
            if session.idle_park.transition(ParkEvent::BeginWake).is_err() {
                return;
            }
            let generation_high_watermark =
                session
                    .rotation
                    .as_ref()
                    .map_or(session.generation, |rotation| {
                        rotation
                            .state
                            .generation_high_watermark()
                            .max(session.generation)
                    });
            let Some(new_generation) = generation_high_watermark.checked_add(1) else {
                let _ = session.idle_park.transition(ParkEvent::WakeFailed);
                return;
            };
            let connection_id = crate::wire::random_token();
            let ticket = crate::wire::random_token();
            session.generation = new_generation;
            session.connection_id = connection_id.clone();
            let wake = crate::wire::data_wake(
                &session.key.session_id,
                session.key.epoch,
                new_generation,
                &connection_id,
                &ticket,
                handshake_ms,
            );
            let wake_message_id = wake.message_id().to_owned();
            session.idle_park.wake_deadline =
                Some(Instant::now() + Duration::from_millis(handshake_ms));
            let encoded = match crate::wire::encode_control_message(&wake) {
                Ok(encoded) => encoded,
                Err(_) => {
                    let _ = session.idle_park.transition(ParkEvent::WakeFailed);
                    return;
                }
            };
            if super::queue_control(&session.control_tx, &session.queue_budget, encoded).is_err() {
                let _ = session.idle_park.transition(ParkEvent::WakeFailed);
                return;
            }
            (
                ticket,
                new_generation,
                connection_id,
                session.identity.tenant_id,
                session.identity.device_id,
                session.identity.spki_fingerprint.clone(),
                session.key.session_id.clone(),
                session.key.epoch,
                session.owner.clone(),
                wake_message_id,
            )
        };
        let (
            ticket,
            generation,
            connection_id,
            tenant_id,
            device_id,
            spki,
            session_id,
            epoch,
            owner,
            welcome_message_id,
        ) = issued;
        let issued_at_wall = Utc::now();
        let expires_at_wall = issued_at_wall
            + ChronoDuration::from_std(crate::wire::TICKET_TTL)
                .unwrap_or_else(|_| ChronoDuration::seconds(10));
        self.tickets.insert(
            ticket.clone(),
            Ticket {
                value: ticket,
                tenant_id,
                device_id,
                spki,
                session_id,
                epoch,
                generation,
                welcome_message_id,
                connection_id,
                issued_at_wall,
                expires_at_wall,
                expires_at: Instant::now() + crate::wire::TICKET_TTL,
                phase: TicketPhase::Issued,
                owner,
                kind: TicketKind::Wake,
                catalog_purpose: String::new(),
                binding_digest: String::new(),
                locator_digest: String::new(),
                authority: TicketAuthority::Relay,
            },
        );
    }

    fn fail_waking_session(session: &mut DeviceSession, code: &'static str) {
        if session.idle_park.phase == ParkPhase::Waking {
            let _ = session.idle_park.transition(ParkEvent::WakeFailed);
            session.idle_park.wake_deadline = None;
            Self::drop_parked_rotation(session);
        }
        Self::refuse_park_holds(session, code);
    }

    pub(super) fn fail_park_wake(&mut self, key: &SessionKey, code: &'static str) {
        self.tickets.retain(|_, ticket| {
            !(ticket.session_id == key.session_id
                && ticket.epoch == key.epoch
                && matches!(ticket.kind, TicketKind::Wake))
        });
        if let Some(session) = self.session_mut(key) {
            Self::fail_waking_session(session, code);
        }
    }

    pub(super) fn complete_idle_park(&mut self, key: &SessionKey) {
        let wake = if let Some(session) = self.session_mut(key)
            && session.idle_park.phase == ParkPhase::Parking
        {
            let _ = session.idle_park.transition(ParkEvent::Parked);
            session.active_carrier = None;
            session.idle_park.park_message_id = String::new();
            // Return spare request storage only at the cold boundary. Never
            // discard late-frame fences, credits or opens held during parking.
            session.streams.shrink_to_fit();
            session.pending.shrink_to_fit();
            session.unary_tombstones.shrink_to_fit();
            session.http_credit_waiting.shrink_to_fit();
            Self::drop_parked_rotation(session);
            !session.idle_park.held.is_empty()
        } else {
            false
        };
        if wake {
            self.begin_park_wake(key);
        }
    }

    pub(super) fn handle_data_parked(
        &mut self,
        key: &SessionKey,
        parked: tunnel_protocol::DataParked,
    ) {
        let Some(session) = self.session_for(key) else {
            return;
        };
        if parked.session_id != key.session_id || parked.epoch != key.epoch {
            return;
        }
        if session.idle_park.phase == ParkPhase::Parking
            && (session.idle_park.park_message_id.is_empty()
                || parked.reply_to == session.idle_park.park_message_id)
        {
            self.complete_idle_park(key);
        }
    }

    pub(super) fn finish_park_wake(&mut self, key: &SessionKey) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        // Only a verified, installed wake carrier reaches this point. Its
        // predecessor may have been parked for several rotation intervals.
        // Do not immediately replace the new socket while admitting held work.
        session.last_rotation = Instant::now();
        session.rotation_deferred_since = None;
        session.rotation_unready_since = None;
        let held = std::mem::take(&mut session.idle_park.held);
        for item in held {
            match item {
                HeldKind::Echo(request) => {
                    let _ = self.admit_unary_echo(request, true);
                }
                HeldKind::Stream {
                    consumer,
                    device_id,
                    service_id,
                    context,
                    consumer_expires_at,
                    request_id,
                    response,
                } => {
                    let _ = self.admit_consumer_stream(
                        consumer,
                        device_id,
                        service_id,
                        context,
                        consumer_expires_at,
                        request_id,
                        response,
                        true,
                    );
                }
            }
        }
    }

    pub(super) fn refuse_park_holds_on_close(&mut self, session: &mut DeviceSession) {
        Self::refuse_park_holds(session, "DEVICE_OFFLINE");
    }

    fn refuse_park_holds(session: &mut DeviceSession, code: &'static str) {
        for item in std::mem::take(&mut session.idle_park.held) {
            match item {
                HeldKind::Echo(request) => {
                    let _ = request.response.send(EchoOutcome::Failure {
                        code,
                        execution: "not_dispatched",
                    });
                }
                HeldKind::Stream { response, .. } => {
                    let _ = response.send(Err(RelayError::DeviceOffline));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor::{
        fleet_maintenance_tests::{identity, key},
        stream_identity_tests::{admitted_control_actor, enable_active_rotation},
    };

    #[test]
    fn successful_wake_starts_a_full_rotation_interval() {
        let active = key(0);
        let (mut actor, _control) = admitted_control_actor(identity(&active, 0), active.clone());
        enable_active_rotation(&mut actor, &active);
        let session = actor.session_mut(&active).unwrap();
        let interval = Duration::from_millis(
            session
                .rotation
                .as_ref()
                .unwrap()
                .state
                .config()
                .rotation_interval_ms,
        );
        let before = Instant::now();
        session.last_rotation = before - interval;
        session.rotation_deferred_since = Some(before);
        session.rotation_unready_since = Some(before);
        assert!(session.rotation_is_due(before));

        actor.finish_park_wake(&active);
        let session = actor.session_for(&active).unwrap();
        assert!(session.last_rotation >= before);
        assert!(session.rotation_deferred_since.is_none());
        assert!(session.rotation_unready_since.is_none());
        let deadline = session.last_rotation + interval;
        assert!(!session.rotation_is_due(deadline - Duration::from_millis(1)));
        assert!(session.rotation_is_due(deadline));
    }

    #[test]
    fn completed_park_releases_spare_storage_and_preserves_stream_fences() {
        let active = key(0);
        let (mut actor, _control) = admitted_control_actor(identity(&active, 0), active.clone());
        let session = actor.session_mut(&active).unwrap();
        session.idle_park = SessionPark::selected(true);
        session.idle_park.transition(ParkEvent::BeginPark).unwrap();
        session.idle_park.park_message_id = "park-request".into();
        session.streams.reserve(16);
        session.pending.reserve(16);
        session.unary_tombstones.reserve(16);
        session.http_credit_waiting.reserve(16);
        session.forgotten_stream_through = 17;
        actor.complete_idle_park(&active);
        let session = actor.session_for(&active).unwrap();
        assert_eq!(session.idle_park.phase, ParkPhase::Parked);
        assert_eq!(session.idle_park.park_message_id.capacity(), 0);
        assert_eq!(session.streams.capacity(), 0);
        assert_eq!(session.pending.capacity(), 0);
        assert_eq!(session.unary_tombstones.capacity(), 0);
        assert_eq!(session.http_credit_waiting.capacity(), 0);
        assert_eq!(session.forgotten_stream_through, 17);
    }

    #[test]
    fn idle_park_sweep_restarts_busy_window_and_parks_only_once() {
        let active = key(0);
        let (mut actor, control) = admitted_control_actor(identity(&active, 0), active.clone());
        enable_active_rotation(&mut actor, &active);
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let session = actor.session_mut(&active).unwrap();
        session.attach_data_for_test(tx);
        session.idle_park = SessionPark::selected(true);
        let start = Instant::now();
        let window = Duration::from_secs(60);
        actor.options.idle_data_park_seconds = 0;
        actor.maintain_idle_parks(start);
        assert_eq!(actor.sessions[&active.scope()].idle_park.idle_since, None);

        actor.options.idle_data_park_seconds = window.as_secs();
        actor.maintain_idle_parks(start);
        assert_eq!(
            actor.sessions[&active.scope()].idle_park.idle_since,
            Some(start)
        );
        actor.session_mut(&active).unwrap().queued_bytes = 1;
        actor.maintain_idle_parks(start + window);
        assert_eq!(actor.sessions[&active.scope()].idle_park.idle_since, None);
        actor.session_mut(&active).unwrap().queued_bytes = 0;
        let restart = start + window + Duration::from_millis(500);
        actor.maintain_idle_parks(restart);
        actor.maintain_idle_parks(restart + window - Duration::from_millis(1));
        assert!(control.rx.is_empty());
        actor.maintain_idle_parks(restart + window);
        actor.maintain_idle_parks(restart + window * 2);
        assert_eq!(control.rx.len(), 1);
        let park = &actor.sessions[&active.scope()].idle_park;
        assert_eq!(park.phase, ParkPhase::Parking);
        assert_eq!(park.idle_since, None);
    }

    #[test]
    fn idle_park_sweep_expires_only_due_wakes_and_their_tickets() {
        let start = Instant::now();
        let later = start + Duration::from_millis(500);
        let parked = key(0);
        let (mut actor, _control) = admitted_control_actor(identity(&parked, 0), parked.clone());
        actor.options.idle_data_park_seconds = 60;
        actor.session_mut(&parked).unwrap().idle_park = SessionPark::selected_lazy();
        for (index, deadline) in [(1, start), (2, start), (3, later)] {
            let waking = key(index);
            let (mut donor, _control) =
                admitted_control_actor(identity(&waking, index), waking.clone());
            enable_active_rotation(&mut donor, &waking);
            donor.session_mut(&waking).unwrap().idle_park = SessionPark::selected_lazy();
            donor.begin_park_wake(&waking);
            let session = donor.session_mut(&waking).unwrap();
            assert_eq!(session.idle_park.phase, ParkPhase::Waking);
            session.idle_park.wake_deadline = Some(deadline);
            actor.sessions.extend(donor.sessions);
            actor.tickets.extend(donor.tickets);
        }
        assert_eq!(actor.tickets.len(), 3);
        // The same session can have other ticket kinds. A different epoch
        // must survive even if it has the same session text and ticket kind.
        let mut initial = actor
            .tickets
            .values()
            .find(|ticket| ticket.session_id == key(1).session_id)
            .unwrap()
            .clone();
        let mut other_epoch = initial.clone();
        other_epoch.epoch += 1;
        other_epoch.value = "other-epoch".to_owned();
        actor.tickets.insert(other_epoch.value.clone(), other_epoch);
        initial.kind = TicketKind::Initial;
        initial.value = "initial".to_owned();
        actor.tickets.insert(initial.value.clone(), initial);

        actor.maintain_idle_parks(start);
        assert_eq!(
            actor.sessions[&parked.scope()].idle_park.phase,
            ParkPhase::Parked
        );
        for index in [1, 2] {
            let session = &actor.sessions[&key(index).scope()];
            assert_eq!(session.idle_park.phase, ParkPhase::Parked);
            assert_eq!(session.idle_park.wake_deadline, None);
            assert!(session.rotation.is_none());
            assert!(session.parked_rotation.is_some());
        }
        let pending = &actor.sessions[&key(3).scope()];
        assert_eq!(pending.idle_park.phase, ParkPhase::Waking);
        assert_eq!(pending.idle_park.wake_deadline, Some(later));
        assert_eq!(actor.tickets.len(), 3);
        assert!(
            actor
                .tickets
                .values()
                .any(|ticket| ticket.session_id == key(3).session_id)
        );
        actor.maintain_idle_parks(later);
        assert_eq!(actor.tickets.len(), 2);
        assert!(actor.tickets.contains_key("initial"));
        assert!(actor.tickets.contains_key("other-epoch"));
    }

    #[test]
    fn park_transition_table_covers_every_legal_and_illegal_pair() {
        let phases = [
            ParkPhase::Disabled,
            ParkPhase::Active,
            ParkPhase::Parking,
            ParkPhase::Parked,
            ParkPhase::Waking,
        ];
        let events = [
            ParkEvent::Select,
            ParkEvent::SelectLazy,
            ParkEvent::BeginPark,
            ParkEvent::Parked,
            ParkEvent::BeginWake,
            ParkEvent::Woke,
            ParkEvent::WakeFailed,
            ParkEvent::ParkFailed,
        ];
        for phase in phases {
            for event in events {
                let legal = matches!(
                    (phase, event),
                    (ParkPhase::Disabled, ParkEvent::Select)
                        | (ParkPhase::Disabled, ParkEvent::SelectLazy)
                        | (ParkPhase::Active, ParkEvent::BeginPark)
                        | (ParkPhase::Parking, ParkEvent::Parked)
                        | (ParkPhase::Parking, ParkEvent::ParkFailed)
                        | (ParkPhase::Parked, ParkEvent::BeginWake)
                        | (ParkPhase::Waking, ParkEvent::Woke)
                        | (ParkPhase::Waking, ParkEvent::WakeFailed)
                );
                assert_eq!(phase.on_event(event).is_ok(), legal, "{phase:?} {event:?}");
            }
        }
    }

    #[test]
    fn default_phase_stays_disabled_until_selected() {
        let park = SessionPark::default();
        assert_eq!(park.phase, ParkPhase::Disabled);
        assert!(!park.is_selected());
        assert!(!park.parked_or_waking());
    }

    #[test]
    fn lazy_select_starts_parked() {
        let park = SessionPark::selected_lazy();
        assert_eq!(park.phase, ParkPhase::Parked);
        assert!(park.is_selected());
        assert!(park.parked_or_waking());
    }
}
