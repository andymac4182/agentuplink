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
    DeviceSession, DispatchRequest, EchoOutcome, RelayActor, RelayError, SessionKey,
    StreamAdmissionReply, StreamOpenContext, Ticket, TicketAuthority, TicketKind, TicketPhase,
};
use tunnel_catalog::AuthenticatedConsumer;
use tunnel_protocol::rotation::RotationPhase;
use uuid::Uuid;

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
    pub(super) wake_message_id: String,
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

    pub(super) fn maintain_idle_park(&mut self, key: &SessionKey) {
        let park_after = Duration::from_secs(self.options.idle_data_park_seconds);
        if park_after.is_zero() {
            return;
        }
        let now = Instant::now();
        let action = {
            let Some(session) = self.session_for(key) else {
                return;
            };
            if !session.idle_park.is_selected() {
                return;
            }
            if session.idle_park.phase == ParkPhase::Waking
                && session
                    .idle_park
                    .wake_deadline
                    .is_some_and(|deadline| now >= deadline)
            {
                2
            } else if session_idle_for_park(session) {
                if session.idle_park.idle_for(now, park_after) {
                    1
                } else {
                    0
                }
            } else {
                0
            }
        };
        if let Some(session) = self.session_mut(key) {
            if session_idle_for_park(session) {
                session.idle_park.note_idle(now);
            } else if session.idle_park.phase == ParkPhase::Active {
                session.idle_park.note_busy();
            }
        }
        match action {
            1 => self.begin_idle_park(key),
            2 => self.fail_park_wake(key, "DEVICE_OFFLINE"),
            _ => {}
        }
    }

    fn begin_idle_park(&mut self, key: &SessionKey) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        if !session_idle_for_park(session) {
            return;
        }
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

    fn begin_park_wake(&mut self, key: &SessionKey) {
        let handshake_ms = self
            .session_for(key)
            .and_then(|session| session.rotation.as_ref())
            .map_or(10_000, |rotation| {
                rotation.state.config().handshake_timeout_ms
            });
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
            let Some(new_generation) = session
                .rotation
                .as_ref()
                .and_then(|rotation| rotation.state.generation_high_watermark().checked_add(1))
                .or_else(|| session.generation.checked_add(1))
            else {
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
            session.idle_park.wake_message_id = wake.message_id().to_owned();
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
                session.idle_park.wake_message_id.clone(),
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

    pub(super) fn finish_park_wake(&mut self, key: &SessionKey) {
        self.drain_park_holds(key, None);
    }

    pub(super) fn fail_park_wake(&mut self, key: &SessionKey, code: &'static str) {
        if let Some(session) = self.session_mut(key)
            && session.idle_park.phase == ParkPhase::Waking
        {
            let _ = session.idle_park.transition(ParkEvent::WakeFailed);
            session.idle_park.wake_deadline = None;
        }
        self.tickets.retain(|_, ticket| {
            !(ticket.session_id == key.session_id
                && ticket.epoch == key.epoch
                && matches!(ticket.kind, TicketKind::Wake))
        });
        self.drain_park_holds(key, Some(code));
    }

    pub(super) fn complete_idle_park(&mut self, key: &SessionKey) {
        let wake = if let Some(session) = self.session_mut(key)
            && session.idle_park.phase == ParkPhase::Parking
        {
            let _ = session.idle_park.transition(ParkEvent::Parked);
            session.active_carrier = None;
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

    fn drain_park_holds(&mut self, key: &SessionKey, refuse: Option<&'static str>) {
        let held = self
            .session_mut(key)
            .map(|session| std::mem::take(&mut session.idle_park.held))
            .unwrap_or_default();
        for item in held {
            match item {
                HeldKind::Echo(request) => {
                    if let Some(code) = refuse {
                        let _ = request.response.send(EchoOutcome::Failure {
                            code,
                            execution: "not_dispatched",
                        });
                    } else {
                        let _ = self.admit_unary_echo(request, true);
                    }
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
                    if refuse.is_some() {
                        let _ = response.send(Err(RelayError::DeviceOffline));
                    } else {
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
    }

    pub(super) fn refuse_park_holds_on_close(&mut self, session: &mut DeviceSession) {
        for item in session.idle_park.held.drain(..) {
            match item {
                HeldKind::Echo(request) => {
                    let _ = request.response.send(EchoOutcome::Failure {
                        code: "DEVICE_OFFLINE",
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
}
