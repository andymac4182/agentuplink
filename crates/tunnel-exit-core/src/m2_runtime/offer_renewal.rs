//! `http-open-renew-v1`: offers that the exit sends on their own for a while
//! after a call, so that the next call finds a fresh one at its owner.
//!
//! Such an offer is exactly the one that an OPENED carries. It grants nothing
//! and expires on the same two clocks.

use std::time::{Duration, Instant, SystemTime};

use tunnel_protocol::http_open::{MAX_LIFETIME, RENEW_EVERY, RENEW_FOR};
use tunnel_protocol::rotation::RotationPhase;

use super::{ClientError, ControlMessage, DualDeadline, M2Actor, message_id};

/// How long an offer may wait for the writer. Its owner can't see that wait,
/// and goes by the offer for up to 1.6 seconds of its two, trip included. A
/// later one is left out: this process stood still, and nobody asked for it.
const WRITE_WITHIN: Duration = Duration::from_millis(200);

/// An owner counts on the full lifetime. An exit that gives a permission less
/// time than that makes no offers of its own.
pub(super) fn supported(limits: &crate::config::LimitsConfig) -> bool {
    limits.http_open_renew && u128::from(limits.grant_timeout_ms) >= MAX_LIFETIME.as_millis()
}

/// Whether this session sends offers of its own.
#[derive(Clone, Copy, Debug, Default)]
pub(super) enum Renewal {
    /// Not selected by both ends.
    #[default]
    Disabled,
    /// No call asked for it lately.
    Quiet,
    Warm {
        /// On both clocks: a machine that slept through it has nothing to
        /// send when it wakes.
        until: DualDeadline,
        next: Instant,
    },
}

impl Renewal {
    pub(super) const fn negotiated(selected: bool) -> Self {
        if selected {
            Self::Quiet
        } else {
            Self::Disabled
        }
    }

    /// A call asked for offers. Its own OPENED has just carried one.
    pub(super) fn asked(&mut self, now: Instant, wall: SystemTime) {
        if matches!(self, Self::Disabled) {
            return;
        }
        *self = match (
            DualDeadline::new(now, wall, RENEW_FOR),
            now.checked_add(RENEW_EVERY),
        ) {
            (Some(until), Some(next)) => Self::Warm { until, next },
            _ => Self::Quiet,
        };
    }

    /// When to look again. `None` sets no timer.
    pub(super) const fn next(&self) -> Option<Instant> {
        match self {
            Self::Disabled | Self::Quiet => None,
            Self::Warm { next, .. } => Some(*next),
        }
    }

    /// Whether to send an offer now. The next one is a whole interval from
    /// now, so a late turn is never made up for.
    pub(super) fn due(&mut self, now: Instant, wall: SystemTime) -> bool {
        let Self::Warm { until, next } = *self else {
            return false;
        };
        if until.expired_at(now, wall) {
            *self = Self::Quiet;
            return false;
        }
        if now < next {
            return false;
        }
        *self = now
            .checked_add(RENEW_EVERY)
            .map_or(Self::Quiet, |next| Self::Warm { until, next });
        true
    }
}

pub(super) async fn sleep_until(next: Option<Instant>) {
    match next {
        Some(next) => tokio::time::sleep_until(next.into()).await,
        None => std::future::pending().await,
    }
}

impl M2Actor {
    /// Offer the stream IDs after the last one seen. A session that is moving
    /// or whose writer is busy sends none and looks again later.
    pub(super) fn renew_http_open_offer(&mut self) -> Result<(), ClientError> {
        self.expire_http_open_anchors()?;
        if !self.openings.renewal.due(Instant::now(), SystemTime::now()) {
            return Ok(());
        }
        let stream_id = self.openings.last_opened_stream;
        if stream_id == 0
            || !self.admission.accepting()
            || self.admission.writes_frozen()
            || self.rotation.phase() != RotationPhase::Active
            || self.recovery.is_some()
            || !self.http_open_anchor_slot_available()
        {
            return Ok(());
        }
        let expires = self.new_http_open_deadline().ok_or_else(|| {
            ClientError::Protocol("HTTP opening anchor deadline overflow".to_owned())
        })?;
        let id = message_id();
        let generation = self.active.key.generation;
        let offer = ControlMessage::HttpOpenOffer(tunnel_protocol::HttpOpenOffer {
            message_id: id.clone(),
            session_id: self.session.session_id.clone(),
            epoch: self.session.epoch,
            generation,
            stream_id,
        });
        let written_by = expires.shorten(WRITE_WITHIN).unwrap_or(expires);
        match self.send_unless_late(&offer, written_by) {
            Ok(()) => self.keep_http_open_anchor(id, stream_id, generation, expires, true),
            Err(ClientError::QueueLimit) => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

/// How long the timer of a warm session is set for, at most.
const _: () = assert!(RENEW_EVERY.as_millis() < RENEW_FOR.as_millis());

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn a_call_starts_one_offer_a_second_for_thirty_seconds() {
        let (start, wall) = (Instant::now(), SystemTime::now());
        let mut renewal = Renewal::negotiated(true);
        assert!(
            renewal.next().is_none(),
            "a session that is not asked sets no timer"
        );
        renewal.asked(start, wall);
        let mut sent = 0;
        for ms in (0..60_000).step_by(100) {
            let after = Duration::from_millis(ms);
            if renewal.due(start + after, wall + after) {
                sent += 1;
                assert_eq!(after, SECOND * sent, "one interval apart");
            }
        }
        assert_eq!(sent, 29);
        assert!(renewal.next().is_none(), "and then no timer is left");
    }

    #[test]
    fn a_busy_session_sends_none_of_its_own() {
        let (start, wall) = (Instant::now(), SystemTime::now());
        let mut renewal = Renewal::negotiated(true);
        for step in 0..100 {
            let after = Duration::from_millis(900) * step;
            assert!(!renewal.due(start + after, wall + after));
            renewal.asked(start + after, wall + after);
        }
    }

    #[test]
    fn a_machine_that_slept_sends_nothing_when_it_wakes() {
        let (start, wall) = (Instant::now(), SystemTime::now());
        let mut renewal = Renewal::negotiated(true);
        renewal.asked(start, wall);
        // This clock stops during sleep on Linux and macOS. The other doesn't.
        assert!(!renewal.due(start + SECOND, wall + Duration::from_secs(3_600)));
        assert!(renewal.next().is_none());
        // Nor when the wall clock went back.
        renewal.asked(start, wall);
        assert!(!renewal.due(start + SECOND, wall - SECOND));
        assert!(renewal.next().is_none());
    }

    #[test]
    fn a_late_turn_is_not_made_up_for() {
        let (start, wall) = (Instant::now(), SystemTime::now());
        let mut renewal = Renewal::negotiated(true);
        renewal.asked(start, wall);
        let late = SECOND * 5;
        assert!(renewal.due(start + late, wall + late));
        assert!(!renewal.due(start + late, wall + late));
        assert_eq!(renewal.next(), Some(start + late + SECOND));
    }

    #[test]
    fn a_session_without_the_feature_never_starts() {
        let mut renewal = Renewal::negotiated(false);
        renewal.asked(Instant::now(), SystemTime::now());
        assert!(renewal.next().is_none());
    }
}
