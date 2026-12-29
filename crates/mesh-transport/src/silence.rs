//! Classify peer silence from transport progress counters.
//!
//! Feed one observation per [`STEP`]. A local scheduling pause must yield
//! one observation when the caller resumes. Advancing the receive counter
//! clears suspicion. Keep the outstanding-work counter stable while the
//! connection owes no answer. Carrier adapters define the counters and own
//! request admission, notification, and shutdown.

use std::time::Duration;

/// How often a connection is looked at.  Silence is counted in these steps
/// and not by the clock, so a pause of this process counts as one step and
/// does not make its peers look silent.
pub const STEP: Duration = Duration::from_millis(250);

/// The round trips that silence lasts at the least, for a distant peer.
const ROUND_TRIPS: u32 = 4;

/// When a peer that acknowledges nothing is given up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerSilence {
    /// How long nothing arrives before requests that wait for a response
    /// head fail.
    pub notice: Duration,
    /// How long a peer may be held up or cut off and still keep its
    /// connection.  The first question after that is the last one.  A peer
    /// that does not answer is asked again at least once in every
    /// [`Self::notice`], so the end comes about two seconds after this.
    pub close: Duration,
    /// The longest a new connection may take instead of the ordinary
    /// handshake timeout.
    pub connect: Duration,
}

impl Default for PeerSilence {
    fn default() -> Self {
        Self {
            notice: Duration::from_secs(1),
            close: Duration::from_secs(4),
            connect: Duration::from_secs(3),
        }
    }
}

impl PeerSilence {
    /// Whether the notice, closure and connect timings form a usable policy.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.notice >= STEP && self.close > self.notice && !self.connect.is_zero()
    }
}

/// What two looks at a connection tell.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Heard {
    /// Something arrived, or nothing was asked.
    Answering,
    /// Nothing arrived for [`PeerSilence::notice`].
    Silent,
    /// Nothing arrived for [`PeerSilence::close`], and no answer to a question
    /// after that.
    Gone,
}

/// The packets seen on one connection, and the steps since one was due.
#[derive(Debug, Default)]
pub struct Unanswered {
    received: u64,
    asked: u64,
    steps: u32,
    /// Everything asked by the last look.
    last_asked: u64,
    /// The look that saw the first question after [`PeerSilence::close`].
    /// Later ones do not count: a distant peer is asked again before its
    /// answer to this one can be here.
    last_question: Option<u32>,
}

impl Unanswered {
    /// Take one look, [`STEP`] after the last one.
    pub fn look(
        &mut self,
        received: u64,
        asked: u64,
        rtt: Duration,
        limits: &PeerSilence,
    ) -> Heard {
        if received != self.received {
            *self = Self {
                received,
                asked,
                steps: 0,
                last_asked: asked,
                last_question: None,
            };
            return Heard::Answering;
        }
        if asked == self.asked {
            return Heard::Answering;
        }
        // The look that first finds a question counts as none: it may have
        // been sent just now.
        let waited = STEP * self.steps;
        let distance = rtt.saturating_mul(ROUND_TRIPS);
        // It was asked at most a step before the look that saw it.
        let asked_at = STEP * self.steps.saturating_sub(1);
        if asked != self.last_asked && asked_at >= limits.close.max(distance.saturating_mul(3)) {
            self.last_question.get_or_insert(self.steps);
        }
        self.last_asked = asked;
        let answer_due = self.last_question.map(|asked| STEP * (self.steps - asked));
        self.steps = self.steps.saturating_add(1);
        if answer_due.is_some_and(|due| due >= distance.max(STEP * 2)) {
            Heard::Gone
        } else if waited >= limits.notice.max(distance) {
            Heard::Silent
        } else {
            Heard::Answering
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEAR: Duration = Duration::from_millis(1);

    /// What the look `steps` after the first one tells.
    fn after(unanswered: &mut Unanswered, steps: u32, rtt: Duration) -> Heard {
        let (received, asked) = (unanswered.received, unanswered.asked + 1);
        let mut heard = Heard::Answering;
        for _ in 0..=steps {
            heard = unanswered.look(received, asked, rtt, &PeerSilence::default());
        }
        heard
    }

    /// When a peer that never answers is given up, if QUIC asks for the first
    /// time again after `first`, and twice as long after that each time.
    fn given_up(first: Duration, rtt: Duration) -> Duration {
        let mut unanswered = heard_once();
        let (mut asked, mut next, mut wait) = (2, first, first);
        for step in 0.. {
            while next <= STEP * step {
                asked += 1;
                wait *= 2;
                next += wait;
            }
            let heard = unanswered.look(1, asked, rtt, &PeerSilence::default());
            if heard == Heard::Gone {
                return STEP * step;
            }
        }
        unreachable!("it is given up at some time")
    }

    fn heard_once() -> Unanswered {
        let mut unanswered = Unanswered::default();
        unanswered.look(1, 1, NEAR, &PeerSilence::default());
        unanswered
    }

    #[test]
    fn a_question_without_an_answer_is_silence_after_a_second() {
        assert_eq!(after(&mut heard_once(), 3, NEAR), Heard::Answering);
        assert_eq!(after(&mut heard_once(), 4, NEAR), Heard::Silent);
        // It was not asked again, so it had no chance to answer.
        assert_eq!(after(&mut heard_once(), 100, NEAR), Heard::Silent);
    }

    #[test]
    fn the_end_comes_with_the_first_question_after_four_seconds() {
        let close = PeerSilence::default().close;
        for first in 26..400 {
            let first = Duration::from_millis(first);
            let given_up = given_up(first, NEAR);
            // What was asked before `close` may have been lost on the way.
            let mut last = first;
            while last < close {
                last = last * 2 + first;
            }
            assert!(given_up >= last + STEP, "{first:?}: {given_up:?}");
            assert!(given_up <= close * 2 + STEP * 4, "{first:?}: {given_up:?}");
        }
    }

    #[test]
    fn a_quiet_connection_that_asked_nothing_is_never_silent() {
        let mut unanswered = heard_once();
        for _ in 0..1_000 {
            let heard = unanswered.look(1, 1, NEAR, &PeerSilence::default());
            assert_eq!(heard, Heard::Answering);
        }
    }

    #[test]
    fn anything_that_arrives_starts_the_count_again() {
        let mut unanswered = heard_once();
        assert_eq!(after(&mut unanswered, 11, NEAR), Heard::Silent);
        let heard = unanswered.look(2, 9, NEAR, &PeerSilence::default());
        assert_eq!(heard, Heard::Answering);
        assert_eq!(after(&mut unanswered, 3, NEAR), Heard::Answering);
    }

    #[test]
    fn a_distant_peer_gets_the_round_trips_it_needs() {
        let far = Duration::from_millis(500);
        assert_eq!(after(&mut heard_once(), 7, far), Heard::Answering);
        assert_eq!(after(&mut heard_once(), 8, far), Heard::Silent);
        // Twelve of them, and four more for the last answer.
        assert!(given_up(Duration::from_millis(600), far) >= Duration::from_secs(8));
    }

    /// A distant peer is asked again, every second at the least, before the
    /// answer to the last question can be here.
    #[test]
    fn a_distant_peer_that_is_asked_all_the_time_is_given_up() {
        for rtt in [1, 100, 200, 300, 400, 500] {
            let rtt = Duration::from_millis(rtt);
            for every in 1..=5 {
                let mut unanswered = heard_once();
                let mut asked = 1;
                let gone = (0..400_u32).find(|step| {
                    asked += u64::from(step % every == 0);
                    let heard = unanswered.look(1, asked, rtt, &PeerSilence::default());
                    heard == Heard::Gone
                });
                let gone = STEP * gone.expect("it is given up");
                let distance = rtt * ROUND_TRIPS;
                let close = PeerSilence::default().close.max(distance * 3);
                assert!(gone >= close + distance, "{rtt:?} {every}: {gone:?}");
                let most = close + distance.max(STEP * 2) + STEP * (every + 3);
                assert!(gone <= most, "{rtt:?} {every}: {gone:?}");
            }
        }
    }

    #[test]
    fn limits_that_cannot_work_are_refused() {
        assert!(PeerSilence::default().is_valid());
        let close = Duration::from_secs(1);
        assert!(
            !PeerSilence {
                close,
                ..PeerSilence::default()
            }
            .is_valid()
        );
        let notice = Duration::ZERO;
        assert!(
            !PeerSilence {
                notice,
                ..PeerSilence::default()
            }
            .is_valid()
        );
    }

    #[test]
    fn extreme_round_trip_samples_do_not_overflow() {
        let mut detector = Unanswered::default();
        let limits = PeerSilence::default();
        for asked in 1..=20 {
            assert_eq!(
                detector.look(0, asked, Duration::MAX, &limits),
                Heard::Answering
            );
        }
        assert_eq!(
            detector.look(1, 20, Duration::MAX, &limits),
            Heard::Answering
        );
    }
}
