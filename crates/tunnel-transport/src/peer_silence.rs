//! Noticing within about a second that a peer relay stopped answering
//! (task row M7-C237).
//!
//! QUIC gives a connection up once nothing arrived for the whole liveness
//! timeout, 15 s by default, whatever was sent meanwhile.  A killed relay
//! says no goodbye, so every request on its connection waited that long.
//!
//! A running peer acknowledges what it is sent within a round trip and 25 ms.
//! [`PeerSilence`] goes by that: once this side has sent something that asks
//! for an acknowledgement and *nothing at all* arrives, the connection is
//! silent.  A quiet stream is not silence, and neither is a connection on
//! which this side sent nothing.
//!
//! Silence has two steps, because a peer can also be merely held up.  After
//! [`PeerSilence::notice`] requests that still wait for their response head
//! fail with [`PeerTransportError::Silent`].  Only when the peer was asked
//! again after [`PeerSilence::close`], and did not answer that either, is the
//! connection closed, with everything on it.  Anything that arrives in between
//! ends the silence, so a shorter interruption costs no connection.
//!
//! A lost request is never sent again by this side, so nothing runs twice.
//!
//! [`PeerTransportError::Silent`]: crate::PeerTransportError::Silent

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::watch,
    time::{MissedTickBehavior, interval},
};

/// How often a connection is looked at.  Silence is counted in these steps
/// and not by the clock, so a pause of this process counts as one step and
/// does not make its peers look silent.
pub(crate) const STEP: Duration = Duration::from_millis(250);

/// The round trips that silence lasts at the least, for a distant peer.
pub(crate) const ROUND_TRIPS: u32 = 4;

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
    pub(crate) fn is_valid(&self) -> bool {
        self.notice >= STEP && self.close > self.notice && !self.connect.is_zero()
    }
}

/// What two looks at a connection tell.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Heard {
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
pub(crate) struct Unanswered {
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
    pub(crate) fn look(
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
        let distance = rtt * ROUND_TRIPS;
        // It was asked at most a step before the look that saw it.
        let asked_at = STEP * self.steps.saturating_sub(1);
        if asked != self.last_asked && asked_at >= limits.close.max(distance * 3) {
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

/// Everything sent that a peer has to acknowledge.  Acknowledgements
/// themselves are not among it: a connection that only answers its peer
/// expects nothing back.
fn asked(sent: &quinn::FrameStats) -> u64 {
    [
        sent.stream,
        // What quinn sends again and again to a peer that owes an answer.
        sent.immediate_ack,
        sent.ping,
        sent.ack_frequency,
        sent.max_data,
        sent.max_stream_data,
        sent.max_streams_bidi,
        sent.max_streams_uni,
        sent.data_blocked,
        sent.stream_data_blocked,
        sent.streams_blocked_bidi,
        sent.streams_blocked_uni,
        sent.reset_stream,
        sent.stop_sending,
        sent.new_connection_id,
        sent.retire_connection_id,
        sent.crypto,
        sent.path_challenge,
    ]
    .iter()
    .sum()
}

/// Publish in `last_look` whether the connection is silent, and return once its
/// peer is gone.  Never returns without `limits`.
pub(crate) async fn until_gone(
    connection: &quinn::Connection,
    limits: Option<PeerSilence>,
    last_look: &LastLook,
) {
    let Some(limits) = limits else {
        return std::future::pending().await;
    };
    let mut steps = interval(STEP);
    steps.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut unanswered = Unanswered::default();
    loop {
        steps.tick().await;
        let stats = connection.stats();
        let heard = unanswered.look(
            stats.udp_rx.datagrams,
            asked(&stats.frame_tx),
            stats.path.rtt,
            &limits,
        );
        last_look.publish(heard, stats.udp_rx.datagrams);
        if heard == Heard::Gone {
            return;
        }
    }
}

/// What the last look at a connection found.  It can be [`STEP`] old, and the
/// peer may have been heard again since.
#[derive(Clone, Debug)]
pub(crate) struct LastLook {
    silent: watch::Sender<bool>,
    /// What had arrived by the last look that found it silent.
    received: Arc<AtomicU64>,
}

impl Default for LastLook {
    fn default() -> Self {
        Self {
            silent: watch::Sender::new(false),
            received: Arc::default(),
        }
    }
}

impl LastLook {
    pub(crate) fn publish(&self, heard: Heard, received: u64) {
        let now = heard != Heard::Answering;
        if now {
            // First, because whoever reads `silent` compares with this.  A
            // look that heard the peer leaves it alone: until `silent` says
            // so too, the new count would make the peer look silent.
            self.received.store(received, Ordering::Release);
        }
        self.silent
            .send_if_modified(|silent| std::mem::replace(silent, now) != now);
    }

    /// Whether the peer is silent, when `received` packets have arrived now.
    pub(crate) fn is_silent(&self, received: u64) -> bool {
        *self.silent.borrow() && received == self.received.load(Ordering::Acquire)
    }

    /// Resolve once a look has found that the peer is not silent.
    pub(crate) async fn heard_again(&self) {
        let mut silent = self.silent.subscribe();
        if silent.wait_for(|silent| !*silent).await.is_err() {
            std::future::pending().await
        }
    }

    /// Resolve once the peer is silent.  `received` counts the packets that
    /// have arrived when it is called.
    pub(crate) async fn silence(&self, received: impl Fn() -> u64) {
        let mut silent = self.silent.subscribe();
        loop {
            if silent.wait_for(|silent| *silent).await.is_err() {
                // The connection is being dropped, which its streams report.
                return std::future::pending().await;
            }
            if self.is_silent(received()) {
                return;
            }
            // It was heard again.  The next look says so.
            let _ = silent.changed().await;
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

    /// A look can be a quarter of a second old.  What it found is no reason to
    /// fail a request that the peer has begun to answer again.
    #[tokio::test(start_paused = true)]
    async fn silence_that_has_just_ended_fails_nothing() {
        const WHILE: Duration = Duration::from_secs(60);
        let last = LastLook::default();
        last.publish(Heard::Silent, 7);
        assert!(last.is_silent(7));
        let began = tokio::time::Instant::now();
        last.silence(|| 7).await;
        assert_eq!(
            began.elapsed(),
            Duration::ZERO,
            "a silent peer costs no wait"
        );

        // One packet more has arrived, and the next look finds it.
        assert!(!last.is_silent(8));
        let next_look = async {
            tokio::time::sleep(STEP).await;
            last.publish(Heard::Answering, 8);
        };
        let waited = tokio::time::timeout(WHILE, last.silence(|| 8));
        assert!(tokio::join!(waited, next_look).0.is_err());

        // It falls silent again later, and a request that waits hears it.
        let later = async {
            tokio::time::sleep(STEP).await;
            last.publish(Heard::Silent, 8);
        };
        let waited = tokio::time::timeout(WHILE, last.silence(|| 8));
        assert!(tokio::join!(waited, later).0.is_ok());
    }

    /// Nor is it silent for whoever asks while a look publishes that it was
    /// heard again.
    #[test]
    fn a_look_that_heard_the_peer_never_shows_it_silent() {
        const LOOKS: u64 = 400_000;
        let (last, arrived) = (LastLook::default(), AtomicU64::new(0));
        std::thread::scope(|threads| {
            threads.spawn(|| {
                // Silent at every even count, heard again at every odd one.
                for look in 0..LOOKS {
                    arrived.store(look, Ordering::SeqCst);
                    let heard = [Heard::Silent, Heard::Answering][usize::from(look % 2 == 1)];
                    last.publish(heard, look);
                }
            });
            loop {
                let now = arrived.load(Ordering::SeqCst);
                assert!(now % 2 == 0 || !last.is_silent(now), "at {now}");
                if now == LOOKS - 1 {
                    break;
                }
            }
        });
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
}
