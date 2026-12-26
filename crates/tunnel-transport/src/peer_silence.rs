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
//! fail with [`PeerTransportError::Silent`].  Only after
//! [`PeerSilence::close`] is the connection closed, with everything on it.
//! Anything that arrives in between ends the silence.
//!
//! A lost request is never sent again by this side, so nothing runs twice.
//!
//! [`PeerTransportError::Silent`]: crate::PeerTransportError::Silent

use std::time::Duration;

use tokio::{
    sync::watch,
    time::{MissedTickBehavior, interval},
};

/// How often a connection is looked at.  Silence is counted in these steps
/// and not by the clock, so a pause of this process counts as one step and
/// does not make its peers look silent.
pub(crate) const STEP: Duration = Duration::from_millis(250);

/// The round trips that silence lasts at the least, for a distant peer.
const ROUND_TRIPS: u32 = 4;

/// When a peer that acknowledges nothing is given up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerSilence {
    /// How long nothing arrives before requests that wait for a response
    /// head fail.
    pub notice: Duration,
    /// How long nothing arrives before the connection is closed.
    pub close: Duration,
    /// The longest a new connection may take instead of the ordinary
    /// handshake timeout.
    pub connect: Duration,
}

impl Default for PeerSilence {
    fn default() -> Self {
        Self {
            notice: Duration::from_secs(1),
            // QUIC sends an unacknowledged packet again after about 26, 78,
            // 182, 390, 806, 1,638 and 3,302 ms to a near peer, so one that
            // was held up for three seconds is still asked in time.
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
    /// Nothing arrived for [`PeerSilence::close`].
    Gone,
}

/// The packets seen on one connection, and the steps since one was due.
#[derive(Debug, Default)]
pub(crate) struct Unanswered {
    received: u64,
    asked: u64,
    steps: u32,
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
            };
            return Heard::Answering;
        }
        if asked == self.asked {
            return Heard::Answering;
        }
        // The look that first finds a question counts as none: it may have
        // been sent just now.
        let waited = STEP * self.steps;
        self.steps = self.steps.saturating_add(1);
        let distance = rtt * ROUND_TRIPS;
        if waited >= limits.close.max(distance * 3) {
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

/// Publish on `silent` whether the connection is, and return once its peer is
/// gone.  Never returns without `limits`.
pub(crate) async fn until_gone(
    connection: &quinn::Connection,
    limits: Option<PeerSilence>,
    silent: &watch::Sender<bool>,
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
        if publish(heard, silent) {
            return;
        }
    }
}

/// Publish on `silent` what a look at a connection told, and answer whether its
/// peer is gone.
pub(crate) fn publish(heard: Heard, silent: &watch::Sender<bool>) -> bool {
    silent.send_if_modified(|silent| {
        let now = heard != Heard::Answering;
        std::mem::replace(silent, now) != now
    });
    heard == Heard::Gone
}

/// Resolve once the connection is silent.
pub(crate) async fn silence(mut silent: watch::Receiver<bool>) {
    if silent.wait_for(|silent| *silent).await.is_err() {
        // The connection is being dropped, which its streams report.
        std::future::pending().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEAR: Duration = Duration::from_millis(1);

    fn after(unanswered: &mut Unanswered, steps: u32, rtt: Duration) -> Heard {
        let (received, asked) = (unanswered.received, unanswered.asked + 1);
        let mut heard = Heard::Answering;
        for _ in 0..=steps {
            heard = unanswered.look(received, asked, rtt, &PeerSilence::default());
        }
        heard
    }

    fn heard_once() -> Unanswered {
        let mut unanswered = Unanswered::default();
        unanswered.look(1, 1, NEAR, &PeerSilence::default());
        unanswered
    }

    #[test]
    fn a_question_without_an_answer_is_silence_after_a_second_and_the_end_after_four() {
        assert_eq!(after(&mut heard_once(), 3, NEAR), Heard::Answering);
        assert_eq!(after(&mut heard_once(), 4, NEAR), Heard::Silent);
        assert_eq!(after(&mut heard_once(), 15, NEAR), Heard::Silent);
        assert_eq!(after(&mut heard_once(), 16, NEAR), Heard::Gone);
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
        assert_eq!(after(&mut heard_once(), 23, far), Heard::Silent);
        assert_eq!(after(&mut heard_once(), 24, far), Heard::Gone);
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
