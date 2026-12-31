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

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use tokio::sync::watch;
#[cfg(feature = "http3")]
use tokio::time::{MissedTickBehavior, interval};

pub use mesh_transport::silence::PeerSilence;
pub(crate) use mesh_transport::silence::{Heard, STEP, Unanswered};

/// Everything sent that a peer has to acknowledge.  Acknowledgements
/// themselves are not among it: a connection that only answers its peer
/// expects nothing back.
#[cfg(feature = "http3")]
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
#[cfg(feature = "http3")]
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
    use std::time::Duration;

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
}
