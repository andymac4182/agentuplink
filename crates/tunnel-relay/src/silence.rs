//! Ask a device's control socket for a sign of life.
//!
//! A machine that changes network comes back while its old session still looks
//! alive here, and is refused as busy until [`DEVICE_CONTROL_IDLE_TIMEOUT`]
//! ends that session. With `device_follow_network`, the refusal also
//! asks the old session to answer. A device that is still there answers and
//! keeps its place, so a second machine with a copied credential gains
//! nothing. One that has gone is let go when the time is up.
//!
//! [`DEVICE_CONTROL_IDLE_TIMEOUT`]: tunnel_protocol::DEVICE_CONTROL_IDLE_TIMEOUT

use std::{sync::Arc, time::Duration};
use tokio::{sync::Notify, time::Instant};

/// Several round trips on a far link, and time for one lost packet.
pub(crate) const ANSWER_WITHIN: Duration = Duration::from_secs(3);

/// Shared by a session and the task that owns its control socket.
#[derive(Clone, Debug, Default)]
pub(crate) struct SilenceCheck(Arc<Notify>);

impl SilenceCheck {
    /// Another connection for this device has just been refused.
    pub(crate) fn ask(&self) {
        self.0.notify_one();
    }

    /// Resolves once for each time asked, or for several at once. Cancel-safe.
    pub(crate) async fn asked(&self) {
        self.0.notified().await;
    }
}

/// When a control socket counts as gone. Only what the device sends moves it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Liveness {
    idle: Duration,
    last_inbound: Instant,
    answer_by: Option<Instant>,
}

impl Liveness {
    pub(crate) fn new(admitted_at: Instant) -> Self {
        Self::with_idle(admitted_at, tunnel_protocol::DEVICE_CONTROL_IDLE_TIMEOUT)
    }

    pub(crate) fn with_idle(admitted_at: Instant, idle: Duration) -> Self {
        Self {
            idle,
            last_inbound: admitted_at,
            answer_by: None,
        }
    }

    pub(crate) fn observe_inbound(&mut self, at: Instant) {
        self.last_inbound = self.last_inbound.max(at);
        self.answer_by = None;
    }

    /// A repeated question does not give the device more time.
    pub(crate) fn ask(&mut self, at: Instant) {
        self.answer_by.get_or_insert(at + ANSWER_WITHIN);
    }

    pub(crate) fn deadline(&self) -> Instant {
        let idle = self.last_inbound + self.idle;
        self.answer_by.map_or(idle, |answer| answer.min(idle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDLE: Duration = tunnel_protocol::DEVICE_CONTROL_IDLE_TIMEOUT;
    const WITHIN: Duration = ANSWER_WITHIN;

    #[test]
    fn an_answer_restores_the_ordinary_deadline() {
        let start = Instant::now();
        let mut liveness = Liveness::new(start);
        liveness.ask(start);
        liveness.ask(start + WITHIN / 2);
        assert_eq!(liveness.deadline(), start + WITHIN);
        liveness.observe_inbound(start + WITHIN / 2);
        assert_eq!(liveness.deadline(), start + WITHIN / 2 + IDLE);
    }

    #[test]
    fn asking_never_extends_the_idle_deadline() {
        let start = Instant::now();
        let mut liveness = Liveness::new(start);
        liveness.ask(start + IDLE - WITHIN / 2);
        assert_eq!(liveness.deadline(), start + IDLE);
    }
}
