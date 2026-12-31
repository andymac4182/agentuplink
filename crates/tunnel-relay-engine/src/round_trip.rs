//! How far away an exit is, from the keepalive Pings on its control socket.
//!
//! The control socket carries no bodies, so a busy call does not hold its
//! Pongs back, and a proxy in front of this relay passes Pings through to the
//! exit. Every released exit echoes a Ping's payload. The kernel's own figure
//! would stop at such a proxy.
//!
//! Only the shortest round trip counts. Queues and busy processors can make
//! one longer, and nothing makes one shorter than the path.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::time::Instant;

/// The shortest round trip of one device session. Written by its control
/// socket's task and read at admission and when pacing bulk echoes.
#[derive(Debug)]
pub(crate) struct RoundTrip(AtomicU32);

impl RoundTrip {
    const UNKNOWN: u32 = u32::MAX;

    pub(crate) const fn new() -> Self {
        Self(AtomicU32::new(Self::UNKNOWN))
    }

    pub(crate) fn observe(&self, sample: Duration) {
        let micros = u32::try_from(sample.as_micros()).unwrap_or(Self::UNKNOWN);
        self.0.fetch_min(micros, Ordering::Relaxed);
    }

    /// No sample until the first Pong, or when another relay holds
    /// the control socket.
    pub(crate) fn shortest(&self) -> Option<Duration> {
        match self.0.load(Ordering::Relaxed) {
            Self::UNKNOWN => None,
            micros => Some(Duration::from_micros(u64::from(micros))),
        }
    }

    pub(crate) fn is_below(&self, limit: Duration) -> bool {
        self.shortest().is_some_and(|sample| sample < limit)
    }
}

/// Matches each Pong to its Ping. A late, repeated or unasked Pong is no
/// sample.
#[derive(Debug, Default)]
pub(crate) struct PingClock {
    count: u64,
    waiting: Option<Instant>,
}

impl PingClock {
    /// The payload of a Ping that is about to be sent.
    pub(crate) fn ping(&mut self, now: Instant) -> [u8; 8] {
        self.count = self.count.wrapping_add(1);
        self.waiting = Some(now);
        self.count.to_be_bytes()
    }

    pub(crate) fn pong(&mut self, payload: &[u8], now: Instant) -> Option<Duration> {
        if payload != self.count.to_be_bytes() {
            return None;
        }
        self.waiting.take().map(|sent| now.duration_since(sent))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_shortest_round_trip_counts_and_an_unknown_one_is_not_near() {
        let limit = Duration::from_millis(2);
        let trip = RoundTrip::new();
        assert_eq!(trip.shortest(), None);
        assert!(!trip.is_below(limit));
        for (sample, near) in [
            (Duration::from_secs(u64::MAX), false),
            (Duration::from_millis(80), false),
            (limit, false),
            (Duration::from_micros(1_999), true),
            (Duration::from_secs(1), true),
        ] {
            trip.observe(sample);
            assert_eq!(trip.is_below(limit), near, "{sample:?}");
        }
        assert_eq!(trip.shortest(), Some(Duration::from_micros(1_999)));
        assert!(!trip.is_below(Duration::ZERO), "zero turns the test off");
    }

    #[test]
    fn only_the_answer_to_the_latest_ping_is_a_sample() {
        let start = Instant::now();
        let after = |millis| start + Duration::from_millis(millis);
        let mut clock = PingClock::default();
        assert_eq!(clock.pong(&0_u64.to_be_bytes(), start), None, "unasked");
        let first = clock.ping(start);
        assert_eq!(clock.pong(b"", after(1)), None);
        let second = clock.ping(after(10));
        assert_eq!(clock.pong(&first, after(11)), None, "late");
        assert_eq!(
            clock.pong(&second, after(13)),
            Some(Duration::from_millis(3))
        );
        assert_eq!(clock.pong(&second, after(14)), None, "repeated");
    }
}
