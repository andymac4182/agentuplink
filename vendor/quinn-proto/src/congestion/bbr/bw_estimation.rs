use std::{
    collections::VecDeque,
    fmt::{Debug, Display, Formatter},
};

use super::min_max::MinMax;
use crate::{Duration, Instant};

/// How far the peer's acknowledgements were when something was sent.
#[derive(Clone, Copy, Debug)]
struct Flight {
    sent: Instant,
    /// Bytes acknowledged by then, and when the last of them were.
    acked: u64,
    acked_time: Instant,
    /// When the packet acknowledged last by then had been sent.
    acked_sent: Instant,
}

/// The rate at which data arrives, over about a round trip for each packet:
/// what was acknowledged from when it was sent until it was acknowledged
/// itself. Two acknowledgements alone say nothing, since they come in bursts.
///
/// See <https://datatracker.ietf.org/doc/html/draft-cheng-iccrg-delivery-rate-estimation>.
#[derive(Clone, Debug, Default)]
pub(crate) struct BandwidthEstimation {
    total_acked: u64,
    acked_time: Option<Instant>,
    acked_sent: Option<Instant>,
    /// One for each instant at which something was sent, oldest first.
    flights: VecDeque<Flight>,
    max_filter: MinMax,
    acked_at_last_window: u64,
}

/// More instants than this within a round trip only make the estimate coarser.
const MAX_FLIGHTS: usize = 4096;

impl BandwidthEstimation {
    pub(crate) fn on_sent(&mut self, now: Instant, _bytes: u64, idle: bool) {
        if idle {
            // Time without anything to send does not count.
            self.flights.clear();
            self.acked_time = Some(now);
            self.acked_sent = Some(now);
        }
        if self.flights.len() >= MAX_FLIGHTS
            || self.flights.back().is_some_and(|last| last.sent == now)
        {
            return;
        }
        self.flights.push_back(Flight {
            sent: now,
            acked: self.total_acked,
            acked_time: self.acked_time.unwrap_or(now),
            acked_sent: self.acked_sent.unwrap_or(now),
        });
    }

    pub(crate) fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        round: u64,
        min_rtt: Duration,
        app_limited: bool,
    ) {
        self.total_acked += bytes;
        self.acked_time = Some(now);
        self.acked_sent = self.acked_sent.max(Some(sent));
        while self.flights.front().is_some_and(|first| first.sent < sent) {
            self.flights.pop_front();
        }
        // None for a packet that others overtook.
        let Some(flight) = self.flights.front().filter(|first| first.sent == sent) else {
            return;
        };
        // Data cannot arrive faster than it was sent.
        let sending = sent.saturating_duration_since(flight.acked_sent);
        let arriving = now.saturating_duration_since(flight.acked_time);
        let interval = sending.max(arriving);
        if interval.is_zero() || interval < min_rtt {
            return;
        }
        let bandwidth =
            Self::bw_from_delta(self.total_acked - flight.acked, interval).unwrap_or(0);
        // A sender without enough to send shows less than the path can do.
        // The filter also needs the lower values, to forget old ones.
        if !app_limited || bandwidth >= self.max_filter.get() {
            self.max_filter.update_max(round, bandwidth);
        }
    }

    pub(crate) fn bytes_acked_this_window(&self) -> u64 {
        self.total_acked - self.acked_at_last_window
    }

    pub(crate) fn end_acks(&mut self, _current_round: u64, _app_limited: bool) {
        self.acked_at_last_window = self.total_acked;
    }

    pub(crate) fn get_estimate(&self) -> u64 {
        self.max_filter.get()
    }

    pub(crate) const fn bw_from_delta(bytes: u64, delta: Duration) -> Option<u64> {
        let window_duration_ns = delta.as_nanos();
        if window_duration_ns == 0 {
            return None;
        }
        let b_ns = bytes * 1_000_000_000;
        let bytes_per_second = b_ns / (window_duration_ns as u64);
        Some(bytes_per_second)
    }
}

impl Display for BandwidthEstimation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:.3} MB/s",
            self.get_estimate() as f32 / (1024 * 1024) as f32
        )
    }
}
