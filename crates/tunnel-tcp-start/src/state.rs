//! When a socket uses Reno and when it returns to CUBIC.
//!
//! There is one enum and one transition function. Nothing here makes a system
//! call, so every rule can be tested with chosen times and values.

use std::time::Duration;

use tokio::time::Instant;

use crate::path::Raw;

/// A shorter link leaves a bad slow start within a few seconds by itself.
pub(crate) const LONG_LINK: Duration = Duration::from_millis(50);
/// Stop waiting for a first round-trip time after this much output.
const NO_RTT_BYTES: u64 = 64 * 1024;
/// Stop waiting for a first round-trip time after this many lookups.
const NO_RTT_TRIES: u8 = 16;
/// The shortest time between the two samples that confirm a loss.
const CONFIRM: Duration = Duration::from_secs(1);
/// Stop waiting for the kernel to finish its recovery.
const SLOW: Duration = Duration::from_secs(5);
/// Lookups that may fail in a row.
const FAILURES: u8 = 3;
/// The longest time that a busy socket stays on Reno without a sample.
const STALE: Duration = Duration::from_secs(15);
/// The output between two samples, until a loss is seen.
pub(crate) const SAMPLE_BYTES: u64 = 256 * 1024;
/// The time between two samples.
pub(crate) const SAMPLE_EVERY: Duration = Duration::from_millis(500);
/// The time between two tries to return to CUBIC.
const RETRY: Duration = Duration::from_secs(1);

/// What the kernel reports about one connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Sample {
    /// The lowest round-trip time seen, if there is one yet.
    pub min_rtt: Option<Duration>,
    /// The smoothed round-trip time.
    pub rtt: Duration,
    /// The congestion window, in packets.
    pub cwnd: u32,
    /// The slow-start threshold in packets, or `None` while it is infinite.
    pub ssthresh: Option<u32>,
    /// The kernel is not recovering from a loss.
    pub open: bool,
    /// The packets with data, so far.
    pub packets: Raw,
}

/// Why a socket never used Reno.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    ShortRtt,
    NotCubic,
    FiniteSsthresh,
    NoRtt,
    Unsupported,
    LookupFailed,
    SetFailed,
}

/// Why a socket went back to CUBIC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Handover {
    Loss,
    LossSlow,
    SampleFailed,
    Stale,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum State {
    /// Not checked yet, or the kernel has no round-trip time yet.
    Waiting,
    Reno,
    /// The threshold has been finite since this time.
    LossSeen(Instant),
    /// CUBIC is being set now. The next event is always `Set`.
    Switching(Handover),
    /// Setting CUBIC failed at this time.
    HandoverFailed(Handover, Instant),
    /// Final.
    Cubic(Handover),
    /// Final. The socket keeps the algorithm it had.
    System(Refusal),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Event {
    /// Every check passed and Reno is set.
    Started,
    /// A check failed, or Reno could not be set.
    Refused(Refusal),
    /// The kernel has no round-trip time yet.
    NoRtt {
        written: u64,
        tries: u8,
    },
    Sampled(Sample),
    /// This many lookups in a row have failed.
    SampleFailed(u8),
    /// A write found no sample. Both values count from the last good one.
    NoSample {
        written: u64,
        since: Duration,
    },
    /// The stream is about to write.
    Write,
    /// The answer to `Action::SetCubic`.
    Set(bool),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Action {
    None,
    CountUndo,
    SetCubic,
}

impl State {
    /// The only transition function. An event that does not fit the state
    /// changes nothing.
    pub(crate) fn next(self, event: Event, now: Instant) -> (Self, Action) {
        let leave = |reason| (Self::Switching(reason), Action::SetCubic);
        match (self, event) {
            (Self::Waiting, Event::Started) => (Self::Reno, Action::None),
            (Self::Waiting, Event::Refused(why)) => (Self::System(why), Action::None),
            (Self::Waiting, Event::NoRtt { written, tries })
                if written >= NO_RTT_BYTES || tries >= NO_RTT_TRIES =>
            {
                (Self::System(Refusal::NoRtt), Action::None)
            }

            (Self::Reno, Event::Sampled(sample)) if sample.ssthresh.is_some() => {
                (Self::LossSeen(now), Action::None)
            }
            // The kernel found that nothing was lost. Setting CUBIC before
            // this would have made the low threshold permanent.
            (Self::LossSeen(_), Event::Sampled(sample)) if sample.ssthresh.is_none() => {
                (Self::Reno, Action::CountUndo)
            }
            (Self::LossSeen(first), Event::Sampled(sample)) => {
                let since = now.saturating_duration_since(first);
                if sample.open && since >= CONFIRM.max(sample.rtt * 4) {
                    leave(Handover::Loss)
                } else if since >= SLOW {
                    leave(Handover::LossSlow)
                } else {
                    (self, Action::None)
                }
            }

            (Self::Reno | Self::LossSeen(_), Event::SampleFailed(failures))
                if failures >= FAILURES =>
            {
                leave(Handover::SampleFailed)
            }
            (Self::Reno, Event::NoSample { written, since })
                if written >= SAMPLE_BYTES && since >= STALE =>
            {
                leave(Handover::Stale)
            }
            // After a loss only the time counts.
            (Self::LossSeen(_), Event::NoSample { since, .. }) if since >= STALE => {
                leave(Handover::Stale)
            }

            (Self::Switching(reason), Event::Set(true)) => (Self::Cubic(reason), Action::None),
            (Self::Switching(reason), Event::Set(false)) => {
                (Self::HandoverFailed(reason, now), Action::None)
            }
            (Self::HandoverFailed(reason, last), Event::Write)
                if now.saturating_duration_since(last) >= RETRY =>
            {
                leave(reason)
            }
            _ => (self, Action::None),
        }
    }

    /// Nothing can change any more.
    pub(crate) fn is_final(self) -> bool {
        matches!(self, Self::Cubic(_) | Self::System(_))
    }
}

/// Check one new CUBIC socket. `None` means that Reno may be used.
pub(crate) fn refusal(sample: &Sample, long_link: Duration) -> Option<Refusal> {
    match (sample.ssthresh, sample.min_rtt) {
        (Some(_), _) => Some(Refusal::FiniteSsthresh),
        (None, None) => Some(Refusal::NoRtt),
        (None, Some(rtt)) if rtt < long_link => Some(Refusal::ShortRtt),
        (None, Some(_)) => None,
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
