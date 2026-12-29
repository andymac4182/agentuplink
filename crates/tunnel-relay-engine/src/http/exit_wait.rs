//! What became of each proxy call that found its exit full (task row
//! M6-C829): one state, one outcome, one counter and one log line for each.

use std::{
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::http::StatusCode;
use tokio::time::Instant;
use tunnel_transport::log_limit::RefusalLogLimiter;
use uuid::Uuid;

use super::waiting::WaitRefusal;
use crate::{
    http_forward_diagnostics::HttpForwardDiagnostics,
    peer_transport_diagnostics::cells::{bump, read},
};

/// How a wait ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WaitOutcome {
    /// It got a slot, its grant still held and its owner took the call.
    Admitted,
    TimedOut,
    ExitQueueFull,
    TenantQueueFull,
    RelayQueueFull,
    /// The caller disconnected.
    CallerLeft,
    /// The grant, the service or the token was no longer valid.
    AccessWithdrawn,
    /// This relay is configured not to let calls wait.
    WaitingOff,
    /// The exits went away, or the relay could not check the call.
    Unavailable,
    /// It got a slot, but no relay-wide permit came free in time.
    RelayFull,
    /// It got a slot, but the exit took no new call until the deadline,
    /// because it was replacing or recovering its data connection.
    ExitNotReady,
}

impl WaitOutcome {
    pub(crate) const ALL: [Self; 11] = [
        Self::Admitted,
        Self::TimedOut,
        Self::ExitQueueFull,
        Self::TenantQueueFull,
        Self::RelayQueueFull,
        Self::CallerLeft,
        Self::AccessWithdrawn,
        Self::WaitingOff,
        Self::Unavailable,
        Self::RelayFull,
        Self::ExitNotReady,
    ];

    /// The fixed label in metrics and logs.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::TimedOut => "timed_out",
            Self::ExitQueueFull => "exit_queue_full",
            Self::TenantQueueFull => "tenant_queue_full",
            Self::RelayQueueFull => "relay_queue_full",
            Self::CallerLeft => "caller_left",
            Self::AccessWithdrawn => "access_withdrawn",
            Self::WaitingOff => "waiting_off",
            Self::Unavailable => "unavailable",
            Self::RelayFull => "relay_full",
            Self::ExitNotReady => "exit_not_ready",
        }
    }

    /// What an operator can do when this repeats.
    const fn advice(self) -> &'static str {
        match self {
            Self::Admitted | Self::CallerLeft => "nothing to do",
            Self::TimedOut => "if this repeats, add an exit or raise exit_wait_ms",
            Self::ExitQueueFull | Self::TenantQueueFull | Self::RelayQueueFull => {
                "if this repeats, add an exit or raise max_waiting_per_exit"
            }
            Self::WaitingOff => {
                "to let calls wait, set max_waiting_per_exit and exit_wait_ms above zero"
            }
            Self::AccessWithdrawn => "its grant, service or token stopped being valid meanwhile",
            Self::Unavailable => "check that the exit is connected and that the relay is ready",
            Self::ExitNotReady => {
                "if this repeats, check how often the exit replaces or loses its data connection"
            }
            Self::RelayFull => {
                "if this repeats, raise max_pending_operations or lower new_call_reserve"
            }
        }
    }

    /// These end just after the deadline, however long the call would wait.
    const fn ran_out_of_time(self) -> bool {
        matches!(self, Self::TimedOut | Self::RelayFull | Self::ExitNotReady)
    }

    /// These refuse at once, so they say nothing about how long calls wait.
    const fn refused_at_once(self) -> bool {
        matches!(
            self,
            Self::ExitQueueFull | Self::TenantQueueFull | Self::RelayQueueFull | Self::WaitingOff
        )
    }
}

impl From<WaitRefusal> for WaitOutcome {
    fn from(refusal: WaitRefusal) -> Self {
        match refusal {
            WaitRefusal::Off => Self::WaitingOff,
            WaitRefusal::ExitQueueFull => Self::ExitQueueFull,
            WaitRefusal::TenantQueueFull => Self::TenantQueueFull,
            WaitRefusal::RelayQueueFull => Self::RelayQueueFull,
            WaitRefusal::TimedOut => Self::TimedOut,
            WaitRefusal::RelayFull => Self::RelayFull,
            WaitRefusal::Stopping => Self::Unavailable,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// Waiting for a slot.
    Queued,
    /// Holding a slot while the relay checks the call again and asks the
    /// exit's owner to open it.
    Checking,
    /// Holding a slot while the exit takes no new call for a moment.
    Paused,
    Ended(WaitOutcome),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Slot,
    /// The chosen exit of a group had gone, so the call waits again.
    Requeue,
    /// The owner refused the OPEN before it sent anything.
    Pause,
    /// Time to check the call and try again.
    Resume,
    End(WaitOutcome),
}

/// The one transition function. `None` means the event changes nothing.
fn step(phase: Phase, event: Event) -> Option<Phase> {
    match (phase, event) {
        (Phase::Queued, Event::Slot) => Some(Phase::Checking),
        (Phase::Checking, Event::Requeue) => Some(Phase::Queued),
        (Phase::Checking, Event::Pause) => Some(Phase::Paused),
        (Phase::Paused, Event::Resume) => Some(Phase::Checking),
        // Only a call with a slot is admitted, needs a relay-wide permit or
        // reaches the owner.
        (
            Phase::Queued,
            Event::End(WaitOutcome::Admitted | WaitOutcome::RelayFull | WaitOutcome::ExitNotReady),
        ) => None,
        (Phase::Queued, Event::End(outcome)) => Some(Phase::Ended(outcome)),
        (
            Phase::Paused,
            Event::End(outcome @ (WaitOutcome::ExitNotReady | WaitOutcome::CallerLeft)),
        ) => Some(Phase::Ended(outcome)),
        (Phase::Checking, Event::End(outcome)) if !outcome.refused_at_once() => {
            Some(Phase::Ended(outcome))
        }
        _ => None,
    }
}

/// Upper bounds of the wait-time histogram in milliseconds, with labels. They
/// include the default deadlines, and the last one is the longest wait that a
/// relay can be configured for. A call that ran out of time counts as its
/// deadline, so it falls in that bucket and not in the next.
const BUCKETS: [(u64, &str); 10] = [
    (5, "5"),
    (10, "10"),
    (25, "25"),
    (50, "50"),
    (100, "100"),
    (250, "250"),
    (500, "500"),
    (1_000, "1000"),
    (2_000, "2000"),
    (5_000, "5000"),
];

/// Counters of one relay. Each is its own atomic.
#[derive(Debug, Default)]
pub(crate) struct ExitWaitCounters {
    current: AtomicU64,
    outcomes: [AtomicU64; WaitOutcome::ALL.len()],
    /// Waits by the first bucket that holds them. The last holds the rest.
    buckets: [AtomicU64; BUCKETS.len() + 1],
    microseconds: AtomicU64,
}

/// One reading of [`ExitWaitCounters`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ExitWaitTotals {
    pub(crate) current: u64,
    /// In the order of [`WaitOutcome::ALL`].
    pub(crate) outcomes: [u64; WaitOutcome::ALL.len()],
    pub(crate) buckets: [u64; BUCKETS.len() + 1],
    pub(crate) microseconds: u64,
}

impl ExitWaitTotals {
    /// Cumulative bucket counts with their labels. The last is the total, so
    /// a scrape during an update still adds up.
    pub(crate) fn histogram(&self) -> impl Iterator<Item = (&'static str, u64)> {
        BUCKETS
            .iter()
            .map(|&(_, label)| label)
            .chain(["+Inf"])
            .zip(self.buckets)
            .scan(0_u64, |total, (label, count)| {
                *total = total.saturating_add(count);
                Some((label, *total))
            })
    }
}

impl ExitWaitCounters {
    pub(crate) fn totals(&self) -> ExitWaitTotals {
        ExitWaitTotals {
            current: read(&self.current),
            outcomes: self.outcomes.each_ref().map(read),
            buckets: self.buckets.each_ref().map(read),
            microseconds: read(&self.microseconds),
        }
    }

    fn begin(&self) {
        bump(&self.current);
    }

    fn end(&self, outcome: WaitOutcome, waited: Duration) {
        self.current.fetch_sub(1, Ordering::Relaxed);
        if let Some(counter) = self.outcomes.get(outcome as usize) {
            bump(counter);
        }
        if outcome.refused_at_once() {
            return;
        }
        let bucket = BUCKETS
            .iter()
            .position(|&(bound, _)| waited <= Duration::from_millis(bound))
            .unwrap_or(BUCKETS.len());
        if let Some(counter) = self.buckets.get(bucket) {
            bump(counter);
        }
        let waited = u64::try_from(waited.as_micros()).unwrap_or(u64::MAX);
        let _ = self
            .microseconds
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |total| {
                Some(total.saturating_add(waited))
            });
    }
}

/// What a call waits for. Catalog ids the relay resolved, for logs only.
#[derive(Clone, Copy, Debug)]
pub(super) struct Target {
    pub(super) tenant: Uuid,
    pub(super) exit: Option<Uuid>,
    pub(super) group: Option<Uuid>,
}

/// A busy relay refuses many calls, so these lines are limited by outcome.
static REFUSAL_LOG: LazyLock<RefusalLogLimiter> = LazyLock::new(RefusalLogLimiter::with_defaults);

/// One call's wait. Dropping it before it ended means that the caller left,
/// because the server drops the whole call then.
pub(super) struct ExitWait {
    phase: Phase,
    target: Target,
    started: Instant,
    /// The longest this call may wait.
    limit: Duration,
    diagnostics: HttpForwardDiagnostics,
}

impl ExitWait {
    pub(super) fn begin(
        diagnostics: &HttpForwardDiagnostics,
        target: Target,
        limit: Duration,
    ) -> Self {
        diagnostics.exit_waits().begin();
        let wait = Self {
            phase: Phase::Queued,
            target,
            started: Instant::now(),
            limit,
            diagnostics: diagnostics.clone(),
        };
        wait.log("exit_wait_queued");
        wait
    }

    /// The call got a slot. The caller now checks the call again.
    pub(super) fn slot(&mut self) {
        self.apply(Event::Slot);
    }

    pub(super) fn requeue(&mut self) {
        self.apply(Event::Requeue);
    }

    /// The owner takes no new call now. The call keeps its slot.
    pub(super) fn pause(&mut self) {
        self.apply(Event::Pause);
    }

    pub(super) fn resume(&mut self) {
        self.apply(Event::Resume);
    }

    /// The end of the whole wait, for a slot and then for the owner.
    pub(super) fn deadline(&self) -> Instant {
        self.started + self.limit
    }

    pub(super) fn end(&mut self, outcome: impl Into<WaitOutcome>) {
        self.apply(Event::End(outcome.into()));
    }

    /// A check during or after the wait refused the call with this status.
    pub(super) fn refused(&mut self, status: StatusCode) {
        self.end(match status {
            // 400: the service no longer allows this WebSocket.
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND => WaitOutcome::AccessWithdrawn,
            _ => WaitOutcome::Unavailable,
        });
    }

    /// The relay refused the caller's own head once the wait was over. That
    /// says nothing about the exit, unless the token had just expired.
    pub(super) fn head_refused(&mut self, status: StatusCode) {
        if status == StatusCode::UNAUTHORIZED {
            self.refused(status);
        } else {
            self.end(WaitOutcome::Admitted);
        }
    }

    fn apply(&mut self, event: Event) {
        let Some(next) = step(self.phase, event) else {
            return;
        };
        self.phase = next;
        match next {
            Phase::Queued => self.log("exit_wait_requeued"),
            Phase::Checking => self.log("exit_wait_checking"),
            Phase::Paused => self.log("exit_wait_paused"),
            Phase::Ended(outcome) => self.ended(outcome),
        }
    }

    fn log(&self, phase: &'static str) {
        tracing::debug!(
            phase,
            tenant_id = %self.target.tenant,
            exit_node_id = ?self.target.exit,
            group_id = ?self.target.group,
            waited_ms = self.waited_ms(),
            "proxy call for a full exit"
        );
    }

    fn waited_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn ended(&self, outcome: WaitOutcome) {
        let mut waited = self.started.elapsed();
        if outcome.ran_out_of_time() {
            waited = waited.min(self.limit);
        }
        self.diagnostics.exit_waits().end(outcome, waited);
        let label = outcome.label();
        let suppressed = match outcome {
            WaitOutcome::Admitted | WaitOutcome::CallerLeft => None,
            _ => REFUSAL_LOG.admit(label),
        };
        let Some(suppressed) = suppressed else {
            tracing::debug!(
                phase = "exit_wait_ended",
                outcome = label,
                tenant_id = %self.target.tenant,
                exit_node_id = ?self.target.exit,
                group_id = ?self.target.group,
                waited_ms = self.waited_ms(),
                "proxy call stopped waiting for a full exit"
            );
            return;
        };
        tracing::info!(
            phase = "exit_wait_ended",
            outcome = label,
            tenant_id = %self.target.tenant,
            exit_node_id = ?self.target.exit,
            group_id = ?self.target.group,
            waited_ms = self.waited_ms(),
            suppressed,
            "refused a proxy call that found its exit full; {}",
            outcome.advice()
        );
    }
}

impl Drop for ExitWait {
    fn drop(&mut self) {
        self.apply(Event::End(WaitOutcome::CallerLeft));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_transition_is_in_the_table() {
        let mut phases = vec![Phase::Queued, Phase::Checking, Phase::Paused];
        phases.extend(WaitOutcome::ALL.map(Phase::Ended));
        let mut events = vec![Event::Slot, Event::Requeue, Event::Pause, Event::Resume];
        events.extend(WaitOutcome::ALL.map(Event::End));
        for phase in phases {
            for &event in &events {
                let expected = match (phase, event) {
                    (Phase::Queued, Event::Slot) => Some(Phase::Checking),
                    (Phase::Checking, Event::Requeue) => Some(Phase::Queued),
                    (Phase::Checking, Event::Pause) => Some(Phase::Paused),
                    (Phase::Paused, Event::Resume) => Some(Phase::Checking),
                    (
                        Phase::Queued,
                        Event::End(
                            WaitOutcome::Admitted
                            | WaitOutcome::RelayFull
                            | WaitOutcome::ExitNotReady,
                        ),
                    ) => None,
                    (
                        Phase::Paused,
                        Event::End(outcome @ (WaitOutcome::ExitNotReady | WaitOutcome::CallerLeft)),
                    ) => Some(Phase::Ended(outcome)),
                    (Phase::Queued, Event::End(outcome)) => Some(Phase::Ended(outcome)),
                    (
                        Phase::Checking,
                        Event::End(
                            outcome @ (WaitOutcome::Admitted
                            | WaitOutcome::TimedOut
                            | WaitOutcome::CallerLeft
                            | WaitOutcome::AccessWithdrawn
                            | WaitOutcome::Unavailable
                            | WaitOutcome::RelayFull
                            | WaitOutcome::ExitNotReady),
                        ),
                    ) => Some(Phase::Ended(outcome)),
                    // An ended wait stays as it is, so it counts once.
                    _ => None,
                };
                assert_eq!(step(phase, event), expected, "{phase:?} {event:?}");
            }
        }
    }

    #[test]
    fn each_outcome_has_its_own_counter_and_label() {
        for (index, outcome) in WaitOutcome::ALL.into_iter().enumerate() {
            assert_eq!(outcome as usize, index);
            let counters = ExitWaitCounters::default();
            counters.begin();
            assert_eq!(counters.totals().current, 1);
            counters.end(outcome, Duration::from_millis(30));
            let totals = counters.totals();
            assert_eq!(totals.current, 0);
            assert_eq!(totals.outcomes[index], 1);
            assert_eq!(totals.outcomes.iter().sum::<u64>(), 1);
            let timed = u64::from(!outcome.refused_at_once());
            assert_eq!(totals.microseconds, timed * 30_000);
            let (last, total) = totals.histogram().last().unwrap();
            assert_eq!((last, total), ("+Inf", timed));
        }
        let labels: std::collections::BTreeSet<_> = WaitOutcome::ALL
            .into_iter()
            .map(WaitOutcome::label)
            .collect();
        assert_eq!(labels.len(), WaitOutcome::ALL.len());
    }

    #[test]
    fn the_histogram_is_cumulative_with_inclusive_bounds() {
        let counters = ExitWaitCounters::default();
        for ms in [0, 5, 6, 1_000, 5_000, 5_001] {
            counters.begin();
            counters.end(WaitOutcome::Admitted, Duration::from_millis(ms));
        }
        let counts: Vec<_> = counters.totals().histogram().collect();
        assert_eq!(counts[0], ("5", 2));
        assert_eq!(counts[1], ("10", 3));
        assert_eq!(counts[6], ("500", 3));
        assert_eq!(counts[7], ("1000", 4));
        assert_eq!(counts[9], ("5000", 5));
        assert_eq!(counts[10], ("+Inf", 6));
    }

    #[test]
    fn a_wait_counts_once_and_a_dropped_one_means_the_caller_left() {
        let diagnostics = HttpForwardDiagnostics::default();
        let target = Target {
            tenant: Uuid::from_u128(1),
            exit: Some(Uuid::from_u128(2)),
            group: None,
        };
        let limit = Duration::from_secs(1);
        let mut wait = ExitWait::begin(&diagnostics, target, limit);
        wait.slot();
        wait.requeue();
        wait.slot();
        wait.end(WaitOutcome::Admitted);
        wait.end(WaitOutcome::TimedOut);
        drop(wait);
        drop(ExitWait::begin(&diagnostics, target, limit));
        let mut wait = ExitWait::begin(&diagnostics, target, limit);
        wait.slot();
        wait.refused(StatusCode::SERVICE_UNAVAILABLE);
        drop(wait);
        let totals = diagnostics.exit_waits().totals();
        assert_eq!(totals.current, 0);
        assert_eq!(totals.outcomes, [1, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_that_ran_out_of_time_falls_in_the_bucket_of_its_deadline() {
        let target = Target {
            tenant: Uuid::from_u128(1),
            exit: None,
            group: None,
        };
        for (limit, bucket) in [
            (crate::config::DEFAULT_EXIT_WAIT, "1000"),
            (crate::config::HTTP_OPEN_SMALL_256_EXIT_WAIT, "2000"),
            (crate::config::MAX_EXIT_WAIT, "5000"),
        ] {
            for outcome in [
                WaitOutcome::TimedOut,
                WaitOutcome::RelayFull,
                WaitOutcome::ExitNotReady,
            ] {
                let diagnostics = HttpForwardDiagnostics::default();
                let mut wait = ExitWait::begin(&diagnostics, target, limit);
                wait.slot();
                // A timer fires a little after its deadline.
                tokio::time::sleep(limit + Duration::from_millis(3)).await;
                wait.end(outcome);
                let totals = diagnostics.exit_waits().totals();
                let first = totals.histogram().find(|(_, count)| *count == 1);
                assert_eq!(first, Some((bucket, 1)), "{outcome:?}");
                assert_eq!(u128::from(totals.microseconds), limit.as_micros());
            }
        }
    }
}
