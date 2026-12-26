//! Per-connection request counts for bounded peer listeners.
//!
//! Each transport decides which requests to admit and when a drain cancels
//! a request. These counters only observe the resulting lifecycle.

use std::sync::atomic::{AtomicU64, Ordering};

/// Counts for one connection, stored inline in its diagnostics.
#[derive(Debug, Default)]
pub struct RequestCounters {
    accepted: AtomicU64,
    resolving: AtomicU64,
    active: AtomicU64,
    completed: AtomicU64,
    cancelled: AtomicU64,
    errors: AtomicU64,
}

/// Independent counter samples. A request may change state between loads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestSnapshot {
    /// Streams returned by accept, including immediate permit refusals.
    pub accepted: u64,
    /// Requests currently resolving their headers.
    pub resolving: u64,
    /// Requests that resolved their headers and are still in progress.
    pub active: u64,
    /// Successfully completed requests.
    pub completed: u64,
    /// Requests cancelled, dropped before completion, or refused a permit.
    pub cancelled: u64,
    /// Requests that ended with another error.
    pub errors: u64,
}

impl RequestCounters {
    /// Count a stream before trying to acquire a permit.
    pub fn record_accepted(&self) {
        self.accepted.fetch_add(1, Ordering::AcqRel);
    }

    /// Count a refusal before a resolver task exists.
    pub fn record_refused(&self) {
        self.cancelled.fetch_add(1, Ordering::AcqRel);
    }

    /// Sample this connection without locking the request path.
    #[must_use]
    pub fn snapshot(&self) -> RequestSnapshot {
        RequestSnapshot {
            accepted: self.accepted.load(Ordering::Acquire),
            resolving: self.resolving.load(Ordering::Acquire),
            active: self.active.load(Ordering::Acquire),
            completed: self.completed.load(Ordering::Acquire),
            cancelled: self.cancelled.load(Ordering::Acquire),
            errors: self.errors.load(Ordering::Acquire),
        }
    }
}

/// Terminal classification supplied by the owning transport.
#[derive(Clone, Copy, Debug)]
pub enum RequestOutcome {
    /// The request completed successfully.
    Completed,
    /// The request or connection was cancelled.
    Cancelled,
    /// The request ended in a transport or application error.
    Error,
}

/// Track one resolver until its future completes or is dropped.
/// Dropping a pending request counts as cancellation at either stage.
#[must_use]
pub struct RequestGuard<'a> {
    counters: Option<&'a RequestCounters>,
    active: bool,
    outcome: RequestOutcome,
}

impl<'a> RequestGuard<'a> {
    /// Start resolving one admitted stream. Pass None when diagnostics are off.
    pub fn new(counters: Option<&'a RequestCounters>) -> Self {
        if let Some(counters) = counters {
            counters.resolving.fetch_add(1, Ordering::AcqRel);
        }
        Self {
            counters,
            active: false,
            outcome: RequestOutcome::Cancelled,
        }
    }

    /// Complete the transition out of resolution exactly once.
    pub fn mark_active(&mut self) {
        if !self.active {
            if let Some(counters) = self.counters {
                counters.resolving.fetch_sub(1, Ordering::AcqRel);
                counters.active.fetch_add(1, Ordering::AcqRel);
            }
            self.active = true;
        }
    }

    /// Apply the terminal classification and release this request's active count.
    pub fn finish(mut self, outcome: RequestOutcome) {
        self.outcome = outcome;
    }
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        let Some(counters) = self.counters else {
            return;
        };
        let stage = if self.active {
            &counters.active
        } else {
            &counters.resolving
        };
        stage.fetch_sub(1, Ordering::AcqRel);
        let terminal = match self.outcome {
            RequestOutcome::Cancelled => &counters.cancelled,
            RequestOutcome::Completed => &counters.completed,
            RequestOutcome::Error => &counters.errors,
        };
        terminal.fetch_add(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_and_drops_at_both_stages_count_once() {
        let counters = RequestCounters::default();
        counters.record_accepted();
        counters.record_refused();
        counters.record_accepted();
        let resolving = RequestGuard::new(Some(&counters));
        counters.record_accepted();
        let mut active = RequestGuard::new(Some(&counters));
        active.mark_active();
        active.mark_active();
        assert_eq!(
            counters.snapshot(),
            RequestSnapshot {
                accepted: 3,
                resolving: 1,
                active: 1,
                cancelled: 1,
                ..Default::default()
            }
        );
        drop(resolving);
        drop(active);
        assert_eq!(
            counters.snapshot(),
            RequestSnapshot {
                accepted: 3,
                cancelled: 3,
                ..Default::default()
            }
        );
    }

    #[test]
    fn concurrent_tasks_record_only_their_own_outcomes() {
        let counters = RequestCounters::default();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..100 {
                        counters.record_accepted();
                        RequestGuard::new(Some(&counters)).finish(RequestOutcome::Error);
                        counters.record_accepted();
                        let mut active = RequestGuard::new(Some(&counters));
                        active.mark_active();
                        active.finish(RequestOutcome::Completed);
                        counters.record_accepted();
                        RequestGuard::new(Some(&counters)).finish(RequestOutcome::Cancelled);
                    }
                });
            }
        });
        assert_eq!(
            counters.snapshot(),
            RequestSnapshot {
                accepted: 1200,
                completed: 400,
                cancelled: 400,
                errors: 400,
                ..Default::default()
            }
        );
    }
}
