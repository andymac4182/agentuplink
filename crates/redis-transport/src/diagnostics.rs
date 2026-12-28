//! Lock-free queue and overload observations for a shared connection.
//!
//! Snapshots contain counts, peaks, configured limits and bounded timing
//! summaries only. They never include credentials, endpoints, keys, script
//! text, payloads, request identifiers, or per-key / per-tenant labels.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use crate::{
    error::{Error, Kind, Sent, Stage},
    shared::SharedConfig,
};

/// Current occupancy of one bounded resource, its peak, and the configured limit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Gauge {
    pub current: usize,
    pub peak: usize,
    pub limit: usize,
}

/// Bounded, non-blocking wait summary. Totals saturate rather than wrap into
/// a misleading small value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TimingSummary {
    pub count: u64,
    pub total_nanos: u64,
    pub max_nanos: u64,
}

/// Why work did not complete as a normal Redis reply.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Reasons {
    pub oversized: u64,
    pub capacity_refusal: u64,
    pub admission_timeout: u64,
    pub cancellation: u64,
    pub stalled_replies: u64,
    pub reconnects: u64,
    pub uncertain: u64,
}

/// One non-blocking observation of a connection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiagnosticsSnapshot {
    pub queued_commands: Gauge,
    pub queued_bytes: Gauge,
    pub active_requests: Gauge,
    pub in_flight_batches: Gauge,
    pub retained_reply_slots: Gauge,
    pub reasons: Reasons,
    pub admission_wait: TimingSummary,
    pub redis_wait: TimingSummary,
}

/// Cloneable observer. Reads never wait on the connection owner.
#[derive(Clone)]
pub struct Diagnostics {
    inner: Arc<Inner>,
}

pub(crate) struct Inner {
    queued_commands: AtomicUsize,
    queued_bytes: AtomicUsize,
    peak_queued_commands: AtomicUsize,
    peak_queued_bytes: AtomicUsize,
    active_requests: AtomicUsize,
    peak_active_requests: AtomicUsize,
    in_flight_batches: AtomicUsize,
    peak_in_flight_batches: AtomicUsize,
    retained_replies: AtomicUsize,
    peak_retained_replies: AtomicUsize,
    oversized: AtomicU64,
    capacity_refusal: AtomicU64,
    admission_timeout: AtomicU64,
    cancellation: AtomicU64,
    stalled_replies: AtomicU64,
    reconnects: AtomicU64,
    uncertain: AtomicU64,
    admission_count: AtomicU64,
    admission_total: AtomicU64,
    admission_max: AtomicU64,
    redis_count: AtomicU64,
    redis_total: AtomicU64,
    redis_max: AtomicU64,
    ended: AtomicBool,
    queue_commands: usize,
    queue_bytes: usize,
    batches: usize,
    reply_slots: usize,
}

impl Diagnostics {
    pub(crate) fn new(config: SharedConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                queued_commands: AtomicUsize::new(0),
                queued_bytes: AtomicUsize::new(0),
                peak_queued_commands: AtomicUsize::new(0),
                peak_queued_bytes: AtomicUsize::new(0),
                active_requests: AtomicUsize::new(0),
                peak_active_requests: AtomicUsize::new(0),
                in_flight_batches: AtomicUsize::new(0),
                peak_in_flight_batches: AtomicUsize::new(0),
                retained_replies: AtomicUsize::new(0),
                peak_retained_replies: AtomicUsize::new(0),
                oversized: AtomicU64::new(0),
                capacity_refusal: AtomicU64::new(0),
                admission_timeout: AtomicU64::new(0),
                cancellation: AtomicU64::new(0),
                stalled_replies: AtomicU64::new(0),
                reconnects: AtomicU64::new(0),
                uncertain: AtomicU64::new(0),
                admission_count: AtomicU64::new(0),
                admission_total: AtomicU64::new(0),
                admission_max: AtomicU64::new(0),
                redis_count: AtomicU64::new(0),
                redis_total: AtomicU64::new(0),
                redis_max: AtomicU64::new(0),
                ended: AtomicBool::new(false),
                queue_commands: config.queue_commands,
                queue_bytes: config.queue_bytes,
                batches: config.far_batches.max(config.batches).max(1),
                reply_slots: config.retained_replies.max(1),
            }),
        }
    }

    /// Read every counter without waiting on the connection owner.
    #[must_use]
    pub fn snapshot(&self) -> DiagnosticsSnapshot {
        self.inner.snapshot()
    }
}

impl Inner {
    fn snapshot(&self) -> DiagnosticsSnapshot {
        DiagnosticsSnapshot {
            queued_commands: Gauge {
                current: self.queued_commands.load(Ordering::Acquire),
                peak: self.peak_queued_commands.load(Ordering::Acquire),
                limit: self.queue_commands,
            },
            queued_bytes: Gauge {
                current: self.queued_bytes.load(Ordering::Acquire),
                peak: self.peak_queued_bytes.load(Ordering::Acquire),
                limit: self.queue_bytes,
            },
            active_requests: Gauge {
                current: self.active_requests.load(Ordering::Acquire),
                peak: self.peak_active_requests.load(Ordering::Acquire),
                limit: self.queue_commands,
            },
            in_flight_batches: Gauge {
                current: self.in_flight_batches.load(Ordering::Acquire),
                peak: self.peak_in_flight_batches.load(Ordering::Acquire),
                limit: self.batches,
            },
            retained_reply_slots: Gauge {
                current: self.retained_replies.load(Ordering::Acquire),
                peak: self.peak_retained_replies.load(Ordering::Acquire),
                limit: self.reply_slots,
            },
            reasons: Reasons {
                oversized: self.oversized.load(Ordering::Acquire),
                capacity_refusal: self.capacity_refusal.load(Ordering::Acquire),
                admission_timeout: self.admission_timeout.load(Ordering::Acquire),
                cancellation: self.cancellation.load(Ordering::Acquire),
                stalled_replies: self.stalled_replies.load(Ordering::Acquire),
                reconnects: self.reconnects.load(Ordering::Acquire),
                uncertain: self.uncertain.load(Ordering::Acquire),
            },
            admission_wait: TimingSummary {
                count: self.admission_count.load(Ordering::Acquire),
                total_nanos: self.admission_total.load(Ordering::Acquire),
                max_nanos: self.admission_max.load(Ordering::Acquire),
            },
            redis_wait: TimingSummary {
                count: self.redis_count.load(Ordering::Acquire),
                total_nanos: self.redis_total.load(Ordering::Acquire),
                max_nanos: self.redis_max.load(Ordering::Acquire),
            },
        }
    }

    pub(crate) fn set_queued(&self, commands: usize, bytes: usize) {
        self.queued_commands.store(commands, Ordering::Release);
        self.queued_bytes.store(bytes, Ordering::Release);
        peak(&self.peak_queued_commands, commands);
        peak(&self.peak_queued_bytes, bytes);
    }

    pub(crate) fn admitted(&self) {
        let current = self.active_requests.fetch_add(1, Ordering::AcqRel) + 1;
        peak(&self.peak_active_requests, current);
    }

    pub(crate) fn finished_active(&self) {
        self.active_requests.fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn set_batches(&self, batches: usize) {
        self.in_flight_batches.store(batches, Ordering::Release);
        peak(&self.peak_in_flight_batches, batches);
    }

    pub(crate) fn retain_reply(&self) {
        let current = self.retained_replies.fetch_add(1, Ordering::AcqRel) + 1;
        peak(&self.peak_retained_replies, current);
    }

    pub(crate) fn release_reply(&self) {
        self.retained_replies.fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn oversized(&self) {
        self.oversized.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn capacity_refusal(&self) {
        self.capacity_refusal.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn admission_timeout(&self) {
        self.admission_timeout.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn cancellation(&self) {
        self.cancellation.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn stalled(&self) {
        self.stalled_replies.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn reconnect(&self) {
        if !self.ended.swap(true, Ordering::AcqRel) {
            self.reconnects.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn add_reconnect(&self) {
        self.reconnects.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn uncertain(&self) {
        self.uncertain.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn admission_wait(&self, nanos: u64) {
        record(
            &self.admission_count,
            &self.admission_total,
            &self.admission_max,
            nanos,
        );
    }

    pub(crate) fn redis_wait(&self, nanos: u64) {
        record(&self.redis_count, &self.redis_total, &self.redis_max, nanos);
    }

    pub(crate) fn note_admission_error(&self, error: &Error) {
        match (error.kind(), error.stage(), error.sent()) {
            (Kind::TooLarge, _, Sent::No) => self.oversized(),
            (Kind::TimedOut, Stage::Queue, Sent::No) => self.admission_timeout(),
            (_, Stage::Queue, Sent::No) => self.capacity_refusal(),
            _ => {}
        }
    }

    pub(crate) fn note_result(&self, result: &Result<crate::Reply, Error>) {
        if result
            .as_ref()
            .err()
            .is_some_and(|error| error.sent() == Sent::Unknown)
        {
            self.uncertain();
        }
    }
}

/// Held reply slot released when the caller drops the [`crate::Reply`].
pub(crate) struct Retained(Arc<Inner>);

impl Retained {
    pub(crate) fn new(inner: Arc<Inner>) -> Self {
        inner.retain_reply();
        Self(inner)
    }
}

impl Drop for Retained {
    fn drop(&mut self) {
        self.0.release_reply();
    }
}

impl Diagnostics {
    pub(crate) fn inner(&self) -> Arc<Inner> {
        Arc::clone(&self.inner)
    }
}

fn peak(slot: &AtomicUsize, value: usize) {
    let mut seen = slot.load(Ordering::Relaxed);
    while value > seen {
        match slot.compare_exchange_weak(seen, value, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return,
            Err(now) => seen = now,
        }
    }
}

fn record(count: &AtomicU64, total: &AtomicU64, max: &AtomicU64, nanos: u64) {
    count.fetch_add(1, Ordering::Relaxed);
    total.fetch_add(nanos, Ordering::Relaxed);
    let mut seen = max.load(Ordering::Relaxed);
    while nanos > seen {
        match max.compare_exchange_weak(seen, nanos, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return,
            Err(now) => seen = now,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SharedConfig;

    #[test]
    fn snapshot_starts_at_baseline_and_never_carries_labels() {
        let diagnostics = Diagnostics::new(SharedConfig::default());
        let snap = diagnostics.snapshot();
        assert_eq!(snap.queued_commands.current, 0);
        assert_eq!(snap.queued_bytes.current, 0);
        assert_eq!(snap.active_requests.current, 0);
        assert_eq!(snap.in_flight_batches.current, 0);
        assert_eq!(snap.retained_reply_slots.current, 0);
        assert_eq!(snap.reasons, Reasons::default());
        let shown = format!("{snap:?}");
        for forbidden in ["password", "redis://", "KEYS", "EVAL", "tenant"] {
            assert!(!shown.contains(forbidden), "{shown}");
        }
    }
}
