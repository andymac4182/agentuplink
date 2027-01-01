//! Lock-free queue and overload observations for a shared connection.
//!
//! Snapshots contain counts, peaks, configured limits and bounded timing
//! summaries only. They never include credentials, endpoints, keys, script
//! text, payloads, request identifiers, or per-key / per-tenant labels.

use std::sync::{
    Arc, OnceLock, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use tokio::sync::Notify;

use crate::{
    error::{Error, Kind, Sent, Stage},
    shared::{Room, SharedConfig},
    words::Retained as RetainedSlots,
};

/// Current occupancy of one bounded resource, its peak, and the configured limit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Gauge {
    pub current: usize,
    pub peak: usize,
    pub limit: usize,
}

/// Bounded, non-blocking wait summary. Nanosecond totals wrap after roughly
/// 585 caller-years of accumulated wait.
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
    room: OnceLock<Weak<Room>>,
    owner_gate: OnceLock<Weak<crate::owner::FastGate>>,
    pub(crate) retained: RetainedSlots,
    pub(crate) retained_closed: AtomicBool,
    pub(crate) retained_freed: Notify,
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
                room: OnceLock::new(),
                owner_gate: OnceLock::new(),
                retained: RetainedSlots::new(
                    config.retained_replies.max(1),
                    config.retained_bytes.max(1),
                ),
                retained_closed: AtomicBool::new(false),
                retained_freed: Notify::new(),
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
        let queued = self
            .room
            .get()
            .and_then(Weak::upgrade)
            .map(|room| room.queued_occupancy());
        let (queued_commands, queued_bytes) = queued.unwrap_or_else(|| {
            (
                self.queued_commands.load(Ordering::Acquire),
                self.queued_bytes.load(Ordering::Acquire),
            )
        });
        let retained_replies = self
            .retained
            .occupancy()
            .0
            .saturating_add(self.retained_replies.load(Ordering::Acquire));
        let direct_batches = self
            .owner_gate
            .get()
            .and_then(Weak::upgrade)
            .map_or(0, |gate| gate.direct_tickets_usize());
        let in_flight_current = self
            .in_flight_batches
            .load(Ordering::Acquire)
            .saturating_add(direct_batches);
        let in_flight_peak = self
            .peak_in_flight_batches
            .load(Ordering::Acquire)
            .max(in_flight_current);
        DiagnosticsSnapshot {
            queued_commands: Gauge {
                current: queued_commands,
                peak: self.peak_queued_commands.load(Ordering::Acquire),
                limit: self.queue_commands,
            },
            queued_bytes: Gauge {
                current: queued_bytes,
                peak: self.peak_queued_bytes.load(Ordering::Acquire),
                limit: self.queue_bytes,
            },
            active_requests: Gauge {
                current: self.active_requests.load(Ordering::Acquire),
                peak: self.peak_active_requests.load(Ordering::Acquire),
                limit: self.queue_commands,
            },
            in_flight_batches: Gauge {
                current: in_flight_current,
                peak: in_flight_peak,
                limit: self.batches,
            },
            retained_reply_slots: Gauge {
                current: retained_replies,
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

    pub(crate) fn watch_room(&self, room: Weak<Room>) {
        let _ = self.room.set(room);
    }

    pub(crate) fn watch_owner_gate(&self, gate: Weak<crate::owner::FastGate>) {
        let _ = self.owner_gate.set(gate);
    }

    #[inline]
    pub(crate) fn note_in_flight_peak(&self, batches: usize) {
        peak(&self.peak_in_flight_batches, batches);
    }

    #[inline]
    pub(crate) fn queue_entered(&self, commands: usize, bytes: usize) {
        peak(&self.peak_queued_commands, commands);
        peak(&self.peak_queued_bytes, bytes);
    }

    #[inline]
    pub(crate) fn owner_queue_entered(&self, commands: usize, bytes: usize) {
        let queued_commands = self.queued_commands.fetch_add(commands, Ordering::AcqRel) + commands;
        let queued_bytes = self.queued_bytes.fetch_add(bytes, Ordering::AcqRel) + bytes;
        peak(&self.peak_queued_commands, queued_commands);
        peak(&self.peak_queued_bytes, queued_bytes);
    }

    #[inline]
    pub(crate) fn owner_queue_left(&self, commands: usize, bytes: usize) {
        self.queued_commands.fetch_sub(commands, Ordering::AcqRel);
        self.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
    }

    #[inline]
    pub(crate) fn admitted(&self) {
        let current = self.active_requests.fetch_add(1, Ordering::AcqRel) + 1;
        peak(&self.peak_active_requests, current);
    }

    #[inline]
    pub(crate) fn finished_active(&self) {
        self.active_requests.fetch_sub(1, Ordering::AcqRel);
    }

    #[inline]
    pub(crate) fn set_batches(&self, batches: usize) {
        self.in_flight_batches.store(batches, Ordering::Release);
        peak(&self.peak_in_flight_batches, batches);
    }

    #[inline]
    pub(crate) fn retain_reply(&self) {
        let current = self.retained_replies.fetch_add(1, Ordering::AcqRel) + 1;
        peak(
            &self.peak_retained_replies,
            self.retained.occupancy().0.saturating_add(current),
        );
    }

    #[inline]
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

    #[inline]
    pub(crate) fn admission_wait(&self, nanos: u64) {
        record(
            &self.admission_count,
            &self.admission_total,
            &self.admission_max,
            nanos,
        );
    }

    #[inline]
    pub(crate) fn admission_fast(&self) {
        self.admission_count.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn note_retained_peak(&self, replies: usize) {
        peak(
            &self.peak_retained_replies,
            replies.saturating_add(self.retained_replies.load(Ordering::Acquire)),
        );
    }

    #[inline]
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
    #[inline]
    pub(crate) fn inner_ref(&self) -> &Arc<Inner> {
        &self.inner
    }

    pub(crate) fn inner(&self) -> Arc<Inner> {
        Arc::clone(&self.inner)
    }
}

#[inline]
fn peak(slot: &AtomicUsize, value: usize) {
    let mut seen = slot.load(Ordering::Relaxed);
    while value > seen {
        match slot.compare_exchange_weak(seen, value, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return,
            Err(now) => seen = now,
        }
    }
}

#[inline]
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
