use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// Socket settings and counters shared by one listener and its connections.
/// Clones keep a single reference to the same six atomic counters.
#[derive(Clone, Debug, Default)]
pub struct AcceptedSocketDiagnostics(Arc<Counters>);

#[derive(Debug, Default)]
struct Counters {
    last_send_buffer_bytes: AtomicUsize,
    capacity_refusals: AtomicUsize,
    nodelay_set: AtomicUsize,
    nodelay_unset: AtomicUsize,
    fairness_recycles: AtomicUsize,
    fairness_handoffs: AtomicUsize,
}

impl AcceptedSocketDiagnostics {
    /// Create an empty diagnostic sample.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the most recently observed accepted-socket send buffer size.
    ///
    /// `None` means that no accepted socket has yet been observed.
    pub fn last_send_buffer_bytes(&self) -> Option<usize> {
        match self.0.last_send_buffer_bytes.load(Ordering::Acquire) {
            0 => None,
            value => Some(value),
        }
    }

    /// Connections accepted over the connection limit and answered
    /// `503 CONNECTION_LIMIT` (task row M6-C153).
    pub fn capacity_refusals(&self) -> usize {
        self.0.capacity_refusals.load(Ordering::Acquire)
    }

    /// Connections accepted over the limit that were served with a permit
    /// freed within [`crate::HANDOFF_WAIT`] (task row M6-C193).
    pub fn fairness_handoffs(&self) -> usize {
        self.0.fairness_handoffs.load(Ordering::Acquire)
    }

    /// Served connections this listener closed after a response to turn its
    /// permit over while it was full (task row M6-C193).
    pub fn fairness_recycles(&self) -> usize {
        self.0.fairness_recycles.load(Ordering::Acquire)
    }

    /// Accepted sockets observed with `TCP_NODELAY` set, and observed with it
    /// clear (or unreadable), in that order.  Task row M6-C124: every
    /// accepted socket is expected in the first count.
    pub fn nodelay_counts(&self) -> (usize, usize) {
        (
            self.0.nodelay_set.load(Ordering::Acquire),
            self.0.nodelay_unset.load(Ordering::Acquire),
        )
    }
}

/// Recording operations for the listener. Transports expose only the
/// read-only diagnostics handle through their public APIs.
pub trait RecordSocketDiagnostics {
    /// Record one over-capacity refusal.
    fn record_capacity_refusal(&self);
    /// Record one successful handoff to a waiting connection.
    fn record_fairness_handoff(&self);
    /// Record one recycled connection.
    fn record_fairness_recycle(&self);
    /// Save the kernel's accepted send buffer size.
    fn record_send_buffer_bytes(&self, bytes: usize);
    /// Count a read-back of the TCP_NODELAY setting.
    fn record_nodelay(&self, set: bool);
}

impl RecordSocketDiagnostics for AcceptedSocketDiagnostics {
    fn record_capacity_refusal(&self) {
        self.0.capacity_refusals.fetch_add(1, Ordering::AcqRel);
    }

    fn record_fairness_handoff(&self) {
        self.0.fairness_handoffs.fetch_add(1, Ordering::AcqRel);
    }

    fn record_fairness_recycle(&self) {
        self.0.fairness_recycles.fetch_add(1, Ordering::AcqRel);
    }

    fn record_send_buffer_bytes(&self, bytes: usize) {
        self.0
            .last_send_buffer_bytes
            .store(bytes, Ordering::Release);
    }

    fn record_nodelay(&self, set: bool) {
        let counter = if set {
            &self.0.nodelay_set
        } else {
            &self.0.nodelay_unset
        };
        counter.fetch_add(1, Ordering::AcqRel);
    }
}
