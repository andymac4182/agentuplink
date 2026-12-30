//! Planned-drain signals and server connection diagnostics.

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Wake, Waker},
};

use mesh_transport::requests::RequestCounters;
use tokio::{
    sync::{Semaphore, mpsc, watch},
    time::Instant,
};

use super::{
    DrainEvent, PeerConnectionDrain, PeerLink,
    drain_state::{
        IllegalDrainEvent, IllegalPlannedDrainEvent, PlannedDrainEvent, PlannedDrainPhase,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PeerShutdownMode {
    Emergency,
    PlannedDrain,
}

/// Shared signal for one planned server drain.
///
/// The listener supervisor is its only writer; connection and stream tasks
/// sample the published [`PlannedDrainPhase`] and wait for it to change.
#[derive(Clone)]
pub(super) struct PlannedDrainSignal {
    pub(super) phase: watch::Sender<PlannedDrainPhase>,
}

impl PlannedDrainSignal {
    pub(super) fn new() -> Self {
        Self {
            phase: watch::Sender::new(PlannedDrainPhase::Serving),
        }
    }

    pub(super) fn on_event(
        &self,
        event: PlannedDrainEvent,
    ) -> Result<(), IllegalPlannedDrainEvent> {
        let mut applied = Ok(());
        self.phase
            .send_if_modified(|phase| match phase.on_event(event) {
                Ok(next) => {
                    *phase = next;
                    true
                }
                Err(refused) => {
                    applied = Err(refused);
                    false
                }
            });
        applied
    }

    /// Close the admission boundary.  Closing it again changes nothing.
    pub(super) fn close_admission(&self) {
        let _ = self.on_event(PlannedDrainEvent::CloseAdmission);
    }

    /// Begin the drain with its shared absolute deadline.  Refused unless
    /// admission is closed and no drain has begun.
    pub(super) fn begin_drain(&self, deadline: Instant) {
        let _ = self.on_event(PlannedDrainEvent::BeginDrain(deadline));
    }

    pub(super) fn phase(&self) -> PlannedDrainPhase {
        *self.phase.borrow()
    }

    pub(super) fn admission_closed(&self) -> bool {
        self.phase() != PlannedDrainPhase::Serving
    }

    pub(super) fn begin_admission(&self) -> bool {
        // This final check is the admission linearization point.  A stream
        // that passes it before close_admission is already admitted and may
        // finish after GOAWAY; a resolver/policy path that reaches it after
        // the boundary is rejected before handler dispatch.
        !self.admission_closed()
    }

    /// The shared drain deadline, once the drain has begun.
    pub(super) fn draining_deadline(&self) -> Option<Instant> {
        match self.phase() {
            PlannedDrainPhase::Draining(deadline) => Some(deadline),
            PlannedDrainPhase::Serving | PlannedDrainPhase::AdmissionClosed => None,
        }
    }

    pub(super) fn is_draining(&self) -> bool {
        self.draining_deadline().is_some()
    }

    /// Resolve once the drain has begun.
    pub(super) async fn draining(&self) {
        let mut phase = self.phase.subscribe();
        if phase
            .wait_for(|phase| matches!(phase, PlannedDrainPhase::Draining(_)))
            .await
            .is_err()
        {
            std::future::pending::<()>().await;
        }
    }
}

/// A bounded snapshot of one authenticated incoming peer connection.
///
/// The counters describe the target-side H3 stream lifecycle.  The QUIC
/// frame counters are cumulative for the connection and intentionally expose
/// only stream-credit/control categories; they contain no request payload or
/// header values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerServerConnectionStats {
    /// Verified peer role identity.
    pub peer_node_id: String,
    /// The TLS server name the calling peer presented when it opened this
    /// connection, when the handshake carried one.
    ///
    /// This is the caller's SNI as the listener observed it, not a value this
    /// side chose.  It is a bounded identifier with no payload or credential
    /// content, and it lets an observer check that a dialling relay used the
    /// server name from its verified membership record.
    pub observed_server_name: Option<String>,
    /// Listener-local diagnostic identifier for this connection lifetime.
    ///
    /// Identifiers are allocated from a monotonic counter starting at one, so
    /// zero always means "no connection" to callers and an identifier is never
    /// reused by a later connection on the same listener, unlike the QUIC
    /// stack's slab-indexed stable id.
    pub connection_id: usize,
    /// H3 requests accepted by the target connection.
    pub accepted_streams: u64,
    /// Accepted requests currently resolving headers/policy.
    pub resolving_streams: u64,
    /// Requests currently owned by the application handler.
    pub active_streams: u64,
    /// Requests whose handler completed without an error.
    pub completed_streams: u64,
    /// Requests cancelled before normal completion, including requests
    /// rejected because the target stream permit ceiling was reached.
    pub cancelled_streams: u64,
    /// Requests that ended with a transport, authentication, or policy error.
    pub error_streams: u64,
    /// Server-side H3 stream permits available at the snapshot instant.
    pub available_stream_permits: usize,
    /// Configured server-side H3 stream permit ceiling.
    pub max_stream_permits: usize,
    /// Number of MAX_STREAMS (bidirectional) frames sent by the target.
    pub frame_tx_max_streams_bidi: u64,
    /// Number of MAX_STREAMS (bidirectional) frames received by the target.
    pub frame_rx_max_streams_bidi: u64,
    /// Number of STREAMS_BLOCKED (bidirectional) frames sent by the target.
    pub frame_tx_streams_blocked_bidi: u64,
    /// Number of STREAMS_BLOCKED (bidirectional) frames received by the target.
    pub frame_rx_streams_blocked_bidi: u64,
    /// Number of RESET_STREAM frames sent by the target.
    pub frame_tx_reset_stream: u64,
    /// Number of RESET_STREAM frames received by the target.
    pub frame_rx_reset_stream: u64,
    /// Number of STOP_SENDING frames sent by the target.
    pub frame_tx_stop_sending: u64,
    /// Number of STOP_SENDING frames received by the target.
    pub frame_rx_stop_sending: u64,
    /// Whether this connection successfully wrote its planned H3 GOAWAY.
    pub planned_goaway_sent: bool,
    /// Whether the planned drain had to cancel an admitted stream at its
    /// shared deadline.
    pub forced_stream_cancellation: bool,
    /// Whether the planned drain had to close QUIC at its shared deadline.
    pub forced_connection_close: bool,
    /// Whether a bounded cleanup join could not complete before the deadline.
    pub drain_join_incomplete: bool,
}

/// A bounded target-side snapshot of currently supervised peer connections.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PeerServerStats {
    /// One entry per currently supervised authenticated QUIC connection.
    pub connections: Vec<PeerServerConnectionStats>,
}

/// One incoming connection's drain state, published to its diagnostics.
///
/// The connection task is the only writer.
pub(super) struct ConnectionDrain {
    pub(super) state: PeerConnectionDrain,
    pub(super) diagnostics: Option<Arc<PeerServerConnectionDiagnostics>>,
}

impl ConnectionDrain {
    pub(super) fn new(diagnostics: Option<Arc<PeerServerConnectionDiagnostics>>) -> Self {
        Self {
            state: PeerConnectionDrain::Serving,
            diagnostics,
        }
    }

    pub(super) fn state(&self) -> PeerConnectionDrain {
        self.state
    }

    pub(super) fn on_event(&mut self, event: DrainEvent) {
        match self.state.on_event(event) {
            Ok(next) => {
                self.state = next;
                if let Some(diagnostics) = &self.diagnostics {
                    diagnostics.drain.send_replace(next);
                }
            }
            Err(IllegalDrainEvent) => {
                tracing::warn!(
                    state = ?self.state,
                    ?event,
                    "peer connection drain refused an out-of-order event"
                );
            }
        }
    }
}

pub(super) struct PeerServerConnectionDiagnostics {
    pub(super) peer_node_id: String,
    pub(super) observed_server_name: Option<String>,
    pub(super) connection_id: usize,
    pub(super) connection: PeerLink,
    pub(super) stream_permits: Arc<Semaphore>,
    pub(super) max_stream_permits: usize,
    pub(super) requests: RequestCounters,
    /// The connection's drain state, published by its own task.
    pub(super) drain: watch::Sender<PeerConnectionDrain>,
    closed: Arc<CloseMarker>,
}

/// Record the next registration number when a transport closes. A later
/// registration supersedes the row, even if its connection task is still
/// joining handlers. Registrations before the close must not hide drain
/// diagnostics. The callback runs inside the transport's notification path,
/// so it only touches atomics and never owns or calls back into a transport.
struct CloseMarker {
    next_id: Arc<AtomicUsize>,
    at_close: AtomicUsize,
}

impl Wake for CloseMarker {
    fn wake(self: Arc<Self>) {
        self.at_close
            .store(self.next_id.load(Ordering::Acquire), Ordering::Release);
    }
}

impl CloseMarker {
    fn listen(next_id: &Arc<AtomicUsize>, closed: Pin<&mut impl Future>) -> Arc<Self> {
        let marker = Arc::new(Self {
            next_id: next_id.clone(),
            at_close: AtomicUsize::new(0),
        });
        // Quinn's closed() and the TCP close token are one-shot notifications.
        // Keep their waiters pinned in the serving task. Only the wake matters,
        // so there is no extra task to schedule or join for each connection.
        let waker = Waker::from(marker.clone());
        if closed.poll(&mut Context::from_waker(&waker)).is_ready() {
            waker.wake();
        }
        marker
    }

    fn superseded(&self, link: &PeerLink) -> bool {
        let at_close = self.at_close.load(Ordering::Acquire);
        // A wake alone is never evidence that a live connection has ended.
        at_close != 0 && at_close != self.next_id.load(Ordering::Acquire) && link.is_closed()
    }
}

/// In-process, bounded target-side peer diagnostics.
///
/// This is intentionally a library-owned observation point instead of an
/// unauthenticated endpoint.  At most `max_connections` entries are retained:
/// there is one cell per connection the listener can serve at once, and a
/// closed connection's entry stops being reported when a replacement is
/// registered.
///
/// Each cell is written only by the connection task that holds its
/// `DiagnosticsSlot`, so every cell has one writer at a time and
/// [`Self::snapshot`] samples them without waiting.
pub struct PeerServerDiagnostics {
    next_connection_id: Arc<AtomicUsize>,
    pub(super) slots: Box<[watch::Sender<Option<Arc<PeerServerConnectionDiagnostics>>>]>,
    /// Returns a released cell's index to the listener, which hands indices
    /// out.  It holds exactly the indices not leased, so it never overflows.
    pub(super) free_slots: mpsc::Sender<usize>,
}

/// The lease of one diagnostics cell, held by one connection task.  Dropping
/// it clears the cell and returns its index to the listener.
pub(super) struct DiagnosticsSlot {
    pub(super) diagnostics: Arc<PeerServerDiagnostics>,
    pub(super) index: usize,
}

impl Drop for DiagnosticsSlot {
    fn drop(&mut self) {
        if let Some(cell) = self.diagnostics.slots.get(self.index) {
            cell.send_replace(None);
        }
        let _ = self.diagnostics.free_slots.try_send(self.index);
    }
}

impl PeerServerDiagnostics {
    /// The diagnostics and the free list of its cells, which the listener
    /// supervisor owns.
    pub(super) fn new(max_connections: usize) -> (Arc<Self>, mpsc::Receiver<usize>) {
        let (free_slots, free) = mpsc::channel(max_connections.max(1));
        for index in 0..max_connections {
            let _ = free_slots.try_send(index);
        }
        let diagnostics = Arc::new(Self {
            next_connection_id: Arc::new(AtomicUsize::new(1)),
            slots: (0..max_connections)
                .map(|_| watch::Sender::new(None))
                .collect(),
            free_slots,
        });
        (diagnostics, free)
    }

    /// Return a bounded snapshot without exposing request payloads.
    pub fn snapshot(&self) -> PeerServerStats {
        let connections = self
            .slots
            .iter()
            .filter_map(|cell| cell.borrow().clone())
            .filter(|connection| !connection.closed.superseded(&connection.connection))
            .map(|connection| {
                let stats = connection.connection.stats().unwrap_or_default();
                let drain = connection.drain.borrow().report();
                let requests = connection.requests.snapshot();
                PeerServerConnectionStats {
                    peer_node_id: connection.peer_node_id.clone(),
                    observed_server_name: connection.observed_server_name.clone(),
                    connection_id: connection.connection_id,
                    accepted_streams: requests.accepted,
                    resolving_streams: requests.resolving,
                    active_streams: requests.active,
                    completed_streams: requests.completed,
                    cancelled_streams: requests.cancelled,
                    error_streams: requests.errors,
                    available_stream_permits: connection.stream_permits.available_permits(),
                    max_stream_permits: connection.max_stream_permits,
                    frame_tx_max_streams_bidi: stats.frame_tx.max_streams_bidi,
                    frame_rx_max_streams_bidi: stats.frame_rx.max_streams_bidi,
                    frame_tx_streams_blocked_bidi: stats.frame_tx.streams_blocked_bidi,
                    frame_rx_streams_blocked_bidi: stats.frame_rx.streams_blocked_bidi,
                    frame_tx_reset_stream: stats.frame_tx.reset_stream,
                    frame_rx_reset_stream: stats.frame_rx.reset_stream,
                    frame_tx_stop_sending: stats.frame_tx.stop_sending,
                    frame_rx_stop_sending: stats.frame_rx.stop_sending,
                    planned_goaway_sent: drain.planned_goaway_sent,
                    forced_stream_cancellation: drain.forced_stream_cancellation,
                    forced_connection_close: drain.forced_connection_close,
                    drain_join_incomplete: drain.drain_join_incomplete,
                }
            })
            .collect();
        PeerServerStats { connections }
    }
}

impl DiagnosticsSlot {
    /// Publish one connection in this lease's cell. The serving task keeps
    /// its transport's close waiter pinned until the end of the lease.
    pub(super) fn register(
        &self,
        peer_node_id: &str,
        observed_server_name: Option<String>,
        connection: &PeerLink,
        closed: Pin<&mut impl Future>,
        stream_permits: Arc<Semaphore>,
        max_stream_permits: usize,
    ) -> Option<Arc<PeerServerConnectionDiagnostics>> {
        let cell = self.diagnostics.slots.get(self.index)?;
        let next_id = &self.diagnostics.next_connection_id;
        let observation = Arc::new(PeerServerConnectionDiagnostics {
            peer_node_id: peer_node_id.to_owned(),
            observed_server_name,
            // Monotonic and non-zero: zero is the callers' "no connection"
            // sentinel, and a slab-indexed QUIC stable id could be reused by a
            // later connection while an earlier entry is still being drained.
            connection_id: next_id.fetch_add(1, Ordering::AcqRel),
            connection: connection.clone(),
            stream_permits,
            max_stream_permits,
            requests: RequestCounters::default(),
            drain: watch::Sender::new(PeerConnectionDrain::Serving),
            closed: CloseMarker::listen(next_id, closed),
        });
        cell.send_replace(Some(observation.clone()));
        Some(observation)
    }
}
