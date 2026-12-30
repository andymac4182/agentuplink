//! Planned-drain state machines and server connection diagnostics.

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

use super::{DrainOutcome, PeerLink};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PeerShutdownMode {
    Emergency,
    PlannedDrain,
}

/// Where one planned listener drain is.
///
/// `Serving -> AdmissionClosed -> Draining(deadline)`.  The deadline exists
/// only once the drain has begun, and the drain can only begin after
/// admission closed, so every connection task that observes the drain reads
/// the same absolute budget with it.  Emergency server shutdown never leaves
/// `Serving`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PlannedDrainPhase {
    /// Streams are admitted.
    Serving,
    /// The admission boundary: a stream not yet dispatched is refused as
    /// not processed.
    AdmissionClosed,
    /// Established connections send GOAWAY and join their admitted streams
    /// before this shared absolute deadline.
    Draining(Instant),
}

/// What can move a [`PlannedDrainPhase`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PlannedDrainEvent {
    CloseAdmission,
    BeginDrain(Instant),
}

/// An event its planned-drain phase has no transition for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct IllegalPlannedDrainEvent;

impl PlannedDrainPhase {
    /// The only place a planned drain changes phase.
    pub(super) fn on_event(
        self,
        event: PlannedDrainEvent,
    ) -> Result<Self, IllegalPlannedDrainEvent> {
        match (self, event) {
            (Self::Serving, PlannedDrainEvent::CloseAdmission) => Ok(Self::AdmissionClosed),
            (Self::AdmissionClosed, PlannedDrainEvent::BeginDrain(deadline)) => {
                Ok(Self::Draining(deadline))
            }
            (Self::Serving, PlannedDrainEvent::BeginDrain(_))
            | (Self::AdmissionClosed | Self::Draining(_), PlannedDrainEvent::CloseAdmission)
            | (Self::Draining(_), PlannedDrainEvent::BeginDrain(_)) => {
                Err(IllegalPlannedDrainEvent)
            }
        }
    }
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

/// How a planned GOAWAY drain of one incoming peer connection was cut short.
/// In every case this side closed QUIC before the drain completed in order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DrainAbort {
    /// Writing GOAWAY failed with an HTTP/3 error.
    GoAwayFailed,
    /// Writing GOAWAY did not finish before the shared deadline.
    GoAwayDeadline,
    /// A pin revocation or connection-local emergency arrived while waiting
    /// for the HTTP/3 completion boundary.
    EmergencyAwaitingH3,
    /// HTTP/3 failed while waiting for its completion boundary.
    H3Failed,
    /// The shared deadline passed while waiting for the HTTP/3 completion
    /// boundary; `streams_outstanding` is whether admitted streams were
    /// still running.
    DeadlineAwaitingH3 { streams_outstanding: bool },
    /// An emergency arrived while joining admitted streams.
    EmergencyAwaitingStreams,
    /// The shared deadline passed while joining admitted streams.
    DeadlineAwaitingStreams,
}

impl DrainAbort {
    pub(super) fn goaway_sent(self) -> bool {
        !matches!(self, Self::GoAwayFailed | Self::GoAwayDeadline)
    }

    /// Whether QUIC was closed because the drain ran out of its budget.
    pub(super) fn forced_connection_close(self) -> bool {
        matches!(
            self,
            Self::GoAwayDeadline
                | Self::DeadlineAwaitingH3 { .. }
                | Self::EmergencyAwaitingStreams
                | Self::DeadlineAwaitingStreams
        )
    }

    /// Whether an admitted stream was cancelled by that close.
    pub(super) fn forced_stream_cancellation(self) -> bool {
        matches!(
            self,
            Self::DeadlineAwaitingH3 {
                streams_outstanding: true
            } | Self::EmergencyAwaitingStreams
                | Self::DeadlineAwaitingStreams
        )
    }
}

/// The in-order steps of a planned GOAWAY drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PlannedDrainStep {
    /// The listener's drain reached this connection; GOAWAY is not written.
    Requested,
    /// GOAWAY is written; HTTP/3 is driven to its completion boundary.
    GoAwaySent,
    /// HTTP/3 reported completion; admitted streams are being joined.
    H3Complete,
    /// Every admitted stream returned before the deadline.
    StreamsReturned,
}

/// Which way a finished connection left serving.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DrainRoute {
    /// The planned drain completed in order.
    Planned,
    /// The planned drain was cut short.
    Aborted(DrainAbort),
    /// The emergency ordering: process cancellation, pin revocation, a
    /// connection-local failure, or the peer closing first.
    Emergency { planned_deadline_published: bool },
}

/// The shutdown of one incoming peer connection.
///
/// ```text
/// Serving -> Planned(Requested -> GoAwaySent -> H3Complete -> StreamsReturned) -> Finished
///         |          \-> Aborted(cause) -------------------------------------/
///         \-> Emergency -----------------------------------------------------/
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PeerConnectionDrain {
    /// Accepting and serving request streams.
    Serving,
    /// A planned GOAWAY drain, in order so far.
    Planned(PlannedDrainStep),
    /// The planned drain was cut short and QUIC is closed.
    Aborted(DrainAbort),
    /// The emergency ordering.  `planned_deadline_published` is whether the
    /// listener had begun its planned drain, in which case this connection
    /// shares that deadline and reports how its cleanup went.
    Emergency { planned_deadline_published: bool },
    /// Stream tasks are joined (or abandoned at the deadline): terminal.
    Finished {
        route: DrainRoute,
        streams: DrainOutcome,
        pin_watcher_joined: bool,
    },
}

/// What can move a [`PeerConnectionDrain`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DrainEvent {
    /// The listener's planned drain was observed while serving.
    PlannedRequested,
    /// Serving ended any other way.
    EmergencyRequested {
        planned_deadline_published: bool,
    },
    GoAwaySent,
    GoAwayFailed,
    GoAwayDeadline,
    H3Complete,
    H3Failed,
    /// Connection-local cancellation during a planned drain.
    Emergency,
    /// The shared drain deadline passed during a planned drain.
    Deadline {
        streams_outstanding: bool,
    },
    StreamsReturned,
    /// The final bounded join of the stream tasks ended.
    TasksJoined(DrainOutcome),
    /// The pin watcher did not join before the deadline.
    PinWatcherAbandoned,
}

/// An event its connection drain state has no transition for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct IllegalDrainEvent;

/// The four drain facts [`PeerServerConnectionStats`] exposes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct DrainReport {
    pub(super) planned_goaway_sent: bool,
    pub(super) forced_stream_cancellation: bool,
    pub(super) forced_connection_close: bool,
    pub(super) drain_join_incomplete: bool,
}

impl PeerConnectionDrain {
    /// The only place a connection's drain state changes.
    pub(super) fn on_event(self, event: DrainEvent) -> Result<Self, IllegalDrainEvent> {
        use DrainEvent as Event;
        use PlannedDrainStep as Step;
        let next = match (self, event) {
            (Self::Serving, Event::PlannedRequested) => Self::Planned(Step::Requested),
            (
                Self::Serving,
                Event::EmergencyRequested {
                    planned_deadline_published,
                },
            ) => Self::Emergency {
                planned_deadline_published,
            },

            (Self::Planned(Step::Requested), Event::GoAwaySent) => Self::Planned(Step::GoAwaySent),
            (Self::Planned(Step::Requested), Event::GoAwayFailed) => {
                Self::Aborted(DrainAbort::GoAwayFailed)
            }
            (Self::Planned(Step::Requested), Event::GoAwayDeadline) => {
                Self::Aborted(DrainAbort::GoAwayDeadline)
            }

            (Self::Planned(Step::GoAwaySent), Event::H3Complete) => Self::Planned(Step::H3Complete),
            (Self::Planned(Step::GoAwaySent), Event::H3Failed) => {
                Self::Aborted(DrainAbort::H3Failed)
            }
            (Self::Planned(Step::GoAwaySent), Event::Emergency) => {
                Self::Aborted(DrainAbort::EmergencyAwaitingH3)
            }
            (
                Self::Planned(Step::GoAwaySent),
                Event::Deadline {
                    streams_outstanding,
                },
            ) => Self::Aborted(DrainAbort::DeadlineAwaitingH3 {
                streams_outstanding,
            }),

            (Self::Planned(Step::H3Complete), Event::StreamsReturned) => {
                Self::Planned(Step::StreamsReturned)
            }
            (Self::Planned(Step::H3Complete), Event::Emergency) => {
                Self::Aborted(DrainAbort::EmergencyAwaitingStreams)
            }
            (Self::Planned(Step::H3Complete), Event::Deadline { .. }) => {
                Self::Aborted(DrainAbort::DeadlineAwaitingStreams)
            }

            (Self::Planned(Step::StreamsReturned), Event::TasksJoined(streams)) => Self::Finished {
                route: DrainRoute::Planned,
                streams,
                pin_watcher_joined: true,
            },
            (Self::Aborted(cause), Event::TasksJoined(streams)) => Self::Finished {
                route: DrainRoute::Aborted(cause),
                streams,
                pin_watcher_joined: true,
            },
            (
                Self::Emergency {
                    planned_deadline_published,
                },
                Event::TasksJoined(streams),
            ) => Self::Finished {
                route: DrainRoute::Emergency {
                    planned_deadline_published,
                },
                streams,
                pin_watcher_joined: true,
            },

            (
                Self::Finished {
                    route,
                    streams,
                    pin_watcher_joined: true,
                },
                Event::PinWatcherAbandoned,
            ) => Self::Finished {
                route,
                streams,
                pin_watcher_joined: false,
            },

            _ => return Err(IllegalDrainEvent),
        };
        Ok(next)
    }

    /// What the diagnostics report in this state.
    ///
    /// A written GOAWAY is reported as soon as it is written.  The forced
    /// and incomplete facts are reported once the stream tasks are joined,
    /// and only for a connection that took part in a planned drain.
    pub(super) fn report(self) -> DrainReport {
        match self {
            Self::Serving | Self::Emergency { .. } | Self::Planned(PlannedDrainStep::Requested) => {
                DrainReport::default()
            }
            Self::Planned(_) => DrainReport {
                planned_goaway_sent: true,
                ..DrainReport::default()
            },
            Self::Aborted(cause) => DrainReport {
                planned_goaway_sent: cause.goaway_sent(),
                ..DrainReport::default()
            },
            Self::Finished {
                route:
                    DrainRoute::Emergency {
                        planned_deadline_published: false,
                    },
                ..
            } => DrainReport::default(),
            Self::Finished {
                route,
                streams,
                pin_watcher_joined,
            } => {
                let (planned_goaway_sent, forced_close, forced_cancellation) = match route {
                    DrainRoute::Planned => (true, false, false),
                    DrainRoute::Aborted(cause) => (
                        cause.goaway_sent(),
                        cause.forced_connection_close(),
                        cause.forced_stream_cancellation(),
                    ),
                    DrainRoute::Emergency { .. } => (false, false, false),
                };
                DrainReport {
                    planned_goaway_sent,
                    forced_stream_cancellation: forced_cancellation || streams.forced(),
                    forced_connection_close: forced_close || streams.forced(),
                    drain_join_incomplete: streams.incomplete() || !pin_watcher_joined,
                }
            }
        }
    }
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
