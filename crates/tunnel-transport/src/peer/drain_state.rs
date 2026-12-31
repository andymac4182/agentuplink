//! Pure listener and connection shutdown transitions.
//!
//! The listener publishes one deadline. Each connection accounts for its
//! own progress toward that deadline. The signal and diagnostics publishers
//! live in the sibling drain module.

use super::Instant;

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

/// How the bounded join of one task group ended.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum DrainOutcome {
    /// Every task joined before the deadline.
    #[default]
    Joined,
    /// The deadline passed and the remaining tasks were aborted; they then
    /// joined.
    Forced,
    /// The aborted tasks did not join within the final bounded window.
    Incomplete,
}

impl DrainOutcome {
    /// Whether tasks had to be aborted at the deadline.
    pub(super) fn forced(self) -> bool {
        self != Self::Joined
    }

    /// Whether aborted tasks were left unjoined.
    pub(super) fn incomplete(self) -> bool {
        self == Self::Incomplete
    }
}

/// How a planned GOAWAY drain of one incoming peer connection was cut short.
/// In every case this side closed QUIC before the drain completed in order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DrainAbort {
    /// Writing GOAWAY failed with an HTTP/3 error.
    #[cfg_attr(not(feature = "http3"), allow(dead_code))]
    GoAwayFailed,
    /// Writing GOAWAY did not finish before the shared deadline.
    #[cfg_attr(not(feature = "http3"), allow(dead_code))]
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
    #[cfg(feature = "http3")]
    GoAwayFailed,
    #[cfg(feature = "http3")]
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
            #[cfg(feature = "http3")]
            (Self::Planned(Step::Requested), Event::GoAwayFailed) => {
                Self::Aborted(DrainAbort::GoAwayFailed)
            }
            #[cfg(feature = "http3")]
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
