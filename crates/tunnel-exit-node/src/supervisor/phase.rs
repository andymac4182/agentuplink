/// The supervisor's connection phase: what `status` reports as `state`,
/// with the data that exists only in that phase.
///
/// ```text
/// Starting --> Connecting --> Ready --> SessionStopping --> Backoff --> Connecting
///                  |            (session snapshots)            ^
///                  +-------------------------------------------+
/// any of those --> ShuttingDown (terminal)
/// ```
#[derive(Clone, Debug, PartialEq)]
pub(super) enum SupervisorPhase {
    /// The process started; no connect attempt yet.
    Starting,
    /// A connect attempt is in progress; `retry` is set when it follows a
    /// failure.
    Connecting { retry: Option<u32> },
    /// A session is ready. `session` is its latest snapshot, absent until
    /// the first one is published.
    Ready {
        retry: Option<u32>,
        session: Option<Box<crate::supervisor_ipc::SessionStatus>>,
    },
    /// The session is being stopped and joined; its last snapshot stays
    /// visible.
    SessionStopping {
        retry: Option<u32>,
        session: Option<Box<crate::supervisor_ipc::SessionStatus>>,
    },
    /// Waiting `delay_ms` before retry `attempt`.
    Backoff { attempt: u32, delay_ms: u64 },
    /// The supervisor is exiting. It keeps reporting the attempt as it
    /// stood. The delay of a backoff it interrupted is not kept: nothing
    /// waits it any more, and `retry_delay_ms` is documented as reported
    /// only while the state is `backoff` (M6-C278 item 6).
    ShuttingDown { attempt: Option<u32> },
}

/// What moves the supervisor from one phase to the next.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum SupervisorEvent {
    /// A connect attempt starts: the first, or the retry a backoff awaited.
    ConnectStarted,
    /// The attempt produced a ready session.
    SessionReady,
    /// The ready session published a status snapshot.
    SessionSnapshot(Box<crate::supervisor_ipc::SessionStatus>),
    /// The session ended or was asked to stop, and is being joined.
    SessionEnding,
    /// The attempt or session failed and retry `attempt` waits `delay_ms`.
    BackoffStarted { attempt: u32, delay_ms: u64 },
    /// The supervisor is exiting.
    Shutdown,
}

/// An event the supervisor's current phase does not accept.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct IllegalSupervisorTransition {
    pub(super) from: &'static str,
    pub(super) event: SupervisorEvent,
}

impl SupervisorPhase {
    /// The `state` string `status` reports. `SessionStopping` and
    /// `ShuttingDown` are both `stopping`.
    pub(super) fn state(&self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Connecting { .. } => "connecting",
            Self::Ready { .. } => "ready",
            Self::SessionStopping { .. } | Self::ShuttingDown { .. } => "stopping",
            Self::Backoff { .. } => "backoff",
        }
    }

    /// The reconnect attempt in progress or awaited.
    pub(super) fn attempt(&self) -> Option<u32> {
        match self {
            Self::Starting => None,
            Self::Connecting { retry }
            | Self::Ready { retry, .. }
            | Self::SessionStopping { retry, .. } => *retry,
            Self::Backoff { attempt, .. } => Some(*attempt),
            Self::ShuttingDown { attempt } => *attempt,
        }
    }

    pub(super) fn retry_delay_ms(&self) -> Option<u64> {
        match self {
            Self::Backoff { delay_ms, .. } => Some(*delay_ms),
            Self::Starting
            | Self::Connecting { .. }
            | Self::Ready { .. }
            | Self::SessionStopping { .. }
            | Self::ShuttingDown { .. } => None,
        }
    }

    pub(super) fn session(&self) -> Option<&crate::supervisor_ipc::SessionStatus> {
        match self {
            Self::Ready { session, .. } | Self::SessionStopping { session, .. } => {
                session.as_deref()
            }
            Self::Starting
            | Self::Connecting { .. }
            | Self::Backoff { .. }
            | Self::ShuttingDown { .. } => None,
        }
    }

    /// Write this phase's fields of the published snapshot. The counters and
    /// identity fields are not part of the phase and are left alone.
    pub(super) fn project(&self, status: &mut crate::supervisor_ipc::SupervisorStatus) {
        self.state().clone_into(&mut status.state);
        status.attempt = self.attempt();
        status.retry_delay_ms = self.retry_delay_ms();
        match (&mut status.session, self.session()) {
            (Some(previous), Some(current)) => {
                *previous = crate::supervisor_ipc::SessionStatus {
                    phase: super::refreshed(&mut previous.phase, &current.phase),
                    session_id: super::refreshed(&mut previous.session_id, &current.session_id),
                    owner_id: super::refreshed(&mut previous.owner_id, &current.owner_id),
                    active_connection_id: super::refreshed(
                        &mut previous.active_connection_id,
                        &current.active_connection_id,
                    ),
                    candidate_connection_id: super::refreshed(
                        &mut previous.candidate_connection_id,
                        &current.candidate_connection_id,
                    ),
                    rotation_id: super::refreshed(&mut previous.rotation_id, &current.rotation_id),
                    ..*current
                };
            }
            (slot, current) => *slot = current.cloned(),
        }
    }

    /// A ready session always accepts its next snapshot. Pass the old
    /// allocation straight back through the same transition, leaving the
    /// separately published watch value intact. In every other phase the
    /// event is illegal and must leave the old snapshot untouched.
    pub(super) fn snapshot_event(&mut self, current: &crate::ConnectionStatus) -> SupervisorEvent {
        let mut snapshot = match self {
            Self::Ready { session, .. } => session.take(),
            _ => None,
        }
        .unwrap_or_default();
        snapshot.refresh(current);
        SupervisorEvent::SessionSnapshot(snapshot)
    }

    /// The only place the supervisor's phase changes.
    pub(super) fn on_event(
        &self,
        event: SupervisorEvent,
    ) -> Result<Self, IllegalSupervisorTransition> {
        let from = self.state();
        match (self, event) {
            (Self::Starting, SupervisorEvent::ConnectStarted) => {
                Ok(Self::Connecting { retry: None })
            }
            (Self::Backoff { attempt, .. }, SupervisorEvent::ConnectStarted) => {
                Ok(Self::Connecting {
                    retry: Some(*attempt),
                })
            }
            (Self::Connecting { retry }, SupervisorEvent::SessionReady) => Ok(Self::Ready {
                retry: *retry,
                session: None,
            }),
            (Self::Ready { retry, .. }, SupervisorEvent::SessionSnapshot(session)) => {
                Ok(Self::Ready {
                    retry: *retry,
                    session: Some(session),
                })
            }
            (Self::Connecting { retry }, SupervisorEvent::SessionEnding) => {
                Ok(Self::SessionStopping {
                    retry: *retry,
                    session: None,
                })
            }
            (Self::Ready { retry, session }, SupervisorEvent::SessionEnding) => {
                // Only the stopping transition still needs the old snapshot.
                Ok(Self::SessionStopping {
                    retry: *retry,
                    session: session.clone(),
                })
            }
            (
                Self::Connecting { .. } | Self::SessionStopping { .. },
                SupervisorEvent::BackoffStarted { attempt, delay_ms },
            ) => Ok(Self::Backoff { attempt, delay_ms }),
            (
                phase @ (Self::Starting
                | Self::Connecting { .. }
                | Self::Ready { .. }
                | Self::SessionStopping { .. }
                | Self::Backoff { .. }),
                SupervisorEvent::Shutdown,
            ) => Ok(Self::ShuttingDown {
                attempt: phase.attempt(),
            }),
            (_, event) => Err(IllegalSupervisorTransition { from, event }),
        }
    }
}
