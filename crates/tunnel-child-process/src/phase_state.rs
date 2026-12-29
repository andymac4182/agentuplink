//! Pure transition table for one supervised child process.

/// Where one child process is in its life.
///
/// A kill can be asked for before the reap or after it, and the I/O tasks
/// stop on the request either way -- after a natural exit that is what ends a
/// reader whose pipe a descendant outside the group still holds open.  So
/// "reaped" remembers whether a stop was ever requested.  Whether stdin is
/// still open is orthogonal and is the stdin queue's own state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildPhase {
    /// Spawned; nobody has asked for it to end and it has not been reaped.
    Running,
    /// A kill was asked for and the reap has not happened yet.
    KillRequested,
    /// Reaped, its group signalled and its sentinel resolved.
    Exited {
        /// Whether a kill was asked for, before the reap or after it.
        stop_requested: bool,
    },
}

/// What can happen to a child's phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildTransition {
    /// The owner, the reader or a dropped handle asked for the child to end.
    KillRequested,
    /// The supervising task reaped the process.
    Reaped,
}

/// A transition the phase refuses: a repeated kill request, or a second reap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IllegalChildTransition;

impl ChildPhase {
    /// The only place a child's phase changes.
    ///
    /// # Errors
    /// [`IllegalChildTransition`] when the event changes nothing: a kill
    /// already requested, or a process already reaped.
    pub const fn on_event(self, event: ChildTransition) -> Result<Self, IllegalChildTransition> {
        match (self, event) {
            (Self::Running, ChildTransition::KillRequested) => Ok(Self::KillRequested),
            (Self::Running, ChildTransition::Reaped) => Ok(Self::Exited {
                stop_requested: false,
            }),
            (Self::KillRequested, ChildTransition::Reaped)
            | (
                Self::Exited {
                    stop_requested: false,
                },
                ChildTransition::KillRequested,
            ) => Ok(Self::Exited {
                stop_requested: true,
            }),
            (Self::KillRequested, ChildTransition::KillRequested)
            | (
                Self::Exited {
                    stop_requested: true,
                },
                ChildTransition::KillRequested,
            )
            | (Self::Exited { .. }, ChildTransition::Reaped) => Err(IllegalChildTransition),
        }
    }

    /// Whether anything has asked for the child to end.
    #[must_use]
    pub const fn stop_requested(self) -> bool {
        matches!(
            self,
            Self::KillRequested
                | Self::Exited {
                    stop_requested: true
                }
        )
    }

    /// Whether the process has been reaped.
    #[must_use]
    pub const fn is_exited(self) -> bool {
        matches!(self, Self::Exited { .. })
    }
}
