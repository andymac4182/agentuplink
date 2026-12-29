//! Explicit state machine for one supervised ACP child connection.

use super::lifecycle_types::{LifecycleRejection, LifecycleRule};

/// The supervised child's lifecycle, as `docs/acp.md` names it.
///
/// This is a *transition table*, not a label a supervisor sets by hand: a
/// test that drives `advance` is driving the state machine's own decision.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ChildLifecycle {
    /// Spawned; `initialize` has not completed.
    Starting,
    /// Initialized; admission is open.
    Ready,
    /// Admission has stopped; outstanding work is being resolved.
    Draining,
    /// Admission had already stopped when the process was reaped.
    ///
    /// This records **who ended the child** — the supervisor, deliberately,
    /// having drained first — not *how the process died*. There is no graceful
    /// stdin close or grace period behind it; `docs/acp.md`'s bounded grace
    /// period is not implemented. Do not read `Stopped` as "exited cleanly".
    Stopped,
    /// The process is gone after startup failure, a protocol violation or a
    /// crash.
    Failed,
}

impl ChildLifecycle {
    /// Whether this state admits new work.
    #[must_use]
    pub const fn admits(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Whether the process is gone for good.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed)
    }

    /// Apply one lifecycle event.
    ///
    /// # Errors
    /// [`LifecycleRule::LifecycleTransition`] when the event is not legal in
    /// this state. In particular no event leaves a terminal state, and
    /// `Stopped` is reachable only through `Draining`: a process that vanished
    /// while it was still admitting work `Failed`.
    pub const fn advance(self, event: LifecycleEvent) -> Result<Self, LifecycleRejection> {
        let refused = LifecycleRejection::new(
            LifecycleRule::LifecycleTransition,
            "the lifecycle does not allow this event in this state",
        );
        match (self, event) {
            (Self::Starting, LifecycleEvent::Initialized) => Ok(Self::Ready),
            (Self::Starting | Self::Ready, LifecycleEvent::DrainRequested) => Ok(Self::Draining),
            (Self::Draining, LifecycleEvent::Reaped) => Ok(Self::Stopped),
            (Self::Starting | Self::Ready | Self::Draining, LifecycleEvent::Failed) => {
                Ok(Self::Failed)
            }
            // A child that disappeared while still admitting work did not stop
            // in an orderly way, whatever the exit status said.
            (Self::Starting | Self::Ready, LifecycleEvent::Reaped) => Ok(Self::Failed),
            _ => Err(refused),
        }
    }
}

/// What happened to the child.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum LifecycleEvent {
    /// `initialize` completed and was accepted.
    Initialized,
    /// Shutdown, revocation, deadline expiry or subscriber loss.
    DrainRequested,
    /// The process was waited on.
    Reaped,
    /// Startup failure, a protocol violation on stdout, or a crash.
    Failed,
}
