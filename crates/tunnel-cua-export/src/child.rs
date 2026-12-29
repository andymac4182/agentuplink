//! Lifecycle of one supervised CUA backend process. **Nothing here knows what
//! `computer.v1` is**, and that is the separation: a module that could both
//! start a process and form an opinion about whether the automation backend
//! works would eventually report the first as the second.
//!
//! Composes [`tunnel_child_process`] for process-group spawning, cleared
//! environment construction, drained stdout/stderr accounting, synchronous
//! teardown, and `tunnel-deadman` parent-death sentinel supervision.
//!
//! * The executable, arguments, environment and working directory come only
//!   from validated configuration. The environment is cleared before the
//!   explicit and inherited names are set; nothing runs through a shell.
//! * The child is started in **its own process group**, and every end of its
//!   life this process lives to see signals the whole group with `SIGKILL`.
//! * stdin is held open by the supervising task until reap, so a wrapper that
//!   drains stdin sees end of file when the backend ends. stdout and stderr
//!   are drained so the child cannot block on them, and **only their byte
//!   counts are kept**: a CUA backend's output can quote a window title or a
//!   path, and `AGENTS.md` keeps payloads out of diagnostics.
//! * Each child is watched by a `tunnel-deadman` sentinel, stood down only
//!   after the child has been killed and reaped. The sentinel closes
//!   **trigger** and not **reach** (`docs/integrations.md`, `docs/tasks.md`
//!   M5-C08).

use std::sync::Arc;

use tunnel_child_process::{ProcessSpec, SupervisedChild};

use crate::config::BackendProcess;

pub use tunnel_child_process::{
    ChildCounters, ChildTransition, IllegalChildTransition, SpawnError,
};

/// Where one backend process is in its life.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildPhase {
    /// Spawned; nobody has asked for it to end and it has not been reaped.
    Running,
    /// The owner asked for it to be killed, or dropped its handle, and the
    /// reap has not happened yet.
    KillRequested,
    /// Killed or ended on its own, reaped, its group signalled and its
    /// sentinel resolved -- or its supervising task was dropped before it
    /// could do that (a runtime torn down), which kills the leader and
    /// signals the group on the way out.
    Exited,
}

impl ChildPhase {
    /// The only place a backend's phase changes.
    ///
    /// # Errors
    /// [`IllegalChildTransition`] when the event changes nothing.
    pub const fn on_event(self, event: ChildTransition) -> Result<Self, IllegalChildTransition> {
        match (self, event) {
            (Self::Running, ChildTransition::KillRequested) => Ok(Self::KillRequested),
            (Self::Running | Self::KillRequested, ChildTransition::Reaped) => Ok(Self::Exited),
            (Self::KillRequested | Self::Exited, ChildTransition::KillRequested)
            | (Self::Exited, ChildTransition::Reaped) => Err(IllegalChildTransition),
        }
    }
}

impl From<tunnel_child_process::ChildPhase> for ChildPhase {
    fn from(phase: tunnel_child_process::ChildPhase) -> Self {
        match phase {
            tunnel_child_process::ChildPhase::Running => Self::Running,
            tunnel_child_process::ChildPhase::KillRequested => Self::KillRequested,
            tunnel_child_process::ChildPhase::Exited { .. } => Self::Exited,
        }
    }
}

/// The owner's handle on one running backend. **Dropping it kills the
/// backend**, which is the safe direction: an unexpected drop ends the process
/// group rather than leaking it.
#[derive(Debug)]
pub struct BackendChild {
    pid: u32,
    inner: SupervisedChild,
}

impl BackendChild {
    /// The backend's process id, which is also its process group id.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Ask for the backend to be killed. Returns immediately; use
    /// [`BackendChild::wait_exited`] to wait for the reap.
    pub fn kill(&self) {
        self.inner.kill();
    }

    /// Resolves once the process has been killed, reaped and its group
    /// signalled, and its sentinel resolved.
    pub async fn wait_exited(&self) {
        self.inner.wait_exited().await;
    }

    /// Whether the backend has already ended.
    #[must_use]
    pub fn has_exited(&self) -> bool {
        self.phase() == ChildPhase::Exited
    }

    /// The backend's current phase.
    #[must_use]
    pub fn phase(&self) -> ChildPhase {
        self.inner.phase().into()
    }

    // Only the Unix-only tests in `child/tests.rs` call this.
    #[cfg(all(test, unix))]
    pub(crate) fn subscribe_phase(
        &self,
    ) -> tokio::sync::watch::Receiver<tunnel_child_process::ChildPhase> {
        self.inner.phase_cell().subscribe()
    }
}

/// Start the configured backend process.
///
/// # Errors
/// [`SpawnError`] when no process could be created.
pub fn spawn(
    backend: &BackendProcess,
    counters: &Arc<ChildCounters>,
) -> Result<BackendChild, SpawnError> {
    let spec = ProcessSpec {
        command: &backend.command,
        args: &backend.args,
        workspace: &backend.workspace,
        inherit_env: &backend.inherit_env,
        env: &backend.env,
    };
    let inner = tunnel_child_process::spawn_drained(&spec, counters)?;
    let Some(pid) = inner.pid() else {
        return Err(SpawnError);
    };
    Ok(BackendChild { pid, inner })
}

#[cfg(test)]
mod tests;
