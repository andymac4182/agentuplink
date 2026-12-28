//! Process-group spawning, parent-death sentinel supervision, and teardown.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::process::Command;

use crate::phase::{ChildPhase, ChildTransition, PhaseCell};

/// Configuration for starting one child process in its own process group.
///
/// The child's environment is cleared before `inherit_env` and `env` are
/// applied; nothing runs through a shell.
#[derive(Clone, Debug)]
pub struct ProcessSpec<'a> {
    pub command: &'a Path,
    pub args: &'a [String],
    pub workspace: &'a Path,
    pub inherit_env: &'a [String],
    pub env: &'a BTreeMap<String, String>,
}

/// A spawn failure. Carries no path and no OS message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpawnError;

impl core::fmt::Display for SpawnError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("the child process could not be started")
    }
}

impl std::error::Error for SpawnError {}

/// Payload-free counters for supervised child processes.
///
/// Identifiers, phases and counts only: never payloads or credentials.
#[derive(Debug, Default)]
pub struct ChildCounters {
    /// Child processes started.
    pub spawned: AtomicU64,
    /// Starts that failed before a process existed.
    pub spawn_failed: AtomicU64,
    /// Child processes reaped.
    pub exited: AtomicU64,
    /// Ends of life driven by the supervisor rather than natural exit.
    pub killed: AtomicU64,
    /// Invalid framed stdout lines refused by a line parser.
    pub invalid_output: AtomicU64,
    /// Framed stdout lines refused for exceeding the configured byte limit.
    pub oversized_output: AtomicU64,
    /// Bytes drained from stdout (when stdout is drained rather than framed).
    pub stdout_bytes: AtomicU64,
    /// Bytes drained from stderr.
    pub stderr_bytes: AtomicU64,
    /// Children whose drained stderr exceeded the configured diagnostic cap.
    pub stderr_over_cap: AtomicU64,
    /// Child processes currently running.
    pub running: AtomicU64,
    /// Process-group kills sent (each end of a child's life sends one).
    pub group_kills: AtomicU64,
    /// Children for which a parent-death sentinel was armed. A child counted
    /// in `spawned` but not here is one whose process group survives this
    /// process being `SIGKILL`ed.
    pub deadman_armed: AtomicU64,
    /// Sentinels that **reported** standing down after their child was killed
    /// and reaped. Read from the sentinel's own exit status, never from this
    /// process having asked.
    pub deadman_stood_down: AtomicU64,
}

/// A freshly spawned child process and its three standard pipes, before a
/// supervising task or pipe drivers are attached.
#[derive(Debug)]
pub struct SpawnedProcess {
    pub child: tokio::process::Child,
    pub stdin: tokio::process::ChildStdin,
    pub stdout: tokio::process::ChildStdout,
    pub stderr: tokio::process::ChildStderr,
    pub pid: Option<u32>,
}

/// Spawn a child process in its own process group with cleared environment and
/// piped stdio.
///
/// On failure, increments `counters.spawn_failed` and returns [`SpawnError`].
///
/// # Errors
/// [`SpawnError`] when the process cannot be started or its stdio pipes cannot
/// be taken.
pub fn spawn_process_group(
    spec: &ProcessSpec<'_>,
    counters: &ChildCounters,
) -> Result<SpawnedProcess, SpawnError> {
    let mut command = Command::new(spec.command);
    command
        .args(spec.args)
        .env_clear()
        .current_dir(spec.workspace)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    for name in spec.inherit_env {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command.envs(spec.env);

    let mut child = command.spawn().map_err(|_| {
        counters.spawn_failed.fetch_add(1, Ordering::Relaxed);
        SpawnError
    })?;
    let (Some(stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        counters.spawn_failed.fetch_add(1, Ordering::Relaxed);
        return Err(SpawnError);
    };
    let pid = child.id();
    Ok(SpawnedProcess {
        child,
        stdin,
        stdout,
        stderr,
        pid,
    })
}

/// Publishes the terminal phase when the supervising task ends, **however it
/// ends**.
///
/// Every holder of the phase keeps the channel open, so a supervising task
/// that is dropped instead of run to its end -- a runtime torn down, a panic
/// -- would otherwise leave [`SupervisedChild::wait_exited`] pending forever.
/// The task owns this guard from the moment it is created, before it is first
/// polled, so there is no way for the task to go away without the phase
/// reaching `Exited`.
///
/// On that abnormal path the guard also signals the group while the leader is
/// still unreaped: `child` is a field, so it is dropped (and `kill_on_drop`
/// kills the leader) only after this `Drop` has run. The owner's handle skips
/// its own group signal once the phase says exited, so the signal must not be
/// left to it.
#[derive(Debug)]
pub struct ReapGuard {
    phase: PhaseCell,
    group: Option<u32>,
    /// Whether the task reaped the leader; it signals the group itself then.
    reaped: bool,
    child: tokio::process::Child,
}

impl ReapGuard {
    /// Wrap a spawned child and its published phase cell.
    #[must_use]
    pub fn new(phase: PhaseCell, group: Option<u32>, child: tokio::process::Child) -> Self {
        Self {
            phase,
            group,
            reaped: false,
            child,
        }
    }

    /// Borrow the published phase cell.
    #[must_use]
    pub fn phase(&self) -> &PhaseCell {
        &self.phase
    }

    /// Access the wrapped `tokio::process::Child`.
    pub fn child_mut(&mut self) -> &mut tokio::process::Child {
        &mut self.child
    }

    /// Record that the supervising task has reaped the leader and is about to
    /// signal the group itself with no await in between.
    pub fn mark_reaped(&mut self) {
        self.reaped = true;
    }
}

impl Drop for ReapGuard {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = kill_group(self.group);
        }
        let _ = self.phase.apply(ChildTransition::Reaped);
    }
}

/// The owner's handle on one supervised process group.
///
/// Dropping it requests termination and signals the child's process group
/// **synchronously** while the leader is not known to be reaped, so tearing
/// down a runtime without polling the supervising task still kills the group.
#[derive(Debug)]
pub struct SupervisedChild {
    phase: PhaseCell,
    pid: Option<u32>,
}

impl SupervisedChild {
    /// The child's process id, which is also its process-group id on Unix.
    #[must_use]
    pub const fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Ask for the child to be killed now. Returns immediately; use
    /// [`Self::wait_exited`] to wait for the reap.
    pub fn kill(&self) {
        self.phase.request_kill();
    }

    /// The child's current phase.
    #[must_use]
    pub fn phase(&self) -> ChildPhase {
        self.phase.get()
    }

    /// Resolves once the process has been reaped, its group signalled, and its
    /// sentinel resolved.
    pub async fn wait_exited(&self) {
        self.phase.exited().await;
    }

    /// Clone the shared [`PhaseCell`] for companion I/O tasks or tests.
    #[must_use]
    pub fn phase_cell(&self) -> PhaseCell {
        self.phase.clone()
    }
}

impl Drop for SupervisedChild {
    /// Kill the child's process group **synchronously, here**.
    ///
    /// Marking `KillRequested` alone is not enough when a runtime is torn down
    /// (a panicking `#[tokio::test]`, a process exiting): the supervising task
    /// is dropped instead of polled, so `kill_on_drop` would reap only the
    /// leader and leave its process group behind. Sending `SIGKILL` to the
    /// process group is a single `rustix` syscall and runs on any thread with
    /// no runtime.
    ///
    /// The signal is skipped once `phase` reports `Exited`, narrowing the
    /// window in which `pid` could name a reused group id.
    fn drop(&mut self) {
        self.phase.request_kill();
        if !self.phase.get().is_exited() {
            let _ = kill_group(self.pid);
        }
    }
}

/// Arm a [`tunnel_deadman::Deadman`] parent-death sentinel for `child` and
/// spawn the supervising task that reaps it, signals its process group,
/// updates `counters`, and stands the sentinel down on orderly exit.
///
/// If `held_stdin` is `Some`, the supervising task keeps it open until the
/// leader is reaped and drops it immediately before the post-reap group kill
/// so wrappers that drain stdin observe EOF on exit.
#[must_use]
pub fn supervise(
    child: tokio::process::Child,
    group: Option<u32>,
    held_stdin: Option<tokio::process::ChildStdin>,
    counters: Arc<ChildCounters>,
) -> SupervisedChild {
    counters.spawned.fetch_add(1, Ordering::Relaxed);
    counters.running.fetch_add(1, Ordering::Relaxed);
    // Armed before any task can end the child. A microsecond window remains
    // between spawn and this line in which a crash of this process leaves the
    // group unwatched (M8-C29); it cannot be closed without arming for a pid
    // that does not yet exist.
    let deadman = group.and_then(tunnel_deadman::Deadman::arm);
    if deadman.is_some() {
        counters.deadman_armed.fetch_add(1, Ordering::Relaxed);
    }

    let phase = PhaseCell::new();
    let mut supervised = ReapGuard::new(phase.clone(), group, child);
    let supervisor_counters = counters;

    tokio::spawn(async move {
        let stdin = held_stdin;
        // `biased;` ensures that when `SupervisedChild::drop` (or `kill()`)
        // has already marked `KillRequested` and signalled the group, the kill
        // branch is taken deterministically so `killed` is accurately counted.
        tokio::select! {
            biased;
            () = supervised.phase.stop_requested() => {
                supervisor_counters.killed.fetch_add(1, Ordering::Relaxed);
                // Signal the group while its leader is still unreaped, so the
                // group id cannot have been reissued to another process.
                let _ = kill_group(group);
                let _ = supervised.child.start_kill();
                let _ = supervised.child.wait().await;
            }
            _ = supervised.child.wait() => {}
        }
        // The leader is reaped and the group signal follows with no await
        // between: from here the guard must not signal the group again.
        supervised.mark_reaped();
        drop(stdin);
        // Whatever ended the leader, no member of its group may outlive it.
        if kill_group(group) {
            supervisor_counters
                .group_kills
                .fetch_add(1, Ordering::Relaxed);
        }
        supervisor_counters.exited.fetch_add(1, Ordering::Relaxed);
        supervisor_counters.running.fetch_sub(1, Ordering::Relaxed);
        // Stand the sentinel down only after the leader is reaped and the
        // group is signalled so there is no crash window where a live group
        // goes unwatched.
        if let Some(deadman) = deadman {
            // `stand_down` writes a byte and blocks waiting for the sentinel
            // to exit, so run it on the blocking pool. The counter follows the
            // sentinel's own exit status, never the fact that it was asked.
            if tokio::task::spawn_blocking(move || deadman.stand_down())
                .await
                .unwrap_or(false)
            {
                supervisor_counters
                    .deadman_stood_down
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        // The guard publishes `Reaped`, here and on no other orderly path.
        drop(supervised);
    });

    SupervisedChild { phase, pid: group }
}

/// Send `SIGKILL` to the process group led by `leader`. Returns whether a
/// group signal was attempted.
#[cfg(unix)]
#[must_use]
pub fn kill_group(leader: Option<u32>) -> bool {
    let Some(pid) = leader
        .and_then(|pid| i32::try_from(pid).ok())
        .and_then(rustix::process::Pid::from_raw)
    else {
        return false;
    };
    // ESRCH (no surviving member) is expected and ignored.
    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    true
}

/// Non-Unix fallback: process-group signalling is Unix-only.
#[cfg(not(unix))]
#[must_use]
pub fn kill_group(_leader: Option<u32>) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_error_display_is_payload_free() {
        assert_eq!(
            SpawnError.to_string(),
            "the child process could not be started"
        );
    }

    #[test]
    fn kill_group_rejects_missing_or_zero_pid() {
        assert!(!kill_group(None));
        assert!(!kill_group(Some(0)));
    }
}
