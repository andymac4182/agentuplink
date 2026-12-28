//! Supervision of one MCP stdio child process.
//!
//! Composes [`tunnel_child_process`] for process-group spawning, parent-death
//! sentinel supervision, bounded stdio plumbing, and synchronous teardown,
//! while keeping MCP's newline-delimited JSON-RPC object validation here:
//!
//! * The executable, arguments, environment and working directory come only
//!   from validated configuration.  The environment is cleared before the
//!   explicit and inherited names are set; nothing runs through a shell.
//! * stdout is reserved for newline-delimited JSON-RPC.  Each line must be one
//!   strict JSON object of at most the message limit, or the child is killed
//!   and its consumers see an interruption.
//! * stderr is drained so the child cannot block on it, and only its byte
//!   count is kept: it is never forwarded, logged or retained.
//! * Process-group containment (`kill_group` + `ReapGuard` + synchronous
//!   handle `Drop` + `tunnel-deadman` parent-death sentinel) is delegated to
//!   [`tunnel_child_process`]. The sentinel closes **trigger** and not
//!   **reach** (M3-09).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use serde_json::Value;
use tokio::sync::mpsc;
use tunnel_child_process::{ProcessSpec, StdioChild};
use tunnel_mcp::json::compact_object;

use crate::config::StdioBackend;

pub(crate) use tunnel_child_process::PhaseCell;
pub use tunnel_child_process::{
    ChildCounters, ChildPhase, ChildTransition, IllegalChildTransition, STDIN_QUEUE, STDOUT_QUEUE,
    SpawnError, StdinClosed,
};

/// One JSON-RPC message the child wrote.  `Debug` prints no payload.
pub struct ChildMessage {
    pub compact: Bytes,
    pub value: Value,
}

impl std::fmt::Debug for ChildMessage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChildMessage")
            .field("bytes", &self.compact.len())
            .finish()
    }
}

/// Why the child's message stream ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildEnd {
    /// stdout reached end of file (the child exited or closed it).
    Closed,
    /// A stdout line was not one strict JSON object.
    InvalidOutput,
    /// A stdout line exceeded the message limit.
    OversizedMessage,
    /// stdout failed to read.
    ReadFailed,
}

impl From<tunnel_child_process::ChildEnd<()>> for ChildEnd {
    fn from(end: tunnel_child_process::ChildEnd<()>) -> Self {
        match end {
            tunnel_child_process::ChildEnd::Closed => Self::Closed,
            tunnel_child_process::ChildEnd::InvalidLine(()) => Self::InvalidOutput,
            tunnel_child_process::ChildEnd::OversizedLine => Self::OversizedMessage,
            tunnel_child_process::ChildEnd::ReadFailed => Self::ReadFailed,
        }
    }
}

/// An event from the child's stdout.
#[derive(Debug)]
pub enum ChildEvent {
    Message(ChildMessage),
    Ended(ChildEnd),
}

/// The owner's handle.  Dropping it kills the child's process group
/// synchronously.
#[derive(Debug)]
pub struct ChildHandle(StdioChild);

impl ChildHandle {
    /// Queue one compact JSON-RPC message as a line.  `Err` when the child's
    /// stdin is gone.
    pub async fn send(&self, compact: &[u8]) -> Result<(), StdinClosed> {
        self.0.send_line(compact).await
    }

    /// Kill the child now.
    pub fn kill(&self) {
        self.0.kill();
    }

    /// The child's current phase.
    #[must_use]
    pub fn phase(&self) -> ChildPhase {
        self.0.phase()
    }

    /// Resolves once the process has been reaped.
    pub async fn wait_exited(&self) {
        self.0.wait_exited().await;
    }

    /// The handle the export's own tasks use to end this child.
    pub(crate) fn kill_switch(&self) -> PhaseCell {
        self.0.phase_cell()
    }
}

/// Spawn the configured child.
///
/// # Errors
/// [`SpawnError`] when the process cannot be started.
pub fn spawn(
    backend: &StdioBackend,
    message_limit: u64,
    counters: &Arc<ChildCounters>,
) -> Result<(ChildHandle, mpsc::Receiver<ChildEvent>), SpawnError> {
    let spec = ProcessSpec {
        command: &backend.command,
        args: &backend.args,
        workspace: &backend.workspace,
        inherit_env: &backend.inherit_env,
        env: &backend.env,
    };
    let on_end_counters = Arc::clone(counters);
    let (handle, events) = tunnel_child_process::spawn_stdio(
        &spec,
        message_limit,
        None,
        counters,
        parse_mcp_line,
        map_mcp_event,
        move |end, kill| {
            if matches!(
                end,
                tunnel_child_process::ChildEnd::InvalidLine(())
                    | tunnel_child_process::ChildEnd::OversizedLine
            ) {
                on_end_counters
                    .invalid_output
                    .fetch_add(1, Ordering::Relaxed);
                kill.request_kill();
            }
        },
    )?;
    Ok((ChildHandle(handle), events))
}

fn parse_mcp_line(line: &[u8]) -> Result<ChildMessage, ()> {
    let compact = compact_object(line).map_err(|_| ())?;
    let value = serde_json::from_slice::<Value>(&compact).map_err(|_| ())?;
    Ok(ChildMessage {
        compact: Bytes::from(compact),
        value,
    })
}

fn map_mcp_event(event: tunnel_child_process::ChildEvent<ChildMessage, ()>) -> ChildEvent {
    match event {
        tunnel_child_process::ChildEvent::Message(message) => ChildEvent::Message(message),
        tunnel_child_process::ChildEvent::Ended(end) => ChildEvent::Ended(end.into()),
    }
}

#[cfg(all(test, unix))]
mod supervisor_gone_tests {
    use std::sync::Arc;
    use std::time::Duration;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
    }

    /// Every holder of the phase keeps its channel open, so a supervising
    /// task that is dropped rather than run to its end -- here, by tearing
    /// its runtime down -- must still publish the terminal phase, or
    /// `wait_exited` never resolves.  One child's supervisor has been polled
    /// and is parked in its `select!`; the other's was never polled at all.
    #[test]
    fn waiters_resolve_when_the_supervising_task_is_dropped() {
        let workspace = tempfile::tempdir().expect("workspace");
        let counters = Arc::new(super::ChildCounters::default());
        let backend = crate::config::StdioBackend {
            command: "/bin/sh".into(),
            args: vec!["-c".to_owned(), "exec sleep 180".to_owned()],
            env: std::collections::BTreeMap::new(),
            inherit_env: Vec::new(),
            workspace: workspace.path().to_path_buf(),
            max_children: 1,
            session_idle: Duration::from_secs(60),
        };
        let start = || super::spawn(&backend, 1 << 20, &counters).expect("started");
        let first = runtime();
        let (polled, unpolled) = first.block_on(async {
            let polled = start();
            tokio::time::sleep(Duration::from_millis(50)).await;
            (polled, start())
        });
        assert!(!polled.0.phase().is_exited());
        assert!(!unpolled.0.phase().is_exited());
        drop(first);

        runtime().block_on(async {
            for (child, _events) in [&polled, &unpolled] {
                tokio::time::timeout(Duration::from_secs(10), child.wait_exited())
                    .await
                    .expect("a dropped supervisor still publishes the terminal phase");
                assert!(child.phase().is_exited());
            }
        });
    }
}
