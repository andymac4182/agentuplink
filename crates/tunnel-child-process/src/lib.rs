#![forbid(unsafe_code)]
//! Shared supervised child-process mechanics for device-side exports.
//!
//! This crate owns the process-management and stdio-plumbing layer shared by
//! `tunnel-acp-export`, `tunnel-mcp-export`, and `tunnel-cua-export`, with no
//! protocol-specific semantics:
//!
//! * Explicit child lifecycle state machine ([`ChildPhase`],
//!   [`ChildTransition`], [`IllegalChildTransition`]) published through a
//!   single-writer [`PhaseCell`] (`tokio::sync::watch::Sender`).
//! * Process-group spawning ([`spawn_process_group`]), cleared-by-default
//!   environment construction ([`ProcessSpec`]), Unix process-group `SIGKILL`
//!   ([`kill_group`]) with non-Unix fallback, [`ReapGuard`] abnormal-drop
//!   cleanup, and [`tunnel_deadman::Deadman`] parent-death sentinel arming and
//!   post-reap stand-down ([`supervise`], [`SupervisedChild`]).
//! * Bounded stdio pipe drivers: newline-framed stdin writer ([`write_stdin`],
//!   [`StdioChild`]), bounded pre-reassembly stdout line reader
//!   ([`read_stdout`], [`read_stdout_mapped`], [`spawn_stdio`]), and
//!   payload-free stdout/stderr drainers ([`drain_stream`], [`spawn_drained`]).
//! * Payload-free counters ([`ChildCounters`]) and diagnostics-safe message
//!   and error types ([`ChildMessage`], [`ChildEnd`], [`ChildEvent`],
//!   [`SpawnError`], [`StdinClosed`]).
//!
//! # Containment scope: trigger vs. reach
//!
//! Every child is started in its own process group (`process_group(0)` on
//! Unix), signalled with `SIGKILL` across the whole group on every end of life
//! this process lives to see (including synchronous teardown in
//! [`SupervisedChild::drop`] and [`ReapGuard::drop`]), and watched by a
//! [`tunnel_deadman`] sentinel stood down only after the leader is reaped and
//! the group signalled.
//!
//! The sentinel closes **trigger** (a `SIGKILL` or crash of this process still
//! signals the child's process group) and deliberately not **reach** (a
//! descendant that calls `setsid`, `setpgid`, or double-forks leaves the
//! group and escapes both the supervisor and the sentinel).

pub mod phase;
mod phase_state;
pub mod process;
pub mod stdio;

pub use phase::{ChildPhase, ChildTransition, IllegalChildTransition, PhaseCell};
pub use process::{
    ChildCounters, ProcessSpec, ReapGuard, SpawnError, SpawnedProcess, SupervisedChild, kill_group,
    spawn_process_group, supervise,
};
pub use stdio::{
    ChildEnd, ChildEvent, ChildMessage, DrainStream, STDIN_QUEUE, STDOUT_QUEUE, StdinClosed,
    StdioChild, drain_stream, read_stdout, read_stdout_mapped, spawn_drained, spawn_stdio,
    write_stdin,
};
