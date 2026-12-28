//! Supervision of one ACP stdio child process.
//!
//! Composes [`tunnel_child_process`] for process-group spawning, parent-death
//! sentinel supervision, bounded stdio plumbing, and synchronous teardown,
//! while keeping ACP's own protocol framing rules here:
//!
//! * The executable, arguments, environment and working directory come only
//!   from configuration. The environment is cleared before the explicit and
//!   inherited names are set; nothing runs through a shell.
//! * stdout is protocol-only. Each line is validated by
//!   [`tunnel_acp::message::parse_message`] and the profile's method set, so an
//!   oversized line, a malformed line, a **batch** and an unaccepted method
//!   each end the child **by their own rule**, which the [`ChildEnd`] carries.
//!   The oversize check fires *before* a newline is found, so a 2 MiB line is
//!   never reassembled.
//! * stderr is drained so the child cannot block on it, and only counted.
//!   Nothing of it is retained, forwarded or logged.
//! * Process-group containment (`kill_group` + `ReapGuard` + synchronous
//!   handle `Drop` + `tunnel-deadman` parent-death sentinel) is delegated to
//!   [`tunnel_child_process`]. The sentinel closes **trigger** and not
//!   **reach** (M3-09).

use std::collections::BTreeMap;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::mpsc;
use tunnel_acp::is_accepted_method;
use tunnel_acp::message::{AcpMessage, AcpRule, parse_message};
use tunnel_child_process::{PhaseCell, ProcessSpec, StdioChild};

pub use tunnel_child_process::{
    ChildPhase, ChildTransition, IllegalChildTransition, STDIN_QUEUE, STDOUT_QUEUE, SpawnError,
};

/// How the child is started. Nothing here can come from a host request:
/// `docs/acp.md` requires that HTTP input cannot install an agent, select an
/// executable, add arguments, inject environment or switch workspaces.
#[derive(Clone, Debug)]
pub struct ChildConfig {
    pub command: PathBuf,
    pub args: Vec<String>,
    pub workspace: PathBuf,
    /// Names copied from this process's environment, if present.
    pub inherit_env: Vec<String>,
    /// Explicit values, applied after the inherited names.
    pub env: BTreeMap<String, String>,
    /// The largest stdout line, in bytes. `docs/acp.md`: 1 MiB, rejected
    /// before unbounded reassembly.
    pub message_limit: u64,
    /// The stderr byte count beyond which the diagnostic sink reports itself
    /// truncated. Draining never stops, so the child can always exit.
    pub stderr_cap: u64,
}

/// Why the child's message stream ended.
///
/// A stdout line refused by the profile names the rule that refused it: a
/// batch is [`AcpRule::BatchNotSupported`], a broken line is
/// [`AcpRule::NotStrictJson`], and an extension method is
/// [`AcpRule::MethodNotAccepted`].
pub type ChildEnd = tunnel_child_process::ChildEnd<AcpRule>;

/// One validated message the child wrote. `Debug` prints no payload.
pub struct ChildMessage {
    pub message: AcpMessage,
}

impl std::fmt::Debug for ChildMessage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChildMessage")
            .field("bytes", &self.message.compact.len())
            .finish()
    }
}

/// An event from the child's stdout.
pub type ChildEvent = tunnel_child_process::ChildEvent<Box<ChildMessage>, AcpRule>;

/// Payload-free counters. Identifiers, phases and counts only.
///
/// Derefs to [`tunnel_child_process::ChildCounters`] for the shared process,
/// group-kill, deadman, and stdio counters while keeping ACP-specific counters
/// (`batch_output`, `background_tasks`) here.
#[derive(Debug, Default)]
pub struct ChildCounters {
    process: Arc<tunnel_child_process::ChildCounters>,
    pub batch_output: AtomicU64,
    /// Supervisor background tasks currently alive for this child.
    ///
    /// A task that outlives its child holds an `Arc<ChildHandle>`, which keeps
    /// [`ChildHandle::drop`] — the synchronous cleanup — from ever running.
    /// The M8-C07 review found exactly that, so "every background task ended
    /// with the child" is something a test can now read rather than assume.
    pub background_tasks: AtomicU64,
}

impl Deref for ChildCounters {
    type Target = tunnel_child_process::ChildCounters;

    fn deref(&self) -> &Self::Target {
        &self.process
    }
}

/// The owner's handle. Dropping it kills the child's process group
/// synchronously.
#[derive(Debug)]
pub struct ChildHandle(StdioChild);

impl ChildHandle {
    /// Queue one compact JSON-RPC message as a line.
    ///
    /// # Errors
    /// `Err` when the child's stdin is gone, or when the bounded queue is
    /// full and the child is not draining it.
    pub async fn send(&self, compact: &[u8]) -> Result<(), SendError> {
        self.0.send_line(compact).await.map_err(|_| SendError)
    }

    /// The child's process id, which is also its process-group id.
    #[must_use]
    pub const fn pid(&self) -> Option<u32> {
        self.0.pid()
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
}

/// The child's stdin is gone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendError;

impl core::fmt::Display for SendError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("the ACP child's stdin is gone")
    }
}

impl std::error::Error for SendError {}

/// Spawn the configured child.
///
/// # Errors
/// [`SpawnError`] when the process cannot be started.
pub fn spawn(
    config: &ChildConfig,
    counters: &Arc<ChildCounters>,
) -> Result<(ChildHandle, mpsc::Receiver<ChildEvent>), SpawnError> {
    let spec = ProcessSpec {
        command: &config.command,
        args: &config.args,
        workspace: &config.workspace,
        inherit_env: &config.inherit_env,
        env: &config.env,
    };
    let on_end_counters = Arc::clone(counters);
    let (handle, events) = tunnel_child_process::spawn_stdio(
        &spec,
        config.message_limit,
        Some(config.stderr_cap),
        &counters.process,
        parse_acp_line,
        |event| event,
        move |end, kill| record_end(*end, kill, &on_end_counters),
    )?;
    Ok((ChildHandle(handle), events))
}

fn parse_acp_line(line: &[u8]) -> Result<Box<ChildMessage>, AcpRule> {
    // The profile's own rules, so a refusal names the rule that refused.
    let message = parse_message(line).map_err(|rejection| rejection.rule)?;
    if let Some(method) = message.method.as_deref()
        && !is_accepted_method(method)
    {
        return Err(AcpRule::MethodNotAccepted);
    }
    Ok(Box::new(ChildMessage { message }))
}

fn record_end(end: ChildEnd, kill: &PhaseCell, counters: &ChildCounters) {
    match end {
        ChildEnd::OversizedLine => {
            counters.oversized_output.fetch_add(1, Ordering::Relaxed);
            counters.invalid_output.fetch_add(1, Ordering::Relaxed);
            kill.request_kill();
        }
        ChildEnd::InvalidLine(rule) => {
            if rule == AcpRule::BatchNotSupported {
                counters.batch_output.fetch_add(1, Ordering::Relaxed);
            }
            counters.invalid_output.fetch_add(1, Ordering::Relaxed);
            kill.request_kill();
        }
        ChildEnd::Closed | ChildEnd::ReadFailed => {}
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
        let config = super::ChildConfig {
            command: "/bin/sh".into(),
            args: vec!["-c".to_owned(), "exec sleep 180".to_owned()],
            workspace: workspace.path().to_path_buf(),
            inherit_env: Vec::new(),
            env: std::collections::BTreeMap::new(),
            message_limit: 1 << 20,
            stderr_cap: 1 << 16,
        };
        let start = || super::spawn(&config, &counters).expect("started");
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

/// **Each half of the synchronous group kill, on its own** (task row E1-22).
///
/// "The group is killed from a `Drop`, with no task polled" is held in two
/// places, one per drop order: [`ChildHandle::drop`](super::ChildHandle) when
/// the owner goes first, and `ReapGuard::drop` when the supervising task goes
/// first.  A teardown that reaches both cannot tell them apart -- deleting
/// either alone was measured green -- so each test here arranges the one order
/// in which exactly one of them is the only signal the helper can receive.
///
/// The helper is an ordinary in-group descendant: `/bin/sh` starts `sleep` in
/// the background and waits, so the leader dying by itself (`kill_on_drop`)
/// leaves it running.  Only processes these tests started are ever probed or
/// signalled.
#[cfg(all(test, unix))]
mod group_kill_halves_tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use rustix::process::{Pid, Signal, kill_process, test_kill_process};

    /// How long a killed helper is given to leave the process table.
    const GONE_WITHIN: Duration = Duration::from_secs(5);

    fn runtime() -> tokio::runtime::Runtime {
        // Current-thread on purpose: its tasks run only inside `block_on`, so
        // outside one nothing asynchronous in this crate can act.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
    }

    fn config(workspace: &Path) -> super::ChildConfig {
        super::ChildConfig {
            command: "/bin/sh".into(),
            args: vec![
                "-c".to_owned(),
                "sleep 60 & echo $! > helper.pid; wait".to_owned(),
            ],
            workspace: workspace.to_path_buf(),
            inherit_env: Vec::new(),
            env: std::collections::BTreeMap::new(),
            message_limit: 1 << 20,
            stderr_cap: 1 << 16,
        }
    }

    /// The in-group helper's pid, once the wrapper has written it.
    fn helper(workspace: &Path) -> Pid {
        let path = workspace.join("helper.pid");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            if text.ends_with('\n')
                && let Some(pid) = text.trim().parse::<i32>().ok().and_then(Pid::from_raw)
            {
                return pid;
            }
            assert!(Instant::now() < deadline, "the wrapper started no helper");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn alive(pid: Pid) -> bool {
        test_kill_process(pid).is_ok()
    }

    /// Whether `pid` left the process table within [`GONE_WITHIN`].
    fn gone(pid: Pid) -> bool {
        let deadline = Instant::now() + GONE_WITHIN;
        while alive(pid) {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }

    /// **The owner's half.**  The runtime is alive but idle, so the
    /// supervising task is neither polled (it cannot act on the kill request)
    /// nor dropped (its `ReapGuard` and its sentinel both stay armed and
    /// silent).  The only thing that can signal the group is the handle's own
    /// `Drop`.
    #[test]
    fn dropping_the_handle_kills_the_group_while_no_task_can_run() {
        let workspace = tempfile::tempdir().expect("workspace");
        let counters = Arc::new(super::ChildCounters::default());
        let config = config(workspace.path());
        // Declared before the handle so an unwinding assertion still tears
        // the runtime down and with it whatever the handle left alive.
        let idle = runtime();
        let (handle, _events) = idle
            .block_on(async { super::spawn(&config, &counters) })
            .expect("started");
        let helper = helper(workspace.path());
        assert!(alive(helper), "the helper is running before the drop");
        assert!(!handle.phase().is_exited());

        drop(handle);

        assert!(
            gone(helper),
            "helper {helper:?} outlived its owner's handle with no task able to run: \
             `ChildHandle::drop` did not signal the group itself"
        );
        assert_eq!(
            counters.exited.load(Ordering::Relaxed),
            0,
            "the supervising task never ran, so it was not what signalled the group"
        );
    }

    /// **The supervising task's half.**  The runtime is torn down while the
    /// owner still holds its handle, so the task is dropped instead of run and
    /// the handle's `Drop` has not happened.  `kill_on_drop` ends the leader
    /// only; the helper dies only if `ReapGuard::drop` signals the group.
    ///
    /// Run in a child copy of this test binary with the parent-death sentinel
    /// unlocatable.  Dropping the task also drops its `Deadman` with no
    /// stand-down token, so an armed sentinel kills the group too and the
    /// guard's own signal could not be told from it.  This process's
    /// environment cannot be changed, because other tests read it.
    #[test]
    fn tearing_the_runtime_down_kills_the_group_while_the_handle_is_held() {
        let scratch = tempfile::tempdir().expect("scratch");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "child::group_kill_halves_tests::runtime_teardown_with_the_handle_held_and_no_sentinel",
                "--include-ignored",
                "--test-threads=1",
            ])
            .env(
                tunnel_deadman::SENTINEL_PATH_ENV,
                scratch.path().join("no-such-sentinel"),
            )
            .output()
            .expect("run the teardown in a child test binary");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "the teardown with the handle held left the group alive or did not run \
             (status {:?}):\n{stdout}\n{stderr}",
            output.status
        );
    }

    /// Run only by
    /// [`tearing_the_runtime_down_kills_the_group_while_the_handle_is_held`],
    /// which starts it with the sentinel unlocatable.  Run directly it may
    /// arm the sentinel and fail its own zero-armed check, so it is ignored.
    #[test]
    #[ignore = "run by tearing_the_runtime_down_kills_the_group_while_the_handle_is_held with no sentinel"]
    fn runtime_teardown_with_the_handle_held_and_no_sentinel() {
        let workspace = tempfile::tempdir().expect("workspace");
        let counters = Arc::new(super::ChildCounters::default());
        let config = config(workspace.path());
        let doomed = runtime();
        let (handle, _events) = doomed.block_on(async {
            let started = super::spawn(&config, &counters).expect("started");
            // Let the supervising task reach its `select!`.
            tokio::time::sleep(Duration::from_millis(50)).await;
            started
        });
        let helper = helper(workspace.path());
        assert_eq!(
            counters.deadman_armed.load(Ordering::Relaxed),
            0,
            "no sentinel may be armed, or it would kill the group as well"
        );
        assert!(alive(helper), "the helper is running before the teardown");

        drop(doomed);

        // The guard published the terminal phase, so the handle held below
        // will not signal the group when it is finally dropped either.
        assert!(handle.phase().is_exited());
        if !gone(helper) {
            // Not left behind for a minute: this is the helper this test
            // started, and it is still running by this test's own reading.
            let _ = kill_process(helper, Signal::KILL);
            panic!(
                "helper {helper:?} outlived the runtime that supervised it while the \
                 owner still held the handle: `ReapGuard::drop` did not signal the group"
            );
        }
        drop(handle);
    }
}
