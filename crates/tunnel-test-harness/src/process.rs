use crate::error::{HarnessError, Result};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout, timeout_at};

const FORCED_REAP_TIMEOUT: Duration = Duration::from_secs(2);
const OUTPUT_JOIN_TIMEOUT: Duration = Duration::from_secs(2);
const OUTPUT_ABORT_JOIN_TIMEOUT: Duration = Duration::from_millis(100);

/// Locate a workspace binary from the running harness without assuming that
/// Cargo puts integration tests in `target/<profile>/deps`.
///
/// Rust 1.100 places test executables below
/// `target/<profile>/build/<package>/<hash>/out`, so the profile directory is
/// found by walking the executable's ancestors.  The search is deliberately
/// limited to those ancestors and fails closed when no regular file matches.
#[doc(hidden)]
pub fn built_binary_path(name: &str) -> Result<PathBuf> {
    let mut directory = std::env::current_exe()
        .map_err(HarnessError::Io)?
        .parent()
        .map(PathBuf::from);
    let mut names = vec![name.to_owned()];
    if !name.ends_with(".exe") {
        names.push(format!("{name}.exe"));
    }

    for _ in 0..=5 {
        let Some(path) = directory else {
            break;
        };
        for candidate_name in &names {
            let candidate = path.join(candidate_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        directory = path.parent().map(PathBuf::from);
    }

    Err(HarnessError::Process(format!(
        "built {name} binary was not found from the harness executable"
    )))
}

/// A process command used by a real-socket smoke test.
#[derive(Clone, Debug)]
pub struct ProcessSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub current_dir: Option<PathBuf>,
}

impl ProcessSpec {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
            current_dir: None,
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn current_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.current_dir = Some(path.into());
        self
    }
}

/// A child process with bounded diagnostic capture and explicit shutdown.
pub struct ManagedProcess {
    name: String,
    pid: Option<u32>,
    child: Child,
    output_dir: TempDir,
    // Each stream's bounded capture has exactly one writer, its drain task,
    // which publishes the bytes read so far; the process handle only samples
    // the latest published capture.
    stdout: watch::Receiver<Vec<u8>>,
    stderr: watch::Receiver<Vec<u8>>,
    stdout_overflow: Arc<AtomicBool>,
    stderr_overflow: Arc<AtomicBool>,
    /// The most recent output past the capture bound (task row E1-29).  The
    /// capture keeps the first mebibyte, which the gates parse from the
    /// start; without this a child that logged more would lose exactly the
    /// lines written at the time of a failure.
    stdout_tail: watch::Receiver<Vec<u8>>,
    stderr_tail: watch::Receiver<Vec<u8>>,
    stdout_read_error: Arc<AtomicBool>,
    stderr_read_error: Arc<AtomicBool>,
    stdout_task: Option<JoinHandle<()>>,
    stderr_task: Option<JoinHandle<()>>,
    streams_logged: bool,
}

/// Opt-in directory for every managed child's bounded streams.
///
/// Ordinary runs write nothing. A diagnostic run (a CI probe, or an operator
/// chasing an intermittent gate) sets this so a failing gate leaves the CLI's
/// own stderr behind instead of only the harness's summary line. The files
/// hold fixture output, which can include synthetic per-run credentials, so
/// the variable must name a private directory and nothing prints them.
const PROCESS_LOG_DIR_ENV: &str = "TUNNEL_HARNESS_PROCESS_LOG_DIR";

impl std::fmt::Debug for ManagedProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedProcess")
            .field("name", &self.name)
            .field("pid", &self.child.id())
            .field("output_dir", &self.output_dir.path())
            .finish()
    }
}

impl ManagedProcess {
    pub async fn spawn(name: impl Into<String>, spec: ProcessSpec) -> Result<Self> {
        let name = name.into();
        let output_dir = tempfile::tempdir()?;
        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .envs(spec.env.iter().map(|(key, value)| (key, value)))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // A cancellation of the async shutdown path must still terminate the
        // owned CLI.  The explicit shutdown path below remains responsible
        // for bounded reaping; this is the destructor fallback only.
        command.kill_on_drop(true);
        if let Some(current_dir) = spec.current_dir {
            command.current_dir(current_dir);
        }
        let mut child = command.spawn().map_err(|error| {
            HarnessError::Process(format!(
                "starting {name} ({}): {error}",
                spec.program.display()
            ))
        })?;
        let (stdout_capture, stdout) = watch::channel(Vec::new());
        let (stderr_capture, stderr) = watch::channel(Vec::new());
        let stdout_overflow = Arc::new(AtomicBool::new(false));
        let stderr_overflow = Arc::new(AtomicBool::new(false));
        let (stdout_tail_capture, stdout_tail) = watch::channel(Vec::new());
        let (stderr_tail_capture, stderr_tail) = watch::channel(Vec::new());
        let stdout_read_error = Arc::new(AtomicBool::new(false));
        let stderr_read_error = Arc::new(AtomicBool::new(false));
        let stdout_task = spawn_drain(
            child.stdout.take(),
            stdout_capture,
            Arc::clone(&stdout_overflow),
            stdout_tail_capture,
            Arc::clone(&stdout_read_error),
        );
        let stderr_task = spawn_drain(
            child.stderr.take(),
            stderr_capture,
            Arc::clone(&stderr_overflow),
            stderr_tail_capture,
            Arc::clone(&stderr_read_error),
        );
        Ok(Self {
            name,
            pid: child.id(),
            child,
            output_dir,
            stdout,
            stderr,
            stdout_overflow,
            stderr_overflow,
            stdout_tail,
            stderr_tail,
            stdout_read_error,
            stderr_read_error,
            stdout_task,
            stderr_task,
            streams_logged: false,
        })
    }

    /// Write this child's bounded streams to [`PROCESS_LOG_DIR_ENV`], once.
    /// Best effort: a diagnostic write never changes a gate's outcome.
    fn log_streams(&mut self, ending: &str) {
        if self.streams_logged {
            return;
        }
        self.streams_logged = true;
        let Some(directory) = std::env::var_os(PROCESS_LOG_DIR_ENV).map(PathBuf::from) else {
            return;
        };
        if std::fs::create_dir_all(&directory).is_err() {
            return;
        }
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis());
        let safe_name: String = self
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .take(64)
            .collect();
        let stem = format!(
            "{millis}-{safe_name}-{}-{ending}",
            self.pid.unwrap_or_default()
        );
        let _ = std::fs::write(directory.join(format!("{stem}.stdout")), self.stdout());
        let _ = std::fs::write(directory.join(format!("{stem}.stderr")), self.stderr());
    }

    pub fn id(&self) -> Option<u32> {
        self.child.id()
    }

    pub fn output_dir(&self) -> &std::path::Path {
        self.output_dir.path()
    }

    pub fn stdout(&self) -> Vec<u8> {
        self.stdout.borrow().clone()
    }

    pub fn stderr(&self) -> Vec<u8> {
        self.stderr.borrow().clone()
    }

    /// The last `OVERFLOW_TAIL` bytes written past the capture bound, or
    /// empty when stdout never exceeded it.
    pub fn stdout_overflow_tail(&self) -> Vec<u8> {
        self.stdout_tail.borrow().clone()
    }

    /// The same for stderr.
    pub fn stderr_overflow_tail(&self) -> Vec<u8> {
        self.stderr_tail.borrow().clone()
    }

    pub fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>> {
        self.child
            .try_wait()
            .map_err(|error| HarnessError::Process(format!("checking {}: {error}", self.name)))
    }

    /// Poll for exit, joining both bounded output drains before exposing a
    /// final status. The OS can reap a child before Tokio reads its last line.
    /// A running child keeps its drains and returns `None` immediately.
    pub async fn try_wait_with_output(&mut self) -> Result<Option<std::process::ExitStatus>> {
        let status = self.try_wait()?;
        if status.is_some() {
            self.join_output_tasks().await?;
        }
        Ok(status)
    }

    pub async fn wait(&mut self) -> Result<std::process::ExitStatus> {
        self.child
            .wait()
            .await
            .map_err(|error| HarnessError::Process(format!("waiting for {}: {error}", self.name)))
    }

    /// Request the process's normal shutdown path.  The CLI and the relay
    /// handle SIGINT and SIGTERM through one orderly stop path (M6-C23);
    /// generic fixtures still use [`Self::shutdown`] when a forced stop is
    /// the intended behavior.
    #[cfg(unix)]
    pub async fn request_stop(&mut self) -> Result<()> {
        if self.try_wait()?.is_some() {
            return Ok(());
        }
        let Some(pid) = self.child.id() else {
            return Err(HarnessError::Process(format!(
                "requesting graceful stop for {} after it exited",
                self.name
            )));
        };
        let mut signal = Command::new("kill");
        signal.kill_on_drop(true).arg("-INT").arg(pid.to_string());
        let status = timeout(FORCED_REAP_TIMEOUT, signal.status())
            .await
            .map_err(|_| {
                HarnessError::Timeout(format!(
                    "requesting graceful stop for {} exceeded its bound",
                    self.name
                ))
            })?
            .map_err(|error| {
                HarnessError::Process(format!(
                    "requesting graceful stop for {}: {error}",
                    self.name
                ))
            })?;
        if status.success() {
            Ok(())
        } else {
            Err(HarnessError::Process(format!(
                "requesting graceful stop for {} returned {status}",
                self.name
            )))
        }
    }

    /// Graceful process interrupts are intentionally explicit on platforms
    /// without the Unix signal contract used by the CLI.
    #[cfg(not(unix))]
    pub async fn request_stop(&mut self) -> Result<()> {
        Err(HarnessError::Unsupported(
            "graceful managed-process stop requires a Unix SIGINT implementation".into(),
        ))
    }

    /// Stop a child and wait for reaping within bounded waits.  An unresolved
    /// child or output-drain join is returned as an error; `kill_on_drop` is
    /// the final cancellation fallback so a failed smoke test cannot leave a
    /// relay/client process running.
    pub async fn shutdown(mut self, grace: Duration) -> Result<std::process::ExitStatus> {
        self.finish(grace).await.map(|(status, _)| status)
    }

    /// Reap as in `shutdown`, reporting whether the harness had to kill the
    /// child and returning stderr only after both output drains have joined.
    /// Callers looking for an exact terminal diagnostic need a complete stream.
    pub async fn shutdown_with_stderr(
        mut self,
        grace: Duration,
    ) -> Result<(std::process::ExitStatus, bool, Vec<u8>)> {
        let (status, forced) = self.finish(grace).await?;
        if self.stderr_overflow.load(Ordering::Acquire)
            || self.stderr_read_error.load(Ordering::Acquire)
        {
            return Err(HarnessError::Process("incomplete child stderr".into()));
        }
        Ok((status, forced, self.stderr()))
    }

    async fn finish(&mut self, grace: Duration) -> Result<(std::process::ExitStatus, bool)> {
        let mut forced = false;
        let status = match self.try_wait() {
            Err(error) => Err(error),
            Ok(Some(_)) => self.wait().await,
            Ok(None) => match timeout(grace, self.child.wait()).await {
                Ok(result) => result.map_err(|error| {
                    HarnessError::Process(format!("waiting for {}: {error}", self.name))
                }),
                Err(_) => {
                    forced = true;
                    match self.child.start_kill() {
                        Err(error) => Err(HarnessError::Process(format!(
                            "stopping {}: {error}",
                            self.name
                        ))),
                        Ok(()) => match timeout(FORCED_REAP_TIMEOUT, self.child.wait()).await {
                            Ok(result) => result.map_err(|error| {
                                HarnessError::Process(format!("reaping {}: {error}", self.name))
                            }),
                            Err(_) => Err(HarnessError::Process(format!(
                                "reaping {} after kill exceeded {:?}",
                                self.name, FORCED_REAP_TIMEOUT
                            ))),
                        },
                    }
                }
            },
        };
        let output = self.join_output_tasks().await;
        self.log_streams("shutdown");
        let capture = crate::c11_capture::record_process_streams(
            self.pid,
            &self.name,
            &self.stdout(),
            &self.stderr(),
            self.stdout_overflow.load(Ordering::Acquire),
            self.stderr_overflow.load(Ordering::Acquire),
            self.stdout_read_error.load(Ordering::Acquire),
            self.stderr_read_error.load(Ordering::Acquire),
        );
        let result = match (status, output) {
            (Ok(status), Ok(())) => Ok(status),
            (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
            (Err(status_error), Err(output_error)) => Err(HarnessError::Process(format!(
                "{status_error}; {output_error}"
            ))),
        };
        match (result, capture) {
            (Ok(status), Ok(())) => Ok((status, forced)),
            (Ok(_), Err(error)) | (Err(error), Ok(())) => Err(error),
            (Err(result_error), Err(capture_error)) => Err(HarnessError::Process(format!(
                "{result_error}; {capture_error}"
            ))),
        }
    }

    async fn join_output_tasks(&mut self) -> Result<()> {
        let deadline = Instant::now() + OUTPUT_JOIN_TIMEOUT;
        let mut first_error = None;
        if let Err(error) = join_output_slot(&mut self.stdout_task, "stdout", deadline).await {
            first_error = Some(error);
        }
        if let Err(error) = join_output_slot(&mut self.stderr_task, "stderr", deadline).await {
            first_error.get_or_insert(error);
        }
        first_error.map_or(Ok(()), Err)
    }
}

async fn join_output_slot(
    slot: &mut Option<JoinHandle<()>>,
    stream: &'static str,
    deadline: Instant,
) -> Result<()> {
    let Some(mut task) = slot.take() else {
        return Ok(());
    };
    let result = match timeout_at(deadline, &mut task).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(HarnessError::Process(format!(
            "joining {stream} drain failed: {error}"
        ))),
        Err(_) => {
            task.abort();
            // The drain task only awaits the child's pipe and is cancellation
            // safe. Keep the handle owned while giving cancellation a final
            // bounded join opportunity; an unresolved handle is retained by
            // ManagedProcess so Drop can abort it again.
            match timeout(OUTPUT_ABORT_JOIN_TIMEOUT, &mut task).await {
                Ok(Ok(())) => Err(HarnessError::Process(format!(
                    "joining {stream} drain exceeded {:?}",
                    OUTPUT_JOIN_TIMEOUT
                ))),
                Ok(Err(error)) if error.is_cancelled() => Err(HarnessError::Process(format!(
                    "joining {stream} drain exceeded {:?} and was aborted",
                    OUTPUT_JOIN_TIMEOUT
                ))),
                Ok(Err(error)) => Err(HarnessError::Process(format!(
                    "joining {stream} drain failed after timeout: {error}"
                ))),
                Err(_) => Err(HarnessError::Process(format!(
                    "joining {stream} drain remained unresolved after {:?}",
                    OUTPUT_ABORT_JOIN_TIMEOUT
                ))),
            }
        }
    };
    if !task.is_finished() {
        *slot = Some(task);
    }
    result
}

impl Drop for ManagedProcess {
    fn drop(&mut self) {
        // A gate that fails drops its children without `shutdown`; keep what
        // they wrote so far, since that is exactly the failure being chased.
        self.log_streams("dropped");
        if self.child.id().is_some() {
            let _ = self.child.start_kill();
        }
        if let Some(task) = self.stdout_task.take() {
            task.abort();
        }
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
    }
}

/// How much output past the capture bound is kept, newest last.
pub const OVERFLOW_TAIL: usize = 256 * 1024;

fn spawn_drain(
    reader: Option<impl tokio::io::AsyncRead + Unpin + Send + 'static>,
    output: watch::Sender<Vec<u8>>,
    overflow: Arc<AtomicBool>,
    tail: watch::Sender<Vec<u8>>,
    read_error: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    reader.map(|mut reader| {
        tokio::spawn(async move {
            let mut buffer = [0_u8; 4096];
            loop {
                match reader.read(&mut buffer).await {
                    Ok(0) => break,
                    Err(_) => {
                        read_error.store(true, Ordering::Release);
                        break;
                    }
                    Ok(read) => {
                        // Keep diagnostics bounded even if a broken child
                        // floods stderr while the test is failing.
                        const MAX_CAPTURE: usize = 1024 * 1024;
                        let mut accepted = 0;
                        // This drain task is the capture's only writer.
                        output.send_modify(|output| {
                            let remaining = MAX_CAPTURE.saturating_sub(output.len());
                            accepted = read.min(remaining);
                            output.extend_from_slice(&buffer[..accepted]);
                        });
                        if accepted != read {
                            // Keep draining after the exact bound. The
                            // first extra byte marks overflow while the
                            // remaining bytes are discarded, preventing a
                            // still-running child from blocking on a full pipe.
                            overflow.store(true, Ordering::Release);
                            // Bounded as well: only the newest bytes stay.
                            tail.send_modify(|tail| {
                                tail.extend_from_slice(&buffer[accepted..read]);
                                if tail.len() > OVERFLOW_TAIL {
                                    let excess = tail.len() - OVERFLOW_TAIL;
                                    tail.drain(..excess);
                                }
                            });
                        }
                    }
                }
            }
        })
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::{ManagedProcess, ProcessSpec};
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn exit_with_output_finishes_both_drains_before_diagnostics() {
        let mut process = ManagedProcess::spawn(
            "exit-with-output-test",
            ProcessSpec::new("sh")
                .arg("-c")
                .arg("printf final-out; printf final-err >&2; exit 7"),
        )
        .await
        .expect("spawn synthetic child");
        let status = tokio::time::timeout(Duration::from_secs(5), process.wait())
            .await
            .expect("synthetic child exited")
            .expect("reap synthetic child");
        assert_eq!(status.code(), Some(7));
        assert_eq!(process.try_wait_with_output().await.unwrap(), Some(status));
        assert!(process.stdout_task.is_none() && process.stderr_task.is_none());
        assert_eq!(process.stdout(), b"final-out");
        assert_eq!(process.stderr(), b"final-err");
        // The normal shutdown path still records the streams and sees the same exit.
        let (actual, forced, stderr) = process.shutdown_with_stderr(Duration::ZERO).await.unwrap();
        assert_eq!(actual, status);
        assert!(!forced);
        assert_eq!(stderr, b"final-err");
    }

    #[tokio::test]
    async fn forced_shutdown_reaps_child_and_joins_output_drains() {
        let process = ManagedProcess::spawn(
            "bounded-shutdown-test",
            ProcessSpec::new("sh")
                .arg("-c")
                .arg("printf 'ready\\n'; exec sleep 10"),
        )
        .await
        .expect("spawn synthetic child");
        let started = Instant::now();
        let (status, forced, _) = process
            .shutdown_with_stderr(Duration::from_millis(20))
            .await
            .expect("forced shutdown should reap synthetic child");
        assert!(forced);

        assert!(!status.success());
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// Task row E1-29: output past the capture bound is not all lost.  The
    /// capture still holds exactly the first mebibyte, and the newest bytes
    /// -- the ones written at the time of a failure -- are kept beside it,
    /// bounded.  Before this the last line here was discarded.
    #[tokio::test]
    async fn output_past_the_capture_bound_keeps_its_newest_bytes() {
        let mut process = ManagedProcess::spawn(
            "overflow-tail-test",
            ProcessSpec::new("sh").arg("-c").arg(
                "head -c 1500000 /dev/zero | tr '\\0' 'a'; printf 'THE-LAST-LINE\\n'; \
                 printf 'short\\n' >&2",
            ),
        )
        .await
        .expect("spawn synthetic child");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !process.stdout_overflow_tail().ends_with(b"THE-LAST-LINE\n") {
            assert!(Instant::now() < deadline, "the newest output never arrived");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(process.stdout().len(), 1024 * 1024, "the head is unchanged");
        let newest = process.stdout_overflow_tail();
        assert_eq!(
            newest.len(),
            super::OVERFLOW_TAIL,
            "the newest output is bounded"
        );
        assert!(
            process.stderr_overflow_tail().is_empty(),
            "a stream inside the bound has no overflow tail"
        );
        let _ = process.try_wait();
        let _ = process.shutdown(Duration::from_millis(200)).await;
    }
}
