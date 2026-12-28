//! Bounded stdio pipe drivers for supervised child processes.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::phase::{ChildPhase, PhaseCell};
use crate::process::{
    ChildCounters, ProcessSpec, SpawnError, SupervisedChild, spawn_process_group, supervise,
};

/// Queued lines towards a child's stdin.
pub const STDIN_QUEUE: usize = 32;
/// Queued messages from a child's stdout.
pub const STDOUT_QUEUE: usize = 32;

/// The child has stopped accepting input. Carries no payload bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StdinClosed;

impl core::fmt::Display for StdinClosed {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("child input closed")
    }
}

impl std::error::Error for StdinClosed {}

/// Why a child's framed stdout stream ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildEnd<E = ()> {
    /// stdout reached end of file (the child exited, closed stdout, or stop was
    /// requested).
    Closed,
    /// A stdout line reached the message limit before a newline did. The line
    /// was never reassembled.
    OversizedLine,
    /// A stdout line was rejected by the caller's line parser.
    InvalidLine(E),
    /// stdout failed to read.
    ReadFailed,
}

/// One validated message read from a child's stdout. `Debug` prints only its
/// byte length and never its payload.
pub struct ChildMessage<M> {
    pub bytes: usize,
    pub payload: M,
}

impl<M> core::fmt::Debug for ChildMessage<M> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ChildMessage")
            .field("bytes", &self.bytes)
            .finish()
    }
}

/// An event from a child's stdout reader task.
#[derive(Debug)]
pub enum ChildEvent<M, E = ()> {
    Message(M),
    Ended(ChildEnd<E>),
}

/// Which drained stream to account bytes against.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DrainStream {
    Stdout,
    Stderr,
}

/// The owner's handle on a supervised stdio child with a bounded stdin writer.
///
/// Dropping it signals the child's process group synchronously (via
/// [`SupervisedChild::drop`]) and closes the stdin queue.
#[derive(Debug)]
pub struct StdioChild {
    // Declared first so `SupervisedChild::drop` signals the process group
    // before the stdin channel sender drops.
    process: SupervisedChild,
    stdin: mpsc::Sender<Bytes>,
}

impl StdioChild {
    /// Attach a bounded stdin writer task to an already-supervised child.
    #[must_use]
    pub fn attach_stdin(
        process: SupervisedChild,
        stdin: tokio::process::ChildStdin,
        queue_capacity: usize,
    ) -> Self {
        let (stdin_tx, stdin_rx) = mpsc::channel(queue_capacity);
        tokio::spawn(write_stdin(stdin, stdin_rx, process.phase_cell()));
        Self {
            process,
            stdin: stdin_tx,
        }
    }

    /// Queue one compact message as a newline-terminated line.
    ///
    /// # Errors
    /// [`StdinClosed`] when the child's stdin is gone.
    pub async fn send_line(&self, compact: &[u8]) -> Result<(), StdinClosed> {
        let mut line = Vec::with_capacity(compact.len() + 1);
        line.extend_from_slice(compact);
        line.push(b'\n');
        self.stdin
            .send(Bytes::from(line))
            .await
            .map_err(|_| StdinClosed)
    }

    /// The child's process id, which is also its process-group id on Unix.
    #[must_use]
    pub const fn pid(&self) -> Option<u32> {
        self.process.pid()
    }

    /// Kill the child now.
    pub fn kill(&self) {
        self.process.kill();
    }

    /// The child's current phase.
    #[must_use]
    pub fn phase(&self) -> ChildPhase {
        self.process.phase()
    }

    /// Resolves once the process has been reaped.
    pub async fn wait_exited(&self) {
        self.process.wait_exited().await;
    }

    /// Clone the shared [`PhaseCell`] for companion tasks that need to end or
    /// observe this child.
    #[must_use]
    pub fn phase_cell(&self) -> PhaseCell {
        self.process.phase_cell()
    }
}

/// Spawn a supervised stdio child with a bounded stdin writer, a bounded
/// newline-framed stdout reader, and a drained stderr sink.
///
/// # Errors
/// [`SpawnError`] when the process cannot be started.
pub fn spawn_stdio<M, E, Ev, Parse, MapEvent, OnEnd>(
    spec: &ProcessSpec<'_>,
    message_limit: u64,
    stderr_cap: Option<u64>,
    counters: &Arc<ChildCounters>,
    parse: Parse,
    map_event: MapEvent,
    on_end: OnEnd,
) -> Result<(StdioChild, mpsc::Receiver<Ev>), SpawnError>
where
    M: Send + 'static,
    E: Send + 'static,
    Ev: Send + 'static,
    Parse: FnMut(&[u8]) -> Result<M, E> + Send + 'static,
    MapEvent: FnMut(ChildEvent<M, E>) -> Ev + Send + 'static,
    OnEnd: FnMut(&ChildEnd<E>, &PhaseCell) + Send + 'static,
{
    let spawned = spawn_process_group(spec, counters)?;
    let process = supervise(spawned.child, spawned.pid, None, Arc::clone(counters));
    let phase = process.phase_cell();
    let handle = StdioChild::attach_stdin(process, spawned.stdin, STDIN_QUEUE);
    let (events_tx, events_rx) = mpsc::channel(STDOUT_QUEUE);

    tokio::spawn(read_stdout_mapped(
        spawned.stdout,
        events_tx,
        message_limit,
        phase,
        parse,
        map_event,
        on_end,
    ));
    tokio::spawn(drain_stream(
        spawned.stderr,
        DrainStream::Stderr,
        stderr_cap,
        Arc::clone(counters),
    ));

    Ok((handle, events_rx))
}

/// Spawn a supervised child whose stdin stays open until reap and whose stdout
/// and stderr are drained and counted with no payload retention.
///
/// Requires a known process id (fails with [`SpawnError`] and increments
/// `counters.spawn_failed` if `child.id()` is `None`).
///
/// # Errors
/// [`SpawnError`] when the process cannot be started.
pub fn spawn_drained(
    spec: &ProcessSpec<'_>,
    counters: &Arc<ChildCounters>,
) -> Result<SupervisedChild, SpawnError> {
    let spawned = spawn_process_group(spec, counters)?;
    if spawned.pid.is_none() {
        counters.spawn_failed.fetch_add(1, Ordering::Relaxed);
        return Err(SpawnError);
    }
    let process = supervise(
        spawned.child,
        spawned.pid,
        Some(spawned.stdin),
        Arc::clone(counters),
    );
    tokio::spawn(drain_stream(
        spawned.stdout,
        DrainStream::Stdout,
        None,
        Arc::clone(counters),
    ));
    tokio::spawn(drain_stream(
        spawned.stderr,
        DrainStream::Stderr,
        None,
        Arc::clone(counters),
    ));
    Ok(process)
}

/// Bounded stdin writer task: forwards queued lines to `stdin` until the queue
/// closes, a write fails, or `kill` is requested.
pub async fn write_stdin(
    mut stdin: tokio::process::ChildStdin,
    mut lines: mpsc::Receiver<Bytes>,
    kill: PhaseCell,
) {
    loop {
        let line = tokio::select! {
            () = kill.stop_requested() => return,
            line = lines.recv() => line,
        };
        let Some(line) = line else { return };
        let written = tokio::select! {
            () = kill.stop_requested() => return,
            written = async {
                stdin.write_all(&line).await?;
                stdin.flush().await
            } => written,
        };
        if written.is_err() {
            return;
        }
    }
}

/// Bounded newline-framed stdout reader producing [`ChildEvent`] directly.
pub async fn read_stdout<M, E, Parse, OnEnd>(
    stdout: tokio::process::ChildStdout,
    events: mpsc::Sender<ChildEvent<M, E>>,
    limit: u64,
    kill: PhaseCell,
    parse: Parse,
    on_end: OnEnd,
) where
    Parse: FnMut(&[u8]) -> Result<M, E>,
    OnEnd: FnMut(&ChildEnd<E>, &PhaseCell),
{
    read_stdout_mapped(stdout, events, limit, kill, parse, |event| event, on_end).await;
}

/// Bounded newline-framed stdout reader with caller-supplied event mapping.
///
/// The line size limit is checked *before* appending bytes, so an oversized
/// line is refused before unbounded reassembly. Trailing `\r` is stripped and
/// ASCII-whitespace-only lines are skipped.
pub async fn read_stdout_mapped<M, E, Ev, Parse, MapEvent, OnEnd>(
    stdout: tokio::process::ChildStdout,
    events: mpsc::Sender<Ev>,
    limit: u64,
    kill: PhaseCell,
    mut parse: Parse,
    mut map_event: MapEvent,
    mut on_end: OnEnd,
) where
    Parse: FnMut(&[u8]) -> Result<M, E>,
    MapEvent: FnMut(ChildEvent<M, E>) -> Ev,
    OnEnd: FnMut(&ChildEnd<E>, &PhaseCell),
{
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut reader = BufReader::new(stdout);
    let mut line: Vec<u8> = Vec::new();
    let end = loop {
        let buffer = tokio::select! {
            () = kill.stop_requested() => break ChildEnd::Closed,
            buffer = reader.fill_buf() => buffer,
        };
        let buffer = match buffer {
            Ok(buffer) => buffer,
            Err(_) => break ChildEnd::ReadFailed,
        };
        if buffer.is_empty() {
            break ChildEnd::Closed;
        }
        let (take, complete) = match buffer.iter().position(|byte| *byte == b'\n') {
            Some(index) => (index, true),
            None => (buffer.len(), false),
        };
        // Before the append, so an oversized line is refused rather than
        // reassembled.
        if line.len().saturating_add(take) > limit {
            break ChildEnd::OversizedLine;
        }
        line.extend_from_slice(&buffer[..take]);
        reader.consume(if complete { take + 1 } else { take });
        if !complete {
            continue;
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            line.clear();
            continue;
        }
        let message = match parse(&line) {
            Ok(message) => message,
            Err(error) => break ChildEnd::InvalidLine(error),
        };
        line.clear();
        if events
            .send(map_event(ChildEvent::Message(message)))
            .await
            .is_err()
        {
            // Nobody listens any more: the owner dropped the child.
            return;
        }
    };
    on_end(&end, &kill);
    let _ = events.send(map_event(ChildEvent::Ended(end))).await;
}

/// Drain a child stream to end of file so the child can never block on a full
/// pipe.
///
/// Reading continues to end of file regardless of `cap`: a cap that stopped
/// reading would block child exit. Nothing read here is retained, forwarded,
/// or logged -- only byte counts and (for capped stderr) whether the byte
/// count passed `cap`.
pub async fn drain_stream<S>(
    mut stream: S,
    which: DrainStream,
    cap: Option<u64>,
    counters: Arc<ChildCounters>,
) where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buffer = [0u8; 4096];
    let mut total: u64 = 0;
    let mut reported = false;
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(read) => {
                total = total.saturating_add(read as u64);
                match which {
                    DrainStream::Stdout => {
                        counters
                            .stdout_bytes
                            .fetch_add(read as u64, Ordering::Relaxed);
                    }
                    DrainStream::Stderr => {
                        counters
                            .stderr_bytes
                            .fetch_add(read as u64, Ordering::Relaxed);
                        if let Some(cap) = cap
                            && total > cap
                            && !reported
                        {
                            reported = true;
                            counters.stderr_over_cap.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_message_debug_redacts_payload() {
        let message = ChildMessage {
            bytes: 12,
            payload: "secret-token",
        };
        let rendered = format!("{message:?}");
        assert!(rendered.contains("12"));
        assert!(!rendered.contains("secret-token"));
    }

    #[test]
    fn stdin_closed_display_is_payload_free() {
        assert_eq!(StdinClosed.to_string(), "child input closed");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stdio_roundtrip_and_oversized_rejection_and_stderr_cap() {
        use std::collections::BTreeMap;
        use std::path::Path;

        let workspace = tempfile::tempdir().expect("workspace");
        let counters = Arc::new(ChildCounters::default());
        let args = vec![
            "-c".to_owned(),
            "read line; printf '%s\\r\\n\\n' \"$line\"; printf '1234567890' >&2; printf 'abcdefghij\\n'".to_owned(),
        ];
        let inherit = Vec::new();
        let env = BTreeMap::new();
        let spec = ProcessSpec {
            command: Path::new("/bin/sh"),
            args: &args,
            workspace: workspace.path(),
            inherit_env: &inherit,
            env: &env,
        };
        let counters_for_end = Arc::clone(&counters);
        let (handle, mut events) = spawn_stdio(
            &spec,
            6,
            Some(4),
            &counters,
            |line| {
                Ok::<ChildMessage<Vec<u8>>, ()>(ChildMessage {
                    bytes: line.len(),
                    payload: line.to_vec(),
                })
            },
            |event| event,
            move |end, kill| {
                if matches!(end, ChildEnd::OversizedLine) {
                    counters_for_end
                        .oversized_output
                        .fetch_add(1, Ordering::Relaxed);
                    counters_for_end
                        .invalid_output
                        .fetch_add(1, Ordering::Relaxed);
                    kill.request_kill();
                }
            },
        )
        .expect("spawned");

        handle.send_line(b"hello").await.expect("sent");
        match events.recv().await {
            Some(ChildEvent::Message(msg)) => assert_eq!(msg.payload, b"hello"),
            other => panic!("expected echoed message, got {other:?}"),
        }
        match events.recv().await {
            Some(ChildEvent::Ended(ChildEnd::OversizedLine)) => {}
            other => panic!("expected oversized end, got {other:?}"),
        }
        handle.wait_exited().await;
        assert_eq!(counters.oversized_output.load(Ordering::Relaxed), 1);
        assert_eq!(counters.invalid_output.load(Ordering::Relaxed), 1);
        assert!(counters.stderr_bytes.load(Ordering::Relaxed) >= 10);
        assert_eq!(counters.stderr_over_cap.load(Ordering::Relaxed), 1);
        assert_eq!(counters.spawned.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exited.load(Ordering::Relaxed), 1);
        assert_eq!(counters.running.load(Ordering::Relaxed), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn drained_child_counts_stdout_and_stderr_without_retaining() {
        use std::collections::BTreeMap;
        use std::path::Path;

        let workspace = tempfile::tempdir().expect("workspace");
        let counters = Arc::new(ChildCounters::default());
        let args = vec![
            "-c".to_owned(),
            "printf 'stdout-bytes'; printf 'stderr-bytes' >&2".to_owned(),
        ];
        let inherit = Vec::new();
        let env = BTreeMap::new();
        let spec = ProcessSpec {
            command: Path::new("/bin/sh"),
            args: &args,
            workspace: workspace.path(),
            inherit_env: &inherit,
            env: &env,
        };
        let child = spawn_drained(&spec, &counters).expect("spawned");
        assert!(child.pid().is_some());
        child.wait_exited().await;
        // Give the two drain tasks a brief moment to finish reading EOF.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while counters.stdout_bytes.load(Ordering::Relaxed) < 12
            || counters.stderr_bytes.load(Ordering::Relaxed) < 12
        {
            assert!(tokio::time::Instant::now() < deadline, "drains completed");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(counters.stdout_bytes.load(Ordering::Relaxed), 12);
        assert_eq!(counters.stderr_bytes.load(Ordering::Relaxed), 12);
        assert_eq!(counters.exited.load(Ordering::Relaxed), 1);
        assert_eq!(counters.running.load(Ordering::Relaxed), 0);
    }
}
