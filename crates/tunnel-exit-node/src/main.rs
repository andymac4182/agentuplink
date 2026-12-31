use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};

mod allow_command;
mod apps_command;
mod connector_command;
#[cfg(unix)]
mod demo_enroll;
mod direct_command;
mod doctor;
mod forward_command;
mod join_command;
mod open_files;

use serde::Serialize;
use tunnel_exit_node::{
    ConnectConfig,
    credentials::{create_csr, import_certificate},
    renewal::{self, RenewalError},
    supervisor::{self, Cause, OfflineStop, StopRequest, SupervisorIpcMode, SupervisorOptions},
};

/// A terminal failure of any command. The type, with its closed `Cause` and
/// the exit-code table, lives in the library since the supervisor loop moved
/// there (task row E1-07): `connect`'s failures are the loop's own, and the
/// other commands report through the same vocabulary.
type CliError = supervisor::SupervisorError;

const DIAGNOSTICS_SCHEMA_VERSION: u8 = 1;

#[derive(Debug)]
enum Command {
    Help,
    Version,
    CheckRuntimeConfig {
        path: PathBuf,
        json: bool,
    },
    Connect {
        path: PathBuf,
        json: bool,
        no_reconnect: bool,
    },
    /// Run for another program, which reads JSON events.
    Connector(connector_command::Action),
    Join(join_command::Action),
    Direct(direct_command::Action),
    Allow(allow_command::Action),
    Forward(forward_command::Action),
    Apps(apps_command::Action),
    #[cfg(unix)]
    Demo(demo_enroll::Action),
    CreateCredentials {
        config: PathBuf,
        csr_out: PathBuf,
    },
    ImportCredentials {
        config: PathBuf,
        certificate: PathBuf,
        server_ca: PathBuf,
    },
    /// `credentials renew` (M0-07): request a renewal, or complete one.
    RenewCredentials {
        config: PathBuf,
        step: RenewStep,
        json: bool,
    },
    Doctor {
        path: PathBuf,
        json: bool,
    },
    Status {
        path: PathBuf,
        json: bool,
    },
    /// Ask the profile's supervisor to stop (M0-03).
    Disconnect {
        path: PathBuf,
        json: bool,
        timeout: std::time::Duration,
    },
}

/// The two steps of `credentials renew` (M0-07).
#[derive(Debug, Eq, PartialEq)]
enum RenewStep {
    /// `--csr-out PATH [--discard-pending]`: write a pending key and its CSR.
    Request {
        csr_out: PathBuf,
        discard_pending: bool,
    },
    /// `--certificate PATH`: check the issued certificate and swap it in.
    Complete { certificate: PathBuf },
}

#[derive(Serialize)]
struct Diagnostic<'a, T: Serialize> {
    schema_version: u8,
    command: &'a str,
    ok: bool,
    result: Option<T>,
    error: Option<DiagnosticError<'a>>,
}

#[derive(Serialize)]
struct DiagnosticError<'a> {
    code: &'a str,
    message: &'a str,
    retryable: bool,
}

#[derive(Serialize)]
struct ConnectResult<'a> {
    state: &'a str,
    session_id: Option<&'a str>,
    epoch: Option<u64>,
    generation: Option<u64>,
    failure_policy: &'a str,
    /// Which stop request ended the session, on the `stopped` event only.
    #[serde(skip_serializing_if = "Option::is_none")]
    signal: Option<&'static str>,
}

/// Bounded `--json` status events used by real-process acceptance probes.
/// These fields expose connector identity and socket lifecycle metadata only;
/// no application payload, credential, or adapter argument is serialized.
#[derive(Serialize)]
struct ConnectStatusResult {
    state: &'static str,
    phase: String,
    session_id: Option<String>,
    epoch: Option<u64>,
    generation: Option<u64>,
    active_connection_id: Option<String>,
    rotations_completed: u64,
    recoveries_completed: u64,
    /// Late DATA_READY messages ignored for a rotation candidate this
    /// session had already closed.  Added within schema version 1.
    late_candidate_readiness_ignored: u64,
    unneeded_resets: u64,
    /// Filler exchanged on rotation candidates.  Added within schema
    /// version 1.
    candidate_warm: tunnel_exit_node::CandidateWarmCounts,
    /// Size and pressure of the control writer queue.  Added within schema
    /// version 1.
    control_queue: tunnel_exit_node::ControlQueueCounts,
    /// Compression of HTTP bodies inside the tunnel.  Added within schema
    /// version 1.
    http_body_zstd: tunnel_exit_node::HttpBodyZstdCounts,
    /// Present only with `connection.tcp_slow_start = "until-loss"`.  Added
    /// within schema version 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_start: Option<tunnel_exit_node::TcpStartCounts>,
    recovery_attempt: Option<u64>,
    recovery_attempt_started_at_ms: Option<u64>,
    recovery_attempt_deadline_ms: Option<u64>,
    recovery_episode_deadline_ms: Option<u64>,
    recovery_closed_connection_ids: Vec<String>,
    recovery_reset_reason: Option<&'static str>,
    recovery_old_generation: Option<u64>,
    recovery_old_connection_id: Option<String>,
    recovery_successor_generation: Option<u64>,
    recovery_successor_connection_id: Option<String>,
    control_local_addr: Option<String>,
    active_local_addr: Option<String>,
    candidate_local_addr: Option<String>,
    drain_fences: usize,
    drain_acks: usize,
    /// OPEN refusals this session sent, one entry per fixed code in
    /// `tunnel_protocol::open_refusal::CODES`, zeros included (M7-C167).
    open_refusals_sent: OpenRefusalCountsJson,
}

/// Serializes `OpenRefusalCounts` as `{"GOAWAY": n, ...}` with every fixed
/// code present, so the object's keys never depend on what happened.
struct OpenRefusalCountsJson(tunnel_exit_node::OpenRefusalCounts);

impl Serialize for OpenRefusalCountsJson {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.iter())
    }
}

/// How long `main` waits, after the command has returned, for work still
/// running on the runtime's **blocking** pool before exiting anyway.
///
/// `#[tokio::main]` dropped the runtime, and dropping a runtime waits
/// **indefinitely** for blocking tasks (M6-C23 review): a stop request that
/// abandoned startup while a `spawn_blocking` file open or write sat on a
/// hung mount would print its diagnostic and then never exit. With this
/// bound the process exits at most this long after its diagnostic; the
/// blocking work still in flight is abandoned with the process -- a state
/// file write already guarded by its own write-then-rename discipline, or a
/// sentinel stand-down whose sentinel then fires on end of file. Ordinary
/// exits have no blocking work left and do not wait at all.
const RUNTIME_SHUTDOWN_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

fn main() -> ExitCode {
    // The process-wide `rustls` provider is chosen here, explicitly, rather
    // than inferred from which provider features happen to be enabled across
    // the whole dependency graph (task row M8-C09). An error means something
    // installed one before this line, which is fatal: whatever that is has
    // decided this process's cryptography.
    if let Err(error) = tunnel_identity::install_process_crypto_provider() {
        eprintln!("tunnel: {error}");
        return ExitCode::FAILURE;
    }
    debug_assert!(tunnel_identity::process_provider_is_aws_lc_rs());
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let command = match parse_command(&args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("tunnel-exit-node: {}", error.message);
            eprintln!("{}", usage());
            return ExitCode::from(error.exit_code());
        }
    };
    let json_command = diagnostic_command(&command);
    let result = match command {
        Command::Doctor { path, json } => return with_runtime(run_doctor(path, json)),
        Command::Connect {
            path,
            json,
            no_reconnect,
        } => return run_connect_command(path, json, no_reconnect, json_command),
        Command::Connector(action) => {
            return run_async(|| connector_command::execute(action), json_command);
        }
        Command::Join(action) => return run_async(|| join_command::execute(action), json_command),
        Command::Direct(action) => {
            return run_async(|| direct_command::execute(action), json_command);
        }
        Command::Forward(action) => {
            return run_async(|| forward_command::execute(action), json_command);
        }
        #[cfg(unix)]
        Command::Demo(action) => return run_async(|| demo_enroll::run(action), json_command),
        Command::Status { path, json } => {
            return run_async(|| run_status(&path, json), json_command);
        }
        Command::Disconnect {
            path,
            json,
            timeout,
        } => return run_async(|| run_disconnect(&path, json, timeout), json_command),
        Command::Help => {
            println!("{}", usage());
            Ok(())
        }
        Command::Version => {
            println!("tunnel-exit-node {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::CheckRuntimeConfig { path, json } => check_config(&path, json),
        Command::CreateCredentials { config, csr_out } => create_credentials(&config, &csr_out),
        Command::ImportCredentials {
            config,
            certificate,
            server_ca,
        } => import_credentials(&config, &certificate, &server_ca),
        Command::RenewCredentials { config, step, json } => run_renew(&config, step, json),
        Command::Allow(action) => allow_command::execute(&action),
        Command::Apps(action) => apps_command::execute(action),
    };
    report(result, json_command)
}

fn check_config(path: &Path, json: bool) -> Result<(), CliError> {
    let _ = load_runtime_config(path)?;
    if json {
        print_ok_json("config check", serde_json::json!({"state": "valid"}));
    } else {
        println!("Runtime client configuration is valid.");
    }
    Ok(())
}

fn create_credentials(config: &Path, csr_out: &Path) -> Result<(), CliError> {
    let runtime = load_runtime_config(config)?;
    let csr_out = resolve_cli_path(config, csr_out);
    let output = create_csr(&runtime, csr_out).map_err(|error| CliError {
        cause: Cause::CredentialError,
        message: error.to_string(),
        retryable: false,
    })?;
    println!(
        "Created local credential request at {} and {} at {}.",
        output.csr_path.display(),
        if output.hardware_backed {
            "hardware key reference"
        } else {
            "private key"
        },
        output.key_path.display()
    );
    Ok(())
}

fn import_credentials(config: &Path, certificate: &Path, server_ca: &Path) -> Result<(), CliError> {
    let runtime = load_runtime_config(config)?;
    let certificate = resolve_cli_path(config, certificate);
    let server_ca = resolve_cli_path(config, server_ca);
    let output =
        import_certificate(&runtime, certificate, server_ca).map_err(|error| CliError {
            cause: Cause::CredentialError,
            message: error.to_string(),
            retryable: false,
        })?;
    println!(
        "Imported {} client certificate(s) and {} server CA certificate(s).",
        output.certificate_count, output.ca_certificate_count
    );
    // M6-C54: imported, because a host clock behind the issuer's sees
    // every fresh certificate this way, but not a plain success.
    if let Some(not_before) = output.not_yet_valid_until {
        eprintln!(
            "tunnel-exit-node: warning: the imported client certificate is not valid \
                     until unix time {not_before} on this host's clock; `doctor` reports \
                     CREDENTIAL_NOT_YET_VALID and `connect` retries until then (check this \
                     host's clock if the issuer's is correct)"
        );
    }
    Ok(())
}

// Construct only the selected future, after entering the async path. Avoid
// reserving a frame for the largest command on every invocation.
#[inline(never)]
fn run_async<F: Future<Output = Result<(), CliError>>>(
    start: impl FnOnce() -> F,
    json_command: Option<&'static str>,
) -> ExitCode {
    // Keep the construction cost of large commands off the polling stack.
    const MAX_INLINE_COMMAND: usize = 4 * 1024;
    if std::mem::size_of::<F>() > MAX_INLINE_COMMAND {
        with_runtime(async move { report(box_command(start).await, json_command) })
    } else {
        with_runtime(async move { report(start().await, json_command) })
    }
}

// Drop the construction frame before polling a large command. Otherwise
// its temporary stays on the stack through the first connection handshake.
#[inline(never)]
fn box_command<F: Future>(start: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(start())
}

#[inline(never)]
fn run_connect_command(
    path: PathBuf,
    json: bool,
    no_reconnect: bool,
    json_command: Option<&'static str>,
) -> ExitCode {
    #[cfg(unix)]
    {
        let startup_path = path.clone();
        if let Ok(startup) = std::thread::Builder::new()
            .name("tunnel-exit-node-connect-bootstrap".to_owned())
            .stack_size(2 * 1024 * 1024)
            .spawn(move || start_connect(startup_path, json, no_reconnect))
        {
            let (runtime, startup) = match startup.join() {
                Ok(Ok(startup)) => startup,
                Ok(Err(error)) => return runtime_error(&error),
                Err(panic) => std::panic::resume_unwind(panic),
            };
            let result = match startup {
                ConnectStartup::Ready(task) => runtime.block_on(task),
                ConnectStartup::Finished(result) => result,
            };
            let status = report(result, json_command);
            runtime.shutdown_timeout(RUNTIME_SHUTDOWN_BOUND);
            return status;
        }
    }
    run_async(|| run_connect(path, json, no_reconnect, None), json_command)
}

#[cfg(unix)]
type ConnectTask = std::pin::Pin<Box<dyn Future<Output = Result<(), CliError>> + Send>>;

#[cfg(unix)]
enum ConnectStartup {
    Ready(ConnectTask),
    Finished(Result<(), CliError>),
}

/// Free the bootstrap thread's stack after the first authenticated session.
/// The pinned supervisor and its runtime keep the same state across the move.
#[cfg(unix)]
fn start_connect(
    path: PathBuf,
    json: bool,
    no_reconnect: bool,
) -> std::io::Result<(tokio::runtime::Runtime, ConnectStartup)> {
    use std::task::Poll;

    let runtime = build_runtime()?;
    let ready = Arc::new(AtomicBool::new(false));
    let mut task: ConnectTask = Box::pin(run_connect(
        path,
        json,
        no_reconnect,
        Some(Arc::clone(&ready)),
    ));
    let result = runtime.block_on(std::future::poll_fn(|context| {
        match task.as_mut().poll(context) {
            Poll::Ready(result) => Poll::Ready(Some(result)),
            Poll::Pending if ready.load(Ordering::Acquire) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }));
    let startup = match result {
        Some(result) => ConnectStartup::Finished(result),
        None => ConnectStartup::Ready(task),
    };
    Ok((runtime, startup))
}

fn build_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    // Match the relay when the operator explicitly selects one worker.
    // Leave automatic sizing and other overrides to Tokio.
    let mut builder = if env::var("TOKIO_WORKER_THREADS").as_deref() == Ok("1") {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    builder.enable_all().build()
}

fn runtime_error(error: &std::io::Error) -> ExitCode {
    eprintln!("tunnel-exit-node: could not start the async runtime: {error}");
    ExitCode::FAILURE
}

fn with_runtime(task: impl Future<Output = ExitCode>) -> ExitCode {
    let runtime = match build_runtime() {
        Ok(runtime) => runtime,
        Err(error) => return runtime_error(&error),
    };
    let status = runtime.block_on(task);
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_BOUND);
    status
}

fn report(result: Result<(), CliError>, json_command: Option<&'static str>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(command) = json_command {
                print_error_json(command, &error);
            } else {
                eprintln!("tunnel-exit-node: {}", error.message);
            }
            ExitCode::from(error.exit_code())
        }
    }
}

/// What `credentials renew --csr-out --json` reports (M0-07). No path, key
/// or certificate body: the operator named the paths on the command line.
#[derive(Serialize)]
struct RenewRequestResult {
    /// Always `pending`: a key and CSR are written; the pair is unchanged.
    state: &'static str,
    discarded_pending: bool,
    /// An interrupted earlier swap resolved first: `rolled_forward`,
    /// `rolled_back`, or absent.
    recovered: Option<&'static str>,
}

/// What `credentials renew --certificate --json` reports (M0-07).
#[derive(Serialize)]
struct RenewCompleteResult {
    /// Always `renewed`: the new pair is in place.
    state: &'static str,
    certificate_count: usize,
    not_before_unix: i64,
    not_after_unix: i64,
    /// `notBefore` is still ahead of this host's clock (M6-C54).
    not_yet_valid: bool,
    /// The swap had already completed with this certificate.
    already_installed: bool,
    recovered: Option<&'static str>,
    /// Always `true`: a running `connect` keeps the pair it started with
    /// until it is stopped and started.
    restart_required: bool,
    /// Always `true`: the relay admits the new key only once its catalog
    /// holds a credential for it. Register the successor with
    /// `tunnel-relay add-credential` before restarting (M6-C56).
    relay_registration_required: bool,
}

/// `tunnel-exit-node credentials renew` (task row M0-07; M0-03 decision
/// (3)(a)): see `tunnel_exit_node::renewal` for the two steps and the swap.
fn run_renew(config_path: &Path, step: RenewStep, json: bool) -> Result<(), CliError> {
    let runtime = load_runtime_config(config_path)?;
    let from_renewal = |error: RenewalError| CliError::from_renewal(&error);
    match step {
        RenewStep::Request {
            csr_out,
            discard_pending,
        } => {
            let csr_out = resolve_cli_path(config_path, &csr_out);
            let request =
                renewal::begin(&runtime, &csr_out, discard_pending).map_err(from_renewal)?;
            if json {
                print_ok_json(
                    "credentials renew",
                    RenewRequestResult {
                        state: "pending",
                        discarded_pending: request.discarded_pending,
                        recovered: request.recovered.map(renewal::Recovery::name),
                    },
                );
            } else {
                if request.discarded_pending {
                    println!("Discarded the earlier pending renewal.");
                }
                println!(
                    "Wrote a renewal request to {} and a pending {} beside the \
                     current one; the current credential is unchanged. Have the issuer sign \
                     the request, then run `tunnel-exit-node credentials renew --config PATH \
                     --certificate PATH`.",
                    csr_out.display(),
                    if request.hardware_backed {
                        "hardware key reference"
                    } else {
                        "private key"
                    }
                );
            }
            Ok(())
        }
        RenewStep::Complete { certificate } => {
            let certificate = resolve_cli_path(config_path, &certificate);
            let renewed = renewal::complete(&runtime, &certificate).map_err(from_renewal)?;
            if json {
                print_ok_json(
                    "credentials renew",
                    RenewCompleteResult {
                        state: "renewed",
                        certificate_count: renewed.certificate_count,
                        not_before_unix: renewed.not_before_unix,
                        not_after_unix: renewed.not_after_unix,
                        not_yet_valid: renewed.not_yet_valid_until.is_some(),
                        already_installed: renewed.already_installed,
                        recovered: renewed.recovered.map(renewal::Recovery::name),
                        restart_required: true,
                        relay_registration_required: true,
                    },
                );
            } else {
                println!(
                    "{} the renewed credential ({} certificate(s), valid until unix time {}). \
                     A running `tunnel-exit-node connect` keeps the previous pair until it is \
                     stopped and started (`tunnel-exit-node disconnect`, or the service manager). \
                     The relay admits the new key only once its catalog holds a credential \
                     for it. Register it with `tunnel-relay add-credential` before restarting.",
                    if renewed.already_installed {
                        "Already installed"
                    } else {
                        "Installed"
                    },
                    renewed.certificate_count,
                    renewed.not_after_unix
                );
            }
            if let Some(not_before) = renewed.not_yet_valid_until {
                eprintln!(
                    "tunnel-exit-node: warning: the renewed client certificate is not valid \
                     until unix time {not_before} on this host's clock; `connect` retries \
                     until then (check this host's clock if the issuer's is correct)"
                );
            }
            Ok(())
        }
    }
}

/// What `disconnect --json` reports on success.
#[derive(Serialize)]
struct DisconnectResult {
    /// The supervisor that was asked to stop.
    pid: u32,
    /// Always `stopped`: the supervisor finished its orderly stop and no
    /// longer answers on the profile's socket.
    state: &'static str,
    /// The supervisor's state when it accepted the request.
    state_at_request: String,
    /// How long the stop took, as seen from here.
    waited_ms: u64,
}

/// How often `disconnect` checks whether the supervisor has stopped.
const DISCONNECT_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// `tunnel-exit-node disconnect` (task row M0-03; coordinator decision under the
/// owner's delegation, 2026-09-28): ask the profile's same-user supervisor,
/// over its socket, to stop, then wait up to `timeout` until it has.
///
/// The supervisor treats the request exactly as SIGTERM -- the orderly stop
/// in `docs/runtime.md` ("Stopping `connect` and `serve`"), with its own
/// bounds -- so this command adds no second drain policy; `timeout` bounds
/// only how long this command waits. "Stopped" means the supervisor no
/// longer answers on its socket, which it stops doing only after its drain
/// and child reap have finished. A timeout is `DEADLINE_EXCEEDED`, exit `5`,
/// and leaves the supervisor stopping: it is not undone.
async fn run_disconnect(
    path: &Path,
    json: bool,
    timeout: std::time::Duration,
) -> Result<(), CliError> {
    use tunnel_exit_node::supervisor_ipc::{IpcError, query_status, request_disconnect};
    // No `disconnect` failure is retryable: nothing running needs no retry,
    // and after a request that may have been delivered a second one is a
    // second stop request, which abandons the orderly stop (exit `130`).
    let not_retryable = |mut error: CliError| {
        error.retryable = false;
        error
    };
    let config = load_runtime_config(path)?;
    let socket = config.supervisor_socket_path();
    let started = tokio::time::Instant::now();
    let accepted = request_disconnect(&socket)
        .await
        .map_err(|error| not_retryable(CliError::from_ipc(error)))?;
    let deadline = started + timeout;
    loop {
        match query_status(&socket).await {
            Err(IpcError::Absent) => break,
            // The same supervisor still answering: still stopping.
            Ok(status) if status.pid == accepted.pid => {}
            // Another supervisor bound the profile meanwhile (a service
            // manager restarted it): the one asked to stop has stopped, but
            // the profile is supervised again. Say so rather than wait on it.
            Ok(status) => {
                return Err(CliError {
                    cause: Cause::SupervisorRunning,
                    message: format!(
                        "supervisor pid {} stopped, but pid {} now supervises this profile \
                         (restarted by a service manager?); stop it through that manager",
                        accepted.pid, status.pid
                    ),
                    retryable: false,
                });
            }
            // An authorized supervisor closing a connection unanswered as
            // its server shuts down: still stopping.
            Err(IpcError::Unauthorized(reason))
                if reason == tunnel_exit_node::supervisor_ipc::CLOSED_UNANSWERED => {}
            // Any other refusal of the socket is not a supervisor stopping.
            Err(error @ IpcError::Unauthorized(_)) => {
                return Err(not_retryable(CliError::from_ipc(error)));
            }
            // A slow or failed read of a supervisor mid-stop: keep waiting,
            // within the bound.
            Err(_) => {}
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(CliError {
                cause: Cause::DeadlineExceeded,
                message: format!(
                    "supervisor pid {} accepted the disconnect request but had not stopped \
                     within {} s; it is still stopping (its drain is bounded by the profile's \
                     rotation handshake timeout plus overlap). Running disconnect again sends \
                     a second stop request, which forces an immediate stop and abandons the \
                     drain",
                    accepted.pid,
                    timeout.as_secs()
                ),
                retryable: false,
            });
        }
        tokio::time::sleep(DISCONNECT_POLL).await;
    }
    let waited_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if json {
        print_ok_json(
            "disconnect",
            DisconnectResult {
                pid: accepted.pid,
                state: "stopped",
                state_at_request: accepted.state,
                waited_ms,
            },
        );
    } else {
        println!(
            "Supervisor pid={} stopped ({} ms; it was {}).",
            accepted.pid, waited_ms, accepted.state
        );
    }
    Ok(())
}

/// `tunnel-exit-node status`: read the running supervisor's redacted snapshot
/// through the profile's local IPC socket (M6-06). Read-only: it opens no
/// network connection, starts no tunnel and changes nothing.
async fn run_status(path: &Path, json: bool) -> Result<(), CliError> {
    let config = load_runtime_config(path)?;
    let status = tunnel_exit_node::supervisor_ipc::query_status(&config.supervisor_socket_path())
        .await
        .map_err(CliError::from_ipc)?;
    if json {
        print_ok_json("status", &status);
        return Ok(());
    }
    println!(
        "Supervisor: pid={} state={} sessions={}",
        status.pid, status.state, status.sessions
    );
    match &status.session {
        Some(session) => println!(
            "Session: {} epoch={} generation={} phase={} rotations={} streams={} queue_bytes={} owner={}",
            session.session_id.as_deref().unwrap_or("-"),
            session.epoch.unwrap_or_default(),
            session.active_generation.unwrap_or_default(),
            session.phase,
            session.rotations_completed,
            session.streams,
            session.queue_bytes,
            session.owner_id.as_deref().unwrap_or("-")
        ),
        None => println!("Session: none"),
    }
    if let Some(session) = &status.session {
        match &session.stream_cursors {
            None => println!("Stream cursors: not reported by this supervisor"),
            Some(report) => {
                println!(
                    "Stream cursors: {} reported, {} omitted of {}",
                    report.reported(),
                    report.omitted(),
                    report.total()
                );
                for stream in report.iter() {
                    for (direction, cursor) in [
                        ("connector_to_relay", stream.connector_to_relay),
                        ("relay_to_connector", stream.relay_to_connector),
                    ] {
                        println!(
                            "  stream={} direction={} emitted={} peer_acked={} received={} delivered={} fence={} drain_ack={}",
                            stream.stream_id,
                            direction,
                            cursor.last_emitted,
                            cursor.peer_acked,
                            cursor.recv_contiguous,
                            cursor.delivered_contiguous,
                            cursor_value(cursor.immutable_fence),
                            cursor_value(cursor.drain_ack),
                        );
                    }
                }
            }
        }
        match &session.open_refusals_sent {
            // A supervisor from before M7-C168 does not report the counts;
            // saying so keeps its silence from reading as "none sent".
            None => println!("OPEN refusals sent: not reported by this supervisor"),
            Some(sent) => {
                let sent: Vec<String> = sent
                    .0
                    .iter()
                    .filter(|(_, count)| *count > 0)
                    .map(|(code, count)| format!("{code}={count}"))
                    .collect();
                if !sent.is_empty() {
                    println!("OPEN refusals sent: {}", sent.join(" "));
                }
            }
        }
    }
    if let Some(code) = &status.last_error_code {
        println!("Last session end: {code}");
    }
    Ok(())
}

fn cursor_value(value: Option<u64>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

async fn run_doctor(path: PathBuf, json: bool) -> ExitCode {
    let supervisor_ipc = doctor_supervisor_ipc(&path).await;
    let inspection = doctor::inspect(&path, SystemTime::now(), supervisor_ipc);
    if json {
        println!(
            "{}",
            serde_json::to_string(&inspection.output).expect("doctor diagnostics serialize")
        );
    } else if inspection.output.ok {
        println!("Local configuration, credential key match, permissions, and expiry are healthy.");
        let ipc = &inspection.output.result.supervisor_ipc;
        println!("Supervisor IPC: {} ({})", ipc.status, ipc.code);
    } else if let Some(error) = &inspection.output.error {
        eprintln!("tunnel-exit-node doctor: {}", error.message);
    } else {
        eprintln!("tunnel-exit-node doctor: local checks failed");
    }
    ExitCode::from(inspection.exit_code)
}

/// The doctor's supervisor IPC check (M6-06): read the profile's supervisor
/// socket the way `status` does and report only a status and a closed code.
/// A supervisor that is simply not running is `not_running`, not a failure:
/// `doctor` is also run before the first `connect`.
async fn doctor_supervisor_ipc(path: &Path) -> doctor::CapabilityCheck {
    let Ok(config) = ConnectConfig::load(path) else {
        return doctor::CapabilityCheck {
            status: "not_run",
            code: "SUPERVISOR_IPC_NOT_RUN",
        };
    };
    let config = config.resolve_relative_to(path.parent().unwrap_or_else(|| Path::new(".")));
    match tunnel_exit_node::supervisor_ipc::query_status(&config.supervisor_socket_path()).await {
        Ok(_) => doctor::CapabilityCheck {
            status: "ok",
            code: "SUPERVISOR_IPC_OK",
        },
        Err(tunnel_exit_node::supervisor_ipc::IpcError::Absent) => doctor::CapabilityCheck {
            status: "not_running",
            code: "SUPERVISOR_ABSENT",
        },
        Err(tunnel_exit_node::supervisor_ipc::IpcError::Unsupported) => doctor::CapabilityCheck {
            status: "unsupported",
            code: "IPC_UNSUPPORTED",
        },
        Err(error) => doctor::CapabilityCheck {
            status: "failed",
            code: error.code(),
        },
    }
}

/// The process's stop requests, armed **before** anything else `connect`
/// does (task rows M6-C23 and M6-C27).
///
/// Before this, the only handler was a `tokio::signal::ctrl_c()` future
/// created inside the post-connect select loop. Until that line ran, SIGINT
/// kept the disposition the process inherited and SIGTERM always did: a
/// signal during the TLS/WebSocket handshake either killed the process with
/// no output (default disposition) or was ignored until the handshake
/// deadline reported `DEADLINE_EXCEEDED` (inherited `SIG_IGN`), and SIGTERM
/// killed it in every phase.
///
/// **Inherited `SIG_IGN` is overridden, deliberately.** Installing a handler
/// replaces whatever disposition the process inherited, so a `tunnel-exit-node`
/// started as a background job of a non-interactive shell (which sets SIGINT
/// and SIGQUIT to ignored) now stops on SIGINT too. The reasons, and the
/// alternative that was rejected, are in `docs/runtime.md` ("Stopping
/// `connect` and `serve`"); in short, a stop request that is silently ignored for ten
/// seconds and then reported as a deadline is the defect M6-C27 recorded, and
/// a process that must survive a terminal's Ctrl-C belongs in its own session
/// or under a service manager, not behind an inherited disposition. SIGHUP is
/// **not** handled, so `nohup` keeps working.
struct StopSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(windows)]
    ctrl_c: tokio::signal::windows::CtrlC,
}

impl StopSignals {
    fn install() -> Result<Self, CliError> {
        let signal_error = |error: std::io::Error| CliError {
            cause: Cause::SignalError,
            message: format!("could not install the stop-signal handlers: {error}"),
            retryable: false,
        };
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt()).map_err(signal_error)?,
                terminate: signal(SignalKind::terminate()).map_err(signal_error)?,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                ctrl_c: tokio::signal::windows::ctrl_c().map_err(signal_error)?,
            })
        }
    }
}

/// The CLI's stop requests are the process's signals. The third spelling,
/// `tunnel-exit-node disconnect` on the supervisor socket (M0-03), is merged
/// in by the library loop, which owns that socket (task row E1-07).
impl supervisor::StopSource for StopSignals {
    /// Wait for the next stop request. Cancel-safe, so it can sit in a
    /// `select!` loop without losing a delivery.
    async fn recv(&mut self) -> Result<StopRequest, CliError> {
        let closed = || CliError {
            cause: Cause::SignalError,
            message: "the stop-signal stream closed".to_owned(),
            retryable: false,
        };
        #[cfg(unix)]
        {
            tokio::select! {
                received = self.interrupt.recv() => received.map(|()| StopRequest::Interrupt).ok_or_else(closed),
                received = self.terminate.recv() => received.map(|()| StopRequest::Terminate).ok_or_else(closed),
            }
        }
        #[cfg(windows)]
        {
            self.ctrl_c
                .recv()
                .await
                .map(|()| StopRequest::Interrupt)
                .ok_or_else(closed)
        }
    }
}

/// `--json` events of the reconnect loop. Identifiers, counters, durations
/// and the cause's code and bounded message only -- never payloads.
#[derive(Serialize)]
struct ReconnectEventLine<'a> {
    state: &'static str,
    /// The retry this event belongs to: 1 for the first after a failure.
    attempt: u32,
    /// Sessions that became ready in this process so far.
    sessions: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ready_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delay_ms: Option<u64>,
}

/// One `--json` event of the reconnect loop, carrying exactly the fields its
/// kind prints. It serialises as the flat [`ReconnectEventLine`].
#[derive(Clone, Copy, Debug)]
enum ReconnectEvent<'a> {
    /// A session (or a connect attempt) ended and will be retried.
    Disconnected {
        attempt: u32,
        sessions: u64,
        session_id: Option<&'a str>,
        ready_ms: Option<u64>,
        code: &'static str,
        message: &'a str,
    },
    /// The supervisor is waiting `delay_ms` before retry `attempt`.
    Backoff {
        attempt: u32,
        sessions: u64,
        code: &'static str,
        delay_ms: u64,
    },
    /// The wait ended and retry `attempt` is starting.
    Reconnecting { attempt: u32, sessions: u64 },
    /// Retry `attempt` produced a ready session.
    Reconnected {
        attempt: u32,
        sessions: u64,
        session_id: Option<&'a str>,
    },
}

impl<'a> ReconnectEvent<'a> {
    fn line(self) -> ReconnectEventLine<'a> {
        match self {
            Self::Disconnected {
                attempt,
                sessions,
                session_id,
                ready_ms,
                code,
                message,
            } => ReconnectEventLine {
                state: "disconnected",
                attempt,
                sessions,
                session_id,
                ready_ms,
                code: Some(code),
                message: Some(message),
                delay_ms: None,
            },
            Self::Backoff {
                attempt,
                sessions,
                code,
                delay_ms,
            } => ReconnectEventLine {
                state: "backoff",
                attempt,
                sessions,
                session_id: None,
                ready_ms: None,
                code: Some(code),
                message: None,
                delay_ms: Some(delay_ms),
            },
            Self::Reconnecting { attempt, sessions } => ReconnectEventLine {
                state: "reconnecting",
                attempt,
                sessions,
                session_id: None,
                ready_ms: None,
                code: None,
                message: None,
                delay_ms: None,
            },
            Self::Reconnected {
                attempt,
                sessions,
                session_id,
            } => ReconnectEventLine {
                state: "reconnected",
                attempt,
                sessions,
                session_id,
                ready_ms: None,
                code: None,
                message: None,
                delay_ms: None,
            },
        }
    }
}

impl Serialize for ReconnectEvent<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.line().serialize(serializer)
    }
}

/// `tunnel-exit-node connect`: the library's supervisor loop
/// (`tunnel_exit_node::supervisor::run`) with this process's signals as its
/// stop requests and stdout/stderr as its observer. Everything else -- the
/// profile lock and socket, credential pinning (M0-07), reconnect and
/// backoff (M6-C23) -- is the loop's, shared with embedding hosts (E1-07).
async fn run_connect(
    path: PathBuf,
    json: bool,
    no_reconnect: bool,
    first_ready: Option<Arc<AtomicBool>>,
) -> Result<(), CliError> {
    // First, before any file is read or socket opened: from here on a stop
    // request in any phase reaches the orderly path below instead of the
    // inherited disposition.
    let stop = StopSignals::install()?;
    let config = load_runtime_config(&path)?;
    if config.limits.http_window_large_pool
        && let Some(warning) = tunnel_protocol::tcp_ceiling::warning("tunnel-exit-node")
    {
        eprintln!("{warning}");
    }
    if let Some(warning) = tunnel_protocol::congestion::tcp_warning(
        "tunnel-exit-node",
        config.connection.tcp_congestion,
    ) {
        eprintln!("{warning}");
    }
    // This process has no log subscriber, so the library's lines about this
    // setting would be lost.
    let tcp_start = config.connection.tcp_start();
    if tcp_start.is_on() {
        eprintln!("tunnel-exit-node: tcp_slow_start=until-loss is on for long device links");
    } else if tcp_start.is_configured() {
        eprintln!(
            "tunnel-exit-node: warning: tcp_slow_start=until-loss cannot work on this system; device sockets are left alone"
        );
    }
    connect_profile(config, json, no_reconnect, stop, first_ready).await
}

async fn connect_profile(
    config: ConnectConfig,
    json: bool,
    no_reconnect: bool,
    mut stop: StopSignals,
    first_ready: Option<Arc<AtomicBool>>,
) -> Result<(), CliError> {
    let options = SupervisorOptions {
        config,
        reconnect: !no_reconnect,
        // M5 Lane B: the device opts in through the environment; the library
        // takes the answer as an option and never reads it itself.
        cua_opt_in: env::var(tunnel_exit_node::CUA_OPT_IN_ENV).is_ok_and(|value| value == "1"),
        ipc: SupervisorIpcMode::ProfileLockAndSocket,
        // A signal before a session is ready, or between sessions, is
        // `CANCELLED` and exit 130, as published.
        offline_stop: OfflineStop::Cancelled,
        // A `connect` restarted right after its predecessor was killed (a
        // service manager's restart, a reboot) meets that predecessor's
        // owner lease for up to about 30 s. Retried for the first 60 s;
        // after that `OWNER_BUSY` is exit 7, as published.
        owner_busy_startup_grace: true,
        // Nothing in the CLI asks for an early retry.
        reconnect_now: supervisor::ReconnectNow::default(),
        // The classification and the codes this command has published: an
        // unvalidated relay certificate is `CREDENTIAL_ERROR`, exit 3.
        resilience: supervisor::Resilience::Published,
    };
    let mut output = ConnectOutput { json, first_ready };
    box_command(|| supervisor::run(options, &mut stop, &mut output)).await
}

/// `connect`'s output: each supervisor event as the line(s) this command
/// has always printed for it, on the stream it has always used. `--json`
/// prints one diagnostic object per event on stdout; plain mode prints the
/// operator's lines and stays silent about status snapshots and the
/// individual reconnect steps.
struct ConnectOutput {
    json: bool,
    first_ready: Option<Arc<AtomicBool>>,
}

impl supervisor::Observer for ConnectOutput {
    fn event(&mut self, event: supervisor::Event<'_>) {
        use supervisor::Event;
        let json = self.json;
        match event {
            Event::RenewalRecovered { recovery } => {
                eprintln!(
                    "tunnel-exit-node: resolved an interrupted credential renewal ({recovery})"
                );
            }
            Event::IpcUnavailable { code, message } => {
                eprintln!(
                    "tunnel-exit-node: warning: supervisor status IPC unavailable ({code}): {message}; \
                     `status` will report no supervisor"
                );
            }
            Event::Ready {
                session_id,
                epoch,
                generation,
                failure_policy,
            } => {
                if let Some(first_ready) = &self.first_ready {
                    first_ready.store(true, Ordering::Release);
                }
                if json {
                    print_ok_json(
                        "connect",
                        ConnectResult {
                            state: "ready",
                            session_id: Some(session_id),
                            epoch: Some(epoch),
                            generation: Some(generation),
                            failure_policy,
                            signal: None,
                        },
                    );
                } else {
                    println!(
                        "Connected: session={session_id} epoch={epoch} generation={generation}"
                    );
                }
            }
            Event::Status(status) => {
                if json {
                    print_connect_status(status);
                }
            }
            Event::Disconnected {
                attempt,
                sessions,
                session_id,
                ready_ms,
                code,
                message,
            } => {
                if json {
                    print_ok_json(
                        "connect",
                        ReconnectEvent::Disconnected {
                            attempt,
                            sessions,
                            session_id,
                            ready_ms,
                            code,
                            message,
                        },
                    );
                }
            }
            Event::Backoff {
                attempt,
                sessions,
                code,
                message,
                delay_ms,
            } => {
                if json {
                    print_ok_json(
                        "connect",
                        ReconnectEvent::Backoff {
                            attempt,
                            sessions,
                            code,
                            delay_ms,
                        },
                    );
                } else {
                    eprintln!(
                        "tunnel-exit-node: session ended ({code}: {message}); reconnecting in {delay_ms} ms (attempt {attempt})"
                    );
                }
            }
            Event::Reconnecting { attempt, sessions } => {
                if json {
                    print_ok_json(
                        "connect",
                        ReconnectEvent::Reconnecting { attempt, sessions },
                    );
                }
            }
            Event::Reconnected {
                attempt,
                sessions,
                session_id,
            } => {
                if json {
                    print_ok_json(
                        "connect",
                        ReconnectEvent::Reconnected {
                            attempt,
                            sessions,
                            session_id,
                        },
                    );
                }
            }
            Event::ChildrenUnreaped { unreaped, bound_ms } => {
                report_unreaped(json, unreaped, bound_ms);
            }
            Event::Stopped {
                failure_policy,
                request,
            } => {
                if json {
                    print_ok_json(
                        "connect",
                        ConnectResult {
                            state: "stopped",
                            session_id: None,
                            epoch: None,
                            generation: None,
                            failure_policy,
                            signal: Some(request.name()),
                        },
                    );
                } else {
                    println!("Stopped.");
                }
            }
        }
    }
}

/// The event for supervised MCP children still unreaped when the reap wait's
/// bound ran out (M6-C23 review): the process goes on -- to exit, or to back
/// off and reconnect -- and the sentinel, if installed, is what ends them.
#[derive(Serialize)]
struct UnreapedEvent {
    state: &'static str,
    unreaped: u64,
    bound_ms: u64,
}

fn report_unreaped(json: bool, unreaped: u64, bound_ms: u64) {
    if json {
        print_ok_json(
            "connect",
            UnreapedEvent {
                state: "children_unreaped",
                unreaped,
                bound_ms,
            },
        );
    } else {
        eprintln!(
            "tunnel-exit-node: {unreaped} supervised MCP child process(es) not reaped within {bound_ms} ms; continuing"
        );
    }
}

fn print_connect_status(status: &tunnel_exit_node::ConnectionStatus) {
    print_ok_json("connect-status", connect_status_result(status));
}

fn connect_status_result(status: &tunnel_exit_node::ConnectionStatus) -> ConnectStatusResult {
    ConnectStatusResult {
        state: "status",
        phase: status.phase.clone(),
        session_id: status.session_id.clone(),
        epoch: status.epoch,
        generation: status.active_generation,
        active_connection_id: status.active_connection_id.clone(),
        rotations_completed: status.rotations_completed,
        recoveries_completed: status.recoveries_completed,
        late_candidate_readiness_ignored: status.late_candidate_readiness_ignored,
        unneeded_resets: status.unneeded_resets,
        candidate_warm: status.candidate_warm,
        control_queue: status.control_queue,
        http_body_zstd: status.http_body_zstd,
        tcp_start: status.tcp_start,
        recovery_attempt: status.recovery_attempt,
        recovery_attempt_started_at_ms: status.recovery_attempt_started_at_ms,
        recovery_attempt_deadline_ms: status.recovery_attempt_deadline_ms,
        recovery_episode_deadline_ms: status.recovery_episode_deadline_ms,
        recovery_closed_connection_ids: status.recovery_closed_connection_ids.clone(),
        recovery_reset_reason: status.recovery_reset_reason,
        recovery_old_generation: status.recovery_old_generation,
        recovery_old_connection_id: status.recovery_old_connection_id.clone(),
        recovery_successor_generation: status.recovery_successor_generation,
        recovery_successor_connection_id: status.recovery_successor_connection_id.clone(),
        control_local_addr: status.control_local_addr.map(|value| value.to_string()),
        active_local_addr: status.active_local_addr.map(|value| value.to_string()),
        candidate_local_addr: status.candidate_local_addr.map(|value| value.to_string()),
        drain_fences: status.drain_fences,
        drain_acks: status.drain_acks,
        open_refusals_sent: OpenRefusalCountsJson(status.open_refusals_sent),
    }
}

fn diagnostic_command(command: &Command) -> Option<&'static str> {
    match command {
        Command::CheckRuntimeConfig { json: true, .. } => Some("config check"),
        Command::Connect { json: true, .. } => Some("connect"),
        Command::Status { json: true, .. } => Some("status"),
        Command::Disconnect { json: true, .. } => Some("disconnect"),
        Command::RenewCredentials { json: true, .. } => Some("credentials renew"),
        _ => None,
    }
}

fn load_runtime_config(path: &Path) -> Result<ConnectConfig, CliError> {
    let config = ConnectConfig::load(path).map_err(|error| CliError {
        cause: Cause::ConfigError,
        message: error.to_string(),
        retryable: false,
    })?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let config = config.resolve_relative_to(base);
    config.validate().map_err(|error| CliError {
        cause: Cause::ConfigError,
        message: error.to_string(),
        retryable: false,
    })?;
    Ok(config)
}

fn resolve_cli_path(config_path: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(path)
    }
}

fn parse_command(args: &[OsString]) -> Result<Command, CliError> {
    if args.is_empty() {
        return Ok(Command::Help);
    }
    let command = args[0]
        .to_str()
        .ok_or_else(|| CliError::usage("arguments must be valid UTF-8"))?;
    match command {
        "--help" | "-h" => Ok(Command::Help),
        "--version" | "-V" => Ok(Command::Version),
        // `--help`/`-h` after a subcommand is a request for help, not an
        // invalid invocation (demo-readiness defect D6: `connect --help`
        // exited 2). It prints the one usage text every subcommand shares
        // and exits 0, wherever the flag sits among the subcommand's
        // arguments -- except as the value of a flag that takes a PATH.
        "config" | "connect" | "connector" | "credentials" | "doctor" | "disconnect" | "demo"
        | "join" | "leave" | "allow" | "forward" | "apps" | "direct"
            if asks_for_help(&args[1..]) =>
        {
            Ok(Command::Help)
        }
        "config" => parse_config_command(args),
        "connect" => parse_connect_command(args),
        "connector" => connector_command::parse(&args[1..]).map(Command::Connector),
        "apps" => apps_command::parse(&args[1..]).map(Command::Apps),
        "join" | "leave" => join_command::parse(command, &args[1..]).map(Command::Join),
        "direct" => direct_command::parse(&args[1..]).map(Command::Direct),
        "allow" => allow_command::parse(&args[1..]).map(Command::Allow),
        "forward" => forward_command::parse(&args[1..]).map(Command::Forward),
        #[cfg(unix)]
        "demo" => demo_enroll::parse(&args[1..]).map(Command::Demo),
        #[cfg(not(unix))]
        "demo" => Err(CliError::usage("demo enrollment requires macOS or Linux")),
        "credentials" => parse_credentials_command(args),
        "doctor" => {
            let (path, json) = parse_path_and_json(&args[1..], "doctor")?;
            Ok(Command::Doctor { path, json })
        }
        "status" => {
            let (path, json) = parse_path_and_json(&args[1..], "status")?;
            Ok(Command::Status { path, json })
        }
        "disconnect" => parse_disconnect_command(args),
        _ => Err(CliError::usage("unknown command")),
    }
}

/// Flags whose next argument is a value, so a `--help` there is a value.
const VALUE_FLAGS: &[&str] = &[
    "--config",
    "--csr-out",
    "--certificate",
    "--server-ca",
    "--timeout",
    "--server",
    "--out",
    "--profile",
    "--key-policy",
];

/// `disconnect`'s default wait, `docs/runtime.md`'s `--timeout 30s`.
const DISCONNECT_DEFAULT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// The longest `disconnect --timeout` accepted.
const DISCONNECT_MAX_TIMEOUT_SECONDS: u64 = 3600;

fn parse_disconnect_command(args: &[OsString]) -> Result<Command, CliError> {
    // `--timeout SECONDS` (a trailing `s` is accepted, as in `30s`) is
    // `disconnect`'s own flag; the rest is the shared grammar.
    let mut timeout = DISCONNECT_DEFAULT_TIMEOUT;
    let mut rest = Vec::new();
    let mut index = 1;
    while index < args.len() {
        if args[index].to_str() == Some("--timeout") {
            let value = args
                .get(index + 1)
                .and_then(|value| value.to_str())
                .ok_or_else(|| CliError::usage("disconnect: --timeout requires SECONDS"))?;
            let seconds = value
                .strip_suffix('s')
                .unwrap_or(value)
                .parse::<u64>()
                .ok()
                .filter(|seconds| (1..=DISCONNECT_MAX_TIMEOUT_SECONDS).contains(seconds))
                .ok_or_else(|| {
                    CliError::usage(format!(
                        "disconnect: --timeout takes whole seconds from 1 to \
                         {DISCONNECT_MAX_TIMEOUT_SECONDS}"
                    ))
                })?;
            timeout = std::time::Duration::from_secs(seconds);
            index += 2;
        } else {
            rest.push(args[index].clone());
            index += 1;
        }
    }
    let (path, json) = parse_path_and_json(&rest, "disconnect")?;
    Ok(Command::Disconnect {
        path,
        json,
        timeout,
    })
}

/// Whether a subcommand's arguments ask for help: a `--help` or `-h` in a
/// flag position (not the value of one of [`VALUE_FLAGS`]).
fn asks_for_help(args: &[OsString]) -> bool {
    let mut index = 0;
    while index < args.len() {
        match args[index].to_str() {
            Some("--help" | "-h") => return true,
            Some(flag) if VALUE_FLAGS.contains(&flag) => index += 2,
            _ => index += 1,
        }
    }
    false
}

fn parse_config_command(args: &[OsString]) -> Result<Command, CliError> {
    if args.get(1).and_then(|value| value.to_str()) != Some("check") {
        return Err(CliError::usage(
            "usage: tunnel-exit-node config check --config PATH [--json]",
        ));
    }
    let (path, json) = parse_path_and_json(&args[2..], "config check")?;
    Ok(Command::CheckRuntimeConfig { path, json })
}

fn parse_connect_command(args: &[OsString]) -> Result<Command, CliError> {
    // `--no-reconnect` is `connect`'s own flag; the rest is the shared
    // `--config PATH [--json]` grammar.
    let mut no_reconnect = false;
    let rest: Vec<OsString> = args[1..]
        .iter()
        .filter(|arg| {
            let flag = arg.to_str() == Some("--no-reconnect");
            no_reconnect |= flag;
            !flag
        })
        .cloned()
        .collect();
    let (path, json) = parse_path_and_json(&rest, "connect")?;
    Ok(Command::Connect {
        path,
        json,
        no_reconnect,
    })
}

fn parse_path_and_json(args: &[OsString], command: &str) -> Result<(PathBuf, bool), CliError> {
    let mut path = None;
    let mut json = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].to_str() {
            Some("--config") => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| CliError::usage(format!("{command}: --config requires PATH")))?;
                path = Some(PathBuf::from(value));
            }
            Some("--json") => json = true,
            _ => {
                return Err(CliError::usage(format!(
                    "usage: tunnel-exit-node {command} --config PATH [--json]{}",
                    if command == "connect" {
                        " [--no-reconnect]"
                    } else {
                        ""
                    }
                )));
            }
        }
        index += 1;
    }
    path.map(|path| (path, json))
        .ok_or_else(|| CliError::usage(format!("{command}: --config is required")))
}

fn parse_credentials_command(args: &[OsString]) -> Result<Command, CliError> {
    let subcommand = args
        .get(1)
        .ok_or_else(|| CliError::usage("credentials requires create, import or renew"))?;
    match subcommand.to_str() {
        Some("create") => {
            let (config, csr_out) = parse_required_paths(&args[2..], &["--config", "--csr-out"])?;
            Ok(Command::CreateCredentials { config, csr_out })
        }
        Some("import") => {
            let values =
                parse_named_paths(&args[2..], &["--config", "--certificate", "--server-ca"])?;
            Ok(Command::ImportCredentials {
                config: values[0].clone(),
                certificate: values[1].clone(),
                server_ca: values[2].clone(),
            })
        }
        Some("renew") => parse_renew_command(&args[2..]),
        _ => Err(CliError::usage(
            "credentials requires create, import or renew",
        )),
    }
}

/// `credentials renew --config PATH (--csr-out PATH [--discard-pending] |
/// --certificate PATH) [--json]` (M0-07). Exactly one step per invocation.
fn parse_renew_command(args: &[OsString]) -> Result<Command, CliError> {
    let mut config = None;
    let mut csr_out = None;
    let mut certificate = None;
    let mut discard_pending = false;
    let mut json = false;
    let mut index = 0;
    while index < args.len() {
        let Some(flag) = args[index].to_str() else {
            return Err(CliError::usage("arguments must be valid UTF-8"));
        };
        index += 1;
        let slot = match flag {
            "--json" if !json => {
                json = true;
                continue;
            }
            "--discard-pending" if !discard_pending => {
                discard_pending = true;
                continue;
            }
            "--config" => &mut config,
            "--csr-out" => &mut csr_out,
            "--certificate" => &mut certificate,
            _ => {
                return Err(CliError::usage(format!(
                    "credentials renew: unknown or repeated option {flag}"
                )));
            }
        };
        if slot.is_some() {
            return Err(CliError::usage(format!(
                "credentials renew: {flag} given twice"
            )));
        }
        let value = args
            .get(index)
            .ok_or_else(|| CliError::usage(format!("{flag} requires PATH")))?;
        *slot = Some(PathBuf::from(value));
        index += 1;
    }
    let config =
        config.ok_or_else(|| CliError::usage("credentials renew: --config is required"))?;
    let step = match (csr_out, certificate) {
        (Some(csr_out), None) => RenewStep::Request {
            csr_out,
            discard_pending,
        },
        (None, Some(certificate)) if !discard_pending => RenewStep::Complete { certificate },
        (None, Some(_)) => {
            return Err(CliError::usage(
                "credentials renew: --discard-pending applies only with --csr-out",
            ));
        }
        _ => {
            return Err(CliError::usage(
                "credentials renew requires exactly one of --csr-out PATH (request) or \
                 --certificate PATH (complete)",
            ));
        }
    };
    Ok(Command::RenewCredentials { config, step, json })
}

fn parse_required_paths(
    args: &[OsString],
    flags: &[&str; 2],
) -> Result<(PathBuf, PathBuf), CliError> {
    let values = parse_named_paths(args, flags)?;
    Ok((values[0].clone(), values[1].clone()))
}

fn parse_named_paths<const N: usize>(
    args: &[OsString],
    flags: &[&str; N],
) -> Result<Vec<PathBuf>, CliError> {
    let mut values = vec![None; N];
    let mut index = 0;
    while index < args.len() {
        let Some(flag) = args[index].to_str() else {
            return Err(CliError::usage("arguments must be valid UTF-8"));
        };
        let Some(position) = flags.iter().position(|candidate| *candidate == flag) else {
            return Err(CliError::usage("unknown credentials option"));
        };
        index += 1;
        let value = args
            .get(index)
            .ok_or_else(|| CliError::usage(format!("{flag} requires PATH")))?;
        values[position] = Some(PathBuf::from(value));
        index += 1;
    }
    values
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            value.ok_or_else(|| CliError::usage(format!("{} requires PATH", flags[index])))
        })
        .collect()
}

fn print_ok_json<T: Serialize>(command: &str, result: T) {
    let diagnostic = Diagnostic {
        schema_version: DIAGNOSTICS_SCHEMA_VERSION,
        command,
        ok: true,
        result: Some(result),
        error: None,
    };
    println!(
        "{}",
        serde_json::to_string(&diagnostic).expect("diagnostics serialize")
    );
}

fn print_error_json(command: &str, error: &CliError) {
    let diagnostic = Diagnostic::<serde_json::Value> {
        schema_version: DIAGNOSTICS_SCHEMA_VERSION,
        command,
        ok: false,
        result: None,
        error: Some(DiagnosticError {
            code: error.code(),
            message: &error.message,
            retryable: error.retryable,
        }),
    };
    println!(
        "{}",
        serde_json::to_string(&diagnostic).expect("diagnostics serialize")
    );
}

fn usage() -> String {
    let (demo_commands, demo_help) = if cfg!(unix) {
        (
            "  tunnel-exit-node demo enroll --server HTTPS_ORIGIN --out NEW_DIR [--key-policy POLICY] [--enroll-only]\n\
  tunnel-exit-node demo resume --profile DIR\n",
            "demo runs on macOS and Linux. Enter the invitation at the private prompt.\n\
POLICY is prefer-hardware (default), require-hardware, or software.\n\n",
        )
    } else {
        ("", "")
    };
    format!(
        "tunnel-exit-node — Agent Uplink exit node\n\n\
Usage:\n\
  tunnel-exit-node --help | --version\n\
  tunnel-exit-node join https://SERVER --to LOOPBACK --name NAME [--access WHO] [--webhooks BELOW] [--sealed SEALED]\n\
  tunnel-exit-node join https://SERVER --to LOOPBACK --name NAME --direct LISTEN [--direct-from FROM] [--direct-at PLACES]\n\
  tunnel-exit-node leave https://SERVER --name NAME\n\
  tunnel-exit-node allow [--remove] RULE\n\
  tunnel-exit-node forward ADDRESS --to TARGET [--listen PORT] [--udp]\n\
  tunnel-exit-node forward ADDRESS --to TARGET [--stdio] [--connect-to RELAY]\n\
  tunnel-exit-node forward ADDRESS --print-token\n\
  tunnel-exit-node forward ADDRESS --sign-out\n\
  tunnel-exit-node direct LISTEN --to LOOPBACK --name NAME [--from FROM] [--at PLACES]\n\
  tunnel-exit-node apps invite https://SERVER --name NAME\n\
  tunnel-exit-node apps list https://SERVER --name NAME\n\
  tunnel-exit-node apps remove ID https://SERVER --name NAME\n\
  tunnel-exit-node config check --config PATH [--json]\n\
  tunnel-exit-node doctor --config PATH [--json]\n\
  tunnel-exit-node status --config PATH [--json]\n\
  tunnel-exit-node disconnect --config PATH [--json] [--timeout SECONDS]\n\
  tunnel-exit-node connect --config PATH [--json] [--no-reconnect]\n\
  tunnel-exit-node connector [--stop-on-stdin-close]\n\
  tunnel-exit-node connector --version\n\
{demo_commands}  tunnel-exit-node credentials create --config PATH --csr-out PATH\n\
  tunnel-exit-node credentials import --config PATH --certificate PATH --server-ca PATH\n\
  tunnel-exit-node credentials renew --config PATH --csr-out PATH [--discard-pending] [--json]\n\
  tunnel-exit-node credentials renew --config PATH --certificate PATH [--json]\n\n\
{demo_help}join gives a service on this machine an address at a server you can sign\n\
in to. It shows a code that you approve in a browser, then serves until it is\n\
stopped; the same command starts it again. leave ends the address. LOOPBACK is\n\
where the service listens, such as 127.0.0.1:3000. By default only you can open\n\
it. With --access members everyone who may sign in to the server can, and with\n\
--access service anyone can. Anyone can send to paths below BELOW, such as\n\
/hooks, and those requests wait while this machine is away.\n\n\
direct takes encrypted connections of your own apps on this machine's network\n\
and needs no server. With join and --sealed, --direct does it beside the\n\
server's way. LISTEN is an address of this machine and a port, such as\n\
0.0.0.0:7443. Only addresses that look near can connect, unless FROM is\n\
anywhere. On a cafe's or a hotel's Wi-Fi all strangers there look near. They\n\
can't get in or read anything, but they can try. So for a computer that travels\n\
take its Tailscale address, or leave this off. PLACES are more addresses that\n\
lead here, with commas between. For apps invite, list and remove, leave out the\n\
server. This is an experiment.\n\n\
allow says what you may open through this machine from elsewhere, which is\n\
nothing until then. A RULE such as tcp:5900 is VNC on this machine, and\n\
tcp:10.0.0.5:22 is another machine that this one reaches. Without a RULE it\n\
shows them all. forward runs on the computer you sit at: it signs you in and\n\
opens a port there that leads to TARGET, such as localhost:5900, through the\n\
machine whose ADDRESS is https://NAME--SERVER. --stdio is for ssh -o\n\
ProxyCommand. --connect-to uses HTTP CONNECT at a relay's own listener, given\n\
as a port or HOST:PORT.\n\n\
connect holds one mTLS control socket and one mTLS data socket and replaces\n\
the data socket on the profile's [rotation] interval. A transport failure\n\
ends the session; connect then starts a fresh one with bounded, jittered\n\
backoff, or exits at once with --no-reconnect.\n\n\
connector is for a program that starts the exit node itself. It reads\n\
RELAY_CONNECTOR_TOKEN and RELAY_CONNECTOR_STATE_DIR and writes JSON events."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_exit_node::ClientError;

    #[test]
    fn commands_start_inside_the_runtime_and_finish_after_yielding() {
        fn check<const N: usize>() {
            let status = run_async(
                || {
                    let handle = tokio::runtime::Handle::current();
                    let data = std::hint::black_box([7u8; N]);
                    async move {
                        handle
                            .spawn(async { tokio::task::yield_now().await })
                            .await
                            .unwrap();
                        assert!(data.iter().all(|byte| *byte == 7));
                        Ok(())
                    }
                },
                None,
            );
            assert_eq!(status, ExitCode::SUCCESS);
        }
        check::<1>();
        check::<8192>();
    }

    /// The reconnect loop's `--json` events, pinned as literal JSON.
    #[test]
    fn reconnect_events_json_is_pinned() {
        let line = |event: ReconnectEvent<'_>| serde_json::to_string(&event).expect("event");
        assert_eq!(
            line(ReconnectEvent::Disconnected {
                attempt: 2,
                sessions: 1,
                session_id: Some("session"),
                ready_ms: Some(15),
                code: "TRANSPORT_ERROR",
                message: "gone",
            }),
            concat!(
                r#"{"state":"disconnected","attempt":2,"sessions":1,"session_id":"session","#,
                r#""ready_ms":15,"code":"TRANSPORT_ERROR","message":"gone"}"#
            )
        );
        assert_eq!(
            line(ReconnectEvent::Disconnected {
                attempt: 1,
                sessions: 0,
                session_id: None,
                ready_ms: None,
                code: "TRANSPORT_ERROR",
                message: "refused",
            }),
            concat!(
                r#"{"state":"disconnected","attempt":1,"sessions":0,"#,
                r#""code":"TRANSPORT_ERROR","message":"refused"}"#
            )
        );
        assert_eq!(
            line(ReconnectEvent::Backoff {
                attempt: 2,
                sessions: 1,
                code: "TRANSPORT_ERROR",
                delay_ms: 250,
            }),
            r#"{"state":"backoff","attempt":2,"sessions":1,"code":"TRANSPORT_ERROR","delay_ms":250}"#
        );
        assert_eq!(
            line(ReconnectEvent::Reconnecting {
                attempt: 2,
                sessions: 1,
            }),
            r#"{"state":"reconnecting","attempt":2,"sessions":1}"#
        );
        assert_eq!(
            line(ReconnectEvent::Reconnected {
                attempt: 2,
                sessions: 2,
                session_id: Some("session"),
            }),
            r#"{"state":"reconnected","attempt":2,"sessions":2,"session_id":"session"}"#
        );
        assert_eq!(
            line(ReconnectEvent::Reconnected {
                attempt: 2,
                sessions: 2,
                session_id: None,
            }),
            r#"{"state":"reconnected","attempt":2,"sessions":2}"#
        );
    }

    /// M7-C167: `connect-status` reports the OPEN refusals the session sent,
    /// one counter per fixed code, every code always present, and nothing
    /// else changes shape.  That a new count also emits a status event is
    /// the library's half since the supervisor loop moved there (E1-07):
    /// `supervisor::tests::m7c167_a_first_new_refusal_count_emits_a_status_event`.
    #[test]
    fn m7c167_connect_status_reports_open_refusals_by_fixed_code_with_a_stable_schema() {
        use tunnel_protocol::open_refusal;

        let mut status = tunnel_exit_node::ConnectionStatus {
            session_id: Some("session".to_owned()),
            control_local_addr: Some("127.0.0.1:1".parse().expect("address")),
            ..tunnel_exit_node::ConnectionStatus::default()
        };
        status
            .open_refusals_sent
            .record(open_refusal::CONNECTOR_DRAINING);

        let value = serde_json::to_value(connect_status_result(&status)).expect("serialize");
        let object = value.as_object().expect("result object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut expected = vec![
            "state",
            "phase",
            "session_id",
            "epoch",
            "generation",
            "active_connection_id",
            "rotations_completed",
            "recoveries_completed",
            "late_candidate_readiness_ignored",
            "unneeded_resets",
            "candidate_warm",
            "control_queue",
            "http_body_zstd",
            "recovery_attempt",
            "recovery_attempt_started_at_ms",
            "recovery_attempt_deadline_ms",
            "recovery_episode_deadline_ms",
            "recovery_closed_connection_ids",
            "recovery_reset_reason",
            "recovery_old_generation",
            "recovery_old_connection_id",
            "recovery_successor_generation",
            "recovery_successor_connection_id",
            "control_local_addr",
            "active_local_addr",
            "candidate_local_addr",
            "drain_fences",
            "drain_acks",
            "open_refusals_sent",
        ];
        expected.sort_unstable();
        assert_eq!(keys, expected, "connect-status result schema changed");
        // One more key, only with `connection.tcp_slow_start = "until-loss"`.
        let on = tunnel_exit_node::ConnectionStatus {
            tcp_start: Some(tunnel_exit_node::TcpStartCounts {
                reno: 2,
                ..Default::default()
            }),
            ..status.clone()
        };
        let on = serde_json::to_value(connect_status_result(&on)).expect("serialize");
        assert_eq!(on["tcp_start"]["reno"], 2);
        assert_eq!(on.as_object().map(|on| on.len()), Some(expected.len() + 1));

        let refusals = object
            .get("open_refusals_sent")
            .and_then(serde_json::Value::as_object)
            .expect("open_refusals_sent is an object");
        let mut codes: Vec<&str> = refusals.keys().map(String::as_str).collect();
        codes.sort_unstable();
        let mut fixed = open_refusal::CODES.to_vec();
        fixed.sort_unstable();
        assert_eq!(
            codes, fixed,
            "exactly the fixed code labels, zeros included"
        );
        for (code, count) in refusals {
            let expected = u64::from(code == "GOAWAY");
            assert_eq!(count.as_u64(), Some(expected), "{code}");
        }
        let text = value.to_string();
        for refusal in open_refusal::ALL {
            assert!(
                !text.contains(refusal.reason()) && !text.contains(refusal.category()),
                "connect-status carries no refusal reason: {text}"
            );
        }
    }

    #[test]
    fn doctor_parser_accepts_only_local_config_and_json_flags() {
        let command = parse_command(&[
            OsString::from("doctor"),
            OsString::from("--config"),
            OsString::from("profile.toml"),
            OsString::from("--json"),
        ])
        .expect("doctor command parses");
        assert!(matches!(
            command,
            Command::Doctor { path, json }
                if path == Path::new("profile.toml") && json
        ));
    }

    /// Every `Usage:` line of `--help` must agree with the parser it
    /// documents (M6-C26 item 4). The help said `doctor --config PATH --json`
    /// while the parser treats `--json` as optional, and nothing compared the
    /// two. Each line is parsed as written, with a placeholder for every
    /// `PATH`; then each bracketed flag is dropped and the line must still
    /// parse, and each unbracketed flag is dropped and the line must be
    /// refused. So a flag the help calls required is required, and one it
    /// calls optional is optional.
    #[test]
    fn every_help_usage_line_matches_the_parser() {
        let help = usage();
        let lines: Vec<&str> = help
            .lines()
            // The usage lines are the block between `Usage:` and the next
            // blank line; the title line also starts with the binary's name.
            .skip_while(|line| line.trim() != "Usage:")
            .skip(1)
            .take_while(|line| !line.trim().is_empty())
            .filter_map(|line| line.trim().strip_prefix("tunnel-exit-node "))
            .filter(|line| !line.starts_with("--help"))
            .collect();
        assert!(
            lines.len() >= 6,
            "parsed only {} usage lines from --help",
            lines.len()
        );
        let argv = |words: &[&str]| -> Vec<OsString> {
            words
                .iter()
                .map(|word| {
                    OsString::from(match *word {
                        "PATH" => "p.toml",
                        "SECONDS" => "30",
                        "POLICY" => "prefer-hardware",
                        "HTTPS_ORIGIN" => "https://demo.agentuplink.dev",
                        "NEW_DIR" | "DIR" => "new-profile",
                        "LOOPBACK" => "127.0.0.1:3000",
                        "NAME" => "app",
                        "WHO" => "members",
                        "BELOW" => "/hooks",
                        "RULE" => "tcp:5900",
                        "ADDRESS" => "https://app--home.example.com",
                        "TARGET" => "localhost:5900",
                        "PORT" => "5901",
                        "RELAY" => "relay.example.com:8445",
                        "SEALED" => "only",
                        "LISTEN" => "0.0.0.0:7443",
                        "FROM" => "near",
                        "PLACES" => "home.example.com:7443",
                        _ => word,
                    })
                })
                .collect()
        };
        let mut optional_seen = 0;
        let mut required_seen = 0;
        for line in lines {
            let words: Vec<&str> = line.split_whitespace().collect();
            let full: Vec<&str> = words
                .iter()
                .map(|word| word.trim_start_matches('[').trim_end_matches(']'))
                .collect();
            let full: Vec<&str> = full.into_iter().filter(|word| !word.is_empty()).collect();
            parse_command(&argv(&full))
                .unwrap_or_else(|error| panic!("`{line}` as written: {}", error.message));
            for (index, word) in words.iter().enumerate() {
                let bare = word.trim_start_matches('[').trim_end_matches(']');
                // `connector` runs without `--version`, and says so above it.
                if !bare.starts_with("--") || index == 0 || line == "connector --version" {
                    continue;
                }
                // Drop the documented argument along with a value-taking flag.
                let takes_value = matches!(
                    words.get(index + 1).map(|next| next.trim_end_matches(']')),
                    Some(
                        "PATH"
                            | "SECONDS"
                            | "POLICY"
                            | "HTTPS_ORIGIN"
                            | "NEW_DIR"
                            | "DIR"
                            | "LOOPBACK"
                            | "NAME"
                            | "WHO"
                            | "BELOW"
                            | "TARGET"
                            | "PORT"
                            | "RELAY"
                            | "SEALED"
                            | "LISTEN"
                            | "FROM"
                            | "PLACES"
                    )
                );
                let without: Vec<&str> = full
                    .iter()
                    .enumerate()
                    .filter(|(position, _)| {
                        *position != index && !(takes_value && *position == index + 1)
                    })
                    .map(|(_, word)| *word)
                    .collect();
                let parsed = parse_command(&argv(&without));
                if word.starts_with('[') {
                    optional_seen += 1;
                    assert!(
                        parsed.is_ok(),
                        "`{line}` marks {bare} optional, and the parser refuses the line without it"
                    );
                } else {
                    required_seen += 1;
                    assert!(
                        parsed.is_err(),
                        "`{line}` shows {bare} as required, and the parser accepts the line without it"
                    );
                }
            }
        }
        assert!(optional_seen >= 3 && required_seen >= 6);
        // M2 rotation is delivered; the help must not describe it as a future
        // milestone.
        assert!(
            !help.contains("are M2"),
            "--help still calls rotation future work"
        );
    }

    #[test]
    fn network_doctor_is_rejected_without_touching_the_network() {
        let error = parse_command(&[
            OsString::from("doctor"),
            OsString::from("--config"),
            OsString::from("profile.toml"),
            OsString::from("--network"),
            OsString::from("--json"),
        ])
        .expect_err("network doctor is outside this slice");
        assert_eq!(error.code(), "INVALID_INVOCATION");
        assert_eq!(error.exit_code(), 2);
    }

    /// Pin the code and exit status of **every** `ClientError` variant.
    ///
    /// The test this replaces asserted the old string table mapped
    /// `"CREDENTIAL_EXPIRED"` to `3` and `"TRANSPORT_ERROR"` to `4`. It was
    /// green, and it proved nothing about this binary: `CREDENTIAL_EXPIRED`
    /// is a **doctor** code, computed in `doctor.rs` against its own exit
    /// constants, and no `ClientError` has ever produced it. The table entry
    /// it exercised was dead, so the test could not redden for the failure
    /// that was actually present — six live causes falling through to
    /// `_ => 1`. See the M5-C11 list in `docs/tasks.md`.
    ///
    /// Every case below therefore starts from a constructed `ClientError`,
    /// the value a real failure path hands the CLI, rather than from a code
    /// string the test chose itself.
    #[test]
    fn every_client_error_variant_maps_to_an_actionable_exit_code() {
        let cases: [(ClientError, &str, u8); 16] = [
            (
                ClientError::Config(tunnel_exit_node::RuntimeConfigError::Invalid("synthetic")),
                "INVALID_CONFIG",
                2,
            ),
            (
                ClientError::Credential(
                    tunnel_exit_node::credentials::CredentialError::KeyMismatch(
                        "synthetic".to_owned(),
                    ),
                ),
                "CREDENTIAL_ERROR",
                3,
            ),
            (ClientError::Invalid("synthetic"), "INVALID_INVOCATION", 2),
            (
                ClientError::Protocol("synthetic".to_owned()),
                "PROTOCOL_ERROR",
                1,
            ),
            (
                ClientError::Transport {
                    scope: "control",
                    detail: "synthetic".to_owned(),
                },
                "TRANSPORT_ERROR",
                4,
            ),
            (ClientError::OwnerBusy, "OWNER_BUSY", 7),
            (
                ClientError::TlsRefused("synthetic fixed reason"),
                "CREDENTIAL_ERROR",
                3,
            ),
            // Retryable, and never reported by `connect` under these names:
            // `Resilience::Published` folds them into `CREDENTIAL_ERROR`
            // (3) and `PROTOCOL_ERROR` (1), as published.
            (
                ClientError::RelayUntrusted("synthetic fixed reason"),
                "RELAY_UNTRUSTED",
                4,
            ),
            (
                ClientError::TlsVersionUnsupported,
                "TLS_VERSION_UNSUPPORTED",
                4,
            ),
            (
                ClientError::RetryAfter {
                    status: 429,
                    retry_after_ms: 1_000,
                },
                "TRANSPORT_ERROR",
                4,
            ),
            (ClientError::HandshakeTimeout, "DEADLINE_EXCEEDED", 5),
            (ClientError::AuthorizationExpired, "AUTHORIZATION_STALE", 4),
            (ClientError::QueueLimit, "RESOURCE_EXHAUSTED", 7),
            (ClientError::OpenRetentionFull, "RESOURCE_EXHAUSTED", 7),
            (ClientError::Cancelled, "CANCELLED", 130),
            // M6-C194: a relay listener at its connection limit is a
            // retryable transport failure, like a refused TCP connection.
            (
                ClientError::ConnectionLimit {
                    retry_after_ms: 1_000,
                },
                "TRANSPORT_ERROR",
                4,
            ),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (error, expected_code, expected_exit) in cases {
            let described = format!("{error:?}");
            let cli = CliError::from_client(error);
            assert_eq!(cli.code(), expected_code, "code for {described}");
            assert_eq!(cli.exit_code(), expected_exit, "exit code for {described}");
            seen.insert(expected_code);
        }
        // `SupervisorPanicked` is the fourteenth variant and is covered by
        // `only_protocol_and_supervisor_failures_exit_one` below, which also
        // states why it is one of the two that may stay at `1`.
        assert_eq!(
            CliError::from_client(ClientError::SupervisorPanicked).exit_code(),
            1,
            "a failed supervisor is genuinely internal"
        );
        assert_eq!(
            seen.len(),
            12,
            "twelve distinct codes across sixteen variants"
        );
    }

    /// The point of the change: causes that need different operator actions
    /// must not share an exit code, and `1` must mean "unexpected".
    ///
    /// Before this change all four of the values compared here were `1`, so
    /// every one of these assertions fails on the old mapping. That is the
    /// red half, and `scripts/m0-guard-exit-codes.py` reproduces it by
    /// restoring the fallback arm in the product body.
    #[test]
    fn causes_needing_different_actions_do_not_share_an_exit_code() {
        let owner_busy = CliError::from_client(ClientError::OwnerBusy).exit_code();
        let cancelled = CliError::from_client(ClientError::Cancelled).exit_code();
        let stale = CliError::from_client(ClientError::AuthorizationExpired).exit_code();
        let internal = CliError::from_client(ClientError::SupervisorPanicked).exit_code();

        assert_ne!(
            owner_busy, internal,
            "another connector holding the device is not an internal failure: \
             the operator stops that connector"
        );
        assert_ne!(
            cancelled, internal,
            "an interrupted session is not an internal failure: the operator \
             re-runs it"
        );
        assert_ne!(
            stale, internal,
            "a lapsed stream authorization window is not an internal failure: \
             the operator checks the data path and retries"
        );
        assert_ne!(
            owner_busy, cancelled,
            "a held owner slot and an interruption need different actions"
        );

        // …and the separations are the documented ones, not merely *some*
        // three different numbers. An `assert_ne!` triple is satisfied by any
        // distinct values, including nonsense ones, so pin the table too.
        assert_eq!(owner_busy, 7, "refused before dispatch");
        assert_eq!(cancelled, 130, "interrupted before orderly completion");
        assert_eq!(
            stale, 4,
            "a lapsed stream authorization window is transport class (M6-C39)"
        );
        assert_eq!(internal, 1, "unexpected internal failure");
    }

    /// `credentials renew` (M0-07): every renewal failure's code, status
    /// and retry flag, as `docs/runtime.md`'s table publishes them. A
    /// refused certificate is `credentials import`'s own class, `3`; the
    /// two pending-state refusals are `2`, fixed on the command line; a held
    /// lock is `7`, wait and retry.
    #[test]
    fn renewal_failures_map_to_the_published_table() {
        use tunnel_exit_node::credentials::CredentialError;
        use tunnel_exit_node::renewal::{RenewalError, SwapStep};
        let io = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let cases = [
            (
                RenewalError::Pending {
                    since_unix: Some(1),
                },
                "RENEWAL_PENDING",
                2,
                false,
            ),
            (RenewalError::NotPending, "RENEWAL_NOT_PENDING", 2, false),
            (RenewalError::Locked, "RENEWAL_LOCKED", 7, true),
            (
                RenewalError::Unsupported("layout"),
                "CONFIG_ERROR",
                2,
                false,
            ),
            (
                RenewalError::UnsupportedPlatform,
                "CREDENTIAL_ERROR",
                3,
                false,
            ),
            (
                RenewalError::NoCurrentCredential(CredentialError::KeyMismatch("x".into())),
                "CREDENTIAL_ERROR",
                3,
                false,
            ),
            (
                RenewalError::PendingKeyUnusable(CredentialError::InvalidPem("x".into())),
                "CREDENTIAL_ERROR",
                3,
                false,
            ),
            (RenewalError::CsrExists, "INVALID_INVOCATION", 2, false),
            (
                RenewalError::CsrOutputIsCredential,
                "INVALID_INVOCATION",
                2,
                false,
            ),
            (
                RenewalError::IssuedUnreadable(io()),
                "CREDENTIAL_ERROR",
                3,
                false,
            ),
            (
                RenewalError::Refused(CredentialError::KeyMismatch("x".into())),
                "CREDENTIAL_ERROR",
                3,
                false,
            ),
            (
                RenewalError::IssuerChanged("x"),
                "CREDENTIAL_ERROR",
                3,
                false,
            ),
            (
                RenewalError::UntrustedChain("x".into()),
                "CREDENTIAL_ERROR",
                3,
                false,
            ),
            (
                RenewalError::ServerTrust(CredentialError::InvalidPem("x".into())),
                "CREDENTIAL_ERROR",
                3,
                false,
            ),
            (
                RenewalError::Io {
                    step: "x",
                    error: io(),
                },
                "CREDENTIAL_ERROR",
                3,
                false,
            ),
            (
                RenewalError::Interrupted(SwapStep::KeyInstalled),
                "CREDENTIAL_ERROR",
                3,
                false,
            ),
        ];
        for (error, code, status, retryable) in cases {
            let cli = CliError::from_renewal(&error);
            assert_eq!(cli.code(), code, "{error:?}");
            assert_eq!(cli.exit_code(), status, "{error:?}");
            assert_eq!(cli.retryable, retryable, "{error:?}");
        }
    }

    /// Every status this binary can produce must be in the vocabulary the
    /// library publishes, because other crates classify against that.
    ///
    /// The production-cluster chaos gate buckets a connector's pre-readiness
    /// exit, and it used to hold its own copy of the list beside a comment
    /// naming `CliError::exit_code` as the source. Adding `7` and `130` here
    /// made that copy wrong, and nothing could have said so: a comment is
    /// not a link. The copy is gone, and this is the assertion that keeps
    /// the remaining one honest in the other direction — a cause mapped to
    /// an unpublished status fails here rather than at a release gate.
    /// Every `Cause`, in declaration order.
    ///
    /// **This list used to be able to fall behind the enum silently, and
    /// did** (task row M6-C131): its comment said a new variant "breaks the
    /// build" in `Cause::code` first, which is true and irrelevant -- the
    /// author then adds the arm there and nothing touches this list. Adding
    /// `SUPERVISOR_ABSENT` with exit `8` left the test green while `8` was
    /// missing from `CLI_DIAGNOSTIC_EXIT_CODES`. `cause_index` is an
    /// exhaustive match with no fallback arm into this array, and the test
    /// below requires the two to agree, so a new variant now fails to build
    /// until it is listed here.
    const ALL_CAUSES: [Cause; 24] = [
        Cause::InvalidInvocation,
        Cause::ConfigError,
        Cause::InvalidConfig,
        Cause::CredentialError,
        Cause::AuthorizationStale,
        Cause::TransportError,
        Cause::SessionClosed,
        Cause::DeadlineExceeded,
        Cause::OwnerBusy,
        Cause::ResourceExhausted,
        Cause::Cancelled,
        Cause::ProtocolError,
        Cause::SupervisorFailed,
        Cause::SignalError,
        Cause::SupervisorAbsent,
        Cause::SupervisorRunning,
        Cause::IpcUnauthorized,
        Cause::SupervisorLockFailed,
        Cause::RenewalPending,
        Cause::RenewalNotPending,
        Cause::RenewalLocked,
        Cause::RelayUntrusted,
        Cause::TlsVersionUnsupported,
        Cause::ProtocolUnsupported,
    ];

    fn cause_index(cause: Cause) -> usize {
        match cause {
            Cause::InvalidInvocation => 0,
            Cause::ConfigError => 1,
            Cause::InvalidConfig => 2,
            Cause::CredentialError => 3,
            Cause::AuthorizationStale => 4,
            Cause::TransportError => 5,
            Cause::SessionClosed => 6,
            Cause::DeadlineExceeded => 7,
            Cause::OwnerBusy => 8,
            Cause::ResourceExhausted => 9,
            Cause::Cancelled => 10,
            Cause::ProtocolError => 11,
            Cause::SupervisorFailed => 12,
            Cause::SignalError => 13,
            Cause::SupervisorAbsent => 14,
            Cause::SupervisorRunning => 15,
            Cause::IpcUnauthorized => 16,
            Cause::SupervisorLockFailed => 17,
            Cause::RenewalPending => 18,
            Cause::RenewalNotPending => 19,
            Cause::RenewalLocked => 20,
            Cause::RelayUntrusted => 21,
            Cause::TlsVersionUnsupported => 22,
            Cause::ProtocolUnsupported => 23,
        }
    }

    #[test]
    fn the_cause_list_is_every_cause_exactly_once() {
        for (index, cause) in ALL_CAUSES.iter().enumerate() {
            assert_eq!(
                cause_index(*cause),
                index,
                "{cause:?} is listed out of place"
            );
        }
    }

    #[test]
    fn every_exit_status_is_in_the_published_vocabulary() {
        let causes = ALL_CAUSES;
        for cause in causes {
            let status = cause.exit_code();
            assert!(
                tunnel_exit_node::CLI_DIAGNOSTIC_EXIT_CODES.contains(&status),
                "{cause:?} exits {status}, which is not in \
                 CLI_DIAGNOSTIC_EXIT_CODES; add it there and to the table in \
                 docs/runtime.md, or classify the cause differently"
            );
        }
        let codes: std::collections::BTreeSet<&str> =
            causes.iter().map(|cause| cause.code()).collect();
        // A refused version and a violation have shared a published code since
        // M6-C38, and only the retry tells them apart (M6-C895).
        assert_eq!(
            Cause::ProtocolUnsupported.code(),
            Cause::ProtocolError.code()
        );
        assert_eq!(
            codes.len(),
            causes.len() - 1,
            "every other cause publishes a distinct code"
        );
    }

    /// One of every `ClientError` variant, for tests that must sweep them.
    ///
    /// Hand-written, and it cannot fall behind silently: `Cause::from_client`
    /// is an exhaustive match, so a new variant breaks the build there before
    /// any test runs, and the sweeps below pin this list's length.
    fn every_client_error() -> Vec<ClientError> {
        vec![
            ClientError::Config(tunnel_exit_node::RuntimeConfigError::Invalid("s")),
            ClientError::Credential(tunnel_exit_node::credentials::CredentialError::KeyMismatch(
                "s".to_owned(),
            )),
            ClientError::Invalid("s"),
            ClientError::Protocol("s".to_owned()),
            ClientError::ProtocolUnsupported("s".to_owned()),
            ClientError::Transport {
                scope: "control",
                detail: "s".to_owned(),
            },
            ClientError::OwnerBusy,
            ClientError::HandshakeTimeout,
            ClientError::AuthorizationExpired,
            ClientError::QueueLimit,
            ClientError::OpenRetentionFull,
            ClientError::Cancelled,
            ClientError::SupervisorPanicked,
            ClientError::ConnectionLimit {
                retry_after_ms: 1_000,
            },
            ClientError::RelayUntrusted("s"),
            ClientError::TlsVersionUnsupported,
            ClientError::RetryAfter {
                status: 429,
                retry_after_ms: 1_000,
            },
        ]
    }

    /// The CLI and the library must publish the **same** diagnostic string
    /// for the same failure.
    ///
    /// `ClientError::code` is `pub` and still consumed by the library itself
    /// and by the production-cluster harness. `Cause::code` is a second,
    /// hand-maintained table of the same eleven strings, introduced by this
    /// row: before it, the CLI called `error.code()` and there was one table.
    /// Two tables with no assertion between them is precisely the pattern
    /// this row removed from the chaos gate one crate over -- a copy beside
    /// a comment -- and it would drift the same way, leaving `--json` output
    /// and harness messages naming the same failure differently.
    ///
    /// `Cause` deliberately has three variants with no `ClientError`
    /// counterpart (`ConfigError`, `SessionClosed`, `SignalError`), which is
    /// why this is an assertion rather than a derivation.
    #[test]
    fn the_cli_and_the_library_publish_the_same_diagnostic_code() {
        let errors = every_client_error();
        assert_eq!(errors.len(), 17, "one entry per ClientError variant");
        for error in errors {
            let described = format!("{error:?}");
            assert_eq!(
                Cause::from_client(&error).code(),
                error.code(),
                "the CLI and the library disagree about the code for {described}"
            );
        }
    }

    /// Exit `1` is reserved for a protocol violation and a failed supervisor.
    /// Anything else landing there is the regression this row exists to stop.
    #[test]
    fn only_protocol_and_supervisor_failures_exit_one() {
        let internal: Vec<&'static str> = every_client_error()
            .into_iter()
            .map(CliError::from_client)
            .filter(|error| error.exit_code() == 1)
            .map(|error| error.code())
            .collect();
        assert_eq!(
            internal,
            vec!["PROTOCOL_ERROR", "PROTOCOL_ERROR", "SUPERVISOR_FAILED"],
            "only a protocol violation and a failed supervisor may exit 1; \
             anything else here has no operator action and needs its own code"
        );
    }

    #[test]
    fn owner_busy_cli_diagnostic_is_terminal_and_actionable() {
        let error = CliError::from_client(ClientError::OwnerBusy);
        assert_eq!(error.code(), "OWNER_BUSY");
        assert!(!error.retryable);
        // Was `1`. A held owner slot is not an internal failure: the
        // operator stops the other connector. See `Cause::exit_code`.
        assert_eq!(error.exit_code(), 7);
        assert!(
            error
                .message
                .contains("stop it before starting another session")
        );
        assert!(!error.message.contains("token"));
        assert!(!error.message.contains("redis"));
    }

    #[test]
    fn connect_accepts_no_reconnect_anywhere_among_its_flags() {
        for args in [
            &["connect", "--no-reconnect", "--config", "p.toml", "--json"][..],
            &["connect", "--config", "p.toml", "--no-reconnect"][..],
        ] {
            let args: Vec<OsString> = args.iter().map(OsString::from).collect();
            let Ok(Command::Connect { no_reconnect, .. }) = parse_command(&args) else {
                panic!("{args:?} did not parse as connect");
            };
            assert!(no_reconnect);
        }
        let args: Vec<OsString> = ["connect", "--config", "p.toml"]
            .iter()
            .map(OsString::from)
            .collect();
        assert!(matches!(
            parse_command(&args),
            Ok(Command::Connect {
                no_reconnect: false,
                ..
            })
        ));
    }
}
