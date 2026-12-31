// Off Unix `main` refuses before running any command (task row M6-C83), so
// everything it would have called is unused there rather than wrong.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

#[cfg(all(feature = "alloc-mimalloc", feature = "alloc-jemalloc"))]
compile_error!("enable only one of alloc-mimalloc and alloc-jemalloc");

// The allocator crates contain the `unsafe impl GlobalAlloc`. This binary only
// installs the static. Workspace `unsafe_code = forbid` still applies here.
#[cfg(feature = "alloc-mimalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(feature = "alloc-jemalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(unix)]
mod demo_catalog;
#[cfg(unix)]
mod demo_certificate;
#[cfg(unix)]
mod demo_enrollment;
mod local_status;
mod redis_partitions;

use axum::{
    extract::State,
    http::{StatusCode, header::HOST},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use std::{
    collections::HashSet,
    env,
    error::Error,
    ffi::{OsStr, OsString},
    fs,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::Router;
use axum::extract::Request;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::{EnvFilter, fmt};
use tunnel_catalog::{CatalogConnectionFailure, RedisCatalog, SharedCatalog};
use tunnel_relay::{
    MembershipVersionStateIdentity, MembershipVersionStateStore, RelayOptions, ServeConfig,
    ServeFile,
    peer_rekey::{ConfiguredPeerRekey, ConfiguredPeerRekeyError, PeerRekey},
    recovery::{
        QuiescenceAcknowledgement, RecoverRequest, RecoveryApprovalVersionStore,
        RecoveryFenceIdentity, RecoveryProfile, RecoveryWorkflowConfig,
    },
    redis_connection::RedisTlsMaterialPaths,
    redis_transport,
    startup::{self, ClusterListeners, ClusterRelay},
    threads,
};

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

/// The relay runs only on Unix hosts (task row M6-C83). It has never run on
/// Windows: its private state files, permission checks and signal handling
/// assume a Unix host, and docs/architecture.md promises Linux relay images
/// and Windows *device* binaries. Refusing here, before any command, keeps a
/// Windows build from starting a relay that cannot keep its own guarantees.
#[cfg(not(unix))]
const UNSUPPORTED_HOST: &str = "tunnel-relay: the relay runs only on Linux and macOS; on Windows, run the device binaries (tunnel-exit-node) instead";

fn main() -> ExitCode {
    #[cfg(not(unix))]
    {
        eprintln!("{UNSUPPORTED_HOST}");
        ExitCode::from(2)
    }
    #[cfg(unix)]
    {
        run_on_unix()
    }
}

#[cfg(unix)]
fn run_on_unix() -> ExitCode {
    // One worker selects Tokio's current-thread scheduler. Give `serve`
    // ownership of the bootstrap poll on a temporary thread, then move the
    // runtime and the same pinned command future back to the process thread
    // once every configured profile has started. The multi-worker path and
    // every other command keep their existing runtime/thread arrangement.
    if env::var("AGENTUPLINK_PROFILE_RELAY_BOOTSTRAP").as_deref() == Ok("1")
        && env::var("TOKIO_WORKER_THREADS").as_deref() == Ok("1")
        && env::args_os().nth(1).as_deref() == Some(OsStr::new("serve"))
    {
        let args = env::args_os().skip(1).collect::<Vec<_>>();
        if is_serve_invocation(&args) {
            return run_single_worker_serve(args);
        }
    }
    run_with_runtime(main_task)
}

#[cfg(unix)]
fn is_serve_invocation(args: &[OsString]) -> bool {
    if args
        .iter()
        .any(|arg| arg == OsStr::new("--help") || arg == OsStr::new("-h"))
    {
        return false;
    }
    match args {
        [command, flag, _path]
            if command == OsStr::new("serve") && flag == OsStr::new("--config") =>
        {
            true
        }
        [
            command,
            config_flag,
            _config_path,
            status_flag,
            _status_path,
        ] if command == OsStr::new("serve")
            && config_flag == OsStr::new("--config")
            && status_flag == OsStr::new("--status-socket") =>
        {
            true
        }
        [command, rest @ ..] if command == OsStr::new("serve") && rest.len() >= 4 => true,
        _ => false,
    }
}

#[cfg(unix)]
fn run_single_worker_serve(args: Vec<OsString>) -> ExitCode {
    let startup = std::thread::Builder::new()
        .name("tunnel-relay-serve-bootstrap".to_owned())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || start_single_worker_serve(args));
    let startup = match startup {
        Ok(startup) => startup,
        // Keep the existing serving path available if the operating system
        // cannot create the short-lived bootstrap thread.
        Err(_) => return run_with_runtime(main_task),
    };
    let (runtime, startup) = match startup.join() {
        Ok(Ok(startup)) => startup,
        Ok(Err(error)) => return runtime_start_error(&error),
        Err(panic) => std::panic::resume_unwind(panic),
    };
    let status = match startup {
        RelayStartup::Ready(task) => runtime.block_on(task),
        RelayStartup::Finished(status) => status,
    };
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_BOUND);
    status
}

#[cfg(unix)]
type RelayMainTask = Pin<Box<dyn Future<Output = ExitCode> + Send>>;

#[cfg(unix)]
enum RelayStartup {
    Ready(RelayMainTask),
    Finished(ExitCode),
}

#[cfg(unix)]
enum BootstrapProgress {
    Serving,
    Finished(ExitCode),
}

#[cfg(unix)]
fn start_single_worker_serve(
    args: Vec<OsString>,
) -> std::io::Result<(tokio::runtime::Runtime, RelayStartup)> {
    let runtime = threads::runtime(1)?;
    let ready = Arc::new(AtomicBool::new(false));
    let mut task = main_task_with_handoff(args, Arc::clone(&ready));
    let progress = runtime.block_on(std::future::poll_fn(|context| {
        poll_bootstrap(&mut task, &ready, context)
    }));
    let startup = match progress {
        BootstrapProgress::Serving => RelayStartup::Ready(task),
        BootstrapProgress::Finished(status) => RelayStartup::Finished(status),
    };
    Ok((runtime, startup))
}

#[cfg(unix)]
fn poll_bootstrap(
    task: &mut RelayMainTask,
    ready: &AtomicBool,
    context: &mut Context<'_>,
) -> Poll<BootstrapProgress> {
    match task.as_mut().poll(context) {
        Poll::Ready(status) => Poll::Ready(BootstrapProgress::Finished(status)),
        Poll::Pending if ready.load(Ordering::Acquire) => Poll::Ready(BootstrapProgress::Serving),
        Poll::Pending => Poll::Pending,
    }
}

#[cfg(unix)]
fn main_task_with_handoff(args: Vec<OsString>, ready: Arc<AtomicBool>) -> RelayMainTask {
    Box::pin(async_serve_main(args, ready))
}

#[cfg(unix)]
fn runtime_start_error(error: &std::io::Error) -> ExitCode {
    eprintln!("tunnel-relay: could not start the async runtime: {error}");
    ExitCode::FAILURE
}

#[cfg(unix)]
fn run_with_runtime<F>(start: impl FnOnce() -> F) -> ExitCode
where
    F: Future<Output = ExitCode>,
{
    let runtime = match threads::runtime(threads::processors()) {
        Ok(runtime) => runtime,
        Err(error) => return runtime_start_error(&error),
    };
    let task = start();
    let status = runtime.block_on(task);
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_BOUND);
    status
}

// Release the temporary used to construct the command before polling it.
#[cfg(unix)]
#[inline(never)]
fn main_task() -> impl Future<Output = ExitCode> {
    Box::pin(async_main())
}

async fn async_main() -> ExitCode {
    // The process-wide `rustls` provider is chosen here, explicitly, rather
    // than inferred from which provider features happen to be enabled across
    // the whole dependency graph (task row M8-C09). An error means something
    // installed one before this line, which is fatal: whatever that is has
    // decided this process's cryptography.
    if let Err(error) = tunnel_transport::install_process_crypto_provider() {
        eprintln!("tunnel: {error}");
        return ExitCode::FAILURE;
    }
    debug_assert!(tunnel_transport::process_provider_is_aws_lc_rs());
    init_tracing();
    report_main_result(run().await)
}

#[cfg(unix)]
async fn async_serve_main(args: Vec<OsString>, ready: Arc<AtomicBool>) -> ExitCode {
    if let Err(error) = tunnel_transport::install_process_crypto_provider() {
        eprintln!("tunnel: {error}");
        return ExitCode::FAILURE;
    }
    debug_assert!(tunnel_transport::process_provider_is_aws_lc_rs());
    init_tracing();
    report_main_result(run_serve_command(&args, &ready).await)
}

#[cfg(unix)]
async fn run_serve_command(args: &[OsString], ready: &AtomicBool) -> Result<(), Box<dyn Error>> {
    match args {
        [command, flag, path]
            if command == OsStr::new("serve") && flag == OsStr::new("--config") =>
        {
            serve(Path::new(path), None, Some(ready)).await
        }
        [command, config_flag, config_path, socket_flag, socket_path]
            if command == OsStr::new("serve")
                && config_flag == OsStr::new("--config")
                && socket_flag == OsStr::new("--status-socket") =>
        {
            serve(
                Path::new(config_path),
                Some(Path::new(socket_path)),
                Some(ready),
            )
            .await
        }
        [command, rest @ ..] if command == OsStr::new("serve") && rest.len() >= 4 => {
            redis_partitions::serve(rest, Some(ready)).await
        }
        _ => Err("serve bootstrap received an invalid command".into()),
    }
}

fn report_main_result(result: Result<(), Box<dyn Error>>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tunnel-relay: {error}");
            // A stop request that arrived before `serve` was ready, or a
            // second one that abandoned the drain, is not a failure of the
            // relay; it is reported as the client reports `CANCELLED`.
            if error.downcast_ref::<ServeInterrupted>().is_some() {
                ExitCode::from(SERVE_INTERRUPTED_EXIT)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

/// Exit status of a `serve` that a stop request ended before it could
/// complete an orderly shutdown; the same value `tunnel-exit-node` uses for
/// `CANCELLED`.
const SERVE_INTERRUPTED_EXIT: u8 = 130;

/// A request to stop `serve`. SIGINT (Ctrl-C) and SIGTERM (what systemd and
/// launchd send) are the same request and take the same path (M6-C23).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StopSignal {
    Interrupt,
    Terminate,
}

impl StopSignal {
    fn name(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
        }
    }
}

/// `serve`'s stop requests, armed before the configuration is read so that
/// no phase -- startup, serving or the drain -- is left at the inherited
/// disposition. Before M6-C23 the only handler was `tokio::signal::ctrl_c()`
/// awaited after the listeners were up: SIGTERM killed the relay in every
/// phase without running `RunningRelay::shutdown`, and SIGINT during startup
/// did the same.
///
/// Installing the handlers replaces an inherited `SIG_IGN` as well, for the
/// reason `docs/runtime.md` gives under "Stopping `connect` and `serve`": a stop request
/// is honoured whatever disposition the process inherited. SIGHUP is not a
/// stop request: a cluster relay handles it separately, as its peer-key
/// rotation trigger ([`RekeyTrigger`], M8-C46), and any other relay leaves it
/// at the inherited disposition.
struct StopSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(windows)]
    ctrl_c: tokio::signal::windows::CtrlC,
}

impl StopSignals {
    fn install() -> Result<Self, Box<dyn Error>> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())?,
                terminate: signal(SignalKind::terminate())?,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                ctrl_c: tokio::signal::windows::ctrl_c()?,
            })
        }
    }

    /// Wait for the next stop request. Cancel-safe.
    async fn recv(&mut self) -> std::io::Result<StopSignal> {
        #[cfg(unix)]
        let received = tokio::select! {
            received = self.interrupt.recv() => received.map(|()| StopSignal::Interrupt),
            received = self.terminate.recv() => received.map(|()| StopSignal::Terminate),
        };
        #[cfg(windows)]
        let received = self.ctrl_c.recv().await.map(|()| StopSignal::Interrupt);
        received.ok_or_else(|| std::io::Error::other("the stop-signal stream closed"))
    }
}

/// `serve` ended by a stop request before an orderly completion.
#[derive(Debug)]
struct ServeInterrupted {
    signal: StopSignal,
    phase: ServePhase,
}

#[derive(Clone, Copy, Debug)]
enum ServePhase {
    Startup,
    PartitionStartup,
    Drain(StopSignal),
    /// A finite writing command abandoned by a second stop request.
    Command {
        name: &'static str,
        first: StopSignal,
    },
}

/// A one-poll barrier between startup and the steady serving loop. The
/// bootstrap thread observes `ready` only after this future has yielded, then
/// returns the still-pinned parent future and runtime to the process thread.
/// The next poll continues the same `StopSignals` and serving state there.
struct StartupHandoffPoint<'a> {
    ready: &'a AtomicBool,
    yielded: bool,
}

impl Future for StartupHandoffPoint<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.yielded {
            return Poll::Ready(());
        }
        this.yielded = true;
        this.ready.store(true, Ordering::Release);
        context.waker().wake_by_ref();
        Poll::Pending
    }
}

async fn handoff_to_main(ready: Option<&AtomicBool>) {
    if let Some(ready) = ready {
        StartupHandoffPoint {
            ready,
            yielded: false,
        }
        .await;
    }
}

impl std::fmt::Display for ServeInterrupted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.phase {
            ServePhase::Startup => write!(
                formatter,
                "{} received during startup; serve stopped before any listener was serving",
                self.signal.name()
            ),
            ServePhase::PartitionStartup => write!(
                formatter,
                "{} received while starting the partition group",
                self.signal.name()
            ),
            ServePhase::Drain(first) => write!(
                formatter,
                "{} received during the orderly shutdown {} began; exiting without waiting for the drain",
                self.signal.name(),
                first.name()
            ),
            ServePhase::Command { name, first } => write!(
                formatter,
                "{} received while {name} was finishing after {}; exiting without waiting for it, so its outcome is unknown",
                self.signal.name(),
                first.name()
            ),
        }
    }
}

impl Error for ServeInterrupted {}

/// Run a finite command that **writes** -- Redis authority records or local
/// state files -- with the stop handlers armed (M6-C23).
///
/// These commands end by themselves within their own bounded timeouts, and
/// what they write cannot be half-undone: `provision-catalog` reserves the
/// namespace before its first record and a namespace left partial is
/// discarded, not repaired (M6-C35); `recover` consumes an approval. Taking
/// the default action on SIGTERM part-way would leave exactly that state and
/// print nothing. So a **first** stop request is acknowledged on stderr and
/// the command runs to its own outcome, which is printed and sets the exit
/// status as usual; a **second** abandons it at once with exit `130` and says
/// the outcome is unknown. Read-only commands
/// (`check-serve-config`, `recovery-observe`) are left at the default action:
/// there is nothing for a stop to damage.
async fn run_to_completion<F, T>(name: &'static str, command: F) -> Result<T, Box<dyn Error>>
where
    F: std::future::Future<Output = Result<T, Box<dyn Error>>>,
{
    let mut stop = StopSignals::install()?;
    tokio::pin!(command);
    let first = tokio::select! {
        result = &mut command => return result,
        signal = stop.recv() => signal?,
    };
    eprintln!(
        "tunnel-relay: {} received during {name}; letting it finish, because an interrupted write cannot be undone (send the signal again to abandon it)",
        first.name()
    );
    tokio::select! {
        result = &mut command => result,
        second = stop.recv() => Err(ServeInterrupted {
            signal: second?,
            phase: ServePhase::Command { name, first },
        }
        .into()),
    }
}

/// Run an orderly shutdown to completion unless a **second** stop request
/// arrives first, in which case the drain is abandoned and `serve` exits
/// `130`. Without this, an operator whose drain hung would have nothing
/// short of `SIGKILL` once the handlers are installed.
async fn drain_unless_interrupted<F>(
    stop: &mut StopSignals,
    first: StopSignal,
    drain: F,
) -> Result<(), Box<dyn Error>>
where
    F: std::future::Future<Output = Result<(), Box<dyn Error>>>,
{
    tokio::select! {
        result = drain => result,
        second = stop.recv() => Err(ServeInterrupted { signal: second?, phase: ServePhase::Drain(first) }.into()),
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

async fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => print_help(),
        [flag] if flag == OsStr::new("--help") || flag == OsStr::new("-h") => print_help(),
        // Which code this binary is; a deployment check compares it with the
        // commit it meant to install (docs/deployment.md).
        [flag] if flag == OsStr::new("--version") || flag == OsStr::new("-V") => {
            println!("{}", tunnel_relay::build_identity::line());
        }
        // `--help`/`-h` after a known subcommand prints the help and exits
        // 0 rather than falling through to the usage error (demo-readiness
        // defect D6, found on `tunnel-exit-node connect --help`).
        [command, rest @ ..]
            if RELAY_SUBCOMMANDS
                .iter()
                .any(|name| command == OsStr::new(name))
                && rest
                    .iter()
                    .any(|arg| arg == OsStr::new("--help") || arg == OsStr::new("-h")) =>
        {
            print_help()
        }
        #[cfg(unix)]
        [command, flag, path]
            if command == OsStr::new("demo-enrollment") && flag == OsStr::new("--settings") =>
        {
            run_to_completion("demo-enrollment", demo_enrollment::run(Path::new(path))).await?;
        }
        [command, flag, path]
            if command == OsStr::new("check-serve-config") && flag == OsStr::new("--config") =>
        {
            check_serve_config(Path::new(path))?;
        }
        [command, rest @ ..] if rest.len() >= 4 && command == OsStr::new("check-serve-config") => {
            redis_partitions::check(rest)?;
        }
        [command, flag, path]
            if command == OsStr::new("check-credentials") && flag == OsStr::new("--config") =>
        {
            check_credentials(Path::new(path))?;
        }
        [command, flag, path]
            if command == OsStr::new("serve") && flag == OsStr::new("--config") =>
        {
            serve(Path::new(path), None, None).await?;
        }
        [command, config_flag, config_path, socket_flag, socket_path]
            if command == OsStr::new("serve")
                && config_flag == OsStr::new("--config")
                && socket_flag == OsStr::new("--status-socket") =>
        {
            serve(Path::new(config_path), Some(Path::new(socket_path)), None).await?;
        }
        [command, rest @ ..] if rest.len() >= 4 && command == OsStr::new("serve") => {
            redis_partitions::serve(rest, None).await?;
        }
        [command, flag, path]
            if command == OsStr::new("status") && flag == OsStr::new("--socket") =>
        {
            let status = local_status::query(Path::new(path)).await?;
            println!("{}", serde_json::to_string(&status)?);
        }
        [command, flag, path]
            if command == OsStr::new("initialize") && flag == OsStr::new("--config") =>
        {
            run_to_completion("initialize", initialize(Path::new(path))).await?;
        }
        [command, flag, path]
            if command == OsStr::new("activate-first-incarnation")
                && flag == OsStr::new("--config") =>
        {
            let line = run_to_completion(
                "activate-first-incarnation",
                tunnel_relay::provisioning::activate_first_incarnation(Path::new(path)),
            )
            .await?;
            println!("{line}");
        }
        // M6-C65: re-attest a namespace to a Redis that restarted in place.
        // One atomic script, so like `provision-catalog` a first stop
        // request lets it finish.
        [command, rest @ ..] if command == OsStr::new("rebind-redis-run") => {
            let line = run_to_completion(
                "rebind-redis-run",
                tunnel_relay::provisioning::rebind_redis_run(rest),
            )
            .await?;
            println!("{line}");
        }
        [command, rest @ ..] if command == OsStr::new("rebuild-exit-node-group-index") => {
            let line = run_to_completion(
                "rebuild-exit-node-group-index",
                tunnel_relay::catalog_changes::rebuild_exit_node_group_index(rest),
            )
            .await?;
            println!("{line}");
        }
        [command, rest @ ..] if command == OsStr::new("recheck-devices") => {
            let line = run_to_completion(
                "recheck-devices",
                tunnel_relay::catalog_changes::recheck_devices(rest),
            )
            .await?;
            println!("{line}");
        }
        [command, rest @ ..] if command == OsStr::new("provision-catalog") => {
            let line = run_to_completion(
                "provision-catalog",
                tunnel_relay::provisioning::provision_catalog(rest),
            )
            .await?;
            println!("{line}");
        }
        // Day-2 catalog changes on a provisioned namespace (M6-C31).  Each is
        // one atomic Redis script, so like `provision-catalog` a first stop
        // request lets it finish rather than abandoning it part-way.
        [command, rest @ ..] if command == OsStr::new("add-user") => {
            let line = run_to_completion("add-user", tunnel_relay::catalog_changes::add_user(rest))
                .await?;
            println!("{line}");
        }
        [command, rest @ ..] if command == OsStr::new("add-device") => {
            let line = run_to_completion(
                "add-device",
                tunnel_relay::catalog_changes::add_device(rest),
            )
            .await?;
            println!("{line}");
        }
        [command, rest @ ..] if command == OsStr::new("add-credential") => {
            let line = run_to_completion(
                "add-credential",
                tunnel_relay::catalog_changes::add_credential(rest),
            )
            .await?;
            println!("{line}");
        }
        [command, rest @ ..] if command == OsStr::new("add-service") => {
            let line = run_to_completion(
                "add-service",
                tunnel_relay::catalog_changes::add_service(rest),
            )
            .await?;
            println!("{line}");
        }
        [command, rest @ ..] if command == OsStr::new("set-grant") => {
            let line =
                run_to_completion("set-grant", tunnel_relay::catalog_changes::set_grant(rest))
                    .await?;
            println!("{line}");
        }
        [command, rest @ ..] if command == OsStr::new("set-body-zstd") => {
            let line = run_to_completion(
                "set-body-zstd",
                tunnel_relay::catalog_changes::set_body_zstd(rest),
            )
            .await?;
            println!("{line}");
        }
        [command, rest @ ..] if command == OsStr::new("revoke-grant") => {
            let line = run_to_completion(
                "revoke-grant",
                tunnel_relay::catalog_changes::revoke_grant(rest),
            )
            .await?;
            println!("{line}");
        }
        [command, rest @ ..] if command == OsStr::new("revoke-device") => {
            let line = run_to_completion(
                "revoke-device",
                tunnel_relay::catalog_changes::revoke_device(rest),
            )
            .await?;
            println!("{line}");
        }
        [command, rest @ ..] if command == OsStr::new("revoke-credential") => {
            let line = run_to_completion(
                "revoke-credential",
                tunnel_relay::catalog_changes::revoke_credential(rest),
            )
            .await?;
            println!("{line}");
        }
        #[cfg(feature = "public")]
        [command, rest @ ..] if command == OsStr::new("public") => {
            let text = run_to_completion("public", tunnel_relay::public::command(rest)).await?;
            println!("{text}");
        }
        [command, rest @ ..] if command == OsStr::new("recovery-initialize") => {
            run_to_completion("recovery-initialize", recovery_initialize(rest)).await?;
        }
        [command, rest @ ..] if command == OsStr::new("recovery-observe") => {
            recovery_observe(rest).await?;
        }
        [command, rest @ ..] if command == OsStr::new("recover") => {
            run_to_completion("recover", recover(rest)).await?;
        }
        _ => {
            return Err(
                "usage: tunnel-relay [--help | --version | check-serve-config --config PATH | check-credentials --config PATH | initialize --config PATH | recovery-initialize --config PATH | recovery-observe --config PATH [--fleet] [--unpublished-group-index] | recover --config PATH [--fleet] [--unpublished-group-index] --approval PATH --expected-nonce NONCE --acknowledgement-id ID --old-primary-fenced --old-relays-fenced | activate-first-incarnation --config PATH | rebind-redis-run --config PATH --redis-restarted-in-place | rebuild-exit-node-group-index --config PATH --writers-stopped | recheck-devices --config PATH | provision-catalog --config PATH --records PATH [--dry-run] | add-user|add-device|add-credential|add-service|set-grant --config PATH --records PATH [--dry-run] | set-body-zstd --config PATH --tenant UUID --device UUID --service UUID --state on|off [--dry-run] | revoke-grant|revoke-device|revoke-credential --config PATH --tenant UUID ... [--dry-run] | status --socket PATH | serve --config PATH [--status-socket PATH] | demo-enrollment --settings PATH | public init|check|add|update|suspend|resume|remove|list|addresses|remove-address|invite|people|remove-person|remove-passkey|device-tokens|devices|remove-device --config PATH ...]".into(),
            );
        }
    }
    Ok(())
}

/// Read-only dry run of the configuration `serve` actually serves with.
///
/// It calls the same `ServeFile::parse` that `serve` calls first, so every rule
/// `serve` applies to the configuration document — the Redis authority
/// namespace, the Redis TLS/scheme pairing, rotation timing, and the cluster
/// and recovery cross-field rules — produces its verdict here.
///
/// The run is deliberately inert and deterministic: it reads the one
/// configuration file named on the command line and nothing else.  It opens no
/// listener, makes no Redis or peer connection, reads no credential, key or
/// JWKS material, and creates or modifies no file, so it is safe against a
/// production configuration and gives the same answer on a checkout whose
/// placeholder credential paths do not exist.  Validating the referenced
/// material is `serve`'s own startup work and stays there.
///
/// There is no flag to override a configured value: a dry run that could
/// select a different authority file than `serve` would prove nothing about the
/// deployment.
///
/// Exit codes follow the relay's implemented bootstrap behavior: `0` when the
/// configuration is valid, `1` with a redacted field-level diagnostic on
/// stderr when it is not.  The wider exit-code table in docs/runtime.md remains
/// a proposal for the relay until CLI parsing and its compatibility tests land.
/// Load the certificates and keys `serve` would load, exactly as it would, and
/// say for each whether this relay starts with it. `check-serve-config` reads
/// no credential, so without this an operator learns that an upgrade refuses
/// a certificate from a relay that exits on every start.
fn check_credentials(path: &Path) -> Result<(), Box<dyn Error>> {
    let config = ServeFile::parse(&fs::read_to_string(path)?)?.config;
    if config.proxy_terminated.is_some() {
        println!(
            "This proxy-terminated profile has no relay TLS serving key: the HTTPS terminator owns the public certificate. Device TLS identities are checked through protocol key proof against the configured device CA ({}).",
            config.device_tls_client_ca.display()
        );
        return Ok(());
    }
    if !config.has_own_listeners() {
        println!(
            "This configuration has no listener of its own (a relay embedded in a host process): there is no serving credential to check."
        );
        return Ok(());
    }
    let mut refused = 0_u32;
    let mut report = |field: &str, path: &Path, loaded: Result<(), String>| {
        let found = fs::read(path)
            .map_err(|error| error.to_string())
            .and_then(|pem| {
                tunnel_relay::certificate_expiry::describe_algorithms(&pem).map_err(str::to_owned)
            })
            .unwrap_or_else(|error| format!("unreadable ({error})"));
        match loaded {
            Ok(()) => println!("ok {field}={}: {found}", path.display()),
            Err(error) => {
                refused += 1;
                let required = if error.contains("ML-DSA-65") {
                    " This listener requires ML-DSA-65 for the key and the signature of every certificate in the chain; issue new credentials (docs/direct-pki.md) before running this version."
                } else {
                    ""
                };
                eprintln!(
                    "REFUSED {field}={}: {found}. `serve` would exit with: {error}.{required}",
                    path.display()
                );
            }
        }
    };
    // `serve` reports a missing file without its name; name it here.
    let readable = |files: &[(&str, &Path)]| -> Result<(), String> {
        for (field, path) in files {
            fs::read(path)
                .map_err(|error| format!("{field}={} cannot be read ({error})", path.display()))?;
        }
        Ok(())
    };
    let consumer_files = readable(&[
        ("consumer_tls_cert_chain", &config.consumer_tls_cert_chain),
        ("consumer_tls_private_key", &config.consumer_tls_private_key),
    ]);
    let mut device_files = vec![
        (
            "device_tls_cert_chain",
            config.device_tls_cert_chain.as_path(),
        ),
        (
            "device_tls_private_key",
            config.device_tls_private_key.as_path(),
        ),
    ];
    match &config.cloudfront {
        Some(edge) => device_files.push((
            "cloudfront.origin_client_ca",
            edge.origin_client_ca.as_path(),
        )),
        None => device_files.push((
            "device_tls_client_ca",
            config.device_tls_client_ca.as_path(),
        )),
    }
    let device_files = readable(&device_files);
    let consumer = (|| -> Result<(), Box<dyn Error>> {
        consumer_files?;
        let certificate = fs::read(&config.consumer_tls_cert_chain)?;
        tunnel_relay::certificate_expiry::observe(
            tunnel_relay::certificate_expiry::ServingCertificate::ConsumerServer,
            &certificate,
        );
        let key = fs::read(&config.consumer_tls_private_key)?;
        let ca = config
            .consumer_tls_client_ca
            .as_ref()
            .map(fs::read)
            .transpose()?;
        tunnel_transport::load_consumer_server_config_from_pem(&certificate, &key, ca.as_deref())?;
        Ok(())
    })();
    report(
        "consumer_tls_cert_chain",
        &config.consumer_tls_cert_chain,
        consumer.map_err(|error| error.to_string()),
    );
    report(
        "device_tls_cert_chain",
        &config.device_tls_cert_chain,
        device_files.and_then(|()| {
            startup::device_listener_tls(&config)
                .map(|_| ())
                .map_err(|error| error.to_string())
        }),
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        });
    for line in tunnel_relay::certificate_expiry::startup_lines(now) {
        if line.contains("state=expired") {
            refused += 1;
            eprintln!("REFUSED {line}");
        } else {
            println!("{line}");
        }
    }
    if refused > 0 {
        return Err(format!(
            "{refused} serving credential(s) refused; this relay would not serve with them. Nothing was started and no socket was opened"
        )
        .into());
    }
    println!(
        "Serving credentials load as `serve` loads them. Peer (cluster) credentials, Redis credentials and device certificates are not checked by this command."
    );
    Ok(())
}

fn check_serve_config(path: &Path) -> Result<(), Box<dyn Error>> {
    let config = ServeFile::parse(&fs::read_to_string(path)?)?.config;
    if let Some(proxy) = &config.proxy_terminated {
        println!(
            "Proxy-terminated single-node serving configuration is valid: origin_bind={} protocol=http/1.1 relay_hostnames={} trusted_proxy_cidrs={} path_prefix={} recovery={}. `serve` owns this one HTTP/1.1 listener; the configured HTTPS proxy terminates public TLS and only the listed source networks and Host names are admitted. This command validated the configuration document only; it opened no socket, contacted no Redis authority, and read no credential material.",
            proxy.bind,
            proxy.relay_hostnames.len(),
            proxy.trusted_proxy_cidrs.len(),
            proxy.path_prefix.as_deref().unwrap_or("/"),
            if config.recovery.is_some() {
                "configured"
            } else {
                "absent"
            },
        );
        return Ok(());
    }
    if let Some(embedded) = &config.embedded {
        // An embedded relay has no listener of its own to name.
        println!(
            "Relay embedded configuration is valid: relay_hostnames={} path_prefix={} drop_request_headers={} cluster=configured redis_cluster={} recovery={}. \
             It is for a relay embedded in a host process; `serve` does not run it. \
             This command validated the configuration document only; it opened no socket, contacted no Redis authority, and read no credential material.",
            embedded.relay_hostnames.len(),
            embedded.path_prefix.as_deref().unwrap_or("/"),
            embedded.drop_request_headers.len(),
            config.redis_cluster.as_ref().map_or_else(
                || "absent".to_owned(),
                |profile| { format!("partition={}", profile.partition) }
            ),
            if config.recovery.is_some() {
                "configured"
            } else {
                "absent"
            },
        );
        return Ok(());
    }
    if config.cloudfront.is_some() {
        println!(
            "Device transport uses CloudFront viewer mTLS passthrough over WebSocket with a pinned origin client."
        );
    }
    if config.protected_proxy.is_some() {
        println!(
            "Device transport uses protected proxy viewer-certificate passthrough over WebSocket with a pinned final TLS hop."
        );
    }
    #[cfg(feature = "public")]
    if let Some(public) = &config.public {
        println!("Public addresses are on: bind={}", public.bind);
    }
    let bind = |address: std::net::SocketAddr| {
        if config.has_own_listeners() {
            address.to_string()
        } else {
            "none".to_owned()
        }
    };
    println!(
        "Relay serving configuration is valid: consumer_bind={} device_bind={} cluster={} redis_cluster={} recovery={}. \
         This command validated the configuration document only; it opened no socket, contacted no Redis authority, and read no credential material.",
        bind(config.consumer_bind),
        bind(config.device_bind),
        if config.cluster.is_some() {
            "configured"
        } else {
            "absent"
        },
        config.redis_cluster.as_ref().map_or_else(
            || "absent".to_owned(),
            |profile| { format!("partition={}", profile.partition) }
        ),
        if config.recovery.is_some() {
            "configured"
        } else {
            "absent"
        },
    );
    Ok(())
}

/// Explicitly create the identity-bound empty membership fence for a new
/// deployment.  Serving never calls this path implicitly: an operator must
/// provision the parent directory and opt into initialization separately.
async fn initialize(path: &Path) -> Result<(), Box<dyn Error>> {
    let config = ServeFile::parse(&fs::read_to_string(path)?)?.config;
    let cluster = config
        .cluster
        .as_ref()
        .ok_or("initialize requires [cluster] configuration")?;
    let identity = MembershipVersionStateIdentity::new(
        &cluster.deployment_id,
        &config.deployment_incarnation,
        &config.node_id,
    )?;
    let state_path = cluster.membership_version_state_path.clone();
    tokio::task::spawn_blocking(move || {
        MembershipVersionStateStore::bootstrap(state_path, identity)
    })
    .await
    .map_err(|_| "membership state initialization task failed")??;
    println!(
        "Initialized membership version state for deployment {} node {}.",
        cluster.deployment_id, config.node_id
    );
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryCommand {
    Initialize,
    Observe,
    Recover,
}

#[derive(Default)]
struct RecoveryCliArguments {
    profile: RecoveryProfile,
    config_path: Option<PathBuf>,
    approval_path: Option<PathBuf>,
    expected_nonce: Option<String>,
    acknowledgement_id: Option<String>,
    old_primary_fenced: bool,
    old_relays_fenced: bool,
    unpublished_group_index: bool,
}

fn parse_recovery_arguments(
    args: &[OsString],
    command: RecoveryCommand,
) -> Result<RecoveryCliArguments, Box<dyn Error>> {
    let mut parsed = RecoveryCliArguments::default();
    let mut index = 0;
    while index < args.len() {
        let argument = args[index]
            .to_str()
            .ok_or("recovery arguments must be valid UTF-8")?;
        match argument {
            "--config" => {
                if parsed.config_path.is_some() {
                    return Err("duplicate --config argument".into());
                }
                let value = next_recovery_argument(args, &mut index, "--config")?;
                parsed.config_path = Some(PathBuf::from(value));
            }
            "--approval" => {
                if parsed.approval_path.is_some() {
                    return Err("duplicate --approval argument".into());
                }
                let value = next_recovery_argument(args, &mut index, "--approval")?;
                parsed.approval_path = Some(PathBuf::from(value));
            }
            "--expected-nonce" => {
                if parsed.expected_nonce.is_some() {
                    return Err("duplicate --expected-nonce argument".into());
                }
                parsed.expected_nonce = Some(next_recovery_argument(
                    args,
                    &mut index,
                    "--expected-nonce",
                )?);
            }
            "--acknowledgement-id" => {
                if parsed.acknowledgement_id.is_some() {
                    return Err("duplicate --acknowledgement-id argument".into());
                }
                parsed.acknowledgement_id = Some(next_recovery_argument(
                    args,
                    &mut index,
                    "--acknowledgement-id",
                )?);
            }
            "--old-primary-fenced" => {
                if parsed.old_primary_fenced {
                    return Err("duplicate --old-primary-fenced argument".into());
                }
                parsed.old_primary_fenced = true;
            }
            "--old-relays-fenced" => {
                if parsed.old_relays_fenced {
                    return Err("duplicate --old-relays-fenced argument".into());
                }
                parsed.old_relays_fenced = true;
            }
            "--fleet" if command != RecoveryCommand::Initialize => {
                if parsed.profile == RecoveryProfile::Fleet {
                    return Err("duplicate --fleet argument".into());
                }
                parsed.profile = RecoveryProfile::Fleet;
            }
            "--unpublished-group-index" if command != RecoveryCommand::Initialize => {
                if parsed.unpublished_group_index {
                    return Err("duplicate --unpublished-group-index argument".into());
                }
                parsed.unpublished_group_index = true;
            }
            _ => return Err(format!("unknown recovery argument: {argument}").into()),
        }
        index += 1;
    }

    if parsed.unpublished_group_index {
        parsed.profile = match parsed.profile {
            RecoveryProfile::Standard => RecoveryProfile::StandardUnpublishedGroupIndex,
            RecoveryProfile::Fleet => RecoveryProfile::FleetUnpublishedGroupIndex,
            RecoveryProfile::StandardUnpublishedGroupIndex
            | RecoveryProfile::FleetUnpublishedGroupIndex => {
                return Err("duplicate --unpublished-group-index argument".into());
            }
        };
    }

    if parsed.config_path.is_none() {
        return Err("recovery commands require --config PATH".into());
    }
    if command == RecoveryCommand::Recover {
        if parsed.approval_path.is_none()
            || parsed.expected_nonce.is_none()
            || parsed.acknowledgement_id.is_none()
            || !parsed.old_primary_fenced
            || !parsed.old_relays_fenced
        {
            return Err(
                "recover requires --approval, --expected-nonce, --acknowledgement-id, --old-primary-fenced, and --old-relays-fenced"
                    .into(),
            );
        }
    } else if parsed.approval_path.is_some()
        || parsed.expected_nonce.is_some()
        || parsed.acknowledgement_id.is_some()
        || parsed.old_primary_fenced
        || parsed.old_relays_fenced
    {
        return Err("this recovery command accepts only --config PATH".into());
    }
    Ok(parsed)
}

fn next_recovery_argument(
    args: &[OsString],
    index: &mut usize,
    flag: &str,
) -> Result<String, Box<dyn Error>> {
    *index += 1;
    let value = args
        .get(*index)
        .ok_or_else(|| format!("{flag} requires a value"))?
        .to_str()
        .ok_or_else(|| format!("{flag} value must be valid UTF-8"))?;
    if value.is_empty() || value.starts_with('-') {
        return Err(format!("{flag} requires a non-empty value").into());
    }
    Ok(value.to_owned())
}

fn checked_recovery_config(config: &ServeConfig) -> Result<RecoveryWorkflowConfig, Box<dyn Error>> {
    let recovery = config
        .recovery
        .as_ref()
        .ok_or("recovery commands require a [recovery] configuration section")?;
    let deployment_id = config
        .cluster
        .as_ref()
        .map(|cluster| cluster.deployment_id.as_str())
        .or(recovery.deployment_id.as_deref())
        .ok_or("recovery commands require [cluster].deployment_id")?;
    let redis_tls_material = RedisTlsMaterialPaths {
        root_ca_path: recovery
            .redis_tls_root_ca_path
            .clone()
            .or_else(|| config.redis_tls_root_ca_path.clone()),
        client_cert_path: recovery
            .redis_tls_client_cert_path
            .clone()
            .or_else(|| config.redis_tls_client_cert_path.clone()),
        client_key_path: recovery
            .redis_tls_client_key_path
            .clone()
            .or_else(|| config.redis_tls_client_key_path.clone()),
    };
    let endpoint;
    let redis_url = match recovery.redis_url.as_deref() {
        Some(url) => url,
        None => {
            endpoint = config.redis_endpoint()?;
            endpoint.as_str()
        }
    };
    let deployment_incarnation = recovery
        .deployment_incarnation
        .as_deref()
        .unwrap_or(&config.deployment_incarnation);
    Ok(RecoveryWorkflowConfig::new(
        redis_url,
        deployment_id,
        &config.redis_namespace,
        deployment_incarnation,
        recovery.fence_path.clone(),
        recovery.trusted_keys_path.clone(),
        redis_tls_material,
    )?
    .with_redis_cluster(config.redis_cluster.clone())?)
}

async fn recovery_initialize(args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let parsed = parse_recovery_arguments(args, RecoveryCommand::Initialize)?;
    let config_path = parsed.config_path.expect("validated recovery config path");
    let config = ServeFile::parse(&fs::read_to_string(&config_path)?)?.config;
    let workflow = checked_recovery_config(&config)?;
    let identity =
        RecoveryFenceIdentity::new(workflow.deployment_id.clone(), workflow.recovery_scope())?;
    let fence_path = workflow.fence_path.clone();
    tokio::task::spawn_blocking(move || {
        RecoveryApprovalVersionStore::bootstrap(fence_path, identity)
    })
    .await
    .map_err(|_| "recovery fence initialization task failed")??;
    println!(
        "Initialized recovery approval fence for deployment {} namespace {}.",
        workflow.deployment_id,
        workflow.recovery_scope(),
    );
    Ok(())
}

async fn recovery_observe(args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let parsed = parse_recovery_arguments(args, RecoveryCommand::Observe)?;
    let config_path = parsed.config_path.expect("validated recovery config path");
    let config = ServeFile::parse(&fs::read_to_string(&config_path)?)?.config;
    let workflow = checked_recovery_config(&config)?;
    let observation =
        tunnel_relay::recovery::recovery_observe_with_profile(&workflow, parsed.profile).await?;
    println!("{}", serde_json::to_string(&observation)?);
    Ok(())
}

async fn recover(args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let parsed = parse_recovery_arguments(args, RecoveryCommand::Recover)?;
    let config_path = parsed.config_path.expect("validated recovery config path");
    let config = ServeFile::parse(&fs::read_to_string(&config_path)?)?.config;
    let workflow = checked_recovery_config(&config)?;
    let request = RecoverRequest {
        expected_nonce: parsed.expected_nonce.expect("validated recovery nonce"),
        approval_path: parsed.approval_path.expect("validated approval path"),
        quiescence: QuiescenceAcknowledgement::new(
            parsed
                .acknowledgement_id
                .expect("validated acknowledgement id"),
            parsed.old_primary_fenced,
            parsed.old_relays_fenced,
        )?,
    };
    let outcome =
        tunnel_relay::recovery::recover_with_profile(&workflow, &request, parsed.profile).await?;
    println!("{}", serde_json::to_string(&outcome)?);
    Ok(())
}

async fn serve(
    path: &Path,
    status_socket: Option<&Path>,
    handoff: Option<&AtomicBool>,
) -> Result<(), Box<dyn Error>> {
    let mut stop = StopSignals::install()?;
    // Bind the opt-in local endpoint before startup opens public listeners.
    // An invalid path therefore fails before the relay can begin serving.
    let mut status = status_socket
        .map(local_status::StatusIpc::bind)
        .transpose()?;
    // Armed first: a stop request during startup (reading files, the Redis
    // connection, the membership bootstrap, binding) abandons startup with a
    // diagnostic instead of taking the default action. Startup work is
    // dropped, not drained -- nothing is serving yet -- and blocking work
    // already handed to the runtime (the membership state store) still
    // completes, because dropping the runtime waits for blocking tasks.
    let serving = tokio::select! {
        started = startup_task(path) => started?,
        signal = stop.recv() => {
            return Err(ServeInterrupted { signal: signal?, phase: ServePhase::Startup }.into());
        }
    };
    handoff_to_main(handoff).await;
    match serving {
        Serving::Single {
            running,
            continuity,
            mut proxy_ingress,
            #[cfg(feature = "public")]
            public,
        } => {
            let signal = loop {
                tokio::select! {
                    signal = stop.recv() => break signal?,
                    result = async {
                        match &mut proxy_ingress {
                            Some(ingress) => (&mut ingress.task).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        #[cfg(unix)]
                        drop(status);
                        if let Some(continuity) = continuity {
                            continuity.stop();
                        }
                        let _ = running.shutdown().await;
                        let error = match result {
                            Ok(Ok(())) => "listener ended without a stop request".to_owned(),
                            Ok(Err(error)) => error.to_string(),
                            Err(error) => format!("listener task failed: {error}"),
                        };
                        return Err(format!("proxy-terminated origin listener stopped: {error}").into());
                    }
                    () = serve_status_or_idle(
                        &mut status,
                        local_status::SnapshotSource::Single(&running),
                    ) => {}
                }
            };
            #[cfg(unix)]
            drop(status);
            eprintln!("tunnel-relay stopping: signal={}", signal.name());
            if let Some(continuity) = continuity {
                continuity.stop();
            }
            if let Some(proxy_ingress) = &mut proxy_ingress {
                proxy_ingress.stop_accepting().await.map_err(boxed)?;
            }
            drain_unless_interrupted(&mut stop, signal, async move {
                #[cfg(feature = "public")]
                if let Some(public) = public {
                    public.shutdown().await;
                }
                running.shutdown().await.map_err(Into::into)
            })
            .await?;
            if let Some(proxy_ingress) = proxy_ingress {
                proxy_ingress.finish().await.map_err(boxed)?;
            }
            eprintln!("tunnel-relay stopped: signal={}", signal.name());
            Ok(())
        }
        Serving::Cluster(cluster) => cluster.run_until_stopped(&mut stop, status).await,
    }
}

async fn serve_status_or_idle(
    status: &mut Option<local_status::StatusIpc>,
    source: local_status::SnapshotSource<'_>,
) {
    match status {
        Some(status) => status.serve_next(source).await,
        None => std::future::pending().await,
    }
}

// The startup future holds the catalog and listener setup state. Release
// that allocation when startup completes, before waiting for shutdown.
// Keep the construction frame off the stack while polling the handshake.
#[inline(never)]
fn startup_task(path: &Path) -> impl Future<Output = Result<Serving, Box<dyn Error>>> {
    Box::pin(start_serving(path))
}

/// A relay that finished startup and is serving.
enum Serving {
    /// A relay without `[cluster]`, and its Redis restart continuity task
    /// when `redis_restart_continuity_seconds` is set (M6-C65).
    Single {
        running: tunnel_relay::RunningRelay,
        continuity: Option<ContinuityTask>,
        /// The single plain HTTP/1.1 origin listener, when this process is
        /// configured behind an HTTPS terminator.
        proxy_ingress: Option<ProxyTerminatedListener>,
        /// With `[public]`.
        #[cfg(feature = "public")]
        public: Option<tunnel_public::Service>,
    },
    Cluster(ClusterServing),
}

/// The owned origin accept loop for `[proxy_terminated]`.
struct ProxyTerminatedListener {
    stop: CancellationToken,
    ended: CancellationToken,
    stopped_accepting: Option<oneshot::Receiver<()>>,
    task: JoinHandle<Result<(), std::io::Error>>,
}

impl ProxyTerminatedListener {
    fn start(
        listener: TcpListener,
        router: Router,
        config: &tunnel_relay::ProxyTerminatedConfig,
        relay_stop: tokio_util::sync::WaitForCancellationFutureOwned,
        max_connections: usize,
    ) -> Result<Self, Box<dyn Error>> {
        let networks = config.trusted_proxy_networks();
        let hostnames = config
            .relay_hostnames
            .iter()
            .filter_map(|hostname| {
                tunnel_protocol::device_proof::normalize_relay_hostname(hostname)
            })
            .collect::<HashSet<_>>();
        let router = router.layer(middleware::from_fn_with_state(
            Arc::new(hostnames),
            require_configured_proxy_host,
        ));
        let stop = CancellationToken::new();
        let (stopped_tx, stopped_accepting) = oneshot::channel();
        let serving = serve_proxy_origin(
            listener,
            router,
            networks,
            stop.clone(),
            relay_stop,
            max_connections,
            stopped_tx,
        );
        // The partition supervisor also needs to notice a listener failure
        // while a later partition is still starting. Keep the join handle
        // here for orderly drain and preserve failures, including panics.
        let ended = CancellationToken::new();
        let on_drop = ended.clone().drop_guard();
        let task = tokio::spawn(async move {
            let _on_drop = on_drop;
            serving.await
        });
        Ok(Self {
            stop,
            ended,
            stopped_accepting: Some(stopped_accepting),
            task,
        })
    }

    async fn stop_accepting(&mut self) -> Result<(), startup::StartupError> {
        self.stop.cancel();
        if let Some(stopped) = self.stopped_accepting.take() {
            stopped.await.map_err(|error| {
                format!("proxy-terminated listener accept loop did not stop: {error}")
            })?;
        }
        Ok(())
    }

    async fn finish(self) -> Result<(), startup::StartupError> {
        self.task.await??;
        Ok(())
    }
}

async fn require_configured_proxy_host(
    State(hostnames): State<Arc<HashSet<String>>>,
    request: Request,
    next: Next,
) -> Response {
    let configured_host = request.headers().get_all(HOST).iter().collect::<Vec<_>>();
    let allowed = (configured_host.len() == 1)
        .then(|| configured_host[0].to_str().ok())
        .flatten()
        .and_then(|authority| authority.parse::<http::uri::Authority>().ok())
        .filter(|authority| !authority.as_str().contains('@'))
        .and_then(|authority| {
            tunnel_protocol::device_proof::normalize_relay_hostname(authority.host())
        })
        .is_some_and(|hostname| hostnames.contains(&hostname));
    if allowed {
        next.run(request).await
    } else {
        StatusCode::MISDIRECTED_REQUEST.into_response()
    }
}

async fn serve_proxy_origin(
    listener: TcpListener,
    router: Router,
    networks: Vec<tunnel_relay::TrustedProxyCidr>,
    stop: CancellationToken,
    relay_stop: tokio_util::sync::WaitForCancellationFutureOwned,
    max_connections: usize,
    stopped_accepting: oneshot::Sender<()>,
) -> Result<(), std::io::Error> {
    let permits = Arc::new(tokio::sync::Semaphore::new(max_connections));
    let connections_stop = CancellationToken::new();
    let mut connections = JoinSet::new();
    tokio::pin!(relay_stop);
    let mut relay_stopped = false;
    let accept_result = loop {
        tokio::select! {
            _ = stop.cancelled() => break Ok(()),
            _ = &mut relay_stop => {
                relay_stopped = true;
                break Ok(());
            }
            joined = connections.join_next(), if !connections.is_empty() => {
                let _ = joined;
            }
            accepted = listener.accept() => {
                let (socket, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => break Err(error),
                };
                if !networks.iter().any(|network| network.contains(peer.ip())) {
                    continue;
                }
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    continue;
                };
                let router = router.clone();
                let connection_stop = connections_stop.child_token();
                connections.spawn(async move {
                    let _permit = permit;
                    let _ = tunnel_transport::serve_io_with_options(
                        socket,
                        router,
                        None,
                        connection_stop,
                        tunnel_transport::ListenerTimeouts::default(),
                        tunnel_transport::ServeIoOptions { single_request: true },
                    )
                    .await;
                });
            }
        }
    };
    let _ = stopped_accepting.send(());
    // Stop accepting before `RunningRelay::shutdown`, while upgraded sockets
    // remain available for the relay's ordered drain. The relay token is
    // cancelled after it closes its sessions; then any remaining origin
    // connections are cut off and joined.
    if accept_result.is_ok() && !relay_stopped {
        relay_stop.await;
    }
    connections_stop.cancel();
    while connections.join_next().await.is_some() {}
    accept_result
}

/// A library startup error as this executable's error type.  The concrete
/// error is unchanged, so typed causes still downcast.
fn boxed(error: startup::StartupError) -> Box<dyn Error> {
    error
}

/// Say when each certificate this relay serves ends, loudly when that is
/// near or past (`tunnel_relay::certificate_expiry`).
fn log_certificates() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        });
    for line in tunnel_relay::certificate_expiry::startup_lines(now) {
        eprintln!("{line}");
    }
}

/// The catalog of a relay that is starting, and what keeps its restart token.
type Authority = (RedisCatalog, Option<(RedisCatalog, Duration)>);

/// How long a waiting relay leaves Redis alone.
#[cfg(feature = "public")]
const AUTHORITY_RETRY: Duration = Duration::from_secs(3);

/// Start a relay with public addresses.  While Redis cannot be used it says
/// so to whoever asks and tries again; any other relay ends then, as its
/// supervisor expects.
#[cfg(feature = "public")]
async fn start_when_redis_can_be_used(
    path: &Path,
    file: &ServeFile,
    public: &tunnel_public::ServiceConfig,
    caller_auth: Option<CallerAuth>,
) -> Result<Serving, Box<dyn Error>> {
    let mut waiting: Option<tunnel_public::health::Waiting> = None;
    let mut said = None;
    loop {
        let class = {
            let error = match open_authority(&file.config).await {
                Ok(authority) => {
                    // The relay needs the address now.
                    if let Some(waiting) = waiting.take() {
                        waiting.end().await;
                    }
                    match start_with(path, file, caller_auth.clone(), authority).await {
                        Ok(serving) => {
                            if said.is_some() {
                                eprintln!("tunnel-relay: Redis can be used; serving");
                            }
                            return Ok(serving);
                        }
                        Err(error) => error,
                    }
                }
                Err(error) => boxed(error),
            };
            let Some(class) = redis_trouble(error.as_ref()) else {
                return Err(error);
            };
            if said != Some(class) {
                eprintln!(
                    "tunnel-relay: {error}; not serving (class={class}), trying again every {} s{}",
                    AUTHORITY_RETRY.as_secs(),
                    what_to_do(class)
                );
                said = Some(class);
            }
            class
        };
        match &waiting {
            Some(waiting) => waiting.because(class),
            None => {
                waiting = Some(tunnel_public::health::Waiting::start(public, class).await?);
            }
        }
        tokio::time::sleep(AUTHORITY_RETRY).await;
    }
}

/// What an operator should know of a Redis that restarted and was refused.
#[cfg(feature = "public")]
fn what_to_do(class: &str) -> &'static str {
    match class {
        "run_changed" => {
            ". Redis restarted and nothing here proves that it kept its data. If it restarted in place, run tunnel-relay rebind-redis-run"
        }
        "continuity" => {
            ". Redis does not hold what this relay last wrote: it is an older copy or another Redis. Bring back the right one, or recover"
        }
        "persistence" => {
            ". Redis does not make every write durable (appendonly yes, appendfsync always, no-appendfsync-on-rewrite no), so a restart proves nothing"
        }
        "unbound" => ". This namespace of Redis is empty",
        _ => "",
    }
}

/// Why Redis could not be used, if that is what `error` is about and it can
/// change without a new configuration.
#[cfg(feature = "public")]
fn redis_trouble(error: &(dyn Error + 'static)) -> Option<&'static str> {
    use tunnel_public::{StartError, store::StoreError};
    use tunnel_relay::{RelayError, redis_connection::RedisConnectionError};
    let class = if let Some(ContinuityRefused(error)) = error.downcast_ref() {
        CatalogConnectionFailure::classify(error)
    } else if let Some(RedisConnectionError::CatalogConnectionFailed { failure, .. }) =
        error.downcast_ref()
    {
        *failure
    } else if let Some(RelayError::NodeFence(refused)) = error.downcast_ref() {
        return Some(refused.class());
    } else if let Some(StoreError::Redis(error)) = error.downcast_ref() {
        CatalogConnectionFailure::classify_redis(error)
    } else if let Some(StartError::Redis(StoreError::Redis(error))) = error.downcast_ref() {
        CatalogConnectionFailure::classify_redis(error)
    } else {
        return None;
    };
    (class != CatalogConnectionFailure::Config).then(|| class.as_str())
}

#[derive(Debug)]
struct ContinuityRefused(tunnel_catalog::CatalogError);

impl std::fmt::Display for ContinuityRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Redis restart continuity could not start; {}",
            continuity_stage(&self.0)
        )
    }
}

impl Error for ContinuityRefused {}

/// The restart witness could not be written at the start.  Where nobody asked
/// for one by name the relay serves without: it must not end because a new
/// version wants to write where an older one never did.
fn without_witness(config: &ServeConfig) -> Result<(), startup::StartupError> {
    let why = cannot_keep_witness(config);
    if config.redis_restart_witness_path.is_some() {
        return Err(why.into());
    }
    if let Some(witness) = config.redis_restart_witness() {
        // One that stays would never be renewed.
        witness
            .forget()
            .map_err(|error| format!("{why}, nor removed: {error}"))?;
    }
    eprintln!(
        "tunnel-relay: {why}; serving without it. If Redis and this relay restart together, someone has to run rebind-redis-run. Set redis_restart_witness_path to a file this relay may write"
    );
    Ok(())
}

fn cannot_keep_witness(config: &ServeConfig) -> String {
    let witness = config.redis_restart_witness();
    format!(
        "the Redis restart witness {} cannot be read and written",
        witness.map_or_else(String::new, |witness| witness.path().display().to_string())
    )
}

async fn open_authority(config: &ServeConfig) -> Result<Authority, startup::StartupError> {
    // M6-C34: `open_catalog` refuses a namespace that was activated but never
    // provisioned, before anything below (continuity token, cluster records,
    // listeners) can write to it and make `provision-catalog` refuse it as
    // occupied.
    let catalog = if config.cluster.is_none() {
        startup::open_serving_catalog(config).await
    } else {
        startup::open_catalog(config).await
    }?;
    // M6-C65: a single relay may adopt a restarted Redis run the namespace
    // allows; a cluster relay never does (recovery stays the cluster's path).
    if config.cluster.is_none() && config.redis_cluster.is_none() {
        catalog.enable_run_rebinding()?;
    }
    // A single relay that opted in also keeps a continuity witness, so a
    // Redis restart that kept this relay's last acknowledged write is
    // re-bound without an operator.  The first token is written before the
    // relay listens; a failure here, including a Redis whose persistence does
    // not make acknowledged writes durable, refuses to start.
    let continuity = match config.redis_restart_continuity_seconds {
        Some(seconds) if config.cluster.is_none() => {
            let interval = Duration::from_secs(seconds);
            if let Some(witness) = config.redis_restart_witness() {
                let kept = catalog.keep_restart_witness(witness).await;
                kept.map_err(|_| cannot_keep_witness(config))?;
            }
            catalog
                .enable_restart_continuity(interval)
                .await
                .map_err(ContinuityRefused)?;
            if !catalog.restart_witness_is_kept() {
                without_witness(config)?;
            }
            Some((catalog.clone(), interval))
        }
        _ => None,
    };
    // What an earlier configuration left would count again under a later one,
    // whatever changed in between.  A cluster keeps no token at all.
    if let Some(unused) = config.unused_restart_witness() {
        unused
            .forget()
            .map_err(|error| format!("could not remove {}: {error}", unused.path().display()))?;
    }
    if continuity.is_none() {
        let cleared = catalog.clear_restart_continuity().await;
        cleared.map_err(ContinuityRefused)?;
    }
    Ok((catalog, continuity))
}

/// What this computer has, or this container when that is less. Linux alone.
fn memory_mib() -> Option<u64> {
    let all = fs::read_to_string("/proc/meminfo").ok()?;
    let all = all
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let all: u64 = all.trim().strip_suffix(" kB")?.parse().ok()?;
    let own = fs::read_to_string("/sys/fs/cgroup/memory.max").ok();
    let own = own.and_then(|own| own.trim().parse::<u64>().ok());
    Some((all / 1024).min(own.map_or(u64::MAX, |own| own / 1024 / 1024)))
}

async fn start_serving(path: &Path) -> Result<Serving, Box<dyn Error>> {
    // First, so a relay that then fails to start has still said which code
    // refused: a deploy of the wrong commit is found in the first log line.
    eprintln!("{} starting", tunnel_relay::build_identity::line());
    let file = ServeFile::parse(&fs::read_to_string(path)?)?;
    start_serving_file(path, &file).await
}

async fn start_serving_file(path: &Path, file: &ServeFile) -> Result<Serving, Box<dyn Error>> {
    let config = &file.config;
    if config.embedded.is_some() {
        return Err(
            "this configuration has an [embedded] table: it is for a relay embedded in a host process and opens no public listener; `serve` cannot run it"
                .into(),
        );
    }
    // M6-C155: an open-file limit below what the listeners can hold turns a
    // connection flood into EMFILE at accept; say so before serving.
    if let Some(warning) = config.descriptor_limit_warning(soft_descriptor_limit()) {
        eprintln!("{warning}");
    }
    if let Some(warning) = config.listener_memory_warning(memory_mib()) {
        eprintln!("{warning}");
    }
    // A relay for public addresses alone has no consumers of its own to verify.
    let caller_auth = if config.has_own_listeners() {
        Some(startup::caller_auth(config).await.map_err(boxed)?)
    } else {
        None
    };
    #[cfg(feature = "public")]
    if let Some(public) = &config.public {
        return start_when_redis_can_be_used(path, file, public, caller_auth).await;
    }
    let authority = open_authority(config).await.map_err(boxed)?;
    start_with(path, file, caller_auth, authority).await
}

type CallerAuth = std::sync::Arc<tunnel_catalog::CallerAuth>;

async fn start_with(
    path: &Path,
    file: &ServeFile,
    caller_auth: Option<CallerAuth>,
    authority: Authority,
) -> Result<Serving, Box<dyn Error>> {
    let config = &file.config;
    let transport = TransportSetting::install(path, config, authority.0.clone())?;
    if let Some(which) = config.redis_transport {
        let line = redis_transport::use_configured(&authority.0, which).await;
        eprintln!("{line}");
    }
    let serving = start_listeners(file, caller_auth, authority).await?;
    if let Some(transport) = transport {
        tokio::spawn(transport.follow());
    }
    Ok(serving)
}

/// The operator's `redis_transport`, read again on `SIGHUP` while the relay
/// serves.  A relay without `[cluster]` that doesn't have the key keeps its
/// `SIGHUP` disposition.
struct TransportSetting {
    #[cfg(unix)]
    hangup: tokio::signal::unix::Signal,
    path: PathBuf,
    catalog: RedisCatalog,
}

impl TransportSetting {
    fn install(
        path: &Path,
        config: &ServeConfig,
        catalog: RedisCatalog,
    ) -> Result<Option<Self>, Box<dyn Error>> {
        if config.cluster.is_none() && config.redis_transport.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            #[cfg(unix)]
            hangup: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
            path: path.to_owned(),
            catalog,
        }))
    }

    // A new watch receiver considers the current value seen. A fallback
    // during activation or listener startup still needs its first report.
    fn include_startup_fallbacks(counter: &mut tokio::sync::watch::Receiver<u64>) {
        if *counter.borrow() != 0 {
            counter.mark_changed();
        }
    }

    /// Runs for as long as the process does.
    // Only the Unix signal branch below takes `self` mutably.
    #[cfg_attr(not(unix), allow(unused_mut))]
    async fn follow(mut self) {
        let mut gone_back = self.catalog.lanes_gone_back();
        Self::include_startup_fallbacks(&mut gone_back);
        loop {
            #[cfg(unix)]
            let asked = self.hangup.recv();
            #[cfg(not(unix))]
            let asked = std::future::pending::<Option<()>>();
            tokio::select! {
                Some(()) = asked => {
                    let line = redis_transport::read_again(&self.catalog, &self.path).await;
                    eprintln!("{line}");
                }
                Ok(()) = gone_back.changed() => eprintln!(
                    "tunnel-relay: an answer from Redis could not be read; {} lane changes so far back to redis-rs, until SIGHUP or a restart",
                    *gone_back.borrow_and_update()
                ),
                else => return,
            }
        }
    }
}

async fn start_listeners(
    file: &ServeFile,
    caller_auth: Option<CallerAuth>,
    (catalog, continuity): Authority,
) -> Result<Serving, Box<dyn Error>> {
    let config = &file.config;
    let redis_catalog = Arc::new(catalog);
    let catalog: SharedCatalog = redis_catalog.clone();
    let Some(caller_auth) = caller_auth else {
        return start_public_alone(config, redis_catalog, continuity).await;
    };
    #[cfg_attr(not(feature = "public"), allow(unused_mut))]
    let mut options = RelayOptions::new_with_caller_auth(caller_auth);
    #[cfg(feature = "public")]
    if config.cluster.is_some() && config.public.is_some() {
        options.public_edge = Some(tunnel_relay::public::public_edge(config).map_err(boxed)?);
    }
    if let Some(proxy) = &config.proxy_terminated {
        // Bind after authority startup, so an activated-but-unprovisioned
        // namespace refuses before any listener can serve or claim the node.
        let listener = TcpListener::bind(proxy.bind).await?;
        let address = listener.local_addr()?;
        let device_ca_pem = fs::read(&config.device_tls_client_ca)?;
        let running = file
            .start_proxy_terminated(options, catalog, &device_ca_pem)
            .await?;
        let router = running
            .embedded()
            .ok_or("proxy-terminated relay did not expose its public router")?
            .router();
        let proxy_ingress = ProxyTerminatedListener::start(
            listener,
            router,
            proxy,
            running.shutdown_requested(),
            config.listener_max_connections.saturating_mul(2),
        )?;
        eprintln!("tunnel-relay proxy-terminated listening: origin={address} protocol=http/1.1");
        return single(
            config,
            running,
            redis_catalog,
            continuity,
            Some(proxy_ingress),
        )
        .await;
    }
    let consumer_listener = tunnel_transport::listen(config.consumer_bind)?;
    let device_listener = tunnel_transport::listen(config.device_bind)?;
    if config.http_window_large_pool
        && let Some(warning) = tunnel_protocol::tcp_ceiling::warning("tunnel-relay")
    {
        eprintln!("{warning}");
    }
    if let Some(warning) =
        tunnel_protocol::congestion::tcp_warning("tunnel-relay", config.device_tcp_congestion)
    {
        eprintln!("{warning}");
    }
    // M6-C24: the private metrics listener, bound with the others so a busy
    // or refused address stops startup before anything serves.
    let metrics_listener = match config.metrics_bind {
        Some(address) => Some(TcpListener::bind(address).await?),
        None => None,
    };
    let consumer_cert = fs::read(&config.consumer_tls_cert_chain)?;
    tunnel_relay::certificate_expiry::observe(
        tunnel_relay::certificate_expiry::ServingCertificate::ConsumerServer,
        &consumer_cert,
    );
    let consumer_key = fs::read(&config.consumer_tls_private_key)?;
    let consumer_ca = config
        .consumer_tls_client_ca
        .as_ref()
        .map(fs::read)
        .transpose()?;
    // M6-C194 (e): stateless TLS 1.3 resumption on the public consumer
    // listener only, and only when it is not an mTLS listener.
    let consumer_tls = tunnel_transport::load_consumer_server_config_from_pem(
        &consumer_cert,
        &consumer_key,
        consumer_ca.as_deref(),
    )?;
    let device_tls = startup::device_listener_tls(config).map_err(boxed)?;
    if let Some(cluster) = &config.cluster {
        let relay = file
            .start_cluster(
                options,
                catalog,
                ClusterListeners::Public {
                    consumer_listener,
                    device_listener,
                    consumer_tls,
                    device_tls,
                },
            )
            .await
            .map_err(boxed)?;
        let rekey_trigger = RekeyTrigger::install(cluster, Arc::clone(&relay.rekey))?;
        eprintln!(
            "tunnel-relay listening: consumer={} device={} peer={}",
            relay.running.consumer_addr, relay.running.device_addr, cluster.peer_bind
        );
        log_certificates();
        if let Some(listener) = metrics_listener {
            start_metrics(&relay.running, listener);
        }
        #[cfg(feature = "public")]
        let public = match start_public(config, &relay.running, redis_catalog).await {
            Ok(service) => service,
            Err(error) => {
                // The other relays must see this one leave.
                let _ = relay.shutdown().await;
                return Err(boxed(error));
            }
        };
        return Ok(Serving::Cluster(ClusterServing {
            relay,
            rekey_trigger,
            #[cfg(feature = "public")]
            public,
        }));
    }
    let running = file
        .start(
            options,
            catalog,
            consumer_listener,
            device_listener,
            consumer_tls,
            device_tls,
        )
        .await?;
    eprintln!(
        "tunnel-relay listening: consumer={} device={}",
        running.consumer_addr, running.device_addr
    );
    log_certificates();
    if let Some(listener) = metrics_listener {
        start_metrics(&running, listener);
    }
    single(config, running, redis_catalog, continuity, None).await
}

/// Start the public listener beside a running relay, if it is configured.
#[cfg(feature = "public")]
async fn start_public(
    config: &ServeConfig,
    running: &tunnel_relay::RunningRelay,
    catalog: Arc<RedisCatalog>,
) -> Result<Option<tunnel_public::Service>, startup::StartupError> {
    if config.public.is_none() {
        return Ok(None);
    }
    let service = tunnel_relay::public::start(config, running, catalog).await?;
    eprintln!("tunnel-relay public listening: {}", service.address());
    if let [first, others @ ..] = service.left_out() {
        let others = match others.len() {
            0 => String::new(),
            count => format!(" and {count} more"),
        };
        eprintln!(
            "tunnel-relay public WARNING: not serving {first}{others}, which this version cannot open. \
             `tunnel-relay public check --config PATH` says why."
        );
    }
    Ok(Some(service))
}

/// Start what a relay without `[cluster]` runs beside its listeners.
#[cfg_attr(not(feature = "public"), allow(clippy::unused_async, unused_variables))]
async fn single(
    config: &ServeConfig,
    running: tunnel_relay::RunningRelay,
    catalog: Arc<RedisCatalog>,
    continuity: Option<(RedisCatalog, Duration)>,
    proxy_ingress: Option<ProxyTerminatedListener>,
) -> Result<Serving, Box<dyn Error>> {
    #[cfg(feature = "public")]
    let public = match start_public(config, &running, catalog).await {
        Ok(public) => public,
        Err(error) => {
            // Its addresses are wanted again if this is tried again.
            let _ = running.shutdown().await;
            return Err(boxed(error));
        }
    };
    let continuity = continuity.map(|(catalog, interval)| {
        eprintln!(
            "tunnel-relay Redis restart continuity: interval_seconds={}",
            interval.as_secs()
        );
        ContinuityTask::spawn(catalog, interval)
    });
    Ok(Serving::Single {
        running,
        continuity,
        proxy_ingress,
        #[cfg(feature = "public")]
        public,
    })
}

/// A relay with `[public]` and no listener of its own.
#[cfg(feature = "public")]
async fn start_public_alone(
    config: &ServeConfig,
    catalog: Arc<RedisCatalog>,
    continuity: Option<(RedisCatalog, Duration)>,
) -> Result<Serving, Box<dyn Error>> {
    let metrics_listener = match config.metrics_bind {
        Some(address) => Some(TcpListener::bind(address).await?),
        None => None,
    };
    let running = tunnel_relay::public::start_relay(config, catalog.clone())
        .await
        .map_err(boxed)?;
    if let Some(listener) = metrics_listener {
        start_metrics(&running, listener);
    }
    single(config, running, catalog, continuity, None).await
}

#[cfg(not(feature = "public"))]
async fn start_public_alone(
    _: &ServeConfig,
    _: Arc<RedisCatalog>,
    _: Option<(RedisCatalog, Duration)>,
) -> Result<Serving, Box<dyn Error>> {
    Err("this relay has no listener".into())
}

/// Serve the private metrics listener (M6-C24) and say where, once.  It
/// stops with the relay; a failure of the listener itself is reported and
/// does not stop the relay, whose public listeners are unaffected.
fn start_metrics(running: &tunnel_relay::RunningRelay, listener: TcpListener) {
    match listener.local_addr() {
        Ok(address) => eprintln!("tunnel-relay metrics listening: metrics={address}"),
        Err(_) => eprintln!("tunnel-relay metrics listening"),
    }
    let task = running.serve_metrics(listener);
    tokio::spawn(async move {
        if !matches!(task.await, Ok(Ok(()))) {
            eprintln!("tunnel-relay: metrics listener stopped unexpectedly");
        }
    });
}

/// The continuity token loop and the supervisor that watches it (M6-C65
/// review).  If the loop ever ends while the relay serves -- a panic, or any
/// return -- tokens stop, so the last one no longer bounds what Redis
/// acknowledged: the supervisor then turns token re-binding off, so a later
/// Redis restart fails closed as `run_changed` until an operator re-attests
/// it, and says so.  (The lanes also refuse a token re-binding whose last
/// acknowledged token is older than one interval plus the command deadlines
/// before the relay's last reply from Redis, which covers a loop that keeps
/// running but keeps failing.)
struct ContinuityTask {
    worker: tokio::task::AbortHandle,
    supervisor: tokio::task::JoinHandle<()>,
}

impl ContinuityTask {
    fn spawn(catalog: RedisCatalog, interval: Duration) -> Self {
        let worker = tokio::spawn(restart_continuity_loop(catalog.clone(), interval));
        let abort = worker.abort_handle();
        let supervisor = tokio::spawn(async move {
            let how = supervise_continuity(worker, || catalog.disable_restart_continuity()).await;
            eprintln!(
                "tunnel-relay: Redis restart continuity task {how}; token re-binding is off, so a Redis restart now needs rebind-redis-run"
            );
        });
        Self {
            worker: abort,
            supervisor,
        }
    }

    /// An orderly stop: neither task reports anything.
    fn stop(self) {
        self.supervisor.abort();
        self.worker.abort();
    }
}

/// Wait for the token loop to end, however it ends, then turn token
/// re-binding off with `disable`; returns how it ended.
async fn supervise_continuity(
    worker: tokio::task::JoinHandle<()>,
    disable: impl FnOnce(),
) -> &'static str {
    let outcome = worker.await;
    disable();
    match &outcome {
        Err(error) if error.is_panic() => "panicked",
        Err(_) => "was cancelled",
        Ok(()) => "returned",
    }
}

/// `stage=... class=...` for a continuity failure, fixed words only: a
/// refusal of the namespace is `authority_identity`, anything else (Redis
/// down, a timeout) `authority_connection`.
fn continuity_stage(error: &tunnel_catalog::CatalogError) -> String {
    let class = CatalogConnectionFailure::classify(error);
    let stage = match class {
        CatalogConnectionFailure::Unbound
        | CatalogConnectionFailure::RunChanged
        | CatalogConnectionFailure::Continuity
        | CatalogConnectionFailure::Persistence
        | CatalogConnectionFailure::Catalog => "authority_identity",
        _ => "authority_connection",
    };
    format!("stage={stage} class={}", class.as_str())
}

/// Write a new continuity token every `interval` (M6-C65) and report, once
/// per change, a re-binding to a restarted Redis run, a failure and a
/// recovery.  It never exits the relay: while Redis is refused, requests
/// fail closed as they would without it.
async fn restart_continuity_loop(catalog: RedisCatalog, interval: Duration) {
    let now = || Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick completes at once; startup already wrote a token.
    ticker.tick().await;
    let mut rebinds = catalog.redis_run_rebinds();
    let mut failing: Option<String> = None;
    let mut kept = catalog.restart_witness_is_kept();
    loop {
        ticker.tick().await;
        let result = catalog.advance_restart_continuity().await;
        if kept != catalog.restart_witness_is_kept() {
            kept = !kept;
            eprintln!(
                "tunnel-relay: {}",
                if kept {
                    "the Redis restart witness is written again"
                } else {
                    "the Redis restart witness could not be written and was removed; if Redis and this relay both restart now, it needs rebind-redis-run"
                }
            );
        }
        let current = catalog.redis_run_rebinds();
        if current != rebinds {
            rebinds = current;
            eprintln!(
                "tunnel-relay: Redis authority restarted; namespace re-bound to the new Redis run: rebinds={current} at={}",
                now()
            );
        }
        match result {
            Ok(()) => {
                if failing.take().is_some() {
                    eprintln!(
                        "tunnel-relay: Redis authority continuity restored at={}",
                        now()
                    );
                }
            }
            Err(error) => {
                let line = continuity_stage(&error);
                if failing.as_deref() != Some(line.as_str()) {
                    eprintln!(
                        "tunnel-relay: Redis authority continuity check failed; {line} at={}",
                        now()
                    );
                    failing = Some(line);
                }
            }
        }
    }
}

/// The operator's peer-key rotation trigger: `SIGHUP` (task row M8-C46).
///
/// Of the three triggers the design left open -- a signal, an admin command,
/// a file watch -- this is the conservative one, applied by default pending
/// owner confirmation (2026-09-25): it adds no network surface, it never fires
/// on its own when a file changes, and it needs the local privilege to signal
/// the process.  It reads only the configured `peer_tls_next_*` paths and only
/// stages them; serving them still waits for a signed record approving the
/// successor's SPKI.  Installed for cluster relays only, so a non-cluster
/// relay keeps its previous `SIGHUP` disposition.
struct RekeyTrigger {
    #[cfg(unix)]
    hangup: tokio::signal::unix::Signal,
    staging: ConfiguredPeerRekey,
}

impl RekeyTrigger {
    fn install(
        cluster: &tunnel_relay::ClusterConfig,
        rekey: Arc<PeerRekey>,
    ) -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            #[cfg(unix)]
            hangup: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
            staging: ConfiguredPeerRekey::new(cluster, rekey),
        })
    }

    /// Wait for the next trigger.  Cancel-safe.  Never resolves off Unix.
    async fn recv(&mut self) {
        #[cfg(unix)]
        {
            if self.hangup.recv().await.is_none() {
                std::future::pending::<()>().await;
            }
        }
        #[cfg(not(unix))]
        std::future::pending::<()>().await;
    }

    /// Read, validate and stage the configured successor identity
    /// ([`ConfiguredPeerRekey::stage`], which an embedding host calls too).
    /// Prints only public facts: the phase and SPKI digests.
    async fn stage(&self) {
        match self.staging.stage().await {
            Ok(staged) => eprintln!(
                "tunnel-relay: peer identity staged: staged_spki_sha256={}; it serves once a signed membership record approves it for {}s",
                staged.spki_sha256,
                staged.convergence_hold.as_secs()
            ),
            Err(ConfiguredPeerRekeyError::NotConfigured) => eprintln!(
                "tunnel-relay: SIGHUP received; no cluster.peer_tls_next_* identity is configured, nothing staged"
            ),
            Err(error) => eprintln!("tunnel-relay: peer rekey refused: {error}"),
        }
    }
}

/// A serving cluster relay and the operator's peer-key rotation trigger.
struct ClusterServing {
    relay: ClusterRelay,
    rekey_trigger: RekeyTrigger,
    #[cfg(feature = "public")]
    public: Option<tunnel_public::Service>,
}

impl ClusterServing {
    async fn run_until_stopped(
        self,
        stop: &mut StopSignals,
        mut status: Option<local_status::StatusIpc>,
    ) -> Result<(), Box<dyn Error>> {
        let Self {
            mut relay,
            mut rekey_trigger,
            #[cfg(feature = "public")]
            public,
        } = self;
        let shutdown = relay.shutdown_token();
        // The relay's own shutdown token takes the same drain as a stop
        // request, as it did before M6-C23.  A rekey trigger stages and loops.
        let requested = loop {
            tokio::select! {
                requested = stop.recv() => break Some(requested),
                () = shutdown.cancelled() => break None,
                () = rekey_trigger.recv() => rekey_trigger.stage().await,
                () = serve_status_or_idle(
                    &mut status,
                    local_status::SnapshotSource::Cluster(&relay),
                ) => {},
            }
        };
        #[cfg(unix)]
        drop(status);
        let first = match &requested {
            Some(Ok(signal)) => {
                eprintln!("tunnel-relay stopping: signal={}", signal.name());
                *signal
            }
            // Nothing to name. A later stop request still abandons the drain;
            // the diagnostic then reads as if SIGTERM had begun it.
            Some(Err(_)) | None => {
                eprintln!("tunnel-relay stopping: internal shutdown requested");
                StopSignal::Terminate
            }
        };
        drain_unless_interrupted(stop, first, async move {
            relay.let_exits_go().await;
            #[cfg(feature = "public")]
            if let Some(public) = public {
                public.shutdown().await;
            }
            relay.shutdown().await.map_err(boxed)
        })
        .await?;
        match requested {
            Some(requested) => {
                eprintln!("tunnel-relay stopped: signal={}", requested?.name());
            }
            None => eprintln!("tunnel-relay stopped"),
        }
        Ok(())
    }
}

/// Every subcommand `run` dispatches, for the subcommand `--help` arm.
const RELAY_SUBCOMMANDS: [&str; 24] = [
    "public",
    "demo-enrollment",
    "check-serve-config",
    "check-credentials",
    "serve",
    "status",
    "initialize",
    "activate-first-incarnation",
    "rebind-redis-run",
    "rebuild-exit-node-group-index",
    "recheck-devices",
    "provision-catalog",
    "add-user",
    "add-device",
    "add-credential",
    "add-service",
    "set-grant",
    "set-body-zstd",
    "revoke-grant",
    "revoke-device",
    "revoke-credential",
    "recovery-initialize",
    "recovery-observe",
    "recover",
];

fn print_help() {
    println!(
        "tunnel-relay — authenticated multi-user Agent Tunnel relay\n\n\
         Usage: tunnel-relay [--help | --version | check-serve-config --config PATH | check-credentials --config PATH | initialize --config PATH | recovery-initialize --config PATH | recovery-observe --config PATH [--fleet] [--unpublished-group-index] | recover --config PATH [--fleet] [--unpublished-group-index] --approval PATH --expected-nonce NONCE --acknowledgement-id ID --old-primary-fenced --old-relays-fenced | activate-first-incarnation --config PATH | rebind-redis-run --config PATH --redis-restarted-in-place | rebuild-exit-node-group-index --config PATH --writers-stopped | recheck-devices --config PATH | provision-catalog --config PATH --records PATH [--dry-run] | add-user|add-device|add-credential|add-service|set-grant --config PATH --records PATH [--dry-run] | set-body-zstd --config PATH --tenant UUID --device UUID --service UUID --state on|off [--dry-run] | revoke-grant|revoke-device|revoke-credential --config PATH --tenant UUID ... [--dry-run] | status --socket PATH | serve --config PATH [--status-socket PATH] | demo-enrollment --settings PATH | public init|check|add|update|suspend|resume|remove|list|addresses|remove-address|invite|people|remove-person|remove-passkey|device-tokens|devices|remove-device --config PATH ...]\n\n\
         --version                 Print the version and the source commit this binary was built from.\n\
         demo-enrollment --settings PATH\n\
                                  Handle one HTTP demo approval over the private service socket.\n\
         check-serve-config --config PATH\n\
                                  Dry-run the configuration serve uses: full validation,\n\
                                  no socket, no Redis connection, no credential read.\n\
                                  Exits 0 when valid and 1 with a field-level reason.\n\
         check-credentials --config PATH\n\
                                  Load the serving certificates and keys as serve does and\n\
                                  name each one this version refuses, with the algorithm\n\
                                  found. No socket, no Redis connection. Run it with the\n\
                                  new version before an upgrade.\n\
         initialize --config PATH Create the empty cluster membership fence explicitly.\n\
         recovery-initialize --config PATH\n\
                                  Create the empty recovery approval fence explicitly.\n\
         recovery-observe --config PATH [--fleet] [--unpublished-group-index]\n\
                                  Read a bounded durable-catalog observation.\n\
         recover --config PATH [--fleet] [--unpublished-group-index] --approval PATH --expected-nonce NONCE\n\
           --acknowledgement-id ID --old-primary-fenced --old-relays-fenced\n\
                                  Consume one approval and activate the candidate.\n\
         activate-first-incarnation --config PATH\n\
                                  Bind the configured incarnation to an empty namespace.\n\
         rebind-redis-run --config PATH --redis-restarted-in-place\n\
                                  After Redis restarted from its own persistence, bind\n\
                                  the namespace to the new Redis run (single relay).\n\
         rebuild-exit-node-group-index --config PATH --writers-stopped\n\
                                  Rebuild group membership with relays and writers stopped.\n\
         recheck-devices --config PATH\n\
                                  Have every relay check each connected device now, after\n\
                                  a record was changed in Redis by hand.\n\
         provision-catalog --config PATH --records PATH [--dry-run]\n\
                                  Write one tenant, user, device, credential, service\n\
                                  and grant into a newly activated namespace.\n\
         add-user | add-device | add-credential | add-service | set-grant --config PATH --records PATH [--dry-run]\n\
                                  Add one user, device (with its certificate's\n\
                                  credential) or service, or add or replace one grant,\n\
                                  in a provisioned namespace while the relay serves.\n\
         set-body-zstd --config PATH --tenant UUID --device UUID --service UUID --state on|off [--dry-run]\n\
                                  Allow or refuse compressed HTTP bodies between relay\n\
                                  and exit for one http-proxy-v1 service.\n\
         revoke-grant --config PATH --tenant UUID --user UUID --device UUID --service UUID [--dry-run]\n\
         revoke-device --config PATH --tenant UUID --device UUID [--dry-run]\n\
         add-credential requires a [credential] record with tenant, device, owner,\n\
                                  previous_credential, id, certificate and overlap_until.\n\
                                  Choose a fresh id for the successor and save it before\n\
                                  submitting the record. The relay verifies the new\n\
                                  certificate against the device CA before writing.\n\
         revoke-credential --config PATH --tenant UUID --device UUID --credential UUID [--dry-run]\n\
                                  Revoke a grant, a device (its credentials, grants and\n\
                                  live session) or one device credential.\n\
         serve --config PATH      Start consumer HTTPS and device mTLS WSS listeners.\n\
                                  Repeat --config for up to 16 Redis Cluster partitions.\n\
                                  check-serve-config accepts the same group of files.\n\
         serve --config PATH --status-socket PATH\n\
                                  Opt in to redacted local status over an owner-only Unix socket.\n\
         status --socket PATH     Read the serving relay's bounded JSON status.\n\
         public COMMAND           Public addresses for the tenants of [public]\n\
                                  (docs/public-services.md):\n\
           init --config PATH     Create its keys and, for a relay that serves\n\
                                  nothing else, its namespace.\n\
           check | add | update --config PATH --tenant PATH\n\
                                  Check a tenant's file, or use it, while relays serve.\n\
           suspend | resume | remove --config PATH --label NAME\n\
                                  Stop or start serving a tenant, or delete a\n\
                                  suspended one with every address.\n\
           invite --config PATH --label NAME --person NAME [--email ADDRESS]\n\
                                  Print a link that adds one passkey for a person,\n\
                                  for a tenant with [passkeys].\n\
           people --config PATH --label NAME\n\
                                  Show who was invited, and their passkeys.\n\
           remove-passkey --config PATH --label NAME --person NAME --passkey ID\n\
                                  Remove a lost passkey and end its person's sign-ins.\n\
           remove-person --config PATH --label NAME --person NAME\n\
                                  Put a person out, with their machines.\n\
           device-tokens --config PATH --label NAME (--device NAME | --devices PATH)\n\
                                  Print one-time tokens, as CSV, that enroll devices of\n\
                                  a tenant with [managed_devices].\n\
           devices --config PATH --label NAME\n\
                                  Show a tenant's devices and which are enrolled.\n\
           remove-device --config PATH --label NAME --device NAME\n\
                                  Keep a lost or retired device out.\n\
           list --config PATH     Show every tenant.\n\
           addresses --config PATH --label NAME\n\
                                  Show the addresses in a tenant.\n\
           remove-address --config PATH --label NAME --name ADDRESS\n\
                                  End an address and revoke its device."
    );
}

#[cfg(all(test, unix))]
mod startup_handoff_tests {
    use super::*;
    use std::task::Waker;

    #[test]
    fn bootstrap_returns_at_the_one_shot_ready_yield_and_retains_the_task() {
        let ready = Arc::new(AtomicBool::new(false));
        let future_ready = Arc::clone(&ready);
        let continued = Arc::new(AtomicBool::new(false));
        let future_continued = Arc::clone(&continued);
        let mut task: RelayMainTask = Box::pin(async move {
            handoff_to_main(Some(&future_ready)).await;
            future_continued.store(true, Ordering::Release);
            std::future::pending::<ExitCode>().await
        });
        let mut context = Context::from_waker(Waker::noop());

        assert!(matches!(
            poll_bootstrap(&mut task, &ready, &mut context),
            Poll::Ready(BootstrapProgress::Serving)
        ));
        assert!(ready.load(Ordering::Acquire));
        assert!(!continued.load(Ordering::Acquire));

        assert!(matches!(task.as_mut().poll(&mut context), Poll::Pending));
        assert!(continued.load(Ordering::Acquire));
    }
}

#[cfg(test)]
mod continuity_supervision_tests {
    use super::supervise_continuity;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    /// M6-C65 review: a token loop that dies while the relay serves must turn
    /// token re-binding off, whether it panics or returns.
    #[tokio::test]
    async fn a_dead_token_loop_turns_token_rebinding_off() {
        for (worker, expected) in [
            (
                tokio::spawn(async { panic!("synthetic continuity loop failure") }),
                "panicked",
            ),
            (tokio::spawn(async {}), "returned"),
        ] {
            let disabled = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&disabled);
            let how =
                supervise_continuity(worker, move || flag.store(true, Ordering::SeqCst)).await;
            assert_eq!(how, expected);
            assert!(disabled.load(Ordering::SeqCst), "{expected}: not disabled");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::startup::{membership_bootstrap_error, membership_readiness_code, parse_jwks};
    use jsonwebtoken::Algorithm;
    use serde_json::{Value, json};
    use tunnel_relay::{MembershipReadiness, MembershipRuntimeError, MembershipUnreadyReason};

    /// JWK `n` of a throwaway 2048-bit RSA key generated with OpenSSL; the
    /// private half was discarded.
    const RSA_2048_MODULUS: &str = "wpzxK4YhVbeIGQkBFuC8Lwc5iX4NpKHeWN6c1zg6xBCJ2oDK-KD_Q19VR-_OeOcQvzeWHPnHM1c6Mg2vrBm-6obc5R4gNQd-CZz9H4QS6SUQ-S2rjWVzCWpx0SWIzS4Uw7_yu_qHsoUWQVBVZIBQ49AUBNLg6pCr-r6dwkxcr67-m5Jjw1-E9-Vq54tgGMzRocZWU79N75jXzLRzDOLbOJex-CrCcek2owQ-Cv5f61-5gacszQjnu8kjt2Zsmnr0PVzNcaBwvbt66qJLAnXLZghu6JmWEGoeGYpG7XjX9S_A8n_9pA58xDnrsxSNnlRTy3LQMUtlDcDCd0jLvBLw3w";
    /// JWK `n` of a throwaway 1024-bit RSA key: too small to approve.
    const RSA_1024_MODULUS: &str = "0bud3ILQKZXasKMJB10Q-QJZ1O9Ru63NITg3Zt2opp9wK5I985oc65LYKTCmIKPkFGNSa7CZyTbUbqyKoaz8E0nGY0ZoZj8G301LpcSbCV3wE9bE_dVjqvdUqapSDIxzsiCFKojsDnDai1YQnxGnMGeQ8yaJhadKAC9QpMFRaxE";

    #[test]
    fn redis_fallback_before_subscription_is_reported_once() {
        let (sender, mut quiet) = tokio::sync::watch::channel(0_u64);
        super::TransportSetting::include_startup_fallbacks(&mut quiet);
        assert!(!quiet.has_changed().unwrap());

        sender.send_replace(2);
        let mut reports = sender.subscribe();
        assert!(!reports.has_changed().unwrap());
        super::TransportSetting::include_startup_fallbacks(&mut reports);
        assert!(reports.has_changed().unwrap());
        assert_eq!(*reports.borrow_and_update(), 2);
        assert!(!reports.has_changed().unwrap());

        sender.send_replace(3);
        assert!(reports.has_changed().unwrap());
        assert_eq!(*reports.borrow_and_update(), 3);
        assert!(!reports.has_changed().unwrap());
    }

    #[test]
    fn fleet_budget_is_explicit_for_recovery_reads_and_activation() {
        use super::{RecoveryCommand::*, RecoveryProfile, parse_recovery_arguments};
        let mut args: Vec<_> = ["--config", "relay.toml"]
            .map(std::ffi::OsString::from)
            .into();
        assert_eq!(
            parse_recovery_arguments(&args, Observe).unwrap().profile,
            RecoveryProfile::Standard
        );
        args.push("--fleet".into());
        assert_eq!(
            parse_recovery_arguments(&args, Observe).unwrap().profile,
            RecoveryProfile::Fleet
        );
        assert!(parse_recovery_arguments(&args, Initialize).is_err());
        assert!(parse_recovery_arguments(&args, Recover).is_err());
        args.push("--fleet".into());
        assert!(parse_recovery_arguments(&args, Observe).is_err());
        args.pop();
        args.extend(
            [
                "--approval",
                "proof",
                "--expected-nonce",
                "nonce",
                "--acknowledgement-id",
                "id",
                "--old-relays-fenced",
                "--old-primary-fenced",
            ]
            .map(std::ffi::OsString::from),
        );
        assert_eq!(
            parse_recovery_arguments(&args, Recover).unwrap().profile,
            RecoveryProfile::Fleet
        );
        assert!(parse_recovery_arguments(&args, Observe).is_err());
    }

    #[test]
    fn unpublished_group_index_is_opt_in_and_composes_with_fleet() {
        use super::{RecoveryCommand::*, RecoveryProfile, parse_recovery_arguments};
        let mut args: Vec<_> = ["--config", "relay.toml", "--unpublished-group-index"]
            .map(std::ffi::OsString::from)
            .into();
        assert_eq!(
            parse_recovery_arguments(&args, Observe).unwrap().profile,
            RecoveryProfile::StandardUnpublishedGroupIndex
        );
        args.push("--fleet".into());
        assert_eq!(
            parse_recovery_arguments(&args, Observe).unwrap().profile,
            RecoveryProfile::FleetUnpublishedGroupIndex
        );
        args.push("--unpublished-group-index".into());
        assert!(parse_recovery_arguments(&args, Observe).is_err());
        let recover_args: Vec<_> = [
            "--config",
            "relay.toml",
            "--unpublished-group-index",
            "--approval",
            "proof",
            "--expected-nonce",
            "nonce",
            "--acknowledgement-id",
            "id",
            "--old-primary-fenced",
            "--old-relays-fenced",
        ]
        .map(std::ffi::OsString::from)
        .into();
        assert_eq!(
            parse_recovery_arguments(&recover_args, Recover)
                .unwrap()
                .profile,
            RecoveryProfile::StandardUnpublishedGroupIndex
        );
        assert!(
            parse_recovery_arguments(
                &["--config", "relay.toml", "--unpublished-group-index"]
                    .map(std::ffi::OsString::from),
                Initialize,
            )
            .is_err()
        );
    }

    fn jwks(keys: &[Value]) -> Vec<u8> {
        serde_json::to_vec(&json!({ "keys": keys })).expect("JWKS document")
    }

    fn rsa_jwk(kid: &str, modulus: &str) -> Value {
        json!({ "kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig", "n": modulus, "e": "AQAB" })
    }

    #[test]
    fn parse_jwks_approves_only_rs256_rsa_keys_of_verifiable_size() {
        let approved = parse_jwks(&jwks(&[
            rsa_jwk("primary", RSA_2048_MODULUS),
            // `alg` is optional and defaults to RS256.
            json!({ "kid": "next", "kty": "RSA", "n": RSA_2048_MODULUS, "e": "AQAB" }),
        ]))
        .expect("RS256 JWKS parses");
        assert_eq!(approved.len(), 2);
        assert_eq!(approved[0].kid, "primary");
        assert_eq!(approved[1].kid, "next");
        assert!(approved.iter().all(|key| key.algorithm == Algorithm::RS256));

        let rejected: [(&str, Vec<u8>); 13] = [
            ("empty key set", jwks(&[])),
            ("not a JWKS document", b"[]".to_vec()),
            (
                "EC key",
                jwks(&[
                    json!({ "kid": "ec", "kty": "EC", "alg": "ES256", "crv": "P-256", "x": "AA", "y": "AA" }),
                ]),
            ),
            (
                "octet key",
                jwks(&[json!({ "kid": "oct", "kty": "oct", "alg": "HS256", "k": "c2VjcmV0" })]),
            ),
            (
                "RS384",
                jwks(&[
                    json!({ "kid": "k", "kty": "RSA", "alg": "RS384", "n": RSA_2048_MODULUS, "e": "AQAB" }),
                ]),
            ),
            (
                "PS256",
                jwks(&[
                    json!({ "kid": "k", "kty": "RSA", "alg": "PS256", "n": RSA_2048_MODULUS, "e": "AQAB" }),
                ]),
            ),
            (
                "missing modulus",
                jwks(&[json!({ "kid": "k", "kty": "RSA", "e": "AQAB" })]),
            ),
            (
                "missing exponent",
                jwks(&[json!({ "kid": "k", "kty": "RSA", "n": RSA_2048_MODULUS })]),
            ),
            (
                "modulus is not base64url",
                jwks(&[json!({ "kid": "k", "kty": "RSA", "n": "not base64!", "e": "AQAB" })]),
            ),
            (
                "1024-bit modulus",
                jwks(&[rsa_jwk("small", RSA_1024_MODULUS)]),
            ),
            (
                "even exponent",
                jwks(&[json!({ "kid": "k", "kty": "RSA", "n": RSA_2048_MODULUS, "e": "AQAC" })]),
            ),
            ("empty kid", jwks(&[rsa_jwk("", RSA_2048_MODULUS)])),
            (
                "one unusable key rejects the whole set",
                jwks(&[
                    rsa_jwk("primary", RSA_2048_MODULUS),
                    rsa_jwk("small", RSA_1024_MODULUS),
                ]),
            ),
        ];
        for (name, document) in rejected {
            assert!(parse_jwks(&document).is_err(), "{name} was approved");
        }
    }

    #[test]
    fn membership_bootstrap_reason_codes_are_stable() {
        let cases = [
            (
                MembershipUnreadyReason::UnknownAuthority,
                "unknown_authority",
                "authority",
            ),
            (
                MembershipUnreadyReason::CheckpointExpired,
                "checkpoint_expired",
                "checkpoint",
            ),
            (
                MembershipUnreadyReason::CatalogUnavailable,
                "catalog_unavailable",
                "catalog",
            ),
            (
                MembershipUnreadyReason::MembershipRejected,
                "membership_rejected",
                "membership",
            ),
            (
                MembershipUnreadyReason::MissingLocalMembership,
                "missing_local_membership",
                "membership",
            ),
            (
                MembershipUnreadyReason::MissingLocalKey,
                "missing_local_key",
                "membership",
            ),
            (
                MembershipUnreadyReason::PersistenceUnavailable,
                "persistence_unavailable",
                "persistence",
            ),
            (MembershipUnreadyReason::Cancelled, "cancelled", "lifecycle"),
        ];
        for (reason, expected_reason, expected_category) in cases {
            let readiness = MembershipReadiness::Unready(reason);
            assert_eq!(
                membership_readiness_code(&readiness),
                ("unready", expected_reason, expected_category)
            );
        }
    }

    #[test]
    fn membership_bootstrap_error_redacts_shutdown_details() {
        let readiness = MembershipReadiness::Unready(MembershipUnreadyReason::CatalogUnavailable);
        let message = membership_bootstrap_error(&readiness, Some(&MembershipRuntimeError::Join));
        assert_eq!(
            message,
            "cluster membership bootstrap did not reach ready: readiness=unready reason=catalog_unavailable category=catalog; cleanup=membership_shutdown_failed reason=join"
        );
    }
}

/// The soft `RLIMIT_NOFILE`, `None` when unlimited or not applicable.
#[cfg(unix)]
fn soft_descriptor_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Nofile).current
}

/// Windows has no `RLIMIT_NOFILE`; the check is Unix-only.
#[cfg(not(unix))]
fn soft_descriptor_limit() -> Option<u64> {
    None
}
