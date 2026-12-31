//! The connector supervisor loop: reconnect, bounded backoff, credential
//! pinning and export (handler) wiring, for every host of this library.
//!
//! This loop lived in the `tunnel-exit-node` binary until task row E1-07 moved
//! it here, so that the CLI and an embedding host with no CLI (an Electron
//! application through a native addon: no OS signal handling of its own, no
//! profile directory, credentials held only in memory) run the **same** loop.
//! What differs between hosts is an argument of [`run`](crate::supervisor::run), never a second copy:
//!
//! * **Stop requests** arrive through a [`StopSource`](crate::supervisor::StopSource). The CLI installs
//!   [`StopSignals`] for SIGINT and SIGTERM; an embedder uses [`StopChannel`](crate::supervisor::StopChannel) or
//!   [`TokenStop`](crate::supervisor::TokenStop). A `disconnect` request on the supervisor socket, when
//!   [`SupervisorIpcMode::ProfileLockAndSocket`](crate::supervisor::SupervisorIpcMode::ProfileLockAndSocket) is selected, is merged in
//!   here as [`StopRequest::Disconnect`](crate::supervisor::StopRequest::Disconnect).
//! * **Output** is an [`Observer`](crate::supervisor::Observer) receiving one [`Event`](crate::supervisor::Event) wherever the CLI
//!   prints. Events carry identifiers, phases, counters, codes and bounded
//!   messages only -- never payloads or credentials.
//! * **Failures** are a [`SupervisorError`](crate::supervisor::SupervisorError) carrying a closed [`Cause`](crate::supervisor::Cause),
//!   whose code strings and exit statuses are the CLI's published ones.
//!
//! The library reads nothing behind the host's back: no environment
//! variable, no signal disposition, and -- when the credentials are already
//! pinned ([`crate::credentials::PinnedCredentials::from_pem`]) -- no
//! credential file.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};

use tokio_util::sync::CancellationToken;

use crate::{
    ClientError, ConnectConfig, ConnectOptions, GatewayCredentialProvider,
    TRANSPORT_FAILURE_POLICY,
    renewal::{self, RenewalError},
    supervisor_ipc::{SupervisorStatus, refreshed},
};

mod managed;
mod observe;
mod options;
mod phase;
mod signals;
mod status;
pub use managed::{ManagedError, run_managed};
pub use signals::{BoundedStop, StopSignals};

#[allow(unused_imports)]
use options::*;
pub use options::{
    Event, Observer, OfflineStop, ReconnectNow, Resilience, StopChannel, StopHandle, StopSource,
    SupervisorIpcMode, SupervisorOptions, TokenStop,
};
#[allow(unused_imports)]
use phase::*;
#[allow(unused_imports)]
use status::*;

/// Run the supervisor until a stop request ends it in order (`Ok(())`,
/// after [`Event::Stopped`]) or a terminal cause does.
///
/// In order: publish the status snapshot and, if selected, take the profile
/// lock and bind the supervisor socket; pin the credentials (M0-07) unless
/// they are pinned already; then connect, serve, and reconnect after a
/// retryable end with bounded, jittered backoff, until stopped.
///
/// # Errors
///
/// The terminal cause: a refused lock, an unreadable or refused credential,
/// a session end that is not retried, an exhausted attempt limit, or
/// [`Cause::Cancelled`] for a stop request that abandoned a drain, or that
/// found no live session under [`OfflineStop::Cancelled`].
pub async fn run<S, O>(
    options: SupervisorOptions,
    stop: &mut S,
    observer: &mut O,
) -> Result<(), SupervisorError>
where
    S: StopSource,
    O: Observer,
{
    run_with_extensions(options, crate::ClientExtensions::default(), stop, observer).await
}

/// Run the same reconnect loop as [`run`] with a host credential broker.
/// Each socket handshake asks the broker for a new origin-scoped credential.
/// The profile must omit `gateway_credential_file`.
pub async fn run_with_gateway_credential_provider<S: StopSource, O: Observer>(
    options: SupervisorOptions,
    provider: Arc<dyn GatewayCredentialProvider>,
    stop: &mut S,
    observer: &mut O,
) -> Result<(), SupervisorError> {
    let extensions = crate::ClientExtensions::default().with_gateway_credential_provider(provider);
    run_with_extensions(options, extensions, stop, observer).await
}

struct SessionInputs<'a> {
    cua_opt_in: bool,
    extensions: &'a crate::ClientExtensions,
    // Reconnects reuse the validated file-based viewer identity and origin.
    viewer_transport: Option<tunnel_exit_core::DeviceTransport>,
}

/// Run the same supervisor as [`run`] with host-provided client extensions.
/// Handler factories and device credential providers run once per attempt.
/// Viewer TLS and gateway credential providers run on each WebSocket
/// handshake, including replacement data sockets.
pub async fn run_with_extensions<S: StopSource, O: Observer>(
    options: SupervisorOptions,
    extensions: crate::ClientExtensions,
    stop: &mut S,
    observer: &mut O,
) -> Result<(), SupervisorError> {
    if extensions.device_credentials.is_some() || extensions.viewer_provider.is_some() {
        options
            .config
            .validate()
            .map_err(|error| SupervisorError::from_client(ClientError::Config(error)))?;
    }
    extensions
        .validate(&options.config)
        .map_err(|error| match error {
            // Conflicting credential sources are a host configuration error.
            ClientError::Config(error) => SupervisorError {
                cause: Cause::ConfigError,
                message: error.to_string(),
                retryable: false,
            },
            other => SupervisorError::from_client(other),
        })?;
    let SupervisorOptions {
        mut config,
        reconnect,
        cua_opt_in,
        ipc,
        offline_stop,
        owner_busy_startup_grace,
        resilience,
        reconnect_now,
    } = options;
    let mut publisher = SupervisorPublisher::start(&config, ipc, observer)?;
    let mut stop = Stops {
        source: stop,
        disconnect: publisher.disconnect.take(),
    };
    // M0-07: after the profile lock, before the first attempt.
    let pinned = if extensions.device_credentials.is_some() {
        Ok(None)
    } else {
        pin_credentials(&mut config, observer).and_then(|()| {
            config
                .viewer_mtls
                .as_ref()
                .map(|_| ())
                .or_else(|| {
                    (config.connection.tls_client_certificate.is_some()
                        || config.connection.tls_client_key.is_some())
                    .then_some(())
                })
                .map(|_| {
                    config.validate().map_err(|error| {
                        SupervisorError::from_client(ClientError::Config(error))
                    })?;
                    crate::build_device_transport(&config, &config.to_session_config(), &extensions)
                        .map_err(SupervisorError::from_client)
                })
                .transpose()
        })
    };
    let result = match pinned {
        Ok(viewer_transport) => {
            run_supervised(
                &config,
                &mut stop,
                &mut publisher,
                observer,
                (!reconnect, offline_stop, &reconnect_now),
                Tolerance {
                    owner_busy_startup_grace,
                    resilience,
                },
                &SessionInputs {
                    cua_opt_in,
                    extensions: &extensions,
                    viewer_transport,
                },
            )
            .await
        }
        Err(error) => Err(error),
    };
    publisher.advance(SupervisorEvent::Shutdown);
    publisher.shutdown().await;
    result
}

/// Every terminal cause `tunnel-exit-node` can report, as a closed set.
///
/// **This type exists because a string table could not be checked.** The
/// previous mapping matched `&'static str` with a `_ => 1` arm, so a cause
/// whose code was absent from the table silently became exit `1`,
/// "unexpected internal failure". Eight distinct causes were landing there,
/// including the two an operator is most likely to meet: another connector
/// already owns the device (`OWNER_BUSY`), and an interrupted session
/// (`CANCELLED`). Each needs a different action, and the exit code — the
/// only thing a supervisor, a script or a tester reads before anything
/// else — said the same thing about all of them.
///
/// Both `code` and `exit_code` below match this enum exhaustively and have
/// **no fallback arm**, and `from_client` matches `ClientError` exhaustively
/// for the same reason. A new failure cause therefore cannot compile until
/// someone states which operator action it implies. That is the whole point:
/// the old table's defect was not a wrong entry, it was that nothing could
/// ever report a missing one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cause {
    InvalidInvocation,
    ConfigError,
    InvalidConfig,
    CredentialError,
    AuthorizationStale,
    TransportError,
    SessionClosed,
    DeadlineExceeded,
    OwnerBusy,
    ResourceExhausted,
    Cancelled,
    ProtocolError,
    /// The relay stated that it does not speak this client's protocol major.
    ProtocolUnsupported,
    SupervisorFailed,
    SignalError,
    /// This client could not validate the certificate the endpoint at
    /// `relay_url` presented ([`ClientError::RelayUntrusted`]). Reported
    /// under this name only with [`Resilience::Unattended`]; `connect`
    /// reports it as `CREDENTIAL_ERROR`, as published.
    RelayUntrusted,
    /// A key-proof terminator answered that it has no TLS 1.3
    /// ([`ClientError::TlsVersionUnsupported`]). Reported under this name
    /// only with [`Resilience::Unattended`]; `connect` reports it as
    /// `PROTOCOL_ERROR`, as published.
    TlsVersionUnsupported,
    /// `status`: no supervisor is listening for this profile (M6-06).
    SupervisorAbsent,
    /// `connect`: another supervisor already holds this profile (M6-06).
    SupervisorRunning,
    /// `connect`: the profile lock could not be taken for another reason
    /// (M6-06 review); the supervisor fails closed.
    SupervisorLockFailed,
    /// The local supervisor IPC failed its same-user check (M6-06).
    IpcUnauthorized,
    /// `credentials renew --csr-out`: a renewal is already pending (M0-07).
    RenewalPending,
    /// `credentials renew --certificate`: no renewal is pending (M0-07).
    RenewalNotPending,
    /// Another renewal holds the profile's renewal lock (M0-07).
    RenewalLocked,
}

impl Cause {
    /// The stable diagnostic code published in `--json` output.
    ///
    /// These strings are the external vocabulary and are matched by
    /// operators and scripts; they are not free to drift.
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidInvocation => "INVALID_INVOCATION",
            Self::ConfigError => "CONFIG_ERROR",
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::CredentialError => "CREDENTIAL_ERROR",
            Self::AuthorizationStale => "AUTHORIZATION_STALE",
            Self::TransportError => "TRANSPORT_ERROR",
            Self::SessionClosed => "SESSION_CLOSED",
            Self::DeadlineExceeded => "DEADLINE_EXCEEDED",
            Self::OwnerBusy => "OWNER_BUSY",
            Self::ResourceExhausted => "RESOURCE_EXHAUSTED",
            Self::Cancelled => "CANCELLED",
            Self::ProtocolError | Self::ProtocolUnsupported => "PROTOCOL_ERROR",
            Self::SupervisorFailed => "SUPERVISOR_FAILED",
            Self::SignalError => "SIGNAL_ERROR",
            Self::RelayUntrusted => "RELAY_UNTRUSTED",
            Self::TlsVersionUnsupported => "TLS_VERSION_UNSUPPORTED",
            Self::SupervisorAbsent => "SUPERVISOR_ABSENT",
            Self::SupervisorRunning => "SUPERVISOR_RUNNING",
            Self::SupervisorLockFailed => "SUPERVISOR_LOCK_FAILED",
            Self::IpcUnauthorized => "IPC_UNAUTHORIZED",
            Self::RenewalPending => "RENEWAL_PENDING",
            Self::RenewalNotPending => "RENEWAL_NOT_PENDING",
            Self::RenewalLocked => "RENEWAL_LOCKED",
        }
    }

    /// The stable process exit code, per the table in `docs/runtime.md`.
    ///
    /// Causes share a code only when they imply the *same* operator action.
    /// Where they imply different actions they are kept apart even though
    /// that costs a table entry:
    ///
    /// * `2` — the invocation or the configuration document is wrong; fix
    ///   local input. Nothing was attempted.
    /// * `3` — the credential or the authorization behind it was refused.
    ///   Nothing else: a retry cannot help, and the fix is to re-enroll or
    ///   re-authorize.
    /// * `4` — the relay or the network could not be reached, or closed the
    ///   session. A retry is meaningful once reachability returns.
    ///   `AUTHORIZATION_STALE` belongs here and not at `3` (M6-C39, owner
    ///   decision 2026-09-25): it is produced only when a stream's
    ///   operation-authorization window lapsed before its queued frame was
    ///   written, so the session was failed and restarted. Nothing about the
    ///   credential or grant was refused; the likeliest cause is a stalled or
    ///   congested data path, and the reconnect loop already retries it.
    /// * `5` — a bounded deadline elapsed.
    /// * `7` — the work was **refused before dispatch**: the device owner
    ///   slot is already held, or a bounded local budget was exhausted. No
    ///   session work started, so a later retry is safe. This is separated
    ///   from `4` because nothing is wrong with the network and from `1`
    ///   because nothing is wrong with the build: the operator's action is
    ///   to stop the other connector, or to wait.
    /// * `130` — interrupted before an orderly completion could be
    ///   recorded: a stop request (SIGINT or SIGTERM) that arrived before
    ///   the session was ready, a second one that abandoned the drain, or
    ///   an orderly stop whose join overran its bound.
    ///   A stop request while the session is live drains and exits `0`
    ///   with a `stopped` event instead (M6-C23, M6-C27).
    /// * `8` — `status` found no supervisor running for the profile (M6-06).
    ///   Not a failure of anything: nothing is running. Kept apart from `4`
    ///   because the action is to start `connect`, not to check a network.
    ///   A supervisor socket, lock or peer that fails the same-user check is
    ///   `3` (`IPC_UNAUTHORIZED`, authorization denied).
    /// * `9` — `connect` did not start because it cannot hold the profile
    ///   lock: another supervisor holds it (`SUPERVISOR_RUNNING`), or it
    ///   could not be taken (`SUPERVISOR_LOCK_FAILED`). Its own status, and
    ///   not `7`, since the M6-06 review: `7` is restarted by the example
    ///   service unit (a relay's stale `OWNER_BUSY` heals by waiting), while
    ///   a second supervisor never heals by restarting, so the unit lists `9`
    ///   in `RestartPreventExitStatus`.
    /// * `RENEWAL_PENDING` and `RENEWAL_NOT_PENDING` (M0-07) are `2`:
    ///   nothing was attempted, and the fix is the command line -- complete
    ///   the pending renewal or discard it, or request one first. A renewal
    ///   certificate that fails a check is `CREDENTIAL_ERROR`, `3`, exactly
    ///   as `credentials import` reports it. `RENEWAL_LOCKED` is `7`: another
    ///   renewal holds the lock for a few file operations, so waiting and
    ///   retrying is the action, and a `connect` that met it is restarted.
    /// * `1` — genuinely unexpected: a protocol violation, a failed
    ///   supervisor, or a signal subsystem error. After this change `1`
    ///   means what it says.
    ///
    /// Exit `6` (`OUTCOME_UNKNOWN`) stays documented in `docs/runtime.md`
    /// and is deliberately **absent** here: no path in this binary can
    /// currently produce it. A variant nothing constructs would be a
    /// surface that looks covered and is not, so the gap is named in the
    /// documentation instead of being faked in the type.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::InvalidInvocation | Self::ConfigError | Self::InvalidConfig => 2,
            Self::RenewalPending | Self::RenewalNotPending => 2,
            Self::CredentialError | Self::IpcUnauthorized => 3,
            Self::TransportError | Self::SessionClosed | Self::AuthorizationStale => 4,
            // Retryable, and reported under these names only by a host that
            // retries them (`Resilience::Unattended`): the relay could not
            // be reached as itself. `connect` folds them into the statuses
            // it has published, `3` and `1`.
            Self::RelayUntrusted | Self::TlsVersionUnsupported => 4,
            Self::DeadlineExceeded => 5,
            Self::OwnerBusy | Self::ResourceExhausted => 7,
            Self::RenewalLocked => 7,
            Self::SupervisorRunning | Self::SupervisorLockFailed => 9,
            Self::SupervisorAbsent => 8,
            Self::Cancelled => 130,
            Self::ProtocolError
            | Self::ProtocolUnsupported
            | Self::SupervisorFailed
            | Self::SignalError => 1,
        }
    }

    /// Classify a connector error. Exhaustive over `ClientError` on purpose:
    /// a new variant there must be classified here or the binary does not
    /// build.
    pub fn from_client(error: &ClientError) -> Self {
        match error {
            ClientError::Config(_) => Self::InvalidConfig,
            ClientError::Credential(_) => Self::CredentialError,
            ClientError::Invalid(_) => Self::InvalidInvocation,
            ClientError::Protocol(_) => Self::ProtocolError,
            ClientError::ProtocolUnsupported(_) => Self::ProtocolUnsupported,
            ClientError::Transport { .. }
            | ClientError::ConnectionLimit { .. }
            | ClientError::RetryAfter { .. } => Self::TransportError,
            ClientError::OwnerBusy => Self::OwnerBusy,
            ClientError::TlsRefused(_) => Self::CredentialError,
            ClientError::GatewayCredentialDenied => Self::CredentialError,
            ClientError::RelayUntrusted(_) => Self::RelayUntrusted,
            ClientError::TlsVersionUnsupported => Self::TlsVersionUnsupported,
            ClientError::HandshakeTimeout => Self::DeadlineExceeded,
            ClientError::AuthorizationExpired => Self::AuthorizationStale,
            ClientError::QueueLimit | ClientError::OpenRetentionFull => Self::ResourceExhausted,
            ClientError::Cancelled => Self::Cancelled,
            ClientError::SupervisorPanicked => Self::SupervisorFailed,
        }
    }
}

impl Cause {
    /// Classify a renewal failure (M0-07). Exhaustive, no fallback.
    pub fn from_renewal(error: &RenewalError) -> Self {
        match error {
            RenewalError::Pending { .. } => Self::RenewalPending,
            RenewalError::NotPending => Self::RenewalNotPending,
            // The CSR output path is a command-line argument: fix it.
            RenewalError::CsrExists | RenewalError::CsrOutputIsCredential => {
                Self::InvalidInvocation
            }
            RenewalError::Locked => Self::RenewalLocked,
            // The profile names its files in a way rename cannot renew.
            RenewalError::Unsupported(_) => Self::ConfigError,
            // Every credential refusal is `credentials import`'s own class.
            RenewalError::UnsupportedPlatform
            | RenewalError::NoCurrentCredential(_)
            | RenewalError::PendingKeyUnusable(_)
            | RenewalError::IssuedUnreadable(_)
            | RenewalError::Refused(_)
            | RenewalError::IssuerChanged(_)
            | RenewalError::UntrustedChain(_)
            | RenewalError::ServerTrust(_)
            | RenewalError::Io { .. }
            | RenewalError::Interrupted(_) => Self::CredentialError,
        }
    }

    /// Classify a supervisor IPC failure (M6-06). Exhaustive, no fallback.
    pub fn from_ipc(error: crate::supervisor_ipc::IpcError) -> Self {
        use crate::supervisor_ipc::IpcError;
        match error {
            IpcError::Absent => Self::SupervisorAbsent,
            IpcError::Busy => Self::SupervisorRunning,
            IpcError::Unauthorized(_) => Self::IpcUnauthorized,
            IpcError::PathTooLong => Self::ConfigError,
            IpcError::Timeout => Self::DeadlineExceeded,
            IpcError::Malformed => Self::ProtocolError,
            IpcError::Io(_) => Self::TransportError,
            IpcError::LockFailed(_) => Self::SupervisorLockFailed,
            IpcError::Unsupported => Self::InvalidInvocation,
        }
    }
}

/// A terminal failure of the supervisor, or of a CLI command: the closed
/// [`Cause`], a bounded human-readable message, and whether repeating the
/// same invocation later can succeed.
#[derive(Debug)]
pub struct SupervisorError {
    pub cause: Cause,
    pub message: String,
    pub retryable: bool,
}

impl std::fmt::Display for SupervisorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code(), self.message)
    }
}

impl std::error::Error for SupervisorError {}

impl SupervisorError {
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            cause: Cause::InvalidInvocation,
            message: message.into(),
            retryable: false,
        }
    }

    pub fn from_client(error: ClientError) -> Self {
        Self {
            cause: Cause::from_client(&error),
            message: error.to_string(),
            retryable: error.retryable(),
        }
    }

    pub fn from_renewal(error: &RenewalError) -> Self {
        Self {
            cause: Cause::from_renewal(error),
            message: error.to_string(),
            retryable: matches!(error, RenewalError::Locked),
        }
    }

    pub fn from_ipc(error: crate::supervisor_ipc::IpcError) -> Self {
        Self {
            cause: Cause::from_ipc(error),
            message: error.to_string(),
            retryable: matches!(
                error,
                crate::supervisor_ipc::IpcError::Absent | crate::supervisor_ipc::IpcError::Timeout
            ),
        }
    }

    #[must_use]
    pub fn code(&self) -> &'static str {
        self.cause.code()
    }

    /// Whether the session ended because this host moved or slept
    /// (`[connection] follow_network`).
    fn host_moved(&self) -> bool {
        self.cause == Cause::TransportError
            && [crate::NETWORK_CHANGED, crate::HOST_SLEPT].contains(&self.message.as_str())
    }

    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.cause.exit_code()
    }
}

/// A request to stop, as delivered to this process.
///
/// SIGINT and SIGTERM are **one** request with two spellings: Ctrl-C at a
/// terminal sends the first, and a service manager (systemd, launchd) sends
/// the second by default. Both take the same orderly path below; the name is
/// kept only so the diagnostic can say which one arrived.
///
/// **`tunnel-exit-node disconnect` is a third spelling of the same request**
/// (task row M0-03, coordinator decision 2026-09-28): the same-user peer on
/// the supervisor socket asks, and the request enters this path exactly as
/// SIGTERM would, with the same bounds and the same second-request rule.
///
/// **An embedding host's own request is a fourth** (task row E1-07): it has
/// no signals to receive, and asks through a [`StopChannel`] or a
/// [`TokenStop`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopRequest {
    Interrupt,
    // SIGTERM has no Windows counterpart here: Ctrl-C arrives as `Interrupt`.
    Terminate,
    /// A `disconnect` request on the supervisor socket (Unix only in
    /// practice: no other platform has the socket).
    Disconnect,
    /// The embedding host asked, through its own [`StopSource`].
    Embedder,
}

impl StopRequest {
    /// The request's name in diagnostics and in the `stopped` event.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
            Self::Disconnect => "disconnect",
            Self::Embedder => "stop request",
        }
    }
}

/// The next `disconnect` request, or never. Cancel-safe (`mpsc::recv` is).
/// A closed channel -- the IPC server has stopped -- is not a stop request
/// and not an error: the signals still stop the process.
async fn next_disconnect(receiver: &mut Option<tokio::sync::mpsc::Receiver<()>>) {
    if let Some(channel) = receiver.as_mut()
        && channel.recv().await.is_some()
    {
        return;
    }
    *receiver = None;
    std::future::pending::<()>().await;
}

/// How long a cancelled connect attempt may take to unwind before it is
/// dropped. The attempt observes its cancellation token at every await, so
/// this is a ceiling on a defect, not an expected wait; dropping the future
/// closes whatever socket it still owns either way.
const CANCELLED_CONNECT_UNWIND: std::time::Duration = std::time::Duration::from_secs(2);

/// The diagnostic for a stop request that arrived before the session was
/// ready: `CANCELLED`, exit `130`. Nothing was established, so there is no
/// orderly completion to record -- which is exactly what `130` means.
fn interrupted_before_ready(signal: StopRequest) -> SupervisorError {
    SupervisorError {
        cause: Cause::Cancelled,
        message: format!(
            "{} received before the session was ready; the connect attempt was cancelled",
            signal.name()
        ),
        retryable: false,
    }
}

/// How a bounded wait ended.
#[derive(Debug)]
enum Bounded<T> {
    Done(T),
    TimedOut,
    /// Another stop request arrived first.
    Interrupted(StopRequest),
}

/// Wait for `work` for at most `bound`, unless another stop request arrives
/// first -- **every** wait on the stop path goes through this, so that "a
/// second signal always exits at once" and "nothing waits forever" hold in
/// each window rather than in the ones someone remembered (M6-C23 review).
/// `biased` so a stop request that is already pending wins over work that
/// happens to be ready in the same poll.
async fn bounded<F, S>(
    work: F,
    bound: std::time::Duration,
    next_stop: S,
) -> Result<Bounded<F::Output>, SupervisorError>
where
    F: std::future::Future,
    S: std::future::Future<Output = Result<StopRequest, SupervisorError>>,
{
    tokio::select! {
        biased;
        second = next_stop => Ok(Bounded::Interrupted(second?)),
        result = tokio::time::timeout(bound, work) => {
            Ok(result.map_or(Bounded::TimedOut, Bounded::Done))
        }
    }
}

/// `CANCELLED` for a stop request that abandoned a wait on the stop path.
fn abandoned(
    second: StopRequest,
    first: Option<StopRequest>,
    waiting_for: &str,
) -> SupervisorError {
    let message = match first {
        Some(first) => format!(
            "{} received during the orderly stop {} began, while waiting for {waiting_for}; exiting without waiting",
            second.name(),
            first.name()
        ),
        None => format!(
            "{} received while waiting for {waiting_for}; exiting without waiting",
            second.name()
        ),
    };
    SupervisorError {
        cause: Cause::Cancelled,
        message,
        retryable: false,
    }
}

/// Join the connector after a stop request: bounded by `bound`, and
/// abandoned at once by a **second** request.
///
/// Once the handlers are installed a signal no longer kills the process, so
/// without this a drain that hung would leave an operator with nothing short
/// of `SIGKILL`. Either way out reports `CANCELLED` (exit `130`): the drain
/// did not complete, which is what that status means. The join's own result
/// is not the diagnostic: the stop was requested, and the connector reports
/// a requested stop as success, unchanged from the SIGINT-only path.
async fn join_after_stop<J, S>(
    join: J,
    bound: std::time::Duration,
    next_stop: S,
    first: StopRequest,
) -> Result<(), SupervisorError>
where
    J: std::future::Future,
    S: std::future::Future<Output = Result<StopRequest, SupervisorError>>,
{
    match bounded(join, bound, next_stop).await? {
        Bounded::Done(_) => Ok(()),
        Bounded::Interrupted(second) => {
            Err(abandoned(second, Some(first), "the connector to drain"))
        }
        Bounded::TimedOut => Err(SupervisorError {
            cause: Cause::Cancelled,
            message: format!(
                "the orderly stop {} began did not complete within {} s; exiting without it",
                first.name(),
                bound.as_secs()
            ),
            retryable: false,
        }),
    }
}

/// Bound on joining the connector after a stop request: the configured
/// replacement handshake deadline plus the rotation overlap, the longest a
/// drain that was mid-rotation can legitimately need (40 s with the
/// defaults). The same derivation as the M7 liveness gate's join bound,
/// minus the interval, which a stop does not wait for.
fn stop_join_bound(config: &ConnectConfig) -> std::time::Duration {
    std::time::Duration::from_secs(
        config
            .rotation
            .handshake_timeout_seconds
            .saturating_add(config.rotation.overlap_seconds),
    )
}

/// How one session of `connect` ended, as the reconnect loop needs it.
enum SessionEnd {
    /// A stop request ended it in order; the `stopped` event is printed.
    Stopped,
    /// It ended by itself, or never became ready.
    Failed {
        error: SupervisorError,
        /// The session that was ready, if one was, and for how long.
        ready: Option<(String, std::time::Duration)>,
        /// The least wait the relay asked for before a retry: a
        /// `CONNECTION_LIMIT` refusal's `retry_after_ms` (M6-C194).
        retry_after: Option<std::time::Duration>,
        /// Whether the relay may have registered it: its HELLO went out.
        hello_sent: bool,
    },
}

/// Whether `connect` may reconnect after a session ended with this cause
/// (task row M6-C23). **Exhaustive with no fallback arm**, like
/// `Cause::exit_code`: a new cause cannot compile until someone decides
/// whether retrying it could ever help. The justification of each arm, from
/// the code that produces the cause, is in docs/runtime.md ("Reconnecting").
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReconnectClass {
    Retryable,
    /// Retryable, with the delay at the policy's maximum from the first
    /// attempt: it says nothing about this device, and is unlikely to clear
    /// in seconds.
    RetryableAtMax,
    /// Retryable only while the owner slot the relay reports busy can be
    /// this process's own previous session, whose lease has not yet lapsed.
    OwnerBusy,
    /// Terminal for `connect` until a session was ready in this process, and
    /// otherwise as [`ReconnectClass::RetryableAtMax`] (M6-C895).
    Violation,
    Terminal,
}

impl Cause {
    fn reconnect_class(self) -> ReconnectClass {
        match self {
            // Local input: nothing a retry does changes the file or the flags,
            // and the profile is not re-read.
            Self::InvalidInvocation | Self::ConfigError | Self::InvalidConfig => {
                ReconnectClass::Terminal
            }
            // The local credential could not be loaded, or the relay refused
            // this device's certificate (`ClientError::TlsRefused`), proof or
            // identity. Under `Resilience::Published` also an endpoint whose
            // certificate this client could not validate.
            Self::CredentialError => ReconnectClass::Terminal,
            // Nothing authenticated was heard: a wrong `server_ca`, but as
            // readily a captive portal, an inspecting proxy, a load
            // balancer's default certificate or TLS policy. Only a host
            // that asked (`Resilience::Unattended`) sees these causes.
            Self::RelayUntrusted | Self::TlsVersionUnsupported => ReconnectClass::RetryableAtMax,
            // Refused TCP, a reset, EOF, a closed socket, a failed rotation or
            // retained recovery, a relay that closed the session: exactly what a
            // relay restart, a network change or a laptop waking produce.
            Self::TransportError | Self::SessionClosed => ReconnectClass::Retryable,
            // A handshake that did not finish in 10 s: a blackholed route or a
            // relay too busy to answer; a later attempt can succeed.
            Self::DeadlineExceeded => ReconnectClass::Retryable,
            // Produced when one stream's operation-authorization deadline
            // lapsed with a frame already queued (lib.rs, the data writer and
            // `dispatch_fin`): the session is failed so the queued side effect
            // cannot be replayed. It is not a revoked credential; a fresh
            // session starts with no streams and fresh authorizations.
            Self::AuthorizationStale => ReconnectClass::Retryable,
            // A per-session local budget (queue or OPEN retention); the
            // library's own doc says the caller must start a fresh session.
            Self::ResourceExhausted => ReconnectClass::Retryable,
            Self::OwnerBusy => ReconnectClass::OwnerBusy,
            // The peer broke the protocol: a defect on either side, met under
            // load or in a rare order, or something on the way. It says
            // nothing about this device. On an operator's first attempt it is
            // more likely the wrong address, so `connect` reports it then.
            // A device that has served must not leave for good over it.
            Self::ProtocolError => ReconnectClass::Violation,
            // Our own cancellation; a relay that stated that it does not
            // speak this client's protocol major; a panicked supervisor; a
            // broken signal subsystem. A retry repeats each of them.
            Self::Cancelled
            | Self::ProtocolUnsupported
            | Self::SupervisorFailed
            | Self::SignalError => ReconnectClass::Terminal,
            // Supervisor IPC causes arise before the first attempt (the
            // profile lock) or in `status`, never from a session.
            Self::SupervisorAbsent
            | Self::SupervisorRunning
            | Self::SupervisorLockFailed
            | Self::IpcUnauthorized => ReconnectClass::Terminal,
            // Renewal causes arise in `credentials renew`, or in `connect`
            // before its first attempt (recovering an interrupted renewal).
            Self::RenewalPending | Self::RenewalNotPending | Self::RenewalLocked => {
                ReconnectClass::Terminal
            }
        }
    }
}

/// How long this process may be refused as `OWNER_BUSY` after a session of its
/// own before that reads as another connector rather than as that session's
/// lease. An attempt that failed otherwise counts like a session, because the
/// relay may have registered it before this side gave up.
///
/// It runs from the **first refusal** after that, not from its end (LOSS-09).
/// One wait between attempts can be as long as the window, so after a long
/// time without a network, or without a relay, the first refusal of all came
/// too late: 171 of 20,000 exits left for good.
///
/// A device that has served in this process stays in any case, as after a
/// violation (M6-C895), because how long it was refused cannot tell another
/// connector from a relay that is slow to let go. It only asks less often from
/// then on. A second connector that never had a session still ends.
///
/// The relay bounds its owner lease to 18..=30 s (`owner_lease` in
/// `tunnel-relay`'s config), which is how long a **dead relay's** owner
/// record outlives it (measured about 30 s); twice the maximum covers that.
/// It also covers a relay that is still running and still holds the old
/// session because the device's side of the path vanished (a network change,
/// a NAT or VPN drop): since M6-C68 that relay pings the control socket every
/// `DEVICE_CONTROL_PING_INTERVAL` and ends a session that has sent nothing
/// for `DEVICE_CONTROL_IDLE_TIMEOUT` (30 s), releasing the owner slot, so the
/// refusals stop well inside this window (asserted below). Before M6-C68 the
/// relay never noticed and every reconnect was refused until this window
/// ended and the process exited 7 (measured by the M6-C23 review: 78
/// refusals, exit 7 at 60.7 s). Outside the window -- including a
/// fresh process's first attempt, which has no previous session, unless
/// [`SupervisorOptions::owner_busy_startup_grace`] is on --
/// `OWNER_BUSY` is terminal, so a second connector for the same device still
/// exits 7; the only witness of that rule with reconnect on is the unit test
/// `owner_busy_never_ends_a_device_that_has_served`.
const OWNER_BUSY_RECONNECT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
// M6-C68: a relay that lost the device's path evicts it after at most
// `DEVICE_CONTROL_IDLE_TIMEOUT` of silence plus its bounded 5 s disconnect
// hand-off; the window must outlast that with room for a backoff step.
const _: () = assert!(
    OWNER_BUSY_RECONNECT_WINDOW.as_secs()
        >= tunnel_protocol::DEVICE_CONTROL_IDLE_TIMEOUT.as_secs() + 5 + 15
);

/// The most a retry of a stale-lease `OWNER_BUSY` waits before its jitter
/// (M6-C302).
///
/// A stale owner record clears at a known time: when its lease lapses, at
/// most 30 s after the session ended. The ordinary delay doubles on every
/// refusal, so by then it is 8 to 16 s or 16 to 32 s and the first attempt
/// to succeed lands that much later. Measured on the deployment smoke test,
/// where a Redis restart keeps the relay from releasing the record: device
/// traffic returned 40 to 52 s after Redis did (six local runs, one hosted
/// at 44 s, one hosted failure of the 60 s budget), with refusals at about
/// 2, 5, 12 and 27 s and the reconnect at 49 s in the run that was timed
/// attempt by attempt. Held at 5 s the wait after the lease lapses is at
/// most 5 s.
///
/// The cost is refusals: a device makes about eight attempts in those 30 s
/// instead of about five (derived from the delays, not counted), each a TLS
/// handshake and a refused HELLO. It applies only while `OWNER_BUSY` is
/// retried at all, which the window and the grace bound to 60 s.
const OWNER_BUSY_RETRY_CEILING: std::time::Duration = std::time::Duration::from_secs(5);

/// How long after this supervisor started an `OWNER_BUSY` refusal is still
/// read as the lease of a **previous process** for the same device, when
/// [`SupervisorOptions::owner_busy_startup_grace`] is on. The same length as
/// `OWNER_BUSY_RECONNECT_WINDOW`, for the same reason: the relay holds a
/// dead session's owner lease for at most 30 s, and twice that covers it
/// with room for a backoff step. Measured from the supervisor's start, not
/// from the first refusal, so a host that keeps the device from connecting
/// for other reasons does not extend it.
pub const OWNER_BUSY_STARTUP_GRACE: std::time::Duration = OWNER_BUSY_RECONNECT_WINDOW;

/// The least width of the window an unattended host's **first** retry is
/// drawn from (second E1 review).
///
/// When a relay restarts, every device it held loses its session in the
/// same instant and makes its first retry. With equal jitter over the
/// default `initial_delay_ms` (1 s) those retries all land in the same
/// 0.5 s.
///
/// An embedded relay -- the deployment an unattended host connects to --
/// admits a bounded number of connections that are still in their HTTP
/// phase (TLS is ended before it; the phase is the upgrade): `[embedded]
/// max_connections`, and an upgraded socket no longer counts
/// (docs/embedding.md, "Limits"). One more is refused `503
/// CONNECTION_LIMIT` with `Retry-After: 1` and comes back a second later,
/// together with the others that were refused. A device opens two sockets
/// one after the other, so with `h` the time one socket spends in that
/// phase, `N` devices spread uniformly over a window `w` hold about
/// `N * 2h / w` of those permits at a time, which stays under a limit `M`
/// while `N < M * w / 2h`. For `M` = 64 and `h` = 100 ms (an assumption
/// about the path, **not a measurement**): about 160 devices for the 0.5 s
/// window, about 1,600 for 5 s. Ten times the fleet per instance before the
/// first wave is refused is what 5 s buys; the cost is that a lone device
/// reconnects after 2.5 s on average instead of 0.75 s.
///
/// The standalone relay's listener is different and this number does not
/// rest on it: docs/runtime.md says its 64 permits are each held for the
/// whole HTTP connection, which bounds connections, not only handshakes.
/// There the wider window spreads TLS handshakes, nothing more.
///
/// Only the first retry is widened: from the second on the ceiling has
/// doubled and its half-ceiling spread is already a second or more.
/// `tunnel-exit-node connect` keeps the delays it has published
/// ([`Resilience::Published`]).
pub const FIRST_RETRY_SPREAD: std::time::Duration = std::time::Duration::from_secs(5);

/// What the host chose to tolerate: [`SupervisorOptions`]' policy fields,
/// as the reconnect policy reads them.
#[derive(Clone, Copy, Debug, Default)]
struct Tolerance {
    owner_busy_startup_grace: bool,
    resilience: Resilience,
}

/// The reconnect policy for this run: the profile's `[reconnect]` table,
/// with `--no-reconnect` able to switch it off, and the host's tolerance.
#[derive(Clone, Copy, Debug)]
struct ReconnectPolicy {
    enabled: bool,
    initial: std::time::Duration,
    max: std::time::Duration,
    max_attempts: u32,
    tolerance: Tolerance,
}

impl ReconnectPolicy {
    fn new(config: &crate::ReconnectConfig, no_reconnect: bool, tolerance: Tolerance) -> Self {
        Self {
            enabled: config.enabled && !no_reconnect,
            initial: std::time::Duration::from_millis(config.initial_delay_ms),
            max: std::time::Duration::from_millis(config.max_delay_ms),
            max_attempts: config.max_attempts,
            tolerance,
        }
    }

    /// The upper bound of the delay before the `attempt`-th consecutive
    /// retry: `initial * 2^(attempt-1)`, capped at `max`.
    fn ceiling(&self, attempt: u32) -> std::time::Duration {
        let factor = 1u32
            .checked_shl(attempt.saturating_sub(1).min(31))
            .unwrap_or(u32::MAX);
        self.initial.saturating_mul(factor).min(self.max)
    }

    /// The delay before the `attempt`-th consecutive retry: uniform in
    /// `[ceiling/2, ceiling]` ("equal jitter"). The floor keeps a relay that
    /// refuses at once from turning the loop into a busy loop; the spread of
    /// half the ceiling is what separates devices that lost the same relay at
    /// the same instant.
    ///
    /// **The first retry of an unattended host is spread wider**
    /// ([`Resilience::Unattended`]): uniform over `[0, w]` ("full jitter")
    /// with `w = max(initial, FIRST_RETRY_SPREAD)`, capped at the policy's
    /// maximum. See [`FIRST_RETRY_SPREAD`] for why.
    fn delay(&self, attempt: u32, random: u64) -> std::time::Duration {
        if attempt == 1 && self.tolerance.resilience == Resilience::Unattended {
            let window = millis(self.initial.max(FIRST_RETRY_SPREAD).min(self.max));
            return std::time::Duration::from_millis(match window.checked_add(1) {
                Some(values) => random % values,
                None => random,
            });
        }
        Self::equal_jitter(self.ceiling(attempt), random)
    }

    /// The delay before a retry of something unlikely to clear soon
    /// ([`ReconnectClass::RetryableAtMax`]): the same equal jitter over the
    /// policy's maximum, whatever the attempt -- `[max/2, max]`, so devices
    /// behind one misconfigured endpoint still do not retry together.
    fn delay_at_max(&self, random: u64) -> std::time::Duration {
        Self::equal_jitter(self.max, random)
    }

    /// The delay before a retry of an `OWNER_BUSY` refusal that is read as a
    /// stale lease ([`ReconnectClass::OwnerBusy`], inside the window or the
    /// grace): the ordinary delay, with its ceiling held at
    /// [`OWNER_BUSY_RETRY_CEILING`]. The jitter is kept -- `[c/2, c]` over
    /// the held ceiling -- so devices refused by the same relay still do not
    /// retry together. The first retry is the ordinary one, which keeps an
    /// unattended host's wider first spread.
    fn delay_owner_busy(&self, attempt: u32, random: u64) -> std::time::Duration {
        if attempt <= 1 {
            return self.delay(attempt, random);
        }
        Self::equal_jitter(self.ceiling(attempt).min(OWNER_BUSY_RETRY_CEILING), random)
    }

    fn equal_jitter(ceiling: std::time::Duration, random: u64) -> std::time::Duration {
        let ceiling = u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX);
        let floor = ceiling / 2;
        let spread = ceiling - floor;
        std::time::Duration::from_millis(floor + random % (spread + 1))
    }
}

/// The `failure_policy` a `ready` or `stopped` event publishes. The library's
/// [`TRANSPORT_FAILURE_POLICY`] says "there is no automatic reconnect", which is
/// true of one `connect` call and was true of this binary before M6-C23; with
/// the reconnect loop on it is not, so the event says what this process does.
const RECONNECTING_FAILURE_POLICY: &str = "when the session ends, close control and data and require a fresh session; nothing is replayed after the end; a retryable end is retried as a fresh session after bounded backoff";

impl ReconnectPolicy {
    fn failure_policy(&self) -> &'static str {
        if self.enabled {
            RECONNECTING_FAILURE_POLICY
        } else {
            TRANSPORT_FAILURE_POLICY
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The validity window of this device's certificate chain -- the latest
/// `notBefore` and the earliest `notAfter`, as unix seconds, the rule
/// `doctor` applies -- or `None` if it cannot be read.
fn device_certificate_window(config: &ConnectConfig) -> Option<(i64, i64)> {
    // The pinned chain when there is one (M0-07): the certificate this
    // supervisor presents, not whatever a renewal has since put on disk.
    let chain = match &config.credentials.pinned {
        Some(pinned) => pinned.certificate_chain().ok()?,
        None => {
            crate::credentials::load_certificates(&config.credentials.client_certificate).ok()?
        }
    };
    let mut window: Option<(i64, i64)> = None;
    for certificate in &chain {
        let (not_before, not_after) = crate::certificate_validity::validity(certificate.as_ref())?;
        window = Some(match window {
            None => (not_before, not_after),
            Some((before, after)) => (before.max(not_before), after.min(not_after)),
        });
    }
    window
}

/// Classify a failed connect attempt, which differs from
/// `SupervisorError::from_client` in exactly one case (task row M6-C23).
///
/// The relay refused this device's certificate with `certificate_expired`,
/// which rustls sends for an expired **and** for a not-yet-valid
/// certificate, judged on the relay's clock. The relay cannot say which; this
/// process can, because it holds the certificate and its own clock:
///
/// * `notAfter` has passed here too: the certificate is expired. No retry
///   fixes that, so it is terminal `CREDENTIAL_ERROR` (exit `3`) naming the
///   time -- the tester needs to see this error, not a backoff loop.
/// * Otherwise -- not yet valid here either (a CA clock ahead, or a
///   `notBefore` stamped at signing time), or valid here (the relay's clock
///   differs from this host's): retryable `TRANSPORT_ERROR`, and the message
///   says clock skew is the likely cause. A certificate that becomes valid
///   is then accepted on a later attempt without anyone restarting anything.
///
/// A certificate that cannot be read here keeps the retryable transport
/// classification: nothing proves it expired.
pub(crate) fn attempt_error(
    error: ClientError,
    config: &ConnectConfig,
    now: i64,
) -> SupervisorError {
    let ClientError::Transport { scope, .. } = &error else {
        return SupervisorError::from_client(error);
    };
    if *scope != crate::DEVICE_CERTIFICATE_NOT_CURRENT_SCOPE {
        return SupervisorError::from_client(error);
    }
    let reported = error.to_string();
    match device_certificate_window(config) {
        Some((_, not_after)) if not_after <= now => SupervisorError {
            cause: Cause::CredentialError,
            message: format!(
                "{reported}; this device's certificate expired at unix time {not_after} on this host's clock too: renew it"
            ),
            retryable: false,
        },
        Some((not_before, _)) if not_before > now => SupervisorError {
            cause: Cause::TransportError,
            message: format!(
                "{reported}; it is not valid until unix time {not_before} on this host's clock either (its issuer's clock is likely ahead); retrying"
            ),
            retryable: true,
        },
        Some((not_before, not_after)) => SupervisorError {
            cause: Cause::TransportError,
            message: format!(
                "{reported}; it is valid on this host's clock (unix time {not_before} to {not_after}), so the relay's clock likely differs from this host's; retrying"
            ),
            retryable: true,
        },
        None => SupervisorError::from_client(error),
    }
}

/// A random value for the jitter. `uuid`'s v4 generator draws from the
/// operating system's generator, which is what jitter needs: independent
/// across devices, not reproducible.
pub(crate) fn jitter_random() -> u64 {
    uuid::Uuid::new_v4().as_u64_pair().0
}

/// What the loop decided after a session ended.
#[derive(Debug, Eq, PartialEq)]
enum ReconnectDecision {
    Exit,
    Retry {
        attempt: u32,
        delay: std::time::Duration,
    },
}

impl ReconnectDecision {
    /// The retry of a device that its relay let go. The relay spreads those,
    /// and calls wait two seconds for one of them (task row M7-C268).
    fn at_once(self, random: u64) -> Self {
        match self {
            Self::Exit => Self::Exit,
            Self::Retry { attempt, .. } => Self::Retry {
                attempt,
                delay: std::time::Duration::from_millis(random % millis(crate::LET_GO_SPREAD)),
            },
        }
    }

    /// Never retry sooner than the relay asked (task row M6-C194).  A shorter
    /// backoff delay starts after a `CONNECTION_LIMIT` refusal's
    /// `retry_after_ms`.  A mere floor would undo its jitter: a first delay is
    /// at most a second, so everyone who was told to wait a second would come
    /// back in the same instant.  A longer delay already does what the relay
    /// asked and stays, because in a crowd every added second counts.  The
    /// hint is already capped by the library.
    fn honouring(self, retry_after: Option<std::time::Duration>) -> Self {
        match (self, retry_after) {
            (Self::Retry { attempt, delay }, Some(hint)) => Self::Retry {
                attempt,
                delay: if delay > hint { delay } else { hint + delay },
            },
            (decision, _) => decision,
        }
    }
}

/// A session this old has worked: the failures before it no longer count for
/// the wait.  T3 machines have the same rule.
pub(crate) const WORKED: std::time::Duration = std::time::Duration::from_secs(5);

/// The loop's memory between sessions.
#[derive(Debug, Default)]
struct ReconnectState {
    /// Consecutive attempts that failed, or whose session did not stay ready
    /// for `max`.  This is what is reported and what `max_attempts` limits.
    failures: u32,
    /// Attempts that failed in a row, and sessions in a row that did not stay
    /// ready for `max`.  Each has a wait that grows by itself: a relay that
    /// accepts and drops at once is met with longer and longer waits, and one
    /// that serves again owes nothing to the time when it did not (M6-C941).
    failed: u32,
    ended_soon: u32,
    /// Sessions that became ready in this process.
    sessions: u64,
    /// When this process last lost a ready session, or an attempt that may
    /// have registered.  The relay may hold either for a while.
    last_own_end: Option<tokio::time::Instant>,
    /// The first `OWNER_BUSY` refusal since then.
    refused_since: Option<tokio::time::Instant>,
    /// When the supervisor started; `None` only in tests that do not say.
    started: Option<tokio::time::Instant>,
}

impl ReconnectState {
    /// A session that was ready ended because its relay stops in order.  That
    /// says nothing about the next relay, and in an update of several relays a
    /// device can be moved as often as there are relays, each time after a few
    /// seconds (task row M7-C265).
    fn relay_stopped(&mut self) {
        self.failures = 0;
    }

    /// An attempt sent its HELLO and then failed with `cause`, before a
    /// session was ready.  Unless the relay refused it, it may have taken the
    /// owner slot: a relay that a whole fleet returns to answers late.  Without
    /// this the next refusal, a minute after the session, ended the supervisor.
    ///
    /// An attempt that never got as far as a HELLO must not come here.  Failed
    /// dials would otherwise keep a second process for the same device
    /// retrying against the first one for good.
    fn may_have_registered(&mut self, cause: Cause, now: tokio::time::Instant) {
        if cause.reconnect_class() == ReconnectClass::Retryable {
            self.own_end(now);
        }
    }

    /// The session ended because this host moved or slept: neither the relay
    /// nor the path failed. On a train the wait would otherwise double with
    /// every network.
    fn moved(&mut self) {
        self.failures = 0;
        self.failed = 0;
        self.ended_soon = 0;
    }

    fn own_end(&mut self, now: tokio::time::Instant) {
        self.last_own_end = Some(now);
        self.refused_since = None;
    }

    fn decide(
        &mut self,
        policy: &ReconnectPolicy,
        cause: Cause,
        ready: Option<std::time::Duration>,
        now: tokio::time::Instant,
        random: u64,
    ) -> ReconnectDecision {
        if let Some(lasted) = ready {
            self.sessions += 1;
            self.own_end(now);
            if lasted >= WORKED {
                // Its end is the first of the next row.
                self.failed = 1;
            }
            if lasted >= policy.max {
                self.failures = 0;
                self.ended_soon = 0;
            }
        }
        let class = cause.reconnect_class();
        let refused_for = match class {
            ReconnectClass::OwnerBusy => now.duration_since(*self.refused_since.get_or_insert(now)),
            _ => std::time::Duration::ZERO,
        };
        let retryable = match class {
            ReconnectClass::Retryable | ReconnectClass::RetryableAtMax => true,
            ReconnectClass::Terminal => false,
            ReconnectClass::Violation => {
                self.sessions != 0 || policy.tolerance.resilience == Resilience::Unattended
            }
            ReconnectClass::OwnerBusy => {
                // This process's own previous session, or -- when the host
                // asked for the grace -- a previous process's.
                let own_session = self.sessions != 0
                    || (self.last_own_end.is_some() && refused_for < OWNER_BUSY_RECONNECT_WINDOW);
                let previous_process = policy.tolerance.owner_busy_startup_grace
                    && self.started.is_some_and(|started| {
                        now.duration_since(started) < OWNER_BUSY_STARTUP_GRACE
                    });
                own_session || previous_process
            }
        };
        if !policy.enabled || !retryable {
            return ReconnectDecision::Exit;
        }
        self.failures = self.failures.saturating_add(1);
        let row = match ready {
            Some(_) => &mut self.ended_soon,
            None => &mut self.failed,
        };
        *row = row.saturating_add(1);
        let row = *row;
        if policy.max_attempts != 0 && self.failures > policy.max_attempts {
            return ReconnectDecision::Exit;
        }
        ReconnectDecision::Retry {
            attempt: self.failures,
            delay: match class {
                ReconnectClass::RetryableAtMax | ReconnectClass::Violation => {
                    policy.delay_at_max(random)
                }
                // No dead session is held that long. Somebody else has the
                // place, so ask less often from here on.
                ReconnectClass::OwnerBusy if refused_for >= OWNER_BUSY_RECONNECT_WINDOW => {
                    policy.delay_at_max(random)
                }
                ReconnectClass::OwnerBusy => policy.delay_owner_busy(row, random),
                ReconnectClass::Retryable | ReconnectClass::Terminal => policy.delay(row, random),
            },
        }
    }
}

fn millis(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// `CANCELLED` for a stop request that arrived while waiting to reconnect.
///
/// Exit `130`, not `0`: no session is live, so there is no orderly stop to
/// complete -- the same phase rule as a stop before the first session was
/// ready, and the same status a stop 1 ms later, during the next attempt's
/// handshake, gives.
fn interrupted_during_backoff(
    signal: StopRequest,
    attempt: u32,
    last: &SupervisorError,
) -> SupervisorError {
    SupervisorError {
        cause: Cause::Cancelled,
        message: format!(
            "{} received while waiting to reconnect (attempt {attempt}, after {}); no session was live",
            signal.name(),
            last.code()
        ),
        retryable: false,
    }
}

enum BackoffWait {
    Retry,
    Stop(StopRequest),
}

/// Publish a backoff only after registering the one-shot wake that can end it.
/// `ReconnectNow` deliberately stores no permit, so an observer that requests
/// a reconnect from the published backoff must be able to wake this wait.
async fn wait_for_backoff<S, P>(
    stop: &mut Stops<'_, S>,
    reconnect_now: &ReconnectNow,
    delay: std::time::Duration,
    publish: P,
) -> Result<BackoffWait, SupervisorError>
where
    S: StopSource,
    P: FnOnce(),
{
    let woken = reconnect_now.waiting.notified();
    tokio::pin!(woken);
    // Register before publishing `backoff`: observers may synchronously call
    // `ReconnectNow::request()` after seeing that publication.
    woken.as_mut().enable();
    publish();

    // The wait races the stop request, `biased` toward it: a process sleeping
    // in backoff exits on the first signal, not after the delay. The host's
    // `ReconnectNow` ends it early and changes nothing else.
    tokio::select! {
        biased;
        signal = stop.recv() => Ok(BackoffWait::Stop(signal?)),
        () = tokio::time::sleep(delay) => Ok(BackoffWait::Retry),
        () = &mut woken => Ok(BackoffWait::Retry),
    }
}

/// End the backoff once the host is on a `fresh` network, but not before
/// `earliest`.
async fn retry_when_fresh(
    fresh: impl std::future::Future<Output = ()>,
    earliest: tokio::time::Instant,
    reconnect_now: &ReconnectNow,
) -> std::convert::Infallible {
    fresh.await;
    tokio::time::sleep_until(earliest).await;
    reconnect_now.request();
    std::future::pending().await
}

/// The process-wide count of sockets ended by the receive deadline: a
/// session's own count dies with it, and the timeout that ends a session is
/// exactly the one a host wants to still see afterwards.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ReceiveTimeouts {
    ended_sessions: u64,
    last_session: u64,
}

impl ReceiveTimeouts {
    fn observe(&mut self, event: &SupervisorEvent) {
        match event {
            SupervisorEvent::SessionSnapshot(session) => {
                self.last_session = session.socket_receive_timeouts;
            }
            // The next attempt: whatever the last session counted is final.
            SupervisorEvent::ConnectStarted => {
                self.ended_sessions = self.total();
                self.last_session = 0;
            }
            _ => {}
        }
    }

    fn total(self) -> u64 {
        self.ended_sessions.saturating_add(self.last_session)
    }
}

/// The supervisor's side of the local status IPC (M6-06): the snapshot it
/// publishes and the server task answering `status` and `doctor`.
struct SupervisorPublisher {
    status: tokio::sync::watch::Sender<crate::supervisor_ipc::SupervisorStatus>,
    /// The phase the published snapshot's `state`, `attempt`,
    /// `retry_delay_ms` and `session` are projected from.
    phase: SupervisorPhase,
    server: Option<(CancellationToken, tokio::task::JoinHandle<()>)>,
    /// Receive-deadline timeouts of the sessions that have ended, and of the
    /// one last reported: their sum is the snapshot's cumulative count.
    receive_timeouts: ReceiveTimeouts,
    /// For the counters of the TCP sockets, which outlive a session too.
    connection: crate::ConnectionConfig,
    /// `disconnect` requests (M0-03), until `run` merges them into the
    /// stop requests.
    disconnect: Option<tokio::sync::mpsc::Receiver<()>>,
    /// The profile lock, held until the publisher is dropped at the end of
    /// `run` (and released by the kernel on any exit).
    _lock: ProfileLockHold,
}

/// What holds the profile lock: the `flock` on Unix; nothing on other
/// platforms, which have no supervisor IPC and so no lock yet (documented
/// in docs/runtime.md, "Supervisor status IPC").
#[cfg(unix)]
type ProfileLockHold = Option<crate::supervisor_ipc::ProfileLock>;
#[cfg(not(unix))]
type ProfileLockHold = Option<()>;

type IpcServer = Option<(
    CancellationToken,
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::Receiver<()>,
)>;

impl SupervisorPublisher {
    /// Take the profile lock, then bind the profile's supervisor socket.
    ///
    /// **The lock fails closed** (M6-06 review, task row M6-C132): another
    /// supervisor holding it is refused `SUPERVISOR_RUNNING`, exit `9`, and
    /// a lock that cannot be taken for any other reason -- a missing
    /// directory, one other users can write, a lock file that is a symlink or
    /// open to others -- refuses to start as well (`SUPERVISOR_LOCK_FAILED`,
    /// exit `9`, or `IPC_UNAUTHORIZED`, exit `3`): two connectors on one
    /// profile would share one credential and fight over one owner slot, and
    /// a supervisor that cannot prove it is alone must not run. **Only the
    /// socket is optional:** with the lock held, a socket that cannot be
    /// bound (a path too long for `sun_path`, say) leaves this supervisor
    /// running without IPC, with one [`Event::IpcUnavailable`] naming the
    /// code (one stderr line in the CLI); `status` then reports no
    /// supervisor.
    ///
    /// With [`SupervisorIpcMode::Disabled`] neither is attempted (task row
    /// E1-07): the snapshot is published to the observer's channel only.
    fn start<O: Observer>(
        config: &ConnectConfig,
        ipc: SupervisorIpcMode,
        observer: &mut O,
    ) -> Result<Self, SupervisorError> {
        use crate::supervisor_ipc::{ExportStatus, RotationPolicyStatus};
        let initial = SupervisorStatus {
            pid: std::process::id(),
            device_id: config.device_id.clone(),
            certificate_expires_at_unix: device_certificate_window(config)
                .map(|(_, not_after)| not_after),
            rotation_policy: RotationPolicyStatus {
                interval_seconds: config.rotation.interval_seconds,
                handshake_timeout_seconds: config.rotation.handshake_timeout_seconds,
                overlap_seconds: config.rotation.overlap_seconds,
            },
            exports: config
                .exports
                .iter()
                .map(|(name, export)| ExportStatus {
                    name: name.clone(),
                    kind: serde_json::to_value(export.kind)
                        .ok()
                        .and_then(|kind| kind.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                })
                .collect(),
            tcp_start: config.connection.tcp_start_counts(),
            ..SupervisorStatus::default()
        };
        let phase = SupervisorPhase::Starting;
        let mut initial = initial;
        phase.project(&mut initial);
        let (status, receiver) = tokio::sync::watch::channel(initial);
        observer.status_channel(receiver.clone());
        let (server, lock) = match ipc {
            SupervisorIpcMode::ProfileLockAndSocket => {
                start_ipc_server(config, receiver, observer)?
            }
            SupervisorIpcMode::Disabled => (None, None),
        };
        let (server, disconnect) = match server {
            Some((cancel, task, disconnect)) => (Some((cancel, task)), Some(disconnect)),
            None => (None, None),
        };
        Ok(Self {
            status,
            phase,
            server,
            receive_timeouts: ReceiveTimeouts::default(),
            connection: config.connection.clone(),
            disconnect,
            _lock: lock,
        })
    }

    /// Move to the next phase and publish it, with `change` applied to the
    /// snapshot's counters in the same publication.
    ///
    /// An event the current phase does not accept is a defect in the caller:
    /// the phase and the published snapshot are left as they were.
    fn advance_with(
        &mut self,
        event: SupervisorEvent,
        change: impl FnOnce(&mut crate::supervisor_ipc::SupervisorStatus),
    ) {
        self.receive_timeouts.observe(&event);
        let receive_timeouts = self.receive_timeouts.total();
        let tcp_start = self.connection.tcp_start_counts();
        match self.phase.on_event(event) {
            Ok(phase) => {
                self.phase = phase;
                let phase = &self.phase;
                self.status.send_modify(|status| {
                    phase.project(status);
                    status.socket_receive_timeouts = receive_timeouts;
                    status.tcp_start = tcp_start;
                    change(status);
                });
            }
            Err(illegal) => debug_assert!(
                false,
                "supervisor phase {} does not accept {:?}",
                illegal.from, illegal.event
            ),
        }
    }

    fn publish_session(&mut self, current: &crate::ConnectionStatus) {
        let event = self.phase.snapshot_event(current);
        self.advance(event);
    }

    fn advance(&mut self, event: SupervisorEvent) {
        self.advance_with(event, |_| {});
    }

    /// Stop answering and remove the socket, bounded.
    async fn shutdown(mut self) {
        if let Some((cancel, task)) = self.server.take() {
            cancel.cancel();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), task).await;
        }
    }
}

#[cfg(unix)]
fn start_ipc_server<O: Observer>(
    config: &ConnectConfig,
    receiver: tokio::sync::watch::Receiver<crate::supervisor_ipc::SupervisorStatus>,
    observer: &mut O,
) -> Result<(IpcServer, ProfileLockHold), SupervisorError> {
    use crate::supervisor_ipc::{IpcError, ProfileLock, SupervisorIpc};
    let socket = config.supervisor_socket_path();
    let lock = match ProfileLock::acquire(&socket) {
        Ok(lock) => lock,
        // Fail closed: never run without the lock.
        Err(error) => return Err(SupervisorError::from_ipc(error)),
    };
    match SupervisorIpc::bind(&socket, &lock) {
        Ok(ipc) => {
            let cancel = CancellationToken::new();
            // One slot: a request is a stop request, and a second one while
            // the first is undelivered is the same request.
            let (disconnect, requests) = tokio::sync::mpsc::channel(1);
            let task = tokio::spawn(
                ipc.with_disconnect(disconnect)
                    .serve(receiver, cancel.clone()),
            );
            Ok((Some((cancel, task, requests)), Some(lock)))
        }
        Err(IpcError::Busy) => Err(SupervisorError::from_ipc(IpcError::Busy)),
        Err(error) => {
            observer.event(Event::IpcUnavailable {
                code: error.code(),
                message: &error.to_string(),
            });
            Ok((None, Some(lock)))
        }
    }
}

#[cfg(not(unix))]
fn start_ipc_server<O: Observer>(
    _config: &ConnectConfig,
    _receiver: tokio::sync::watch::Receiver<crate::supervisor_ipc::SupervisorStatus>,
    _observer: &mut O,
) -> Result<(IpcServer, ProfileLockHold), SupervisorError> {
    Ok((None, None))
}

/// Pin the profile's credentials for the life of this supervisor (M0-07),
/// first resolving a renewal interrupted between its two renames.
///
/// A pair that already matches is pinned without touching any lock or
/// file, so a profile never renewed starts exactly as before; a read error
/// is the credential error the first session would have reported.
///
/// **Credentials that are already pinned are left exactly as they are**
/// (task row E1-07): an embedder that built them in memory with
/// `PinnedCredentials::from_pem` has no files, so nothing is read, no
/// renewal is looked for, and the three path fields may name nothing.
fn pin_credentials<O: Observer>(
    config: &mut ConnectConfig,
    observer: &mut O,
) -> Result<(), SupervisorError> {
    use renewal::PinError;
    if config.credentials.pinned.is_some() {
        return Ok(());
    }
    match renewal::pin_for_supervisor(&mut config.credentials) {
        Ok(None) => Ok(()),
        Ok(Some(recovery)) => {
            observer.event(Event::RenewalRecovered {
                recovery: recovery.name(),
            });
            Ok(())
        }
        Err(PinError::Credential(error)) => {
            Err(SupervisorError::from_client(ClientError::Credential(error)))
        }
        Err(PinError::Renewal(error)) => Err(SupervisorError::from_renewal(&error)),
    }
}

/// Pin a provider's fresh key-proof snapshot for exactly one supervised
/// attempt, then remove the callback before transport construction so the
/// control, data and replacement proofs all use that same snapshot.
fn prepare_attempt_credentials(
    config: &ConnectConfig,
    extensions: &crate::ClientExtensions,
) -> Result<(ConnectConfig, crate::ClientExtensions), ClientError> {
    let mut attempt_config = config.clone();
    if let Some(provider) = &extensions.device_credentials {
        if config.connection.device_auth != crate::DeviceAuth::KeyProof {
            return Err(ClientError::Invalid(
                "a device credential provider requires key-proof authentication",
            ));
        }
        let snapshot = provider().ok_or(ClientError::Transport {
            scope: "device credential provider",
            detail: "credentials unavailable".to_owned(),
        })?;
        attempt_config.credentials.pinned = Some(snapshot);
        return Ok((
            attempt_config,
            extensions.without_device_credential_provider(),
        ));
    }
    Ok((attempt_config, extensions.clone()))
}

async fn run_supervised<S: StopSource, O: Observer>(
    config: &ConnectConfig,
    stop: &mut Stops<'_, S>,
    publisher: &mut SupervisorPublisher,
    observer: &mut O,
    (no_reconnect, offline_stop, reconnect_now): (bool, OfflineStop, &ReconnectNow),
    tolerance: Tolerance,
    inputs: &SessionInputs<'_>,
) -> Result<(), SupervisorError> {
    let config = config.clone();
    let stop_bound = stop_join_bound(&config);
    let policy = ReconnectPolicy::new(&config.reconnect, no_reconnect, tolerance);
    let mut state = ReconnectState {
        started: Some(tokio::time::Instant::now()),
        ..ReconnectState::default()
    };
    // The retry in progress, if this attempt follows a failure.
    let mut retry: Option<u32> = None;
    loop {
        publisher.advance(SupervisorEvent::ConnectStarted);
        let follows = config.connection.follow_network;
        let before = follows.then(tunnel_protocol::network::here);
        let end = if inputs.extensions.device_credentials.is_none() {
            run_one_session(
                &config,
                stop,
                stop_bound,
                inputs,
                (policy.failure_policy(), offline_stop),
                (retry, &state),
                publisher,
                observer,
            )
            .await?
        } else {
            match prepare_attempt_credentials(&config, inputs.extensions) {
                Ok((attempt_config, attempt_extensions)) => {
                    let attempt_services = SessionInputs {
                        viewer_transport: None,
                        cua_opt_in: inputs.cua_opt_in,
                        extensions: &attempt_extensions,
                    };
                    run_one_session(
                        &attempt_config,
                        stop,
                        stop_bound,
                        &attempt_services,
                        (policy.failure_policy(), offline_stop),
                        (retry, &state),
                        publisher,
                        observer,
                    )
                    .await?
                }
                Err(error) => SessionEnd::Failed {
                    error: attempt_error(error, &config, unix_now()),
                    ready: None,
                    retry_after: None,
                    hello_sent: false,
                },
            }
        };
        let (error, ready, retry_after) = match end {
            SessionEnd::Stopped => return Ok(()),
            SessionEnd::Failed {
                error,
                ready,
                retry_after,
                hello_sent,
            } => {
                let error = policy.tolerance.resilience.classify(error);
                if hello_sent {
                    state.may_have_registered(error.cause, tokio::time::Instant::now());
                }
                (error, ready, retry_after)
            }
        };
        if error.host_moved() {
            state.moved();
        }
        let planned = cfg!(feature = "rolling-update") && ready.is_some();
        let let_go = planned && error.message.contains(crate::RELAY_LET_GO_SCOPE);
        if let_go || (planned && error.message.contains(crate::RELAY_STOPPING_SCOPE)) {
            state.relay_stopped();
        }
        let decision = state.decide(
            &policy,
            error.cause,
            ready.as_ref().map(|(_, lasted)| *lasted),
            tokio::time::Instant::now(),
            jitter_random(),
        );
        let decision = if let_go {
            decision.at_once(jitter_random())
        } else {
            decision
        };
        let decision = decision.honouring(retry_after);
        let ReconnectDecision::Retry { attempt, delay } = decision else {
            if policy.enabled && policy.max_attempts != 0 && state.failures > policy.max_attempts {
                return Err(SupervisorError {
                    message: format!(
                        "{} (gave up after {} consecutive reconnect attempts)",
                        error.message, policy.max_attempts
                    ),
                    ..error
                });
            }
            return Err(error);
        };
        let session_id = ready.as_ref().map(|(id, _)| id.as_str());
        // A network that came while an attempt was failing has to be tried
        // again. A session that ended has nothing to catch up on, and keeps
        // its jitter.
        let known = before.map(|before| match ready {
            None => before,
            Some(_) => tunnel_protocol::network::here(),
        });
        // A new address does not shorten the wait that a relay asked for.
        let earliest = tokio::time::Instant::now()
            + retry_after.map_or(std::time::Duration::ZERO, |hint| {
                hint + policy.delay(1, jitter_random())
            });
        let fresh = async {
            match known {
                Some(known) => tunnel_protocol::network::fresh(known).await,
                None => std::future::pending().await,
            }
        };
        let fresh = retry_when_fresh(fresh, earliest, reconnect_now);
        let wait = wait_for_backoff(stop, reconnect_now, delay, || {
            publisher.advance_with(
                SupervisorEvent::BackoffStarted {
                    attempt,
                    delay_ms: millis(delay),
                },
                |status| {
                    status.last_error_code = Some(error.code().to_owned());
                    status.sessions = state.sessions;
                },
            );
            observer.event(Event::Disconnected {
                attempt,
                sessions: state.sessions,
                session_id,
                ready_ms: ready.as_ref().map(|(_, lasted)| millis(*lasted)),
                code: error.code(),
                message: &error.message,
            });
            observer.event(Event::Backoff {
                attempt,
                sessions: state.sessions,
                code: error.code(),
                message: &error.message,
                delay_ms: millis(delay),
            });
        });
        let wait = tokio::select! {
            // First, so that it is registered when `fresh` wakes it.
            biased;
            wait = wait => wait?,
            never = fresh => match never {},
        };
        if let BackoffWait::Stop(signal) = wait {
            return offline_stop.end(
                signal,
                policy.failure_policy(),
                observer,
                interrupted_during_backoff(signal, attempt, &error),
            );
        }
        observer.event(Event::Reconnecting {
            attempt,
            sessions: state.sessions,
        });
        retry = Some(attempt);
    }
}

/// One connect attempt and, if it becomes ready, its session, up to its end.
///
/// **Handlers, and so supervised MCP and ACP children, are per session.**
/// They are built here for each attempt and dropped with the connector when
/// the session ends, which ends every MCP/ACP protocol session and kills each
/// child's process group; the loop waits (bounded) for MCP children to be
/// reaped before it backs off. A child therefore never outlives the device
/// session its consumer's requests arrived on, which is the M3-04 rule, and
/// a reconnect is to the children exactly what a process restart would be.
#[allow(
    clippy::too_many_arguments,
    reason = "one call site; the host's stop source and observer joined the loop's own state when it moved into the library (E1-07)"
)]
async fn run_one_session<S: StopSource, O: Observer>(
    config: &ConnectConfig,
    stop: &mut Stops<'_, S>,
    stop_bound: std::time::Duration,
    inputs: &SessionInputs<'_>,
    (failure_policy, offline_stop): (&'static str, OfflineStop),
    // The retry in progress, if this attempt follows a failure, and the
    // loop's state.
    (retry, state): (Option<u32>, &ReconnectState),
    publisher: &mut SupervisorPublisher,
    observer: &mut O,
) -> Result<SessionEnd, SupervisorError> {
    // Configured MCP and ACP exports become in-process http-forward/1
    // handlers; an http-forward export without one is still refused at OPEN.
    // **Both registrations run**, because an `[exports.<id>.acp]` table that
    // was parsed and validated and then never registered would be an export
    // the operator configured and the binary silently refused.
    let handlers = crate::http_forward::HttpHandlers::new()
        .with_proxy_exports(config)
        .map_err(|error| SupervisorError {
            cause: Cause::ConfigError,
            message: error.to_owned(),
            retryable: false,
        })?
        .with_mcp_exports(config)
        .map_err(|error| SupervisorError {
            cause: Cause::ConfigError,
            message: error.to_string(),
            retryable: false,
        })?
        .with_acp_exports(config)
        .map_err(|error| SupervisorError {
            cause: Cause::ConfigError,
            message: error.to_string(),
            retryable: false,
        })?
        // M5 Lane B: refused unless this build has the `cua` feature and the
        // device opted in (through the environment, for the CLI).
        .with_cua_exports(config, inputs.cua_opt_in)
        .map_err(|error| SupervisorError {
            cause: Cause::ConfigError,
            message: error.to_string(),
            retryable: false,
        })?;
    // Kept across the move so the stop path can wait for supervised MCP
    // children to be reaped (M6-C29).
    let mcp_children = handlers.mcp_diagnostics_source();
    let cancellation = CancellationToken::new();
    let options = ConnectOptions {
        config: config.clone(),
        cancellation: cancellation.clone(),
    };
    let hello_sent = AtomicBool::new(false);
    let connect = crate::connect_and_note_hello(
        options,
        handlers,
        inputs.extensions,
        &hello_sent,
        inputs.viewer_transport.as_ref(),
    );
    tokio::pin!(connect);
    // `biased`, connect first: when the attempt completes in the same poll
    // as a stop request, the session **is** ready (`connect_m2` published
    // `Readiness::Ready` before returning), so it must take the orderly path
    // and print its `stopped` event rather than be reported as a pre-ready
    // cancellation. The pending signal is not lost; the session loop's first
    // poll receives it.
    let (handle, stop_requested) = tokio::select! {
        biased;
        result = &mut connect => match result {
            Ok(handle) => (handle, None),
            // The attempt failed before a session was ready; the handlers
            // went with it, and no child was started.
            Err(error) => {
                let retry_after = error.retry_after();
                return Ok(SessionEnd::Failed {
                    error: attempt_error(error, config, unix_now()),
                    ready: None,
                    retry_after,
                    hello_sent: hello_sent.load(Ordering::Relaxed),
                });
            }
        },
        signal = stop.recv() => {
            let signal = signal?;
            // Cancel, then let the attempt unwind so the sockets it opened
            // are closed by their owner rather than by process exit.
            cancellation.cancel();
            match bounded(&mut connect, CANCELLED_CONNECT_UNWIND, stop.recv()).await? {
                // It finished before it saw the cancellation: that session
                // was ready, so it is stopped in order, `stopped` included.
                Bounded::Done(Ok(handle)) => (handle, Some(signal)),
                Bounded::Interrupted(second) => {
                    return Err(abandoned(second, Some(signal), "the cancelled connect attempt to unwind"));
                }
                Bounded::Done(Err(_)) | Bounded::TimedOut => {
                    return offline_stop
                        .end(signal, failure_policy, observer, interrupted_before_ready(signal))
                        .map(|()| SessionEnd::Stopped);
                }
            }
        }
    };
    let ready_at = tokio::time::Instant::now();
    let session_id = handle.status().borrow().session_id.clone();
    let outcome = match stop_requested {
        Some(signal) => Ok(signal),
        None => {
            if let Some(attempt) = retry {
                observer.event(Event::Reconnected {
                    attempt,
                    sessions: state.sessions + 1,
                    session_id: session_id.as_deref(),
                });
            }
            publisher.advance_with(SupervisorEvent::SessionReady, |status| {
                status.sessions = state.sessions + 1;
            });
            run_session(
                &handle,
                stop,
                stop_bound,
                failure_policy,
                publisher,
                observer,
            )
            .await
        }
    };
    publisher.advance(SupervisorEvent::SessionEnding);
    match outcome {
        Ok(first) => {
            cancellation.cancel();
            join_after_stop(handle.stop(), stop_bound, stop.recv(), first).await?;
            let unreaped = wait_for_supervised_children(
                || mcp_children.children_running(),
                stop.recv(),
                Some(first),
            )
            .await?;
            report_unreaped(observer, unreaped);
            observer.event(Event::Stopped {
                failure_policy,
                request: first,
            });
            Ok(SessionEnd::Stopped)
        }
        // A second stop request already abandoned the drain; that operator
        // has asked not to wait, and the children's kill was never requested.
        Err(error) if error.cause == Cause::Cancelled => Err(error),
        Err(error) => {
            let lasted = ready_at.elapsed();
            let unreaped =
                wait_for_supervised_children(|| mcp_children.children_running(), stop.recv(), None)
                    .await?;
            report_unreaped(observer, unreaped);
            Ok(SessionEnd::Failed {
                error,
                ready: Some((session_id.unwrap_or_default(), lasted)),
                retry_after: None,
                hello_sent: true,
            })
        }
    }
}

/// Bound on waiting for supervised MCP children to be reaped after the
/// connector stops. Their kill is `SIGKILL` to the process group, so a reap
/// takes milliseconds; the bound only caps a defect, and when it fires the
/// process exits anyway and the sentinel, if installed, fires.
const SUPERVISED_CHILD_REAP_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// Wait, bounded, until `running()` reaches zero, unless another stop
/// request arrives first.
///
/// The session actor dropped its handlers inside `handle.stop()`, which
/// *requests* every supervised MCP child's group kill; the kill, the reap
/// and the sentinel stand-down run on a spawned task. Returning from `main`
/// before they ran would tear the runtime down with that task possibly
/// never polled -- measured (M6-C29) to leave an in-group helper alive in 7
/// of 50 runs on this runtime flavour, and every time on a current-thread
/// one, when no sentinel is installed. Since M6-C28 a `ChildHandle` dropped
/// by that teardown signals its group synchronously, so the helper no longer
/// survives it; the wait still keeps the reap and the sentinel's stand-down,
/// rather than its firing, on the orderly path. A timed-out wait is not an error, but
/// it is not silent either: the result is how many children were still
/// unreaped at the bound, and the caller reports a non-zero count
/// (`report_unreaped`).
async fn wait_for_supervised_children<R, S>(
    running: R,
    next_stop: S,
    first: Option<StopRequest>,
) -> Result<u64, SupervisorError>
where
    R: Fn() -> u64,
    S: std::future::Future<Output = Result<StopRequest, SupervisorError>>,
{
    wait_for_supervised_children_within(running, SUPERVISED_CHILD_REAP_BOUND, next_stop, first)
        .await
}

async fn wait_for_supervised_children_within<R, S>(
    running: R,
    bound: std::time::Duration,
    next_stop: S,
    first: Option<StopRequest>,
) -> Result<u64, SupervisorError>
where
    R: Fn() -> u64,
    S: std::future::Future<Output = Result<StopRequest, SupervisorError>>,
{
    let reaped = async {
        while running() > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    match bounded(reaped, bound, next_stop).await? {
        Bounded::Done(()) => Ok(0),
        Bounded::TimedOut => Ok(running()),
        Bounded::Interrupted(second) => Err(abandoned(
            second,
            first,
            "supervised MCP children to be reaped",
        )),
    }
}

/// Report supervised MCP children still unreaped at the reap wait's bound;
/// a wait that reaped them all reports nothing.
fn report_unreaped<O: Observer>(observer: &mut O, unreaped: u64) {
    if unreaped == 0 {
        return;
    }
    observer.event(Event::ChildrenUnreaped {
        unreaped,
        bound_ms: millis(SUPERVISED_CHILD_REAP_BOUND),
    });
}

/// Join a connector whose session ended by itself, bounded and abandonable
/// like every other wait on the stop path. Its supervisor has normally
/// returned already, so this is immediate; the bound caps a defect.
async fn join_after_close<S: StopSource>(
    handle: &crate::ConnectionHandle,
    stop: &mut Stops<'_, S>,
    bound: std::time::Duration,
) -> Result<Result<(), ClientError>, SupervisorError> {
    match bounded(handle.stop(), bound, stop.recv()).await? {
        Bounded::Done(result) => Ok(result),
        Bounded::Interrupted(second) => {
            Err(abandoned(second, None, "the closed connector to join"))
        }
        Bounded::TimedOut => Err(SupervisorError {
            cause: Cause::SupervisorFailed,
            message: format!(
                "the connector did not join within {} s after its session closed",
                bound.as_secs()
            ),
            retryable: false,
        }),
    }
}

/// The live session, from ready to its end: an orderly stop on request, or
/// the connector's own terminal cause.
///
/// Returns the stop request that ended it; the caller runs the orderly stop,
/// so the ready-boundary case in `run_one_session` shares it exactly.
async fn run_session<S: StopSource, O: Observer>(
    handle: &crate::ConnectionHandle,
    stop: &mut Stops<'_, S>,
    bound: std::time::Duration,
    failure_policy: &'static str,
    publisher: &mut SupervisorPublisher,
    observer: &mut O,
) -> Result<StopRequest, SupervisorError> {
    let mut readiness = handle.readiness();
    let initial = readiness.borrow_and_update().clone();
    if let crate::Readiness::Closed { reason } = initial {
        return Err(closed_session_error(
            reason,
            join_after_close(handle, stop, bound).await?,
        ));
    }
    if let crate::Readiness::Ready(info) = &initial {
        observer.event(Event::Ready {
            session_id: &info.session_id,
            epoch: info.epoch,
            generation: info.generation,
            failure_policy,
        });
    }

    let mut status = handle.status();
    let last_status = status.borrow().clone();
    publisher.publish_session(&last_status);
    // Publish the already-ready snapshot once.  A watch receiver cloned
    // after connect observes the current value, so waiting only for
    // `changed()` would otherwise omit the first bounded identity event.
    observer.event(Event::Status(&last_status));
    let mut emitter = ConnectStatusEmitter::new(&last_status);
    // The same orderly path for SIGINT and SIGTERM, and for every phase a
    // live session can be in, rotation included: this watch runs for the
    // whole life of the session.
    let end = watch_session(
        stop.recv(),
        &mut readiness,
        &mut status,
        &mut emitter,
        |current| publisher.publish_session(current),
        |current| observer.event(Event::Status(current)),
    )
    .await;
    match end {
        SessionWatchEnd::Stop(signal) => signal,
        SessionWatchEnd::Closed(reason) => Err(closed_session_error(
            reason,
            join_after_close(handle, stop, bound).await?,
        )),
        SessionWatchEnd::ReadinessStopped => Err(stopped_connector_error(
            &mut readiness,
            handle,
            stop,
            bound,
            "connector supervisor stopped",
        )
        .await?),
        // The status publisher stopping must not outrank the typed terminal
        // cause the readiness channel still holds.
        SessionWatchEnd::StatusStopped => Err(stopped_connector_error(
            &mut readiness,
            handle,
            stop,
            bound,
            "connector status publisher stopped",
        )
        .await?),
    }
}

#[cfg(test)]
mod tests;
