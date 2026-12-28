//! The connector supervisor loop: reconnect, bounded backoff, credential
//! pinning and export (handler) wiring, for every host of this library.
//!
//! This loop lived in the `tunnel-exit-node` binary until task row E1-07 moved
//! it here, so that the CLI and an embedding host with no CLI (an Electron
//! application through a native addon: no OS signal handling of its own, no
//! profile directory, credentials held only in memory) run the **same** loop.
//! What differs between hosts is an argument of [`run`](crate::supervisor::run), never a second copy:
//!
//! * **Stop requests** arrive through a [`StopSource`](crate::supervisor::StopSource). The CLI implements
//!   it over SIGINT and SIGTERM; an embedder uses [`StopChannel`](crate::supervisor::StopChannel) or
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
    sync::atomic::{AtomicBool, Ordering},
    time::SystemTime,
};

use tokio_util::sync::CancellationToken;

use crate::{
    ClientError, ConnectConfig, ConnectOptions, TRANSPORT_FAILURE_POLICY,
    renewal::{self, RenewalError},
    supervisor_ipc::SupervisorStatus,
};

/// How the supervisor guards and publishes itself on this host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupervisorIpcMode {
    /// Take the profile lock (**fails closed**), then bind the profile's
    /// supervisor socket (optional once the lock is held): what the CLI
    /// does, so `status`, `doctor` and `disconnect` find this supervisor.
    ProfileLockAndSocket,
    /// Neither the lock nor the socket: for a host with no profile
    /// directory. The phase state machine still runs and its snapshot is
    /// still handed to [`Observer::status_channel`]; being the only
    /// supervisor for the device is then the host's responsibility.
    Disabled,
}

/// Everything [`run`] needs that is not a stop request or an observer.
#[derive(Clone, Debug)]
pub struct SupervisorOptions {
    /// The loaded, resolved and validated profile. When
    /// `config.credentials.pinned` is `Some`, those credentials are used as
    /// they are and no credential file is read; the three path fields may
    /// then name nothing.
    pub config: ConnectConfig,
    /// `false` is the CLI's `--no-reconnect`: the profile's `[reconnect]`
    /// table is switched off and the first session end is returned.
    pub reconnect: bool,
    /// Whether this device opted in to serving CUA exports (M5 Lane B). The
    /// CLI fills it from [`crate::CUA_OPT_IN_ENV`]; the library never reads
    /// the environment itself.
    pub cua_opt_in: bool,
    /// The profile lock and supervisor socket, or neither.
    pub ipc: SupervisorIpcMode,
    /// How a stop request that finds no live session ends the supervisor.
    pub offline_stop: OfflineStop,
    /// Retry `OWNER_BUSY` for the first [`OWNER_BUSY_STARTUP_GRACE`] of this
    /// supervisor's life, instead of ending at the first one.
    ///
    /// A process that is started again right after its predecessor was
    /// killed (a crash, a forced quit, a reboot) finds the device's owner
    /// slot still held: the relay keeps a dead session's owner lease for up
    /// to about 30 s. Without the grace that first `OWNER_BUSY` is terminal,
    /// and a host with nobody to restart it stays disconnected. With it the
    /// refusals are retried with the ordinary backoff until the grace ends;
    /// a second connector that really is competing for the device still
    /// ends `OWNER_BUSY`, after the grace instead of at once.
    pub owner_busy_startup_grace: bool,
    /// What a failure that says nothing about this device does to the
    /// supervisor: end it, as `tunnel-exit-node connect` has published, or
    /// never.
    pub resilience: Resilience,
    /// The host's way to cut a backoff wait short; [`ReconnectNow::default`]
    /// for a host that never does.
    pub reconnect_now: ReconnectNow,
}

/// A host's "the network is probably back" signal (second E1 review, item
/// 7): [`ReconnectNow::request`] ends the backoff wait the supervisor is in,
/// so the next connect attempt starts at once.
///
/// **It acts only on a wait in progress.** A request while the supervisor
/// is connecting, ready or stopping does nothing and is not remembered: an
/// attempt is already under way, or a session exists and its own receive
/// deadline is what ends a dead one. It changes no counter either: the
/// attempt that follows is the one the wait was for, and the next delay is
/// what it would have been.
///
/// The reason it exists is a machine that sleeps: a monotonic clock that
/// does not advance while suspended (macOS) leaves most of a long backoff
/// still to wait after the wake.
#[derive(Clone, Debug, Default)]
pub struct ReconnectNow {
    waiting: std::sync::Arc<tokio::sync::Notify>,
}

impl ReconnectNow {
    /// Cut the current backoff wait short, if there is one.
    pub fn request(&self) {
        // `notify_waiters` stores no permit: with no wait in progress this
        // is dropped, which is the contract above.
        self.waiting.notify_waiters();
    }
}

/// How the supervisor treats a failure that can be transient or caused by
/// the network, where the two hosts of this loop differ.
///
/// The rule an unattended device needs (second E1 review): **terminal is
/// reserved for what an authenticated relay stated about this device** --
/// revoked, unknown, proof rejected, certificate refused -- **and for host
/// configuration this client can prove wrong locally**. Everything else is
/// retried, at the policy's maximum delay if it is unlikely to clear soon,
/// and its code is in every [`Event::Disconnected`] and [`Event::Backoff`]
/// so the host can show it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Resilience {
    /// `tunnel-exit-node connect`'s published classification, unchanged: an
    /// endpoint whose certificate this client cannot validate
    /// ([`ClientError::RelayUntrusted`]) ends the supervisor
    /// `CREDENTIAL_ERROR` (exit `3`), a key-proof terminator without TLS 1.3
    /// ([`ClientError::TlsVersionUnsupported`]) ends it `PROTOCOL_ERROR`
    /// (exit `1`), and the first retry waits like every other.
    /// An operator reads the exit status and a service manager restarts.
    #[default]
    Published,
    /// For a device nobody attends (the `client-napi` addon): those two are
    /// retried under their own codes ([`Cause::RelayUntrusted`],
    /// [`Cause::TlsVersionUnsupported`]) with the delay at the policy's
    /// maximum from the first attempt -- a captive portal, a TLS-inspecting
    /// network or a load balancer's default certificate produces the first,
    /// and none of them is fixed by ending the client.
    Unattended,
}

impl Resilience {
    /// The error as this host's supervisor reports and classifies it.
    /// Under [`Resilience::Published`] the two causes the CLI has never
    /// published are folded back into the ones it has, message unchanged.
    fn classify(self, error: SupervisorError) -> SupervisorError {
        let published = match (self, error.cause) {
            (Self::Published, Cause::RelayUntrusted) => Cause::CredentialError,
            (Self::Published, Cause::TlsVersionUnsupported) => Cause::ProtocolUnsupported,
            _ => return error,
        };
        SupervisorError {
            cause: published,
            message: error.message,
            retryable: false,
        }
    }
}

/// How [`run`] ends when a stop request arrives while no session is live:
/// during a connect attempt, or during the wait to reconnect.
///
/// A stop request that finds a ready session always ends in order
/// ([`Event::Stopped`], then `Ok(())`), and one that abandons a bounded wait
/// on the stop path is always [`Cause::Cancelled`]; neither depends on this.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OfflineStop {
    /// [`Cause::Cancelled`], with no [`Event::Stopped`]: the CLI's published
    /// behaviour (exit `130`; nothing was established, so there is no
    /// orderly completion to record).
    Cancelled,
    /// [`Event::Stopped`], then `Ok(())`: for an embedding host, whose own
    /// request to stop is honoured in whatever phase it arrives. The host
    /// reads no exit status, and would otherwise have to tell its own stop
    /// from a failure by parsing a message.
    Ordered,
}

impl OfflineStop {
    /// End the supervisor for `request`, which found no live session:
    /// `cancelled` as the error, or the `stopped` event and `Ok(())`.
    fn end<O: Observer>(
        self,
        request: StopRequest,
        failure_policy: &'static str,
        observer: &mut O,
        cancelled: SupervisorError,
    ) -> Result<(), SupervisorError> {
        match self {
            Self::Cancelled => Err(cancelled),
            Self::Ordered => {
                observer.event(Event::Stopped {
                    failure_policy,
                    request,
                });
                Ok(())
            }
        }
    }
}

/// A source of stop requests for [`run`].
pub trait StopSource {
    /// Wait for the next stop request.
    ///
    /// **Must be cancel-safe**: the loop polls this inside `select!` and
    /// drops the future whenever something else completes first, and a
    /// request must not be lost with it. Every call yields the *next*
    /// request: the first asks for an orderly stop, and a second one while
    /// that stop is draining abandons the bounded wait it is in
    /// ([`Cause::Cancelled`]). An error ends the supervisor with that error.
    fn recv(&mut self) -> impl Future<Output = Result<StopRequest, SupervisorError>> + Send;
}

/// The capacity of a [`StopChannel`]: the request that starts the orderly
/// stop and the one that abandons it. A third is the second again.
const STOP_CHANNEL_REQUESTS: usize = 2;

/// A [`StopSource`] an embedder drives from its own code: no OS signals.
///
/// Each [`StopHandle::request`] is one stop request, with the same
/// second-request rule as a second SIGINT. Dropping every handle is **one**
/// stop request too, so a supervisor cannot outlive the last thing able to
/// stop it.
#[derive(Debug)]
pub struct StopChannel {
    requests: Option<tokio::sync::mpsc::Receiver<Ask>>,
    /// The second request of a [`StopHandle::abandon`] whose first has been
    /// yielded: the next `recv` returns it without waiting.
    owed: bool,
}

/// What a [`StopHandle`] sends.
#[derive(Clone, Copy, Debug)]
enum Ask {
    /// One stop request.
    Stop,
    /// Two: the stop and the request that abandons it.
    Abandon,
}

/// The sending half of a [`StopChannel`]. Cheap to clone.
#[derive(Clone, Debug)]
pub struct StopHandle {
    requests: tokio::sync::mpsc::Sender<Ask>,
}

impl StopChannel {
    /// A stop source and the handle that drives it.
    #[must_use]
    pub fn new() -> (StopHandle, Self) {
        let (sender, receiver) = tokio::sync::mpsc::channel(STOP_CHANNEL_REQUESTS);
        (
            StopHandle { requests: sender },
            Self {
                requests: Some(receiver),
                owed: false,
            },
        )
    }
}

impl StopHandle {
    /// Ask the supervisor to stop. Never blocks; a request beyond the two
    /// that can matter is dropped, since it could change nothing.
    pub fn request(&self) {
        let _ = self.requests.try_send(Ask::Stop);
    }

    /// Ask the supervisor to stop without waiting for what an orderly stop
    /// waits for: the request that starts the stop and the one that
    /// abandons it, as **one** message. Never blocks.
    ///
    /// Two [`request`](Self::request) calls are not the same thing. The
    /// supervisor runs on another thread: between the two it can take the
    /// first, find nothing left to wait for -- a cancelled connect attempt
    /// unwinds at once -- and end in order, before the second exists (task
    /// row E1-65). After a `request` already made, call `request` again:
    /// that one is the second.
    pub fn abandon(&self) {
        // Full means two requests are already waiting, which abandon too.
        let _ = self.requests.try_send(Ask::Abandon);
    }
}

impl StopSource for StopChannel {
    async fn recv(&mut self) -> Result<StopRequest, SupervisorError> {
        if std::mem::take(&mut self.owed) {
            return Ok(StopRequest::Embedder);
        }
        match self.requests.as_mut() {
            Some(requests) => {
                // `mpsc::recv` is cancel-safe, and nothing is awaited after
                // it: `owed` is set in the poll that returns. `None` is
                // every handle dropped: one request, after which there are
                // no more.
                match requests.recv().await {
                    Some(Ask::Stop) => {}
                    Some(Ask::Abandon) => self.owed = true,
                    None => self.requests = None,
                }
                Ok(StopRequest::Embedder)
            }
            None => std::future::pending().await,
        }
    }
}

/// A [`StopSource`] over a [`CancellationToken`]: cancelling the token is
/// one stop request. A token cannot be cancelled twice, so this source
/// never delivers the second request that abandons a drain; use
/// [`StopChannel`] where the host needs that.
#[derive(Debug)]
pub struct TokenStop {
    token: Option<CancellationToken>,
}

impl TokenStop {
    /// Deliver `token`'s cancellation as the stop request.
    #[must_use]
    pub fn new(token: CancellationToken) -> Self {
        Self { token: Some(token) }
    }
}

impl StopSource for TokenStop {
    async fn recv(&mut self) -> Result<StopRequest, SupervisorError> {
        match self.token.as_ref() {
            Some(token) => {
                // `cancelled()` is cancel-safe: it holds no state the token
                // does not.
                token.cancelled().await;
                self.token = None;
                Ok(StopRequest::Embedder)
            }
            None => std::future::pending().await,
        }
    }
}

/// The host's stop source with the supervisor socket's `disconnect`
/// requests merged in: what every wait in the loop races.
struct Stops<'a, S> {
    source: &'a mut S,
    /// `disconnect` requests from the supervisor socket, when it is bound.
    disconnect: Option<tokio::sync::mpsc::Receiver<()>>,
}

impl<S: StopSource> Stops<'_, S> {
    /// Wait for the next stop request. Cancel-safe, so it can sit in a
    /// `select!` loop without losing a delivery.
    async fn recv(&mut self) -> Result<StopRequest, SupervisorError> {
        let disconnect = &mut self.disconnect;
        tokio::select! {
            received = self.source.recv() => received,
            () = next_disconnect(disconnect) => Ok(StopRequest::Disconnect),
        }
    }
}

/// One thing the supervisor loop reports, wherever the CLI prints a line.
///
/// Plain data only: identifiers, phases, counters, codes and bounded
/// messages. No payload, credential or adapter argument is reachable from
/// an event.
#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    /// An interrupted credential renewal was resolved before pinning
    /// (M0-07); `recovery` is `rolled_forward` or `rolled_back`.
    RenewalRecovered { recovery: &'static str },
    /// The profile lock is held but the supervisor socket could not be
    /// bound: the supervisor runs without IPC and `status` reports none.
    IpcUnavailable {
        code: &'static str,
        message: &'a str,
    },
    /// A session became ready.
    Ready {
        session_id: &'a str,
        epoch: u64,
        generation: u64,
        failure_policy: &'static str,
    },
    /// A status snapshot of the ready session worth reporting: the first
    /// one, every change of identity or lifecycle, and OPEN-refusal counts
    /// at the bounded rate (M7-C167).
    Status(&'a crate::ConnectionStatus),
    /// A session (or a connect attempt) ended and will be retried.
    Disconnected {
        attempt: u32,
        sessions: u64,
        session_id: Option<&'a str>,
        ready_ms: Option<u64>,
        code: &'static str,
        message: &'a str,
    },
    /// The supervisor is waiting `delay_ms` before retry `attempt`. Follows
    /// `Disconnected` at once and repeats its `code` and `message`.
    Backoff {
        attempt: u32,
        sessions: u64,
        code: &'static str,
        message: &'a str,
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
    /// Supervised MCP children were still unreaped when the reap wait's
    /// bound ran out (M6-C23 review): the supervisor goes on -- to stop, or
    /// to back off and reconnect -- and the sentinel, if installed, is what
    /// ends them.
    ChildrenUnreaped { unreaped: u64, bound_ms: u64 },
    /// A stop request ended the session in order -- or, under
    /// [`OfflineStop::Ordered`], found no session to end; [`run`] returns
    /// `Ok(())`.
    Stopped {
        failure_policy: &'static str,
        request: StopRequest,
    },
}

/// Receives the supervisor's events, in the order the CLI prints them.
pub trait Observer {
    /// One event. Called on the supervisor's task: return promptly.
    fn event(&mut self, event: Event<'_>);

    /// The supervisor's status snapshot -- the document `status` prints --
    /// handed over once, before anything else happens. It is published
    /// whatever [`SupervisorIpcMode`] is selected.
    fn status_channel(&mut self, status: tokio::sync::watch::Receiver<SupervisorStatus>) {
        let _ = status;
    }
}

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
    let result = match pin_credentials(&mut config, observer) {
        Ok(()) => {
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
                cua_opt_in,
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

/// The supervisor's connection phase: what `status` reports as `state`,
/// with the data that exists only in that phase.
///
/// ```text
/// Starting --> Connecting --> Ready --> SessionStopping --> Backoff --> Connecting
///                  |            (session snapshots)            ^
///                  +-------------------------------------------+
/// any of those --> ShuttingDown (terminal)
/// ```
#[derive(Clone, Debug, PartialEq)]
enum SupervisorPhase {
    /// The process started; no connect attempt yet.
    Starting,
    /// A connect attempt is in progress; `retry` is set when it follows a
    /// failure.
    Connecting { retry: Option<u32> },
    /// A session is ready. `session` is its latest snapshot, absent until
    /// the first one is published.
    Ready {
        retry: Option<u32>,
        session: Option<Box<crate::supervisor_ipc::SessionStatus>>,
    },
    /// The session is being stopped and joined; its last snapshot stays
    /// visible.
    SessionStopping {
        retry: Option<u32>,
        session: Option<Box<crate::supervisor_ipc::SessionStatus>>,
    },
    /// Waiting `delay_ms` before retry `attempt`.
    Backoff { attempt: u32, delay_ms: u64 },
    /// The supervisor is exiting. It keeps reporting the attempt as it
    /// stood. The delay of a backoff it interrupted is not kept: nothing
    /// waits it any more, and `retry_delay_ms` is documented as reported
    /// only while the state is `backoff` (M6-C278 item 6).
    ShuttingDown { attempt: Option<u32> },
}

/// What moves the supervisor from one phase to the next.
#[derive(Clone, Debug, PartialEq)]
enum SupervisorEvent {
    /// A connect attempt starts: the first, or the retry a backoff awaited.
    ConnectStarted,
    /// The attempt produced a ready session.
    SessionReady,
    /// The ready session published a status snapshot.
    SessionSnapshot(Box<crate::supervisor_ipc::SessionStatus>),
    /// The session ended or was asked to stop, and is being joined.
    SessionEnding,
    /// The attempt or session failed and retry `attempt` waits `delay_ms`.
    BackoffStarted { attempt: u32, delay_ms: u64 },
    /// The supervisor is exiting.
    Shutdown,
}

/// An event the supervisor's current phase does not accept.
#[derive(Clone, Debug, PartialEq)]
struct IllegalSupervisorTransition {
    from: &'static str,
    event: SupervisorEvent,
}

impl SupervisorPhase {
    /// The `state` string `status` reports. `SessionStopping` and
    /// `ShuttingDown` are both `stopping`.
    fn state(&self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Connecting { .. } => "connecting",
            Self::Ready { .. } => "ready",
            Self::SessionStopping { .. } | Self::ShuttingDown { .. } => "stopping",
            Self::Backoff { .. } => "backoff",
        }
    }

    /// The reconnect attempt in progress or awaited.
    fn attempt(&self) -> Option<u32> {
        match self {
            Self::Starting => None,
            Self::Connecting { retry }
            | Self::Ready { retry, .. }
            | Self::SessionStopping { retry, .. } => *retry,
            Self::Backoff { attempt, .. } => Some(*attempt),
            Self::ShuttingDown { attempt } => *attempt,
        }
    }

    fn retry_delay_ms(&self) -> Option<u64> {
        match self {
            Self::Backoff { delay_ms, .. } => Some(*delay_ms),
            Self::Starting
            | Self::Connecting { .. }
            | Self::Ready { .. }
            | Self::SessionStopping { .. }
            | Self::ShuttingDown { .. } => None,
        }
    }

    fn session(&self) -> Option<&crate::supervisor_ipc::SessionStatus> {
        match self {
            Self::Ready { session, .. } | Self::SessionStopping { session, .. } => {
                session.as_deref()
            }
            Self::Starting
            | Self::Connecting { .. }
            | Self::Backoff { .. }
            | Self::ShuttingDown { .. } => None,
        }
    }

    /// Write this phase's fields of the published snapshot. The counters and
    /// identity fields are not part of the phase and are left alone.
    fn project(&self, status: &mut crate::supervisor_ipc::SupervisorStatus) {
        self.state().clone_into(&mut status.state);
        status.attempt = self.attempt();
        status.retry_delay_ms = self.retry_delay_ms();
        status.session = self.session().cloned();
    }

    /// The only place the supervisor's phase changes.
    fn on_event(self, event: SupervisorEvent) -> Result<Self, IllegalSupervisorTransition> {
        let from = self.state();
        match (self, event) {
            (Self::Starting, SupervisorEvent::ConnectStarted) => {
                Ok(Self::Connecting { retry: None })
            }
            (Self::Backoff { attempt, .. }, SupervisorEvent::ConnectStarted) => {
                Ok(Self::Connecting {
                    retry: Some(attempt),
                })
            }
            (Self::Connecting { retry }, SupervisorEvent::SessionReady) => Ok(Self::Ready {
                retry,
                session: None,
            }),
            (Self::Ready { retry, .. }, SupervisorEvent::SessionSnapshot(session)) => {
                Ok(Self::Ready {
                    retry,
                    session: Some(session),
                })
            }
            (Self::Connecting { retry }, SupervisorEvent::SessionEnding) => {
                Ok(Self::SessionStopping {
                    retry,
                    session: None,
                })
            }
            (Self::Ready { retry, session }, SupervisorEvent::SessionEnding) => {
                Ok(Self::SessionStopping { retry, session })
            }
            (
                Self::Connecting { .. } | Self::SessionStopping { .. },
                SupervisorEvent::BackoffStarted { attempt, delay_ms },
            ) => Ok(Self::Backoff { attempt, delay_ms }),
            (
                phase @ (Self::Starting
                | Self::Connecting { .. }
                | Self::Ready { .. }
                | Self::SessionStopping { .. }
                | Self::Backoff { .. }),
                SupervisorEvent::Shutdown,
            ) => Ok(Self::ShuttingDown {
                attempt: phase.attempt(),
            }),
            (_, event) => Err(IllegalSupervisorTransition { from, event }),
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
        match self.phase.clone().on_event(event) {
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

async fn run_supervised<S: StopSource, O: Observer>(
    config: &ConnectConfig,
    stop: &mut Stops<'_, S>,
    publisher: &mut SupervisorPublisher,
    observer: &mut O,
    (no_reconnect, offline_stop, reconnect_now): (bool, OfflineStop, &ReconnectNow),
    tolerance: Tolerance,
    cua_opt_in: bool,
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
        let end = run_one_session(
            &config,
            stop,
            stop_bound,
            cua_opt_in,
            (policy.failure_policy(), offline_stop),
            (retry, &state),
            publisher,
            observer,
        )
        .await?;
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
    // Whether this device opted in to serving CUA exports; the host's
    // decision (the CLI reads `AGENT_TUNNEL_CUA_LANE_B`), never read here.
    cua_opt_in: bool,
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
        .with_cua_exports(config, cua_opt_in)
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
    let connect = crate::connect_and_note_hello(options, handlers, &hello_sent);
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
    publisher.advance(SupervisorEvent::SessionSnapshot(Box::new(
        (&last_status).into(),
    )));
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
        |current| {
            publisher.advance(SupervisorEvent::SessionSnapshot(Box::new(current.into())));
        },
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

/// How a live session's watch ended.
#[derive(Debug)]
enum SessionWatchEnd {
    Stop(Result<StopRequest, SupervisorError>),
    Closed(String),
    ReadinessStopped,
    StatusStopped,
}

/// Watch a live session until a stop request, a terminal readiness state or a
/// stopped channel, forwarding every status snapshot to `on_status` and the
/// ones worth a `connect-status` event to `emit` (through `emitter`).
///
/// **The final snapshot is never lost** (M7-C167 review): on every exit the
/// latest status is read once more, and emitted if it holds anything not yet
/// printed, including refusal counts still held back by the rate bound. A
/// dropped status sender keeps its last value, so this also covers the
/// publisher stopping.
async fn watch_session<F>(
    stop: F,
    readiness: &mut tokio::sync::watch::Receiver<crate::Readiness>,
    status: &mut tokio::sync::watch::Receiver<crate::ConnectionStatus>,
    emitter: &mut ConnectStatusEmitter,
    mut on_status: impl FnMut(&crate::ConnectionStatus),
    mut emit: impl FnMut(&crate::ConnectionStatus),
) -> SessionWatchEnd
where
    F: std::future::Future<Output = Result<StopRequest, SupervisorError>>,
{
    tokio::pin!(stop);
    let end = loop {
        let trailing = emitter.trailing_deadline();
        tokio::select! {
            signal = &mut stop => break SessionWatchEnd::Stop(signal),
            changed = readiness.changed() => {
                if changed.is_err() {
                    break SessionWatchEnd::ReadinessStopped;
                }
                let state = readiness.borrow_and_update().clone();
                if let crate::Readiness::Closed { reason } = state {
                    break SessionWatchEnd::Closed(reason);
                }
            }
            changed = status.changed() => {
                if changed.is_err() {
                    break SessionWatchEnd::StatusStopped;
                }
                let current = status.borrow_and_update().clone();
                on_status(&current);
                if emitter.observe(&current, tokio::time::Instant::now()) {
                    emit(&current);
                }
            }
            () = tokio::time::sleep_until(trailing.unwrap_or_else(tokio::time::Instant::now)),
                if trailing.is_some() =>
            {
                if let Some(pending) = emitter.fire(tokio::time::Instant::now()) {
                    emit(&pending);
                }
            }
        }
    };
    let current = status.borrow_and_update().clone();
    on_status(&current);
    if emitter.finish(&current) {
        emit(&current);
    }
    end
}

/// The minimum spacing of `connect-status` events caused **only** by a new
/// refusal count (M7-C167 review).  A refusal storm would otherwise print one
/// event per refused OPEN; with this bound it prints at most one per second,
/// plus a trailing event carrying the final counts.
const REFUSAL_STATUS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Decides which status snapshots become `connect-status` events.
///
/// A change to any field `should_emit_connect_status` compares is emitted at
/// once, with the current refusal counts.  A change to `open_refusals_sent`
/// alone is emitted at most once per [`REFUSAL_STATUS_INTERVAL`]; a change
/// held back is emitted when the interval ends (the trailing event), or at
/// the end of the session by `finish`, whichever comes first.
struct ConnectStatusEmitter {
    last_observed: crate::ConnectionStatus,
    printed_refusals: crate::OpenRefusalCounts,
    refusal_rate: RefusalRate,
}

/// Where the refusal-count rate bound stands.
///
/// ```text
/// Unlimited --printed counts--> Cooling --counts held back--> Holding
/// Holding --printed counts--> Cooling (window restarts)
/// Holding --printed, or nothing left to hold--> Cooling (window kept)
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RefusalRate {
    /// No refusal count has been printed yet: the next one prints at once.
    Unlimited,
    /// Counts were printed at `printed_at`; nothing is held back.
    Cooling { printed_at: tokio::time::Instant },
    /// Newer counts are held back until the window that began at
    /// `printed_at` ends.
    Holding { printed_at: tokio::time::Instant },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RefusalRateEvent {
    /// A status event was printed at `now`; `refusals_changed` says whether
    /// it carried refusal counts not printed before.
    Printed {
        now: tokio::time::Instant,
        refusals_changed: bool,
    },
    /// A snapshot was observed and not printed; `refusals_unprinted` says
    /// whether it holds refusal counts not printed yet.
    Withheld { refusals_unprinted: bool },
}

/// Counts can only be held back inside a window, and a window only exists
/// once counts have been printed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HeldWithoutWindow;

impl RefusalRate {
    /// When refusal counts were last printed.
    fn printed_at(self) -> Option<tokio::time::Instant> {
        match self {
            Self::Unlimited => None,
            Self::Cooling { printed_at } | Self::Holding { printed_at } => Some(printed_at),
        }
    }

    fn holding(self) -> bool {
        matches!(self, Self::Holding { .. })
    }

    /// The only place the rate bound's state changes.
    fn on_event(self, event: RefusalRateEvent) -> Result<Self, HeldWithoutWindow> {
        match (self, event) {
            (
                _,
                RefusalRateEvent::Printed {
                    now,
                    refusals_changed: true,
                },
            ) => Ok(Self::Cooling { printed_at: now }),
            (
                Self::Unlimited,
                RefusalRateEvent::Printed {
                    refusals_changed: false,
                    ..
                }
                | RefusalRateEvent::Withheld {
                    refusals_unprinted: false,
                },
            ) => Ok(Self::Unlimited),
            (
                Self::Cooling { printed_at } | Self::Holding { printed_at },
                RefusalRateEvent::Printed {
                    refusals_changed: false,
                    ..
                }
                | RefusalRateEvent::Withheld {
                    refusals_unprinted: false,
                },
            ) => Ok(Self::Cooling { printed_at }),
            (
                Self::Cooling { printed_at } | Self::Holding { printed_at },
                RefusalRateEvent::Withheld {
                    refusals_unprinted: true,
                },
            ) => Ok(Self::Holding { printed_at }),
            (
                Self::Unlimited,
                RefusalRateEvent::Withheld {
                    refusals_unprinted: true,
                },
            ) => Err(HeldWithoutWindow),
        }
    }
}

impl ConnectStatusEmitter {
    /// Start from the snapshot already printed at ready.
    fn new(printed: &crate::ConnectionStatus) -> Self {
        Self {
            last_observed: printed.clone(),
            printed_refusals: printed.open_refusals_sent,
            refusal_rate: RefusalRate::Unlimited,
        }
    }

    fn reportable(status: &crate::ConnectionStatus) -> bool {
        status.session_id.is_some() && status.control_local_addr.is_some()
    }

    fn mark_printed(&mut self, now: tokio::time::Instant, refusals_changed: bool) {
        self.advance(RefusalRateEvent::Printed {
            now,
            refusals_changed,
        });
        self.printed_refusals = self.last_observed.open_refusals_sent;
    }

    fn advance(&mut self, event: RefusalRateEvent) {
        // Counts are only withheld while a window is open, so the one
        // refusal cannot arise from `observe`; the state is then kept.
        if let Ok(next) = self.refusal_rate.on_event(event) {
            self.refusal_rate = next;
        }
    }

    /// Record `current`; `true` means print it now.
    fn observe(&mut self, current: &crate::ConnectionStatus, now: tokio::time::Instant) -> bool {
        let other = should_emit_connect_status(&self.last_observed, current);
        let refusals =
            Self::reportable(current) && current.open_refusals_sent != self.printed_refusals;
        self.last_observed = current.clone();
        let window_open = self
            .refusal_rate
            .printed_at()
            .is_none_or(|last| now >= last + REFUSAL_STATUS_INTERVAL);
        if other || (refusals && window_open) {
            self.mark_printed(now, refusals);
            return true;
        }
        self.advance(RefusalRateEvent::Withheld {
            refusals_unprinted: refusals,
        });
        false
    }

    /// When the held-back refusal counts are due, if any are held back.
    fn trailing_deadline(&self) -> Option<tokio::time::Instant> {
        match self.refusal_rate {
            RefusalRate::Holding { printed_at } => Some(printed_at + REFUSAL_STATUS_INTERVAL),
            RefusalRate::Unlimited | RefusalRate::Cooling { .. } => None,
        }
    }

    /// The trailing event: the latest snapshot, if counts are held back.
    fn fire(&mut self, now: tokio::time::Instant) -> Option<crate::ConnectionStatus> {
        if !self.refusal_rate.holding() {
            return None;
        }
        self.mark_printed(now, true);
        Some(self.last_observed.clone())
    }

    /// The session is ending: `true` means print `current`, whatever the rate
    /// bound, because it holds something not yet printed.
    fn finish(&mut self, current: &crate::ConnectionStatus) -> bool {
        let other = should_emit_connect_status(&self.last_observed, current);
        let refusals =
            Self::reportable(current) && current.open_refusals_sent != self.printed_refusals;
        self.last_observed = current.clone();
        if other || refusals {
            self.mark_printed(tokio::time::Instant::now(), refusals);
            return true;
        }
        false
    }
}

/// A socket's algorithm could not be changed at least once.
fn tcp_start_failed(status: &crate::ConnectionStatus) -> bool {
    status
        .tcp_start
        .is_some_and(|counts| counts.sets_failed > 0)
}

fn should_emit_connect_status(
    previous: &crate::ConnectionStatus,
    current: &crate::ConnectionStatus,
) -> bool {
    current.session_id.is_some()
        && current.control_local_addr.is_some()
        && (previous.session_id != current.session_id
            || previous.epoch != current.epoch
            || previous.active_generation != current.active_generation
            || previous.active_connection_id != current.active_connection_id
            || previous.candidate_generation != current.candidate_generation
            || previous.candidate_connection_id != current.candidate_connection_id
            || previous.phase != current.phase
            || previous.rotations_completed != current.rotations_completed
            || previous.recoveries_completed != current.recoveries_completed
            || previous.late_candidate_readiness_ignored
                != current.late_candidate_readiness_ignored
            || previous.http_body_zstd.problems() != current.http_body_zstd.problems()
            || tcp_start_failed(previous) != tcp_start_failed(current)
            || previous.recovery_attempt != current.recovery_attempt
            || previous.recovery_attempt_started_at_ms != current.recovery_attempt_started_at_ms
            || previous.recovery_attempt_deadline_ms != current.recovery_attempt_deadline_ms
            || previous.recovery_episode_deadline_ms != current.recovery_episode_deadline_ms
            || previous.recovery_closed_connection_ids != current.recovery_closed_connection_ids
            || previous.recovery_reset_reason != current.recovery_reset_reason
            || previous.recovery_old_generation != current.recovery_old_generation
            || previous.recovery_old_connection_id != current.recovery_old_connection_id
            || previous.recovery_successor_generation != current.recovery_successor_generation
            || previous.recovery_successor_connection_id
                != current.recovery_successor_connection_id
            || previous.control_local_addr != current.control_local_addr
            || previous.active_local_addr != current.active_local_addr
            || previous.candidate_local_addr != current.candidate_local_addr
            || previous.drain_fences != current.drain_fences
            || previous.drain_acks != current.drain_acks)
}

/// Recover the connector's typed terminal cause after one of its channels
/// has stopped.
///
/// The supervisor publishes its closed status and then `Readiness::Closed`
/// with the typed reason, and only afterwards returns, which drops both watch
/// senders.  Both channels therefore become ready at the same moment, and
/// `tokio::select!` picks a ready branch at random: whichever branch observes
/// its sender drop first would otherwise report a generic supervisor failure
/// and discard the typed reason the other channel is still holding.  That is
/// how an exhausted recovery episode lost its diagnostic under load.
///
/// A dropped sender does not erase a watch channel's last value, so the
/// retained readiness remains authoritative and is consulted first.  `None`
/// means there really is no terminal reason to report — a panicked or aborted
/// supervisor that never published one — and the caller's generic failure
/// stands.
fn retained_closed_reason(
    readiness: &mut tokio::sync::watch::Receiver<crate::Readiness>,
) -> Option<String> {
    match readiness.borrow_and_update().clone() {
        crate::Readiness::Closed { reason } => Some(reason),
        _ => None,
    }
}

/// Terminal error for a connector channel that has stopped, preferring the
/// retained typed cause over the generic supervisor failure.
async fn stopped_connector_error<S: StopSource>(
    readiness: &mut tokio::sync::watch::Receiver<crate::Readiness>,
    handle: &crate::ConnectionHandle,
    stop: &mut Stops<'_, S>,
    bound: std::time::Duration,
    fallback_message: &'static str,
) -> Result<SupervisorError, SupervisorError> {
    Ok(match retained_closed_reason(readiness) {
        Some(reason) => closed_session_error(reason, join_after_close(handle, stop, bound).await?),
        None => SupervisorError {
            cause: Cause::SupervisorFailed,
            message: fallback_message.to_owned(),
            retryable: false,
        },
    })
}

fn closed_session_error(reason: String, stop_result: Result<(), ClientError>) -> SupervisorError {
    match stop_result {
        Ok(()) => SupervisorError {
            cause: Cause::SessionClosed,
            message: reason,
            retryable: true,
        },
        Err(error) => SupervisorError::from_client(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// E1-65: `abandon()` is both requests in one message, so no schedule
    /// of the supervisor's thread can see the first without the second.
    #[tokio::test]
    async fn abandon_is_two_stop_requests_in_one_message() {
        use futures_util::FutureExt as _;

        let (handle, mut source) = StopChannel::new();
        assert!(source.recv().now_or_never().is_none(), "nothing asked yet");
        handle.abandon();
        assert!(source.recv().now_or_never().is_some(), "the stop");
        assert!(
            source.recv().now_or_never().is_some(),
            "the request that abandons it, with no second send"
        );
        assert!(source.recv().now_or_never().is_none(), "and no third");

        // A dropped `recv` loses nothing: the owed request is still there.
        handle.abandon();
        drop(source.recv());
        assert!(source.recv().now_or_never().is_some());
        assert!(source.recv().now_or_never().is_some());
        assert!(source.recv().now_or_never().is_none());

        // `request()` is still exactly one, and after it one more is the
        // second.
        handle.request();
        assert!(source.recv().now_or_never().is_some());
        assert!(source.recv().now_or_never().is_none());
        handle.request();
        assert!(source.recv().now_or_never().is_some());
        assert!(source.recv().now_or_never().is_none());

        // An ordered stop already waiting, then an abandon: three requests,
        // of which the supervisor needs two.
        handle.request();
        handle.abandon();
        for _ in 0..3 {
            assert!(source.recv().now_or_never().is_some());
        }
        assert!(source.recv().now_or_never().is_none());

        // Every handle dropped is one request, once.
        drop(handle);
        assert!(source.recv().now_or_never().is_some());
        assert!(source.recv().now_or_never().is_none());
    }

    fn snapshot_of(phase: &str) -> Box<crate::supervisor_ipc::SessionStatus> {
        Box::new(crate::supervisor_ipc::SessionStatus {
            phase: phase.to_owned(),
            session_id: Some("session".to_owned()),
            ..crate::supervisor_ipc::SessionStatus::default()
        })
    }

    fn every_supervisor_phase() -> Vec<SupervisorPhase> {
        vec![
            SupervisorPhase::Starting,
            SupervisorPhase::Connecting { retry: Some(3) },
            SupervisorPhase::Ready {
                retry: Some(3),
                session: Some(snapshot_of("active")),
            },
            SupervisorPhase::SessionStopping {
                retry: Some(3),
                session: Some(snapshot_of("active")),
            },
            SupervisorPhase::Backoff {
                attempt: 4,
                delay_ms: 250,
            },
            SupervisorPhase::ShuttingDown { attempt: Some(4) },
        ]
    }

    fn every_supervisor_event() -> Vec<SupervisorEvent> {
        vec![
            SupervisorEvent::ConnectStarted,
            SupervisorEvent::SessionReady,
            SupervisorEvent::SessionSnapshot(snapshot_of("draining")),
            SupervisorEvent::SessionEnding,
            SupervisorEvent::BackoffStarted {
                attempt: 5,
                delay_ms: 500,
            },
            SupervisorEvent::Shutdown,
        ]
    }

    /// The supervisor phase's whole transition table: each legal transition
    /// lands on the stated phase, and every other pair is refused.
    #[test]
    fn supervisor_phase_transition_table_is_exact() {
        let expected = |phase: &SupervisorPhase, event: &SupervisorEvent| match (phase, event) {
            (SupervisorPhase::Starting, SupervisorEvent::ConnectStarted) => {
                Some(SupervisorPhase::Connecting { retry: None })
            }
            (SupervisorPhase::Backoff { .. }, SupervisorEvent::ConnectStarted) => {
                Some(SupervisorPhase::Connecting { retry: Some(4) })
            }
            (SupervisorPhase::Connecting { .. }, SupervisorEvent::SessionReady) => {
                Some(SupervisorPhase::Ready {
                    retry: Some(3),
                    session: None,
                })
            }
            (SupervisorPhase::Ready { .. }, SupervisorEvent::SessionSnapshot(_)) => {
                Some(SupervisorPhase::Ready {
                    retry: Some(3),
                    session: Some(snapshot_of("draining")),
                })
            }
            (SupervisorPhase::Connecting { .. }, SupervisorEvent::SessionEnding) => {
                Some(SupervisorPhase::SessionStopping {
                    retry: Some(3),
                    session: None,
                })
            }
            (SupervisorPhase::Ready { .. }, SupervisorEvent::SessionEnding) => {
                Some(SupervisorPhase::SessionStopping {
                    retry: Some(3),
                    session: Some(snapshot_of("active")),
                })
            }
            (
                SupervisorPhase::Connecting { .. } | SupervisorPhase::SessionStopping { .. },
                SupervisorEvent::BackoffStarted { .. },
            ) => Some(SupervisorPhase::Backoff {
                attempt: 5,
                delay_ms: 500,
            }),
            (SupervisorPhase::Starting, SupervisorEvent::Shutdown) => {
                Some(SupervisorPhase::ShuttingDown { attempt: None })
            }
            (
                SupervisorPhase::Connecting { .. }
                | SupervisorPhase::Ready { .. }
                | SupervisorPhase::SessionStopping { .. },
                SupervisorEvent::Shutdown,
            ) => Some(SupervisorPhase::ShuttingDown { attempt: Some(3) }),
            (SupervisorPhase::Backoff { .. }, SupervisorEvent::Shutdown) => {
                Some(SupervisorPhase::ShuttingDown { attempt: Some(4) })
            }
            _ => None,
        };
        let mut legal = 0;
        for phase in every_supervisor_phase() {
            for event in every_supervisor_event() {
                let outcome = phase.clone().on_event(event.clone());
                match expected(&phase, &event) {
                    Some(next) => {
                        legal += 1;
                        assert_eq!(outcome, Ok(next), "{phase:?} on {event:?}");
                    }
                    None => assert_eq!(
                        outcome,
                        Err(IllegalSupervisorTransition {
                            from: phase.state(),
                            event: event.clone(),
                        }),
                        "{phase:?} must refuse {event:?}"
                    ),
                }
            }
        }
        assert_eq!(legal, 13, "the table has exactly thirteen transitions");
    }

    /// What the supervisor published before the phase was an enum: the
    /// field assignments each call site made by hand. Kept as the reference
    /// the projection must reproduce byte for byte.
    fn legacy_publication(
        status: &mut crate::supervisor_ipc::SupervisorStatus,
        event: &SupervisorEvent,
    ) {
        match event {
            SupervisorEvent::ConnectStarted => {
                // `retry` was the attempt the previous backoff published.
                let retry = status.attempt.filter(|_| status.state == "backoff");
                status.state = "connecting".to_owned();
                status.attempt = retry;
                status.retry_delay_ms = None;
                status.session = None;
            }
            SupervisorEvent::SessionReady => status.state = "ready".to_owned(),
            SupervisorEvent::SessionSnapshot(session) => {
                status.session = Some((**session).clone());
            }
            SupervisorEvent::SessionEnding => status.state = "stopping".to_owned(),
            SupervisorEvent::BackoffStarted { attempt, delay_ms } => {
                status.state = "backoff".to_owned();
                status.attempt = Some(*attempt);
                status.retry_delay_ms = Some(*delay_ms);
                status.session = None;
            }
            SupervisorEvent::Shutdown => {
                status.state = "stopping".to_owned();
                // The one deliberate departure from the hand-set fields,
                // which left an interrupted backoff's delay in place
                // (M6-C278 item 6).
                status.retry_delay_ms = None;
                status.session = None;
            }
        }
    }

    /// Every path the supervisor loop can take publishes, after each step,
    /// exactly the bytes the hand-set fields used to, except that a shutdown
    /// clears the retry delay.
    #[test]
    fn supervisor_phase_publishes_the_same_status_bytes_as_before() {
        use SupervisorEvent::{
            BackoffStarted, ConnectStarted, SessionEnding, SessionReady, SessionSnapshot, Shutdown,
        };
        let backoff = |attempt| BackoffStarted {
            attempt,
            delay_ms: 125 * u64::from(attempt),
        };
        let paths: Vec<Vec<SupervisorEvent>> = vec![
            // Credentials could not be pinned.
            vec![Shutdown],
            // A session, stopped in order.
            vec![
                ConnectStarted,
                SessionReady,
                SessionSnapshot(snapshot_of("active")),
                SessionSnapshot(snapshot_of("draining")),
                SessionEnding,
                Shutdown,
            ],
            // A stop request as the attempt completed.
            vec![ConnectStarted, SessionEnding, Shutdown],
            // A session that closed before its first snapshot, then retries
            // that fail before ready, then a stop during the backoff.
            vec![
                ConnectStarted,
                SessionReady,
                SessionEnding,
                backoff(1),
                ConnectStarted,
                backoff(2),
                Shutdown,
            ],
            // A lost session, a successful retry, and a terminal failure.
            vec![
                ConnectStarted,
                SessionReady,
                SessionSnapshot(snapshot_of("active")),
                SessionEnding,
                backoff(1),
                ConnectStarted,
                SessionReady,
                SessionSnapshot(snapshot_of("active")),
                SessionEnding,
                Shutdown,
            ],
            // A terminal failure of the first attempt.
            vec![ConnectStarted, Shutdown],
        ];
        for path in paths {
            let mut phase = SupervisorPhase::Starting;
            let mut published = crate::supervisor_ipc::SupervisorStatus::default();
            phase.project(&mut published);
            let mut legacy = crate::supervisor_ipc::SupervisorStatus {
                state: "starting".to_owned(),
                ..crate::supervisor_ipc::SupervisorStatus::default()
            };
            assert_eq!(
                serde_json::to_string(&published).expect("status"),
                serde_json::to_string(&legacy).expect("status")
            );
            for event in &path {
                phase = phase
                    .on_event(event.clone())
                    .unwrap_or_else(|illegal| panic!("{illegal:?} in {path:?}"));
                phase.project(&mut published);
                legacy_publication(&mut legacy, event);
                assert_eq!(
                    serde_json::to_string(&published).expect("status"),
                    serde_json::to_string(&legacy).expect("status"),
                    "after {event:?} in {path:?}"
                );
            }
        }
    }

    /// M6-C278 item 6: `retry_delay_ms` is reported only while the state is
    /// `backoff`.  A stop during a backoff ends the wait, so the stopping
    /// supervisor reports no delay; it still reports the attempt.
    #[test]
    fn a_stop_during_backoff_reports_no_retry_delay() {
        let stopped = SupervisorPhase::Backoff {
            attempt: 4,
            delay_ms: 250,
        }
        .on_event(SupervisorEvent::Shutdown)
        .expect("a backoff accepts shutdown");
        let mut status = crate::supervisor_ipc::SupervisorStatus::default();
        stopped.project(&mut status);
        assert_eq!(status.state, "stopping");
        assert_eq!(status.attempt, Some(4));
        assert_eq!(status.retry_delay_ms, None);
    }

    /// The delay is reported in `backoff` and in no other state, whichever
    /// phase and event produced it.
    #[test]
    fn retry_delay_is_reported_only_in_backoff() {
        let mut phases = every_supervisor_phase();
        for phase in every_supervisor_phase() {
            for event in every_supervisor_event() {
                phases.extend(phase.clone().on_event(event));
            }
        }
        for phase in phases {
            let mut status = crate::supervisor_ipc::SupervisorStatus::default();
            phase.project(&mut status);
            assert_eq!(
                status.retry_delay_ms.is_some(),
                status.state == "backoff",
                "{phase:?}"
            );
        }
    }

    /// The phase fields of the status answer, pinned as literal JSON.
    #[test]
    fn supervisor_phase_status_json_is_pinned() {
        let published = |phase: &SupervisorPhase| {
            let mut status = crate::supervisor_ipc::SupervisorStatus::default();
            phase.project(&mut status);
            let value = serde_json::to_value(&status).expect("status");
            format!(
                r#"{{"state":{},"attempt":{},"retry_delay_ms":{},"session":{}}}"#,
                value["state"],
                value["attempt"],
                value["retry_delay_ms"],
                if value["session"].is_null() {
                    "null".to_owned()
                } else {
                    value["session"]["phase"].to_string()
                }
            )
        };
        let pinned = [
            r#"{"state":"starting","attempt":null,"retry_delay_ms":null,"session":null}"#,
            r#"{"state":"connecting","attempt":3,"retry_delay_ms":null,"session":null}"#,
            r#"{"state":"ready","attempt":3,"retry_delay_ms":null,"session":"active"}"#,
            r#"{"state":"stopping","attempt":3,"retry_delay_ms":null,"session":"active"}"#,
            r#"{"state":"backoff","attempt":4,"retry_delay_ms":250,"session":null}"#,
            r#"{"state":"stopping","attempt":4,"retry_delay_ms":null,"session":null}"#,
        ];
        for (phase, pinned) in every_supervisor_phase().iter().zip(pinned) {
            assert_eq!(published(phase), pinned, "{phase:?}");
        }
        let mut status = crate::supervisor_ipc::SupervisorStatus::default();
        SupervisorPhase::Backoff {
            attempt: 4,
            delay_ms: 250,
        }
        .project(&mut status);
        assert_eq!(
            serde_json::to_string(&status).expect("status"),
            concat!(
                r#"{"pid":0,"state":"backoff","device_id":"","sessions":0,"attempt":4,"#,
                r#""retry_delay_ms":250,"last_error_code":null,"#,
                r#""certificate_expires_at_unix":null,"rotation_policy":{"interval_seconds":0,"#,
                r#""handshake_timeout_seconds":0,"overlap_seconds":0},"exports":[],"#,
                r#""session":null,"ipc":{"requests_served":0,"peers_refused":0,"#,
                r#""bad_requests":0,"disconnects_requested":0},"socket_receive_timeouts":0}"#
            )
        );
    }

    /// The refusal rate bound's whole transition table.
    #[test]
    fn refusal_rate_transition_table_is_exact() {
        let at = tokio::time::Instant::now();
        let later = at + std::time::Duration::from_secs(2);
        let cooling = RefusalRate::Cooling { printed_at: at };
        let holding = RefusalRate::Holding { printed_at: at };
        let printed = |refusals_changed| RefusalRateEvent::Printed {
            now: later,
            refusals_changed,
        };
        let withheld = |refusals_unprinted| RefusalRateEvent::Withheld { refusals_unprinted };
        let restarted = RefusalRate::Cooling { printed_at: later };
        let table = [
            (RefusalRate::Unlimited, printed(true), Ok(restarted)),
            (
                RefusalRate::Unlimited,
                printed(false),
                Ok(RefusalRate::Unlimited),
            ),
            (
                RefusalRate::Unlimited,
                withheld(false),
                Ok(RefusalRate::Unlimited),
            ),
            (
                RefusalRate::Unlimited,
                withheld(true),
                Err(HeldWithoutWindow),
            ),
            (cooling, printed(true), Ok(restarted)),
            (cooling, printed(false), Ok(cooling)),
            (cooling, withheld(false), Ok(cooling)),
            (cooling, withheld(true), Ok(holding)),
            (holding, printed(true), Ok(restarted)),
            (holding, printed(false), Ok(cooling)),
            (holding, withheld(false), Ok(cooling)),
            (holding, withheld(true), Ok(holding)),
        ];
        for (from, event, expected) in table {
            assert_eq!(from.on_event(event), expected, "{from:?} on {event:?}");
        }
        assert_eq!(RefusalRate::Unlimited.printed_at(), None);
        assert_eq!(cooling.printed_at(), Some(at));
        assert_eq!(holding.printed_at(), Some(at));
        assert!(holding.holding() && !cooling.holding() && !RefusalRate::Unlimited.holding());
    }

    fn m7c167_ready_status() -> crate::ConnectionStatus {
        crate::ConnectionStatus {
            phase: "active".to_owned(),
            session_id: Some("session".to_owned()),
            control_local_addr: Some("127.0.0.1:1".parse().expect("address")),
            ..crate::ConnectionStatus::default()
        }
    }

    fn m7c167_ready() -> crate::Readiness {
        crate::Readiness::Ready(crate::SessionInfo {
            session_id: "session".to_owned(),
            epoch: 1,
            generation: 1,
        })
    }

    fn goaway_count(status: &crate::ConnectionStatus) -> Option<u64> {
        status.open_refusals_sent.get("GOAWAY")
    }

    /// M7-C167 review: a refusal storm does not flood `--json`.  1,000
    /// refusals inside one second print at most two `connect-status` events,
    /// and the last carries the final count before the session ends.
    #[tokio::test(start_paused = true)]
    async fn m7c167_a_refusal_storm_prints_at_most_two_status_events_per_second() {
        use tunnel_protocol::open_refusal;

        let initial = m7c167_ready_status();
        let (status_tx, mut status_rx) = tokio::sync::watch::channel(initial.clone());
        let (ready_tx, mut ready_rx) = tokio::sync::watch::channel(m7c167_ready());
        status_rx.borrow_and_update();
        ready_rx.borrow_and_update();
        let mut emitter = ConnectStatusEmitter::new(&initial);
        let mut events: Vec<(tokio::time::Instant, crate::ConnectionStatus)> = Vec::new();
        let started = tokio::time::Instant::now();
        let closed_at = std::cell::Cell::new(None);

        let producer = async {
            let mut refusals = crate::OpenRefusalCounts::default();
            for _ in 0..1_000 {
                refusals.record(open_refusal::CONNECTOR_DRAINING);
                status_tx.send_modify(|status| status.open_refusals_sent = refusals);
                tokio::time::advance(std::time::Duration::from_micros(900)).await;
            }
            // Well past the trailing event, in small steps so the time an
            // event is printed is measured, then the session ends.
            for _ in 0..200 {
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
            }
            closed_at.set(Some(tokio::time::Instant::now()));
            ready_tx
                .send(crate::Readiness::Closed {
                    reason: "synthetic close".to_owned(),
                })
                .expect("watch receiver alive");
        };
        let watch = watch_session(
            std::future::pending(),
            &mut ready_rx,
            &mut status_rx,
            &mut emitter,
            |_| {},
            |status| events.push((tokio::time::Instant::now(), status.clone())),
        );
        let (end, ()) = tokio::join!(watch, producer);
        assert!(matches!(end, SessionWatchEnd::Closed(_)), "{end:?}");

        assert!(
            (1..=2).contains(&events.len()),
            "a storm of 1,000 refusals printed {} events",
            events.len()
        );
        let (last_at, last) = events.last().expect("an event");
        assert_eq!(
            goaway_count(last),
            Some(1_000),
            "the last event has the final count"
        );
        // The producer advances in 10 ms steps, and the event is printed at
        // the step after the deadline passes; allow a few steps.
        assert!(
            *last_at <= started + REFUSAL_STATUS_INTERVAL + std::time::Duration::from_millis(50),
            "the final count is printed by the trailing event, not only at the end: {:?} after start",
            *last_at - started
        );
        assert!(Some(*last_at) < closed_at.get());
    }

    /// M7-C167 re-review: a change to a field other than the counts is never
    /// delayed by the refusal rate bound.  A count at 0 ms is printed, a count
    /// at 100 ms is held back, and a generation change at 200 ms must be
    /// printed at 200 ms carrying the latest counts, leaving nothing for a
    /// trailing event at 1 s.
    #[tokio::test(start_paused = true)]
    async fn m7c167_a_non_count_change_is_printed_at_once_inside_the_refusal_window() {
        use tunnel_protocol::open_refusal;

        let initial = m7c167_ready_status();
        let (status_tx, mut status_rx) = tokio::sync::watch::channel(initial.clone());
        let (ready_tx, mut ready_rx) = tokio::sync::watch::channel(m7c167_ready());
        status_rx.borrow_and_update();
        ready_rx.borrow_and_update();
        let mut emitter = ConnectStatusEmitter::new(&initial);
        let mut events: Vec<(std::time::Duration, crate::ConnectionStatus)> = Vec::new();
        let started = tokio::time::Instant::now();
        let step = std::time::Duration::from_millis(10);
        // The watch sees a publication within a couple of producer steps.
        let promptly = 3 * step;
        let generation_at = std::cell::Cell::new(None);

        let producer = async {
            let mut refusals = crate::OpenRefusalCounts::default();
            refusals.record(open_refusal::CONNECTOR_DRAINING);
            status_tx.send_modify(|status| status.open_refusals_sent = refusals);
            for _ in 0..10 {
                tokio::time::advance(step).await;
            }
            refusals.record(open_refusal::CONNECTOR_DRAINING);
            status_tx.send_modify(|status| status.open_refusals_sent = refusals);
            for _ in 0..10 {
                tokio::time::advance(step).await;
            }
            generation_at.set(Some(tokio::time::Instant::now() - started));
            status_tx.send_modify(|status| status.active_generation = Some(2));
            // Past where a trailing event would fall (about 1 s).
            for _ in 0..120 {
                tokio::time::advance(step).await;
            }
            ready_tx
                .send(crate::Readiness::Closed {
                    reason: "synthetic close".to_owned(),
                })
                .expect("watch receiver alive");
        };
        let watch = watch_session(
            std::future::pending(),
            &mut ready_rx,
            &mut status_rx,
            &mut emitter,
            |_| {},
            |status| events.push((tokio::time::Instant::now() - started, status.clone())),
        );
        let (end, ()) = tokio::join!(watch, producer);
        assert!(matches!(end, SessionWatchEnd::Closed(_)), "{end:?}");

        let summary: Vec<_> = events
            .iter()
            .map(|(at, status)| (*at, goaway_count(status), status.active_generation))
            .collect();
        assert_eq!(events.len(), 2, "events: {summary:?}");
        let (first_at, first) = &events[0];
        assert!(*first_at < promptly, "events: {summary:?}");
        assert_eq!(goaway_count(first), Some(1));
        let (second_at, second) = &events[1];
        let generation_at = generation_at.get().expect("generation published");
        assert_eq!(generation_at, 20 * step);
        assert!(
            *second_at >= generation_at && *second_at < generation_at + promptly,
            "the generation change was delayed: {summary:?}"
        );
        assert_eq!(second.active_generation, Some(2));
        assert_eq!(
            goaway_count(second),
            Some(2),
            "it carries the latest counts"
        );
    }

    /// M7-C167 review: counts published together with the end of the session
    /// (a readiness close or a stop request) are printed before the watch
    /// returns, even while the rate bound is holding them back.
    #[tokio::test(start_paused = true)]
    async fn m7c167_the_final_refusal_count_is_printed_when_the_session_ends() {
        use tunnel_protocol::open_refusal;

        for ending in ["closed", "stop"] {
            let initial = m7c167_ready_status();
            let (status_tx, mut status_rx) = tokio::sync::watch::channel(initial.clone());
            let (ready_tx, mut ready_rx) = tokio::sync::watch::channel(m7c167_ready());
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            status_rx.borrow_and_update();
            ready_rx.borrow_and_update();
            let mut emitter = ConnectStatusEmitter::new(&initial);
            let mut events: Vec<crate::ConnectionStatus> = Vec::new();

            let producer = async {
                let mut refusals = crate::OpenRefusalCounts::default();
                refusals.record(open_refusal::CONNECTOR_DRAINING);
                status_tx.send_modify(|status| status.open_refusals_sent = refusals);
                for _ in 0..10 {
                    tokio::time::advance(std::time::Duration::from_millis(10)).await;
                }
                // Inside the rate bound: this count is held back, and the
                // session ends in the same instant.
                refusals.record(open_refusal::CONNECTOR_DRAINING);
                status_tx.send_modify(|status| status.open_refusals_sent = refusals);
                if ending == "closed" {
                    ready_tx
                        .send(crate::Readiness::Closed {
                            reason: "relay GOAWAY".to_owned(),
                        })
                        .expect("watch receiver alive");
                } else {
                    stop_tx.send(()).expect("stop receiver alive");
                }
            };
            let stop = async move {
                if stop_rx.await.is_err() {
                    // No stop request in this case.
                    std::future::pending::<()>().await;
                }
                Ok(StopRequest::Terminate)
            };
            let watch = watch_session(
                stop,
                &mut ready_rx,
                &mut status_rx,
                &mut emitter,
                |_| {},
                |status| events.push(status.clone()),
            );
            let (end, ()) = tokio::join!(watch, producer);
            match ending {
                "closed" => assert!(matches!(end, SessionWatchEnd::Closed(_)), "{end:?}"),
                _ => assert!(matches!(end, SessionWatchEnd::Stop(Ok(_))), "{end:?}"),
            }
            assert_eq!(
                events.first().and_then(goaway_count),
                Some(1),
                "{ending}: the first count opens the rate window"
            );
            assert_eq!(
                events.last().and_then(goaway_count),
                Some(2),
                "{ending}: the final count was not printed ({} events)",
                events.len()
            );
        }
    }

    /// M7-C167: a first new refusal count emits a status event. Split from
    /// the binary's `m7c167_connect_status_reports_open_refusals_by_fixed_code_with_a_stable_schema`
    /// when the emitter moved here (E1-07); that test keeps the schema half.
    #[test]
    fn m7c167_a_first_new_refusal_count_emits_a_status_event() {
        use tunnel_protocol::open_refusal;

        let mut status = crate::ConnectionStatus {
            session_id: Some("session".to_owned()),
            control_local_addr: Some("127.0.0.1:1".parse().expect("address")),
            ..crate::ConnectionStatus::default()
        };
        let before = status.clone();
        status
            .open_refusals_sent
            .record(open_refusal::CONNECTOR_DRAINING);
        assert!(
            ConnectStatusEmitter::new(&before).observe(&status, tokio::time::Instant::now()),
            "a first new refusal count emits a connect-status event"
        );
    }

    /// The first compression problem of a kind prints one event. Repeats and
    /// ordinary traffic print none.
    #[test]
    fn a_first_compression_problem_emits_one_status_event() {
        let status = crate::ConnectionStatus {
            session_id: Some("session".to_owned()),
            control_local_addr: Some("127.0.0.1:1".parse().expect("address")),
            ..crate::ConnectionStatus::default()
        };
        let mut emitter = ConnectStatusEmitter::new(&status);
        type Count = fn(&mut crate::HttpBodyZstdCounts) -> &mut u64;
        let steps: [(Count, bool); 12] = [
            (|counts| &mut counts.streams_on, false),
            (|counts| &mut counts.misses_over_ratio, false),
            (|counts| &mut counts.untried_short_chunks, false),
            (|counts| &mut counts.markers_not_selected, true),
            (|counts| &mut counts.markers_not_selected, false),
            (|counts| &mut counts.markers_unknown, true),
            (|counts| &mut counts.corrupt_records, true),
            (|counts| &mut counts.corrupt_records, false),
            (|counts| &mut counts.local_failures, true),
            (|counts| &mut counts.misses_compressor_failed, true),
            (|counts| &mut counts.bad_headers, true),
            (|counts| &mut counts.not_negotiated_records, true),
        ];
        let mut current = status;
        for (step, (count, printed)) in steps.into_iter().enumerate() {
            *count(&mut current.http_body_zstd) += 1;
            assert_eq!(
                emitter.observe(&current, tokio::time::Instant::now()),
                printed,
                "step {step}"
            );
        }
    }

    /// The first socket whose algorithm could not be changed prints one
    /// event. Ordinary decisions print none.
    #[test]
    fn a_first_failed_algorithm_change_emits_one_status_event() {
        let mut current = crate::ConnectionStatus {
            session_id: Some("session".to_owned()),
            control_local_addr: Some("127.0.0.1:1".parse().expect("address")),
            tcp_start: Some(crate::TcpStartCounts::default()),
            ..crate::ConnectionStatus::default()
        };
        let mut emitter = ConnectStatusEmitter::new(&current);
        for (sets_failed, reno, printed) in [(0, 1, false), (1, 1, true), (2, 2, false)] {
            let counts = current.tcp_start.as_mut().expect("counts");
            counts.sets_failed = sets_failed;
            counts.reno = reno;
            let now = tokio::time::Instant::now();
            assert_eq!(emitter.observe(&current, now), printed, "{sets_failed}");
        }
    }

    // ---------------------------------------------- bounded stop-path waits
    //
    // Every wait on the stop path goes through `bounded`, with the next stop
    // request as its competitor. These drive the three waits the review
    // named with a synthetic stop request, because reaching them in a real
    // process needs a relay (and, for the reap, a live MCP session). They
    // prove the waits' own logic and bounds; that `run` calls them
    // is source-read (M6-C23).

    /// A stop request that fires after `delay`.
    async fn stop_after(delay: std::time::Duration) -> Result<StopRequest, SupervisorError> {
        tokio::time::sleep(delay).await;
        Ok(StopRequest::Interrupt)
    }

    async fn never_stops() -> Result<StopRequest, SupervisorError> {
        std::future::pending().await
    }

    /// A second signal during the reap wait exits 130 promptly, even while
    /// a child is still "running" and the 5 s bound is far away.
    #[tokio::test]
    async fn a_second_stop_during_the_reap_wait_exits_cancelled_promptly() {
        let started = std::time::Instant::now();
        let error = wait_for_supervised_children(
            || 1,
            stop_after(std::time::Duration::from_millis(50)),
            Some(StopRequest::Terminate),
        )
        .await
        .expect_err("a second stop request must abandon the reap wait");
        assert_eq!(error.exit_code(), 130);
        assert!(
            error
                .message
                .contains("SIGINT received during the orderly stop SIGTERM began"),
            "{}",
            error.message
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "the second stop request must end the wait at once, not at its {SUPERVISED_CHILD_REAP_BOUND:?} bound"
        );
    }

    /// A reap wait that runs out its bound reports how many children are
    /// still running, so the caller can say so, instead of returning as if
    /// they were reaped.
    #[tokio::test]
    async fn a_timed_out_reap_wait_reports_the_unreaped_count() {
        let unreaped = wait_for_supervised_children_within(
            || 2,
            std::time::Duration::from_millis(50),
            never_stops(),
            None,
        )
        .await
        .expect("a timed-out reap wait is not an error");
        assert_eq!(unreaped, 2);
        let reaped = wait_for_supervised_children_within(
            || 0,
            std::time::Duration::from_millis(50),
            never_stops(),
            None,
        )
        .await
        .expect("reaped");
        assert_eq!(reaped, 0);
    }

    /// A drain that never completes still ends within its bound, as 130.
    #[tokio::test]
    async fn a_stop_whose_join_hangs_exits_cancelled_within_the_bound() {
        let started = std::time::Instant::now();
        let error = join_after_stop(
            std::future::pending::<()>(),
            std::time::Duration::from_millis(100),
            never_stops(),
            StopRequest::Terminate,
        )
        .await
        .expect_err("a join that never completes must time out");
        assert_eq!(error.exit_code(), 130);
        assert!(
            error.message.contains("did not complete within"),
            "{}",
            error.message
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    /// And a second stop request ends that hung join at once, long before
    /// its bound.
    #[tokio::test]
    async fn a_second_stop_during_a_hung_join_exits_cancelled_promptly() {
        let started = std::time::Instant::now();
        let error = join_after_stop(
            std::future::pending::<()>(),
            std::time::Duration::from_secs(60),
            stop_after(std::time::Duration::from_millis(50)),
            StopRequest::Terminate,
        )
        .await
        .expect_err("a second stop request must abandon the join");
        assert_eq!(error.exit_code(), 130);
        assert!(
            error
                .message
                .contains("SIGINT received during the orderly stop"),
            "{}",
            error.message
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    /// The default derivation: 10 s handshake plus 30 s overlap.
    #[test]
    fn the_stop_join_bound_is_the_handshake_deadline_plus_the_overlap() {
        let config = ConnectConfig {
            rotation: tunnel_core::RotationConfig::default(),
            ..ConnectConfig::default()
        };
        assert_eq!(stop_join_bound(&config), std::time::Duration::from_secs(40));
    }

    #[test]
    fn closed_session_preserves_the_supervisor_error() {
        let error =
            closed_session_error("closed: owner busy".to_owned(), Err(ClientError::OwnerBusy));
        assert_eq!(error.code(), "OWNER_BUSY");
        assert!(!error.retryable);
        assert!(
            error
                .message
                .contains("stop it before starting another session")
        );
    }

    #[test]
    fn closed_session_falls_back_only_after_a_clean_stop() {
        let error = closed_session_error("stopped".to_owned(), Ok(()));
        assert_eq!(error.code(), "SESSION_CLOSED");
        assert!(error.retryable);
        assert_eq!(error.message, "stopped");
    }

    /// IN-09: an exhausted recovery episode must report its typed cause even
    /// when the connector's channels have already stopped.
    ///
    /// The supervisor publishes `Readiness::Closed` with the typed reason and
    /// then returns, dropping both watch senders at once, so the CLI's select
    /// loop can observe a stopped status publisher in the same poll as the
    /// retained terminal readiness.  This drops the publisher *before* the
    /// terminal is consulted -- the exact ordering that made a loaded sweep
    /// report `SUPERVISOR_FAILED` for an episode that had really exhausted
    /// its third attempt -- and requires the typed diagnostic to survive.
    #[test]
    fn stopped_status_publisher_still_reports_the_typed_terminal_cause() {
        let terminal = concat!(
            "retained recovery failed: control socket closed during retained recovery; ",
            "recovery_trigger=data_reader_closed; recovery_role=active; ",
            "recovery_generation=1; recovery_attempt=3"
        );
        let (readiness_tx, mut readiness) =
            tokio::sync::watch::channel(crate::Readiness::Connecting);
        readiness_tx
            .send(crate::Readiness::Closed {
                reason: terminal.to_owned(),
            })
            .expect("the supervisor publishes its typed terminal readiness");
        // The publisher stops before the caller classifies the failure.
        drop(readiness_tx);

        let reason = retained_closed_reason(&mut readiness)
            .expect("a stopped publisher must not erase the retained terminal cause");
        assert_eq!(reason, terminal);

        // Joining the already-finished supervisor normally yields its own
        // typed error, which is the same retained-recovery cause.
        let joined = closed_session_error(
            reason.clone(),
            Err(ClientError::Transport {
                scope: "retained recovery",
                detail: concat!(
                    "control socket closed during retained recovery; ",
                    "recovery_trigger=data_reader_closed; recovery_role=active; ",
                    "recovery_generation=1; recovery_attempt=3"
                )
                .to_owned(),
            }),
        );
        assert_eq!(joined.code(), "TRANSPORT_ERROR");
        assert!(joined.message.contains("recovery_attempt=3"));
        assert!(
            joined
                .message
                .contains("recovery_trigger=data_reader_closed")
        );

        // A supervisor that was already reaped reports a clean stop, and the
        // retained reason is then the diagnostic itself.
        let reaped = closed_session_error(reason, Ok(()));
        assert_eq!(reaped.code(), "SESSION_CLOSED");
        assert!(reaped.message.contains("recovery_attempt=3"));

        for error in [joined, reaped] {
            assert_ne!(error.code(), "SUPERVISOR_FAILED");
            assert!(!error.message.contains("status publisher stopped"));
        }
    }

    /// The generic supervisor failure is still the right answer when the
    /// connector stopped without ever publishing a terminal reason, so the
    /// fix above cannot invent a typed cause for a panicked supervisor.
    #[test]
    fn stopped_publisher_without_a_terminal_reason_stays_a_supervisor_failure() {
        let (readiness_tx, mut readiness) =
            tokio::sync::watch::channel(crate::Readiness::Connecting);
        readiness_tx
            .send(crate::Readiness::Stopping)
            .expect("a non-terminal readiness is published");
        drop(readiness_tx);
        assert!(retained_closed_reason(&mut readiness).is_none());
    }

    // ------------------------------------------------ reconnect (M6-C23)

    fn policy(initial_ms: u64, max_ms: u64, max_attempts: u32) -> ReconnectPolicy {
        ReconnectPolicy::new(
            &crate::ReconnectConfig {
                enabled: true,
                initial_delay_ms: initial_ms,
                max_delay_ms: max_ms,
                max_attempts,
            },
            false,
            Tolerance::default(),
        )
    }

    /// The classification docs/runtime.md publishes, cause by cause. A
    /// change to any arm must change this table and the document together.
    #[test]
    fn reconnect_classification_matches_the_documented_table() {
        use ReconnectClass::{OwnerBusy, Retryable, RetryableAtMax, Terminal, Violation};
        let table = [
            (Cause::InvalidInvocation, Terminal),
            (Cause::ConfigError, Terminal),
            (Cause::InvalidConfig, Terminal),
            (Cause::CredentialError, Terminal),
            (Cause::AuthorizationStale, Retryable),
            (Cause::TransportError, Retryable),
            (Cause::SessionClosed, Retryable),
            (Cause::DeadlineExceeded, Retryable),
            (Cause::OwnerBusy, OwnerBusy),
            (Cause::ResourceExhausted, Retryable),
            (Cause::Cancelled, Terminal),
            (Cause::ProtocolError, Violation),
            (Cause::ProtocolUnsupported, Terminal),
            (Cause::SupervisorFailed, Terminal),
            (Cause::SignalError, Terminal),
            (Cause::RelayUntrusted, RetryableAtMax),
            (Cause::TlsVersionUnsupported, RetryableAtMax),
        ];
        for (cause, class) in table {
            assert_eq!(cause.reconnect_class(), class, "{cause:?}");
        }
        // A TLS certificate refusal is a credential error, so terminal.
        let refused = SupervisorError::from_client(ClientError::TlsRefused("synthetic"));
        assert_eq!(refused.cause.reconnect_class(), Terminal);
        assert!(!refused.retryable);
    }

    /// M6-C895: a violation ends `connect` only before its first session.
    /// 33 of 20,000 exits had stayed away for good after a relay's restart.
    #[test]
    fn a_relay_that_stops_in_order_holds_up_no_return() {
        let policy = policy(1_000, 60_000, 0);
        let now = tokio::time::Instant::now();
        let ready = Some(std::time::Duration::from_secs(5));
        let mut state = ReconnectState::default();
        let mut attempts = |stopped: bool| {
            if stopped {
                state.relay_stopped();
            }
            match state.decide(&policy, Cause::TransportError, ready, now, 0) {
                ReconnectDecision::Retry { attempt, .. } => attempt,
                ReconnectDecision::Exit => panic!("a retry"),
            }
        };
        assert_eq!([true, true, true].map(&mut attempts), [1, 1, 1]);
        assert_eq!([false, false, true].map(&mut attempts), [2, 3, 1]);
        // The loop tells the two by the message of the error.
        for scope in [crate::RELAY_STOPPING_SCOPE, crate::RELAY_LET_GO_SCOPE] {
            let detail = "control socket closed".to_owned();
            let error = SupervisorError::from_client(ClientError::Transport { scope, detail });
            assert!(error.message.contains(scope), "{}", error.message);
        }
        // One that was let go comes back at once, if it comes back at all.
        let delay = std::time::Duration::from_secs(1);
        let let_go = ReconnectDecision::Retry { attempt: 1, delay }.at_once(u64::MAX);
        assert!(matches!(
            let_go,
            ReconnectDecision::Retry { attempt: 1, delay } if delay < crate::LET_GO_SPREAD
        ));
        assert_eq!(ReconnectDecision::Exit.at_once(0), ReconnectDecision::Exit);
    }

    #[test]
    fn a_device_that_has_served_comes_back_after_a_violation() {
        let published = policy(1_000, 60_000, 0);
        let mut unattended = published;
        unattended.tolerance.resilience = Resilience::Unattended;
        let now = tokio::time::Instant::now();
        let at_max = |attempt| ReconnectDecision::Retry {
            attempt,
            delay: std::time::Duration::from_secs(30),
        };
        let mut state = ReconnectState::default();
        let mut decide = |policy, cause, ready| state.decide(policy, cause, ready, now, 0);
        assert_eq!(
            decide(&published, Cause::ProtocolError, None),
            ReconnectDecision::Exit
        );
        assert_eq!(decide(&unattended, Cause::ProtocolError, None), at_max(1));
        // A session that was ready and then met one, and the attempts after.
        let ready = Some(std::time::Duration::from_secs(1));
        assert_eq!(decide(&published, Cause::ProtocolError, ready), at_max(2));
        assert_eq!(decide(&published, Cause::ProtocolError, None), at_max(3));
        // What the relay states about the version or this device stands.
        for policy in [&published, &unattended] {
            for cause in [Cause::ProtocolUnsupported, Cause::CredentialError] {
                assert_eq!(decide(policy, cause, None), ReconnectDecision::Exit);
            }
        }
    }

    /// M6-C895: a relay of another version, met after a good session, says so
    /// in its WELCOME or in its close.  Both end the exit.  A WELCOME had been
    /// taken for a violation, which a device that has served retries for good.
    #[tokio::test]
    async fn a_relay_of_another_version_ends_a_reconnect_both_ways() {
        use futures_util::SinkExt as _;
        use tokio_tungstenite::tungstenite::{
            Message,
            protocol::{CloseFrame, frame::coding::CloseCode},
        };
        let welcome = |major: u16| {
            let text = serde_json::json!({
                "type": "WELCOME",
                "message_id": "welcome",
                "reply_to": "hello",
                "session_id": "session",
                "epoch": "1",
                "protocol_major": major,
                "protocol_minor": 0,
                "generation": "1",
                "connection_id": "connection",
                "attachment_ticket": "ticket",
                "max_frame_payload": 65_536,
                "max_control_message": 32_768,
                "heartbeat_interval_ms": "15000",
                "heartbeat_timeout_ms": "45000",
            });
            Message::Text(text.to_string().into())
        };
        let close = Message::Close(Some(CloseFrame {
            code: CloseCode::from(tunnel_protocol::CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE),
            reason: tunnel_protocol::CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON.into(),
        }));
        let answer = async |answer: Message| {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (relay, exit) = tokio::join!(
                async {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut relay = tokio_tungstenite::accept_async(stream).await.unwrap();
                    relay.send(answer).await.unwrap();
                    relay
                },
                async {
                    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
                    let stream = tunnel_tcp_start::TcpStart::default().wrap(stream);
                    let stream = tokio_tungstenite::MaybeTlsStream::Plain(stream);
                    let opened = tokio_tungstenite::client_async(format!("ws://{address}"), stream);
                    opened.await.unwrap().0
                }
            );
            let result =
                tunnel_exit_core::receive_welcome_stream(exit, "hello", &CancellationToken::new())
                    .await
                    .map_err(ClientError::from);
            drop(relay);
            result
        };
        // The control: the same WELCOME of this version is taken.
        let taken = answer(welcome(tunnel_exit_core::PROTOCOL_MAJOR)).await;
        assert!(taken.is_ok(), "{taken:?}");

        let mut unattended = policy(1_000, 60_000, 0);
        unattended.tolerance.resilience = Resilience::Unattended;
        let now = tokio::time::Instant::now();
        for refusal in [welcome(tunnel_exit_core::PROTOCOL_MAJOR + 1), close] {
            let error = answer(refusal).await.expect_err("another version");
            let error = SupervisorError::from_client(error);
            assert_eq!(error.cause, Cause::ProtocolUnsupported);
            assert_eq!(error.code(), "PROTOCOL_ERROR");
            assert!(!error.retryable);
            for policy in [&policy(1_000, 60_000, 0), &unattended] {
                let mut state = ReconnectState::default();
                let ready = Some(std::time::Duration::from_secs(60));
                let lost = state.decide(policy, Cause::TransportError, ready, now, 0);
                assert!(matches!(lost, ReconnectDecision::Retry { .. }), "{lost:?}");
                assert_eq!(
                    state.decide(policy, error.cause, None, now, 0),
                    ReconnectDecision::Exit
                );
            }
        }
    }

    /// Review round 2, item 2: an endpoint whose certificate this client
    /// cannot validate, and a key-proof terminator without TLS 1.3, say
    /// nothing about the device. For an unattended host they are retried
    /// under their own codes with the delay at the policy's maximum from
    /// the first attempt; `connect` keeps the terminal classification and
    /// the codes it has published.
    #[test]
    fn an_untrusted_relay_is_retried_at_the_maximum_only_for_an_unattended_host() {
        let policy = policy(1_000, 60_000, 0);
        let now = tokio::time::Instant::now();
        for (error, code, published, published_code) in [
            (
                ClientError::RelayUntrusted("the relay's certificate was refused: synthetic"),
                "RELAY_UNTRUSTED",
                Cause::CredentialError,
                "CREDENTIAL_ERROR",
            ),
            (
                ClientError::TlsVersionUnsupported,
                "TLS_VERSION_UNSUPPORTED",
                Cause::ProtocolUnsupported,
                "PROTOCOL_ERROR",
            ),
        ] {
            let message = error.to_string();
            let unattended = Resilience::Unattended.classify(SupervisorError::from_client(error));
            assert_eq!(unattended.code(), code);
            assert!(unattended.retryable);
            assert_eq!(unattended.message, message);
            assert_eq!(
                unattended.cause.reconnect_class(),
                ReconnectClass::RetryableAtMax
            );
            let mut state = ReconnectState::default();
            for attempt in 1..=3 {
                for random in [0, 1, 29_999, u64::MAX] {
                    let delay = policy.delay_at_max(random);
                    assert!((30_000..=60_000).contains(&delay.as_millis()), "{delay:?}");
                }
                assert_eq!(
                    state.decide(&policy, unattended.cause, None, now, 0),
                    ReconnectDecision::Retry {
                        attempt,
                        delay: std::time::Duration::from_secs(30),
                    },
                    "attempt {attempt} waits at the maximum, not at 1 s doubling"
                );
            }
            // The profile's own limit still ends it, under its own code.
            let mut limited = ReconnectState::default();
            let two = self::policy(1_000, 60_000, 2);
            for _ in 0..2 {
                assert!(matches!(
                    limited.decide(&two, unattended.cause, None, now, 0),
                    ReconnectDecision::Retry { .. }
                ));
            }
            assert_eq!(
                limited.decide(&two, unattended.cause, None, now, 0),
                ReconnectDecision::Exit
            );

            let published_error = Resilience::Published.classify(SupervisorError {
                cause: unattended.cause,
                message: message.clone(),
                retryable: true,
            });
            assert_eq!(published_error.cause, published);
            assert_eq!(published_error.code(), published_code);
            assert!(!published_error.retryable);
            assert_eq!(published_error.message, message);
            assert_eq!(
                ReconnectState::default().decide(&policy, published_error.cause, None, now, 0),
                ReconnectDecision::Exit,
                "connect ends at once, as published"
            );
        }
        // Neither host retries the relay's refusal of this device.
        for resilience in [Resilience::Published, Resilience::Unattended] {
            let refused = resilience.classify(SupervisorError::from_client(
                ClientError::TlsRefused("synthetic"),
            ));
            assert_eq!(refused.cause, Cause::CredentialError);
            assert_eq!(refused.cause.reconnect_class(), ReconnectClass::Terminal);
        }
    }

    /// `OWNER_BUSY` on a fresh process's first attempt is another
    /// connector: exit `7` at once, as before. After this process's own
    /// session ended it is that session's lease, retried -- but only inside
    /// the window.
    #[test]
    fn a_stale_lease_owner_busy_retry_waits_at_most_its_own_ceiling() {
        let policy = policy(1_000, 60_000, 0);
        let lost = tokio::time::Instant::now();
        // Two runs of the same history, at the two ends of the jitter.
        for random in [0, u64::MAX] {
            let mut state = ReconnectState::default();
            // The session ends; the first retry is the ordinary one.
            assert_eq!(
                state.decide(
                    &policy,
                    Cause::TransportError,
                    Some(std::time::Duration::from_secs(5)),
                    lost,
                    random
                ),
                ReconnectDecision::Retry {
                    attempt: 1,
                    delay: policy.delay(1, random)
                }
            );
            // Refusals 2 to 8: the ordinary ceilings are 2, 4, 8, 16, 32, 60
            // and 60 s; the held one never passes 5 s and keeps its floor.
            for attempt in 2..=8u32 {
                let at = lost + std::time::Duration::from_secs(u64::from(attempt) * 4);
                let ceiling = policy.ceiling(attempt).min(OWNER_BUSY_RETRY_CEILING);
                let ReconnectDecision::Retry {
                    attempt: got,
                    delay,
                } = state.decide(&policy, Cause::OwnerBusy, None, at, random)
                else {
                    panic!("OWNER_BUSY inside the window is retried");
                };
                assert_eq!(got, attempt);
                assert!(
                    ceiling / 2 <= delay && delay <= ceiling,
                    "{attempt}: {delay:?}"
                );
                if random == 0 {
                    assert_eq!(delay, ceiling / 2, "{attempt}: jitter floor");
                }
            }
            assert_eq!(
                policy.ceiling(8).min(OWNER_BUSY_RETRY_CEILING),
                OWNER_BUSY_RETRY_CEILING
            );
            // Any other retryable cause at the same count keeps the ordinary
            // delay: the ceiling is `OWNER_BUSY`'s alone.
            let at = lost + std::time::Duration::from_secs(40);
            assert_eq!(
                state.decide(&policy, Cause::TransportError, None, at, random),
                ReconnectDecision::Retry {
                    attempt: 9,
                    delay: policy.delay(9, random)
                }
            );
            assert!(policy.delay(9, random) >= std::time::Duration::from_secs(30));
        }
    }

    #[test]
    fn owner_busy_never_ends_a_device_that_has_served() {
        let policy = policy(1_000, 60_000, 0);
        let start = tokio::time::Instant::now();
        let mut fresh = ReconnectState::default();
        assert_eq!(
            fresh.decide(&policy, Cause::OwnerBusy, None, start, 0),
            ReconnectDecision::Exit
        );

        let mut state = ReconnectState::default();
        let lost = start;
        assert!(matches!(
            state.decide(
                &policy,
                Cause::TransportError,
                Some(std::time::Duration::from_secs(5)),
                lost,
                0
            ),
            ReconnectDecision::Retry { attempt: 1, .. }
        ));
        assert!(matches!(
            state.decide(
                &policy,
                Cause::OwnerBusy,
                None,
                lost + std::time::Duration::from_secs(30),
                0
            ),
            ReconnectDecision::Retry { attempt: 2, .. }
        ));
        assert_eq!(
            state.decide(
                &policy,
                Cause::OwnerBusy,
                None,
                lost + std::time::Duration::from_secs(30) + OWNER_BUSY_RECONNECT_WINDOW,
                0
            ),
            ReconnectDecision::Retry {
                attempt: 3,
                delay: policy.delay_at_max(0)
            }
        );
    }

    /// LOSS-09: an exit that could not reach the relay for long waits up to a
    /// minute between attempts.  Its first refusal then came more than a
    /// minute after its session, and ended it for good.
    #[test]
    fn the_first_refusal_after_a_long_outage_does_not_end_an_exit() {
        let policy = policy(1_000, 60_000, 0);
        let lost = tokio::time::Instant::now();
        let mut state = ReconnectState::default();
        let mut decide = |cause, ready, after_s| {
            let at = lost + std::time::Duration::from_secs(after_s);
            state.decide(&policy, cause, ready, at, u64::MAX)
        };
        let ready = Some(std::time::Duration::from_secs(5));
        decide(Cause::TransportError, ready, 0);
        for after_s in [1, 3, 7, 15, 31, 63, 123, 183] {
            decide(Cause::TransportError, None, after_s);
        }
        // The lease of its own session may be what refuses it, so it asks
        // often, although it was once unable to dial.
        for (cause, after_s) in [
            (Cause::OwnerBusy, 243),
            (Cause::OwnerBusy, 248),
            (Cause::TransportError, 253),
            (Cause::OwnerBusy, 302),
        ] {
            let decision = decide(cause, None, after_s);
            let ReconnectDecision::Retry { delay, .. } = decision else {
                panic!("{cause:?} after {after_s} s: {decision:?}");
            };
            assert_eq!(
                delay <= OWNER_BUSY_RETRY_CEILING,
                cause == Cause::OwnerBusy,
                "{cause:?} after {after_s} s: {delay:?}"
            );
        }
        // Somebody else has the place, and may give it up one day.
        let ReconnectDecision::Retry { delay, .. } = decide(Cause::OwnerBusy, None, 303) else {
            panic!("a device that has served stays");
        };
        assert!(delay > OWNER_BUSY_RETRY_CEILING, "{delay:?}");
    }

    /// Refused for longer than the window, it asks seldom.  Once it has served
    /// again, the next refusal is about that session, and it asks often.
    #[test]
    fn a_new_session_ends_the_count_of_busy_refusals() {
        let policy = policy(1_000, 60_000, 0);
        let start = tokio::time::Instant::now();
        let mut state = ReconnectState::default();
        let mut wait = |cause, ready: Option<u64>, after_s| {
            let at = start + std::time::Duration::from_secs(after_s);
            let ready = ready.map(std::time::Duration::from_secs);
            match state.decide(&policy, cause, ready, at, 0) {
                ReconnectDecision::Retry { delay, .. } => delay,
                ReconnectDecision::Exit => panic!("a device that has served stays"),
            }
        };
        wait(Cause::TransportError, Some(5), 0);
        wait(Cause::OwnerBusy, None, 1);
        assert_eq!(wait(Cause::OwnerBusy, None, 61), policy.max / 2);
        wait(Cause::TransportError, Some(5), 100);
        assert!(wait(Cause::OwnerBusy, None, 101) <= OWNER_BUSY_RETRY_CEILING);
    }

    /// A relay that 20,000 exits returned to at once registered some whose
    /// attempt had just run out of time.  They were refused as busy more than
    /// a minute after their session, and ended for good.
    #[test]
    fn owner_busy_is_retried_after_an_attempt_that_may_have_registered() {
        let policy = policy(1_000, 60_000, 0);
        let mut state = ReconnectState::default();
        let lost = tokio::time::Instant::now();
        let mut decide = |cause, hello_sent, after_s| {
            let at = lost + std::time::Duration::from_secs(after_s);
            if hello_sent {
                state.may_have_registered(cause, at);
            }
            state.decide(&policy, cause, None, at, 0)
        };
        for (cause, hello_sent, after_s) in [
            (Cause::TransportError, true, 0),
            (Cause::DeadlineExceeded, true, 70),
            (Cause::OwnerBusy, true, 85),
            // Neither being refused nor failing to reach the relay moves the
            // window: a second process would then retry for good.
            (Cause::TransportError, false, 120),
            (Cause::OwnerBusy, true, 144),
        ] {
            let decision = decide(cause, hello_sent, after_s);
            assert!(
                matches!(decision, ReconnectDecision::Retry { .. }),
                "{cause:?} after {after_s} s: {decision:?}"
            );
        }
        assert_eq!(decide(Cause::OwnerBusy, true, 145), ReconnectDecision::Exit);
    }

    /// A second process for a device that is connected already is refused as
    /// busy, and now and then cannot dial.  With no startup grace the first
    /// refusal ends it, whatever failed before.
    #[test]
    fn failed_dials_never_open_the_owner_busy_window() {
        let policy = policy(1_000, 60_000, 0);
        let mut state = ReconnectState::default();
        let start = tokio::time::Instant::now();
        for after_s in (0..300).step_by(5) {
            let at = start + std::time::Duration::from_secs(after_s);
            let dial = state.decide(&policy, Cause::TransportError, None, at, 0);
            assert!(matches!(dial, ReconnectDecision::Retry { .. }), "{dial:?}");
            assert_eq!(
                state.decide(&policy, Cause::OwnerBusy, None, at, 0),
                ReconnectDecision::Exit
            );
        }
    }

    /// Review round 2, item 1: a process started again right after its
    /// predecessor was killed meets the predecessor's owner lease, which the
    /// relay holds for up to about 30 s. With the startup grace that
    /// `OWNER_BUSY` is retried, with the ordinary backoff, until 60 s after
    /// the supervisor started; after that it is terminal as before. Without
    /// the grace the first one is terminal.
    #[test]
    fn owner_busy_is_retried_during_the_startup_grace_when_the_host_asks() {
        let tolerant = ReconnectPolicy {
            tolerance: Tolerance {
                owner_busy_startup_grace: true,
                ..Tolerance::default()
            },
            ..policy(1_000, 60_000, 0)
        };
        let start = tokio::time::Instant::now();
        let started = || ReconnectState {
            started: Some(start),
            ..ReconnectState::default()
        };

        let mut state = started();
        // The ordinary backoff: 1 s, 2 s, 4 s ceilings, not the maximum.
        for (attempt, after_s, ceiling_ms) in [(1, 0, 1_000), (2, 20, 2_000), (3, 59, 4_000)] {
            let decision = state.decide(
                &tolerant,
                Cause::OwnerBusy,
                None,
                start + std::time::Duration::from_secs(after_s),
                u64::MAX,
            );
            assert_eq!(
                decision,
                ReconnectDecision::Retry {
                    attempt,
                    delay: tolerant.delay(attempt, u64::MAX)
                },
                "{after_s} s after the start"
            );
            assert!(tolerant.ceiling(attempt).as_millis() == ceiling_ms);
        }
        // The grace is measured from the start, not from the first refusal.
        assert_eq!(
            state.decide(
                &tolerant,
                Cause::OwnerBusy,
                None,
                start + OWNER_BUSY_STARTUP_GRACE,
                0
            ),
            ReconnectDecision::Exit,
            "another connector holds the device: terminal once the grace is over"
        );

        // Off, the first refusal ends the supervisor.
        assert_eq!(
            started().decide(&policy(1_000, 60_000, 0), Cause::OwnerBusy, None, start, 0),
            ReconnectDecision::Exit
        );
        // Reconnect off wins over the grace.
        let off = ReconnectPolicy {
            enabled: false,
            ..tolerant
        };
        assert_eq!(
            started().decide(&off, Cause::OwnerBusy, None, start, 0),
            ReconnectDecision::Exit
        );
    }

    /// Review round 2, item 9: an unattended host's first retry is drawn
    /// from `[0, max(initial, 5 s)]`, capped at the policy's maximum, so the
    /// devices of a restarted relay do not come back within the same half
    /// second. Later retries, and `connect`'s first, are unchanged.
    #[test]
    fn the_first_retry_of_an_unattended_host_is_spread_over_five_seconds() {
        let unattended = |initial_ms, max_ms| ReconnectPolicy {
            tolerance: Tolerance {
                resilience: Resilience::Unattended,
                ..Tolerance::default()
            },
            ..policy(initial_ms, max_ms, 0)
        };
        let default = unattended(1_000, 60_000);
        assert_eq!(default.delay(1, 0).as_millis(), 0);
        assert_eq!(default.delay(1, 5_000).as_millis(), 5_000);
        assert_eq!(default.delay(1, 5_001).as_millis(), 0);
        assert_eq!(default.delay(1, 2_499).as_millis(), 2_499);
        for random in [0, 1, 4_999, 5_000, 123_456_789, u64::MAX] {
            assert!(default.delay(1, random).as_millis() <= 5_000);
            // From the second retry on: equal jitter, as published.
            for attempt in 2..=8 {
                assert_eq!(
                    default.delay(attempt, random),
                    policy(1_000, 60_000, 0).delay(attempt, random),
                    "attempt {attempt}"
                );
            }
        }
        // A slower profile keeps its own, wider, window; a maximum below
        // five seconds caps it.
        assert_eq!(
            unattended(20_000, 60_000).delay(1, 20_000).as_millis(),
            20_000
        );
        assert_eq!(unattended(20_000, 60_000).delay(1, 20_001).as_millis(), 0);
        assert_eq!(unattended(100, 800).delay(1, 800).as_millis(), 800);
        assert_eq!(unattended(100, 800).delay(1, 801).as_millis(), 0);
        // `connect` is unchanged: [500, 1000] for the default policy.
        let published = policy(1_000, 60_000, 0);
        assert_eq!(published.delay(1, 0).as_millis(), 500);
        assert_eq!(published.delay(1, 500).as_millis(), 1_000);
        // A shorter delay starts after a relay's retry hint.
        let mut state = ReconnectState::default();
        assert_eq!(
            state
                .decide(
                    &default,
                    Cause::TransportError,
                    None,
                    tokio::time::Instant::now(),
                    0
                )
                .honouring(Some(std::time::Duration::from_secs(1))),
            ReconnectDecision::Retry {
                attempt: 1,
                delay: std::time::Duration::from_secs(1)
            }
        );
    }

    /// A relay that sent everyone away is not asked again sooner because the
    /// network changed at the same time.
    #[tokio::test(start_paused = true)]
    async fn a_new_network_does_not_shorten_the_wait_a_relay_asked_for() {
        let second = std::time::Duration::from_secs(1);
        for (asked, expected) in [(0, 2), (5, 5)] {
            let reconnect_now = ReconnectNow::default();
            let began = tokio::time::Instant::now();
            let woken = reconnect_now.waiting.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            let fresh = tokio::time::sleep(second * 2);
            let retry = retry_when_fresh(fresh, began + second * asked, &reconnect_now);
            tokio::select! {
                () = woken => {}
                never = retry => match never {},
            }
            assert_eq!(began.elapsed(), second * expected);
        }
    }

    #[test]
    fn a_move_ends_both_rows_of_failures() {
        let policy = policy(1_000, 60_000, 0);
        let now = tokio::time::Instant::now();
        let mut state = ReconnectState::default();
        let second = Some(std::time::Duration::from_secs(1));
        for ready in [None, None, None, second, second, second] {
            state.decide(&policy, Cause::TransportError, ready, now, 0);
        }
        // On a train: a session of a second, and then the next network.
        state.moved();
        for (ready, attempt) in [(second, 1), (None, 2)] {
            assert_eq!(
                state.decide(&policy, Cause::TransportError, ready, now, 0),
                ReconnectDecision::Retry {
                    attempt,
                    delay: policy.delay(1, 0)
                }
            );
        }
    }

    #[test]
    fn a_host_that_moved_is_told_from_a_path_that_failed() {
        let ended = |scope: &'static str| {
            let detail = scope.to_owned();
            SupervisorError::from_client(ClientError::Transport { scope, detail })
        };
        for scope in [crate::NETWORK_CHANGED, crate::HOST_SLEPT] {
            let error = ended(scope);
            assert!(error.host_moved() && error.retryable, "{error}");
        }
        assert!(!ended("control read").host_moved());
        assert!(!SupervisorError::from_client(ClientError::OwnerBusy).host_moved());
    }

    /// Everyone who is refused at once has to come back spread out.
    #[test]
    fn a_retry_hint_keeps_the_jitter() {
        let policy = ReconnectPolicy::new(
            &crate::ReconnectConfig::default(),
            false,
            Tolerance::default(),
        );
        let now = tokio::time::Instant::now();
        let mut starts = std::collections::BTreeMap::<u128, u32>::new();
        for device in 0..10_000 {
            let decision = ReconnectState::default()
                .decide(&policy, Cause::TransportError, None, now, device * 7_919)
                .honouring(Some(std::time::Duration::from_secs(1)));
            let ReconnectDecision::Retry { delay, .. } = decision else {
                panic!("not retried");
            };
            *starts.entry(delay.as_millis() / 100).or_default() += 1;
        }
        let busiest = starts.values().max().unwrap();
        assert!(*busiest < 2_500, "in one tenth of a second: {starts:?}");
        assert_eq!(starts.first_key_value().unwrap().0, &15);
    }

    #[test]
    fn a_connection_limit_retry_hint_comes_before_the_backoff() {
        // M6-C194 (a): the default policy's first delay is 500..=1000 ms; a
        // relay at its connection limit asks for 1000 ms, so the retry never
        // comes sooner.
        let policy = ReconnectPolicy::new(
            &crate::ReconnectConfig::default(),
            false,
            Tolerance::default(),
        );
        let now = tokio::time::Instant::now();
        let error = SupervisorError::from_client(ClientError::ConnectionLimit {
            retry_after_ms: 1_000,
        });
        assert_eq!(error.cause, Cause::TransportError);
        assert!(error.retryable);
        for random in [0, 1, 250, u64::MAX] {
            let mut state = ReconnectState::default();
            let decision = state
                .decide(&policy, error.cause, None, now, random)
                .honouring(
                    ClientError::ConnectionLimit {
                        retry_after_ms: 1_000,
                    }
                    .retry_after(),
                );
            let ReconnectDecision::Retry { delay, .. } = decision else {
                panic!("a CONNECTION_LIMIT refusal was not retried");
            };
            assert!(
                delay >= std::time::Duration::from_millis(1_000),
                "{delay:?}"
            );
        }
        let mut state = ReconnectState::default();
        let ReconnectDecision::Retry { delay, .. } = state
            .decide(&policy, error.cause, None, now, 0)
            .honouring(Some(std::time::Duration::from_secs(7)))
        else {
            panic!("not retried");
        };
        assert_eq!(delay, std::time::Duration::from_millis(7_500));
        // A delay that is longer already is what the relay asked for.
        let waiting = || ReconnectDecision::Retry {
            attempt: 4,
            delay: std::time::Duration::from_secs(5),
        };
        assert_eq!(
            waiting().honouring(Some(std::time::Duration::from_secs(1))),
            waiting()
        );
        // No hint, no change.
        let mut state = ReconnectState::default();
        let ReconnectDecision::Retry { delay, .. } = state
            .decide(&policy, error.cause, None, now, 0)
            .honouring(None)
        else {
            panic!("not retried");
        };
        assert_eq!(delay, std::time::Duration::from_millis(500));
    }

    /// Second E1 review, item 7: `ReconnectNow` ends a wait in progress and
    /// nothing else -- a request made while nothing waits is not kept for
    /// the next backoff.
    #[tokio::test(start_paused = true)]
    async fn reconnect_now_wakes_a_wait_in_progress_and_is_not_remembered() {
        let host = ReconnectNow::default();
        // Nothing waits: dropped.
        host.request();
        let woken = host.waiting.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(3600), &mut woken)
                .await
                .is_err(),
            "a request before the wait began must not end it"
        );
        host.clone().request();
        tokio::time::timeout(std::time::Duration::from_millis(1), &mut woken)
            .await
            .expect("a request during the wait ends it");
    }

    struct RequestOnBackoff {
        reconnect_now: ReconnectNow,
        backoffs: u32,
    }

    impl Observer for RequestOnBackoff {
        fn event(&mut self, event: Event<'_>) {
            if matches!(event, Event::Backoff { .. }) {
                self.backoffs += 1;
                self.reconnect_now.request();
            }
        }
    }

    /// The host may request a reconnect synchronously from the published
    /// backoff. The first retry uses the explicit equal-jitter floor here, so
    /// a lost notification would leave this test waiting for thirty seconds.
    #[tokio::test]
    async fn reconnect_now_from_published_backoff_starts_the_next_attempt_promptly() {
        let host = ReconnectNow::default();
        let mut observer = RequestOnBackoff {
            reconnect_now: host.clone(),
            backoffs: 0,
        };
        let (_handle, mut source) = StopChannel::new();
        let mut stop = Stops {
            source: &mut source,
            disconnect: None,
        };
        let retry_policy = policy(60_000, 60_000, 0);
        let delay = retry_policy.delay(1, 0);
        assert_eq!(delay, std::time::Duration::from_secs(30));

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            wait_for_backoff(&mut stop, &host, delay, || {
                observer.event(Event::Backoff {
                    attempt: 1,
                    sessions: 0,
                    code: "TRANSPORT_ERROR",
                    message: "synthetic",
                    delay_ms: millis(delay),
                });
            }),
        )
        .await
        .expect("a published backoff request must wake promptly")
        .expect("the synthetic backoff must not stop");

        assert!(matches!(result, BackoffWait::Retry));
        assert_eq!(observer.backoffs, 1);
    }

    /// The snapshot's cumulative receive-timeout count outlives the session
    /// that counted it.
    #[test]
    fn receive_timeouts_accumulate_across_sessions() {
        let snapshot = |count| {
            SupervisorEvent::SessionSnapshot(Box::new(crate::supervisor_ipc::SessionStatus {
                socket_receive_timeouts: count,
                ..Default::default()
            }))
        };
        let mut timeouts = ReceiveTimeouts::default();
        timeouts.observe(&SupervisorEvent::ConnectStarted);
        timeouts.observe(&snapshot(0));
        timeouts.observe(&snapshot(1));
        timeouts.observe(&snapshot(2));
        assert_eq!(timeouts.total(), 2, "a session's count is not added twice");
        timeouts.observe(&SupervisorEvent::BackoffStarted {
            attempt: 1,
            delay_ms: 1,
        });
        assert_eq!(timeouts.total(), 2);
        timeouts.observe(&SupervisorEvent::ConnectStarted);
        assert_eq!(timeouts.total(), 2, "kept once the session is gone");
        timeouts.observe(&snapshot(1));
        assert_eq!(timeouts.total(), 3);
    }

    /// Consecutive failures double the ceiling; a session that stayed ready
    /// for `max_delay` resets it, a shorter one does not (a relay that
    /// accepts and drops at once still backs off).
    #[test]
    fn backoff_grows_is_capped_and_resets_only_after_a_stable_session() {
        let policy = policy(1_000, 60_000, 0);
        let ceilings: Vec<u64> = (1..=9)
            .map(|attempt| policy.ceiling(attempt).as_millis() as u64)
            .collect();
        assert_eq!(
            ceilings,
            [
                1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000
            ]
        );
        assert_eq!(policy.ceiling(u32::MAX).as_millis(), 60_000);
        for random in [0, 1, 499, 500, 501, u64::MAX] {
            let delay = policy.delay(3, random).as_millis() as u64;
            assert!((2_000..=4_000).contains(&delay), "{random} -> {delay}");
        }
        assert_eq!(policy.delay(3, 0).as_millis(), 2_000);
        assert_eq!(policy.delay(3, 2_000).as_millis(), 4_000);

        let now = tokio::time::Instant::now();
        let mut state = ReconnectState::default();
        for expected in 1..=3 {
            assert!(matches!(
                state.decide(&policy, Cause::TransportError, None, now, 0),
                ReconnectDecision::Retry { attempt, .. } if attempt == expected
            ));
        }
        // Ready for 10 s, less than max_delay: keeps counting.
        assert!(matches!(
            state.decide(
                &policy,
                Cause::SessionClosed,
                Some(std::time::Duration::from_secs(10)),
                now,
                0
            ),
            ReconnectDecision::Retry { attempt: 4, .. }
        ));
        // Ready for max_delay: starts again at 1.
        assert!(matches!(
            state.decide(
                &policy,
                Cause::SessionClosed,
                Some(std::time::Duration::from_secs(60)),
                now,
                0
            ),
            ReconnectDecision::Retry { attempt: 1, .. }
        ));
        assert_eq!(state.sessions, 2);
    }

    /// A relay that serves again owes nothing to the time when it did not
    /// (M6-C941).  In a crash of a full relay the exits that had failed most
    /// often before it stayed away longest.
    #[test]
    fn an_old_outage_does_not_hold_up_an_exits_next_return() {
        let policy = policy(1_000, 60_000, 0);
        let now = tokio::time::Instant::now();
        let mut state = ReconnectState::default();
        let mut wait = |ready: Option<u64>| {
            let ready = ready.map(std::time::Duration::from_secs);
            match state.decide(&policy, Cause::TransportError, ready, now, 0) {
                // The least of its spread, which is half of the ceiling.
                ReconnectDecision::Retry { delay, .. } => 2 * delay.as_millis() / 1_000,
                ReconnectDecision::Exit => panic!("it may not give up"),
            }
        };
        let outage: Vec<_> = (0..8).map(|_| wait(None)).collect();
        assert_eq!(outage, [1, 2, 4, 8, 16, 32, 60, 60]);
        // Served for five seconds, and then the relay restarts.
        assert_eq!(wait(Some(5)), 1);
        assert_eq!([wait(None), wait(None)], [2, 4]);
        // One that was dropped at once has not worked, and clears nothing.
        assert_eq!([wait(Some(4)), wait(None)], [2, 8]);
        // Sessions that keep ending soon still wait longer each time.
        let soon: Vec<_> = (0..5).map(|_| wait(Some(5))).collect();
        assert_eq!(soon, [4, 8, 16, 32, 60]);
        assert_eq!(wait(Some(60)), 1);
    }

    /// A refusal that lasts is no outage: a revoked exit ends, and one that
    /// can't trust its relay waits as long as before, however well its last
    /// session worked.
    #[test]
    fn a_session_that_worked_makes_no_refused_exit_quicker() {
        let mut policy = policy(1_000, 60_000, 0);
        policy.tolerance.resilience = Resilience::Unattended;
        let now = tokio::time::Instant::now();
        let mut state = ReconnectState::default();
        let worked = Some(std::time::Duration::from_secs(3_600));
        state.decide(&policy, Cause::TransportError, worked, now, 0);
        assert!(matches!(
            state.decide(&policy, Cause::RelayUntrusted, None, now, 0),
            ReconnectDecision::Retry { delay, .. } if delay >= policy.max / 2
        ));
        assert_eq!(
            state.decide(&policy, Cause::CredentialError, None, now, 0),
            ReconnectDecision::Exit
        );
    }

    /// 20,000 exits at a relay that turns them all away, at one that lets them
    /// in and drops them after a second, and at one that does both in turn.
    #[test]
    fn a_fleet_waits_longer_and_longer_for_a_relay_that_keeps_failing() {
        let mut policy = policy(1_000, 60_000, 0);
        policy.tolerance.resilience = Resilience::Unattended;
        let start = tokio::time::Instant::now();
        let second = Some(std::time::Duration::from_secs(1));
        for ways in [[None, None], [second, second], [None, second]] {
            let mut knocks = vec![0_u32; 600];
            for _ in 0..20_000 {
                let (mut state, mut at) = (ReconnectState::default(), std::time::Duration::ZERO);
                for ready in ways.iter().cycle() {
                    let Some(knocks) = knocks.get_mut(at.as_secs() as usize) else {
                        break;
                    };
                    *knocks += 1;
                    at += ready.unwrap_or_default();
                    let random = jitter_random();
                    match state.decide(&policy, Cause::TransportError, *ready, start + at, random) {
                        ReconnectDecision::Retry { delay, .. } => at += delay,
                        ReconnectDecision::Exit => panic!("it may not give up"),
                    }
                }
            }
            let busiest = knocks[300..].iter().max().expect("seconds");
            assert!(*busiest < 1_500, "{busiest} in one second, {ways:?}");
        }
    }

    /// `max_attempts` bounds consecutive retries; `--no-reconnect` and a
    /// terminal cause never retry.
    #[test]
    fn attempt_limit_no_reconnect_and_terminal_causes_exit() {
        let now = tokio::time::Instant::now();
        let limited = policy(100, 200, 2);
        let mut state = ReconnectState::default();
        for _ in 0..2 {
            assert!(matches!(
                state.decide(&limited, Cause::TransportError, None, now, 0),
                ReconnectDecision::Retry { .. }
            ));
        }
        assert_eq!(
            state.decide(&limited, Cause::TransportError, None, now, 0),
            ReconnectDecision::Exit
        );

        let off = ReconnectPolicy::new(
            &crate::ReconnectConfig::default(),
            true,
            Tolerance::default(),
        );
        assert!(!off.enabled);
        assert_eq!(
            ReconnectState::default().decide(&off, Cause::TransportError, None, now, 0),
            ReconnectDecision::Exit
        );
        assert_eq!(
            ReconnectState::default().decide(
                &policy(100, 200, 0),
                Cause::CredentialError,
                None,
                now,
                0
            ),
            ReconnectDecision::Exit
        );
    }
}
