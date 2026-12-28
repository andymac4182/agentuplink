use super::*;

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
    pub(super) waiting: std::sync::Arc<tokio::sync::Notify>,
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
    pub(super) fn classify(self, error: SupervisorError) -> SupervisorError {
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
    pub(super) fn end<O: Observer>(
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
pub(super) struct Stops<'a, S> {
    pub(super) source: &'a mut S,
    /// `disconnect` requests from the supervisor socket, when it is bound.
    pub(super) disconnect: Option<tokio::sync::mpsc::Receiver<()>>,
}

impl<S: StopSource> Stops<'_, S> {
    /// Wait for the next stop request. Cancel-safe, so it can sit in a
    /// `select!` loop without losing a delivery.
    pub(super) async fn recv(&mut self) -> Result<StopRequest, SupervisorError> {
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
