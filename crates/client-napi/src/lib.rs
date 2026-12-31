//! Node addon that runs the tunnel client inside a host application, such as
//! an Electron app (task row E1-09).
//!
//! The client dials out itself; nothing here touches a socket.  This crate
//! turns a profile and three PEM strings into the library's supervisor
//! options, starts `tunnel_exit_node::supervisor::run` -- the loop the
//! `tunnel-exit-node` executable runs: reconnect, backoff, credential pinning,
//! export wiring -- and forwards its events to JavaScript.  There is no
//! protocol logic here.
//!
//! Events reach JavaScript through bounded queues only ([`EVENT_QUEUE_CAPACITY`]):
//! a JavaScript thread that is busy for a long time costs dropped events,
//! counted in the status snapshot, never unbounded native memory and never
//! a supervisor that waits.
//!
//! Credentials are held in memory only: the host passes PEM text (from the
//! operating system's credential store, say) and no credential file is read
//! or written.  The profile lock and the supervisor socket are off, because
//! there is no profile directory; the host must run one client per device.

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod event_queue;
use event_queue::{BACKLOG_EVENTS, INBOX_EVENTS, JS_QUEUE_EVENTS, OverflowAction, backlog_action};

use napi::{
    Status,
    bindgen_prelude::{Error, Result, spawn},
    threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode},
};
use napi_derive::napi;
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tunnel_exit_node::{
    ClientError, ConnectConfig, DeviceAuth, certificate_validity,
    credentials::{self, CredentialError, PinnedCredentials},
    supervisor::{
        self, Cause, Event, Observer, OfflineStop, ReconnectNow, Resilience, StopChannel,
        StopHandle, SupervisorError, SupervisorIpcMode, SupervisorOptions,
    },
    supervisor_ipc::SupervisorStatus,
};

/// A cause code -- the `tunnel-exit-node` executable's vocabulary
/// (`tunnel_exit_node::supervisor::Cause::code`) -- as the `code` property of
/// the JavaScript error `startClient` throws.
pub struct CauseCode(&'static str);

impl AsRef<str> for CauseCode {
    fn as_ref(&self) -> &str {
        self.0
    }
}

/// The error `startClient` throws for options the library refuses, with the
/// library's own cause code and message.
fn refused(error: ClientError) -> Error<CauseCode> {
    let error = SupervisorError::from_client(error);
    Error::new(CauseCode(error.code()), error.message)
}

/// The terminal cause that ended the client, as `wait()` reports it.
#[napi(object)]
pub struct Failure {
    /// The cause code, in the `tunnel-exit-node` executable's vocabulary:
    /// `CREDENTIAL_ERROR`, `TRANSPORT_ERROR`, `OWNER_BUSY`, `CANCELLED`, ...
    pub code: String,
    /// A bounded human-readable message.  No payload or credential.
    pub message: String,
}

/// What the host supplies to run a client.
#[napi(object)]
pub struct ClientOptions {
    /// The client profile, in the TOML the `tunnel-exit-node` executable reads
    /// (`device_id`, `relay_url`, `[connection]`, `[exports.*]`, ...).  Its
    /// `[credentials]` paths are required by the format and are not read.
    /// The file-based gateway credential and viewer key options are refused.
    pub profile_toml: String,
    /// The device certificate chain, PEM.
    pub certificate_pem: String,
    /// The device private key, PEM.  Kept in memory, in one buffer that is
    /// wiped when the client no longer needs it; never logged.
    pub private_key_pem: String,
    /// The certificate authority the relay's TLS certificate chains to, PEM.
    pub server_ca_pem: String,
    /// `false` switches the profile's `[reconnect]` table off.
    pub reconnect: Option<bool>,
}

/// A freshly generated device key and the PKCS#10 request for it.  The pair
/// exists only in memory until the host deliberately stores it in its own
/// credential mechanism; neither field is sent through client events.
#[napi(object)]
pub struct DeviceCsr {
    pub private_key_pem: String,
    pub csr_pem: String,
}

/// Keep CSR generation failures useful to a host without forwarding an
/// rcgen/provider detail that could accidentally contain input or key
/// material.  The only input error is a fixed, non-secret UUID diagnosis.
fn csr_error(error: CredentialError) -> Error<CauseCode> {
    match error {
        CredentialError::InvalidDeviceId => Error::new(
            CauseCode("INVALID_CONFIG"),
            "device_id must be a UUID".to_owned(),
        ),
        _ => Error::new(
            CauseCode("CREDENTIAL_ERROR"),
            "could not generate device CSR".to_owned(),
        ),
    }
}

/// How the supervisor ended, once it has: in order, or with a cause's code
/// and message.
type Outcome = Option<std::result::Result<(), (&'static str, String)>>;

/// A running supervised client.
#[napi]
pub struct Client {
    stop: StopHandle,
    /// Stop requests sent so far: `0`, `1` after `stop()`, `2` after
    /// `abort()`.  The library reads a second request as "abandon the
    /// stop", so `stop()` sends the first and only the first.
    stop_requests: AtomicU8,
    reconnect_now: ReconnectNow,
    outcome: watch::Receiver<Outcome>,
    status: watch::Receiver<Option<watch::Receiver<SupervisorStatus>>>,
    events_dropped: Arc<AtomicU64>,
}

/// The most supervisor events held in native memory for a JavaScript thread
/// that is not taking them.  Past it, events are dropped and counted
/// (`events_dropped` in the status snapshot): `status` events first, then
/// the oldest, so the newest events -- the client's last state -- are the
/// ones delivered when the thread is free again.  The final `stopped` event
/// is not among them: it has a slot of its own and is never dropped.
#[napi]
pub const EVENT_QUEUE_CAPACITY: u32 = event_queue::EVENT_QUEUE_CAPACITY;

/// The version this library was built as: the Cargo package version.  The
/// package's `index.js` refuses a library whose version is not its own
/// `package.json` version (`ADDON_VERSION_MISMATCH`), so a stale local build
/// or a mixed install is reported at load, not as a missing method later.
#[napi]
pub const ADDON_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The last things JavaScript is handed, which no queue may drop: the final
/// `stopped` event and the end marker.
const TAIL_EVENTS: usize = 2;

/// The end marker's text: after it, no call of the host's callback follows.
/// Not JSON, so no event can be mistaken for it; `index.js` consumes it and
/// lets `wait()` settle.
const END_OF_EVENTS: &str = "";

/// How often a full JavaScript queue is tried again while events wait.
const JS_QUEUE_RETRY: Duration = Duration::from_millis(10);

/// The host's `onEvent`, with a bounded queue.
type EventCallback = ThreadsafeFunction<String, (), String, Status, true, false, JS_QUEUE_EVENTS>;

/// One event on its way to JavaScript.
struct Queued {
    json: String,
    /// A `status` event: a snapshot at a bounded rate, superseded by the
    /// next one and by `Client::status()`, so the first to be dropped.
    rate: bool,
}

/// Keep `event` in a full or filling `backlog`.  When it is full: drop the
/// oldest `status` event; failing that, drop `event` itself if it is one;
/// failing that, drop the oldest event.  The newest state transition is
/// therefore never the one dropped.
fn hold(backlog: &mut VecDeque<Queued>, event: Queued, dropped: &AtomicU64) {
    let oldest_status = if backlog.len() >= BACKLOG_EVENTS {
        dropped.fetch_add(1, Ordering::Relaxed);
        backlog.iter().position(|held| held.rate)
    } else {
        None
    };
    match backlog_action(backlog.len(), BACKLOG_EVENTS, oldest_status, event.rate) {
        OverflowAction::Enqueue => {}
        OverflowAction::ReplaceStatus(oldest_status) => {
            backlog.remove(oldest_status);
        }
        OverflowAction::DropIncoming => return,
        OverflowAction::ReplaceOldest => {
            backlog.pop_front();
        }
    }
    backlog.push_back(event);
}

/// Deliver events to JavaScript in order until the supervisor's side is
/// closed and everything held has been handed over.
///
/// This task, not the supervisor, is what meets a full queue: it keeps
/// taking the supervisor's events into its bounded backlog and tries the
/// queue again on a timer.  It never blocks a thread.
///
/// **The tail is never dropped.**  The final `stopped` event and the end
/// marker do not pass through the inbox, whose overflow drops the newest
/// event; they arrive on `tail` once the supervisor has ended and are
/// queued behind everything else, so they are the last two things
/// JavaScript receives, in that order.
async fn deliver(
    mut inbox: mpsc::Receiver<Queued>,
    mut tail: mpsc::Receiver<Queued>,
    callback: EventCallback,
    dropped: Arc<AtomicU64>,
) {
    let mut backlog: VecDeque<Queued> = VecDeque::with_capacity(BACKLOG_EVENTS + TAIL_EVENTS);
    let mut open = true;
    let mut tail_open = true;
    while open || tail_open || !backlog.is_empty() {
        while let Some(next) = backlog.front() {
            match callback.call(
                Ok(next.json.clone()),
                ThreadsafeFunctionCallMode::NonBlocking,
            ) {
                Status::Ok => {
                    backlog.pop_front();
                }
                Status::QueueFull => break,
                // The environment is going away: nothing can be delivered.
                _ => return,
            }
        }
        // Both sides closed and the last held event just handed over: done.
        // Without this every branch below is disabled, and `select!` panics
        // when it has no branch to wait on (task row E1-64): the state a
        // full JavaScript queue leaves once the tail has closed.
        if !open && !tail_open && backlog.is_empty() {
            return;
        }
        tokio::select! {
            received = inbox.recv(), if open => match received {
                Some(event) => hold(&mut backlog, event, &dropped),
                None => open = false,
            },
            // After the inbox, so behind every other event; and past the
            // backlog's bound by at most these two, so neither is dropped.
            received = tail.recv(), if !open && tail_open => match received {
                Some(last) => backlog.push_back(last),
                None => tail_open = false,
            },
            // Only while events wait for room in JavaScript's queue.
            () = tokio::time::sleep(JS_QUEUE_RETRY), if !backlog.is_empty() => {}
        }
    }
}

struct Forward {
    events: mpsc::Sender<Queued>,
    /// Where the final `stopped` event goes instead of `events`.
    tail: mpsc::Sender<Queued>,
    dropped: Arc<AtomicU64>,
    status: watch::Sender<Option<watch::Receiver<SupervisorStatus>>>,
}

impl Forward {
    fn send(&self, event: &Value, rate: bool) {
        // Never waits: the supervisor's task is not held up by JavaScript.
        let queued = Queued {
            json: event.to_string(),
            rate,
        };
        if let Err(mpsc::error::TrySendError::Full(_)) = self.events.try_send(queued) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The supervisor's last event: held apart from the queue that can
    /// overflow, and delivered after everything in it.
    fn send_last(&self, event: &Value) {
        let queued = Queued {
            json: event.to_string(),
            rate: false,
        };
        // One `stopped` per supervisor and one slot kept for it: a second,
        // which the library does not send, would be counted, not waited for.
        if self.tail.try_send(queued).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Observer for Forward {
    fn event(&mut self, event: Event<'_>) {
        // Identifiers, phases, counters and codes only, as the library
        // provides them.
        let rate = matches!(event, Event::Status(_));
        let last = matches!(event, Event::Stopped { .. });
        let event = match event {
            Event::RenewalRecovered { recovery } => {
                json!({"type": "renewal_recovered", "recovery": recovery})
            }
            Event::IpcUnavailable { code, message } => {
                json!({"type": "ipc_unavailable", "code": code, "message": message})
            }
            Event::Ready {
                session_id,
                epoch,
                generation,
                failure_policy,
            } => json!({
                "type": "ready", "sessionId": session_id, "epoch": epoch,
                "generation": generation, "failurePolicy": failure_policy,
            }),
            Event::Status(status) => json!({
                "type": "status", "phase": status.phase, "sessionId": status.session_id,
                "epoch": status.epoch, "generation": status.active_generation,
                "connectionId": status.active_connection_id,
                "candidateGeneration": status.candidate_generation,
                "rotationId": status.rotation_id, "streams": status.streams,
            }),
            Event::Disconnected {
                attempt,
                sessions,
                session_id,
                ready_ms,
                code,
                message,
            } => json!({
                "type": "disconnected", "attempt": attempt, "sessions": sessions,
                "sessionId": session_id, "readyMs": ready_ms, "code": code, "message": message,
            }),
            Event::Backoff {
                attempt,
                sessions,
                code,
                message,
                delay_ms,
            } => json!({
                "type": "backoff", "attempt": attempt, "sessions": sessions,
                "code": code, "message": message, "delayMs": delay_ms,
            }),
            Event::Reconnecting { attempt, sessions } => {
                json!({"type": "reconnecting", "attempt": attempt, "sessions": sessions})
            }
            Event::Reconnected {
                attempt,
                sessions,
                session_id,
            } => json!({
                "type": "reconnected", "attempt": attempt, "sessions": sessions,
                "sessionId": session_id,
            }),
            Event::ChildrenUnreaped { unreaped, bound_ms } => {
                json!({"type": "children_unreaped", "unreaped": unreaped, "boundMs": bound_ms})
            }
            Event::Stopped {
                failure_policy,
                request,
            } => json!({
                "type": "stopped", "failurePolicy": failure_policy, "request": request.name(),
            }),
        };
        if last {
            self.send_last(&event);
        } else {
            self.send(&event, rate);
        }
    }

    fn status_channel(&mut self, status: watch::Receiver<SupervisorStatus>) {
        self.status.send_replace(Some(status));
    }
}

/// Generate a fresh device private key and CSR synchronously, entirely in
/// memory.  The CSR subject is `device/<device_id>`; the host is responsible
/// for protecting the returned private-key PEM in its credential store.
#[napi]
pub fn create_device_csr(device_id: String) -> Result<DeviceCsr, CauseCode> {
    let (private_key_pem, csr_pem) =
        tunnel_exit_node::credentials::generate_device_csr(&device_id).map_err(csr_error)?;
    Ok(DeviceCsr {
        private_key_pem,
        csr_pem,
    })
}

// Both paths pin the exact input, regardless of any paths in the profile.
fn pinned_config(
    profile: &str,
    certificate: &str,
    private_key: String,
    server_ca: &str,
) -> std::result::Result<ConnectConfig, ClientError> {
    let mut config = ConnectConfig::parse(profile)?;
    // Keep both startup and preflight in memory. Profile text cannot
    // instruct the host to open a broker file or a second private key.
    if config.viewer_mtls.is_some() || config.gateway_credential_file.is_some() {
        return Err(ClientError::Config(
            tunnel_exit_node::RuntimeConfigError::Invalid(
                "viewer_mtls and gateway_credential_file are unavailable in the in-memory Node client",
            ),
        ));
    }
    config.credentials.pinned = Some(
        // The key's buffer is handed over, not copied: it becomes the
        // pinned copy, which is wiped when the client is done with it.
        PinnedCredentials::from_pem_owning_key(
            certificate.as_bytes(),
            private_key.into_bytes(),
            server_ca.as_bytes(),
        )
        .map_err(ClientError::Credential)?,
    );
    Ok(config)
}

// Keep diagnostics stable and independent of parser text or credential input.
fn preflight_error(code: &'static str) -> Error<CauseCode> {
    Error::new(CauseCode(code), code)
}

/// Start the supervised client.  `onEvent(error, json)` receives one JSON
/// document per supervisor event; the client keeps running, reconnecting as
/// its profile says, until `stop()` or a terminal cause.
#[napi]
pub fn start_client(options: ClientOptions, on_event: EventCallback) -> Result<Client, CauseCode> {
    let config = pinned_config(
        &options.profile_toml,
        &options.certificate_pem,
        options.private_key_pem,
        &options.server_ca_pem,
    )
    .map_err(refused)?;
    let (stop, mut stops) = StopChannel::new();
    let reconnect_now = ReconnectNow::default();
    let (ended, outcome) = watch::channel(None);
    let (status_slot, status) = watch::channel(None);
    let events_dropped = Arc::new(AtomicU64::new(0));
    let (events, inbox) = mpsc::channel(INBOX_EVENTS);
    // One slot for `stopped` and one for the end marker.
    let (tail, last) = mpsc::channel(TAIL_EVENTS);
    let end = tail.clone();
    let delivery = spawn(deliver(inbox, last, on_event, Arc::clone(&events_dropped)));
    let mut forward = Forward {
        events,
        tail,
        dropped: Arc::clone(&events_dropped),
        status: status_slot,
    };
    let options = SupervisorOptions {
        config,
        reconnect: options.reconnect.unwrap_or(true),
        // Computer control is never switched on from here.
        cua_opt_in: false,
        ipc: SupervisorIpcMode::Disabled,
        // The host's own `stop()` is an ordered stop in whatever phase it
        // arrives: a `stopped` event, and `wait()` resolves.
        offline_stop: OfflineStop::Ordered,
        // An application relaunched right after a crash or a forced quit
        // meets its own previous owner lease, which the relay holds for up
        // to about 30 s: retried, not terminal, for the first 60 s.
        owner_busy_startup_grace: true,
        // `Client::reconnect_now` holds the other end.
        reconnect_now: reconnect_now.clone(),
        // Nobody attends this device: what says nothing about it -- an
        // endpoint whose certificate does not validate, a terminator
        // without TLS 1.3 -- is retried at the maximum delay, never
        // terminal.
        resilience: Resilience::Unattended,
    };
    // The task holds a stop handle of its own.  When every handle is gone
    // the library takes that as a stop request, and the JavaScript object
    // would otherwise hold the only one: garbage-collecting a `Client` the
    // host did not keep would stop the device as if `stop()` had been
    // called.  Only `stop()` -- or the process ending -- stops it.
    let held = stop.clone();
    spawn(async move {
        let _held = held;
        let result = supervisor::run(options, &mut stops, &mut forward).await;
        // Hand the last events to JavaScript before `wait()` settles: what
        // is queued, then the final `stopped` if the stop was in order,
        // then the end marker `index.js` waits for.  `forward` may have
        // used one of the tail's two slots, so this cannot find it full.
        let _ = end.try_send(Queued {
            json: END_OF_EVENTS.to_owned(),
            rate: false,
        });
        drop(end);
        drop(forward);
        let _ = delivery.await;
        ended.send_replace(Some(result.map_err(|error| (error.code(), error.message))));
    });
    Ok(Client {
        stop,
        stop_requests: AtomicU8::new(0),
        reconnect_now,
        outcome,
        status,
        events_dropped,
    })
}

#[napi]
impl Client {
    /// Validate an in-memory replacement before the host drains this client.
    /// Only a real connection can establish relay trust and enrollment.
    #[napi]
    pub fn preflight_credentials(&self, options: ClientOptions) -> Result<(), CauseCode> {
        let ca = options.server_ca_pem.as_bytes();
        let config = pinned_config(
            &options.profile_toml,
            &options.certificate_pem,
            options.private_key_pem,
            &options.server_ca_pem,
        )
        .map_err(|error| {
            preflight_error(match error {
                ClientError::Config(_) => "INVALID_CONFIG",
                ClientError::Credential(CredentialError::KeyMismatch(_)) => {
                    "CERTIFICATE_KEY_MISMATCH"
                }
                // Only disambiguate a PEM failure after the library's size checks.
                ClientError::Credential(CredentialError::InvalidPem(_))
                    if tunnel_identity::require_root_certificates(ca).is_err() =>
                {
                    "SERVER_CA_INVALID"
                }
                ClientError::Credential(_) => "CERTIFICATE_INVALID",
                _ => "CREDENTIAL_PREFLIGHT_FAILED",
            })
        })?;
        let invalid = || preflight_error("CERTIFICATE_INVALID");
        let chain = config
            .credentials
            .pinned
            .as_ref()
            .ok_or_else(invalid)?
            .certificate_chain()
            .map_err(|_| invalid())?;
        credentials::verify_device_role(chain.first().ok_or_else(invalid)?, &config.device_id)
            .map_err(|_| invalid())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .ok_or_else(|| preflight_error("CREDENTIAL_PREFLIGHT_FAILED"))?;
        for certificate in &chain {
            let (before, after) = certificate_validity::validity(certificate.as_ref())
                .filter(|(start, end)| start < end)
                .ok_or_else(invalid)?;
            if now < before {
                return Err(preflight_error("CERTIFICATE_NOT_YET_VALID"));
            }
            if now >= after {
                return Err(preflight_error("CERTIFICATE_EXPIRED"));
            }
        }
        // Use the runtime's own policy for direct mTLS, the explicit
        // CloudFront exception and the embedded key-proof transport.
        let auth = config.connection.device_auth;
        match auth {
            DeviceAuth::Mtls | DeviceAuth::MtlsAndKeyProof => {
                credentials::load_client_config_for_profile(&config)
            }
            DeviceAuth::KeyProof => credentials::load_key_proof_client_config_for_profile(&config),
        }
        .map(|_| ())
        .map_err(|_| {
            let roots =
                if auth != DeviceAuth::KeyProof && !config.is_cloudfront_compatibility_profile() {
                    tunnel_identity::require_ml_dsa_65_root_certificates(ca)
                } else {
                    tunnel_identity::require_root_certificates(ca)
                };
            if roots.is_err() {
                preflight_error("SERVER_CA_INVALID")
            } else {
                invalid()
            }
        })
    }

    /// Ask the client to stop in order.  Idempotent: only the first call
    /// asks, so two callers reacting to the same quit are one ordered stop.
    #[napi]
    pub fn stop(&self) {
        if self
            .stop_requests
            .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            self.stop.request();
        }
    }

    /// Stop without waiting for what an ordered stop waits for: a connect
    /// attempt in flight or a live session's drain is abandoned, and the
    /// client ends `CANCELLED`.  Idempotent, and valid after `stop()`.
    #[napi]
    pub fn abort(&self) {
        // The library's rule: the first request stops in order, the second
        // abandons the bounded wait that stop is in.
        match self.stop_requests.swap(2, Ordering::Relaxed) {
            // Both at once, as one message.  Sent as two, the supervisor --
            // on another thread -- could take the first, find the cancelled
            // connect attempt already unwound, and end in order before the
            // second arrived (task row E1-65).
            0 => self.stop.abandon(),
            // `stop()` asked already: this is the second request.
            1 => self.stop.request(),
            _ => {}
        }
    }

    /// End the wait before the next connect attempt, if the client is in
    /// one.  Connecting, connected or stopping, this does nothing and is not
    /// remembered.
    #[napi]
    pub fn reconnect_now(&self) {
        self.reconnect_now.request();
    }

    /// Resolves when the supervisor has ended: with `null` when it stopped
    /// in order (the host's `stop()`, in any phase), or with the terminal
    /// cause that ended it.  `index.js` turns a cause into a rejection whose
    /// `code` is the cause code.
    #[napi]
    pub async fn wait(&self) -> Option<Failure> {
        let mut outcome = self.outcome.clone();
        let failure = |code: &str, message: String| {
            Some(Failure {
                code: code.to_owned(),
                message,
            })
        };
        match outcome.wait_for(Option::is_some).await.as_deref() {
            Ok(Some(Ok(())) | None) => None,
            Ok(Some(Err((code, message)))) => failure(code, message.clone()),
            // The task ended without recording an outcome: it panicked.
            Err(_) => failure(
                Cause::SupervisorFailed.code(),
                "the supervisor task was lost".to_owned(),
            ),
        }
    }

    /// The supervisor's status snapshot as JSON -- the document the
    /// executable's `status` command prints, with `events_dropped` added:
    /// how many events were not delivered to `onEvent` because JavaScript
    /// was not taking them -- or `null` before it exists.
    #[napi]
    pub fn status(&self) -> Option<String> {
        let status = self.status.borrow();
        let snapshot = status.as_ref()?.borrow().clone();
        let mut snapshot = serde_json::to_value(&snapshot).ok()?;
        snapshot.as_object_mut()?.insert(
            "events_dropped".to_owned(),
            self.events_dropped.load(Ordering::Relaxed).into(),
        );
        Some(snapshot.to_string())
    }
}
