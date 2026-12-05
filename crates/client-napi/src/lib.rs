//! Node addon that runs the tunnel client inside a host application, such as
//! an Electron app (task row E1-09).
//!
//! The client dials out itself; nothing here touches a socket.  This crate
//! turns a profile and three PEM strings into the library's supervisor
//! options, starts `tunnel_client::supervisor::run` -- the loop the
//! `tunnel-client` executable runs: reconnect, backoff, credential pinning,
//! export wiring -- and forwards its events to JavaScript.  There is no
//! protocol logic here.
//!
//! Credentials are held in memory only: the host passes PEM text (from the
//! operating system's credential store, say) and no credential file is read
//! or written.  The profile lock and the supervisor socket are off, because
//! there is no profile directory; the host must run one client per device.

use napi::{
    bindgen_prelude::{Error, Result, Status, spawn},
    threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode},
};
use napi_derive::napi;
use serde_json::{Value, json};
use tokio::sync::watch;
use tunnel_client::{
    ConnectConfig,
    credentials::PinnedCredentials,
    supervisor::{
        self, Event, Observer, StopChannel, StopHandle, SupervisorIpcMode, SupervisorOptions,
    },
    supervisor_ipc::SupervisorStatus,
};

fn failed(message: impl std::fmt::Display) -> Error {
    Error::new(Status::GenericFailure, message.to_string())
}

/// What the host supplies to run a client.
#[napi(object)]
pub struct ClientOptions {
    /// The client profile, in the TOML the `tunnel-client` executable reads
    /// (`device_id`, `relay_url`, `[connection]`, `[exports.*]`, ...).  Its
    /// `[credentials]` paths are required by the format and are not read.
    pub profile_toml: String,
    /// The device certificate chain, PEM.
    pub certificate_pem: String,
    /// The device private key, PEM.  Kept in memory; never logged.
    pub private_key_pem: String,
    /// The certificate authority the relay's TLS certificate chains to, PEM.
    pub server_ca_pem: String,
    /// `false` switches the profile's `[reconnect]` table off.
    pub reconnect: Option<bool>,
}

/// How the supervisor ended, once it has.
type Outcome = Option<std::result::Result<(), (String, String)>>;

/// A running supervised client.
#[napi]
pub struct Client {
    stop: StopHandle,
    outcome: watch::Receiver<Outcome>,
    status: watch::Receiver<Option<watch::Receiver<SupervisorStatus>>>,
}

struct Forward {
    events: ThreadsafeFunction<String>,
    status: watch::Sender<Option<watch::Receiver<SupervisorStatus>>>,
}

impl Forward {
    fn send(&self, event: &Value) {
        // Non-blocking: the supervisor's task never waits on JavaScript.
        self.events.call(
            Ok(event.to_string()),
            ThreadsafeFunctionCallMode::NonBlocking,
        );
    }
}

impl Observer for Forward {
    fn event(&mut self, event: Event<'_>) {
        // Identifiers, phases, counters and codes only, as the library
        // provides them.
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
        self.send(&event);
    }

    fn status_channel(&mut self, status: watch::Receiver<SupervisorStatus>) {
        self.status.send_replace(Some(status));
    }
}

/// Start the supervised client.  `onEvent(error, json)` receives one JSON
/// document per supervisor event; the client keeps running, reconnecting as
/// its profile says, until `stop()` or a terminal cause.
#[napi]
pub fn start_client(
    options: ClientOptions,
    on_event: ThreadsafeFunction<String>,
) -> Result<Client> {
    let mut config = ConnectConfig::parse(&options.profile_toml).map_err(failed)?;
    config.credentials.pinned = Some(
        PinnedCredentials::from_pem(
            options.certificate_pem.as_bytes(),
            options.private_key_pem.as_bytes(),
            options.server_ca_pem.as_bytes(),
        )
        .map_err(failed)?,
    );
    let (stop, mut stops) = StopChannel::new();
    let (ended, outcome) = watch::channel(None);
    let (status_slot, status) = watch::channel(None);
    let mut forward = Forward {
        events: on_event,
        status: status_slot,
    };
    let options = SupervisorOptions {
        config,
        reconnect: options.reconnect.unwrap_or(true),
        // Computer control is never switched on from here.
        cua_opt_in: false,
        ipc: SupervisorIpcMode::Disabled,
    };
    spawn(async move {
        let result = supervisor::run(options, &mut stops, &mut forward).await;
        ended.send_replace(Some(
            result.map_err(|error| (error.code().to_owned(), error.message.clone())),
        ));
    });
    Ok(Client {
        stop,
        outcome,
        status,
    })
}

#[napi]
impl Client {
    /// Ask the client to stop in order.  A second call abandons the drain.
    #[napi]
    pub fn stop(&self) {
        self.stop.request();
    }

    /// Resolves when the supervisor has ended in order; rejects with
    /// `CODE: message` when a terminal cause ended it.
    #[napi]
    pub async fn wait(&self) -> Result<()> {
        let mut outcome = self.outcome.clone();
        let outcome = outcome
            .wait_for(Option::is_some)
            .await
            .map_err(|_| failed("the supervisor task was lost"))?
            .clone();
        match outcome {
            Some(Ok(())) | None => Ok(()),
            Some(Err((code, message))) => Err(failed(format!("{code}: {message}"))),
        }
    }

    /// The supervisor's status snapshot as JSON -- the document the
    /// executable's `status` command prints -- or `null` before it exists.
    #[napi]
    pub fn status(&self) -> Option<String> {
        let status = self.status.borrow();
        let snapshot = status.as_ref()?.borrow().clone();
        serde_json::to_string(&snapshot).ok()
    }
}
