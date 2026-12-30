//! The device half of a `computer.v1` (CUA) export — M5 **Lane B**.
//!
//! **What this is.** An in-process `http-forward/1` handler for
//! `POST /computer` that supervises one real CUA backend (the pinned
//! `cua-computer-server` 0.3.46, started through an operator-named wrapper),
//! negotiates the operations it will serve, and answers each consumer request
//! through [`tunnel_cua_device::SessionFacade`] — the device-side
//! facade the Lane A tests judge against the fixture's ledger. The ordering
//! (schema, capability, lease, capture, dispatch) is `tunnel_cua::plan`'s and
//! is not re-derived here.
//!
//! **Three gates, all required.** This module exists only in a build with
//! the non-default `cua` feature; a configuration naming a CUA export is
//! refused by a build without it; and a build with it still refuses unless
//! [`crate::CUA_OPT_IN_ENV`] is `1`. **Run it only on a dedicated,
//! disposable machine**: the backend moves a real pointer and types on a
//! real keyboard, and `AGENTS.md` forbids that against anyone's desktop. None
//! of this module's dependencies can synthesise input or capture a screen
//! (`tunnel-cua/tests/host_untouched.rs`); the capability is the backend
//! process's.
//!
//! **Sessions are keyed by the relay's principal binding.** The relay derives
//! an opaque per-principal `tunnel-principal-binding` for every request and
//! refuses a consumer that sends its own, so one authenticated principal is
//! one device-side session: its input lease and its capture identities are
//! its own, and a second principal on the same export is refused the lease
//! while the first holds it.
//!
//! **The lease has a wire form here, and it is this export's choice** (task
//! row M5-C20, pending owner confirmation): `acquire_input_lease` and
//! `release_input_lease` are answered locally from device state, in the same
//! `computer.v1` envelope, before `tunnel_cua::schema` sees the body. The
//! pure schema carries no lease operation, and an input operation never takes
//! the lease as a side effect. Every successful acquire result also carries
//! `prior_input_residue` with may-be-down/held/partial booleans. This is a
//! conservative warning, not a desktop observation or a reset claim; it stays
//! present across replacement and reconnect because no reliable all-clear is
//! available from the pinned backend.
//!
//! **The display scale comes from a declared point space** (M5-C19 option
//! (b), applied by default pending owner confirmation, 2026-09-25): each
//! capture's ratio is derived from its own PNG, and the export refuses to
//! declare a point space that the backend's `get_screen_size` contradicts —
//! exact equality on Linux, where X11 has no scale; a whole multiple
//! elsewhere. A refused or missing declaration refuses every coordinate.
//!
//! The owner periodically checks backend health with a read-only probe.
//! A confirmed failure retires the backend after current exchanges finish.
//! A replacement gets a new negotiation and no prior lease or capture.
//!
//! Grant revocation (M5-C05) uses the relay's existing
//! `PRINCIPAL_SESSIONS_END` signal. Per-operation grants remain outside this
//! profile: the catalog grants `http:invoke`, so local configuration narrows
//! the operations available to an authorized caller.

mod backend;
mod monitor;
mod retention;
mod revocation;
mod sessions;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use tunnel_http_bridge::body::collect_limited;
use tunnel_http_bridge::{ChannelBody, Profile};

use tunnel_cua::capability::LocalConfiguration;
use tunnel_cua::capture::PointSpace;
use tunnel_cua::lease::{LeaseGrant, TargetSession};
use tunnel_cua::outcome::{Completion, Dispatch, FailureCode, InputRefusal, NotDispatched};
use tunnel_cua::schema::Response as CuaResponse;
use tunnel_cua::{CuaLimits, CuaProfile, Operation};
use tunnel_cua_device::DeviceState;
use tunnel_cua_export::BackendProcess;

use self::backend::Ready;
use self::revocation::{RevocationRegistry, SessionActivity, SessionRevocation};
use self::sessions::{SessionUse, Sessions};
use crate::config::{CUA_PROFILE_ID, CuaExportSettings};
use crate::http_forward::HttpBody;

/// The locally answered operation that takes the exclusive input lease.
pub const LEASE_ACQUIRE: &str = "acquire_input_lease";
/// The locally answered operation that releases it.
pub const LEASE_RELEASE: &str = "release_input_lease";
/// Maximum resident principals. Active and leased sessions are protected.
pub const MAX_SESSIONS: usize = 64;
/// The default target name when the configuration names none.
pub const DEFAULT_TARGET: &str = "primary";

/// Why a CUA export could not be registered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CuaConfigError(pub &'static str);

impl std::fmt::Display for CuaConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for CuaConfigError {}

/// Payload-free counters of one CUA export.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CuaDiagnostics {
    pub requests: u64,
    pub backend_starts: u64,
    pub health_probes: u64,
    pub backend_restarts: u64,
    pub backend_restart_failures: u64,
    pub backend_start_failures: u64,
    pub dispatched: u64,
    pub not_dispatched: u64,
    pub answered_locally: u64,
    pub unknown_outcomes: u64,
    /// Whether the declared point space was refused because the backend's
    /// `get_screen_size` contradicted it (every coordinate is then refused).
    pub point_space_refused: bool,
    pub sessions: u64,
    pub session_evictions: u64,
    pub idle_lease_releases: u64,
}

#[derive(Default)]
struct Counters {
    requests: AtomicU64,
    backend_starts: AtomicU64,
    health_probes: AtomicU64,
    backend_restarts: AtomicU64,
    backend_restart_failures: AtomicU64,
    backend_start_failures: AtomicU64,
    dispatched: AtomicU64,
    not_dispatched: AtomicU64,
    answered_locally: AtomicU64,
    unknown_outcomes: AtomicU64,
    point_space_refused: std::sync::atomic::AtomicBool,
    /// Principal sessions the owner task tracks; written only by that task.
    sessions: AtomicU64,
    session_evictions: AtomicU64,
    idle_lease_releases: AtomicU64,
}

/// One registered CUA export. Cheap to clone; clones share one backend.
#[derive(Clone)]
pub struct CuaExport {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for CuaExport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CuaExport")
            .field("target", &self.inner.shared.target.as_str())
            .field("diagnostics", &self.diagnostics())
            .finish_non_exhaustive()
    }
}

struct Inner {
    shared: Arc<Shared>,
    /// The command queue of the task that owns the supervised backend and
    /// the session table. Started by the first request, so building an
    /// export needs no runtime; it ends, dropping (and so killing) the
    /// backend, when the last clone of this export is dropped.
    owner: OnceLock<mpsc::Sender<Command>>,
    /// Bounded registry of relay-derived bindings, including first requests
    /// before the owner has reserved a session.
    revocations: Arc<RevocationRegistry>,
}

/// Configuration and counters the requests and the owner task both read.
struct Shared {
    process: BackendProcess,
    local: LocalConfiguration,
    point_space: Option<PointSpace>,
    target: TargetSession,
    limits: CuaLimits,
    state: Arc<DeviceState>,
    counters: Counters,
}

/// Commands the owner task may hold unread. Every in-flight exchange has at
/// most one command outstanding and waits for room when the queue is full,
/// so a full queue delays a request and never drops one.
const OWNER_QUEUE: usize = MAX_SESSIONS;

/// The lease a binding's session holds after a lease command, or why the
/// command was refused.
type LeaseOutcome = Result<Option<LeaseGrant>, tunnel_cua::lease::LeaseRefusal>;

type OwnerReply<T> = Result<T, Box<CuaResponse>>;

enum Command {
    /// Negotiate and admit in one turn so a queued request cannot bring
    /// an endpoint from a previous backend into the current session table.
    Session {
        admission: Arc<SessionRevocation>,
        operation: String,
        reply: oneshot::Sender<OwnerReply<SessionUse>>,
    },
    /// Admit and record the lease change together. Dropping the receiver
    /// cannot leave a grant in the device registry that the owner forgot.
    Lease {
        admission: Arc<SessionRevocation>,
        acquire: bool,
        reply: oneshot::Sender<OwnerReply<LeaseOutcome>>,
    },
    /// Stop the supervised backend.
    Shutdown(oneshot::Sender<()>),
    #[cfg(test)]
    Pause {
        started: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    },
}

/// The state only the owner task touches. One task owns both, so the
/// backend is started at most once at a time and every session-table change
/// is applied whole, in command order.
struct Owner {
    shared: Arc<Shared>,
    /// The supervised backend once it has been started, probed and
    /// negotiated; `None` before the first request and after a shutdown.
    backend: Option<Ready>,
    sessions: Sessions,
    revocations: Arc<RevocationRegistry>,
}

const OWNER_STOPPED: &str = "the cua export's backend owner is not running";

impl CuaExport {
    /// Build an export from a validated configuration table. Starts nothing:
    /// the backend is started, probed and negotiated on the first request.
    ///
    /// # Errors
    /// [`CuaConfigError`] for a configuration the typed crates refuse.
    pub fn from_settings(settings: &CuaExportSettings) -> Result<Self, CuaConfigError> {
        settings
            .validate()
            .map_err(|_| CuaConfigError("the cua export configuration is invalid"))?;
        if CuaProfile::parse_id(&settings.profile).is_none() || settings.profile != CUA_PROFILE_ID {
            return Err(CuaConfigError("a cua export's profile must be computer-v1"));
        }
        let mut local = LocalConfiguration::none();
        for name in &settings.operations {
            let operation = Operation::parse(name).ok_or(CuaConfigError(
                "a cua export names an operation computer.v1 does not carry",
            ))?;
            local = local.with(operation);
        }
        let backend = &settings.backend;
        let mut process = BackendProcess::new(
            backend.command.clone(),
            backend.args.clone(),
            backend.workspace.clone(),
            backend.address_file.clone(),
        )
        .map_err(|_| CuaConfigError("the cua backend process configuration is invalid"))?;
        if let Some(seconds) = backend.startup_seconds {
            process = process
                .with_startup(Duration::from_secs(seconds))
                .map_err(|_| CuaConfigError("a cua backend's startup_seconds is out of range"))?;
        }
        for name in &backend.inherit_env {
            process = process.inheriting(name);
        }
        for (name, value) in &backend.env {
            process = process.with_env(name, value);
        }
        let point_space = match (settings.point_width, settings.point_height) {
            (Some(width), Some(height)) => Some(
                PointSpace::new(width, height)
                    .map_err(|_| CuaConfigError("a cua export's point size is out of range"))?,
            ),
            _ => None,
        };
        let target = TargetSession::new(settings.target.as_deref().unwrap_or(DEFAULT_TARGET));
        let revocations = Arc::new(RevocationRegistry::new());
        Ok(Self {
            inner: Arc::new(Inner {
                shared: Arc::new(Shared {
                    process,
                    local,
                    point_space,
                    target,
                    limits: CuaLimits::default(),
                    state: DeviceState::new(),
                    counters: Counters::default(),
                }),
                owner: OnceLock::new(),
                revocations,
            }),
        })
    }

    /// The owner task's queue, starting the task on first use.
    fn owner(&self) -> &mpsc::Sender<Command> {
        self.inner.owner.get_or_init(|| {
            let (commands, receiver) = mpsc::channel(OWNER_QUEUE);
            let owner = Owner {
                shared: Arc::clone(&self.inner.shared),
                backend: None,
                sessions: Sessions::default(),
                revocations: Arc::clone(&self.inner.revocations),
            };
            tokio::spawn(owner.run(receiver));
            commands
        })
    }

    /// This export's `http-forward/1` policies: `tunnel-cua`'s own table, the
    /// same one the relay selects for `computer-v1`.
    ///
    /// # Errors
    /// Only if the pinned tables are inconsistent.
    pub fn profile_policies(&self) -> Result<Profile, CuaConfigError> {
        CuaProfile::ComputerV1
            .policies(self.inner.shared.limits)
            .map_err(|_| CuaConfigError("the pinned computer.v1 profile tables are inconsistent"))
    }

    /// Payload-free counters.
    #[must_use]
    pub fn diagnostics(&self) -> CuaDiagnostics {
        let counters = &self.inner.shared.counters;
        let sessions = counters.sessions.load(Ordering::Relaxed);
        CuaDiagnostics {
            requests: counters.requests.load(Ordering::Relaxed),
            backend_starts: counters.backend_starts.load(Ordering::Relaxed),
            health_probes: counters.health_probes.load(Ordering::Relaxed),
            backend_restarts: counters.backend_restarts.load(Ordering::Relaxed),
            backend_restart_failures: counters.backend_restart_failures.load(Ordering::Relaxed),
            backend_start_failures: counters.backend_start_failures.load(Ordering::Relaxed),
            dispatched: counters.dispatched.load(Ordering::Relaxed),
            not_dispatched: counters.not_dispatched.load(Ordering::Relaxed),
            answered_locally: counters.answered_locally.load(Ordering::Relaxed),
            unknown_outcomes: counters.unknown_outcomes.load(Ordering::Relaxed),
            point_space_refused: counters.point_space_refused.load(Ordering::Relaxed),
            sessions,
            session_evictions: counters.session_evictions.load(Ordering::Relaxed),
            idle_lease_releases: counters.idle_lease_releases.load(Ordering::Relaxed),
        }
    }

    /// Stop the supervised backend now, invalidating every lease and capture
    /// identity held against it. The backend's process group is also killed
    /// when the last clone of this export is dropped.
    pub async fn shutdown(&self) {
        // An export that never served a request has no backend to stop.
        let Some(owner) = self.inner.owner.get() else {
            return;
        };
        let (reply, done) = oneshot::channel();
        if owner.send(Command::Shutdown(reply)).await.is_ok() {
            let _ = done.await;
        }
    }

    /// End the CUA session for one relay-derived principal binding.
    ///
    /// This is the synchronous `PRINCIPAL_SESSIONS_END` hook. It seals
    /// matching entries in the export's bounded ingress registry atomically,
    /// and nudges the owner to retire them. It never starts the backend, waits
    /// for the owner queue, or changes another binding.
    #[must_use]
    pub fn end_principal_sessions(&self, binding: &str) -> u64 {
        self.inner.revocations.end(binding)
    }

    /// Serve one `POST /computer` exchange.
    ///
    /// Every outcome is a `200` whose `computer.v1` body carries the outcome:
    /// the consumer reads the payload, never the status, exactly as this
    /// profile reads the pinned backend's.
    pub async fn handle(&self, request: Request<ChannelBody>) -> Response<HttpBody> {
        self.inner
            .shared
            .counters
            .requests
            .fetch_add(1, Ordering::Relaxed);
        let (parts, body) = request.into_parts();
        // **No binding, no session.** The relay ingress always derives one
        // for a `computer-v1` request, so a request without it did not come
        // through an authenticating ingress. Folding every such request into
        // one shared session would let any of them use a lease another took.
        // Refused before the body is read or the backend started.
        let Some(binding) = parts
            .headers
            .get(tunnel_cua::headers::TUNNEL_PRINCIPAL_BINDING)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
        else {
            self.inner
                .shared
                .counters
                .not_dispatched
                .fetch_add(1, Ordering::Relaxed);
            return self.reply(&CuaResponse::not_dispatched_retryable(
                "",
                "principal_binding_missing",
                "the request carries no relay principal binding",
                false,
            ));
        };
        // Register before reading the body or waiting for owner queue space.
        // A revoke can therefore seal a first request that has no Session
        // entry yet; later queued requests keep this exact token.
        let admission = match self.inner.revocations.register(binding) {
            Ok(admission) => admission,
            Err(()) => {
                self.inner
                    .shared
                    .counters
                    .not_dispatched
                    .fetch_add(1, Ordering::Relaxed);
                return self.reply(&CuaResponse::not_dispatched_retryable(
                    "",
                    "session_capacity",
                    "the export cannot reserve another principal session",
                    true,
                ));
            }
        };
        let Ok(bytes) = collect_limited(body, self.inner.shared.limits.request_body()).await else {
            return self.reply(&CuaResponse::not_dispatched(
                "",
                "request_too_large",
                "the request body exceeds the computer.v1 limit",
            ));
        };
        let name = operation_name(&bytes);
        if name == LEASE_ACQUIRE || name == LEASE_RELEASE {
            return self.reply(&self.lease(admission, &name, &bytes).await);
        }
        let session = match self.session(admission, &name).await {
            Ok(session) => session,
            Err(response) => return self.reply(&response),
        };
        let operation = Operation::parse(&name);
        let dispatch = session
            .handle(operation, &bytes, self.inner.shared.limits.request_body())
            .await;
        self.count(&dispatch);
        self.reply(&render(&name, operation, &dispatch))
    }

    fn count(&self, dispatch: &Dispatch) {
        let counters = &self.inner.shared.counters;
        match dispatch {
            Dispatch::NotDispatched(_) => counters.not_dispatched.fetch_add(1, Ordering::Relaxed),
            Dispatch::AnsweredLocally(_) => {
                counters.answered_locally.fetch_add(1, Ordering::Relaxed)
            }
            Dispatch::Dispatched(Completion::Unknown(_)) => {
                counters.dispatched.fetch_add(1, Ordering::Relaxed);
                counters.unknown_outcomes.fetch_add(1, Ordering::Relaxed)
            }
            Dispatch::Dispatched(_) => counters.dispatched.fetch_add(1, Ordering::Relaxed),
        };
    }

    fn reply(&self, response: &CuaResponse) -> Response<HttpBody> {
        let body = serde_json::to_vec(response).unwrap_or_else(|_| b"{}".to_vec());
        let mut out = Response::new(full(Bytes::from(body)));
        out.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        out
    }

    async fn session(
        &self,
        admission: Arc<SessionRevocation>,
        name: &str,
    ) -> OwnerReply<SessionUse> {
        self.ask(name, |reply| Command::Session {
            admission,
            operation: name.to_owned(),
            reply,
        })
        .await
    }

    async fn ask<T>(
        &self,
        name: &str,
        command: impl FnOnce(oneshot::Sender<OwnerReply<T>>) -> Command,
    ) -> OwnerReply<T> {
        let stopped = || {
            Box::new(CuaResponse::not_dispatched_retryable(
                name,
                "backend_unavailable",
                OWNER_STOPPED,
                true,
            ))
        };
        let (reply, answer) = oneshot::channel();
        self.owner()
            .send(command(reply))
            .await
            .map_err(|_| stopped())?;
        answer.await.map_err(|_| stopped())?
    }

    /// `acquire_input_lease` / `release_input_lease`, answered from device
    /// state. The envelope is `computer.v1`'s, with empty `params`.
    async fn lease(
        &self,
        admission: Arc<SessionRevocation>,
        name: &str,
        bytes: &[u8],
    ) -> CuaResponse {
        if !is_lease_envelope(bytes, name) {
            return CuaResponse::not_dispatched(
                name,
                "schema",
                "a lease request is {version, operation, params: {}} and nothing else",
            );
        }
        let counters = &self.inner.shared.counters;
        let outcome = match self
            .ask(name, |reply| Command::Lease {
                admission,
                acquire: name == LEASE_ACQUIRE,
                reply,
            })
            .await
        {
            Ok(outcome) => outcome,
            Err(response) => {
                counters.not_dispatched.fetch_add(1, Ordering::Relaxed);
                return *response;
            }
        };
        match outcome {
            Ok(grant) => {
                let mut result = json!({
                    "target": self.inner.shared.target.as_str(),
                    "held": grant.is_some(),
                    "lease": grant.as_ref().map(|grant| grant.lease().value()),
                });
                if let Some(grant) = &grant {
                    let residue = grant.prior_input_residue();
                    result["prior_input_residue"] = json!({
                        "pointer_button_may_be_down": residue.pointer_button_may_be_down(),
                        "key_may_be_held": residue.key_may_be_held(),
                        "effect_may_be_partial": residue.effect_may_be_partial(),
                    });
                }
                counters.answered_locally.fetch_add(1, Ordering::Relaxed);
                lease_response(name, "answered_locally", Some(result), None)
            }
            Err(refusal) => {
                counters.not_dispatched.fetch_add(1, Ordering::Relaxed);
                lease_response(
                    name,
                    "not_dispatched",
                    None,
                    Some((
                        format!("lease_{}", snake(&format!("{refusal:?}"))),
                        refusal.to_string(),
                    )),
                )
            }
        }
    }
}

impl Owner {
    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        loop {
            let next_check = self.backend.as_ref().map(|ready| ready.next_check);
            let command = tokio::select! {
                biased;
                () = async {
                    if let Some(at) = next_check {
                        tokio::time::sleep_until(at).await;
                    }
                }, if next_check.is_some() => {
                    self.maintain().await;
                    continue;
                }
                command = commands.recv() => command,
                () = self.revocations.prune().notified() => {
                    self.sessions.reap_ended(&self.shared).await;
                    continue;
                }
            };
            let Some(command) = command else { break };
            match command {
                Command::Session {
                    admission,
                    operation,
                    reply,
                } => {
                    let answer = self.admit(admission, &operation).await;
                    let _ = reply.send(answer);
                }
                Command::Lease {
                    admission,
                    acquire,
                    reply,
                } => {
                    let name = if acquire {
                        LEASE_ACQUIRE
                    } else {
                        LEASE_RELEASE
                    };
                    let outcome = match self.admit(admission, name).await {
                        Ok(session) => Ok(self.sessions.lease(session, acquire).await),
                        Err(response) => Err(response),
                    };
                    let _ = reply.send(outcome);
                }
                Command::Shutdown(reply) => {
                    if let Some(ready) = self.backend.take() {
                        ready.stop(&self.shared).await;
                        self.sessions.invalidate(&self.shared);
                    }
                    let _ = reply.send(());
                }
                #[cfg(test)]
                Command::Pause { started, release } => {
                    let _ = started.send(());
                    let _ = release.await;
                }
            }
        }
    }

    async fn admit(
        &mut self,
        revocation: Arc<SessionRevocation>,
        operation: &str,
    ) -> OwnerReply<SessionUse> {
        // One task owns admission, including across backend startup.
        // The ingress token remains visible to synchronous revocation.
        self.sessions
            .prepare_slot(&revocation, operation, &self.shared)
            .await?;
        let ready = match &mut self.backend {
            Some(ready) => ready,
            None => {
                let counters = &self.shared.counters;
                counters.backend_starts.fetch_add(1, Ordering::Relaxed);
                let started = match Ready::start(&self.shared).await {
                    Ok(started) => started,
                    Err(reason) => {
                        counters
                            .backend_start_failures
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(Box::new(CuaResponse::not_dispatched_retryable(
                            operation,
                            "backend_unavailable",
                            reason,
                            true,
                        )));
                    }
                };
                self.backend.insert(started)
            }
        };
        if !ready.can_admit() {
            return Err(Box::new(CuaResponse::not_dispatched_retryable(
                operation,
                "backend_unavailable",
                "the cua backend is recovering",
                true,
            )));
        }
        self.sessions
            .admit(revocation, operation, ready, &self.shared)
    }

    async fn maintain(&mut self) {
        let Some(mut ready) = self.backend.take() else {
            return;
        };
        // While draining, new requests are refused by can_admit. Do not
        // allow an earlier capture to land in the replacement's registry.
        if !ready.needs_restart(&self.shared).await || self.sessions.in_use() {
            self.backend = Some(ready);
            return;
        }
        let replacement = ready.restart(&self.shared).await;
        // Supervisor::restart has invalidated the registries even when
        // replacement startup fails. The next admission may start afresh.
        self.sessions.invalidate(&self.shared);
        let counters = &self.shared.counters;
        match replacement {
            Ok(next) => {
                self.backend = Some(next);
                counters.backend_restarts.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                counters
                    .backend_restart_failures
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// A lease answer in the `computer.v1` envelope. Built by hand because the
/// lease operations are this export's, not `tunnel_cua::Operation`s.
fn lease_response(
    name: &str,
    outcome: &str,
    result: Option<Value>,
    error: Option<(String, String)>,
) -> CuaResponse {
    let mut value = json!({
        "version": tunnel_cua::SCHEMA_VERSION,
        "operation": name,
        "outcome": outcome,
    });
    if let Some(result) = result {
        value["result"] = result;
    }
    if let Some((code, message)) = error {
        // A refused lease request changed nothing, so it is always safe to
        // send again.
        value["error"] = json!({"code": code, "message": message, "retryable": true});
    }
    serde_json::from_value(value).unwrap_or_else(|_| {
        CuaResponse::not_dispatched(name, "internal", "the lease answer could not be rendered")
    })
}

/// Whether a `screen_info` probe's reading agrees with a declared point space.
fn point_space_agrees(space: &PointSpace, probe: &Dispatch) -> bool {
    let Dispatch::Dispatched(Completion::Ok(result)) = probe else {
        return false;
    };
    let size = result.get("size").unwrap_or(result);
    let read = |key: &str| {
        size.get(key)
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
    };
    let (Some(width), Some(height)) = (read("width"), read("height")) else {
        return false;
    };
    space.agrees_with_screen_size(width, height, pixel_multiples())
}

/// The whole factors by which the backend's `get_screen_size` may exceed the
/// point space on this platform. X11 has no scale, so Linux requires equality.
const fn pixel_multiples() -> &'static [u32] {
    if cfg!(target_os = "linux") {
        &[1]
    } else {
        &[1, 2, 3]
    }
}

/// The body is exactly `{"version": "computer.v1", "operation": <name>,
/// "params": {}}` (params may be omitted).
fn is_lease_envelope(bytes: &[u8], name: &str) -> bool {
    let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    object
        .keys()
        .all(|key| matches!(key.as_str(), "version" | "operation" | "params"))
        && object.get("version").and_then(Value::as_str) == Some(tunnel_cua::SCHEMA_VERSION)
        && object.get("operation").and_then(Value::as_str) == Some(name)
        && object
            .get("params")
            .is_none_or(|params| params.as_object().is_some_and(serde_json::Map::is_empty))
}

/// The operation name a request body names, for echoing only; never trusted.
fn operation_name(bytes: &[u8]) -> String {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|value| {
            value
                .get("operation")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|name| name.len() <= 64 && name.bytes().all(|byte| byte.is_ascii_graphic()))
        .unwrap_or_default()
}

/// Render one [`Dispatch`] in the `computer.v1` wire envelope.
///
/// Retryability is never decided here: it comes from
/// `Response::not_dispatched_for` (which reads `retry_is_safe_for`),
/// `Response::failed` (which reads `mutates_target`) and `Response::unknown`
/// (never). Codes are identifiers derived from the typed reasons; messages
/// are this repository's own words, never a backend's.
#[must_use]
pub fn render(name: &str, operation: Option<Operation>, dispatch: &Dispatch) -> CuaResponse {
    let Some(operation) = operation else {
        // An operation this build cannot parse was refused before dispatch;
        // anything else without an operation is a defect, reported as not
        // retryable rather than guessed at.
        return match dispatch {
            Dispatch::NotDispatched(refusal) => {
                let (code, message) = refusal_code(refusal);
                CuaResponse::not_dispatched(name, &code, &message)
            }
            _ => CuaResponse::not_dispatched_retryable(
                name,
                "internal",
                "an unparsed operation produced a dispatch",
                false,
            ),
        };
    };
    match dispatch {
        Dispatch::AnsweredLocally(result) => {
            CuaResponse::answered_locally(operation, result.clone())
        }
        Dispatch::Dispatched(Completion::Ok(result)) => CuaResponse::ok(operation, result.clone()),
        Dispatch::Dispatched(Completion::Failed { code }) => {
            let (code, message) = match code {
                FailureCode::BackendReported => {
                    ("backend_reported", "the backend reported a failure")
                }
                FailureCode::Unsupported => {
                    ("unsupported", "the backend does not support this operation")
                }
                FailureCode::PermissionDenied => (
                    "permission_denied",
                    "the backend reported an OS permission refusal",
                ),
            };
            CuaResponse::failed(operation, code, message)
        }
        Dispatch::Dispatched(Completion::Unknown(reason)) => CuaResponse::unknown(
            operation,
            &format!("unknown_{}", snake(&format!("{reason:?}"))),
            "the operation reached the backend and its effect is not known; do not retry it",
        ),
        Dispatch::NotDispatched(refusal) => {
            let (code, message) = refusal_code(refusal);
            CuaResponse::not_dispatched_for(operation, *refusal, &code, &message)
        }
    }
}

fn refusal_code(refusal: &NotDispatched) -> (String, String) {
    match refusal {
        NotDispatched::Schema(error) => ("schema".to_owned(), error.to_string()),
        NotDispatched::InputAuthority(InputRefusal::Lease(lease)) => (
            format!("lease_{}", snake(&format!("{lease:?}"))),
            lease.to_string(),
        ),
        NotDispatched::InputAuthority(InputRefusal::Capture(capture)) => (
            format!("capture_{}", snake(&format!("{capture:?}"))),
            capture.to_string(),
        ),
        other => (
            snake(&format!("{other:?}")),
            "the operation was not dispatched".to_owned(),
        ),
    }
}

/// `ScaleUndeclared` -> `scale_undeclared`; stops at the first character
/// that is not alphanumeric, so a variant's payload never reaches a code.
fn snake(debug: &str) -> String {
    let mut out = String::new();
    for character in debug.chars() {
        if !character.is_ascii_alphanumeric() {
            break;
        }
        if character.is_ascii_uppercase() {
            if !out.is_empty() {
                out.push('_');
            }
            out.push(character.to_ascii_lowercase());
        } else {
            out.push(character);
        }
    }
    out
}

fn full(bytes: Bytes) -> HttpBody {
    http_body_util::Full::new(bytes)
        .map_err(|never| match never {})
        .boxed()
}

#[cfg(test)]
mod tests;
