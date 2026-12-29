//! Node addon that embeds the relay in a host web server (task row E1-08).
//!
//! The host owns the public listener.  It hands the relay two kinds of
//! traffic and this crate does nothing but carry them:
//!
//! * a **plain request**, as its method, target, headers and a body the host
//!   writes in chunks.  The relay's router is called as a `tower` service and
//!   the response comes back as a head and body chunks the host pulls;
//! * an **upgrade**, as a byte stream.  The host writes the request head it
//!   received and then pipes the raw socket; the relay serves the stream with
//!   its own HTTP stack, upgrades included.
//!
//! There is no protocol logic here.  Authentication, authorization, limits
//! and routing are the relay's; configuration and startup are
//! `tunnel_relay::startup::start_embedded_with_credentials`, the same code the `tunnel-relay`
//! executable runs for a cluster member.
//!
//! No JavaScript object owns mutable Rust state: each is a handle to bounded
//! queues whose other ends a task owns.  On the paths every chunk takes, the
//! host's calls do not wait: `tryWrite` and `tryWriteBody` queue or refuse,
//! and an upgrade stream's bytes are pushed to a callback, a bounded number
//! of chunks ahead of the host's acknowledgement.  A refusal or a missing
//! acknowledgement is the backpressure signal in each direction.  Closing or
//! dropping a handle ends its tasks and releases what they held.
//! `bench/README.md` has the measurements behind this shape.

#[cfg(feature = "bench")]
pub mod bench;

use std::{
    future::Future,
    io,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use axum::body::{Body, HttpBody};
use bytes::Bytes;
use futures_util::{FutureExt, stream};
use http_body_util::BodyExt;
use napi::{
    bindgen_prelude::{Buffer, Error, Result, Status, spawn},
    threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode},
};
use napi_derive::napi;
use tokio::{
    io::{AsyncRead, AsyncReadExt, DuplexStream, ReadBuf},
    sync::{Semaphore, mpsc, oneshot, watch},
};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tunnel_relay::{
    EmbeddedIngress, EmbeddedServeError, ServeConfig,
    device_credentials::{CredentialUpdate, DeviceCredentials},
    peer_rekey::ConfiguredPeerRekey,
    redis_connection::RedisConnectionError,
    startup,
};

mod request_version;

/// Bytes the relay may write toward the host before its writes wait for the
/// host to take them.  Room for three full tunnel frames: at one frame's
/// worth every frame was split over two deliveries.
const STREAM_BUFFER_BYTES: usize = 256 * 1024;
/// Largest chunk one delivery to the host carries.
const READ_CHUNK_BYTES: usize = 256 * 1024;
/// Chunks delivered to the host and not yet acknowledged before the relay's
/// side stops being read.
const READ_WINDOW_CHUNKS: usize = 2;
/// Host chunks queued toward the relay before `tryWrite` refuses.  A chunk is
/// one read of the host's socket: at most 64 KiB from Node.
const WRITE_QUEUE_CHUNKS: usize = 4;
/// Request body chunks queued before `tryWriteBody` refuses.
const BODY_QUEUE_CHUNKS: usize = 8;
/// Response body chunks delivered to the host and not yet acknowledged
/// before the relay's body stops being read.
const BODY_WINDOW_CHUNKS: usize = 2;

/// The most bytes of metrics text one `metrics()` call returns.  The relay's
/// scrape is bounded by its closed label sets and is far below this; a body
/// over it is refused rather than handed to the host.
const MAX_METRICS_BYTES: usize = 1024 * 1024;

/// Halves of upgrade streams still held: the relay's end of each stream and
/// the task delivering to the host.  Zero when every stream is released.
static LIVE_STREAM_PARTS: AtomicUsize = AtomicUsize::new(0);
/// Plain requests whose task is still running.
static LIVE_REQUESTS: AtomicUsize = AtomicUsize::new(0);

/// Counts one live thing in a gauge for as long as it exists.
struct Live(&'static AtomicUsize);

impl Live {
    fn new(gauge: &'static AtomicUsize) -> Self {
        gauge.fetch_add(1, Ordering::Relaxed);
        Self(gauge)
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn failed(message: impl std::fmt::Display) -> Error {
    Error::new(Status::GenericFailure, message.to_string())
}

fn closed() -> Error {
    failed("the relay handle is closed")
}

/// The version this library was built as: the Cargo package version.  The
/// package's `index.js` refuses a library whose version is not its own
/// `package.json` version (`ADDON_VERSION_MISMATCH`), so a stale local build
/// or a mixed install is reported at load, not as a missing method later.
#[napi]
pub const ADDON_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Send relay logs to stderr as JSON lines, filtered by `RUST_LOG` (default
/// `info`), exactly as the `tunnel-relay` executable does.  Optional; calling
/// it twice is harmless.
#[napi]
pub fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

/// How a relay came to be stopped.
#[derive(Clone)]
struct Stop {
    /// The host asked (`shutdown()`, or it dropped the handle); otherwise the
    /// relay stopped itself, because one of its tasks failed.
    requested: bool,
    /// Why it stopped itself, or what failed while it shut down.
    error: Option<String>,
}

/// Resolves when a relay has stopped ([`Life::stopped_signal`]).
pub(crate) type StoppedSignal = Pin<Box<dyn Future<Output = ()> + Send>>;

/// How the relay stopped: what `stopped()` resolves with.
#[napi(object)]
pub struct Stopped {
    /// `"shutdown"`: the host shut it down.  `"failed"`: it stopped itself.
    pub reason: String,
    /// Why it stopped itself, or what failed during an ordered shutdown.
    pub error: Option<String>,
}

/// What every handle to a relay knows about its life.  One task owns the
/// relay itself; this is how the handles ask it to stop and learn that it
/// has, for whatever reason.
pub(crate) struct Life {
    /// Cancelled by an ordered shutdown and by any relay task that fails.
    cancel: CancellationToken,
    ask: mpsc::Sender<()>,
    asked: AtomicBool,
    stop: watch::Receiver<Option<Stop>>,
}

impl Life {
    /// Own a relay: shut it down with `shut_down` when a handle asks, when
    /// every handle is gone, or when `cancel` says it stopped itself, and
    /// keep how that went.
    pub(crate) fn watch_over<F, S>(cancel: CancellationToken, shut_down: F) -> Self
    where
        F: FnOnce() -> S + Send + 'static,
        S: Future<Output = std::result::Result<(), String>> + Send,
    {
        let (ask, mut asks) = mpsc::channel::<()>(1);
        let (stopped, stop) = watch::channel(None);
        let itself = cancel.clone();
        spawn(async move {
            let requested = tokio::select! {
                _ = asks.recv() => true,
                () = itself.cancelled() => false,
            };
            if !requested {
                tracing::error!("embedded relay stopped itself; shutting down what is left of it");
            }
            let result = shut_down().await;
            let error = match (requested, result) {
                (true, Ok(())) => None,
                (true, Err(error)) => {
                    tracing::error!(%error, "embedded relay shutdown failed");
                    Some(error)
                }
                (false, result) => {
                    let error = result
                        .err()
                        .unwrap_or_else(|| "a relay task ended the relay".to_owned());
                    tracing::error!(%error, "embedded relay stopped itself");
                    Some(error)
                }
            };
            stopped.send_replace(Some(Stop { requested, error }));
        });
        Self {
            cancel,
            ask,
            asked: AtomicBool::new(false),
            stop,
        }
    }

    /// Nothing more may be routed into the relay: it is stopping or stopped.
    pub(crate) fn stopping(&self) -> bool {
        self.asked.load(Ordering::Relaxed)
            || self.cancel.is_cancelled()
            || self.stop.borrow().is_some()
    }

    /// Resolves when the relay has stopped, for any reason: its ordered
    /// shutdown is complete, or it stopped itself and what was left of it has
    /// been shut down.  What is still in flight then is cut by the addon.
    pub(crate) fn stopped_signal(&self) -> StoppedSignal {
        let mut stop = self.stop.clone();
        Box::pin(async move {
            // A closed channel means the owning task, and the relay, is gone.
            let _ = stop.wait_for(Option::is_some).await;
        })
    }

    async fn stop(&self) -> Option<Stop> {
        let mut stop = self.stop.clone();
        // A closed channel still holds what the owning task last sent.
        let _ = stop.wait_for(Option::is_some).await;
        stop.borrow().clone()
    }

    pub(crate) async fn stopped(&self) -> Stopped {
        match self.stop().await {
            Some(Stop {
                requested: true,
                error,
            }) => Stopped {
                reason: "shutdown".to_owned(),
                error,
            },
            Some(Stop {
                requested: false,
                error,
            }) => Stopped {
                reason: "failed".to_owned(),
                error,
            },
            // The owning task is gone without a word: the runtime ended.
            None => Stopped {
                reason: "failed".to_owned(),
                error: Some("the relay's runtime ended".to_owned()),
            },
        }
    }

    pub(crate) async fn shutdown(&self) -> Result<()> {
        self.asked.store(true, Ordering::Relaxed);
        // Full or closed: it has been asked already, or has stopped.
        let _ = self.ask.try_send(());
        match self.stop().await {
            Some(Stop {
                requested: true,
                error: None,
            })
            | None => Ok(()),
            Some(Stop {
                requested: true,
                error: Some(error),
            }) => Err(failed(format!("the relay's shutdown failed: {error}"))),
            Some(Stop {
                requested: false,
                error,
            }) => Err(failed(format!(
                "the relay had already stopped itself: {}",
                error.unwrap_or_default()
            ))),
        }
    }
}

/// A running embedded relay.
#[napi]
pub struct Relay {
    ingress: EmbeddedIngress,
    life: Life,
    credentials: Arc<DeviceCredentials>,
    /// The relay's private metrics router (`GET /metrics` only): what the
    /// executable serves on `metrics_bind`.  Never routed from a request.
    metrics: axum::Router,
    /// The relay's readiness decision: what its `/readyz` answers.
    readiness: tunnel_relay::RelayReadiness,
    /// The staging step for the configured successor peer identity: what
    /// the executable runs on `SIGHUP`.
    rekey: ConfiguredPeerRekey,
}

/// Public inputs from a trusted host, never an HTTP request.
#[napi(object)]
pub struct DeviceCredentialUpdate {
    pub tenant_id: String,
    pub owner_user_id: String,
    pub device_id: String,
    pub previous_credential_id: String,
    pub credential_id: String,
    pub certificate_pem: String,
    pub overlap_until: String,
}

#[napi(object)]
pub struct DeviceCredentialLookup {
    pub tenant_id: String,
    pub owner_user_id: String,
    pub device_id: String,
    pub credential_id: String,
    pub certificate_pem: String,
}

#[napi(object)]
pub struct DeviceCredentialReceipt {
    pub credential_id: String,
    pub spki_sha256: String,
    pub expires_at: String,
    pub overlap_until: String,
}

/// A successor peer identity that was staged: public facts only.
#[napi(object)]
pub struct StagedPeerKey {
    /// The staged identity's SPKI SHA-256, which the membership publisher
    /// must approve before the relay serves it.
    pub spki_sha256: String,
    /// Seconds a signed membership record must have approved it before the
    /// relay switches to it.
    pub convergence_hold_seconds: u32,
}

/// Scrape `router`, the relay's private metrics router, once: the
/// Prometheus text its `GET /metrics` answers.  The router itself allows
/// one scrape at a time and bounds its wait for the relay; the text is
/// bounded here.
pub(crate) async fn scrape_metrics(router: axum::Router) -> Result<String> {
    let request = http::Request::builder()
        .uri("/metrics")
        .body(Body::empty())
        .map_err(failed)?;
    let response = match router.oneshot(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    let status = response.status();
    let body = http_body_util::Limited::new(response.into_body(), MAX_METRICS_BYTES)
        .collect()
        .await
        .map_err(|_| {
            failed(format!(
                "the relay's metrics could not be read within {MAX_METRICS_BYTES} bytes"
            ))
        })?
        .to_bytes();
    let text = String::from_utf8_lossy(&body);
    if status != http::StatusCode::OK {
        // The router's own reason: a fixed phrase, never relay state.
        return Err(failed(format!(
            "the relay's metrics are unavailable: {}",
            text.trim()
        )));
    }
    Ok(text.into_owned())
}

/// Why `startRelay` rejected, as a stable code.  The rejection's message is
/// `CODE: reason`; the package's `index.js` puts the code on the error as
/// `error.code`, so a host decides what to do without reading the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartCode {
    /// The configuration file could not be read, or its document was
    /// refused.  Nothing was started; retrying changes nothing.
    Config,
    /// Redis could not be reached, refused the connection, or holds no
    /// provisioned catalog for the namespace.
    Catalog,
    /// The cluster membership bootstrap did not reach ready.  Normal for up
    /// to one publication round after a restart: retry.
    MembershipNotReady,
    /// Anything else: a file the configuration names is missing or refused,
    /// the peer port is taken, the authority refused this instance.
    Failed,
}

impl StartCode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Config => "CONFIG_ERROR",
            Self::Catalog => "CATALOG_UNAVAILABLE",
            Self::MembershipNotReady => "MEMBERSHIP_NOT_READY",
            Self::Failed => "START_FAILED",
        }
    }

    /// The code of a failure of `startup::start_embedded`, from its typed
    /// cause; never from its text.
    pub(crate) fn of(error: &startup::StartupError) -> Self {
        if error
            .downcast_ref::<startup::MembershipBootstrapUnready>()
            .is_some()
        {
            Self::MembershipNotReady
        } else if matches!(
            error.downcast_ref::<RedisConnectionError>(),
            Some(
                RedisConnectionError::CatalogConnection
                    | RedisConnectionError::CatalogConnectionStage(_)
                    | RedisConnectionError::CatalogConnectionFailed { .. }
            )
        ) {
            Self::Catalog
        } else {
            Self::Failed
        }
    }
}

/// A `startRelay` rejection: `CODE: reason`.
pub(crate) fn start_refused(code: StartCode, reason: impl std::fmt::Display) -> Error {
    failed(format!("{}: {reason}", code.as_str()))
}

/// Start a cluster relay with no public listener from a `ServeConfig` file
/// that has an `[embedded]` table.  Paths in the file are resolved from the
/// process's working directory, as for the executable.  Rejects with
/// `CODE: reason` ([`StartCode`]).
#[napi]
pub async fn start_relay(config_path: String) -> Result<Relay> {
    let path = PathBuf::from(config_path);
    let text = std::fs::read_to_string(&path).map_err(|error| {
        start_refused(
            StartCode::Config,
            format!("relay configuration {}: {error}", path.display()),
        )
    })?;
    let config =
        ServeConfig::parse(&text).map_err(|error| start_refused(StartCode::Config, error))?;
    if config.embedded.is_none() {
        return Err(start_refused(
            StartCode::Config,
            "an embedded start requires the [embedded] table",
        ));
    }
    let (relay, credentials) = startup::start_embedded_with_credentials(&config)
        .await
        .map_err(|error| start_refused(StartCode::of(&error), &error))?;
    let ingress = relay.running.embedded().cloned().ok_or_else(|| {
        start_refused(
            StartCode::Failed,
            "the relay started without an embedded ingress",
        )
    })?;
    let metrics = relay.running.metrics_router();
    let readiness = relay.running.readiness();
    let rekey = match &config.cluster {
        Some(cluster) => ConfiguredPeerRekey::new(cluster, Arc::clone(&relay.rekey)),
        // `[embedded]` requires `[cluster]`; without one nothing is configured.
        None => ConfiguredPeerRekey::with_paths(None, Arc::clone(&relay.rekey)),
    };
    let life = Life::watch_over(relay.shutdown_token(), move || async move {
        relay.shutdown().await.map_err(|error| error.to_string())
    });
    Ok(Relay {
        ingress,
        life,
        credentials,
        metrics,
        readiness,
        rekey,
    })
}

/// The head of a plain request the host received.
#[napi(object)]
pub struct RequestHead {
    pub method: String,
    /// The request target as received: path and query, including the path
    /// prefix the relay is configured under.
    pub target: String,
    /// `[name, value]` pairs in the order received.
    pub headers: Vec<Vec<String>>,
    /// The HTTP version the host's server received the request in, as Node
    /// reports it (`req.httpVersion`): `"2.0"`, `"1.1"` or `"1.0"`.  Absent
    /// or anything else is HTTP/1.1.  The relay's routes read it: the
    /// `acp-http-v1` profile admits HTTP/2 consumers only.
    pub http_version: Option<String>,
}

/// The version of a plain request, from what the host's server reported.
fn request_version(reported: Option<&str>) -> http::Version {
    match request_version::from_node(reported) {
        request_version::RequestVersion::Http10 => http::Version::HTTP_10,
        request_version::RequestVersion::Http11 => http::Version::HTTP_11,
        request_version::RequestVersion::Http2 => http::Version::HTTP_2,
    }
}

/// The relay's answer: the response head and, when the relay had it ready
/// with the head, the first body chunk.
#[napi(object)]
pub struct ResponseHead {
    pub status: u16,
    /// `[name, value]` pairs.
    pub headers: Vec<Vec<String>>,
    /// The first body chunk, when it was ready with the head.
    pub body: Option<Buffer>,
    /// The body is complete: there is nothing to read.
    pub ended: bool,
}

#[derive(Clone)]
struct Answer {
    status: u16,
    headers: Vec<Vec<String>>,
    body: Option<Bytes>,
    ended: bool,
}

#[napi]
impl Relay {
    /// Hand the relay one plain request.  Write the body, then end it; the
    /// response head and body are pulled from the returned handle.
    #[napi]
    pub fn request(&self, head: RequestHead) -> RelayRequest {
        if self.life.stopping() {
            return refused_request(Refusal::Stopped);
        }
        // One of the relay's connection permits, shared with the streams
        // `connect` hands in, held until the response is over.
        match self.ingress.admit_request() {
            Ok(admitted) => open_request(
                admitted.router(),
                admitted,
                self.life.stopped_signal(),
                &head,
            ),
            Err(EmbeddedServeError::ConnectionLimit) => refused_request(Refusal::ConnectionLimit),
            Err(EmbeddedServeError::Shutdown | EmbeddedServeError::Transport(_)) => {
                refused_request(Refusal::Stopped)
            }
        }
    }

    /// Open a byte stream the relay serves as one HTTP connection, for an
    /// upgrade.  Write the request head the host received, then the socket's
    /// bytes.  `onData(error, chunk)` receives the relay's bytes, `null` when
    /// it closed the stream; acknowledge each chunk once the socket took it.
    #[napi]
    pub fn connect(&self, on_data: ThreadsafeFunction<Option<Buffer>>) -> RelayStream {
        if self.life.stopping() {
            return refused_stream(&on_data, Refusal::Stopped);
        }
        let ingress = self.ingress.clone();
        open_stream(
            on_data,
            self.life.stopped_signal(),
            move |relay| async move {
                match ingress.serve_io(relay).await {
                    Err(EmbeddedServeError::ConnectionLimit) => Some(Refusal::ConnectionLimit),
                    Err(EmbeddedServeError::Shutdown) => Some(Refusal::Stopped),
                    Ok(()) | Err(EmbeddedServeError::Transport(_)) => None,
                }
            },
        )
    }

    /// Shut the relay down in order: stop admitting, close sessions, release
    /// ownership leases.  Resolves when everything is joined; calling it
    /// again gives the same answer.  Rejects if the shutdown failed, and if
    /// the relay had already stopped itself, with why.
    #[napi]
    pub async fn shutdown(&self) -> Result<()> {
        self.credentials.begin_shutdown();
        self.life.shutdown().await
    }

    /// Resolves when the relay has stopped, for any reason, with the reason.
    #[napi]
    pub async fn stopped(&self) -> Stopped {
        self.life.stopped().await
    }

    /// Whether the relay's own `GET /readyz` would answer `200` now: the
    /// same decision, read from the same state, with no request made.
    /// `false` once the relay is stopping or has stopped.
    #[napi]
    pub fn ready(&self) -> bool {
        !self.life.stopping() && self.readiness.is_ready()
    }

    /// The path prefix the relay's routes are mounted under
    /// (`[embedded].path_prefix`); empty when it is mounted at the root.
    #[napi]
    pub fn path_prefix(&self) -> String {
        self.ingress.path_prefix().to_owned()
    }

    /// The path family outside the prefix that is the relay's: its RFC 9728
    /// protected-resource metadata, `/.well-known/oauth-protected-resource`
    /// followed by the prefix.
    #[napi]
    pub fn well_known_path(&self) -> String {
        self.ingress.protected_resource_metadata_path()
    }

    /// The relay's metrics in the Prometheus text format: what the
    /// executable's private `metrics_bind` listener answers `GET /metrics`
    /// with, from the same counters.  Aggregates and fixed labels only.
    /// Rejects while another scrape is running, when the relay does not
    /// answer in time, and once the relay is stopping or has stopped.
    #[napi]
    pub async fn metrics(&self) -> Result<String> {
        if self.life.stopping() {
            return Err(failed(STOPPED_MESSAGE));
        }
        scrape_metrics(self.metrics.clone()).await
    }

    /// Register an externally issued successor on the running catalog.
    /// The caller holds the credential ID even if the reply is lost.
    #[napi]
    pub async fn add_device_credential(
        &self,
        input: DeviceCredentialUpdate,
    ) -> Result<DeviceCredentialReceipt> {
        if self.life.stopping() {
            return Err(failed("RELAY_STOPPED"));
        }
        let receipt = self
            .credentials
            .add(CredentialUpdate {
                tenant_id: &input.tenant_id,
                owner_user_id: &input.owner_user_id,
                device_id: &input.device_id,
                previous_credential_id: &input.previous_credential_id,
                credential_id: &input.credential_id,
                certificate_pem: &input.certificate_pem,
                overlap_until: &input.overlap_until,
            })
            .await
            .map_err(|error| failed(error.code()))?;
        Ok(DeviceCredentialReceipt {
            credential_id: receipt.credential_id.to_string(),
            spki_sha256: receipt.spki_sha256,
            expires_at: receipt.expires_at.to_rfc3339(),
            overlap_until: receipt.overlap_until.to_rfc3339(),
        })
    }

    /// Resolve a specific credential on the same serving catalog without a write.
    #[napi]
    pub async fn is_device_credential_active(&self, input: DeviceCredentialLookup) -> Result<bool> {
        if self.life.stopping() {
            return Err(failed("RELAY_STOPPED"));
        }
        self.credentials
            .is_active(
                &input.tenant_id,
                &input.owner_user_id,
                &input.device_id,
                &input.credential_id,
                input.certificate_pem.as_bytes(),
            )
            .await
            .map_err(|error| failed(error.code()))
    }

    /// Read the successor peer identity the configuration names
    /// (`cluster.peer_tls_next_cert_chain` and `_private_key`), validate it
    /// and stage it: what the executable does on `SIGHUP`.  Staging serves
    /// nothing; the relay switches once a signed membership record has
    /// approved the staged key.  Rejects with the reason when nothing was
    /// staged.
    #[napi]
    pub async fn reload_peer_keys(&self) -> Result<StagedPeerKey> {
        if self.life.stopping() {
            return Err(failed(STOPPED_MESSAGE));
        }
        let staged = self
            .rekey
            .stage()
            .await
            .map_err(|error| failed(format!("peer rekey refused: {error}")))?;
        Ok(StagedPeerKey {
            spki_sha256: staged.spki_sha256,
            convergence_hold_seconds: u32::try_from(staged.convergence_hold.as_secs())
                .unwrap_or(u32::MAX),
        })
    }
}

/// What a call that needs a running relay is refused with afterwards.
pub(crate) const STOPPED_MESSAGE: &str = "the relay is stopping or has stopped";

/// The answer to a request the relay cannot represent.  Its shape is the
/// relay's flat error body.
const BAD_REQUEST_BODY: &str = concat!(
    r#"{"code":"BAD_REQUEST","execution":"not_dispatched","#,
    r#""message":"the request target, method or a header is not valid"}"#
);

/// The answer to a request with more headers than the relay's own listener
/// reads (`tunnel_transport::DEFAULT_MAX_HTTP1_HEADERS`).
const TOO_MANY_HEADERS_BODY: &str = concat!(
    r#"{"code":"BAD_REQUEST","execution":"not_dispatched","#,
    r#""message":"the request has more headers than the relay accepts"}"#
);

/// The answer to a plain request the relay does not take: it is at its
/// connection limit, or it is stopping or has stopped.  The router is not
/// called.  The same `503` a refused stream is answered with.
pub(crate) fn refused_request(refusal: Refusal) -> RelayRequest {
    if matches!(refusal, Refusal::ConnectionLimit) {
        refusal.log();
    }
    answered(refusal_answer(refusal))
}

fn refusal_answer(refusal: Refusal) -> Answer {
    let retry_after = REFUSAL_RETRY_AFTER_SECONDS.to_string();
    canned(503, &[("retry-after", &retry_after)], refusal.body())
}

/// An answer the addon gives itself, in the relay's flat error shape.
fn canned(status: u16, headers: &[(&str, &str)], body: &'static str) -> Answer {
    let mut pairs = vec![
        vec!["content-type".to_owned(), "application/json".to_owned()],
        vec!["content-length".to_owned(), body.len().to_string()],
    ];
    pairs.extend(
        headers
            .iter()
            .map(|(name, value)| vec![(*name).to_owned(), (*value).to_owned()]),
    );
    Answer {
        status,
        headers: pairs,
        body: Some(Bytes::from_static(body.as_bytes())),
        ended: true,
    }
}

/// A request the relay never sees, already answered.  Its body is refused,
/// so the host discards what the consumer still sends.
fn answered(answer: Answer) -> RelayRequest {
    let (body_queue, _) = mpsc::channel(1);
    let (_, response) = watch::channel(Some(answer));
    let (pump, _) = mpsc::channel(1);
    let (abort, _) = watch::channel(false);
    RelayRequest {
        body: body_queue,
        response,
        pump,
        credits: Arc::new(Semaphore::new(0)),
        abort,
    }
}

/// Call `router` as a service with one request whose body the host writes.
///
/// A target, method or header that is not valid HTTP for the relay (the
/// host's parser may be more lenient) is answered `400` here: nothing a
/// client sends makes this fail.
///
/// `admitted` is whatever bounds the request (the relay's connection
/// permit): it is held until the response is over or given up.  A request
/// still in flight when `stopped` resolves is cut: answered `503` if the
/// relay had not answered, its body failed if it had.
fn open_request<A>(
    router: axum::Router,
    admitted: A,
    stopped: StoppedSignal,
    head: &RequestHead,
) -> RelayRequest
where
    A: Send + 'static,
{
    // The bound the relay's own listener puts on a request head it parses.
    if head.headers.len() > tunnel_transport::DEFAULT_MAX_HTTP1_HEADERS {
        return answered(canned(
            431,
            &[("connection", "close")],
            TOO_MANY_HEADERS_BODY,
        ));
    }
    let mut builder = http::Request::builder()
        .method(head.method.as_str())
        .uri(head.target.as_str())
        .version(request_version(head.http_version.as_deref()));
    for pair in &head.headers {
        if let [name, value] = pair.as_slice() {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    let (body, chunks) = mpsc::channel::<BodyItem>(BODY_QUEUE_CHUNKS);
    let request = builder.body(Body::from_stream(stream::unfold(
        Some(chunks),
        |chunks| async move {
            let mut chunks = chunks?;
            match chunks.recv().await {
                Some(BodyItem::Chunk(chunk)) => Some((Ok(chunk), Some(chunks))),
                Some(BodyItem::End) => None,
                // Aborted, or the host dropped the handle before
                // ending the body: the relay must not read a
                // truncated body as a complete one.
                Some(BodyItem::Abort) | None => Some((
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the host aborted the request body",
                    )),
                    None,
                )),
            }
        },
    )));
    let Ok(request) = request else {
        return answered(canned(400, &[("connection", "close")], BAD_REQUEST_BODY));
    };
    let (answer, response) = watch::channel(None);
    let (pump, mut pumps) = mpsc::channel::<ThreadsafeFunction<Option<Buffer>>>(1);
    let credits = Arc::new(Semaphore::new(BODY_WINDOW_CHUNKS));
    let request_credits = Arc::clone(&credits);
    let (abort, mut aborted) = watch::channel(false);
    spawn(async move {
        let _live = Live::new(&LIVE_REQUESTS);
        let _admitted = admitted;
        // Resolves when the host aborted or dropped every handle (`false`),
        // or when the relay stopped with this still in flight (`true`).
        let abandoned = async move {
            tokio::select! {
                _ = aborted.wait_for(|aborted| *aborted) => false,
                () = stopped => true,
            }
        };
        tokio::pin!(abandoned);
        let response = tokio::select! {
            response = router.oneshot(request) => match response {
                Ok(response) => response,
                Err(never) => match never {},
            },
            relay_stopped = &mut abandoned => {
                if relay_stopped {
                    let _ = answer.send(Some(refusal_answer(Refusal::Stopped)));
                }
                return;
            }
        };
        let (parts, mut body) = response.into_parts();
        // A body the relay already holds (every fixed-size answer) goes with
        // the head, so a small response costs the host one call, not three.
        let mut first = None;
        let mut ended = false;
        let mut failure = None;
        match body.frame().now_or_never() {
            Some(Some(Ok(frame))) => {
                first = frame.into_data().ok();
                ended = body.is_end_stream();
            }
            Some(Some(Err(error))) => failure = Some(error.to_string()),
            Some(None) => ended = true,
            None => {}
        }
        // The relay answered a service call, not a connection: headers
        // about a connection are not the host's to pass to its consumer.
        let nominated = connection_nominated(&parts.headers);
        let headers = parts
            .headers
            .iter()
            .filter(|(name, _)| {
                !is_hop_by_hop(name.as_str())
                    && !nominated.iter().any(|nominated| nominated == name.as_str())
            })
            .map(|(name, value)| {
                vec![
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                ]
            })
            .collect();
        let _ = answer.send(Some(Answer {
            status: parts.status.as_u16(),
            headers,
            body: first,
            ended,
        }));
        if ended {
            return;
        }
        // The rest of the body is pushed to the host's callback, at most
        // `BODY_WINDOW_CHUNKS` unacknowledged chunks ahead of it.
        let mut on_body = tokio::select! {
            on_body = pumps.recv() => match on_body {
                Some(on_body) => BodySink::new(on_body),
                None => return,
            },
            _ = &mut abandoned => {
                // A callback handed over while this was being abandoned is
                // still owed its last call; one handed over later is told
                // by `pumpBody` itself, which finds the queue closed.
                pumps.close();
                while let Ok(on_body) = pumps.try_recv() {
                    drop(BodySink::new(on_body));
                }
                return;
            }
        };
        loop {
            tokio::select! {
                credit = credits.acquire() => match credit {
                    Ok(credit) => credit.forget(),
                    Err(_) => return,
                },
                _ = &mut abandoned => return,
            }
            let mut chunk = Gathered::default();
            let mut end = failure.take().map(Err);
            // One frame, then whatever more the relay already has, up to one
            // delivery's worth: fewer calls into the host when it is behind.
            while end.is_none() && chunk.len() < READ_CHUNK_BYTES {
                let frame = if chunk.is_empty() {
                    tokio::select! {
                        frame = body.frame() => frame,
                        // Dropping the body cancels the relay's side.
                        _ = &mut abandoned => return,
                    }
                } else {
                    match body.frame().now_or_never() {
                        Some(frame) => frame,
                        None => break,
                    }
                };
                match frame {
                    Some(Ok(frame)) => {
                        // Trailers are not forwarded.
                        if let Ok(data) = frame.into_data() {
                            chunk.push(data);
                        }
                    }
                    Some(Err(error)) => end = Some(Err(error.to_string())),
                    None => end = Some(Ok(())),
                }
            }
            if let Some(chunk) = chunk.into_vec() {
                on_body.chunk(Buffer::from(chunk));
            }
            match end {
                None => {}
                Some(end) => {
                    on_body.end(end);
                    return;
                }
            }
        }
    });
    RelayRequest {
        body,
        response,
        pump,
        credits: request_credits,
        abort,
    }
}

/// Body frames gathered into one delivery to the host.  A lone frame is
/// handed over as it is (no copy when the relay owned it outright); only
/// when a second one is ready with it are they joined.
#[derive(Default)]
struct Gathered {
    lone: Option<Bytes>,
    joined: Vec<u8>,
}

impl Gathered {
    fn len(&self) -> usize {
        self.lone.as_ref().map_or(self.joined.len(), Bytes::len)
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn push(&mut self, data: Bytes) {
        if data.is_empty() {
            return;
        }
        if self.is_empty() {
            self.lone = Some(data);
            return;
        }
        if let Some(lone) = self.lone.take() {
            // A body arriving in large frames is being read in bulk: room
            // for a whole delivery at once, rather than by doubling.
            let room = if lone.len() >= READ_CHUNK_BYTES / 16 {
                READ_CHUNK_BYTES.max(lone.len() + data.len())
            } else {
                lone.len() + data.len()
            };
            self.joined = Vec::with_capacity(room);
            self.joined.extend_from_slice(&lone);
        }
        self.joined.extend_from_slice(&data);
    }

    fn into_vec(self) -> Option<Vec<u8>> {
        match self.lone {
            Some(lone) => Some(Vec::from(lone)),
            None if self.joined.is_empty() => None,
            None => Some(self.joined),
        }
    }
}

/// Headers that describe one connection (RFC 9110 section 7.6.1, and the
/// `Proxy-*` family): never forwarded between the relay and the host's
/// consumer.  `name` is lower case, as `http` keeps header names.
fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection" | "keep-alive" | "transfer-encoding" | "upgrade" | "te" | "trailer"
    ) || name.starts_with("proxy-")
}

/// The header names a response's `Connection` nominates as hop-by-hop, in
/// lower case.
fn connection_nominated(headers: &http::HeaderMap) -> Vec<String> {
    headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect()
}

/// The host's callback for a response body.  Whatever happens to the
/// request, the callback's last call is an end or an error: the host waits
/// for one of the two and for nothing else.
struct BodySink {
    on_body: ThreadsafeFunction<Option<Buffer>>,
    ended: bool,
}

impl BodySink {
    const fn new(on_body: ThreadsafeFunction<Option<Buffer>>) -> Self {
        Self {
            on_body,
            ended: false,
        }
    }

    fn chunk(&self, chunk: Buffer) {
        // Non-blocking: the task never waits inside JavaScript's queue; the
        // credits are what bound it.
        let _ = self
            .on_body
            .call(Ok(Some(chunk)), ThreadsafeFunctionCallMode::NonBlocking);
    }

    fn end(&mut self, end: std::result::Result<(), String>) {
        self.ended = true;
        let _ = self.on_body.call(
            end.map(|()| None).map_err(failed),
            ThreadsafeFunctionCallMode::NonBlocking,
        );
    }
}

impl Drop for BodySink {
    fn drop(&mut self) {
        if !self.ended {
            self.end(Err(
                "the request ended before its response body did".to_owned()
            ));
        }
    }
}

enum BodyItem {
    Chunk(Bytes),
    End,
    Abort,
}

/// One plain request in flight.
#[napi]
pub struct RelayRequest {
    body: mpsc::Sender<BodyItem>,
    response: watch::Receiver<Option<Answer>>,
    pump: mpsc::Sender<ThreadsafeFunction<Option<Buffer>>>,
    credits: Arc<Semaphore>,
    abort: watch::Sender<bool>,
}

#[napi]
impl RelayRequest {
    /// Queue one chunk of the request body without waiting.  `false` when the
    /// queue is full: wait with `writeBody` instead.
    #[napi]
    pub fn try_write_body(&self, chunk: &[u8]) -> Result<bool> {
        match self.body.try_reserve() {
            Ok(permit) => {
                permit.send(BodyItem::Chunk(Bytes::copy_from_slice(chunk)));
                Ok(true)
            }
            Err(mpsc::error::TrySendError::Full(())) => Ok(false),
            Err(mpsc::error::TrySendError::Closed(())) => {
                Err(failed("the relay stopped reading the request body"))
            }
        }
    }

    /// Queue one chunk of the request body.  Resolves when the relay has room
    /// for more.
    #[napi]
    pub async fn write_body(&self, chunk: Buffer) -> Result<()> {
        self.body
            .send(BodyItem::Chunk(Bytes::copy_from_slice(&chunk)))
            .await
            .map_err(|_| failed("the relay stopped reading the request body"))
    }

    /// The request body is complete, if that can be said without waiting.
    /// `false` when the queue is full: wait with `endBody` instead.
    #[napi]
    pub fn try_end_body(&self) -> bool {
        // The relay may have answered without reading the body.
        !matches!(
            self.body.try_send(BodyItem::End),
            Err(mpsc::error::TrySendError::Full(_))
        )
    }

    /// The request body is complete.
    #[napi]
    pub async fn end_body(&self) -> Result<()> {
        // The relay may have answered without reading the body.
        let _ = self.body.send(BodyItem::End).await;
        Ok(())
    }

    /// The host's request failed: the body is not complete and the response
    /// is not wanted.
    #[napi]
    pub async fn abort(&self) -> Result<()> {
        self.abort.send_replace(true);
        let _ = self.body.send(BodyItem::Abort).await;
        Ok(())
    }

    /// The response head, once the relay has answered.
    #[napi]
    pub async fn response(&self) -> Result<ResponseHead> {
        let mut response = self.response.clone();
        let answer = response
            .wait_for(Option::is_some)
            .await
            .map_err(|_| failed("the relay dropped the request"))?
            .clone()
            .ok_or_else(closed)?;
        Ok(ResponseHead {
            status: answer.status,
            headers: answer.headers,
            body: answer.body.map(|chunk| Buffer::from(Vec::from(chunk))),
            ended: answer.ended,
        })
    }

    /// Receive the rest of the response body: `onBody(error, chunk)` is
    /// called with each chunk and with `null` at its end.  Acknowledge each
    /// chunk with `ackBody` once the consumer's socket took it; the relay is
    /// read at most `BODY_WINDOW_CHUNKS` chunks ahead of that.  Call it once,
    /// and only when the response head said the body had not ended.  The
    /// callback's last call is always the end or an error, also when the
    /// request was aborted or is already over.
    #[napi]
    pub fn pump_body(&self, on_body: ThreadsafeFunction<Option<Buffer>>) {
        // Refused when called twice or when the request is over: the
        // callback is told so, since the host waits for its last call.
        if let Err(
            mpsc::error::TrySendError::Full(on_body) | mpsc::error::TrySendError::Closed(on_body),
        ) = self.pump.try_send(on_body)
        {
            drop(BodySink::new(on_body));
        }
    }

    /// The consumer took one delivered chunk: the relay may deliver another.
    #[napi]
    pub fn ack_body(&self) {
        // Never more than the window, whatever the host calls.
        if self.credits.available_permits() < BODY_WINDOW_CHUNKS {
            self.credits.add_permits(1);
        }
    }
}

enum HostBytes {
    Chunk(Bytes),
    /// No more bytes from the host; the relay still may send.
    End,
}

/// The relay's read side of an upgrade stream: the chunks the host queued.
struct FromHost {
    chunks: mpsc::Receiver<HostBytes>,
    current: Bytes,
    ended: bool,
    /// Resolves when the host closed the stream or dropped its handle.
    closed: Pin<Box<dyn Future<Output = ()> + Send>>,
    _live: Live,
}

impl AsyncRead for FromHost {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.current.is_empty() {
                let take = self.current.len().min(buffer.remaining());
                buffer.put_slice(&self.current.split_to(take));
                return Poll::Ready(Ok(()));
            }
            if self.ended {
                return Poll::Ready(Ok(()));
            }
            match self.chunks.poll_recv(context) {
                Poll::Ready(Some(HostBytes::Chunk(chunk))) => self.current = chunk,
                Poll::Ready(Some(HostBytes::End) | None) => self.ended = true,
                Poll::Pending => {
                    // Checked only once the queue is empty, so what the host
                    // wrote before closing is still read.
                    if self.closed.as_mut().poll(context).is_pending() {
                        return Poll::Pending;
                    }
                    self.ended = true;
                }
            }
        }
    }
}

/// Why the relay did not serve a stream it was handed.
#[derive(Clone, Copy)]
enum Refusal {
    /// Every connection permit is in use.
    ConnectionLimit,
    /// The relay is shutting down or has stopped.
    Stopped,
}

/// The body of the answer to anything handed to a relay that has stopped.
/// Its shape is the relay's flat error body.
const RELAY_STOPPED_BODY: &str = concat!(
    r#"{"code":"RELAY_STOPPED","execution":"not_dispatched","#,
    r#""message":"the relay has stopped","retryable":true,"retry_after_ms":1000}"#
);
/// `Retry-After` of a refusal, in seconds: the relay listener's own value
/// for a connection it refuses at its limit.
const REFUSAL_RETRY_AFTER_SECONDS: u64 =
    tunnel_transport::CONNECTION_LIMIT_RETRY_AFTER_MS.div_ceil(1_000);

impl Refusal {
    /// The body of the `503`: the relay listener's own for a connection over
    /// its limit.
    const fn body(self) -> &'static str {
        match self {
            Self::ConnectionLimit => tunnel_transport::CONNECTION_LIMIT_BODY,
            Self::Stopped => RELAY_STOPPED_BODY,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::ConnectionLimit => "connection_limit",
            Self::Stopped => "relay_stopped",
        }
    }

    /// The `503` a refused upgrade is answered with: the status, headers and
    /// body the relay's own listener answers a connection over its limit
    /// with, as HTTP/1.1 bytes.  Built from constants only.
    fn response(self) -> Vec<u8> {
        let body = self.body();
        format!(
            "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\nretry-after: {REFUSAL_RETRY_AFTER_SECONDS}\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// One warning per refusal, at most one line a second: a relay at its
    /// limit is refusing many, and each line would be the same.
    fn log(self) {
        static STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        static NEXT_LINE_AT_MS: AtomicU64 = AtomicU64::new(0);
        static UNLOGGED: AtomicU64 = AtomicU64::new(0);
        let now = u64::try_from(
            STARTED
                .get_or_init(std::time::Instant::now)
                .elapsed()
                .as_millis(),
        )
        .unwrap_or(u64::MAX);
        let due = NEXT_LINE_AT_MS.load(Ordering::Relaxed);
        if now < due
            || NEXT_LINE_AT_MS
                .compare_exchange(
                    due,
                    now.saturating_add(1_000),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_err()
        {
            UNLOGGED.fetch_add(1, Ordering::Relaxed);
            return;
        }
        tracing::warn!(
            reason = self.label(),
            refused_since_last_line = UNLOGGED.swap(0, Ordering::Relaxed),
            "embedded relay refused a request or an upgrade stream: answered 503"
        );
    }
}

/// The relay's end of an upgrade stream.
type RelayIo = tokio::io::Join<FromHost, DuplexStream>;

/// Open a byte stream and hand the relay's end to `serve`, which resolves
/// with the reason if the relay refused the stream without serving it.  A
/// refused stream is answered `503` here: the host's socket was accepted, so
/// it is not closed unanswered.
///
/// A stream still open when `stopped` resolves is ended for the host: the
/// relay is gone, whatever its handler for the stream did or did not do.
fn open_stream<F, S>(
    on_data: ThreadsafeFunction<Option<Buffer>>,
    stopped: StoppedSignal,
    serve: F,
) -> RelayStream
where
    F: FnOnce(RelayIo) -> S,
    S: Future<Output = Option<Refusal>> + Send + 'static,
{
    let (writes, chunks) = mpsc::channel(WRITE_QUEUE_CHUNKS);
    // Only the relay-to-host direction of this pipe is used.  It is a duplex
    // because each of its ends closes the other when dropped: the relay
    // dropping its end is the end of the stream for the host, and the host
    // closing fails the relay's writes.  (The halves of a `simplex` do not.)
    let (to_host, from_relay) = tokio::io::duplex(STREAM_BUFFER_BYTES);
    let (close, closed) = watch::channel(false);
    let mut host_closed = closed.clone();
    // One signal, two listeners: each direction ends on it.
    let stopped = stopped.shared();
    let relay_stopped = stopped.clone();
    let relay = tokio::io::join(
        FromHost {
            chunks,
            current: Bytes::new(),
            ended: false,
            closed: Box::pin(async move {
                tokio::select! {
                    _ = host_closed.wait_for(|closed| *closed) => {}
                    () = relay_stopped => {}
                }
            }),
            _live: Live::new(&LIVE_STREAM_PARTS),
        },
        to_host,
    );
    // The future ends at the upgrade hand-off, not when the stream does:
    // the upgraded socket lives on with its handler, so nothing here may
    // close the host's half when it completes.
    let (outcome, served) = oneshot::channel();
    let serve = serve(relay);
    spawn(async move {
        let _ = outcome.send(serve.await);
    });
    let credits = Arc::new(Semaphore::new(READ_WINDOW_CHUNKS));
    spawn(deliver(
        from_relay,
        on_data,
        Arc::clone(&credits),
        closed,
        stopped,
        served,
    ));
    RelayStream {
        writes,
        credits,
        close,
    }
}

/// A stream the relay does not take, answered `503` and ended at once.
pub(crate) fn refused_stream(
    on_data: &ThreadsafeFunction<Option<Buffer>>,
    refusal: Refusal,
) -> RelayStream {
    refusal.log();
    let answer = Ok(Some(Buffer::from(refusal.response())));
    let _ = on_data.call(answer, ThreadsafeFunctionCallMode::NonBlocking);
    let _ = on_data.call(Ok(None), ThreadsafeFunctionCallMode::NonBlocking);
    // Nothing reads what the host writes: its writes are refused.
    let (writes, _) = mpsc::channel(1);
    let (close, _) = watch::channel(false);
    RelayStream {
        writes,
        credits: Arc::new(Semaphore::new(0)),
        close,
    }
}

/// Push the relay's bytes to the host, at most `READ_WINDOW_CHUNKS`
/// unacknowledged chunks ahead of it.
async fn deliver(
    mut stream: DuplexStream,
    on_data: ThreadsafeFunction<Option<Buffer>>,
    credits: Arc<Semaphore>,
    mut closed: watch::Receiver<bool>,
    stopped: futures_util::future::Shared<StoppedSignal>,
    served: oneshot::Receiver<Option<Refusal>>,
) {
    let _live = Live::new(&LIVE_STREAM_PARTS);
    // Taken by the one check below: the end of a stream that carried nothing.
    let mut served = Some(served);
    // Resolves when the host closed the stream or dropped its handle;
    // returning then drops the read half, which fails the relay's writes.
    let closed = async move {
        let _ = closed.wait_for(|closed| *closed).await;
    };
    tokio::pin!(closed);
    tokio::pin!(stopped);
    let mut buffer = vec![0_u8; READ_CHUNK_BYTES];
    loop {
        // Waiting for the host here, not after the read, lets the relay's
        // bytes gather into one larger chunk meanwhile.
        tokio::select! {
            credit = credits.acquire() => match credit {
                Ok(credit) => credit.forget(),
                Err(_) => return,
            },
            () = &mut closed => return,
            () = &mut stopped => {
                // The host is behind and the relay is gone: the end, without
                // what the host had no room for.
                let _ = on_data.call(Ok(None), ThreadsafeFunctionCallMode::NonBlocking);
                return;
            }
        }
        let read = tokio::select! {
            read = stream.read(&mut buffer) => read,
            () = &mut closed => return,
            () = &mut stopped => {
                // The relay is gone with this stream still open.  What it
                // had already written (a close frame, say) is delivered,
                // one chunk at most, and then the end.  A stream it refused
                // in the same moment still gets its answer.
                let last = match stream.read(&mut buffer).now_or_never() {
                    Some(Ok(count)) if count > 0 => {
                        Some(buffer.get(..count).unwrap_or_default().to_vec())
                    }
                    _ => served
                        .take()
                        .and_then(FutureExt::now_or_never)
                        .and_then(|served| served.ok().flatten())
                        .map(|refusal| {
                            refusal.log();
                            refusal.response()
                        }),
                };
                if let Some(last) = last {
                    let _ = on_data.call(
                        Ok(Some(Buffer::from(last))),
                        ThreadsafeFunctionCallMode::NonBlocking,
                    );
                }
                let _ = on_data.call(Ok(None), ThreadsafeFunctionCallMode::NonBlocking);
                return;
            }
        };
        let (chunk, done) = match read {
            Ok(0) => {
                // The relay let go of the stream having written nothing.  It
                // does that only when it refused it, and then `serve` has
                // returned or is returning: answer for it.
                if let Some(served) = served.take()
                    && let Ok(Some(refusal)) = served.await
                {
                    refusal.log();
                    let answer = Ok(Some(Buffer::from(refusal.response())));
                    let _ = on_data.call(answer, ThreadsafeFunctionCallMode::NonBlocking);
                }
                (Ok(None), true)
            }
            Ok(count) => {
                served = None;
                (
                    Ok(Some(Buffer::from(
                        buffer.get(..count).unwrap_or_default().to_vec(),
                    ))),
                    false,
                )
            }
            Err(error) => (Err(failed(error)), true),
        };
        // Non-blocking: this task never waits inside JavaScript's queue; the
        // credits above are what bound it.
        let _ = on_data.call(chunk, ThreadsafeFunctionCallMode::NonBlocking);
        if done {
            return;
        }
    }
}

/// One byte stream between the host and the relay.
#[napi]
pub struct RelayStream {
    writes: mpsc::Sender<HostBytes>,
    credits: Arc<Semaphore>,
    close: watch::Sender<bool>,
}

#[napi]
impl RelayStream {
    /// Queue bytes the host received without waiting.  `false` when the
    /// queue is full, which is the backpressure signal: wait with `write`.
    #[napi]
    pub fn try_write(&self, chunk: &[u8]) -> Result<bool> {
        match self.writes.try_reserve() {
            Ok(permit) => {
                permit.send(HostBytes::Chunk(Bytes::copy_from_slice(chunk)));
                Ok(true)
            }
            Err(mpsc::error::TrySendError::Full(())) => Ok(false),
            Err(mpsc::error::TrySendError::Closed(())) => {
                Err(failed("the relay closed the stream"))
            }
        }
    }

    /// Queue bytes the host received.  Resolves when the relay had room for
    /// them.
    #[napi]
    pub async fn write(&self, chunk: Buffer) -> Result<()> {
        let mut closed = self.close.subscribe();
        tokio::select! {
            sent = self.writes.send(HostBytes::Chunk(Bytes::copy_from_slice(&chunk))) => {
                sent.map_err(|_| failed("the relay closed the stream"))
            }
            // A relay that never reads must not hold a closed stream's
            // writer forever.
            _ = closed.wait_for(|closed| *closed) => Err(failed("the stream is closed")),
        }
    }

    /// The host's side is finished sending; the relay still may send.
    #[napi]
    pub async fn end(&self) -> Result<()> {
        let mut closed = self.close.subscribe();
        tokio::select! {
            _ = self.writes.send(HostBytes::End) => {}
            _ = closed.wait_for(|closed| *closed) => {}
        }
        Ok(())
    }

    /// The host took one delivered chunk: the relay may deliver another.
    #[napi]
    pub fn ack(&self) {
        // Never more than the window, whatever the host calls.
        if self.credits.available_permits() < READ_WINDOW_CHUNKS {
            self.credits.add_permits(1);
        }
    }

    /// The host's socket is gone: end both directions.  The relay reads what
    /// was already queued, then the end of the stream, and its writes fail.
    #[napi]
    pub fn close(&self) {
        self.close.send_replace(true);
    }
}
