//! Consumer and device-host plumbing for the M3-03 gate.
//!
//! * [`Sidecar`]: a local Unix-socket front for the official rmcp Streamable
//!   HTTP client.  rmcp 3.17.1 ships a Unix-socket HTTP client (for sidecar
//!   proxies) but no TLS client without reqwest, which the workspace does not
//!   pin.  The sidecar only adds TLS: it copies each accepted connection's
//!   bytes, unchanged and in both directions, to one fresh TLS connection to
//!   the ingress relay, and closes both sides when either ends.  It never
//!   parses HTTP, so every header and body byte the relay sees is rmcp's
//!   own, and so is every disconnect but one (next item).
//! * [`CountingHttpClient`]: rmcp's [`UnixSocketHttpClient`] decorated with
//!   a payload-free [`WireLedger`].  Every call is delegated unchanged; the
//!   ledger only counts POSTs by JSON-RPC method, responses by call, legacy
//!   session headers, standalone streams, notification placement, and
//!   server request and response IDs. The one departure from rmcp's own
//!   behaviour: a POST response stream that has already carried its final
//!   response is read to its end after rmcp releases it, rather than closed
//!   50 ms after that response (M3-23, [`DrainAfterResponse`]).
//! * [`HttpBackend`]: the synthetic rmcp Streamable HTTP server as its own
//!   process on a fixed loopback port, so a `crash` tool ends that process
//!   and nothing else.
//!
//! All data is synthetic.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use http::{HeaderName, HeaderValue};
use rmcp::model::{
    ClientJsonRpcMessage, ElicitRequestParams, ElicitResult, ElicitationAction,
    ElicitationCapability, FormElicitationCapability, ProgressNotificationParam, ProtocolVersion,
};
use rmcp::service::NotificationContext;
use rmcp::transport::UnixSocketHttpClient;
use rmcp::transport::streamable_http_client::{
    SseError, StreamableHttpClient, StreamableHttpError, StreamableHttpPostResponse,
};
use rmcp::{ClientHandler, RoleClient};
use rustls::pki_types::{CertificateDer, ServerName};
use sse_stream::Sse;
use tokio::sync::{Notify, watch};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::production_cluster::append_log::AppendLog;
use crate::{HarnessError, Result};

/// The smallest retry hint the relay sends with a retryable refusal
/// (`OWNER_NOT_READY_RETRY_AFTER_MS`), and so the shortest wait between two
/// resends of one request.
pub(in crate::production_cluster) const MIN_RETRY_HINT_MS: u64 = 250;
/// Margin over the derived cap: a drain can be slower than its budget on a
/// loaded machine, and a refusal may land just before the freeze starts.
pub(in crate::production_cluster) const RETRY_MARGIN: u64 = 4;
/// How many times one POST or standalone GET is sent again after a
/// retryable `not_dispatched` refusal that coincided with a rotation
/// freeze.
///
/// A freeze ends when the attempt commits or its handshake budget expires,
/// so the cap covers that budget at the smallest hint, plus the margin.
/// Deriving it from the gate's own rotation policy keeps a slow-but-legal
/// drain from failing a call; the evidence validator bounds it again with
/// the same expression.
pub(super) const NOT_DISPATCHED_RETRIES: u64 =
    (super::MCP_GATE_ROTATION.handshake_timeout_seconds * 1_000).div_ceil(MIN_RETRY_HINT_MS)
        + RETRY_MARGIN;
/// The longest retry hint honoured.
pub(in crate::production_cluster) const MAX_RETRY_AFTER: Duration = Duration::from_secs(1);
/// How long after the last observed frozen owner sample a refusal still
/// counts as coinciding with that freeze.
const FREEZE_COINCIDENCE: Duration = Duration::from_millis(750);

/// Whether the owner session is, or has just been, in a rotation freeze.
///
/// Before M3-15 the relay answered a request landing in a rotation freeze
/// with the same retryable `503 PEER_UNAVAILABLE` `not_dispatched` body as
/// every owner-not-ready fault state, so the gate sampled the owner's session
/// phase and resent only while that said a rotation was frozen.  The owner
/// now holds such a request until the freeze ends and names a freeze that
/// outlasts the hold with its own `ROTATION_FREEZE` code, so a POST no longer
/// needs this watch to decide a resend.  A standalone GET's refusal still
/// carries no body to read, so it is still resent only inside an observed
/// freeze, and a refusal outside one is still reported with the connector's
/// phase.
#[derive(Debug, Default)]
pub(in crate::production_cluster) struct FreezeWatch {
    frozen: AtomicBool,
    /// Whether any frozen sample was ever recorded.
    seen_frozen: AtomicBool,
    /// Milliseconds since the watch started, at the last frozen sample.
    last_frozen_ms: AtomicU64,
    /// The origin `last_frozen_ms` is measured from, set by the first sample
    /// and kept across resets: only differences from it are ever used, and
    /// `seen_frozen` says whether `last_frozen_ms` means anything.
    started: OnceLock<Instant>,
    /// The connector's last observed rotation phase and completed rotation
    /// count, for a refusal that did not coincide with a freeze.  Published
    /// whole by the status sampler, and emptied by a reset between sessions.
    phase: watch::Sender<String>,
    rotations_completed: AtomicU64,
}

impl FreezeWatch {
    /// Forget every earlier sample, so a watch shared across device sessions
    /// never attributes a refusal on a new session to an old session's
    /// freeze.
    pub(in crate::production_cluster) fn reset(&self) {
        self.frozen.store(false, Ordering::SeqCst);
        self.seen_frozen.store(false, Ordering::SeqCst);
        self.last_frozen_ms.store(0, Ordering::SeqCst);
        self.rotations_completed.store(0, Ordering::SeqCst);
        self.phase.send_replace(String::new());
    }

    /// Record one connector status sample: its rotation phase and completed
    /// rotation count.
    pub fn record(&self, phase: &str, rotations_completed: u64) {
        let frozen = FROZEN_PHASES.contains(&phase);
        let started = *self.started.get_or_init(Instant::now);
        self.frozen.store(frozen, Ordering::SeqCst);
        self.rotations_completed
            .store(rotations_completed, Ordering::SeqCst);
        self.phase.send_replace(phase.to_owned());
        if frozen {
            self.seen_frozen.store(true, Ordering::SeqCst);
            self.last_frozen_ms.store(
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                Ordering::SeqCst,
            );
        }
    }

    /// Why a refusal was not attributed to a freeze: the connector state at
    /// the moment it was observed.  The owner freezes before the connector
    /// sees `ROTATE_QUIESCE`, so a refusal can land in that head gap.
    pub(in crate::production_cluster) fn unexplained(&self) -> String {
        let phase = self.phase.borrow().clone();
        let since_frozen = self.started.get().map(|started| {
            u64::try_from(started.elapsed().as_millis())
                .unwrap_or(u64::MAX)
                .saturating_sub(self.last_frozen_ms.load(Ordering::SeqCst))
        });
        let since_frozen = if self.seen_frozen.load(Ordering::SeqCst) {
            since_frozen
        } else {
            None
        };
        format!(
            "not_dispatched refusal outside a rotation freeze: connector phase={phase:?} rotations_completed={} ms_since_last_freeze={since_frozen:?}",
            self.rotations_completed.load(Ordering::SeqCst),
        )
    }

    /// Whether a refusal observed now coincides with a rotation freeze.
    pub(in crate::production_cluster) fn coincides(&self) -> bool {
        if self.frozen.load(Ordering::SeqCst) {
            return true;
        }
        let Some(started) = self.started.get() else {
            return false;
        };
        if !self.seen_frozen.load(Ordering::SeqCst) {
            return false;
        }
        let last = self.last_frozen_ms.load(Ordering::SeqCst);
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
            <= last + FREEZE_COINCIDENCE.as_millis() as u64
    }
}

/// The message of the relay's owner-not-ready fault refusal
/// (`retryable_peer_failure_response` in `tunnel-relay/src/http.rs`).  Since
/// M3-15 no gate resends it; the tests keep it to prove that.
#[cfg(test)]
const OWNER_NOT_READY_MESSAGE: &str = "selected owner is not ready; retry after the bounded hint";

/// The relay's code for a request refused because the device's scheduled
/// data-rotation freeze outlasted the owner's bounded admission hold, or the
/// hold was full (`ROTATION_FREEZE_CODE` in `tunnel-relay/src/http.rs`;
/// M3-15).
pub(in crate::production_cluster) const ROTATION_FREEZE_CODE: &str = "ROTATION_FREEZE";

/// The retry hint of the relay's retryable **rotation-freeze** refusal in a
/// `503` body, or `None` for any other answer (M3-15).
///
/// This is the one refusal the relay itself says is the scheduled freeze, and
/// the only one a consumer should resend without its own evidence: nothing
/// was dispatched and the condition is scheduled to clear.  The
/// owner-not-ready body (`OWNER_NOT_READY_MESSAGE`) now answers only fault
/// states and is never resent, and neither is the empty-pin-set refusal
/// (M7-C83).  The hint must be present and within `1..=MIN_RETRY_HINT_MS`,
/// the relay's `OWNER_NOT_READY_RETRY_AFTER_MS` from which the freeze hint is
/// derived.
pub(in crate::production_cluster) fn rotation_freeze_hint(body: &[u8]) -> Option<Duration> {
    let value = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    let hint = value["retry_after_ms"].as_u64()?;
    (value["code"] == ROTATION_FREEZE_CODE
        && value["execution"] == "not_dispatched"
        && value["retryable"] == true
        && (1..=MIN_RETRY_HINT_MS).contains(&hint))
    .then(|| Duration::from_millis(hint).min(MAX_RETRY_AFTER))
}

/// [`rotation_freeze_hint`] for an rmcp POST failure, which carries the
/// status line and body as text.
fn not_dispatched_retry_after(
    error: &StreamableHttpError<rmcp::transport::common::unix_socket::UnixSocketError>,
) -> Option<Duration> {
    let StreamableHttpError::UnexpectedServerResponse(text) = error else {
        return None;
    };
    let body = text.strip_prefix("HTTP 503 Service Unavailable: ")?;
    rotation_freeze_hint(body.as_bytes())
}

/// The connector rotation phases in which the owner pauses new stream
/// admission (docs/protocol.md, "Quiesce admission").
pub(super) const FROZEN_PHASES: [&str; 3] = ["quiescing", "draining", "committing"];

/// rmcp's default SSE event bound, restated because its constant is private.
const MAX_SSE_EVENT_BYTES: usize = 16 * 1024 * 1024;
const POLL: Duration = Duration::from_millis(20);

// ---------------------------------------------------------------------------
// Sidecar.

/// The TLS sidecar in front of the ingress relay.
pub(super) struct Sidecar {
    pub socket: PathBuf,
    connections: Arc<AtomicU64>,
    shutdown: CancellationToken,
    _directory: tempfile::TempDir,
}

impl Drop for Sidecar {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

impl Sidecar {
    /// Listen on a fresh Unix socket and forward every connection to
    /// `target` over TLS trusting only `ca_der`.
    pub fn start(target: SocketAddr, ca_der: &[u8]) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_der.to_vec()))
            .map_err(|error| HarnessError::Http(format!("sidecar CA: {error}")))?;
        let config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| HarnessError::Http(format!("sidecar TLS: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let directory = tempfile::Builder::new()
            .prefix("m3mcp")
            .tempdir()
            .map_err(HarnessError::Io)?;
        let socket = directory.path().join("s.sock");
        let listener = tokio::net::UnixListener::bind(&socket).map_err(HarnessError::Io)?;
        let shutdown = CancellationToken::new();
        let connections = Arc::new(AtomicU64::new(0));
        let stop = shutdown.clone();
        let counter = Arc::clone(&connections);
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => return,
                    accepted = listener.accept() => accepted,
                };
                let Ok((local, _)) = accepted else { return };
                counter.fetch_add(1, Ordering::SeqCst);
                let connector = connector.clone();
                let stop = stop.clone();
                tokio::spawn(async move {
                    let Ok(tcp) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    let Ok(name) = ServerName::try_from("localhost".to_owned()) else {
                        return;
                    };
                    let Ok(remote) = connector.connect(name, tcp).await else {
                        return;
                    };
                    let (mut local_read, mut local_write) = tokio::io::split(local);
                    let (mut remote_read, mut remote_write) = tokio::io::split(remote);
                    // Whichever side ends first ends the connection: a client
                    // that drops its response is a disconnect at the relay.
                    tokio::select! {
                        _ = tokio::io::copy(&mut local_read, &mut remote_write) => {}
                        _ = tokio::io::copy(&mut remote_read, &mut local_write) => {}
                        () = stop.cancelled() => {}
                    }
                });
            }
        });
        Ok(Self {
            socket,
            connections,
            shutdown,
            _directory: directory,
        })
    }

    pub fn connections(&self) -> u64 {
        self.connections.load(Ordering::SeqCst)
    }
}

/// Lowercase hex of a digest.
pub(super) fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Task row M3-36: an I/O error that names the operation that failed and
/// the class of path it touched, never the path itself.  A bare
/// `HarnessError::Io` ended one suite run with only `No such file or
/// directory (os error 2)`, and the `crash` case has two sites that can
/// raise it.
pub(super) fn io_during(operation: &'static str) -> impl FnOnce(std::io::Error) -> HarnessError {
    move |error| HarnessError::Process(format!("I/O error during {operation}: {error}"))
}

/// A bounded SSE reconnection policy: three attempts 250 ms apart.
#[derive(Debug)]
pub(super) struct BoundedRetry;

impl rmcp::transport::common::client_side_sse::SseRetryPolicy for BoundedRetry {
    fn retry(&self, current_times: usize) -> Option<Duration> {
        (current_times < 3).then_some(Duration::from_millis(250))
    }
}

// ---------------------------------------------------------------------------
// Wire ledger.

/// Payload-free counts of one client's HTTP traffic.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WireCounts {
    /// POSTed JSON-RPC requests and notifications by method (`tools/call`
    /// as `tools/call:<tool>`); client responses as `response`.
    pub posts: BTreeMap<String, u64>,
    /// JSON-RPC results received, by the call they answer.
    pub results: BTreeMap<String, u64>,
    /// JSON-RPC errors received, by the call they answer.
    pub errors: BTreeMap<String, u64>,
    /// POSTs that failed at the transport (other than an expired session).
    pub post_failures: u64,
    /// POSTs the relay refused with its retryable `503 ROTATION_FREEZE`
    /// `not_dispatched` answer: a rotation freeze that outlasted the owner's
    /// bounded hold, or a full hold (M3-15).
    pub not_dispatched_refusals: u64,
    /// Those refusals sent again after the hint, at most
    /// `NOT_DISPATCHED_RETRIES` per request.  Any other refusal is never
    /// resent, so it fails its call.
    pub not_dispatched_retries: u64,
    /// The connector state at the first refusal that did not coincide with
    /// a freeze, so a failure names its cause.
    pub unexplained_refusal: Option<String>,
    /// Standalone GETs refused with 503 and sent again.
    pub standalone_retries: u64,
    /// POSTs or attached-session GETs answered as expired for a legacy
    /// session.
    pub session_expired: u64,
    /// POST responses carrying `Mcp-Session-Id`.
    pub session_headers: u64,
    /// Standalone GET streams opened for a legacy session.
    pub standalone_opened: u64,
    /// Standalone GET attempts refused for any reason.
    pub standalone_refused: u64,
    /// Standalone GET attempts the relay refused with 503.
    pub standalone_not_dispatched_refusals: u64,
    /// GET attempts without a session (stateless response resumption).
    pub resume_attempts: u64,
    /// The `seq` field of each `notifications/message` log in wire arrival
    /// order, across every stream of the client.
    pub log_seqs: Vec<u64>,
    /// `notifications/message` events on POST response streams.
    pub logs_on_request_streams: u64,
    /// `notifications/message` events on standalone GET streams.
    pub logs_on_standalone_streams: u64,
    /// `sampling/createMessage` requests from the server, by transport stream.
    pub server_requests_on_request_streams: u64,
    pub server_requests_on_standalone_streams: u64,
    /// JSON-RPC IDs of server-initiated sampling requests seen on the wire.
    pub server_request_ids: Vec<String>,
    /// `elicitation/create` requests from the server, by transport stream.
    pub elicitation_requests_on_request_streams: u64,
    pub elicitation_requests_on_standalone_streams: u64,
    /// JSON-RPC IDs of server-initiated elicitation requests seen on the wire.
    pub elicitation_request_ids: Vec<String>,
    /// JSON-RPC IDs in client responses to server-initiated sampling requests.
    pub client_response_ids: Vec<String>,
    /// JSON-RPC IDs in client responses to server-initiated elicitation requests.
    pub elicitation_response_ids: Vec<String>,
    /// JSON-RPC response IDs that did not match a server-initiated request.
    pub unmatched_client_response_ids: Vec<String>,
    /// Legacy session DELETEs.
    pub deletes: u64,
    /// Progress notification values in wire arrival order, across every
    /// stream of the client.
    pub progress_values: Vec<u64>,
    /// SHA-256 over each progress message and a newline, in wire arrival
    /// order (hex).  A digest, never the messages.
    pub progress_digest: String,
    /// The first transport failure's status line and sanitized gateway
    /// code, truncated (diagnostics only).
    pub first_failure: Option<String>,
    /// POST response streams rmcp released after their final response but
    /// before the body ended, which the gate then read to its end (M3-23;
    /// see `DrainAfterResponse`).  Diagnostics only.
    pub post_streams_drained_after_response: u64,
    /// The same drains by the call whose response each stream carried.
    pub drained_by_call: BTreeMap<String, u64>,
    /// Those drains still running when the case tore its client down, and
    /// aborted there.  Diagnostics only.
    pub post_stream_drains_aborted: u64,
}

impl WireCounts {
    pub fn post(&self, key: &str) -> u64 {
        self.posts.get(key).copied().unwrap_or(0)
    }

    pub fn result(&self, key: &str) -> u64 {
        self.results.get(key).copied().unwrap_or(0)
    }

    pub fn error(&self, key: &str) -> u64 {
        self.errors.get(key).copied().unwrap_or(0)
    }

    pub fn drained(&self, key: &str) -> u64 {
        self.drained_by_call.get(key).copied().unwrap_or(0)
    }
}

/// One thing the ledger was told.  The counts are these events folded in the
/// order they were recorded, so every figure a snapshot reports comes from
/// the same prefix of the client's traffic.
enum WireEvent {
    /// A POSTed message, by call key.
    Post { key: String },
    /// A POST response carrying `Mcp-Session-Id`.
    SessionHeader,
    /// A POST or attached-session GET answered as expired for a legacy
    /// session.
    SessionExpired,
    /// A POST that failed at the transport, with its truncated summary.
    PostFailure { summary: String },
    /// A POST the relay refused as `not_dispatched`, and whether it was
    /// sent again.
    NotDispatchedRefusal { resent: bool },
    /// A legacy session DELETE.
    Delete,
    /// A GET without a session.
    ResumeAttempt,
    /// A standalone GET refused with 503.  `unexplained` is `None` when the
    /// refusal coincided with a freeze and was sent again, and otherwise the
    /// connector state it was observed in.
    StandaloneRefusal { unexplained: Option<String> },
    /// A standalone GET stream opened.
    StandaloneOpened,
    /// A standalone GET attempt refused for any reason.
    StandaloneRefused,
    /// A progress notification.  The message is held only to be digested.
    Progress { value: u64, message: Option<String> },
    /// A `notifications/message` log without an ID.
    Log { seq: Option<u64>, standalone: bool },
    /// A sampling request from the server, with its transport placement.
    ServerRequest { id: String, standalone: bool },
    /// An elicitation request from the server, with its transport placement.
    ElicitationRequest { id: String, standalone: bool },
    /// A client response to a server-initiated request, with its matched kind.
    ClientResponse {
        id: String,
        kind: Option<ServerRequestKind>,
    },
    /// A JSON-RPC result or error, by the call it answers.
    Answer { key: String, error: bool },
    /// A POST stream read on after its final response, by that call.
    Drained { key: String },
    /// Drains aborted at teardown.
    DrainsAborted { count: u64 },
}

/// A POSTed JSON-RPC request awaiting its answer.  IDs never leave this
/// process.
struct PostedRequest {
    id: String,
    key: String,
    /// Claimed by the one answer that is attributed to this request.
    answered: AtomicBool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServerRequestKind {
    Sampling,
    Elicitation,
}

struct ObservedServerRequest {
    id: String,
    kind: ServerRequestKind,
}

/// A post-response drain still reading (M3-23).
struct DrainTask {
    abort: tokio::task::AbortHandle,
    /// Cancelled when the drain task ends, however it ends.
    done: CancellationToken,
    /// Claimed by the teardown that waits for this drain.
    joined: AtomicBool,
}

/// The shared ledger of one client.
#[derive(Default)]
pub struct WireLedger {
    events: AppendLog<WireEvent>,
    /// Every POSTed request with an ID.  The request an ID names is the
    /// latest one posted with it.
    requests: AppendLog<PostedRequest>,
    /// Server-initiated requests whose response IDs are correlated separately
    /// from consumer calls.
    server_requests: AppendLog<ObservedServerRequest>,
    /// Post-response drains (M3-23), joined at teardown.
    drains: AppendLog<DrainTask>,
}

impl std::fmt::Debug for WireLedger {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("WireLedger").finish_non_exhaustive()
    }
}

fn call_key(value: &serde_json::Value) -> Option<String> {
    let method = value.get("method")?.as_str()?;
    if method == "tools/call" {
        let tool = value
            .get("params")
            .and_then(|params| params.get("name"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        Some(format!("tools/call:{tool}"))
    } else {
        Some(method.to_owned())
    }
}

fn record_session_expired<E>(ledger: &WireLedger, error: &StreamableHttpError<E>) -> bool
where
    E: std::error::Error + Send + Sync + 'static,
{
    if matches!(error, StreamableHttpError::SessionExpired) {
        ledger.record(WireEvent::SessionExpired);
        true
    } else {
        false
    }
}

impl WireLedger {
    fn record(&self, event: WireEvent) {
        self.events.push(event);
    }

    /// Join every post-response drain this client started, and abort any
    /// still running at `bound` -- counted, so a drain that never reached its
    /// stream's end is visible in the evidence rather than left running.
    pub async fn finish_drains(&self, bound: Duration) {
        let deadline = tokio::time::Instant::now() + bound;
        let mut aborted = 0;
        for drain in self.drains.iter() {
            if drain.joined.swap(true, Ordering::AcqRel) {
                continue;
            }
            if tokio::time::timeout_at(deadline, drain.done.cancelled())
                .await
                .is_err()
            {
                drain.abort.abort();
                aborted += 1;
            }
        }
        if aborted > 0 {
            self.record(WireEvent::DrainsAborted { count: aborted });
        }
    }

    pub fn counts(&self) -> WireCounts {
        use sha2::Digest;
        let mut counts = WireCounts::default();
        let mut digest = sha2::Sha256::default();
        for event in self.events.iter() {
            match event {
                WireEvent::Post { key } => *counts.posts.entry(key.clone()).or_default() += 1,
                WireEvent::SessionHeader => counts.session_headers += 1,
                WireEvent::SessionExpired => counts.session_expired += 1,
                WireEvent::PostFailure { summary } => {
                    counts.post_failures += 1;
                    counts.first_failure.get_or_insert_with(|| summary.clone());
                }
                WireEvent::NotDispatchedRefusal { resent } => {
                    counts.not_dispatched_refusals += 1;
                    if *resent {
                        counts.not_dispatched_retries += 1;
                    }
                }
                WireEvent::Delete => counts.deletes += 1,
                WireEvent::ResumeAttempt => counts.resume_attempts += 1,
                WireEvent::StandaloneRefusal { unexplained } => {
                    counts.standalone_not_dispatched_refusals += 1;
                    match unexplained {
                        None => counts.standalone_retries += 1,
                        Some(cause) => {
                            counts
                                .unexplained_refusal
                                .get_or_insert_with(|| cause.clone());
                        }
                    }
                }
                WireEvent::StandaloneOpened => counts.standalone_opened += 1,
                WireEvent::StandaloneRefused => counts.standalone_refused += 1,
                WireEvent::Progress { value, message } => {
                    counts.progress_values.push(*value);
                    if let Some(message) = message {
                        digest.update(message.as_bytes());
                        digest.update(b"\n");
                    }
                }
                WireEvent::Log { seq, standalone } => {
                    if let Some(seq) = seq {
                        counts.log_seqs.push(*seq);
                    }
                    if *standalone {
                        counts.logs_on_standalone_streams += 1;
                    } else {
                        counts.logs_on_request_streams += 1;
                    }
                }
                WireEvent::ServerRequest { id, standalone } => {
                    counts.server_request_ids.push(id.clone());
                    if *standalone {
                        counts.server_requests_on_standalone_streams += 1;
                    } else {
                        counts.server_requests_on_request_streams += 1;
                    }
                }
                WireEvent::ElicitationRequest { id, standalone } => {
                    counts.elicitation_request_ids.push(id.clone());
                    if *standalone {
                        counts.elicitation_requests_on_standalone_streams += 1;
                    } else {
                        counts.elicitation_requests_on_request_streams += 1;
                    }
                }
                WireEvent::ClientResponse { id, kind } => match kind {
                    Some(ServerRequestKind::Sampling) => {
                        counts.client_response_ids.push(id.clone());
                    }
                    Some(ServerRequestKind::Elicitation) => {
                        counts.elicitation_response_ids.push(id.clone());
                    }
                    None => counts.unmatched_client_response_ids.push(id.clone()),
                },
                WireEvent::Answer { key, error } => {
                    let by_call = if *error {
                        &mut counts.errors
                    } else {
                        &mut counts.results
                    };
                    *by_call.entry(key.clone()).or_default() += 1;
                }
                WireEvent::Drained { key } => {
                    counts.post_streams_drained_after_response += 1;
                    *counts.drained_by_call.entry(key.clone()).or_default() += 1;
                }
                WireEvent::DrainsAborted { count } => {
                    counts.post_stream_drains_aborted += count;
                }
            }
        }
        counts.progress_digest = hex_digest(&digest.finalize());
        counts
    }

    fn note_post(&self, message: &ClientJsonRpcMessage) {
        let Ok(value) = serde_json::to_value(message) else {
            return;
        };
        let key = call_key(&value).unwrap_or_else(|| "response".to_owned());
        if value.get("method").is_none()
            && let Some(id) = value.get("id")
        {
            let id = id.to_string();
            let kind = self
                .server_requests
                .iter()
                .filter(|request| request.id == id)
                .last()
                .map(|request| request.kind);
            self.record(WireEvent::ClientResponse { id, kind });
        }
        // The request is registered before it is counted and long before it
        // is sent, so its answer always finds it.
        if let Some(id) = value.get("id")
            && value.get("method").is_some()
        {
            self.requests.push(PostedRequest {
                id: id.to_string(),
                key: key.clone(),
                answered: AtomicBool::new(false),
            });
        }
        self.record(WireEvent::Post { key });
    }

    /// The call an answer with this ID is attributed to: the latest request
    /// posted with it, once; `unknown` for any other answer.
    fn claim_request(&self, id: &str) -> String {
        self.requests
            .iter()
            .filter(|request| request.id == id)
            .last()
            .filter(|request| !request.answered.swap(true, Ordering::AcqRel))
            .map_or_else(|| "unknown".to_owned(), |request| request.key.clone())
    }

    /// Count one message; for a JSON-RPC result or error, return the call it
    /// answers.
    fn observe(&self, data: &str, standalone: bool) -> Option<String> {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(data) else {
            return None;
        };
        if let Some(method) = value.get("method").and_then(serde_json::Value::as_str) {
            if method == "notifications/progress" {
                let params = &value["params"];
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let progress = params["progress"].as_f64().unwrap_or(-1.0) as u64;
                self.record(WireEvent::Progress {
                    value: progress,
                    message: params["message"].as_str().map(str::to_owned),
                });
            }
            if value.get("id").is_none() && method == "notifications/message" {
                self.record(WireEvent::Log {
                    seq: value["params"]["data"]["seq"].as_u64(),
                    standalone,
                });
            }
            if method == "sampling/createMessage"
                && let Some(id) = value.get("id")
            {
                self.server_requests.push(ObservedServerRequest {
                    id: id.to_string(),
                    kind: ServerRequestKind::Sampling,
                });
                self.record(WireEvent::ServerRequest {
                    id: id.to_string(),
                    standalone,
                });
            }
            if method == "elicitation/create"
                && let Some(id) = value.get("id")
            {
                self.server_requests.push(ObservedServerRequest {
                    id: id.to_string(),
                    kind: ServerRequestKind::Elicitation,
                });
                self.record(WireEvent::ElicitationRequest {
                    id: id.to_string(),
                    standalone,
                });
            }
            return None;
        }
        let id = value.get("id")?;
        let key = self.claim_request(&id.to_string());
        if value.get("error").is_some() {
            self.record(WireEvent::Answer {
                key: key.clone(),
                error: true,
            });
            Some(key)
        } else if value.get("result").is_some() {
            self.record(WireEvent::Answer {
                key: key.clone(),
                error: false,
            });
            Some(key)
        } else {
            None
        }
    }

    /// [`Self::observe`] for one stream item.
    fn observe_item(
        &self,
        item: &std::result::Result<Sse, SseError>,
        standalone: bool,
    ) -> Option<String> {
        let data = item.as_ref().ok()?.data.as_ref()?;
        self.observe(data, standalone)
    }

    fn wrap(
        self: &Arc<Self>,
        stream: BoxStream<'static, std::result::Result<Sse, SseError>>,
        standalone: bool,
    ) -> BoxStream<'static, std::result::Result<Sse, SseError>> {
        if standalone {
            let observed = Arc::clone(self);
            return stream
                .inspect(move |item| {
                    observed.observe_item(item, true);
                })
                .boxed();
        }
        DrainAfterResponse {
            inner: Some(stream),
            ended: false,
            responded: None,
            ledger: Arc::clone(self),
        }
        .boxed()
    }
}

/// The longest a released POST response stream is read on towards its end.
pub(super) const POST_RESPONSE_DRAIN: Duration = Duration::from_secs(30);

/// A POST response stream that is read to its end even after rmcp lets go.
///
/// rmcp 3.17.1's client, once a POST's SSE stream has carried the final
/// response, drains the rest for at most 50 ms and then drops it
/// (`execute_sse_stream`, `close_on_response`).  The response body ends
/// with the device's END and FIN, which cross the owner, the peer hop and
/// the ingress after the final event's bytes; when they arrive later than
/// 50 ms -- a loaded host, or a rotation freeze landing between the last
/// event and END -- the drop reaches the ingress while the body is still
/// open, and the ingress rightly records the consumer's departure as
/// `HTTP_CANCELLED`.  That is M3-23: a cancellation the consumer did issue,
/// by closing early, in a case that asserts nothing was cancelled.
///
/// So only a stream that has *already carried its final response* is read
/// on after rmcp releases it, bounded by [`POST_RESPONSE_DRAIN`].  A stream
/// released before its response -- the 2026 profile's cancellation, where
/// closing the stream is the cancel -- is dropped at once, exactly as rmcp
/// dropped it.  A stream that never ends is still dropped at the bound, so
/// a hang still reaches the ingress as a departure and still fails the
/// case; and a RESET that arrives while draining still ends the body with
/// its own error, which the ingress records as that error.
struct DrainAfterResponse {
    inner: Option<BoxStream<'static, std::result::Result<Sse, SseError>>>,
    ended: bool,
    /// The call whose final response this stream carried, once it has.
    /// Whoever polls this stream is the only one to see its items, so it
    /// observes them itself.
    responded: Option<String>,
    ledger: Arc<WireLedger>,
}

impl futures_util::Stream for DrainAfterResponse {
    type Item = std::result::Result<Sse, SseError>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        let polled = inner.poll_next_unpin(cx);
        match &polled {
            std::task::Poll::Ready(None) => self.ended = true,
            std::task::Poll::Ready(Some(item)) => {
                if let Some(key) = self.ledger.observe_item(item, false) {
                    self.responded = Some(key);
                }
            }
            std::task::Poll::Pending => {}
        }
        polled
    }
}

impl Drop for DrainAfterResponse {
    fn drop(&mut self) {
        let ended = self.ended;
        let Some(key) = self.responded.take().filter(|_| !ended) else {
            return;
        };
        let (Some(mut inner), Ok(runtime)) =
            (self.inner.take(), tokio::runtime::Handle::try_current())
        else {
            return;
        };
        self.ledger.record(WireEvent::Drained { key });
        let ledger = Arc::clone(&self.ledger);
        let done = CancellationToken::new();
        let finished = done.clone().drop_guard();
        let drain = runtime.spawn(async move {
            // Dropped, and so signalled, when this task ends: at the
            // stream's end, at the bound, or when teardown aborts it.
            let _finished = finished;
            let _ = timeout(POST_RESPONSE_DRAIN, async {
                while let Some(item) = inner.next().await {
                    ledger.observe_item(&item, false);
                }
            })
            .await;
        });
        // Held by the ledger so the case's teardown joins it, or aborts it at
        // a bound, instead of leaving it running into the next case.
        self.ledger.drains.push(DrainTask {
            abort: drain.abort_handle(),
            done,
            joined: AtomicBool::new(false),
        });
    }
}

/// rmcp's Unix-socket client with a payload-free ledger.
#[derive(Clone)]
pub(super) struct CountingHttpClient {
    inner: UnixSocketHttpClient,
    ledger: Arc<WireLedger>,
    freeze: Arc<FreezeWatch>,
}

impl CountingHttpClient {
    pub fn new(
        inner: UnixSocketHttpClient,
        ledger: Arc<WireLedger>,
        freeze: Arc<FreezeWatch>,
    ) -> Self {
        Self {
            inner,
            ledger,
            freeze,
        }
    }

    fn observe_post(
        &self,
        result: std::result::Result<
            StreamableHttpPostResponse,
            StreamableHttpError<rmcp::transport::common::unix_socket::UnixSocketError>,
        >,
    ) -> std::result::Result<
        StreamableHttpPostResponse,
        StreamableHttpError<rmcp::transport::common::unix_socket::UnixSocketError>,
    > {
        match result {
            Ok(StreamableHttpPostResponse::Json(message, session)) => {
                if session.is_some() {
                    self.ledger.record(WireEvent::SessionHeader);
                }
                if let Ok(text) = serde_json::to_string(&message) {
                    self.ledger.observe(&text, false);
                }
                Ok(StreamableHttpPostResponse::Json(message, session))
            }
            Ok(StreamableHttpPostResponse::Sse(stream, session)) => {
                if session.is_some() {
                    self.ledger.record(WireEvent::SessionHeader);
                }
                Ok(StreamableHttpPostResponse::Sse(
                    self.ledger.wrap(stream, false),
                    session,
                ))
            }
            Ok(other) => Ok(other),
            Err(error) => {
                if record_session_expired(&self.ledger, &error) {
                    return Err(error);
                }
                let summary = error.to_string().chars().take(200).collect::<String>();
                self.ledger.record(WireEvent::PostFailure { summary });
                Err(error)
            }
        }
    }
}

impl StreamableHttpClient for CountingHttpClient {
    type Error = rmcp::transport::common::unix_socket::UnixSocketError;

    async fn post_message(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> std::result::Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        self.post_message_with_max_sse_event_size(
            uri,
            message,
            session_id,
            auth_header,
            custom_headers,
            MAX_SSE_EVENT_BYTES,
        )
        .await
    }

    async fn post_message_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        max_sse_event_size: usize,
    ) -> std::result::Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        self.ledger.note_post(&message);
        let mut retries = 0;
        loop {
            let result = self
                .inner
                .post_message_with_max_sse_event_size(
                    Arc::clone(&uri),
                    message.clone(),
                    session_id.clone(),
                    auth_header.clone(),
                    custom_headers.clone(),
                    max_sse_event_size,
                )
                .await;
            // The relay names the scheduled freeze itself (M3-15), so the
            // resend no longer waits on this gate's own freeze watch.  Any
            // other refusal, including the owner-not-ready fault body, is
            // returned to its call.
            if let Err(error) = &result
                && let Some(delay) = not_dispatched_retry_after(error)
            {
                let resend = retries < NOT_DISPATCHED_RETRIES;
                self.ledger
                    .record(WireEvent::NotDispatchedRefusal { resent: resend });
                if resend {
                    retries += 1;
                    sleep(delay).await;
                    continue;
                }
            }
            return self.observe_post(result);
        }
    }

    async fn delete_session(
        &self,
        uri: Arc<str>,
        session_id: Arc<str>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> std::result::Result<(), StreamableHttpError<Self::Error>> {
        self.ledger.record(WireEvent::Delete);
        self.inner
            .delete_session(uri, session_id, auth_header, custom_headers)
            .await
    }

    async fn get_stream(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> std::result::Result<
        BoxStream<'static, std::result::Result<Sse, SseError>>,
        StreamableHttpError<Self::Error>,
    > {
        self.get_stream_with_max_sse_event_size(
            uri,
            session_id,
            last_event_id,
            auth_header,
            custom_headers,
            MAX_SSE_EVENT_BYTES,
        )
        .await
    }

    async fn get_stream_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        max_sse_event_size: usize,
    ) -> std::result::Result<
        BoxStream<'static, std::result::Result<Sse, SseError>>,
        StreamableHttpError<Self::Error>,
    > {
        let standalone = session_id.is_some();
        if !standalone {
            self.ledger.record(WireEvent::ResumeAttempt);
        }
        let mut retries = 0;
        let result = loop {
            let result = self
                .inner
                .get_stream_with_max_sse_event_size(
                    Arc::clone(&uri),
                    session_id.clone(),
                    last_event_id.clone(),
                    auth_header.clone(),
                    custom_headers.clone(),
                    max_sse_event_size,
                )
                .await;
            // A GET refusal carries no body to inspect; a standalone stream
            // dispatches nothing, so a 503 is resent within the same bound
            // while the owner is frozen.
            let refused = standalone
                && matches!(
                    &result,
                    Err(StreamableHttpError::UnexpectedServerResponse(text))
                        if text.as_ref() == "get_stream returned 503 Service Unavailable"
                );
            if refused {
                let coincides = self.freeze.coincides();
                let cause = (!coincides).then(|| self.freeze.unexplained());
                self.ledger
                    .record(WireEvent::StandaloneRefusal { unexplained: cause });
                if coincides && retries < NOT_DISPATCHED_RETRIES {
                    retries += 1;
                    sleep(Duration::from_millis(MIN_RETRY_HINT_MS)).await;
                    continue;
                }
            }
            break result;
        };
        match result {
            Ok(stream) => {
                if standalone {
                    self.ledger.record(WireEvent::StandaloneOpened);
                }
                Ok(self.ledger.wrap(stream, standalone))
            }
            Err(error) => {
                if standalone {
                    self.ledger.record(WireEvent::StandaloneRefused);
                }
                // The legacy client can learn that its session expired from
                // the standalone GET before it ever posts again.  Count that
                // typed response just like the POST 404 path so recovery
                // evidence describes the wire event that caused
                // re-initialization.
                record_session_expired(&self.ledger, &error);
                Err(error)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Client handler.

#[derive(Default)]
struct HandlerState {
    progress: AppendLog<(f64, Option<String>)>,
    logs: AppendLog<serde_json::Value>,
    server_request_ids: AppendLog<String>,
    elicitation_request_ids: AppendLog<String>,
    root_request_ids: AppendLog<String>,
    // Only counts and a mismatch bit. Never retain arbitrary resource URIs.
    resource_updates: AtomicU64,
    unexpected_resource: AtomicBool,
    changed: Notify,
}

/// The gate's rmcp client handler: records progress and log notifications.
#[derive(Clone, Default)]
pub(super) struct GateClient {
    state: Arc<HandlerState>,
    protocol: Option<ProtocolVersion>,
}

impl std::fmt::Debug for GateClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("GateClient").finish_non_exhaustive()
    }
}

impl GateClient {
    pub fn legacy() -> Self {
        Self {
            protocol: Some(ProtocolVersion::V_2025_11_25),
            ..Self::default()
        }
    }

    pub fn progress(&self) -> Vec<(f64, Option<String>)> {
        self.state.progress.snapshot()
    }

    pub fn logs(&self) -> Vec<serde_json::Value> {
        self.state.logs.snapshot()
    }

    pub fn server_request_ids(&self) -> Vec<String> {
        self.state.server_request_ids.snapshot()
    }

    pub fn elicitation_request_ids(&self) -> Vec<String> {
        self.state.elicitation_request_ids.snapshot()
    }

    pub fn root_request_ids(&self) -> Vec<String> {
        self.state.root_request_ids.snapshot()
    }

    pub fn resource_updates(&self) -> u64 {
        self.state.resource_updates.load(Ordering::Acquire)
    }

    pub fn exact_resource_update(&self) -> bool {
        self.resource_updates() == 1 && !self.state.unexpected_resource.load(Ordering::Acquire)
    }

    /// Wait, bounded, until `ready` holds for the recorded notifications.
    pub async fn wait_for(&self, bound: Duration, ready: impl Fn(&Self) -> bool) -> bool {
        timeout(bound, async {
            loop {
                let changed = self.state.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if ready(self) {
                    return;
                }
                changed.await;
            }
        })
        .await
        .is_ok()
    }
}

impl ClientHandler for GateClient {
    fn get_info(&self) -> rmcp::model::ClientConfig {
        let mut info = rmcp::model::ClientConfig::default();
        if let Some(protocol) = &self.protocol {
            info = info.with_protocol_version(protocol.clone());
        }
        // rmcp also checks this capability before dispatching an embedded
        // 2026 form input. Only 2025 permits standalone server requests.
        info.capabilities.elicitation =
            Some(ElicitationCapability::new().with_form(FormElicitationCapability::new()));
        if self.protocol.as_ref() == Some(&ProtocolVersion::V_2025_11_25) {
            #[allow(deprecated)]
            {
                info.capabilities.sampling = Some(Default::default());
            }
        }
        info
    }

    #[allow(deprecated)]
    async fn create_message(
        &self,
        params: rmcp::model::CreateMessageRequestParams,
        context: rmcp::service::RequestContext<RoleClient>,
    ) -> std::result::Result<rmcp::model::CreateMessageResult, rmcp::ErrorData> {
        let request_id = serde_json::to_string(&context.id).unwrap_or_default();
        let label = params
            .system_prompt
            .as_deref()
            .and_then(|prompt| prompt.strip_prefix("synthetic:"))
            .unwrap_or("missing");
        self.state.server_request_ids.push(request_id);
        self.state.changed.notify_waiters();
        Ok(rmcp::model::CreateMessageResult::new(
            rmcp::model::SamplingMessage::assistant_text(format!("answer:{label}")),
            format!("synthetic-model:{label}"),
        ))
    }

    // The pinned SDK supports a roots/list input in a multi-round request.
    // This synthetic URI never names or probes a real directory.
    #[allow(deprecated)]
    async fn list_roots(
        &self,
        context: rmcp::service::RequestContext<RoleClient>,
    ) -> std::result::Result<rmcp::model::ListRootsResult, rmcp::ErrorData> {
        self.state
            .root_request_ids
            .push(serde_json::to_string(&context.id).unwrap_or_default());
        Ok(rmcp::model::ListRootsResult::new(vec![
            rmcp::model::Root::new("file:///synthetic-mcp-root"),
        ]))
    }

    async fn create_elicitation(
        &self,
        params: ElicitRequestParams,
        context: rmcp::service::RequestContext<RoleClient>,
    ) -> std::result::Result<ElicitResult, rmcp::ErrorData> {
        let ElicitRequestParams::FormElicitationParams { message, .. } = params else {
            return Err(rmcp::ErrorData::invalid_params(
                "fixture client supports only form elicitation",
                None,
            ));
        };
        let Some(label) = message.strip_prefix("synthetic:") else {
            return Err(rmcp::ErrorData::invalid_params(
                "fixture elicitation message is not synthetic",
                None,
            ));
        };
        self.state
            .elicitation_request_ids
            .push(serde_json::to_string(&context.id).unwrap_or_default());
        self.state.changed.notify_waiters();
        Ok(
            ElicitResult::new(ElicitationAction::Accept).with_content(serde_json::json!({
                "label": label,
                "answer": format!("synthetic-answer:{label}"),
            })),
        )
    }

    async fn on_resource_updated(
        &self,
        params: rmcp::model::ResourceUpdatedNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        if params.uri != tunnel_mcp_fixture::RESOURCE_TEXT_URI {
            self.state
                .unexpected_resource
                .store(true, Ordering::Release);
        }
        self.state.resource_updates.fetch_add(1, Ordering::AcqRel);
        self.state.changed.notify_waiters();
    }

    async fn on_progress(
        &self,
        params: ProgressNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        self.state.progress.push((params.progress, params.message));
        self.state.changed.notify_waiters();
    }

    #[allow(deprecated)]
    async fn on_logging_message(
        &self,
        params: rmcp::model::LoggingMessageNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        self.state.logs.push(params.data);
        self.state.changed.notify_waiters();
    }
}

// ---------------------------------------------------------------------------
// Fixture processes.

/// The built `tunnel-mcp-fixture` binary: `TUNNEL_MCP_FIXTURE_BIN`, or next
/// to this executable.
pub(crate) fn fixture_binary_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("TUNNEL_MCP_FIXTURE_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(HarnessError::Process(
            "TUNNEL_MCP_FIXTURE_BIN does not point to a file".into(),
        ));
    }
    crate::process::built_binary_path("tunnel-mcp-fixture")
        .and_then(|path| path.canonicalize().map_err(HarnessError::Io))
        .map_err(|error| {
            HarnessError::Process(format!(
                "built tunnel-mcp-fixture binary is unavailable; run `cargo build --locked -p tunnel-mcp-fixture`: {error}"
            ))
        })
}

/// Whether a process with `pid` still exists (a zombie counts).
pub(crate) fn process_exists(pid: u32) -> bool {
    i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .is_some_and(|pid| rustix::process::test_kill_process(pid).is_ok())
}

/// Wait, bounded, until `pid` no longer exists.
pub(super) async fn wait_process_gone(pid: u32, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        if !process_exists(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        sleep(POLL).await;
    }
}

/// Wait, bounded, for a file to exist.
pub(crate) async fn wait_file(path: &Path, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        if path.exists() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        sleep(POLL).await;
    }
}

/// Wait, bounded, for a pid file and parse it.
pub(super) async fn wait_pid_file(path: &Path, bound: Duration) -> Option<u32> {
    if !wait_file(path, bound).await {
        return None;
    }
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Count lines equal to `needle`.
pub(crate) fn count_lines(path: &Path, needle: &str) -> u64 {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| *line == needle)
        .count() as u64
}

/// The synthetic rmcp Streamable HTTP server process.
pub(crate) struct HttpBackend {
    binary: PathBuf,
    pub marker_dir: PathBuf,
    legacy: bool,
    pub address: SocketAddr,
    child: Option<tokio::process::Child>,
    pub starts: u64,
    /// Every backend process ID this backend started.
    pub pids: Vec<u32>,
}

impl HttpBackend {
    pub async fn start(binary: &Path, marker_dir: &Path, legacy: bool) -> Result<Self> {
        let mut backend = Self {
            binary: binary.to_owned(),
            marker_dir: marker_dir.to_owned(),
            legacy,
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            child: None,
            starts: 0,
            pids: Vec::new(),
        };
        backend.spawn(0).await?;
        Ok(backend)
    }

    async fn spawn(&mut self, port: u16) -> Result<()> {
        let address_file = self.marker_dir.join("backend-address");
        let _ = std::fs::remove_file(&address_file);
        let child = tokio::process::Command::new(&self.binary)
            .arg("http")
            .arg(&self.marker_dir)
            .arg(port.to_string())
            .arg(if self.legacy { "legacy" } else { "stateless" })
            .arg(&address_file)
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(io_during(
                "spawn the synthetic MCP HTTP backend (tunnel-mcp-fixture binary)",
            ))?;
        if let Some(pid) = child.id() {
            self.pids.push(pid);
        }
        self.child = Some(child);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Ok(text) = std::fs::read_to_string(&address_file)
                && let Ok(address) = text.trim().parse::<SocketAddr>()
            {
                self.address = address;
                self.starts += 1;
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(HarnessError::Timeout(
                    "the synthetic MCP HTTP backend did not publish its address".into(),
                ));
            }
            sleep(POLL).await;
        }
    }

    /// Check the process handle itself. The recorded start count alone
    /// cannot distinguish a live fixture from one that exited during a case.
    pub(crate) fn original_process_is_live(&mut self) -> Result<bool> {
        let (Some(child), [pid]) = (self.child.as_mut(), self.pids.as_slice()) else {
            return Ok(false);
        };
        Ok(self.starts == 1
            && child.id() == Some(*pid)
            && child.try_wait().map_err(HarnessError::Io)?.is_none())
    }

    /// Wait, bounded, for the backend process to exit.
    pub async fn wait_exit(&mut self, bound: Duration) -> bool {
        let Some(child) = self.child.as_mut() else {
            return true;
        };
        timeout(bound, child.wait()).await.is_ok()
    }

    /// Start a fresh backend process on the same port.
    pub async fn restart(&mut self) -> Result<()> {
        self.stop().await;
        self.spawn(self.address.port()).await
    }

    pub async fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let _ = timeout(Duration::from_secs(10), child.wait()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_client_profiles_can_answer_form_inputs_but_neither_accepts_urls() {
        for client in [GateClient::default(), GateClient::legacy()] {
            let form = client
                .get_info()
                .capabilities
                .elicitation
                .expect("form inputs");
            assert!(form.supports_form());
            assert!(!form.supports_url());
        }
    }

    /// M3-36: each I/O site of the `crash` case names itself.
    #[tokio::test]
    async fn crash_case_io_errors_name_their_operation() {
        let missing = tempfile::tempdir().expect("tempdir");
        let marker = missing.path().join("gone").join("release-x");
        let error = std::fs::write(&marker, b"release")
            .map_err(io_during(
                "write a release marker in the combination's marker directory",
            ))
            .expect_err("the marker directory does not exist");
        let text = error.to_string();
        assert!(
            text.contains("write a release marker") && text.contains("os error 2"),
            "{text}"
        );
        assert!(
            !text.contains(missing.path().to_str().expect("utf-8")),
            "no path: {text}"
        );

        let mut backend = HttpBackend {
            binary: missing.path().join("no-such-fixture"),
            marker_dir: missing.path().to_owned(),
            legacy: true,
            address: "127.0.0.1:0".parse().expect("address"),
            child: None,
            starts: 0,
            pids: Vec::new(),
        };
        let error = backend
            .spawn(0)
            .await
            .expect_err("the binary does not exist");
        assert!(
            error
                .to_string()
                .contains("spawn the synthetic MCP HTTP backend"),
            "{error}"
        );
    }

    fn event(data: &str) -> std::result::Result<Sse, SseError> {
        Ok(Sse {
            data: Some(data.to_owned()),
            ..Sse::default()
        })
    }

    /// A POST stream of `head` events whose remainder, after them, is one
    /// event that is delivered only once `release` is notified and then the
    /// end, which sets `reached_end`.  Dropping the returned stream drops the
    /// remainder.
    fn post_stream(
        head: Vec<std::result::Result<Sse, SseError>>,
        release: Arc<Notify>,
        reached_end: Arc<AtomicBool>,
    ) -> BoxStream<'static, std::result::Result<Sse, SseError>> {
        let tail = futures_util::stream::once(async move {
            release.notified().await;
            event(r#"{"jsonrpc":"2.0","method":"notifications/message","params":{}}"#)
        })
        .chain(
            futures_util::stream::once(async move {
                reached_end.store(true, Ordering::SeqCst);
                None
            })
            .filter_map(|item| async move { item }),
        );
        futures_util::stream::iter(head).chain(tail).boxed()
    }

    /// M3-23: a POST stream rmcp releases after its final response is read
    /// on to its end, so the ingress sees END rather than a departure.
    #[tokio::test]
    async fn a_stream_released_after_its_response_is_read_to_its_end() {
        let ledger = Arc::new(WireLedger::default());
        let release = Arc::new(Notify::new());
        let reached_end = Arc::new(AtomicBool::new(false));
        let mut stream = ledger.wrap(
            post_stream(
                vec![event(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#)],
                Arc::clone(&release),
                Arc::clone(&reached_end),
            ),
            false,
        );
        assert!(stream.next().await.is_some(), "the final response");
        // rmcp lets go here, before the body has ended.
        drop(stream);
        assert_eq!(ledger.counts().post_streams_drained_after_response, 1);
        release.notify_one();
        timeout(Duration::from_secs(5), async {
            while !reached_end.load(Ordering::SeqCst) {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the released stream is read to its end");
    }

    /// A stream released before any response -- the 2026 profile's
    /// cancellation, where closing the stream is the cancel -- is dropped at
    /// once, exactly as rmcp dropped it.
    #[tokio::test]
    async fn a_stream_released_before_its_response_is_dropped_at_once() {
        let ledger = Arc::new(WireLedger::default());
        let release = Arc::new(Notify::new());
        let reached_end = Arc::new(AtomicBool::new(false));
        let mut stream = ledger.wrap(
            post_stream(
                vec![event(
                    r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":1}}"#,
                )],
                Arc::clone(&release),
                Arc::clone(&reached_end),
            ),
            false,
        );
        assert!(
            stream.next().await.is_some(),
            "a notification, not a response"
        );
        drop(stream);
        assert_eq!(ledger.counts().post_streams_drained_after_response, 0);
        // Nothing holds the remainder: releasing it reaches no reader.
        release.notify_one();
        sleep(Duration::from_millis(100)).await;
        assert!(!reached_end.load(Ordering::SeqCst));
        // A standalone stream is never drained either.
        let mut standalone = ledger.wrap(
            post_stream(
                vec![event(r#"{"jsonrpc":"2.0","id":2,"result":{}}"#)],
                Arc::new(Notify::new()),
                Arc::new(AtomicBool::new(false)),
            ),
            true,
        );
        assert!(standalone.next().await.is_some());
        drop(standalone);
        assert_eq!(ledger.counts().post_streams_drained_after_response, 0);
    }

    #[test]
    fn a_refusal_coincides_only_with_a_recent_or_current_freeze() {
        let watch = FreezeWatch::default();
        // Nothing observed yet: a refusal cannot be attributed to a freeze.
        assert!(!watch.coincides());
        watch.record("active", 3);
        assert!(!watch.coincides());
        for phase in FROZEN_PHASES {
            let watch = FreezeWatch::default();
            watch.record(phase, 3);
            assert!(watch.coincides(), "{phase}");
        }
        let watch = FreezeWatch::default();
        watch.record("quiescing", 3);
        assert!(watch.coincides());
        // Still inside the coincidence window after the freeze ends.
        watch.record("active", 4);
        assert!(watch.coincides());
    }

    #[test]
    fn session_expiry_is_counted_for_post_or_get_errors() {
        let ledger = WireLedger::default();
        let error = StreamableHttpError::<std::io::Error>::SessionExpired;
        assert!(record_session_expired(&ledger, &error));
        assert_eq!(ledger.counts().session_expired, 1);

        let other = StreamableHttpError::<std::io::Error>::UnexpectedServerResponse(
            std::borrow::Cow::Borrowed("404"),
        );
        assert!(!record_session_expired(&ledger, &other));
        assert_eq!(ledger.counts().session_expired, 1);
    }

    #[test]
    fn an_unexplained_refusal_names_the_connector_state() {
        let watch = FreezeWatch::default();
        watch.record("active", 7);
        let unexplained = watch.unexplained();
        assert!(unexplained.contains("phase=\"active\""), "{unexplained}");
        assert!(
            unexplained.contains("rotations_completed=7"),
            "{unexplained}"
        );
        // No freeze has been seen at all, so there is no age to report.
        assert!(
            unexplained.contains("ms_since_last_freeze=None"),
            "{unexplained}"
        );
    }

    #[test]
    fn the_resend_cap_covers_the_rotation_handshake_budget() {
        let handshake_ms = super::super::MCP_GATE_ROTATION.handshake_timeout_seconds * 1_000;
        assert_eq!(
            NOT_DISPATCHED_RETRIES,
            handshake_ms.div_ceil(MIN_RETRY_HINT_MS) + RETRY_MARGIN
        );
        // Every resend waits at least the smallest hint, so the cap spans
        // the whole handshake budget with the margin to spare.
        assert!(NOT_DISPATCHED_RETRIES * MIN_RETRY_HINT_MS > handshake_ms);
        assert_eq!(NOT_DISPATCHED_RETRIES, 12);
    }

    #[test]
    fn only_the_rotation_freeze_503_carries_a_retry_hint() {
        let refusal = |body: &str| {
            StreamableHttpError::UnexpectedServerResponse(std::borrow::Cow::Owned(format!(
                "HTTP 503 Service Unavailable: {body}"
            )))
        };
        let body =
            |code: &str, execution: &str, message: &str, retryable: bool, hint: Option<u64>| {
                let mut value = serde_json::json!({
                    "code": code,
                    "execution": execution,
                    "message": message,
                    "retryable": retryable,
                });
                if let Some(hint) = hint {
                    value["retry_after_ms"] = hint.into();
                }
                value.to_string()
            };
        const FREEZE_MESSAGE: &str =
            "device data rotation is in progress; retry after the bounded hint";
        let rotation_freeze = |hint: u64| {
            body(
                ROTATION_FREEZE_CODE,
                "not_dispatched",
                FREEZE_MESSAGE,
                true,
                Some(hint),
            )
        };
        assert_eq!(
            not_dispatched_retry_after(&refusal(&rotation_freeze(250))),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            not_dispatched_retry_after(&refusal(&rotation_freeze(1))),
            Some(Duration::from_millis(1))
        );
        // The owner-not-ready body now answers only fault states (M3-15), so
        // it is no longer resent; nor is the empty-pin-set refusal (M7-C83),
        // a freeze body with a hint above the relay's clamp or none, an
        // unknown outcome, or `retryable: false`.
        let owner_not_ready = body(
            "PEER_UNAVAILABLE",
            "not_dispatched",
            OWNER_NOT_READY_MESSAGE,
            true,
            Some(250),
        );
        let empty_pin_set = body(
            "PEER_UNAVAILABLE",
            "not_dispatched",
            "no approved peer trust evidence is published; retry after the bounded hint",
            true,
            Some(5_000),
        );
        for refused in [
            owner_not_ready.clone(),
            empty_pin_set,
            rotation_freeze(251),
            rotation_freeze(0),
            body(
                ROTATION_FREEZE_CODE,
                "not_dispatched",
                FREEZE_MESSAGE,
                true,
                None,
            ),
            body(
                ROTATION_FREEZE_CODE,
                "unknown",
                FREEZE_MESSAGE,
                true,
                Some(250),
            ),
            body(
                ROTATION_FREEZE_CODE,
                "not_dispatched",
                FREEZE_MESSAGE,
                false,
                Some(250),
            ),
        ] {
            assert_eq!(
                not_dispatched_retry_after(&refusal(&refused)),
                None,
                "{refused}"
            );
        }
        assert_eq!(
            not_dispatched_retry_after(&StreamableHttpError::UnexpectedServerResponse(
                std::borrow::Cow::Owned(format!("HTTP 502 Bad Gateway: {}", rotation_freeze(250)))
            )),
            None
        );
    }
}
