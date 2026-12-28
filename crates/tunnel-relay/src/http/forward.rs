//! `http-forward/1` over the real relay path (implementation gate 3 of
//! docs/http-forwarding.md).
//!
//! ```text
//! consumer ─HTTP─▶ ingress Axum route ─bridge `forward`─▶ handoff
//!     ─▶ peer HTTP/3 hop (credited) ─▶ owner handoff ─▶ owner actor stream
//!     ─▶ device data WebSocket ─▶ connector `serve` ─▶ in-process handler
//! ```
//!
//! * The public route verifies the consumer's bearer token and grant for the
//!   `http-forward` export exactly as the echo routes do, then removes
//!   `authorization` and `cookie` before the head is normalized.  Every
//!   other credential, forwarded-identity or `x-agent-tunnel-*` field still
//!   fails closed in the codec.  The raw token reaches only the owner, inside
//!   the authenticated peer envelope, for independent verification.
//! * An owner-local ingress drives the owner actor stream directly
//!   ([`ActorWriter`] / [`ActorReader`]).  A non-owner ingress opens the
//!   existing `/internal/v1/streams` peer route with the HTTP grant scope and
//!   carries tunnel DATA/FIN/RESET inside `ConsumerChunk` records.  That hop
//!   has its own byte and record credit ([`PEER_HOP_WINDOW_BYTES`],
//!   [`PEER_HOP_WINDOW_RECORDS`]): a sender never has more encoded bytes in
//!   flight than the receiver has consumed plus the window, and each side
//!   reads continuously, so CREDIT and RESET are never stuck behind a slow
//!   body.
//! * The owner relays the peer hop and its actor stream through two
//!   handoffs.  It assigns every tunnel sequence and applies credit, and it
//!   re-validates both record directions against its own copy of the export
//!   profile before forwarding a chunk ([`owner_relay`]); the ingress and the
//!   device validate independently.
//! * Gate 4: a public request whose head fails normalization is refused
//!   before any route, peer stream or tunnel stream is opened; the owner
//!   relays its rotation freeze to the ingress over the hop (`PAUSE`), so
//!   both bridge adapters' progress budgets pause for exactly that freeze;
//!   and every HTTP hop to one peer shares a per-direction aggregate byte
//!   bound ([`aggregate`]).
//! * A RESET carries the protocol's registered reason code.  The device's
//!   bounded `RESULT_STATUS` detail is correlated on the owner and carried to
//!   the ingress in the peer RESET record, so the ingress gateway status and
//!   execution knowledge match the device's authoritative record.

use std::borrow::Cow;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::time::Instant;

use bytes::Bytes;
use futures_util::{FutureExt as _, future::Either};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tunnel_http_bridge::{
    Addressed, BodyZstdAnswer, BridgeConfig, CarrierClosed, CarrierEvent, CarrierReader,
    CarrierWriter, ChannelBody, ExchangeReport, Execution, FrameSender, GatewayError,
    HANDOFF_CAPACITY, InboundEnd, Origin, OutboundEnd, Outcome, PauseController, PauseSignal,
    PendingHead, PlainBodies, Profile, QueueStats, ResetDetail, ResetNotifier, ResetSignal,
    SignaledReset, begin_normalized, channel, detail_from_reason, detail_from_status,
    gateway_status, normalize::IngressRequest, pump_inbound, pump_outbound, rejection_response,
    reset_reason_for, reset_signal_pair,
};
use tunnel_http_forward::HttpErrorCode;
use tunnel_protocol::{ResultDetail, reset_reason};

use tunnel_http_forward::proxy;

use super::exit_load::{Behind, CallWatch};
use super::exit_node_group::{Ask, Choice, GroupRead, Named, Prefetched, Selection, identify};
use super::exit_wait::{ExitWait, Target, WaitOutcome};
use super::waiting::WaitRefusal;
use super::*;
use crate::actor::{
    HttpDispatch, HttpOpening, HttpPeerReset, HttpRead, HttpRoute, HttpStreamRegistration,
};
use crate::body_zstd::{AskBodyZstd, HopOutcome, RefusedCall, exchange_label, log_refused_call};
use crate::http_forward_diagnostics::{
    HopBytePair, HopLivePair, HttpExchangeRecord, HttpForwardDiagnostics,
};
use crate::peer_runtime::{ForwardHints, OwnerReadAt, PeerBodyZstd, PeerExchange};

mod aggregate;
pub(crate) mod authorization;
mod connect;
mod hold;
mod open_retry;
mod owner_relay;
mod rewind;
mod websocket;

use aggregate::EarlyRoom;
pub use aggregate::HOP_AGGREGATE_BYTES;
pub(crate) use aggregate::{HopAggregate, HopAggregates};
pub(crate) use connect::Places;
pub use hold::{HttpRelayHoldPoint, HttpRelayInterposer};
use open_retry::{
    Held, OpenRefusal, Opened, OpenedRemote, Refused, RemoteHop, RequestStart, Retry,
    UnansweredHop, open_exchange,
};
use owner_relay::{OwnerRequestWriter, OwnerResponseWriter, OwnerVerdict};

/// The peer hop's per-direction window, in encoded record bytes: three
/// maximum records, inside the 256 KiB per-stream peer budget.
pub const PEER_HOP_WINDOW_BYTES: usize = 196_608;
/// The peer hop's per-direction window, in records.
pub const PEER_HOP_WINDOW_RECORDS: usize = 64;
/// How long a reader waits for the device's `RESULT_STATUS` after its RESET
/// arrived first on the other socket.
pub(crate) const RESULT_STATUS_GRACE: Duration = Duration::from_millis(500);
/// How long the other direction may keep draining after one direction of a
/// relayed exchange reset or lost its carrier.
const RELAY_TERMINAL_GRACE: Duration = Duration::from_secs(2);
/// The eight-byte peer record prefix charged with each hop record.
const PEER_PREFIX_LEN: usize = 8;
const MAX_HOP_DATA: usize = MAX_CONSUMER_PEER_BODY - 1;

const TAG_DATA: u8 = 1;
const TAG_FIN: u8 = 2;
const TAG_RESET: u8 = 3;
const TAG_CREDIT: u8 = 4;
const TAG_PAUSE: u8 = 5;
/// The owner's connector refused the stream's OPEN (task row M6-C213).
const TAG_REFUSED: u8 = 6;

/// The consumer-facing refusal codes a `TAG_REFUSED` hop record can carry,
/// by index: exactly the codes `connector_open_refusal_code` publishes.  An
/// index outside this table does not decode, and the receiving relay treats
/// the hop as lost, which answers its consumer `unknown` as before M6-C213.
///
/// The last one goes only to an ingress that said it reopens such a call. Any
/// other gets the `DEVICE_REJECTED` that it knows (task row WAIT-05).
const HOP_REFUSAL_CODES: [&str; 4] = [
    crate::actor::ROTATION_FREEZE_ECHO_CODE,
    "RESOURCE_EXHAUSTED",
    "DEVICE_REJECTED",
    crate::actor::OFFER_EXPIRED_CODE,
];

/// One `http-forward/1` application profile a relay can serve: the
/// profile's policies and the bridge limits.
#[derive(Clone)]
pub struct HttpForwardExport {
    pub profile: Arc<Profile>,
    pub config: BridgeConfig,
    /// Set only when selected from [`HttpForwardExports`] that carry a
    /// fixture interposer.
    interposer: Option<Arc<dyn HttpRelayInterposer>>,
    /// The service opted in to compressed bodies. Only
    /// [`HttpForwardExports::select`] sets it, for `http-proxy-v1`.
    body_zstd: bool,
}

impl HttpForwardExport {
    #[must_use]
    pub fn new(profile: Arc<Profile>, config: BridgeConfig) -> Self {
        Self {
            profile,
            config,
            interposer: None,
            body_zstd: false,
        }
    }

    /// Whether a fixture interposer is attached (test evidence only).
    #[must_use]
    pub fn has_interposer(&self) -> bool {
        self.interposer.is_some()
    }
}

impl core::fmt::Debug for HttpForwardExport {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HttpForwardExport")
            .field("config", &self.config)
            .field("interposer", &self.interposer.is_some())
            .field("body_zstd", &self.body_zstd)
            .finish_non_exhaustive()
    }
}

/// The catalog service capability naming a service's `http-forward/1`
/// profile: `{"http_forward_profile": "mcp-2026-07-28"}`.  The capability is
/// part of the Redis service record, written by the operator's catalog
/// provisioning, never by a consumer.
pub const HTTP_FORWARD_PROFILE_CAPABILITY: &str = "http_forward_profile";

/// The longest profile identifier.
pub const MAX_PROFILE_ID_LEN: usize = 64;

/// The profiles a relay serves, keyed by profile identifier (gate 5).
///
/// Every public request and every owner-side peer stream selects its profile
/// from the resolved catalog service record's
/// [`HTTP_FORWARD_PROFILE_CAPABILITY`].  A service without the capability,
/// or naming a profile this relay does not serve, is refused as not found
/// before its head is normalized, a route is resolved or any stream opens.
#[derive(Clone, Default)]
pub struct HttpForwardExports {
    exports: std::collections::BTreeMap<String, HttpForwardExport>,
    interposer: Option<Arc<dyn HttpRelayInterposer>>,
    /// M3-11: the public origin protected-resource identifiers are built
    /// from.  Absent, a request's own authority is used.
    public_url: Option<String>,
    /// E1-12: the path prefix an embedding host mounts the relay under.  The
    /// router sees paths with it stripped; resource identifiers need it back.
    mount_prefix: Option<String>,
}

impl core::fmt::Debug for HttpForwardExports {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HttpForwardExports")
            .field("profiles", &self.exports.keys().collect::<Vec<_>>())
            .field("interposer", &self.interposer.is_some())
            .field("public_url", &self.public_url)
            .field("mount_prefix", &self.mount_prefix)
            .finish()
    }
}

impl HttpForwardExports {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Build protected-resource identifiers (task row M3-11) from `url`, an
    /// `https://host[:port]` origin, instead of each request's authority.
    ///
    /// # Errors
    /// Anything but a bare HTTPS origin.
    pub fn with_public_url(mut self, url: &str) -> Result<Self, &'static str> {
        self.public_url = Some(authorization::validate_public_url(url)?);
        Ok(self)
    }

    /// The configured public origin, if any.
    #[must_use]
    pub fn public_url(&self) -> Option<&str> {
        self.public_url.as_deref()
    }

    /// Name resources under `prefix`, the validated path prefix an embedded
    /// relay is mounted under (task row E1-12).
    pub(crate) fn with_mount_prefix(mut self, prefix: &str) -> Self {
        self.mount_prefix = Some(prefix.to_owned());
        self
    }

    /// The path prefix resource identifiers carry; empty at the root.
    pub(crate) fn mount_prefix(&self) -> &str {
        self.mount_prefix.as_deref().unwrap_or("")
    }

    /// Serve `export` for services whose capability names `id`.
    ///
    /// # Errors
    /// An identifier that is empty, longer than [`MAX_PROFILE_ID_LEN`], not
    /// lowercase ASCII letters, digits, `-`, `.` or `_`, or already present.
    pub fn with_profile(
        mut self,
        id: impl Into<String>,
        export: HttpForwardExport,
    ) -> Result<Self, &'static str> {
        let id = id.into();
        if id.is_empty()
            || id.len() > MAX_PROFILE_ID_LEN
            || !id.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'.' | b'_')
            })
        {
            return Err(
                "http-forward profile identifiers are 1..=64 lowercase letters, digits, '-', '.' or '_'",
            );
        }
        if self.exports.contains_key(&id) {
            return Err("an http-forward profile is configured twice");
        }
        self.exports.insert(id, export);
        Ok(self)
    }

    /// Attach a fixture interposer to the owner relay of every profile.
    /// Test infrastructure only: no implementation exists in this crate and
    /// the `serve` binary never calls this.
    #[doc(hidden)]
    #[must_use]
    pub fn with_fixture_interposer(mut self, interposer: Arc<dyn HttpRelayInterposer>) -> Self {
        self.interposer = Some(interposer);
        self
    }

    /// Whether any profile is served.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.exports.is_empty()
    }

    /// The served profile identifiers.
    pub fn profile_ids(&self) -> impl Iterator<Item = &str> {
        self.exports.keys().map(String::as_str)
    }

    /// Whether a fixture interposer is attached.
    #[must_use]
    pub fn has_fixture_interposer(&self) -> bool {
        self.interposer.is_some()
    }

    /// The export for connections, if a service record allows them.  It takes
    /// a CONNECT and nothing else, so what was checked for one never lets an
    /// HTTP request through.
    #[must_use]
    pub fn select_connect(&self, capabilities: &serde_json::Value) -> Option<HttpForwardExport> {
        let export = self
            .select(capabilities)
            .filter(|_| connects(capabilities))?;
        let config = tunnel_http_bridge::websocket::bridge_config(export.config).ok()?;
        Some(HttpForwardExport {
            profile: Arc::new(proxy::connect_policies().ok()?),
            config,
            interposer: export.interposer,
            body_zstd: false,
        })
    }

    /// The export selected by a service record's capabilities, for HTTP
    /// requests.
    #[must_use]
    pub fn select(&self, capabilities: &serde_json::Value) -> Option<HttpForwardExport> {
        let id = capabilities
            .get(HTTP_FORWARD_PROFILE_CAPABILITY)?
            .as_str()?;
        let mut export = self.exports.get(id)?.clone();
        // A remote owner repeats this selection against its own catalog
        // before decoding the peer's request. Never widen the shared profile.
        if id == tunnel_http_forward::proxy::PROFILE_ID {
            if let Some(options) = capabilities.get(crate::provisioning::PROXY_OPTIONS_CAPABILITY) {
                // The record is the operator's, and is refused whole when this
                // relay does not know all of it.
                let mut options: proxy::Options = serde::Deserialize::deserialize(options).ok()?;
                // That takes another grant: see `select_connect`.
                options.connect = false;
                options.validate().ok()?;
                options.widen(Arc::make_mut(&mut export.profile)).ok()?;
                if options.pass_through {
                    export.config =
                        tunnel_http_bridge::websocket::bridge_config(export.config).ok()?;
                }
                if let Some(seconds) = options.timeout_seconds {
                    let deadline = Duration::from_secs(seconds.into());
                    export.config = export.config.with_deadline(deadline).ok()?;
                }
            }
            if forwards_workload(capabilities) {
                proxy::allow_workload_authorization(
                    &mut Arc::make_mut(&mut export.profile).request,
                )
                .ok()?;
            }
        }
        // No other profile can turn this on, whatever its record says: T3
        // Connect bodies, for one, carry whole requests with credentials.
        export.body_zstd = id == tunnel_http_forward::proxy::PROFILE_ID
            && crate::provisioning::allows_body_zstd(capabilities);
        export.interposer = self.interposer.clone();
        Some(export)
    }
}

// ---------------------------------------------------------------------------
// Owner actor carriers.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ActorWriteMode {
    /// M6-C190: preserve the filesystem session's own close code on refusal.
    Filesystem,
    Http,
    LargeProxyUpload,
}

impl ActorWriteMode {
    fn for_request(proxy: bool, declared: Option<u64>) -> Self {
        // Small and open-ended requests keep their existing write boundaries.
        // A size hint here never changes the bridge's body checks or limits.
        if proxy && declared.is_some_and(|len| len > HANDOFF_CAPACITY as u64) {
            Self::LargeProxyUpload
        } else {
            Self::Http
        }
    }
}

/// Writes DATA/FIN/RESET to the owner actor's logical stream.
pub(crate) struct ActorWriter {
    handle: RelayHandle,
    key: SessionKey,
    stream_id: u64,
    operation_id: String,
    /// M6-C190: reset the stream when the actor refuses a write.  Only an
    /// `http-forward/1` exchange does: a filesystem session's close code is
    /// decided by the device's own RESET reason (`AUTHORIZATION_EXPIRED` is
    /// 1008) or the grant timer, and a relay RESET would end its reader with
    /// no code first.
    mode: ActorWriteMode,
}

#[cfg(test)]
impl ActorWriter {
    pub(crate) fn for_large_proxy_upload_test(
        handle: RelayHandle,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
    ) -> Self {
        Self {
            handle,
            key,
            stream_id,
            operation_id,
            mode: ActorWriteMode::LargeProxyUpload,
        }
    }
}

impl CarrierWriter for ActorWriter {
    fn hold_handoff_credit(&self) -> bool {
        self.mode != ActorWriteMode::Filesystem
    }

    fn ready_data_limit(&self) -> usize {
        // The handoff semaphore further limits the total to what the
        // session can admit, including both payload and encoded frame.
        if self.mode == ActorWriteMode::LargeProxyUpload {
            HANDOFF_CAPACITY
        } else {
            0
        }
    }

    async fn data(&mut self, data: Bytes) -> Result<(), CarrierClosed> {
        // The registration creates one non-cloneable writer. Borrow it
        // until admission finishes so a later chunk cannot overtake a wait.
        let handle = &self.handle;
        let key = self.key.clone();
        let stream_id = self.stream_id;
        let operation_id = self.operation_id.clone();
        let reset_on_refusal = self.mode != ActorWriteMode::Filesystem;
        let body = tunnel_http_bridge::carrier::into_payload(data);
        let result = if reset_on_refusal {
            handle
                .write_http_stream(key.clone(), stream_id, operation_id.clone(), body)
                .await
        } else {
            // The filesystem carrier retains its own refusal and close
            // handling. It shares the raw DATA codec with HTTP.
            handle
                .write_echo_stream(key.clone(), stream_id, operation_id.clone(), body)
                .await
                .map(drop)
        };
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                // M6-C190: a closed code only, never the outcome's
                // bytes.
                let code = match error {
                    crate::actor::EchoOutcome::Failure { code, .. } => code,
                    crate::actor::EchoOutcome::Success(_) => "UNEXPECTED_SUCCESS",
                };
                if crate::http_forward_diagnostics::exchange_log_enabled() {
                    tracing::warn!(
                        target: "tunnel_relay::http_forward_exchange",
                        stream_id,
                        code,
                        phase = "http_forward_actor_write_refused",
                    );
                }
                if !reset_on_refusal {
                    return Err(CarrierClosed);
                }
                // M6-C190: a refused chunk leaves the device holding a
                // truncated request it would otherwise wait out for its
                // 10 s record budget or 30 s operation deadline.  Reset
                // the stream so the device stops at once and the
                // consumer is answered now, as an explicit interrupted
                // exchange whose execution stays `unknown` once any of
                // the request may have reached the device.  Nothing is
                // retried.
                let _ = handle
                    .reset_http_stream(
                        key,
                        stream_id,
                        operation_id,
                        reset_reason_for(ResetDetail {
                            code: HttpErrorCode::StreamInterrupted,
                            execution: Execution::Unknown,
                        }),
                    )
                    .await;
                Err(CarrierClosed)
            }
        }
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        let handle = self.handle.clone();
        let key = self.key.clone();
        let stream_id = self.stream_id;
        let operation_id = self.operation_id.clone();
        async move {
            if handle
                .finish_http_stream(key, stream_id, operation_id)
                .await
            {
                Ok(())
            } else {
                Err(CarrierClosed)
            }
        }
    }

    fn reset(&mut self, detail: ResetDetail) -> impl Future<Output = ()> + Send {
        let handle = self.handle.clone();
        let key = self.key.clone();
        let stream_id = self.stream_id;
        let operation_id = self.operation_id.clone();
        async move {
            let _ = handle
                .reset_http_stream(key, stream_id, operation_id, reset_reason_for(detail))
                .await;
        }
    }
}

/// Reads the owner actor's logical stream.
pub(crate) struct ActorReader {
    handle: RelayHandle,
    key: SessionKey,
    stream_id: u64,
    operation_id: String,
    status: watch::Receiver<Option<ResultDetail>>,
    open_refusal: crate::actor::StreamOpenRefusal,
    /// The actor's record of the connector RESET.  A read that finds the
    /// stream already released consults it, so an accepted RESET is never
    /// reported as a carrier loss (task row M8-C14).
    peer_reset: watch::Receiver<Option<HttpPeerReset>>,
    signal: ResetSignal,
    pending: Option<tokio::sync::oneshot::Receiver<HttpRead>>,
    /// The FIN came with the last bytes and is still to be passed on.
    pending_fin: bool,
    pending_reset: Option<u16>,
    /// The protocol reason code of the most recent RESET this reader produced.
    ///
    /// `CarrierEvent::Reset` carries a `ResetDetail`, which is HTTP-shaped and
    /// deliberately narrow: `detail_with_status` folds every reason that is not
    /// cancellation into one `StreamInterrupted`. That is the right vocabulary
    /// for `http-forward/1` and the wrong one for a filesystem session, where
    /// `AUTHORIZATION_EXPIRED` has to become a 1008 close and everything else a
    /// 1011. Keeping the raw code lets the filesystem endpoint make that
    /// distinction without widening `ResetDetail` for a reason only it needs.
    last_reset_reason: Option<u16>,
}

impl ActorReader {
    /// The protocol reason code of the most recent RESET, if there was one.
    pub(crate) const fn last_reset_reason(&self) -> Option<u16> {
        self.last_reset_reason
    }
}

/// The RESET reason a read must report instead of a carrier loss.
///
/// The actor accepts a connector RESET into the stream's state, publishes it
/// on `peer_reset`, and may then release the stream (terminal bookkeeping,
/// FORGET) before this relay's reader or signal task has observed it.  A
/// read of a released stream answers `Closed`, so without this check the
/// RESET the device sent is lost and the exchange ends as a carrier failure
/// (task row M8-C14).
fn reset_behind_close(peer_reset: &watch::Receiver<Option<HttpPeerReset>>) -> Option<u16> {
    peer_reset.borrow().map(|peer| peer.reason)
}

/// The detail of a status that proves no handler ran.
fn not_dispatched(status: &watch::Receiver<Option<ResultDetail>>) -> Option<ResetDetail> {
    status
        .borrow()
        .as_ref()
        .and_then(|detail| detail_from_status(&detail.code, &detail.execution))
        .filter(|detail| detail.execution == Execution::NotDispatched)
}

/// A stream closed without a RESET. Keep the proof that nothing ran, which a
/// plain carrier loss would turn into an unknown outcome (task row M6-C821).
fn closed_event(status: &watch::Receiver<Option<ResultDetail>>) -> CarrierEvent {
    not_dispatched(status).map_or(CarrierEvent::Closed, CarrierEvent::Reset)
}

/// Wait for the connector RESET the actor accepted, or for the stream to be
/// released without one.  A RESET published before the release is always
/// reported, however the two wakeups are ordered (task row M8-C14).
async fn accepted_peer_reset(
    closed: CancellationToken,
    mut peer_reset: watch::Receiver<Option<HttpPeerReset>>,
) -> Option<HttpPeerReset> {
    let observed = tokio::select! {
        biased;
        observed = peer_reset.wait_for(Option::is_some) => observed.ok().and_then(|value| *value),
        () = closed.cancelled() => None,
    };
    observed.or_else(|| *peer_reset.borrow())
}

async fn detail_with_status(
    reason: u16,
    status: &mut watch::Receiver<Option<ResultDetail>>,
    open_refusal: &crate::actor::StreamOpenRefusal,
) -> ResetDetail {
    let current = status.borrow().clone();
    let detail = match current {
        Some(detail) => Some(detail),
        // A refused OPEN has no status: its refusal is the explanation.
        None => tokio::select! {
            biased;
            value = status.wait_for(Option::is_some) => {
                value.ok().and_then(|value| value.clone())
            }
            () = open_refusal.refused() => None,
            () = tokio::time::sleep_until(open_refusal.grace_ends()) => None,
        },
    };
    detail
        .and_then(|detail| detail_from_status(&detail.code, &detail.execution))
        .unwrap_or_else(|| detail_from_reason(reason))
}

impl CarrierReader for ActorReader {
    /// Cancel-safe: an outstanding actor read and a RESET still waiting for
    /// its `RESULT_STATUS` are kept across calls, so a pump that drops this
    /// future (to watch another event) never loses a chunk the actor has
    /// already released.
    #[allow(clippy::manual_async_fn)]
    fn next(&mut self) -> impl Future<Output = CarrierEvent> + Send {
        async move {
            loop {
                if let Some(reason) = self.pending_reset {
                    let detail =
                        detail_with_status(reason, &mut self.status, &self.open_refusal).await;
                    self.pending_reset = None;
                    self.last_reset_reason = Some(reason);
                    return CarrierEvent::Reset(detail);
                }
                if std::mem::take(&mut self.pending_fin) {
                    return CarrierEvent::Fin;
                }
                if self.pending.is_none() {
                    match self
                        .handle
                        .begin_read_http_stream(
                            self.key.clone(),
                            self.stream_id,
                            self.operation_id.clone(),
                        )
                        .await
                    {
                        Some(receiver) => self.pending = Some(receiver),
                        None => match reset_behind_close(&self.peer_reset) {
                            Some(reason) => {
                                self.pending_reset = Some(reason);
                                continue;
                            }
                            None => return closed_event(&self.status),
                        },
                    }
                }
                let Some(receiver) = self.pending.as_mut() else {
                    return CarrierEvent::Closed;
                };
                // Bounded by the actor's completion (task row M6-C162): a read
                // stranded behind an actor that has ended reads as Closed.
                let read = self
                    .handle
                    .http_read_reply(receiver)
                    .await
                    .unwrap_or(HttpRead::Closed);
                self.pending = None;
                match read {
                    HttpRead::Data(data) => return CarrierEvent::Data(Bytes::from(data)),
                    HttpRead::Last(data) => {
                        self.pending_fin = true;
                        return CarrierEvent::Data(Bytes::from(data));
                    }
                    HttpRead::Fin => return CarrierEvent::Fin,
                    HttpRead::Reset(reason) => self.pending_reset = Some(reason),
                    HttpRead::Closed => match reset_behind_close(&self.peer_reset) {
                        Some(reason) => self.pending_reset = Some(reason),
                        None => return closed_event(&self.status),
                    },
                }
            }
        }
    }

    fn reset_signal(&self) -> ResetSignal {
        self.signal.clone()
    }
}

/// Build both carriers for an admitted HTTP stream plus the task that turns
/// the actor's out-of-band RESET observation into the bridge signal.
pub(crate) fn actor_carriers(
    handle: &RelayHandle,
    registration: HttpStreamRegistration,
) -> (ActorWriter, ActorReader, JoinHandle<()>, PauseSignal) {
    carriers(handle, registration, ActorWriteMode::Http)
}

/// [`actor_carriers`] for a filesystem session: a refused write ends the
/// consumer direction without a relay RESET, so the session's close code is
/// still the device's (M6-C190 review).
pub(crate) fn actor_carriers_without_refusal_reset(
    handle: &RelayHandle,
    registration: HttpStreamRegistration,
) -> (ActorWriter, ActorReader, JoinHandle<()>, PauseSignal) {
    carriers(handle, registration, ActorWriteMode::Filesystem)
}

fn carriers(
    handle: &RelayHandle,
    registration: HttpStreamRegistration,
    mode: ActorWriteMode,
) -> (ActorWriter, ActorReader, JoinHandle<()>, PauseSignal) {
    let HttpStreamRegistration {
        base,
        request_handoff_capacity: _,
        peer_reset,
        // http-forward states its own terminal reasons through RESET and
        // RESULT_STATUS; it has no close code to derive from a teardown cause.
        terminal: _,
        result_status,
        freeze,
        body_zstd: _,
    } = registration;
    let (notifier, signal) = reset_signal_pair();
    let closed = base.closed.clone();
    let mut status = result_status.clone();
    let reader_peer_reset = peer_reset.clone();
    let open_refusal = base.open_refusal_handle();
    let reader_refusal = Arc::clone(&open_refusal);
    let task = tokio::spawn(async move {
        let Some(peer) = accepted_peer_reset(closed, peer_reset).await else {
            return;
        };
        let detail = detail_with_status(peer.reason, &mut status, &open_refusal).await;
        notifier.notify(SignaledReset {
            detail,
            after_fin: peer.after_fin,
        });
    });
    (
        ActorWriter {
            handle: handle.clone(),
            key: base.key.clone(),
            stream_id: base.stream_id,
            operation_id: base.operation_id.clone(),
            mode,
        },
        ActorReader {
            handle: handle.clone(),
            key: base.key,
            stream_id: base.stream_id,
            operation_id: base.operation_id,
            status: result_status,
            open_refusal: reader_refusal,
            peer_reset: reader_peer_reset,
            signal,
            pending: None,
            pending_fin: false,
            pending_reset: None,
            last_reset_reason: None,
        },
        task,
        freeze,
    )
}

// ---------------------------------------------------------------------------
// Peer HTTP/3 hop.

#[derive(Clone, Debug, Eq, PartialEq)]
enum HopRecord {
    Data(Bytes),
    Fin,
    Reset(ResetDetail),
    Credit {
        bytes: u64,
        records: u64,
    },
    /// The sending relay's recorded rotation freeze started (`true`) or
    /// ended.  It carries no credit and consumes no window.
    Pause(bool),
    /// The owner's connector refused this stream's OPEN, with the
    /// consumer-facing code the owner's actor published (task row M6-C213).
    /// Sent by the owner before the RESET that ends its direction, and only
    /// before any DATA: nothing ran.  It carries no credit and consumes no
    /// window.  A relay built before M6-C213 does not decode it and treats
    /// the hop as lost, the answer it gave a refused stream anyway.
    Refused(&'static str),
}

const EXECUTIONS: [Execution; 3] = [
    Execution::NotDispatched,
    Execution::Dispatched,
    Execution::Unknown,
];

/// The tag a DATA payload is sent behind, and none for a record that is
/// already encoded.
const DATA_TAG: &[u8] = &[TAG_DATA];
const NO_TAG: &[u8] = &[];

fn encode_hop(record: &HopRecord) -> Vec<u8> {
    match record {
        HopRecord::Data(data) => {
            let mut body = Vec::with_capacity(1 + data.len());
            body.push(TAG_DATA);
            body.extend_from_slice(data);
            body
        }
        HopRecord::Fin => vec![TAG_FIN],
        HopRecord::Reset(detail) => {
            let code = HttpErrorCode::ALL
                .iter()
                .position(|code| *code == detail.code)
                .unwrap_or(0);
            let execution = EXECUTIONS
                .iter()
                .position(|execution| *execution == detail.execution)
                .unwrap_or(2);
            let mut body = vec![TAG_RESET];
            body.extend_from_slice(&reset_reason_for(*detail).to_be_bytes());
            body.push(u8::try_from(code).unwrap_or(0));
            body.push(u8::try_from(execution).unwrap_or(2));
            body
        }
        HopRecord::Credit { bytes, records } => {
            let mut body = vec![TAG_CREDIT];
            body.extend_from_slice(&bytes.to_be_bytes());
            body.extend_from_slice(&records.to_be_bytes());
            body
        }
        HopRecord::Pause(paused) => vec![TAG_PAUSE, u8::from(*paused)],
        HopRecord::Refused(code) => {
            let index = HOP_REFUSAL_CODES
                .iter()
                .position(|known| known == code)
                .unwrap_or(HOP_REFUSAL_CODES.len());
            vec![TAG_REFUSED, u8::try_from(index).unwrap_or(u8::MAX)]
        }
    }
}

/// Decode one hop record; a DATA payload shares the record's allocation.
fn decode_hop(body: impl Into<Bytes>) -> Option<HopRecord> {
    let body: Bytes = body.into();
    let (&tag, rest) = body.split_first()?;
    match tag {
        TAG_DATA if !rest.is_empty() && rest.len() <= MAX_HOP_DATA => {
            Some(HopRecord::Data(body.slice(1..)))
        }
        TAG_FIN if rest.is_empty() => Some(HopRecord::Fin),
        TAG_RESET if rest.len() == 4 => {
            let reason = u16::from_be_bytes([rest[0], rest[1]]);
            let code = *HttpErrorCode::ALL.get(usize::from(rest[2]))?;
            let execution = *EXECUTIONS.get(usize::from(rest[3]))?;
            let detail = ResetDetail { code, execution };
            // The reason must be registered and agree with the detail, so the
            // numeric code stays the protocol's shared registry value.
            (reset_reason::is_registered(reason) && reason == reset_reason_for(detail))
                .then_some(HopRecord::Reset(detail))
        }
        TAG_CREDIT if rest.len() == 16 => {
            let bytes = u64::from_be_bytes(rest[..8].try_into().ok()?);
            let records = u64::from_be_bytes(rest[8..].try_into().ok()?);
            Some(HopRecord::Credit { bytes, records })
        }
        TAG_PAUSE if rest.len() == 1 && rest[0] <= 1 => Some(HopRecord::Pause(rest[0] == 1)),
        TAG_REFUSED if rest.len() == 1 => HOP_REFUSAL_CODES
            .get(usize::from(rest[0]))
            .map(|code| HopRecord::Refused(code)),
        _ => None,
    }
}

fn hop_cost(payload: usize) -> u64 {
    (PEER_PREFIX_LEN + 1 + payload) as u64
}

/// One direction of a peer hop's send half, abstracting the ingress
/// (`PeerExchangeSend`) and owner (`InboundPeerSend`) request streams.
pub(crate) trait PeerSendHalf: Send + 'static {
    fn send_record<'a>(
        &'a mut self,
        parts: &'a [&'a [u8]],
    ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a;
    fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_;
    fn cancel(&mut self);
}

/// One direction of a peer hop's receive half.
pub(crate) trait PeerRecvHalf: Send + 'static {
    fn recv_record(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> impl Future<Output = Result<Option<PeerRecord>, PeerRuntimeError>> + Send + '_;
    fn cancel(&mut self);

    /// Whether the peer has admitted this stream.
    fn is_admitted(&self) -> bool {
        true
    }

    /// Resolves once the peer has answered, or has failed to.  No record can
    /// be read before that.
    fn answered(
        &mut self,
        _deadline: tokio::time::Instant,
    ) -> impl Future<Output = ()> + Send + '_ {
        std::future::ready(())
    }
}

impl PeerSendHalf for PeerExchangeSend {
    fn send_record<'a>(
        &'a mut self,
        parts: &'a [&'a [u8]],
    ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
        self.send_parts(PeerRecordKind::ConsumerChunk, parts)
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
        PeerExchangeSend::finish(self)
    }

    fn cancel(&mut self) {
        PeerExchangeSend::cancel(self);
    }
}

impl PeerRecvHalf for PeerExchangeRecv {
    fn recv_record(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> impl Future<Output = Result<Option<PeerRecord>, PeerRuntimeError>> + Send + '_ {
        self.recv_message_until(deadline)
    }

    fn cancel(&mut self) {
        PeerExchangeRecv::cancel(self);
    }
}

impl PeerSendHalf for crate::peer_runtime::InboundPeerSend {
    fn send_record<'a>(
        &'a mut self,
        parts: &'a [&'a [u8]],
    ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
        self.send_parts(PeerRecordKind::ConsumerChunk, parts)
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
        crate::peer_runtime::InboundPeerSend::finish(self)
    }

    fn cancel(&mut self) {
        crate::peer_runtime::InboundPeerSend::cancel(self);
    }
}

impl PeerRecvHalf for crate::peer_runtime::InboundPeerRecv {
    fn recv_record(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> impl Future<Output = Result<Option<PeerRecord>, PeerRuntimeError>> + Send + '_ {
        self.recv_message_until(deadline)
    }

    fn cancel(&mut self) {
        crate::peer_runtime::InboundPeerRecv::cancel(self);
    }
}

/// The hop's send credit.
///
/// `sent_*` are written only by the hop's writer (one write at a time) and
/// `peer_consumed_*` only by the reader task, so each side reads its own
/// figures exactly and the other side's as of the instant it loads them.
/// The peer's consumption only grows, so a writer that reads it late sees a
/// fuller window than there is and waits; it can never over-admit.
#[derive(Debug, Default)]
struct CreditState {
    sent_bytes: AtomicU64,
    sent_records: AtomicU64,
    peer_consumed_bytes: AtomicU64,
    peer_consumed_records: AtomicU64,
    in_flight_high_water: AtomicUsize,
    closed: AtomicBool,
}

impl CreditState {
    /// Encoded bytes sent and not yet reported consumed.
    fn in_flight_bytes(&self) -> u64 {
        self.sent_bytes
            .load(Ordering::Acquire)
            .saturating_sub(self.peer_consumed_bytes.load(Ordering::Acquire))
    }

    fn in_flight_records(&self) -> u64 {
        self.sent_records
            .load(Ordering::Acquire)
            .saturating_sub(self.peer_consumed_records.load(Ordering::Acquire))
    }
}

/// The receive queue's levels.  The reader task is the only producer and the
/// hop's [`PeerHopReader`] the only consumer; the events themselves travel in
/// a bounded channel between the two.
///
/// Only the producer raises a level and only the consumer lowers it, so the
/// producer's bound check can only ever read a level that is too high, never
/// one that is too low: the byte and record bounds hold exactly.
#[derive(Debug, Default)]
struct QueueState {
    queued_bytes: AtomicUsize,
    queued_records: AtomicUsize,
    /// Encoded cost of the queued DATA, as charged to the peer aggregate.
    queued_cost: AtomicU64,
    high_water: AtomicUsize,
}

/// Events the receive queue can hold at once: a full record window of DATA,
/// one FIN and one terminal event (RESET or the closed marker).
const HOP_QUEUE_EVENTS: usize = PEER_HOP_WINDOW_RECORDS + 2;

/// State shared by one peer hop's writer, reader and tasks.
struct HopShared {
    credit: CreditState,
    /// What may go before the peer admits the stream.
    early: EarlyRoom,
    credit_changed: Notify,
    queue: QueueState,
    consumed_tx: watch::Sender<(u64, u64)>,
    peer_terminal: CancellationToken,
    stop: CancellationToken,
    /// The bounds this stream shares with every HTTP hop to the same peer.
    aggregate: Arc<HopAggregate>,
    /// The peer relay's recorded rotation freeze, as it reported it.
    peer_pause: PauseController,
    /// The hop's live send/receive pair and its coincident latch.  Updated
    /// from the credit charge and the receive push -- the two points that
    /// already hold one of the two figures -- so the pair is a reading of one
    /// instant rather than two independent maxima (task row M8-C22).
    live: Arc<HopLivePair>,
    /// The owner's refusal of the stream's OPEN, as its `Refused` record
    /// reported it (task row M6-C213).  Set once, before the RESET that
    /// follows it is pushed.
    open_refusal: crate::actor::StreamOpenRefusal,
}

impl Drop for HopShared {
    /// Return whatever this stream still holds of the peer aggregate: bytes
    /// sent but never reported consumed, and bytes received but never read.
    fn drop(&mut self) {
        self.aggregate.release_send(self.credit.in_flight_bytes());
        self.aggregate
            .release_receive(self.queue.queued_cost.load(Ordering::Acquire));
    }
}

impl HopShared {
    fn close_credit(&self) {
        self.credit.closed.store(true, Ordering::Release);
        self.credit_changed.notify_waiters();
    }

    /// Resolves once the hop can no longer carry writes.
    async fn closed_or_stopped(&self) {
        loop {
            let notified = self.credit_changed.notified();
            let mut notified = pin!(notified);
            notified.as_mut().enable();
            if self.credit.closed.load(Ordering::Acquire) || self.stop.is_cancelled() {
                return;
            }
            tokio::select! {
                () = self.stop.cancelled() => return,
                () = notified => {}
            }
        }
    }
}

/// The producing end of a hop's receive queue, owned by the reader task.
struct HopQueueProducer {
    shared: Arc<HopShared>,
    events: mpsc::Sender<CarrierEvent>,
}

impl HopQueueProducer {
    /// Whether one more DATA record of `len` payload bytes would exceed the
    /// window this side granted.
    fn over_window(&self, len: usize) -> bool {
        let queue = &self.shared.queue;
        queue
            .queued_bytes
            .load(Ordering::Acquire)
            .saturating_add(len)
            > PEER_HOP_WINDOW_BYTES
            || queue.queued_records.load(Ordering::Acquire) >= PEER_HOP_WINDOW_RECORDS
    }

    /// Queue `event` for the hop's reader.
    ///
    /// The levels are raised before the event is offered, so the consumer
    /// never lowers a level it has not seen raised.  The channel holds a full
    /// window plus the two non-DATA events the reader task can produce, so an
    /// offer only fails once the consumer is gone.  A DATA record refused
    /// that way stays accounted, exactly as one nobody will ever read: the
    /// window then closes on the peer, and [`HopShared`]'s drop returns the
    /// aggregate charge.
    fn push(&self, event: CarrierEvent) {
        if let CarrierEvent::Data(data) = &event {
            let queue = &self.shared.queue;
            let len = data.len();
            queue.queued_records.fetch_add(1, Ordering::AcqRel);
            queue.queued_cost.fetch_add(hop_cost(len), Ordering::AcqRel);
            let level = queue
                .queued_bytes
                .fetch_add(len, Ordering::AcqRel)
                .saturating_add(len);
            queue.high_water.fetch_max(level, Ordering::AcqRel);
            // The receive half of the coincident pair.  See
            // `PeerHopWriter::data` for the other half.
            self.shared.live.add_receive(len);
        }
        let _ = self.events.try_send(event);
    }
}

enum HopCommand {
    Data(Bytes),
    Record(Vec<u8>),
    Fin,
    Reset(ResetDetail),
    Pause(bool),
}

/// The credited send side of a peer hop.
pub(crate) struct PeerHopWriter {
    shared: Arc<HopShared>,
    commands: mpsc::Sender<HopCommand>,
    /// On the owner, the stream's published OPEN refusal: a RESET of a
    /// refused stream is preceded by a `Refused` record (task row M6-C213).
    open_refusal: Option<crate::actor::StreamOpenRefusal>,
    /// The ingress opens a call once more when the exit's offer had ended.
    peer_reopens: bool,
}

/// Relays this relay's freeze state to the peer over one hop.
pub(crate) struct HopPauser {
    commands: mpsc::Sender<HopCommand>,
}

impl HopPauser {
    /// Forward every change of `freeze` until the hop's writer is gone.
    pub(crate) async fn relay(self, mut freeze: PauseSignal) {
        let mut reported = false;
        loop {
            let paused = freeze.is_paused();
            if paused != reported {
                if self.commands.send(HopCommand::Pause(paused)).await.is_err() {
                    return;
                }
                reported = paused;
            }
            tokio::select! {
                () = freeze.changed() => {}
                () = self.commands.closed() => return,
            }
        }
    }
}

impl PeerHopWriter {
    /// Tell the peer the connector's refusal of this stream's OPEN, if the
    /// owner's actor published one, before this direction's RESET (task row
    /// M6-C213).
    pub(crate) fn with_open_refusal(
        mut self,
        open_refusal: crate::actor::StreamOpenRefusal,
    ) -> Self {
        self.open_refusal = Some(open_refusal);
        self
    }

    fn with_peer_reopens(mut self, reopens: bool) -> Self {
        self.peer_reopens = reopens;
        self
    }

    pub(crate) fn pauser(&self) -> HopPauser {
        HopPauser {
            commands: self.commands.clone(),
        }
    }
}

impl CarrierWriter for PeerHopWriter {
    fn data(&mut self, data: Bytes) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        let shared = Arc::clone(&self.shared);
        let commands = self.commands.clone();
        async move {
            let mut pieces = Vec::new();
            let mut rest = data;
            while !rest.is_empty() {
                pieces.push(rest.split_to(rest.len().min(MAX_HOP_DATA)));
            }
            let cost: u64 = pieces.iter().map(|piece| hop_cost(piece.len())).sum();
            let records = pieces.len() as u64;
            loop {
                let notified = shared.credit_changed.notified();
                let mut notified = pin!(notified);
                notified.as_mut().enable();
                if shared.credit.closed.load(Ordering::Acquire) {
                    return Err(CarrierClosed);
                }
                if shared.credit.in_flight_records().saturating_add(records)
                    <= PEER_HOP_WINDOW_RECORDS as u64
                    && shared.early.allows(
                        shared.credit.in_flight_bytes().saturating_add(cost),
                        PEER_HOP_WINDOW_BYTES as u64,
                    )
                {
                    break;
                }
                tokio::select! {
                    () = shared.stop.cancelled() => return Err(CarrierClosed),
                    () = notified => {}
                }
            }
            // Reserve every slot before charging or sending, so a dropped
            // write sends nothing and a chunk is never split.
            let permits = commands
                .reserve_many(pieces.len())
                .await
                .map_err(|_| CarrierClosed)?;
            // The per-peer aggregate is shared by every HTTP hop to this
            // peer.  Only this writer adds to this stream's in-flight bytes,
            // so the per-stream window cannot close again while it waits.
            // The aggregate charge and the credit charge below happen with no
            // await between them, so a dropped write leaks neither.
            if !shared
                .aggregate
                .acquire_send(cost, shared.closed_or_stopped())
                .await
            {
                return Err(CarrierClosed);
            }
            // Only this writer moves `sent_*`, so a load followed by a store
            // is the whole update.  The level read back is the true in-flight
            // level at that instant: the peer's consumption may already have
            // advanced, never retreated.
            //
            // The send half of the coincident pair rises first (see
            // `HopQueueProducer::push` for the other half), so the reader
            // task, which lowers it by what a credit releases out of
            // `sent_bytes`, never lowers it by a charge it has not seen
            // raised.
            shared
                .live
                .add_send(usize::try_from(cost).unwrap_or(usize::MAX));
            let credit = &shared.credit;
            credit.sent_bytes.store(
                credit
                    .sent_bytes
                    .load(Ordering::Acquire)
                    .saturating_add(cost),
                Ordering::Release,
            );
            credit.sent_records.store(
                credit
                    .sent_records
                    .load(Ordering::Acquire)
                    .saturating_add(records),
                Ordering::Release,
            );
            let in_flight = usize::try_from(credit.in_flight_bytes()).unwrap_or(usize::MAX);
            credit
                .in_flight_high_water
                .fetch_max(in_flight, Ordering::AcqRel);
            for (permit, piece) in permits.zip(pieces) {
                permit.send(HopCommand::Data(piece));
            }
            Ok(())
        }
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        let commands = self.commands.clone();
        async move {
            commands
                .send(HopCommand::Fin)
                .await
                .map_err(|_| CarrierClosed)
        }
    }

    fn reset(&mut self, detail: ResetDetail) -> impl Future<Output = ()> + Send {
        let commands = self.commands.clone();
        let refusal = self.open_refusal.clone();
        let peer_reopens = self.peer_reopens;
        let uncertain = detail.code == HttpErrorCode::StreamInterrupted
            && detail.execution == Execution::Unknown;
        async move {
            let refused = match refusal {
                Some(refusal) if uncertain => refusal.wait().await,
                Some(refusal) => refusal.get().copied(),
                None => None,
            };
            if let Some(code) = refused {
                let code = match code {
                    crate::actor::OFFER_EXPIRED_CODE if !peer_reopens => "DEVICE_REJECTED",
                    code => code,
                };
                let _ = commands
                    .send(HopCommand::Record(encode_hop(&HopRecord::Refused(code))))
                    .await;
            }
            let _ = commands.send(HopCommand::Reset(detail)).await;
        }
    }
}

/// The credited receive side of a peer hop.
pub(crate) struct PeerHopReader {
    shared: Arc<HopShared>,
    /// The consuming end of the receive queue.
    events: mpsc::Receiver<CarrierEvent>,
    /// Encoded bytes and records this reader has consumed.  Only this reader
    /// counts them; the hop's writer task learns them from `consumed_tx`.
    consumed_bytes: u64,
    consumed_records: u64,
    signal: ResetSignal,
}

impl CarrierReader for PeerHopReader {
    async fn next(&mut self) -> CarrierEvent {
        // Taking an event is cancellation-safe, and nothing awaits between
        // taking a DATA record and accounting for it.
        let Some(event) = self.events.recv().await else {
            // The reader task ended without a terminal event (the hop was
            // stopped, or the stream ended after the peer's own
            // terminal).  There is nothing more to deliver, ever.
            return std::future::pending().await;
        };
        if let CarrierEvent::Data(data) = &event {
            let shared = &self.shared;
            let cost = hop_cost(data.len());
            shared.aggregate.release_receive(cost);
            shared
                .queue
                .queued_bytes
                .fetch_sub(data.len(), Ordering::AcqRel);
            shared.queue.queued_records.fetch_sub(1, Ordering::AcqRel);
            shared.queue.queued_cost.fetch_sub(cost, Ordering::AcqRel);
            self.consumed_bytes = self.consumed_bytes.saturating_add(cost);
            self.consumed_records = self.consumed_records.saturating_add(1);
            // Keep the live receive level truthful as the queue drains.
            // A fall never latches, because the latch only moves when the
            // smaller half grows.
            shared.live.sub_receive(data.len());
            // The levels fall before the consumption is reported, so the
            // peer cannot use credit the bound check has not yet seen.
            shared
                .consumed_tx
                .send_replace((self.consumed_bytes, self.consumed_records));
        }
        event
    }

    fn reset_signal(&self) -> ResetSignal {
        self.signal.clone()
    }
}

/// Bounded hop statistics and task control.
pub(crate) struct PeerHop {
    shared: Arc<HopShared>,
    writer_task: JoinHandle<Option<PeerFaultCause>>,
    reader_task: JoinHandle<()>,
}

impl Drop for PeerHop {
    fn drop(&mut self) {
        // Dropping the join handles detaches both tasks. Even cancellation
        // during the first flush wait must wake them so a silent peer cannot
        // hold the shared byte budget until the exchange deadline.
        self.shared.stop.cancel();
    }
}

impl PeerHop {
    fn send_in_flight_high_water(&self) -> usize {
        self.shared
            .credit
            .in_flight_high_water
            .load(Ordering::Acquire)
    }

    /// The owner's refusal of the stream's OPEN, as its peer reported it on
    /// this hop (task row M6-C213).
    pub(crate) fn open_refusal_handle(&self) -> crate::actor::StreamOpenRefusal {
        Arc::clone(&self.shared.open_refusal)
    }

    /// The peer relay's recorded freeze as it reported it on this hop.
    pub(crate) fn peer_pause_signal(&self) -> PauseSignal {
        self.shared.peer_pause.signal()
    }

    fn aggregate_high_water(&self) -> (usize, usize) {
        self.shared.aggregate.high_water()
    }

    fn receive_queue_high_water(&self) -> usize {
        self.shared.queue.high_water.load(Ordering::Acquire)
    }

    /// The send/receive pair at the instant the smaller of the two was
    /// largest (task row M8-C22).
    fn coincident(&self) -> HopBytePair {
        self.shared.live.coincident()
    }

    /// The hop's live pair, for publication on the forwarding snapshot while
    /// the exchange is still running.
    pub(crate) fn live_pair(&self) -> &Arc<HopLivePair> {
        &self.shared.live
    }

    /// Let the writer flush its terminal record, then stop both tasks.
    pub(crate) async fn finish(self, grace: Duration) {
        let _ = self.finish_writer(grace).await;
    }

    /// Only the opting-in owner changes its accounting. A successful
    /// local finish is not evidence of peer receipt.
    async fn finish_owner(self, peers: &HopAggregates) -> Option<PeerFaultCause> {
        let cause = self.finish_writer(RELAY_TERMINAL_GRACE).await?;
        peers.record_response_failure().then_some(cause)
    }

    async fn finish_writer(mut self, grace: Duration) -> Option<PeerFaultCause> {
        let mut ended = tokio::time::timeout(grace, &mut self.writer_task).await;
        self.shared.stop.cancel();
        // Told to stop, a writer that has sent its FIN still finishes its
        // stream.  An abort resets it, and with it goes what the peer has not
        // read yet.
        if ended.is_err() {
            ended = tokio::time::timeout(grace, &mut self.writer_task).await;
        }
        let failure = match ended {
            Ok(Ok(failure)) => failure,
            Ok(Err(_)) => Some(PeerFaultCause::TransportOther),
            Err(_) => {
                self.writer_task.abort();
                Some(PeerFaultCause::TransportTimeout)
            }
        };
        let _ = (&mut self.reader_task).await;
        failure
    }
}

/// How the hop's writer task leaves its send half.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HopWriterEnd {
    /// This direction reached its own terminal (FIN or RESET): end it cleanly.
    Finish,
    /// It did not, or the transport failed: cancel it.
    Cancel,
}

/// The send direction of one peer hop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HopWriterState {
    /// No terminal sent; the local endpoint still holds the writer.
    Open,
    /// FIN sent.  The local endpoint still holds the writer, so a RESET may
    /// follow, and the peer still needs CREDIT.
    FinSent,
    /// FIN sent and the local endpoint released the writer.  Only CREDIT is
    /// still owed, until the peer's own terminal.
    FinDrained,
    /// FIN sent, the writer released and the peer's terminal seen.
    Completed,
    /// RESET sent (or being sent): both directions are over.
    ResetSent,
    /// The hop was stopped; `after_fin` records whether FIN had been sent.
    Stopped { after_fin: bool },
    /// A record could not be sent.
    Failed,
}

/// What the writer task's select may offer in a state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HopWriterPhase {
    Live { commands_open: bool },
    Ended(HopWriterEnd),
}

enum HopWriterEvent {
    Command(HopCommand),
    /// Every sender of the command channel is gone.
    CommandsClosed,
    /// The local reader consumed up to these totals.
    Consumed {
        bytes: u64,
        records: u64,
    },
    /// The peer's own terminal arrived.
    PeerTerminal,
    Stop,
    SendFailed,
}

#[derive(Debug, Eq, PartialEq)]
enum HopWriterEffect {
    /// Send this encoded hop record.
    Send(Vec<u8>),
    /// Send this payload as one DATA record.
    SendData(Bytes),
    Nothing,
}

/// An event its state does not accept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HopWriterRefused(HopWriterState);

impl HopWriterState {
    fn phase(self) -> HopWriterPhase {
        match self {
            Self::Open | Self::FinSent => HopWriterPhase::Live {
                commands_open: true,
            },
            Self::FinDrained => HopWriterPhase::Live {
                commands_open: false,
            },
            Self::Completed | Self::ResetSent | Self::Stopped { after_fin: true } => {
                HopWriterPhase::Ended(HopWriterEnd::Finish)
            }
            Self::Stopped { after_fin: false } | Self::Failed => {
                HopWriterPhase::Ended(HopWriterEnd::Cancel)
            }
        }
    }

    /// The only place the writer's state changes.
    fn on_event(self, event: HopWriterEvent) -> Result<(Self, HopWriterEffect), HopWriterRefused> {
        use HopWriterEffect::{Nothing, Send, SendData};
        let send = |record: &HopRecord| Send(encode_hop(record));
        Ok(match (self, event) {
            // A stop or a failed send while the terminal RESET is in flight
            // is the only thing a RESET state still accepts: the stop leaves
            // the direction terminated, the failure does not.
            (Self::ResetSent, HopWriterEvent::Stop) => (Self::ResetSent, Nothing),
            (
                Self::Open | Self::FinSent | Self::FinDrained | Self::ResetSent,
                HopWriterEvent::SendFailed,
            ) => (Self::Failed, Nothing),
            (Self::Open, HopWriterEvent::Stop) => (Self::Stopped { after_fin: false }, Nothing),
            (Self::FinSent | Self::FinDrained, HopWriterEvent::Stop) => {
                (Self::Stopped { after_fin: true }, Nothing)
            }
            (
                state @ (Self::Open | Self::FinSent | Self::FinDrained),
                HopWriterEvent::Consumed { bytes, records },
            ) => (state, send(&HopRecord::Credit { bytes, records })),

            (Self::Open, HopWriterEvent::Command(HopCommand::Record(body))) => {
                (Self::Open, Send(body))
            }
            (Self::Open, HopWriterEvent::Command(HopCommand::Data(data))) => {
                (Self::Open, SendData(data))
            }
            (Self::Open, HopWriterEvent::Command(HopCommand::Fin)) => {
                (Self::FinSent, send(&HopRecord::Fin))
            }
            // The local endpoint dropped the writer before FIN or RESET: the
            // direction is abandoned, never completed.
            (Self::Open, HopWriterEvent::CommandsClosed) => (
                Self::ResetSent,
                send(&HopRecord::Reset(ResetDetail {
                    code: HttpErrorCode::StreamInterrupted,
                    execution: Execution::Unknown,
                })),
            ),
            // DATA after FIN is impossible from the bridge; drop it rather
            // than violate the peer's directional grammar.  A second FIN is
            // dropped likewise.
            (
                Self::FinSent,
                HopWriterEvent::Command(
                    HopCommand::Data(_) | HopCommand::Record(_) | HopCommand::Fin,
                ),
            ) => (Self::FinSent, Nothing),
            (Self::FinSent, HopWriterEvent::CommandsClosed) => (Self::FinDrained, Nothing),
            (Self::Open | Self::FinSent, HopWriterEvent::Command(HopCommand::Reset(detail))) => {
                (Self::ResetSent, send(&HopRecord::Reset(detail)))
            }
            (
                state @ (Self::Open | Self::FinSent),
                HopWriterEvent::Command(HopCommand::Pause(paused)),
            ) => (state, send(&HopRecord::Pause(paused))),

            (Self::FinDrained, HopWriterEvent::PeerTerminal) => (Self::Completed, Nothing),

            // The command channel is closed in `FinDrained`, the peer's
            // terminal is only awaited there, and an ended writer accepts
            // nothing further.
            (state, _) => return Err(HopWriterRefused(state)),
        })
    }
}

/// The receive direction of one peer hop, as the peer's records define it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HopReaderState {
    /// Nothing but CREDIT or PAUSE seen yet.
    Open,
    /// The peer reported the owner's refusal of the OPEN: nothing ran, so
    /// only a RESET may follow.
    Refused,
    /// DATA seen.
    Streaming,
    /// FIN seen; only a RESET (or CREDIT and PAUSE) may follow.
    FinSeen,
    /// RESET seen, the stream ended, or the peer violated the grammar.
    Ended,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HopReaderEvent {
    Data,
    Refused,
    Fin,
    Reset,
    /// CREDIT or PAUSE: valid in every live state and changes none.
    Control,
    /// The stream ended, failed, or carried a record of another kind.
    ReceiveEnded,
    /// A malformed record, or DATA beyond the window or the aggregate.
    Violation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HopReaderVerdict {
    /// Handle the record.
    Accept,
    /// A RESET before the peer's FIN.
    Reset,
    /// A RESET after the peer's FIN.
    ResetAfterFin,
    /// Drop the record: it repeats what the state already holds.
    Ignore,
    /// The direction ended with nothing more to report.
    Quiet,
    /// The peer broke the grammar, or the stream ended underneath an
    /// unfinished direction: report the direction closed.
    Closed,
}

/// An event after the direction ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HopReaderRefused(HopReaderEvent);

impl HopReaderState {
    /// The only place the reader's state changes.
    fn on_event(self, event: HopReaderEvent) -> Result<(Self, HopReaderVerdict), HopReaderRefused> {
        use HopReaderVerdict::{Accept, Closed, Ignore, Quiet, Reset, ResetAfterFin};
        Ok(match (self, event) {
            (Self::Ended, event) => return Err(HopReaderRefused(event)),
            (state, HopReaderEvent::Control) => (state, Accept),
            (_, HopReaderEvent::Violation) => (Self::Ended, Closed),

            (Self::Open | Self::Streaming, HopReaderEvent::Data) => (Self::Streaming, Accept),
            (Self::Refused | Self::FinSeen, HopReaderEvent::Data) => (Self::Ended, Closed),

            (Self::Open, HopReaderEvent::Refused) => (Self::Refused, Accept),
            // The refusal is set once; a repeat changes nothing.
            (Self::Refused, HopReaderEvent::Refused) => (Self::Refused, Ignore),
            (Self::Streaming | Self::FinSeen, HopReaderEvent::Refused) => (Self::Ended, Closed),

            (Self::Open | Self::Streaming, HopReaderEvent::Fin) => (Self::FinSeen, Accept),
            // The direction is already finished and its FIN already queued:
            // a repeat adds nothing, and queueing each one would let a peer
            // grow the receive queue without bound.
            (Self::FinSeen, HopReaderEvent::Fin) => (Self::FinSeen, Ignore),
            (Self::Refused, HopReaderEvent::Fin) => (Self::Ended, Closed),

            (Self::FinSeen, HopReaderEvent::Reset) => (Self::Ended, ResetAfterFin),
            (Self::Open | Self::Refused | Self::Streaming, HopReaderEvent::Reset) => {
                (Self::Ended, Reset)
            }

            // After the peer's own terminal a stream end is expected;
            // anywhere else the direction closed underneath it.
            (Self::FinSeen, HopReaderEvent::ReceiveEnded) => (Self::Ended, Quiet),
            (Self::Open | Self::Refused | Self::Streaming, HopReaderEvent::ReceiveEnded) => {
                (Self::Ended, Closed)
            }
        })
    }

    /// Apply one event in place; `None` if the direction had already ended.
    fn step(&mut self, event: HopReaderEvent) -> Option<HopReaderVerdict> {
        match self.on_event(event) {
            Ok((next, verdict)) => {
                *self = next;
                Some(verdict)
            }
            Err(refused) => {
                tracing::debug!(
                    refused = ?refused,
                    phase = "http_forward_peer_hop_reader_state"
                );
                None
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn unshared_aggregate() -> Arc<HopAggregate> {
    HopAggregate::new(HOP_AGGREGATE_BYTES)
}

/// Start one credited peer hop over an established request stream.
pub(crate) fn spawn_peer_hop<S: PeerSendHalf, R: PeerRecvHalf>(
    mut send: S,
    mut recv: R,
    deadline: tokio::time::Instant,
    aggregate: Arc<HopAggregate>,
) -> (PeerHopWriter, PeerHopReader, PeerHop) {
    let (consumed_tx, mut consumed_rx) = watch::channel((0u64, 0u64));
    let shared = Arc::new(HopShared {
        credit: CreditState::default(),
        early: EarlyRoom::new(Arc::clone(&aggregate), recv.is_admitted()),
        credit_changed: Notify::new(),
        queue: QueueState::default(),
        consumed_tx,
        peer_terminal: CancellationToken::new(),
        stop: CancellationToken::new(),
        aggregate,
        peer_pause: PauseController::new(false),
        live: Arc::new(HopLivePair::default()),
        open_refusal: crate::actor::StreamOpenRefusal::default(),
    });
    let (notifier, signal): (ResetNotifier, ResetSignal) = reset_signal_pair();
    let (commands, mut command_rx) = mpsc::channel::<HopCommand>(4);

    let (events, queued_events) = mpsc::channel::<CarrierEvent>(HOP_QUEUE_EVENTS);

    let writer_shared = Arc::clone(&shared);
    let writer_task = tokio::spawn(async move {
        let shared = writer_shared;
        let mut state = HopWriterState::Open;
        let mut failed_write = None;
        // A RESET ends both directions.  After FIN the writer stays open for
        // a later RESET until the local endpoint releases it, and until the
        // peer's own terminal ends the need for CREDIT.
        let end = loop {
            let commands_open = match state.phase() {
                HopWriterPhase::Ended(end) => break end,
                HopWriterPhase::Live { commands_open } => commands_open,
            };
            let event = tokio::select! {
                biased;
                () = shared.stop.cancelled() => HopWriterEvent::Stop,
                command = command_rx.recv(), if commands_open => match command {
                    Some(command) => HopWriterEvent::Command(command),
                    None => HopWriterEvent::CommandsClosed,
                },
                changed = consumed_rx.changed(), if !shared.peer_terminal.is_cancelled() => {
                    if changed.is_err() {
                        HopWriterEvent::Stop
                    } else {
                        let (bytes, records) = *consumed_rx.borrow_and_update();
                        HopWriterEvent::Consumed { bytes, records }
                    }
                }
                () = shared.peer_terminal.cancelled(), if !commands_open => {
                    HopWriterEvent::PeerTerminal
                }
            };
            let (tag, body) = match state.on_event(event) {
                Ok((next, effect)) => {
                    state = next;
                    match effect {
                        HopWriterEffect::Send(body) => (NO_TAG, Bytes::from(body)),
                        HopWriterEffect::SendData(data) => (DATA_TAG, data),
                        HopWriterEffect::Nothing => continue,
                    }
                }
                Err(refused) => {
                    // The select above only offers the events its state
                    // accepts, so this is a defect, not a peer's doing.
                    tracing::debug!(
                        refused = ?refused,
                        phase = "http_forward_peer_hop_writer_state"
                    );
                    break HopWriterEnd::Cancel;
                }
            };
            let parts: [&[u8]; 2] = [tag, &body];
            #[cfg(test)]
            if tag == DATA_TAG
                && let Some((stalled, resume)) = shared.aggregate.stall_data.get()
            {
                stalled.cancel();
                tokio::select! {
                    () = resume.cancelled() => {}
                    () = shared.stop.cancelled() => {}
                }
            }
            let sent = tokio::select! {
                biased;
                () = shared.stop.cancelled() => Err(None),
                sent = send.send_record(&parts) => sent.map_err(Some),
            };
            let after_send = match sent {
                Ok(()) => continue,
                Err(None) => {
                    failed_write = Some(PeerFaultCause::TransportCancelled);
                    HopWriterEvent::Stop
                }
                Err(Some(error)) => {
                    failed_write = Some(PeerFaultCause::from_error(&error));
                    tracing::debug!(error = %error, phase = "http_forward_peer_hop_send");
                    HopWriterEvent::SendFailed
                }
            };
            match state.on_event(after_send) {
                Ok((next, _)) => state = next,
                Err(_) => break HopWriterEnd::Cancel,
            }
        };
        shared.close_credit();
        let terminal = match end {
            HopWriterEnd::Cancel => {
                send.cancel();
                Some(PeerFaultCause::TransportCancelled)
            }
            HopWriterEnd::Finish => {
                match tokio::time::timeout(Duration::from_secs(5), send.finish()).await {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(PeerFaultCause::from_error(&error)),
                    Err(_) => Some(PeerFaultCause::TransportTimeout),
                }
            }
        };
        failed_write.or(terminal)
    });

    let reader_shared = Arc::clone(&shared);
    let reader_task = tokio::spawn(async move {
        let shared = reader_shared;
        let queue = HopQueueProducer {
            shared: Arc::clone(&shared),
            events,
        };
        let mut state = HopReaderState::Open;
        if !recv.is_admitted() {
            tokio::select! {
                biased;
                () = shared.stop.cancelled() => {}
                () = recv.answered(deadline) => {}
            }
            if recv.is_admitted() {
                shared.early.admitted();
                shared.credit_changed.notify_waiters();
            }
        }
        loop {
            let received = tokio::select! {
                biased;
                () = shared.stop.cancelled() => break,
                received = recv.recv_record(deadline) => received,
            };
            let record = match received {
                Ok(Some(record)) if record.kind() == PeerRecordKind::ConsumerChunk => record,
                other => {
                    tracing::debug!(
                        kind = ?other.as_ref().ok().map(|record| record.as_ref().map(PeerRecord::kind)),
                        failed = other.is_err(),
                        phase = "http_forward_peer_hop_receive_end"
                    );
                    if state.step(HopReaderEvent::ReceiveEnded) == Some(HopReaderVerdict::Closed) {
                        queue.push(CarrierEvent::Closed);
                    }
                    break;
                }
            };
            // The queue below charges what it keeps to the hop's window and to
            // the peer's aggregate; the record's own charge ends here.
            let Some(decoded) = decode_hop(record.into_released_body()) else {
                state.step(HopReaderEvent::Violation);
                queue.push(CarrierEvent::Closed);
                break;
            };
            let event = match &decoded {
                HopRecord::Data(_) => HopReaderEvent::Data,
                HopRecord::Refused(_) => HopReaderEvent::Refused,
                HopRecord::Fin => HopReaderEvent::Fin,
                HopRecord::Reset(_) => HopReaderEvent::Reset,
                HopRecord::Credit { .. } | HopRecord::Pause(_) => HopReaderEvent::Control,
            };
            let verdict = match state.step(event) {
                // After a recorded refusal nothing ran, so DATA is a protocol
                // violation, and a refused stream ends with RESET, never FIN
                // (task row M6-C213).  A refusal is only valid before any
                // DATA or terminal: a refused OPEN ran nothing.
                Some(HopReaderVerdict::Closed) | None => {
                    queue.push(CarrierEvent::Closed);
                    break;
                }
                Some(HopReaderVerdict::Ignore) => continue,
                Some(verdict) => verdict,
            };
            match decoded {
                HopRecord::Data(data) => {
                    // The sender may not exceed the window this side has
                    // granted; a violation is a protocol failure, not a
                    // reason to queue more.
                    if queue.over_window(data.len()) {
                        tracing::debug!(phase = "http_forward_peer_hop_window_violation");
                        state.step(HopReaderEvent::Violation);
                        queue.push(CarrierEvent::Closed);
                        break;
                    }
                    // The same peer's HTTP hops together may not exceed the
                    // aggregate its own sender bound respects.
                    if !shared.aggregate.charge_receive(hop_cost(data.len())) {
                        tracing::debug!(phase = "http_forward_peer_hop_aggregate_violation");
                        state.step(HopReaderEvent::Violation);
                        queue.push(CarrierEvent::Closed);
                        break;
                    }
                    queue.push(CarrierEvent::Data(data));
                }
                HopRecord::Refused(code) => {
                    let _ = shared.open_refusal.set(code);
                }
                HopRecord::Fin => {
                    shared.peer_terminal.cancel();
                    queue.push(CarrierEvent::Fin);
                }
                HopRecord::Reset(detail) => {
                    notifier.notify(SignaledReset {
                        detail,
                        after_fin: verdict == HopReaderVerdict::ResetAfterFin,
                    });
                    shared.peer_terminal.cancel();
                    queue.push(CarrierEvent::Reset(detail));
                    break;
                }
                HopRecord::Credit { bytes, records } => {
                    // Only this task moves `peer_consumed_*`, so a load
                    // followed by a store is the whole update.  The writer
                    // charges `sent_bytes` before it sends what a credit can
                    // name, so the clamp reads a figure that already covers
                    // it.  Consumption can never exceed what was sent.
                    let credit = &shared.credit;
                    let bytes = bytes.min(credit.sent_bytes.load(Ordering::Acquire));
                    let consumed = credit.peer_consumed_bytes.load(Ordering::Acquire);
                    let released = bytes.saturating_sub(consumed);
                    credit
                        .peer_consumed_bytes
                        .store(consumed.max(bytes), Ordering::Release);
                    credit.peer_consumed_records.store(
                        credit
                            .peer_consumed_records
                            .load(Ordering::Acquire)
                            .max(records),
                        Ordering::Release,
                    );
                    // Keep the live send level truthful as the peer reports
                    // consumption.  A fall never latches.
                    shared
                        .live
                        .sub_send(usize::try_from(released).unwrap_or(usize::MAX));
                    shared.aggregate.release_send(released);
                    shared.credit_changed.notify_waiters();
                }
                HopRecord::Pause(paused) => shared.peer_pause.set(paused),
            }
        }
        shared.peer_terminal.cancel();
        shared.close_credit();
        recv.cancel();
    });

    (
        PeerHopWriter {
            shared: Arc::clone(&shared),
            commands,
            open_refusal: None,
            peer_reopens: false,
        },
        PeerHopReader {
            shared: Arc::clone(&shared),
            events: queued_events,
            consumed_bytes: 0,
            consumed_records: 0,
            signal,
        },
        PeerHop {
            shared,
            writer_task,
            reader_task,
        },
    )
}

// ---------------------------------------------------------------------------
// Public ingress route.

fn outcome_label(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Complete => "complete",
        Outcome::Aborted => "aborted",
        Outcome::Released => "released",
        Outcome::Pending => "pending",
    }
}

/// Measure the next interval only for an HTTP proxy request. Keep every
/// interval on the task until a local origin response head is available.
fn proxy_stage_us(start: &mut Option<Instant>) -> u64 {
    let Some(previous) = start else {
        return 0;
    };
    let now = Instant::now();
    let duration = now.saturating_duration_since(*previous);
    *previous = now;
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

/// The raw path after `/v1/devices/{device}/services/{service}/http`, taken
/// from the undecoded request target so the codec sees exactly what the
/// consumer sent.
fn export_path(uri: &http::Uri) -> Option<String> {
    let path = uri.path();
    let mut segments = path.splitn(7, '/');
    let (Some(""), Some("v1"), Some("devices"), Some(_), Some("services"), Some(_), Some(rest)) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return None;
    };
    let rest = rest.strip_prefix("http")?;
    rest.starts_with('/').then(|| rest.to_owned())
}

/// Remove the public-layer credentials after verification.  The token
/// profile verifies `authorization`; `cookie` is never an accepted
/// credential here, so it is removed without being honored.  Any other
/// credential or internal field is left for the codec to reject.
///
/// A proxied service whose operator opted in does get the cookies: they are
/// for its origin, as they are anywhere behind a reverse proxy.
fn strip_public_credentials(
    headers: &mut http::HeaderMap,
    policy: &tunnel_http_forward::HeaderPolicy,
) {
    headers.remove(header::AUTHORIZATION);
    if !policy.allows("cookie") {
        headers.remove(header::COOKIE);
        return;
    }
    join_cookies(headers);
}

/// What a client says about where it comes from.  A service that gets every
/// header as it was sent may believe it, so only a proxy may say it.
fn strip_client_claims(headers: &mut http::HeaderMap) {
    let claims: Vec<http::HeaderName> = headers
        .keys()
        .filter(|name| {
            let name = name.as_str();
            name.starts_with("x-forwarded-")
                || name.starts_with("agent-uplink-")
                || matches!(
                    name,
                    "forwarded"
                        | "x-real-ip"
                        | "x-client-ip"
                        | "true-client-ip"
                        | "cf-connecting-ip"
                        | "cf-connecting-ipv6"
                )
        })
        .cloned()
        .collect();
    for name in claims {
        headers.remove(name);
    }
}

fn join_cookies(headers: &mut http::HeaderMap) {
    // HTTP/2 may send a cookie field in pieces (RFC 9113, section 8.2.3).
    let pieces: Vec<&[u8]> = headers
        .get_all(header::COOKIE)
        .iter()
        .map(http::HeaderValue::as_bytes)
        .collect();
    if pieces.len() > 1
        && let Ok(mut joined) = http::HeaderValue::from_bytes(&pieces.join(&b"; "[..]))
    {
        joined.set_sensitive(true);
        headers.insert(header::COOKIE, joined);
    }
}

/// Request headers every stock HTTP client sends by default that carry no
/// authority and that no pinned profile forwards (task row M6-C58).
///
/// `user-agent` identifies the consumer's HTTP stack, which the export has no
/// use for and the tunnel has no reason to disclose to a device.
/// `accept-encoding` asks for a content coding the tunnel never applies: the
/// device always asks its backend for `identity` and refuses any other
/// response coding (`docs/mcp.md`), and `identity` is acceptable to every
/// client whatever it sent.  Dropping either therefore changes nothing the
/// export or the consumer can observe, while refusing them -- the behaviour
/// before M6-C58 -- failed every stock client's first request with an
/// `HTTP_INVALID_HEAD` that did not say which header to remove.
///
/// Node's built-in `fetch` (undici; measured on the wire with Node 24.21.0,
/// undici 7.29.1) also sends `accept-language: *` and `sec-fetch-mode: cors`
/// on every request.  `accept-language` is a content-negotiation hint no
/// export acts on, and `sec-fetch-mode` is advisory Fetch Metadata with no
/// routing or credential authority; neither is forwarded.  A browser, which
/// browser-capable endpoints would need, is still refused: it also sends
/// `origin` (and `sec-fetch-site`/`sec-fetch-dest`), which stay unlisted.
/// Python `httpx`'s defaults (`accept`, `accept-encoding`, `connection:
/// keep-alive`, `user-agent`; `BaseClient.headers` in `httpx/_client.py`) are
/// covered by the first two entries, the profiles' own `accept`, and the
/// bridge's consumption of HTTP/1.1 `connection: keep-alive`.
///
/// `accept` joins them for the profiles that do not allowlist it (task row
/// M5-C26): `computer-v1` carries JSON both ways and negotiates nothing, and
/// every stock client -- curl's `*/*`, httpx's `*/*` -- sends one, so without
/// this its first request was refused `HTTP_INVALID_HEAD`. MCP and ACP
/// allowlist `accept` and still receive it unchanged.
///
/// `cache-control` (task row M3-46) is what the official MCP Python SDK
/// (mcp 2.2.0) adds, as `no-store`, to the 2025-11-25 standalone GET stream
/// through httpx2's SSE helper; refusing it failed that stream on every
/// Python client.  Like every entry here it is dropped for **every**
/// http-forward profile -- `mcp-2025-11-25`, `mcp-2026-07-28` and
/// `acp-http-v1` alike -- unless that profile allowlists it (none does).  A
/// request cache directive has no authority, the relay and the device cache
/// nothing, and each profile's backend serves its responses uncached whatever
/// the request said, so dropping it changes nothing the export or the
/// consumer can observe.
const DROPPED_CLIENT_HEADERS: [http::HeaderName; 6] = [
    header::USER_AGENT,
    header::ACCEPT_ENCODING,
    header::ACCEPT_LANGUAGE,
    http::HeaderName::from_static("sec-fetch-mode"),
    header::ACCEPT,
    header::CACHE_CONTROL,
];

/// Drop [`DROPPED_CLIENT_HEADERS`] unless the selected profile allowlists
/// them, in which case they are forwarded as that profile says.  Every other
/// unlisted header is still refused by the codec, as `docs/http-forwarding.md`
/// requires.
pub(crate) fn strip_default_client_headers(
    headers: &mut http::HeaderMap,
    policy: &tunnel_http_forward::HeaderPolicy,
) {
    for name in DROPPED_CLIENT_HEADERS {
        if !policy.allows(name.as_str()) {
            headers.remove(name);
        }
    }
}

/// Transport fields the bridge consumes itself rather than forwarding, and
/// `content-encoding`, which it screens by value; none of them is ever the
/// header an allowlist refusal is about.
const CONSUMED_REQUEST_FIELDS: [&str; 7] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "expect",
    "content-encoding",
];

/// The first request header the profile does not allowlist, for naming it in
/// the refusal (task row M6-C58).  Header names are bounded, lowercase HTTP
/// tokens by the time they get here, and the name is returned only to the
/// consumer that sent it; the value is never read.
pub(crate) fn first_unlisted_request_header(
    headers: &http::HeaderMap,
    policy: &tunnel_http_forward::HeaderPolicy,
) -> Option<String> {
    headers
        .keys()
        .map(http::HeaderName::as_str)
        .filter(|name| !CONSUMED_REQUEST_FIELDS.contains(name))
        // The first *nameable* unlisted header: one over the bound is skipped
        // rather than leaving the refusal unnamed.
        .find(|name| name.len() <= 128 && !policy.allows(name))
        .map(str::to_owned)
}

/// The ingress refusal of a request head the codec refused.  For a header
/// the profile does not allowlist, the body names it (M6-C58):
/// `{"error":{"code":"HTTP_INVALID_HEAD","execution":"not_dispatched",
/// "header":"x-example"}}`; every other refusal keeps the documented
/// two-field body.
fn ingress_head_rejection(
    error: tunnel_http_bridge::NormalizeError,
    headers: &http::HeaderMap,
    policy: &tunnel_http_forward::HeaderPolicy,
) -> Response {
    let named = match error {
        tunnel_http_bridge::NormalizeError::Codec(
            tunnel_http_forward::CodecError::InvalidHeader(
                tunnel_http_forward::HeaderRule::NotAllowed
                | tunnel_http_forward::HeaderRule::Forbidden
                | tunnel_http_forward::HeaderRule::Unsupported,
            ),
        ) => first_unlisted_request_header(headers, policy),
        _ => None,
    };
    let Some(name) = named else {
        return rejection_response(error).map(axum::body::Body::new);
    };
    let body = serde_json::json!({
        "error": {
            "code": error.code().as_str(),
            "execution": "not_dispatched",
            "header": name,
        }
    });
    let mut response = (error.status(), axum::Json(body)).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response
}

/// The typed name of the relay-only principal binding header.  The literal
/// is a valid lowercase HTTP token, which `tunnel_mcp`'s profile tables also
/// prove by building their policies from it.
pub(crate) fn principal_binding_header() -> http::HeaderName {
    http::HeaderName::from_static(tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING)
}

/// Task row M3-16: whether the owner watches a consumer's authorization on
/// this export so the device can end its protocol sessions on revocation.
/// Exactly the profiles that carry a principal binding hold sessions keyed
/// by one.
fn watches_principal_sessions(export: &HttpForwardExport) -> bool {
    export
        .profile
        .request
        .headers
        .allows(tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING)
}

/// The refusal for a consumer request that presents the relay-only principal
/// binding itself, or `None` when it presents none.
///
/// This is the whole basis of the unkeyed design (M3-04): because a consumer
/// can never supply the header, the value's integrity does not depend on the
/// digest being secret.  It is refused, not stripped and overwritten, so a
/// forged binding can never be confused with a derived one, and the refusal
/// is a plain `400 HTTP_INVALID_HEAD` `not_dispatched` that says nothing
/// about the header, the profile or the session.
///
/// Header names are already lowercased by the HTTP parser, so one predicate
/// covers every spelling, and `HeaderMap::contains_key` covers repeats.
pub(crate) fn refuse_consumer_principal_binding(headers: &http::HeaderMap) -> Option<Response> {
    headers.contains_key(principal_binding_header()).then(|| {
        error_response(
            StatusCode::BAD_REQUEST,
            "HTTP_INVALID_HEAD",
            "invalid request head",
            "not_dispatched",
        )
    })
}

/// The derived binding as a header value.  The digest is lowercase hex, which
/// is always a valid visible-ASCII header value, so this cannot fail; the
/// `expect` documents the invariant rather than hiding a fallible conversion
/// behind a consumer-visible 500.
fn principal_binding_value(binding: &str) -> http::HeaderValue {
    debug_assert!(binding.bytes().all(|byte| byte.is_ascii_hexdigit()));
    http::HeaderValue::from_str(binding).expect("a hex digest is a valid header value")
}

/// The domain separator of the principal binding digest.  Changing it
/// invalidates every live protocol session, which is why it is versioned.
const PRINCIPAL_BINDING_DOMAIN: &[u8] = b"agent-tunnel/mcp-principal-binding/1";
/// Digest bytes carried in the binding value (128 bits, hex encoded).
const PRINCIPAL_BINDING_BYTES: usize = 16;

/// Derive the opaque per-principal binding an ingress sets on a request whose
/// profile allowlists [`tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING`].
///
/// The value is a one-way SHA-256 digest over a domain separator and the
/// tenant, principal, device and service identifiers, truncated to 128 bits.
/// It is therefore:
///
/// * **stable** — every relay in the cluster derives the same value for the
///   same authenticated consumer on the same export, so a session opened
///   through one ingress is usable through another;
/// * **non-identifying to the device** — it carries no issuer, subject, name
///   or identifier, and it is scoped to one device and service, so the same
///   principal presents unrelated values on unrelated exports;
/// * **unforgeable in practice** — not because the digest is keyed, but
///   because a consumer can never supply the header: the ingress refuses any
///   request that carries it (see [`http_forward_handler`]).
pub(crate) fn principal_binding(
    tenant_id: Uuid,
    principal_id: Uuid,
    device_id: Uuid,
    service_id: Uuid,
) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(PRINCIPAL_BINDING_DOMAIN);
    for id in [tenant_id, principal_id, device_id, service_id] {
        hasher.update(id.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(PRINCIPAL_BINDING_BYTES * 2);
    for byte in &digest[..PRINCIPAL_BINDING_BYTES] {
        use std::fmt::Write as _;
        // Infallible: writing into a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn gateway_error(status: StatusCode, code: &'static str, execution: &'static str) -> Response {
    error_response(status, code, "http forwarding is unavailable", execution)
}

/// The public target shape accepted by one consumer router.  Normal
/// `http-forward/1` routes carry the device and service in the path; the
/// HTTP-only proxy profile carries a service and either an exact device or an
/// active-active client-group identifier in headers.
enum PublicForwardTarget {
    ServicePath { device: String, service: String },
    HttpProxy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HttpProxySelector {
    ExitNode(Uuid),
    Group(Uuid),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct HttpProxyTarget {
    selector: HttpProxySelector,
    service_id: Uuid,
    /// The origin-form path and query, preserved byte-for-byte from the
    /// consumer request target.
    path_and_query: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HttpProxyTargetError {
    MissingHeader,
    DuplicateHeader,
    MalformedHeader,
    InvalidTarget,
}

/// Whether the configured export set is exactly the HTTP-only proxy profile.
/// Mixed profiles deliberately do not enter this router mode; startup rejects
/// those combinations, while this predicate keeps library callers fail-closed
/// without changing normal profile routing.
pub(crate) fn is_http_proxy_only(exports: &HttpForwardExports) -> bool {
    let mut profiles = exports.profile_ids();
    profiles.next() == Some(tunnel_http_forward::proxy::PROFILE_ID) && profiles.next().is_none()
}

/// Whether a request carries one of the proxy-only routing headers.  Health
/// endpoints use this to distinguish an ordinary health probe from a request
/// that should be dispatched through the proxy fallback.
pub(crate) fn has_http_proxy_headers(headers: &http::HeaderMap) -> bool {
    [
        tunnel_http_forward::proxy::EXIT_NODE_ID,
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        tunnel_http_forward::proxy::SERVICE_ID,
        tunnel_http_forward::proxy::WORKLOAD_AUTHORIZATION,
        // These names were never a supported relay target.  Keep them in the
        // proxy-header gate so an attempted override cannot accidentally make
        // a health request look like an ordinary probe.
        "x-destination-host",
        "x-destination-scheme",
        // A request using retired selectors must not receive a health 200.
        "x-client-id",
        "x-client-group-id",
    ]
    .into_iter()
    .any(|name| headers.contains_key(name))
}

fn singleton_proxy_header<'a>(
    headers: &'a http::HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, HttpProxyTargetError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(HttpProxyTargetError::DuplicateHeader);
    }
    value
        .to_str()
        .map(Some)
        .map_err(|_| HttpProxyTargetError::MalformedHeader)
}

/// A workload credential never authenticates the caller to the relay.
/// Reject a second copy of the caller's own token, even under another scheme.
fn validate_proxy_credentials(headers: &http::HeaderMap) -> Result<bool, HttpProxyTargetError> {
    use tunnel_http_forward::proxy::{WORKLOAD_AUTHORIZATION, valid_workload_authorization};
    singleton_proxy_header(headers, "authorization")?;
    let Some(value) = singleton_proxy_header(headers, WORKLOAD_AUTHORIZATION)? else {
        return Ok(false);
    };
    if !valid_workload_authorization(value)
        || value
            .split_once(' ')
            .is_some_and(|(_, token)| token == forwarded_bearer_token(headers))
    {
        return Err(HttpProxyTargetError::MalformedHeader);
    }
    Ok(true)
}

pub(super) fn forwards_workload(capabilities: &serde_json::Value) -> bool {
    crate::provisioning::opted_in(
        capabilities,
        crate::provisioning::FORWARD_AUTHORIZATION_CAPABILITY,
    )
}

/// Whether a service record allows connections.
pub(super) fn connects(capabilities: &serde_json::Value) -> bool {
    let is_proxy = capabilities
        .get(HTTP_FORWARD_PROFILE_CAPABILITY)
        .and_then(serde_json::Value::as_str)
        == Some(proxy::PROFILE_ID);
    let connect = capabilities
        .get(crate::provisioning::PROXY_OPTIONS_CAPABILITY)
        .and_then(|options| options.get("connect"));
    is_proxy && connect == Some(&serde_json::Value::Bool(true))
}

fn proxy_target_error() -> Response {
    error_response(
        StatusCode::BAD_REQUEST,
        "HTTP_INVALID_HEAD",
        "invalid request target",
        "not_dispatched",
    )
}

fn origin_path_and_query(
    version: http::Version,
    uri: &http::Uri,
) -> Result<String, HttpProxyTargetError> {
    // Hyper represents HTTP/2's :scheme and :authority pseudo-fields on the
    // request URI.  They identify the consumer-facing request, not the
    // upstream: the selected device service owns that configuration, so both
    // fields are intentionally ignored before the device head is built.  In
    // HTTP/1, however, scheme/authority means absolute-form, which is not a
    // valid public proxy target.
    if version != http::Version::HTTP_2 && (uri.scheme().is_some() || uri.authority().is_some()) {
        return Err(HttpProxyTargetError::InvalidTarget);
    }
    let path = uri
        .path_and_query()
        .map(http::uri::PathAndQuery::as_str)
        .ok_or(HttpProxyTargetError::InvalidTarget)?;
    if !path.starts_with('/') || path == "*" {
        return Err(HttpProxyTargetError::InvalidTarget);
    }
    Ok(path.to_owned())
}

fn parse_http_proxy_target(
    method: &http::Method,
    version: http::Version,
    uri: &http::Uri,
    headers: &http::HeaderMap,
) -> Result<HttpProxyTarget, HttpProxyTargetError> {
    if *method == http::Method::CONNECT
        || headers.contains_key(http::header::UPGRADE)
        || headers
            .get_all(http::header::CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    {
        return Err(HttpProxyTargetError::InvalidTarget);
    }
    selected_target(version, uri, headers)
}

/// The service that a request's headers select.
fn selected_target(
    version: http::Version,
    uri: &http::Uri,
    headers: &http::HeaderMap,
) -> Result<HttpProxyTarget, HttpProxyTargetError> {
    if [
        "x-destination-host",
        "x-destination-scheme",
        "x-client-id",
        "x-client-group-id",
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
    {
        return Err(HttpProxyTargetError::InvalidTarget);
    }
    let service_id = singleton_proxy_header(headers, tunnel_http_forward::proxy::SERVICE_ID)?
        .ok_or(HttpProxyTargetError::MissingHeader)?;
    let service_id = parse_uuid(service_id).map_err(|()| HttpProxyTargetError::MalformedHeader)?;
    let exit_node_id = singleton_proxy_header(headers, tunnel_http_forward::proxy::EXIT_NODE_ID)?;
    let exit_node_group_id =
        singleton_proxy_header(headers, tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID)?;
    let selector = match (exit_node_id, exit_node_group_id) {
        (Some(_), Some(_)) => return Err(HttpProxyTargetError::InvalidTarget),
        (None, None) => return Err(HttpProxyTargetError::MissingHeader),
        (Some(exit_node_id), None) => HttpProxySelector::ExitNode(
            parse_uuid(exit_node_id).map_err(|()| HttpProxyTargetError::MalformedHeader)?,
        ),
        (None, Some(exit_node_group_id)) => {
            let exit_node_group_id = parse_uuid(exit_node_group_id)
                .map_err(|()| HttpProxyTargetError::MalformedHeader)?;
            if exit_node_group_id.is_nil() {
                return Err(HttpProxyTargetError::InvalidTarget);
            }
            HttpProxySelector::Group(exit_node_group_id)
        }
    };
    Ok(HttpProxyTarget {
        selector,
        service_id,
        path_and_query: origin_path_and_query(version, uri)?,
    })
}

/// The target of a request whose service this process looked up itself.
fn addressed_target(
    addressed: &Addressed,
    version: http::Version,
    uri: &http::Uri,
) -> Result<HttpProxyTarget, HttpProxyTargetError> {
    let id = |id| parse_uuid(id).map_err(|()| HttpProxyTargetError::MalformedHeader);
    Ok(HttpProxyTarget {
        selector: HttpProxySelector::ExitNode(id(&addressed.device_id)?),
        service_id: id(&addressed.service_id)?,
        path_and_query: origin_path_and_query(version, uri)?,
    })
}

fn strip_proxy_selectors(headers: &mut http::HeaderMap) {
    for name in [
        tunnel_http_forward::proxy::EXIT_NODE_ID,
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        tunnel_http_forward::proxy::SERVICE_ID,
    ] {
        headers.remove(name);
    }
}

pub(super) fn proxy_group_capability_matches(
    capabilities: &serde_json::Value,
    group_id: Uuid,
) -> bool {
    let expected_group_id = group_id.to_string();
    capabilities
        .get(crate::provisioning::EXIT_NODE_GROUP_ID_CAPABILITY)
        .and_then(serde_json::Value::as_str)
        == Some(expected_group_id.as_str())
        && capabilities
            .get(HTTP_FORWARD_PROFILE_CAPABILITY)
            .and_then(serde_json::Value::as_str)
            == Some(tunnel_http_forward::proxy::PROFILE_ID)
}

/// The health-router middleware used by proxy-only mode.  A request without
/// proxy routing headers reaches the existing redacted health handler.  A
/// request with any proxy header is dispatched through the same fallback as
/// every other path, so `/readyz` and `/livez` cannot become an adapter bypass.
pub(crate) async fn http_proxy_health_gate(
    State(state): State<HttpState>,
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    if has_http_proxy_headers(request.headers()) {
        return http_proxy_route(State(state), request).await;
    }
    next.run(request).await
}

/// `ANY /v1/devices/{device}/services/{service}/http/{*path}`.
pub(crate) async fn http_forward_route(
    State(state): State<HttpState>,
    Path((device, service, _path)): Path<(String, String, String)>,
    request: Request,
) -> Response {
    http_forward_route_inner(
        state,
        request,
        PublicForwardTarget::ServicePath { device, service },
    )
    .await
}

/// `ANY /*path` in the HTTP-only proxy router.
pub(crate) async fn http_proxy_route(State(state): State<HttpState>, request: Request) -> Response {
    let request = match connect::asked(request) {
        Ok((asked, parts)) => return Box::pin(connect::serve(state, asked, parts)).await,
        Err(request) => request,
    };
    if websocket::is_opening(&request) {
        return Box::pin(websocket::open(state, request)).await;
    }
    http_forward_route_inner(state, request, PublicForwardTarget::HttpProxy).await
}

/// Whether an answer says that its exit, or the service behind it, had better
/// not get the next call.
fn failed(status: u16) -> bool {
    status == 429 || (500..600).contains(&status)
}

/// Whether an exit's answer to a CONNECT says that it could not reach the
/// target. Anyone who may connect can name one that is not there, and that must
/// not take the exit away from the calls of others.
fn missed(status: u16) -> bool {
    matches!(status, 502 | 504)
}

/// One authenticated call and the exact device and service it names.
struct ForwardTarget<'a> {
    exports: &'a HttpForwardExports,
    validated: &'a tunnel_catalog::ValidatedAccessToken,
    device_id: Uuid,
    service: &'a str,
    group: Option<Uuid>,
    ask: Ask,
    websocket: WebsocketAsk,
    /// This process named the service itself: see [`Addressed`].
    addressed: bool,
}

/// How a call asks for a WebSocket.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WebsocketAsk {
    /// It does not.
    No,
    /// With `upgrade`, as an HTTP/1.1 caller must.
    Opens,
    /// With a WebSocket key but no `upgrade`, or the other way round.
    Malformed,
}

struct AuthorizedForward {
    service_id: Uuid,
    grant: tunnel_catalog::GrantSnapshot,
    export: HttpForwardExport,
}

/// Check the exact service, its grant and the caller's token expiry. Without
/// `read` this is a fresh catalog read.
async fn authorize_forward(
    state: &HttpState,
    target: &ForwardTarget<'_>,
    read: Option<Box<tunnel_catalog::DeviceService>>,
) -> Result<AuthorizedForward, Response> {
    let &ForwardTarget {
        exports,
        validated,
        device_id,
        service,
        group,
        ask,
        websocket,
        addressed: _,
    } = target;
    let not_found = || {
        error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "not found",
            "not_dispatched",
        )
    };
    let (service_id, mut grant, capabilities) = service_and_grant_from_read(
        state,
        &validated.consumer,
        device_id,
        service,
        crate::HTTP_FORWARD_SERVICE_TYPE,
        read,
    )
    .await?;
    if group.is_some_and(|id| !proxy_group_capability_matches(&capabilities, id)) {
        return Err(not_found());
    }
    let now = Utc::now();
    if !grant.permits(
        &validated.consumer,
        device_id,
        service_id,
        ask.operation(),
        now,
    ) || !ask.is_served(&capabilities)
        || validated.expires_at <= now
    {
        crate::http::log_consumer_grant_refusal(
            "http-forward",
            &validated.consumer,
            device_id,
            Some(service_id),
        );
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "http export is not authorized",
            "not_dispatched",
        ));
    }
    grant.valid_until = grant.valid_until.min(validated.expires_at);
    // Gate 5: the authorized service's catalog record selects the profile.
    // A service naming no profile this relay serves is not an HTTP export
    // here; nothing is normalized, routed or opened for it.
    let export = if ask == Ask::Connect {
        exports.select_connect(&capabilities)
    } else {
        exports.select(&capabilities)
    };
    let Some(export) = export else {
        state
            .handle
            .http_forward_diagnostics()
            .record_ingress_rejection();
        return Err(not_found());
    };
    // Checked with the grant, so a service that stops allowing WebSockets
    // while a call waits for a full exit does not get one.
    if websocket == WebsocketAsk::Malformed
        || (websocket == WebsocketAsk::Opens && !export.profile.request.websockets())
    {
        return Err(proxy_target_error());
    }
    Ok(AuthorizedForward {
        service_id,
        grant,
        export,
    })
}

/// How one call ended, and the place that it still holds.
struct Ended<P> {
    report: ExchangeReport,
    outbound: Option<OutboundEnd>,
    inbound: Option<InboundEnd>,
    /// Held until the caller of [`until_over`] is done with the call.
    _place: Result<OwnedSemaphorePermit, P>,
}

/// Wait until a call is over at the exit too, and give its relay-wide permits
/// back as soon as nobody waits for it any more.
///
/// A call to an exit that has gone silent stays open until its deadline after
/// its caller has left. Two such exits used to hold every permit of a relay
/// with the default limits, and calls to all others were refused (LOSS-08).
///
/// What the call still holds then counts against `abandoned`. With no place
/// left there, the call keeps the permits that it has.
async fn until_over<P>(
    exchange: tunnel_http_bridge::ExchangeHandle,
    (outbound, inbound): (JoinHandle<OutboundEnd>, JoinHandle<InboundEnd>),
    abandoned: Arc<Semaphore>,
    permits: P,
) -> Ended<P> {
    let settled = exchange.settled();
    let release = async move {
        settled.await;
        abandoned.try_acquire_owned().map_err(|_| permits)
    };
    let (report, outbound, inbound, _place) =
        tokio::join!(exchange.report(), outbound, inbound, release);
    Ended {
        report,
        outbound: outbound.ok(),
        inbound: inbound.ok(),
        _place,
    }
}

/// A call that has its slot and its relay-wide permit back.
struct Waited {
    permit: OwnedSemaphorePermit,
    selection: Selection,
    wait: ExitWait,
}

/// Wait briefly for a slot on a full exit instead of refusing at once (task
/// row M6-C824). Nothing has been read from the body or sent to an exit. The
/// relay-wide permit is given back for the wait, so a waiting call does not
/// use up the capacity of other exits or tenants. The caller must check the
/// grant again before it dispatches.
///
/// The returned wait is still open. The caller ends it once the exit's owner
/// has answered the OPEN, see [`open_retry`].
///
/// The wait has a set length and a set number of places. When either is zero,
/// or no place is left, the call is refused at once.
async fn wait_for_exit(
    state: &HttpState,
    relay_permit: OwnedSemaphorePermit,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device: Uuid,
    service: Uuid,
) -> Result<Waited, Response> {
    let tenant = consumer.tenant_id;
    drop(relay_permit);
    let mut wait = ExitWait::begin(
        state.handle.http_forward_diagnostics(),
        Target {
            tenant,
            exit: Some(device),
            group: None,
        },
        state.limits.exit_wait(),
    );
    let selection = state
        .scoped_admission
        .wait(
            consumer.into(),
            vec![device],
            service,
            None,
            wait.deadline(),
        )
        .await
        .map_err(|refusal| wait_refused(&mut wait, refusal))?;
    wait.slot();
    resume_after_wait(state, selection, wait).await
}

/// As [`wait_for_exit`] for the first free slot in a group. An exit that has
/// since gone offline or lost its grant is passed over, as in a new selection.
async fn wait_for_group(
    state: &HttpState,
    relay_permit: OwnedSemaphorePermit,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    scope: super::exit_node_group::Scope,
    mut exits: Vec<Uuid>,
) -> Result<Waited, Response> {
    use super::exit_node_group::{select_device, still_available};

    drop(relay_permit);
    let mut wait = ExitWait::begin(
        state.handle.http_forward_diagnostics(),
        Target {
            tenant: scope.tenant,
            exit: None,
            group: Some(scope.group),
        },
        state.limits.exit_wait(),
    );
    loop {
        let selection = state
            .scoped_admission
            .wait(
                consumer.into(),
                exits,
                scope.service,
                Some(scope),
                wait.deadline(),
            )
            .await
            .map_err(|refusal| wait_refused(&mut wait, refusal))?;
        wait.slot();
        let available = still_available(state, consumer, scope, selection.device)
            .await
            .inspect_err(|response| wait.refused(response.status()))?;
        if available {
            return resume_after_wait(state, selection, wait).await;
        }
        drop(selection);
        // The caller's share is judged here as for a new call, which has a
        // relay-wide permit already. This one takes its own in `resume`, so its
        // caller can have one more call than its share until then.
        let choice = select_device(
            state,
            consumer,
            scope.group,
            scope.service,
            scope.ask,
            None,
            None,
        )
        .await
        .inspect_err(|response| wait.refused(response.status()))?;
        match choice {
            Choice::Selected(selection) => {
                return resume_after_wait(state, selection, wait).await;
            }
            Choice::Full { exits: full, .. } => {
                wait.requeue();
                exits = full;
            }
        }
    }
}

fn wait_refused(wait: &mut ExitWait, refusal: WaitRefusal) -> Response {
    wait.end(refusal);
    admission_limit_message(ADMISSION_LIMIT_RETRY_AFTER_MS, refusal.message())
}

/// Take a relay-wide permit again, see [`super::ScopedAdmission::resume`].
async fn resume_after_wait(
    state: &HttpState,
    mut selection: Selection,
    mut wait: ExitWait,
) -> Result<Waited, Response> {
    let permit = state
        .scoped_admission
        .resume(&mut selection, wait.deadline())
        .await
        .map_err(|refusal| wait_refused(&mut wait, refusal))?;
    // The relay may have lost its cluster membership during the wait.
    if let Some(response) = cluster_unready_response(state) {
        wait.refused(response.status());
        return Err(response);
    }
    Ok(Waited {
        permit,
        selection,
        wait,
    })
}

/// A checked call whose head may go to the exit.
struct PreparedForward {
    parts: http::request::Parts,
    scope: OwnerScope,
    service_id: Uuid,
    ask: Ask,
    export: HttpForwardExport,
    config: BridgeConfig,
    /// What the exit gets of `parts`, which stay as they are from here on.
    ingress: IngressRequest,
    websocket: bool,
    exchange_deadline: tokio::time::Instant,
}

impl PreparedForward {
    /// The body length the head declares.
    const fn declared(&self) -> Option<u64> {
        self.ingress.head.body_length
    }

    fn opening(&self, is_http_proxy: bool, body: &axum::body::Body) -> HttpOpening {
        match (is_http_proxy, &self.parts.method, self.declared()) {
            (false, _, _) => HttpOpening::Ordinary,
            (true, &http::Method::CONNECT, _) => HttpOpening::Connect,
            _ if self.websocket => HttpOpening::WebSocket,
            _ if self.parts.extensions.get::<WithoutOffer>().is_some() => HttpOpening::Proxy,
            (true, &http::Method::GET | &http::Method::HEAD, None | Some(0))
                if http_body::Body::is_end_stream(body) =>
            {
                HttpOpening::BodylessRead
            }
            (true, &http::Method::POST, Some(len @ 1..)) => HttpOpening::FixedPost(len),
            _ => HttpOpening::Proxy,
        }
    }
}

/// Turn the caller's head into the one the exit gets, or refuse it.
fn prepare_forward(
    state: &HttpState,
    target: &ForwardTarget<'_>,
    proxy_path: Option<&str>,
    mut parts: http::request::Parts,
    authorized: AuthorizedForward,
) -> Result<(PreparedForward, tunnel_catalog::GrantSnapshot), Response> {
    let AuthorizedForward {
        service_id,
        grant,
        mut export,
    } = authorized;
    let &ForwardTarget {
        exports,
        validated,
        device_id,
        ask,
        websocket,
        addressed,
        ..
    } = target;

    // Verified: remove the public credentials and map the public target onto
    // the export's own path before anything is normalized or forwarded.
    let is_http_proxy = proxy_path.is_some();
    let path = match proxy_path {
        Some(path_and_query) => path_and_query.to_owned(),
        None => {
            let Some(path) = export_path(&parts.uri) else {
                return Err(error_response(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "not found",
                    "not_dispatched",
                ));
            };
            match parts.uri.query() {
                Some(query) => format!("{path}?{query}"),
                None => path,
            }
        }
    };
    let Ok(uri) = http::Uri::try_from(path) else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "HTTP_INVALID_HEAD",
            "invalid request target",
            "not_dispatched",
        ));
    };
    parts.uri = uri;
    if addressed {
        // Its credentials are for the service, and it named no selector.
        join_cookies(&mut parts.headers);
    } else {
        strip_public_credentials(&mut parts.headers, &export.profile.request.headers);
        if export.profile.request.headers.passes_through() {
            strip_client_claims(&mut parts.headers);
        }
    }
    if is_http_proxy && !addressed {
        strip_proxy_selectors(&mut parts.headers);
        if let Some(value) = parts
            .headers
            .get_mut(tunnel_http_forward::proxy::WORKLOAD_AUTHORIZATION)
        {
            value.set_sensitive(true);
        }
    }
    strip_default_client_headers(&mut parts.headers, &export.profile.request.headers);
    // M3-04: the device cannot see the authenticated principal, so the
    // ingress — the only endpoint that verified the consumer credential —
    // hands it an opaque per-principal binding.  A consumer that presents the
    // header itself is refused here: the value is never taken from the
    // request, and never merely overwritten, so a forged binding can neither
    // reach the device nor be confused with a derived one.
    if let Some(refusal) = refuse_consumer_principal_binding(&parts.headers) {
        state
            .handle
            .http_forward_diagnostics()
            .record_ingress_rejection();
        return Err(refusal);
    }
    if export
        .profile
        .request
        .headers
        .allows(tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING)
    {
        let binding = principal_binding(
            grant.tenant_id,
            validated.consumer.principal_id,
            device_id,
            service_id,
        );
        parts.headers.insert(
            principal_binding_header(),
            principal_binding_value(&binding),
        );
    }
    // A head the bridge would refuse is refused here, before any owner
    // route, peer stream or tunnel stream exists: a malformed or forbidden
    // head must not amplify into peer→owner→device admission work.
    let ingress = match tunnel_http_bridge::normalize::request_head(&parts, &export.profile.request)
    {
        Ok(ingress) => ingress,
        Err(error) => {
            state
                .handle
                .http_forward_diagnostics()
                .record_ingress_rejection();
            return Err(ingress_head_rejection(
                error,
                &parts.headers,
                &export.profile.request.headers,
            ));
        }
    };

    // The exchange never outlives the consumer's verified token.
    let token_remaining = (validated.expires_at - Utc::now())
        .to_std()
        .unwrap_or_default();
    let limits = if websocket == WebsocketAsk::Opens {
        tunnel_http_bridge::websocket::bridge_config(export.config)
            .map_err(|_| proxy_target_error())?
    } else {
        export.config
    };
    let config = if token_remaining < limits.deadline() {
        match limits.with_deadline(token_remaining) {
            Ok(config) => config,
            Err(_) => {
                let refused =
                    refused_consumer_token_response("consumer token expired before dispatch");
                let Some(oidc) = state.oidc.as_ref() else {
                    return Err(refused);
                };
                return Err(authorization::with_bearer_challenge(
                    refused,
                    exports,
                    &parts.headers,
                    &parts.uri,
                    &OidcError::ClaimsRejected,
                    &authorization::scopes_supported(oidc),
                ));
            }
        }
    } else {
        limits
    };
    let exchange_deadline = tokio::time::Instant::now() + config.discard_bound();
    // Whoever sends the call can want plain bodies too, not only the service.
    export.body_zstd &= parts.extensions.get::<PlainBodies>().is_none();
    let prepared = PreparedForward {
        parts,
        scope: OwnerScope::new(grant.tenant_id, device_id),
        service_id,
        ask,
        export,
        config,
        ingress,
        websocket: websocket == WebsocketAsk::Opens,
        exchange_deadline,
    };
    Ok((prepared, grant))
}

/// Which relay owns the exit. `None` on a relay without peers.
type ForwardRoute = Option<(Arc<PeerRuntime>, OwnerRoute)>;

/// `read` is the owner that came with the caller's grant, where it did.
async fn owner_route(
    state: &HttpState,
    scope: OwnerScope,
    read: Option<OwnerReadAt>,
) -> Result<ForwardRoute, PeerRuntimeError> {
    let Some(peer) = state.peer.clone() else {
        return Ok(None);
    };
    let route = super::consumer_route(state, &peer, scope, read).await?;
    Ok(Some((peer, route)))
}

/// M3-11: a refused credential names the protected-resource metadata, so a
/// standard MCP client can discover how to authenticate. The refusal itself is
/// the one every route gives.
fn refused_credential(
    error: &OidcError,
    exports: &HttpForwardExports,
    oidc: &tunnel_catalog::OidcVerifier,
    headers: &HeaderMap,
    uri: &axum::http::Uri,
) -> Response {
    let mut response = consumer_authentication_response(error, "http-forward");
    if let Some(challenge) = authorization::bearer_challenge(
        authorization::resource_origin(exports, headers, uri).as_deref(),
        &authorization::resource_path(exports, uri),
        error,
        &authorization::scopes_supported(oidc),
    ) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, challenge);
    }
    response
}

/// On the answer of a call that the exit refused because its offer had ended.
/// Nothing of the call ran.
#[derive(Clone, Copy, Default)]
struct OfferExpired {
    // A second OPEN shares the original clock on this ingress.
    first_wait: Option<tokio::time::Instant>,
}

/// On a call that is opened once more, now without an offer.
#[derive(Clone, Copy)]
struct WithoutOffer;

/// Forward one call. A read whose offer reached the exit too late is opened
/// once more in the ordinary way (task row WAIT-05). It has no body, and the
/// exit said that it admitted nothing. The second time starts from the
/// caller's own head, so the token, the grant and the owner are read again.
///
/// Not an `async fn`: a call that waits for its place is held in one, and
/// that would keep room for the request twice.
fn http_forward_route_inner(
    state: HttpState,
    request: Request,
    target: PublicForwardTarget,
) -> impl Future<Output = Response> {
    let read = matches!(*request.method(), http::Method::GET | http::Method::HEAD)
        && matches!(target, PublicForwardTarget::HttpProxy)
        && state.limits.http_open_reservations
        && http_body::Body::is_end_stream(request.body());
    let (request, again) = if read {
        let (parts, body) = request.into_parts();
        let mut again = Box::new((state.clone(), parts.clone()));
        again.1.extensions.insert(WithoutOffer);
        (Request::from_parts(parts, body), Some(again))
    } else {
        (request, None)
    };
    forward_once(state, request, target, None).then(move |response| {
        let Some((again, expired)) = again.zip(response.extensions().get::<OfferExpired>()) else {
            return Either::Right(std::future::ready(response));
        };
        tracing::debug!(phase = "http_forward_offer_expired_reopen");
        let (state, parts) = *again;
        let request = Request::from_parts(parts, axum::body::Body::empty());
        let target = PublicForwardTarget::HttpProxy;
        Either::Left(Box::pin(forward_once(
            state,
            request,
            target,
            expired.first_wait,
        )))
    })
}

async fn forward_once(
    state: HttpState,
    mut request: Request,
    target: PublicForwardTarget,
    mut first_wait: Option<tokio::time::Instant>,
) -> Response {
    let stage_start = matches!(&target, PublicForwardTarget::HttpProxy).then(Instant::now);
    if !crate::relay_beacon::ROLLING_UPDATE
        && let Some(response) = cluster_unready_response(&state)
    {
        return response;
    }
    let Some(exports) = state.http_forward.clone() else {
        return error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "not found",
            "not_dispatched",
        );
    };
    let proxy_only = is_http_proxy_only(&exports);
    if proxy_only != matches!(&target, PublicForwardTarget::HttpProxy) {
        return error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "not found",
            "not_dispatched",
        );
    }
    let (Some(_), Some(oidc)) = (state.catalog.as_ref(), state.oidc.as_ref()) else {
        return gateway_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "AUTHORIZATION_UNAVAILABLE",
            "not_dispatched",
        );
    };
    // Only this process can have attached one: see `Addressed`.
    let addressed = request.extensions_mut().remove::<Addressed>();
    // Nor can a CONNECT come here from outside: `connect::serve` makes it.
    let connects = request.method() == http::Method::CONNECT
        && (addressed.is_some() || request.extensions().get::<connect::Opening>().is_some());
    let headers = request.headers();
    let authorization = match &addressed {
        Some(addressed) => Cow::Owned(format!("Bearer {}", addressed.bearer)),
        None => Cow::Borrowed(bearer(headers)),
    };
    // Check the token before taking a bounded place for a broken route.
    // enter() authenticates it again after the wait, including key changes.
    if crate::relay_beacon::ROLLING_UPDATE && !cluster_is_ready(&state) {
        if let Err(error) = oidc.identify(&authorization) {
            return refused_credential(&error, &exports, oidc, headers, request.uri());
        }
        let began = *first_wait.get_or_insert_with(tokio::time::Instant::now);
        if let Some(response) = open_retry::still_unready(&state, began).await {
            return response;
        }
    }
    // The caller is known before the call takes a place here, so a request
    // without a valid token never holds one.
    let (claims, permit) = match state
        .enter(oidc, &authorization, request.extensions().get())
        .await
    {
        Ok(entered) => entered,
        Err(NotEntered::Full) => return admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS),
        Err(NotEntered::Unready) => return cluster_unready_error(),
        Err(NotEntered::Refused(error)) => {
            return refused_credential(&error, &exports, oidc, headers, request.uri());
        }
    };
    drop(authorization);
    // What a running call needs is large, and a waiting one does without it.
    let known = KnownCall {
        exports,
        target,
        addressed,
        connects,
        claims,
        permit,
        stage_start,
        first_wait,
    };
    Box::pin(forward_with_place(state, request, known)).await
}

/// A call whose caller is known and which has one of the relay's places.
struct KnownCall {
    exports: Arc<HttpForwardExports>,
    target: PublicForwardTarget,
    addressed: Option<Addressed>,
    connects: bool,
    claims: tunnel_catalog::ValidatedClaims,
    permit: OwnedSemaphorePermit,
    stage_start: Option<Instant>,
    first_wait: Option<tokio::time::Instant>,
}

/// Forward one call and tell its exit's counts, where calls are counted, how
/// it was answered.
async fn forward_with_place(state: HttpState, request: Request, known: KnownCall) -> Response {
    let mut watch = None;
    let connects = known.connects;
    let response = forward_known_call(state, request, known, &mut watch).await;
    if let Some(watch) = watch {
        let status = response.status().as_u16();
        let of_target = connects
            && missed(status)
            && response
                .extensions()
                .get::<tunnel_http_bridge::FromDevice>()
                .is_some();
        if of_target {
            watch.answered_of_target();
        } else {
            watch.answered(failed(status));
        }
    }
    response
}

async fn forward_known_call(
    state: HttpState,
    request: Request,
    known: KnownCall,
    watch: &mut Option<Arc<CallWatch>>,
) -> Response {
    let KnownCall {
        exports,
        target,
        addressed,
        connects,
        claims,
        mut permit,
        mut stage_start,
        first_wait,
    } = known;
    let (Some(catalog), Some(oidc)) = (state.catalog.as_ref(), state.oidc.as_ref()) else {
        return failure_outcome("AUTHORIZATION_UNAVAILABLE", "not_dispatched");
    };
    let proxy_only = is_http_proxy_only(&exports);
    let headers = request.headers();
    // Parse the selector once. Keep malformed-target errors behind the
    // bearer challenge. Only a scoped and verified request can combine the
    // identity and selection reads.
    let proxy = if let Some(addressed) = &addressed {
        addressed_target(addressed, request.version(), request.uri())
            .ok()
            .map(|target| (target, if connects { Ask::Connect } else { Ask::Http }))
    } else if connects {
        selected_target(request.version(), request.uri(), headers)
            .ok()
            .map(|target| (target, Ask::Connect))
    } else if proxy_only {
        validate_proxy_credentials(headers)
            .ok()
            .and_then(|workload| {
                parse_http_proxy_target(request.method(), request.version(), request.uri(), headers)
                    .ok()
                    .map(|target| (target, if workload { Ask::Workload } else { Ask::Http }))
            })
    } else {
        None
    };
    // A request that names one device and one service by identifier reads both
    // with the consumer's identity.  That read says nothing about the owner,
    // so it is the same read on a relay with peers.
    let pinned_target = match (&proxy, &target) {
        (Some((target, _)), _) => match target.selector {
            HttpProxySelector::ExitNode(device_id) => Some((device_id, target.service_id)),
            HttpProxySelector::Group(_) => None,
        },
        (None, PublicForwardTarget::ServicePath { device, service }) => {
            match (parse_uuid(device), ServiceTarget::parse(service)) {
                (Ok(device_id), ServiceTarget::Id(service_id)) => Some((device_id, service_id)),
                _ => None,
            }
        }
        (None, PublicForwardTarget::HttpProxy) => None,
    };
    let asked = match &proxy {
        Some((_, ask)) => *ask,
        None if connects => Ask::Connect,
        None => Ask::Http,
    };
    // The time to choose begins with the read of the caller, also when that
    // read brings no group. An exit from a kept list is chosen before it.
    let (mut prefetched, mut chosen) = (None, None);
    let mut read_start = crate::routing::AuthorityReadStart::here();
    let authentication = match (&proxy, pinned_target) {
        (_, Some((device_id, service_id))) => {
            let query = tunnel_catalog::ServiceQuery::Device {
                device_id,
                service_id,
                operation: asked.operation(),
                owner: state.peer.is_some(),
            };
            oidc.resolve_for_service(&**catalog, claims, None, query)
                .await
        }
        (
            Some((
                HttpProxyTarget {
                    selector: HttpProxySelector::Group(group),
                    service_id,
                    ..
                },
                ask,
            )),
            None,
        ) => {
            let budget =
                super::exit_node_group::SelectionBudget::new(state.limits.operation_timeout);
            let named = Named {
                group: *group,
                service: *service_id,
                ask: *ask,
            };
            let identify = identify(&state, oidc, &**catalog, claims, named);
            match budget.run(identify).await {
                Ok(admitted) => admitted.map(|it| {
                    read_start = it.since;
                    let read = match it.read {
                        GroupRead::Exit(selection) => {
                            chosen = Some(selection);
                            None
                        }
                        GroupRead::All(read) => read.map(|read| (read, it.since)),
                    };
                    prefetched = Some(Prefetched { budget, read });
                    (it.caller, None)
                }),
                Err(response) => return response,
            }
        }
        _ => oidc
            .resolve_for_scope(&**catalog, claims, None, asked.operation())
            .await
            .map(|v| (v, None)),
    };
    let (validated, read) = match authentication {
        Ok(value) => value,
        Err(error) => return refused_credential(&error, &exports, oidc, headers, request.uri()),
    };
    let mut pinned = match read {
        None => None,
        Some(tunnel_catalog::ServiceRead::Device(snapshot)) if pinned_target.is_some() => {
            Some(snapshot)
        }
        Some(_) => return failure_outcome("AUTHORIZATION_UNAVAILABLE", "not_dispatched"),
    };
    let identity_us = proxy_stage_us(&mut stage_start);
    let bearer_token = match &addressed {
        Some(addressed) => addressed.bearer.to_string(),
        None => forwarded_bearer_token(headers).to_owned(),
    };
    // Set for a call that waited. It ends once the owner answers the OPEN.
    let mut wait: Option<ExitWait> = None;
    let (device_id, service, proxy_path, group, ask) = match target {
        PublicForwardTarget::ServicePath { device, service } => {
            let Ok(id) = parse_uuid(&device) else {
                return error_response(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "not found",
                    "not_dispatched",
                );
            };
            (id, service, None, None, Ask::Http)
        }
        PublicForwardTarget::HttpProxy => {
            let Some((target, ask)) = proxy else {
                return proxy_target_error();
            };
            let (device_id, group) = match target.selector {
                HttpProxySelector::ExitNode(id) => (id, None),
                HttpProxySelector::Group(group_id) => {
                    let choice = match chosen.take() {
                        Some(selection) => Ok(Choice::Selected(selection)),
                        None => {
                            super::exit_node_group::select_device(
                                &state,
                                &validated.consumer,
                                group_id,
                                target.service_id,
                                ask,
                                None,
                                prefetched.take(),
                            )
                            .await
                        }
                    };
                    let mut selection = match choice {
                        Ok(Choice::Selected(selection)) => selection,
                        // The exact service and grant are read after this wait.
                        Ok(Choice::Full { scope, exits }) => {
                            match wait_for_group(&state, permit, &validated.consumer, scope, exits)
                                .await
                            {
                                Ok(waited) => {
                                    permit = waited.permit;
                                    wait = Some(waited.wait);
                                    waited.selection
                                }
                                Err(response) => return response,
                            }
                        }
                        Err(response) => return response,
                    };
                    pinned = selection.read.take();
                    (selection.device, Some((group_id, selection.permit)))
                }
            };
            (
                device_id,
                target.service_id.to_string(),
                Some(target.path_and_query),
                group,
                ask,
            )
        }
    };
    let selection_us = proxy_stage_us(&mut stage_start);
    // A WebSocket is asked for with `upgrade`, and only where it is allowed.
    let opens_websocket = request.extensions().get::<websocket::Opening>().is_some();
    let names_websocket = request.headers().contains_key(header::SEC_WEBSOCKET_KEY);
    let websocket = match (opens_websocket, names_websocket) {
        _ if !proxy_only => WebsocketAsk::No,
        (true, true) => WebsocketAsk::Opens,
        (false, false) => WebsocketAsk::No,
        _ => WebsocketAsk::Malformed,
    };
    let mut target = ForwardTarget {
        exports: &exports,
        validated: &validated,
        device_id,
        service: &service,
        group: group.as_ref().map(|(id, _)| *id),
        ask,
        websocket,
        addressed: addressed.is_some(),
    };
    // Read with the grant and used only once that grant is judged.
    let mut owner_read = pinned
        .as_mut()
        .and_then(|read| read.owner.take())
        .map(|owner| (owner, read_start));
    let grant = authorize_forward(&state, &target, pinned);
    let mut authorized =
        match open_retry::before_dispatch(open_retry::slot_deadline(wait.as_ref()), grant).await {
            Some(Ok(value)) => value,
            Some(Err(response)) => {
                if let Some(wait) = &mut wait {
                    wait.refused(response.status());
                }
                return response;
            }
            None => return open_retry::expired(wait.as_mut()),
        };
    // An address has its own count of them, by account.
    let caller = (authorized.grant.tenant_id, validated.consumer.principal_id);
    let place = |exit| {
        if !connects || addressed.is_some() {
            return Ok(None);
        }
        match state.connects.take(&state.limits, caller, exit) {
            Some(place) => Ok(Some(Arc::new(place))),
            None => Err(admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS)),
        }
    };
    let mut held_place = match place(device_id) {
        Ok(place) => place,
        Err(response) => {
            if let Some(wait) = &mut wait {
                wait.refused(response.status());
            }
            return response;
        }
    };
    let grant_us = proxy_stage_us(&mut stage_start);
    let mut scope_permit = match group {
        Some((_, permit)) => permit,
        None => {
            let tenant = authorized.grant.tenant_id;
            match state
                .scoped_admission
                .try_call(
                    Behind {
                        exit: OwnerScope::new(tenant, device_id),
                        service: authorized.service_id,
                    },
                    validated.consumer.principal_id,
                )
                .await
            {
                Some(permit) => permit,
                None if proxy_path.is_some() => {
                    let waited = wait_for_exit(
                        &state,
                        permit,
                        &validated.consumer,
                        device_id,
                        authorized.service_id,
                    )
                    .await;
                    let Waited {
                        permit: relay,
                        selection,
                        wait: mut waited,
                    } = match waited {
                        Ok(waited) => waited,
                        Err(response) => return response,
                    };
                    permit = relay;
                    // The grant above is as old as the wait. Read it again.
                    let deadline = open_retry::slot_deadline(Some(&waited));
                    let grant = authorize_forward(&state, &target, None);
                    authorized = match open_retry::before_dispatch(deadline, grant).await {
                        Some(Ok(value)) => value,
                        Some(Err(response)) => {
                            waited.refused(response.status());
                            return response;
                        }
                        None => return open_retry::expired(Some(&mut waited)),
                    };
                    wait = Some(waited);
                    // The owner above is as old as the wait, too.
                    owner_read = None;
                    selection.permit
                }
                None => return admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS),
            }
        }
    };
    // The grant was read after the wait, and the token's key can have been
    // withdrawn during it.
    if let Some(wait) = &mut wait
        && let Err(error) = oidc.identify(&format!("Bearer {bearer_token}"))
    {
        let headers = request.headers();
        let response = refused_credential(&error, &exports, oidc, headers, request.uri());
        wait.refused(response.status());
        return response;
    }
    let (mut parts, mut body) = request.into_parts();
    let is_http_proxy = proxy_path.is_some();
    let mut retry = Retry::new(first_wait);
    let mut known_route = None;
    let mut admission_us = 0;
    // For whoever carries the connection, to ask whether it may go on.
    let admitted = |prepared: &PreparedForward, place| {
        connects.then(|| connect::Admitted {
            consumer: validated.consumer.clone(),
            device_id: prepared.scope.device_id,
            service_id: prepared.service_id,
            place,
        })
    };
    // Nothing has left the caller's body until this loop ends. Only a call
    // that waited for its slot, or whose exit is on its way to another relay,
    // runs it more than once. The loop can end before a remote owner has
    // answered. Its refusal then comes further down.
    let (prepared, registration, opening) = loop {
        // A call that moved to another exit leaves a refusal behind.
        if let Some(left) = std::mem::replace(watch, scope_permit.watch.clone())
            && !watch.as_ref().is_some_and(|now| Arc::ptr_eq(now, &left))
        {
            left.answered(true);
        }
        let spare = (wait.is_some() || state.peer.is_some()).then(|| parts.clone());
        let (prepared, grant) =
            match prepare_forward(&state, &target, proxy_path.as_deref(), parts, authorized) {
                Ok(prepared) => prepared,
                Err(response) => {
                    if let Some(wait) = &mut wait {
                        wait.head_refused(response.status());
                    }
                    return response;
                }
            };
        let dispatch_by = retry
            .until()
            .filter(|_| crate::relay_beacon::ROLLING_UPDATE)
            .or_else(|| open_retry::slot_deadline(wait.as_ref()));
        let route = match known_route.take() {
            Some(route) => route,
            None => {
                let lookup = owner_route(&state, prepared.scope, owner_read.take());
                let Some(route) = open_retry::before_dispatch(dispatch_by, lookup).await else {
                    return open_retry::expired(wait.as_mut());
                };
                route
            }
        };
        // The owner can have changed since the sender chose this way for it.
        if let Ok(Some((_, route @ OwnerRoute::Remote { .. }))) = &route
            && let Some(relays) = addressed.as_ref().and_then(|it| it.relays.as_ref())
        {
            let takes = relays.take_it(route.node_id(), route.boot_id());
            // The answer can take longer than a call that waits has left, and
            // no further try begins after that.
            let tried = retry.until();
            let until = tried.or_else(|| wait.as_ref().map(ExitWait::deadline));
            let takes = match until {
                Some(deadline) => tokio::time::timeout_at(deadline, takes)
                    .await
                    .ok()
                    .filter(|_| tried.is_none() || tokio::time::Instant::now() < deadline),
                None => Some(takes.await),
            };
            if takes != Some(true) {
                let response = gateway_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "PEER_UNAVAILABLE",
                    "not_dispatched",
                );
                match (&mut wait, takes) {
                    (Some(wait), None) => wait.end(WaitOutcome::ExitNotReady),
                    (Some(wait), Some(_)) => wait.refused(response.status()),
                    (None, _) => {}
                }
                return response;
            }
        }
        admission_us += proxy_stage_us(&mut stage_start);
        let scope = prepared.scope;
        let owner = match &route {
            Ok(Some((_, route))) => Some(route.owner_token().clone()),
            _ => None,
        };
        let opened = match route {
            Ok(route) => {
                open_exchange(
                    &state,
                    route,
                    &prepared,
                    grant,
                    prepared.opening(is_http_proxy, &body),
                    &validated,
                    &bearer_token,
                    // A call that waited may move to another exit when its
                    // owner refuses, so its body stays here until the owner
                    // has answered.
                    if wait.is_some() {
                        RequestStart::Admitted
                    } else {
                        RequestStart::AtOnce
                    },
                    watch.as_ref(),
                    dispatch_by,
                )
                .await
            }
            Err(error) => Err(OpenRefusal::Peer(error)),
        };
        let (refusal, unsent) = match opened {
            Ok(opened) => {
                if let Some(wait) = &mut wait {
                    wait.end(WaitOutcome::Admitted);
                }
                let remote = match opened {
                    Opened::Local {
                        registration,
                        opening,
                    } => break (prepared, registration, opening),
                    Opened::Remote(remote) => remote,
                };
                let permits = (permit, scope_permit);
                let admitted = admitted(&prepared, held_place.clone());
                let sent = forward_remote(&state, remote, prepared, body, permits).await;
                let unread = match sent {
                    Ok(response) => {
                        return connect::admit(retry.carry_offer_clock(response), admitted);
                    }
                    Err(unread) => *unread,
                };
                (body, permit, scope_permit) = (unread.body, unread.relay, unread.slot);
                (unread.refusal, false)
            }
            Err(OpenRefusal::WaitExpired) => return open_retry::expired(wait.as_mut()),
            // The request follows only an open that succeeded.
            Err(refusal) => (refusal, true),
        };
        let Some(spare) = spare else {
            return refusal.into_response();
        };
        let refused = Refused {
            scope,
            owner,
            refusal,
            unsent,
        };
        let held = Held {
            relay: permit,
            slot: &mut scope_permit,
        };
        match retry
            .again(&state, &mut target, held, &mut wait, refused)
            .await
        {
            Ok(next) => {
                permit = next.permit;
                if crate::relay_beacon::ROLLING_UPDATE
                    && let Err(error) = oidc.identify(&format!("Bearer {bearer_token}"))
                {
                    return refused_credential(&error, &exports, oidc, &spare.headers, &spare.uri);
                }
                // A group's call can go on at another exit.
                if target.device_id != scope.device_id {
                    drop(held_place.take());
                    held_place = match place(target.device_id) {
                        Ok(place) => place,
                        Err(response) => return response,
                    };
                }
                (authorized, known_route) = (next.authorized, Some(next.route));
            }
            Err(response) => return response,
        }
        parts = spare;
    };
    let admitted = admitted(&prepared, held_place);
    let (from_device_tx, from_device_rx, response_handoff) = channel(HANDOFF_CAPACITY);

    let PreparedForward {
        parts,
        scope: OwnerScope {
            tenant_id,
            device_id: _,
        },
        service_id,
        ask: _,
        export,
        config,
        ingress,
        websocket: _,
        exchange_deadline: _,
    } = prepared;
    let write_mode = ActorWriteMode::for_request(is_http_proxy, ingress.head.body_length);
    let request = http::Request::from_parts(parts, body);
    let diagnostics = state.handle.http_forward_diagnostics().clone();

    let mut registration = *registration;
    let watch = watches_principal_sessions(&export).then_some(validated.consumer);
    let bodyless_reply = request.method() == http::Method::HEAD;
    let open_us = proxy_stage_us(&mut stage_start);
    if let Some(consumer) = watch {
        state.handle.watch_principal_sessions(
            registration.base.key.clone(),
            consumer,
            service_id,
            tenant_id,
        );
    }
    let key = registration.base.key.clone();
    let stream_id = registration.base.stream_id;
    let operation_id = registration.base.operation_id.clone();
    let growth = (key.clone(), operation_id.clone());
    let mut cleanup = state.handle.echo_cleanup_guard(
        key.clone(),
        stream_id,
        operation_id.clone(),
        registration.base.place.take(),
        None,
    );
    let open_refusal = registration.base.open_refusal_handle();
    let result_status = registration.result_status.clone();
    let body_zstd = registration.body_zstd;
    let (to_device_tx, to_device_rx, request_handoff) =
        channel(registration.request_handoff_capacity);
    let (writer, reader, signal_task, freeze) = carriers(&state.handle, registration, write_mode);
    let outbound = tokio::spawn(pump_outbound(to_device_rx, writer));
    let inbound = tokio::spawn(pump_inbound(reader, from_device_tx));
    let (exchange, head) = begin_normalized(
        ingress,
        request,
        export.profile,
        config.with_body_zstd(body_zstd),
        to_device_tx,
        from_device_rx,
        freeze,
    );
    // As for the remote route: recorded even if the consumer leaves
    // before any response head (M3-14).
    let (body_stats_tx, body_stats_rx) = tokio::sync::oneshot::channel();
    let handle = state.handle.clone();
    let abandoned = state.scoped_admission.abandoned();
    tokio::spawn(async move {
        // The exit's slot stays taken until the exchange is over there.
        let relay_wide = (permit, scope_permit.take_share());
        let _slot = scope_permit;
        let Ended {
            report,
            outbound: outbound_end,
            inbound: inbound_end,
            _place,
        } = until_over(exchange, (outbound, inbound), abandoned, relay_wide).await;
        if report.error.is_some() && crate::http_forward_diagnostics::exchange_log_enabled() {
            // M6-C190: how each carrier pump ended, beside the
            // exchange record logged by `record_exchange`.
            tracing::warn!(
                target: "tunnel_relay::http_forward_exchange",
                phase = "http_forward_exchange_pumps",
                stream_id,
                outbound = ?outbound_end,
                inbound = ?inbound_end,
            );
        }
        let body_stats: std::sync::Arc<QueueStats> = body_stats_rx.await.unwrap_or_default();
        signal_task.abort();
        if let Some(refusal) = report.body_zstd {
            let call = RefusedCall {
                role: "ingress_local",
                direction: "response",
                tenant_id: key.tenant_id,
                device_id: key.device_id,
                session: Some((&key, stream_id)),
                request_id: None,
            };
            log_refused_call(&call, refusal);
        }
        if matches!(
            timeout(
                Duration::from_secs(5),
                handle.close_echo_stream_with_cause(key, stream_id, operation_id, None),
            )
            .await,
            Ok(true)
        ) {
            cleanup.disarm();
        }
        record_exchange(
            &diagnostics,
            "ingress_local",
            None,
            Some(stream_id),
            &request_handoff,
            &response_handoff,
            &body_stats,
            None,
            report,
            body_zstd,
        );
    });
    let response = head.await;
    let _ = body_stats_tx.send(response.body().stats());
    if let Some(explained) = explain_interruption(
        &response,
        matches!(opening, HttpOpening::FixedPost(_)),
        &open_refusal,
        &result_status,
    )
    .await
    {
        return retry.carry_offer_clock(explained);
    }
    if is_http_proxy
        && !bodyless_reply
        && let Some(declared) = large_reply_length(&response)
    {
        let (key, operation_id) = growth;
        state
            .handle
            .grow_http_response(key, stream_id, operation_id, declared);
    }
    // A bridge failure has a GatewayError extension. Count only
    // completed origin heads, including application error statuses.
    if is_http_proxy && response.extensions().get::<GatewayError>().is_none() {
        state
            .handle
            .http_forward_diagnostics()
            .record_http_proxy_local_head([
                identity_us,
                selection_us,
                grant_us,
                admission_us,
                open_us,
                proxy_stage_us(&mut stage_start),
            ]);
    }
    connect::admit(response.map(axum::body::Body::new), admitted)
}

/// A call that its remote owner refused before anything of it ran, with all
/// that another try needs.
struct RefusedUnread {
    refusal: OpenRefusal,
    body: axum::body::Body,
    relay: OwnedSemaphorePermit,
    slot: ScopedAdmissionPermit,
}

/// What the handler of a forwarded call tells the task that ends and records
/// it.
enum Told {
    /// The head went to the consumer, with these counts of its body.
    Head(std::sync::Arc<QueueStats>),
    /// The owner refused the call before it ran. Its permits may be wanted
    /// for another try.
    RefusedUnread(
        tokio::sync::oneshot::Sender<(Option<OwnedSemaphorePermit>, ScopedAdmissionPermit)>,
    ),
}

/// Run a call that is open at a remote owner, or may be refused by it yet.
async fn forward_remote(
    state: &HttpState,
    opened: OpenedRemote,
    prepared: PreparedForward,
    body: axum::body::Body,
    (relay, mut slot): (OwnedSemaphorePermit, ScopedAdmissionPermit),
) -> Result<Response, Box<RefusedUnread>> {
    let OpenedRemote {
        hop,
        request_id,
        aggregate,
        body_zstd,
    } = opened;
    let (from_device_tx, from_device_rx, response_handoff) = channel(HANDOFF_CAPACITY);

    let PreparedForward {
        parts,
        scope:
            OwnerScope {
                tenant_id,
                // The exit that took the call. A group call may have moved to it.
                device_id,
            },
        service_id: _,
        ask: _,
        export,
        config,
        ingress,
        websocket: _,
        exchange_deadline,
    } = prepared;
    // Whatever goes to an owner before its answer can be taken back until then.
    let (body, rewind) = match &hop {
        RemoteHop::Admitted(_) => (body, None),
        RemoteHop::Unanswered(_) => {
            let (body, rewind) = rewind::lend(body);
            (body, Some(rewind))
        }
    };
    let mut request = http::Request::from_parts(parts, body);
    // The exit's slot stays taken until the exchange is over there.
    let share = slot.take_share();
    let abandoned = state.scoped_admission.abandoned();
    let diagnostics = state.handle.http_forward_diagnostics().clone();

    let (to_device_tx, to_device_rx, request_handoff) = channel(HANDOFF_CAPACITY);
    let (send, recv, answer) = match hop {
        RemoteHop::Admitted(admission) => {
            let (_, send, recv) = admission.into_parts();
            let answer = OwnerAnswer::Admitted;
            (send, OwnerRecv { recv, answer }, None)
        }
        // The request follows the envelope at once instead of waiting
        // a round trip for the owner's answer: the hop's receive half
        // reads that answer first and reports it here.  The owner
        // reads nothing before it admits, so little goes before that.
        RemoteHop::Unanswered(unanswered) => {
            let UnansweredHop {
                exchange,
                answer_by,
                fault,
                asked_body_zstd,
            } = *unanswered;
            let (send, recv) = exchange.split();
            let (tell, answer) = tokio::sync::oneshot::channel();
            let pending = OwnerAnswer::Unanswered(Box::new(PendingAnswer {
                answer_by,
                given_up: to_device_rx.reset_signal(),
                handle: RelayHandle::clone(&state.handle),
                fault,
                asked_body_zstd,
                request_id: request_id.clone(),
                body_zstd: body_zstd.clone(),
                tell,
                watch: slot.watch.clone(),
            }));
            let recv = OwnerRecv {
                recv,
                answer: pending,
            };
            (send, recv, Some(answer))
        }
    };
    let (hop_writer, hop_reader, hop) = spawn_peer_hop(send, recv, exchange_deadline, aggregate);
    // Publish this hop's live pair while the exchange runs.  The
    // terminated-exchange record below cannot be seen by an
    // observation window shorter than the exchange (task row M8-C22).
    diagnostics.register_live_hop(
        "ingress_remote",
        Some(request_id.clone()),
        None,
        PEER_HOP_WINDOW_BYTES,
        hop.live_pair(),
    );
    let owner_freeze = hop.peer_pause_signal();
    let owner_refusal = hop.open_refusal_handle();
    let outbound = tokio::spawn(pump_outbound(to_device_rx, hop_writer));
    let inbound = tokio::spawn(pump_inbound(hop_reader, from_device_tx));
    request.extensions_mut().insert(body_zstd.clone());
    let (exchange, mut head) = begin_normalized(
        ingress,
        request,
        export.profile,
        config.with_body_zstd(body_zstd.get() != Some(false)),
        to_device_tx,
        from_device_rx,
        owner_freeze,
    );
    // The record is written by a task that exists before the head
    // is awaited, so a consumer that leaves while the request is
    // dispatched and unanswered is still recorded (M3-14): dropping
    // this handler drops only `head`, which cancels the exchange.
    let (told_tx, told_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ended { report, _place, .. } =
            until_over(exchange, (outbound, inbound), abandoned, (relay, share)).await;
        let body_stats: std::sync::Arc<QueueStats> = match told_rx.await {
            Ok(Told::Head(stats)) => stats,
            // The owner refused this request before it ran, so there
            // was no exchange; the refusal is recorded as a fault.
            Ok(Told::RefusedUnread(give_back)) => {
                // Nobody waited for the call at the end, so its relay-wide
                // permit can be back already.
                let relay = _place.err().map(|(relay, _)| relay);
                let _ = give_back.send((relay, slot));
                hop.finish(RELAY_TERMINAL_GRACE).await;
                return;
            }
            // No head reached the consumer.
            Err(_) => std::sync::Arc::default(),
        };
        if let Some(refusal) = report.body_zstd {
            let call = RefusedCall {
                role: "ingress_remote",
                direction: "response",
                tenant_id,
                device_id,
                session: None,
                request_id: Some(&request_id),
            };
            log_refused_call(&call, refusal);
        }
        hop_finish_and_record(
            hop,
            diagnostics,
            "ingress_remote",
            Some(request_id),
            None,
            &request_handoff,
            &response_handoff,
            &body_stats,
            report,
            body_zstd.agreed(),
        )
        .await;
    });
    let (refusal, response) = match answer {
        Some(answer) => first_answer(answer, &mut head).await,
        None => (None, None),
    };
    if let Some(refusal) = refusal {
        let (give_back, permits) = tokio::sync::oneshot::channel();
        if refusal.not_dispatched {
            let _ = told_tx.send(Told::RefusedUnread(give_back));
        }
        let not_dispatched = refusal.not_dispatched;
        let refusal = refusal.answer;
        let Some(rewind) = rewind.filter(|_| not_dispatched && refusal.while_moving()) else {
            return Ok(refusal.into_response());
        };
        let (body, permits) = tokio::join!(
            rewind.take_back(),
            tokio::time::timeout(RELAY_TERMINAL_GRACE, permits)
        );
        let (Some(body), Ok(Ok((relay, slot)))) = (body, permits) else {
            return Ok(refusal.into_response());
        };
        let relay = relay.or_else(|| Arc::clone(&state.admission).try_acquire_owned().ok());
        return match relay {
            Some(relay) => Err(Box::new(RefusedUnread {
                refusal,
                body,
                relay,
                slot,
            })),
            None => Ok(refusal.into_response()),
        };
    }
    // The owner took the call, or the call has ended without it.
    drop(rewind);
    let response = match response {
        Some(response) => response,
        None => head.await,
    };
    let _ = told_tx.send(Told::Head(response.body().stats()));
    // The owner's connector refused the OPEN and the owner said so
    // before its RESET (task row M6-C213): the consumer gets the
    // answer the owner's local consumer gets, not the bridge's
    // `unknown`.  A freeze refusal is not counted here: through a
    // peer hop it is the owner's refusal, not this relay's.
    if let Some(refused) = forwarded_refusal_response(&response, owner_refusal.get().copied()) {
        return Ok(refused);
    }
    Ok(response.map(axum::body::Body::new))
}

/// The local `http-forward/1` answer for a stream whose OPEN the connector
/// refused (task rows M6-C210 and M6-C215), replacing the bridge's own
/// failure: [`open_refusal_response`], with a freeze refusal counted under
/// route `http-forward`.
fn refused_open_response(open_refusal: Option<&'static str>) -> Option<Response> {
    let response = open_refusal_response(open_refusal)?;
    if open_refusal == Some(crate::actor::ROTATION_FREEZE_ECHO_CODE) {
        crate::metrics::count_local_rotation_freeze("http-forward");
    }
    Some(response)
}

/// The declared body length, when it is larger than any first window.
fn large_reply_length<B>(response: &axum::http::Response<B>) -> Option<u64> {
    response
        .headers()
        .get(http::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
        .filter(|&len| len > tunnel_protocol::HttpWindow::MiB1.bytes() as u64)
}

/// Replace the bridge's own failure with a more exact answer for the same
/// stream: the connector's refusal of its OPEN, or proof that nothing ran.
///
/// The writer or a bare RESET can end the exchange before that explanation
/// arrives. Only an uncertain write is worth a short wait for it. A refusal
/// is the better answer because it can carry a retry hint, so proof that
/// nothing ran does not end that wait. Without either the answer stays
/// `unknown`, and nothing here retries a call.
async fn explain_interruption<B>(
    response: &axum::http::Response<B>,
    fixed_post: bool,
    open_refusal: &crate::actor::StreamOpenRefusal,
    result_status: &watch::Receiver<Option<ResultDetail>>,
) -> Option<Response> {
    let uncertain = interrupted_with_unknown_outcome(response);
    // Besides a refusal, this gives the proof that nothing ran time to come.
    let refusal = if uncertain && fixed_post {
        let told = open_refusal.refused();
        let _ = tokio::time::timeout_at(open_refusal.grace_ends(), told).await;
        open_refusal.get().copied()
    } else {
        open_refusal.get().copied()
    };
    if let Some(refused) = refused_open_response(refusal) {
        return Some(refused);
    }
    let detail = not_dispatched(result_status).filter(|_| uncertain)?;
    Some(gateway_error(
        gateway_status(Origin::Upstream, detail.code, detail.execution),
        detail.code.as_str(),
        detail.execution.as_str(),
    ))
}

fn interrupted_with_unknown_outcome<B>(response: &axum::http::Response<B>) -> bool {
    response
        .extensions()
        .get::<GatewayError>()
        .is_some_and(|error| {
            error.code == HttpErrorCode::StreamInterrupted && error.execution == Execution::Unknown
        })
}

/// The `http-forward/1` answer for a stream whose OPEN the connector refused,
/// from the consumer-facing code the owner's actor published
/// (`connector_open_refusal_code`).  No device byte can precede OPENED, so a
/// refused stream's head is always the bridge's failure, and it would say
/// `HTTP_STREAM_INTERRUPTED`/`unknown` because the request head had already
/// entered the bridge.  Nothing ran, so every answer is `not_dispatched`, and
/// each is the unary echo's answer for the same refusal:
///
/// * `ROTATION_FREEZE` (`GOAWAY` inside a scheduled rotation freeze): the
///   retryable `503 ROTATION_FREEZE` with its retry hint (M6-C210);
/// * `RESOURCE_EXHAUSTED` (the connector's capacity): the retryable
///   `503 RESOURCE_EXHAUSTED` with its retry hint (M6-C215);
/// * `DEVICE_REJECTED` (every other refusal): `503 DEVICE_REJECTED`, with no
///   retry hint (M6-C215).
///
/// An unknown code, or none, keeps the bridge's answer.  Used by the owner's
/// local route and, for a refusal carried across a peer hop (M6-C213), by the
/// ingress.
/// The ingress's answer for a forwarded `http-forward/1` stream whose OPEN
/// the owner reported refused (task row M6-C213): [`open_refusal_response`],
/// but only in place of the bridge's own failure head (it carries
/// `GatewayError`).  A device head means the request reached the device, so
/// it is never replaced with a `not_dispatched` refusal (Opus review of
/// #237).
fn forwarded_refusal_response<B>(
    head: &axum::http::Response<B>,
    open_refusal: Option<&str>,
) -> Option<Response> {
    head.extensions().get::<GatewayError>()?;
    open_refusal_response(open_refusal)
}

pub(crate) fn open_refusal_response(open_refusal: Option<&str>) -> Option<Response> {
    match open_refusal? {
        crate::actor::ROTATION_FREEZE_ECHO_CODE => Some(rotation_freeze_response(
            crate::actor::ROTATION_FREEZE_RETRY_AFTER_MS,
        )),
        "RESOURCE_EXHAUSTED" => Some(echo_capacity_response()),
        "DEVICE_REJECTED" => Some(failure_outcome("DEVICE_REJECTED", "not_dispatched")),
        crate::actor::OFFER_EXPIRED_CODE => {
            let mut response = failure_outcome("DEVICE_REJECTED", "not_dispatched");
            response.extensions_mut().insert(OfferExpired::default());
            Some(response)
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn hop_finish_and_record(
    hop: PeerHop,
    diagnostics: HttpForwardDiagnostics,
    role: &'static str,
    request_id: Option<String>,
    stream_id: Option<u64>,
    request_handoff: &QueueStats,
    response_handoff: &QueueStats,
    body: &QueueStats,
    report: ExchangeReport,
    body_zstd: bool,
) {
    let send_high_water = hop.send_in_flight_high_water();
    let receive_high_water = hop.receive_queue_high_water();
    let coincident = hop.coincident();
    let (aggregate_send, aggregate_receive) = hop.aggregate_high_water();
    diagnostics.note_hop_aggregate(aggregate_send, aggregate_receive);
    hop.finish(RELAY_TERMINAL_GRACE).await;
    record_exchange(
        &diagnostics,
        role,
        request_id,
        stream_id,
        request_handoff,
        response_handoff,
        body,
        Some((send_high_water, receive_high_water, coincident)),
        report,
        body_zstd,
    );
}

#[allow(clippy::too_many_arguments)]
fn record_exchange(
    diagnostics: &HttpForwardDiagnostics,
    role: &'static str,
    request_id: Option<String>,
    stream_id: Option<u64>,
    request_handoff: &QueueStats,
    response_handoff: &QueueStats,
    body: &QueueStats,
    peer: Option<(usize, usize, HopBytePair)>,
    report: ExchangeReport,
    body_zstd: bool,
) {
    let record = HttpExchangeRecord {
        role,
        request_id,
        stream_id,
        request_handoff_high_water: request_handoff.high_water(),
        response_handoff_high_water: response_handoff.high_water(),
        response_body_high_water: body.high_water(),
        peer_send_in_flight_high_water: peer.map_or(0, |(send, _, _)| send),
        peer_receive_queue_high_water: peer.map_or(0, |(_, receive, _)| receive),
        peer_coincident: peer.map_or_else(HopBytePair::default, |(_, _, pair)| pair),
        peer_window: if peer.is_some() {
            PEER_HOP_WINDOW_BYTES
        } else {
            0
        },
        request_outcome: outcome_label(report.request),
        response_outcome: outcome_label(report.response),
        error_code: report.error.map(HttpErrorCode::as_str),
        execution: report.execution.as_str(),
        progress_expired: report
            .progress_expired
            .map(tunnel_http_bridge::ProgressKind::as_str),
        body_zstd: exchange_label(body_zstd, report.body_zstd),
    };
    // M6-C190: a failed exchange is logged once, payload-free, so a stalled
    // phase can be attributed from the relay log.
    if record.error_code.is_some() && crate::http_forward_diagnostics::exchange_log_enabled() {
        tracing::warn!(
            target: "tunnel_relay::http_forward_exchange",
            phase = "http_forward_exchange_failed",
            record = %serde_json::to_string(&record).unwrap_or_default(),
        );
    }
    diagnostics.record_exchange(record);
}

#[allow(clippy::too_many_arguments)]
async fn open_remote_http_exchange(
    peer: &PeerRuntime,
    route: &OwnerRoute,
    service_id: Uuid,
    bearer_token: &str,
    request_id: String,
    diagnostic: &PeerOpenDiagnostic,
    hints: ForwardHints,
    operation: &str,
    dispatch: Option<&mut HttpDispatch>,
) -> Result<PeerExchange, PeerRuntimeError> {
    let destination = Destination::new(route.owner_token().clone(), service_id);
    let bearer = forwarded_consumer_bearer(bearer_token, route.owner_token().clone())?;
    let envelope = RequestEnvelope::new(
        InternalRoute::ConsumerStreams,
        request_id.clone(),
        peer.source().clone(),
        destination,
        20_000,
        None,
        InternalRequest::ConsumerStreams(tunnel_cluster::envelope::ConsumerStreamsRequest {
            stream_id: request_id,
            required_scope: operation.to_owned(),
            bearer,
            bytes: Vec::new(),
        }),
    );
    let exchange = peer
        .open_forwarded_http(route, envelope, diagnostic, hints, dispatch)
        .await?;
    diagnostic.mark(PeerOpenDiagnosticStage::Head);
    Ok(exchange)
}

/// Why an owner's admission answer is not an admission.
enum Unanswered {
    /// The owner refused the request, or the stream failed before it answered.
    Refused(PeerRuntimeError),
    /// No answer came by the deadline.
    Late,
}

impl Unanswered {
    /// Whether the owner's own answer says that nothing ran.  It decides
    /// whether the exchange is recorded, so it must agree with the outcome
    /// that `peer_failure_response` gives the caller.
    fn not_dispatched(&self) -> bool {
        match self {
            Self::Refused(PeerRuntimeError::RemoteStatus(status)) => {
                matches!(*status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
            }
            Self::Refused(error) => matches!(
                error,
                PeerRuntimeError::OwnerNotReady { .. }
                    | PeerRuntimeError::RotationFreeze { .. }
                    | PeerRuntimeError::Capacity { .. }
                    | PeerRuntimeError::OwnerChanged { .. }
                    // Once a request is open, only `H3_REQUEST_REJECTED`, and
                    // over HTTP/2 the relays' two refusals, give these: a
                    // relay that stops, or has no room for the stream, resets
                    // it so before any handler sees it.
                    | PeerRuntimeError::Transport(
                        PeerTransportError::GoAway | PeerTransportError::Capacity
                    )
            ),
            Self::Late => false,
        }
    }

    /// Record the fault, and what the call is told.
    fn refusal(self, handle: &RelayHandle, fault: &PeerFaultObserver) -> OpenRefusal {
        match self {
            Self::Refused(error) => {
                handle.record_peer_fault(fault, &error);
                OpenRefusal::Peer(error)
            }
            Self::Late => {
                handle.record_peer_fault_tuple(fault, fault.stage(), PeerFaultCause::Deadline);
                OpenRefusal::Peer(PeerRuntimeError::Closed)
            }
        }
    }
}

/// An owner's answer to a request that followed its envelope at once, when
/// it is not an admission.  Only a request that is `not_dispatched` may be sent
/// again; any other may have run.
struct EarlyRefusal {
    answer: OpenRefusal,
    not_dispatched: bool,
}

/// What the wait for an owner's answer needs.
struct PendingAnswer {
    answer_by: tokio::time::Instant,
    /// The call's own RESET, whether or not its FIN went first.
    given_up: ResetSignal,
    handle: RelayHandle,
    fault: PeerFaultObserver,
    asked_body_zstd: AskBodyZstd,
    request_id: String,
    /// Told before any response bytes are read.
    body_zstd: BodyZstdAnswer,
    tell: tokio::sync::oneshot::Sender<Option<EarlyRefusal>>,
    watch: Option<Arc<CallWatch>>,
}

/// Keep what an owner says of its exit, where calls are counted.
fn hear_exit(watch: Option<&Arc<CallWatch>>, accepted: &http::Response<()>) {
    if let (Some(watch), Some(told)) = (watch, accepted.extensions().get()) {
        watch.hear(*told);
    }
}

/// Whether an ingress hop's owner has admitted the request.
///
/// | state        | event                          | next       |
/// |--------------|--------------------------------|------------|
/// | `Unanswered` | the owner admits               | `Admitted` |
/// | `Unanswered` | refusal, failure or deadline   | `Refused`  |
/// | `Unanswered` | the call ends here first       | `GivenUp`  |
///
/// Leaving `Unanswered` records any fault and tells the call, once.  A call
/// that ended here is no fault of the owner, and is told nothing.  Only
/// `Admitted` reads records.
enum OwnerAnswer {
    Unanswered(Box<PendingAnswer>),
    Admitted,
    Refused,
    GivenUp,
}

/// The receive half of an ingress hop.
struct OwnerRecv {
    recv: PeerExchangeRecv,
    answer: OwnerAnswer,
}

impl PeerRecvHalf for OwnerRecv {
    fn is_admitted(&self) -> bool {
        matches!(self.answer, OwnerAnswer::Admitted)
    }

    async fn answered(&mut self, deadline: tokio::time::Instant) {
        let OwnerAnswer::Unanswered(pending) = &mut self.answer else {
            return;
        };
        let answer_by = pending.answer_by.min(deadline);
        let head = {
            let mut head = pin!(self.recv.accept_response());
            let head = tokio::time::timeout_at(answer_by, async {
                let reset = tokio::select! {
                    biased;
                    head = &mut head => return Some(head),
                    reset = pending.given_up.wait() => reset.detail,
                };
                // Nothing that waits here, its FIN and RESET included, can
                // reach an owner that does not read.  But an owner that
                // refuses interrupts the call too, and its answer may be
                // just behind.
                if reset.code != HttpErrorCode::StreamInterrupted {
                    return None;
                }
                tokio::time::timeout(RELAY_TERMINAL_GRACE, head).await.ok()
            });
            head.await
        };
        let (next, unanswered) = match head {
            Ok(None) => (OwnerAnswer::GivenUp, None),
            Ok(Some(Ok(response))) => {
                hear_exit(pending.watch.as_ref(), &response);
                open_retry::tell_body_zstd(
                    &pending.handle,
                    pending.asked_body_zstd,
                    &response,
                    &pending.request_id,
                    &pending.body_zstd,
                );
                (OwnerAnswer::Admitted, None)
            }
            Ok(Some(Err(error))) => (OwnerAnswer::Refused, Some(Unanswered::Refused(error))),
            Err(_) => (OwnerAnswer::Refused, Some(Unanswered::Late)),
        };
        let OwnerAnswer::Unanswered(pending) = std::mem::replace(&mut self.answer, next) else {
            return;
        };
        if matches!(self.answer, OwnerAnswer::GivenUp) {
            self.recv.cancel();
            return;
        }
        let refusal = unanswered.map(|unanswered| EarlyRefusal {
            not_dispatched: unanswered.not_dispatched(),
            answer: unanswered.refusal(&pending.handle, &pending.fault),
        });
        if refusal.is_some() {
            self.recv.cancel();
        } else {
            pending.fault.mark(PeerOpenDiagnosticStage::Body);
        }
        let _ = pending.tell.send(refusal);
    }

    async fn recv_record(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        if !self.is_admitted() {
            return Err(PeerRuntimeError::Closed);
        }
        self.recv.recv_record(deadline).await
    }

    fn cancel(&mut self) {
        PeerRecvHalf::cancel(&mut self.recv);
    }
}

/// Wait for the owner's answer, but not past a call that has already ended
/// here, as one with a broken body has: that call's own head is returned.
///
/// An owner that refuses also stops the request's stream, and that end can be
/// seen first.  So an interrupted call gives the refusal a moment to arrive,
/// since it says more.
async fn first_answer(
    mut answer: tokio::sync::oneshot::Receiver<Option<EarlyRefusal>>,
    head: &mut PendingHead,
) -> (Option<EarlyRefusal>, Option<http::Response<ChannelBody>>) {
    let response = tokio::select! {
        biased;
        // An `Err` is a hop stopped before the owner answered; the call's own
        // head says how that ended.
        told = &mut answer => return (told.ok().flatten(), None),
        response = head => response,
    };
    // A body that the consumer broke off has the same code, and is a 400.
    let hop_ended = response.status().is_server_error()
        && response
            .extensions()
            .get::<GatewayError>()
            .is_some_and(|error| error.code == HttpErrorCode::StreamInterrupted);
    let refusal = if hop_ended {
        let told = tokio::time::timeout(RELAY_TERMINAL_GRACE, answer).await;
        told.ok().and_then(Result::ok).flatten()
    } else {
        None
    };
    (refusal, Some(response))
}

// ---------------------------------------------------------------------------
// Owner side of a forwarded HTTP exchange.

/// Wraps a writer so the relay can observe that FIN was accepted.
struct FinObserved<W> {
    inner: W,
    finished: watch::Sender<bool>,
}

impl<W: CarrierWriter> CarrierWriter for FinObserved<W> {
    fn hold_handoff_credit(&self) -> bool {
        self.inner.hold_handoff_credit()
    }

    fn data(&mut self, data: Bytes) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        self.inner.data(data)
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        let finished = self.finished.clone();
        let finish = self.inner.finish();
        async move {
            let result = finish.await;
            if result.is_ok() {
                finished.send_replace(true);
            }
            result
        }
    }

    fn reset(&mut self, detail: ResetDetail) -> impl Future<Output = ()> + Send {
        self.inner.reset(detail)
    }
}

async fn both_finished(up: &mut watch::Receiver<bool>, down: &mut watch::Receiver<bool>) -> bool {
    // A failed pump drops its sender too. Let its JoinHandle report the
    // failure and give the other pump its terminal grace period.
    if up.wait_for(|finished| *finished).await.is_err() {
        return false;
    }
    down.wait_for(|finished| *finished).await.is_ok()
}

fn owner_outcome(end: Option<OutboundEnd>, fin_observed: bool) -> Outcome {
    // Deadline and admission cancellation can stop either pump before FIN.
    match end {
        Some(OutboundEnd::Finished) => Outcome::Complete,
        None if fin_observed => Outcome::Complete,
        _ => Outcome::Aborted,
    }
}

/// [`pump_inbound`] for a direction whose sender is shared.
///
/// `pump_inbound` reports a carrier that ended without FIN or RESET by
/// dropping its sender, which the bridge sees as the direction's end only
/// when that sender was the last one.  On the owner relay it is not: each
/// owner writer keeps a clone of the *other* direction's sender so a
/// validation failure can reset both, so a lost carrier left the direction
/// open, both outbound pumps waiting on each other, and the exchange held
/// until the peer admission was invalidated (task row M8-C14).  The loss is
/// therefore stated as an explicit RESET.
async fn pump_inbound_shared<R: CarrierReader>(reader: R, to_bridge: FrameSender) -> InboundEnd {
    let end = pump_inbound(reader, to_bridge.clone()).await;
    if end == InboundEnd::CarrierClosed {
        to_bridge.reset(ResetDetail {
            code: HttpErrorCode::StreamInterrupted,
            execution: Execution::Unknown,
        });
    }
    end
}

/// Relay one forwarded HTTP exchange between the peer hop and the owner
/// actor.  The owner admits the stream itself (after re-authenticating the
/// forwarded token and re-authorizing the grant), remains the only authority
/// for its tunnel sequences, and re-validates both record directions against
/// its own copy of the export profile.  An owner without an export profile
/// cannot validate and refuses the stream before admitting it.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn handle_peer_http_stream(
    request: InboundPeerRequest,
    handle: RelayHandle,
    consumer: tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    grant: tunnel_catalog::GrantSnapshot,
    consumer_expires_at: chrono::DateTime<Utc>,
    fault: &PeerFaultObserver,
    export: Option<HttpForwardExport>,
    connects: bool,
    watch_exit: Option<Arc<CallWatch>>,
) -> Result<(), PeerRuntimeError> {
    let Some(export) = export else {
        tracing::debug!(phase = "http_forward_owner_without_profile");
        return Err(PeerRuntimeError::Closed);
    };
    // M3-04: derived here, from the identifiers this owner authorized for
    // itself, before `consumer` is handed to the registration.  A binding
    // relayed by an ingress is never adopted, only compared.
    let owner_principal_binding = export
        .profile
        .request
        .headers
        .allows(tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING)
        .then(|| {
            (
                tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING,
                principal_binding(
                    grant.tenant_id,
                    consumer.principal_id,
                    device_id,
                    service_id,
                ),
            )
        });
    let request_id = request.envelope().request_id.clone();
    let source_node = request.envelope().source.node_id.clone();
    let admission_context = request.admission_cancellation_context();
    // Before the stream is registered: without the peer's shared aggregate
    // the hop would be unbounded across streams, so it is refused.
    let Some(aggregate) = handle.http_hop_aggregates().for_peer(&source_node).await else {
        return Err(PeerRuntimeError::Closed);
    };
    let watch = watches_principal_sessions(&export).then(|| (consumer.clone(), grant.tenant_id));
    let asked_body_zstd = PeerBodyZstd::read(request.request().headers());
    let opening = if connects {
        HttpOpening::Connect
    } else {
        ForwardHints::opening(request.request().headers())
    };
    let ingress_reopens = ForwardHints::reopens(request.request().headers());
    let mut registration = match handle
        .open_http_stream(
            consumer,
            device_id,
            service_id,
            grant,
            consumer_expires_at,
            HttpRoute::Forwarded(request_id.clone(), opening, admission_context.clone()),
            asked_body_zstd == PeerBodyZstd::V1 && export.body_zstd,
        )
        .await
    {
        Ok(registration) => registration,
        Err(RelayError::OwnerNotReady) => {
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::OwnerNotReady,
            );
            return request.reject_owner_not_ready().await;
        }
        Err(RelayError::RotationFreeze) => {
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::RotationFreeze,
            );
            return request.reject_rotation_freeze().await;
        }
        Err(RelayError::StreamLimit) => {
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::Capacity,
            );
            return request.reject_stream_limit().await;
        }
        // M6-C144: the owner lost the device's session after the ingress
        // resolved it here.  Nothing was dispatched, so the ingress gets the
        // retryable owner-not-ready refusal rather than a closed exchange it
        // must report as `unknown`.
        Err(RelayError::DeviceOffline) => {
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::OwnerNotReady,
            );
            return request.reject_owner_not_ready().await;
        }
        Err(_) => return Err(PeerRuntimeError::Closed),
    };
    let key = registration.base.key.clone();
    if let Some((consumer, tenant_id)) = watch {
        handle.watch_principal_sessions(key.clone(), consumer, service_id, tenant_id);
    }
    let stream_id = registration.base.stream_id;
    let operation_id = registration.base.operation_id.clone();
    let body_zstd = registration.body_zstd;
    handle.http_forward_diagnostics().body_zstd().hop(
        HopOutcome::at_owner(asked_body_zstd, export.body_zstd, body_zstd),
        &request_id,
    );
    let mut cleanup = handle.echo_cleanup_guard(
        key.clone(),
        stream_id,
        operation_id.clone(),
        registration.base.place.take(),
        admission_context.clone(),
    );
    let (mut send, recv) = request.split();
    if let Err(error) = send
        .accept_http_stream(body_zstd, watch_exit.as_ref().map(|watch| watch.tell()))
        .await
    {
        let _ = handle
            .close_echo_stream_with_cause(key, stream_id, operation_id, None)
            .await;
        cleanup.disarm();
        return Err(error);
    }
    fault.mark(PeerOpenDiagnosticStage::Body);
    let token_remaining = (consumer_expires_at - Utc::now())
        .to_std()
        .unwrap_or_default()
        .min(tunnel_http_bridge::MAX_DEADLINE);
    let deadline = tokio::time::Instant::now() + token_remaining;
    let (hop_writer, hop_reader, hop) = spawn_peer_hop(send, recv, deadline, aggregate);
    // A refused OPEN is told to the ingress before this direction's RESET
    // (task row M6-C213).
    let hop_writer = hop_writer
        .with_open_refusal(registration.base.open_refusal_handle())
        .with_peer_reopens(ingress_reopens);
    // Publish the owner end of this hop's live pair for the duration of the
    // exchange, so simultaneity is observable before the record exists
    // (task row M8-C22).
    handle.http_forward_diagnostics().register_live_hop(
        "owner_peer",
        Some(request_id.clone()),
        Some(stream_id),
        PEER_HOP_WINDOW_BYTES,
        hop.live_pair(),
    );
    let (up_tx, up_rx, up_stats) = channel(registration.request_handoff_capacity);
    let (actor_writer, actor_reader, signal_task, freeze) = actor_carriers(&handle, registration);
    // The ingress's progress clocks pause for exactly this owner's freeze.
    let pause_task = tokio::spawn(hop_writer.pauser().relay(freeze));
    let (up_finished_tx, mut up_finished) = watch::channel(false);
    let (down_finished_tx, mut down_finished) = watch::channel(false);
    let (down_tx, down_rx, down_stats) = channel(HANDOFF_CAPACITY);
    let verdict = Arc::new(OwnerVerdict::default());
    let (method_tx, method_rx) = watch::channel(None);
    let request_writer = OwnerRequestWriter::new(
        actor_writer,
        export.profile.request.clone(),
        method_tx,
        export.interposer.clone(),
        Arc::clone(&verdict),
        owner_principal_binding,
        down_tx.clone(),
    )
    .with_body_zstd(body_zstd);
    let response_writer = OwnerResponseWriter::new(
        hop_writer,
        export.profile.response.clone(),
        method_rx,
        Arc::clone(&verdict),
        up_tx.clone(),
    )
    .with_watch(watch_exit)
    .with_body_zstd(body_zstd);
    let up_in = tokio::spawn(pump_inbound_shared(hop_reader, up_tx));
    let up_out = tokio::spawn(pump_outbound(
        up_rx,
        FinObserved {
            inner: request_writer,
            finished: up_finished_tx,
        },
    ));
    let down_in = tokio::spawn(pump_inbound_shared(actor_reader, down_tx));
    let down_out = tokio::spawn(pump_outbound(
        down_rx,
        FinObserved {
            inner: response_writer,
            finished: down_finished_tx,
        },
    ));
    let admission_cancelled = async {
        match admission_context {
            Some(admission) => admission.cancelled().await,
            None => std::future::pending::<()>().await,
        }
    };
    // Cancellation of the owner request can drop this future at either
    // wait below. Keep the same teardown as the explicit exit path even
    // when a pump is parked on the actor or its opposite direction.
    let signal_task = AbortOnDropHandle::new(signal_task);
    let pause_task = AbortOnDropHandle::new(pause_task);
    let up_in = AbortOnDropHandle::new(up_in);
    let down_in = AbortOnDropHandle::new(down_in);
    let mut up_out = AbortOnDropHandle::new(up_out);
    let mut down_out = AbortOnDropHandle::new(down_out);
    let (mut up_end, mut down_end) = (None::<OutboundEnd>, None::<OutboundEnd>);
    tokio::select! {
        true = both_finished(&mut up_finished, &mut down_finished) => {}
        () = tokio::time::sleep_until(deadline) => {}
        () = admission_cancelled => {}
        end = &mut up_out => {
            up_end = end.ok();
            let _ = tokio::time::timeout(RELAY_TERMINAL_GRACE, &mut down_out).await.map(|end| down_end = end.ok());
        }
        end = &mut down_out => {
            down_end = end.ok();
            let _ = tokio::time::timeout(RELAY_TERMINAL_GRACE, &mut up_out).await.map(|end| up_end = end.ok());
        }
    }
    for task in [&up_out, &down_out] {
        task.abort();
    }
    up_in.abort();
    down_in.abort();
    signal_task.abort();
    pause_task.abort();
    let _ = pause_task.await;
    let send_high_water = hop.send_in_flight_high_water();
    let receive_high_water = hop.receive_queue_high_water();
    let coincident = hop.coincident();
    let (aggregate_send, aggregate_receive) = hop.aggregate_high_water();
    handle
        .http_forward_diagnostics()
        .note_hop_aggregate(aggregate_send, aggregate_receive);
    let refused_record = verdict.refused_record();
    if let Some((direction, refusal)) = refused_record {
        let call = RefusedCall {
            role: "owner_peer",
            direction,
            tenant_id: key.tenant_id,
            device_id: key.device_id,
            session: Some((&key, stream_id)),
            request_id: Some(&request_id),
        };
        log_refused_call(&call, refusal);
    }
    let closed = timeout(
        Duration::from_secs(5),
        handle.close_echo_stream_with_cause(key, stream_id, operation_id, None),
    )
    .await;
    if matches!(closed, Ok(true)) {
        cleanup.disarm();
    }
    let failure = hop.finish_owner(handle.http_hop_aggregates()).await;
    let response_outcome = if let Some(cause) = failure {
        handle.record_peer_fault_tuple(fault, PeerOpenDiagnosticStage::Body, cause);
        Outcome::Aborted
    } else {
        owner_outcome(down_end, *down_finished.borrow())
    };
    let verdict = verdict.get();
    handle
        .http_forward_diagnostics()
        .record_exchange(HttpExchangeRecord {
            role: "owner_peer",
            request_id: Some(request_id),
            stream_id: Some(stream_id),
            request_handoff_high_water: up_stats.high_water(),
            response_handoff_high_water: down_stats.high_water(),
            response_body_high_water: 0,
            peer_send_in_flight_high_water: send_high_water,
            peer_receive_queue_high_water: receive_high_water,
            peer_coincident: coincident,
            peer_window: PEER_HOP_WINDOW_BYTES,
            request_outcome: outcome_label(owner_outcome(up_end, *up_finished.borrow())),
            response_outcome: outcome_label(response_outcome),
            error_code: verdict
                .map(|detail| detail.code.as_str())
                .or_else(|| failure.map(|_| HttpErrorCode::StreamInterrupted.as_str())),
            execution: verdict
                .map_or(Execution::Unknown, |detail| detail.execution)
                .as_str(),
            progress_expired: None,
            body_zstd: exchange_label(body_zstd, refused_record.map(|(_, refusal)| refusal)),
        });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_cluster::peer_frame::StreamBudget;
    use tunnel_http_bridge::begin_paused;

    /// What the caller of a call to a silent exit leaves behind.
    #[derive(Clone, Copy, Debug)]
    enum Left {
        BeforeAnyAnswer,
        DuringItsUpload,
        DuringTheAnswer,
    }

    /// A call that has begun, with what its silent exit holds of it.
    type Silent = (tunnel_http_bridge::FrameReceiver, FrameSender);

    async fn call_and_leave(left: Left) -> (tunnel_http_bridge::ExchangeHandle, Silent) {
        use futures_util::StreamExt as _;
        let (to_device, unread, _) = channel(HANDOFF_CAPACITY);
        let (answer, from_device, _) = channel(HANDOFF_CAPACITY);
        let limit = 8 * 1024 * 1024;
        let profile = Arc::new(proxy::policies(limit, limit).expect("the proxy profile"));
        let request = match left {
            Left::DuringItsUpload => {
                let some = Ok::<_, std::convert::Infallible>(Bytes::from(vec![1; 256 * 1024]));
                let body =
                    futures_util::stream::iter([some]).chain(futures_util::stream::pending());
                http::Request::post("/call").body(axum::body::Body::from_stream(body))
            }
            _ => http::Request::get("/call").body(axum::body::Body::empty()),
        };
        let (exchange, head) = begin_paused(
            request.expect("request"),
            Arc::clone(&profile),
            BridgeConfig::default(),
            to_device,
            from_device,
            PauseSignal::never(),
        );
        if let Left::DuringTheAnswer = left {
            let head_of_answer = tunnel_http_forward::ResponseHead {
                status: 200,
                headers: Vec::new(),
                body_length: None,
            };
            let mut bytes = Vec::new();
            tunnel_http_forward::encode_response_head(
                &head_of_answer,
                &profile.response,
                tunnel_http_forward::Method::Get,
                &mut bytes,
            )
            .expect("a head");
            tunnel_http_forward::encode_body(&[1; 1000], &mut bytes);
            answer.send_data(bytes.into()).await.expect("room");
            let response = head.await;
            assert_eq!(response.status(), StatusCode::OK);
            drop(response);
        } else {
            tokio::task::yield_now().await;
            drop(head);
        }
        (exchange, (unread, answer))
    }

    /// LOSS-08: callers of twelve silent exits leave. Their calls free the
    /// relay-wide permits, and their share if they had waited, at once. What
    /// they still hold is counted to the end, and not one is left over.
    #[tokio::test(start_paused = true)]
    async fn calls_to_silent_exits_keep_only_places_of_their_own() {
        const CALLS: usize = 12 * 64;
        const PLACES: usize = 512;
        let relay = Arc::new(Semaphore::new(CALLS));
        let shares = Arc::new(Semaphore::new(CALLS));
        let abandoned = Arc::new(Semaphore::new(PLACES));
        let kept = |pool: &Arc<Semaphore>| CALLS - pool.available_permits();
        for left in [
            Left::BeforeAnyAnswer,
            Left::DuringItsUpload,
            Left::DuringTheAnswer,
        ] {
            let began = tokio::time::Instant::now();
            let mut calls = tokio::task::JoinSet::new();
            let mut silent = Vec::new();
            for call in 1..=CALLS {
                let permits = (
                    Arc::clone(&relay).try_acquire_owned().expect("a permit"),
                    Arc::clone(&shares).try_acquire_owned().expect("a share"),
                );
                let (exchange, exit) = call_and_leave(left).await;
                silent.push(exit);
                let pumps = (
                    tokio::spawn(async { OutboundEnd::Finished }),
                    tokio::spawn(async { InboundEnd::Finished }),
                );
                calls.spawn(until_over(exchange, pumps, Arc::clone(&abandoned), permits));
                if call == PLACES {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    assert_eq!((kept(&relay), kept(&shares)), (0, 0), "{left:?}");
                    assert_eq!(abandoned.available_permits(), 0, "{left:?}");
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let rest = CALLS - PLACES;
            assert_eq!((kept(&relay), kept(&shares)), (rest, rest), "{left:?}");
            let bound = BridgeConfig::default().discard_bound();
            tokio::time::sleep_until(began + bound - Duration::from_millis(1)).await;
            assert_eq!(kept(&relay), rest, "{left:?}: not before the deadline");
            let all = tokio::time::timeout(Duration::from_secs(1), calls.join_all());
            assert_eq!(all.await.expect("by the deadline").len(), CALLS, "{left:?}");
            assert_eq!((kept(&relay), kept(&shares)), (0, 0), "{left:?}");
            assert_eq!(abandoned.available_permits(), PLACES, "{left:?}");
        }
    }

    /// The exit is behind another relay, which takes nothing more either.
    struct Stalled;

    #[allow(clippy::manual_async_fn)]
    impl PeerSendHalf for Stalled {
        fn send_record<'a>(
            &'a mut self,
            _: &'a [&'a [u8]],
        ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
            async {
                tokio::time::sleep(tunnel_cluster::peer_frame::RECORD_SEND_BUDGET).await;
                Err(PeerRuntimeError::Closed)
            }
        }

        fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
            std::future::pending()
        }

        fn cancel(&mut self) {}
    }

    #[allow(clippy::manual_async_fn)]
    impl PeerRecvHalf for Stalled {
        fn recv_record(
            &mut self,
            deadline: tokio::time::Instant,
        ) -> impl Future<Output = Result<Option<PeerRecord>, PeerRuntimeError>> + Send + '_
        {
            async move {
                tokio::time::sleep_until(deadline).await;
                Ok(None)
            }
        }

        fn cancel(&mut self) {}
    }

    /// LOSS-08: a call through a relay that has stopped reading ends too.
    #[tokio::test(start_paused = true)]
    async fn a_call_through_a_stalled_relay_gives_its_place_back() {
        let abandoned = Arc::new(Semaphore::new(1));
        for post in [false, true] {
            let began = tokio::time::Instant::now();
            let config = BridgeConfig::default();
            let (to_device, to_hop, _) = channel(HANDOFF_CAPACITY);
            let (from_hop, from_device, _) = channel(HANDOFF_CAPACITY);
            let (writer, reader, hop) = spawn_peer_hop(
                Stalled,
                Stalled,
                began + config.discard_bound(),
                HopAggregate::new(HOP_AGGREGATE_BYTES),
            );
            let pumps = (
                tokio::spawn(pump_outbound(to_hop, writer)),
                tokio::spawn(pump_inbound(reader, from_hop)),
            );
            let limit = 8 * 1024 * 1024;
            let request = if post {
                http::Request::post("/call").body(axum::body::Body::from(vec![1; 1024 * 1024]))
            } else {
                http::Request::get("/call").body(axum::body::Body::empty())
            };
            let (exchange, head) = begin_paused(
                request.expect("request"),
                Arc::new(proxy::policies(limit, limit).expect("the proxy profile")),
                config,
                to_device,
                from_device,
                PauseSignal::never(),
            );
            let call = tokio::spawn(until_over(exchange, pumps, Arc::clone(&abandoned), ()));
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(head);
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert_eq!(abandoned.available_permits(), 0);
            let most = config.discard_bound() + tunnel_cluster::peer_frame::RECORD_SEND_BUDGET;
            let ended = tokio::time::timeout_at(began + most + Duration::from_secs(1), call)
                .await
                .expect("bounded")
                .expect("the call");
            hop.finish(Duration::from_secs(1)).await;
            drop(ended);
            assert_eq!(abandoned.available_permits(), 1);
        }
    }

    /// A 4006 alone cannot tell us if an earlier grant let the handler
    /// run. Only the exit's correlated status can supply that evidence.
    #[tokio::test(start_paused = true)]
    async fn m6_c426_stale_reset_requires_timely_dispatch_evidence() {
        let stale = reset_reason::AUTHORIZATION_STALE;
        let proof = ResultDetail {
            code: HttpErrorCode::StreamInterrupted.as_str().to_owned(),
            execution: Execution::NotDispatched.as_str().to_owned(),
        };
        let refusal = crate::actor::StreamOpenRefusal::default();
        let (tx, mut status) = watch::channel(None);
        let (detail, ()) = tokio::join!(detail_with_status(stale, &mut status, &refusal), async {
            tokio::time::sleep(RESULT_STATUS_GRACE / 2).await;
            tx.send(Some(proof.clone())).expect("late control");
        });
        assert_eq!(detail.code, HttpErrorCode::StreamInterrupted);
        assert_eq!(detail.execution, Execution::NotDispatched);
        assert_eq!(reset_reason_for(detail), reset_reason::ADAPTER_FAILURE);
        assert_eq!(
            detail_with_status(stale, &mut status, &refusal).await,
            detail
        );

        let refusal = crate::actor::StreamOpenRefusal::default();
        let (tx, mut status) = watch::channel(None);
        let (missing, ()) = tokio::join!(detail_with_status(stale, &mut status, &refusal), async {
            tokio::time::sleep(RESULT_STATUS_GRACE * 2).await;
            tx.send(Some(proof)).expect("too late");
        });
        assert_eq!(missing.code, HttpErrorCode::StreamInterrupted);
        assert_eq!(missing.execution, Execution::Unknown);
        tx.send(Some(ResultDetail {
            code: "UNRECOGNIZED".to_owned(),
            execution: Execution::NotDispatched.as_str().to_owned(),
        }))
        .expect("unknown status");
        assert_eq!(
            detail_with_status(stale, &mut status, &refusal).await,
            missing
        );
        // The owner translates a device reset into a peer hop record.
        // Preserve dispatch knowledge exactly in both directions.
        for verdict in [detail, missing] {
            let (mut writer, mut pair) = refusal_hop_pair();
            writer.reset(verdict).await;
            assert_eq!(
                pair.receiver_reader.next().await,
                CarrierEvent::Reset(verdict)
            );
            assert!(pair._receiver.open_refusal_handle().get().is_none());
        }
    }

    #[test]
    fn only_declared_proxy_uploads_larger_than_the_handoff_join_ready_writes() {
        let full = HANDOFF_CAPACITY as u64;
        for length in [None, Some(0), Some(full - 1), Some(full)] {
            assert_eq!(
                ActorWriteMode::for_request(true, length),
                ActorWriteMode::Http
            );
        }
        assert_eq!(
            ActorWriteMode::for_request(false, Some(full + 1)),
            ActorWriteMode::Http
        );
        assert_eq!(
            ActorWriteMode::for_request(true, Some(full + 1)),
            ActorWriteMode::LargeProxyUpload
        );
    }

    /// M6-C210: a local `http-forward/1` stream whose OPEN the connector
    /// refused `GOAWAY` during a rotation freeze is answered the retryable
    /// `503 ROTATION_FREEZE`/`not_dispatched` with its retry hint, not the
    /// bridge's `502 HTTP_STREAM_INTERRUPTED`/`unknown`.  Any other refusal,
    /// or none, keeps the bridge's answer.
    #[tokio::test]
    async fn m6c210_an_open_refused_by_a_rotation_freeze_is_a_retryable_rotation_answer() {
        let response = refused_open_response(Some(crate::actor::ROTATION_FREEZE_ECHO_CODE))
            .expect("a rotation refusal replaces the bridge answer");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body["code"], "ROTATION_FREEZE");
        assert_eq!(body["execution"], "not_dispatched");
        assert_eq!(body["retryable"], true);
        assert_eq!(body["retry_after_ms"], 250);
        for other in [None, Some("AUTHORIZATION_REVOKED")] {
            assert!(refused_open_response(other).is_none(), "{other:?}");
        }
    }

    /// M6-C215: a refusal outside a freeze replaces the bridge's answer too:
    /// the retryable `503 RESOURCE_EXHAUSTED` with its hint for capacity,
    /// `503 DEVICE_REJECTED` without one otherwise, both `not_dispatched`.
    #[tokio::test]
    async fn m6c215_an_open_refused_outside_a_freeze_is_answered_with_its_code() {
        for (refusal, retry_after) in [("RESOURCE_EXHAUSTED", Some("1")), ("DEVICE_REJECTED", None)]
        {
            let response = refused_open_response(Some(refusal)).expect("replaced");
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok()),
                retry_after,
                "{refusal}"
            );
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded body");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
            assert_eq!(body["code"], refusal);
            assert_eq!(body["execution"], "not_dispatched");
        }
    }

    /// M6-C190: a chunk the owner actor refuses must not end the outbound
    /// pump silently.  Before this, the ingress's pump returned
    /// `CarrierClosed` with nothing sent to the device, which then held a
    /// truncated request for its 10 s record budget or 30 s operation
    /// deadline before the consumer was answered `HTTP_DEADLINE_EXCEEDED`.
    /// The writer now resets the stream, so both ends stop at once and the
    /// consumer gets an explicit interrupted outcome.
    #[tokio::test]
    async fn m6c190_a_refused_actor_write_resets_the_stream() {
        use crate::actor::ScriptedHttpOp;
        let (handle, mut ops) =
            RelayHandle::refusing_http_writes_for_test("REVERSE_CHANNEL_UNAVAILABLE");
        let writer = ActorWriter {
            handle,
            key: SessionKey {
                tenant_id: Uuid::from_u128(1),
                device_id: Uuid::from_u128(2),
                session_id: "m6c190-session".to_owned(),
                epoch: 1,
            },
            stream_id: 7,
            operation_id: "m6c190-operation".to_owned(),
            mode: ActorWriteMode::Http,
        };
        let (to_writer, from_bridge, _) = channel(HANDOFF_CAPACITY);
        let pump = tokio::spawn(pump_outbound(from_bridge, writer));
        to_writer
            .send_data(Bytes::from_static(b"synthetic-record"))
            .await
            .expect("handoff accepts the chunk");
        let end = tokio::time::timeout(Duration::from_secs(5), pump)
            .await
            .expect("the pump ends")
            .expect("join");
        assert_eq!(end, OutboundEnd::CarrierClosed);
        assert_eq!(ops.recv().await, Some(ScriptedHttpOp::Write));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), ops.recv())
                .await
                .ok()
                .flatten(),
            Some(ScriptedHttpOp::Reset(reset_reason_for(ResetDetail {
                code: HttpErrorCode::StreamInterrupted,
                execution: Execution::Unknown,
            }))),
            "the refused write is followed by a RESET of the stream"
        );
    }

    fn export() -> HttpForwardExport {
        let profile = tunnel_mcp::McpProfile::V2026_07_28
            .policies(tunnel_mcp::McpLimits::default())
            .unwrap();
        HttpForwardExport::new(Arc::new(profile), BridgeConfig::default())
    }

    /// M6-C190 review: the refusal reset is `http-forward/1` only.  A
    /// filesystem session's writer ends without a relay RESET when the actor
    /// refuses a write (here `AUTHORIZATION_EXPIRED`), so its reader still
    /// ends on the device's own RESET reason or the grant timer and the
    /// consumer still gets 1008 for an expired authorization, not a close
    /// with no code.
    #[tokio::test]
    async fn m6c190_a_filesystem_writer_does_not_reset_on_a_refused_write() {
        use crate::actor::ScriptedHttpOp;
        let (handle, mut ops) = RelayHandle::refusing_http_writes_for_test("AUTHORIZATION_EXPIRED");
        let registration_writer = ActorWriter {
            handle,
            key: SessionKey {
                tenant_id: Uuid::from_u128(1),
                device_id: Uuid::from_u128(2),
                session_id: "m6c190-fs-session".to_owned(),
                epoch: 1,
            },
            stream_id: 9,
            operation_id: "m6c190-fs-operation".to_owned(),
            mode: ActorWriteMode::Filesystem,
        };
        let mut writer = registration_writer;
        assert!(
            writer
                .data(Bytes::from_static(b"synthetic-9p"))
                .await
                .is_err(),
            "the refused write still ends the consumer direction"
        );
        assert_eq!(ops.recv().await, Some(ScriptedHttpOp::Write));
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(300), ops.recv())
                .await
                .ok()
                .flatten(),
            None,
            "no relay RESET follows a refused filesystem write"
        );
        // The mapping the filesystem reader applies to the device's RESET is
        // unchanged: an expired authorization is 1008, anything else 1011.
        assert_eq!(
            crate::http::fs::session_close_code_for_reset(Some(
                reset_reason::AUTHORIZATION_EXPIRED
            )),
            Some(1008)
        );
        assert_eq!(
            crate::http::fs::session_close_code_for_reset(Some(reset_reason::CANCELLED)),
            Some(1011)
        );
    }

    /// M3-04.  The binding an ingress derives is a stable, opaque function of
    /// exactly the tenant, principal, device and service; every other
    /// consumer, device or service gets a different value, and the value
    /// reveals none of its inputs.
    #[test]
    fn the_principal_binding_is_stable_scoped_and_opaque() {
        let ids: [Uuid; 4] = [
            Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
            Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
            Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap(),
            Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap(),
        ];
        let other = Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap();
        let base = principal_binding(ids[0], ids[1], ids[2], ids[3]);
        // Stable: a second ingress, or the same one later, derives it again.
        assert_eq!(base, principal_binding(ids[0], ids[1], ids[2], ids[3]));
        assert_eq!(base.len(), PRINCIPAL_BINDING_BYTES * 2);
        assert!(base.bytes().all(|byte| byte.is_ascii_hexdigit()));
        // Scoped: changing any single input changes the value, so one
        // principal's binding on one export is useless anywhere else.
        let mut seen = std::collections::BTreeSet::from([base.clone()]);
        for position in 0..ids.len() {
            let mut inputs = ids;
            inputs[position] = other;
            let derived = principal_binding(inputs[0], inputs[1], inputs[2], inputs[3]);
            assert!(seen.insert(derived), "input {position} changed nothing");
        }
        // Opaque: no identifier, in any spelling, survives into the value.
        for id in ids {
            assert!(!base.contains(&id.simple().to_string()));
            assert!(!base.contains(&id.hyphenated().to_string()));
        }
        // The header the value travels in is exactly the profile's, and it is
        // never confused with a swapped argument order.
        assert_eq!(
            principal_binding_header().as_str(),
            tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING
        );
        assert_ne!(base, principal_binding(ids[1], ids[0], ids[2], ids[3]));
    }

    /// M3-04.  Only the session profile carries the binding, so the ingress
    /// adds it to a 2025 request and to nothing else.
    #[test]
    fn only_the_session_profile_admits_the_principal_binding() {
        let name = tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING;
        let legacy = tunnel_mcp::McpProfile::V2025_11_25
            .policies(tunnel_mcp::McpLimits::default())
            .unwrap();
        assert!(legacy.request.headers.allows(name));
        assert!(!export().profile.request.headers.allows(name));
    }

    /// M3-04.  A consumer can never supply the binding: every spelling and a
    /// repeat are refused with the same opaque `400`, whatever the profile.
    /// The gate case `binding-forgery` is the regression for the handler
    /// actually calling this; this test pins what it answers.
    #[test]
    fn a_consumer_supplied_principal_binding_is_refused() {
        let name = tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING;
        let forged = "0a1b2c3d4e5f60718a7f2c9a1b4d6e8f";
        // The HTTP parser lowercases names, so every spelling a consumer can
        // put on the wire arrives as the same key.
        for spelling in [name, "Tunnel-Principal-Binding", "TUNNEL-PRINCIPAL-BINDING"] {
            let mut headers = http::HeaderMap::new();
            headers.append(
                http::HeaderName::from_bytes(spelling.as_bytes()).unwrap(),
                http::HeaderValue::from_static("0a1b2c3d4e5f60718a7f2c9a1b4d6e8f"),
            );
            let refusal = refuse_consumer_principal_binding(&headers)
                .unwrap_or_else(|| panic!("{spelling} was admitted"));
            assert_eq!(refusal.status(), StatusCode::BAD_REQUEST, "{spelling}");
        }
        // A repeat is refused too, and so is a repeat of an empty value.
        let mut headers = http::HeaderMap::new();
        for value in [forged, ""] {
            headers.append(
                principal_binding_header(),
                http::HeaderValue::from_str(value).unwrap(),
            );
        }
        assert!(refuse_consumer_principal_binding(&headers).is_some());
        // Control: an ordinary MCP request presents none and is admitted.
        let mut headers = http::HeaderMap::new();
        headers.append("mcp-session-id", http::HeaderValue::from_static("0123abcd"));
        assert!(refuse_consumer_principal_binding(&headers).is_none());
        // The value the ingress inserts is the derived digest, verbatim.
        let ids = [Uuid::nil(), Uuid::max(), Uuid::nil(), Uuid::max()];
        let derived = principal_binding(ids[0], ids[1], ids[2], ids[3]);
        assert_eq!(principal_binding_value(&derived).to_str().unwrap(), derived);
    }

    /// M6-C58: a stock HTTP client's default request headers.  Every MCP
    /// profile admits the request once the ingress has dropped `user-agent`
    /// and `accept-encoding`, and refused it before; a header neither
    /// dropped nor allowlisted is still refused, now with its name in the
    /// body.
    #[tokio::test]
    async fn a_stock_clients_default_headers_reach_an_mcp_export() {
        // Review of M6-C58: the two stacks MCP clients are most often built
        // on, with the headers they add by default.  Node `fetch` (undici):
        // the exact header list captured on the wire from Node 24.21.0 /
        // undici 7.29.1 for a `fetch` that set only `content-type` and
        // `accept`.  Python `httpx`: `BaseClient.headers` defaults in
        // `httpx/_client.py` (`Accept: */*` is replaced by the MCP SDK's own
        // `accept`).
        let node_fetch: &[(&str, &str)] = &[
            ("host", "127.0.0.1"),
            ("connection", "keep-alive"),
            ("content-type", "application/json"),
            ("accept", "application/json, text/event-stream"),
            ("accept-language", "*"),
            ("sec-fetch-mode", "cors"),
            ("user-agent", "node"),
            ("accept-encoding", "gzip, deflate"),
            ("content-length", "2"),
        ];
        let httpx: &[(&str, &str)] = &[
            ("host", "127.0.0.1"),
            ("accept", "application/json, text/event-stream"),
            ("accept-encoding", "gzip, deflate"),
            ("connection", "keep-alive"),
            ("user-agent", "python-httpx/0.28.1"),
            ("content-type", "application/json"),
            ("content-length", "2"),
        ];
        for profile in tunnel_mcp::McpProfile::ALL {
            let policies = profile
                .policies(tunnel_mcp::McpLimits::default())
                .expect("MCP profile");
            for (client, headers) in [("node fetch", node_fetch), ("httpx", httpx)] {
                let mut request = http::Request::post("/mcp").version(http::Version::HTTP_11);
                for (name, value) in headers {
                    request = request.header(*name, *value);
                }
                request = request.header("mcp-protocol-version", profile.protocol_version());
                if profile == tunnel_mcp::McpProfile::V2026_07_28 {
                    request = request.header("mcp-method", "tools/list");
                }
                let mut parts = request.body(()).expect("request").into_parts().0;
                strip_default_client_headers(&mut parts.headers, &policies.request.headers);
                tunnel_http_bridge::normalize::request_head(&parts, &policies.request)
                    .unwrap_or_else(|error| {
                        panic!(
                            "{}: {client}'s default head was refused: {error:?}",
                            profile.id()
                        )
                    });
            }
        }
        // M3-46: the official MCP Python SDK (mcp 2.2.0) opens the 2025-11-25
        // standalone GET stream through httpx2's SSE helper, which adds
        // `Cache-Control: no-store` (`httpx2/_client.py`).  Captured on the
        // wire through a real relay by scripts/m3-sdk-conformance.sh.
        let python_sdk_get: &[(&str, &str)] = &[
            ("host", "127.0.0.1"),
            ("accept", "text/event-stream"),
            ("cache-control", "no-store"),
            ("accept-encoding", "gzip, deflate"),
            ("connection", "keep-alive"),
            ("user-agent", "python-httpx2/2.13.1"),
            ("mcp-session-id", "0123abcd"),
            ("mcp-protocol-version", "2025-11-25"),
        ];
        let policies = tunnel_mcp::McpProfile::V2025_11_25
            .policies(tunnel_mcp::McpLimits::default())
            .expect("MCP profile");
        let mut request = http::Request::get("/mcp").version(http::Version::HTTP_11);
        for (name, value) in python_sdk_get {
            request = request.header(*name, *value);
        }
        let mut parts = request.body(()).expect("request").into_parts().0;
        strip_default_client_headers(&mut parts.headers, &policies.request.headers);
        tunnel_http_bridge::normalize::request_head(&parts, &policies.request).unwrap_or_else(
            |error| panic!("the Python SDK's standalone GET head was refused: {error:?}"),
        );
        // Nit: a header over the name bound is skipped, and the next
        // unlisted one is named instead of none.
        let policies = tunnel_mcp::McpProfile::V2025_11_25
            .policies(tunnel_mcp::McpLimits::default())
            .expect("MCP profile");
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::HeaderName::from_bytes(format!("x-{}", "a".repeat(200)).as_bytes()).unwrap(),
            http::HeaderValue::from_static("1"),
        );
        headers.insert("x-short", http::HeaderValue::from_static("1"));
        assert_eq!(
            first_unlisted_request_header(&headers, &policies.request.headers).as_deref(),
            Some("x-short")
        );
    }

    /// M5-C26: a stock client's default `accept` reaches `computer-v1`, which
    /// does not allowlist it, as a dropped header rather than a refusal --
    /// and MCP, which does allowlist it, still receives it.
    #[test]
    fn a_stock_accept_is_dropped_for_computer_v1_and_kept_where_allowlisted() {
        let cua = tunnel_cua::CuaProfile::ComputerV1
            .policies(tunnel_cua::CuaLimits::default())
            .expect("computer-v1 profile");
        let stock = || {
            http::Request::post("/computer")
                .version(http::Version::HTTP_2)
                .header("user-agent", "curl/8.7.1")
                .header("accept", "*/*")
                .header("content-type", "application/json")
                .header("content-length", "2")
                .body(())
                .expect("request")
                .into_parts()
                .0
        };
        assert!(
            tunnel_http_bridge::normalize::request_head(&stock(), &cua.request).is_err(),
            "the codec refuses an unlisted accept itself"
        );
        let mut stripped = stock();
        strip_default_client_headers(&mut stripped.headers, &cua.request.headers);
        assert!(!stripped.headers.contains_key("accept"));
        tunnel_http_bridge::normalize::request_head(&stripped, &cua.request)
            .unwrap_or_else(|error| panic!("a stock client's head was refused: {error:?}"));

        let mcp = tunnel_mcp::McpProfile::ALL[0]
            .policies(tunnel_mcp::McpLimits::default())
            .expect("MCP profile");
        let mut kept = stock();
        strip_default_client_headers(&mut kept.headers, &mcp.request.headers);
        assert!(
            kept.headers.contains_key("accept"),
            "a profile that allowlists accept still receives it"
        );
    }

    #[tokio::test]
    async fn curl_style_default_headers_reach_an_mcp_export() {
        for profile in tunnel_mcp::McpProfile::ALL {
            let policies = profile
                .policies(tunnel_mcp::McpLimits::default())
                .expect("MCP profile");
            let stock = || {
                let mut request = http::Request::post("/mcp")
                    .version(http::Version::HTTP_11)
                    .header("host", "relay.example.test")
                    .header("user-agent", "curl/8.7.1")
                    .header("accept", "application/json, text/event-stream")
                    .header("accept-encoding", "gzip, deflate, br, zstd")
                    .header("content-type", "application/json")
                    .header("content-length", "2")
                    .header("mcp-protocol-version", profile.protocol_version());
                if profile == tunnel_mcp::McpProfile::V2026_07_28 {
                    request = request.header("mcp-method", "tools/list");
                }
                request.body(()).expect("request").into_parts().0
            };
            let unstripped = stock();
            assert!(
                tunnel_http_bridge::normalize::request_head(&unstripped, &policies.request)
                    .is_err(),
                "{}: the codec refuses user-agent and accept-encoding themselves",
                profile.id()
            );
            let mut stripped = stock();
            strip_default_client_headers(&mut stripped.headers, &policies.request.headers);
            assert!(!stripped.headers.contains_key("user-agent"));
            assert!(!stripped.headers.contains_key("accept-encoding"));
            tunnel_http_bridge::normalize::request_head(&stripped, &policies.request)
                .unwrap_or_else(|error| {
                    panic!(
                        "{}: a stock client's head was refused: {error:?}",
                        profile.id()
                    )
                });

            // Anything else unlisted is still refused, and named.
            let mut extra = stock();
            strip_default_client_headers(&mut extra.headers, &policies.request.headers);
            extra
                .headers
                .insert("x-m6c58-probe", http::HeaderValue::from_static("synthetic"));
            let error = tunnel_http_bridge::normalize::request_head(&extra, &policies.request)
                .expect_err("an unlisted header is refused");
            let response = ingress_head_rejection(error, &extra.headers, &policies.request.headers);
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded body");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
            assert_eq!(body["error"]["code"], "HTTP_INVALID_HEAD", "{body}");
            assert_eq!(body["error"]["execution"], "not_dispatched", "{body}");
            assert_eq!(body["error"]["header"], "x-m6c58-probe", "{body}");
            assert!(
                !body.to_string().contains("synthetic"),
                "the value is never echoed: {body}"
            );
        }
    }

    /// M6-C58, the ACP profile (HTTP/2 only): the same two stock headers
    /// are dropped rather than refusing the request.
    #[test]
    fn a_stock_clients_default_headers_reach_an_acp_export() {
        let policies = tunnel_acp::AcpProfile::HttpV1
            .policies(tunnel_acp::AcpLimits::default())
            .expect("ACP profile");
        let stock = || {
            http::Request::post(tunnel_acp::ACP_ENDPOINT_PATH)
                .version(http::Version::HTTP_2)
                .header("user-agent", "stock-client/1.0")
                .header("accept", "application/json, text/event-stream")
                .header("accept-encoding", "gzip")
                .header("content-type", "application/json")
                .header("content-length", "2")
                .body(())
                .expect("request")
                .into_parts()
                .0
        };
        assert!(tunnel_http_bridge::normalize::request_head(&stock(), &policies.request).is_err());
        let mut stripped = stock();
        strip_default_client_headers(&mut stripped.headers, &policies.request.headers);
        tunnel_http_bridge::normalize::request_head(&stripped, &policies.request)
            .unwrap_or_else(|error| panic!("a stock ACP client's head was refused: {error:?}"));
    }

    /// M3-46: `cache-control` is dropped for **every** http-forward profile,
    /// not only the MCP 2025-11-25 one whose Python SDK client sends it: a
    /// request carrying it is refused by each profile's codec on its own and
    /// admitted once the ingress has dropped it.
    #[test]
    fn cache_control_is_dropped_for_every_http_forward_profile() {
        let mut cases: Vec<(String, tunnel_http_bridge::Profile, http::request::Parts)> =
            Vec::new();
        for profile in tunnel_mcp::McpProfile::ALL {
            let policies = profile
                .policies(tunnel_mcp::McpLimits::default())
                .expect("MCP profile");
            let mut request = http::Request::post("/mcp")
                .version(http::Version::HTTP_11)
                .header("accept", "application/json, text/event-stream")
                .header("content-type", "application/json")
                .header("content-length", "2")
                .header("cache-control", "no-store")
                .header("mcp-protocol-version", profile.protocol_version());
            if profile == tunnel_mcp::McpProfile::V2026_07_28 {
                request = request.header("mcp-method", "tools/list");
            }
            let parts = request.body(()).expect("request").into_parts().0;
            cases.push((profile.id().to_owned(), policies, parts));
        }
        let acp = tunnel_acp::AcpProfile::HttpV1
            .policies(tunnel_acp::AcpLimits::default())
            .expect("ACP profile");
        let parts = http::Request::post(tunnel_acp::ACP_ENDPOINT_PATH)
            .version(http::Version::HTTP_2)
            .header("accept", "application/json, text/event-stream")
            .header("content-type", "application/json")
            .header("content-length", "2")
            .header("cache-control", "no-store")
            .body(())
            .expect("request")
            .into_parts()
            .0;
        cases.push(("acp-http-v1".to_owned(), acp, parts));
        assert_eq!(cases.len(), 3, "both MCP profiles and the ACP profile");
        for (id, policies, parts) in cases {
            assert!(
                tunnel_http_bridge::normalize::request_head(&parts, &policies.request).is_err(),
                "{id}: the codec refuses cache-control on its own"
            );
            let mut stripped = parts;
            strip_default_client_headers(&mut stripped.headers, &policies.request.headers);
            assert!(!stripped.headers.contains_key("cache-control"), "{id}");
            tunnel_http_bridge::normalize::request_head(&stripped, &policies.request)
                .unwrap_or_else(|error| panic!("{id}: refused after the drop: {error:?}"));
        }
    }

    /// Gate 5: a service selects its profile only through the catalog
    /// capability, and anything unlisted selects nothing.
    #[test]
    fn profiles_are_selected_only_by_a_listed_catalog_capability() {
        let exports = HttpForwardExports::new()
            .with_profile("mcp-2026-07-28", export())
            .unwrap();
        assert!(
            exports
                .select(&serde_json::json!({"http_forward_profile": "mcp-2026-07-28"}))
                .is_some()
        );
        for capabilities in [
            serde_json::json!({}),
            serde_json::json!({"operations": ["http:invoke"]}),
            serde_json::json!({"http_forward_profile": "mcp-2025-11-25"}),
            serde_json::json!({"http_forward_profile": "MCP-2026-07-28"}),
            serde_json::json!({"http_forward_profile": ["mcp-2026-07-28"]}),
            serde_json::json!({"http_forward_profile": null}),
            serde_json::json!("mcp-2026-07-28"),
        ] {
            assert!(exports.select(&capabilities).is_none(), "{capabilities}");
        }
        assert!(
            HttpForwardExports::new()
                .select(&serde_json::json!({"http_forward_profile": "mcp-2026-07-28"}))
                .is_none()
        );
        for id in ["", "MCP", "mcp 2026", "a/b", &"x".repeat(65)] {
            assert!(
                HttpForwardExports::new()
                    .with_profile(id, export())
                    .is_err(),
                "{id}"
            );
        }
        assert!(
            exports
                .clone()
                .with_profile("mcp-2026-07-28", export())
                .is_err()
        );
    }

    /// Review item 6 (resolved in gate 5): no interposer implementation
    /// exists in this crate, so exports carry none unless a caller attaches
    /// one explicitly, and the fixture hold is not a cargo feature that
    /// workspace feature unification could enable.
    #[test]
    fn exports_carry_no_interposer_unless_a_fixture_attaches_one() {
        let exports = HttpForwardExports::new()
            .with_profile("mcp-2026-07-28", export())
            .unwrap();
        assert!(!exports.has_fixture_interposer());
        let selected = exports
            .select(&serde_json::json!({"http_forward_profile": "mcp-2026-07-28"}))
            .unwrap();
        assert!(!selected.has_interposer());
        let manifest = include_str!("../../Cargo.toml");
        assert!(!manifest.contains("test-fixtures"), "the feature is gone");
    }

    /// A peer whose own terminal never comes, and a stream that says how it was
    /// ended.
    struct Unanswered {
        ended: Arc<std::sync::OnceLock<HopWriterEnd>>,
    }

    #[allow(clippy::manual_async_fn)]
    impl PeerSendHalf for Unanswered {
        fn send_record<'a>(
            &'a mut self,
            _: &'a [&'a [u8]],
        ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
            async { Ok(()) }
        }

        fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
            async {
                let _ = self.ended.set(HopWriterEnd::Finish);
                Ok(())
            }
        }

        fn cancel(&mut self) {
            let _ = self.ended.set(HopWriterEnd::Cancel);
        }
    }

    #[tokio::test]
    async fn owner_requires_both_fins_even_when_the_pumps_have_exited() {
        for (request, response) in [(false, false), (false, true), (true, false), (true, true)] {
            let (up, mut up_rx) = watch::channel(false);
            let (down, mut down_rx) = watch::channel(false);
            if request {
                up.send_replace(true);
            }
            if response {
                down.send_replace(true);
            }
            drop((up, down));
            assert_eq!(
                both_finished(&mut up_rx, &mut down_rx).await,
                request && response
            );
        }
        assert_eq!(owner_outcome(None, false), Outcome::Aborted);
        assert_eq!(owner_outcome(None, true), Outcome::Complete);
        assert_eq!(
            owner_outcome(Some(OutboundEnd::CarrierClosed), true),
            Outcome::Aborted
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_a_peer_hop_releases_credit_even_during_flush() {
        for during_flush in [false, true] {
            let ended = Arc::default();
            let send = Unanswered {
                ended: Arc::clone(&ended),
            };
            let aggregate = unshared_aggregate();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
            let (mut writer, reader, hop) =
                spawn_peer_hop(send, Stalled, deadline, Arc::clone(&aggregate));
            writer
                .data(Bytes::from_static(b"held"))
                .await
                .expect("data");
            assert!(aggregate.current().0 > 0);
            // The owner's pause relay keeps the command channel open.
            let _pauser = writer.pauser();
            drop((writer, reader));

            if during_flush {
                assert!(
                    tokio::time::timeout(
                        Duration::from_millis(1),
                        hop.finish(Duration::from_secs(10)),
                    )
                    .await
                    .is_err()
                );
            } else {
                drop(hop);
            }

            // A sibling must be able to use the entire budget again.
            let budget = HOP_AGGREGATE_BYTES as u64;
            assert!(
                aggregate
                    .acquire_send(budget, tokio::time::sleep(Duration::from_secs(1)))
                    .await
            );
            aggregate.release_send(budget);
            assert_eq!(ended.get(), Some(&HopWriterEnd::Cancel));
            assert_eq!(aggregate.current(), (0, 0));
        }
    }

    /// A queued application FIN can still fail at the writer or in the
    /// transport's local finish. Neither proves delivery at the other end.
    #[tokio::test(start_paused = true)]
    async fn leaving_peer_writers_report_local_send_finish_and_timeout_failures() {
        #[derive(Clone, Copy)]
        enum Fault {
            Record,
            Finish,
            Stalled,
        }

        #[allow(clippy::manual_async_fn)]
        impl PeerSendHalf for Fault {
            fn send_record<'a>(
                &'a mut self,
                _: &'a [&'a [u8]],
            ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
                async move {
                    if matches!(self, Self::Record) {
                        Err(PeerRuntimeError::Transport(PeerTransportError::Cancelled))
                    } else {
                        Ok(())
                    }
                }
            }

            fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
                async move {
                    match self {
                        Self::Record => panic!("a failed record must cancel the stream"),
                        Self::Finish => {
                            Err(PeerRuntimeError::Transport(PeerTransportError::GoAway))
                        }
                        Self::Stalled => std::future::pending().await,
                    }
                }
            }

            fn cancel(&mut self) {}
        }

        for tracked in [false, true] {
            let peers = HopAggregates::default();
            if tracked {
                peers.track_responses();
            }
            for (fault, expected) in [
                (Fault::Record, PeerFaultCause::TransportCancelled),
                (Fault::Finish, PeerFaultCause::TransportGoAway),
                (Fault::Stalled, PeerFaultCause::TransportTimeout),
            ] {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
                let (mut writer, _reader, hop) =
                    spawn_peer_hop(fault, Stalled, deadline, unshared_aggregate());
                writer.finish().await.expect("queue terminal");
                drop(writer);
                let result = timeout(RELAY_TERMINAL_GRACE * 3, hop.finish_owner(&peers))
                    .await
                    .expect("existing finish bound");
                assert_eq!(result, tracked.then_some(expected));
            }
            assert_eq!(peers.response_failures(), tracked.then_some(3));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_whole_direction_is_finished_though_its_peer_never_ends_the_other() {
        for whole in [true, false] {
            let ended = Arc::default();
            let send = Unanswered {
                ended: Arc::clone(&ended),
            };
            let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
            let (mut writer, _reader, hop) =
                spawn_peer_hop(send, Stalled, deadline, unshared_aggregate());
            if whole {
                writer.finish().await.expect("fin");
                drop(writer);
            } else {
                // Still held by whoever writes, and not done.
                std::mem::forget(writer);
            }
            hop.finish(RELAY_TERMINAL_GRACE).await;
            let expected = [HopWriterEnd::Cancel, HopWriterEnd::Finish][usize::from(whole)];
            assert_eq!(ended.get(), Some(&expected));
        }
    }

    /// An in-memory peer request direction.  The "network" is unbounded:
    /// only the hop credit and the per-peer aggregate may bound it.
    struct FakeSend {
        tx: mpsc::UnboundedSender<Vec<u8>>,
    }

    #[allow(clippy::manual_async_fn)]
    impl PeerSendHalf for FakeSend {
        fn send_record<'a>(
            &'a mut self,
            parts: &'a [&'a [u8]],
        ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
            let sent = self.tx.send(parts.concat());
            async move { sent.map_err(|_| PeerRuntimeError::Closed) }
        }

        fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
            async { Ok(()) }
        }

        fn cancel(&mut self) {}
    }

    struct FakeRecv {
        rx: mpsc::UnboundedReceiver<Vec<u8>>,
        budget: StreamBudget,
    }

    #[allow(clippy::manual_async_fn)]
    impl PeerRecvHalf for FakeRecv {
        fn recv_record(
            &mut self,
            _deadline: tokio::time::Instant,
        ) -> impl Future<Output = Result<Option<PeerRecord>, PeerRuntimeError>> + Send + '_
        {
            async move {
                match self.rx.recv().await {
                    Some(body) => Ok(Some(
                        self.budget
                            .record_from_slice(PeerRecordKind::ConsumerChunk, &body)?,
                    )),
                    None => Ok(None),
                }
            }
        }

        fn cancel(&mut self) {}
    }

    struct HopPair {
        receiver_reader: PeerHopReader,
        _sender: PeerHop,
        _receiver: PeerHop,
        _sender_reader: PeerHopReader,
        _receiver_writer: PeerHopWriter,
    }

    fn hop_pair(
        send_aggregate: &Arc<HopAggregate>,
        receive_aggregate: &Arc<HopAggregate>,
    ) -> (PeerHopWriter, HopPair) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3_600);
        let (forward_tx, forward_rx) = mpsc::unbounded_channel();
        let (back_tx, back_rx) = mpsc::unbounded_channel();
        let connection = tunnel_cluster::peer_frame::ConnectionBudget::new();
        let (sender_writer, sender_reader, sender) = spawn_peer_hop(
            FakeSend { tx: forward_tx },
            FakeRecv {
                rx: back_rx,
                budget: connection.open_stream().expect("stream"),
            },
            deadline,
            Arc::clone(send_aggregate),
        );
        let (receiver_writer, receiver_reader, receiver) = spawn_peer_hop(
            FakeSend { tx: back_tx },
            FakeRecv {
                rx: forward_rx,
                budget: connection.open_stream().expect("stream"),
            },
            deadline,
            Arc::clone(receive_aggregate),
        );
        (
            sender_writer,
            HopPair {
                receiver_reader,
                _sender: sender,
                _receiver: receiver,
                _sender_reader: sender_reader,
                _receiver_writer: receiver_writer,
            },
        )
    }

    const STREAMS: usize = 40;
    const CHUNKS: usize = 8;
    const CHUNK: usize = 65_528;

    /// Saturate `STREAMS` hops to one peer whose receivers do not read, and
    /// return the peak in-flight and queued aggregate bytes.
    async fn saturate(limit: usize) -> (u64, u64, Vec<HopPair>, Vec<JoinHandle<bool>>) {
        let send_aggregate = HopAggregate::new(limit);
        let receive_aggregate = HopAggregate::new(limit);
        let mut pairs = Vec::new();
        let mut writers = Vec::new();
        for _ in 0..STREAMS {
            let (mut writer, pair) = hop_pair(&send_aggregate, &receive_aggregate);
            writers.push(tokio::spawn(async move {
                for _ in 0..CHUNKS {
                    if writer.data(Bytes::from(vec![7u8; CHUNK])).await.is_err() {
                        return false;
                    }
                }
                writer.finish().await.is_ok()
            }));
            pairs.push(pair);
        }
        // Virtual time: every task is blocked on credit once this elapses.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let (sent, _) = send_aggregate.current();
        let (_, queued) = receive_aggregate.current();
        (sent, queued, pairs, writers)
    }

    #[tokio::test(start_paused = true)]
    async fn many_saturated_http_hops_to_one_peer_share_one_connection_bound() {
        let window = PEER_HOP_WINDOW_BYTES as u64;
        // Red: without the shared bound every stream fills its own window,
        // which on one connection exceeds the per-direction share of the
        // 8 MiB ceiling.
        let (unbounded_sent, _, pairs, writers) = saturate(usize::MAX / 4).await;
        assert!(
            unbounded_sent > HOP_AGGREGATE_BYTES as u64,
            "control run must exceed the aggregate: {unbounded_sent}"
        );
        for writer in writers {
            writer.abort();
        }
        drop(pairs);

        // Green: the shared bound holds for the sender and the receiver.
        let (sent, queued, pairs, writers) = saturate(HOP_AGGREGATE_BYTES).await;
        assert!(sent <= HOP_AGGREGATE_BYTES as u64, "sent {sent}");
        assert!(queued <= HOP_AGGREGATE_BYTES as u64, "queued {queued}");
        assert!(
            sent + window > HOP_AGGREGATE_BYTES as u64,
            "the bound was reached, not met vacuously: {sent}"
        );
        // Draining every receiver lets every blocked writer finish: the
        // bound is backpressure, not failure.
        let mut readers = Vec::new();
        for pair in pairs {
            readers.push(tokio::spawn(async move {
                // Move the whole pair: dropping its other halves would reset
                // the stream.
                let mut pair = pair;
                let mut bytes = 0usize;
                loop {
                    match pair.receiver_reader.next().await {
                        CarrierEvent::Data(data) => bytes += data.len(),
                        CarrierEvent::Fin => return bytes,
                        other => panic!("unexpected hop event {other:?}"),
                    }
                }
            }));
        }
        for writer in writers {
            assert!(writer.await.expect("join"), "every write completed");
        }
        for reader in readers {
            assert_eq!(reader.await.expect("join"), CHUNKS * CHUNK);
        }
    }

    #[test]
    fn hop_records_round_trip_and_reject_mutations() {
        for record in [
            HopRecord::Data(Bytes::from_static(b"synthetic")),
            HopRecord::Fin,
            HopRecord::Reset(ResetDetail {
                code: HttpErrorCode::Cancelled,
                execution: Execution::Dispatched,
            }),
            HopRecord::Reset(ResetDetail {
                code: HttpErrorCode::DeadlineExceeded,
                execution: Execution::NotDispatched,
            }),
            HopRecord::Credit {
                bytes: 196_608,
                records: 3,
            },
        ] {
            assert_eq!(decode_hop(encode_hop(&record)), Some(record));
        }
        assert_eq!(decode_hop(Vec::new()), None);
        assert_eq!(decode_hop(vec![TAG_DATA]), None);
        assert_eq!(decode_hop(vec![TAG_FIN, 0]), None);
        assert_eq!(decode_hop(vec![9]), None);
        // An unregistered reason, or one that disagrees with the detail, is
        // not a private extension: it is rejected.
        let mut reset = encode_hop(&HopRecord::Reset(ResetDetail {
            code: HttpErrorCode::Cancelled,
            execution: Execution::Unknown,
        }));
        reset[1..3].copy_from_slice(&reset_reason::ADAPTER_FAILURE.to_be_bytes());
        assert_eq!(decode_hop(reset.clone()), None);
        reset[1..3].copy_from_slice(&9_999u16.to_be_bytes());
        assert_eq!(decode_hop(reset.clone()), None);
        let oversized = vec![TAG_DATA; MAX_CONSUMER_PEER_BODY + 1];
        assert_eq!(decode_hop(oversized), None);
    }

    /// M6-C213: the owner's `Refused` hop record round-trips each code the
    /// actor publishes; an index outside the table, a missing or extra byte,
    /// or a code the table does not name does not decode (the receiving
    /// relay then treats the hop as lost, the pre-M6-C213 answer).
    #[test]
    fn m6c213_refused_hop_records_round_trip_only_known_codes() {
        for code in HOP_REFUSAL_CODES {
            let record = HopRecord::Refused(code);
            assert_eq!(decode_hop(encode_hop(&record)), Some(record));
        }
        assert_eq!(decode_hop(vec![TAG_REFUSED]), None);
        assert_eq!(decode_hop(vec![TAG_REFUSED, 4]), None);
        assert_eq!(decode_hop(vec![TAG_REFUSED, 0, 0]), None);
        assert_eq!(
            decode_hop(encode_hop(&HopRecord::Refused("AUTHORIZATION_REVOKED"))),
            None
        );
    }

    /// Two in-memory hops: the sending writer, and the receiving pair.
    fn refusal_hop_pair() -> (PeerHopWriter, HopPair) {
        let aggregate = HopAggregate::new(HOP_AGGREGATE_BYTES);
        hop_pair(&aggregate, &aggregate)
    }

    /// M6-C213: an owner writer that holds a published refusal sends it before
    /// its RESET, and the receiving hop records it before the RESET reaches
    /// its reader; without a refusal the RESET goes alone.
    #[tokio::test]
    async fn m6c213_an_owner_reset_of_a_refused_stream_carries_the_refusal() {
        for refusal in [Some("DEVICE_REJECTED"), None] {
            let (writer, mut pair) = refusal_hop_pair();
            let published = crate::actor::StreamOpenRefusal::default();
            if let Some(code) = refusal {
                published.set(code).expect("set once");
            }
            let mut writer = writer.with_open_refusal(published);
            writer
                .reset(ResetDetail {
                    code: HttpErrorCode::StreamInterrupted,
                    execution: Execution::Unknown,
                })
                .await;
            assert!(matches!(
                pair.receiver_reader.next().await,
                CarrierEvent::Reset(_)
            ));
            assert_eq!(
                pair._receiver.open_refusal_handle().get().copied(),
                refusal,
                "{refusal:?}"
            );
        }
    }

    /// An ingress of an older version, or one that does not open a call once
    /// more, gets the refusal that it knows.
    #[tokio::test]
    async fn wait05_only_an_ingress_that_reopens_hears_of_a_late_offer() {
        use crate::actor::OFFER_EXPIRED_CODE;
        for (reopens, told) in [(true, OFFER_EXPIRED_CODE), (false, "DEVICE_REJECTED")] {
            let (writer, mut pair) = refusal_hop_pair();
            let published = crate::actor::StreamOpenRefusal::default();
            published.set(OFFER_EXPIRED_CODE).expect("set once");
            let writer = writer.with_open_refusal(published);
            let mut writer = writer.with_peer_reopens(reopens);
            writer
                .reset(ResetDetail {
                    code: HttpErrorCode::StreamInterrupted,
                    execution: Execution::Unknown,
                })
                .await;
            let _ = pair.receiver_reader.next().await;
            let heard = pair._receiver.open_refusal_handle().get().copied();
            assert_eq!(heard, Some(told));
        }
        // The consumer reads the same answer for both.
        for code in [OFFER_EXPIRED_CODE, "DEVICE_REJECTED"] {
            let answer = open_refusal_response(Some(code)).expect("an answer");
            assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
            let late = answer.extensions().get::<OfferExpired>().is_some();
            assert_eq!(late, code == OFFER_EXPIRED_CODE);
            assert_eq!(
                crate::http::open_refusal_close(Some(code)).map(|close| close.1),
                Some("DEVICE_REJECTED")
            );
        }
    }

    /// A forwarded request can leave before its OPENED, so the exit's reset
    /// of the early bytes can come before the refusal that explains it. The
    /// owner waits for that refusal only while the OPENED has yet to come,
    /// and with one deadline for all its waits.
    #[tokio::test(start_paused = true)]
    async fn wait02_only_an_undecided_early_request_waits_for_its_refusal() {
        use crate::actor::{StreamOpenRefusal, UndecidedOpen};
        #[derive(Clone, Copy, Debug)]
        enum Then {
            Refused,
            Opened,
            Nothing,
        }
        let half = RESULT_STATUS_GRACE / 2;
        let told = Some("DEVICE_REJECTED");
        for (early, status_wait, then, expected, waited) in [
            // Reservations off, or no offer: no early bytes, so no wait.
            (false, Duration::ZERO, Then::Nothing, None, Duration::ZERO),
            // A real late refusal.
            (true, Duration::ZERO, Then::Refused, told, half),
            // The OPENED comes meanwhile: the reset had another cause.
            (true, Duration::ZERO, Then::Opened, None, half),
            (
                true,
                Duration::ZERO,
                Then::Nothing,
                None,
                RESULT_STATUS_GRACE,
            ),
            // The wait for a status before it has used up some of the time.
            (true, half, Then::Nothing, None, half),
        ] {
            let case = format!("early {early}, {status_wait:?} used, {then:?}");
            let (writer, mut pair) = refusal_hop_pair();
            let refusal = StreamOpenRefusal::default();
            let undecided = early.then(|| UndecidedOpen::new(&refusal));
            let _ = refusal.grace_ends();
            tokio::time::sleep(status_wait).await;
            let later = Arc::clone(&refusal);
            let decision = tokio::spawn(async move {
                tokio::time::sleep(half).await;
                match then {
                    Then::Refused => later.set("DEVICE_REJECTED").expect("set once"),
                    Then::Opened => drop(undecided),
                    // As when the session still knows nothing.
                    Then::Nothing => std::mem::forget(undecided),
                }
            });
            let started = tokio::time::Instant::now();
            let mut writer = writer.with_open_refusal(refusal);
            writer
                .reset(ResetDetail {
                    code: HttpErrorCode::StreamInterrupted,
                    execution: Execution::Unknown,
                })
                .await;
            assert!(
                started.elapsed().abs_diff(waited) < Duration::from_millis(5),
                "{case}"
            );
            assert!(matches!(
                pair.receiver_reader.next().await,
                CarrierEvent::Reset(_)
            ));
            let sent = pair._receiver.open_refusal_handle().get().copied();
            assert_eq!(sent, expected, "{case}");
            decision.await.expect("join");
        }
        // Already open when the reset comes.
        let refusal = StreamOpenRefusal::default();
        drop(UndecidedOpen::new(&refusal));
        let started = tokio::time::Instant::now();
        assert_eq!(refusal.wait().await, None);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    /// The refusal also ends the wait for a status that will not come.
    #[tokio::test(start_paused = true)]
    async fn wait02_a_refusal_ends_the_wait_for_a_status() {
        let (_tx, mut status) = watch::channel(None);
        let refusal = crate::actor::StreamOpenRefusal::default();
        let started = tokio::time::Instant::now();
        let reason = reset_reason::PROTOCOL;
        let _ = tokio::join!(detail_with_status(reason, &mut status, &refusal), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            refusal.set("DEVICE_REJECTED").expect("set once");
        });
        assert!(started.elapsed() < Duration::from_millis(30));
    }

    /// M6-C213 control (Opus review of #237): DATA or FIN after a `Refused`
    /// record is a protocol violation too.  The receiving hop delivers no
    /// DATA and ends `Closed`, so a device head can never follow a recorded
    /// refusal to the consumer.
    #[tokio::test]
    async fn m6c213_data_or_fin_after_a_refusal_is_a_violation() {
        for then_fin in [false, true] {
            let (mut writer, mut pair) = refusal_hop_pair();
            let _ = writer
                .commands
                .send(HopCommand::Record(encode_hop(&HopRecord::Refused(
                    "DEVICE_REJECTED",
                ))))
                .await;
            if then_fin {
                writer.finish().await.expect("fin");
            } else {
                writer
                    .data(Bytes::from_static(b"synthetic"))
                    .await
                    .expect("data");
            }
            let event =
                tokio::time::timeout(Duration::from_secs(2), pair.receiver_reader.next()).await;
            assert!(
                matches!(event, Ok(CarrierEvent::Closed)),
                "then_fin={then_fin}: {event:?}"
            );
        }
    }

    /// M6-C213 compatibility: a relay built before M6-C213 does not decode
    /// tag 6.  Its reader treats an undecodable record as a lost hop and ends
    /// `Closed`, which its bridge answers `HTTP_STREAM_INTERRUPTED`/`unknown`
    /// -- the answer it gave a refused stream anyway.  Simulated with a tag
    /// this build does not decode either.
    #[tokio::test]
    async fn m6c213_an_undecodable_hop_record_is_a_lost_hop() {
        let (writer, mut pair) = refusal_hop_pair();
        let _ = writer.commands.send(HopCommand::Record(vec![7, 0])).await;
        let event = tokio::time::timeout(Duration::from_secs(2), pair.receiver_reader.next()).await;
        assert!(matches!(event, Ok(CarrierEvent::Closed)), "{event:?}");
    }

    /// M6-C213 control (Opus review of #237): a recorded refusal replaces
    /// only the bridge's own failure head, never a device head.
    #[test]
    fn m6c213_a_refusal_never_replaces_a_device_head() {
        let device_head = axum::http::Response::builder()
            .status(StatusCode::OK)
            .body(())
            .expect("head");
        assert!(forwarded_refusal_response(&device_head, Some("DEVICE_REJECTED")).is_none());
        let mut bridge_failure = axum::http::Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(())
            .expect("head");
        bridge_failure.extensions_mut().insert(GatewayError {
            code: HttpErrorCode::StreamInterrupted,
            execution: Execution::Unknown,
        });
        assert!(forwarded_refusal_response(&bridge_failure, Some("DEVICE_REJECTED")).is_some());
        assert!(forwarded_refusal_response(&bridge_failure, None).is_none());
    }

    /// M6-C213 control: a `Refused` record after DATA is a protocol violation,
    /// not a refusal: the receiving hop ends `Closed` and records nothing, so
    /// a device head that already reached the consumer is never replaced.
    #[tokio::test]
    async fn m6c213_a_refusal_after_data_is_not_recorded() {
        let (mut writer, mut pair) = refusal_hop_pair();
        writer
            .data(Bytes::from_static(b"synthetic"))
            .await
            .expect("data");
        let _ = writer
            .commands
            .send(HopCommand::Record(encode_hop(&HopRecord::Refused(
                "DEVICE_REJECTED",
            ))))
            .await;
        assert!(matches!(
            pair.receiver_reader.next().await,
            CarrierEvent::Data(_)
        ));
        // Bounded: a reader that accepted the late refusal would wait for
        // an event that never comes.
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), pair.receiver_reader.next()).await,
            Ok(CarrierEvent::Closed)
        ));
        assert_eq!(pair._receiver.open_refusal_handle().get(), None);
    }

    #[test]
    fn export_path_uses_the_raw_target_after_the_http_segment() {
        let uri = http::Uri::from_static("/v1/devices/d/services/s/http/upload?x=1");
        assert_eq!(export_path(&uri).as_deref(), Some("/upload"));
        let encoded = http::Uri::from_static("/v1/devices/d/services/s/http/a%2Fb");
        assert_eq!(export_path(&encoded).as_deref(), Some("/a%2Fb"));
        let other = http::Uri::from_static("/v1/devices/d/services/s/httpx/upload");
        assert_eq!(export_path(&other), None);
    }

    fn proxy_headers(exit_node_id: Uuid, service_id: Uuid) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            tunnel_http_forward::proxy::EXIT_NODE_ID,
            http::HeaderValue::from_str(&exit_node_id.to_string()).unwrap(),
        );
        headers.insert(
            tunnel_http_forward::proxy::SERVICE_ID,
            http::HeaderValue::from_str(&service_id.to_string()).unwrap(),
        );
        headers
    }

    fn proxy_group_headers(group_id: Uuid, service_id: Uuid) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
            http::HeaderValue::from_str(&group_id.to_string()).unwrap(),
        );
        headers.insert(
            tunnel_http_forward::proxy::SERVICE_ID,
            http::HeaderValue::from_str(&service_id.to_string()).unwrap(),
        );
        headers
    }

    #[test]
    fn http_proxy_target_requires_exact_ids_and_preserves_path_query() {
        let exit_node_id = Uuid::from_u128(0x1111);
        let service_id = Uuid::from_u128(0x2222);
        let target = parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_11,
            &http::Uri::from_static("/original/path?foo=bar&foo=baz"),
            &proxy_headers(exit_node_id, service_id),
        )
        .expect("valid proxy target");
        assert_eq!(target.selector, HttpProxySelector::ExitNode(exit_node_id));
        assert_eq!(target.service_id, service_id);
        assert_eq!(target.path_and_query, "/original/path?foo=bar&foo=baz");
    }

    #[test]
    fn http_proxy_target_accepts_one_group_selector() {
        let group_id = Uuid::from_u128(0x1111);
        let service_id = Uuid::from_u128(0x2222);
        let target = parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_11,
            &http::Uri::from_static("/original/path"),
            &proxy_group_headers(group_id, service_id),
        )
        .expect("valid group proxy target");
        assert_eq!(target.selector, HttpProxySelector::Group(group_id));
        assert_eq!(target.service_id, service_id);
    }

    #[test]
    fn http2_proxy_target_ignores_pseudo_field_authority_and_scheme() {
        let exit_node_id = Uuid::from_u128(0x1111);
        let service_id = Uuid::from_u128(0x2222);
        let target = parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_2,
            &http::Uri::from_static("https://relay.example/original/path?foo=bar"),
            &proxy_headers(exit_node_id, service_id),
        )
        .expect("HTTP/2 pseudo-fields are not an upstream override");
        assert_eq!(target.path_and_query, "/original/path?foo=bar");
    }

    #[test]
    fn http_proxy_target_rejects_missing_duplicate_and_malformed_ids() {
        let exit_node_id = Uuid::from_u128(0x1111);
        let service_id = Uuid::from_u128(0x2222);
        let uri = http::Uri::from_static("/");

        let mut missing = http::HeaderMap::new();
        missing.insert(
            tunnel_http_forward::proxy::EXIT_NODE_ID,
            http::HeaderValue::from_str(&exit_node_id.to_string()).unwrap(),
        );
        assert_eq!(
            parse_http_proxy_target(&http::Method::GET, http::Version::HTTP_11, &uri, &missing),
            Err(HttpProxyTargetError::MissingHeader)
        );

        let mut duplicate_client = proxy_headers(exit_node_id, service_id);
        duplicate_client.append(
            tunnel_http_forward::proxy::EXIT_NODE_ID,
            http::HeaderValue::from_str(&exit_node_id.to_string()).unwrap(),
        );
        assert_eq!(
            parse_http_proxy_target(
                &http::Method::GET,
                http::Version::HTTP_11,
                &uri,
                &duplicate_client,
            ),
            Err(HttpProxyTargetError::DuplicateHeader)
        );

        let mut duplicate_service = proxy_headers(exit_node_id, service_id);
        duplicate_service.append(
            tunnel_http_forward::proxy::SERVICE_ID,
            http::HeaderValue::from_str(&service_id.to_string()).unwrap(),
        );
        assert_eq!(
            parse_http_proxy_target(
                &http::Method::GET,
                http::Version::HTTP_11,
                &uri,
                &duplicate_service,
            ),
            Err(HttpProxyTargetError::DuplicateHeader)
        );

        let mut malformed_client = proxy_headers(exit_node_id, service_id);
        malformed_client.insert(
            tunnel_http_forward::proxy::EXIT_NODE_ID,
            http::HeaderValue::from_static("not-a-uuid"),
        );
        assert_eq!(
            parse_http_proxy_target(
                &http::Method::GET,
                http::Version::HTTP_11,
                &uri,
                &malformed_client,
            ),
            Err(HttpProxyTargetError::MalformedHeader)
        );

        let mut malformed_service = proxy_headers(exit_node_id, service_id);
        malformed_service.insert(
            tunnel_http_forward::proxy::SERVICE_ID,
            http::HeaderValue::from_static("not-a-uuid"),
        );
        assert_eq!(
            parse_http_proxy_target(
                &http::Method::GET,
                http::Version::HTTP_11,
                &uri,
                &malformed_service,
            ),
            Err(HttpProxyTargetError::MalformedHeader)
        );
    }

    #[test]
    fn http_proxy_target_rejects_destination_overrides_and_non_origin_requests() {
        let exit_node_id = Uuid::from_u128(0x1111);
        let service_id = Uuid::from_u128(0x2222);
        let uri = http::Uri::from_static("/");

        for name in ["x-destination-host", "x-destination-scheme"] {
            let mut headers = proxy_headers(exit_node_id, service_id);
            headers.insert(name, http::HeaderValue::from_static("override"));
            assert_eq!(
                parse_http_proxy_target(&http::Method::GET, http::Version::HTTP_11, &uri, &headers,),
                Err(HttpProxyTargetError::InvalidTarget),
                "unsupported override {name} must be rejected"
            );
        }

        let mut upgrade = proxy_headers(exit_node_id, service_id);
        upgrade.insert(
            http::header::UPGRADE,
            http::HeaderValue::from_static("websocket"),
        );
        assert_eq!(
            parse_http_proxy_target(&http::Method::GET, http::Version::HTTP_11, &uri, &upgrade,),
            Err(HttpProxyTargetError::InvalidTarget)
        );

        let mut connection_upgrade = proxy_headers(exit_node_id, service_id);
        connection_upgrade.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("keep-alive, Upgrade"),
        );
        assert_eq!(
            parse_http_proxy_target(
                &http::Method::GET,
                http::Version::HTTP_11,
                &uri,
                &connection_upgrade,
            ),
            Err(HttpProxyTargetError::InvalidTarget)
        );

        assert_eq!(
            parse_http_proxy_target(
                &http::Method::CONNECT,
                http::Version::HTTP_11,
                &uri,
                &proxy_headers(exit_node_id, service_id),
            ),
            Err(HttpProxyTargetError::InvalidTarget)
        );
        assert_eq!(
            parse_http_proxy_target(
                &http::Method::GET,
                http::Version::HTTP_11,
                &http::Uri::from_static("http://upstream.example/path"),
                &proxy_headers(exit_node_id, service_id),
            ),
            Err(HttpProxyTargetError::InvalidTarget)
        );
        assert_eq!(
            parse_http_proxy_target(
                &http::Method::GET,
                http::Version::HTTP_11,
                &http::Uri::from_static("*"),
                &proxy_headers(exit_node_id, service_id),
            ),
            Err(HttpProxyTargetError::InvalidTarget)
        );
    }

    #[test]
    fn http_proxy_target_rejects_group_selector_conflicts_duplicates_and_nil() {
        let exit_node_id = Uuid::from_u128(0x1111);
        let group_id = Uuid::from_u128(0x2222);
        let service_id = Uuid::from_u128(0x3333);
        let uri = http::Uri::from_static("/");

        let mut both = proxy_headers(exit_node_id, service_id);
        both.insert(
            tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
            http::HeaderValue::from_str(&group_id.to_string()).unwrap(),
        );
        assert_eq!(
            parse_http_proxy_target(&http::Method::GET, http::Version::HTTP_11, &uri, &both),
            Err(HttpProxyTargetError::InvalidTarget)
        );

        let mut duplicate_group = proxy_group_headers(group_id, service_id);
        duplicate_group.append(
            tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
            http::HeaderValue::from_str(&group_id.to_string()).unwrap(),
        );
        assert_eq!(
            parse_http_proxy_target(
                &http::Method::GET,
                http::Version::HTTP_11,
                &uri,
                &duplicate_group,
            ),
            Err(HttpProxyTargetError::DuplicateHeader)
        );

        let mut malformed_group = proxy_group_headers(group_id, service_id);
        malformed_group.insert(
            tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
            http::HeaderValue::from_static("not-a-uuid"),
        );
        assert_eq!(
            parse_http_proxy_target(
                &http::Method::GET,
                http::Version::HTTP_11,
                &uri,
                &malformed_group,
            ),
            Err(HttpProxyTargetError::MalformedHeader)
        );

        let nil_group = proxy_group_headers(Uuid::nil(), service_id);
        assert_eq!(
            parse_http_proxy_target(&http::Method::GET, http::Version::HTTP_11, &uri, &nil_group,),
            Err(HttpProxyTargetError::InvalidTarget)
        );
    }

    #[test]
    fn http_proxy_mode_is_exactly_one_profile_and_headers_are_detected() {
        let proxy = HttpForwardExports::new()
            .with_profile(tunnel_http_forward::proxy::PROFILE_ID, export())
            .expect("valid proxy profile");
        assert!(is_http_proxy_only(&proxy));

        let normal = HttpForwardExports::new()
            .with_profile("mcp-2026-07-28", export())
            .expect("valid normal profile");
        assert!(!is_http_proxy_only(&normal));

        let mixed = HttpForwardExports::new()
            .with_profile(tunnel_http_forward::proxy::PROFILE_ID, export())
            .and_then(|exports| exports.with_profile("mcp-2026-07-28", export()))
            .expect("valid mixed profile set");
        assert!(!is_http_proxy_only(&mixed));

        let exit_node_id = Uuid::from_u128(0x1111);
        let service_id = Uuid::from_u128(0x2222);
        assert!(has_http_proxy_headers(&proxy_headers(
            exit_node_id,
            service_id
        )));
        assert!(has_http_proxy_headers(&proxy_group_headers(
            Uuid::from_u128(0x3333),
            service_id,
        )));
        assert!(!has_http_proxy_headers(&http::HeaderMap::new()));
        let mut old_override = http::HeaderMap::new();
        old_override.insert("x-destination-host", http::HeaderValue::from_static("host"));
        assert!(has_http_proxy_headers(&old_override));
    }

    #[test]
    fn proxy_credentials_are_distinct_singletons() {
        use tunnel_http_forward::proxy::WORKLOAD_AUTHORIZATION;
        let mut headers = http::HeaderMap::new();
        headers.insert("authorization", "Bearer caller.test".parse().unwrap());
        assert_eq!(validate_proxy_credentials(&headers), Ok(false));
        for invalid in [
            "Bearer caller.test",
            "Basic caller.test",
            "Bearer ",
            "Bearer multiple,fields",
        ] {
            headers.insert(WORKLOAD_AUTHORIZATION, invalid.parse().unwrap());
            assert!(validate_proxy_credentials(&headers).is_err());
        }
        let workload = http::HeaderValue::from_static("Bearer workload.test");
        headers.insert(WORKLOAD_AUTHORIZATION, workload.clone());
        assert_eq!(validate_proxy_credentials(&headers), Ok(true));
        headers.append(WORKLOAD_AUTHORIZATION, workload.clone());
        assert!(validate_proxy_credentials(&headers).is_err());
        headers.insert(WORKLOAD_AUTHORIZATION, workload);
        headers.append("authorization", "Bearer second.test".parse().unwrap());
        assert!(validate_proxy_credentials(&headers).is_err());
        strip_public_credentials(&mut headers, &tunnel_http_forward::HeaderPolicy::new());
        assert!(has_http_proxy_headers(&headers));
        assert!(headers.get("authorization").is_none());
    }

    #[test]
    fn owner_and_ingress_select_a_separate_header_policy_for_each_service() {
        use tunnel_http_forward::proxy::{PROFILE_ID, WORKLOAD_AUTHORIZATION, policies};
        let proxy = HttpForwardExport::new(
            Arc::new(policies(1024, 1024).unwrap()),
            BridgeConfig::default(),
        );
        let exports = HttpForwardExports::new()
            .with_profile(PROFILE_ID, proxy)
            .unwrap()
            .with_profile("mcp-2026-07-28", export())
            .unwrap();
        let allows = |caps| {
            let selected = exports.select(&caps).unwrap();
            assert!(
                !selected
                    .profile
                    .response
                    .headers
                    .allows(WORKLOAD_AUTHORIZATION)
            );
            selected
                .profile
                .request
                .headers
                .allows(WORKLOAD_AUTHORIZATION)
        };
        let caps = serde_json::json!({"http_forward_profile": PROFILE_ID});
        assert!(!allows(caps.clone()));
        assert!(allows(
            serde_json::json!({"http_forward_profile": PROFILE_ID, "forward_authorization": true})
        ));
        for bad in [
            serde_json::json!(false),
            serde_json::json!("true"),
            serde_json::json!(1),
            serde_json::json!(null),
        ] {
            assert!(!allows(
                serde_json::json!({"http_forward_profile": PROFILE_ID, "forward_authorization": bad})
            ));
        }
        assert!(!allows(
            serde_json::json!({"http_forward_profile": "mcp-2026-07-28", "forward_authorization": true})
        ));
        assert!(!allows(caps));
    }

    #[test]
    fn proxy_options_widen_only_the_service_that_has_them() {
        use tunnel_http_forward::proxy::{PROFILE_ID, policies};
        let proxy = HttpForwardExport::new(
            Arc::new(policies(1024, 1024).unwrap()),
            BridgeConfig::default(),
        );
        let exports = HttpForwardExports::new()
            .with_profile(PROFILE_ID, proxy.clone())
            .unwrap();
        let select = |options| {
            exports.select(&serde_json::json!({
                "http_forward_profile": PROFILE_ID,
                "proxy_options": options,
            }))
        };
        let set = select(serde_json::json!({
            "websockets": true,
            "cookies": true,
            "request_body_bytes": 4096,
            "timeout_seconds": 900,
        }))
        .unwrap();
        let request = &set.profile.request;
        assert!(request.websockets() && request.headers.allows("cookie"));
        assert_eq!(request.body_limit(), 4096);
        assert_eq!(set.config.deadline(), Duration::from_secs(900));

        let plain = exports
            .select(&serde_json::json!({"http_forward_profile": PROFILE_ID}))
            .unwrap();
        let request = &plain.profile.request;
        assert!(!request.websockets() && !request.headers.allows("cookie"));
        assert_eq!(request.body_limit(), 1024);
        assert_eq!(plain.config.deadline(), proxy.config.deadline());

        // A record that this relay does not understand serves nothing.
        for unknown in [
            serde_json::json!({"later": true}),
            serde_json::json!({"timeout_seconds": 0}),
            serde_json::json!(true),
        ] {
            assert!(select(unknown).is_none());
        }
    }

    #[test]
    fn an_http_proxy_service_compresses_bodies_unless_its_record_refuses() {
        use tunnel_http_forward::proxy::{PROFILE_ID, policies};
        // An embedder's own bridge setting must not count for other profiles.
        let preset = || {
            HttpForwardExport::new(
                Arc::new(policies(1024, 1024).unwrap()),
                BridgeConfig::default().with_body_zstd(true),
            )
        };
        let others = [
            "mcp-2026-07-28",
            "mcp-2025-11-25",
            "acp-http-v1",
            "computer-v1",
            "t3-connect-v1",
            "byte-stream-v1",
            "custom",
        ];
        let mut exports = HttpForwardExports::new()
            .with_profile(PROFILE_ID, preset())
            .unwrap();
        for id in others {
            exports = exports.with_profile(id, preset()).unwrap();
        }
        let selected = |profile: &str, value: Option<serde_json::Value>| {
            let mut caps = serde_json::json!({"http_forward_profile": profile});
            if let Some(value) = value {
                caps["http_body_zstd"] = value;
            }
            exports.select(&caps).unwrap().body_zstd
        };
        for on in [None, Some(serde_json::json!(true))] {
            assert!(selected(PROFILE_ID, on.clone()), "{on:?}");
        }
        for off in [
            Some(serde_json::json!(false)),
            Some(serde_json::json!("true")),
            Some(serde_json::json!("v1")),
            Some(serde_json::json!(1)),
            Some(serde_json::json!(null)),
            Some(serde_json::json!([true])),
        ] {
            assert!(!selected(PROFILE_ID, off.clone()), "{off:?}");
        }
        for id in others {
            for value in [None, Some(serde_json::json!(true))] {
                assert!(!selected(id, value), "{id}");
            }
        }
    }

    #[test]
    fn cookies_reach_a_service_that_allows_them_as_one_field() {
        let mut policy = tunnel_http_forward::proxy::policies(1, 1).unwrap();
        let mut headers = http::HeaderMap::new();
        for piece in ["a=1", "b=2"] {
            headers.append("cookie", piece.parse().unwrap());
        }
        let mut dropped = headers.clone();
        strip_public_credentials(&mut dropped, &policy.request.headers);
        assert!(dropped.is_empty());

        let options = proxy::Options {
            cookies: true,
            ..proxy::Options::default()
        };
        options.widen(&mut policy).unwrap();
        strip_public_credentials(&mut headers, &policy.request.headers);
        let kept: Vec<_> = headers.get_all("cookie").iter().collect();
        assert_eq!(kept, ["a=1; b=2"]);
    }

    #[test]
    fn retired_client_selectors_never_select_an_exit_or_fall_through_to_health() {
        let exit = Uuid::from_u128(123);
        for retired in ["x-client-id", "x-client-group-id"] {
            let mut headers = http::HeaderMap::new();
            headers.insert(retired, exit.to_string().parse().unwrap());
            assert!(has_http_proxy_headers(&headers));
            headers.extend(proxy_headers(exit, Uuid::from_u128(456)));
            assert!(
                parse_http_proxy_target(
                    &http::Method::GET,
                    http::Version::HTTP_11,
                    &"/readyz".parse().unwrap(),
                    &headers
                )
                .is_err()
            );
        }
    }

    #[test]
    fn proxy_selectors_are_removed_before_normalization() {
        let mut headers = proxy_headers(Uuid::from_u128(0x1111), Uuid::from_u128(0x2222));
        headers.insert(
            tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
            http::HeaderValue::from_static("33333333-3333-4333-8333-333333333333"),
        );
        strip_proxy_selectors(&mut headers);
        assert!(!headers.contains_key(tunnel_http_forward::proxy::EXIT_NODE_ID));
        assert!(!headers.contains_key(tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID));
        assert!(!headers.contains_key(tunnel_http_forward::proxy::SERVICE_ID));
    }

    #[test]
    fn group_selector_requires_matching_group_and_proxy_profile_capabilities() {
        let group_id = Uuid::from_u128(0x1111);
        let capabilities = serde_json::json!({
            "exit_node_group_id": group_id.to_string(),
            "http_forward_profile": tunnel_http_forward::proxy::PROFILE_ID,
        });
        assert!(proxy_group_capability_matches(&capabilities, group_id));

        let wrong_group = serde_json::json!({
            "exit_node_group_id": Uuid::from_u128(0x2222).to_string(),
            "http_forward_profile": tunnel_http_forward::proxy::PROFILE_ID,
        });
        assert!(!proxy_group_capability_matches(&wrong_group, group_id));

        let wrong_profile = serde_json::json!({
            "exit_node_group_id": group_id.to_string(),
            "http_forward_profile": "mcp-2026-07-28",
        });
        assert!(!proxy_group_capability_matches(&wrong_profile, group_id));
        assert!(!proxy_group_capability_matches(
            &serde_json::json!({}),
            group_id
        ));
    }

    #[test]
    fn only_verified_public_credentials_are_stripped() {
        let mut headers = http::HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer t"));
        headers.insert(header::COOKIE, HeaderValue::from_static("session=s"));
        headers.insert("proxy-authorization", HeaderValue::from_static("Basic x"));
        headers.insert("content-type", HeaderValue::from_static("text/plain"));
        strip_public_credentials(&mut headers, &tunnel_http_forward::HeaderPolicy::new());
        assert!(!headers.contains_key(header::AUTHORIZATION));
        assert!(!headers.contains_key(header::COOKIE));
        // Left for the codec to reject rather than silently laundered.
        assert!(headers.contains_key("proxy-authorization"));
        assert!(headers.contains_key("content-type"));
    }

    /// A carrier whose only event is an end without FIN or RESET.
    struct LostCarrier;

    impl CarrierReader for LostCarrier {
        fn next(&mut self) -> impl Future<Output = CarrierEvent> + Send {
            std::future::ready(CarrierEvent::Closed)
        }

        fn reset_signal(&self) -> ResetSignal {
            reset_signal_pair().1
        }
    }

    /// M8-C14.  On the owner relay each writer holds a clone of the other
    /// direction's sender, so a carrier that ends without FIN or RESET must
    /// end its direction explicitly.  Dropping the pump's own sender is not
    /// enough while the clone lives: the direction stayed open, and the
    /// exchange held until membership expiry invalidated the peer admission
    /// (~58.7 s in `verify-m8-acp-real-path`).
    #[tokio::test]
    async fn a_lost_carrier_ends_a_direction_whose_sender_is_shared() {
        let (to_bridge, mut from_carrier, _) = channel(HANDOFF_CAPACITY);
        // The other writer's clone, alive for the whole exchange.
        let _held_by_other_writer = to_bridge.clone();
        let end = pump_inbound_shared(LostCarrier, to_bridge).await;
        assert_eq!(end, InboundEnd::CarrierClosed);
        let frame = tokio::time::timeout(Duration::from_secs(2), from_carrier.recv())
            .await
            .expect("the direction must end, not wait for another sender to drop");
        assert_eq!(
            frame,
            Some(tunnel_http_bridge::Frame::Reset(ResetDetail {
                code: HttpErrorCode::StreamInterrupted,
                execution: Execution::Unknown,
            }))
        );
    }

    /// M8-C14.  The actor publishes the connector RESET and may release the
    /// stream before this relay's signal task runs; both wakeups are then
    /// ready at once.  The RESET must win every time, and a read of the
    /// released stream must report it rather than a carrier loss.
    #[tokio::test]
    async fn a_reset_published_before_the_release_is_never_lost() {
        let peer = HttpPeerReset {
            reason: reset_reason::ADAPTER_FAILURE,
            after_fin: false,
        };
        // `tokio::select!` without `biased` starts at a random branch, so a
        // single trial could pass by luck; 64 make that negligible.
        for _ in 0..64 {
            let (reset_tx, reset_rx) = watch::channel(None);
            let closed = CancellationToken::new();
            reset_tx.send_replace(Some(peer));
            closed.cancel();
            assert_eq!(
                accepted_peer_reset(closed, reset_rx.clone()).await,
                Some(peer)
            );
            assert_eq!(
                reset_behind_close(&reset_rx),
                Some(reset_reason::ADAPTER_FAILURE)
            );
        }
        // Released with no RESET: the carrier really was lost.
        let (_reset_tx, reset_rx) = watch::channel(None);
        let closed = CancellationToken::new();
        closed.cancel();
        assert_eq!(accepted_peer_reset(closed, reset_rx.clone()).await, None);
        assert_eq!(reset_behind_close(&reset_rx), None);
    }

    fn reset_detail() -> ResetDetail {
        ResetDetail {
            code: HttpErrorCode::StreamInterrupted,
            execution: Execution::Unknown,
        }
    }

    fn sends(record: &HopRecord) -> HopWriterEffect {
        HopWriterEffect::Send(encode_hop(record))
    }

    /// Every legal transition of the hop writer, with the record it sends.
    #[test]
    fn the_hop_writer_transition_table_is_exact() {
        use HopWriterEffect::Nothing;
        use HopWriterState::{Completed, Failed, FinDrained, FinSent, Open, ResetSent, Stopped};
        let record = || HopCommand::Record(vec![1, 2, 3]);
        let credit = HopRecord::Credit {
            bytes: 9,
            records: 2,
        };
        let consumed = || HopWriterEvent::Consumed {
            bytes: 9,
            records: 2,
        };
        let interrupted = sends(&HopRecord::Reset(reset_detail()));
        let cases: Vec<(
            HopWriterState,
            HopWriterEvent,
            HopWriterState,
            HopWriterEffect,
        )> = vec![
            (
                Open,
                HopWriterEvent::Command(record()),
                Open,
                HopWriterEffect::Send(vec![1, 2, 3]),
            ),
            (
                Open,
                HopWriterEvent::Command(HopCommand::Fin),
                FinSent,
                sends(&HopRecord::Fin),
            ),
            (
                Open,
                HopWriterEvent::Command(HopCommand::Reset(reset_detail())),
                ResetSent,
                sends(&HopRecord::Reset(reset_detail())),
            ),
            (
                Open,
                HopWriterEvent::Command(HopCommand::Pause(true)),
                Open,
                sends(&HopRecord::Pause(true)),
            ),
            // An abandoned direction is reset, never completed.
            (Open, HopWriterEvent::CommandsClosed, ResetSent, interrupted),
            (Open, consumed(), Open, sends(&credit)),
            (
                Open,
                HopWriterEvent::Stop,
                Stopped { after_fin: false },
                Nothing,
            ),
            (Open, HopWriterEvent::SendFailed, Failed, Nothing),
            // After FIN: DATA and a second FIN are dropped, RESET still goes.
            (FinSent, HopWriterEvent::Command(record()), FinSent, Nothing),
            (
                FinSent,
                HopWriterEvent::Command(HopCommand::Fin),
                FinSent,
                Nothing,
            ),
            (
                FinSent,
                HopWriterEvent::Command(HopCommand::Reset(reset_detail())),
                ResetSent,
                sends(&HopRecord::Reset(reset_detail())),
            ),
            (
                FinSent,
                HopWriterEvent::Command(HopCommand::Pause(false)),
                FinSent,
                sends(&HopRecord::Pause(false)),
            ),
            (FinSent, HopWriterEvent::CommandsClosed, FinDrained, Nothing),
            (FinSent, consumed(), FinSent, sends(&credit)),
            (
                FinSent,
                HopWriterEvent::Stop,
                Stopped { after_fin: true },
                Nothing,
            ),
            (FinSent, HopWriterEvent::SendFailed, Failed, Nothing),
            // Released after FIN: CREDIT until the peer's terminal.
            (FinDrained, consumed(), FinDrained, sends(&credit)),
            (FinDrained, HopWriterEvent::PeerTerminal, Completed, Nothing),
            (
                FinDrained,
                HopWriterEvent::Stop,
                Stopped { after_fin: true },
                Nothing,
            ),
            (FinDrained, HopWriterEvent::SendFailed, Failed, Nothing),
            // The RESET in flight: a stop leaves it sent, a failure does not.
            (ResetSent, HopWriterEvent::Stop, ResetSent, Nothing),
            (ResetSent, HopWriterEvent::SendFailed, Failed, Nothing),
        ];
        for (index, (state, event, next, effect)) in cases.into_iter().enumerate() {
            assert_eq!(state.on_event(event), Ok((next, effect)), "case {index}");
        }
    }

    /// Events a writer state does not accept are refused and change nothing.
    #[test]
    fn the_hop_writer_refuses_events_its_state_cannot_receive() {
        use HopWriterState::{Completed, Failed, FinDrained, FinSent, Open, ResetSent, Stopped};
        let refused: Vec<(HopWriterState, HopWriterEvent)> = vec![
            // The peer's terminal is only awaited once the writer is released.
            (Open, HopWriterEvent::PeerTerminal),
            (FinSent, HopWriterEvent::PeerTerminal),
            // The command channel is closed in `FinDrained`.
            (FinDrained, HopWriterEvent::Command(HopCommand::Fin)),
            (
                FinDrained,
                HopWriterEvent::Command(HopCommand::Record(vec![1])),
            ),
            (
                FinDrained,
                HopWriterEvent::Command(HopCommand::Reset(reset_detail())),
            ),
            (FinDrained, HopWriterEvent::Command(HopCommand::Pause(true))),
            (FinDrained, HopWriterEvent::CommandsClosed),
            // Nothing follows a RESET but the end of its own send.
            (ResetSent, HopWriterEvent::Command(HopCommand::Fin)),
            (ResetSent, HopWriterEvent::CommandsClosed),
            (
                ResetSent,
                HopWriterEvent::Consumed {
                    bytes: 1,
                    records: 1,
                },
            ),
            (ResetSent, HopWriterEvent::PeerTerminal),
        ];
        for (index, (state, event)) in refused.into_iter().enumerate() {
            assert_eq!(
                state.on_event(event),
                Err(HopWriterRefused(state)),
                "case {index}"
            );
        }
        // An ended writer accepts nothing at all.
        for state in [
            Completed,
            Failed,
            Stopped { after_fin: false },
            Stopped { after_fin: true },
        ] {
            let events = [
                HopWriterEvent::Command(HopCommand::Fin),
                HopWriterEvent::CommandsClosed,
                HopWriterEvent::Consumed {
                    bytes: 1,
                    records: 1,
                },
                HopWriterEvent::PeerTerminal,
                HopWriterEvent::Stop,
                HopWriterEvent::SendFailed,
            ];
            for event in events {
                assert_eq!(state.on_event(event), Err(HopWriterRefused(state)));
            }
        }
    }

    /// The send half is finished only when this direction reached its own
    /// terminal and the transport did not fail.
    #[test]
    fn the_hop_writer_finishes_only_a_terminated_direction() {
        use HopWriterState::{Completed, Failed, FinDrained, FinSent, Open, ResetSent, Stopped};
        let live = |commands_open| HopWriterPhase::Live { commands_open };
        assert_eq!(Open.phase(), live(true));
        assert_eq!(FinSent.phase(), live(true));
        assert_eq!(FinDrained.phase(), live(false));
        for state in [Completed, ResetSent, Stopped { after_fin: true }] {
            assert_eq!(state.phase(), HopWriterPhase::Ended(HopWriterEnd::Finish));
        }
        for state in [Failed, Stopped { after_fin: false }] {
            assert_eq!(state.phase(), HopWriterPhase::Ended(HopWriterEnd::Cancel));
        }
    }

    /// Every transition of the hop reader.
    #[test]
    fn the_hop_reader_transition_table_is_exact() {
        use HopReaderEvent as Event;
        use HopReaderState::{Ended, FinSeen, Open, Refused, Streaming};
        use HopReaderVerdict::{Accept, Closed, Ignore, Quiet, Reset, ResetAfterFin};
        let cases = [
            (Open, Event::Data, Streaming, Accept),
            (Open, Event::Refused, Refused, Accept),
            (Open, Event::Fin, FinSeen, Accept),
            (Open, Event::Reset, Ended, Reset),
            (Open, Event::Control, Open, Accept),
            (Open, Event::ReceiveEnded, Ended, Closed),
            (Open, Event::Violation, Ended, Closed),
            // A refused OPEN ran nothing: only RESET may follow.
            (Refused, Event::Data, Ended, Closed),
            (Refused, Event::Refused, Refused, Ignore),
            (Refused, Event::Fin, Ended, Closed),
            (Refused, Event::Reset, Ended, Reset),
            (Refused, Event::Control, Refused, Accept),
            (Refused, Event::ReceiveEnded, Ended, Closed),
            (Refused, Event::Violation, Ended, Closed),
            // A refusal is only valid before any DATA.
            (Streaming, Event::Data, Streaming, Accept),
            (Streaming, Event::Refused, Ended, Closed),
            (Streaming, Event::Fin, FinSeen, Accept),
            (Streaming, Event::Reset, Ended, Reset),
            (Streaming, Event::Control, Streaming, Accept),
            (Streaming, Event::ReceiveEnded, Ended, Closed),
            (Streaming, Event::Violation, Ended, Closed),
            // After FIN: no DATA, no refusal; a RESET is marked as after FIN
            // and the stream's end is expected.
            (FinSeen, Event::Data, Ended, Closed),
            (FinSeen, Event::Refused, Ended, Closed),
            (FinSeen, Event::Fin, FinSeen, Ignore),
            (FinSeen, Event::Reset, Ended, ResetAfterFin),
            (FinSeen, Event::Control, FinSeen, Accept),
            (FinSeen, Event::ReceiveEnded, Ended, Quiet),
            (FinSeen, Event::Violation, Ended, Closed),
        ];
        for (state, event, next, verdict) in cases {
            assert_eq!(
                state.on_event(event),
                Ok((next, verdict)),
                "{state:?} {event:?}"
            );
        }
        // An ended direction accepts nothing, and `step` leaves it ended.
        for event in [
            Event::Data,
            Event::Refused,
            Event::Fin,
            Event::Reset,
            Event::Control,
            Event::ReceiveEnded,
            Event::Violation,
        ] {
            assert_eq!(Ended.on_event(event), Err(HopReaderRefused(event)));
            let mut state = Ended;
            assert_eq!(state.step(event), None);
            assert_eq!(state, Ended);
        }
    }

    /// A peer that repeats FIN gets one FIN delivered and cannot grow the
    /// receive queue: the repeats are dropped, and a RESET after them still
    /// arrives marked as after FIN.
    #[tokio::test]
    async fn a_repeated_fin_is_delivered_once_and_never_queued_again() {
        let (writer, mut pair) = refusal_hop_pair();
        // Straight onto the wire: the sending writer itself drops a second
        // FIN, so the repeats are sent as raw records.
        for _ in 0..(HOP_QUEUE_EVENTS * 4) {
            writer
                .commands
                .send(HopCommand::Record(encode_hop(&HopRecord::Fin)))
                .await
                .expect("raw FIN");
        }
        writer
            .commands
            .send(HopCommand::Record(encode_hop(&HopRecord::Reset(
                reset_detail(),
            ))))
            .await
            .expect("raw RESET");
        let first = tokio::time::timeout(Duration::from_secs(2), pair.receiver_reader.next()).await;
        assert!(matches!(first, Ok(CarrierEvent::Fin)), "{first:?}");
        let second =
            tokio::time::timeout(Duration::from_secs(2), pair.receiver_reader.next()).await;
        assert!(matches!(second, Ok(CarrierEvent::Reset(_))), "{second:?}");
    }

    /// The receive queue's byte and record levels follow every push and pop,
    /// and its high-water mark keeps the peak.
    #[tokio::test]
    async fn the_receive_queue_levels_follow_every_push_and_pop() {
        let (mut writer, mut pair) = refusal_hop_pair();
        for _ in 0..3 {
            writer
                .data(Bytes::from_static(b"12345"))
                .await
                .expect("data");
        }
        let shared = Arc::clone(&pair._receiver.shared);
        tokio::time::timeout(Duration::from_secs(2), async {
            while shared.queue.queued_records.load(Ordering::Acquire) != 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("three records queued");
        assert_eq!(shared.queue.queued_bytes.load(Ordering::Acquire), 15);
        assert_eq!(
            shared.queue.queued_cost.load(Ordering::Acquire),
            3 * hop_cost(5)
        );
        assert_eq!(pair._receiver.receive_queue_high_water(), 15);
        assert_eq!(shared.aggregate.current().1, 3 * hop_cost(5));
        assert!(matches!(
            pair.receiver_reader.next().await,
            CarrierEvent::Data(_)
        ));
        assert_eq!(shared.queue.queued_records.load(Ordering::Acquire), 2);
        assert_eq!(shared.queue.queued_bytes.load(Ordering::Acquire), 10);
        assert_eq!(
            *shared.consumed_tx.borrow(),
            (hop_cost(5), 1),
            "consumption is reported per record"
        );
        assert_eq!(
            pair._receiver.receive_queue_high_water(),
            15,
            "the peak stays"
        );
        assert_eq!(shared.aggregate.current().1, 2 * hop_cost(5));
    }
}

#[cfg(test)]
mod interruption_tests {
    use super::*;

    fn interrupted(execution: Execution) -> axum::http::Response<()> {
        let mut response = axum::http::Response::new(());
        *response.status_mut() = StatusCode::BAD_GATEWAY;
        response.extensions_mut().insert(GatewayError {
            code: HttpErrorCode::StreamInterrupted,
            execution,
        });
        response
    }

    fn status(execution: Execution) -> Option<ResultDetail> {
        Some(ResultDetail {
            code: HttpErrorCode::StreamInterrupted.as_str().to_owned(),
            execution: execution.as_str().to_owned(),
        })
    }

    async fn body(response: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn proof_within_the_grace_answers_an_uncertain_write_and_later_proof_does_not() {
        for (delay_ms, explained) in [(0, true), (100, true), (600, false)] {
            let refusal = crate::actor::StreamOpenRefusal::default();
            let (publish, result_status) = watch::channel(None);
            let head = interrupted(Execution::Unknown);
            let answer = explain_interruption(&head, true, &refusal, &result_status);
            let (answer, ()) = tokio::join!(answer, async {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                publish.send_replace(status(Execution::NotDispatched));
            });
            assert_eq!(answer.is_some(), explained, "{delay_ms} ms");
            if let Some(answer) = answer {
                assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
                let body = body(answer).await;
                assert_eq!(body["code"], "HTTP_STREAM_INTERRUPTED");
                assert_eq!(body["execution"], "not_dispatched");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_proof_changes_an_uncertain_answer() {
        let refusal = crate::actor::StreamOpenRefusal::default();
        for (head, reported) in [
            // The exit knows no more than the relay does.
            (interrupted(Execution::Unknown), Execution::Unknown),
            (interrupted(Execution::Unknown), Execution::Dispatched),
            // The answer already says that a handler started.
            (interrupted(Execution::Dispatched), Execution::NotDispatched),
            // The device's own head is never replaced.
            (axum::http::Response::new(()), Execution::NotDispatched),
        ] {
            let (_publish, result_status) = watch::channel(status(reported));
            assert!(
                explain_interruption(&head, true, &refusal, &result_status)
                    .await
                    .is_none()
            );
        }
    }

    #[test]
    fn a_closed_stream_keeps_the_proof_that_nothing_ran() {
        let (publish, result_status) = watch::channel(None);
        assert_eq!(closed_event(&result_status), CarrierEvent::Closed);
        publish.send_replace(status(Execution::Unknown));
        assert_eq!(closed_event(&result_status), CarrierEvent::Closed);
        publish.send_replace(status(Execution::NotDispatched));
        assert_eq!(
            closed_event(&result_status),
            CarrierEvent::Reset(ResetDetail {
                code: HttpErrorCode::StreamInterrupted,
                execution: Execution::NotDispatched,
            })
        );
    }
}

#[cfg(test)]
mod waiting_size_tests {
    use super::*;

    fn size2<A, B, R>(_: impl Fn(A, B) -> R) -> usize {
        size_of::<R>()
    }

    fn size3<A, B, C, R>(_: impl Fn(A, B, C) -> R) -> usize {
        size_of::<R>()
    }

    fn size4<A, B, C, D, R>(_: impl Fn(A, B, C, D) -> R) -> usize {
        size_of::<R>()
    }

    fn size5<A, B, C, D, E, R>(_: impl Fn(A, B, C, D, E) -> R) -> usize {
        size_of::<R>()
    }

    fn size6<A, B, C, D, E, F, R>(_: impl Fn(A, B, C, D, E, F) -> R) -> usize {
        size_of::<R>()
    }

    /// A handler is allocated whole when its request comes in, and a thousand
    /// may wait for a place. What only a running call needs comes later.
    #[test]
    fn a_waiting_call_is_small() {
        let sizes = [
            ("proxy", size2(http_proxy_route)),
            ("service", size3(http_forward_route)),
            ("devices", size3(super::super::list_devices)),
            ("services", size4(super::super::list_services)),
            ("echo", size5(super::super::echo)),
            ("stream", size5(super::super::echo_stream)),
            ("descriptor", size5(super::super::fs::serve_descriptor)),
            ("session", size6(super::super::fs::upgrade_session)),
        ];
        println!("{sizes:?}, running {}", size3(forward_with_place));
        for (name, size) in sizes {
            assert!(size <= 4_096, "{name} takes {size} bytes");
        }
    }
}
