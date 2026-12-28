//! Relay-side HTTP/3 peer forwarding.
//!
//! This module is the narrow adapter between the public/device Axum routers
//! and the authenticated, bounded peer transport.  It deliberately does not
//! decide ownership or membership itself: [`OwnerRouter`] reads the
//! authoritative catalog and a caller-owned [`PeerBindingProvider`] supplies
//! the signed membership evidence needed before a peer dial.  The owner
//! token, source identity, and one-hop budget are carried in the first
//! charged peer record of every stream.

use std::{
    collections::HashMap,
    error::Error,
    fmt,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};

#[path = "peer_readiness.rs"]
pub mod peer_readiness;

use bytes::Bytes;
use chrono::{DateTime, TimeZone, Utc};
use futures_util::stream::{self, StreamExt};
use http::{Request, Response, StatusCode};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    time::{Instant as TokioInstant, timeout_at},
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{Catalog, OwnerToken};
use tunnel_cluster::{
    envelope::{
        Destination, DeviceAuthenticationContext, ForwardedConsumerBearer, IngressRequestBinding,
        InternalRoute, PeerIdentity, RequestEnvelope, VerifiedDeviceCertificate, decode_envelope,
    },
    membership::VerifiedPeerBinding,
    peer_frame::{
        ConnectionBudget, EncodedRecord, PeerFrameError, PeerRecord, PeerRecordDecoder,
        PeerRecordKind, StreamBudget, TotalBytes,
    },
};
use tunnel_transport::{
    PeerBodyChunk, PeerClient, PeerClientRecv, PeerClientSend, PeerClientStream, PeerDestination,
    PeerHandlerFuture, PeerOpenProgress, PeerRequestHandler, PeerRequestPolicy, PeerSendBody,
    PeerServerRecv, PeerServerSend, PeerServerStream, PeerTransportError, PeerTransportOpenStage,
    TlsIdentity,
};
use uuid::Uuid;

use self::peer_readiness::{
    AbsenceChange, DepartureLook, MAX_CONCURRENT_PEER_PROBES, PEER_PROBE_TIMEOUT,
    PeerListenerState, PeerProbeState, PeerReadiness, PeerReadinessError, PeerReadinessRevision,
    PeerRouteTarget, ProbeFailure, RETURNED_PEER_PROBE_TIMEOUT, RouteRefusal, WayTo,
};
use crate::barrier::{PeerAdmissionBarrier, PeerAdmissionScope};
use crate::clock::{Custody, HttpDispatch, HttpOpening, LocalReadinessCheck, Told};
use crate::even_out::{LOAD_HEADER, LOOK, LoadSample, PeerLoads, RelayLoad, ReleaseCheck};
use crate::membership_runtime::{PeerAdmissionCancellation, peer_admission_lost};
use crate::owner_task::OwnerTask;
use crate::relay_beacon::{PeerBeaconObservation, RelayLiveness};
use crate::routing::{OwnerRoute, OwnerRouter, OwnerRoutingError, OwnerScope};

impl PeerBindingProvider for crate::MembershipRuntime {
    fn binding<'a>(
        &'a self,
        node_id: &'a str,
        boot_id: &'a str,
        now: DateTime<Utc>,
    ) -> PeerBindingFuture<'a> {
        Box::pin(async move {
            let membership = self
                .membership_snapshot_of(node_id)
                .ok_or_else(|| PeerRuntimeError::Membership("peer is not trusted".to_owned()))?;
            for spki in membership.spki_sha256 {
                let identity = crate::membership_runtime::PeerIdentity::new(node_id, boot_id, spki);
                if let Ok(binding) = self.verified_peer_binding(&identity)
                    && binding.valid_until() > now
                {
                    return Ok(binding);
                }
            }
            Err(PeerRuntimeError::Membership(
                "peer is not trusted".to_owned(),
            ))
        })
    }

    fn is_ready(&self) -> bool {
        matches!(self.readiness(), crate::MembershipReadiness::Ready)
    }

    fn membership_readiness(&self) -> Option<crate::MembershipReadiness> {
        Some(self.readiness())
    }

    fn route_targets(&self) -> Option<Vec<PeerRouteTarget>> {
        Some(self.verified_peer_route_targets())
    }

    fn binding_for_certificate<'a>(
        &'a self,
        node_id: &'a str,
        boot_id: &'a str,
        spki_sha256: &'a str,
        _now: DateTime<Utc>,
    ) -> PeerBindingFuture<'a> {
        Box::pin(async move {
            let identity =
                crate::membership_runtime::PeerIdentity::new(node_id, boot_id, spki_sha256);
            self.verified_peer_binding(&identity)
                .map_err(|_| PeerRuntimeError::Membership("peer is not trusted".to_owned()))
        })
    }

    fn admission_cancellation<'a>(
        &'a self,
        node_id: &'a str,
        boot_id: &'a str,
        spki_sha256: &'a str,
        _now: DateTime<Utc>,
    ) -> PeerAdmissionCancellationFuture<'a> {
        Box::pin(async move {
            let identity =
                crate::membership_runtime::PeerIdentity::new(node_id, boot_id, spki_sha256);
            self.admit_peer(identity)
                .await
                .map(|admission| Some(admission.cancellation()))
                .map_err(|error| PeerRuntimeError::Membership(error.to_string()))
        })
    }
}

const DEVICE_CONTROL_PATH: &str = "/internal/v1/device/control";
const DEVICE_DATA_PATH: &str = "/internal/v1/device/data";
const CONSUMER_STREAMS_PATH: &str = "/internal/v1/streams";
const OPERATION_STATUS_PATH: &str = "/internal/v1/operations/status";
const HEALTH_PATH: &str = "/internal/v1/health";
const PEER_METHOD: &str = "POST";
const PEER_ADMISSION_HEADER: &str = "x-agent-tunnel-admission";
const PEER_ADMISSION_OWNER_NOT_READY: &str = "owner_not_ready";
/// The owner's scheduled data-rotation freeze outlasted its bounded admission
/// hold (task row M3-15).  A distinct marker so the ingress can give the
/// consumer the distinct `ROTATION_FREEZE` answer, not the fault refusal.
const PEER_ADMISSION_ROTATION_FREEZE: &str = "rotation_freeze";
const PEER_ADMISSION_CAPACITY: &str = "capacity";
/// The authenticated owner does not hold the owner token the request named:
/// the ingress resolved a superseded or foreign owner (task row M7-C110).
/// Pre-admission and `not_dispatched`, so the consumer may retry, and the
/// ingress drops its cached route so that retry performs a fresh lookup.
const PEER_ADMISSION_OWNER_CHANGED: &str = "owner_changed";
const PEER_ERROR_EXECUTION_HEADER: &str = "x-agent-tunnel-execution";
const PEER_ERROR_CODE_HEADER: &str = "x-agent-tunnel-error-code";
const PEER_RETRYABLE_HEADER: &str = "x-agent-tunnel-retryable";
const PEER_RETRY_AFTER_MS_HEADER: &str = "x-agent-tunnel-retry-after-ms";
/// On a forwarded HTTP request: the ingress can handle BODY_ZSTD records.
/// On the owner's answer: this stream uses them. An older relay ignores it,
/// so the stream then stays plain.
pub const PEER_BODY_ZSTD_HEADER: &str = "x-agent-tunnel-body-zstd";
const PEER_BODY_ZSTD_V1: &str = "v1";
/// On the owner's acceptance of a forwarded HTTP request: the calls that its
/// exit has not answered yet and all that it runs, whichever relay they came
/// through, as `unanswered,open`. A hint for the choice of an exit in a
/// group, which an older relay ignores. It ends here: only
/// [`PeerExchangeRecv::accept_response`] reads it, and takes it off.
pub const PEER_EXIT_LOAD_HEADER: &str = "x-agent-tunnel-exit-load";
/// On a forwarded HTTP request: what the request will be, so that the owner
/// can open it on an exit's offer without waiting for the head
/// ([`HttpOpening::peer_value`]). It grants nothing. An older relay ignores
/// it and opens the stream the ordinary way.
const PEER_HTTP_OPENING_HEADER: &str = "x-agent-tunnel-http-opening";
/// The ingress opens a read once more when the exit's offer came too late, so
/// the owner may tell it that (task row WAIT-05).
const PEER_HTTP_REOPEN_HEADER: &str = "x-agent-tunnel-http-reopen";
const PEER_HTTP_REOPEN_V1: &str = "v1";
pub const OWNER_NOT_READY_RETRY_AFTER_MS: u64 = 250;
/// Retry hint for a request whose owner relay is excused as absent
/// (E1-14).  One route refresh interval: the soonest a returned peer can be
/// probed, and about when a dead owner's lease lets a successor claim.
pub const ABSENT_PEER_RETRY_AFTER_MS: u64 = 5_000;
pub const STREAM_LIMIT_RETRY_AFTER_MS: u64 = 250;
const MAX_OWNER_NOT_READY_RETRY_AFTER_MS: u64 = 5_000;
const MAX_STREAM_LIMIT_RETRY_AFTER_MS: u64 = 5_000;
const CONSUMER_RECORD_PREFIX_LEN: usize = 4;
const MAX_ECHO_CANARY_BYTES: usize = 256;
const MAX_CONSUMER_UNARY_BODY: usize = crate::clock::MAX_BODY_BYTES;
const MAX_CONSUMER_RESPONSE_BODY: usize = crate::clock::MAX_BODY_BYTES + MAX_ECHO_CANARY_BYTES;
const MAX_CONSUMER_RESPONSE_RECORD: usize = CONSUMER_RECORD_PREFIX_LEN + MAX_CONSUMER_RESPONSE_BODY;

/// The maximum body record used for the initial envelope.
const MAX_ENVELOPE_RECORD: usize = 8 * 1024;

/// An asynchronous membership lookup used by peer routing.
pub type PeerBindingFuture<'a> =
    Pin<Box<dyn Future<Output = Result<VerifiedPeerBinding, PeerRuntimeError>> + Send + 'a>>;

/// An optional cancellation edge for one verified peer admission.
///
/// Membership-backed providers retain this cancellation edge across pooled
/// streams. Standalone providers may return `None` and rely on their configured
/// transport and operation bounds.
pub type PeerAdmissionCancellationFuture<'a> = Pin<
    Box<
        dyn Future<Output = Result<Option<PeerAdmissionCancellation>, PeerRuntimeError>>
            + Send
            + 'a,
    >,
>;

/// Supplies verified membership evidence for one exact node/boot pair.
///
/// Implementations normally wrap the relay's membership runtime.  The
/// provider must never construct a binding from request headers or from a
/// Redis key alone; it must intersect the signed record/checkpoint with the
/// completed peer mTLS identity.
pub trait PeerBindingProvider: Send + Sync + 'static {
    /// Return a currently valid binding for the exact destination identity.
    fn binding<'a>(
        &'a self,
        node_id: &'a str,
        boot_id: &'a str,
        now: DateTime<Utc>,
    ) -> PeerBindingFuture<'a>;

    /// Return current signed membership evidence for one exact node, boot, and
    /// authenticated certificate SPKI.  The default preserves the original
    /// provider contract while making the observed certificate pin an
    /// explicit fail-closed check for standalone fixtures.
    fn binding_for_certificate<'a>(
        &'a self,
        node_id: &'a str,
        boot_id: &'a str,
        spki_sha256: &'a str,
        now: DateTime<Utc>,
    ) -> PeerBindingFuture<'a> {
        Box::pin(async move {
            let binding = self.binding(node_id, boot_id, now).await?;
            if binding.spki_sha256() != spki_sha256 {
                return Err(PeerRuntimeError::PeerIdentityMismatch);
            }
            Ok(binding)
        })
    }

    /// Return whether new cluster dispatches may be admitted.
    ///
    /// The default keeps standalone peer-runtime fixtures and the local M1/M2
    /// profile ready. Membership-backed providers override this with their
    /// current signed-checkpoint/catalog readiness.
    fn is_ready(&self) -> bool {
        true
    }

    /// The membership readiness behind [`Self::is_ready`], for the private
    /// metrics listener (task row M0-03). `None` for a provider without
    /// signed membership (standalone fixtures, the M1/M2 profile).
    fn membership_readiness(&self) -> Option<crate::MembershipReadiness> {
        None
    }

    /// The peer routes current signed membership approves at this instant,
    /// this relay's own included, when the provider has signed membership
    /// (task row E1-43).  [`PeerRuntime::reports_ready`] answers unready
    /// while the installed route evidence does not cover them.  `None`, the
    /// default, leaves readiness to the installed route table alone.
    fn route_targets(&self) -> Option<Vec<PeerRouteTarget>> {
        None
    }

    /// Return the cancellation edge for an active membership admission.
    ///
    /// Providers with process-local membership state can override this after
    /// the exact binding and authenticated certificate have been checked.
    /// The API-only default intentionally preserves the old forwarding
    /// behavior and returns no cancellation edge.
    fn admission_cancellation<'a>(
        &'a self,
        _node_id: &'a str,
        _boot_id: &'a str,
        _spki_sha256: &'a str,
        _now: DateTime<Utc>,
    ) -> PeerAdmissionCancellationFuture<'a> {
        Box::pin(async { Ok(None) })
    }
}

impl<F, Fut> PeerBindingProvider for F
where
    F: Fn(&str, &str, DateTime<Utc>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<VerifiedPeerBinding, PeerRuntimeError>> + Send + 'static,
{
    fn binding<'a>(
        &'a self,
        node_id: &'a str,
        boot_id: &'a str,
        now: DateTime<Utc>,
    ) -> PeerBindingFuture<'a> {
        Box::pin((self)(node_id, boot_id, now))
    }
}

/// An owner-side callback invoked after the private transport and membership
/// checks have accepted one peer request.
pub type PeerIngressHandlerFuture =
    Pin<Box<dyn Future<Output = Result<(), PeerRuntimeError>> + Send>>;

/// Dispatch one authenticated, one-hop request to the owner actor.
pub trait PeerIngressHandler: Send + Sync + 'static {
    /// Handle the request.  The callback must independently validate the
    /// decoded envelope against the current catalog and, for consumers, run
    /// JWT validation before allocating actor state.
    fn handle(&self, request: InboundPeerRequest) -> PeerIngressHandlerFuture;
}

impl<F, Fut> PeerIngressHandler for F
where
    F: Fn(InboundPeerRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), PeerRuntimeError>> + Send + 'static,
{
    fn handle(&self, request: InboundPeerRequest) -> PeerIngressHandlerFuture {
        Box::pin((self)(request))
    }
}

/// Adapter implementing the transport crate's server callback.
///
/// [`PeerRuntimeHandler`] is the startup seam: pass
/// `runtime.server_handler(owner_callback)` to
/// `PeerServer::new_with_pin_provider`.  The transport policy runs first,
/// then this adapter performs the asynchronous signed membership and source
/// binding checks before invoking the owner callback.
pub struct PeerRuntimeHandler<H> {
    runtime: Arc<PeerRuntime>,
    handler: Arc<H>,
}

impl<H> PeerRequestHandler for PeerRuntimeHandler<H>
where
    H: PeerIngressHandler,
{
    fn handle(
        &self,
        identity: TlsIdentity,
        request: Request<()>,
        stream: PeerServerStream,
    ) -> PeerHandlerFuture {
        let runtime = Arc::clone(&self.runtime);
        let handler = Arc::clone(&self.handler);
        Box::pin(async move {
            if request.method() == http::Method::GET && request.uri().path() == HEALTH_PATH {
                runtime
                    .accept_probe(identity, request, stream)
                    .await
                    .map_err(peer_transport_error)?;
                return Ok(());
            }
            let inbound = runtime
                .accept_inbound(identity, request, stream)
                .await
                .map_err(peer_transport_error)?;
            let admission_cancellation = inbound.admission_cancellation_context();
            if let Some(admission_cancellation) = admission_cancellation {
                let handler_future = handler.handle(inbound);
                tokio::pin!(handler_future);
                tokio::select! {
                    biased;
                    _ = admission_cancellation.cancelled() => {
                        // Cancellation is the fail-closed boundary for an
                        // arbitrary owner callback. Drop a callback that is
                        // paused before body receipt immediately; its
                        // request-scoped guards enqueue exact-key cleanup in
                        // Drop, while waiting here would retain admission
                        // after membership invalidation.
                        Err(peer_transport_error(admission_cancellation_error(
                            Some(&admission_cancellation),
                        )))
                    },
                    result = &mut handler_future => result.map_err(peer_transport_error),
                }
            } else {
                handler.handle(inbound).await.map_err(peer_transport_error)
            }
        })
    }
}

/// What [`PeerRuntime::unready_diagnostics`] reads (task row E1-34).
#[derive(Clone, Copy, Debug)]
pub struct PeerUnreadyDiagnostics {
    /// No approved peer pin is published, so no peer dial can start.
    pub pins_empty: bool,
    /// The binding provider's own readiness (signed membership).
    pub bindings_ready: bool,
    /// The route and capacity table, when this runtime has one.
    pub routes: Option<crate::PeerReadinessSnapshot>,
    /// Whether the installed route evidence still stands for the route set
    /// signed membership requires now (task row E1-43).  `false` explains a
    /// refusal whose route table reads every route reachable: a trust change
    /// has not been installed and probed yet.
    pub route_evidence_current: bool,
}

/// Errors raised while routing or bridging one peer request.
#[derive(Debug)]
pub enum PeerRuntimeError {
    /// The owner catalog could not be read or the owner claim was invalid.
    Routing(OwnerRoutingError),
    /// Membership or checkpoint evidence did not authorize the peer.
    Membership(String),
    /// The signed endpoint is not a concrete address accepted by the current
    /// transport adapter.
    InvalidEndpoint(String),
    /// The authenticated peer certificate did not match the signed binding.
    PeerIdentityMismatch,
    /// A private peer transport operation failed.
    Transport(PeerTransportError),
    /// There was no connection to the peer and none could be made, so nothing
    /// was sent and nothing ran.
    NotReached(PeerTransportError),
    /// The bounded envelope codec rejected the request.
    Envelope(tunnel_cluster::envelope::EnvelopeError),
    /// The bounded peer-record codec rejected a message.
    Frame(PeerFrameError),
    /// The owner rejected the HTTP/3 admission with a bounded status code.
    RemoteStatus(StatusCode),
    /// An internal route has no corresponding private endpoint.
    InvalidRoute(InternalRoute),
    /// The initial peer record was not the required envelope control record.
    UnexpectedRecord(PeerRecordKind),
    /// The selected owner has a committed session but its authenticated data
    /// carrier or owner-fence acknowledgement is not ready yet.  This is a
    /// pre-admission condition and is safe to retry after the bounded hint.
    OwnerNotReady { retry_after_ms: u64 },
    /// The selected owner held the request across a scheduled data-rotation
    /// freeze and the freeze outlasted the bounded hold, or the hold was full
    /// (task row M3-15).  Pre-admission; safe to retry after the hint.
    RotationFreeze { retry_after_ms: u64 },
    /// The authenticated owner refused a consumer stream before any
    /// application record was dispatched because its bounded stream limit is
    /// full.
    Capacity { retry_after_ms: u64 },
    /// The authenticated peer does not hold the owner token the request
    /// named (task row M7-C110).  Pre-admission; the ingress has dropped its
    /// cached route, so a consumer retry performs a fresh owner lookup.
    OwnerChanged { retry_after_ms: u64 },
    /// The owner's relay is currently excused as absent (task row E1-14):
    /// its probe gets no answer and the shared authority holds no liveness
    /// beacon for it.  Nothing was dialled, so nothing was dispatched.  This
    /// is a statement about this relay's fresh route evidence, not a
    /// transport fault against the peer; the route refresh pass alone
    /// notices the peer's return.
    PeerAbsent { retry_after_ms: u64 },
    /// The authenticated peer membership admission expired.
    MembershipExpired,
    /// The peer stream was already completed or cancelled.
    Closed,
}

impl fmt::Display for PeerRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Routing(_) => formatter.write_str("owner routing failed"),
            Self::Membership(_) => formatter.write_str("peer membership is not trusted"),
            Self::InvalidEndpoint(_) => formatter.write_str("peer endpoint is invalid"),
            Self::PeerIdentityMismatch => {
                formatter.write_str("peer identity does not match membership")
            }
            Self::Transport(_) | Self::NotReached(_) => {
                formatter.write_str("peer transport failed")
            }
            Self::Envelope(_) => formatter.write_str("peer envelope is invalid"),
            Self::Frame(_) => formatter.write_str("peer record is invalid"),
            Self::RemoteStatus(status) => {
                write!(formatter, "owner rejected peer request: {status}")
            }
            Self::InvalidRoute(_) => formatter.write_str("internal route is not supported"),
            Self::UnexpectedRecord(_) => {
                formatter.write_str("peer stream has an invalid first record")
            }
            Self::OwnerNotReady { .. } => formatter.write_str("peer owner is not ready"),
            Self::PeerAbsent { .. } => {
                formatter.write_str("owner relay is absent; its route is not routable")
            }
            Self::RotationFreeze { .. } => {
                formatter.write_str("peer owner is in a data-rotation freeze")
            }
            Self::Capacity { .. } => formatter.write_str("peer owner stream capacity is exhausted"),
            Self::OwnerChanged { .. } => formatter.write_str("peer owner changed"),
            Self::MembershipExpired => formatter.write_str("peer membership trust expired"),
            Self::Closed => formatter.write_str("peer stream is closed"),
        }
    }
}

impl Error for PeerRuntimeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Routing(error) => Some(error),
            Self::Transport(error) | Self::NotReached(error) => Some(error),
            Self::Envelope(error) => Some(error),
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

impl From<OwnerRoutingError> for PeerRuntimeError {
    fn from(value: OwnerRoutingError) -> Self {
        Self::Routing(value)
    }
}

impl From<PeerTransportError> for PeerRuntimeError {
    fn from(value: PeerTransportError) -> Self {
        Self::Transport(value)
    }
}

impl From<tunnel_cluster::envelope::EnvelopeError> for PeerRuntimeError {
    fn from(value: tunnel_cluster::envelope::EnvelopeError) -> Self {
        Self::Envelope(value)
    }
}

impl From<PeerFrameError> for PeerRuntimeError {
    fn from(value: PeerFrameError) -> Self {
        Self::Frame(value)
    }
}

fn admission_cancellation_error(
    cancellation: Option<&PeerAdmissionCancellation>,
) -> PeerRuntimeError {
    if cancellation.is_some_and(PeerAdmissionCancellation::trust_expired) {
        PeerRuntimeError::MembershipExpired
    } else {
        PeerRuntimeError::Closed
    }
}

/// Classify a clean body EOF using this admission's state at classification.
/// Call only after decoder finish succeeds, so truncation keeps its typed
/// error and releases partial-record reservations before expiry is considered.
/// A passed local deadline is expiry evidence; EOF itself does not prove why
/// the peer ended the stream. Existing explicit non-expiry reasons take
/// precedence through `trust_expired`, and absent or live admissions keep EOF.
fn classify_clean_peer_eof(
    cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<Option<PeerRecord>, PeerRuntimeError> {
    if cancellation.is_some_and(PeerAdmissionCancellation::trust_expired) {
        Err(PeerRuntimeError::MembershipExpired)
    } else {
        Ok(None)
    }
}

/// Attribute a peer reset or close observed after this admission's signed
/// trust deadline to membership expiry.
///
/// Both relays on a pooled HTTP/3 stream enforce the same signed deadline,
/// and the remote side may cancel first.  Without this, the local observer
/// would record a generic transport close a few milliseconds before its own
/// invalidation dispatcher runs, and the exact stream's first terminal cause
/// would be lost.  Only the peer-reset family is reclassified: `GoAway`,
/// timeouts, limit and authentication failures keep their own typed
/// classification, and no error is reclassified before the deadline.
fn attribute_admission_failure<T>(
    result: Result<T, PeerRuntimeError>,
    cancellation: &PeerAdmissionCancellation,
) -> Result<T, PeerRuntimeError> {
    match result {
        Err(
            PeerRuntimeError::Transport(
                PeerTransportError::H3(_)
                | PeerTransportError::Quic(_)
                | PeerTransportError::Cancelled,
            )
            | PeerRuntimeError::NotReached(PeerTransportError::H3(_) | PeerTransportError::Quic(_))
            | PeerRuntimeError::Closed,
        ) if cancellation.trust_expired() => Err(PeerRuntimeError::MembershipExpired),
        other => other,
    }
}

/// Convert the richer relay admission error into the transport error surface
/// without forwarding credentials, envelopes, or catalog details to a peer.
fn peer_transport_error(error: PeerRuntimeError) -> PeerTransportError {
    match error {
        PeerRuntimeError::Transport(error) | PeerRuntimeError::NotReached(error) => error,
        PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired => {
            PeerTransportError::Cancelled
        }
        PeerRuntimeError::PeerIdentityMismatch
        | PeerRuntimeError::Membership(_)
        | PeerRuntimeError::Routing(_) => {
            PeerTransportError::Authentication("peer admission rejected".to_owned())
        }
        PeerRuntimeError::Envelope(_)
        | PeerRuntimeError::Frame(_)
        | PeerRuntimeError::InvalidEndpoint(_)
        | PeerRuntimeError::InvalidRoute(_)
        | PeerRuntimeError::RemoteStatus(_)
        | PeerRuntimeError::UnexpectedRecord(_)
        | PeerRuntimeError::OwnerNotReady { .. }
        | PeerRuntimeError::PeerAbsent { .. }
        | PeerRuntimeError::RotationFreeze { .. }
        | PeerRuntimeError::Capacity { .. }
        | PeerRuntimeError::OwnerChanged { .. } => {
            PeerTransportError::H3("peer ingress rejected".to_owned())
        }
    }
}

fn peer_readiness_error(error: PeerReadinessError) -> PeerRuntimeError {
    PeerRuntimeError::Membership(match error {
        PeerReadinessError::InvalidCapacity => "peer readiness capacity is invalid".to_owned(),
        PeerReadinessError::InvalidProbeTtl => {
            "peer readiness probe freshness is invalid".to_owned()
        }
        PeerReadinessError::TooManyRoutes { .. } => {
            "peer readiness route set exceeds the bounded deployment limit".to_owned()
        }
        PeerReadinessError::UnknownRoute => "peer readiness route is not required".to_owned(),
        PeerReadinessError::OwnerUnavailable => "peer readiness owner is unavailable".to_owned(),
    })
}

/// The bounded stage of one direct peer-open attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum PeerOpenDiagnosticStage {
    /// Validating readiness, route, and envelope identity locally.
    Validation = 0,
    /// Checking or creating the pooled QUIC/HTTP/3 connection.
    PoolConnect = 1,
    /// Waiting for the configured request-stream permit.
    StreamPermitCheckout = 2,
    /// Waiting for the shared HTTP/3 sender mutex.
    SenderLock = 3,
    /// Dispatching request headers or waiting for a remote QUIC bidi stream.
    H3Dispatch = 4,
    /// Encoding and sending the authenticated envelope record.
    EnvelopeSend = 5,
    /// Returning a fully initialized exchange to the caller.
    Complete = 6,
    /// Waiting for the owner's HTTP/3 response head after the envelope was
    /// sent.  An owner admission decision observed here is attributed to
    /// [`Self::Owner`] by the fault observer.
    Head = 7,
    /// Forwarding or receiving bounded consumer body records after the head
    /// was accepted.
    Body = 8,
    /// Re-reading the authoritative owner claim or its lease before the public
    /// stream is committed, or refusing a forwarded request whose owner lease
    /// has lapsed.
    Lease = 9,
    /// The selected owner's own admission decision: owner-side routing,
    /// scope, credential and stream-limit checks, or an owner status the
    /// ingress observed after transport completed.
    Owner = 10,
}

impl PeerOpenDiagnosticStage {
    /// Every stage in dispatch order, for bounded diagnostics tables.
    pub const ALL: [Self; 11] = [
        Self::Validation,
        Self::PoolConnect,
        Self::StreamPermitCheckout,
        Self::SenderLock,
        Self::H3Dispatch,
        Self::EnvelopeSend,
        Self::Complete,
        Self::Head,
        Self::Body,
        Self::Lease,
        Self::Owner,
    ];

    /// The stable redacted label used in snapshots and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validation => "validation",
            Self::PoolConnect => "pool_connect",
            Self::StreamPermitCheckout => "stream_permit_checkout",
            Self::SenderLock => "sender_lock",
            Self::H3Dispatch => "h3_dispatch",
            Self::EnvelopeSend => "envelope_send",
            Self::Complete => "complete",
            Self::Head => "head",
            Self::Body => "body",
            Self::Lease => "lease",
            Self::Owner => "owner",
        }
    }
}

impl fmt::Display for PeerOpenDiagnosticStage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The stage a [`PeerOpenDiagnostic`] stores itself.  During an open the
/// transport reports its own checkout, lock and dispatch stages through its
/// progress cell, so the stored stage only says that the attempt is inside
/// the transport.  A lock or dispatch stage marked from outside is stored
/// as itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RuntimeOpenStage {
    Validation,
    PoolConnect,
    /// Inside the transport's stream open; its progress cell has the stage.
    Transport,
    EnvelopeSend,
    Complete,
    Head,
    Body,
    Lease,
    Owner,
    /// Marked from outside the transport open; see [`PeerOpenDiagnostic::mark`].
    SenderLock,
    /// Marked from outside the transport open; see [`PeerOpenDiagnostic::mark`].
    H3Dispatch,
}

impl RuntimeOpenStage {
    /// Every stored stage, for the conversion tests.
    #[cfg(test)]
    const ALL: [Self; 11] = [
        Self::Validation,
        Self::PoolConnect,
        Self::Transport,
        Self::EnvelopeSend,
        Self::Complete,
        Self::Head,
        Self::Body,
        Self::Lease,
        Self::Owner,
        Self::SenderLock,
        Self::H3Dispatch,
    ];

    /// The stored stage for a reported stage.  The two stages the transport
    /// reports during an open (`SenderLock`, `H3Dispatch`) are never stored
    /// by this runtime's own open path; reported from outside they are
    /// stored, and read back, as themselves.
    const fn of(stage: PeerOpenDiagnosticStage) -> Self {
        match stage {
            PeerOpenDiagnosticStage::Validation => Self::Validation,
            PeerOpenDiagnosticStage::SenderLock => Self::SenderLock,
            PeerOpenDiagnosticStage::H3Dispatch => Self::H3Dispatch,
            PeerOpenDiagnosticStage::PoolConnect => Self::PoolConnect,
            PeerOpenDiagnosticStage::StreamPermitCheckout => Self::Transport,
            PeerOpenDiagnosticStage::EnvelopeSend => Self::EnvelopeSend,
            PeerOpenDiagnosticStage::Complete => Self::Complete,
            PeerOpenDiagnosticStage::Head => Self::Head,
            PeerOpenDiagnosticStage::Body => Self::Body,
            PeerOpenDiagnosticStage::Lease => Self::Lease,
            PeerOpenDiagnosticStage::Owner => Self::Owner,
        }
    }

    /// The one encoding into the atomic byte.
    const fn encode(self) -> u8 {
        match self {
            Self::Validation => 0,
            Self::PoolConnect => 1,
            Self::Transport => 2,
            Self::EnvelopeSend => 3,
            Self::Complete => 4,
            Self::Head => 5,
            Self::Body => 6,
            Self::Lease => 7,
            Self::Owner => 8,
            Self::SenderLock => 9,
            Self::H3Dispatch => 10,
        }
    }

    /// The inverse of [`Self::encode`]; a byte no stage encodes to cannot be
    /// stored and reads as the first stage.
    const fn decode(value: u8) -> Self {
        match value {
            1 => Self::PoolConnect,
            2 => Self::Transport,
            3 => Self::EnvelopeSend,
            4 => Self::Complete,
            5 => Self::Head,
            6 => Self::Body,
            7 => Self::Lease,
            8 => Self::Owner,
            9 => Self::SenderLock,
            10 => Self::H3Dispatch,
            _ => Self::Validation,
        }
    }
}

/// A per-attempt, read-only observer for bounded peer-open diagnostics.
///
/// The observer is not shared between attempts and has no effect on
/// admission, deadlines, cancellation, or transport error classification.
#[derive(Debug)]
pub struct PeerOpenDiagnostic {
    runtime_stage: AtomicU8,
    transport: PeerOpenProgress,
}

impl PeerOpenDiagnostic {
    /// Create a fresh observer for one direct peer-open attempt.
    #[must_use]
    pub fn new() -> Self {
        Self {
            runtime_stage: AtomicU8::new(RuntimeOpenStage::Validation.encode()),
            transport: PeerOpenProgress::new(),
        }
    }

    /// Return the last stage reached by this attempt.
    #[must_use]
    pub fn stage(&self) -> PeerOpenDiagnosticStage {
        match RuntimeOpenStage::decode(self.runtime_stage.load(Ordering::Acquire)) {
            RuntimeOpenStage::Validation => PeerOpenDiagnosticStage::Validation,
            RuntimeOpenStage::PoolConnect => PeerOpenDiagnosticStage::PoolConnect,
            RuntimeOpenStage::Transport => match self.transport.stage() {
                PeerTransportOpenStage::StreamPermitCheckout => {
                    PeerOpenDiagnosticStage::StreamPermitCheckout
                }
                PeerTransportOpenStage::SenderLock => PeerOpenDiagnosticStage::SenderLock,
                PeerTransportOpenStage::H3Dispatch => PeerOpenDiagnosticStage::H3Dispatch,
                PeerTransportOpenStage::Complete => PeerOpenDiagnosticStage::EnvelopeSend,
            },
            RuntimeOpenStage::EnvelopeSend => PeerOpenDiagnosticStage::EnvelopeSend,
            RuntimeOpenStage::Complete => PeerOpenDiagnosticStage::Complete,
            RuntimeOpenStage::Head => PeerOpenDiagnosticStage::Head,
            RuntimeOpenStage::Body => PeerOpenDiagnosticStage::Body,
            RuntimeOpenStage::Lease => PeerOpenDiagnosticStage::Lease,
            RuntimeOpenStage::Owner => PeerOpenDiagnosticStage::Owner,
            RuntimeOpenStage::SenderLock => PeerOpenDiagnosticStage::SenderLock,
            RuntimeOpenStage::H3Dispatch => PeerOpenDiagnosticStage::H3Dispatch,
        }
    }

    /// Mark a dispatch or owner stage outside the transport open path.
    ///
    /// The transport-owned checkout/lock/dispatch stages are set by
    /// `open_with_diagnostics`; callers use this for the head, body, lease
    /// and owner stages they reach themselves.
    pub fn mark(&self, stage: PeerOpenDiagnosticStage) {
        self.set_runtime_stage(stage);
    }

    fn set_runtime_stage(&self, stage: PeerOpenDiagnosticStage) {
        self.runtime_stage
            .store(RuntimeOpenStage::of(stage).encode(), Ordering::Release);
    }

    fn transport_progress(&self) -> &PeerOpenProgress {
        &self.transport
    }
}

impl Default for PeerOpenDiagnostic {
    fn default() -> Self {
        Self::new()
    }
}

/// The owner-router and transport context installed before public admission
/// is enabled.
#[derive(Clone)]
pub struct PeerRuntime {
    client: PeerClient,
    router: Arc<OwnerRouter<dyn Catalog>>,
    bindings: Arc<dyn PeerBindingProvider>,
    source: PeerIdentity,
    readiness: Option<Arc<PeerReadiness>>,
    /// This relay's liveness beacon and its bounded reads of its peers'
    /// beacons (task row E1-14).  `None` keeps the gate exactly as it was:
    /// an unreachable required route is never excused.
    liveness: Option<Arc<RelayLiveness>>,
    /// Cluster-level record budgets are shared by all request streams on one
    /// direct destination, or on one of several links to it.  The transport applies an independent connection
    /// budget to the encoded HTTP/3 body.
    budgets: Arc<DestinationBudgets>,
    /// What all records from and to peers may hold together, when there may be
    /// more than one connection to each peer.
    records: Option<TotalBytes>,
    waiting_places: Arc<Semaphore>,
    /// Ends every such wait when this relay stops.
    stopping: CancellationToken,
    /// This relay lets its exits go and stops soon. It still serves.
    leaving: Arc<AtomicBool>,
    /// Our last local sample, absent unless rebalancing is enabled.
    load: watch::Sender<Option<(LoadSample, u64)>>,
    /// Shared with the probe listener even if it cloned this runtime
    /// before public readiness was configured.
    load_checks: Arc<OnceLock<Arc<dyn LocalReadinessCheck>>>,
}

/// Only a successful, authenticated probe ending at empty EOF can
/// contribute a load sample. Publish both fields in one route-table change.
struct ProbeAnswer {
    observed_spki: String,
    load: Option<LoadSample>,
}

/// The value of [`PeerRuntime::records`].  A record is held from its first
/// byte until it is passed on, so this is what a thousand slow receivers of
/// four full records each take up.  It does not bound what QUIC and HTTP/3
/// hold below the records, which every connection has its own bounds for.
const MAX_RECORD_BYTES: usize = 256 * 1024 * 1024;

/// How many requests of this relay may wait at once for a device on its way
/// from one relay to another.
const MOVE_WAITING_PLACES: usize = 1_024;

/// Commands queued for the destination-budget task.  The queue is bounded;
/// an open waits its turn while it is full, as it waits for the answer.
const DESTINATION_BUDGET_COMMANDS: usize = 64;

/// Whose requests share a record budget.
#[derive(Clone, Eq, Hash, PartialEq)]
pub enum BudgetOf {
    /// The one link to this destination, and the one that replaces it.
    Destination(PeerDestination),
    /// One of several links ([`PeerConnectionHandle::incarnation`]).  The
    /// successor of one that is draining has its own, as it has its own
    /// streams.
    ///
    /// [`PeerConnectionHandle::incarnation`]: tunnel_transport::PeerConnectionHandle::incarnation
    Link(u64),
}

struct BudgetCheckout {
    of: BudgetOf,
    /// `None` when the table has no room.
    reply: oneshot::Sender<Option<ConnectionBudget>>,
}

/// The bounded table of record budgets.  One task owns the
/// table, so each checkout (evict when full, then find or create) is applied
/// whole; clones of the runtime share the task.
pub struct DestinationBudgets {
    owner: OwnerTask<BudgetCheckout>,
    /// As many as the transport keeps connections for.  Links that drain and
    /// records that outlive their link need entries too, so there may be twice
    /// as many while all are in use.
    most: usize,
    /// What all of them may hold together.
    total: Option<TotalBytes>,
}

pub fn names(carriers: &[tunnel_transport::PeerCarrier]) -> String {
    let names: Vec<_> = carriers.iter().map(|carrier| carrier.as_str()).collect();
    names.join(",")
}

impl DestinationBudgets {
    pub const fn new(most: usize, total: Option<TotalBytes>) -> Self {
        Self {
            owner: OwnerTask::new(),
            most,
            total,
        }
    }

    async fn run(
        mut checkouts: mpsc::Receiver<BudgetCheckout>,
        most: usize,
        total: Option<TotalBytes>,
    ) {
        let mut budgets: HashMap<BudgetOf, ConnectionBudget> = HashMap::new();
        while let Some(BudgetCheckout { of, reply }) = checkouts.recv().await {
            if budgets.len() >= most && !budgets.contains_key(&of) {
                // One in use must stay, or its link would get a second one.
                let unused = budgets.iter().find(|(_, it)| !it.is_shared());
                if let Some(unused) = unused.map(|(of, _)| of.clone()) {
                    budgets.remove(&unused);
                } else if budgets.len() >= most * 2 {
                    let _ = reply.send(None);
                    continue;
                }
            }
            let budget = budgets.entry(of).or_insert_with(|| budget(total.as_ref()));
            let _ = reply.send(Some(budget.clone()));
        }
    }

    /// The budget that the requests of `of` share.  A table whose task is gone
    /// (the runtime is shutting down) refuses the open.
    pub async fn checkout(&self, of: BudgetOf) -> Result<ConnectionBudget, PeerRuntimeError> {
        let (most, total) = (self.most, self.total.clone());
        self.owner
            .request(
                DESTINATION_BUDGET_COMMANDS,
                move |checkouts| Self::run(checkouts, most, total),
                |reply| BudgetCheckout { of, reply },
            )
            .await
            .ok_or(PeerRuntimeError::Closed)?
            .ok_or(PeerRuntimeError::Transport(PeerTransportError::Capacity))
    }
}

/// A new record budget, within `total` if there is one.
fn budget(total: Option<&TotalBytes>) -> ConnectionBudget {
    total.map_or_else(ConnectionBudget::new, ConnectionBudget::within)
}

fn frame_consumer_unary_body(body: &[u8]) -> Result<Vec<u8>, PeerRuntimeError> {
    if body.len() > MAX_CONSUMER_UNARY_BODY {
        return Err(PeerRuntimeError::Frame(PeerFrameError::BodyTooLarge {
            kind: PeerRecordKind::ConsumerChunk,
            length: body.len(),
            maximum: MAX_CONSUMER_UNARY_BODY,
        }));
    }
    let length = u32::try_from(body.len()).map_err(|_| {
        PeerRuntimeError::Frame(PeerFrameError::BodyTooLarge {
            kind: PeerRecordKind::ConsumerChunk,
            length: body.len(),
            maximum: MAX_CONSUMER_UNARY_BODY,
        })
    })?;
    let mut framed = Vec::with_capacity(CONSUMER_RECORD_PREFIX_LEN + body.len());
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(body);
    Ok(framed)
}

/// How much of the one framed response record has arrived.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum ConsumerUnaryPhase {
    /// No byte yet.
    #[default]
    Empty,
    /// Some bytes, but not yet the whole length prefix.
    Prefix,
    /// The declared length is known and the record is still short of it.
    Partial { expected_total: usize },
    /// Exactly the declared record has arrived; nothing may follow.
    Complete { expected_total: usize },
}

impl ConsumerUnaryPhase {
    fn multiple_records() -> PeerRuntimeError {
        PeerRuntimeError::Frame(PeerFrameError::MultipleRecords { count: 2 })
    }

    /// Whether another chunk may be appended at all.
    fn accepts_chunk(self) -> Result<(), PeerRuntimeError> {
        match self {
            Self::Empty | Self::Prefix | Self::Partial { .. } => Ok(()),
            Self::Complete { .. } => Err(Self::multiple_records()),
        }
    }

    /// The only transition: the phase after `encoded` grew to its current
    /// content.  The declared length is read once, when the prefix
    /// completes.
    fn after_chunk(self, encoded: &[u8]) -> Result<Self, PeerRuntimeError> {
        let expected_total = match self {
            Self::Complete { .. } => return Err(Self::multiple_records()),
            Self::Partial { expected_total } => expected_total,
            Self::Empty | Self::Prefix => {
                let Some(prefix) = encoded.first_chunk::<CONSUMER_RECORD_PREFIX_LEN>() else {
                    return Ok(if encoded.is_empty() {
                        Self::Empty
                    } else {
                        Self::Prefix
                    });
                };
                let declared = u32::from_be_bytes(*prefix) as usize;
                if declared > MAX_CONSUMER_RESPONSE_BODY {
                    return Err(PeerRuntimeError::Frame(PeerFrameError::BodyTooLarge {
                        kind: PeerRecordKind::ConsumerChunk,
                        length: declared,
                        maximum: MAX_CONSUMER_RESPONSE_BODY,
                    }));
                }
                CONSUMER_RECORD_PREFIX_LEN + declared
            }
        };
        match encoded.len().cmp(&expected_total) {
            std::cmp::Ordering::Greater => Err(Self::multiple_records()),
            std::cmp::Ordering::Equal => Ok(Self::Complete { expected_total }),
            std::cmp::Ordering::Less => Ok(Self::Partial { expected_total }),
        }
    }
}

#[derive(Default)]
struct ConsumerUnaryResponse {
    encoded: Vec<u8>,
    phase: ConsumerUnaryPhase,
}

impl ConsumerUnaryResponse {
    fn push(&mut self, chunk: &[u8]) -> Result<(), PeerRuntimeError> {
        self.phase.accepts_chunk()?;
        let next_len = self
            .encoded
            .len()
            .checked_add(chunk.len())
            .ok_or(PeerRuntimeError::Closed)?;
        if next_len > MAX_CONSUMER_RESPONSE_RECORD {
            return Err(ConsumerUnaryPhase::multiple_records());
        }
        self.encoded.extend_from_slice(chunk);
        self.phase = self.phase.after_chunk(&self.encoded)?;
        Ok(())
    }

    fn finish(self) -> Result<Vec<u8>, PeerRuntimeError> {
        match self.phase {
            ConsumerUnaryPhase::Empty => Err(PeerRuntimeError::Frame(PeerFrameError::NoRecord)),
            ConsumerUnaryPhase::Prefix => Err(PeerRuntimeError::Frame(PeerFrameError::Truncated {
                expected: CONSUMER_RECORD_PREFIX_LEN,
                received: self.encoded.len(),
            })),
            ConsumerUnaryPhase::Partial { expected_total } => {
                Err(PeerRuntimeError::Frame(PeerFrameError::Truncated {
                    expected: expected_total,
                    received: self.encoded.len(),
                }))
            }
            ConsumerUnaryPhase::Complete { expected_total } => {
                Ok(self.encoded[CONSUMER_RECORD_PREFIX_LEN..expected_total].to_vec())
            }
        }
    }
}

fn owner_not_ready_retry_after(response: &Response<()>) -> Option<u64> {
    retryable_admission_marker(response, PEER_ADMISSION_OWNER_NOT_READY)
}

fn rotation_freeze_retry_after(response: &Response<()>) -> Option<u64> {
    retryable_admission_marker(response, PEER_ADMISSION_ROTATION_FREEZE)
}

fn owner_changed_retry_after(response: &Response<()>) -> Option<u64> {
    retryable_admission_marker(response, PEER_ADMISSION_OWNER_CHANGED)
}

/// The retry hint of an exact authenticated `503` pre-admission marker, or
/// `None` when any field differs.
fn retryable_admission_marker(response: &Response<()>, marker: &str) -> Option<u64> {
    if response.status() != StatusCode::SERVICE_UNAVAILABLE
        || response
            .headers()
            .get(PEER_ADMISSION_HEADER)
            .and_then(|value| value.to_str().ok())
            != Some(marker)
        || response
            .headers()
            .get(PEER_ERROR_EXECUTION_HEADER)
            .and_then(|value| value.to_str().ok())
            != Some("not_dispatched")
        || response
            .headers()
            .get(PEER_RETRYABLE_HEADER)
            .and_then(|value| value.to_str().ok())
            != Some("true")
    {
        return None;
    }
    let retry_after_ms = response
        .headers()
        .get(PEER_RETRY_AFTER_MS_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())?;
    (retry_after_ms > 0 && retry_after_ms <= MAX_OWNER_NOT_READY_RETRY_AFTER_MS)
        .then_some(retry_after_ms)
}

fn stream_limit_retry_after(response: &Response<()>) -> Option<u64> {
    if response.status() != StatusCode::TOO_MANY_REQUESTS
        || response
            .headers()
            .get(PEER_ADMISSION_HEADER)
            .and_then(|value| value.to_str().ok())
            != Some(PEER_ADMISSION_CAPACITY)
        || response
            .headers()
            .get(PEER_ERROR_CODE_HEADER)
            .and_then(|value| value.to_str().ok())
            != Some("STREAM_LIMIT")
        || response
            .headers()
            .get(PEER_ERROR_EXECUTION_HEADER)
            .and_then(|value| value.to_str().ok())
            != Some("not_dispatched")
        || response
            .headers()
            .get(PEER_RETRYABLE_HEADER)
            .and_then(|value| value.to_str().ok())
            != Some("true")
    {
        return None;
    }
    let retry_after_ms = response
        .headers()
        .get(PEER_RETRY_AFTER_MS_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())?;
    (retry_after_ms > 0 && retry_after_ms <= MAX_STREAM_LIMIT_RETRY_AFTER_MS)
        .then_some(retry_after_ms)
}

/// Whether a failed route probe leaves open that the peer process is gone
/// (task row E1-14).
///
/// Only a probe that ended without a typed answer from the peer qualifies:
/// its deadline elapsed, or the QUIC or HTTP/3 layer failed.  Everything in
/// which the peer, or this relay, positively answered is excluded and can
/// never lead to an excuse, whatever the beacon says:
///
/// - `Capacity` is a transport bound, recorded as capacity exhaustion.
/// - `Authentication` and [`PeerRuntimeError::PeerIdentityMismatch`]: a
///   peer completed the handshake with a role, node or key the signed route
///   does not approve.  It is present, not absent.
/// - `GoAway`, a non-success status and an unexpected body: the peer
///   answered.
/// - `PinsUnavailable`, `Cancelled`, `LocalIdentityRetired` and an invalid
///   endpoint are conditions of this relay, not of the peer.
///
/// The untyped QUIC and HTTP/3 failures are included because that is how a
/// closed, refused or idle-timed-out connection to a stopped peer surfaces.
/// They are also how two failures of a *running* peer surface, which this
/// function therefore cannot tell apart: a handshake that failed below the
/// pin check (for example a certificate outside the peer CA), and a peer
/// that refuses the probe by finishing the stream without response headers.
/// Neither can produce an excuse by itself.  The running peer keeps its
/// beacon, and the beacon must be absent on consecutive passes.
pub fn probe_failure_may_be_absence(error: &PeerRuntimeError) -> bool {
    matches!(
        error,
        PeerRuntimeError::Transport(
            PeerTransportError::Timeout
                | PeerTransportError::Silent
                | PeerTransportError::Quic(_)
                | PeerTransportError::H3(_)
        ) | PeerRuntimeError::NotReached(_)
    )
}

/// When a lost route is probed again: first, and from the start of one probe
/// to the next.
const LOST_ROUTE_FIRST_RETRY: Duration = Duration::from_millis(100);
const LOST_ROUTE_RETRY: Duration = Duration::from_secs(1);
/// How long such a probe may take. A handshake whose first packets were lost
/// waits longer and longer to send them again, so a new one finds out sooner
/// that the link works. A far or busy peer needs longer than that: every
/// fourth probe gets the whole [`PEER_PROBE_TIMEOUT`].
const LOST_ROUTE_PATIENCE: Duration = Duration::from_millis(1500);
const LOST_ROUTE_PATIENT_EVERY: u32 = 4;
/// How long a relay that starts asks each peer before it may serve without
/// it, where unreachable peers are tolerated (task row M7-C264).  It goes on
/// asking as for any lost route.
const FIRST_PROBE_PATIENCE: Duration = LOST_ROUTE_PATIENCE;

/// Say that a peer whose route was in `state` answers.
fn log_answer_again(state: Option<PeerProbeState>, target: &PeerRouteTarget) {
    match state {
        Some(PeerProbeState::Absent) => tracing::info!(
            node_id = %target.node_id(),
            "excused peer answered its probe again; its route is proven and routable"
        ),
        Some(PeerProbeState::Unreachable) => tracing::info!(
            node_id = %target.node_id(),
            "the link to a relay peer works again"
        ),
        _ => {}
    }
}

fn log_lost_route(target: &PeerRouteTarget, error: &(dyn Error + Sync)) {
    // The outer error says only that the transport failed.
    let error = error
        .source()
        .map_or_else(|| error.to_string(), ToString::to_string);
    tracing::warn!(
        node_id = %target.node_id(),
        %error,
        "the link to a relay peer does not work"
    );
}

/// Whether a request failed for want of room on this side, `connected` or not.
/// A relay that refuses unreachable peers their requests (M7-C225) would else
/// refuse a busy one until the next probe.  A deadline that ends on an open
/// link was spent waiting for a stream; a peer that is gone closes its link.
pub fn says_nothing_of_peer(error: &PeerTransportError, connected: bool) -> bool {
    match error {
        PeerTransportError::Capacity => true,
        PeerTransportError::Timeout => connected,
        _ => false,
    }
}

/// The pauses before each read of a [`look_for_departure`].
const DEPARTURE_LOOK_PAUSES: [Duration; 6] = [
    Duration::ZERO,
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(400),
    Duration::from_millis(800),
];

/// Withdraw a route on which a request just failed, and look at once whether
/// its relay announced an ordered stop (task row MPATH-07).  The log names the
/// peer once (M7-C241).
///
/// The withdrawal comes first and does not wait.  Every relay that sent a
/// stopping one a last request lost its own readiness here, and refused all
/// its callers until its next refresh pass, up to five seconds later plus
/// that pass's probe.
pub async fn withdraw_failed_route(
    readiness: &Arc<PeerReadiness>,
    liveness: Option<&Arc<RelayLiveness>>,
    target: &PeerRouteTarget,
    error: &PeerRuntimeError,
) {
    // A peer that says goodbye and has announced its stop is gone as well.
    let may_have_stopped = probe_failure_may_be_absence(error)
        || matches!(
            error,
            PeerRuntimeError::Transport(PeerTransportError::GoAway)
        );
    let was_reachable = match liveness.filter(|_| may_have_stopped) {
        Some(liveness) => {
            let (table, liveness) = (Arc::clone(readiness), Arc::clone(liveness));
            let look = |look| look_for_departure(table, liveness, look);
            readiness.withdraw_and_look(target, look).await
        }
        None => readiness.mark_route_unreachable(target).await,
    };
    if was_reachable {
        log_lost_route(target, error);
    }
}

/// Read a withdrawn peer's presence until its departure marker excuses the
/// route, under the rules of a pass: no beacon, and a marker that names the
/// boot whose beacon was last read beside an answered probe.  Anything else
/// leaves the route as withdrawn as it is.
///
/// A relay of a release before MPATH-07 closes its connections shortly before
/// it writes its marker, so one read can come too early.  A look at a killed
/// relay takes 1.55 s of pauses and six reads, each of at most
/// `RELAY_BEACON_OPERATION_DEADLINE`.  While requests go on failing there,
/// another begins 200 ms after it.  Each peer has one look at a time, and news
/// of the peer makes room for a new one at once.
async fn look_for_departure(
    readiness: Arc<PeerReadiness>,
    liveness: Arc<RelayLiveness>,
    mut look: DepartureLook,
) {
    for pause in DEPARTURE_LOOK_PAUSES {
        tokio::time::sleep(pause).await;
        if !readiness.renew_departure_look(&mut look) {
            break;
        }
        let presence = liveness.observe_peer_presence(look.node_id()).await;
        // Present only without a beacon beside the marker.
        let Some(boot) = presence.departed_boot else {
            continue;
        };
        if matches!(
            readiness.record_departure_of_withdrawn(&look, &boot).await,
            Ok(true)
        ) {
            liveness.note_peer_departure_excuse();
            tracing::warn!(
                node_id = %look.node_id(),
                excused_by = "departure",
                "a request found a peer that announced its stop; its route is excused from readiness and is not routable"
            );
            return;
        }
    }
    // Requests that fail right after this one do not each start another.
    tokio::time::sleep(DEPARTURE_LOOK_PAUSES[3]).await;
}

/// An owner read by the caller, and when that read was started.
pub type OwnerReadAt = (
    tunnel_catalog::OwnerRead,
    crate::routing::AuthorityReadStart,
);

impl PeerRuntime {
    async fn withdraw_route(
        &self,
        readiness: &Arc<PeerReadiness>,
        target: &PeerRouteTarget,
        error: &PeerRuntimeError,
    ) {
        withdraw_failed_route(readiness, self.liveness.as_ref(), target, error).await;
    }

    /// Construct a peer runtime around an already configured HTTP/3 client.
    ///
    /// The client must use the relay peer mTLS configuration.  Membership is
    /// supplied separately so Redis cannot bootstrap trust by itself.
    pub fn new(
        client: PeerClient,
        router: Arc<OwnerRouter<dyn Catalog>>,
        bindings: Arc<dyn PeerBindingProvider>,
        source_node_id: impl Into<String>,
        source_boot_id: impl Into<String>,
    ) -> Self {
        Self::new_inner(
            client,
            router,
            bindings,
            source_node_id,
            source_boot_id,
            None,
        )
    }

    /// Construct a cluster peer runtime with explicit listener, route, and
    /// capacity readiness state.  The plain [`Self::new`] constructor remains
    /// available for the single-relay M1/M2 profile and focused fixtures.
    pub fn new_with_readiness(
        client: PeerClient,
        router: Arc<OwnerRouter<dyn Catalog>>,
        bindings: Arc<dyn PeerBindingProvider>,
        source_node_id: impl Into<String>,
        source_boot_id: impl Into<String>,
        readiness: Arc<PeerReadiness>,
    ) -> Self {
        Self::new_inner(
            client,
            router,
            bindings,
            source_node_id,
            source_boot_id,
            Some(readiness),
        )
    }

    /// This runtime with a table of its peers, for a fixture made without one.
    #[cfg(any(test, feature = "test-support"))]
    pub fn watching(&self, readiness: Arc<PeerReadiness>) -> Self {
        Self {
            readiness: Some(readiness),
            ..self.clone()
        }
    }

    fn new_inner(
        client: PeerClient,
        router: Arc<OwnerRouter<dyn Catalog>>,
        bindings: Arc<dyn PeerBindingProvider>,
        source_node_id: impl Into<String>,
        source_boot_id: impl Into<String>,
        readiness: Option<Arc<PeerReadiness>>,
    ) -> Self {
        let limits = client.limits();
        let records = limits.spread.then(|| TotalBytes::new(MAX_RECORD_BYTES));
        let budgets = DestinationBudgets::new(limits.max_destinations, records.clone());
        let budgets = Arc::new(budgets);
        Self {
            records,
            client,
            router,
            bindings,
            source: PeerIdentity::new(source_node_id, source_boot_id),
            readiness,
            liveness: None,
            budgets,
            waiting_places: Arc::new(Semaphore::new(MOVE_WAITING_PLACES)),
            stopping: CancellationToken::new(),
            leaving: Arc::default(),
            load: watch::Sender::default(),
            load_checks: Arc::default(),
        }
    }

    /// Install relay liveness evidence (task row E1-14), before the runtime
    /// is shared.
    ///
    /// With it, a required route whose authenticated probe got no answer is
    /// excused from the readiness gate once the shared authority has
    /// reported that peer's liveness beacon absent on consecutive refresh
    /// passes.  It changes nothing else: the beacon is never an input to
    /// routing, binding, admission or trust, and an excused peer is never
    /// routable.
    #[must_use]
    pub fn with_relay_liveness(mut self, liveness: Arc<RelayLiveness>) -> Self {
        self.liveness = Some(liveness);
        self
    }

    /// The relay liveness state behind the absent-peer excuse, when
    /// installed.  Diagnostics only.
    #[must_use]
    pub fn relay_liveness(&self) -> Option<&Arc<RelayLiveness>> {
        self.liveness.as_ref()
    }

    /// Build the transport adapter for the owner-side private listener.
    ///
    /// The returned handler is suitable for
    /// `PeerServer::new_with_pin_provider`.  It retains the runtime and the
    /// owner callback in `Arc`s so every transport stream can be supervised
    /// and joined by the transport server.
    pub fn server_handler<H>(self: &Arc<Self>, handler: H) -> PeerRuntimeHandler<H>
    where
        H: PeerIngressHandler,
    {
        PeerRuntimeHandler {
            runtime: Arc::clone(self),
            handler: Arc::new(handler),
        }
    }

    /// Return the policy and handler pair required by
    /// `PeerServer::new_with_pin_provider`.
    ///
    /// Root startup owns the QUIC endpoint, dynamic approved-pin snapshot,
    /// transport limits, and shutdown token.  Keeping those inputs outside
    /// this crate avoids a second endpoint or trust-store owner while still
    /// making the application ingress adapter a single typed value.
    pub fn server_components<H>(
        self: &Arc<Self>,
        handler: H,
    ) -> (impl PeerRequestPolicy, PeerRuntimeHandler<H>)
    where
        H: PeerIngressHandler,
    {
        (Self::server_policy(), self.server_handler(handler))
    }

    /// Return the current bounded admission state supplied by the membership
    /// provider. This is deliberately a boolean so health output cannot leak
    /// backend errors, endpoints, membership records, or key pins.
    ///
    /// **The transport pin set is read here, from this runtime's own client,
    /// and that is the point (M7-C89).** Every peer dial begins by refusing
    /// an empty pin snapshot (`PinsUnavailable`), so an empty set means no
    /// peer-hop request can be dispatched however healthy the rest of this
    /// state looks. The membership invalidation callback empties that set
    /// synchronously, while the route and capacity state below is only
    /// withdrawn on the next peer refresh tick; reading readiness from the
    /// other views alone therefore reported ready, and admitted public work,
    /// for up to one tick after every dial had become impossible. Reading the
    /// very `SharedPeerPins` the dial reads makes readiness and dispatch
    /// capability withdraw and recover together by construction, for
    /// `/readyz` and public admission alike, since both are this one call.
    ///
    /// This does not make a relay unready for having no peers: a cluster
    /// relay's published set carries its own key while membership is `Ready`
    /// (startup refuses to serve otherwise), except where the refresh tick
    /// already withdraws peer trust on the same empty set -- a stale
    /// checkpoint or a lapsed local record, which empty the verified route
    /// targets before stored readiness leaves `Ready`. A relay without a peer
    /// runtime -- the M1/M2 profile -- never reaches this method.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        !self.client.pin_snapshot().is_empty()
            && self.bindings.is_ready()
            && self
                .readiness
                .as_ref()
                .is_none_or(|readiness| readiness.is_ready())
    }

    /// What `/readyz` and the readiness metric answer: [`Self::is_ready`],
    /// and the installed route evidence still covers the route set signed
    /// membership requires at this instant (task row E1-43).
    ///
    /// The route table is replaced only by a refresh pass, and membership
    /// moves on its own task: after a trust change (a peer key withdrawn,
    /// retired or re-signed, a member added or moved) the table alone still
    /// read ready until the next pass reset the affected route to `Pending`,
    /// so `/readyz` answered true and public work was then refused.  The
    /// rule is the install's own (`RequiredRoute::survives`), so this is
    /// false exactly where that pass would withdraw readiness, never for a
    /// record that only re-signs the same keys or adds one, and the refresh
    /// loop runs the pass on the publication.
    ///
    /// Admission deliberately stays on [`Self::is_ready`].  Until the pass
    /// has run, a request is judged on its own route: one for a peer whose
    /// proven key was withdrawn is refused `PEER_UNTRUSTED`, `not_dispatched`,
    /// at the peer binding (the answer `verify-m7-membership-hint-drop` and
    /// IN-05 require), and one for any other route is served.  So this is
    /// never true while `is_ready` is false, and the only interval in which
    /// they differ is the one in which this already answers unready: a
    /// balancer is told to stop before the relay refuses, not after.
    #[must_use]
    pub fn reports_ready(&self) -> bool {
        let ready = self.is_ready()
            && !self.leaving.load(Ordering::Acquire)
            && self.readiness.as_ref().is_none_or(|readiness| {
                self.required_route_targets()
                    .is_none_or(|targets| readiness.is_ready_for(&targets))
            });
        // Also remember failures observed outside the publication path,
        // for example a binding provider withdrawing its own readiness.
        if !ready && let Some(readiness) = &self.readiness {
            readiness.interrupt_settling();
        }
        ready
    }

    /// The routes to other relays that current signed membership requires,
    /// when the binding provider has signed membership.
    fn required_route_targets(&self) -> Option<Vec<PeerRouteTarget>> {
        let mut targets = self.bindings.route_targets()?;
        targets.retain(|target| target.node_id() != self.source.node_id);
        Some(targets)
    }

    /// Whether the installed route evidence still stands for the route set
    /// signed membership requires now (task row E1-43).  `false` means
    /// [`Self::reports_ready`] is being held false until a refresh pass installs
    /// and probes the current set, so the refresh loop runs that pass at
    /// once.  Reads only; `true` without peer readiness or signed membership.
    #[must_use]
    pub fn route_evidence_current(&self) -> bool {
        self.readiness.as_ref().is_none_or(|readiness| {
            self.required_route_targets()
                .is_none_or(|targets| readiness.evidence_covers(&targets))
        })
    }

    /// The three prerequisites [`Self::is_ready`] combines, read separately
    /// (task row E1-34).  Diagnostics only: booleans and route counters, and
    /// nothing here influences admission.
    #[must_use]
    pub fn unready_diagnostics(&self) -> PeerUnreadyDiagnostics {
        PeerUnreadyDiagnostics {
            pins_empty: self.client.pin_snapshot().is_empty(),
            bindings_ready: self.bindings.is_ready(),
            routes: self
                .readiness
                .as_ref()
                .map(|readiness| readiness.snapshot()),
            route_evidence_current: self.route_evidence_current(),
        }
    }

    /// The signed-membership readiness behind [`Self::is_ready`], when the
    /// binding provider has one (task row M0-03).
    #[must_use]
    pub fn membership_readiness(&self) -> Option<crate::MembershipReadiness> {
        self.bindings.membership_readiness()
    }

    /// Return the optional process-local peer readiness state.
    #[must_use]
    pub fn peer_readiness(&self) -> Option<Arc<PeerReadiness>> {
        self.readiness.clone()
    }

    /// Return bounded, redacted transport-pool counters for fixture
    /// diagnostics.  This is observational and cannot change admission.
    pub async fn peer_pool_stats(&self) -> tunnel_transport::PeerPoolStats {
        self.client.pool_stats().await
    }

    /// Reconcile the pooled transport against the current dynamic SPKI set.
    ///
    /// Pin watchers already close revoked certificates asynchronously; this
    /// joined pass gives membership refresh a bounded cleanup point for those
    /// connections. Same-pin membership record/deadline changes are handled by
    /// the per-admission cancellation edge carried by each exchange.
    pub async fn refresh_peer_pins(&self) -> Result<(), PeerRuntimeError> {
        self.client
            .refresh_pins()
            .await
            .map(|_| ())
            .map_err(Into::into)
    }

    /// Return the redacted pool counters for a selected remote owner route.
    ///
    /// This is fixture diagnostics only: it correlates the route under test
    /// with its pooled connection without exposing destination addresses or
    /// TLS names and cannot change admission.
    pub async fn route_pool_stats(
        &self,
        route: &OwnerRoute,
    ) -> Option<tunnel_transport::PeerPoolConnectionStats> {
        let OwnerRoute::Remote {
            peer: Some(binding),
            ..
        } = route
        else {
            return None;
        };
        let destination = peer_destination(binding).ok()?;
        self.client.pool_stats_for(&destination).await
    }

    /// Update the private listener state after the deployment boundary has
    /// successfully bound or begun draining the QUIC endpoint.
    pub fn set_peer_listener_state(&self, state: PeerListenerState) {
        if let Some(readiness) = &self.readiness {
            readiness.set_listener_state(state);
        }
    }

    /// Begin this relay's ordered stop (task row E1-39): unready and
    /// admitting no public work from here on, as `Draining` is, while a
    /// peer's probe is still answered until the private listener stops.
    /// See [`PeerReadiness::begin_ordered_stop`].
    pub fn begin_ordered_stop(&self) {
        self.stopping.cancel();
        if let Some(readiness) = &self.readiness {
            readiness.begin_ordered_stop();
        }
    }

    /// How many connections take new requests over each listed transport.
    pub async fn connections_by_transport(&self) -> Vec<(&'static str, usize)> {
        let open = self.client.pool_stats().await.pooled_connections;
        let over = |carrier| {
            let mut count = 0;
            for connection in &open {
                count += usize::from(connection.carrier == carrier && !connection.closed);
            }
            (carrier.as_str(), count)
        };
        self.client.carriers().into_iter().map(over).collect()
    }

    /// What this relay may reach the others over, the preferred one first.
    #[must_use]
    pub fn peer_transports(&self) -> String {
        names(&self.client.carriers())
    }

    /// Publish a bounded observation of available peer transport capacity.
    pub async fn set_peer_capacity(&self, available: usize) {
        if let Some(readiness) = &self.readiness {
            readiness.set_available_capacity(available).await;
        }
    }

    /// Withdraw peer readiness because this relay's own cluster prerequisites
    /// are not currently satisfied.
    ///
    /// Reachability and capacity evidence is dropped and the route revision is
    /// fenced, so `/readyz` and public admission fail closed immediately. The
    /// verified route and pin set stays installed: it is this relay's signed
    /// evidence of which peer certificates are approved, and it is what lets
    /// an authenticated peer's bounded reachability probe still be answered
    /// while this relay is unready. Discarding it instead couples each
    /// relay's readiness to the other's, which cannot converge.
    pub async fn withdraw_peer_readiness(&self) {
        if let Some(readiness) = &self.readiness {
            readiness.reset_route_probes().await;
        }
    }

    /// Withdraw peer readiness and the verified route set together, because no
    /// current signed peer key material could be published at all. Without
    /// approved pins there is no trust evidence to admit any peer, so probe
    /// admission must fail closed as well.
    pub async fn withdraw_peer_trust(&self) {
        if let Some(readiness) = &self.readiness {
            // One step: cancelled anywhere, neither half is left behind.
            readiness.withdraw_trust().await;
        }
    }

    /// Whether the owner that `route` names is a peer that does not answer,
    /// where such peers are tolerated.
    pub fn misses(&self, route: &OwnerRoute) -> bool {
        let OwnerRoute::Remote {
            peer: Some(binding),
            ..
        } = route
        else {
            return false;
        };
        let target = PeerRouteTarget::from_verified_binding(binding);
        self.readiness.as_ref().is_some_and(|readiness| {
            readiness.tolerates_unreachable()
                && readiness.route_refusal(&target) == Some(RouteRefusal::Gone)
        })
    }

    /// Replace the required route set from current verified membership and
    /// probe it with bounded authenticated mTLS connections.  A failure is
    /// retained in readiness even when this method returns the first typed
    /// error, so health and public admission fail closed together.
    pub async fn refresh_required_routes(
        &self,
        targets: Vec<PeerRouteTarget>,
    ) -> Result<(), PeerRuntimeError> {
        let Some(readiness) = self.readiness.clone() else {
            return Err(PeerRuntimeError::Membership(
                "peer readiness is not configured".to_owned(),
            ));
        };
        let revision = readiness
            .replace_required_routes_with_revision(targets.clone())
            .await
            .map_err(peer_readiness_error)?;

        let tolerant = readiness.tolerates_unreachable();
        let heard = &readiness;
        let mut probes = stream::iter(targets.into_iter().map(|target| async move {
            let first = heard
                .route_readiness(target.node_id())
                .is_some_and(|route| route.state == PeerProbeState::Pending);
            let patience = if crate::relay_beacon::ROLLING_UPDATE && tolerant && first {
                FIRST_PROBE_PATIENCE
            } else {
                PEER_PROBE_TIMEOUT
            };
            let expires_at = TokioInstant::now() + patience;
            let mut opening = false;
            let mut result = self
                .probe_route_until(&target, expires_at, &mut opening)
                .await;
            // Only a probe that got no answer from the peer asks the shared
            // authority whether the peer process is still alive (E1-14).
            // The read rides the probe's bounded concurrency and has its own
            // deadline; it is evidence for this pass alone.
            //
            // An answered probe reads nothing here: its result must not wait
            // for the authority.  The boot identifier of an answering peer's
            // beacon is read once per pass, after every result is recorded.
            //
            // Neither does one that waited for a stream of a link that is
            // open, where unreachable peers are tolerated: the wait was for
            // this relay's own room, and a missing beacon must not make a
            // peer that is there an absent one.
            let waited_for_room =
                |opening: bool, result: &Result<ProbeAnswer, PeerRuntimeError>| {
                    opening
                        && tolerant
                        && matches!(
                            result,
                            Err(PeerRuntimeError::Transport(PeerTransportError::Timeout))
                        )
                };
            let mut full = waited_for_room(opening, &result);
            let presence = match (&result, &self.liveness) {
                (Err(error), Some(liveness)) if !full && probe_failure_may_be_absence(error) => {
                    Some(liveness.observe_peer_presence(target.node_id()).await)
                }
                _ => None,
            };
            // The beacon of another process than the one that answered this
            // relay last: the peer was started again, perhaps while it was
            // being asked, so no answer to that says nothing about it.  Ask
            // it once, and record what comes of that instead (M7-C262).
            if crate::relay_beacon::ROLLING_UPDATE
                && presence
                    .as_ref()
                    .and_then(|presence| presence.beacon_boot.as_deref())
                    .is_some_and(|boot_id| heard.is_successor_boot(&target, boot_id))
            {
                let expires_at = TokioInstant::now() + RETURNED_PEER_PROBE_TIMEOUT;
                opening = false;
                result = self
                    .probe_route_until(&target, expires_at, &mut opening)
                    .await;
                full = waited_for_room(opening, &result);
            }
            (target, result, full, presence)
        }))
        .buffer_unordered(MAX_CONCURRENT_PEER_PROBES);
        let mut first_error = None;
        let mut answered = Vec::new();
        while let Some((target, result, full, presence)) = probes.next().await {
            let beacon = presence.as_ref().map(|presence| presence.state);
            match result {
                Ok(answer) => {
                    // Record which approved key proved the route, so a later
                    // record that only changes *other* keys of this peer
                    // keeps the proof instead of dropping readiness (M8-C30).
                    let state = readiness
                        .route_readiness(target.node_id())
                        .map(|route| route.state);
                    let published = readiness
                        .record_probe_with_load_at(
                            revision,
                            &target,
                            &answer.observed_spki,
                            answer.load,
                        )
                        .await
                        .map_err(peer_readiness_error)?;
                    if published {
                        log_answer_again(state, &target);
                    }
                    if published {
                        answered.push(target);
                    }
                    // A successful health stream proves one slot for this
                    // route only; stale results are deliberately ignored.
                }
                Err(error) => {
                    // A deadline that ends while the probe still waits for a
                    // stream says that this link is full, not that the peer
                    // is gone.  A link whose peer is gone ends by itself.
                    let probe_state = if full
                        || matches!(
                            &error,
                            PeerRuntimeError::Transport(PeerTransportError::Capacity)
                        ) {
                        PeerProbeState::CapacityExhausted
                    } else {
                        PeerProbeState::Unreachable
                    };
                    let state = readiness
                        .route_readiness(target.node_id())
                        .map(|route| route.state);
                    // One that announced its stop is named below.
                    if state == Some(PeerProbeState::Reachable)
                        && probe_state == PeerProbeState::Unreachable
                        && beacon != Some(PeerBeaconObservation::Departed)
                    {
                        log_lost_route(&target, &error);
                    }
                    // Keep the publication fence: an older refresh must not
                    // overwrite a newer route revision.  Its transport
                    // outcome still belongs to this caller, though.  Dropping
                    // a stale Capacity error here turns an overlapping
                    // refresh into a false Ok(()) and hides the real probe
                    // failure from readiness reconciliation.
                    let failure = match beacon {
                        // No answer, no beacon, and the peer's own
                        // graceful-departure marker in the same read: the
                        // route is excused on this pass (E1-33).
                        Some(PeerBeaconObservation::Departed) => ProbeFailure::Departed(
                            presence
                                .as_ref()
                                .and_then(|presence| presence.departed_boot.as_deref())
                                .unwrap_or_default(),
                        ),
                        // The probe got no answer and the authority, read
                        // successfully just now, holds no beacon for the
                        // peer.  The table counts the confirmations; the
                        // route is excused only after consecutive passes.
                        Some(PeerBeaconObservation::Absent) => ProbeFailure::Absent,
                        // Capacity, an answer from the peer, a live beacon
                        // (the peer is running, so the fault is here or on
                        // the path) and a failed beacon read all fail closed.
                        _ => ProbeFailure::Other(probe_state),
                    };
                    let absence = readiness
                        .record_probe_failure(revision, &target, failure)
                        .await
                        .map_err(peer_readiness_error)?;
                    match absence {
                        Some(AbsenceChange::Began { by_departure }) => {
                            if by_departure && let Some(liveness) = &self.liveness {
                                liveness.note_peer_departure_excuse();
                            }
                            tracing::warn!(
                                node_id = %target.node_id(),
                                excused_by = if by_departure {
                                    "departure"
                                } else {
                                    "confirmations"
                                },
                                "required peer is unreachable and has no liveness beacon; its route is excused from readiness and is not routable"
                            );
                        }
                        Some(AbsenceChange::Ended) => tracing::warn!(
                            node_id = %target.node_id(),
                            "required peer is unreachable but no longer confirmed absent; its route is required again"
                        ),
                        None => {}
                    }
                    first_error.get_or_insert(error);
                }
            }
        }
        drop(probes);
        // E1-33: a later departure marker excuses a route at once only if it
        // names the boot whose beacon was read beside an answered probe.
        // Those reads run here, together and after every probe result of the
        // pass is published, so a slow authority costs the pass one read
        // deadline and delays no reachable result.  A failed read records
        // nothing: the route keeps the boot an earlier pass saw, or none,
        // and a marker then excuses only through the confirmations.
        if let Some(liveness) = &self.liveness {
            let mut boots = stream::iter(answered.into_iter().map(|target| async move {
                let presence = liveness.observe_peer_presence(target.node_id()).await;
                (target, presence.beacon_boot)
            }))
            .buffer_unordered(MAX_CONCURRENT_PEER_PROBES);
            while let Some((target, boot_id)) = boots.next().await {
                if let Some(boot_id) = boot_id {
                    readiness
                        .record_beacon_boot_at(revision, &target, &boot_id)
                        .await
                        .map_err(peer_readiness_error)?;
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Probe every lost route again at once and then about each second, until
    /// `shutdown` (task row M7-C242).
    ///
    /// The refresh pass comes every five seconds and waits for its slowest
    /// probe. A route that was lost for a moment would stay out of use for that
    /// long, and a relay that tolerates no lost route would refuse everything.
    /// Only an answer is recorded here. What a failure means, and when a peer
    /// counts as absent, stays with the pass.
    pub async fn retry_lost_routes(self: Arc<Self>, shutdown: CancellationToken) {
        let Some(readiness) = self.readiness.clone() else {
            return;
        };
        let mut changes = readiness.route_changes();
        let mut retries = tokio::task::JoinSet::new();
        // When each lost route is due; `None` while its probe is under way.
        let mut due: HashMap<String, (Option<TokioInstant>, u32)> = HashMap::new();
        // One that answers and is lost again is not probed more often.
        let mut tried: HashMap<String, TokioInstant> = HashMap::new();
        loop {
            let (revision, lost) = readiness.lost_routes();
            due.retain(|node, _| lost.iter().any(|target| target.node_id() == node));
            let now = TokioInstant::now();
            for target in lost {
                let node = target.node_id();
                let (at, probes) = due.entry(node.to_owned()).or_insert_with(|| {
                    let again = tried.get(node).map(|tried| *tried + LOST_ROUTE_RETRY);
                    let first = (now + LOST_ROUTE_FIRST_RETRY).max(again.unwrap_or(now));
                    (Some(first), 0)
                });
                if at.is_some_and(|at| at <= now) {
                    *at = None;
                    *probes = probes.wrapping_add(1);
                    let patience = if probes.is_multiple_of(LOST_ROUTE_PATIENT_EVERY) {
                        PEER_PROBE_TIMEOUT
                    } else {
                        LOST_ROUTE_PATIENCE
                    };
                    tried.insert(node.to_owned(), now);
                    let runtime = Arc::clone(&self);
                    retries.spawn(async move {
                        runtime
                            .retry_lost_route(revision, &target, now + patience)
                            .await;
                        target.node_id().to_owned()
                    });
                }
            }
            let next = due.values().filter_map(|(at, _)| *at).min();
            tokio::select! {
                () = shutdown.cancelled() => return,
                changed = changes.changed() => if changed.is_err() {
                    return;
                },
                Some(probed) = retries.join_next() => {
                    if let Ok(node) = probed
                        && let Some((at, _)) = due.get_mut(&node)
                    {
                        // Not all at once after a relay restarts.
                        let part = f64::from(Uuid::new_v4().as_bytes()[0]) / 512.0;
                        let started = tried.get(&node).copied().unwrap_or(now);
                        *at = Some(started + LOST_ROUTE_RETRY.mul_f64(0.75 + part));
                    }
                }
                () = async {
                    match next {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {}
            }
        }
    }

    async fn retry_lost_route(
        &self,
        revision: PeerReadinessRevision,
        target: &PeerRouteTarget,
        expires_at: TokioInstant,
    ) {
        let Some(readiness) = &self.readiness else {
            return;
        };
        let probe = self.probe_route_until(target, expires_at, &mut false).await;
        let Ok(answer) = probe else {
            return;
        };
        let state = readiness
            .route_readiness(target.node_id())
            .map(|route| route.state);
        let published = readiness
            .record_probe_with_load_at(revision, target, &answer.observed_spki, answer.load)
            .await;
        if published == Ok(true) {
            log_answer_again(state, target);
        }
    }

    /// Probe one route within `deadline`, returning the approved SPKI digest
    /// the peer proved.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn probe_route_with_deadline(
        &self,
        target: &PeerRouteTarget,
        deadline: Duration,
    ) -> Result<String, PeerRuntimeError> {
        let expires_at = TokioInstant::now() + deadline;
        // A failed health stream is reachability evidence, not authority to
        // cancel unrelated admitted requests on its pooled connection.
        // QUIC closure and explicit identity/pin invalidation still retire
        // unusable connections through their existing lifecycle paths.
        self.probe_route_until(target, expires_at, &mut false)
            .await
            .map(|answer| answer.observed_spki)
    }

    /// Probe one route and return the approved SPKI digest the peer proved.
    /// `opening` is left set by a probe that got no stream on its connection.
    async fn probe_route_until(
        &self,
        target: &PeerRouteTarget,
        expires_at: TokioInstant,
        opening: &mut bool,
    ) -> Result<ProbeAnswer, PeerRuntimeError> {
        let address = target
            .peer_endpoint()
            .parse::<SocketAddr>()
            .map_err(|error| PeerRuntimeError::InvalidEndpoint(error.to_string()))?;
        let destination = PeerDestination::new(address, target.server_name());
        let connection = timeout_at(expires_at, self.client.connect_past_silence(destination))
            .await
            .map_err(|_| PeerRuntimeError::Transport(PeerTransportError::Timeout))??;
        let identity = connection.peer_identity();
        let observed_spki = identity.spki_sha256().to_hex();
        if !identity.role().is_peer()
            || identity.role_id() != target.node_id()
            || !target
                .approved_spki_sha256()
                .iter()
                .any(|pin| pin == &observed_spki)
        {
            let _ = timeout_at(expires_at, connection.shutdown()).await;
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
        // A cached QUIC connection is not itself a reachability proof.  Open
        // the reserved authenticated health route so HTTP/3 stream capacity,
        // request dispatch, and the response path are exercised as one
        // bounded round trip.  The probe carries no application payload.
        let request = Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://{}{HEALTH_PATH}", target.server_name()))
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        *opening = true;
        let mut stream = connection.open_until(request, expires_at).await?;
        *opening = false;
        timeout_at(expires_at, stream.finish())
            .await
            .map_err(|_| PeerRuntimeError::Transport(PeerTransportError::Timeout))??;
        let response = timeout_at(expires_at, stream.recv_response())
            .await
            .map_err(|_| PeerRuntimeError::Transport(PeerTransportError::Timeout))??;
        if !response.status().is_success() {
            return Err(PeerRuntimeError::RemoteStatus(response.status()));
        }
        let mut loads = response.headers().get_all(LOAD_HEADER).iter();
        let load = loads
            .next()
            .and_then(RelayLoad::from_header)
            .filter(|_| loads.next().is_none())
            .map(|value| (value, std::time::Instant::now()));
        match timeout_at(expires_at, stream.recv_chunk())
            .await
            .map_err(|_| PeerRuntimeError::Transport(PeerTransportError::Timeout))??
        {
            None => Ok(ProbeAnswer {
                observed_spki,
                load,
            }),
            Some(_) => {
                // A readiness probe has no application body.  Stop at the
                // first unexpected chunk rather than draining an unbounded or
                // periodically-fed response body.
                stream.cancel();
                Err(PeerRuntimeError::Closed)
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn client_for_test(&self) -> &PeerClient {
        &self.client
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_test_budgets(
        &self,
        bindings: Arc<dyn PeerBindingProvider>,
        links: usize,
        total: TotalBytes,
    ) -> Self {
        let mut runtime = Self::clone(self);
        runtime.bindings = bindings;
        runtime.budgets = Arc::new(DestinationBudgets::new(links, Some(total.clone())));
        runtime.records = Some(total);
        runtime
    }

    pub async fn accept_probe(
        &self,
        identity: TlsIdentity,
        request: Request<()>,
        stream: PeerServerStream,
    ) -> Result<(), PeerRuntimeError> {
        tokio::time::timeout(
            PEER_PROBE_TIMEOUT,
            self.accept_probe_until(identity, request, stream),
        )
        .await
        .map_err(|_| PeerRuntimeError::Transport(PeerTransportError::Timeout))?
    }

    async fn accept_probe_until(
        &self,
        identity: TlsIdentity,
        request: Request<()>,
        stream: PeerServerStream,
    ) -> Result<(), PeerRuntimeError> {
        // Probe admission deliberately does not consult this relay's own
        // cluster readiness. `GET /internal/v1/health` is "Authenticated
        // version/readiness metadata, bounded response": a route whose purpose
        // is to report readiness cannot require the responder to already be
        // ready. Requiring it makes the two relays' readiness mutually
        // dependent, so a relay booting next to a flapping peer can never
        // converge, and it makes "peer starting" indistinguishable from "peer
        // unreachable" to the prober.
        //
        // Every fail-closed check still applies: the transport has already
        // completed mTLS against the approved pin set, and the caller must be
        // an authenticated relay-role certificate whose node identifier and
        // SPKI digest match one of the currently verified signed route
        // targets. The exchange allocates one bounded stream, carries no
        // application payload, and grants no owner, ticket, or dispatch state,
        // so it is not a way to bypass admission.
        if !identity.role().is_peer()
            || self.readiness.as_ref().is_none_or(|readiness| {
                !readiness.accepts_probe(identity.role_id(), &identity.spki_sha256().to_hex())
            })
        {
            return Err(PeerRuntimeError::Membership(
                "peer probe admission rejected".to_owned(),
            ));
        }
        if request.method() != http::Method::GET
            || request.uri().path() != HEALTH_PATH
            || request.uri().query().is_some()
        {
            return Err(PeerRuntimeError::Closed);
        }
        let (mut send, mut recv) = stream.split();
        match recv.recv_chunk().await? {
            None => {}
            Some(_) => {
                recv.cancel();
                send.cancel();
                return Err(PeerRuntimeError::Closed);
            }
        }
        let mut response = Response::new(());
        if let Some(((load, sampled), period)) = *self.load.borrow()
            && sampled.elapsed() <= 2 * LOOK
            && self.ready_for_load()
            && self
                .readiness
                .as_ref()
                .is_some_and(|it| it.ready_period() == period)
        {
            response.headers_mut().insert(LOAD_HEADER, load.header());
        }
        send.send_response(response).await?;
        send.finish().await.map_err(Into::into)
    }

    /// Cancel and join all outbound HTTP/3 client connection drivers owned by
    /// this runtime.  The relay supervisor calls this after the inbound peer
    /// server and public listeners have stopped accepting work.
    pub async fn shutdown(&self) -> Result<(), PeerRuntimeError> {
        if let Some(readiness) = &self.readiness {
            readiness.set_listener_state(PeerListenerState::Draining);
            readiness.clear_available_capacity().await;
        }
        self.client.shutdown().await.map_err(Into::into)
    }

    /// Return the synchronous pre-body policy for the private listener.
    ///
    /// It checks the authenticated role, method, query shape, and fixed route
    /// set.  Exact node/boot/SPKI membership and deadline checks happen in
    /// [`Self::accept_inbound`] immediately after the first charged envelope
    /// record is decoded.
    pub fn server_policy() -> impl PeerRequestPolicy {
        |identity: &TlsIdentity, request: &Request<()>| {
            identity.role().is_peer()
                && request.uri().query().is_none()
                && ((request.method() == http::Method::GET && request.uri().path() == HEALTH_PATH)
                    || (request.method() == http::Method::POST
                        && matches!(
                            request.uri().path(),
                            DEVICE_CONTROL_PATH
                                | DEVICE_DATA_PATH
                                | CONSUMER_STREAMS_PATH
                                | OPERATION_STATUS_PATH
                                | HEALTH_PATH
                        )))
        }
    }

    /// Return the source identity placed into internal envelopes.
    #[must_use]
    pub fn source(&self) -> &PeerIdentity {
        &self.source
    }

    /// Resolve a current owner and obtain a verified peer binding before any
    /// remote connection is attempted.
    pub async fn resolve(
        &self,
        scope: OwnerScope,
        now: DateTime<Utc>,
    ) -> Result<OwnerRoute, PeerRuntimeError> {
        let (route, observed_at) = self.router.resolve_observed(scope, now, None).await?;
        self.bind_observed_route(scope, route, observed_at).await
    }

    /// [`Self::resolve`] for a consumer's request.  A remembered route says
    /// that the device is here for seconds after it went to another relay, so
    /// `held` is asked first.  What it finds out is remembered for the
    /// requests that wait for the device ([`Self::whereabouts`]).
    ///
    /// `known` is an owner that the caller has just read together with its
    /// grant.  It takes the place of the first resolution and counts as what
    /// it is, a read.
    pub async fn locate<F>(
        &self,
        scope: OwnerScope,
        known: Option<OwnerReadAt>,
        held: impl Fn(tunnel_catalog::OwnerToken) -> F,
    ) -> Result<OwnerRoute, PeerRuntimeError>
    where
        F: Future<Output = Custody>,
    {
        let first_is_read = known.is_some();
        let (mut asked, mut route) = match known {
            Some((owner, since)) => (since.asked(), self.resolve_read(scope, owner, since).await),
            None => (
                std::time::Instant::now(),
                self.resolve(scope, Utc::now()).await,
            ),
        };
        for read in [first_is_read, true] {
            match &route {
                Ok(OwnerRoute::Local { owner }) => {
                    match held(owner.token.clone()).await {
                        Custody::Held => break,
                        Custody::Coming => {
                            if self.router.comes_as(&owner.token, read).await {
                                let retry_after_ms = OWNER_NOT_READY_RETRY_AFTER_MS;
                                return Err(PeerRuntimeError::OwnerNotReady { retry_after_ms });
                            }
                        }
                        Custody::Gone => {
                            self.router.leave(&owner.token).await;
                            if read {
                                return Err(OwnerRoutingError::NoLiveOwner(scope).into());
                            }
                        }
                    }
                    asked = std::time::Instant::now();
                    route = self.resolve_fresh(scope, Utc::now()).await;
                    continue;
                }
                Err(PeerRuntimeError::Routing(OwnerRoutingError::NoLiveOwner(_))) => {
                    self.router.unowned(scope, asked).await;
                }
                Ok(OwnerRoute::Remote { .. }) | Err(_) => {}
            }
            break;
        }
        route
    }

    /// This relay just refused a request because the session of `owner` ended.
    pub async fn left(&self, owner: &tunnel_catalog::OwnerToken) {
        self.router.leave(owner).await;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn invalidate_routes_for_test(&self, scope: OwnerScope) {
        self.router.invalidate(scope).await;
    }

    /// See [`OwnerRouter::stall`].
    #[cfg(any(test, feature = "test-support"))]
    pub async fn stall_routes(&self, full: bool) -> oneshot::Sender<()> {
        self.router.stall(full).await
    }

    /// See [`OwnerRouter::whereabouts`].
    pub async fn whereabouts(&self, scope: OwnerScope) -> crate::routing::Whereabouts {
        self.router.whereabouts(scope).await
    }

    /// A place among the requests that wait for a device on its way from one
    /// relay to another.  They hold no relay-wide permit meanwhile.
    pub fn waiting_place(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.waiting_places).try_acquire_owned().ok()
    }

    /// Answer `/readyz` not ready from here on and go on serving: this relay
    /// lets its exits go before it stops (task row M7-C266).
    pub fn begin_leaving(&self) {
        self.leaving.store(true, Ordering::Release);
    }

    pub fn track_load_readiness(&self, checks: Arc<dyn LocalReadinessCheck>) {
        self.load_checks.get_or_init(|| {
            if let Some(readiness) = &self.readiness {
                checks.track_settling(readiness);
            }
            checks
        });
    }

    fn local_checks_ready(&self) -> bool {
        self.load_checks
            .get()
            .is_none_or(|checks| checks.is_ready())
    }

    pub fn ready_for_load(&self) -> bool {
        self.reports_ready() && self.local_checks_ready()
    }

    /// Tell the other relays how many exits this one holds, or nothing.
    /// Use the readiness period at the original observation. An actor
    /// reply that crosses a withdrawal must not revive a settled sample.
    pub fn set_load(&self, load: Option<(RelayLoad, u64)>) {
        self.load
            .send_replace(load.map(|(it, period)| ((it, std::time::Instant::now()), period)));
    }

    /// What each other relay that signed membership requires said last, with
    /// nothing for one that did not answer its last health request.
    pub fn peer_loads(&self) -> Option<PeerLoads> {
        let readiness = self.readiness.as_ref()?;
        let targets = self.required_route_targets()?;
        Some(readiness.peer_loads(targets))
    }

    /// Recheck the exact signed routes and counts after waiting in the
    /// relay actor's queue and before each removal in a batch. No network
    /// or catalog work runs on the actor. A queued check owns no runtime.
    pub fn release_check(
        self: &Arc<Self>,
        observed: PeerLoads,
        sampled: std::time::Instant,
        shutdown: CancellationToken,
    ) -> ReleaseCheck {
        let runtime = Arc::downgrade(self);
        Box::new(move || {
            let Some(peer) = runtime.upgrade() else {
                return false;
            };
            !peer.client.pin_snapshot().is_empty()
                && peer.bindings.is_ready()
                && peer.required_route_targets().as_deref() == Some(observed.targets.as_slice())
                && peer.local_checks_ready()
                && peer
                    .readiness
                    .as_ref()
                    .is_some_and(|readiness| readiness.confirms_loads(&observed))
                && !peer.leaving.load(Ordering::Acquire)
                && !peer.stopping.is_cancelled()
                && !shutdown.is_cancelled()
                && sampled.elapsed() < LOOK
        })
    }

    /// Resolves once this relay stops.  A request that only waits must not
    /// hold that up.
    pub async fn stops(&self) {
        self.stopping.cancelled().await;
    }

    /// [`Self::waiting_place`] for a request whose way to the owner's relay
    /// broke.  Half of the places stay free for devices on their way.
    pub fn waiting_place_for_a_way(&self) -> Option<OwnedSemaphorePermit> {
        // Take the place before checking the reserve. Checking first lets
        // concurrent callers all observe the same final available place.
        let place = self.waiting_place()?;
        (self.waiting_places.available_permits() >= MOVE_WAITING_PLACES / 2).then_some(place)
    }

    /// Whether this relay may serve again, once that is known: true when it
    /// reaches enough peers, and false when it did not a moment ago either.
    pub async fn ready_again(&self) -> bool {
        let Some(readiness) = &self.readiness else {
            return false;
        };
        let mut changes = readiness.route_changes();
        loop {
            changes.borrow_and_update();
            if self.is_ready() {
                return true;
            }
            let waits = !self.client.pin_snapshot().is_empty()
                && self.bindings.is_ready()
                && readiness.lost_a_way_lately();
            if !waits || changes.changed().await.is_err() {
                return false;
            }
        }
    }

    /// What is known of the way to this relay, once it is not
    /// [`WayTo::LostLately`] any more.
    pub async fn way_to(&self, node_id: &str) -> WayTo {
        let Some(readiness) = &self.readiness else {
            return WayTo::Open;
        };
        let mut changes = readiness.route_changes();
        loop {
            changes.borrow_and_update();
            let way = readiness.way_to(node_id);
            // Nobody is told when time alone makes it `Lost`: a request waits
            // for less than that.
            if way != WayTo::LostLately || changes.changed().await.is_err() {
                return way;
            }
        }
    }

    /// Drop the cached route to a device, so that the next look for its owner
    /// reads the directory.
    pub async fn forget_route(&self, scope: OwnerScope) {
        self.router.invalidate(scope).await;
    }

    /// Route to the owner that the caller's own authority read returned,
    /// `since` the wall time it was started at.  The same checks and epoch
    /// fence apply as to a read made here.
    pub async fn resolve_read(
        &self,
        scope: OwnerScope,
        owner: tunnel_catalog::OwnerRead,
        since: crate::routing::AuthorityReadStart,
    ) -> Result<OwnerRoute, PeerRuntimeError> {
        let observed_at = since.now();
        let route = self
            .router
            .route_read(scope, owner.0, observed_at, None)
            .await?;
        self.bind_observed_route(scope, route, observed_at).await
    }

    /// Recheck the directory before a device attachment or a new filesystem
    /// session. A handover can supersede the ingress's cached local or remote
    /// epoch even if the cached claim has time left.
    pub async fn resolve_fresh(
        &self,
        scope: OwnerScope,
        now: DateTime<Utc>,
    ) -> Result<OwnerRoute, PeerRuntimeError> {
        let (route, observed_at) = self.router.lookup_observed(scope, now, None).await?;
        self.bind_observed_route(scope, route, observed_at).await
    }

    async fn bind_observed_route(
        &self,
        scope: OwnerScope,
        route: OwnerRoute,
        observed_at: DateTime<Utc>,
    ) -> Result<OwnerRoute, PeerRuntimeError> {
        let OwnerRoute::Remote { owner, .. } = &route else {
            return Ok(route);
        };
        let binding = self
            .bindings
            .binding(&owner.token.node_id, &owner.token.boot_id, observed_at)
            .await?;
        if binding.valid_until() <= observed_at
            || binding.node_id() != owner.token.node_id
            || binding.boot_id() != owner.token.boot_id
        {
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
        // Attach the binding to the owner just read, never to an older cached
        // generation of the same node (M7-C107).  A cached remote owner is
        // still never used without current signed trust evidence.
        self.router
            .bind_remote(scope, route, observed_at, &binding)
            .await
            .map_err(Into::into)
    }

    /// Whether this relay goes on serving while a peer does not answer.
    pub fn tolerates_unreachable(&self) -> bool {
        self.readiness
            .as_ref()
            .is_some_and(|readiness| readiness.tolerates_unreachable())
    }

    /// Open one direct, one-hop request to the selected remote owner.
    pub async fn open(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
    ) -> Result<PeerExchange, PeerRuntimeError> {
        self.open_inner(route, envelope, None, None, ForwardHints::NONE, None)
            .await
    }

    /// Open one request through the ordinary validation/readiness path while
    /// optionally holding immediately before pooled HTTP/3 admission. The
    /// barrier is a fixture-only seam; all runtime checks remain in
    /// `open_inner`.
    pub async fn open_with_admission_barrier(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        barrier: &PeerAdmissionBarrier,
        scope: PeerAdmissionScope,
        budget: Duration,
        diagnostic: Option<&PeerOpenDiagnostic>,
    ) -> Result<PeerExchange, PeerRuntimeError> {
        self.open_inner(
            route,
            envelope,
            diagnostic,
            Some((barrier, scope, budget)),
            ForwardHints::NONE,
            None,
        )
        .await
    }

    /// Open one direct request while recording bounded per-attempt progress.
    ///
    /// The observer is scoped to this call and does not alter admission,
    /// deadlines, cancellation, or transport error classification.
    /// `body_zstd` asks the owner to use BODY_ZSTD records on this stream.
    pub async fn open_with_diagnostics(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        diagnostic: &PeerOpenDiagnostic,
        body_zstd: bool,
    ) -> Result<PeerExchange, PeerRuntimeError> {
        let hints = ForwardHints {
            body_zstd,
            ..ForwardHints::NONE
        };
        self.open_forwarded_http(route, envelope, diagnostic, hints, None)
            .await
    }

    /// The same for a forwarded HTTP request, with what this relay already
    /// knows about it.
    pub async fn open_forwarded_http(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        diagnostic: &PeerOpenDiagnostic,
        hints: ForwardHints,
        dispatch: Option<&mut HttpDispatch>,
    ) -> Result<PeerExchange, PeerRuntimeError> {
        self.open_inner(route, envelope, Some(diagnostic), None, hints, dispatch)
            .await
    }

    async fn open_inner(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        diagnostic: Option<&PeerOpenDiagnostic>,
        admission_barrier: Option<(&PeerAdmissionBarrier, PeerAdmissionScope, Duration)>,
        hints: ForwardHints,
        dispatch: Option<&mut HttpDispatch>,
    ) -> Result<PeerExchange, PeerRuntimeError> {
        if let Some(diagnostic) = diagnostic {
            diagnostic.set_runtime_stage(PeerOpenDiagnosticStage::Validation);
        }
        if self.readiness.as_ref().is_some_and(|_| !self.is_ready()) {
            return Err(PeerRuntimeError::Membership(
                "peer route readiness is unavailable".to_owned(),
            ));
        }
        let OwnerRoute::Remote { owner, peer } = route else {
            return Err(PeerRuntimeError::InvalidRoute(envelope.route));
        };
        let binding = peer
            .as_ref()
            .ok_or(PeerRuntimeError::PeerIdentityMismatch)?;
        if binding.node_id() != owner.token.node_id
            || binding.boot_id() != owner.token.boot_id
            || binding.valid_until() <= Utc::now()
        {
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
        if envelope.source != self.source
            || envelope.destination.owner_token != owner.token
            || envelope.hop_budget != tunnel_cluster::envelope::REQUIRED_HOP_BUDGET
        {
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
        let destination = peer_destination(binding)?;
        if let Some((barrier, scope, budget)) = admission_barrier {
            barrier
                .wait_before_peer_admission(scope, budget)
                .await
                .map(|_| ())
                .map_err(|_| PeerRuntimeError::Closed)?;
        }
        let mut request = Request::builder()
            .method(PEER_METHOD)
            .uri(format!(
                "https://{}{route}",
                binding.server_name(),
                route = route_path(envelope.route)
            ))
            .header("content-type", "application/octet-stream")
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        hints.write(request.headers_mut());
        let readiness_target = PeerRouteTarget::from_verified_binding(binding);
        // A route the refresh pass currently excuses as absent is not
        // routable (E1-14).  Answer at once instead of spending the peer
        // handshake deadline dialling a relay that shared evidence says is
        // gone.  A reachable or pending route is dialled, and so is a
        // merely unreachable one unless unreachable peers are tolerated
        // (M7-C225); a returned peer is routable again as soon as one
        // refresh pass has probed it.
        match self
            .readiness
            .as_ref()
            .and_then(|readiness| readiness.route_refusal(&readiness_target))
        {
            Some(RouteRefusal::Gone) => {
                return Err(PeerRuntimeError::PeerAbsent {
                    retry_after_ms: ABSENT_PEER_RETRY_AFTER_MS,
                });
            }
            // It tells of the first link only, and the pool knows them all.
            Some(RouteRefusal::Full) if self.client.spreads() => {}
            Some(RouteRefusal::Full) => {
                return Err(PeerRuntimeError::Capacity {
                    retry_after_ms: MAX_STREAM_LIMIT_RETRY_AFTER_MS,
                });
            }
            None => {}
        }
        if let Some(diagnostic) = diagnostic {
            diagnostic.set_runtime_stage(PeerOpenDiagnosticStage::PoolConnect);
        }
        let link = destination.clone();
        let connection = match self.client.connect_for_request(destination).await {
            Ok(connection) => connection,
            Err(error) => {
                // A dial refused because *this* relay publishes no approved
                // peer trust evidence says nothing about the route: no packet
                // was sent and the peer was never contacted.  Recording it as
                // unreachability would drop route readiness for a condition
                // entirely local to this process, and the readiness probe
                // that would clear it again needs the same missing evidence.
                // Every other transport error did reach, or fail to reach,
                // the peer, and still marks the route.
                let says_nothing = matches!(error, PeerTransportError::PinsUnavailable)
                    || self.readiness.as_ref().is_some_and(|readiness| {
                        self.tells_full(readiness) && says_nothing_of_peer(&error, false)
                    });
                let error = match error {
                    PeerTransportError::Timeout
                    | PeerTransportError::Quic(_)
                    | PeerTransportError::H3(_) => PeerRuntimeError::NotReached(error),
                    error => error.into(),
                };
                if let Some(readiness) = &self.readiness
                    && !says_nothing
                    && !self.client.first_link_answers(&link).await
                {
                    self.withdraw_route(readiness, &readiness_target, &error)
                        .await;
                }
                return Err(error);
            }
        };
        let identity = connection.peer_identity();
        // `binding` was selected before the handshake only to obtain the
        // signed endpoint/server name and exact node/boot route.  A signed
        // membership may contain more than one currently valid SPKI during
        // certificate overlap, so the preselected pin is not an identity
        // assertion.  The completed mTLS SPKI is validated immediately below
        // by `binding_for_certificate`, which also rechecks the signed
        // endpoint and trust deadline.
        if !identity.role().is_peer() || identity.role_id() != binding.node_id() {
            let _ = connection.shutdown().await;
            let error = PeerRuntimeError::PeerIdentityMismatch;
            if let Some(readiness) = &self.readiness {
                self.withdraw_route(readiness, &readiness_target, &error)
                    .await;
            }
            return Err(error);
        }
        let observed_spki = identity.spki_sha256().to_hex();
        let fresh_binding = match self
            .bindings
            .binding_for_certificate(
                binding.node_id(),
                binding.boot_id(),
                &observed_spki,
                Utc::now(),
            )
            .await
        {
            Ok(binding) => binding,
            Err(error) => {
                let _ = connection.shutdown().await;
                return Err(error);
            }
        };
        if fresh_binding.node_id() != binding.node_id()
            || fresh_binding.boot_id() != binding.boot_id()
            || fresh_binding.spki_sha256() != observed_spki
            || fresh_binding.peer_endpoint() != binding.peer_endpoint()
            || fresh_binding.server_name() != binding.server_name()
            || fresh_binding.valid_until() <= Utc::now()
        {
            let _ = connection.shutdown().await;
            let error = PeerRuntimeError::PeerIdentityMismatch;
            if let Some(readiness) = &self.readiness {
                self.withdraw_route(readiness, &readiness_target, &error)
                    .await;
            }
            return Err(error);
        }
        // Keep the process-local membership admission attached to this
        // request.  The binding check above proves the current certificate;
        // this second edge is what lets a later signed revocation, key expiry,
        // or checkpoint expiry interrupt a stream opened on a pooled H3
        // connection.  Operation/owner/device deadlines remain independent.
        let admission_cancellation = match self
            .bindings
            .admission_cancellation(
                binding.node_id(),
                binding.boot_id(),
                &observed_spki,
                Utc::now(),
            )
            .await
        {
            Ok(cancellation) => cancellation,
            Err(error) => {
                // Do not leave a pooled connection alive when its current
                // membership admission cannot be attached to this stream.
                let _ = connection.shutdown().await;
                return Err(error);
            }
        };
        if let Some(diagnostic) = diagnostic {
            diagnostic.set_runtime_stage(PeerOpenDiagnosticStage::StreamPermitCheckout);
        }
        // Keep the already authenticated admission edge live through stream
        // checkout/setup.  A revocation racing a permit or H3 dispatch must
        // cancel this attempt before the request can be admitted; the
        // transport's own shared checkout deadline still bounds every wait.
        let stream_open = async {
            match diagnostic {
                Some(diagnostic) => {
                    connection
                        .open_with_progress(request, diagnostic.transport_progress())
                        .await
                }
                None => connection.open(request).await,
            }
        };
        let stream_result = match admission_cancellation.as_ref() {
            Some(admission_cancellation) => tokio::select! {
                biased;
                _ = admission_cancellation.cancelled() => {
                    Err(admission_cancellation_error(Some(admission_cancellation)))
                },
                result = stream_open => result.map_err(Into::into),
            },
            None => stream_open.await.map_err(Into::into),
        };
        let stream = match stream_result {
            Ok(stream) => stream,
            Err(error) => {
                // Without tolerance readiness is withdrawn for any failure.
                let full = matches!(
                    &error,
                    PeerRuntimeError::Transport(error) if says_nothing_of_peer(error, true)
                );
                if let Some(readiness) = &self.readiness
                    && !(full && self.tells_full(readiness))
                    && !self.client.first_link_answers(&link).await
                {
                    self.withdraw_route(readiness, &readiness_target, &error)
                        .await;
                }
                return Err(error);
            }
        };
        if let Some(diagnostic) = diagnostic {
            diagnostic.set_runtime_stage(PeerOpenDiagnosticStage::EnvelopeSend);
        }
        let budget = self
            .budgets
            .checkout(if self.records.is_some() {
                BudgetOf::Link(connection.incarnation())
            } else {
                BudgetOf::Destination(connection.destination().clone())
            })
            .await?;
        // A stream that raced the peer's GOAWAY may still be refused after it
        // was opened; the hook withdraws this route's readiness on that typed
        // outcome exactly as an open-time failure does above.
        let route_hook = Some(Arc::new(RouteUnreachableHook {
            readiness: self
                .readiness
                .as_ref()
                .map(|readiness| (Arc::clone(readiness), readiness_target.clone())),
            link: (self.client.clone(), link),
            liveness: self.liveness.clone(),
            owner_route: (Arc::clone(&self.router), owner.token.clone()),
        }));
        let exchange = PeerExchange::new(
            stream,
            envelope,
            budget,
            admission_cancellation,
            route_hook,
            dispatch,
        )
        .await?;
        if let Some(diagnostic) = diagnostic {
            diagnostic.set_runtime_stage(PeerOpenDiagnosticStage::Complete);
        }
        Ok(exchange)
    }

    /// Whether a request that found no room on this side leaves the route as
    /// it is: where unreachable peers are tolerated, and where there are
    /// several links, of which all can be full while the peer is well.
    fn tells_full(&self, readiness: &PeerReadiness) -> bool {
        readiness.tolerates_unreachable() || self.records.is_some()
    }

    /// The owner router this runtime resolves and caches routes through.
    #[cfg(any(test, feature = "test-support"))]
    pub fn owner_router(&self) -> &Arc<OwnerRouter<dyn Catalog>> {
        &self.router
    }

    /// Forward one bounded consumer request while recording the head and
    /// body stages on the caller's observer in addition to the open stages.
    pub async fn forward_unary_with_diagnostics(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        body: &[u8],
        diagnostic: &PeerOpenDiagnostic,
    ) -> Result<Vec<u8>, PeerRuntimeError> {
        self.forward_unary_inner(route, envelope, body, Some(diagnostic))
            .await
    }

    async fn forward_unary_inner(
        &self,
        route: &OwnerRoute,
        envelope: RequestEnvelope,
        body: &[u8],
        diagnostic: Option<&PeerOpenDiagnostic>,
    ) -> Result<Vec<u8>, PeerRuntimeError> {
        let framed_body = frame_consumer_unary_body(body)?;
        let exchange = self
            .open_inner(route, envelope, diagnostic, None, ForwardHints::NONE, None)
            .await?;
        let (mut send, mut recv) = exchange.split();
        if let Some(diagnostic) = diagnostic {
            diagnostic.mark(PeerOpenDiagnosticStage::Head);
        }
        // The body follows the envelope at once instead of waiting a round
        // trip for the owner's head.  An owner decides admission from the
        // envelope alone and reads no body before it has admitted the
        // request, so a refusal is still the typed, not-dispatched answer it
        // was.  It also ends the body's stream, so the head is read whatever
        // became of the body, and says more than that failure does.
        let sent = async {
            for chunk in framed_body.chunks(tunnel_cluster::peer_frame::MAX_CONSUMER_CHUNK_BODY) {
                send.send_message(PeerRecordKind::ConsumerChunk, chunk)
                    .await?;
            }
            send.finish().await
        }
        .await;
        recv.accept_response().await?;
        if let Some(diagnostic) = diagnostic {
            diagnostic.mark(PeerOpenDiagnosticStage::Body);
        }
        sent?;
        let mut response = ConsumerUnaryResponse::default();
        while let Some(record) = recv.recv_message().await? {
            if record.kind() != PeerRecordKind::ConsumerChunk {
                return Err(PeerRuntimeError::UnexpectedRecord(record.kind()));
            }
            response.push(record.body())?;
        }
        response.finish()
    }

    /// Parse and authenticate the first envelope on an incoming peer stream.
    ///
    /// The owner callback must still resolve the current owner and call
    /// [`RequestEnvelope::validate`] with an authoritative destination and,
    /// for consumers, a freshly validated JWT/catalog access token.
    pub async fn accept_inbound(
        &self,
        identity: TlsIdentity,
        request: Request<()>,
        stream: PeerServerStream,
    ) -> Result<InboundPeerRequest, PeerRuntimeError> {
        if request.method() != http::Method::POST || request.uri().query().is_some() {
            return Err(PeerRuntimeError::Closed);
        }
        let expected_path = request.uri().path();
        let (mut send, mut recv) = stream.split();
        let connection_budget = budget(self.records.as_ref());
        let stream_budget = connection_budget
            .open_stream()
            .map_err(PeerFrameError::from)?;
        let mut decoder = PeerRecordDecoder::new(stream_budget.clone());
        let mut unread = None;
        let envelope_record = loop {
            if unread.is_none() {
                let Some(chunk) = recv.recv_chunk().await? else {
                    return Err(PeerRuntimeError::Closed);
                };
                unread = Some(Unread::from(chunk));
            }
            let deadline = record_send_deadline(&stream_budget, None);
            if let Some(envelope) =
                decode_when_room(&mut decoder, &mut unread, deadline, None).await?
            {
                break envelope;
            }
        };
        if envelope_record.kind() != PeerRecordKind::CompleteControlText {
            return Err(PeerRuntimeError::UnexpectedRecord(envelope_record.kind()));
        }
        if envelope_record.body_len() > MAX_ENVELOPE_RECORD {
            return Err(PeerRuntimeError::Closed);
        }
        let envelope = decode_envelope(envelope_record.body())?;
        if route_path(envelope.route) != expected_path {
            return Err(PeerRuntimeError::InvalidRoute(envelope.route));
        }
        if !identity.role().is_peer() || identity.role_id() != envelope.source.node_id {
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
        let observed_spki = identity.spki_sha256().to_hex();
        let binding = match self
            .bindings
            .binding_for_certificate(
                &envelope.source.node_id,
                &envelope.source.boot_id,
                &observed_spki,
                Utc::now(),
            )
            .await
        {
            Ok(binding) => binding,
            Err(error) => {
                send.cancel();
                recv.cancel();
                return Err(error);
            }
        };
        if binding.node_id() != identity.role_id()
            || binding.boot_id() != envelope.source.boot_id
            || binding.spki_sha256() != observed_spki
            || binding.valid_until() <= Utc::now()
        {
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
        // Admission is deliberately acquired after the envelope and mTLS
        // identity have been matched.  It is a cancellation edge for this
        // forwarded stream, not a replacement for the independent owner,
        // authorization, or certificate-expiry checks in the handler.
        let admission_cancellation = match self
            .bindings
            .admission_cancellation(
                &envelope.source.node_id,
                &envelope.source.boot_id,
                &observed_spki,
                Utc::now(),
            )
            .await
        {
            Ok(cancellation) => cancellation,
            Err(error) => {
                send.cancel();
                recv.cancel();
                return Err(error);
            }
        };
        Ok(InboundPeerRequest {
            identity,
            request,
            envelope,
            binding,
            send,
            recv,
            decoder,
            unread,
            admission_cancellation,
            _connection_budget: connection_budget,
            _envelope_record: envelope_record,
        })
    }

    /// Return the private HTTP/3 path for a typed route.
    #[must_use]
    pub const fn path(route: InternalRoute) -> &'static str {
        route_path(route)
    }
}

/// Withdraws a selected route's readiness when a request on it observes the
/// peer's typed graceful-close outcome after the stream was already opened.
///
/// `open_inner` withdraws readiness for open-time failures itself; a stream
/// that raced the peer's GOAWAY can still be refused with `H3_REQUEST_REJECTED`
/// at the envelope-send or response boundary, and that peer is equally not a
/// viable route until it is re-probed.  The hook carries only the bounded route
/// target already validated for this request.
pub struct RouteUnreachableHook {
    readiness: Option<(Arc<PeerReadiness>, PeerRouteTarget)>,
    /// The peer, and who knows whether its first link answers.
    link: (PeerClient, PeerDestination),
    liveness: Option<Arc<RelayLiveness>>,
    /// The owner route cache this exchange was resolved through and the
    /// owner it named (task row M7-C110).
    owner_route: (Arc<OwnerRouter<dyn Catalog>>, tunnel_catalog::OwnerToken),
}

impl RouteUnreachableHook {
    async fn observe(&self, error: &PeerRuntimeError) {
        if let Some((readiness, target)) = self.readiness.as_ref()
            && matches!(
                error,
                PeerRuntimeError::Transport(
                    PeerTransportError::GoAway | PeerTransportError::Silent
                )
            )
            && !self.link.0.first_link_answers(&self.link.1).await
        {
            withdraw_failed_route(readiness, self.liveness.as_ref(), target, error).await;
        }
    }

    fn invalidate_owner_route(&self) {
        let (router, owner) = &self.owner_route;
        router.offer_leave(owner);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn observe_for_test(&self, error: &PeerRuntimeError) {
        self.observe(error).await;
    }
}

async fn observe_route_error(hook: Option<&Arc<RouteUnreachableHook>>, error: &PeerRuntimeError) {
    if let Some(hook) = hook {
        hook.observe(error).await;
    }
}

/// A live direct peer request after the initial envelope has been sent.
pub struct PeerExchange {
    send: PeerClientSend,
    recv: PeerClientRecv,
    budget: StreamBudget,
    admission_cancellation: Option<CancellationToken>,
    admission_context: Option<PeerAdmissionCancellation>,
    route_hook: Option<Arc<RouteUnreachableHook>>,
}

impl PeerExchange {
    #[cfg(any(test, feature = "test-support"))]
    pub fn route_hook_for_test(&self) -> Option<Arc<RouteUnreachableHook>> {
        self.route_hook.clone()
    }
    async fn new(
        stream: PeerClientStream,
        envelope: RequestEnvelope,
        connection_budget: ConnectionBudget,
        admission_context: Option<PeerAdmissionCancellation>,
        route_hook: Option<Arc<RouteUnreachableHook>>,
        dispatch: Option<&mut HttpDispatch>,
    ) -> Result<Self, PeerRuntimeError> {
        let (mut send, recv) = stream.split();
        // No room for the envelope is no room for the request: nothing of it
        // has been sent, and the caller hears that.
        let full = |_| PeerRuntimeError::Transport(PeerTransportError::Capacity);
        let budget = connection_budget.open_stream().map_err(full)?;
        let admission_cancellation = admission_context
            .as_ref()
            .map(PeerAdmissionCancellation::token);
        let bytes = envelope.encode()?;
        if bytes.len() > MAX_ENVELOPE_RECORD {
            return Err(PeerRuntimeError::Envelope(
                tunnel_cluster::envelope::EnvelopeError::MessageTooLarge {
                    length: bytes.len(),
                    maximum: MAX_ENVELOPE_RECORD,
                },
            ));
        }
        let deadline = record_send_deadline(&budget, admission_context.as_ref());
        let record = match encode_when_room(
            &budget,
            PeerRecordKind::CompleteControlText,
            &[&bytes],
            deadline,
            admission_context.as_ref(),
        )
        .await
        {
            Err(PeerRuntimeError::Frame(PeerFrameError::Resource(error))) => {
                return Err(full(error));
            }
            Err(PeerRuntimeError::Transport(PeerTransportError::Timeout)) => {
                return Err(PeerRuntimeError::Transport(PeerTransportError::Capacity));
            }
            encoded => encoded?,
        };
        // An HTTP/3 request head alone cannot reach the owner callback.
        // A partial envelope write, on the other hand, is ambiguous.
        if let Some(progress) = dispatch {
            *progress = HttpDispatch::Submitted;
        }
        if let Err(error) =
            send_record(&mut send, &record, deadline, admission_context.as_ref()).await
        {
            observe_route_error(route_hook.as_ref(), &error).await;
            return Err(error);
        }
        Ok(Self {
            send,
            recv,
            budget,
            admission_cancellation,
            admission_context,
            route_hook,
        })
    }

    /// Split request sending and response receiving for concurrent WebSocket
    /// pumps.  Both halves retain the same bounded stream budget.
    #[must_use]
    pub fn split(self) -> (PeerExchangeSend, PeerExchangeRecv) {
        let Self {
            send,
            recv,
            budget,
            admission_cancellation,
            admission_context,
            route_hook,
        } = self;
        (
            PeerExchangeSend {
                send,
                budget: budget.clone(),
                admission_context: admission_context.clone(),
                route_hook: route_hook.clone(),
            },
            PeerExchangeRecv {
                recv,
                decoder: PeerRecordDecoder::new(budget.clone()),
                unread: None,
                response: ResponsePhase::AwaitingHead,
                budget,
                admission_cancellation,
                admission_context,
                route_hook,
            },
        )
    }

    /// Cancel both directions of this request.
    pub fn cancel(&mut self) {
        self.send.cancel();
        self.recv.cancel();
    }
}

/// Request half of a live peer exchange.
pub struct PeerExchangeSend {
    send: PeerClientSend,
    budget: StreamBudget,
    admission_context: Option<PeerAdmissionCancellation>,
    route_hook: Option<Arc<RouteUnreachableHook>>,
}

impl PeerExchangeSend {
    /// Forward one complete WebSocket message while retaining its charge
    /// through the transport send.
    pub async fn send_message(
        &mut self,
        kind: PeerRecordKind,
        body: &[u8],
    ) -> Result<(), PeerRuntimeError> {
        self.send_parts(kind, &[body]).await
    }

    /// [`Self::send_message`] for a body the caller holds in pieces.
    pub async fn send_parts(
        &mut self,
        kind: PeerRecordKind,
        parts: &[&[u8]],
    ) -> Result<(), PeerRuntimeError> {
        let admission = self.admission_context.as_ref();
        let deadline = record_send_deadline(&self.budget, admission);
        let encoded = encode_when_room(&self.budget, kind, parts, deadline, admission).await;
        let result = match encoded {
            Ok(record) => send_record(&mut self.send, &record, deadline, admission).await,
            Err(error) => Err(error),
        };
        if send_failure_cancels_stream(&result) {
            self.send.cancel();
        }
        if let Err(error) = &result {
            observe_route_error(self.route_hook.as_ref(), error).await;
        }
        result
    }

    /// Finish the request direction.
    pub async fn finish(&mut self) -> Result<(), PeerRuntimeError> {
        let result = finish_client_send(&mut self.send, self.admission_context.as_ref()).await;
        if let Err(error) = &result {
            observe_route_error(self.route_hook.as_ref(), error).await;
        }
        result
    }

    /// Cancel the request direction.
    pub fn cancel(&mut self) {
        self.send.cancel();
    }
}

/// Where the response half of an exchange is: records are read only after
/// the owner's response head was accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponsePhase {
    /// The owner's response head has not been accepted.
    AwaitingHead,
    /// A successful head was accepted; body records follow.
    Body,
}

impl ResponsePhase {
    /// The only transition: a successful response head was accepted.  A
    /// refused head leaves the phase where it was.
    const fn head_accepted(self) -> Self {
        match self {
            Self::AwaitingHead | Self::Body => Self::Body,
        }
    }
}

/// Response half of a live peer exchange.
pub struct PeerExchangeRecv {
    recv: PeerClientRecv,
    decoder: PeerRecordDecoder,
    unread: Option<Unread>,
    response: ResponsePhase,
    budget: StreamBudget,
    admission_cancellation: Option<CancellationToken>,
    admission_context: Option<PeerAdmissionCancellation>,
    route_hook: Option<Arc<RouteUnreachableHook>>,
}

impl PeerExchangeRecv {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_test(
        recv: PeerClientRecv,
        budget: StreamBudget,
        admission_context: Option<PeerAdmissionCancellation>,
    ) -> Self {
        Self {
            recv,
            decoder: PeerRecordDecoder::new(budget.clone()),
            unread: None,
            response: ResponsePhase::Body,
            budget,
            admission_cancellation: admission_context
                .as_ref()
                .map(PeerAdmissionCancellation::token),
            admission_context,
            route_hook: None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn budget_for_test(&self) -> StreamBudget {
        self.budget.clone()
    }

    /// Check the same peer trust edge as the receive path after a public
    /// admission paused for an authority read.
    pub fn admission_lost(&self) -> bool {
        self.admission_context
            .as_ref()
            .is_some_and(peer_admission_lost)
            || self
                .admission_cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
    }

    /// Configured peer idle bound.  A caller whose loop has other wakeups
    /// keeps one absolute deadline from it with [`Self::recv_message_until`]:
    /// [`Self::recv_message`] restarts the bound on every call.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.recv.idle_timeout()
    }

    /// Accept the owner's response headers before reading records.
    pub async fn accept_response(&mut self) -> Result<Response<()>, PeerRuntimeError> {
        let mut response =
            match recv_client_response(&mut self.recv, self.admission_context.as_ref()).await {
                Ok(response) => response,
                Err(error) => {
                    observe_route_error(self.route_hook.as_ref(), &error).await;
                    return Err(error);
                }
            };
        take_exit_load(&mut response);
        if !response.status().is_success() {
            if let Some(retry_after_ms) = owner_not_ready_retry_after(&response) {
                return Err(PeerRuntimeError::OwnerNotReady { retry_after_ms });
            }
            if let Some(retry_after_ms) = rotation_freeze_retry_after(&response) {
                return Err(PeerRuntimeError::RotationFreeze { retry_after_ms });
            }
            if let Some(retry_after_ms) = stream_limit_retry_after(&response) {
                return Err(PeerRuntimeError::Capacity { retry_after_ms });
            }
            if let Some(retry_after_ms) = owner_changed_retry_after(&response) {
                // The route this ingress cached named an owner the peer no
                // longer is; drop it so the consumer's retry reads afresh.
                if let Some(hook) = self.route_hook.as_ref() {
                    hook.invalidate_owner_route();
                }
                return Err(PeerRuntimeError::OwnerChanged { retry_after_ms });
            }
            return Err(PeerRuntimeError::RemoteStatus(response.status()));
        }
        self.response = self.response.head_accepted();
        Ok(response)
    }

    /// Receive one complete peer record, preserving WebSocket message
    /// boundaries across arbitrary HTTP/3 body chunking, under the transport
    /// idle timeout.
    pub async fn recv_message(&mut self) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        self.recv_message_with(None).await
    }

    /// Receive one complete peer record under the caller's absolute deadline
    /// instead of the transport idle timeout.
    ///
    /// The ingress mirror of [`InboundPeerRecv::recv_message_until`]: a
    /// saturated-but-healthy owner is legitimately silent while this
    /// response is queued, so only resets, cancellation, response end and
    /// malformed records end the read early, and the caller's own bound (the
    /// consumer's absolute authorization deadline) applies otherwise.
    pub async fn recv_message_until(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        self.recv_message_with(Some(deadline)).await
    }

    async fn recv_message_with(
        &mut self,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        if self
            .admission_cancellation
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
        {
            self.recv.cancel();
            return Err(admission_cancellation_error(
                self.admission_context.as_ref(),
            ));
        }
        match self.response {
            ResponsePhase::AwaitingHead => {
                self.accept_response().await?;
            }
            ResponsePhase::Body => {}
        }
        loop {
            if self.unread.is_some() {
                let deadline =
                    deadline.unwrap_or_else(|| TokioInstant::now() + self.recv.idle_timeout());
                let admission = self.admission_context.as_ref();
                let decoded =
                    decode_when_room(&mut self.decoder, &mut self.unread, deadline, admission);
                let Some(record) = decoded.await? else {
                    continue;
                };
                if self
                    .admission_cancellation
                    .as_ref()
                    .is_some_and(|token| token.is_cancelled())
                {
                    self.recv.cancel();
                    return Err(admission_cancellation_error(
                        self.admission_context.as_ref(),
                    ));
                }
                return Ok(Some(record));
            }
            let chunk =
                match recv_client_chunk(&mut self.recv, self.admission_context.as_ref(), deadline)
                    .await
                {
                    Ok(chunk) => chunk,
                    Err(error) => {
                        observe_route_error(self.route_hook.as_ref(), &error).await;
                        return Err(error);
                    }
                };
            let Some(chunk) = chunk else {
                self.decoder.finish()?;
                return classify_clean_peer_eof(self.admission_context.as_ref());
            };
            self.unread = Some(chunk.into());
        }
    }

    /// Cancel the response direction.
    pub fn cancel(&mut self) {
        self.recv.cancel();
    }

    /// Return bounded diagnostics for this exchange.
    #[must_use]
    pub fn reserved_bytes(&self) -> usize {
        self.budget.reserved_bytes()
    }
}

/// An incoming peer request after its source mTLS identity, signed binding,
/// route path, and first charged envelope record have been checked.
pub struct InboundPeerRequest {
    identity: TlsIdentity,
    request: Request<()>,
    envelope: RequestEnvelope,
    binding: VerifiedPeerBinding,
    send: PeerServerSend,
    recv: PeerServerRecv,
    decoder: PeerRecordDecoder,
    unread: Option<Unread>,
    admission_cancellation: Option<PeerAdmissionCancellation>,
    _connection_budget: ConnectionBudget,
    _envelope_record: PeerRecord,
}

impl InboundPeerRequest {
    pub fn admission_cancellation_context(&self) -> Option<PeerAdmissionCancellation> {
        self.admission_cancellation.clone()
    }

    /// Return the authenticated peer certificate metadata.
    #[must_use]
    pub fn identity(&self) -> &TlsIdentity {
        &self.identity
    }

    /// Return the verified signed membership binding.
    #[must_use]
    pub fn binding(&self) -> &VerifiedPeerBinding {
        &self.binding
    }

    /// Return the decoded request envelope.  The owner must still revalidate
    /// its destination, grant, and consumer JWT before dispatch.
    #[must_use]
    pub fn envelope(&self) -> &RequestEnvelope {
        &self.envelope
    }

    /// Return the request URI checked against the typed envelope route.
    #[must_use]
    pub fn request(&self) -> &Request<()> {
        &self.request
    }

    /// Reject a request whose authenticated owner is present but has not yet
    /// completed its data-carrier/owner-fence admission.  The request body is
    /// cancelled before response headers are sent, so the peer cannot submit
    /// application bytes before the owner becomes ready.  The response uses
    /// private authenticated headers rather than a body because the caller
    /// has not entered the owner stream yet.
    pub async fn reject_owner_not_ready(self) -> Result<(), PeerRuntimeError> {
        self.reject_retryable_admission(PEER_ADMISSION_OWNER_NOT_READY)
            .await
    }

    /// Reject a request the owner held across a scheduled data-rotation
    /// freeze once the freeze outlasted the bounded hold, or when the hold was
    /// full (task row M3-15).  Same shape as
    /// [`Self::reject_owner_not_ready`], with its own marker, so the ingress
    /// answers the consumer with the distinct scheduled-freeze reason.
    pub async fn reject_rotation_freeze(self) -> Result<(), PeerRuntimeError> {
        self.reject_retryable_admission(PEER_ADMISSION_ROTATION_FREEZE)
            .await
    }

    /// Reject a request whose envelope names an owner token this relay does
    /// not hold (task row M7-C110).  Answered on the request's own stream,
    /// before any body is read, so the refusal costs one stream: returning
    /// without response headers finishes the stream bare, and the ingress's
    /// HTTP/3 client raises that as a connection error that takes down every
    /// other request multiplexed on the same peer connection.
    pub async fn reject_owner_changed(self) -> Result<(), PeerRuntimeError> {
        self.reject_retryable_admission(PEER_ADMISSION_OWNER_CHANGED)
            .await
    }

    /// Refuse a request on its own merits before any body is read (task row
    /// M7-C110): an invalid envelope, a failed consumer authentication, an
    /// inactive device credential.  Answered with response headers and a
    /// finished stream, so the refusal costs one stream rather than the
    /// whole multiplexed peer connection.  Nothing was dispatched.
    pub async fn reject_refused(self, status: StatusCode) -> Result<(), PeerRuntimeError> {
        let (mut send, mut recv) = self.split();
        recv.cancel();
        let response = Response::builder()
            .status(status)
            .header("content-type", "application/octet-stream")
            .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        send.respond_with_headers(response).await?;
        send.finish().await
    }

    async fn reject_retryable_admission(self, marker: &str) -> Result<(), PeerRuntimeError> {
        let (mut send, mut recv) = self.split();
        recv.cancel();
        let response = Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header("content-type", "application/octet-stream")
            .header(PEER_ADMISSION_HEADER, marker)
            .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
            .header(PEER_RETRYABLE_HEADER, "true")
            .header(
                PEER_RETRY_AFTER_MS_HEADER,
                OWNER_NOT_READY_RETRY_AFTER_MS.to_string(),
            )
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        send.respond_with_headers(response).await?;
        send.finish().await
    }

    /// Reject a consumer stream before body admission because the owner's
    /// bounded logical stream limit is full.  The exact authenticated marker
    /// lets the ingress return HTTP 429 without treating an arbitrary
    /// transport failure as a retryable capacity result.
    pub async fn reject_stream_limit(self) -> Result<(), PeerRuntimeError> {
        let (mut send, mut recv) = self.split();
        recv.cancel();
        let response = Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("content-type", "application/octet-stream")
            .header(PEER_ADMISSION_HEADER, PEER_ADMISSION_CAPACITY)
            .header(PEER_ERROR_CODE_HEADER, "STREAM_LIMIT")
            .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
            .header(PEER_RETRYABLE_HEADER, "true")
            .header(
                PEER_RETRY_AFTER_MS_HEADER,
                STREAM_LIMIT_RETRY_AFTER_MS.to_string(),
            )
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        send.respond_with_headers(response).await?;
        send.finish().await
    }

    /// Split the incoming request into concurrent owner send/receive halves.
    #[must_use]
    pub fn split(self) -> (InboundPeerSend, InboundPeerRecv) {
        let Self {
            identity,
            request,
            envelope,
            binding,
            send,
            recv,
            decoder,
            unread,
            admission_cancellation,
            _connection_budget,
            _envelope_record,
        } = self;
        let admission_token = admission_cancellation
            .as_ref()
            .map(PeerAdmissionCancellation::token);
        let admission_context = admission_cancellation.clone();
        (
            InboundPeerSend {
                send,
                budget: decoder.stream_budget().clone(),
                admission_context: admission_context.clone(),
            },
            InboundPeerRecv {
                identity,
                request,
                envelope,
                binding,
                recv,
                decoder,
                unread,
                admission_cancellation: admission_token,
                admission_context,
                _connection_budget,
                _envelope_record,
            },
        )
    }
}

/// What the other relay said about BODY_ZSTD records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerBodyZstd {
    Absent,
    V1,
    /// Repeated, or not a value this relay knows. It counts as absent.
    Unexpected,
}

impl PeerBodyZstd {
    pub fn read(headers: &http::HeaderMap) -> Self {
        let mut values = headers.get_all(PEER_BODY_ZSTD_HEADER).iter();
        match (values.next(), values.next()) {
            (None, _) => Self::Absent,
            (Some(value), None) if value == PEER_BODY_ZSTD_V1 => Self::V1,
            _ => Self::Unexpected,
        }
    }
}

/// Take what an owner says of its exit off the head that answers a forwarded
/// call, and keep it beside the head as a [`Told`].  Only the relays' own link
/// carries that head: the caller's and the exit's headers travel as records
/// behind it.  An older owner says nothing, and anything but one pair of
/// plain numbers counts as nothing.
fn take_exit_load(response: &mut Response<()>) {
    let told = {
        let mut values = response.headers().get_all(PEER_EXIT_LOAD_HEADER).iter();
        match (values.next(), values.next()) {
            (Some(value), None) => value.to_str().ok().and_then(Told::read),
            _ => None,
        }
    };
    response.headers_mut().remove(PEER_EXIT_LOAD_HEADER);
    if let Some(told) = told {
        response.extensions_mut().insert(told);
    }
}

/// What an ingress relay tells the owner about a forwarded HTTP request.
/// Every part is optional, and an older owner ignores each of them.
#[derive(Clone, Copy, Debug)]
pub struct ForwardHints {
    /// The ingress can handle BODY_ZSTD records on this stream.
    pub body_zstd: bool,
    pub opening: HttpOpening,
    /// The ingress can open this call once more.
    pub reopens: bool,
}

impl ForwardHints {
    /// For a request that is not a forwarded HTTP one.
    pub const NONE: Self = Self {
        body_zstd: false,
        opening: HttpOpening::Ordinary,
        reopens: false,
    };

    fn write(self, headers: &mut http::HeaderMap) {
        if self.body_zstd {
            set_body_zstd(headers);
        }
        if let Some(value) = self
            .opening
            .peer_value()
            .and_then(|value| http::HeaderValue::try_from(value).ok())
        {
            headers.insert(PEER_HTTP_OPENING_HEADER, value);
        }
        if self.reopens {
            headers.insert(
                PEER_HTTP_REOPEN_HEADER,
                http::HeaderValue::from_static(PEER_HTTP_REOPEN_V1),
            );
        }
    }

    /// Whether the ingress said that it can open this call once more.
    pub fn reopens(headers: &http::HeaderMap) -> bool {
        let mut values = headers.get_all(PEER_HTTP_REOPEN_HEADER).iter();
        matches!((values.next(), values.next()), (Some(value), None) if value == PEER_HTTP_REOPEN_V1)
    }

    /// The opening counts only once. Repeated or unknown, it is ordinary.
    pub fn opening(headers: &http::HeaderMap) -> HttpOpening {
        let mut values = headers.get_all(PEER_HTTP_OPENING_HEADER).iter();
        match (values.next(), values.next()) {
            (Some(value), None) => value
                .to_str()
                .map_or(HttpOpening::Ordinary, HttpOpening::from_peer_value),
            _ => HttpOpening::Ordinary,
        }
    }
}

fn set_body_zstd(headers: &mut http::HeaderMap) {
    headers.insert(
        PEER_BODY_ZSTD_HEADER,
        http::HeaderValue::from_static(PEER_BODY_ZSTD_V1),
    );
}

/// Owner response half for an incoming peer request.
pub struct InboundPeerSend {
    send: PeerServerSend,
    budget: StreamBudget,
    admission_context: Option<PeerAdmissionCancellation>,
}

impl InboundPeerSend {
    pub async fn respond_with_headers(
        &mut self,
        response: Response<()>,
    ) -> Result<(), PeerRuntimeError> {
        send_server_response(&mut self.send, response, self.admission_context.as_ref()).await
    }

    /// Accept a forwarded HTTP stream, telling the ingress whether it uses
    /// BODY_ZSTD records.
    pub async fn accept_http_stream(
        &mut self,
        body_zstd: bool,
        exit: Option<Told>,
    ) -> Result<(), PeerRuntimeError> {
        let mut response = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/octet-stream")
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        if body_zstd {
            set_body_zstd(response.headers_mut());
        }
        if let Some(value) = exit.and_then(|told| told.to_string().try_into().ok()) {
            response.headers_mut().insert(PEER_EXIT_LOAD_HEADER, value);
        }
        self.respond_with_headers(response).await
    }

    /// Send response headers exactly once.
    pub async fn respond(&mut self, status: StatusCode) -> Result<(), PeerRuntimeError> {
        let response = Response::builder()
            .status(status)
            .header("content-type", "application/octet-stream")
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        self.respond_with_headers(response).await
    }

    /// Send one complete response WebSocket message.
    pub async fn send_message(
        &mut self,
        kind: PeerRecordKind,
        body: &[u8],
    ) -> Result<(), PeerRuntimeError> {
        self.send_parts(kind, &[body]).await
    }

    /// [`Self::send_message`] for a body the caller holds in pieces.
    pub async fn send_parts(
        &mut self,
        kind: PeerRecordKind,
        parts: &[&[u8]],
    ) -> Result<(), PeerRuntimeError> {
        let admission = self.admission_context.as_ref();
        let deadline = record_send_deadline(&self.budget, admission);
        let encoded = encode_when_room(&self.budget, kind, parts, deadline, admission).await;
        let result = match encoded {
            Ok(record) => {
                send_server_chunks(&mut self.send, record.wire(), deadline, admission).await
            }
            Err(error) => Err(error),
        };
        if send_failure_cancels_stream(&result) {
            self.send.cancel();
        }
        result
    }

    /// Finish the response body.
    pub async fn finish(&mut self) -> Result<(), PeerRuntimeError> {
        finish_server_send(&mut self.send, self.admission_context.as_ref()).await
    }

    /// Cancel the response direction.
    pub fn cancel(&mut self) {
        self.send.cancel();
    }
}

/// Owner receive half for an incoming peer request.
pub struct InboundPeerRecv {
    identity: TlsIdentity,
    request: Request<()>,
    envelope: RequestEnvelope,
    binding: VerifiedPeerBinding,
    recv: PeerServerRecv,
    decoder: PeerRecordDecoder,
    unread: Option<Unread>,
    admission_cancellation: Option<CancellationToken>,
    admission_context: Option<PeerAdmissionCancellation>,
    _connection_budget: ConnectionBudget,
    _envelope_record: PeerRecord,
}

impl InboundPeerRecv {
    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::too_many_arguments)]
    pub fn new_for_test(
        identity: TlsIdentity,
        request: Request<()>,
        envelope: RequestEnvelope,
        binding: VerifiedPeerBinding,
        recv: PeerServerRecv,
        budget: StreamBudget,
        admission_context: Option<PeerAdmissionCancellation>,
        connection_budget: ConnectionBudget,
        envelope_record: PeerRecord,
    ) -> Self {
        Self {
            identity,
            request,
            envelope,
            binding,
            recv,
            decoder: PeerRecordDecoder::new(budget),
            unread: None,
            admission_cancellation: admission_context
                .as_ref()
                .map(PeerAdmissionCancellation::token),
            admission_context,
            _connection_budget: connection_budget,
            _envelope_record: envelope_record,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn decoder_budget_for_test(&self) -> StreamBudget {
        self.decoder.stream_budget().clone()
    }
    /// Configured peer idle bound. Control heartbeats use a shorter cadence
    /// while retaining this bound for a peer that stops sending anything.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.recv.idle_timeout()
    }

    /// Return the peer identity for owner-side diagnostics.
    #[must_use]
    pub fn identity(&self) -> &TlsIdentity {
        &self.identity
    }

    /// Return the verified source membership binding.
    #[must_use]
    pub fn binding(&self) -> &VerifiedPeerBinding {
        &self.binding
    }

    /// Return the validated route envelope.
    #[must_use]
    pub fn envelope(&self) -> &RequestEnvelope {
        &self.envelope
    }

    /// Return the authenticated HTTP/3 request metadata.
    #[must_use]
    pub fn request(&self) -> &Request<()> {
        &self.request
    }

    /// Receive one complete peer record under the transport idle timeout.
    pub async fn recv_message(&mut self) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        self.recv_message_with(None).await
    }

    /// Receive one complete peer record under the caller's absolute deadline
    /// instead of the transport idle timeout.
    ///
    /// Used while this side's response is parked: the peer is legitimately
    /// silent until it is answered, so only resets, cancellation, request end
    /// and malformed records end the read early, and the caller's own bound
    /// (the consumer's absolute authorization deadline) applies otherwise.
    pub async fn recv_message_until(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        self.recv_message_with(Some(deadline)).await
    }

    async fn recv_message_with(
        &mut self,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        if self
            .admission_cancellation
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
        {
            self.recv.cancel();
            return Err(admission_cancellation_error(
                self.admission_context.as_ref(),
            ));
        }
        loop {
            if self.unread.is_some() {
                let deadline =
                    deadline.unwrap_or_else(|| TokioInstant::now() + self.recv.idle_timeout());
                let admission = self.admission_context.as_ref();
                let decoded =
                    decode_when_room(&mut self.decoder, &mut self.unread, deadline, admission);
                let Some(record) = decoded.await? else {
                    continue;
                };
                if self
                    .admission_cancellation
                    .as_ref()
                    .is_some_and(|token| token.is_cancelled())
                {
                    self.recv.cancel();
                    return Err(admission_cancellation_error(
                        self.admission_context.as_ref(),
                    ));
                }
                return Ok(Some(record));
            }
            let Some(chunk) =
                recv_server_chunk(&mut self.recv, self.admission_context.as_ref(), deadline)
                    .await?
            else {
                self.decoder.finish()?;
                return classify_clean_peer_eof(self.admission_context.as_ref());
            };
            self.unread = Some(chunk.into());
        }
    }

    /// Cancel the request direction.
    pub fn cancel(&mut self) {
        self.recv.cancel();
    }
}

/// Create the absolute deadline for one peer record send.
///
/// The deadline comes from the record's own stream budget and is created once,
/// before the first physical write, rather than as a fresh relative timer per
/// physical write.  When the admission carries its own signed trust boundary
/// the earlier instant wins, so a send can never outlive the authorization it
/// was admitted under.  EC-029 requires exactly this: every physical write of
/// a peer record is bounded by an instant fixed before the record started.
fn record_send_deadline(
    budget: &StreamBudget,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> TokioInstant {
    let deadline = TokioInstant::now() + budget.record_send_budget();
    match admission_cancellation.and_then(PeerAdmissionCancellation::expires_at) {
        Some(expires_at) => deadline.min(TokioInstant::from_std(expires_at)),
        None => deadline,
    }
}

/// Whether a send outcome must cancel the stream before it is reported.
///
/// A bounded send that elapsed leaves a peer that is not reading: the stream
/// is reset so the owning pump terminates and can be joined, instead of being
/// left half open for the connection idle timeout to collect.
fn send_failure_cancels_stream(result: &Result<(), PeerRuntimeError>) -> bool {
    matches!(
        result,
        Err(PeerRuntimeError::Closed
            | PeerRuntimeError::MembershipExpired
            | PeerRuntimeError::Transport(PeerTransportError::Timeout))
    )
}

async fn send_record(
    send: &mut PeerClientSend,
    record: &EncodedRecord,
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    send_client_chunks(send, record.wire(), deadline, admission_cancellation).await
}

/// Encode one record as soon as its budgets have room for it, until the
/// deadline of its send.  Nothing of it has been sent when this fails.
async fn encode_when_room(
    budget: &StreamBudget,
    kind: PeerRecordKind,
    parts: &[&[u8]],
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<EncodedRecord, PeerRuntimeError> {
    let encoded = budget.when_there_is_room(|| budget.encode_parts(kind, parts));
    within_admission(encoded, deadline, admission_cancellation).await
}

/// `waiting` for room in the record budgets, until `deadline` or the end of
/// the admission.
async fn within_admission<T>(
    waiting: impl Future<Output = Result<T, PeerFrameError>>,
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<T, PeerRuntimeError> {
    let cancelled = async {
        match admission_cancellation {
            Some(admission) => admission.cancelled().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        // First, so that room there is needs no timer.
        done = waiting => done.map_err(Into::into),
        _ = cancelled => Err(admission_cancellation_error(admission_cancellation)),
        () = tokio::time::sleep_until(deadline) => {
            Err(PeerRuntimeError::Transport(PeerTransportError::Timeout))
        }
    }
}

/// A received chunk and how much of it is decoded.
struct Unread {
    chunk: PeerBodyChunk,
    decoded: usize,
}

impl From<PeerBodyChunk> for Unread {
    fn from(chunk: PeerBodyChunk) -> Self {
        Self { chunk, decoded: 0 }
    }
}

/// Decode the next record of `unread`, or what there is of it, with a wait for
/// room in the record budgets.  A caller that drops this wait can come back: what isn't decoded
/// stays in `unread`.
async fn decode_when_room(
    decoder: &mut PeerRecordDecoder,
    unread: &mut Option<Unread>,
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<Option<PeerRecord>, PeerRuntimeError> {
    let Some(Unread { chunk, decoded }) = unread else {
        return Ok(None);
    };
    let rest = &chunk.as_bytes()[*decoded..];
    let part = decoder.first_record(rest);
    let budget = decoder.stream_budget().clone();
    let decoding = budget.when_there_is_room(|| decoder.push(&rest[..part]));
    let mut records = within_admission(decoding, deadline, admission_cancellation).await?;
    *decoded += part;
    if part == rest.len() {
        *unread = None;
    }
    debug_assert!(records.len() <= 1);
    Ok(records.pop())
}

async fn send_client_chunks(
    send: &mut PeerClientSend,
    bytes: Bytes,
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    let result = if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            send.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = send.send_body_until(PeerSendBody::Owned(bytes), deadline) => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        }
    } else {
        // The absolute deadline is the only bound on this branch, so it must
        // not be omitted: there is no admission token to cancel the write.
        send.send_body_until(PeerSendBody::Owned(bytes), deadline)
            .await
            .map_err(Into::into)
    };
    if send_failure_cancels_stream(&result) {
        send.cancel();
    }
    result
}

async fn send_server_chunks(
    send: &mut PeerServerSend,
    bytes: Bytes,
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    let result = if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            send.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = send.send_body_until(PeerSendBody::Owned(bytes), deadline) => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        }
    } else {
        // See `send_client_chunks`: the absolute deadline is the only bound
        // when no admission context exists for this stream.
        send.send_body_until(PeerSendBody::Owned(bytes), deadline)
            .await
            .map_err(Into::into)
    };
    if send_failure_cancels_stream(&result) {
        send.cancel();
    }
    result
}

async fn finish_client_send(
    send: &mut PeerClientSend,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            send.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = send.finish() => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            send.cancel();
        }
        result
    } else {
        send.finish().await.map_err(Into::into)
    }
}

async fn finish_server_send(
    send: &mut PeerServerSend,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            send.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = send.finish() => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            send.cancel();
        }
        result
    } else {
        send.finish().await.map_err(Into::into)
    }
}

async fn send_server_response(
    send: &mut PeerServerSend,
    response: Response<()>,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            send.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = send.send_response(response) => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            send.cancel();
        }
        result
    } else {
        send.send_response(response).await.map_err(Into::into)
    }
}

async fn recv_client_response(
    recv: &mut PeerClientRecv,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<Response<()>, PeerRuntimeError> {
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            recv.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = recv.recv_response() => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            recv.cancel();
        }
        result
    } else {
        recv.recv_response().await.map_err(Into::into)
    }
}

/// Receive one response body chunk.  `deadline` replaces the transport idle
/// timeout when the caller's own absolute bound applies (an ingress waiting
/// on a parked owner response).
async fn recv_client_chunk(
    recv: &mut PeerClientRecv,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
    deadline: Option<tokio::time::Instant>,
) -> Result<Option<tunnel_transport::PeerBodyChunk>, PeerRuntimeError> {
    let receive = async {
        match deadline {
            Some(deadline) => recv.recv_chunk_until(deadline).await,
            None => recv.recv_chunk().await,
        }
    };
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            drop(receive);
            recv.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = receive => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            recv.cancel();
        }
        result
    } else {
        receive.await.map_err(Into::into)
    }
}

/// Receive one request body chunk.  `deadline` replaces the transport idle
/// timeout when the caller's own absolute bound applies (a parked response).
async fn recv_server_chunk(
    recv: &mut PeerServerRecv,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
    deadline: Option<tokio::time::Instant>,
) -> Result<Option<tunnel_transport::PeerBodyChunk>, PeerRuntimeError> {
    let receive = async {
        match deadline {
            Some(deadline) => recv.recv_chunk_until(deadline).await,
            None => recv.recv_chunk().await,
        }
    };
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            drop(receive);
            recv.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = receive => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            recv.cancel();
        }
        result
    } else {
        receive.await.map_err(Into::into)
    }
}

fn peer_destination(binding: &VerifiedPeerBinding) -> Result<PeerDestination, PeerRuntimeError> {
    let address = binding
        .peer_endpoint()
        .parse::<SocketAddr>()
        .map_err(|error| PeerRuntimeError::InvalidEndpoint(error.to_string()))?;
    Ok(PeerDestination::new(address, binding.server_name()))
}

const fn route_path(route: InternalRoute) -> &'static str {
    match route {
        InternalRoute::Health => HEALTH_PATH,
        InternalRoute::DeviceControl => DEVICE_CONTROL_PATH,
        InternalRoute::DeviceData => DEVICE_DATA_PATH,
        InternalRoute::ConsumerStreams => CONSUMER_STREAMS_PATH,
        InternalRoute::OperationStatus => OPERATION_STATUS_PATH,
    }
}

/// Build a device certificate context bound to the exact ingress request.
pub fn device_authentication_context(
    identity: &TlsIdentity,
    source: &PeerIdentity,
    destination: &Destination,
    request_id: &str,
    now: DateTime<Utc>,
) -> Result<DeviceAuthenticationContext, PeerRuntimeError> {
    let device_id = match identity.role() {
        tunnel_transport::CertificateRole::Device { id } => id
            .parse::<Uuid>()
            .map_err(|_| PeerRuntimeError::PeerIdentityMismatch)?,
        tunnel_transport::CertificateRole::Peer { .. } => {
            return Err(PeerRuntimeError::PeerIdentityMismatch);
        }
    };
    let to_utc = |seconds: i64| {
        Utc.timestamp_opt(seconds, 0)
            .single()
            .ok_or(PeerRuntimeError::PeerIdentityMismatch)
    };
    let not_before = to_utc(identity.certificate_not_before())?;
    let expires_at = to_utc(identity.certificate_expires_at())?;
    let ingress_expires_at = expires_at.min(now + chrono::Duration::seconds(20));
    let certificate = VerifiedDeviceCertificate {
        certificate_identity: identity.role_id().to_owned(),
        spki_fingerprint: identity.spki_sha256().to_hex(),
        serial: identity.certificate_serial().to_owned(),
        not_before,
        expires_at,
        tenant_id: destination.tenant_id,
        device_id,
    };
    let ingress = IngressRequestBinding {
        request_id: request_id.to_owned(),
        source: source.clone(),
        destination: destination.clone(),
        expires_at: ingress_expires_at,
    };
    Ok(DeviceAuthenticationContext {
        certificate,
        ingress,
    })
}

/// Construct the consumer bearer carried to the owner.  The owner must run
/// its own OIDC and catalog validation; this helper only binds the opaque
/// bearer to the exact owner token.
pub fn forwarded_consumer_bearer(
    bearer: &str,
    owner: OwnerToken,
) -> Result<ForwardedConsumerBearer, PeerRuntimeError> {
    ForwardedConsumerBearer::new(bearer, owner)
        .map_err(|error| PeerRuntimeError::Membership(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_cluster::peer_frame::{
        ConnectionBudget, MAX_CONSUMER_CHUNK_BODY, MAX_DEVICE_DATA_BODY, PREFIX_LEN,
        PeerRecordDecoder,
    };
    use tunnel_transport::DEFAULT_PEER_BODY_CHUNK_BYTES;

    /// The relays' own hint is read once and taken off, so that nothing behind
    /// this point can pass it on. Anything odd counts as no hint.
    #[test]
    fn exit_load_is_taken_off_an_owners_answer() {
        let told = crate::clock::Told {
            unanswered: 3,
            open: 17,
        };
        for (values, expected) in [
            (&["3,17"][..], Some(told)),
            (&[], None),
            (&["3"], None),
            (&["3,17,1"], None),
            (&["-3,17"], None),
            (&["3,17", "3,17"], None),
        ] {
            let mut answer = Response::builder().header("x-kept", "1");
            for value in values {
                answer = answer.header(PEER_EXIT_LOAD_HEADER, *value);
            }
            let mut answer = answer.body(()).unwrap();
            take_exit_load(&mut answer);
            assert_eq!(answer.extensions().get(), expected.as_ref(), "{values:?}");
            assert_eq!(answer.headers().len(), 1);
        }
    }

    #[test]
    fn the_body_zstd_header_counts_only_once_and_only_as_v1() {
        use PeerBodyZstd::{Absent, Unexpected, V1};
        for (values, expected) in [
            (&[][..], Absent),
            (&["v1"], V1),
            (&["v2"], Unexpected),
            (&["V1"], Unexpected),
            (&["v1, v1"], Unexpected),
            (&[""], Unexpected),
            (&["v1", "v1"], Unexpected),
            (&["v1", "v2"], Unexpected),
        ] {
            let mut headers = http::HeaderMap::new();
            for value in values {
                headers.append(PEER_BODY_ZSTD_HEADER, value.parse().unwrap());
            }
            assert_eq!(PeerBodyZstd::read(&headers), expected, "{values:?}");
        }
        let mut headers = http::HeaderMap::new();
        set_body_zstd(&mut headers);
        assert_eq!(PeerBodyZstd::read(&headers), V1);
    }

    #[test]
    fn a_forwarded_opening_counts_only_once_and_only_in_its_one_spelling() {
        use HttpOpening::{BodylessRead, FixedPost, Ordinary, Proxy, WebSocket};
        for (values, expected) in [
            (&[][..], Ordinary),
            (&["read"], BodylessRead),
            (&["websocket"], WebSocket),
            (&["websocket", "read"], Ordinary),
            (&["post=1"], FixedPost(1)),
            (&["post=65536"], FixedPost(65_536)),
            (&["read", "read"], Ordinary),
            (&["read", "post=1"], Ordinary),
            (&["READ"], Ordinary),
            (&["post=0"], Ordinary),
            (&["post=+1"], Ordinary),
            (&["post=01"], Ordinary),
            (&["post="], Ordinary),
            (&["post=18446744073709551616"], Ordinary),
            (&["upload=1"], Ordinary),
        ] {
            let mut headers = http::HeaderMap::new();
            for value in values {
                headers.append(PEER_HTTP_OPENING_HEADER, value.parse().unwrap());
            }
            assert_eq!(ForwardHints::opening(&headers), expected, "{values:?}");
        }
        for (opening, seen) in [
            (Ordinary, Ordinary),
            (Proxy, Ordinary),
            (BodylessRead, BodylessRead),
            (WebSocket, WebSocket),
            (FixedPost(7), FixedPost(7)),
        ] {
            let mut headers = http::HeaderMap::new();
            ForwardHints {
                body_zstd: false,
                opening,
                reopens: false,
            }
            .write(&mut headers);
            assert_eq!(headers.is_empty(), seen == Ordinary);
            assert_eq!(ForwardHints::opening(&headers), seen);
            assert!(!ForwardHints::reopens(&headers));
        }
    }

    #[test]
    fn an_owner_believes_only_the_one_spelling_of_reopens() {
        let mut headers = http::HeaderMap::new();
        ForwardHints {
            reopens: true,
            ..ForwardHints::NONE
        }
        .write(&mut headers);
        assert!(ForwardHints::reopens(&headers));
        headers.append(PEER_HTTP_REOPEN_HEADER, "v1".parse().unwrap());
        assert!(!ForwardHints::reopens(&headers), "said twice");
        headers.insert(PEER_HTTP_REOPEN_HEADER, "v2".parse().unwrap());
        assert!(!ForwardHints::reopens(&headers));
    }

    #[test]
    fn peer_reset_after_admission_deadline_is_attributed_to_membership_expiry() {
        let expired = PeerAdmissionCancellation::from_token_with_deadline(
            tokio_util::sync::CancellationToken::new(),
            std::time::Instant::now() - std::time::Duration::from_millis(1),
        );
        let live = PeerAdmissionCancellation::from_token_with_deadline(
            tokio_util::sync::CancellationToken::new(),
            std::time::Instant::now() + std::time::Duration::from_secs(60),
        );
        let reset = || -> Result<(), PeerRuntimeError> {
            Err(PeerRuntimeError::Transport(PeerTransportError::H3(
                "H3_REQUEST_CANCELLED".to_owned(),
            )))
        };

        // After the signed deadline, the peer-reset family is the observable
        // effect of expiry on the other relay; it is attributed as such even
        // though this edge has not been cancelled by the local dispatcher.
        assert!(!expired.is_cancelled());
        assert!(matches!(
            attribute_admission_failure(reset(), &expired),
            Err(PeerRuntimeError::MembershipExpired)
        ));
        for error in [
            PeerRuntimeError::Transport(PeerTransportError::Quic("closed".to_owned())),
            PeerRuntimeError::Transport(PeerTransportError::Cancelled),
            PeerRuntimeError::Closed,
        ] {
            assert!(matches!(
                attribute_admission_failure(Err::<(), _>(error), &expired),
                Err(PeerRuntimeError::MembershipExpired)
            ));
        }

        // Nothing is reclassified before the deadline.
        assert!(matches!(
            attribute_admission_failure(reset(), &live),
            Err(PeerRuntimeError::Transport(PeerTransportError::H3(_)))
        ));

        // Typed non-reset outcomes keep their own classification after the
        // deadline, and success is untouched.
        assert!(matches!(
            attribute_admission_failure(
                Err::<(), _>(PeerRuntimeError::Transport(PeerTransportError::GoAway)),
                &expired
            ),
            Err(PeerRuntimeError::Transport(PeerTransportError::GoAway))
        ));
        assert!(matches!(
            attribute_admission_failure(
                Err::<(), _>(PeerRuntimeError::Transport(PeerTransportError::Timeout)),
                &expired
            ),
            Err(PeerRuntimeError::Transport(PeerTransportError::Timeout))
        ));
        assert!(matches!(
            attribute_admission_failure(
                Err::<(), _>(PeerRuntimeError::OwnerNotReady {
                    retry_after_ms: 250
                }),
                &expired
            ),
            Err(PeerRuntimeError::OwnerNotReady {
                retry_after_ms: 250
            })
        ));
        assert_eq!(
            attribute_admission_failure(Ok::<u8, PeerRuntimeError>(7), &expired).ok(),
            Some(7)
        );

        // The cancellation error follows the same evidence: a passed
        // deadline without a dispatched reason is expiry; a live edge, an
        // unclassified cancellation of it, or no edge is a generic close.
        assert!(matches!(
            admission_cancellation_error(Some(&expired)),
            PeerRuntimeError::MembershipExpired
        ));
        assert!(matches!(
            admission_cancellation_error(Some(&live)),
            PeerRuntimeError::Closed
        ));
        live.token().cancel();
        assert!(matches!(
            admission_cancellation_error(Some(&live)),
            PeerRuntimeError::Closed
        ));
        assert!(matches!(
            admission_cancellation_error(None),
            PeerRuntimeError::Closed
        ));
    }

    #[test]
    fn maximum_device_record_reassembles_across_transport_chunks() {
        let body: Vec<u8> = (0..MAX_DEVICE_DATA_BODY)
            .map(|index| (index % 251) as u8)
            .collect();
        let source_connection = ConnectionBudget::new();
        let source_stream = source_connection.open_stream().expect("source stream");
        let record = source_stream
            .record_from_slice(PeerRecordKind::CompleteDeviceData, &body)
            .expect("maximum device record");
        let encoded = record
            .encode_charged(&source_stream)
            .expect("charged encoded record");
        assert_eq!(encoded.len(), PREFIX_LEN + MAX_DEVICE_DATA_BODY);
        assert_eq!(encoded.charged_bytes(), encoded.len());
        assert_eq!(source_stream.reserved_bytes(), encoded.len() * 2);

        let receiver_connection = ConnectionBudget::new();
        let receiver_stream = receiver_connection.open_stream().expect("receiver stream");
        let mut decoder = PeerRecordDecoder::new(receiver_stream.clone());
        let mut records = Vec::new();
        for chunk in encoded.as_ref().chunks(DEFAULT_PEER_BODY_CHUNK_BYTES) {
            assert!(!chunk.is_empty());
            assert!(chunk.len() <= DEFAULT_PEER_BODY_CHUNK_BYTES);
            records.extend(decoder.push(chunk).expect("fragmented record"));
        }

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind(), PeerRecordKind::CompleteDeviceData);
        assert_eq!(records[0].body(), body.as_slice());
        drop(records);
        decoder.finish().expect("complete record");
        assert_eq!(receiver_connection.reserved_bytes(), 0);

        drop(encoded);
        assert_eq!(source_stream.reserved_bytes(), record.encoded_len());
        drop(record);
        assert_eq!(source_connection.reserved_bytes(), 0);
    }

    #[test]
    fn consumer_unary_request_frames_and_splits_at_consumer_chunk_bound() {
        let body = vec![0x5a; MAX_CONSUMER_UNARY_BODY];
        let framed = frame_consumer_unary_body(&body).expect("maximum unary body");
        assert_eq!(
            &framed[..CONSUMER_RECORD_PREFIX_LEN],
            &(MAX_CONSUMER_UNARY_BODY as u32).to_be_bytes()
        );
        assert_eq!(&framed[CONSUMER_RECORD_PREFIX_LEN..], body.as_slice());
        let chunks: Vec<&[u8]> = framed.chunks(MAX_CONSUMER_CHUNK_BODY).collect();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), MAX_CONSUMER_CHUNK_BODY);
        assert_eq!(chunks[1].len(), CONSUMER_RECORD_PREFIX_LEN);

        let empty = frame_consumer_unary_body(&[]).expect("empty unary body");
        assert_eq!(empty, 0_u32.to_be_bytes().to_vec());
        assert!(matches!(
            frame_consumer_unary_body(&vec![0; MAX_CONSUMER_UNARY_BODY + 1]),
            Err(PeerRuntimeError::Frame(PeerFrameError::BodyTooLarge {
                kind: PeerRecordKind::ConsumerChunk,
                length,
                maximum: MAX_CONSUMER_UNARY_BODY,
            })) if length == MAX_CONSUMER_UNARY_BODY + 1
        ));
    }

    #[test]
    fn consumer_unary_response_accepts_one_split_bounded_record() {
        let body = vec![0x4d; MAX_CONSUMER_RESPONSE_BODY];
        let mut encoded = (MAX_CONSUMER_RESPONSE_BODY as u32).to_be_bytes().to_vec();
        encoded.extend_from_slice(&body);
        let mut response = ConsumerUnaryResponse::default();
        for chunk in encoded.chunks(MAX_CONSUMER_CHUNK_BODY) {
            response.push(chunk).expect("bounded response chunk");
        }
        assert_eq!(response.finish().expect("complete response"), body);
    }

    #[test]
    fn runtime_open_stage_conversion_is_total_and_round_trips() {
        for stage in RuntimeOpenStage::ALL {
            assert_eq!(RuntimeOpenStage::decode(stage.encode()), stage);
        }
        let mut codes: Vec<u8> = RuntimeOpenStage::ALL.map(RuntimeOpenStage::encode).to_vec();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), RuntimeOpenStage::ALL.len());
        assert_eq!(
            RuntimeOpenStage::decode(u8::MAX),
            RuntimeOpenStage::Validation
        );
        // M6-C278 item 4: every reported stage reads back as itself,
        // including the two the transport normally reports.
        for stage in PeerOpenDiagnosticStage::ALL {
            let diagnostic = PeerOpenDiagnostic::new();
            diagnostic.mark(stage);
            assert_eq!(diagnostic.stage(), stage, "{stage}");
        }
    }

    #[test]
    fn consumer_unary_phase_transition_table() {
        use ConsumerUnaryPhase::{Complete, Empty, Partial, Prefix};
        let record = [0, 0, 0, 2, 7, 8];
        // Empty and Prefix: stay short of the prefix, or read the length.
        for phase in [Empty, Prefix] {
            assert_eq!(phase.after_chunk(&[]).expect("empty"), Empty);
            assert_eq!(phase.after_chunk(&record[..3]).expect("prefix"), Prefix);
            assert_eq!(
                phase.after_chunk(&record[..4]).expect("length"),
                Partial { expected_total: 6 }
            );
            assert_eq!(
                phase.after_chunk(&record).expect("whole"),
                Complete { expected_total: 6 }
            );
            assert_eq!(
                phase.after_chunk(&[0, 0, 0, 0]).expect("empty body"),
                Complete { expected_total: 4 }
            );
            assert!(matches!(
                phase.after_chunk(&[0, 0, 0, 1, 7, 8]),
                Err(PeerRuntimeError::Frame(PeerFrameError::MultipleRecords {
                    count: 2
                }))
            ));
            assert!(matches!(
                phase.after_chunk(&u32::MAX.to_be_bytes()),
                Err(PeerRuntimeError::Frame(PeerFrameError::BodyTooLarge { .. }))
            ));
            assert!(phase.accepts_chunk().is_ok());
        }
        // Partial: the declared length is not read again.
        let partial = Partial { expected_total: 6 };
        assert!(partial.accepts_chunk().is_ok());
        assert_eq!(partial.after_chunk(&record[..5]).expect("short"), partial);
        assert_eq!(
            partial.after_chunk(&record).expect("exact"),
            Complete { expected_total: 6 }
        );
        assert!(matches!(
            partial.after_chunk(&[0, 0, 0, 2, 7, 8, 9]),
            Err(PeerRuntimeError::Frame(PeerFrameError::MultipleRecords {
                count: 2
            }))
        ));
        // Complete: nothing may follow, not even an empty chunk.
        let complete = Complete { expected_total: 6 };
        assert!(complete.accepts_chunk().is_err());
        assert!(complete.after_chunk(&record).is_err());
        let mut response = ConsumerUnaryResponse::default();
        response.push(&record).expect("record");
        assert!(matches!(
            response.push(&[]),
            Err(PeerRuntimeError::Frame(PeerFrameError::MultipleRecords {
                count: 2
            }))
        ));
        let mut empty_chunk = ConsumerUnaryResponse::default();
        empty_chunk.push(&[]).expect("empty chunk");
        assert!(matches!(
            empty_chunk.finish(),
            Err(PeerRuntimeError::Frame(PeerFrameError::NoRecord))
        ));
    }

    #[test]
    fn response_phase_only_moves_to_body_on_an_accepted_head() {
        assert_eq!(
            ResponsePhase::AwaitingHead.head_accepted(),
            ResponsePhase::Body
        );
        assert_eq!(ResponsePhase::Body.head_accepted(), ResponsePhase::Body);
    }

    #[test]
    fn consumer_unary_response_rejects_missing_truncated_extra_and_oversized_records() {
        assert!(matches!(
            ConsumerUnaryResponse::default().finish(),
            Err(PeerRuntimeError::Frame(PeerFrameError::NoRecord))
        ));

        let mut truncated = ConsumerUnaryResponse::default();
        truncated.push(&[0, 0, 0]).expect("partial prefix");
        assert!(matches!(
            truncated.finish(),
            Err(PeerRuntimeError::Frame(PeerFrameError::Truncated {
                expected: CONSUMER_RECORD_PREFIX_LEN,
                received: 3,
            }))
        ));

        let mut coalesced = ConsumerUnaryResponse::default();
        let mut coalesced_bytes = 1_u32.to_be_bytes().to_vec();
        coalesced_bytes.extend_from_slice(b"x");
        coalesced_bytes.extend_from_slice(&0_u32.to_be_bytes());
        assert!(matches!(
            coalesced.push(&coalesced_bytes),
            Err(PeerRuntimeError::Frame(PeerFrameError::MultipleRecords {
                count: 2,
            }))
        ));

        let mut extra_chunk = ConsumerUnaryResponse::default();
        extra_chunk
            .push(&1_u32.to_be_bytes())
            .expect("response prefix");
        extra_chunk.push(b"x").expect("response body");
        assert!(matches!(
            extra_chunk.push(&[]),
            Err(PeerRuntimeError::Frame(PeerFrameError::MultipleRecords {
                count: 2,
            }))
        ));

        let mut oversized = ConsumerUnaryResponse::default();
        let oversized_length = (MAX_CONSUMER_RESPONSE_BODY as u32 + 1).to_be_bytes();
        assert!(matches!(
            oversized.push(&oversized_length),
            Err(PeerRuntimeError::Frame(PeerFrameError::BodyTooLarge {
                kind: PeerRecordKind::ConsumerChunk,
                length,
                maximum: MAX_CONSUMER_RESPONSE_BODY,
            })) if length == MAX_CONSUMER_RESPONSE_BODY + 1
        ));
    }

    #[test]
    fn rotation_freeze_marker_is_distinct_from_the_owner_not_ready_marker() {
        let marked = |marker: &str| {
            Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(PEER_ADMISSION_HEADER, marker)
                .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
                .header(PEER_RETRYABLE_HEADER, "true")
                .header(PEER_RETRY_AFTER_MS_HEADER, "250")
                .body(())
                .expect("valid admission marker response")
        };
        let freeze = marked(PEER_ADMISSION_ROTATION_FREEZE);
        assert_eq!(rotation_freeze_retry_after(&freeze), Some(250));
        assert_eq!(owner_not_ready_retry_after(&freeze), None);
        let fault = marked(PEER_ADMISSION_OWNER_NOT_READY);
        assert_eq!(owner_not_ready_retry_after(&fault), Some(250));
        assert_eq!(rotation_freeze_retry_after(&fault), None);
        assert_eq!(PEER_ADMISSION_ROTATION_FREEZE, "rotation_freeze");
        let unknown = Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(PEER_ADMISSION_HEADER, PEER_ADMISSION_ROTATION_FREEZE)
            .header(PEER_ERROR_EXECUTION_HEADER, "unknown")
            .header(PEER_RETRYABLE_HEADER, "true")
            .header(PEER_RETRY_AFTER_MS_HEADER, "250")
            .body(())
            .expect("valid response");
        assert_eq!(
            rotation_freeze_retry_after(&unknown),
            None,
            "only a not_dispatched marker is a freeze refusal"
        );
    }

    #[test]
    fn owner_not_ready_marker_requires_bounded_pre_admission_metadata() {
        let response = Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(PEER_ADMISSION_HEADER, PEER_ADMISSION_OWNER_NOT_READY)
            .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
            .header(PEER_RETRYABLE_HEADER, "true")
            .header(PEER_RETRY_AFTER_MS_HEADER, "250")
            .body(())
            .expect("valid owner readiness response");
        assert_eq!(owner_not_ready_retry_after(&response), Some(250));

        for (status, admission, execution, retryable, retry_after) in [
            (
                StatusCode::OK,
                PEER_ADMISSION_OWNER_NOT_READY,
                "not_dispatched",
                "true",
                "250",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "other",
                "not_dispatched",
                "true",
                "250",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                PEER_ADMISSION_OWNER_NOT_READY,
                "unknown",
                "true",
                "250",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                PEER_ADMISSION_OWNER_NOT_READY,
                "not_dispatched",
                "false",
                "250",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                PEER_ADMISSION_OWNER_NOT_READY,
                "not_dispatched",
                "true",
                "0",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                PEER_ADMISSION_OWNER_NOT_READY,
                "not_dispatched",
                "true",
                "5001",
            ),
        ] {
            let response = Response::builder()
                .status(status)
                .header(PEER_ADMISSION_HEADER, admission)
                .header(PEER_ERROR_EXECUTION_HEADER, execution)
                .header(PEER_RETRYABLE_HEADER, retryable)
                .header(PEER_RETRY_AFTER_MS_HEADER, retry_after)
                .body(())
                .expect("valid marker test response");
            assert_eq!(owner_not_ready_retry_after(&response), None);
        }
    }

    #[test]
    fn stream_limit_marker_rejects_untyped_or_post_dispatch_failures() {
        let response = Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header(PEER_ADMISSION_HEADER, PEER_ADMISSION_CAPACITY)
            .header(PEER_ERROR_CODE_HEADER, "STREAM_LIMIT")
            .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
            .header(PEER_RETRYABLE_HEADER, "true")
            .header(PEER_RETRY_AFTER_MS_HEADER, "250")
            .body(())
            .expect("valid stream-limit response");
        assert_eq!(stream_limit_retry_after(&response), Some(250));

        for (status, code, execution, retryable, retry_after) in [
            (
                StatusCode::TOO_MANY_REQUESTS,
                "OTHER",
                "not_dispatched",
                "true",
                "250",
            ),
            (
                StatusCode::TOO_MANY_REQUESTS,
                "STREAM_LIMIT",
                "unknown",
                "true",
                "250",
            ),
            (
                StatusCode::TOO_MANY_REQUESTS,
                "STREAM_LIMIT",
                "not_dispatched",
                "false",
                "250",
            ),
            (
                StatusCode::TOO_MANY_REQUESTS,
                "STREAM_LIMIT",
                "not_dispatched",
                "true",
                "5001",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "STREAM_LIMIT",
                "not_dispatched",
                "true",
                "250",
            ),
        ] {
            let response = Response::builder()
                .status(status)
                .header(PEER_ADMISSION_HEADER, PEER_ADMISSION_CAPACITY)
                .header(PEER_ERROR_CODE_HEADER, code)
                .header(PEER_ERROR_EXECUTION_HEADER, execution)
                .header(PEER_RETRYABLE_HEADER, retryable)
                .header(PEER_RETRY_AFTER_MS_HEADER, retry_after)
                .body(())
                .expect("valid marker rejection response");
            assert_eq!(stream_limit_retry_after(&response), None);
        }
    }
}
