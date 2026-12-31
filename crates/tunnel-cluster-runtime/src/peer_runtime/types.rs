use std::{
    collections::HashMap,
    error::Error,
    fmt,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};

use chrono::{DateTime, TimeZone, Utc};
use http::{Request, Response, StatusCode};
use tokio::sync::{mpsc, oneshot};
use tunnel_catalog::{OwnerToken, VerifiedCallerContext as VerifiedCaller};
use tunnel_cluster::{
    envelope::{
        Destination, DeviceAuthenticationContext, ForwardedCallerContext, IngressRequestBinding,
        InternalRoute, PeerIdentity, VerifiedDeviceCertificate,
    },
    membership::VerifiedPeerBinding,
    peer_frame::{ConnectionBudget, PeerFrameError, PeerRecord, PeerRecordKind, TotalBytes},
};
use tunnel_transport::{
    PeerDestination, PeerHandlerFuture, PeerOpenProgress, PeerRequestHandler, PeerServerStream,
    PeerTransportError, PeerTransportOpenStage, TlsIdentity,
};
use uuid::Uuid;

use super::peer_readiness::{PeerReadinessError, PeerRouteTarget};
use super::{InboundPeerRequest, PeerRuntime};
use crate::membership_runtime::PeerAdmissionCancellation;
use crate::owner_task::OwnerTask;
use crate::routing::OwnerRoutingError;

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

    fn outside_directory(&self, node_id: &str) -> bool {
        self.directory_excludes(node_id)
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

pub(super) const DEVICE_CONTROL_PATH: &str = "/internal/v1/device/control";
pub(super) const DEVICE_DATA_PATH: &str = "/internal/v1/device/data";
pub(super) const CONSUMER_STREAMS_PATH: &str = "/internal/v1/streams";
pub(super) const OPERATION_STATUS_PATH: &str = "/internal/v1/operations/status";
pub(super) const HEALTH_PATH: &str = "/internal/v1/health";
pub(super) const PEER_METHOD: &str = "POST";
pub(super) const PEER_ADMISSION_HEADER: &str = "x-agent-tunnel-admission";
pub(super) const PEER_ADMISSION_OWNER_NOT_READY: &str = "owner_not_ready";
/// The owner's scheduled data-rotation freeze outlasted its bounded admission
/// hold (task row M3-15).  A distinct marker so the ingress can give the
/// consumer the distinct `ROTATION_FREEZE` answer, not the fault refusal.
pub(super) const PEER_ADMISSION_ROTATION_FREEZE: &str = "rotation_freeze";
pub(super) const PEER_ADMISSION_CAPACITY: &str = "capacity";
/// The authenticated owner does not hold the owner token the request named:
/// the ingress resolved a superseded or foreign owner (task row M7-C110).
/// Pre-admission and `not_dispatched`, so the consumer may retry, and the
/// ingress drops its cached route so that retry performs a fresh lookup.
pub(super) const PEER_ADMISSION_OWNER_CHANGED: &str = "owner_changed";
pub(super) const PEER_ERROR_EXECUTION_HEADER: &str = "x-agent-tunnel-execution";
pub(super) const PEER_ERROR_CODE_HEADER: &str = "x-agent-tunnel-error-code";
pub(super) const PEER_RETRYABLE_HEADER: &str = "x-agent-tunnel-retryable";
pub(super) const PEER_RETRY_AFTER_MS_HEADER: &str = "x-agent-tunnel-retry-after-ms";
/// On a forwarded HTTP request: the ingress can handle BODY_ZSTD records.
/// On the owner's answer: this stream uses them. An older relay ignores it,
/// so the stream then stays plain.
pub const PEER_BODY_ZSTD_HEADER: &str = "x-agent-tunnel-body-zstd";
pub(super) const PEER_BODY_ZSTD_V1: &str = "v1";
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
pub(super) const PEER_HTTP_OPENING_HEADER: &str = "x-agent-tunnel-http-opening";
/// The ingress opens a read once more when the exit's offer came too late, so
/// the owner may tell it that (task row WAIT-05).
pub(super) const PEER_HTTP_REOPEN_HEADER: &str = "x-agent-tunnel-http-reopen";
pub(super) const PEER_HTTP_REOPEN_V1: &str = "v1";
pub const OWNER_NOT_READY_RETRY_AFTER_MS: u64 = 250;
/// Retry hint for a request whose owner relay is excused as absent
/// (E1-14).  One route refresh interval: the soonest a returned peer can be
/// probed, and about when a dead owner's lease lets a successor claim.
pub const ABSENT_PEER_RETRY_AFTER_MS: u64 = 5_000;
pub const STREAM_LIMIT_RETRY_AFTER_MS: u64 = 250;
pub(super) const MAX_OWNER_NOT_READY_RETRY_AFTER_MS: u64 = 5_000;
pub(super) const MAX_STREAM_LIMIT_RETRY_AFTER_MS: u64 = 5_000;
pub(super) const CONSUMER_RECORD_PREFIX_LEN: usize = 4;
pub(super) const MAX_ECHO_CANARY_BYTES: usize = 256;
pub(super) const MAX_CONSUMER_UNARY_BODY: usize = crate::clock::MAX_BODY_BYTES;
pub(super) const MAX_CONSUMER_RESPONSE_BODY: usize =
    crate::clock::MAX_BODY_BYTES + MAX_ECHO_CANARY_BYTES;
pub(super) const MAX_CONSUMER_RESPONSE_RECORD: usize =
    CONSUMER_RECORD_PREFIX_LEN + MAX_CONSUMER_RESPONSE_BODY;

/// The maximum body record used for the initial envelope.
pub(super) const MAX_ENVELOPE_RECORD: usize = 8 * 1024;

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

    /// True only when a current, verified directory explicitly excludes
    /// this node. A missing binding or an unready directory is insufficient.
    /// Group selection can then consider an independent sibling. This gives
    /// no authority to route to the excluded owner.
    fn outside_directory(&self, _node_id: &str) -> bool {
        false
    }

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
    pub(super) runtime: Arc<PeerRuntime>,
    pub(super) handler: Arc<H>,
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

pub(super) fn admission_cancellation_error(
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
pub(super) fn classify_clean_peer_eof(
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
pub(super) fn attribute_admission_failure<T>(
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
pub(super) fn peer_transport_error(error: PeerRuntimeError) -> PeerTransportError {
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

pub(super) fn peer_readiness_error(error: PeerReadinessError) -> PeerRuntimeError {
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
pub(super) enum RuntimeOpenStage {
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
    pub(super) const ALL: [Self; 11] = [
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
    pub(super) const fn encode(self) -> u8 {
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
    pub(super) const fn decode(value: u8) -> Self {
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

    pub(super) fn set_runtime_stage(&self, stage: PeerOpenDiagnosticStage) {
        self.runtime_stage
            .store(RuntimeOpenStage::of(stage).encode(), Ordering::Release);
    }

    pub(super) fn transport_progress(&self) -> &PeerOpenProgress {
        &self.transport
    }
}

impl Default for PeerOpenDiagnostic {
    fn default() -> Self {
        Self::new()
    }
}

/// The value of [`PeerRuntime::records`].  A record is held from its first
/// byte until it is passed on, so this is what a thousand slow receivers of
/// four full records each take up.  It does not bound what QUIC and HTTP/3
/// hold below the records, which every connection has its own bounds for.
pub(super) const MAX_RECORD_BYTES: usize = 256 * 1024 * 1024;

/// How many requests of this relay may wait at once for a device on its way
/// from one relay to another.
pub(super) const MOVE_WAITING_PLACES: usize = 1_024;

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
pub(super) fn budget(total: Option<&TotalBytes>) -> ConnectionBudget {
    total.map_or_else(ConnectionBudget::new, ConnectionBudget::within)
}

/// The prefix and the first part of the body share the first peer chunk.
/// The slices borrow the original request through the budgeted send.
pub(super) struct ConsumerUnaryBody<'a> {
    pub(super) prefix: [u8; CONSUMER_RECORD_PREFIX_LEN],
    pub(super) first: &'a [u8],
    pub(super) tail: &'a [u8],
}

pub(super) fn frame_consumer_unary_body(
    body: &[u8],
) -> Result<ConsumerUnaryBody<'_>, PeerRuntimeError> {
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
    const FIRST: usize =
        tunnel_cluster::peer_frame::MAX_CONSUMER_CHUNK_BODY - CONSUMER_RECORD_PREFIX_LEN;
    let (first, tail) = body.split_at(body.len().min(FIRST));
    Ok(ConsumerUnaryBody {
        prefix: length.to_be_bytes(),
        first,
        tail,
    })
}

/// How much of the one framed response record has arrived.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum ConsumerUnaryPhase {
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
    pub(super) fn accepts_chunk(self) -> Result<(), PeerRuntimeError> {
        match self {
            Self::Empty | Self::Prefix | Self::Partial { .. } => Ok(()),
            Self::Complete { .. } => Err(Self::multiple_records()),
        }
    }

    /// The only transition. Count all received bytes, including the
    /// prefix, but only parse the declared length as the prefix completes.
    pub(super) fn after_chunk(
        self,
        prefix: &[u8],
        received: usize,
    ) -> Result<Self, PeerRuntimeError> {
        let expected_total = match self {
            Self::Complete { .. } => return Err(Self::multiple_records()),
            Self::Partial { expected_total } => expected_total,
            Self::Empty | Self::Prefix => {
                let Some(prefix) = prefix.first_chunk::<CONSUMER_RECORD_PREFIX_LEN>() else {
                    return Ok(if prefix.is_empty() {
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
        match received.cmp(&expected_total) {
            std::cmp::Ordering::Greater => Err(Self::multiple_records()),
            std::cmp::Ordering::Equal => Ok(Self::Complete { expected_total }),
            std::cmp::Ordering::Less => Ok(Self::Partial { expected_total }),
        }
    }
}

#[derive(Default)]
pub(super) struct ConsumerUnaryResponse {
    phase: ConsumerUnaryPhase,
    prefix: [u8; CONSUMER_RECORD_PREFIX_LEN],
    received: usize,
    body: Vec<u8>,
}

impl ConsumerUnaryResponse {
    pub(super) fn push(&mut self, chunk: &[u8]) -> Result<(), PeerRuntimeError> {
        self.phase.accepts_chunk()?;
        let received = self
            .received
            .checked_add(chunk.len())
            .ok_or(PeerRuntimeError::Closed)?;
        if received > MAX_CONSUMER_RESPONSE_RECORD {
            return Err(ConsumerUnaryPhase::multiple_records());
        }

        // Keep the prefix separate so finish can pass the body on directly.
        // Reject trailing data before committing any part of the chunk.
        let mut prefix = self.prefix;
        let used = self.received.min(prefix.len());
        let next = received.min(prefix.len());
        let (head, data) = chunk.split_at(next - used);
        prefix[used..next].copy_from_slice(head);
        let phase = self.phase.after_chunk(&prefix[..next], received)?;

        // A large reply can spill into a second peer chunk by just the
        // prefix and canary. Once a full chunk has arrived, reserve that
        // small tail. Also cap geometric growth at the validated length.
        let capacity = self.body.capacity();
        if self.body.len() + data.len() > capacity
            && let ConsumerUnaryPhase::Partial { expected_total }
            | ConsumerUnaryPhase::Complete { expected_total } = phase
        {
            let expected = expected_total - CONSUMER_RECORD_PREFIX_LEN;
            if received >= tunnel_cluster::peer_frame::MAX_CONSUMER_CHUNK_BODY
                || capacity > expected / 2
            {
                self.body.reserve_exact(expected - self.body.len());
            }
        }
        self.body.extend_from_slice(data);
        self.phase = phase;
        self.prefix = prefix;
        self.received = received;
        Ok(())
    }

    pub(super) fn finish(self) -> Result<Vec<u8>, PeerRuntimeError> {
        match self.phase {
            ConsumerUnaryPhase::Empty => Err(PeerRuntimeError::Frame(PeerFrameError::NoRecord)),
            ConsumerUnaryPhase::Prefix => Err(PeerRuntimeError::Frame(PeerFrameError::Truncated {
                expected: CONSUMER_RECORD_PREFIX_LEN,
                received: self.received,
            })),
            ConsumerUnaryPhase::Partial { expected_total } => {
                Err(PeerRuntimeError::Frame(PeerFrameError::Truncated {
                    expected: expected_total,
                    received: self.received,
                }))
            }
            ConsumerUnaryPhase::Complete { .. } => Ok(self.body),
        }
    }
}

pub(super) fn owner_not_ready_retry_after(response: &Response<()>) -> Option<u64> {
    retryable_admission_marker(response, PEER_ADMISSION_OWNER_NOT_READY)
}

pub(super) fn rotation_freeze_retry_after(response: &Response<()>) -> Option<u64> {
    retryable_admission_marker(response, PEER_ADMISSION_ROTATION_FREEZE)
}

pub(super) fn owner_changed_retry_after(response: &Response<()>) -> Option<u64> {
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

pub(super) fn stream_limit_retry_after(response: &Response<()>) -> Option<u64> {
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

pub(super) fn peer_destination(
    binding: &VerifiedPeerBinding,
) -> Result<PeerDestination, PeerRuntimeError> {
    let address = binding
        .peer_endpoint()
        .parse::<SocketAddr>()
        .map_err(|error| PeerRuntimeError::InvalidEndpoint(error.to_string()))?;
    Ok(PeerDestination::new(address, binding.server_name()).with_peer_id(binding.node_id()))
}

pub(super) const fn route_path(route: InternalRoute) -> &'static str {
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

/// Construct the provider-verified caller context carried to the owner. The
/// owner repeats current catalog membership, tenant, scope and grant checks.
pub fn forwarded_caller_context(
    caller: VerifiedCaller,
    owner: OwnerToken,
) -> Result<ForwardedCallerContext, PeerRuntimeError> {
    if tunnel_catalog::has_request_credentials() {
        return Err(PeerRuntimeError::Membership(
            "request-local caller requires a local owner".into(),
        ));
    }
    ForwardedCallerContext::new(caller, owner)
        .map_err(|error| PeerRuntimeError::Membership(error.to_string()))
}

#[cfg(test)]
mod unary_storage_tests {
    use super::*;
    #[test]
    fn a_full_first_chunk_has_space_for_the_canary_without_growing_again() {
        use tunnel_cluster::peer_frame::MAX_CONSUMER_CHUNK_BODY;
        let mut first = vec![1; MAX_CONSUMER_CHUNK_BODY];
        first[..CONSUMER_RECORD_PREFIX_LEN]
            .copy_from_slice(&(MAX_CONSUMER_RESPONSE_BODY as u32).to_be_bytes());
        let mut response = ConsumerUnaryResponse::default();
        response.push(&first).unwrap();
        let ptr = response.body.as_ptr();
        assert_eq!(response.body.capacity(), MAX_CONSUMER_RESPONSE_BODY);
        response
            .push(&[2; MAX_CONSUMER_RESPONSE_RECORD - MAX_CONSUMER_CHUNK_BODY])
            .unwrap();
        let body = response.finish().unwrap();
        assert_eq!(body.as_ptr(), ptr);
        assert_eq!(body.len(), MAX_CONSUMER_RESPONSE_BODY);
        assert_eq!(
            body[MAX_CONSUMER_CHUNK_BODY - CONSUMER_RECORD_PREFIX_LEN],
            2
        );
    }
    #[test]
    fn a_split_maximum_reply_allocates_only_as_payload_arrives_and_moves_on_finish() {
        let mut response = ConsumerUnaryResponse::default();
        for byte in (MAX_CONSUMER_RESPONSE_BODY as u32).to_be_bytes() {
            response.push(&[byte]).unwrap();
            assert_eq!(response.body.capacity(), 0);
        }
        response.push(&[5]).unwrap();
        assert!(response.body.capacity() < 64);
        response
            .push(&vec![6; MAX_CONSUMER_UNARY_BODY - 1])
            .unwrap();
        for _ in 0..MAX_ECHO_CANARY_BYTES {
            response.push(&[7]).unwrap();
        }
        assert_eq!(response.body.capacity(), MAX_CONSUMER_RESPONSE_BODY);
        let ptr = response.body.as_ptr();
        let out = response.finish().unwrap();
        assert_eq!(out.as_ptr(), ptr);
        assert_eq!(out.len(), MAX_CONSUMER_RESPONSE_BODY);
        assert_eq!(out[0], 5);
        assert!(out[1..MAX_CONSUMER_UNARY_BODY].iter().all(|&b| b == 6));
        assert!(out[MAX_CONSUMER_UNARY_BODY..].iter().all(|&b| b == 7));
    }
}
