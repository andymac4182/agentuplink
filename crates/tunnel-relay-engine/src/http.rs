use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use crate::silence::Liveness as ControlLiveness;
use axum::{
    Extension, Json, Router,
    body::to_bytes,
    extract::{
        FromRequestParts, Path, Request, State,
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
    },
    http::{Extensions, HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use bytes::Bytes;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::{timeout, timeout_at},
};
use tunnel_catalog::{
    CallerAuth, CallerAuthError, CallerCredentials, CallerRequestContext, CallerRoute,
    CallerVerificationError, DeviceListFilter, OidcVerifier, SharedCatalog, TrustedCallerContext,
    VerifiedCallerContext as VerifiedCaller,
};
use tunnel_protocol::device_proof::{
    CONTROL_KEY_PROOF_SUBPROTOCOL, DATA_KEY_PROOF_SUBPROTOCOL, DeviceProofRole,
};
use tunnel_protocol::{
    CONTROL_IDENTITY_REJECTED_CLOSE_CODE, CONTROL_IDENTITY_REJECTED_CLOSE_REASON,
    CONTROL_OWNER_BUSY_CLOSE_CODE, CONTROL_OWNER_BUSY_CLOSE_REASON,
    CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE, CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON,
    DEVICE_CONTROL_IDLE_TIMEOUT, DEVICE_CONTROL_PING_INTERVAL,
};
use tunnel_transport::{
    OnKeyProven, PeerTransportError, TlsIdentity, VerifiedConsumerProxy, VerifiedOrigin,
};

pub use device_proof::{
    DeviceKeyProofConfig, DeviceKeyProofConfigError, MAX_KEY_PROOF_HOSTNAMES,
    MAX_PENDING_DEVICE_PROOFS,
};
use uuid::Uuid;

use tunnel_protocol::{CONTROL_SUBPROTOCOL, DATA_SUBPROTOCOL};
const ECHO_STREAM_SUBPROTOCOL: &str = "agent-tunnel.echo.v1";
const MAX_ECHO_CANARY_BYTES: usize = 256;
/// Bounded retry hint for a consumer admission refusal.  It matches the
/// existing owner-not-ready and stream-limit hints: admission capacity is
/// released by an in-flight operation completing, not by a lease or a clock.
const ADMISSION_LIMIT_RETRY_AFTER_MS: u64 = 250;
/// Retry hint for a unary echo refused by the owner's per-device capacity
/// before dispatch (task row M6-C120).
const ECHO_CAPACITY_RETRY_AFTER_MS: u64 = 250;
const MAX_ADMISSION_LIMIT_RETRY_AFTER_MS: u64 = 5_000;
// A ConsumerChunk body may use the full protocol-defined 64 KiB bound. The
// transport fragments its encoded record (including the eight-byte prefix)
// across bounded HTTP/3 body chunks. The public framing can still require
// multiple ordered ConsumerChunk records when its length prefix is included.
const MAX_CONSUMER_PEER_BODY: usize = tunnel_cluster::peer_frame::MAX_CONSUMER_CHUNK_BODY;
/// The one bounded body-limit decision shared by the owner-local WebSocket
/// handler, the forwarding ingress and the owner side of the peer stream.
const STREAM_RECORD_LIMIT: ConsumerRecordLimit = ConsumerRecordLimit::new(MAX_BODY_BYTES);
// Includes the record prefix and the largest unmasked WebSocket frame header.
const MAX_ECHO_WRITE_BYTES: usize = MAX_BODY_BYTES + MAX_ECHO_CANARY_BYTES + 4 + 10;

/// Request-local binding between the authenticated final TLS hop and the
/// viewer certificate whose identity the device route consumes. It is
/// created only after both certificate checks have succeeded.
#[derive(Clone, Copy, Debug)]
pub(super) struct VerifiedViewerBinding {
    origin_spki_sha256: tunnel_transport::SpkiSha256,
    viewer_spki_sha256: tunnel_transport::SpkiSha256,
}

impl VerifiedViewerBinding {
    pub(super) fn matches(&self, identity: &TlsIdentity, origin: &VerifiedOrigin) -> bool {
        self.origin_spki_sha256 == origin.peer_spki_sha256()
            && self.viewer_spki_sha256 == identity.spki_sha256()
    }
}

// Idle exits keep a control WebSocket even without HTTP traffic. This
// sets the read size used while a frame is arriving. The vendored tungstenite
// patch releases that buffer while no frame is on its way. Message and frame
// limits stay unchanged.
const DEVICE_CONTROL_READ_BYTES: usize = 4 * 1024;
// One TLS record while a data frame is arriving. A larger frame still gets
// the room it needs. Idle sockets release the buffer. docs/relay-capacity.md
// has the measurements.
const DEVICE_DATA_READ_BYTES: usize = 16 * 1024;
// Consumer and filesystem sockets use the same idle-release path. Keep the
// arriving-frame read size at one TLS record rather than Axum's 128 KiB.
const CONSUMER_WS_READ_BYTES: usize = 16 * 1024;

/// The phase of a one-shot fixture barrier.  Every barrier below is the same
/// machine: idle -> armed -> held -> released, with a release from armed for
/// a barrier nothing ever reached.  A barrier is never reusable.
pub(crate) use tunnel_cluster_runtime::barrier::BarrierCore;

/// One-shot fixture seam immediately after authenticated owner admission and
/// immediately before Axum constructs the public WebSocket upgrade response.
/// It is optional and disabled on every ordinary relay path.  The harness can
/// arm it, observe the exact server-side point, close the client connection,
/// and release the handler without relying on a timing sleep or on guessing
/// whether a 101 response was already written.
#[derive(Clone, Debug)]
pub struct ConsumerUpgradeBarrier {
    /// One-shot [`BarrierPhase`] machine.  Rejecting a stale second arm must
    /// not reset the state of the first request that is already held at the
    /// upgrade point.
    state: Arc<BarrierCore>,
}

impl Default for ConsumerUpgradeBarrier {
    fn default() -> Self {
        Self {
            state: Arc::new(BarrierCore::new()),
        }
    }
}

impl ConsumerUpgradeBarrier {
    /// Arm exactly one public upgrade interception.  A second arm is rejected
    /// so stale notifications cannot be mistaken for the selected request.
    pub fn arm(&self) -> bool {
        self.state.arm()
    }

    /// Wait until the selected handler reaches the post-admission boundary.
    pub async fn wait_reached(&self) {
        self.state.wait_reached().await;
    }

    /// Release the handler after the client has disconnected.  The release is
    /// sticky, so a cancellation/reordering race cannot strand the handler.
    pub fn release(&self) {
        self.state.release();
    }

    pub fn hit_count(&self) -> u64 {
        self.state.hit_count()
    }

    /// Report whether the one-shot fixture handler is still holding the
    /// pre-upgrade admission.  This is intentionally an observation seam for
    /// race tests; production admission still uses `wait_before_upgrade` and
    /// `release` as before.
    pub fn is_held(&self) -> bool {
        self.state.is_held()
    }

    async fn wait_before_upgrade(&self, budget: Duration) {
        // The harness normally releases after observing the client
        // disconnect; the hold is bounded by `budget` regardless.
        self.state.hold_if_armed(budget).await;
    }
}

/// One-shot fixture seam immediately after the device's `HELLO` has been
/// received and parsed on an owner-local or forwarded device control socket, and
/// immediately before the relay registers the control stream and produces the
/// `WELCOME`.  It mirrors [`ConsumerUpgradeBarrier`] exactly: it is optional,
/// is `None` on every ordinary relay path, and changes no product behaviour
/// when absent.  The harness can arm it, observe the exact server-side point
/// between `HELLO` and `WELCOME`, change device ownership while the handler is
/// held, and release, without relying on a timing sleep.
///
/// Like [`ConsumerUpgradeBarrier`] and unlike [`PeerAdmissionBarrier`], a
/// released barrier is a *pass-through*, never a refusal: a later control
/// attach observes the failed `ARMED -> HELD` transition and proceeds
/// immediately.  It is nonetheless single-use, because `arm` only succeeds
/// from `IDLE`, so a fixture must make its phase order explicit and hold the
/// one control attach it actually intends to race.
#[derive(Clone, Debug)]
pub struct ControlAttachBarrier {
    /// One-shot [`BarrierPhase`] machine, identical to the consumer upgrade
    /// barrier so a stale second arm cannot reset the state of a request
    /// already held between HELLO and WELCOME.
    state: Arc<BarrierCore>,
}

impl Default for ControlAttachBarrier {
    fn default() -> Self {
        Self {
            state: Arc::new(BarrierCore::new()),
        }
    }
}

impl ControlAttachBarrier {
    /// Arm exactly one device control-attach interception.  A second arm is
    /// rejected so a stale notification cannot be mistaken for the selected
    /// control socket.
    pub fn arm(&self) -> bool {
        self.state.arm()
    }

    /// Wait until the selected handler reaches the post-HELLO, pre-WELCOME
    /// boundary.
    pub async fn wait_reached(&self) {
        self.state.wait_reached().await;
    }

    /// Release the held control attach.  The release is sticky, so a
    /// cancellation/reordering race cannot strand the handler.
    pub fn release(&self) {
        self.state.release();
    }

    pub fn hit_count(&self) -> u64 {
        self.state.hit_count()
    }

    /// Report whether the one-shot fixture handler is still holding the
    /// control attach between HELLO and WELCOME.
    pub fn is_held(&self) -> bool {
        self.state.is_held()
    }

    async fn wait_before_control_attach(&self, budget: Duration) {
        self.state.hold_if_armed(budget).await;
    }
}

pub use tunnel_cluster_runtime::barrier::{PeerAdmissionBarrier, PeerAdmissionScope};

use tunnel_cluster::{
    envelope::{
        Destination, InternalRequest, InternalRoute, RequestEnvelope, VerifiedPeerIdentity,
    },
    peer_frame::{PeerRecord, PeerRecordKind},
};

use crate::{
    actor::{
        ConsumerStreamRegistration, DataPath, DataRegistration, EchoOutcome, RelayError,
        RelayHandle, SessionKey, TerminalCleanupGuard,
    },
    config::RelayLimits,
    consumer_framing::{ConsumerRecordAssembler, ConsumerRecordCursor, ConsumerRecordLimit},
    consumer_write_diagnostics::{
        ConsumerIngressKind, ConsumerWriteOutcome, ConsumerWriteScope, send_until,
        send_until_or_expired,
    },
    health,
    peer_consumer_transport_diagnostics::{
        PeerConsumerDiagnosticContext, PeerConsumerDiagnosticH3Code, PeerConsumerDiagnosticRole,
        classify_h3_code,
    },
    peer_fault_diagnostics::{
        PeerFaultCause, PeerFaultContext, PeerFaultObserver, PeerFaultRole, TaskClosureCause,
        TaskClosureScope, TaskClosureStage,
    },
    peer_runtime::{
        InboundPeerRequest, OWNER_NOT_READY_RETRY_AFTER_MS, OwnerReadAt, PeerExchangeRecv,
        PeerExchangeSend, PeerIngressHandler, PeerOpenDiagnostic, PeerOpenDiagnosticStage,
        PeerRuntime, PeerRuntimeError, STREAM_LIMIT_RETRY_AFTER_MS, device_authentication_context,
        forwarded_caller_context,
    },
    peer_transport_diagnostics::{PeerTransportDiagnosticOutcome, PeerTransportDiagnosticRole},
    round_trip::PingClock,
    routing::{OwnerRoute, OwnerRoutingError, OwnerScope, ServiceResolutionError, ServiceTarget},
    runtime::StreamTerminalCause,
    wire::{self, MAX_BODY_BYTES, MAX_CONTROL_BYTES},
};

/// The bounded wait for one of the relay's own places.
pub(crate) mod call_line;
pub(crate) mod cloudfront;
/// Key proof in protocol on the device routes (task row E1-04).
pub(crate) mod device_proof;
pub(crate) mod exit_load;
mod exit_node_group;
pub(crate) mod exit_wait;
pub(crate) mod forward;
/// The two pumps of a device data stream between two relays.
mod forwarded_data;
/// The filesystem endpoint: descriptor, WSS upgrade and byte pump.
pub(crate) mod fs;
/// Lists of exit groups, kept for a moment.
mod kept_group;
/// The MASQUE carrier for authenticated device control/data sockets.
pub(crate) mod masque;
/// The bounded wait for a slot on a full exit.
mod waiting;
mod warm;

/// Take the original map after the other extractors have inspected it.
/// Implementing FromRequest makes this the last extractor. In particular
/// the WebSocket handshake still sees every protocol and upgrade header.
struct OwnedHeaders(HeaderMap);

impl<S: Send + Sync> axum::extract::FromRequest<S> for OwnedHeaders {
    type Rejection = std::convert::Infallible;

    async fn from_request(request: Request, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(request.into_parts().0.headers))
    }
}

/// Keep a peer receive reservation attached to the body through its last
/// socket or actor consumer. Unit fixtures may construct uncharged records;
/// those still transfer their existing owned bytes without another copy.
pub(super) fn into_peer_record_body(record: PeerRecord) -> Bytes {
    if record.reservation().is_some() {
        let body = record
            .into_charged_body()
            .expect("a present peer reservation is transferred with its body");
        Bytes::from_owner(body)
    } else {
        record.into_released_body()
    }
}

#[cfg(test)]
mod peer_record_body_tests {
    use bytes::Bytes;
    use tunnel_cluster::peer_frame::ConnectionBudget;

    use super::{PeerRecord, PeerRecordKind, into_peer_record_body};

    #[test]
    fn uncharged_peer_body_moves_without_copying() {
        let body = Bytes::from(vec![1, 2, 3]);
        let ptr = body.as_ptr();
        let record = PeerRecord::new(PeerRecordKind::CompleteDeviceData, body)
            .expect("synthetic device-data record");

        let body = into_peer_record_body(record);

        assert_eq!(body.as_ptr(), ptr);
        assert_eq!(&body[..], &[1, 2, 3]);
    }

    #[test]
    fn charged_peer_body_keeps_its_reservation_until_drop() {
        let connection = ConnectionBudget::new();
        let budget = connection.open_stream().expect("open test stream");
        let record = budget
            .record(
                PeerRecordKind::CompleteDeviceData,
                Bytes::from_static(&[4, 5, 6]),
            )
            .expect("charge synthetic device-data record");
        assert_ne!(connection.reserved_bytes(), 0);

        let body = into_peer_record_body(record);

        assert_eq!(&body[..], &[4, 5, 6]);
        assert_ne!(connection.reserved_bytes(), 0);
        drop(body);
        assert_eq!(connection.reserved_bytes(), 0);
    }
}

/// Per-owner-scope consumer admission permits.
///
/// The relay-global [`Semaphore`] bounds the process but not a tenant, so one
/// tenant's in-flight operations could refuse every other tenant's public
/// request for the whole operation round trip.  The scope chosen here is the
/// canonical `(tenant_id, device_id)` owner scope already used by owner
/// resolution, the durable catalog keys and the owner token in
/// docs/cluster.md: it is exactly the owner an admitted operation targets, its
/// cardinality is already bounded by `max_devices`, and a tenant cannot widen
/// its own allowance by minting additional principals.
///
/// A scope entry exists only while it holds at least one permit, so the map is
/// bounded by the relay-global permit count rather than by the catalog.
/// Calls waiting for a full exit are bounded separately by [`waiting::WaitLimits`].
///
/// The map is owned by one registry task, started by the first reservation on
/// the runtime that makes it.  A reservation is a request to that task, so
/// the lookup, the entry creation and the acquisition are one step of one
/// owner and a concurrent release cannot reclaim an entry a caller is about
/// to acquire from.  A permit returns its capacity to its scope's semaphore
/// the moment it is dropped, from any context; the registry reclaims the
/// idle entries that leaves behind before it serves its next request.
pub struct ScopedAdmission {
    permits: usize,
    /// Whether one caller must leave places on an exit to others.
    shared: bool,
    waits: waiting::WaitLimits,
    /// Relay-wide permits that calls which waited may hold. The rest stay
    /// free for calls that did not wait.
    after_wait: Arc<Semaphore>,
    /// The relay-wide permits, which one exit may not use up.
    relay: Arc<Semaphore>,
    /// Places for calls whose caller has left and whose exit has not answered.
    abandoned: Arc<Semaphore>,
    /// Where calls wait when the relay itself is full.
    line: call_line::CallLine,
    requests: OnceLock<mpsc::Sender<ScopedAdmissionRequest>>,
    signal: Arc<waiting::Signal>,
    /// With `local-first` exit groups, the calls that one exit may run.
    local_first: Option<usize>,
    /// How long a list of a group is kept, and whether one is.
    group_list: Duration,
    keeps_groups: bool,
}

/// How many calls one exit may have open for each relay-wide permit that is
/// still free.
///
/// Without this a few exits that answer nothing, or only slowly, hold every
/// permit of the relay, and calls to all others are refused (LOSS-08). With it
/// the last permits go to exits with few open calls, and an exit with nothing
/// open needs only a free permit. It ends no call. One busy exit still reaches
/// its limit when the relay has twice as many permits, as by default, and two
/// at once reach 15/16 of it. This is the dynamic threshold of Choudhury and
/// Hahne for shared buffers (IEEE/ACM Transactions on Networking 6(2), 1998).
const OPEN_FOR_EACH_FREE_PERMIT: usize = 8;

/// How soon a call that waits because permits are short is looked at again. A
/// relay-wide permit can come back without the slot that wakes the registry.
const SHORT_PERMITS_RECHECK: Duration = Duration::from_millis(10);

/// Calls that may stay open to silent exits after their callers have left, for
/// each relay-wide permit.
///
/// Such a call gives its relay-wide permit back, but it holds 35 to 70 KiB
/// until its deadline (measured with empty and 64 KiB requests). This bounds
/// that memory: 512 calls by default, about 35 MiB. A call that finds no place
/// here keeps its relay-wide permit, as every call did before. One exit gets at
/// most as many places as it has slots, by default an eighth of them.
const ABANDONED_FOR_EACH_PERMIT: usize = 4;

/// Requests queued for the registry task.  The task answers each request without
/// waiting on anything, so the queue only absorbs a burst; a caller that
/// finds it full waits for a slot rather than being refused.
const SCOPED_ADMISSION_QUEUE: usize = 64;

enum ScopedAdmissionRequest {
    Group(exit_node_group::Turn),
    Wait(waiting::Wait),
    /// What this relay last read of a group.
    Lists(kept_group::ListCall),
    /// Count a call that another relay forwarded to an exit of this one.
    Watch {
        call: exit_load::Behind,
        reply: oneshot::Sender<Arc<exit_load::CallWatch>>,
    },
    Acquire {
        scope: OwnerScope,
        caller: Uuid,
        /// For a call of the HTTP proxy, from whose answer groups learn.
        service: Option<Uuid>,
        reply: oneshot::Sender<Option<ScopedAdmissionPermit>>,
    },
    #[cfg(test)]
    InFlight {
        scope: OwnerScope,
        reply: oneshot::Sender<usize>,
    },
    #[cfg(test)]
    TrackedScopes {
        reply: oneshot::Sender<usize>,
    },
    #[cfg(test)]
    Waiting {
        reply: oneshot::Sender<usize>,
    },
}

impl ScopedAdmission {
    /// Build a registry whose effective per-scope bound is
    /// `min(per_owner, global)`.  The relay-global permit is always reserved
    /// first, so a configured per-owner allowance above the process bound
    /// could never be granted; clamping keeps the refusal attributable to the
    /// bound that actually applies.
    pub fn for_limits(limits: &RelayLimits, relay: Arc<Semaphore>) -> Arc<Self> {
        Self::build(
            limits.max_pending_operations_per_owner,
            (limits.max_pending_operations, relay),
            limits.waiting_per_exit(),
            limits.permits_after_wait(),
            limits.shares_exits(),
            limits.max_waiting_calls,
            (
                (limits.exit_groups == crate::config::ExitGroups::LocalFirst)
                    .then_some(limits.max_streams_per_device),
                limits.exit_group_list,
            ),
        )
    }

    #[cfg(test)]
    pub(crate) fn new(per_owner: usize, global: usize) -> Arc<Self> {
        Self::with_waiting(
            per_owner,
            global,
            crate::config::DEFAULT_MAX_WAITING_PER_EXIT,
        )
    }

    #[cfg(test)]
    fn with_waiting(per_owner: usize, global: usize, per_exit: usize) -> Arc<Self> {
        // Nothing in these tests takes a relay-wide permit.
        let relay = Arc::new(Semaphore::new(global));
        Self::build(
            per_owner,
            (global, relay),
            per_exit,
            global,
            false,
            0,
            (None, Duration::ZERO),
        )
    }

    /// As [`Self::with_waiting`], with places kept free for other callers.
    #[cfg(test)]
    fn shared(per_owner: usize, per_exit: usize) -> Arc<Self> {
        let relay = Arc::new(Semaphore::new(4 * per_owner));
        Self::build(
            per_owner,
            (4 * per_owner, relay),
            per_exit,
            per_owner,
            true,
            0,
            (None, Duration::ZERO),
        )
    }

    fn build(
        per_owner: usize,
        (global, relay): (usize, Arc<Semaphore>),
        per_exit: usize,
        after_wait: usize,
        shared: bool,
        waiting_calls: usize,
        (local_first, group_list): (Option<usize>, Duration),
    ) -> Arc<Self> {
        Arc::new(Self {
            line: call_line::CallLine::new(Arc::clone(&relay), waiting_calls),
            relay,
            shared,
            abandoned: Arc::new(Semaphore::new(
                global.saturating_mul(ABANDONED_FOR_EACH_PERMIT),
            )),
            permits: per_owner.min(global).max(1),
            waits: waiting::WaitLimits::new(per_exit),
            after_wait: Arc::new(Semaphore::new(after_wait.max(1))),
            requests: OnceLock::new(),
            signal: Arc::default(),
            local_first,
            group_list,
            keeps_groups: !group_list.is_zero(),
        })
    }

    /// Places for calls whose caller has left.
    fn abandoned(&self) -> Arc<Semaphore> {
        Arc::clone(&self.abandoned)
    }

    /// Count a call that another relay forwarded to `exit`, with this relay's
    /// own, for the choice in a group. `None` when calls take turns.
    pub(crate) async fn watch(&self, call: exit_load::Behind) -> Option<Arc<exit_load::CallWatch>> {
        self.local_first?;
        let (reply, answer) = oneshot::channel();
        self.requests()
            .send(ScopedAdmissionRequest::Watch { call, reply })
            .await
            .ok()?;
        answer.await.ok()
    }

    /// The effective per-scope bound after clamping.
    #[cfg(test)]
    pub(crate) fn permits(&self) -> usize {
        self.permits
    }

    fn requests(&self) -> &mpsc::Sender<ScopedAdmissionRequest> {
        self.requests.get_or_init(|| {
            let (requests, queued) = mpsc::channel(SCOPED_ADMISSION_QUEUE);
            tokio::spawn(run_scoped_admission(
                queued,
                (self.permits, self.shared),
                self.waits,
                Arc::clone(&self.relay),
                Arc::clone(&self.signal),
                self.local_first.map(exit_load::Loads::new),
                kept_group::GroupLists::new(self.group_list),
            ));
            requests
        })
    }

    /// Reserve one permit for `scope`, or return `None` when this scope already
    /// holds its full allowance, `caller` holds its share of it, or a free
    /// permit belongs to a waiting call.  A caller that stops waiting loses nothing:
    /// a permit granted to it after it left is released as it is dropped.
    /// `None` is also the answer if the registry task is gone, which only
    /// happens while its runtime shuts down.
    pub async fn try_acquire(
        &self,
        scope: OwnerScope,
        caller: Uuid,
    ) -> Option<ScopedAdmissionPermit> {
        self.acquire(scope, caller, None).await
    }

    /// As [`Self::try_acquire`], for a call of the HTTP proxy. How such calls
    /// go counts for the choice in a group.
    pub(crate) async fn try_call(
        &self,
        call: exit_load::Behind,
        caller: Uuid,
    ) -> Option<ScopedAdmissionPermit> {
        self.acquire(call.exit, caller, Some(call.service)).await
    }

    async fn acquire(
        &self,
        scope: OwnerScope,
        caller: Uuid,
        service: Option<Uuid>,
    ) -> Option<ScopedAdmissionPermit> {
        let (reply, answer) = oneshot::channel();
        self.requests()
            .send(ScopedAdmissionRequest::Acquire {
                scope,
                caller,
                service,
                reply,
            })
            .await
            .ok()?;
        answer.await.ok().flatten()
    }

    /// Permits currently held for `scope`.
    #[cfg(test)]
    pub(crate) async fn in_flight(&self, scope: OwnerScope) -> usize {
        let (reply, answer) = oneshot::channel();
        self.requests()
            .send(ScopedAdmissionRequest::InFlight { scope, reply })
            .await
            .expect("scoped admission registry");
        answer.await.expect("scoped admission registry")
    }

    /// Calls currently waiting for a full exit.
    #[cfg(test)]
    pub(crate) async fn waiting(&self) -> usize {
        let (reply, answer) = oneshot::channel();
        self.requests()
            .send(ScopedAdmissionRequest::Waiting { reply })
            .await
            .expect("scoped admission registry");
        answer.await.expect("scoped admission registry")
    }

    /// Scope entries currently tracked.  An entry without a held permit is a
    /// leak, so this is the bound the release path must keep.
    #[cfg(test)]
    pub(crate) async fn tracked_scopes(&self) -> usize {
        let (reply, answer) = oneshot::channel();
        self.requests()
            .send(ScopedAdmissionRequest::TrackedScopes { reply })
            .await
            .expect("scoped admission registry");
        answer.await.expect("scoped admission registry")
    }
}

/// The places of one exit, and who holds them.
struct ExitPlaces {
    free: Arc<Semaphore>,
    /// Empty when exits are not shared.
    callers: OpenCalls<Uuid>,
}

/// How many calls each caller has open. Each permit holds a clone of its
/// caller's entry, so the count of clones is the caller's calls, whatever way
/// one ends.
struct OpenCalls<Caller> {
    callers: HashMap<Caller, Arc<()>>,
    /// Entries after which those without calls are dropped.
    crowded: usize,
}

impl<Caller> Default for OpenCalls<Caller> {
    fn default() -> Self {
        Self {
            callers: HashMap::new(),
            crowded: 0,
        }
    }
}

impl<Caller: Eq + std::hash::Hash> OpenCalls<Caller> {
    fn held(&self, caller: Caller) -> usize {
        self.callers
            .get(&caller)
            .map_or(0, |calls| Arc::strong_count(calls) - 1)
    }

    /// Count one more call of `caller`.
    fn count(&mut self, caller: Caller) -> Arc<()> {
        // Twice as many entries as the last walk left means that a walk costs
        // each new caller a few steps, however many there are.
        if self.callers.len() > self.crowded {
            self.callers.retain(|_, calls| Arc::strong_count(calls) > 1);
            self.crowded = 2 * self.callers.len() + 8;
        }
        Arc::clone(self.callers.entry(caller).or_default())
    }
}

/// Why a caller got no place now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NoPlace {
    /// Nobody gets one.
    Exit,
    /// The free places are for callers that hold fewer.
    Caller,
}

impl ExitPlaces {
    fn new(places: usize) -> Self {
        Self {
            free: Arc::new(Semaphore::new(places)),
            callers: OpenCalls::default(),
        }
    }

    fn may_take(&self, caller: Uuid) -> bool {
        crate::config::caller_may_take(self.callers.held(caller), self.free.available_permits())
    }
}

/// The registry task: the only owner of the scope map and the waiting calls.
async fn run_scoped_admission(
    mut requests: mpsc::Receiver<ScopedAdmissionRequest>,
    (permits, shared): (usize, bool),
    waits: waiting::WaitLimits,
    relay: Arc<Semaphore>,
    signal: Arc<waiting::Signal>,
    mut loads: Option<exit_load::Loads>,
    mut lists: kept_group::GroupLists,
) {
    let local_first = loads.is_some();
    let mut turns = exit_node_group::Turns::default();
    let mut waiters = waiting::Waiters::default();
    let mut scopes: HashMap<OwnerScope, ExitPlaces> = HashMap::new();
    // The calls of each caller, by tenant, on all exits of this relay, when
    // they share.
    let mut callers = OpenCalls::default();
    // Set while a call may be waiting for a relay-wide permit to come free.
    let short = std::cell::Cell::new(false);
    loop {
        // `Notify` keeps one wake-up, so a permit dropped at any point below
        // brings this task back for the calls that wait for it.
        let request = tokio::select! {
            () = signal.wake.notified() => None,
            () = tokio::time::sleep(SHORT_PERMITS_RECHECK), if short.get() => None,
            request = requests.recv() => match request {
                Some(request) => Some(request),
                None => return,
            },
        };
        // Drop idle entries.  Only this task acquires, so an entry with its
        // full allowance available has no holder and none can appear before
        // the request below is served.  Waiting until half as many permits
        // came back as there are entries keeps the walk's cost at a few
        // entries for each request, also while thousands of devices hold a
        // stream; idle entries never outnumber the others by more than that.
        let returned = signal.released.load(Ordering::Acquire);
        if returned > 0 && returned * 2 >= scopes.len() {
            // A permit dropped from here on counts for the next walk.
            signal.released.fetch_sub(returned, Ordering::AcqRel);
            scopes.retain(|_, exit| exit.free.available_permits() < permits);
        }
        if signal.departed.swap(false, Ordering::AcqRel) {
            waiters.prune();
        }
        // Before the borrow of the loads below, which every permit needs.
        let request = match request {
            Some(ScopedAdmissionRequest::Watch { call, reply }) => {
                if let Some(loads) = &mut loads {
                    let _ = reply.send(loads.begin_any(call));
                }
                continue;
            }
            Some(ScopedAdmissionRequest::Lists(ask)) => {
                lists.answer(ask);
                continue;
            }
            Some(ScopedAdmissionRequest::Group(mut turn)) => {
                if let Some(loads) = &mut loads {
                    turns.arrange(&mut turn, loads);
                }
                Some(ScopedAdmissionRequest::Group(turn))
            }
            request => request,
        };
        short.set(false);
        // A place for a call of `caller` to this service, or for a session.
        // `own` is the relay-wide permit that a new call has taken already and
        // one that waits has not.
        let mut place =
            |scope: OwnerScope, service: Option<Uuid>, caller, own: usize, tries: bool| {
                let exit = scopes
                    .entry(scope)
                    .or_insert_with(|| ExitPlaces::new(permits));
                let open = permits.saturating_sub(exit.free.available_permits());
                if open < permits
                    && open
                        > relay
                            .available_permits()
                            .saturating_mul(OPEN_FOR_EACH_FREE_PERMIT)
                {
                    short.set(true);
                    return Err(NoPlace::Exit);
                }
                // One call at a time finds out whether a service of an exit answers
                // again. Its caller's share may be calls that hang there. The
                // services share the exit's places, so the last one stays free.
                let tries = tries && exit.free.available_permits() > 1;
                if open < permits && shared && !tries && !exit.may_take(caller) {
                    return Err(NoPlace::Caller);
                }
                // The same rule for the relay's own permits. Without it a caller
                // whose calls hang on a few exits holds them all, and the rule
                // above then closes those exits to everyone (LOSS-08).
                if open < permits
                    && shared
                    && !crate::config::caller_may_take(
                        callers.held((scope.tenant_id, caller)),
                        relay.available_permits().saturating_add(own),
                    )
                {
                    short.set(true);
                    return Err(NoPlace::Caller);
                }
                let permit = Arc::clone(&exit.free)
                    .try_acquire_owned()
                    .map_err(|_| NoPlace::Exit)?;
                let loads = loads.as_ref();
                Ok(ScopedAdmissionPermit {
                    signal: Arc::clone(&signal),
                    permit: Some(permit),
                    caller: shared.then(|| exit.callers.count(caller)),
                    relay: RelayShare {
                        _caller: shared.then(|| callers.count((scope.tenant_id, caller))),
                        after_wait: None,
                    },
                    watch: loads.zip(service).and_then(|(loads, service)| {
                        loads.begin(exit_load::Behind {
                            exit: scope,
                            service,
                        })
                    }),
                    _session: loads
                        .filter(|_| service.is_none())
                        .and_then(|loads| loads.begin_session(scope)),
                })
            };
        // Serve waiting calls first. A slot that none of them needs is then
        // free for the request below.
        waiters.serve(&mut turns, |call, caller| {
            place(call.exit, Some(call.service), caller, 0, false)
        });
        match request {
            None
            | Some(ScopedAdmissionRequest::Watch { .. } | ScopedAdmissionRequest::Lists(_)) => {
                continue;
            }
            // A new call never takes a slot ahead of one that is waiting for
            // it. One whose caller holds its share does not wait for this one.
            Some(ScopedAdmissionRequest::Group(turn)) => {
                turns.reserve(turn, local_first, |call, caller, tries| {
                    if waiters.waits_for(call.exit) {
                        return Err(NoPlace::Exit);
                    }
                    place(call.exit, Some(call.service), caller, 1, tries)
                });
            }
            Some(ScopedAdmissionRequest::Wait(wait)) => waiters.join(wait, waits, shared),
            Some(ScopedAdmissionRequest::Acquire {
                scope,
                caller,
                service,
                reply,
            }) => {
                let permit = (!waiters.waits_for(scope))
                    .then(|| place(scope, service, caller, 1, false).ok())
                    .flatten();
                // A caller that left drops the permit with the reply, which
                // releases it and marks its entry for reclaim.
                let _ = reply.send(permit);
            }
            #[cfg(test)]
            Some(ScopedAdmissionRequest::InFlight { scope, reply }) => {
                let _ = reply.send(scopes.get(&scope).map_or(0, |exit| {
                    permits.saturating_sub(exit.free.available_permits())
                }));
                continue;
            }
            #[cfg(test)]
            Some(ScopedAdmissionRequest::TrackedScopes { reply }) => {
                let _ = reply.send(scopes.len());
                continue;
            }
            #[cfg(test)]
            Some(ScopedAdmissionRequest::Waiting { reply }) => {
                let _ = reply.send(waiters.len());
                continue;
            }
        }
        waiters.serve(&mut turns, |call, caller| {
            place(call.exit, Some(call.service), caller, 0, false)
        });
    }
}

/// What a call has beside its relay-wide permit, and gives back with it.
#[derive(Default)]
pub(crate) struct RelayShare {
    /// Counts the call for its caller on the relay.
    _caller: Option<Arc<()>>,
    /// Held for as long as a call that waited runs.
    after_wait: Option<OwnedSemaphorePermit>,
}

/// One reserved per-scope admission permit.  It is released exactly once, on
/// drop, which covers every handler exit path including cancellation: an
/// abandoned request drops the handler future, and an abandoned upgrade drops
/// the guard the upgrade closure captured.
pub struct ScopedAdmissionPermit {
    signal: Arc<waiting::Signal>,
    permit: Option<OwnedSemaphorePermit>,
    /// Counts this call for its caller on its exit.
    caller: Option<Arc<()>>,
    relay: RelayShare,
    /// Counts the call for the choice in a group, with `local-first`.
    watch: Option<Arc<exit_load::CallWatch>>,
    /// Counts what is no such call, for as long as it runs.
    _session: Option<exit_load::Place>,
}

impl ScopedAdmissionPermit {
    /// The relay-wide share, which a call gives back before the exit's slot
    /// when its caller has left.
    pub(super) fn take_share(&mut self) -> RelayShare {
        std::mem::take(&mut self.relay)
    }
}

impl Drop for ScopedAdmissionPermit {
    fn drop(&mut self) {
        // `take` makes the release idempotent in the type: the owned permit
        // returns its capacity when this statement's temporary is dropped, and
        // only then is the now-idle entry marked for the registry to reclaim
        // and the registry woken for any call that waits for the slot.
        drop(self.caller.take());
        if self.permit.take().is_none() {
            return;
        }
        self.signal.released.fetch_add(1, Ordering::Release);
        self.signal.wake.notify_one();
    }
}

impl HttpState {
    /// Checks one provider-neutral caller and gives it one of the relay's own
    /// places, after a short wait if the relay is full.
    pub(crate) async fn enter(
        &self,
        credentials: CallerCredentials<'_>,
        context: CallerRequestContext<'_>,
        trusted_context: Option<&TrustedCallerContext>,
        connection: Option<&tunnel_transport::ConnectionStanding>,
    ) -> Result<(VerifiedCaller, OwnedSemaphorePermit), NotEntered> {
        self.enter_after_precheck(credentials, context, trusted_context, connection, None)
            .await
    }

    // A provider may have spent the proof before a readiness wait. A
    // retained result belongs only to the current request and route.
    async fn enter_after_precheck(
        &self,
        credentials: CallerCredentials<'_>,
        context: CallerRequestContext<'_>,
        trusted_context: Option<&TrustedCallerContext>,
        connection: Option<&tunnel_transport::ConnectionStanding>,
        retained: Option<RetainedCaller>,
    ) -> Result<(VerifiedCaller, OwnedSemaphorePermit), NotEntered> {
        let verify = async |retained: Option<RetainedCaller>| {
            match retained {
                Some(caller) => caller.current(),
                None => {
                    self.caller_auth
                        .verify(credentials, context, trusted_context)
                        .await
                }
            }
            .map_err(NotEntered::Refused)
        };
        let caller = verify(retained).await?;
        // Its connection keeps its place from now on, also while the call
        // waits for one (M6-C946).
        if !keeps_its_place(connection) {
            return Err(NotEntered::Full);
        }
        let line = &self.scoped_admission.line;
        if let Some(place) = line.place_now() {
            return Ok((caller, place));
        }
        let identity = caller.admission_key();
        let expires_at = caller.expires_at;
        let caller_key = tunnel_catalog::CallerKey::from_bytes(identity);
        let retained = RetainedCaller::for_wait(&self.caller_auth, context.route, caller);
        let counters = self.handle.http_forward_diagnostics().call_waits();
        let place = line.place_later(caller_key, counters).await;
        let place = place.ok_or(NotEntered::Full)?;
        // A relay that left its group during the wait passes no call on. The
        // routes read this before the wait, and the owner of an exit on
        // another relay reads its own side when the call gets there.
        if !cluster_is_ready(self) {
            return Err(NotEntered::Unready);
        }
        // Reusable credentials must still verify against the current keys.
        let mut caller = verify(retained).await?;
        if caller.admission_key() != identity {
            return Err(NotEntered::Refused(CallerAuthError::InvalidContext));
        }
        caller.expires_at = caller.expires_at.min(expires_at);
        if !caller.is_live_at(Utc::now()) {
            return Err(NotEntered::Refused(CallerAuthError::Expired));
        }
        Ok((caller, place))
    }
}

/// Never stored in shared state or carried over a peer link. The normal
/// catalog lookup and operation-specific grant check still follow admission.
struct RetainedCaller(VerifiedCaller);

impl RetainedCaller {
    fn for_wait(auth: &CallerAuth, route: CallerRoute, caller: VerifiedCaller) -> Option<Self> {
        auth.policy_for(route)
            .single_use_credentials()
            .then_some(Self(caller))
    }

    fn current(self) -> Result<VerifiedCaller, CallerAuthError> {
        if self.0.is_live_at(Utc::now()) {
            Ok(self.0)
        } else {
            Err(CallerAuthError::Expired)
        }
    }
}

/// Why [`HttpState::enter`] turned a call away. Nothing reached an exit.
pub(crate) enum NotEntered {
    Full,
    Unready,
    Refused(CallerAuthError),
}

impl NotEntered {
    fn response(&self, route: &'static str) -> Response {
        match self {
            Self::Full => admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS),
            Self::Unready => cluster_unready_error(),
            Self::Refused(error) => caller_authentication_response(error, route),
        }
    }
}

/// What every route works with. A route's layers and extractors each copy it
/// for each request, so a copy is one shared handle.
#[derive(Clone)]
pub(crate) struct HttpState {
    fields: Arc<HttpStateFields>,
    /// Request router's effective policy table.  Most routes use the shared
    /// listener policy; an explicit proxy mount may carry its own immutable
    /// policy without copying the rest of the listener state.
    caller_auth: Arc<CallerAuth>,
}

impl core::ops::Deref for HttpState {
    type Target = HttpStateFields;

    fn deref(&self) -> &Self::Target {
        &self.fields
    }
}

impl From<HttpStateFields> for HttpState {
    fn from(fields: HttpStateFields) -> Self {
        let caller_auth = Arc::clone(&fields.caller_auth);
        Self {
            fields: Arc::new(fields),
            caller_auth,
        }
    }
}

impl HttpState {
    pub(crate) fn with_caller_auth(&self, caller_auth: Arc<CallerAuth>) -> Self {
        Self {
            fields: Arc::clone(&self.fields),
            caller_auth,
        }
    }
}

/// Only typed values inserted by an embedding host or the dedicated pinned
/// consumer TLS listener can reach a caller verifier. There is no identity
/// header fallback.
#[derive(Clone, Debug, Default)]
pub(crate) struct CallerRequestExtensions {
    pub(crate) trusted_context: Option<TrustedCallerContext>,
    pub(crate) transport_identity: Option<tunnel_catalog::VerifiedTransportIdentity>,
}

impl<S> FromRequestParts<S> for CallerRequestExtensions
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(caller_request_extensions(&parts.extensions))
    }
}

pub(crate) fn caller_request_extensions(extensions: &Extensions) -> CallerRequestExtensions {
    let transport_identity = extensions.get::<VerifiedConsumerProxy>().and_then(|proxy| {
        Some(tunnel_catalog::VerifiedTransportIdentity {
            spki_sha256: *proxy.spki_sha256().as_bytes(),
            certificate_not_before: chrono::DateTime::from_timestamp(
                proxy.certificate_not_before(),
                0,
            )?,
            certificate_expires_at: chrono::DateTime::from_timestamp(
                proxy.certificate_expires_at(),
                0,
            )?,
        })
    });
    CallerRequestExtensions {
        trusted_context: extensions.get::<TrustedCallerContext>().cloned(),
        transport_identity,
    }
}

// Calls copy the handle; only a test makes a second state of these.
#[derive(Clone)]
pub(crate) struct HttpStateFields {
    /// Shared, so that a socket's task holds one pointer to it.
    pub(crate) handle: Arc<RelayHandle>,
    pub(crate) catalog: Option<SharedCatalog>,
    pub(crate) caller_auth: Arc<CallerAuth>,
    pub(crate) limits: RelayLimits,
    /// Reserved before reading a request body; bounds aggregate materialization.
    /// This is the relay-global process bound and is deliberately not
    /// tenant-scoped, so it is always paired with `scoped_admission` below.
    pub(crate) admission: Arc<Semaphore>,
    /// Per-`(tenant_id, device_id)` consumer admission bound, reserved after
    /// the authenticated catalog identity is known and layered under
    /// `admission`.  Without it, one tenant's in-flight operations hold every
    /// relay-global permit for their whole round trip and every other tenant's
    /// public request receives the typed admission-limit refusal, which
    /// contradicts the multi-user isolation requirement in AGENTS.md and the
    /// tenant-scoped invariants in docs/cluster.md.
    pub(crate) scoped_admission: Arc<ScopedAdmission>,
    /// What connections through the HTTP proxy hold of both.
    pub(crate) connects: Arc<forward::Places>,
    /// Optional cluster forwarding context.  `None` preserves the local M1/M2
    /// listener behavior for single-relay deployments and existing tests.
    pub(crate) peer: Option<Arc<PeerRuntime>>,
    /// Fixture-only one-shot gate after owner admission and before public
    /// WebSocket upgrade response construction.
    pub(crate) consumer_upgrade_barrier: Option<Arc<ConsumerUpgradeBarrier>>,
    /// Fixture-only one-shot gate after public readiness and exact owner-route
    /// resolution but before the remote H3 admission attempt.
    pub(crate) peer_admission_barrier: Option<Arc<PeerAdmissionBarrier>>,
    /// Fixture-only one-shot gate on a device control socket,
    /// after the device's HELLO is received and before the relay registers
    /// the control stream and emits the WELCOME.  `None` on every ordinary
    /// relay path, including every consumer route.
    pub(crate) control_attach_barrier: Option<Arc<ControlAttachBarrier>>,
    /// The `http-forward/1` export served on this relay's public routes.  `None`
    /// (every production caller today) leaves the HTTP routes answering 404:
    /// per-profile allowlists are implementation gate 5.
    pub(crate) http_forward: Option<Arc<crate::http::forward::HttpForwardExports>>,
    /// Key proof in protocol (task row E1-04).  `None` on every relay that
    /// was not configured for it: device sockets then need a TLS identity.
    pub(crate) device_key_proof: Option<device_proof::DeviceKeyProof>,
}

/// Build both public consumer and device WebSocket routes. Run this router
/// through `tunnel_transport::serve` so identities come from verified TLS.
pub fn router(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    limits: RelayLimits,
) -> Router {
    router_with_peer(handle, catalog, oidc, limits, None)
}

/// Build public and device routes with an optional direct owner-forwarding
/// runtime.  The runtime must be initialized before the listener is marked
/// ready; handlers never construct a peer client lazily.
pub fn router_with_peer(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    limits: RelayLimits,
    peer: Option<Arc<PeerRuntime>>,
) -> Router {
    Router::new()
        .merge(consumer_router_with_peer(
            handle.clone(),
            catalog.clone(),
            oidc,
            limits.clone(),
            peer.clone(),
        ))
        .merge(device_router_with_peer(handle, Some(catalog), limits, peer))
}

/// Build public and device routes with a provider-neutral caller policy.
/// `CallerAuth::deny_by_default` lets an embedding configure only the routes
/// assigned to external identities.
pub fn router_with_caller_auth(
    handle: RelayHandle,
    catalog: SharedCatalog,
    caller_auth: Arc<CallerAuth>,
    limits: RelayLimits,
) -> Router {
    Router::new()
        .merge(consumer_router_with_caller_auth(
            handle.clone(),
            catalog.clone(),
            caller_auth,
            limits.clone(),
        ))
        .merge(device_router_with_peer(handle, Some(catalog), limits, None))
}

pub fn consumer_router(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    limits: RelayLimits,
) -> Router {
    consumer_router_with_peer(handle, catalog, oidc, limits, None)
}

/// Build consumer routes with a provider-neutral caller policy table.
pub fn consumer_router_with_caller_auth(
    handle: RelayHandle,
    catalog: SharedCatalog,
    caller_auth: Arc<CallerAuth>,
    limits: RelayLimits,
) -> Router {
    consumer_router_with_caller_auth_and_peer_and_barriers(
        handle,
        catalog,
        caller_auth,
        limits,
        None,
        None,
        None,
        None,
        crate::health::ReadinessChecks::default(),
    )
}

/// Build consumer routes with optional direct owner forwarding.
pub fn consumer_router_with_peer(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    limits: RelayLimits,
    peer: Option<Arc<PeerRuntime>>,
) -> Router {
    consumer_router_with_peer_and_barrier(handle, catalog, oidc, limits, peer, None)
}

/// Build consumer routes with an optional fixture-only post-admission barrier.
/// The barrier is intentionally separate from the normal public API path so
/// production callers retain the existing no-gate behavior.
pub fn consumer_router_with_peer_and_barrier(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    limits: RelayLimits,
    peer: Option<Arc<PeerRuntime>>,
    consumer_upgrade_barrier: Option<Arc<ConsumerUpgradeBarrier>>,
) -> Router {
    consumer_router_with_peer_and_barriers(
        handle,
        catalog,
        oidc,
        limits,
        peer,
        consumer_upgrade_barrier,
        None,
        None,
        crate::health::ReadinessChecks::default(),
    )
}

/// Build consumer routes with the two independent fixture-only seams. The
/// pre-H3 admission barrier is deliberately separate from the older post-
/// admission upgrade barrier; ordinary production callers pass `None` for
/// both and retain the existing route.
#[allow(clippy::too_many_arguments)]
pub fn consumer_router_with_peer_and_barriers(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    limits: RelayLimits,
    peer: Option<Arc<PeerRuntime>>,
    consumer_upgrade_barrier: Option<Arc<ConsumerUpgradeBarrier>>,
    peer_admission_barrier: Option<Arc<PeerAdmissionBarrier>>,
    http_forward: Option<crate::http::forward::HttpForwardExports>,
    readiness: crate::health::ReadinessChecks,
) -> Router {
    let caller_auth = Arc::new(CallerAuth::oidc(oidc).expect("valid OIDC caller policy"));
    consumer_router_with_caller_auth_and_peer_and_barriers(
        handle,
        catalog,
        caller_auth,
        limits,
        peer,
        consumer_upgrade_barrier,
        peer_admission_barrier,
        http_forward,
        readiness,
    )
}

/// Build consumer routes with one provider-neutral route policy table.
/// Admission and peer ownership use this same table; route handlers do not
/// create provider-specific fallback paths.
#[allow(clippy::too_many_arguments)]
pub fn consumer_router_with_caller_auth_and_peer_and_barriers(
    handle: RelayHandle,
    catalog: SharedCatalog,
    caller_auth: Arc<CallerAuth>,
    limits: RelayLimits,
    peer: Option<Arc<PeerRuntime>>,
    consumer_upgrade_barrier: Option<Arc<ConsumerUpgradeBarrier>>,
    peer_admission_barrier: Option<Arc<PeerAdmissionBarrier>>,
    http_forward: Option<crate::http::forward::HttpForwardExports>,
    readiness: crate::health::ReadinessChecks,
) -> Router {
    let admission = Arc::new(Semaphore::new(limits.max_pending_operations));
    let scoped_admission = ScopedAdmission::for_limits(&limits, Arc::clone(&admission));
    let _ = handle.exit_counts().set(Arc::clone(&scoped_admission));
    let state = HttpState::from(HttpStateFields {
        handle: Arc::new(handle),
        catalog: Some(catalog),
        caller_auth,
        scoped_admission,
        admission,
        connects: Arc::default(),
        limits: limits.clone(),
        peer,
        consumer_upgrade_barrier,
        peer_admission_barrier,
        control_attach_barrier: None,
        http_forward: http_forward.map(Arc::new),
        device_key_proof: None,
    });
    let proxy_only = state
        .http_forward
        .as_ref()
        .is_some_and(|exports| crate::http::forward::is_http_proxy_only(exports));
    let proxy_mounts = state
        .http_forward
        .as_ref()
        .map(|exports| exports.proxy_mounts().to_vec())
        .unwrap_or_default();
    let embedded_http_mounts = state
        .http_forward
        .as_ref()
        .map_or(&[][..], |exports| exports.embedded_http_mounts());
    let has_mounts = !proxy_mounts.is_empty() || !embedded_http_mounts.is_empty();
    // `/version` rides with the health routes: wherever a relay answers
    // `/readyz` it also says which code it is.
    let health = health::router::<HttpState>(state.peer.clone(), readiness)
        .merge(crate::build_identity::router::<HttpState>());
    let health = if proxy_only && !has_mounts {
        health.layer(middleware::from_fn_with_state(
            state.clone(),
            crate::http::forward::http_proxy_health_gate,
        ))
    } else if proxy_only {
        health.layer(middleware::from_fn(
            crate::http::forward::http_proxy_mount_health_gate,
        ))
    } else {
        health
    };
    if proxy_only && !has_mounts {
        return Router::new()
            .merge(health)
            .fallback(crate::http::forward::http_proxy_route)
            .with_state(state)
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES));
    }
    let mut router = Router::new()
        .merge(health)
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{device}/services", get(list_services))
        .route("/v1/devices/{device}/services/{service}/echo", post(echo))
        .route(
            "/v1/devices/{device}/services/{service}/stream",
            get(echo_stream),
        )
        // One URL for the descriptor and upgrade. Its own handler returns
        // the filesystem error body for methods it does not accept.
        .route(
            "/v1/devices/{device}/services/{service}/fs",
            axum::routing::any(crate::http::fs::fs_route),
        );
    if !proxy_only {
        router = router
            .route(
                "/v1/devices/{device}/services/{service}/http/{*path}",
                axum::routing::any(crate::http::forward::http_forward_route),
            )
            // M3-11: RFC 9728 protected-resource metadata for HTTP forwarding.
            .route(
                "/.well-known/oauth-protected-resource/v1/devices/{device}/services/{service}/http/{*path}",
                get(crate::http::forward::authorization::protected_resource_metadata_route),
            );
    }
    for mount in proxy_mounts {
        let handler = || {
            axum::routing::any(crate::http::forward::http_proxy_mount_route)
                .layer(Extension(mount.clone()))
        };
        let root = mount.path_prefix().trim_end_matches('/');
        router = router
            .route(mount.path_prefix(), handler())
            .route(&format!("{root}/{{*path}}"), handler());
    }
    // A known path with an unserved method returns a typed not-dispatched
    // outcome before selecting or dispatching to an owner.
    crate::http::embedded_mount::add_routes(router, &state, embedded_http_mounts)
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(state)
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
}

pub fn device_router(handle: RelayHandle, limits: RelayLimits) -> Router {
    device_router_with_peer(handle, None, limits, None)
}

/// Build device routes with optional direct owner forwarding.  A catalog is
/// required only when a device ingress must discover a remote owner; local
/// M1/M2 registration remains available without one.
pub fn device_router_with_peer(
    handle: RelayHandle,
    catalog: Option<SharedCatalog>,
    limits: RelayLimits,
    peer: Option<Arc<PeerRuntime>>,
) -> Router {
    device_router_with_peer_and_barrier(handle, catalog, limits, peer, None)
}

/// Build device routes with an optional fixture-only control-attach barrier.
/// The barrier is deliberately separate from the ordinary device route so
/// production callers keep the existing no-gate behaviour; passing `None`
/// reproduces `device_router_with_peer` exactly.
pub fn device_router_with_peer_and_barrier(
    handle: RelayHandle,
    catalog: Option<SharedCatalog>,
    limits: RelayLimits,
    peer: Option<Arc<PeerRuntime>>,
    control_attach_barrier: Option<Arc<ControlAttachBarrier>>,
) -> Router {
    device_routes(handle, catalog, limits, peer, control_attach_barrier, None)
}

/// Build device routes that also accept key proof in protocol (task row
/// E1-04) when `device_key_proof` is `Some`.  A socket that arrives with a
/// TLS identity is handled exactly as [`device_router_with_peer_and_barrier`]
/// handles it; one without is accepted only under the `+keyproof`
/// subprotocol and only after its proof verifies.  `None` reproduces
/// `device_router_with_peer_and_barrier` exactly.
///
/// # Errors
/// [`RelayError::Config`] when a key proof is configured and
/// `limits.max_control_bytes` is below
/// `tunnel_protocol::device_proof::MAX_DEVICE_PROOF_MESSAGE_BYTES` (task row
/// E1-24).  The control socket's message limit is fixed at the upgrade and
/// also bounds the proof, so such a router would drop every proof that
/// large.  An embedded start applies the same rule before it spawns
/// anything.
pub fn device_router_with_key_proof(
    handle: RelayHandle,
    catalog: Option<SharedCatalog>,
    limits: RelayLimits,
    peer: Option<Arc<PeerRuntime>>,
    control_attach_barrier: Option<Arc<ControlAttachBarrier>>,
    device_key_proof: Option<DeviceKeyProofConfig>,
) -> Result<Router, RelayError> {
    if device_key_proof.is_some() {
        require_key_proof_control_limit(&limits)?;
    }
    Ok(device_routes(
        handle,
        catalog,
        limits,
        peer,
        control_attach_barrier,
        device_key_proof,
    ))
}

/// Build the device WebSocket router and its alternate MASQUE ingress using
/// one [`HttpState`].  The MASQUE handler is returned separately because its
/// listener is owned by the transport integration rather than Axum; both
/// carriers still share the same admission semaphore and all other state.
pub(crate) fn device_router_and_masque(
    handle: RelayHandle,
    catalog: Option<SharedCatalog>,
    limits: RelayLimits,
    peer: Option<Arc<PeerRuntime>>,
    control_attach_barrier: Option<Arc<ControlAttachBarrier>>,
    device_key_proof: Option<DeviceKeyProofConfig>,
) -> Result<(Router, tunnel_masque::Handler), RelayError> {
    if device_key_proof.is_some() {
        require_key_proof_control_limit(&limits)?;
    }
    let (router, state) = device_routes_and_state(
        handle,
        catalog,
        limits,
        peer,
        control_attach_barrier,
        device_key_proof,
    );
    Ok((router, masque::handler(state)))
}

/// Refuse a control message limit too small to read a device key proof.
///
/// The one rule both the embedded start and
/// [`device_router_with_key_proof`] apply.  The limit is refused rather than
/// widened for the proof: a wider limit would stay in force for every
/// control message after it.
///
/// # Errors
/// [`RelayError::Config`] naming the bound and the configured value.
pub(crate) fn require_key_proof_control_limit(limits: &RelayLimits) -> Result<(), RelayError> {
    let needed = tunnel_protocol::device_proof::MAX_DEVICE_PROOF_MESSAGE_BYTES;
    if limits.max_control_bytes < needed {
        return Err(RelayError::Config(format!(
            "a relay that accepts device key proofs needs max_control_bytes of at least \
             {needed} (it is {}): a device key proof may be that large",
            limits.max_control_bytes
        )));
    }
    Ok(())
}

fn device_routes(
    handle: RelayHandle,
    catalog: Option<SharedCatalog>,
    limits: RelayLimits,
    peer: Option<Arc<PeerRuntime>>,
    control_attach_barrier: Option<Arc<ControlAttachBarrier>>,
    device_key_proof: Option<DeviceKeyProofConfig>,
) -> Router {
    device_routes_and_state(
        handle,
        catalog,
        limits,
        peer,
        control_attach_barrier,
        device_key_proof,
    )
    .0
}

fn device_routes_and_state(
    handle: RelayHandle,
    catalog: Option<SharedCatalog>,
    limits: RelayLimits,
    peer: Option<Arc<PeerRuntime>>,
    control_attach_barrier: Option<Arc<ControlAttachBarrier>>,
    device_key_proof: Option<DeviceKeyProofConfig>,
) -> (Router, HttpState) {
    // E1-34: these routes refuse device sockets while `peer` is not ready
    // (`cluster_readiness_gate`), so the actor's policy timer reads the same
    // thing before it asks a connector for a candidate.  Installed here, where
    // the gate is attached, so no caller of any router constructor can have
    // the gate without the reader.
    if let Some(peer) = &peer {
        let peer = Arc::clone(peer);
        handle.install_candidate_attach_readiness(Arc::new(move || {
            peer_admits_public_work(Some(&peer))
        }));
    }
    // Data sockets need headroom even when all steady pairs are live. A
    // control cannot spend it. The actor still validates every opaque ticket.
    let admission = device_proof::device_socket_pool(limits.max_devices);
    let device_key_proof = device_key_proof
        .map(|config| device_proof::DeviceKeyProof::new(config, limits.max_devices));
    let state = HttpState::from(HttpStateFields {
        handle: Arc::new(handle),
        catalog,
        caller_auth: Arc::new(
            CallerAuth::deny_by_default(tunnel_catalog::CallerAuthLimits::default())
                .expect("valid default caller authentication limits"),
        ),
        // Device sockets authenticate with their own mTLS identity and are
        // already bounded per device by the actor; the consumer-side per-owner
        // bound is carried here only so both routers share one state type.
        scoped_admission: ScopedAdmission::for_limits(&limits, Arc::clone(&admission)),
        admission,
        connects: Arc::default(),
        limits,
        peer,
        consumer_upgrade_barrier: None,
        peer_admission_barrier: None,
        control_attach_barrier,
        http_forward: None,
        device_key_proof,
    });
    let router_state = state.clone();
    let router = Router::new()
        .route("/v1/tunnel/control", get(control))
        .route("/v1/tunnel/data", get(data))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            cluster_readiness_gate,
        ))
        .with_state(state);
    (router, router_state)
}

mod consumer;
mod device_ws;
mod discovery;
pub(crate) mod embedded_mount;
mod errors;
mod peer_ingress;

use self::consumer::*;
pub(crate) use self::device_ws::*;
pub(crate) use self::discovery::*;
use self::errors::*;
pub(crate) use self::peer_ingress::*;

pub use self::peer_ingress::{
    peer_ingress_handler, peer_ingress_handler_with_caller_auth,
    peer_ingress_handler_with_http_forward,
};

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "http3"))]
mod peer_cleanup_tests;

#[cfg(test)]
mod pending_open_abandon_tests;

#[cfg(test)]
mod rotation_refusal_route_tests;

#[cfg(test)]
mod task_closure_tests;

#[cfg(test)]
mod tenant_admission_tests;

#[cfg(test)]
mod consumer_refusal_tests;
#[cfg(test)]
mod mcp_authorization_tests;

#[cfg(test)]
mod offline_refusal_tests;

#[cfg(test)]
pub(crate) fn idle_http_layout_sizes() -> (usize, usize) {
    (
        std::mem::size_of::<device_ws::ControlSocketTask>(),
        std::mem::size_of::<masque::DeviceSocket>(),
    )
}

#[cfg(test)]
mod caller_streams_tests;
#[cfg(test)]
mod exit_wait_retry_tests;
#[cfg(test)]
mod exit_wait_tests;
#[cfg(test)]
mod gated_catalog;
#[cfg(test)]
mod leaving_device_tests;
