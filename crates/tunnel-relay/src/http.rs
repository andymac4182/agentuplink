use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use crate::silence::Liveness as ControlLiveness;
use axum::{
    Extension, Json, Router,
    body::to_bytes,
    extract::{
        Path, Request, State,
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::{timeout, timeout_at},
};
use tunnel_catalog::{DeviceListFilter, OidcError, OidcVerifier, SharedCatalog, ValidatedClaims};
use tunnel_protocol::device_proof::{
    CONTROL_KEY_PROOF_SUBPROTOCOL, DATA_KEY_PROOF_SUBPROTOCOL, DeviceProofRole,
};
use tunnel_protocol::{
    CONTROL_IDENTITY_REJECTED_CLOSE_CODE, CONTROL_IDENTITY_REJECTED_CLOSE_REASON,
    CONTROL_OWNER_BUSY_CLOSE_CODE, CONTROL_OWNER_BUSY_CLOSE_REASON,
    CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE, CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON,
    DEVICE_CONTROL_IDLE_TIMEOUT, DEVICE_CONTROL_PING_INTERVAL,
};
use tunnel_transport::{OnKeyProven, PeerTransportError, TlsIdentity};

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

// Idle exits keep a control WebSocket even without HTTP traffic. This
// sets the initial read size only. Message and frame limits stay unchanged.
const DEVICE_CONTROL_READ_BYTES: usize = 4 * 1024;
// One TLS record. The library fills the whole buffer with zeros before every
// read and keeps it for as long as the socket lasts, and its default of
// 128 KiB was more than half of what an idle exit cost. A larger frame still
// gets the room it needs. docs/relay-capacity.md has the measurements.
const DEVICE_DATA_READ_BYTES: usize = 16 * 1024;

/// The phase of a one-shot fixture barrier.  Every barrier below is the same
/// machine: idle -> armed -> held -> released, with a release from armed for
/// a barrier nothing ever reached.  A barrier is never reusable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum BarrierPhase {
    Idle = 0,
    Armed = 1,
    Held = 2,
    Released = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BarrierEvent {
    /// The fixture selects the one request to intercept.
    Arm,
    /// The selected handler reached the seam.
    Hit,
    /// The fixture (or the handler's own bounded fallback) lets it go.
    Release,
}

impl BarrierPhase {
    const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Idle,
            1 => Self::Armed,
            2 => Self::Held,
            _ => Self::Released,
        }
    }

    /// The transition table.  `None` is a refused event: a second arm, a hit
    /// on a barrier that is not armed, or a release with nothing to release.
    const fn on_event(self, event: BarrierEvent) -> Option<Self> {
        match (self, event) {
            (Self::Idle, BarrierEvent::Arm) => Some(Self::Armed),
            (Self::Armed, BarrierEvent::Hit) => Some(Self::Held),
            (Self::Armed | Self::Held, BarrierEvent::Release) => Some(Self::Released),
            _ => None,
        }
    }
}

/// The shared state of one one-shot barrier.
#[derive(Debug)]
struct BarrierCore {
    phase: AtomicU8,
    hits: AtomicU64,
    reached: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl BarrierCore {
    fn new() -> Self {
        Self {
            phase: AtomicU8::new(BarrierPhase::Idle as u8),
            hits: AtomicU64::new(0),
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        }
    }

    fn phase(&self) -> BarrierPhase {
        BarrierPhase::from_u8(self.phase.load(Ordering::Acquire))
    }

    /// Apply `event`: the only place the phase changes.  Returns the phase
    /// entered, or the phase that refused the event.
    fn apply(&self, event: BarrierEvent) -> Result<BarrierPhase, BarrierPhase> {
        let mut current = self.phase();
        loop {
            let next = current.on_event(event).ok_or(current)?;
            match self.phase.compare_exchange(
                current as u8,
                next as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next),
                Err(observed) => current = BarrierPhase::from_u8(observed),
            }
        }
    }

    fn arm(&self) -> bool {
        self.apply(BarrierEvent::Arm).is_ok()
    }

    /// The release is sticky, so a cancellation/reordering race cannot strand
    /// the handler.
    fn release(&self) {
        if self.apply(BarrierEvent::Release).is_ok() {
            // A release also ends `wait_reached`: a fixture waiting for a hit
            // that will now never come observes the release instead, whether
            // the release landed before its first check, between its checks,
            // or while it was parked.
            self.reached.notify_waiters();
            self.release.notify_waiters();
        }
    }

    fn hit_count(&self) -> u64 {
        self.hits.load(Ordering::Acquire)
    }

    fn is_held(&self) -> bool {
        self.phase() == BarrierPhase::Held
    }

    /// Returns once the seam was hit or the barrier was released, whichever
    /// comes first.  The caller tells the two apart with `hit_count`.
    async fn wait_reached(&self) {
        loop {
            if self.reached_or_released() {
                return;
            }
            let notified = self.reached.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            // The same condition, now that the waiter is registered: a hit
            // or a release since the first check is seen here, and a later
            // one wakes the registered waiter.
            if self.reached_or_released() {
                return;
            }
            notified.await;
        }
    }

    fn reached_or_released(&self) -> bool {
        self.hit_count() != 0 || self.phase() == BarrierPhase::Released
    }

    /// Count the hit and tell the fixture the seam was reached.
    fn mark_reached(&self) {
        self.hits.fetch_add(1, Ordering::AcqRel);
        self.reached.notify_waiters();
    }

    /// Hold until released.  Returns `false` if `budget` ran out first, in
    /// which case the barrier released itself: a bounded fallback prevents a
    /// fixture bug or shutdown race from holding a handler forever.
    async fn wait_released(&self, budget: Duration) -> bool {
        let notified = self.release.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.phase() != BarrierPhase::Released
            && timeout(budget, notified.as_mut()).await.is_err()
        {
            self.release();
            return false;
        }
        true
    }

    /// The pass-through hold shared by the consumer-upgrade and
    /// control-attach barriers: a barrier that is not armed is not a barrier.
    async fn hold_if_armed(&self, budget: Duration) {
        if self.apply(BarrierEvent::Hit).is_err() {
            return;
        }
        self.mark_reached();
        self.wait_released(budget).await;
    }
}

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

/// Exact identity selected by the authenticated public request before the
/// remote H3 admission attempt. This is payload-free and includes the full
/// owner fencing token, so a fixture cannot release a different request or
/// route after a planned drain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerAdmissionScope {
    tenant_id: Uuid,
    device_id: Uuid,
    service_id: Uuid,
    deployment_incarnation: String,
    node_id: String,
    boot_id: String,
    session_id: String,
    epoch: u64,
}

impl PeerAdmissionScope {
    #[must_use]
    pub fn for_owner(owner: &tunnel_catalog::OwnerToken, service_id: Uuid) -> Self {
        Self {
            tenant_id: owner.tenant_id,
            device_id: owner.device_id,
            service_id,
            deployment_incarnation: owner.deployment_incarnation.clone(),
            node_id: owner.node_id.clone(),
            boot_id: owner.boot_id.clone(),
            session_id: owner.session_id.clone(),
            epoch: owner.epoch,
        }
    }

    #[must_use]
    pub fn from_route(route: &crate::routing::OwnerRoute, service_id: Uuid) -> Option<Self> {
        match route {
            crate::routing::OwnerRoute::Remote { owner, .. } => {
                Some(Self::for_owner(&owner.token, service_id))
            }
            crate::routing::OwnerRoute::Local { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerAdmissionBarrierError {
    ScopeMismatch,
    ReleasedBeforeHit,
    TimedOut,
}

/// One-shot fixture seam immediately after public authentication, readiness,
/// and owner-route resolution, but before the remote HTTP/3 admission call.
/// It is disabled unless explicitly armed by a harness fixture and carries no
/// request payload or credential material.
#[derive(Clone, Debug)]
pub struct PeerAdmissionBarrier {
    state: Arc<PeerAdmissionBarrierState>,
}

#[derive(Debug)]
struct PeerAdmissionBarrierState {
    core: BarrierCore,
    /// The scope the barrier was armed with.  It is written exactly once, by
    /// the arm that then takes the barrier out of `Idle`, so it is present in
    /// every phase from `Armed` on and absent in `Idle`.
    expected: OnceLock<PeerAdmissionScope>,
    /// The scope of the request the barrier held.  Written exactly once, by
    /// the one handler that took the barrier from `Armed` to `Held`.
    observed: OnceLock<PeerAdmissionScope>,
}

impl Default for PeerAdmissionBarrier {
    fn default() -> Self {
        Self {
            state: Arc::new(PeerAdmissionBarrierState {
                core: BarrierCore::new(),
                expected: OnceLock::new(),
                observed: OnceLock::new(),
            }),
        }
    }
}

impl PeerAdmissionBarrier {
    /// Arm exactly one request with its full owner/service scope.
    pub fn arm(&self, scope: PeerAdmissionScope) -> bool {
        // Only an arm leaves `Idle`, and only the arm that recorded its scope
        // goes on to try: the scope is in place before any handler can
        // observe `Armed`, and a losing concurrent arm changes nothing.
        self.state.expected.set(scope).is_ok() && self.state.core.arm()
    }

    /// Wait until the selected request reaches the pre-H3-admission seam.
    pub async fn wait_reached(&self) {
        self.state.core.wait_reached().await;
    }

    pub fn release(&self) {
        self.state.core.release();
    }

    #[must_use]
    pub fn hit_count(&self) -> u64 {
        self.state.core.hit_count()
    }

    #[must_use]
    pub fn observed_scope(&self) -> Option<PeerAdmissionScope> {
        self.state.observed.get().cloned()
    }

    pub(crate) async fn wait_before_peer_admission(
        &self,
        scope: PeerAdmissionScope,
        budget: Duration,
    ) -> Result<bool, PeerAdmissionBarrierError> {
        if let Err(phase) = self.state.core.apply(BarrierEvent::Hit) {
            return match phase {
                BarrierPhase::Idle => Ok(false),
                BarrierPhase::Armed | BarrierPhase::Held | BarrierPhase::Released => {
                    Err(PeerAdmissionBarrierError::ReleasedBeforeHit)
                }
            };
        }
        if self.state.expected.get() != Some(&scope) {
            self.release();
            return Err(PeerAdmissionBarrierError::ScopeMismatch);
        }
        // This handler alone took the barrier to `Held`, so the slot is empty.
        let _ = self.state.observed.set(scope);
        self.state.core.mark_reached();
        if !self.state.core.wait_released(budget).await {
            return Err(PeerAdmissionBarrierError::TimedOut);
        }
        Ok(true)
    }
}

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
        forwarded_consumer_bearer,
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
#[cfg(feature = "pings-together")]
mod pings_together;
/// The bounded wait for a slot on a full exit.
mod waiting;
mod warm;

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
pub(crate) struct ScopedAdmission {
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
    pub(crate) fn for_limits(limits: &RelayLimits, relay: Arc<Semaphore>) -> Arc<Self> {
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
    pub(crate) async fn try_acquire(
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
pub(crate) struct ScopedAdmissionPermit {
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
    /// Checks a call's token and gives it one of the relay's own places, after
    /// a short wait if the relay is full.
    pub(crate) async fn enter(
        &self,
        oidc: &OidcVerifier,
        authorization: &str,
        connection: Option<&tunnel_transport::ConnectionStanding>,
    ) -> Result<(ValidatedClaims, OwnedSemaphorePermit), NotEntered> {
        let claims = oidc.identify(authorization)?;
        // Its connection keeps its place from now on, also while the call
        // waits for one (M6-C946).
        if !keeps_its_place(connection) {
            return Err(NotEntered::Full);
        }
        let line = &self.scoped_admission.line;
        if let Some(place) = line.place_now() {
            return Ok((claims, place));
        }
        let caller = claims.caller();
        drop(claims);
        let counters = self.handle.http_forward_diagnostics().call_waits();
        let place = line.place_later(caller, counters).await;
        let place = place.ok_or(NotEntered::Full)?;
        // A relay that left its group during the wait passes no call on. The
        // routes read this before the wait, and the owner of an exit on
        // another relay reads its own side when the call gets there.
        if !cluster_is_ready(self) {
            return Err(NotEntered::Unready);
        }
        // In the meantime the token can have expired, or its key can have been
        // withdrawn.
        let claims = oidc.identify(authorization)?;
        Ok((claims, place))
    }
}

/// Why [`HttpState::enter`] turned a call away. Nothing reached an exit.
pub(crate) enum NotEntered {
    Full,
    Unready,
    Refused(OidcError),
}

impl From<OidcError> for NotEntered {
    fn from(error: OidcError) -> Self {
        Self::Refused(error)
    }
}

impl NotEntered {
    fn response(&self, route: &'static str) -> Response {
        match self {
            Self::Full => admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS),
            Self::Unready => cluster_unready_error(),
            Self::Refused(error) => consumer_authentication_response(error, route),
        }
    }
}

/// What every route works with. A route's layers and extractors each copy it
/// for each request, so a copy is one shared handle.
#[derive(Clone)]
pub(crate) struct HttpState(Arc<HttpStateFields>);

impl core::ops::Deref for HttpState {
    type Target = HttpStateFields;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<HttpStateFields> for HttpState {
    fn from(fields: HttpStateFields) -> Self {
        Self(Arc::new(fields))
    }
}

// Calls copy the handle; only a test makes a second state of these.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct HttpStateFields {
    /// Shared, so that a socket's task holds one pointer to it.
    pub(crate) handle: Arc<RelayHandle>,
    pub(crate) catalog: Option<SharedCatalog>,
    pub(crate) oidc: Option<Arc<OidcVerifier>>,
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

pub fn consumer_router(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    limits: RelayLimits,
) -> Router {
    consumer_router_with_peer(handle, catalog, oidc, limits, None)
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
pub(crate) fn consumer_router_with_peer_and_barriers(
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
    let admission = Arc::new(Semaphore::new(limits.max_pending_operations));
    let scoped_admission = ScopedAdmission::for_limits(&limits, Arc::clone(&admission));
    let _ = handle.exit_counts().set(Arc::clone(&scoped_admission));
    let state = HttpState::from(HttpStateFields {
        handle: Arc::new(handle),
        catalog: Some(catalog),
        oidc: Some(oidc),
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
    // `/version` rides with the health routes: wherever a relay answers
    // `/readyz` it also says which code it is.
    let health = health::router::<HttpState>(state.peer.clone(), readiness)
        .merge(crate::build_identity::router::<HttpState>());
    let health = if proxy_only {
        health.layer(middleware::from_fn_with_state(
            state.clone(),
            crate::http::forward::http_proxy_health_gate,
        ))
    } else {
        health
    };
    if proxy_only {
        Router::new()
            .merge(health)
            .fallback(crate::http::forward::http_proxy_route)
            .with_state(state)
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
    } else {
        Router::new()
            .merge(health)
            .route("/v1/devices", get(list_devices))
            .route("/v1/devices/{device}/services", get(list_services))
            .route("/v1/devices/{device}/services/{service}/echo", post(echo))
            .route(
                "/v1/devices/{device}/services/{service}/stream",
                get(echo_stream),
            )
            .route(
                "/v1/devices/{device}/services/{service}/http/{*path}",
                axum::routing::any(crate::http::forward::http_forward_route),
            )
            // M3-11: RFC 9728 protected-resource metadata for every
            // `http-forward` route, at the path-inserted well-known location.
            .route(
                "/.well-known/oauth-protected-resource/v1/devices/{device}/services/{service}/http/{*path}",
                get(crate::http::forward::authorization::protected_resource_metadata_route),
            )
            // One URL for the descriptor and the upgrade, registered for every
            // method so the 405 is this route's own typed answer rather than the
            // router's fallback: the contract requires the filesystem error body
            // there too.
            .route(
                "/v1/devices/{device}/services/{service}/fs",
                axum::routing::any(crate::http::fs::fs_route),
            )
            // A known path with an unserved method is a typed not-dispatched
            // rejection, so a GET/HEAD/OPTIONS shape at the POST-only echo route
            // is proven never to select, reselect or dispatch to an owner.
            .method_not_allowed_fallback(method_not_allowed)
            .with_state(state)
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
    }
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
        oidc: None,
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

async fn list_devices(
    State(state): State<HttpState>,
    connection: Connection,
    headers: HeaderMap,
) -> Response {
    let (claims, _permit) = match enter(&state, &headers, connection.as_deref(), "devices").await {
        Ok(entered) => entered,
        Err(response) => return response,
    };
    let principal = match resolve(&state, claims, "devices").await {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Some(catalog) = state.catalog.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "AUTHORIZATION_UNAVAILABLE",
            "catalog unavailable",
            "not_dispatched",
        );
    };
    match catalog
        .list_devices_filtered(&principal, &DeviceListFilter::default(), Utc::now())
        .await
    {
        Ok(devices) => Json(devices).into_response(),
        Err(error) => catalog_error(error),
    }
}

async fn list_services(
    State(state): State<HttpState>,
    connection: Connection,
    headers: HeaderMap,
    Path(device): Path<String>,
) -> Response {
    let (claims, _permit) = match enter(&state, &headers, connection.as_deref(), "services").await {
        Ok(entered) => entered,
        Err(response) => return response,
    };
    let principal = match resolve(&state, claims, "services").await {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let device_id = match parse_uuid(&device) {
        Ok(value) => value,
        Err(()) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "not found",
                "not_dispatched",
            );
        }
    };
    let filter = DeviceListFilter {
        service_id: None,
        owner_user_id: None,
        include_inactive: false,
    };
    let Some(catalog) = state.catalog.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "AUTHORIZATION_UNAVAILABLE",
            "catalog unavailable",
            "not_dispatched",
        );
    };
    match catalog
        .list_devices_filtered(&principal, &filter, Utc::now())
        .await
    {
        Ok(devices) => devices
            .into_iter()
            .find(|summary| summary.device_id == device_id)
            .map(|summary| Json(summary.services).into_response())
            .unwrap_or_else(|| {
                error_response(
                    StatusCode::NOT_FOUND,
                    "DEVICE_NOT_FOUND",
                    "not found",
                    "not_dispatched",
                )
            }),
        Err(error) => catalog_error(error),
    }
}

async fn echo(
    State(state): State<HttpState>,
    connection: Connection,
    headers: HeaderMap,
    Path((device, service)): Path<(String, String)>,
    request: Request,
) -> Response {
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    let (claims, permit) = match enter(&state, &headers, connection.as_deref(), "echo").await {
        Ok(entered) => entered,
        Err(response) => return response,
    };
    // What a running call needs is large, and a waiting one does without it.
    let target = (device, service);
    Box::pin(echo_with_place(
        state, headers, target, request, claims, permit,
    ))
    .await
}

async fn echo_with_place(
    state: HttpState,
    headers: HeaderMap,
    (device, service): (String, String),
    request: Request,
    claims: ValidatedClaims,
    _permit: OwnedSemaphorePermit,
) -> Response {
    let (Some(catalog), Some(oidc)) = (state.catalog.as_ref(), state.oidc.as_ref()) else {
        return catalog_missing_response();
    };
    let validated = match oidc
        .resolve_for_scope(&**catalog, claims, None, crate::ECHO_OPERATION)
        .await
    {
        Ok(value) => value,
        Err(error) => {
            return consumer_authentication_response(&error, "echo");
        }
    };
    let device_id = match parse_uuid(&device) {
        Ok(value) => value,
        Err(()) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "not found",
                "not_dispatched",
            );
        }
    };
    let (service_id, mut grant) =
        match service_and_grant(&state, &validated.consumer, device_id, &service).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    if grant.valid_until <= Utc::now() || !grant.permissions.allows(crate::ECHO_OPERATION) {
        log_consumer_grant_refusal("echo", &validated.consumer, device_id, Some(service_id));
        return error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "echo is not authorized",
            "not_dispatched",
        );
    }
    // The relay-global permit above is already held; this second, tenant-scoped
    // reservation is what stops one owner scope from holding every permit for
    // the whole round trip.  It is taken only once the authenticated catalog
    // identity fixes the scope, and it is released on drop, so an abandoned or
    // cancelled request cannot leak it.
    let Some(_scope_permit) = state
        .scoped_admission
        .try_acquire(
            OwnerScope::new(grant.tenant_id, device_id),
            validated.consumer.principal_id,
        )
        .await
    else {
        return admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS);
    };
    let body = match timeout(
        Duration::from_secs(10),
        to_bytes(
            request.into_body(),
            state.limits.max_body_bytes.min(MAX_BODY_BYTES),
        ),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "BODY_LIMIT",
                "request body exceeds the echo limit or is incomplete",
                "not_dispatched",
            );
        }
        Err(_) => {
            return error_response(
                StatusCode::REQUEST_TIMEOUT,
                "BODY_TIMEOUT",
                "request body deadline exceeded",
                "not_dispatched",
            );
        }
    };
    if validated.expires_at <= Utc::now() {
        return refused_consumer_token_response("consumer token expired before dispatch");
    }
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    grant.valid_until = grant.valid_until.min(validated.expires_at);
    let bearer_token = forwarded_bearer_token(&headers).to_owned();
    if let Some(peer) = state.peer.clone() {
        let scope = OwnerScope::new(grant.tenant_id, device_id);
        // One bounded stage/cause tuple per dispatch attempt.  The observer
        // starts unrouted and gains the owner identity once selected, so a
        // routing fault and an owner fault carry exactly the identifiers the
        // relay had at that stage.
        let mut fault = PeerFaultObserver::new(
            PeerFaultRole::Ingress,
            PeerFaultContext::unrouted(grant.tenant_id, device_id, Some(service_id)),
        );
        match consumer_route(&state, &peer, scope, None).await {
            Ok(route @ OwnerRoute::Remote { .. }) => {
                let request_id = Uuid::new_v4().to_string();
                fault.set_context(PeerFaultContext::for_owner(
                    route.owner_token(),
                    Some(service_id),
                    Some(request_id.clone()),
                ));
                let destination = Destination::new(route.owner_token().clone(), service_id);
                let forwarded =
                    match forwarded_consumer_bearer(&bearer_token, route.owner_token().clone()) {
                        Ok(value) => value,
                        Err(_) => {
                            // The token was already accepted above; only
                            // re-framing it for the owner failed.  Same text
                            // as every other refused token (M6-C53).
                            return refused_consumer_token_response(CONSUMER_TOKEN_REFUSED);
                        }
                    };
                let envelope = RequestEnvelope::new(
                    InternalRoute::ConsumerStreams,
                    request_id.clone(),
                    peer.source().clone(),
                    destination,
                    20_000,
                    None,
                    InternalRequest::ConsumerStreams(
                        tunnel_cluster::envelope::ConsumerStreamsRequest {
                            stream_id: request_id,
                            required_scope: crate::ECHO_OPERATION.to_owned(),
                            bearer: forwarded,
                            bytes: Vec::new(),
                        },
                    ),
                );
                match peer
                    .forward_unary_with_diagnostics(&route, envelope, &body, fault.diagnostic())
                    .await
                {
                    Ok(bytes) => {
                        return (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/octet-stream")],
                            bytes,
                        )
                            .into_response();
                    }
                    Err(error) => {
                        state.handle.record_peer_fault(&fault, &error);
                        return peer_failure_response(error);
                    }
                }
            }
            Ok(OwnerRoute::Local { .. }) => {}
            Err(error) => {
                state.handle.record_peer_fault(&fault, &error);
                return peer_failure_response(error);
            }
        }
    }
    let result = timeout(
        state.limits.operation_timeout,
        state.handle.dispatch_echo(
            validated.consumer,
            device_id,
            service_id,
            grant,
            body.to_vec(),
            validated.expires_at,
        ),
    )
    .await;
    match result {
        Ok(Ok(EchoOutcome::Success(bytes))) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            bytes,
        )
            .into_response(),
        Ok(Ok(EchoOutcome::Failure { code, execution })) => echo_failure_response(code, execution),
        Ok(Err(_)) => failure_outcome("REVERSE_CHANNEL_UNAVAILABLE", "not_dispatched"),
        Err(_) => failure_outcome("REVERSE_CHANNEL_INTERRUPTED", "unknown"),
    }
}

struct RemoteConsumerAdmission {
    request_id: String,
    send: Option<PeerExchangeSend>,
    recv: Option<PeerExchangeRecv>,
}

impl RemoteConsumerAdmission {
    fn new(request_id: String, send: PeerExchangeSend, recv: PeerExchangeRecv) -> Self {
        Self {
            request_id,
            send: Some(send),
            recv: Some(recv),
        }
    }

    fn into_parts(mut self) -> (String, PeerExchangeSend, PeerExchangeRecv) {
        (
            std::mem::take(&mut self.request_id),
            self.send.take().expect("peer admission send half present"),
            self.recv.take().expect("peer admission recv half present"),
        )
    }

    async fn accept_response(&mut self) -> Result<axum::http::Response<()>, PeerRuntimeError> {
        self.recv
            .as_mut()
            .expect("peer admission response half present")
            .accept_response()
            .await
    }
}

impl Drop for RemoteConsumerAdmission {
    fn drop(&mut self) {
        if let Some(send) = self.send.as_mut() {
            send.cancel();
        }
        if let Some(recv) = self.recv.as_mut() {
            recv.cancel();
        }
    }
}

// The ingress chooses the operation and wire profile together.
#[derive(Clone, Copy)]
enum StreamProfile {
    Echo,
    Filesystem { revision: u64 },
}

#[allow(clippy::too_many_arguments)]
async fn open_remote_consumer_admission(
    peer: &PeerRuntime,
    route: &OwnerRoute,
    service_id: Uuid,
    bearer_token: &str,
    profile: StreamProfile,
    request_id: String,
    peer_admission_barrier: Option<(&PeerAdmissionBarrier, PeerAdmissionScope)>,
    peer_admission_budget: Duration,
    diagnostic: &PeerOpenDiagnostic,
) -> Result<RemoteConsumerAdmission, PeerRuntimeError> {
    let (operation, bytes) = match profile {
        StreamProfile::Echo => (crate::ECHO_OPERATION, Vec::new()),
        StreamProfile::Filesystem { revision } => (
            crate::FS_SESSION_OPERATION,
            tunnel_cluster::envelope::FilesystemStreamProfile {
                grant_revision: revision,
            }
            .encode(),
        ),
    };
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
            stream_id: request_id.clone(),
            required_scope: operation.to_owned(),
            bearer,
            bytes,
        }),
    );
    let exchange = if let Some((barrier, scope)) = peer_admission_barrier {
        peer.open_with_admission_barrier(
            route,
            envelope,
            barrier,
            scope,
            peer_admission_budget,
            Some(diagnostic),
        )
        .await?
    } else {
        peer.open_with_diagnostics(route, envelope, diagnostic, false)
            .await?
    };
    let (send, recv) = exchange.split();
    let mut admission = RemoteConsumerAdmission::new(request_id, send, recv);
    diagnostic.mark(PeerOpenDiagnosticStage::Head);
    let response = admission.accept_response().await?;
    if matches!(profile, StreamProfile::Filesystem { .. }) && !fs::peer::accepted(&response) {
        return Err(PeerRuntimeError::Closed);
    }
    Ok(admission)
}

async fn admit_local_consumer_stream(
    handle: &RelayHandle,
    consumer: tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    grant: tunnel_catalog::GrantSnapshot,
    consumer_expires_at: chrono::DateTime<Utc>,
) -> Result<(ConsumerStreamRegistration, TerminalCleanupGuard), Response> {
    let mut registration = handle
        .open_echo_stream(consumer, device_id, service_id, grant, consumer_expires_at)
        .await
        .map_err(|error| local_consumer_admission_response("stream", error))?;
    let cleanup = handle.echo_cleanup_guard(
        registration.key.clone(),
        registration.stream_id,
        registration.operation_id.clone(),
        registration.place.take(),
        None,
    );
    Ok((registration, cleanup))
}

/// Re-read the authoritative complete owner token after admission has
/// succeeded and immediately before the public WebSocket 101 response is
/// constructed.  Route observations are intentionally not sufficient here:
/// a replacement session may have committed while the authenticated peer
/// admission was waiting at the upgrade barrier.  A changed, missing, or
/// unreadable claim fails closed as a bounded pre-admission retry result.
async fn revalidate_owner_before_upgrade(
    catalog: &SharedCatalog,
    route: &OwnerRoute,
    budget: Duration,
) -> Result<(), PeerRuntimeError> {
    let owner = timeout(
        budget,
        catalog.current_owner(
            route.owner_token().tenant_id,
            route.owner_token().device_id,
            Utc::now(),
        ),
    )
    .await
    .map_err(|_| PeerRuntimeError::OwnerNotReady {
        retry_after_ms: OWNER_NOT_READY_RETRY_AFTER_MS,
    })?
    .map_err(|_| PeerRuntimeError::OwnerNotReady {
        retry_after_ms: OWNER_NOT_READY_RETRY_AFTER_MS,
    })?;
    if owner
        .as_ref()
        .is_none_or(|claim| claim.token != *route.owner_token())
    {
        return Err(PeerRuntimeError::OwnerNotReady {
            retry_after_ms: OWNER_NOT_READY_RETRY_AFTER_MS,
        });
    }
    Ok(())
}

async fn echo_stream(
    State(state): State<HttpState>,
    connection: Connection,
    headers: HeaderMap,
    Path((device, service)): Path<(String, String)>,
    upgrade: WebSocketUpgrade,
) -> Response {
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    if !subprotocol_offered(&headers, ECHO_STREAM_SUBPROTOCOL) {
        return error_response(
            StatusCode::UPGRADE_REQUIRED,
            "SUBPROTOCOL_REQUIRED",
            "consumer stream subprotocol is required",
            "not_dispatched",
        );
    }
    let (claims, permit) = match enter(&state, &headers, connection.as_deref(), "stream").await {
        Ok(entered) => entered,
        Err(response) => return response,
    };
    let target = (device, service);
    Box::pin(echo_stream_with_place(
        state, headers, target, upgrade, claims, permit,
    ))
    .await
}

async fn echo_stream_with_place(
    state: HttpState,
    headers: HeaderMap,
    (device, service): (String, String),
    upgrade: WebSocketUpgrade,
    claims: ValidatedClaims,
    permit: OwnedSemaphorePermit,
) -> Response {
    let (Some(catalog), Some(oidc)) = (state.catalog.as_ref(), state.oidc.as_ref()) else {
        return catalog_missing_response();
    };
    let validated = match oidc
        .resolve_for_scope(&**catalog, claims, None, crate::ECHO_OPERATION)
        .await
    {
        Ok(value) => value,
        Err(error) => {
            return consumer_authentication_response(&error, "stream");
        }
    };
    let device_id = match parse_uuid(&device) {
        Ok(value) => value,
        Err(()) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "not found",
                "not_dispatched",
            );
        }
    };
    let (service_id, mut grant) =
        match service_and_grant(&state, &validated.consumer, device_id, &service).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    if !grant.permissions.allows(crate::ECHO_OPERATION)
        || grant.valid_until <= Utc::now()
        || validated.expires_at <= Utc::now()
    {
        log_consumer_grant_refusal("stream", &validated.consumer, device_id, Some(service_id));
        return error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "echo stream is not authorized",
            "not_dispatched",
        );
    }
    grant.valid_until = grant.valid_until.min(validated.expires_at);
    // Layered under the relay-global permit taken above: the public stream is
    // long-lived, so without a tenant-scoped bound one owner scope's streams
    // refuse every other tenant's public request.  The guard travels into the
    // upgrade closure below and is released on drop, so an abandoned upgrade,
    // a failed peer admission and a normal close all release it exactly once.
    let Some(scope_permit) = state
        .scoped_admission
        .try_acquire(
            OwnerScope::new(grant.tenant_id, device_id),
            validated.consumer.principal_id,
        )
        .await
    else {
        return admission_limit_response(ADMISSION_LIMIT_RETRY_AFTER_MS);
    };
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    let handle = state.handle.clone();
    let consumer = validated.consumer;
    let consumer_expires_at = validated.expires_at;
    let bearer_token = forwarded_bearer_token(&headers).to_owned();
    let dispatch_peer = state.peer.clone();
    let mut selected_route = None;
    let mut remote = None;
    let mut fault = PeerFaultObserver::new(
        PeerFaultRole::Ingress,
        PeerFaultContext::unrouted(grant.tenant_id, device_id, Some(service_id)),
    );
    if let Some(peer) = state.peer.clone() {
        let scope = OwnerScope::new(grant.tenant_id, device_id);
        match consumer_route(&state, &peer, scope, None).await {
            Ok(route @ OwnerRoute::Remote { .. }) => {
                let request_id = Uuid::new_v4().to_string();
                fault.set_context(PeerFaultContext::for_owner(
                    route.owner_token(),
                    Some(service_id),
                    Some(request_id.clone()),
                ));
                let peer_admission_barrier =
                    if let Some(barrier) = state.peer_admission_barrier.as_ref() {
                        let scope = match PeerAdmissionScope::from_route(&route, service_id) {
                            Some(scope) => scope,
                            None => {
                                let error = PeerRuntimeError::PeerIdentityMismatch;
                                handle.record_peer_fault(&fault, &error);
                                return peer_failure_response(error);
                            }
                        };
                        Some((barrier.as_ref(), scope))
                    } else {
                        None
                    };
                // The public WebSocket is not upgraded until this authenticated
                // peer admission completes.  Retain the same request identity
                // on a typed planned-drain failure so the bounded diagnostic
                // survives this pre-upgrade boundary; no payload or transport
                // text crosses the snapshot boundary.
                let admission = match timeout(
                    state.limits.operation_timeout,
                    open_remote_consumer_admission(
                        &peer,
                        &route,
                        service_id,
                        &bearer_token,
                        StreamProfile::Echo,
                        request_id.clone(),
                        peer_admission_barrier,
                        state.limits.operation_timeout,
                        fault.diagnostic(),
                    ),
                )
                .await
                {
                    Ok(result) => match result {
                        Ok(admission) => admission,
                        Err(error) => {
                            if matches!(
                                &error,
                                PeerRuntimeError::Transport(PeerTransportError::GoAway)
                            ) {
                                let owner = route.owner_token();
                                handle.record_peer_consumer_diagnostic(
                                    &PeerConsumerDiagnosticContext {
                                        tenant_id: owner.tenant_id,
                                        device_id: owner.device_id,
                                        session_id: owner.session_id.clone(),
                                        epoch: owner.epoch,
                                        service_id,
                                        request_id: request_id.clone(),
                                    },
                                    PeerConsumerDiagnosticRole::IngressSend,
                                    PeerTransportDiagnosticOutcome::GoAway,
                                    None,
                                );
                            }
                            handle.record_peer_fault(&fault, &error);
                            return peer_failure_response(error);
                        }
                    },
                    Err(_) => {
                        // The relay's own operation deadline elapsed; the
                        // observer still reports the exact stage reached.
                        handle.record_peer_fault_tuple(
                            &fault,
                            fault.stage(),
                            PeerFaultCause::Deadline,
                        );
                        return peer_failure_response(PeerRuntimeError::Closed);
                    }
                };
                selected_route = Some(route.clone());
                remote = Some((route, admission));
            }
            Ok(route @ OwnerRoute::Local { .. }) => {
                selected_route = Some(route);
            }
            Err(error) => {
                handle.record_peer_fault(&fault, &error);
                return peer_failure_response(error);
            }
        }
    }
    let local = if remote.is_none() {
        Some(
            match timeout(
                state.limits.operation_timeout,
                admit_local_consumer_stream(
                    &handle,
                    consumer,
                    device_id,
                    service_id,
                    grant,
                    consumer_expires_at,
                ),
            )
            .await
            {
                Ok(result) => match result {
                    Ok(admission) => admission,
                    Err(response) => return response,
                },
                Err(_) => {
                    return error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "REVERSE_CHANNEL_INTERRUPTED",
                        "reverse channel admission timed out",
                        "unknown",
                    );
                }
            },
        )
    } else {
        None
    };
    if let Some(barrier) = state.consumer_upgrade_barrier.as_ref() {
        barrier
            .wait_before_upgrade(state.limits.operation_timeout)
            .await;
    }
    if let Some(route) = selected_route.as_ref()
        && let Some(catalog) = state.catalog.as_ref()
        && let Err(error) =
            revalidate_owner_before_upgrade(catalog, route, state.limits.operation_timeout).await
    {
        if matches!(route, OwnerRoute::Remote { .. }) {
            fault.mark(PeerOpenDiagnosticStage::Lease);
            handle.record_peer_fault(&fault, &error);
        }
        return peer_failure_response(error);
    }
    upgrade
        .protocols([ECHO_STREAM_SUBPROTOCOL])
        .max_message_size(MAX_BODY_BYTES.saturating_add(4))
        .max_frame_size(MAX_BODY_BYTES.saturating_add(4))
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_ECHO_WRITE_BYTES)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            let _scope_permit = scope_permit;
            if dispatch_peer.as_ref().is_some_and(|peer| !peer.is_ready()) {
                let mut socket = socket;
                let _ = send_socket(&mut socket, Message::Close(None)).await;
                return;
            }
            if let Some((route, admission)) = remote {
                handle_remote_consumer_stream(
                    socket,
                    RelayHandle::clone(&handle),
                    route,
                    service_id,
                    consumer_expires_at,
                    admission,
                )
                .await;
            } else if let Some((registration, cleanup)) = local {
                registration.claim_admission();
                handle_consumer_stream(
                    socket,
                    RelayHandle::clone(&handle),
                    registration,
                    cleanup,
                    device_id,
                    service_id,
                    consumer_expires_at,
                )
                .await;
            }
        })
        .into_response()
}

async fn handle_consumer_stream(
    mut socket: WebSocket,
    handle: RelayHandle,
    registration: ConsumerStreamRegistration,
    mut cleanup: TerminalCleanupGuard,
    device_id: Uuid,
    service_id: Uuid,
    consumer_expires_at: chrono::DateTime<Utc>,
) {
    let key = registration.key.clone();
    let stream_id = registration.stream_id;
    let operation_id = registration.operation_id.clone();
    let mut assembler = ConsumerRecordAssembler::new(STREAM_RECORD_LIMIT);
    // The typed first cause this handler can prove for itself.  Only the
    // relay's own physical response-write deadline is established here; every
    // other exit stays unclassified so the actor's own close site keeps
    // whatever it can prove.
    let mut terminal_cause: Option<StreamTerminalCause> = None;
    // EC-061: the bounded closure cause for this adapter.  It is distinct
    // from `terminal_cause` above, which is the stream's typed terminal
    // classification carried to the actor's close site and can stay `None`;
    // this one always names the structural reason the adapter loop stopped.
    // It is observational: no exit decision below reads it.
    // Deliberately uninitialised: every exit from the loop below assigns a
    // cause before it breaks, and leaving this without a default makes the
    // compiler prove that rather than a comment claim it.  A new exit path
    // that forgets to name its cause fails to compile.
    let closure_cause: TaskClosureCause;
    let expires_in = (consumer_expires_at - Utc::now())
        .to_std()
        .unwrap_or_default();
    let expires = tokio::time::sleep(expires_in);
    tokio::pin!(expires);
    'connection: loop {
        let message = tokio::select! {
            biased;
            _ = registration.closed.cancelled() => { closure_cause = TaskClosureCause::StreamClosed; break; }
            _ = &mut expires => { closure_cause = TaskClosureCause::Expired; break; }
            message = socket.next() => message,
        };
        let Some(message) = message else {
            closure_cause = TaskClosureCause::PeerClosed;
            break;
        };
        let message = match message {
            Ok(message) => message,
            Err(_) => {
                closure_cause = TaskClosureCause::PeerClosed;
                break;
            }
        };
        match message {
            Message::Binary(bytes) => {
                // The shared bounded decision: the input window is checked
                // before any copy and an over-limit prefix is rejected as soon
                // as it is complete, even without a body.
                if let Err(rejection) = assembler.push(&bytes) {
                    tracing::debug!(
                        rejection = ?rejection,
                        phase = rejection.phase(),
                        ingress = "local",
                        "consumer record rejected"
                    );
                    closure_cause = TaskClosureCause::ProtocolError;
                    break 'connection;
                }
                loop {
                    let body = match assembler.next_body() {
                        Ok(Some(body)) => body,
                        Ok(None) => break,
                        Err(rejection) => {
                            tracing::debug!(
                                rejection = ?rejection,
                                phase = rejection.phase(),
                                ingress = "local",
                                "consumer record rejected"
                            );
                            closure_cause = TaskClosureCause::ProtocolError;
                            break 'connection;
                        }
                    };
                    // The write stays inside the same closure/deadline scope
                    // as the read loop: a parked record cannot hold this
                    // stream past its absolute authorization deadline or past
                    // the owner closing it.
                    // The public WebSocket has no peer receive direction to
                    // service while the write is outstanding.
                    let write = handle.write_echo_stream(
                        key.clone(),
                        stream_id,
                        operation_id.clone(),
                        body,
                    );
                    tokio::pin!(write);
                    let result = match write_until_closed_or_expired(
                        write.as_mut(),
                        &registration.closed,
                        &mut expires,
                        std::future::pending::<std::convert::Infallible>(),
                    )
                    .await
                    {
                        BoundedStreamWrite::Completed(result) => result,
                        BoundedStreamWrite::StreamClosed => {
                            closure_cause = TaskClosureCause::StreamClosed;
                            break 'connection;
                        }
                        BoundedStreamWrite::Expired => {
                            closure_cause = TaskClosureCause::Expired;
                            break 'connection;
                        }
                        BoundedStreamWrite::PeerEvent(never) => match never {},
                    };
                    let Ok(response) = result else {
                        closure_cause = TaskClosureCause::StreamFailed;
                        break 'connection;
                    };
                    if response.len() < 4 {
                        closure_cause = TaskClosureCause::StreamFailed;
                        break 'connection;
                    }
                    let response_len =
                        u32::from_be_bytes([response[0], response[1], response[2], response[3]])
                            as usize;
                    if response_len > MAX_BODY_BYTES.saturating_add(MAX_ECHO_CANARY_BYTES)
                        || response_len.saturating_add(4) != response.len()
                    {
                        closure_cause = TaskClosureCause::StreamFailed;
                        break 'connection;
                    }
                    let outcome =
                        send_socket_outcome(&mut socket, Message::Binary(response.into())).await;
                    if outcome.is_timed_out() {
                        let _ = handle
                            .record_consumer_response_timeout(ConsumerWriteScope::new(
                                device_id,
                                service_id,
                                ConsumerIngressKind::Local,
                            ))
                            .await;
                    }
                    // The stall itself is the proof, taken from the same
                    // outcome the bounded diagnostic already counts. The
                    // first such outcome wins; nothing about the loop's exit
                    // decision below changes.
                    if terminal_cause.is_none() {
                        terminal_cause = outcome.terminal_cause();
                    }
                    if !outcome.is_sent() {
                        closure_cause = TaskClosureCause::WriteFailed;
                        break 'connection;
                    }
                }
            }
            Message::Ping(payload) => {
                if !send_socket(&mut socket, Message::Pong(payload)).await {
                    closure_cause = TaskClosureCause::WriteFailed;
                    break;
                }
            }
            Message::Close(_) => {
                // Tungstenite queues the peer's close reply while reading.
                // Flush it before dropping the upgraded TLS connection.
                let _ = timeout(Duration::from_secs(5), socket.flush()).await;
                closure_cause = TaskClosureCause::PeerClosed;
                break;
            }
            Message::Pong(_) => {}
            Message::Text(_) => {
                closure_cause = TaskClosureCause::UnexpectedMessage;
                break;
            }
        }
    }
    let _ = send_socket(
        &mut socket,
        consumer_stream_close(registration.open_refusal(), registration.terminal_reason()),
    )
    .await;
    finish_consumer_task(
        &handle,
        key,
        stream_id,
        operation_id,
        terminal_cause,
        closure_cause,
        &mut cleanup,
    )
    .await;
}

/// The WebSocket close code of a local echo stream whose OPEN the connector
/// refused during a scheduled rotation freeze: 1013, Try Again Later.
pub(crate) const ROTATION_FREEZE_STREAM_CLOSE_CODE: u16 = 1013;

/// The WebSocket close code of a stream whose OPEN the device refused for a
/// reason other than a freeze or its capacity (`DEVICE_REJECTED`): 1011
/// (task row M6-C215).  In the filesystem contract 1011 reads `SESSION_LOST`,
/// the session ending without a verdict about effects; 1008 would read as an
/// expired or revoked credential, which a device refusal is not.
pub(crate) const DEVICE_REJECTED_STREAM_CLOSE_CODE: u16 = 1011;

/// The coded close for a stream whose OPEN the connector refused (task rows
/// M6-C210 and M6-C215), from the consumer-facing refusal code the actor
/// published (`connector_open_refusal_code`): `ROTATION_FREEZE` and
/// `RESOURCE_EXHAUSTED` close 1013 (Try Again Later, retryable), and
/// `DEVICE_REJECTED` closes 1011.  The reason is the code itself.  The 101
/// (or, forwarded, the peer's 200) precedes the connector's admission, so a
/// refusal can only be told in the close.  Nothing ran: the relay never
/// sends a record before OPENED.  Shared by the echo stream, the filesystem
/// session and the forwarded echo stream's peer `Close` record (M6-C213).
pub(crate) fn open_refusal_close(open_refusal: Option<&str>) -> Option<(u16, &'static str)> {
    match open_refusal? {
        crate::actor::ROTATION_FREEZE_ECHO_CODE => Some((
            ROTATION_FREEZE_STREAM_CLOSE_CODE,
            crate::actor::ROTATION_FREEZE_ECHO_CODE,
        )),
        "RESOURCE_EXHAUSTED" => Some((ROTATION_FREEZE_STREAM_CLOSE_CODE, "RESOURCE_EXHAUSTED")),
        "DEVICE_REJECTED" | crate::actor::OFFER_EXPIRED_CODE => {
            Some((DEVICE_REJECTED_STREAM_CLOSE_CODE, "DEVICE_REJECTED"))
        }
        _ => None,
    }
}

/// The body of the peer `Close` record an owner sends the ingress for a
/// forwarded echo stream whose OPEN the connector refused (task row
/// M6-C213): the two-byte close code and the reason, as the record kind
/// defines it.
fn open_refusal_close_record(open_refusal: Option<&str>) -> Option<Vec<u8>> {
    let (code, reason) = open_refusal_close(open_refusal)?;
    let mut body = code.to_be_bytes().to_vec();
    body.extend_from_slice(reason.as_bytes());
    Some(body)
}

/// The owner-side peer `Close` body for a public echo stream.  A connector
/// refusal remains the pre-admission result and wins first.  An admitted
/// stream that the actor closed for valid DATA overload uses the same existing
/// 1013/`RESOURCE_EXHAUSTED` body; the peer record kind and body shape do not
/// change, and the ingress still emits only the public close frame.
fn owner_consumer_close_record(
    open_refusal: Option<&str>,
    terminal_reason: Option<StreamTerminalCause>,
) -> Option<Vec<u8>> {
    if let Some(body) = open_refusal_close_record(open_refusal) {
        return Some(body);
    }
    if matches!(terminal_reason, Some(StreamTerminalCause::QueueExhausted)) {
        open_refusal_close_record(Some("RESOURCE_EXHAUSTED"))
    } else {
        None
    }
}

/// The coded close an ingress sends its consumer for a peer `Close` record
/// from the owner (task row M6-C213).  Only the exact bounded public close
/// bodies used for a refused OPEN or an admitted `QueueExhausted` terminal
/// ([`open_refusal_close`]) are carried; any other body keeps the codeless
/// close the ingress sent before M6-C213.
fn forwarded_refusal_close(body: &[u8]) -> Option<CloseFrame> {
    let (code, reason) = body.split_first_chunk::<2>()?;
    let code = u16::from_be_bytes(*code);
    let reason = std::str::from_utf8(reason).ok()?;
    let (expected_code, expected_reason) = open_refusal_close(Some(reason))?;
    (code == expected_code).then(|| CloseFrame {
        code,
        reason: expected_reason.into(),
    })
}

/// The close a local consumer echo stream ends with (task rows M6-C210,
/// M6-C215 and M4-47).  An OPEN the connector refused never ran anything, and
/// the stream closes with the refusal's code ([`open_refusal_close`]); a freeze
/// refusal is counted under route `stream`.  An admitted QueueExhausted stream
/// uses 1013 `RESOURCE_EXHAUSTED` from its separate terminal latch.  Every
/// other end keeps the codeless close.
fn consumer_stream_close(
    open_refusal: Option<&'static str>,
    terminal_reason: Option<StreamTerminalCause>,
) -> Message {
    let close = open_refusal_close(open_refusal).or_else(|| {
        matches!(terminal_reason, Some(StreamTerminalCause::QueueExhausted))
            .then_some((ROTATION_FREEZE_STREAM_CLOSE_CODE, "RESOURCE_EXHAUSTED"))
    });
    let Some((code, reason)) = close else {
        return Message::Close(None);
    };
    if open_refusal == Some(crate::actor::ROTATION_FREEZE_ECHO_CODE) {
        crate::metrics::count_local_rotation_freeze("stream");
    }
    Message::Close(Some(CloseFrame {
        code,
        reason: reason.into(),
    }))
}

/// EC-061: the single exit of the public consumer stream adapter.
///
/// The closure tuple is recorded before the close command is sent, so it is
/// strictly below the `ConsumerStream` unregister tombstone the actor stamps
/// at the first terminal transition inside `close_echo_stream_with_cause`,
/// where this stream's owner-side registration is actually released.
///
/// `terminal_cause` and the closure cause are deliberately separate.  The
/// first is the stream's typed terminal classification and is allowed to stay
/// `None` so the actor's own close site keeps whatever it can prove; the
/// second always names why this adapter stopped.  Neither is read by any exit
/// decision, and recording performs no I/O and enters no mailbox.
#[allow(clippy::too_many_arguments)]
async fn finish_consumer_task(
    handle: &RelayHandle,
    key: SessionKey,
    stream_id: u64,
    operation_id: String,
    terminal_cause: Option<StreamTerminalCause>,
    closure_cause: TaskClosureCause,
    cleanup: &mut TerminalCleanupGuard,
) {
    handle.record_task_closure(
        &TaskClosureScope {
            tenant_id: key.tenant_id,
            device_id: key.device_id,
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            stream_id: Some(stream_id),
        },
        TaskClosureStage::ConsumerStream,
        closure_cause,
    );
    if matches!(
        timeout(
            Duration::from_secs(5),
            handle.close_echo_stream_with_cause(key, stream_id, operation_id, terminal_cause),
        )
        .await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
}

/// Which side the forwarded consumer loop polls first on its next turn.  It
/// alternates every turn so neither direction can starve the other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RemoteConsumerTurn {
    Remote,
    Local,
}

impl RemoteConsumerTurn {
    const fn flipped(self) -> Self {
        match self {
            Self::Remote => Self::Local,
            Self::Local => Self::Remote,
        }
    }
}

/// How the forwarded consumer loop ended.
#[derive(Debug, PartialEq)]
struct RemoteConsumerEnd {
    /// Whether the request pump already ran to completion inside the loop;
    /// otherwise it is stopped and awaited after it.
    forwarder_finished: bool,
    close: RemoteConsumerClose,
}

/// A cancelled WebSocket send may have queued a partial response. In that
/// case dropping the socket is the only way to avoid flushing data after
/// authorization expires. Otherwise a payload-free close is safe on expiry.
#[derive(Debug, PartialEq)]
enum RemoteConsumerClose {
    Send(Option<CloseFrame>),
    Drop,
}

/// The phase of the forwarded consumer loop.  Each live phase is one shape of
/// the loop's `select!`.
#[derive(Debug, PartialEq)]
enum RemoteConsumerPhase {
    /// No public frame is held outside the pump: the public socket is read.
    Reading { turn: RemoteConsumerTurn },
    /// One complete public frame is held outside the pump's channel, waiting
    /// for a slot.  The public socket is not read meanwhile.
    Holding {
        turn: RemoteConsumerTurn,
        frame: Vec<u8>,
    },
    /// The loop is over.
    Closing(RemoteConsumerEnd),
}

/// What one turn of the forwarded consumer loop came to.  `S` is the pump
/// slot a held frame is released into.
enum RemoteConsumerStep<S> {
    /// The turn changed nothing about what is held.
    Continue,
    /// A public frame was accepted and must be held for the pump.
    Hold(Vec<u8>),
    /// The pump has a slot for the held frame.
    Slot(S),
    End(RemoteConsumerEnd),
}

/// A step its phase cannot take.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RemoteConsumerRefused {
    /// A second frame while one is still held: the public reader is paused.
    AlreadyHolding,
    /// A pump slot with no frame held for it.
    NothingHeld,
    /// Anything at all after the loop ended.
    Closed,
}

/// The phase a step leads to, and the held frame it released with the slot
/// that frame goes into.
type RemoteConsumerTransition<S> = (RemoteConsumerPhase, Option<(S, Vec<u8>)>);

impl RemoteConsumerPhase {
    /// The only place the phase changes.  A released frame is returned with
    /// the slot it goes into.
    fn on_step<S>(
        self,
        step: RemoteConsumerStep<S>,
    ) -> Result<RemoteConsumerTransition<S>, RemoteConsumerRefused> {
        Ok(match (self, step) {
            (Self::Closing(_), _) => return Err(RemoteConsumerRefused::Closed),
            (Self::Reading { .. } | Self::Holding { .. }, RemoteConsumerStep::End(end)) => {
                (Self::Closing(end), None)
            }
            (Self::Reading { turn }, RemoteConsumerStep::Continue) => (
                Self::Reading {
                    turn: turn.flipped(),
                },
                None,
            ),
            (Self::Reading { turn }, RemoteConsumerStep::Hold(frame)) => (
                Self::Holding {
                    turn: turn.flipped(),
                    frame,
                },
                None,
            ),
            (Self::Reading { .. }, RemoteConsumerStep::Slot(_)) => {
                return Err(RemoteConsumerRefused::NothingHeld);
            }
            (Self::Holding { turn, frame }, RemoteConsumerStep::Continue) => (
                Self::Holding {
                    turn: turn.flipped(),
                    frame,
                },
                None,
            ),
            (Self::Holding { turn, frame }, RemoteConsumerStep::Slot(slot)) => (
                Self::Reading {
                    turn: turn.flipped(),
                },
                Some((slot, frame)),
            ),
            (Self::Holding { .. }, RemoteConsumerStep::Hold(_)) => {
                return Err(RemoteConsumerRefused::AlreadyHolding);
            }
        })
    }
}

/// Why the owner side of a forwarded echo stream is ending, as far as the
/// loop itself has positive evidence.  It decides the terminal cause the
/// actor records and whether the owner's coded close is told to the ingress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerEchoTermination {
    /// Nothing typed has been observed: a plain end, expiry or failure.
    Undetermined,
    /// The peer's signed membership expired.
    MembershipExpired,
    /// The owner's actor closed the stream itself.  It keeps the actor's own
    /// recorded reason unless the coded close it then owed the ingress failed
    /// on an expired membership.
    OwnerClosed { membership_expired: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerEchoSignal {
    /// The stream's registration was closed by the owner's actor.
    OwnerClosed,
    /// A typed membership expiry: the admission edge's reason, or a transport
    /// error that names it.
    MembershipExpired,
    /// Weaker evidence of the same cause -- the admission edge's deadline
    /// sampled at loop exit, or the request's finish failing on it.  It never
    /// overrides a stream the owner closed itself.
    MembershipExpiryInferred,
}

impl PeerEchoTermination {
    /// The only place the termination changes.
    const fn on_signal(self, signal: PeerEchoSignal) -> Self {
        match (self, signal) {
            (Self::Undetermined, PeerEchoSignal::OwnerClosed) => Self::OwnerClosed {
                membership_expired: false,
            },
            (
                Self::Undetermined,
                PeerEchoSignal::MembershipExpired | PeerEchoSignal::MembershipExpiryInferred,
            ) => Self::MembershipExpired,
            (
                Self::MembershipExpired,
                PeerEchoSignal::MembershipExpired | PeerEchoSignal::MembershipExpiryInferred,
            ) => Self::MembershipExpired,
            // The two facts are independent: whichever order they arrive in,
            // the stream was closed by its owner and the expiry is its cause.
            (Self::MembershipExpired, PeerEchoSignal::OwnerClosed)
            | (Self::OwnerClosed { .. }, PeerEchoSignal::MembershipExpired) => Self::OwnerClosed {
                membership_expired: true,
            },
            (
                closed @ Self::OwnerClosed { .. },
                PeerEchoSignal::OwnerClosed | PeerEchoSignal::MembershipExpiryInferred,
            ) => closed,
        }
    }

    fn signal(&mut self, signal: PeerEchoSignal) {
        *self = self.on_signal(signal);
    }

    /// A transport error is typed evidence only when it names the expiry.
    fn observe_error(&mut self, error: &PeerRuntimeError) {
        if matches!(error, PeerRuntimeError::MembershipExpired) {
            self.signal(PeerEchoSignal::MembershipExpired);
        }
    }

    const fn owner_closed(self) -> bool {
        matches!(self, Self::OwnerClosed { .. })
    }

    const fn terminal_cause(self) -> Option<StreamTerminalCause> {
        match self {
            Self::MembershipExpired
            | Self::OwnerClosed {
                membership_expired: true,
            } => Some(StreamTerminalCause::PeerMembershipExpired),
            Self::Undetermined
            | Self::OwnerClosed {
                membership_expired: false,
            } => None,
        }
    }
}

/// The single peer event the owner loop may read ahead of a parked actor
/// write.  `T` is the event: a record, or the request's end.
#[derive(Debug, Eq, PartialEq)]
enum PeerEchoLookahead<T> {
    Empty,
    Held(T),
}

/// A second event offered while one is still held.
#[derive(Debug, Eq, PartialEq)]
struct PeerEchoLookaheadFull;

impl<T> PeerEchoLookahead<T> {
    const fn is_held(&self) -> bool {
        matches!(self, Self::Held(_))
    }

    /// Retain `event`.  Refused while one is held: the slot is the whole
    /// bound, and the receive direction is not read while it is occupied.
    fn hold(&mut self, event: T) -> Result<(), PeerEchoLookaheadFull> {
        if self.is_held() {
            return Err(PeerEchoLookaheadFull);
        }
        *self = Self::Held(event);
        Ok(())
    }

    /// Replay the held event, leaving the slot empty.
    fn take(&mut self) -> Option<T> {
        match std::mem::replace(self, Self::Empty) {
            Self::Held(event) => Some(event),
            Self::Empty => None,
        }
    }
}

async fn handle_remote_consumer_stream(
    mut socket: WebSocket,
    handle: RelayHandle,
    route: OwnerRoute,
    service_id: Uuid,
    consumer_expires_at: chrono::DateTime<Utc>,
    admission: RemoteConsumerAdmission,
) {
    let (request_id, mut send, mut recv) = admission.into_parts();
    let owner = route.owner_token();
    let fault = PeerFaultObserver::new(
        PeerFaultRole::Ingress,
        PeerFaultContext::for_owner(owner, Some(service_id), Some(request_id.clone())),
    );
    fault.mark(PeerOpenDiagnosticStage::Body);
    let diagnostic_context = PeerConsumerDiagnosticContext {
        tenant_id: owner.tenant_id,
        device_id: owner.device_id,
        session_id: owner.session_id.clone(),
        epoch: owner.epoch,
        service_id,
        request_id,
    };
    let expires_in = (consumer_expires_at - Utc::now())
        .to_std()
        .unwrap_or_default();
    let consumer_deadline = tokio::time::Instant::now() + expires_in;
    let expires = tokio::time::sleep_until(consumer_deadline);
    tokio::pin!(expires);

    // Keep peer request writes in a dedicated bounded pump.  The old
    // single-task loop awaited `send_message` while it was also responsible
    // for reading the owner response.  Once HTTP/3 request credit filled,
    // that await could hold the loop until the transport idle timeout while
    // the owner response remained unread. The bounded pump retains at most
    // three complete public frames across its in-flight, queued, and pending
    // slots, emits their records in order, and retains the transport's
    // existing per-record/byte limits.
    let (forward_tx, mut forward_rx) = mpsc::channel::<Vec<u8>>(1);
    let (stop_forward_tx, mut stop_forward_rx) = oneshot::channel();
    let mut forwarder = Box::pin(async move {
        while let Some(bytes) = tokio::select! {
            biased;
            _ = &mut stop_forward_rx => {
                // Stop is terminal for this exchange. Cancelling an
                // in-flight record is safe because the stream is cancelled
                // below and the frame is never retried on another carrier.
                send.cancel();
                return Ok::<_, (PeerRuntimeError, usize, usize)>(());
            }
            bytes = forward_rx.recv() => bytes,
        } {
            for chunk in bytes.chunks(MAX_CONSUMER_PEER_BODY) {
                let chunk_len = chunk.len();
                let result = tokio::select! {
                    biased;
                    _ = &mut stop_forward_rx => {
                        // The handler is tearing down this exchange, so do
                        // not resume a partially written record.
                        send.cancel();
                        return Ok(());
                    }
                    result = send.send_message(PeerRecordKind::ConsumerChunk, chunk) => result,
                };
                if let Err(error) = result {
                    send.cancel();
                    return Err((error, bytes.len(), chunk_len));
                }
            }
        }
        send.cancel();
        Ok(())
    });
    // Same bounded decision as the owner-local handler, taken on the ingress
    // before any byte is queued for the peer: an over-limit prefix closes the
    // public stream here and is never forwarded.
    let mut cursor = ConsumerRecordCursor::new(STREAM_RECORD_LIMIT);

    enum RemoteConsumerEvent<Inbound, Remote, Slot> {
        Expired,
        Inbound(Inbound),
        Remote(Remote),
        ForwardSlot(Slot),
        ForwardDone(Result<(), (PeerRuntimeError, usize, usize)>),
    }

    // At most three complete public frames are retained: one in the pump,
    // one in the channel, and one outside the channel. Keeping the last one
    // outside makes reserve() cancellation-safe: if a response wins the
    // select, that frame remains held by the phase for the next iteration
    // rather than being dropped with a cancelled send future. The WebSocket
    // reader is intentionally paused while all three slots are occupied; the
    // pump's existing transport idle deadline and this exchange's absolute
    // expiry bound how long Ping/Close can wait without consuming another
    // Binary frame into an unaccounted queue.
    // The owner response read is bounded by the consumer's absolute
    // deadline, not by the peer transport idle timeout.  A saturated but
    // healthy owner is legitimately silent while it queues this response, so
    // an idle-window fault here fails the consumer's request with
    // `H3_REQUEST_CANCELLED` while its own authorization deadline is still
    // far away (the ingress mirror of the owner-side bound).  Owner reset,
    // GOAWAY, response end and membership loss still end the read promptly,
    // and the QUIC connection idle timeout remains armed underneath for a
    // peer that has actually gone away.
    // An exit that leaves the pump to be stopped, with no coded close.
    fn ended<S>() -> RemoteConsumerStep<S> {
        RemoteConsumerStep::End(RemoteConsumerEnd {
            forwarder_finished: false,
            close: RemoteConsumerClose::Send(None),
        })
    }
    fn interrupted_write<S>() -> RemoteConsumerStep<S> {
        RemoteConsumerStep::End(RemoteConsumerEnd {
            forwarder_finished: false,
            close: RemoteConsumerClose::Drop,
        })
    }
    let mut phase = RemoteConsumerPhase::Reading {
        turn: RemoteConsumerTurn::Remote,
    };
    let end = loop {
        let event = match &phase {
            RemoteConsumerPhase::Closing(_) => break phase,
            RemoteConsumerPhase::Holding {
                turn: RemoteConsumerTurn::Remote,
                ..
            } => {
                tokio::select! {
                    biased;
                    _ = &mut expires => RemoteConsumerEvent::Expired,
                    forward_done = &mut forwarder => RemoteConsumerEvent::ForwardDone(forward_done),
                    remote = recv.recv_message_until(consumer_deadline) => RemoteConsumerEvent::Remote(remote),
                    slot = forward_tx.reserve() => RemoteConsumerEvent::ForwardSlot(slot),
                }
            }
            RemoteConsumerPhase::Holding {
                turn: RemoteConsumerTurn::Local,
                ..
            } => {
                tokio::select! {
                    biased;
                    _ = &mut expires => RemoteConsumerEvent::Expired,
                    forward_done = &mut forwarder => RemoteConsumerEvent::ForwardDone(forward_done),
                    slot = forward_tx.reserve() => RemoteConsumerEvent::ForwardSlot(slot),
                    remote = recv.recv_message_until(consumer_deadline) => RemoteConsumerEvent::Remote(remote),
                }
            }
            RemoteConsumerPhase::Reading {
                turn: RemoteConsumerTurn::Remote,
            } => {
                tokio::select! {
                    biased;
                    _ = &mut expires => RemoteConsumerEvent::Expired,
                    forward_done = &mut forwarder => RemoteConsumerEvent::ForwardDone(forward_done),
                    remote = recv.recv_message_until(consumer_deadline) => RemoteConsumerEvent::Remote(remote),
                    inbound = socket.next() => RemoteConsumerEvent::Inbound(inbound),
                }
            }
            RemoteConsumerPhase::Reading {
                turn: RemoteConsumerTurn::Local,
            } => {
                tokio::select! {
                    biased;
                    _ = &mut expires => RemoteConsumerEvent::Expired,
                    forward_done = &mut forwarder => RemoteConsumerEvent::ForwardDone(forward_done),
                    inbound = socket.next() => RemoteConsumerEvent::Inbound(inbound),
                    remote = recv.recv_message_until(consumer_deadline) => RemoteConsumerEvent::Remote(remote),
                }
            }
        };

        let step = match event {
            RemoteConsumerEvent::Expired | RemoteConsumerEvent::ForwardSlot(Err(_)) => ended(),
            RemoteConsumerEvent::ForwardSlot(Ok(slot)) => RemoteConsumerStep::Slot(slot),
            RemoteConsumerEvent::ForwardDone(result) => {
                match result {
                    Ok(()) => {}
                    Err((error, body_len, chunk_len)) => {
                        let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
                        handle.record_peer_consumer_diagnostic(
                            &diagnostic_context,
                            PeerConsumerDiagnosticRole::IngressSend,
                            outcome,
                            h3_code,
                        );
                        handle.record_peer_fault(&fault, &error);
                        tracing::debug!(
                            error = ?error,
                            body_len,
                            chunk_len,
                            phase = "consumer_peer_forward",
                            "consumer peer request forwarding failed"
                        );
                    }
                }
                RemoteConsumerStep::End(RemoteConsumerEnd {
                    forwarder_finished: true,
                    close: RemoteConsumerClose::Send(None),
                })
            }
            RemoteConsumerEvent::Inbound(inbound) => match inbound {
                None | Some(Err(_)) => ended(),
                Some(Ok(Message::Binary(bytes))) => match cursor.forward(&bytes) {
                    Ok(forwardable) if forwardable.is_empty() => RemoteConsumerStep::Continue,
                    Ok(forwardable) => RemoteConsumerStep::Hold(forwardable),
                    Err(rejection) => {
                        tracing::debug!(
                            rejection = ?rejection,
                            phase = rejection.phase(),
                            ingress = "forwarded",
                            "consumer record rejected"
                        );
                        ended()
                    }
                },
                Some(Ok(Message::Ping(payload))) => {
                    if send_socket_until(&mut socket, Message::Pong(payload), consumer_deadline)
                        .await
                    {
                        RemoteConsumerStep::Continue
                    } else {
                        interrupted_write()
                    }
                }
                Some(Ok(Message::Pong(_))) => RemoteConsumerStep::Continue,
                Some(Ok(Message::Close(_) | Message::Text(_))) => ended(),
            },
            RemoteConsumerEvent::Remote(remote) => match remote {
                Ok(Some(record)) => match record.kind() {
                    PeerRecordKind::ConsumerChunk => {
                        let outcome = send_socket_outcome_until(
                            &mut socket,
                            Message::Binary(record.body().to_vec().into()),
                            consumer_deadline,
                        )
                        .await;
                        if outcome.is_timed_out() {
                            let _ = timeout_at(
                                consumer_deadline,
                                handle.record_consumer_response_timeout(ConsumerWriteScope::new(
                                    route.owner_token().device_id,
                                    service_id,
                                    ConsumerIngressKind::Forwarded,
                                )),
                            )
                            .await;
                        }
                        if outcome.is_sent() {
                            RemoteConsumerStep::Continue
                        } else {
                            tracing::debug!(
                                body_len = record.body_len(),
                                phase = "consumer_public_response_send",
                                "consumer response forwarding failed"
                            );
                            interrupted_write()
                        }
                    }
                    // The owner's coded close for an OPEN its connector
                    // refused (task row M6-C213).
                    PeerRecordKind::Close => RemoteConsumerStep::End(RemoteConsumerEnd {
                        forwarder_finished: false,
                        close: RemoteConsumerClose::Send(forwarded_refusal_close(record.body())),
                    }),
                    _ => ended(),
                },
                Ok(None) => {
                    handle.record_peer_consumer_diagnostic(
                        &diagnostic_context,
                        PeerConsumerDiagnosticRole::IngressReceive,
                        PeerTransportDiagnosticOutcome::Closed,
                        None,
                    );
                    tracing::debug!(
                        phase = "consumer_peer_stream_end",
                        "consumer peer stream ended"
                    );
                    ended()
                }
                Err(error) => {
                    let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
                    handle.record_peer_consumer_diagnostic(
                        &diagnostic_context,
                        PeerConsumerDiagnosticRole::IngressReceive,
                        outcome,
                        h3_code,
                    );
                    handle.record_peer_fault(&fault, &error);
                    tracing::debug!(error = %error, phase = "consumer_peer_receive", "remote consumer receive failed");
                    ended()
                }
            },
        };
        phase = match phase.on_step(step) {
            Ok((next, released)) => {
                if let Some((slot, frame)) = released {
                    slot.send(frame);
                }
                next
            }
            Err(refused) => {
                // Each select shape only offers the steps its phase takes, so
                // this is a defect in this loop, not a peer's doing.
                tracing::debug!(
                    refused = ?refused,
                    phase = "consumer_peer_loop_state",
                    "forwarded consumer loop refused a step"
                );
                RemoteConsumerPhase::Closing(RemoteConsumerEnd {
                    forwarder_finished: false,
                    close: RemoteConsumerClose::Send(None),
                })
            }
        };
    };
    let RemoteConsumerPhase::Closing(end) = end else {
        unreachable!("the loop only leaves from its closing phase")
    };
    drop(forward_tx);
    let _ = stop_forward_tx.send(());
    if !end.forwarder_finished {
        let _ = forwarder.await;
    }
    recv.cancel();
    if let RemoteConsumerClose::Send(frame) = end.close {
        // At ordinary expiry, the authorization timer would suppress the
        // close itself. Tear down the peer first and give only the empty
        // control frame the same physical bound as an owner-local close.
        if let Some(frame) = frame {
            let _ = send_socket_until(&mut socket, Message::Close(Some(frame)), consumer_deadline)
                .await;
        } else {
            let _ = send_socket(&mut socket, Message::Close(None)).await;
        }
    }
}

async fn service_and_grant(
    state: &HttpState,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service: &str,
) -> Result<(Uuid, tunnel_catalog::GrantSnapshot), Response> {
    service_and_grant_of_type(
        state,
        consumer,
        device_id,
        service,
        crate::ECHO_SERVICE_TYPE,
    )
    .await
    .map(|(service_id, grant, _)| (service_id, grant))
}

pub(crate) async fn service_and_grant_of_type(
    state: &HttpState,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service: &str,
    service_type: &str,
) -> Result<(Uuid, tunnel_catalog::GrantSnapshot, serde_json::Value), Response> {
    service_and_grant_from_read(state, consumer, device_id, service, service_type, None).await
}

// Only the pinned HTTP proxy has a device before authenticating the
// consumer. It may carry this request's indexed read across that boundary.
// Group selection always calls with None, after taking the owner permit.
async fn service_and_grant_from_read(
    state: &HttpState,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service: &str,
    service_type: &str,
    read: Option<Box<tunnel_catalog::DeviceService>>,
) -> Result<(Uuid, tunnel_catalog::GrantSnapshot, serde_json::Value), Response> {
    let Some(catalog) = state.catalog.as_ref() else {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "AUTHORIZATION_UNAVAILABLE",
            "catalog unavailable",
            "not_dispatched",
        ));
    };
    let target = ServiceTarget::parse(service);
    // Re-read the selected device even after group selection. The full
    // visible service list is necessary to reject ambiguous labels.
    let resolve = |device: Option<tunnel_catalog::DeviceSummary>| {
        let device = device
            .filter(|device| {
                device.tenant_id == consumer.tenant_id && device.device_id == device_id
            })
            .ok_or_else(|| {
                error_response(
                    StatusCode::NOT_FOUND,
                    "DEVICE_NOT_FOUND",
                    "not found",
                    "not_dispatched",
                )
            })?;
        // The shared resolver decides identifier-versus-label, existence and
        // ambiguity for every path; this route only maps its typed outcome onto
        // the public response and never selects a first match itself.
        let service_id = crate::routing::resolve_service(&device.services, target, service_type)
            .map_err(service_resolution_response)?;
        let capabilities = device
            .services
            .iter()
            .find(|candidate| candidate.service_id == service_id)
            .map_or(serde_json::Value::Null, |candidate| {
                candidate.capabilities.clone()
            });
        Ok::<_, Response>((service_id, capabilities))
    };
    let ((service_id, capabilities), grant) = match target {
        ServiceTarget::Id(id) if service_type == crate::HTTP_FORWARD_SERVICE_TYPE => {
            let (device, grant) = match read {
                Some(snapshot) if snapshot.device_id == device_id && snapshot.service_id == id => {
                    (snapshot.device, snapshot.grant)
                }
                Some(_) => {
                    return Err(failure_outcome(
                        "AUTHORIZATION_UNAVAILABLE",
                        "not_dispatched",
                    ));
                }
                None => catalog
                    .visible_device_and_grant(consumer, device_id, id, Utc::now())
                    .await
                    .map_err(catalog_error)?,
            };
            (resolve(device)?, grant)
        }
        _ => {
            let device = catalog
                .visible_device(consumer, device_id, Utc::now())
                .await
                .map_err(catalog_error)?;
            let found = resolve(device)?;
            let read_started = Utc::now();
            let grant = catalog
                .authorize(consumer, device_id, found.0, read_started, Utc::now())
                .await
                .map_err(catalog_error)?;
            (found, grant)
        }
    };
    let grant = grant.ok_or_else(|| {
        log_consumer_grant_refusal(service_type, consumer, device_id, Some(service_id));
        error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "service is not authorized",
            "not_dispatched",
        )
    })?;
    Ok((service_id, grant, capabilities))
}

/// Who sent the request, and its place on the relay.
async fn enter(
    state: &HttpState,
    headers: &HeaderMap,
    connection: Option<&tunnel_transport::ConnectionStanding>,
    route: &'static str,
) -> Result<(ValidatedClaims, OwnedSemaphorePermit), Response> {
    let Some(oidc) = state.oidc.as_ref().filter(|_| state.catalog.is_some()) else {
        return Err(catalog_missing_response());
    };
    state
        .enter(oidc, bearer(headers), connection)
        .await
        .map_err(|refused| refused.response(route))
}

/// The catalog's identity for the claims [`enter`] proved.
async fn resolve(
    state: &HttpState,
    claims: tunnel_catalog::ValidatedClaims,
    route: &'static str,
) -> Result<tunnel_catalog::AuthenticatedConsumer, Response> {
    let (Some(catalog), Some(oidc)) = (state.catalog.as_ref(), state.oidc.as_ref()) else {
        return Err(catalog_missing_response());
    };
    oidc.resolve(&**catalog, claims, None)
        .await
        .map_err(|error| consumer_authentication_response(&error, route))
}

/// The connection a request came on, where the listener makes room.
type Connection = Option<Extension<tunnel_transport::ConnectionStanding>>;

/// A token was good, so the connection keeps its place from now on (M6-C946).
/// `false` if the listener has just given the place away: the caller will never
/// see an answer, so nothing may be started for it.
fn keeps_its_place(connection: Option<&tunnel_transport::ConnectionStanding>) -> bool {
    connection.is_none_or(tunnel_transport::ConnectionStanding::has_shown_who_it_is)
}

fn catalog_missing_response() -> Response {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "AUTHORIZATION_UNAVAILABLE",
        "catalog unavailable",
        "not_dispatched",
    )
}

/// One consumer credential refusal, classified once for every route (task
/// rows M6-C53 and M6-C52).
///
/// `status` and `message` are what the consumer is told; each route renders
/// them in its own documented code vocabulary (the flat body's
/// `UNAUTHORIZED`/`FORBIDDEN`/`AUTHORIZATION_UNAVAILABLE`, the filesystem
/// contract's `UNAUTHENTICATED`/`ACCESS_DENIED`/`BACKEND_UNAVAILABLE`), so the
/// same cause gets the same status and the same message on every route.
/// `stage` is logged by the relay and never sent: the consumer is not told
/// which check failed.
/// `challenge` describes only the credential verdict; a grant denial and an
/// unavailable verifier are never labelled as an insufficient token scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConsumerRefusal {
    pub(crate) status: StatusCode,
    pub(crate) message: &'static str,
    pub(crate) stage: &'static str,
    challenge: Option<&'static str>,
}

impl ConsumerRefusal {
    fn with_bearer_challenge(self, mut response: Response) -> Response {
        if let Some(challenge) = self.challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
        }
        response
    }
}

/// The message for every presented-but-refused credential.  It is true of
/// each such cause and names none of them.
pub(crate) const CONSUMER_TOKEN_REFUSED: &str = "the consumer access token was not accepted";

/// Classify one consumer authentication failure.
///
/// * No bearer credential at all is `401` "a consumer access token is
///   required" -- and only that; before M6-C53 the filesystem route said so
///   of every refused token, including a validly signed one.
/// * A presented credential the relay evaluated and refused -- malformed,
///   badly signed, unknown key, refused claims, unknown consumer -- is `401`
///   with one message that does not say which check failed.
/// * A credential whose signature, claims and consumer all passed but that
///   lacks the route's scope is `403`: the token is fine, the route is not
///   in it (RFC 6750 section 3.1, `insufficient_scope`).  The verifier checks
///   scope only after the identity lookup, so this is never said of an
///   unknown consumer.
/// * A catalog the relay could not reach is `503`: the credential was never
///   evaluated, and reporting a rejection would tell a consumer holding good
///   credentials that they were refused.
pub(crate) fn classify_consumer_refusal(error: &OidcError) -> ConsumerRefusal {
    let refused = |stage| ConsumerRefusal {
        status: StatusCode::UNAUTHORIZED,
        message: CONSUMER_TOKEN_REFUSED,
        stage,
        challenge: Some("Bearer error=\"invalid_token\""),
    };
    match error {
        OidcError::Catalog(_) => ConsumerRefusal {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "consumer authorization is unavailable",
            stage: "identity_lookup_unavailable",
            challenge: None,
        },
        OidcError::MissingBearer => ConsumerRefusal {
            status: StatusCode::UNAUTHORIZED,
            message: "a consumer access token is required",
            stage: "bearer",
            challenge: Some("Bearer"),
        },
        OidcError::InvalidToken => refused("token"),
        OidcError::DisallowedAlgorithm => refused("algorithm"),
        OidcError::MissingKeyId | OidcError::UnknownKey => refused("kid"),
        OidcError::ClaimsRejected => refused("claims"),
        OidcError::UnknownConsumer => refused("identity"),
        // The relay's own verifier configuration, not the consumer's token:
        // a server-side fault, so the consumer is told it is unavailable.
        OidcError::InvalidConfiguration => ConsumerRefusal {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "consumer authorization is unavailable",
            stage: "verifier_configuration",
            challenge: None,
        },
        OidcError::InsufficientScope => ConsumerRefusal {
            status: StatusCode::FORBIDDEN,
            message: "the consumer access token does not grant this route's scope",
            stage: "scope",
            challenge: Some("Bearer error=\"insufficient_scope\""),
        },
    }
}

/// The process-wide limit on credential-stage `consumer request refused`
/// lines.  Every such stage is reachable before the consumer is identified --
/// no token at all is one -- so anyone who can reach the consumer listener
/// could otherwise set the growth rate of the relay's `info` log (review of
/// M6-C52).  `grant` refusals, which follow authentication, are not limited.
static CONSUMER_REFUSAL_LOG: std::sync::LazyLock<tunnel_transport::log_limit::RefusalLogLimiter> =
    std::sync::LazyLock::new(tunnel_transport::log_limit::RefusalLogLimiter::with_defaults);

/// Task row M6-C52: one bounded, payload-free line per refused consumer
/// request, rate limited per stage.  Every field is a fixed label, a status,
/// a count or an identifier the relay resolved itself; the token, its claims,
/// the request path and the body are never logged.
pub(crate) fn log_consumer_refusal(route: &'static str, refusal: &ConsumerRefusal) {
    crate::metrics::count_consumer_refusal(route, refusal.stage);
    log_consumer_refusal_with(&CONSUMER_REFUSAL_LOG, route, refusal);
}

/// [`log_consumer_refusal`] against an explicit limiter; returns whether the
/// line was written.  An admitted line carries `suppressed`, the number of
/// lines for its stage dropped since the previous one.
pub(crate) fn log_consumer_refusal_with(
    limiter: &tunnel_transport::log_limit::RefusalLogLimiter,
    route: &'static str,
    refusal: &ConsumerRefusal,
) -> bool {
    let Some(suppressed) = limiter.admit(refusal.stage) else {
        return false;
    };
    tracing::info!(
        phase = "consumer_refused",
        route,
        stage = refusal.stage,
        status = refusal.status.as_u16(),
        suppressed,
        "consumer request refused"
    );
    true
}

/// Task row M6-C52: an authenticated consumer refused by its grant.  The
/// tenant, device and service are catalog identifiers already resolved for
/// this principal.
pub(crate) fn log_consumer_grant_refusal(
    route: &str,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Option<Uuid>,
) {
    crate::metrics::count_consumer_refusal(crate::metrics::route_label(route), "grant");
    tracing::info!(
        phase = "consumer_refused",
        route,
        stage = "grant",
        status = StatusCode::FORBIDDEN.as_u16(),
        tenant_id = %consumer.tenant_id,
        device_id = %device_id,
        service_id = ?service_id,
        "consumer request refused"
    );
}

/// Map a consumer authentication failure onto the flat-body routes' public
/// response, and log it (M6-C52).  Every outcome remains `not_dispatched`:
/// none reaches an owner.
fn consumer_authentication_response(error: &OidcError, route: &'static str) -> Response {
    let refusal = classify_consumer_refusal(error);
    log_consumer_refusal(route, &refusal);
    let code = match refusal.status {
        StatusCode::SERVICE_UNAVAILABLE => "AUTHORIZATION_UNAVAILABLE",
        StatusCode::FORBIDDEN => "FORBIDDEN",
        _ => "UNAUTHORIZED",
    };
    refusal.with_bearer_challenge(error_response(
        refusal.status,
        code,
        refusal.message,
        "not_dispatched",
    ))
}

/// A token accepted at ingress was refused before dispatch. Keep this
/// boundary's existing message while publishing the same safe challenge as
/// the initial verifier, without manufacturing another refusal log event.
fn refused_consumer_token_response(message: &'static str) -> Response {
    classify_consumer_refusal(&OidcError::InvalidToken).with_bearer_challenge(error_response(
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
        message,
        "not_dispatched",
    ))
}

fn bearer(headers: &HeaderMap) -> &str {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
}

// Called after OIDC validation; peer envelopes carry the raw token and the
// owner reconstructs the Authorization header for independent validation.
fn forwarded_bearer_token(headers: &HeaderMap) -> &str {
    let authorization = bearer(headers);
    authorization
        .strip_prefix("Bearer ")
        .or_else(|| authorization.strip_prefix("bearer "))
        .unwrap_or("")
}

fn parse_uuid(value: &str) -> Result<Uuid, ()> {
    Uuid::parse_str(value).map_err(|_| ())
}

/// What an upgraded device socket needs. The task of the upgrade keeps room for
/// it as long as the socket is open, so it is one pointer there.
struct DeviceSocketSetup {
    admission: DeviceSocketAdmission,
    proven: Option<Extension<OnKeyProven>>,
    state: HttpState,
}

/// Run a device socket: first its setup, and once that has ended and its
/// memory is free, the task it answered. `held` is dropped after that task.
fn run_device_socket<P: Send>(
    setup: impl Future<Output = Option<(DeviceSocketTask, P)>> + Send,
) -> impl Future<Output = ()> + Send {
    let setup = Box::pin(setup);
    async move {
        let Some((task, held)) = setup.await else {
            return;
        };
        task.await;
        drop(held);
    }
}

async fn control(
    State(state): State<HttpState>,
    identity: Option<Extension<TlsIdentity>>,
    proven: Option<Extension<OnKeyProven>>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    let (authentication, accepted_subprotocol) = match device_authentication(
        &state,
        identity,
        &headers,
        CONTROL_SUBPROTOCOL,
        CONTROL_KEY_PROOF_SUBPROTOCOL,
        "control WebSocket subprotocol required",
    ) {
        Ok(authentication) => authentication,
        Err(response) => return *response,
    };
    let admission =
        match DeviceSocketAdmission::reserve(&state, authentication, DeviceProofRole::Control) {
            Ok(admission) => admission,
            Err(response) => return *response,
        };
    let max_control_bytes = state.limits.max_control_bytes;
    let setup = Box::new(DeviceSocketSetup {
        admission,
        proven,
        state,
    });
    upgrade
        .protocols([accepted_subprotocol])
        .read_buffer_size(DEVICE_CONTROL_READ_BYTES)
        .max_message_size(max_control_bytes)
        .max_frame_size(max_control_bytes)
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_CONTROL_BYTES * 2)
        .on_upgrade(move |socket| {
            run_device_socket(async move {
                let mut socket = Box::new(socket);
                let (identity, permit) = setup
                    .admission
                    .authenticate(&mut socket, DeviceProofRole::Control, None)
                    .await?;
                if let Some(Extension(proven)) = setup.proven {
                    proven.notify();
                }
                let socket = masque::DeviceSocket::WebSocket(socket);
                let task = handle_control_ingress(socket, identity, setup.state).await?;
                Some((task, permit))
            })
        })
        .into_response()
}

async fn data(
    State(state): State<HttpState>,
    identity: Option<Extension<TlsIdentity>>,
    proven: Option<Extension<OnKeyProven>>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    // Every refusal this handler returns, here and below, is given before
    // the attachment ticket is redeemed: the ticket is only parsed from the
    // `Authorization` header (after the readiness gate and device
    // authentication, before the socket limit) and nothing is done with it
    // until `on_upgrade`, after the `101`.  The connector
    // relies on that (task row E1-34, `tunnel-exit-node`
    // `candidate_redial::DialFailure::RefusedBeforeUpgrade`): it redials a
    // candidate answered `429` or `503` with the same ticket, and keeps
    // admitting streams when those redials give up, because no relay can
    // have attached that candidate.  A gate added here that redeems or
    // consumes the ticket and then answers `429` or `503` would break both:
    // answer before touching the ticket, or redeem it only after the
    // upgrade.
    if let Some(response) = cluster_unready_response(&state) {
        return response;
    }
    let (authentication, accepted_subprotocol) = match device_authentication(
        &state,
        identity,
        &headers,
        DATA_SUBPROTOCOL,
        DATA_KEY_PROOF_SUBPROTOCOL,
        "data WebSocket subprotocol required",
    ) {
        Ok(authentication) => authentication,
        Err(response) => return *response,
    };
    let ticket = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        })
        .unwrap_or("")
        .to_owned();
    if ticket.is_empty() || ticket.len() > MAX_CONTROL_BYTES.saturating_sub(7) {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "DATA_TICKET_REQUIRED",
            "attachment ticket required",
            "not_dispatched",
        );
    }
    // `429 SOCKET_LIMIT`: the ticket has been parsed from the header above
    // and not redeemed (see the note at the top of this handler).
    let admission =
        match DeviceSocketAdmission::reserve(&state, authentication, DeviceProofRole::Data) {
            Ok(admission) => admission,
            Err(response) => return *response,
        };
    let setup = Box::new(DeviceSocketSetup {
        admission,
        proven,
        state,
    });
    upgrade
        .protocols([accepted_subprotocol])
        .read_buffer_size(DEVICE_DATA_READ_BYTES)
        .max_message_size(tunnel_protocol::MAX_FRAME_LEN)
        .max_frame_size(tunnel_protocol::MAX_FRAME_LEN)
        .write_buffer_size(masque::WRITE_BATCH_BYTES)
        .max_write_buffer_size(tunnel_protocol::MAX_FRAME_LEN * 2)
        .on_upgrade(move |socket| {
            run_device_socket(async move {
                let mut socket = Box::new(socket);
                // The ticket the upgrade carried is part of a key proof's signed
                // bytes, so a proof cannot be moved to another ticket.
                let (identity, permit) = setup
                    .admission
                    .authenticate(&mut socket, DeviceProofRole::Data, Some(&ticket))
                    .await?;
                if let Some(Extension(proven)) = setup.proven {
                    proven.notify();
                }
                let socket = masque::DeviceSocket::WebSocket(socket);
                let task = handle_data_ingress(socket, identity, ticket, setup.state).await?;
                Some((task, permit))
            })
        })
        .into_response()
}

/// How a device socket proves its key: in the TLS handshake, or in protocol.
enum DeviceAuthentication {
    /// The listener verified a client certificate (the mTLS profile).
    Tls(TlsIdentity),
    /// No TLS identity reached the relay; the socket must complete the key
    /// proof after the upgrade (task row E1-04).
    KeyProof(device_proof::DeviceKeyProof),
}

/// Local to one relay handle. Track short overlaps even when both socket
/// changes happen between scrapes. No per-message bookkeeping is needed.
#[derive(Debug, Default)]
pub(crate) struct DeviceIngressCounts {
    current: AtomicU64,
    high_water: AtomicU64,
}

impl DeviceIngressCounts {
    pub(crate) fn snapshot(&self) -> (u64, u64) {
        let current = self.current.load(Ordering::Relaxed);
        // A new permit may still be publishing its high-water mark. Publish
        // it here too so a release cannot make the next scrape go backwards.
        let high = self.high_water.fetch_max(current, Ordering::Relaxed);
        (current, high.max(current))
    }
}

/// An authenticated local device ingress permit and its diagnostic gauges.
struct DeviceIngressPermit {
    _permit: OwnedSemaphorePermit,
    held: Arc<DeviceIngressCounts>,
}

impl DeviceIngressPermit {
    fn new(permit: OwnedSemaphorePermit, held: Arc<DeviceIngressCounts>) -> Self {
        let current = held.current.fetch_add(1, Ordering::Relaxed) + 1;
        held.high_water.fetch_max(current, Ordering::Relaxed);
        Self {
            _permit: permit,
            held,
        }
    }
}

impl Drop for DeviceIngressPermit {
    fn drop(&mut self) {
        // Run before the OwnedSemaphorePermit field is implicitly dropped:
        // releasing the semaphore first would let a new admission increment
        // the gauge before this socket decremented it.
        self.held.current.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What a device socket holds across its upgrade.
///
/// An mTLS socket is already authenticated, so it takes its device socket
/// permit before the upgrade, exactly as before key proof existed.  A
/// key-proof socket is not: it takes a slot in the small pending-proof
/// budget instead, and its device socket permit only once its proof has
/// verified, so unauthenticated sockets cannot spend device capacity.
enum DeviceSocketAdmission {
    Tls(TlsIdentity, DeviceIngressPermit),
    KeyProof(device_proof::PendingProof, Arc<DeviceIngressCounts>),
}

impl DeviceSocketAdmission {
    /// Reserve before the upgrade, or answer the typed `429 SOCKET_LIMIT`.
    /// Never waits.
    fn reserve(
        state: &HttpState,
        authentication: DeviceAuthentication,
        role: DeviceProofRole,
    ) -> Result<Self, Box<Response>> {
        let held = state.handle.device_ingress_permits();
        let reserved = match authentication {
            DeviceAuthentication::Tls(identity) => {
                let overlap = crate::actor::scheduled_rotations_preparing(state.limits.max_devices);
                device_proof::try_device_socket_permit(&state.admission, role, overlap)
                    .map(|permit| Self::Tls(identity, DeviceIngressPermit::new(permit, held)))
                    .ok_or("device socket capacity exhausted")
            }
            DeviceAuthentication::KeyProof(key_proof) => key_proof
                .try_begin()
                .map(|pending| Self::KeyProof(pending, held))
                .ok_or("device key proof capacity exhausted"),
        };
        reserved.map_err(|message| {
            Box::new(error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "SOCKET_LIMIT",
                message,
                "not_dispatched",
            ))
        })
    }

    /// The socket's identity and its device socket permit, after the key
    /// proof where one is owed.  Key-proof sockets use their own aggregate
    /// pool: data may consume its bounded overlap headroom, while controls
    /// stop at the steady ceiling and leave that headroom available.  The
    /// mTLS path enforces the same rule before upgrade in a separate pool. `None`:
    /// the socket was answered with its typed close and the caller drops it;
    /// no permit is held.
    async fn authenticate(
        self,
        socket: &mut WebSocket,
        role: DeviceProofRole,
        attachment_ticket: Option<&str>,
    ) -> Option<(TlsIdentity, DeviceIngressPermit)> {
        match self {
            Self::Tls(identity, permit) => Some((identity, permit)),
            Self::KeyProof(pending, held) => pending
                .prove(socket, role, attachment_ticket)
                .await
                .map(|(identity, permit)| (identity, DeviceIngressPermit::new(permit, held))),
        }
    }
}

/// Decide a device socket's authentication profile before the upgrade.
///
/// A socket with a TLS identity is the mTLS profile and must offer the
/// route's ordinary subprotocol, exactly as before.  A socket without one is
/// admitted to the key proof only when this relay is configured for it and
/// the device offered the `+keyproof` subprotocol; otherwise it is refused
/// `DEVICE_MTLS_REQUIRED` as before.
fn device_authentication(
    state: &HttpState,
    identity: Option<Extension<TlsIdentity>>,
    headers: &HeaderMap,
    subprotocol: &'static str,
    key_proof_subprotocol: &'static str,
    subprotocol_required: &'static str,
) -> Result<(DeviceAuthentication, &'static str), Box<Response>> {
    let subprotocol_refusal = || {
        Box::new(error_response(
            StatusCode::UPGRADE_REQUIRED,
            "SUBPROTOCOL_REQUIRED",
            subprotocol_required,
            "not_dispatched",
        ))
    };
    match identity {
        Some(Extension(identity)) => {
            if !subprotocol_offered(headers, subprotocol) {
                return Err(subprotocol_refusal());
            }
            Ok((DeviceAuthentication::Tls(identity), subprotocol))
        }
        None => {
            let offered_key_proof = subprotocol_offered(headers, key_proof_subprotocol);
            if !offered_key_proof && !subprotocol_offered(headers, subprotocol) {
                return Err(subprotocol_refusal());
            }
            match (&state.device_key_proof, offered_key_proof) {
                (Some(key_proof), true) => Ok((
                    DeviceAuthentication::KeyProof(key_proof.clone()),
                    key_proof_subprotocol,
                )),
                _ => Err(Box::new(error_response(
                    StatusCode::UNAUTHORIZED,
                    "DEVICE_MTLS_REQUIRED",
                    "device certificate required",
                    "not_dispatched",
                ))),
            }
        }
    }
}

fn subprotocol_offered(headers: &HeaderMap, required: &str) -> bool {
    headers
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .map(str::trim)
                .any(|candidate| candidate == required)
        })
}

/// Why a cluster relay's device ingress could not route a device socket.
#[derive(Debug)]
enum DeviceRouteError {
    /// The catalog holds no active device and credential for this
    /// certificate's key (task rows M6-C38 and M6-C43).  Unlike every other
    /// routing failure this one cannot heal by retrying, so the control
    /// ingress answers it with the typed identity close, as the owner-local
    /// path does, rather than a dropped socket.
    UnknownCredential,
    Peer(PeerRuntimeError),
}

impl From<PeerRuntimeError> for DeviceRouteError {
    fn from(error: PeerRuntimeError) -> Self {
        Self::Peer(error)
    }
}

async fn remote_device_route(
    state: &HttpState,
    identity: &TlsIdentity,
    allow_fresh_control: bool,
) -> Result<Option<(Arc<PeerRuntime>, OwnerRoute)>, DeviceRouteError> {
    if state.peer.as_ref().is_some_and(|peer| !peer.is_ready()) {
        return Err(
            PeerRuntimeError::Membership("cluster readiness unavailable".to_owned()).into(),
        );
    }
    let Some(peer) = state.peer.clone() else {
        return Ok(None);
    };
    let Some(catalog) = state.catalog.as_ref() else {
        return Err(
            PeerRuntimeError::Membership("device owner catalog unavailable".to_owned()).into(),
        );
    };
    let device = catalog
        .resolve_device(&identity.spki_sha256().to_hex(), Utc::now())
        .await
        .map_err(|error| {
            PeerRuntimeError::Routing(crate::routing::OwnerRoutingError::Catalog(error))
        })?
        .ok_or(DeviceRouteError::UnknownCredential)?;
    let route = match peer
        .resolve_fresh(
            OwnerScope::new(device.tenant_id, device.device_id),
            Utc::now(),
        )
        .await
    {
        Ok(route) => route,
        Err(error) if allow_fresh_control && is_no_live_owner(&error) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    match route {
        OwnerRoute::Remote { .. } => Ok(Some((peer, route))),
        OwnerRoute::Local { .. } => Ok(None),
    }
}

/// How long a device's data socket is held for an owner that does not answer.
/// Shorter than the ten seconds after which owner and device give this socket
/// up and start another.
const DATA_ROUTE_WAIT: Duration = Duration::from_secs(8);

/// [`remote_device_route`] for a data socket.  Where unreachable peers are
/// tolerated, a relay stays ready while it cannot reach the owner of some
/// devices.  A device that replaces a data socket it lost to the same cut may
/// come here.  Closing its socket would cost it one of its three attempts, and
/// the next one starts only ten seconds later, so the socket waits a while for
/// the owner to answer (task row M7-C244).
async fn reachable_data_route(
    state: &HttpState,
    identity: &TlsIdentity,
) -> Result<Option<(Arc<PeerRuntime>, OwnerRoute)>, DeviceRouteError> {
    let deadline = tokio::time::Instant::now() + DATA_ROUTE_WAIT;
    loop {
        let found = remote_device_route(state, identity, false).await?;
        let Some((peer, route)) = &found else {
            return Ok(found);
        };
        if !peer.misses(route) {
            return Ok(found);
        }
        while peer.misses(route) {
            if tokio::time::Instant::now() >= deadline {
                return Ok(found);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

fn cluster_unready_response(state: &HttpState) -> Option<Response> {
    (!cluster_is_ready(state)).then(|| {
        // E1-34: which prerequisite was missing when public work was refused.
        // Booleans and route counters only.
        if let Some(peer) = state.peer.as_ref() {
            let unready = peer.unready_diagnostics();
            tracing::debug!(
                phase = "cluster_unready_refusal",
                pins_empty = unready.pins_empty,
                bindings_ready = unready.bindings_ready,
                route_evidence_current = unready.route_evidence_current,
                routes_known = unready.routes.map(|routes| routes.routes_known),
                required_routes = unready.routes.map(|routes| routes.required_routes),
                reachable_routes = unready.routes.map(|routes| routes.reachable_routes),
                capacity_ready_routes = unready.routes.map(|routes| routes.capacity_ready_routes),
                capacity_known = unready
                    .routes
                    .map(|routes| routes.available_capacity.is_some()),
                excused_routes = unready.routes.map(|routes| routes.excused_routes),
            );
        }
        cluster_unready_error()
    })
}

fn cluster_unready_error() -> Response {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "CLUSTER_UNREADY",
        "cluster readiness unavailable",
        "not_dispatched",
    )
}

fn cluster_is_ready(state: &HttpState) -> bool {
    peer_admits_public_work(state.peer.as_ref())
}

/// Whether public work may be admitted, given this relay's optional peer
/// runtime.
///
/// Public admission is the single call to [`PeerRuntime::is_ready`], which
/// reads the transport pin set, membership readiness and the whole peer
/// readiness state, and `/readyz` is that same call with one further
/// condition ([`PeerRuntime::reports_ready`], task row E1-43): the installed
/// route evidence must still cover what signed membership requires. There is
/// therefore no second admission fence to raise or lower: `/readyz` is never
/// true while admission refuses, the two withdraw and recover together on
/// every other path, and they differ only between a trust change and the
/// refresh pass it starts, when `/readyz` is already unready. See
/// `peer_readiness_and_admission_never_disagree` and
/// `readiness_is_withheld_from_a_trust_change_until_the_route_is_proven_again`.
pub(crate) fn peer_admits_public_work(peer: Option<&Arc<PeerRuntime>>) -> bool {
    peer.is_none_or(|peer| peer.is_ready())
}

async fn cluster_readiness_gate(
    State(state): State<HttpState>,
    request: Request,
    next: Next,
) -> Response {
    match cluster_unready_response(&state) {
        None => next.run(request).await,
        Some(response) => response,
    }
}

/// What is left to do for a device socket once it is set up. The caller runs
/// it after the setup has ended, so none of tens of thousands of idle sockets
/// keeps room for the steps that led to it.
type DeviceSocketTask = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Take a value out of its box and free the box now. An argument of an async
/// function is otherwise kept twice for as long as the function runs.
#[allow(clippy::boxed_local)] // Freeing the box is the point.
fn unbox<T>(value: Box<T>) -> T {
    *value
}

async fn handle_control_ingress(
    mut socket: masque::DeviceSocket,
    identity: TlsIdentity,
    state: HttpState,
) -> Option<DeviceSocketTask> {
    match Box::pin(remote_device_route(&state, &identity, true)).await {
        Ok(Some((peer, route))) => {
            return Some(Box::pin(async move {
                // The forwarded attach is answered on its own request stream, and
                // a duplicate exact-scope owner is answered `409 CONFLICT`.  That
                // is the same refusal the owner-local path closes with
                // `OWNER_BUSY`, so the device must see the same typed, bounded,
                // non-retryable close whichever relay it reached.  Dropping the
                // status here left a remote duplicate claim reporting an untyped
                // transport failure while a local one reported the exact terminal
                // diagnostic, for the same condition.
                let device = identity.role_id().to_owned();
                let tolerant = peer.tolerates_unreachable();
                let mut answered = false;
                let forwarded = Box::pin(handle_remote_device_control(
                    &mut socket,
                    identity,
                    peer,
                    route,
                    &mut answered,
                ))
                .await;
                if let Err(error) = forwarded {
                    // M6-C38/M6-C43: every owner refusal no retry can fix reaches
                    // the device typed, exactly as the owner-local path closes it.
                    // M7-C237: so does the claim of a relay that is gone.  It holds
                    // for up to 30 s, and a device that is told so asks again
                    // within five; an untyped close it takes for an outage, and
                    // waits up to a minute.
                    let lost_owner = tolerant && !answered && is_unreachable_owner(&error);
                    if let Some((close, refusal)) = remote_control_refusal_close(&error)
                        .or_else(|| lost_owner.then(|| (owner_busy_close(), "owner_unreachable")))
                    {
                        log_device_refusal("control_forwarded", refusal, &device);
                        let _ = send_device_socket(&mut socket, close).await;
                    }
                    tracing::debug!(?error, "remote device control forwarding stopped");
                }
            }));
        }
        Ok(None) => {
            if !cluster_is_ready(&state) {
                let _ = send_device_socket(&mut socket, Message::Close(None)).await;
                return None;
            }
            return Some(Box::pin(handle_control(Box::new(ControlSocket {
                socket,
                identity,
                control_attach_barrier: state.control_attach_barrier.clone(),
                operation_timeout: state.limits.operation_timeout,
                handle: state.handle.clone(),
            }))));
        }
        Err(DeviceRouteError::UnknownCredential) => {
            // M6-C43: the owner-local path's identity refusal, on the cluster
            // path.  Before this the socket closed without a reason, which the
            // device's reconnect loop retried indefinitely.
            log_device_refusal("control_route", "credential_not_active", identity.role_id());
            let _ = send_device_socket(&mut socket, identity_rejected_close()).await;
        }
        Err(DeviceRouteError::Peer(error)) => {
            tracing::debug!(?error, "device control owner lookup failed");
            let _ = send_device_socket(&mut socket, Message::Close(None)).await;
        }
    }
    None
}

async fn handle_data_ingress(
    mut socket: masque::DeviceSocket,
    identity: TlsIdentity,
    ticket: String,
    state: HttpState,
) -> Option<DeviceSocketTask> {
    match Box::pin(reachable_data_route(&state, &identity)).await {
        Ok(Some((peer, route))) => {
            let forwarded = Box::pin(handle_remote_device_data(
                socket, identity, ticket, peer, route,
            ));
            return Some(Box::pin(async move {
                if let Err(error) = forwarded.await {
                    tracing::debug!(?error, "remote device data forwarding stopped");
                }
            }));
        }
        Ok(None) => {
            if !cluster_is_ready(&state) {
                let _ = send_device_socket(&mut socket, Message::Close(None)).await;
                return None;
            }
            return Some(Box::pin(handle_data(Box::new(DataSocket {
                socket,
                identity,
                ticket,
                handle: state.handle.clone(),
            }))));
        }
        Err(error) => {
            tracing::debug!(?error, "device data owner lookup failed");
            let _ = send_device_socket(&mut socket, Message::Close(None)).await;
        }
    }
    None
}

/// Where a consumer's request goes, now that it may be sent.  It waits for
/// nothing.
async fn consumer_route(
    state: &HttpState,
    peer: &PeerRuntime,
    scope: OwnerScope,
    known: Option<OwnerReadAt>,
) -> Result<OwnerRoute, PeerRuntimeError> {
    peer.locate(scope, known, |owner| state.handle.holds_session(owner))
        .await
}

fn is_no_live_owner(error: &PeerRuntimeError) -> bool {
    matches!(
        error,
        PeerRuntimeError::Routing(OwnerRoutingError::NoLiveOwner(_))
    )
}

/// Whether the relay that holds a device's claim did not answer at all.
fn is_unreachable_owner(error: &PeerRuntimeError) -> bool {
    match error {
        PeerRuntimeError::PeerAbsent { .. } => true,
        PeerRuntimeError::Transport(error) => !matches!(error, PeerTransportError::Capacity),
        _ => false,
    }
}

/// `answered` is set when the owner has sent anything.
async fn handle_remote_device_control(
    socket: &mut masque::DeviceSocket,
    identity: TlsIdentity,
    peer: Arc<PeerRuntime>,
    route: OwnerRoute,
    answered: &mut bool,
) -> Result<(), PeerRuntimeError> {
    let request_id = Uuid::new_v4().to_string();
    let destination = Destination::new(route.owner_token().clone(), Uuid::nil());
    let authentication = device_authentication_context(
        &identity,
        peer.source(),
        &destination,
        &request_id,
        Utc::now(),
    )?;
    let envelope = RequestEnvelope::new(
        InternalRoute::DeviceControl,
        request_id.clone(),
        peer.source().clone(),
        destination,
        20_000,
        None,
        InternalRequest::DeviceControl(tunnel_cluster::envelope::DeviceControlRequest {
            stream_id: request_id,
            authentication,
        }),
    );
    let exchange = peer.open(&route, envelope).await?;
    let (mut send, mut recv) = exchange.split();
    let mut liveness = ControlLiveness::new(tokio::time::Instant::now());
    let mut pings = control_ping_ticker();
    let nobody_asks = crate::silence::SilenceCheck::default();
    // Keep every fallible pump operation inside this result. Otherwise a `?`
    // bypasses the explicit cancellation below, leaving the owner dependent
    // on eventual transport cleanup to notice the vanished device.
    let result = async {
        loop {
            // Only the owner is asked whether this device is still here.
            let event = next_device_control_event(
                socket,
                &mut liveness,
                &mut pings,
                std::future::pending(),
                recv.recv_message(),
            )
            .await;
            let message = match event {
                DeviceControlEvent::Device(inbound) => {
                    let Some(inbound) = inbound else { break; };
                    let message = inbound.map_err(|_| PeerRuntimeError::Closed)?;
                    match message {
                        Message::Text(text) if text.len() <= MAX_CONTROL_BYTES => {
                            send.send_message(PeerRecordKind::CompleteControlText, text.as_bytes()).await?;
                            continue;
                        }
                        Message::Ping(payload) => Message::Pong(payload),
                        Message::Close(_) => break,
                        Message::Pong(_) => continue,
                        _ => break,
                    }
                }
                DeviceControlEvent::Outbound(remote) => {
                    let Some(record) = remote? else { break; };
                    *answered = true;
                    match record.kind() {
                        PeerRecordKind::CompleteControlText => {
                            let text = record.as_text().map_err(PeerRuntimeError::Frame)?;
                            Message::Text(text.to_owned().into())
                        }
                        PeerRecordKind::Close => break,
                        _ => break,
                    }
                }
                DeviceControlEvent::Ping => Message::Ping(Default::default()),
                DeviceControlEvent::IdleTimeout => {
                    tracing::info!(
                        device_id = %route.owner_token().device_id,
                        idle_timeout_ms = u64::try_from(DEVICE_CONTROL_IDLE_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
                        phase = "control_liveness_timeout",
                        route = "forwarded",
                    );
                    break;
                }
            };
            let ping = matches!(message, Message::Ping(_));
            let write = send_device_socket(&mut *socket, message);
            if write_while_alive(write, &mut liveness, &nobody_asks).await != Some(true) {
                break;
            }
            if ping {
                ping_sent(&mut pings);
            }
        }
        Ok(())
    }.await;
    // The ingress owns device-path liveness: owner traffic and successful
    // local writes cannot prove that the device still receives anything.
    // Reset both peer halves before attempting the bounded WebSocket close,
    // so the owner can release the session even if that write stalls.
    send.cancel();
    recv.cancel();
    // Preserve the caller's typed admission-refusal close on errors.
    if result.is_ok() {
        let _ = send_device_socket(&mut *socket, Message::Close(None)).await;
    }
    result
}

/// One scheduling decision of a device's control pump, on the owner or on the
/// relay that forwards to it. The generic stream and future allow the real
/// scheduling rules to be exercised with a paused clock, without adding a
/// fixture-only timeout to the wire protocol.
enum DeviceControlEvent<E, P> {
    Device(Option<Result<Message, E>>),
    Outbound(P),
    Ping,
    IdleTimeout,
}

async fn next_device_control_event<S, E, A, F, P>(
    socket: &mut S,
    liveness: &mut ControlLiveness,
    pings: &mut PingTicker,
    asked: A,
    outbound: F,
) -> DeviceControlEvent<E, P>
where
    S: futures_util::Stream<Item = Result<Message, E>> + Unpin,
    A: std::future::Future<Output = ()>,
    F: std::future::Future<Output = P>,
{
    let mut gone = std::pin::pin!(tokio::time::sleep_until(liveness.deadline()));
    let mut asked = std::pin::pin!(asked);
    let mut outbound = std::pin::pin!(outbound);
    std::future::poll_fn(|cx| {
        poll_device_control_event(
            cx,
            socket,
            liveness,
            pings,
            gone.as_mut(),
            |cx| asked.as_mut().poll(cx),
            |cx| outbound.as_mut().poll(cx),
        )
    })
    .await
}

/// The scheduling rules of [`next_device_control_event`]. `gone` ends at the
/// deadline that `liveness` had when the wait began: only an event moves it.
fn poll_device_control_event<S, E, P>(
    cx: &mut Context<'_>,
    socket: &mut S,
    liveness: &mut ControlLiveness,
    pings: &mut PingTicker,
    gone: Pin<&mut tokio::time::Sleep>,
    asked: impl FnOnce(&mut Context<'_>) -> Poll<()>,
    outbound: impl FnOnce(&mut Context<'_>) -> Poll<P>,
) -> Poll<DeviceControlEvent<E, P>>
where
    S: futures_util::Stream<Item = Result<Message, E>> + Unpin,
{
    // A buffered device frame wins a simultaneous deadline. Only these
    // frames renew the deadline; even continuous output must not. Under
    // constant inbound traffic nothing else may be polled, which is
    // intended: a Ping would prove nothing more, and a device can slow
    // nobody's session but its own.
    if let Poll::Ready(inbound) = Pin::new(socket).poll_next(cx) {
        liveness.observe_inbound(tokio::time::Instant::now());
        return Poll::Ready(DeviceControlEvent::Device(inbound));
    }
    // Before the questions, however many come.
    if gone.poll(cx).is_ready() {
        return Poll::Ready(DeviceControlEvent::IdleTimeout);
    }
    // Asked while something else was written.
    if liveness.owes_ping() {
        liveness.pinged(tokio::time::Instant::now());
        return Poll::Ready(DeviceControlEvent::Ping);
    }
    // A new connection for this device was refused. Find out now whether
    // anyone is still here. Output that never ends must not hide it.
    if asked(cx).is_ready() {
        liveness.ask(tokio::time::Instant::now());
        liveness.pinged(tokio::time::Instant::now());
        return Poll::Ready(DeviceControlEvent::Ping);
    }
    if pings.poll_tick(cx).is_ready() {
        return Poll::Ready(DeviceControlEvent::Ping);
    }
    outbound(cx).map(DeviceControlEvent::Outbound)
}

async fn handle_remote_device_data(
    socket: masque::DeviceSocket,
    identity: TlsIdentity,
    ticket: String,
    peer: Arc<PeerRuntime>,
    route: OwnerRoute,
) -> Result<(), PeerRuntimeError> {
    let request_id = Uuid::new_v4().to_string();
    let destination = Destination::new(route.owner_token().clone(), Uuid::nil());
    let authentication = device_authentication_context(
        &identity,
        peer.source(),
        &destination,
        &request_id,
        Utc::now(),
    )?;
    let envelope = RequestEnvelope::new(
        InternalRoute::DeviceData,
        request_id.clone(),
        peer.source().clone(),
        destination,
        20_000,
        None,
        InternalRequest::DeviceData(tunnel_cluster::envelope::DeviceDataRequest {
            stream_id: request_id,
            sequence: 1,
            authentication,
            bytes: Vec::new(),
        }),
    );
    let exchange = peer.open(&route, envelope).await?;
    let (mut send, mut recv) = exchange.split();
    // The ticket is private device-authentication material.  It is carried
    // only inside the mTLS peer stream before any data frame and is consumed
    // atomically by the owner actor; it is never copied into HTTP headers.
    let ticket_record = format!("Bearer {ticket}");
    send.send_message(
        PeerRecordKind::CompleteControlText,
        ticket_record.as_bytes(),
    )
    .await?;
    forwarded_data::pump_ingress(socket, &mut send, &mut recv).await
}

/// Build the owner-side callback installed on the private HTTP/3 listener.
///
/// The callback is deliberately after transport admission: the peer runtime
/// has already checked the peer certificate, signed membership binding, route
/// path, and first bounded envelope record.  This layer rechecks the current
/// Redis owner, envelope scope, device credential or consumer bearer, then
/// enters the same relay actor used by local device sockets.
pub fn peer_ingress_handler(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    local_node_id: String,
    local_boot_id: String,
) -> impl PeerIngressHandler {
    peer_ingress_handler_with_http_forward(
        handle,
        catalog,
        oidc,
        local_node_id,
        local_boot_id,
        None,
    )
}

/// [`peer_ingress_handler`] for an owner that also validates relayed
/// `http-forward/1` exchanges against `http_forward`'s profile.  Without an
/// export the owner refuses forwarded HTTP streams.
pub fn peer_ingress_handler_with_http_forward(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    local_node_id: String,
    local_boot_id: String,
    http_forward: Option<crate::http::forward::HttpForwardExports>,
) -> impl PeerIngressHandler {
    peer_ingress_handler_with_control_attach_barrier(
        handle,
        catalog,
        oidc,
        local_node_id,
        local_boot_id,
        http_forward,
        None,
        None,
    )
}

/// The ordinary peer callback with the existing bounded, one-shot fixture
/// barrier also available at forwarded HELLO registration. Production callers
/// supply `None`; no admission check or registration policy is bypassed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn peer_ingress_handler_with_control_attach_barrier(
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    local_node_id: String,
    local_boot_id: String,
    http_forward: Option<crate::http::forward::HttpForwardExports>,
    control_attach_barrier: Option<(Arc<ControlAttachBarrier>, Duration)>,
    public_edge: Option<crate::config::PublicEdge>,
) -> impl PeerIngressHandler {
    move |request: InboundPeerRequest| {
        let handle = handle.clone();
        let catalog = catalog.clone();
        let oidc = oidc.clone();
        let local_node_id = local_node_id.clone();
        let local_boot_id = local_boot_id.clone();
        let http_forward = http_forward.clone();
        let control_attach_barrier = control_attach_barrier.clone();
        // The verifier decides; the token only says which one to ask.
        let edge = match &request.envelope().request {
            InternalRequest::ConsumerStreams(stream) => public_edge
                .as_ref()
                .filter(|edge| edge.verifier.names_key_of(stream.bearer.token())),
            _ => None,
        };
        let (oidc, http_forward) = match edge {
            Some(edge) => (edge.verifier.clone(), Some(edge.exports.clone())),
            None => (oidc, http_forward),
        };
        async move {
            handle_peer_ingress(
                request,
                handle,
                catalog,
                oidc,
                &local_node_id,
                &local_boot_id,
                http_forward,
                control_attach_barrier,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_peer_ingress(
    request: InboundPeerRequest,
    handle: RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    local_node_id: &str,
    local_boot_id: &str,
    http_forward: Option<crate::http::forward::HttpForwardExports>,
    control_attach_barrier: Option<(Arc<ControlAttachBarrier>, Duration)>,
) -> Result<(), PeerRuntimeError> {
    // The owner-side observer starts at the `owner` stage: every check
    // before the stream is split is this relay's own admission decision.
    // Handlers that unregister owner state record their tuple themselves
    // before that removal; this outer mapping only classifies faults that
    // escaped without a recorded tuple.
    let envelope = request.envelope();
    let service_id = match &envelope.request {
        InternalRequest::ConsumerStreams(_) => Some(envelope.destination.service_id),
        _ => None,
    };
    let fault = PeerFaultObserver::new(
        PeerFaultRole::Owner,
        PeerFaultContext::for_owner(
            &envelope.destination.owner_token,
            service_id,
            Some(envelope.request_id.clone()),
        ),
    );
    fault.mark(PeerOpenDiagnosticStage::Owner);
    let result = handle_peer_ingress_inner(
        request,
        &handle,
        catalog,
        oidc,
        local_node_id,
        local_boot_id,
        &fault,
        http_forward,
        control_attach_barrier,
    )
    .await;
    if let Err(error) = &result {
        handle.record_peer_fault(&fault, error);
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn handle_peer_ingress_inner(
    request: InboundPeerRequest,
    handle: &RelayHandle,
    catalog: SharedCatalog,
    oidc: Arc<OidcVerifier>,
    local_node_id: &str,
    local_boot_id: &str,
    fault: &PeerFaultObserver,
    http_forward: Option<crate::http::forward::HttpForwardExports>,
    control_attach_barrier: Option<(Arc<ControlAttachBarrier>, Duration)>,
) -> Result<(), PeerRuntimeError> {
    let envelope = request.envelope().clone();
    let destination = envelope.destination.clone();
    let started = crate::routing::AuthorityReadStart::here();
    // Every refusal before the stream is split is answered on this request's
    // own stream (task row M7-C110); see `reject_owner_changed`.
    // A permitted consumer's read brings the ownership with it.  Any other
    // request reads ownership by itself.  The answers are judged in the order
    // below either way: a request for another owner is refused as that
    // whatever its credential is.
    let owner_access = authenticate_forwarded_consumer(&oidc, &catalog, &envelope).await;
    // A catalog that failed that read is not read again for the owner: the
    // two waits would add up, and the ingress would give up on this refusal.
    // It never evaluated the credential: retryable, as for the public
    // boundary (2aefebca).  Only a rejected credential is a 401.
    if let Some(Err(tunnel_catalog::OidcError::Catalog(_))) = &owner_access {
        let _ = request.reject_owner_not_ready().await;
        return Err(PeerRuntimeError::Membership(
            OWNER_AUTHORIZATION_UNAVAILABLE.to_owned(),
        ));
    }
    let owner = match &owner_access {
        Some(Ok((_, Some(tunnel_catalog::ServiceRead::Device(read))))) => read.owner.clone(),
        _ => None,
    };
    let owner = match owner {
        Some(read) => Ok(read.0),
        None => {
            catalog
                .current_owner(destination.tenant_id, destination.device_id, started.now())
                .await
        }
    };
    // The reads can take a while.  What they found is judged when they are
    // done, not when they began.
    let now = started.now();
    let owner = match owner {
        Ok(Some(owner)) => owner,
        Ok(None) => {
            // The owner the request named no longer holds the device.  The
            // owner-side fault keeps its `membership` classification.
            let _ = request.reject_owner_changed().await;
            return Err(PeerRuntimeError::Membership(
                "owner is unavailable".to_owned(),
            ));
        }
        Err(_) => {
            let _ = request.reject_owner_not_ready().await;
            return Err(PeerRuntimeError::Membership(
                "owner catalog unavailable".to_owned(),
            ));
        }
    };
    if owner.token != destination.owner_token
        || owner.token.node_id != local_node_id
        || owner.token.boot_id != local_boot_id
    {
        // Task row M7-C110: answer on this request's own stream with the
        // typed, retryable OWNER_CHANGED before returning.  Returning bare
        // let quinn finish the stream with no response headers, which the
        // ingress's HTTP/3 client raises as a connection error, taking down
        // every other request multiplexed on that peer connection.
        let _ = request.reject_owner_changed().await;
        return Err(PeerRuntimeError::Membership(
            "peer request is not for this owner".to_owned(),
        ));
    }
    if owner.lease_expires_at <= now {
        // The claim is this relay's, but its Redis lease has lapsed: a
        // distinct bounded stage from an owner mismatch.
        fault.mark(PeerOpenDiagnosticStage::Lease);
        // The claim is still this relay's; the lease renewal may catch up.
        let _ = request.reject_owner_not_ready().await;
        return Err(PeerRuntimeError::Membership(
            "peer owner lease has expired".to_owned(),
        ));
    }
    let Ok(verified_peer) = VerifiedPeerIdentity::from_verified_peer_binding(request.binding())
    else {
        let _ = request.reject_refused(StatusCode::FORBIDDEN).await;
        return Err(PeerRuntimeError::Membership(
            "peer envelope rejected".to_owned(),
        ));
    };
    let (owner_access, service_read) = match owner_access {
        None => (None, None),
        Some(Ok((access, read))) => (Some(access), read),
        Some(Err(_)) => {
            let _ = request.reject_refused(StatusCode::UNAUTHORIZED).await;
            return Err(PeerRuntimeError::Membership(
                "consumer authentication failed".to_owned(),
            ));
        }
    };
    if envelope
        .validate(now, &verified_peer, &destination, owner_access.as_ref())
        .is_err()
    {
        let _ = request.reject_refused(StatusCode::FORBIDDEN).await;
        return Err(PeerRuntimeError::Membership(
            "peer envelope rejected".to_owned(),
        ));
    }

    match envelope.request.clone() {
        InternalRequest::DeviceControl(request_body) => {
            let device = match resolve_peer_device(&catalog, &request_body.authentication).await {
                Ok(device) => device,
                Err(error) => {
                    refuse_peer_admission(request, &error).await;
                    return Err(error);
                }
            };
            handle_peer_device_control(
                request,
                handle.clone(),
                device,
                fault,
                control_attach_barrier,
            )
            .await
        }
        InternalRequest::DeviceData(request_body) => {
            let device = match resolve_peer_device(&catalog, &request_body.authentication).await {
                Ok(device) => device,
                Err(error) => {
                    refuse_peer_admission(request, &error).await;
                    return Err(error);
                }
            };
            handle_peer_device_data(request, handle.clone(), device, fault).await
        }
        InternalRequest::ConsumerStreams(request_body)
            if matches!(
                request_body.required_scope.as_str(),
                crate::HTTP_FORWARD_OPERATION | crate::HTTP_CONNECT_OPERATION
            ) =>
        {
            let connects = request_body.required_scope == crate::HTTP_CONNECT_OPERATION;
            // The owner re-runs the shared resolver for the HTTP export type
            // and re-authorizes the grant operation itself; mTLS only
            // authenticated the forwarding relay.
            let access = owner_access.ok_or_else(|| {
                PeerRuntimeError::Membership("consumer authentication failed".to_owned())
            })?;
            let (grant, capabilities) = match owner_stream_grant_of_type(
                &catalog,
                &access.consumer,
                destination.device_id,
                destination.service_id,
                access.expires_at,
                crate::HTTP_FORWARD_SERVICE_TYPE,
                &request_body.required_scope,
                service_read,
            )
            .await
            {
                Ok(granted) => granted,
                Err(error) => {
                    refuse_peer_admission(request, &error).await;
                    return Err(error);
                }
            };
            // The owner selects the profile from its own catalog read, never
            // from the forwarding relay's choice.
            let export = http_forward.as_ref().and_then(|exports| {
                if connects {
                    exports.select_connect(&capabilities)
                } else {
                    exports.select(&capabilities)
                }
            });
            crate::http::forward::handle_peer_http_stream(
                request,
                handle.clone(),
                access.consumer,
                destination.device_id,
                destination.service_id,
                grant,
                access.expires_at,
                fault,
                export,
                connects,
                match handle.exit_counts().get() {
                    Some(counts) => {
                        let exit = OwnerScope::new(destination.tenant_id, destination.device_id);
                        counts
                            .watch(crate::http::exit_load::Behind {
                                exit,
                                service: destination.service_id,
                            })
                            .await
                    }
                    None => None,
                },
            )
            .await
        }
        InternalRequest::ConsumerStreams(body)
            if body.required_scope == crate::FS_SESSION_OPERATION =>
        {
            let Some(access) = owner_access else {
                return request.reject_refused(StatusCode::UNAUTHORIZED).await;
            };
            fs::peer::at_owner(request, handle, &catalog, access, &body.bytes, fault).await
        }
        InternalRequest::ConsumerStreams(body) if body.required_scope != crate::ECHO_OPERATION => {
            request.reject_refused(StatusCode::BAD_REQUEST).await
        }
        InternalRequest::ConsumerStreams(request_body) => {
            let access = owner_access.ok_or_else(|| {
                PeerRuntimeError::Membership("consumer authentication failed".to_owned())
            })?;
            let grant = match owner_stream_grant(
                &catalog,
                &access.consumer,
                destination.device_id,
                destination.service_id,
                access.expires_at,
                service_read,
            )
            .await
            {
                Ok(grant) => grant,
                Err(error) => {
                    refuse_peer_admission(request, &error).await;
                    return Err(error);
                }
            };
            handle_peer_consumer_stream(
                request,
                handle.clone(),
                access.consumer,
                destination.device_id,
                destination.service_id,
                grant,
                access.expires_at,
                request_body.stream_id,
                fault,
            )
            .await
        }
        InternalRequest::Health(_) | InternalRequest::OperationStatus(_) => {
            let (mut send, _recv) = request.split();
            send.respond(StatusCode::OK).await?;
            send.finish().await
        }
    }
}

/// The owner-side refusals that mean "the owner could not read its
/// catalog", not "the request was denied" (review of PR #171, the 2aefebca
/// class): each is answered owner-not-ready (`503`, `not_dispatched`,
/// retryable) rather than a non-retryable `403`.
const OWNER_DEVICE_CATALOG_UNAVAILABLE: &str = "device catalog unavailable";
const OWNER_AUTHORIZATION_UNAVAILABLE: &str = "authorization unavailable";

fn is_transient_owner_refusal(error: &PeerRuntimeError) -> bool {
    matches!(
        error,
        PeerRuntimeError::Membership(reason)
            if reason == OWNER_DEVICE_CATALOG_UNAVAILABLE
                || reason == OWNER_AUTHORIZATION_UNAVAILABLE
    )
}

/// Answer a device or grant refusal on the request's own stream (task row
/// M7-C110): a transient catalog failure as owner-not-ready, a real denial
/// as `403`.
async fn refuse_peer_admission(request: InboundPeerRequest, error: &PeerRuntimeError) {
    if is_transient_owner_refusal(error) {
        let _ = request.reject_owner_not_ready().await;
    } else {
        let _ = request.reject_refused(StatusCode::FORBIDDEN).await;
    }
}

async fn resolve_peer_device(
    catalog: &SharedCatalog,
    authentication: &tunnel_cluster::envelope::DeviceAuthenticationContext,
) -> Result<tunnel_catalog::DeviceIdentity, PeerRuntimeError> {
    let certificate = &authentication.certificate;
    let started = crate::routing::AuthorityReadStart::here();
    let device = catalog
        .resolve_device(&certificate.spki_fingerprint, started.now())
        .await
        .map_err(|_| PeerRuntimeError::Membership(OWNER_DEVICE_CATALOG_UNAVAILABLE.to_owned()))?
        .ok_or_else(|| {
            PeerRuntimeError::Membership("device credential is not active".to_owned())
        })?;
    if device.tenant_id != certificate.tenant_id
        || device.device_id != certificate.device_id
        || device.spki_fingerprint != certificate.spki_fingerprint
        || !device.device_active
        || !device.credential_active
        || device.credential_revoked_at.is_some()
        || device.expires_at <= started.now()
    {
        return Err(PeerRuntimeError::Membership(
            "device credential is not active".to_owned(),
        ));
    }
    Ok(device)
}

/// Authenticate the consumer a forwarded request names, reading the device,
/// service and grant it addresses in the same authority operation where the
/// catalog can.  `None` for a request that carries no consumer.
///
/// The read is this owner's own and is made for this request; nothing the
/// forwarding relay read is used.
async fn authenticate_forwarded_consumer(
    oidc: &OidcVerifier,
    catalog: &SharedCatalog,
    envelope: &RequestEnvelope,
) -> Option<
    Result<
        (
            tunnel_catalog::ValidatedAccessToken,
            Option<tunnel_catalog::ServiceRead>,
        ),
        tunnel_catalog::OidcError,
    >,
> {
    let InternalRequest::ConsumerStreams(stream) = &envelope.request else {
        return None;
    };
    let destination = &envelope.destination;
    let authorization = format!("Bearer {}", stream.bearer.token());
    let tenant = Some(destination.tenant_id);
    // A filesystem session reads its own service and grant revision.
    let reads_service = [
        crate::HTTP_FORWARD_OPERATION,
        crate::HTTP_CONNECT_OPERATION,
        crate::ECHO_OPERATION,
    ]
    .contains(&stream.required_scope.as_str());
    Some(if reads_service {
        oidc.authenticate_for_service(
            &**catalog,
            &authorization,
            tenant,
            tunnel_catalog::ServiceQuery::Device {
                device_id: destination.device_id,
                service_id: destination.service_id,
                operation: &stream.required_scope,
                owner: true,
            },
        )
        .await
    } else {
        oidc.authenticate_for_scope(&**catalog, &authorization, tenant, &stream.required_scope)
            .await
            .map(|access| (access, None))
    })
}

async fn owner_stream_grant(
    catalog: &SharedCatalog,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    expires_at: chrono::DateTime<Utc>,
    read: Option<tunnel_catalog::ServiceRead>,
) -> Result<tunnel_catalog::GrantSnapshot, PeerRuntimeError> {
    owner_stream_grant_of_type(
        catalog,
        consumer,
        device_id,
        service_id,
        expires_at,
        crate::ECHO_SERVICE_TYPE,
        crate::ECHO_OPERATION,
        read,
    )
    .await
    .map(|(grant, _)| grant)
}

#[allow(clippy::too_many_arguments)]
async fn owner_stream_grant_of_type(
    catalog: &SharedCatalog,
    consumer: &tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    expires_at: chrono::DateTime<Utc>,
    service_type: &str,
    operation: &str,
    read: Option<tunnel_catalog::ServiceRead>,
) -> Result<(tunnel_catalog::GrantSnapshot, serde_json::Value), PeerRuntimeError> {
    // The device and the grant are one consistent authority read: the one
    // made with the consumer's identity, or one of its own.
    let (device, grant) = match read {
        Some(tunnel_catalog::ServiceRead::Device(read))
            if read.device_id == device_id && read.service_id == service_id =>
        {
            (read.device, read.grant)
        }
        Some(_) => {
            return Err(PeerRuntimeError::Membership(
                OWNER_AUTHORIZATION_UNAVAILABLE.to_owned(),
            ));
        }
        None => catalog
            .visible_device_and_grant(consumer, device_id, service_id, Utc::now())
            .await
            .map_err(|_| {
                PeerRuntimeError::Membership(OWNER_DEVICE_CATALOG_UNAVAILABLE.to_owned())
            })?,
    };
    let Some(device) = device
        .filter(|device| device.tenant_id == consumer.tenant_id && device.device_id == device_id)
    else {
        return Err(PeerRuntimeError::Membership(
            "service is not available".to_owned(),
        ));
    };
    // The owner repeats the ingress decision through the same resolver.  The
    // envelope carries an identifier, never a label, so a duplicate label
    // cannot reach dispatch here either: an ambiguous or missing target is
    // refused before any stream is opened.
    let service_id = crate::routing::resolve_service(
        &device.services,
        ServiceTarget::Id(service_id),
        service_type,
    )
    .map_err(|error| PeerRuntimeError::Membership(error.to_string()))?;
    let capabilities = device
        .services
        .iter()
        .find(|candidate| candidate.service_id == service_id)
        .map_or(serde_json::Value::Null, |candidate| {
            candidate.capabilities.clone()
        });
    // The read above can be a round trip older than this check, so the
    // deadline is judged again here with the scope and the operation.
    let grant = grant
        .ok_or_else(|| PeerRuntimeError::Membership("service is not authorized".to_owned()))?;
    if !grant.permits(consumer, device_id, service_id, operation, Utc::now()) {
        return Err(PeerRuntimeError::Membership(
            "service is not authorized".to_owned(),
        ));
    }
    let mut grant = grant;
    grant.valid_until = grant.valid_until.min(expires_at);
    Ok((grant, capabilities))
}

async fn handle_peer_device_control(
    request: InboundPeerRequest,
    handle: RelayHandle,
    device: tunnel_catalog::DeviceIdentity,
    fault: &PeerFaultObserver,
    control_attach_barrier: Option<(Arc<ControlAttachBarrier>, Duration)>,
) -> Result<(), PeerRuntimeError> {
    let spki = device.spki_fingerprint.clone();
    let (mut send, mut recv) = request.split();
    let first = recv.recv_message().await?.ok_or(PeerRuntimeError::Closed)?;
    if first.kind() != PeerRecordKind::CompleteControlText {
        return Err(PeerRuntimeError::UnexpectedRecord(first.kind()));
    }
    let message = wire::parse_control(first.body()).map_err(|_| PeerRuntimeError::Closed)?;
    let hello = match message {
        tunnel_protocol::ControlMessage::Hello(hello) => hello,
        _ => return Err(PeerRuntimeError::UnexpectedRecord(first.kind())),
    };
    if let Some((barrier, budget)) = control_attach_barrier {
        barrier.wait_before_control_attach(budget).await;
    }
    // A refused registration -- a duplicate owner claim, an unauthorized
    // device, or a HELLO this cluster will not admit -- is an ordinary outcome
    // of this request, not a peer protocol violation.  It must be answered on
    // this request stream and finished, for the same reason the forwarded data
    // attachment below must be: returning here without responding finishes the
    // HTTP/3 request stream with no response headers, which the ingress
    // relay's h3 client raises as a CONNECTION-level `H3_FRAME_UNEXPECTED`,
    // tearing down the whole peer connection to this owner along with every
    // other forwarded device carrier multiplexed on it.
    //
    // As for a device of this relay, one that gives up while it waits is not
    // admitted: the ingress resets the request then.
    let mut early = VecDeque::new();
    let registration = tokio::select! {
        biased;
        registration = Box::pin(handle.register_forwarded_control(device, spki, hello)) => registration,
        () = peer_device_leaves(&mut recv, &mut early) => {
            Err(RelayError::Overloaded("the device left while it waited"))
        }
    };
    let registration = match registration {
        Ok(registration) => registration,
        Err(error) => {
            // A duplicate exact-scope owner keeps its own status, because the
            // local control path treats that refusal as its own typed outcome
            // rather than folding it in with an unauthorized device.  Neither
            // status carries session, owner, or device detail.
            let status = forwarded_control_refusal_status(&error);
            send.respond(status).await?;
            return send.finish().await;
        }
    };
    let key = registration.key.clone();
    let welcome = registration.welcome;
    let max_roster_entries = registration.max_roster_entries;
    let mut outbound = registration.rx;
    let mut cleanup = handle.control_cleanup_guard(key.clone(), registration.place);
    let peer_idle_timeout = recv.idle_timeout();
    let silence_check = registration.silence_check;
    let mut liveness = ControlLiveness::with_idle(tokio::time::Instant::now(), peer_idle_timeout);
    let mut pings = peer_control_ping_ticker(peer_idle_timeout);
    let result: Result<(), PeerRuntimeError> = async {
        send.respond(StatusCode::OK).await?;
        send.send_message(PeerRecordKind::CompleteControlText, welcome.as_bytes())
            .await?;
        loop {
            // A ticker or owner output must not restart the peer's receive
            // timeout. Keep one absolute deadline until a peer frame arrives.
            let deadline = liveness.deadline();
            let next = async {
                match early.pop_front() {
                    Some(record) => Ok(Some(record)),
                    None => recv.recv_message_until(deadline).await,
                }
            };
            let event = next_peer_control_event(
                next,
                silence_check.asked(),
                outbound.recv(),
                &mut pings,
                (deadline, liveness.owes_ping()),
            )
            .await;
            if matches!(event, PeerControlEvent::Asked) {
                liveness.ask(tokio::time::Instant::now());
            }
            match event {
                PeerControlEvent::Inbound(inbound) => {
                    let Some(record) = inbound? else {
                        break;
                    };
                    liveness.observe_inbound(tokio::time::Instant::now());
                    if record.kind() != PeerRecordKind::CompleteControlText {
                        break;
                    }
                    let message =
                        wire::parse_control_with_roster_limit(record.body(), max_roster_entries)
                            .map_err(|_| PeerRuntimeError::Closed)?;
                    handle
                        .inbound_control(key.clone(), message)
                        .await
                        .map_err(|_| PeerRuntimeError::Closed)?;
                }
                PeerControlEvent::Outbound(item) => match item {
                    Some(crate::actor::ControlOutbound::Text(mut text)) => {
                        let write =
                            send.send_message(PeerRecordKind::CompleteControlText, text.as_bytes());
                        let sent = write_while_alive(write, &mut liveness, &silence_check).await;
                        text.release();
                        sent.ok_or(PeerTransportError::Timeout)??;
                    }
                    Some(crate::actor::ControlOutbound::Close) | None => break,
                },
                PeerControlEvent::Ping | PeerControlEvent::Asked => {
                    liveness.pinged(tokio::time::Instant::now());
                    // WebSocket Pongs terminate at the ingress. This existing
                    // protocol PING reaches the device through the peer hop;
                    // its PONG keeps the otherwise quiet H3 request alive.
                    // Session and epoch, not a changing data generation, bind
                    // it across rotation. Both supported device clients
                    // already answer this protocol message.
                    let ping = wire::encode_control_message(
                        &tunnel_protocol::ControlMessage::Ping(tunnel_protocol::Ping::new(
                            wire::random_token(),
                            key.session_id.clone(),
                            key.epoch,
                            Uuid::new_v4().as_u64_pair().0,
                        )),
                    )
                    .map_err(|_| PeerRuntimeError::Closed)?;
                    let write =
                        send.send_message(PeerRecordKind::CompleteControlText, ping.as_bytes());
                    write_while_alive(write, &mut liveness, &silence_check)
                        .await
                        .ok_or(PeerTransportError::Timeout)??;
                    ping_sent(&mut pings);
                }
                PeerControlEvent::IdleTimeout => {
                    return Err(PeerRuntimeError::Transport(PeerTransportError::Timeout));
                }
            }
        }
        Ok(())
    }
    .await;
    outbound.close();
    while outbound.try_recv().is_ok() {}
    if let Err(error) = &result {
        // Recorded before the owner's control registration is removed.
        handle.record_peer_fault(fault, error);
        send.cancel();
        recv.cancel();
    }
    if matches!(
        timeout(Duration::from_secs(5), handle.disconnect_control(key)).await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
    match result {
        Ok(()) => send.finish().await,
        Err(error) => Err(error),
    }
}

/// As [`device_leaves`], for a device whose socket ends at another relay. The
/// ingress is silent until it is answered, so its silence ends nothing here.
pub(crate) async fn peer_device_leaves(
    recv: &mut crate::peer_runtime::InboundPeerRecv,
    early: &mut VecDeque<tunnel_cluster::peer_frame::PeerRecord>,
) {
    let far = tokio::time::Instant::now() + Duration::from_secs(3_600);
    while let Ok(Some(record)) = recv.recv_message_until(far).await {
        if early.len() == MOST_EARLY {
            tracing::debug!(phase = "too_many_early_messages", route = "forwarded");
            return;
        }
        early.push_back(record);
    }
}

/// The owner must keep a quiet peer control stream active without allowing
/// its own writes to extend the inbound idle bound.
enum PeerControlEvent<P, O> {
    Inbound(P),
    /// A new connection for this device was refused. Find out now whether
    /// anyone is still here.
    Asked,
    Outbound(O),
    Ping,
    IdleTimeout,
}

async fn next_peer_control_event<F, P, A, G, O>(
    inbound: F,
    asked: A,
    outbound: G,
    pings: &mut PingTicker,
    // Whether the device was asked while something else was written.
    (deadline, owes_ping): (tokio::time::Instant, bool),
) -> PeerControlEvent<P, O>
where
    F: std::future::Future<Output = P>,
    A: std::future::Future<Output = ()>,
    G: std::future::Future<Output = O>,
{
    tokio::select! {
        biased;
        // Buffered inbound traffic wins a simultaneous deadline. Otherwise
        // neither periodic heartbeats nor a busy owner can starve expiry.
        received = inbound => PeerControlEvent::Inbound(received),
        () = tokio::time::sleep_until(deadline) => PeerControlEvent::IdleTimeout,
        () = std::future::ready(()), if owes_ping => PeerControlEvent::Ping,
        () = asked => PeerControlEvent::Asked,
        _ = pings.tick() => PeerControlEvent::Ping,
        item = outbound => PeerControlEvent::Outbound(item),
    }
}

/// The ingress relay's Keepalive schedule on one forwarded device-data
/// stream: the device keepalive interval, or a third of the peer idle bound
/// when that is shorter, so two consecutive keepalives can be late or lost
/// before either side's idle bound runs out.
fn peer_keepalive_ticker(peer_idle_timeout: Duration) -> PingTicker {
    peer_control_ping_ticker(peer_idle_timeout)
}

fn peer_control_ping_ticker(peer_idle_timeout: Duration) -> PingTicker {
    // Configured peer idle bounds are 1..=60 seconds. Dividing in Duration
    // retains a subsecond cadence at the one-second minimum. The transport
    // API also accepts smaller positive test bounds. Never use a zero
    // period when their division rounds down.
    let period = DEVICE_CONTROL_PING_INTERVAL
        .min(peer_idle_timeout / 3)
        .max(Duration::from_nanos(1));
    ping_ticker(period, period)
}

async fn handle_peer_device_data(
    request: InboundPeerRequest,
    handle: RelayHandle,
    device: tunnel_catalog::DeviceIdentity,
    fault: &PeerFaultObserver,
) -> Result<(), PeerRuntimeError> {
    let device_id = device.device_id;
    let spki = device.spki_fingerprint.clone();
    let (mut send, mut recv) = request.split();
    let ticket_record = recv.recv_message().await?.ok_or(PeerRuntimeError::Closed)?;
    if ticket_record.kind() != PeerRecordKind::CompleteControlText {
        return Err(PeerRuntimeError::UnexpectedRecord(ticket_record.kind()));
    }
    let ticket = ticket_record
        .as_text()
        .map_err(PeerRuntimeError::Frame)?
        .strip_prefix("Bearer ")
        .or_else(|| ticket_record.as_text().ok()?.strip_prefix("bearer "))
        .ok_or(PeerRuntimeError::Closed)?
        .to_owned();
    // A refused attachment -- a spent, unknown, or wrong-session attachment
    // ticket -- is an ordinary outcome of this request, not a peer protocol
    // violation.  It must be answered on this request stream and finished.
    //
    // Returning here without responding leaves the HTTP/3 request stream
    // finished with no response headers, which the ingress relay's h3 client
    // raises as a CONNECTION-level `H3_FRAME_UNEXPECTED`.  That tears down the
    // whole peer connection to this owner and with it every other forwarded
    // device carrier multiplexed on it, including healthy installed ones; the
    // owner then sees those carriers vanish and closes their sessions with
    // `RECOVERY_START_FAILED`.  One refused attachment must never cost another
    // device its session.
    let mut registration = match handle.attach_forwarded_data(device, spki, ticket).await {
        Ok(registration) => registration,
        Err(_) => {
            // Forbidden, not unavailable: the ticket was refused on its merits
            // and retrying the same attachment cannot succeed.  The status
            // carries no ticket, session, or owner detail.
            send.respond(StatusCode::FORBIDDEN).await?;
            return send.finish().await;
        }
    };
    let carrier = registration.carrier.clone();
    let mut cleanup = handle.data_cleanup_guard(carrier.clone(), registration.place.take());
    let ended = registration.ended.clone();
    let result: Result<(), PeerRuntimeError> = async {
        if let Err(error) = send.respond(StatusCode::OK).await {
            handle.record_peer_transport_diagnostic(
                device_id,
                &carrier,
                PeerTransportDiagnosticRole::OwnerSend,
                peer_transport_diagnostic_outcome(&error),
            );
            return Err(error);
        }
        forwarded_data::pump_owner(&handle, device_id, &mut registration, &mut send, &mut recv)
            .await
    }
    .await;
    if let Err(error) = &result {
        // Recorded before the forwarded data carrier is disconnected.
        handle.record_peer_fault(fault, error);
    }
    // A reset takes back what the other relay has not read yet. Finishing the
    // stream would have it all delivered to an exit whose session is over.
    let reset = result.is_err() || ended.is_cancelled();
    if reset {
        send.cancel();
        recv.cancel();
    }
    registration.close_for_disconnect();
    if matches!(
        timeout(Duration::from_secs(5), handle.disconnect_data(carrier)).await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
    match result {
        Ok(()) if reset => Ok(()),
        Ok(()) => match send.finish().await {
            Ok(()) => Ok(()),
            Err(error) => {
                handle.record_peer_transport_diagnostic(
                    device_id,
                    &registration.carrier,
                    PeerTransportDiagnosticRole::OwnerSend,
                    peer_transport_diagnostic_outcome(&error),
                );
                Err(error)
            }
        },
        Err(error) => Err(error),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_peer_consumer_stream(
    request: InboundPeerRequest,
    handle: RelayHandle,
    consumer: tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    grant: tunnel_catalog::GrantSnapshot,
    consumer_expires_at: chrono::DateTime<Utc>,
    _stream_id: String,
    fault: &PeerFaultObserver,
) -> Result<(), PeerRuntimeError> {
    let request_id = request.envelope().request_id.clone();
    // Keep the shared admission reason alive through request splitting. The
    // membership invalidation may happen while this logical stream is in
    // flight; sampling before the split would turn that typed expiry into a
    // generic close.
    let admission_context = request.admission_cancellation_context();
    let admission_context_for_wait = admission_context.clone();
    let admission_cancelled = async move {
        if let Some(admission) = admission_context_for_wait {
            admission.cancelled().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(admission_cancelled);
    let mut registration = match handle
        .open_forwarded_echo_stream(
            consumer,
            device_id,
            service_id,
            grant,
            consumer_expires_at,
            request_id.clone(),
        )
        .await
    {
        Ok(registration) => registration,
        Err(RelayError::OwnerNotReady) => {
            // The actor raises this only after identity/scope/profile checks,
            // while the authenticated owner carrier or fence is still
            // incomplete.  Return a bounded H3 admission response before the
            // peer request is split or any ConsumerChunk body is read.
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
        // M6-C144 (review of #187): the owner lost the device's session after
        // the ingress resolved it here.  Nothing was dispatched, so the
        // ingress gets the retryable owner-not-ready refusal rather than a
        // closed exchange it must report as `unknown`, as for http-forward.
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
    registration.claim_admission();
    let key = registration.key.clone();
    let diagnostic_context = PeerConsumerDiagnosticContext {
        tenant_id: key.tenant_id,
        device_id: key.device_id,
        session_id: key.session_id.clone(),
        epoch: key.epoch,
        service_id,
        request_id,
    };
    let stream_id = registration.stream_id;
    let operation_id = registration.operation_id.clone();
    let (mut send, mut recv) = request.split();
    // The guard carries the admission edge: if membership invalidation drops
    // this future before the loop below can classify the exit, the enqueued
    // cleanup still resolves the typed first cause from that edge.
    let mut cleanup = handle.echo_cleanup_guard(
        key.clone(),
        stream_id,
        operation_id.clone(),
        registration.place.take(),
        admission_context.clone(),
    );
    let mut assembler = ConsumerRecordAssembler::new(STREAM_RECORD_LIMIT);
    let mut termination = PeerEchoTermination::Undetermined;
    // The owner bounds this stream by the consumer's absolute authorization
    // deadline itself; the forwarding relay's own timer is not relied upon.
    let expires_in = (consumer_expires_at - Utc::now())
        .to_std()
        .unwrap_or_default();
    let expires = tokio::time::sleep(expires_in);
    tokio::pin!(expires);
    // The receive direction stays serviced while an actor write is
    // outstanding, so a peer reset or membership cancellation arriving on it
    // cannot be suppressed by the parked send direction.  At most one peer
    // event read ahead of the parked write is retained here; it is replayed
    // by the loop below once the write resolves.  Beyond that single bounded
    // slot the transport's own flow control applies, exactly as before.
    let mut lookahead: PeerEchoLookahead<Option<PeerRecord>> = PeerEchoLookahead::Empty;
    let result: Result<(), PeerRuntimeError> = async {
        if let Err(error) = send.respond(StatusCode::OK).await {
            termination.observe_error(&error);
            let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
            handle.record_peer_consumer_diagnostic(
                &diagnostic_context,
                PeerConsumerDiagnosticRole::OwnerSend,
                outcome,
                h3_code,
            );
            return Err(error);
        }
        fault.mark(PeerOpenDiagnosticStage::Body);
        'peer: loop {
            tokio::select! {
                _ = &mut admission_cancelled => {
                    if admission_context.as_ref().is_some_and(|admission| {
                        admission.reason() == Some(crate::PeerInvalidationReason::TrustExpired)
                    }) {
                        termination.signal(PeerEchoSignal::MembershipExpired);
                    }
                    break;
                }
                _ = registration.closed.cancelled() => {
                    termination.signal(PeerEchoSignal::OwnerClosed);
                    break;
                }
                _ = &mut expires => {
                    // Authorization expiry ends the idle owner-side stream on
                    // the same graceful path as owner-initiated closure.
                    break;
                }
                inbound = async {
                    match lookahead.take() {
                        Some(inbound) => Ok(inbound),
                        None => recv.recv_message().await,
                    }
                } => {
                    let record = match inbound {
                        Ok(Some(record)) => record,
                        Ok(None) => {
                            handle.record_peer_consumer_diagnostic(
                                &diagnostic_context,
                                PeerConsumerDiagnosticRole::OwnerReceive,
                                PeerTransportDiagnosticOutcome::Closed,
                                None,
                            );
                            tracing::debug!(phase = "consumer_peer_stream_end", "consumer peer stream ended");
                            break;
                        }
                        Err(error) => {
                            termination.observe_error(&error);
                            let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
                            handle.record_peer_consumer_diagnostic(
                                &diagnostic_context,
                                PeerConsumerDiagnosticRole::OwnerReceive,
                                outcome,
                                h3_code,
                            );
                            return Err(error);
                        }
                    };
                    if record.kind() != PeerRecordKind::ConsumerChunk {
                        tracing::debug!(kind = ?record.kind(), phase = "consumer_peer_record_kind", "consumer peer record kind rejected");
                        break;
                    }
                    // Count the authenticated peer record synchronously before
                    // any bounded input parsing or application dispatch.
                    handle.record_consumer_chunk_read();
                    // The same shared decision as both public ingress paths:
                    // an over-limit prefix from a peer is rejected as soon as
                    // it is complete instead of being retained as an
                    // incomplete record.
                    if let Err(rejection) = assembler.push(record.body()) {
                        tracing::debug!(
                            rejection = ?rejection,
                            phase = rejection.phase(),
                            ingress = "owner_peer",
                            "consumer peer record rejected"
                        );
                        break;
                    }
                    loop {
                        let body = match assembler.next_body() {
                            Ok(Some(body)) => body,
                            Ok(None) => break,
                            Err(rejection) => {
                                tracing::debug!(
                                    rejection = ?rejection,
                                    phase = rejection.phase(),
                                    ingress = "owner_peer",
                                    "consumer peer record rejected"
                                );
                                break 'peer;
                            }
                        };
                        let body_len = body.len();
                        let write = handle.write_echo_stream(
                            key.clone(),
                            stream_id,
                            operation_id.clone(),
                            body,
                        );
                        tokio::pin!(write);
                        // Keep the receive direction serviced while this
                        // write is outstanding.  A record or request end
                        // read ahead of the write is retained in the single
                        // lookahead slot and replayed after the response; a
                        // receive failure (peer reset or membership
                        // cancellation) ends the wait now instead of at the
                        // consumer's absolute deadline.  The transport idle
                        // timeout does not apply here: the ingress is
                        // legitimately silent while it waits for this parked
                        // response, so the read is bounded by the consumer's
                        // absolute deadline, the same instant `expires`
                        // observes.
                        let receive_deadline = expires.deadline();
                        let waited = loop {
                            let waited = tokio::select! {
                                _ = &mut admission_cancelled => {
                                    if admission_context.as_ref().is_some_and(|admission| {
                                        admission.reason() == Some(crate::PeerInvalidationReason::TrustExpired)
                                    }) {
                                        termination.signal(PeerEchoSignal::MembershipExpired);
                                        return Err(PeerRuntimeError::MembershipExpired);
                                    }
                                    return Err(PeerRuntimeError::Closed);
                                }
                                waited = write_until_closed_or_expired(
                                    write.as_mut(),
                                    &registration.closed,
                                    &mut expires,
                                    async {
                                        if lookahead.is_held() {
                                            std::future::pending::<()>().await;
                                        }
                                        recv.recv_message_until(receive_deadline).await
                                    },
                                ) => waited,
                            };
                            match waited {
                                BoundedStreamWrite::PeerEvent(Ok(inbound)) => {
                                    // The receive future above is parked
                                    // while the slot is held, so it is empty.
                                    if lookahead.hold(inbound).is_err() {
                                        return Err(PeerRuntimeError::Closed);
                                    }
                                }
                                other => break other,
                            }
                        };
                        // A write the actor ended before producing a response
                        // can be an OPEN refusal or an admitted QueueExhausted
                        // terminal.  End the loop so the corresponding coded
                        // close is sent to the ingress below (task row
                        // M6-C213).
                        if matches!(
                            waited,
                            BoundedStreamWrite::Completed(Err(_)) | BoundedStreamWrite::StreamClosed
                        )
                            && (registration.open_refusal().is_some()
                                || matches!(
                                    registration.terminal_reason(),
                                    Some(StreamTerminalCause::QueueExhausted)
                                ))
                        {
                            termination.signal(PeerEchoSignal::OwnerClosed);
                            break 'peer;
                        }
                        let response = match waited {
                            BoundedStreamWrite::Completed(Ok(response)) => response,
                            BoundedStreamWrite::Completed(Err(error)) => {
                                tracing::debug!(
                                    error = ?error,
                                    body_len,
                                    phase = "consumer_actor_response",
                                    "consumer actor response failed"
                                );
                                return Err(PeerRuntimeError::Closed);
                            }
                            BoundedStreamWrite::StreamClosed => {
                                // The owner closed the stream while this
                                // record was outstanding.  Its outcome is
                                // unknown, exactly like a failed actor
                                // reply, so the same typed error applies.
                                termination.signal(PeerEchoSignal::OwnerClosed);
                                tracing::debug!(
                                    body_len,
                                    phase = "consumer_actor_stream_closed",
                                    "owner closed the stream while a record was outstanding"
                                );
                                return Err(PeerRuntimeError::Closed);
                            }
                            BoundedStreamWrite::Expired => {
                                tracing::debug!(
                                    body_len,
                                    phase = "consumer_actor_write_expired",
                                    "consumer authorization expired while a record was outstanding"
                                );
                                return Err(PeerRuntimeError::Closed);
                            }
                            BoundedStreamWrite::PeerEvent(Ok(_)) => {
                                unreachable!("read-ahead peer events are retained, not returned")
                            }
                            BoundedStreamWrite::PeerEvent(Err(error)) => {
                                // The receive direction failed while this
                                // record was outstanding.  The write's
                                // outcome is unknown, like a closed stream,
                                // but the receive failure is the typed first
                                // cause and is recorded as such.
                                termination.observe_error(&error);
                                let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
                                handle.record_peer_consumer_diagnostic(
                                    &diagnostic_context,
                                    PeerConsumerDiagnosticRole::OwnerReceive,
                                    outcome,
                                    h3_code,
                                );
                                tracing::debug!(
                                    error = ?error,
                                    body_len,
                                    phase = "consumer_actor_write_receive_failed",
                                    "peer receive direction failed while a record was outstanding"
                                );
                                return Err(error);
                            }
                        };
                        // The actor returns the complete length-prefixed echo record,
                        // exactly as it does for local consumer ingress.
                        if response.len() < 4 {
                            tracing::debug!(body_len, phase = "consumer_peer_response_length", "consumer actor response omitted length");
                            return Err(PeerRuntimeError::Closed);
                        }
                        let response_len = u32::from_be_bytes([response[0], response[1], response[2], response[3]]) as usize;
                        if response_len > MAX_BODY_BYTES.saturating_add(MAX_ECHO_CANARY_BYTES)
                            || response_len.saturating_add(4) != response.len()
                        {
                            tracing::debug!(
                                body_len,
                                response_len,
                                response_bytes = response.len(),
                                phase = "consumer_peer_response_limit",
                                "consumer actor response exceeded bounded length"
                            );
                            return Err(PeerRuntimeError::Closed);
                        }
                        for chunk in response.chunks(MAX_CONSUMER_PEER_BODY) {
                            if let Err(error) =
                                send.send_message(PeerRecordKind::ConsumerChunk, chunk).await
                            {
                                termination.observe_error(&error);
                                let (outcome, h3_code) =
                                    peer_consumer_diagnostic_outcome(&error);
                                handle.record_peer_consumer_diagnostic(
                                    &diagnostic_context,
                                    PeerConsumerDiagnosticRole::OwnerSend,
                                    outcome,
                                    h3_code,
                                );
                                return Err(error);
                            }
                        }
                    }
                }
            }
        }
        // Tell the ingress about a coded owner terminal before the request
        // ends.  A refused OPEN is still the pre-admission path; an admitted
        // QueueExhausted stream uses the same existing 1013 body as the local
        // adapter, so the peer record shape remains unchanged.
        if termination.owner_closed()
            && let Some(body) = owner_consumer_close_record(
                registration.open_refusal(),
                registration.terminal_reason(),
            )
            && let Err(error) = send.send_message(PeerRecordKind::Close, &body).await
        {
            termination.observe_error(&error);
            let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
            handle.record_peer_consumer_diagnostic(
                &diagnostic_context,
                PeerConsumerDiagnosticRole::OwnerSend,
                outcome,
                h3_code,
            );
            return Err(error);
        }
        Ok(())
    }
    .await;
    // Context-aware first cause, sampled at loop exit: the ingress relay
    // enforces the same signed trust deadline and may reset or end this
    // pooled stream before the owner's invalidation dispatcher runs.  The
    // admission edge's typed reason or its own passed monotonic deadline is
    // positive evidence of the earlier cause; a stream the actor closed
    // itself keeps the actor's recorded reason.
    if admission_context
        .as_ref()
        .is_some_and(|admission| admission.trust_expired())
    {
        termination.signal(PeerEchoSignal::MembershipExpiryInferred);
    }
    let result = match result {
        Ok(()) => match send.finish().await {
            Ok(()) => Ok(()),
            Err(error) => {
                if matches!(error, PeerRuntimeError::MembershipExpired) {
                    termination.signal(PeerEchoSignal::MembershipExpiryInferred);
                }
                let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&error);
                handle.record_peer_consumer_diagnostic(
                    &diagnostic_context,
                    PeerConsumerDiagnosticRole::OwnerSend,
                    outcome,
                    h3_code,
                );
                Err(error)
            }
        },
        Err(error) => Err(error),
    };
    if let Err(error) = &result {
        // The tuple is recorded before the owner's stream registration is
        // closed so the fault outlives the owner state it describes.
        handle.record_peer_fault(fault, error);
        send.cancel();
        recv.cancel();
    }
    // E1-27: a stream whose forwarding peer has lost its admission -- for
    // any reason, not only expired trust -- is closed without the offer to
    // answer a later refresh on its merits.  Read from the edge itself.
    let peer_admission = if admission_context
        .as_ref()
        .is_some_and(crate::actor::peer_admission_lost)
    {
        crate::actor::PeerAdmissionAtClose::Cancelled
    } else {
        crate::actor::PeerAdmissionAtClose::LiveOrLocal
    };
    if matches!(
        timeout(
            Duration::from_secs(5),
            handle.close_forwarded_echo_stream(
                key,
                stream_id,
                operation_id,
                termination.terminal_cause(),
                peer_admission,
            ),
        )
        .await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
    result
}

/// What [`handle_control`] starts with.
struct ControlSocket {
    socket: masque::DeviceSocket,
    identity: TlsIdentity,
    handle: Arc<RelayHandle>,
    control_attach_barrier: Option<Arc<ControlAttachBarrier>>,
    operation_timeout: Duration,
}

/// Take one control socket from its upgrade to the end of its session.
///
/// Like `serve_data`, the task of a quiet exit holds only the wait: admission
/// and the work on each message are futures of their own on the heap.
async fn handle_control(start: Box<ControlSocket>) {
    let Some((mut cleanup, mut task)) = Box::pin(admit_control(start)).await else {
        return;
    };
    // EC-061: the closure cause for this task body.  The loop ends with a
    // cause only, so the tuple names the structural reason the socket stopped
    // rather than being reconstructed afterwards.  It is observational: no
    // branch, timeout or wire emission depends on it.
    let closure_cause = loop {
        let event = task.quiet().await;
        if let Some(cause) = Box::pin(task.deal_with(event)).await {
            break cause;
        }
    };
    // Close admission to this writer before releasing every queued charge.
    // The actor may still hold a sender until it processes the disconnect.
    task.rx.close();
    while task.rx.try_recv().is_ok() {}
    Box::pin(finish_control_task(
        &task.handle,
        task.key.clone(),
        closure_cause,
        &mut cleanup,
    ))
    .await;
}

/// Read an exit's HELLO, register it and send its WELCOME.
async fn admit_control(
    start: Box<ControlSocket>,
) -> Option<(TerminalCleanupGuard, ControlSocketTask)> {
    let ControlSocket {
        mut socket,
        identity,
        handle,
        control_attach_barrier,
        operation_timeout,
    } = unbox(start);
    let first = match timeout(Duration::from_secs(10), socket.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        _ => return None,
    };
    let hello = match wire::parse_control(first.as_bytes()) {
        Ok(value) => value,
        Err(_) => return None,
    };
    // Fixture-only seam strictly between the device's HELLO and the
    // registration that produces its WELCOME.  Absent on every ordinary path.
    if let Some(barrier) = control_attach_barrier.as_ref() {
        Box::pin(barrier.wait_before_control_attach(operation_timeout)).await;
    }
    let device = identity.role_id().to_owned();
    // A device that gives up while it waits must not be admitted: it would
    // find its own abandoned session in its way when it comes back (M6-C893).
    let mut early = VecDeque::new();
    let registration = tokio::select! {
        biased;
        registration = Box::pin(handle.register_control(identity, hello)) => registration,
        () = device_leaves(&mut socket, &mut early) => return None,
    };
    let registration = match registration {
        Ok(value) => value,
        Err(error) => {
            // M6-C32: `register_control` answers `Unauthorized` only for an
            // identity it will never accept -- a HELLO whose `connector_id` is
            // not the certificate's device, a non-device role, or no active
            // catalog device and credential for this key.  M6-C38: a HELLO on
            // another protocol major is refused typed too.  Closing without a
            // frame left the device reporting a retryable transport loss for
            // faults no retry can fix.
            if let Some((close, refusal)) = control_refusal_close(&error) {
                log_device_refusal("control_hello", refusal, &device);
                let _ = send_device_socket(&mut socket, close).await;
            }
            return None;
        }
    };
    let key = registration.key.clone();
    let max_roster_entries = registration.max_roster_entries;
    let mut cleanup = handle.control_cleanup_guard(key.clone(), registration.place);
    if !send_device_socket(&mut socket, Message::Text(registration.welcome.into())).await {
        let failed = TaskClosureCause::WriteFailed;
        Box::pin(finish_control_task(&handle, key, failed, &mut cleanup)).await;
        return None;
    }
    let task = ControlSocketTask {
        socket,
        early,
        rx: registration.rx,
        handle,
        key,
        max_roster_entries,
        silence_check: registration.silence_check,
        round_trip: registration.round_trip,
        ping_clock: PingClock::default(),
        // M6-C68: the relay, not the device, must notice a vanished path.  It
        // pings every `DEVICE_CONTROL_PING_INTERVAL` and ends the session once
        // nothing at all has arrived for `DEVICE_CONTROL_IDLE_TIMEOUT`; the exit
        // is the same `finish_control_task` hand-off as a device's own close, so
        // the owner slot is released exactly as it is then.
        liveness: ControlLiveness::new(tokio::time::Instant::now()),
        pings: control_ping_ticker(),
    };
    Some((cleanup, task))
}

struct ControlSocketTask {
    socket: masque::DeviceSocket,
    /// What the exit sent while it waited for its WELCOME.
    early: VecDeque<Message>,
    rx: mpsc::Receiver<crate::actor::ControlOutbound>,
    handle: Arc<RelayHandle>,
    key: SessionKey,
    max_roster_entries: usize,
    silence_check: crate::silence::SilenceCheck,
    round_trip: Arc<crate::round_trip::RoundTrip>,
    ping_clock: PingClock,
    liveness: ControlLiveness,
    pings: PingTicker,
}

/// What a control socket's task has to deal with next.
type ControlEvent = DeviceControlEvent<(), Option<crate::actor::ControlOutbound>>;

impl ControlSocketTask {
    /// Wait for the next event, and hold nothing but the wait.
    async fn quiet(&mut self) -> ControlEvent {
        if let Some(message) = self.early.pop_front() {
            // It came while the device waited to be admitted.
            self.liveness.observe_inbound(tokio::time::Instant::now());
            return ControlEvent::Device(Some(Ok(message)));
        }
        // Polled in place: 20,000 exits hold 20,000 of these waits.
        let mut gone = std::pin::pin!(tokio::time::sleep_until(self.liveness.deadline()));
        std::future::poll_fn(move |cx| {
            poll_device_control_event(
                cx,
                &mut self.socket,
                &mut self.liveness,
                &mut self.pings,
                gone.as_mut(),
                |cx| self.silence_check.poll_asked(cx),
                |cx| self.rx.poll_recv(cx),
            )
        })
        .await
    }

    /// Deal with one event. A cause ends the task.
    async fn deal_with(&mut self, event: ControlEvent) -> Option<TaskClosureCause> {
        // What this turn writes, with the charge it holds until then.
        let (message, charge) = match event {
            ControlEvent::Device(inbound) => match inbound {
                Some(Ok(Message::Text(text))) if text.len() <= MAX_CONTROL_BYTES => {
                    let Ok(message) = wire::parse_control_with_roster_limit(
                        text.as_bytes(),
                        self.max_roster_entries,
                    ) else {
                        return Some(TaskClosureCause::ProtocolError);
                    };
                    let _ = self.handle.inbound_control(self.key.clone(), message).await;
                    return None;
                }
                Some(Ok(Message::Ping(payload))) => (Message::Pong(payload), None),
                // The answer to the relay's own liveness Ping.  Beside being
                // observed as inbound it only says how far the exit is.
                Some(Ok(Message::Pong(payload))) => {
                    let now = tokio::time::Instant::now();
                    if let Some(sample) = self.ping_clock.pong(&payload, now) {
                        self.round_trip.observe(sample);
                    }
                    return None;
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                    return Some(TaskClosureCause::PeerClosed);
                }
                // The guarded text arm above already took every in-window
                // control frame, so this arm is exactly the over-window
                // one.  It ends as it always did; only the attribution
                // is new.
                Some(Ok(Message::Text(_))) => return Some(TaskClosureCause::RecordTooLarge),
                _ => return Some(TaskClosureCause::UnexpectedMessage),
            },
            ControlEvent::Outbound(Some(crate::actor::ControlOutbound::Text(text))) => {
                let (text, charge) = text.into_parts();
                (Message::Text(text.into()), Some(charge))
            }
            ControlEvent::Outbound(Some(crate::actor::ControlOutbound::Close) | None) => {
                let _ = self.write(Message::Close(None)).await;
                return Some(TaskClosureCause::ServerClose);
            }
            ControlEvent::Ping => {
                let ping = self.ping_clock.ping(tokio::time::Instant::now());
                (Message::Ping(ping.to_vec().into()), None)
            }
            ControlEvent::IdleTimeout => {
                log_silent_device(&self.key);
                return Some(TaskClosureCause::LivenessTimeout);
            }
        };
        let sent = self.write(message).await;
        if let Some(mut charge) = charge {
            charge.release();
        }
        match sent {
            Some(true) => None,
            Some(false) => Some(TaskClosureCause::WriteFailed),
            None => {
                log_silent_device(&self.key);
                Some(TaskClosureCause::LivenessTimeout)
            }
        }
    }

    async fn write(&mut self, message: Message) -> Option<bool> {
        let ping = matches!(message, Message::Ping(_));
        let write = send_device_socket(&mut self.socket, message);
        let sent = write_while_alive(write, &mut self.liveness, &self.silence_check).await;
        if ping && sent == Some(true) {
            ping_sent(&mut self.pings);
        }
        sent
    }
}

fn log_silent_device(key: &SessionKey) {
    tracing::info!(
        device_id = %key.device_id,
        session_id = %key.session_id,
        epoch = key.epoch,
        idle_timeout_ms = u64::try_from(DEVICE_CONTROL_IDLE_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
        phase = "control_liveness_timeout",
    );
}

/// Finish `write`, but not past the moment at which the device counts as gone,
/// which a question asked in the meantime brings closer.
///
/// A write waits when the device takes nothing more, as on a path that is gone
/// once the socket's buffer is full. Nothing is read meanwhile, so `None` can
/// also mean a device that sends and never reads.
async fn write_while_alive<T>(
    write: impl std::future::Future<Output = T>,
    liveness: &mut ControlLiveness,
    silence_check: &crate::silence::SilenceCheck,
) -> Option<T> {
    tokio::pin!(write);
    loop {
        tokio::select! {
            biased;
            done = &mut write => return Some(done),
            () = tokio::time::sleep_until(liveness.deadline()) => return None,
            () = silence_check.asked() => liveness.ask(tokio::time::Instant::now()),
        }
    }
}

#[cfg(feature = "pings-together")]
use pings_together::PingTicker;
#[cfg(not(feature = "pings-together"))]
type PingTicker = tokio::time::Interval;

/// Only a completed heartbeat can stand in for the next periodic turn.
/// The default interval retains Tokio's original Delay scheduling.
fn ping_sent(pings: &mut PingTicker) {
    #[cfg(feature = "pings-together")]
    pings.sent();
    #[cfg(not(feature = "pings-together"))]
    let _ = pings;
}

/// The relay's keepalive on one device data socket (task row E1-10): a
/// WebSocket Ping every [`DEVICE_CONTROL_PING_INTERVAL`], sent by the relay
/// that holds the socket.
///
/// A data socket carries nothing while no stream is open, and a proxy in
/// front of the relay closes a connection that is silent for its idle
/// timeout; without this an idle device lost its data socket, and with it the
/// session, every time that timeout ran out.  Unlike the control socket there
/// is **no idle deadline** here: a device that stops answering is found by
/// the control socket's deadline, which ends the session and both sockets.
/// Every client already answers a Ping on a data socket; the Pong carries
/// nothing and is dropped.
fn data_keepalive_ticker() -> PingTicker {
    ping_ticker(DEVICE_CONTROL_PING_INTERVAL, DEVICE_CONTROL_PING_INTERVAL)
}

/// The first Ping comes this soon after admission. It arms the device's own
/// deadline, and until then a device whose path has gone waits for good (task
/// row LOSS-05).
const FIRST_PING: Duration = Duration::from_secs(1);

/// The relay's Ping schedule on one device control socket: the first Ping
/// soon after admission, and a late tick is delayed rather than burst.
fn control_ping_ticker() -> PingTicker {
    ping_ticker(FIRST_PING, DEVICE_CONTROL_PING_INTERVAL)
}

#[cfg(feature = "pings-together")]
fn ping_ticker(first: Duration, period: Duration) -> PingTicker {
    PingTicker::new(first, period)
}

#[cfg(not(feature = "pings-together"))]
fn ping_ticker(first: Duration, period: Duration) -> PingTicker {
    let mut pings = tokio::time::interval_at(tokio::time::Instant::now() + first, period);
    pings.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    pings
}

/// EC-061: the single exit of the owner-local control task.
///
/// The bounded closure tuple is recorded *before* the disconnect command is
/// sent, so it is strictly below the `Session` unregister tombstone the actor
/// stamps when `close_session` removes the session this key names.  Both
/// statements live in one function precisely so the ordering is exercised by
/// a regression instead of being asserted in prose.  Recording takes only the
/// diagnostics mutex: it performs no I/O, enters no actor mailbox and takes
/// no session lock, so it cannot change when the disconnect lands.
async fn finish_control_task(
    handle: &RelayHandle,
    key: SessionKey,
    cause: TaskClosureCause,
    cleanup: &mut TerminalCleanupGuard,
) {
    handle.record_task_closure(
        &TaskClosureScope {
            tenant_id: key.tenant_id,
            device_id: key.device_id,
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            stream_id: None,
        },
        TaskClosureStage::Control,
        cause,
    );
    if matches!(
        timeout(Duration::from_secs(5), handle.disconnect_control(key)).await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
}

/// What [`handle_data`] starts with.
struct DataSocket {
    socket: masque::DeviceSocket,
    identity: TlsIdentity,
    ticket: String,
    handle: Arc<RelayHandle>,
}

async fn handle_data(start: Box<DataSocket>) {
    let DataSocket {
        socket,
        identity,
        ticket,
        handle,
    } = unbox(start);
    let path = match &socket {
        masque::DeviceSocket::WebSocket(_) => DataPath::WebSocket,
        masque::DeviceSocket::Masque(_) => DataPath::Masque,
    };
    let Ok(registration) = Box::pin(handle.attach_data(identity, ticket, path)).await else {
        return;
    };
    Box::pin(serve_data(socket, registration, handle)).await;
}

/// Carry one attached data socket until either side ends it.
///
/// An exit is quiet nearly all the time. The task then only waits, in the few
/// bytes of [`DataSocketTask::quiet`]; the state of the writes and reads is on
/// the heap from the first message until nothing has moved for a while.
///
/// Not an `async fn`: that would hold its arguments beside the state it makes
/// from them.
fn serve_data(
    socket: masque::DeviceSocket,
    mut registration: DataRegistration,
    handle: Arc<RelayHandle>,
) -> impl Future<Output = ()> + Send {
    let carrier = Arc::new(registration.carrier.clone());
    let place = registration.place.take();
    let cleanup = handle.data_cleanup_guard(registration.carrier.clone(), place);
    let warm = registration
        .warm
        .take()
        .map(|candidate| Box::new(warm::WarmSocket::new(&registration.carrier, candidate)));
    let mut task = DataSocketTask {
        socket,
        carrier,
        registration,
        handle,
        warm,
        // E1-10: keep an idle data socket alive through a proxy's idle timeout.
        pings: data_keepalive_ticker(),
        write_abandoned: false,
        after_batch: None,
        cleanup,
    };
    async move {
        // EC-061: see `handle_control`.  The loop ends with a cause only.
        let closure_cause = loop {
            let woken = if warm_rests(task.warm.as_deref()) && task.after_batch.is_none() {
                Some(task.quiet().await)
            } else {
                None
            };
            if let Some(cause) = Box::pin(task.busy(woken)).await {
                break cause;
            }
        };
        Box::pin(task.finish(closure_cause)).await;
    }
}

/// How long nothing has to move on a data socket before its task is quiet.
/// It is quiet after one to two of these.
const DATA_QUIET_AFTER: Duration = Duration::from_millis(500);

struct DataSocketTask {
    socket: masque::DeviceSocket,
    /// Goes with every frame, so it is shared and not copied.
    carrier: Arc<crate::actor::CarrierKey>,
    registration: DataRegistration,
    handle: Arc<RelayHandle>,
    warm: Option<Box<warm::WarmSocket>>,
    pings: PingTicker,
    /// Set when a limited write was given up, perhaps half way.
    write_abandoned: bool,
    /// What followed the last batch in the queue. It goes before the queue.
    after_batch: Option<crate::actor::DataOutbound>,
    cleanup: TerminalCleanupGuard,
}

#[cfg(test)]
thread_local! {
    /// How often a data socket of this test has gone quiet.
    static TIMES_QUIET: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether a data socket has no filler to write, and none of its writes needs
/// a limit. Only an event of the socket itself changes that again.
fn warm_rests(warm: Option<&warm::WarmSocket>) -> bool {
    warm.is_none_or(|warm| !warm.limits_writes() && !warm.wants_write())
}

/// What a data socket's task has to deal with next.
enum DataEvent {
    /// The session is gone. What is still queued was admitted under an
    /// ownership or a credential that may be gone with it.
    Ended,
    Inbound(Option<Result<Message, ()>>),
    Outbound(Option<crate::actor::DataOutbound>),
    Ping,
    /// One filler message for each turn. `yield_now` is not ready when it is
    /// first polled, so a read that is waiting goes first; a check does the
    /// same for commands.
    Fill,
    /// Another [`DATA_QUIET_AFTER`] has passed.
    Look,
}

impl DataSocketTask {
    async fn finish(self, closure_cause: TaskClosureCause) {
        let Self {
            socket,
            mut registration,
            handle,
            write_abandoned,
            mut cleanup,
            ..
        } = self;
        if write_abandoned {
            // No Close and no flush: either could wait on the same full buffer.
            drop(socket);
        }
        finish_data_task(&handle, &mut registration, closure_cause, &mut cleanup).await;
    }

    /// Wait for the next event, and hold nothing but the wait.
    async fn quiet(&mut self) -> DataEvent {
        #[cfg(test)]
        TIMES_QUIET.with(|times| times.set(times.get() + 1));
        let registration = &mut self.registration;
        tokio::select! {
            () = registration.ended.cancelled() => DataEvent::Ended,
            inbound = self.socket.next(), if !registration.draining.is_cancelled() => {
                DataEvent::Inbound(inbound)
            }
            outbound = registration.rx.recv() => DataEvent::Outbound(outbound),
            _ = self.pings.tick() => DataEvent::Ping,
        }
    }

    /// Deal with `woken` and all that follows, until the socket is quiet again
    /// (`None`) or done (the cause).
    async fn busy(&mut self, mut woken: Option<DataEvent>) -> Option<TaskClosureCause> {
        let Self {
            socket,
            carrier,
            registration,
            handle,
            warm,
            pings,
            write_abandoned,
            after_batch,
            cleanup: _,
        } = self;
        let handle = &**handle;
        let carrier = &*carrier;
        let rx = &mut registration.rx;
        let ended = &registration.ended;
        let draining = &registration.draining;
        // What becomes of a binary message once its filler has been taken out.
        let deliver = |inbound: warm::Inbound, bytes: bytes::Bytes| async move {
            match inbound {
                warm::Inbound::Frame => {
                    let _ = handle.inbound_data(Arc::clone(carrier), bytes).await;
                }
                warm::Inbound::Filler => {}
                warm::Inbound::BothDone => handle.warm_ready(carrier),
            }
        };
        // What followed the last frames on the socket. It goes before the
        // socket.
        let mut after_frames = None;
        // Keepalives alone don't keep the task busy.
        let mut awake = false;
        // Whether something has moved since the last look.
        let mut moved = false;
        let mut looks = tokio::time::interval_at(
            tokio::time::Instant::now() + DATA_QUIET_AFTER,
            DATA_QUIET_AFTER,
        );
        looks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let event = match woken.take() {
                Some(event) => event,
                None if !awake
                    && warm_rests(warm.as_deref())
                    && after_batch.is_none()
                    && after_frames.is_none() =>
                {
                    return None;
                }
                None => tokio::select! {
                    () = ended.cancelled() => DataEvent::Ended,
                    inbound = async {
                        match after_frames.take() {
                            Some(message) => message,
                            None => socket.next().await,
                        }
                    }, if !draining.is_cancelled() => DataEvent::Inbound(inbound),
                    outbound = async {
                        match after_batch.take() {
                            Some(item) => Some(item),
                            None => rx.recv().await,
                        }
                    } => DataEvent::Outbound(outbound),
                    _ = pings.tick() => DataEvent::Ping,
                    () = tokio::task::yield_now(),
                        if warm.as_ref().is_some_and(|warm| warm.wants_write()) =>
                    {
                        DataEvent::Fill
                    }
                    _ = looks.tick() => DataEvent::Look,
                },
            };
            match event {
                DataEvent::Look => {
                    awake = moved;
                    moved = false;
                }
                DataEvent::Ended => {
                    let close = send_device_socket(socket, Message::Close(None));
                    *write_abandoned = !warm::within_limit(close).await;
                    return Some(TaskClosureCause::ServerClose);
                }
                DataEvent::Inbound(inbound) => {
                    // Both can be ready at once.
                    if draining.is_cancelled() {
                        continue;
                    }
                    match inbound {
                        Some(Ok(Message::Binary(bytes)))
                            if bytes.len() <= tunnel_protocol::frame::MAX_FRAME_LEN =>
                        {
                            (awake, moved) = (true, true);
                            if let Some(warm) = warm.as_mut() {
                                deliver(warm.inbound(&bytes), bytes).await;
                                continue;
                            }
                            after_frames = socket.ready_frame().await;
                            if after_frames.is_none() {
                                deliver(warm::Inbound::Frame, bytes).await;
                                continue;
                            }
                            let mut batch = crate::actor::InboundBatch::new(&bytes);
                            while !draining.is_cancelled()
                                && let Some(Some(Ok(Message::Binary(bytes)))) = &after_frames
                                && batch.has_room(bytes.len())
                            {
                                batch.push(bytes);
                                after_frames = socket.ready_frame().await;
                            }
                            let _ = handle.inbound_frames(Arc::clone(carrier), batch).await;
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            let pong = Message::Pong(payload);
                            let sent = match warm.as_mut().filter(|warm| warm.limits_writes()) {
                                Some(warm) => {
                                    let sent = warm.send(socket, pong, deliver).await;
                                    *write_abandoned = sent.is_err();
                                    sent
                                }
                                None => {
                                    let write = socket.send_data(pong, carrier, handle);
                                    unless_ended(ended, write_abandoned, write).await
                                }
                            };
                            if let Err(cause) = sent {
                                return Some(cause);
                            }
                        }
                        // The answer to a keepalive Ping; it carries nothing.
                        Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                            return Some(TaskClosureCause::PeerClosed);
                        }
                        // The guarded binary arm above took every in-window data
                        // frame, so this arm is exactly the over-window one.
                        Some(Ok(Message::Binary(_))) => {
                            return Some(TaskClosureCause::RecordTooLarge);
                        }
                        _ => return Some(TaskClosureCause::UnexpectedMessage),
                    }
                }
                DataEvent::Outbound(outbound) => {
                    (awake, moved) = (true, true);
                    // Both can be ready at once. Nothing that was queued counts
                    // any more, a barrier least of all: it would vouch for frames
                    // that were never written.
                    if ended.is_cancelled() {
                        let close = send_device_socket(socket, Message::Close(None));
                        *write_abandoned = !warm::within_limit(close).await;
                        return Some(TaskClosureCause::ServerClose);
                    }
                    match outbound {
                        Some(crate::actor::DataOutbound::Binary(bytes)) => {
                            let write = socket.send_queued(bytes, rx, ended, carrier, handle);
                            match unless_ended(ended, write_abandoned, write).await {
                                Ok(after) => *after_batch = after,
                                Err(cause) => return Some(cause),
                            }
                        }
                        Some(crate::actor::DataOutbound::Barrier(done)) => {
                            handle.complete_writer_barrier(carrier, done);
                        }
                        Some(crate::actor::DataOutbound::Close) | None => {
                            let close = send_device_socket(socket, Message::Close(None));
                            if warm.as_ref().is_some_and(|warm| warm.limits_writes()) {
                                *write_abandoned = !warm::within_limit(close).await;
                            } else {
                                tokio::select! {
                                    biased;
                                    _ = close => {}
                                    () = ended.cancelled() => *write_abandoned = true,
                                }
                            }
                            return Some(TaskClosureCause::ServerClose);
                        }
                    }
                }
                DataEvent::Ping => {
                    let ping = Message::Ping(Default::default());
                    let sent = match warm.as_mut().filter(|warm| warm.limits_writes()) {
                        Some(warm) => {
                            let sent = warm.send(socket, ping, deliver).await;
                            *write_abandoned = sent.is_err();
                            sent
                        }
                        None => {
                            let write = socket.send_data(ping, carrier, handle);
                            unless_ended(ended, write_abandoned, write).await
                        }
                    };
                    if let Err(cause) = sent {
                        return Some(cause);
                    }
                    ping_sent(pings);
                }
                DataEvent::Fill => {
                    if !rx.is_empty() {
                        continue;
                    }
                    let Some(filler) = warm.as_mut() else {
                        continue;
                    };
                    let Some(message) = filler.next_message() else {
                        continue;
                    };
                    if let Err(cause) = filler.send(socket, message, deliver).await {
                        *write_abandoned = true;
                        return Some(cause);
                    }
                }
            }
        }
    }
}

/// Wait for a write to an exit, but no longer than its session lasts. A write
/// given up may have stopped half way, so nothing may follow it.
async fn unless_ended<T>(
    ended: &tokio_util::sync::CancellationToken,
    write_abandoned: &mut bool,
    write: impl Future<Output = Result<T, TaskClosureCause>>,
) -> Result<T, TaskClosureCause> {
    tokio::select! {
        biased;
        sent = write => sent,
        () = ended.cancelled() => {
            *write_abandoned = true;
            Err(TaskClosureCause::ServerClose)
        }
    }
}

/// EC-061: the single exit of the owner-local data carrier task.
///
/// The closure tuple is recorded before the disconnect command is sent, so it
/// is strictly below the `DataCarrier` unregister tombstone the actor stamps
/// in `disconnect_data_at` when it drops `data_tx` and `active_carrier`.
async fn finish_data_task(
    handle: &RelayHandle,
    registration: &mut DataRegistration,
    cause: TaskClosureCause,
    cleanup: &mut TerminalCleanupGuard,
) {
    let carrier = registration.carrier.clone();
    handle.record_task_closure(
        &TaskClosureScope {
            tenant_id: carrier.session.tenant_id,
            device_id: carrier.session.device_id,
            session_id: carrier.session.session_id.clone(),
            epoch: carrier.session.epoch,
            stream_id: None,
        },
        TaskClosureStage::Data,
        cause,
    );
    registration.close_for_disconnect();
    if matches!(
        timeout(Duration::from_secs(5), handle.disconnect_data(carrier)).await,
        Ok(true)
    ) {
        cleanup.disarm();
    }
}

fn owner_busy_close() -> Message {
    Message::Close(Some(CloseFrame {
        code: CONTROL_OWNER_BUSY_CLOSE_CODE,
        reason: CONTROL_OWNER_BUSY_CLOSE_REASON.into(),
    }))
}

fn identity_rejected_close() -> Message {
    Message::Close(Some(CloseFrame {
        code: CONTROL_IDENTITY_REJECTED_CLOSE_CODE,
        reason: CONTROL_IDENTITY_REJECTED_CLOSE_REASON.into(),
    }))
}

fn protocol_unsupported_close() -> Message {
    Message::Close(Some(CloseFrame {
        code: CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE,
        reason: CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON.into(),
    }))
}

/// The typed close, and the bounded refusal label logged with it, for a
/// control registration the owner-local path refused.  `None` for a refusal
/// that may heal (catalog, capacity, shutdown), which keeps its untyped close
/// and is retried by the device.
fn control_refusal_close(error: &RelayError) -> Option<(Message, &'static str)> {
    match error {
        RelayError::OwnerBusy => Some((owner_busy_close(), "owner_busy")),
        RelayError::Unauthorized => Some((identity_rejected_close(), "identity_rejected")),
        RelayError::UnsupportedProtocolMajor => {
            Some((protocol_unsupported_close(), "protocol_major_unsupported"))
        }
        _ => None,
    }
}

/// The HTTP status an owner answers a forwarded control registration's
/// refusal with.  The ingress turns exactly these three back into the typed
/// closes of [`control_refusal_close`] (see [`remote_control_refusal_close`]),
/// so a device reaching a non-owner relay is told the same thing as one
/// reaching the owner.  Every other refusal -- catalog, capacity, shutdown --
/// may heal and is `503`, which the ingress keeps as an untyped close.
///
/// **The statuses are chosen so a mixed-version cluster is safe during a
/// rolling upgrade (review of M6-C38).**  An owner from before M6-C38 answers
/// `409` for owner busy and `403` for *every* other refusal, a catalog outage
/// included.  A refused identity is therefore `401` here, a status an older
/// owner never sends for a control registration, and the ingress treats `403`
/// as that older owner's catch-all: an untyped, retried close, exactly as
/// before M6-C38.  So no new ingress can turn an old owner's transient
/// refusal into a terminal exit, and the only cost of the mix is that an old
/// owner's genuine identity refusal is still retried until it is upgraded.
/// The protocol-major refusal (`426`) is likewise never sent by an old owner.
fn forwarded_control_refusal_status(error: &RelayError) -> StatusCode {
    match error {
        RelayError::OwnerBusy => StatusCode::CONFLICT,
        RelayError::Unauthorized => StatusCode::UNAUTHORIZED,
        RelayError::UnsupportedProtocolMajor => StatusCode::UPGRADE_REQUIRED,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// The ingress half of [`forwarded_control_refusal_status`].
fn remote_control_refusal_close(error: &PeerRuntimeError) -> Option<(Message, &'static str)> {
    match error {
        PeerRuntimeError::RemoteStatus(StatusCode::CONFLICT) => {
            Some((owner_busy_close(), "owner_busy"))
        }
        PeerRuntimeError::RemoteStatus(StatusCode::UNAUTHORIZED) => {
            Some((identity_rejected_close(), "identity_rejected"))
        }
        // `403` is only ever an owner from before M6-C38, whose `403` also
        // covers refusals that heal: keep it retryable (see above).
        PeerRuntimeError::RemoteStatus(StatusCode::UPGRADE_REQUIRED) => {
            Some((protocol_unsupported_close(), "protocol_major_unsupported"))
        }
        _ => None,
    }
}

/// Task row M6-C52: one bounded, payload-free line per refused device
/// session.  `stage` and `refusal` are fixed labels; `certificate_device` is
/// the identifier in the TLS-verified certificate's role SAN, never anything
/// the device sent in its HELLO, and nothing else about the device, the
/// session or its credential is logged.
fn log_device_refusal(stage: &'static str, refusal: &'static str, certificate_device: &str) {
    // The role SAN is a bounded identifier the verifier already parsed, but
    // it is still certificate content: log it only when it is a UUID.
    let certificate_device = certificate_device
        .parse::<Uuid>()
        .map_or_else(|_| "not_a_uuid".to_owned(), |id| id.to_string());
    tracing::info!(
        phase = "device_refused",
        stage,
        refusal,
        certificate_device = %certificate_device,
        "device session refused"
    );
}

async fn send_socket(socket: &mut WebSocket, message: Message) -> bool {
    send_socket_outcome(socket, message).await.is_sent()
}

/// How many messages of a device that is not admitted yet are kept. None is
/// due before its welcome, and no released exit sends one, so a device that
/// sends more is taken to have left. Pings don't count.
pub(crate) const MOST_EARLY: usize = 4;

/// Wait until the device closes its socket, or sends more than [`MOST_EARLY`]
/// messages. What it sends before it is admitted is kept in `early`. The
/// socket is read all the time, so that its close is always seen.
async fn device_leaves(socket: &mut masque::DeviceSocket, early: &mut VecDeque<Message>) {
    loop {
        match socket.next().await {
            None | Some(Err(_) | Ok(Message::Close(_))) => return,
            Some(Ok(Message::Ping(payload))) => {
                if !send_device_socket(socket, Message::Pong(payload)).await {
                    return;
                }
            }
            Some(Ok(Message::Pong(_))) => {}
            Some(Ok(message)) => {
                if early.len() == MOST_EARLY {
                    tracing::debug!(phase = "too_many_early_messages", route = "local");
                    return;
                }
                early.push_back(message);
            }
        }
    }
}

async fn send_device_socket(socket: &mut masque::DeviceSocket, message: Message) -> bool {
    socket.send(message).await
}

async fn send_socket_until(
    socket: &mut WebSocket,
    message: Message,
    deadline: tokio::time::Instant,
) -> bool {
    send_socket_outcome_until(socket, message, deadline)
        .await
        .is_sent()
}

async fn send_socket_outcome(socket: &mut WebSocket, message: Message) -> ConsumerWriteOutcome {
    send_until(
        socket.send(message),
        tokio::time::Instant::now() + Duration::from_secs(5),
    )
    .await
}

async fn send_socket_outcome_until(
    socket: &mut WebSocket,
    message: Message,
    deadline: tokio::time::Instant,
) -> ConsumerWriteOutcome {
    send_until_or_expired(
        socket.send(message),
        tokio::time::Instant::now() + Duration::from_secs(5),
        deadline,
    )
    .await
}

/// Outcome of awaiting one actor stream write while the stream's closure
/// token, the consumer's absolute authorization deadline, and the peer
/// receive direction stay observable.
enum BoundedStreamWrite<T, P> {
    Completed(T),
    StreamClosed,
    Expired,
    /// The peer receive direction produced an event first.  The write is
    /// still outstanding: the caller retains a successful read and keeps
    /// waiting, or treats a receive failure as the typed first cause.
    PeerEvent(P),
}

/// Await one actor stream write without losing sight of the stream or of the
/// peer.  The actor fails waiters when it closes a stream, but a record parked
/// behind a pending device authorization is otherwise bounded by nothing the
/// handler observes.  Closure and the absolute deadline are checked first,
/// matching the handlers' read loops, so a ready or late response cannot
/// outlive the consumer's authorization; a completed write is returned before
/// a concurrent peer event so a known outcome is never discarded.  The write
/// is pinned by the caller so a peer read-ahead does not abandon it.  An
/// abandoned write has an unknown outcome; the caller classifies it exactly
/// as a failed actor reply.
async fn write_until_closed_or_expired<F, P>(
    write: std::pin::Pin<&mut F>,
    closed: &tokio_util::sync::CancellationToken,
    expires: &mut std::pin::Pin<&mut tokio::time::Sleep>,
    peer: P,
) -> BoundedStreamWrite<F::Output, P::Output>
where
    F: std::future::Future,
    P: std::future::Future,
{
    tokio::select! {
        biased;
        _ = closed.cancelled() => BoundedStreamWrite::StreamClosed,
        _ = expires.as_mut() => BoundedStreamWrite::Expired,
        result = write => BoundedStreamWrite::Completed(result),
        event = peer => BoundedStreamWrite::PeerEvent(event),
    }
}

fn peer_transport_diagnostic_outcome(error: &PeerRuntimeError) -> PeerTransportDiagnosticOutcome {
    match error {
        PeerRuntimeError::Transport(error) | PeerRuntimeError::NotReached(error) => match error {
            PeerTransportError::Timeout | PeerTransportError::Silent => {
                PeerTransportDiagnosticOutcome::TimedOut
            }
            PeerTransportError::GoAway => PeerTransportDiagnosticOutcome::GoAway,
            PeerTransportError::Cancelled => PeerTransportDiagnosticOutcome::Cancelled,
            PeerTransportError::H3(_) => PeerTransportDiagnosticOutcome::H3Error,
            PeerTransportError::Quic(_) => PeerTransportDiagnosticOutcome::QuicError,
            _ => PeerTransportDiagnosticOutcome::Other,
        },
        PeerRuntimeError::MembershipExpired => PeerTransportDiagnosticOutcome::TrustExpired,
        PeerRuntimeError::Closed => PeerTransportDiagnosticOutcome::Closed,
        PeerRuntimeError::Envelope(_)
        | PeerRuntimeError::Frame(_)
        | PeerRuntimeError::UnexpectedRecord(_) => PeerTransportDiagnosticOutcome::ProtocolError,
        _ => PeerTransportDiagnosticOutcome::Other,
    }
}

fn peer_consumer_diagnostic_outcome(
    error: &PeerRuntimeError,
) -> (
    PeerTransportDiagnosticOutcome,
    Option<PeerConsumerDiagnosticH3Code>,
) {
    let outcome = peer_transport_diagnostic_outcome(error);
    let h3_code = match error {
        PeerRuntimeError::Transport(PeerTransportError::H3(message)) => {
            Some(classify_h3_code(message))
        }
        _ => None,
    };
    (outcome, h3_code)
}

fn catalog_error(error: tunnel_catalog::CatalogError) -> Response {
    let _ = error;
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "AUTHORIZATION_UNAVAILABLE",
        "authorization catalog unavailable",
        "not_dispatched",
    )
}

/// The unary echo route's answer for an actor failure.  A unary echo held
/// across a rotation freeze past its bound, or refused because the hold was
/// full (task row M3-15), answers the same distinct body as a held stream
/// OPEN; every other failure keeps [`failure_outcome`].
/// The unary echo route's answer for a failure from this relay's own actor.
/// A `ROTATION_FREEZE` refusal is counted under route `echo`.
fn echo_failure_response(code: &'static str, execution: &'static str) -> Response {
    // Counted apart from the answer, which `scripts/m3-guard-deletion.py`
    // deletes by its exact text.
    if code == crate::actor::ROTATION_FREEZE_ECHO_CODE {
        crate::metrics::count_local_rotation_freeze("echo");
    }
    if code == crate::actor::ROTATION_FREEZE_ECHO_CODE {
        return rotation_freeze_response(crate::actor::ROTATION_FREEZE_RETRY_AFTER_MS);
    }
    // A capacity refusal before dispatch is retryable, and says when (task
    // row M6-C120): the device's session is untouched, only this request was
    // refused, so a consumer should back off and retry rather than treat the
    // device as gone.
    if code == "RESOURCE_EXHAUSTED" && execution == "not_dispatched" {
        return echo_capacity_response();
    }
    // A challenge read that found this relay no longer owns the device, or
    // an owner lease inside its safety margin (task row M6-C214): the answer
    // admission gives an owner that is not ready, retryable with its hint.
    if code == crate::actor::OWNER_UNAVAILABLE_CODE && execution == "not_dispatched" {
        return retryable_peer_failure_response(OWNER_NOT_READY_RETRY_AFTER_MS);
    }
    failure_outcome(code, execution)
}

/// The unary echo's answer when the owner's per-device capacity refused the
/// request before dispatch (task row M6-C120): `503 RESOURCE_EXHAUSTED`,
/// `not_dispatched`, retryable, with a bounded `Retry-After`.
fn echo_capacity_response() -> Response {
    let retry_after_ms = ECHO_CAPACITY_RETRY_AFTER_MS;
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: "RESOURCE_EXHAUSTED",
            execution: "not_dispatched",
            message: "reverse channel operation did not complete",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

fn failure_outcome(code: &'static str, execution: &'static str) -> Response {
    let status = if execution == "not_dispatched" && code == "FORBIDDEN" {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    error_response(
        status,
        code,
        "reverse channel operation did not complete",
        execution,
    )
}

fn peer_failure_response(error: PeerRuntimeError) -> Response {
    // M6-C147: the authoritative owner lookup found no live owner for the
    // device, which in a cluster is what "the device has no session" looks
    // like from an ingress.  Every caller of this mapper has already
    // authenticated the consumer, resolved the service and checked the grant
    // (the owner lookup is keyed by the grant's tenant), so the answer is the
    // single relay's for the same state: `503 DEVICE_OFFLINE`,
    // `not_dispatched`.  It tells an authorized caller nothing the echo route
    // does not, and an unauthorized one never reaches it.  Only this routing
    // failure is "offline"; a catalog failure or an owner record this relay
    // will not trust keeps its code below.
    if is_no_live_owner(&error) {
        return failure_outcome("DEVICE_OFFLINE", "not_dispatched");
    }
    // E1-34: `PEER_UNTRUSTED` covers three different failures, and the
    // response cannot say which.  The variant name only: the errors carry text.
    let untrusted_cause = match &error {
        PeerRuntimeError::PeerIdentityMismatch => Some("peer_identity_mismatch"),
        PeerRuntimeError::Membership(_) => Some("membership"),
        PeerRuntimeError::Routing(_) => Some("routing"),
        _ => None,
    };
    if let Some(cause) = untrusted_cause {
        tracing::debug!(phase = "peer_untrusted_refusal", cause);
    }
    let (status, code, execution) = match error {
        PeerRuntimeError::RemoteStatus(status) if status == StatusCode::UNAUTHORIZED => {
            (StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "not_dispatched")
        }
        PeerRuntimeError::RemoteStatus(status) if status == StatusCode::FORBIDDEN => {
            (StatusCode::FORBIDDEN, "FORBIDDEN", "not_dispatched")
        }
        PeerRuntimeError::PeerIdentityMismatch
        | PeerRuntimeError::Membership(_)
        | PeerRuntimeError::Routing(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PEER_UNTRUSTED",
            "not_dispatched",
        ),
        PeerRuntimeError::NotReached(_)
        | PeerRuntimeError::Transport(PeerTransportError::GoAway) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PEER_UNAVAILABLE",
            "not_dispatched",
        ),
        // Every site that raises transport capacity does so strictly before
        // anything is written to the owner: acquiring a connection permit,
        // acquiring a stream permit on an existing connection, and the dial
        // pool's destination bound.  The request cannot have reached the
        // owner, so this is `not_dispatched`, and reporting it as `unknown`
        // denied a consumer a retry it is entitled to make for a safe request.
        // It stays `PEER_UNAVAILABLE`: from the consumer's side this ingress
        // could not reach the owner at all.
        PeerRuntimeError::Transport(PeerTransportError::Capacity) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PEER_UNAVAILABLE",
            "not_dispatched",
        ),
        // This relay currently publishes no approved peer trust evidence, so
        // the dial was refused by its own verifier before a socket was opened
        // or a certificate examined: nothing reached any owner, which makes
        // this `not_dispatched` rather than the `unknown` the generic
        // transport arm below gives.  Reporting it as `unknown` denied a
        // consumer the retry it is entitled to make for a safe request, which
        // is what `verify-m3-mcp-isolation` saw a request issued just after a
        // membership re-sign receive (M7-C83).  The condition is this relay's
        // own transient state and its membership coordinator republishes on a
        // bounded schedule, so the answer carries the retry hint too.
        PeerRuntimeError::Transport(PeerTransportError::PinsUnavailable) => {
            return peer_trust_unavailable_response();
        }
        PeerRuntimeError::OwnerNotReady { retry_after_ms } => {
            return retryable_peer_failure_response(retry_after_ms);
        }
        PeerRuntimeError::PeerAbsent { retry_after_ms } => {
            return peer_absent_response(retry_after_ms);
        }
        PeerRuntimeError::RotationFreeze { retry_after_ms } => {
            return rotation_freeze_response(retry_after_ms);
        }
        PeerRuntimeError::Capacity { retry_after_ms } => {
            return stream_limit_response(retry_after_ms);
        }
        PeerRuntimeError::OwnerChanged { retry_after_ms } => {
            return owner_changed_response(retry_after_ms);
        }
        PeerRuntimeError::RemoteStatus(_)
        | PeerRuntimeError::Transport(_)
        | PeerRuntimeError::Envelope(_)
        | PeerRuntimeError::Frame(_)
        | PeerRuntimeError::InvalidEndpoint(_)
        | PeerRuntimeError::InvalidRoute(_)
        | PeerRuntimeError::UnexpectedRecord(_)
        | PeerRuntimeError::MembershipExpired
        | PeerRuntimeError::Closed => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PEER_UNAVAILABLE",
            "unknown",
        ),
    };
    let mut response = error_response(status, code, "owner forwarding did not complete", execution);
    // This mapper is used only by consumer echo, stream and HTTP forwarding.
    // The peer gives us a status, not its credential verdict: challenge a
    // 401 without inventing an error, and never call an opaque 403 a scope
    // failure (it can be an envelope or grant-policy refusal).
    if status == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}

/// The consumer answer for a refusal from this relay's own actor, as the
/// device's owner.  `route` is the fixed metrics label of the public route;
/// a `ROTATION_FREEZE` refusal is counted under it (M6-C24's
/// `consumer_refusals_total`, stage `rotation_freeze`).
fn local_consumer_admission_response(route: &'static str, error: RelayError) -> Response {
    // Counted apart from the answer, which `scripts/m3-guard-deletion.py`
    // deletes by its exact text.
    if matches!(error, RelayError::RotationFreeze) {
        crate::metrics::count_local_rotation_freeze(route);
    }
    match error {
        RelayError::OwnerNotReady => {
            retryable_peer_failure_response(OWNER_NOT_READY_RETRY_AFTER_MS)
        }
        RelayError::RotationFreeze => {
            rotation_freeze_response(crate::actor::ROTATION_FREEZE_RETRY_AFTER_MS)
        }
        RelayError::StreamLimit => stream_limit_response(STREAM_LIMIT_RETRY_AFTER_MS),
        RelayError::Forbidden => error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "echo stream is not authorized",
            "not_dispatched",
        ),
        RelayError::NotFound => error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "device or service was not found",
            "not_dispatched",
        ),
        // M6-C144: the same answer as the echo route's for the same state.
        // Only reached after the route authorized the consumer for this
        // service, so it reveals nothing a grant does not already show.
        RelayError::DeviceOffline => failure_outcome("DEVICE_OFFLINE", "not_dispatched"),
        _ => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "REVERSE_CHANNEL_UNAVAILABLE",
            "reverse channel operation did not complete",
            "unknown",
        ),
    }
}

/// How long a consumer should wait before retrying a request refused because
/// this relay publishes no approved peer trust evidence.
///
/// The membership coordinator republishes the pin set on its own bounded
/// refresh tick, which the cluster configuration caps at five seconds, so this
/// is that cap rather than the much shorter owner-readiness hint: a consumer
/// that retried in 250 ms would simply be refused again.
const PEER_TRUST_UNAVAILABLE_RETRY_AFTER_MS: u64 = 5_000;

/// The typed answer for a dial refused before it left this relay because no
/// approved peer trust evidence is currently published.
///
/// Distinct from [`retryable_peer_failure_response`] in its hint and its
/// message only: both are `PEER_UNAVAILABLE` / `not_dispatched` / retryable,
/// because in both cases nothing reached the owner and the condition clears
/// on its own.
fn peer_trust_unavailable_response() -> Response {
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: "PEER_UNAVAILABLE",
            execution: "not_dispatched",
            message: "no approved peer trust evidence is published; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(PEER_TRUST_UNAVAILABLE_RETRY_AFTER_MS),
        }),
    )
        .into_response();
    let retry_after_seconds = PEER_TRUST_UNAVAILABLE_RETRY_AFTER_MS.div_ceil(1_000);
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The answer for a request whose owner relay is excused as absent (task row
/// E1-14).  Nothing was dialled: `PEER_UNAVAILABLE` / `not_dispatched` /
/// retryable.  The hint is one route refresh interval; by then either the
/// relay has returned and been probed, or its lease is closer to letting the
/// device establish a fresh owner.
fn peer_absent_response(retry_after_ms: u64) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, crate::peer_runtime::ABSENT_PEER_RETRY_AFTER_MS);
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: "PEER_UNAVAILABLE",
            execution: "not_dispatched",
            message: "the device's owner relay is not running; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.div_ceil(1_000);
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

fn retryable_peer_failure_response(retry_after_ms: u64) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, OWNER_NOT_READY_RETRY_AFTER_MS.max(1));
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: "PEER_UNAVAILABLE",
            execution: "not_dispatched",
            message: "selected owner is not ready; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The answer for a request the selected peer refused because it no longer
/// holds the owner token this relay resolved (task row M7-C110).  Nothing was
/// dispatched and this relay has dropped its cached route, so a consumer
/// retry performs a fresh authoritative owner lookup (docs/cluster.md: the
/// relay never reselects an owner itself).  `OWNER_CHANGED` exists only as
/// the internal peer admission marker; consumers never receive it.  The
/// public answer keeps the consumer vocabulary's retryable
/// `PEER_UNAVAILABLE` / `not_dispatched`, as for an owner that is not ready.
/// Only the ingress fault record names `owner_changed`; the owner records
/// its refusal as `membership`.
fn owner_changed_response(retry_after_ms: u64) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, OWNER_NOT_READY_RETRY_AFTER_MS.max(1));
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: "PEER_UNAVAILABLE",
            execution: "not_dispatched",
            message: "the device's owner relay changed; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The consumer code for a request refused because the device's scheduled
/// data-rotation freeze outlasted the owner's bounded admission hold, or the
/// hold was full (task row M3-15).
pub(crate) const ROTATION_FREEZE_CODE: &str = "ROTATION_FREEZE";

/// The answer for a request the owner held across a scheduled data-rotation
/// freeze past its bound (task row M3-15).
///
/// Deliberately **not** [`retryable_peer_failure_response`]: that body is the
/// relay's answer to every owner-not-ready fault state (no active carrier, an
/// unfenced owner, an unknown owner write), during which a consumer cannot
/// know what an earlier request is doing.  This one is the scheduled case,
/// with its own code, so a consumer or gateway can retry it and only it.  Its
/// retry hint and `Retry-After` are derived the same way from the same
/// owner-not-ready hint.
fn rotation_freeze_response(retry_after_ms: u64) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, OWNER_NOT_READY_RETRY_AFTER_MS.max(1));
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            code: ROTATION_FREEZE_CODE,
            execution: "not_dispatched",
            message: "device data rotation is in progress; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The typed consumer admission refusal, used for both the relay-global and
/// the per-owner bound.  Both are capacity, both are `not_dispatched`, and both
/// clear as soon as an in-flight operation completes, so the existing closed
/// refusal vocabulary already covers them: reusing `ADMISSION_LIMIT` with the
/// bounded retry hint keeps one typed outcome instead of inventing a second
/// code for the same condition.
fn admission_limit_response(retry_after_ms: u64) -> Response {
    admission_limit_message(retry_after_ms, "request capacity exhausted")
}

/// [`admission_limit_response`] with a message that says which limit it was.
fn admission_limit_message(retry_after_ms: u64, message: &'static str) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, MAX_ADMISSION_LIMIT_RETRY_AFTER_MS);
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(ErrorBody {
            code: "ADMISSION_LIMIT",
            execution: "not_dispatched",
            message,
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

fn stream_limit_response(retry_after_ms: u64) -> Response {
    let retry_after_ms = retry_after_ms.clamp(1, STREAM_LIMIT_RETRY_AFTER_MS.max(1));
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(ErrorBody {
            code: "STREAM_LIMIT",
            execution: "not_dispatched",
            message: "selected owner stream capacity is exhausted; retry after the bounded hint",
            retryable: Some(true),
            retry_after_ms: Some(retry_after_ms),
        }),
    )
        .into_response();
    let retry_after_seconds = retry_after_ms.saturating_add(999) / 1_000;
    if let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    execution: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retryable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_ms: Option<u64>,
}

/// The single public mapping of a shared service-resolution outcome.  Every
/// consumer route that names a service reports the same code for the same
/// decision, so a duplicate label is `409 SERVICE_AMBIGUOUS` on the echo route
/// and on the stream upgrade alike.
fn service_resolution_response(error: ServiceResolutionError) -> Response {
    match error {
        ServiceResolutionError::NotFound => error_response(
            StatusCode::NOT_FOUND,
            "SERVICE_NOT_FOUND",
            "not found",
            "not_dispatched",
        ),
        ServiceResolutionError::Ambiguous => error_response(
            StatusCode::CONFLICT,
            "SERVICE_AMBIGUOUS",
            "service label matches more than one active service",
            "not_dispatched",
        ),
    }
}

/// A known public path reached with a method it does not serve.  The relay
/// performs no automatic reselection on any method, so a GET, HEAD or OPTIONS
/// shaped request at the POST-only echo route ends here with a typed
/// `not_dispatched` outcome before authentication, owner selection or any
/// body read.
async fn method_not_allowed() -> Response {
    error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "METHOD_NOT_ALLOWED",
        "method is not served on this route",
        "not_dispatched",
    )
}

fn error_response(
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    execution: &'static str,
) -> Response {
    (
        status,
        Json(ErrorBody {
            code,
            execution,
            message,
            retryable: None,
            retry_after_ms: None,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    /// M6-C210: a local echo stream whose OPEN the connector refused `GOAWAY`
    /// during a rotation freeze closes 1013 (Try Again Later) with reason
    /// `ROTATION_FREEZE`; every other end keeps the codeless close.
    #[test]
    fn m6c210_an_echo_stream_refused_by_a_rotation_freeze_closes_try_again_later() {
        match super::consumer_stream_close(Some(crate::actor::ROTATION_FREEZE_ECHO_CODE), None) {
            Message::Close(Some(frame)) => {
                assert_eq!(frame.code, 1013);
                assert_eq!(frame.code, super::ROTATION_FREEZE_STREAM_CLOSE_CODE);
                assert_eq!(frame.reason.as_str(), "ROTATION_FREEZE");
            }
            other => panic!("unexpected close {other:?}"),
        }
        assert!(matches!(
            super::consumer_stream_close(None, None),
            Message::Close(None)
        ));
    }

    /// M6-C213: the owner's peer `Close` record for a refused OPEN carries
    /// the local close exactly, and the ingress accepts only such a record:
    /// a mismatched code, an unknown reason, a short or empty body (the
    /// pre-M6-C213 codeless record) keeps the codeless close.
    #[test]
    fn m6c213_the_forwarded_refusal_close_is_exact() {
        for refusal in ["ROTATION_FREEZE", "RESOURCE_EXHAUSTED", "DEVICE_REJECTED"] {
            let body = super::open_refusal_close_record(Some(refusal)).expect("a refusal close");
            let frame = super::forwarded_refusal_close(&body).expect("accepted");
            assert_eq!(
                Some((frame.code, frame.reason.as_str())),
                super::open_refusal_close(Some(refusal)),
                "{refusal}"
            );
        }
        assert_eq!(super::open_refusal_close_record(None), None);
        let mut wrong_code = 1000u16.to_be_bytes().to_vec();
        wrong_code.extend_from_slice(b"DEVICE_REJECTED");
        for body in [
            wrong_code,
            [1011u16.to_be_bytes().as_slice(), b"AUTHORIZATION_REVOKED"].concat(),
            vec![0x03],
            Vec::new(),
        ] {
            assert!(super::forwarded_refusal_close(&body).is_none(), "{body:?}");
        }
    }

    /// M6-C214: a unary echo refused because this relay lost the device's
    /// ownership (or its owner lease entered the safety margin) is answered
    /// as admission answers an owner that is not ready: `503
    /// PEER_UNAVAILABLE`, `not_dispatched`, retryable, with its hint.
    #[tokio::test]
    async fn m6c214_an_unavailable_owner_is_503_peer_unavailable_retryable() {
        let response =
            super::echo_failure_response(crate::actor::OWNER_UNAVAILABLE_CODE, "not_dispatched");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().get(header::RETRY_AFTER).is_some());
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body["code"], "PEER_UNAVAILABLE");
        assert_eq!(body["execution"], "not_dispatched");
        assert_eq!(body["retryable"], true);
        assert!(body["retry_after_ms"].as_u64().is_some_and(|ms| ms > 0));
    }

    /// M6-C215: a refusal outside a freeze closes with its own code: 1013
    /// `RESOURCE_EXHAUSTED` for capacity, 1011 `DEVICE_REJECTED` otherwise;
    /// no refusal (or an unknown one) keeps the codeless close.
    #[test]
    fn m6c215_an_echo_stream_refused_outside_a_freeze_closes_with_its_code() {
        for (refusal, code) in [("RESOURCE_EXHAUSTED", 1013), ("DEVICE_REJECTED", 1011)] {
            match super::consumer_stream_close(Some(refusal), None) {
                Message::Close(Some(frame)) => {
                    assert_eq!(frame.code, code, "{refusal}");
                    assert_eq!(frame.reason.as_str(), refusal);
                }
                other => panic!("unexpected close {other:?}"),
            }
        }
        for other in [None, Some("AUTHORIZATION_REVOKED")] {
            assert!(
                matches!(
                    super::consumer_stream_close(other, None),
                    Message::Close(None)
                ),
                "{other:?}"
            );
        }
    }

    /// M4-47: an admitted response DATA overload is a typed terminal cause,
    /// not an OPEN refusal.  The local echo adapter maps it to the same
    /// retryable 1013 close while the ordinary terminal remains codeless.
    #[test]
    fn m4c47_admitted_echo_queue_exhaustion_closes_resource_exhausted() {
        match super::consumer_stream_close(
            None,
            Some(crate::runtime::StreamTerminalCause::QueueExhausted),
        ) {
            Message::Close(Some(frame)) => {
                assert_eq!(frame.code, 1013);
                assert_eq!(frame.reason.as_str(), "RESOURCE_EXHAUSTED");
            }
            other => panic!("unexpected close {other:?}"),
        }
        assert!(matches!(
            super::consumer_stream_close(None, None),
            Message::Close(None)
        ));
    }

    /// M4-47: the one-hop echo owner reuses the existing typed peer Close
    /// record.  Pre-admission refusal remains a separate input to the helper,
    /// so an ambiguous admitted terminal is never turned into a
    /// `not_dispatched` HTTP outcome.
    #[test]
    fn m4c47_forwarded_echo_queue_exhaustion_uses_the_existing_close_record() {
        let body = super::owner_consumer_close_record(
            None,
            Some(crate::runtime::StreamTerminalCause::QueueExhausted),
        )
        .expect("queue exhaustion is coded");
        let frame = super::forwarded_refusal_close(&body).expect("one-hop close is typed");
        assert_eq!(frame.code, 1013);
        assert_eq!(frame.reason.as_str(), "RESOURCE_EXHAUSTED");
        assert!(super::owner_consumer_close_record(None, None).is_none());
        assert_eq!(
            super::owner_consumer_close_record(
                Some("RESOURCE_EXHAUSTED"),
                Some(crate::runtime::StreamTerminalCause::QueueExhausted),
            ),
            super::open_refusal_close_record(Some("RESOURCE_EXHAUSTED")),
        );
    }

    /// M6-C211: a unary echo whose challenge read failed is answered as
    /// admission answers a catalog outage, `503 AUTHORIZATION_UNAVAILABLE`,
    /// `not_dispatched`.
    #[tokio::test]
    async fn m6c211_an_unavailable_authorization_is_503_not_dispatched() {
        let response = echo_failure_response("AUTHORIZATION_UNAVAILABLE", "not_dispatched");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body["code"], "AUTHORIZATION_UNAVAILABLE");
        assert_eq!(body["execution"], "not_dispatched");
    }

    /// M6-C120: an echo refused by the owner's per-device capacity before
    /// dispatch is answered as retryable with a bounded `Retry-After`, so a
    /// flooding consumer backs off instead of seeing the device as gone.
    #[tokio::test]
    async fn m6c120_echo_capacity_refusal_is_retryable_with_retry_after() {
        let response = echo_failure_response("RESOURCE_EXHAUSTED", "not_dispatched");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("body reads");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body["code"], "RESOURCE_EXHAUSTED");
        assert_eq!(body["execution"], "not_dispatched");
        assert_eq!(body["retryable"], true);
        assert_eq!(body["retry_after_ms"], super::ECHO_CAPACITY_RETRY_AFTER_MS);
        // An outcome that may have executed is never given a retry hint.
        let unknown = echo_failure_response("RESOURCE_EXHAUSTED", "unknown");
        assert!(unknown.headers().get(header::RETRY_AFTER).is_none());
    }

    // M6-C68: the device control idle deadline.  Only an inbound frame moves
    // it, it never moves backwards, and a live device's Pong -- due every
    // Ping interval -- keeps it ahead of the next Ping with room for two
    // missed ones.
    #[test]
    fn control_liveness_deadline_follows_only_the_latest_inbound_frame() {
        use super::{ControlLiveness, DEVICE_CONTROL_IDLE_TIMEOUT, DEVICE_CONTROL_PING_INTERVAL};
        let admitted = tokio::time::Instant::now();
        let mut liveness = ControlLiveness::new(admitted);
        assert_eq!(liveness.deadline(), admitted + DEVICE_CONTROL_IDLE_TIMEOUT);
        let pong = admitted + DEVICE_CONTROL_PING_INTERVAL;
        liveness.observe_inbound(pong);
        assert_eq!(liveness.deadline(), pong + DEVICE_CONTROL_IDLE_TIMEOUT);
        liveness.observe_inbound(admitted);
        assert_eq!(
            liveness.deadline(),
            pong + DEVICE_CONTROL_IDLE_TIMEOUT,
            "an older observation must not pull the deadline back"
        );
        assert!(liveness.deadline() >= pong + DEVICE_CONTROL_PING_INTERVAL * 3);
    }

    #[tokio::test(start_paused = true)]
    async fn forwarded_control_pings_then_expires_a_silent_device() {
        use super::{
            ControlLiveness, DeviceControlEvent, control_ping_ticker, next_device_control_event,
        };
        let admitted = tokio::time::Instant::now();
        let mut liveness = ControlLiveness::new(admitted);
        let mut pings = control_ping_ticker();
        let mut socket = futures_util::stream::pending::<Result<Message, ()>>();
        // The first arms the device's own deadline, so it comes early.
        for interval in 0..=2 {
            assert!(matches!(
                next_device_control_event(
                    &mut socket,
                    &mut liveness,
                    &mut pings,
                    std::future::pending::<()>(),
                    std::future::pending::<()>(),
                )
                .await,
                DeviceControlEvent::Ping,
            ));
            let due = admitted + super::FIRST_PING + super::DEVICE_CONTROL_PING_INTERVAL * interval;
            let now = tokio::time::Instant::now();
            #[cfg(feature = "pings-together")]
            if interval > 0 {
                // Rounded deadlines can fall between Tokio's millisecond ticks.
                assert!(now > due - super::pings_together::ROUND);
                assert!(now <= due + std::time::Duration::from_millis(1));
                continue;
            }
            assert_eq!(now, due);
        }
        assert!(matches!(
            next_device_control_event(
                &mut socket,
                &mut liveness,
                &mut pings,
                std::future::pending::<()>(),
                std::future::pending::<()>(),
            )
            .await,
            DeviceControlEvent::IdleTimeout,
        ));
        assert_eq!(
            tokio::time::Instant::now(),
            admitted + super::DEVICE_CONTROL_IDLE_TIMEOUT,
        );
    }

    #[cfg(not(feature = "pings-together"))]
    #[tokio::test(start_paused = true)]
    async fn default_ping_timers_keep_individual_deadlines_and_delay_late_ticks() {
        use super::{
            DEVICE_CONTROL_PING_INTERVAL as PERIOD, control_ping_ticker, data_keepalive_ticker,
            ping_sent,
        };
        use tokio::time::{Duration, Instant, advance};

        let due = Instant::now() + PERIOD;
        let mut first = data_keepalive_ticker();
        let gap = Duration::from_millis(7);
        advance(gap).await;
        let mut second = data_keepalive_ticker();
        assert_eq!(first.tick().await, due);
        assert_eq!(second.tick().await, due + gap);
        advance(PERIOD * 3).await;
        let resumed = Instant::now();
        assert_eq!(first.tick().await, due + PERIOD);
        assert_eq!(first.tick().await, resumed + PERIOD);

        // The feature-off Delay interval still schedules from the late poll,
        // even when the write finishes just as the aligned turn would fire.
        let admitted = Instant::now();
        let mut control = control_ping_ticker();
        advance(Duration::from_millis(5_900)).await;
        assert_eq!(control.tick().await, admitted + super::FIRST_PING);
        advance(Duration::from_millis(5_100)).await;
        ping_sent(&mut control);
        assert_eq!(
            control.tick().await,
            admitted + Duration::from_millis(15_900)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn forwarded_control_owner_output_cannot_hide_a_dead_device() {
        use super::{
            ControlLiveness, DeviceControlEvent, control_ping_ticker, next_device_control_event,
        };
        let admitted = tokio::time::Instant::now();
        let mut liveness = ControlLiveness::new(admitted);
        let mut pings = control_ping_ticker();
        let mut socket = futures_util::stream::pending::<Result<Message, ()>>();
        assert!(matches!(
            next_device_control_event(
                &mut socket,
                &mut liveness,
                &mut pings,
                std::future::pending::<()>(),
                std::future::ready(()),
            )
            .await,
            DeviceControlEvent::Outbound(()),
        ));
        tokio::time::advance(super::DEVICE_CONTROL_IDLE_TIMEOUT).await;
        // Both a pending Ping and another owner record are ready. Neither
        // may starve expiry or reset it without an inbound device frame.
        assert!(matches!(
            next_device_control_event(
                &mut socket,
                &mut liveness,
                &mut pings,
                std::future::pending::<()>(),
                std::future::ready(()),
            )
            .await,
            DeviceControlEvent::IdleTimeout,
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn forwarded_control_buffered_pong_wins_a_simultaneous_deadline() {
        use super::{
            ControlLiveness, DeviceControlEvent, control_ping_ticker, next_device_control_event,
        };
        let admitted = tokio::time::Instant::now();
        let mut liveness = ControlLiveness::new(admitted);
        let mut pings = control_ping_ticker();
        let mut socket =
            futures_util::stream::iter([Ok::<_, ()>(Message::Pong(Default::default()))]);
        tokio::time::advance(super::DEVICE_CONTROL_IDLE_TIMEOUT).await;
        assert!(matches!(
            next_device_control_event(
                &mut socket,
                &mut liveness,
                &mut pings,
                std::future::pending::<()>(),
                std::future::ready(()),
            )
            .await,
            DeviceControlEvent::Device(Some(Ok(Message::Pong(_)))),
        ));
        assert_eq!(
            liveness.deadline(),
            tokio::time::Instant::now() + super::DEVICE_CONTROL_IDLE_TIMEOUT,
        );
    }

    #[tokio::test(start_paused = true)]
    async fn peer_control_heartbeats_keep_the_configured_inbound_deadline() {
        use super::{PeerControlEvent, next_peer_control_event, peer_control_ping_ticker};
        // Exercise both validated configuration endpoints. In particular,
        // integer-second division must not turn the one-second bound into a
        // zero-period ticker, and emitted heartbeats cannot defer expiry.
        for seconds in [1, 60] {
            let idle = std::time::Duration::from_secs(seconds);
            let admitted = tokio::time::Instant::now();
            let deadline = admitted + idle;
            let mut pings = peer_control_ping_ticker(idle);
            let mut ping_count = 0;
            loop {
                let event = next_peer_control_event(
                    std::future::pending::<()>(),
                    std::future::pending::<()>(),
                    std::future::pending::<()>(),
                    &mut pings,
                    (deadline, false),
                )
                .await;
                match event {
                    PeerControlEvent::Ping => {
                        ping_count += 1;
                        assert!(tokio::time::Instant::now() < deadline);
                        assert!(ping_count <= 6, "heartbeats must not postpone expiry");
                    }
                    PeerControlEvent::IdleTimeout => break,
                    _ => panic!("neither pending stream can produce an event"),
                }
            }
            assert!(ping_count >= 2, "multiple heartbeats precede idle expiry");
            assert_eq!(tokio::time::Instant::now(), deadline);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn peer_control_busy_owner_cannot_starve_heartbeat_or_expiry() {
        use super::{PeerControlEvent, next_peer_control_event, peer_control_ping_ticker};
        let idle = std::time::Duration::from_secs(60);
        let deadline = tokio::time::Instant::now() + idle;
        let mut pings = peer_control_ping_ticker(idle);
        assert!(matches!(
            next_peer_control_event(
                std::future::pending::<()>(),
                std::future::pending::<()>(),
                std::future::ready(()),
                &mut pings,
                (deadline, false),
            )
            .await,
            PeerControlEvent::Outbound(()),
        ));
        tokio::time::advance(super::DEVICE_CONTROL_PING_INTERVAL).await;
        assert!(matches!(
            next_peer_control_event(
                std::future::pending::<()>(),
                std::future::pending::<()>(),
                std::future::ready(()),
                &mut pings,
                (deadline, false),
            )
            .await,
            PeerControlEvent::Ping,
        ));
        tokio::time::advance(idle - super::DEVICE_CONTROL_PING_INTERVAL).await;
        assert!(matches!(
            next_peer_control_event(
                std::future::pending::<()>(),
                std::future::pending::<()>(),
                std::future::ready(()),
                &mut pings,
                (deadline, false),
            )
            .await,
            PeerControlEvent::IdleTimeout,
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn peer_control_buffered_inbound_wins_a_simultaneous_deadline() {
        use super::{PeerControlEvent, next_peer_control_event, peer_control_ping_ticker};
        let idle = std::time::Duration::from_secs(60);
        let deadline = tokio::time::Instant::now() + idle;
        let mut pings = peer_control_ping_ticker(idle);
        tokio::time::advance(idle).await;
        assert!(matches!(
            next_peer_control_event(
                std::future::ready("buffered inbound"),
                std::future::pending::<()>(),
                std::future::ready(()),
                &mut pings,
                (deadline, false),
            )
            .await,
            PeerControlEvent::Inbound("buffered inbound"),
        ));
    }

    /// The device's place is wanted, its path is gone, and the owner has
    /// something to send at every turn.
    #[tokio::test(start_paused = true)]
    async fn output_that_never_ends_cannot_hide_a_question_or_its_deadline() {
        use super::{
            ControlLiveness, DeviceControlEvent, PeerControlEvent, control_ping_ticker,
            next_device_control_event, next_peer_control_event,
        };
        let check = crate::silence::SilenceCheck::default();
        let asked_at = tokio::time::Instant::now();
        let mut liveness = ControlLiveness::new(asked_at);
        let mut pings = control_ping_ticker();
        let mut socket = futures_util::stream::pending::<Result<Message, ()>>();
        check.ask();
        let mut probes = 0;
        loop {
            match next_device_control_event(
                &mut socket,
                &mut liveness,
                &mut pings,
                check.asked(),
                std::future::ready(()),
            )
            .await
            {
                DeviceControlEvent::Ping => probes += 1,
                // Each write takes a little while.
                DeviceControlEvent::Outbound(()) => {
                    assert!(probes > 0, "the question goes before the queue");
                    tokio::time::advance(std::time::Duration::from_millis(10)).await;
                }
                DeviceControlEvent::IdleTimeout => break,
                DeviceControlEvent::Device(_) => panic!("the device sends nothing"),
            }
        }
        assert_eq!(asked_at.elapsed(), crate::silence::ANSWER_WITHIN);

        let now = tokio::time::Instant::now();
        let later = now + crate::silence::ANSWER_WITHIN;
        for (deadline, owes_ping, expected) in [
            (later, false, "asked"),
            (later, true, "ping"),
            // Questions that keep coming do not keep a device alive.
            (now, true, "gone"),
        ] {
            check.ask();
            let event = next_peer_control_event(
                std::future::pending::<()>(),
                check.asked(),
                std::future::ready(()),
                &mut pings,
                (deadline, owes_ping),
            );
            let got = match event.await {
                PeerControlEvent::Asked => "asked",
                PeerControlEvent::Ping => "ping",
                PeerControlEvent::IdleTimeout => "gone",
                PeerControlEvent::Inbound(()) | PeerControlEvent::Outbound(()) => "other",
            };
            assert_eq!(got, expected);
        }
    }

    /// The question comes while an ordinary message is written. That message
    /// asks the device for nothing, so a live one would be taken for gone.
    #[tokio::test(start_paused = true)]
    async fn a_question_during_a_write_is_still_put_to_the_device() {
        use super::{
            ControlLiveness, DeviceControlEvent, control_ping_ticker, next_device_control_event,
            write_while_alive,
        };
        let second = std::time::Duration::from_secs(1);
        let check = crate::silence::SilenceCheck::default();
        let mut liveness = ControlLiveness::new(tokio::time::Instant::now());
        let mut pings = control_ping_ticker();
        // Just after the ordinary Ping, so that the next one is far away.
        pings.tick().await;
        let ask = async {
            tokio::time::sleep(second).await;
            check.ask();
        };
        let write = write_while_alive(tokio::time::sleep(second * 2), &mut liveness, &check);
        assert_eq!(tokio::join!(write, ask).0, Some(()));

        let mut socket = futures_util::stream::pending::<Result<Message, ()>>();
        let mut turn = async |liveness: &mut ControlLiveness| {
            next_device_control_event(
                &mut socket,
                liveness,
                &mut pings,
                check.asked(),
                std::future::pending::<()>(),
            )
            .await
        };
        let written = tokio::time::Instant::now();
        assert!(matches!(
            turn(&mut liveness).await,
            DeviceControlEvent::Ping
        ));
        assert_eq!(written.elapsed(), std::time::Duration::ZERO);
        // It has its full time to answer from then on.
        let end = turn(&mut liveness).await;
        assert!(matches!(end, DeviceControlEvent::IdleTimeout));
        assert_eq!(written.elapsed(), crate::silence::ANSWER_WITHIN);
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_that_waits_ends_with_the_device_and_sooner_when_asked() {
        use super::{ControlLiveness, write_while_alive};
        use futures_util::FutureExt;
        let check = crate::silence::SilenceCheck::default();
        let began = tokio::time::Instant::now();
        let mut liveness = ControlLiveness::new(began);
        let write = write_while_alive(std::future::pending::<()>(), &mut liveness, &check);
        assert_eq!(write.await, None);
        assert_eq!(began.elapsed(), super::DEVICE_CONTROL_IDLE_TIMEOUT);

        let began = tokio::time::Instant::now();
        let mut liveness = ControlLiveness::new(began);
        let ask = async {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            check.ask();
        };
        let write = write_while_alive(std::future::pending::<()>(), &mut liveness, &check);
        assert_eq!(tokio::join!(write, ask).0, None);
        assert_eq!(
            began.elapsed(),
            std::time::Duration::from_secs(2) + crate::silence::ANSWER_WITHIN
        );
        assert_eq!(
            write_while_alive(std::future::ready(7), &mut liveness, &check).await,
            Some(7),
            "a write that is done wins"
        );
        // A stream of new questions cannot keep a blocked write alive.
        check.ask();
        let blocked = std::future::pending::<()>();
        assert_eq!(
            write_while_alive(blocked, &mut liveness, &check).await,
            None
        );
        assert!(
            check.asked().now_or_never().is_some(),
            "the expired write consumed a new question"
        );
    }

    use super::{
        BarrierCore, BarrierEvent, BarrierPhase, ConsumerUpgradeBarrier, ControlAttachBarrier,
        PeerAdmissionBarrier, PeerAdmissionBarrierError, PeerAdmissionScope, PeerEchoLookahead,
        PeerEchoLookaheadFull, PeerEchoSignal, PeerEchoTermination, ROTATION_FREEZE_CODE,
        RemoteConsumerEnd, RemoteConsumerPhase, RemoteConsumerRefused, RemoteConsumerStep,
        RemoteConsumerTurn, control_refusal_close, echo_failure_response, forwarded_bearer_token,
        forwarded_control_refusal_status, is_no_live_owner, local_consumer_admission_response,
        method_not_allowed, owner_busy_close, peer_consumer_diagnostic_outcome,
        peer_failure_response, remote_control_refusal_close, service_resolution_response,
        stream_limit_response,
    };
    use crate::runtime::StreamTerminalCause;
    use crate::{
        actor::RelayError,
        peer_runtime::PeerRuntimeError,
        routing::{OwnerRoutingError, OwnerScope, ServiceResolutionError},
    };
    use axum::{
        extract::ws::Message,
        http::{HeaderMap, HeaderValue, StatusCode, header},
    };
    use std::sync::{Arc, atomic::Ordering};
    use tunnel_catalog::CatalogError;
    use tunnel_protocol::{CONTROL_OWNER_BUSY_CLOSE_CODE, CONTROL_OWNER_BUSY_CLOSE_REASON};
    use uuid::Uuid;

    /// LOSS-08: however many exits hold all the calls that they can get, one
    /// with nothing open gets a call through.
    #[tokio::test]
    async fn exits_full_of_calls_leave_room_for_the_others() {
        let limits = crate::RelayLimits::default();
        let device = |id: u128| OwnerScope::new(Uuid::from_u128(1), Uuid::from_u128(id));
        // How many calls each of `exits` gets, and how many a last one after.
        let run = async |exits: u128| {
            let relay = Arc::new(tokio::sync::Semaphore::new(limits.max_pending_operations));
            let scoped = super::ScopedAdmission::for_limits(&limits, Arc::clone(&relay));
            let mut held = Vec::new();
            let mut call = async |exit| {
                let permit = Arc::clone(&relay).try_acquire_owned().ok()?;
                let slot = scoped.try_acquire(device(exit), Uuid::nil()).await?;
                held.push((permit, slot));
                Some(())
            };
            let mut got = vec![0; usize::try_from(exits).unwrap()];
            for _ in 0..limits.max_pending_operations {
                for (exit, got) in (0..exits).zip(&mut got) {
                    *got += usize::from(call(exit).await.is_some());
                }
            }
            let mut last = 0;
            while call(1_000).await.is_some() {
                last += 1;
            }
            (got, last)
        };
        let (one, last) = run(1).await;
        assert_eq!(one, [64], "one busy exit has its limit");
        assert!(last >= 50, "{last}");
        let (two, last) = run(2).await;
        assert!(two.iter().all(|got| (58..=61).contains(got)), "{two:?}");
        assert!(last >= 5, "{last}");
        for exits in [4, 16, 60] {
            let (_, last) = run(exits).await;
            assert!(last >= 1, "{exits} full exits leave {last}");
        }
        // Nothing is kept back from exits that have no call yet.
        let (many, _) = run(200).await;
        assert_eq!(many.iter().sum::<usize>(), limits.max_pending_operations);
    }

    #[tokio::test]
    async fn consumer_upgrade_barrier_is_one_shot_and_bounded() {
        let barrier = ConsumerUpgradeBarrier::default();
        assert!(barrier.arm());
        assert!(!barrier.arm());

        let waiter = tokio::spawn({
            let barrier = barrier.clone();
            async move {
                barrier
                    .wait_before_upgrade(std::time::Duration::from_secs(1))
                    .await;
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), barrier.wait_reached())
            .await
            .expect("barrier should be reached");
        assert_eq!(barrier.hit_count(), 1);
        assert!(barrier.is_held());
        assert!(!barrier.arm());
        barrier.release();
        assert!(!barrier.is_held());
        waiter.await.expect("bounded barrier waiter");
        assert!(!barrier.arm());
    }

    #[tokio::test]
    async fn control_attach_barrier_is_one_shot_and_bounded() {
        let barrier = ControlAttachBarrier::default();
        assert!(barrier.arm());
        assert!(!barrier.arm());

        let waiter = tokio::spawn({
            let barrier = barrier.clone();
            async move {
                barrier
                    .wait_before_control_attach(std::time::Duration::from_secs(1))
                    .await;
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), barrier.wait_reached())
            .await
            .expect("control attach barrier should be reached");
        assert_eq!(barrier.hit_count(), 1);
        assert!(barrier.is_held());
        assert!(!barrier.arm());
        barrier.release();
        assert!(!barrier.is_held());
        waiter.await.expect("bounded control attach waiter");
        assert!(!barrier.arm());
    }

    /// A released control-attach barrier is a pass-through, never a refusal:
    /// a later control attach returns immediately and adds no hit.  This is
    /// the property that makes the seam invisible to every control socket
    /// other than the single one a fixture deliberately races.
    #[tokio::test]
    async fn released_control_attach_barrier_passes_later_attaches_through() {
        let barrier = ControlAttachBarrier::default();
        assert!(barrier.arm());
        barrier.release();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            barrier.wait_before_control_attach(std::time::Duration::from_secs(30)),
        )
        .await
        .expect("a released barrier must not hold a later control attach");
        assert_eq!(barrier.hit_count(), 0);
        assert!(!barrier.is_held());
    }

    /// M6-C278 item 3: a release with no hit ends `wait_reached` on the
    /// consumer and control barriers wherever the waiter is, not only when
    /// the release came before the waiter's first check.  The waiter here is
    /// already registered and parked when the release lands, which is the
    /// same missing wake as a release between its two checks.
    #[tokio::test]
    async fn a_release_without_a_hit_ends_a_parked_wait_reached() {
        let consumer = ConsumerUpgradeBarrier::default();
        assert!(consumer.arm());
        let control = ControlAttachBarrier::default();
        assert!(control.arm());
        let waiters = tokio::spawn({
            let consumer = consumer.clone();
            let control = control.clone();
            async move {
                tokio::join!(consumer.wait_reached(), control.wait_reached());
            }
        });
        // Current-thread runtime: the waiters run to their parked await.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(!waiters.is_finished());
        consumer.release();
        control.release();
        tokio::time::timeout(std::time::Duration::from_secs(1), waiters)
            .await
            .expect("a release without a hit must end a parked wait_reached")
            .expect("waiter task");
        assert_eq!(consumer.hit_count(), 0);
        assert_eq!(control.hit_count(), 0);
    }

    /// An unarmed barrier holds nothing at all, so the seam cannot change
    /// relay behaviour before a fixture arms it.
    #[tokio::test]
    async fn idle_control_attach_barrier_holds_nothing() {
        let barrier = ControlAttachBarrier::default();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            barrier.wait_before_control_attach(std::time::Duration::from_secs(30)),
        )
        .await
        .expect("an idle barrier must not hold a control attach");
        assert_eq!(barrier.hit_count(), 0);
    }

    fn peer_admission_test_scope(seed: u128) -> PeerAdmissionScope {
        PeerAdmissionScope {
            tenant_id: Uuid::from_u128(seed),
            device_id: Uuid::from_u128(seed.saturating_add(1)),
            service_id: Uuid::from_u128(seed.saturating_add(2)),
            deployment_incarnation: format!("deployment-{seed}"),
            node_id: format!("node-{seed}"),
            boot_id: format!("boot-{seed}"),
            session_id: format!("session-{seed}"),
            epoch: seed as u64,
        }
    }

    #[tokio::test]
    async fn peer_admission_barrier_matches_scope_once_and_releases_waiter() {
        let barrier = PeerAdmissionBarrier::default();
        let expected = peer_admission_test_scope(10);
        let other = peer_admission_test_scope(20);
        assert!(barrier.arm(expected.clone()));
        assert!(!barrier.arm(other.clone()));

        let waiter = tokio::spawn({
            let barrier = barrier.clone();
            async move {
                barrier
                    .wait_before_peer_admission(expected, std::time::Duration::from_secs(1))
                    .await
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), barrier.wait_reached())
            .await
            .expect("peer admission barrier should be reached");
        assert_eq!(barrier.hit_count(), 1);
        assert_eq!(
            barrier.observed_scope(),
            Some(peer_admission_test_scope(10))
        );
        barrier.release();
        assert!(
            waiter
                .await
                .expect("peer admission waiter task should join")
                .expect("peer admission scope should match")
        );
        assert!(!barrier.arm(other));
    }

    #[tokio::test]
    async fn peer_admission_barrier_rejects_wrong_scope_and_is_bounded() {
        let barrier = PeerAdmissionBarrier::default();
        let expected = peer_admission_test_scope(30);
        let wrong = peer_admission_test_scope(40);
        assert!(barrier.arm(expected));
        assert_eq!(
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                barrier.wait_before_peer_admission(wrong, std::time::Duration::from_secs(1)),
            )
            .await
            .expect("wrong-scope barrier should finish"),
            Err(PeerAdmissionBarrierError::ScopeMismatch)
        );
        assert_eq!(barrier.hit_count(), 0);
        assert_eq!(barrier.observed_scope(), None);
        assert!(!barrier.arm(peer_admission_test_scope(50)));

        let timeout_barrier = PeerAdmissionBarrier::default();
        let timeout_scope = peer_admission_test_scope(60);
        assert!(timeout_barrier.arm(timeout_scope.clone()));
        assert_eq!(
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                timeout_barrier.wait_before_peer_admission(
                    timeout_scope,
                    std::time::Duration::from_millis(5),
                ),
            )
            .await
            .expect("timed barrier should finish"),
            Err(PeerAdmissionBarrierError::TimedOut)
        );
        assert_eq!(timeout_barrier.hit_count(), 1);
    }

    #[tokio::test]
    async fn peer_admission_barrier_release_before_wait_notifies_both_waiters() {
        let barrier = PeerAdmissionBarrier::default();
        let scope = peer_admission_test_scope(70);
        assert!(barrier.arm(scope.clone()));

        let reached = barrier.state.core.reached.notified();
        tokio::pin!(reached);
        reached.as_mut().enable();
        let released = barrier.state.core.release.notified();
        tokio::pin!(released);
        released.as_mut().enable();

        barrier.release();
        tokio::time::timeout(std::time::Duration::from_secs(1), reached)
            .await
            .expect("release should notify reached waiters");
        tokio::time::timeout(std::time::Duration::from_secs(1), released)
            .await
            .expect("release should notify admission waiters");
        assert_eq!(
            barrier
                .wait_before_peer_admission(scope, std::time::Duration::from_secs(1))
                .await,
            Err(PeerAdmissionBarrierError::ReleasedBeforeHit)
        );
    }

    /// The one transition table every fixture barrier shares.
    #[test]
    fn the_barrier_phase_transition_table_is_exact() {
        use BarrierEvent::{Arm, Hit, Release};
        use BarrierPhase::{Armed, Held, Idle, Released};
        let table = [
            (Idle, Arm, Some(Armed)),
            (Idle, Hit, None),
            (Idle, Release, None),
            (Armed, Arm, None),
            (Armed, Hit, Some(Held)),
            (Armed, Release, Some(Released)),
            (Held, Arm, None),
            (Held, Hit, None),
            (Held, Release, Some(Released)),
            (Released, Arm, None),
            (Released, Hit, None),
            (Released, Release, None),
        ];
        for (phase, event, next) in table {
            assert_eq!(phase.on_event(event), next, "{phase:?} {event:?}");
            assert_eq!(BarrierPhase::from_u8(phase as u8), phase);
            // The shared cell applies exactly the table and reports the
            // phase that refused an event without changing it.
            let core = BarrierCore::new();
            core.phase.store(phase as u8, Ordering::Release);
            assert_eq!(core.apply(event), next.ok_or(phase), "{phase:?} {event:?}");
            assert_eq!(core.phase(), next.unwrap_or(phase));
        }
    }

    /// A pass-through barrier holds exactly the one armed handler, is never
    /// reusable, and its release is sticky.
    #[tokio::test]
    async fn a_pass_through_barrier_holds_once_and_is_never_reusable() {
        let barrier = Arc::new(ConsumerUpgradeBarrier::default());
        // Not armed: not a barrier.
        barrier
            .wait_before_upgrade(std::time::Duration::from_secs(5))
            .await;
        assert_eq!(barrier.hit_count(), 0);
        assert!(barrier.arm());
        assert!(!barrier.arm(), "a second arm is refused");
        let held = {
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier
                    .wait_before_upgrade(std::time::Duration::from_secs(30))
                    .await;
            })
        };
        barrier.wait_reached().await;
        assert!(barrier.is_held());
        assert_eq!(barrier.hit_count(), 1);
        assert!(!barrier.arm(), "arming cannot reset a held barrier");
        assert!(barrier.is_held());
        barrier.release();
        held.await.expect("held handler");
        assert!(!barrier.is_held());
        assert!(!barrier.arm(), "a released barrier is never reusable");
        // A later handler passes straight through.
        barrier
            .wait_before_upgrade(std::time::Duration::from_secs(5))
            .await;
        assert_eq!(barrier.hit_count(), 1);

        // The bounded fallback releases a handler nobody released.
        let control = ControlAttachBarrier::default();
        assert!(control.arm());
        control
            .wait_before_control_attach(std::time::Duration::from_millis(5))
            .await;
        assert_eq!(control.hit_count(), 1);
        assert!(!control.is_held());
        control.wait_reached().await;
    }

    /// The armed scope exists from `Armed` on and the observed scope only
    /// once a handler was held: neither can be seen in a phase without it.
    #[tokio::test]
    async fn the_peer_admission_scopes_exist_only_in_the_phases_that_own_them() {
        let barrier = PeerAdmissionBarrier::default();
        assert_eq!(barrier.state.expected.get(), None);
        assert_eq!(barrier.observed_scope(), None);
        // An idle barrier is not a barrier.
        assert_eq!(
            barrier
                .wait_before_peer_admission(
                    peer_admission_test_scope(80),
                    std::time::Duration::from_secs(1),
                )
                .await,
            Ok(false)
        );
        assert_eq!(barrier.observed_scope(), None);
        let scope = peer_admission_test_scope(81);
        assert!(barrier.arm(scope.clone()));
        assert_eq!(barrier.state.expected.get(), Some(&scope));
        assert_eq!(barrier.observed_scope(), None);
        // A losing arm changes neither the phase nor the armed scope.
        assert!(!barrier.arm(peer_admission_test_scope(82)));
        assert_eq!(barrier.state.expected.get(), Some(&scope));
        assert_eq!(barrier.state.core.phase(), BarrierPhase::Armed);
        let held = {
            let barrier = barrier.clone();
            let scope = scope.clone();
            tokio::spawn(async move {
                barrier
                    .wait_before_peer_admission(scope, std::time::Duration::from_secs(30))
                    .await
            })
        };
        barrier.wait_reached().await;
        assert_eq!(barrier.state.core.phase(), BarrierPhase::Held);
        assert_eq!(barrier.observed_scope(), Some(scope.clone()));
        // A second request while the first is held is refused, not held.
        assert_eq!(
            barrier
                .wait_before_peer_admission(scope, std::time::Duration::from_secs(1))
                .await,
            Err(PeerAdmissionBarrierError::ReleasedBeforeHit)
        );
        barrier.release();
        assert_eq!(held.await.expect("held request"), Ok(true));
        assert_eq!(barrier.hit_count(), 1);
    }

    /// Every step of the forwarded consumer loop: the turn alternates on
    /// every step, a held frame survives every turn until a slot takes it,
    /// and steps a phase cannot take are refused.
    #[test]
    fn the_remote_consumer_phase_transition_table_is_exact() {
        use RemoteConsumerTurn::{Local, Remote};
        type Step = RemoteConsumerStep<&'static str>;
        let end = || RemoteConsumerEnd {
            forwarder_finished: true,
            close: super::RemoteConsumerClose::Send(None),
        };
        assert_eq!(Remote.flipped(), Local);
        assert_eq!(Local.flipped(), Remote);
        for turn in [Remote, Local] {
            let reading = || RemoteConsumerPhase::Reading { turn };
            let holding = || RemoteConsumerPhase::Holding {
                turn,
                frame: vec![7, 8],
            };
            let next = turn.flipped();
            assert_eq!(
                reading().on_step(Step::Continue),
                Ok((RemoteConsumerPhase::Reading { turn: next }, None))
            );
            assert_eq!(
                reading().on_step(Step::Hold(vec![7, 8])),
                Ok((
                    RemoteConsumerPhase::Holding {
                        turn: next,
                        frame: vec![7, 8]
                    },
                    None
                ))
            );
            assert_eq!(
                reading().on_step(Step::Slot("slot")),
                Err(RemoteConsumerRefused::NothingHeld)
            );
            assert_eq!(
                reading().on_step(Step::End(end())),
                Ok((RemoteConsumerPhase::Closing(end()), None))
            );
            // The held frame is kept across a turn that did not place it.
            assert_eq!(
                holding().on_step(Step::Continue),
                Ok((
                    RemoteConsumerPhase::Holding {
                        turn: next,
                        frame: vec![7, 8]
                    },
                    None
                ))
            );
            // A slot releases exactly the held frame into that slot.
            assert_eq!(
                holding().on_step(Step::Slot("slot")),
                Ok((
                    RemoteConsumerPhase::Reading { turn: next },
                    Some(("slot", vec![7, 8]))
                ))
            );
            assert_eq!(
                holding().on_step(Step::Hold(vec![9])),
                Err(RemoteConsumerRefused::AlreadyHolding)
            );
            assert_eq!(
                holding().on_step(Step::End(end())),
                Ok((RemoteConsumerPhase::Closing(end()), None))
            );
        }
        let interrupted = || RemoteConsumerEnd {
            forwarder_finished: false,
            close: super::RemoteConsumerClose::Drop,
        };
        for phase in [
            RemoteConsumerPhase::Reading { turn: Local },
            RemoteConsumerPhase::Holding {
                turn: Remote,
                frame: vec![1],
            },
        ] {
            assert_eq!(
                phase.on_step(Step::End(interrupted())),
                Ok((RemoteConsumerPhase::Closing(interrupted()), None))
            );
        }
        let closing = || RemoteConsumerPhase::Closing(end());
        for step in [
            Step::Continue,
            Step::Hold(vec![1]),
            Step::Slot("slot"),
            Step::End(end()),
        ] {
            assert_eq!(closing().on_step(step), Err(RemoteConsumerRefused::Closed));
        }
    }

    /// Every signal in every termination state of the owner echo loop.
    #[test]
    fn the_peer_echo_termination_table_is_exact() {
        use PeerEchoSignal::{MembershipExpired as Typed, MembershipExpiryInferred, OwnerClosed};
        use PeerEchoTermination as State;
        let closed = |membership_expired| State::OwnerClosed { membership_expired };
        let table = [
            (State::Undetermined, OwnerClosed, closed(false)),
            (State::Undetermined, Typed, State::MembershipExpired),
            (
                State::Undetermined,
                MembershipExpiryInferred,
                State::MembershipExpired,
            ),
            (State::MembershipExpired, OwnerClosed, closed(true)),
            (State::MembershipExpired, Typed, State::MembershipExpired),
            (
                State::MembershipExpired,
                MembershipExpiryInferred,
                State::MembershipExpired,
            ),
            (closed(false), OwnerClosed, closed(false)),
            // Only typed evidence reaches a stream its owner closed.
            (closed(false), Typed, closed(true)),
            (closed(false), MembershipExpiryInferred, closed(false)),
            (closed(true), OwnerClosed, closed(true)),
            (closed(true), Typed, closed(true)),
            (closed(true), MembershipExpiryInferred, closed(true)),
        ];
        for (state, signal, next) in table {
            assert_eq!(state.on_signal(signal), next, "{state:?} {signal:?}");
        }
        let expired = Some(StreamTerminalCause::PeerMembershipExpired);
        for (state, owner_closed, cause) in [
            (State::Undetermined, false, None),
            (State::MembershipExpired, false, expired),
            (closed(false), true, None),
            (closed(true), true, expired),
        ] {
            assert_eq!(state.owner_closed(), owner_closed, "{state:?}");
            assert_eq!(state.terminal_cause(), cause, "{state:?}");
        }
        // Only an error that names the expiry is typed evidence.
        let mut state = State::Undetermined;
        state.observe_error(&PeerRuntimeError::Closed);
        assert_eq!(state, State::Undetermined);
        state.observe_error(&PeerRuntimeError::MembershipExpired);
        assert_eq!(state, State::MembershipExpired);
    }

    /// The owner loop's read-ahead slot holds exactly one event.
    #[test]
    fn the_peer_echo_lookahead_holds_exactly_one_event() {
        let mut lookahead = PeerEchoLookahead::Empty;
        assert!(!lookahead.is_held());
        assert_eq!(lookahead.take(), None);
        assert_eq!(lookahead.hold(Some(1)), Ok(()));
        assert!(lookahead.is_held());
        assert_eq!(lookahead.hold(Some(2)), Err(PeerEchoLookaheadFull));
        assert_eq!(lookahead, PeerEchoLookahead::Held(Some(1)));
        assert_eq!(lookahead.take(), Some(Some(1)));
        assert_eq!(lookahead, PeerEchoLookahead::Empty);
        // The request's end is an event like any other.
        assert_eq!(lookahead.hold(None), Ok(()));
        assert_eq!(lookahead.take(), Some(None));
    }

    #[test]
    fn forwarded_bearer_contains_only_the_validated_token() {
        let mut headers = HeaderMap::new();
        for authorization in [
            "Bearer synthetic.jwt.signature",
            "bearer synthetic.jwt.signature",
        ] {
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_static(authorization),
            );
            assert_eq!(forwarded_bearer_token(&headers), "synthetic.jwt.signature");
        }
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic synthetic"),
        );
        assert!(forwarded_bearer_token(&headers).is_empty());
        headers.clear();
        assert!(forwarded_bearer_token(&headers).is_empty());
    }

    #[test]
    fn only_a_missing_owner_allows_fresh_control_registration() {
        let scope = OwnerScope::new(Uuid::from_u128(1), Uuid::from_u128(2));
        assert!(is_no_live_owner(&PeerRuntimeError::Routing(
            OwnerRoutingError::NoLiveOwner(scope),
        )));
        assert!(!is_no_live_owner(&PeerRuntimeError::Routing(
            OwnerRoutingError::Catalog(CatalogError::InvalidInput("catalog unavailable")),
        )));
        assert!(!is_no_live_owner(&PeerRuntimeError::Routing(
            OwnerRoutingError::OwnerScopeMismatch,
        )));
    }

    #[test]
    fn owner_busy_close_is_fixed_and_bounded() {
        assert!(matches!(
            owner_busy_close(),
            Message::Close(Some(frame))
                if frame.code == CONTROL_OWNER_BUSY_CLOSE_CODE
                    && &*frame.reason == CONTROL_OWNER_BUSY_CLOSE_REASON
        ));
    }

    /// M6-C38/M6-C43: every HELLO refusal no retry can fix closes typed, on
    /// the owner-local path and -- through the owner's status and the
    /// ingress's reverse mapping -- on the forwarded path, and each path
    /// gives the device the same close for the same refusal.  A refusal that
    /// may heal stays untyped (`None`) so the device retries it, and on the
    /// forwarded path it is no longer the `403` the ingress now reads as a
    /// refused identity.
    #[test]
    fn control_refusals_close_typed_on_the_local_and_the_forwarded_path() {
        use crate::actor::RelayError;
        fn close_of(message: &Message) -> (u16, String) {
            match message {
                Message::Close(Some(frame)) => (frame.code, frame.reason.to_string()),
                other => panic!("not a close frame: {other:?}"),
            }
        }
        let cases = [
            (
                RelayError::OwnerBusy,
                (
                    CONTROL_OWNER_BUSY_CLOSE_CODE,
                    CONTROL_OWNER_BUSY_CLOSE_REASON,
                ),
            ),
            (
                RelayError::Unauthorized,
                (
                    tunnel_protocol::CONTROL_IDENTITY_REJECTED_CLOSE_CODE,
                    tunnel_protocol::CONTROL_IDENTITY_REJECTED_CLOSE_REASON,
                ),
            ),
            (
                RelayError::UnsupportedProtocolMajor,
                (
                    tunnel_protocol::CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE,
                    tunnel_protocol::CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON,
                ),
            ),
        ];
        for (error, (code, reason)) in cases {
            let (local, local_label) = control_refusal_close(&error).expect("typed locally");
            assert_eq!(close_of(&local), (code, reason.to_owned()), "{error}");
            let status = forwarded_control_refusal_status(&error);
            let (remote, remote_label) =
                remote_control_refusal_close(&PeerRuntimeError::RemoteStatus(status))
                    .expect("typed through the ingress");
            assert_eq!(close_of(&remote), (code, reason.to_owned()), "{error}");
            assert_eq!(local_label, remote_label);
        }
        for transient in [
            RelayError::Catalog("catalog unavailable".to_owned()),
            RelayError::Overloaded("relay device capacity is exhausted"),
            RelayError::Shutdown,
            RelayError::Protocol("cluster session requires owner-fencing-v1".to_owned()),
        ] {
            assert!(control_refusal_close(&transient).is_none(), "{transient}");
            let status = forwarded_control_refusal_status(&transient);
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{transient}");
            assert!(
                remote_control_refusal_close(&PeerRuntimeError::RemoteStatus(status)).is_none(),
                "{transient}"
            );
        }
        // Review of M6-C38, mixed-version cluster: an owner from before
        // M6-C38 answers `403` for every non-busy refusal, a catalog outage
        // included, so a new ingress must keep `403` retryable.  Only `409`
        // means the same thing to both versions.
        assert!(
            remote_control_refusal_close(&PeerRuntimeError::RemoteStatus(StatusCode::FORBIDDEN))
                .is_none(),
            "an old owner's catch-all 403 must not become a terminal close"
        );
        for error in [
            RelayError::Unauthorized,
            RelayError::UnsupportedProtocolMajor,
            RelayError::Catalog("catalog unavailable".to_owned()),
        ] {
            assert_ne!(
                forwarded_control_refusal_status(&error),
                StatusCode::FORBIDDEN,
                "{error}: a new owner never sends the old catch-all"
            );
        }
    }

    /// M7-C237: only an owner that did not answer is told to the device as a
    /// claim that will end, and never one that refused or a relay that is full.
    #[test]
    fn only_a_relay_that_did_not_answer_leaves_a_claim_to_wait_out() {
        for lost in [
            PeerRuntimeError::PeerAbsent { retry_after_ms: 1 },
            PeerRuntimeError::Transport(super::PeerTransportError::Silent),
            PeerRuntimeError::Transport(super::PeerTransportError::Timeout),
        ] {
            assert!(super::is_unreachable_owner(&lost), "{lost}");
        }
        for other in [
            PeerRuntimeError::Transport(super::PeerTransportError::Capacity),
            PeerRuntimeError::Membership("not ready".to_owned()),
            PeerRuntimeError::PeerIdentityMismatch,
            PeerRuntimeError::Capacity { retry_after_ms: 1 },
            PeerRuntimeError::RemoteStatus(StatusCode::SERVICE_UNAVAILABLE),
            PeerRuntimeError::RemoteStatus(StatusCode::UNAUTHORIZED),
        ] {
            assert!(!super::is_unreachable_owner(&other), "{other}");
        }
    }

    #[tokio::test]
    async fn rotation_freeze_refusal_is_distinct_from_the_owner_not_ready_fault_refusal() {
        // Task row M3-15.  The fault refusal is pinned byte for byte: its body
        // must not change when the scheduled freeze gets its own answer.
        const FAULT_BODY: &str = concat!(
            r#"{"code":"PEER_UNAVAILABLE","execution":"not_dispatched","#,
            r#""message":"selected owner is not ready; retry after the bounded hint","#,
            r#""retryable":true,"retry_after_ms":250}"#,
        );
        for (label, fault) in [
            (
                "local",
                local_consumer_admission_response("stream", RelayError::OwnerNotReady),
            ),
            (
                "forwarded",
                peer_failure_response(PeerRuntimeError::OwnerNotReady {
                    retry_after_ms: 250,
                }),
            ),
        ] {
            assert_eq!(fault.status(), StatusCode::SERVICE_UNAVAILABLE, "{label}");
            assert_eq!(
                fault
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok()),
                Some("1"),
                "{label}"
            );
            let body = axum::body::to_bytes(fault.into_body(), 1024)
                .await
                .expect("bounded fault body");
            assert_eq!(body, FAULT_BODY.as_bytes(), "{label} fault body");
        }

        // The scheduled freeze: same status, same hint and Retry-After, and a
        // distinct code, from the local owner, the unary echo route and
        // through a forwarded hop.
        for (label, freeze) in [
            (
                "local",
                local_consumer_admission_response("stream", RelayError::RotationFreeze),
            ),
            (
                "unary echo",
                echo_failure_response(crate::actor::ROTATION_FREEZE_ECHO_CODE, "not_dispatched"),
            ),
            (
                "forwarded",
                peer_failure_response(PeerRuntimeError::RotationFreeze {
                    retry_after_ms: crate::actor::ROTATION_FREEZE_RETRY_AFTER_MS,
                }),
            ),
        ] {
            assert_eq!(freeze.status(), StatusCode::SERVICE_UNAVAILABLE, "{label}");
            assert_eq!(
                freeze
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok()),
                Some("1"),
                "{label}: Retry-After is derived from retry_after_ms"
            );
            let body = axum::body::to_bytes(freeze.into_body(), 1024)
                .await
                .expect("bounded freeze body");
            let body: serde_json::Value =
                serde_json::from_slice(&body).expect("freeze response JSON");
            assert_eq!(body["code"], ROTATION_FREEZE_CODE, "{label}");
            assert_eq!(body["code"], "ROTATION_FREEZE", "{label}");
            assert_eq!(body["execution"], "not_dispatched", "{label}");
            assert_eq!(body["retryable"], true, "{label}");
            assert_eq!(body["retry_after_ms"], 250, "{label}");
            assert_ne!(
                body["message"], "selected owner is not ready; retry after the bounded hint",
                "{label}"
            );
        }
    }

    /// A local `ROTATION_FREEZE` refusal is counted in the metrics scrape's
    /// `consumer_refusals_total{route,stage="rotation_freeze"}` under the
    /// public route that refused it, and an owner-not-ready refusal is not
    /// (it is not a freeze).  The counter is process-wide, so the test reads
    /// deltas; other tests can only raise them.
    #[test]
    fn a_local_rotation_freeze_refusal_is_counted_by_route() {
        let count = |route: &'static str| {
            crate::metrics::consumer_refusals()
                .get(&(route, "rotation_freeze"))
                .copied()
                .unwrap_or(0)
        };
        let before = [count("echo"), count("stream"), count("http-forward")];
        drop(echo_failure_response(
            crate::actor::ROTATION_FREEZE_ECHO_CODE,
            "not_dispatched",
        ));
        drop(local_consumer_admission_response(
            "stream",
            RelayError::RotationFreeze,
        ));
        drop(local_consumer_admission_response(
            "http-forward",
            RelayError::RotationFreeze,
        ));
        drop(local_consumer_admission_response(
            "http-forward",
            RelayError::RotationFreeze,
        ));
        let after = [count("echo"), count("stream"), count("http-forward")];
        assert!(after[0] > before[0], "echo: {before:?} -> {after:?}");
        assert!(after[1] > before[1], "stream: {before:?} -> {after:?}");
        assert!(
            after[2] >= before[2] + 2,
            "http-forward: {before:?} -> {after:?}"
        );
        // A different refusal adds no rotation_freeze sample for its route.
        let other = count("devices");
        drop(local_consumer_admission_response(
            "devices",
            RelayError::OwnerNotReady,
        ));
        assert_eq!(count("devices"), other);
    }

    /// E1-14: a request whose owner relay is excused as absent is answered
    /// as a not-dispatched, retryable peer-unavailable -- never `unknown`.
    #[tokio::test]
    async fn e1_14_absent_owner_relay_response_is_retryable_before_dispatch() {
        let response = peer_failure_response(PeerRuntimeError::PeerAbsent {
            retry_after_ms: crate::peer_runtime::ABSENT_PEER_RETRY_AFTER_MS,
        });
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("5")
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded retry body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("retry response JSON");
        assert_eq!(body["code"], "PEER_UNAVAILABLE");
        assert_eq!(body["execution"], "not_dispatched");
        assert_eq!(body["retryable"], true);
        assert_eq!(body["retry_after_ms"], 5_000);
        // The fault record names the cause; it is not a transport fault and
        // not the owner's decision.
        let cause = crate::peer_fault_diagnostics::PeerFaultCause::from_error(
            &PeerRuntimeError::PeerAbsent { retry_after_ms: 1 },
        );
        assert_eq!(cause.as_str(), "peer_absent");
        assert!(!cause.is_owner_decision());
    }

    /// Task row M6-C147: of the routing failures, only "no live owner" is the
    /// device being offline, and it answers exactly what a single relay
    /// answers for a device with no session.  Every other routing failure
    /// keeps `PEER_UNTRUSTED`.
    #[tokio::test]
    async fn only_no_live_owner_among_routing_failures_is_device_offline() {
        async fn parts(response: super::Response) -> (StatusCode, bool, serde_json::Value) {
            let status = response.status();
            let retry_after = response.headers().contains_key(header::RETRY_AFTER);
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded body");
            (
                status,
                retry_after,
                serde_json::from_slice(&body).expect("JSON body"),
            )
        }
        let scope = OwnerScope::new(Uuid::from_u128(1), Uuid::from_u128(2));
        let offline = parts(peer_failure_response(PeerRuntimeError::Routing(
            OwnerRoutingError::NoLiveOwner(scope),
        )))
        .await;
        assert_eq!(offline.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(offline.2["code"], "DEVICE_OFFLINE", "{}", offline.2);
        assert_eq!(offline.2["execution"], "not_dispatched", "{}", offline.2);
        // Byte-for-byte the single relay's answer for a device with no
        // session, on the echo route and on a stream route.
        let single = parts(super::failure_outcome("DEVICE_OFFLINE", "not_dispatched")).await;
        assert_eq!(offline, single);
        let stream = parts(local_consumer_admission_response(
            "stream",
            RelayError::DeviceOffline,
        ))
        .await;
        assert_eq!(offline, stream);

        for other in [
            OwnerRoutingError::Catalog(CatalogError::InvalidInput("catalog unavailable")),
            OwnerRoutingError::OwnerScopeMismatch,
            OwnerRoutingError::OwnerIncarnationMismatch,
            OwnerRoutingError::MalformedOwner,
            OwnerRoutingError::DestinationTrustExpired,
            OwnerRoutingError::DestinationMismatch,
        ] {
            let label = format!("{other:?}");
            let answer = parts(peer_failure_response(PeerRuntimeError::Routing(other))).await;
            assert_eq!(answer.0, StatusCode::SERVICE_UNAVAILABLE, "{label}");
            assert_eq!(answer.2["code"], "PEER_UNTRUSTED", "{label}: {}", answer.2);
            assert_eq!(answer.2["execution"], "not_dispatched", "{label}");
        }
        for untrusted in [
            PeerRuntimeError::PeerIdentityMismatch,
            PeerRuntimeError::Membership("membership not ready".to_owned()),
        ] {
            let answer = parts(peer_failure_response(untrusted)).await;
            assert_eq!(answer.2["code"], "PEER_UNTRUSTED", "{}", answer.2);
        }
        let expired = parts(peer_failure_response(PeerRuntimeError::MembershipExpired)).await;
        assert_eq!(expired.2["code"], "PEER_UNAVAILABLE", "{}", expired.2);
        assert_eq!(expired.2["execution"], "unknown", "{}", expired.2);
    }

    #[tokio::test]
    async fn owner_not_ready_response_is_retryable_before_dispatch() {
        let response = peer_failure_response(PeerRuntimeError::OwnerNotReady {
            retry_after_ms: 250,
        });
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
            .expect("bounded retry body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("retry response JSON");
        assert_eq!(body["code"], "PEER_UNAVAILABLE");
        assert_eq!(body["execution"], "not_dispatched");
        assert_eq!(body["retryable"], true);
        assert_eq!(body["retry_after_ms"], 250);

        let generic = peer_failure_response(PeerRuntimeError::Closed);
        let generic_body = axum::body::to_bytes(generic.into_body(), 1024)
            .await
            .expect("bounded generic body");
        let generic_body: serde_json::Value =
            serde_json::from_slice(&generic_body).expect("generic response JSON");
        assert_eq!(generic_body["execution"], "unknown");
        assert!(generic_body.get("retryable").is_none());
        assert!(generic_body.get("retry_after_ms").is_none());

        let capacity = peer_failure_response(PeerRuntimeError::Capacity {
            retry_after_ms: 250,
        });
        assert_eq!(capacity.status(), StatusCode::TOO_MANY_REQUESTS);
        let capacity_body = axum::body::to_bytes(capacity.into_body(), 1024)
            .await
            .expect("bounded capacity response body");
        let capacity_body: serde_json::Value =
            serde_json::from_slice(&capacity_body).expect("capacity response JSON");
        assert_eq!(capacity_body["code"], "STREAM_LIMIT");
        assert_eq!(capacity_body["execution"], "not_dispatched");
        assert_eq!(capacity_body["retryable"], true);

        // Ingress-local transport capacity: every site that raises it does so
        // before anything is written to the owner -- the connection permit,
        // the per-connection stream permit, and the dial pool's destination
        // bound -- so the request provably never reached the owner.  Reporting
        // it as `unknown` claimed uncertainty the relay does not have and
        // denied a consumer the retry a safe request is entitled to.
        let transport_capacity = peer_failure_response(PeerRuntimeError::Transport(
            tunnel_transport::PeerTransportError::Capacity,
        ));
        assert_eq!(transport_capacity.status(), StatusCode::SERVICE_UNAVAILABLE);
        let transport_capacity_body = axum::body::to_bytes(transport_capacity.into_body(), 1024)
            .await
            .expect("bounded transport capacity body");
        let transport_capacity_body: serde_json::Value =
            serde_json::from_slice(&transport_capacity_body)
                .expect("transport capacity response JSON");
        assert_eq!(transport_capacity_body["code"], "PEER_UNAVAILABLE");
        assert_eq!(transport_capacity_body["execution"], "not_dispatched");

        // Without a connection nothing was sent. The same errors on one that
        // was open say nothing about what the owner did.
        let refused = || tunnel_transport::PeerTransportError::Quic("refused".to_owned());
        for (error, execution) in [
            (PeerRuntimeError::NotReached(refused()), "not_dispatched"),
            (PeerRuntimeError::Transport(refused()), "unknown"),
        ] {
            let answer = peer_failure_response(error);
            assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = axum::body::to_bytes(answer.into_body(), 1024).await;
            let body: serde_json::Value =
                serde_json::from_slice(&body.expect("body")).expect("JSON");
            assert_eq!(body["code"], "PEER_UNAVAILABLE");
            assert_eq!(body["execution"], execution);
        }
    }

    #[tokio::test]
    async fn unpublished_peer_trust_is_not_dispatched_and_retryable() {
        // M7-C83.  A dial refused because this relay publishes no approved
        // peer trust evidence never opened a socket, never examined a peer
        // certificate and never wrote anything, so it is `not_dispatched`.
        // It used to fall into the generic transport arm below and answer
        // `unknown`, which is what a request issued just after a membership
        // re-sign received: certainty the relay did not have, and no retry a
        // safe request could act on.  The condition is this relay's own
        // transient state and clears on the bounded membership refresh tick,
        // so the answer also carries the hint.
        let response = peer_failure_response(PeerRuntimeError::Transport(
            tunnel_transport::PeerTransportError::PinsUnavailable,
        ));
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("5")
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded trust-unavailable body");
        let body: serde_json::Value =
            serde_json::from_slice(&body).expect("trust-unavailable response JSON");
        assert_eq!(body["code"], "PEER_UNAVAILABLE");
        assert_eq!(body["execution"], "not_dispatched");
        assert_eq!(body["retryable"], true);
        assert_eq!(body["retry_after_ms"], 5_000);

        // An authentication failure against a peer that *was* dialled stays
        // `unknown`: a certificate was examined, so the relay cannot claim
        // nothing happened.  The two must not collapse into one arm.
        let authentication = peer_failure_response(PeerRuntimeError::Transport(
            tunnel_transport::PeerTransportError::Authentication("peer".to_owned()),
        ));
        let authentication_body = axum::body::to_bytes(authentication.into_body(), 1024)
            .await
            .expect("bounded authentication body");
        let authentication_body: serde_json::Value =
            serde_json::from_slice(&authentication_body).expect("authentication response JSON");
        assert_eq!(authentication_body["execution"], "unknown");
        assert!(authentication_body.get("retryable").is_none());
    }

    #[tokio::test]
    async fn shared_service_resolution_outcomes_map_to_one_public_code_each() {
        // M7-C47: the ambiguous and missing outcomes have exactly one public
        // envelope, so every route that uses the shared resolver reports the
        // same code for the same decision.
        let ambiguous = service_resolution_response(ServiceResolutionError::Ambiguous);
        assert_eq!(ambiguous.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(ambiguous.into_body(), 1024)
            .await
            .expect("bounded ambiguous body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("ambiguous JSON");
        assert_eq!(body["code"], "SERVICE_AMBIGUOUS");
        assert_eq!(body["execution"], "not_dispatched");
        assert!(body.get("retryable").is_none());

        let missing = service_resolution_response(ServiceResolutionError::NotFound);
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(missing.into_body(), 1024)
            .await
            .expect("bounded not-found body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("not-found JSON");
        assert_eq!(body["code"], "SERVICE_NOT_FOUND");
        assert_eq!(body["execution"], "not_dispatched");
    }

    #[tokio::test]
    async fn unserved_method_on_a_known_route_is_a_typed_not_dispatched_rejection() {
        // M7-C46: the relay never reselects on any method; a safe method shape
        // at the POST-only echo route ends here with a typed envelope.
        let response = method_not_allowed().await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded method body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("method JSON");
        assert_eq!(body["code"], "METHOD_NOT_ALLOWED");
        assert_eq!(body["execution"], "not_dispatched");
        assert!(body.get("retryable").is_none());
    }

    #[test]
    fn unrelated_h3_error_is_not_classified_as_goaway() {
        let (outcome, h3_code) = peer_consumer_diagnostic_outcome(&PeerRuntimeError::Transport(
            tunnel_transport::PeerTransportError::H3("H3_FRAME_UNEXPECTED".to_owned()),
        ));
        assert_eq!(
            outcome,
            crate::peer_transport_diagnostics::PeerTransportDiagnosticOutcome::H3Error
        );
        assert_ne!(
            outcome,
            crate::peer_transport_diagnostics::PeerTransportDiagnosticOutcome::GoAway
        );
        assert_eq!(
            h3_code,
            Some(crate::peer_consumer_transport_diagnostics::PeerConsumerDiagnosticH3Code::FrameUnexpected)
        );
    }

    type EchoWrite = Result<Vec<u8>, crate::actor::EchoOutcome>;
    type PeerRead = Result<Option<()>, PeerRuntimeError>;

    // The relay's tokio build has no paused test clock, so these bounds use
    // short real timers with generous upper margins, like the response-write
    // deadline tests in `consumer_write_diagnostics`.

    #[tokio::test]
    async fn outstanding_stream_write_observes_stream_closure() {
        let closed = tokio_util::sync::CancellationToken::new();
        let expires = tokio::time::sleep(std::time::Duration::from_secs(60));
        tokio::pin!(expires);
        let write = std::future::pending::<EchoWrite>();
        tokio::pin!(write);
        let waiter = super::write_until_closed_or_expired(
            write.as_mut(),
            &closed,
            &mut expires,
            std::future::pending::<PeerRead>(),
        );
        let closer = async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            closed.cancel();
        };
        let (outcome, ()) = tokio::join!(waiter, closer);
        assert!(matches!(outcome, super::BoundedStreamWrite::StreamClosed));
    }

    #[tokio::test]
    async fn outstanding_stream_write_observes_a_peer_receive_failure() {
        // EC-045: the receive direction stays observable while the send
        // direction is parked on the write, and it ends the wait promptly
        // rather than at the absolute deadline.
        let closed = tokio_util::sync::CancellationToken::new();
        let expires = tokio::time::sleep(std::time::Duration::from_secs(60));
        tokio::pin!(expires);
        let write = std::future::pending::<EchoWrite>();
        tokio::pin!(write);
        let started = tokio::time::Instant::now();
        let outcome =
            super::write_until_closed_or_expired(write.as_mut(), &closed, &mut expires, async {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                Err::<Option<()>, _>(PeerRuntimeError::Transport(
                    tunnel_transport::PeerTransportError::H3("H3_REQUEST_CANCELLED".to_owned()),
                ))
            })
            .await;
        assert!(matches!(
            outcome,
            super::BoundedStreamWrite::PeerEvent(Err(PeerRuntimeError::Transport(
                tunnel_transport::PeerTransportError::H3(_)
            )))
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // The write itself was not abandoned by the peer event: the caller
        // still holds the pinned future and may keep waiting on it.
        assert!(matches!(
            futures_util::poll!(write.as_mut()),
            std::task::Poll::Pending
        ));
    }

    #[tokio::test]
    async fn outstanding_stream_write_is_bounded_by_the_absolute_deadline() {
        let closed = tokio_util::sync::CancellationToken::new();
        let expires = tokio::time::sleep(std::time::Duration::from_millis(50));
        tokio::pin!(expires);
        let started = tokio::time::Instant::now();
        let write = std::future::pending::<EchoWrite>();
        tokio::pin!(write);
        let outcome = super::write_until_closed_or_expired(
            write.as_mut(),
            &closed,
            &mut expires,
            std::future::pending::<PeerRead>(),
        )
        .await;
        assert!(matches!(outcome, super::BoundedStreamWrite::Expired));
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(50)
                && elapsed < std::time::Duration::from_secs(5),
            "the wait must end at the stream's absolute deadline, observed {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn completed_stream_write_is_returned_while_the_stream_is_live() {
        let closed = tokio_util::sync::CancellationToken::new();
        let expires = tokio::time::sleep(std::time::Duration::from_secs(60));
        tokio::pin!(expires);
        let write = async { Ok::<Vec<u8>, crate::actor::EchoOutcome>(vec![0, 0, 0, 1, 7]) };
        tokio::pin!(write);
        // A ready peer event never discards a completed write's known outcome.
        let outcome = super::write_until_closed_or_expired(
            write.as_mut(),
            &closed,
            &mut expires,
            std::future::ready(Ok::<Option<()>, PeerRuntimeError>(None)),
        )
        .await;
        assert!(matches!(
            outcome,
            super::BoundedStreamWrite::Completed(Ok(bytes)) if bytes == vec![0, 0, 0, 1, 7]
        ));
    }

    #[tokio::test]
    async fn closure_and_expiry_take_precedence_over_a_ready_write() {
        let closed = tokio_util::sync::CancellationToken::new();
        closed.cancel();
        let expires = tokio::time::sleep(std::time::Duration::from_secs(60));
        tokio::pin!(expires);
        let write = std::future::ready(Ok::<Vec<u8>, crate::actor::EchoOutcome>(Vec::new()));
        tokio::pin!(write);
        let outcome = super::write_until_closed_or_expired(
            write.as_mut(),
            &closed,
            &mut expires,
            std::future::pending::<PeerRead>(),
        )
        .await;
        assert!(matches!(outcome, super::BoundedStreamWrite::StreamClosed));

        // A deadline that has already fired stays observable: the handlers
        // poll the same pinned timer again after their read loop saw it.
        let live = tokio_util::sync::CancellationToken::new();
        let expired = tokio::time::sleep(std::time::Duration::ZERO);
        tokio::pin!(expired);
        expired.as_mut().await;
        let write = std::future::ready(Ok::<Vec<u8>, crate::actor::EchoOutcome>(Vec::new()));
        tokio::pin!(write);
        let outcome = super::write_until_closed_or_expired(
            write.as_mut(),
            &live,
            &mut expired,
            std::future::pending::<PeerRead>(),
        )
        .await;
        assert!(matches!(outcome, super::BoundedStreamWrite::Expired));
    }

    #[tokio::test]
    async fn goaway_response_is_typed_not_dispatched() {
        let response = peer_failure_response(PeerRuntimeError::Transport(
            tunnel_transport::PeerTransportError::GoAway,
        ));
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded GOAWAY response body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("GOAWAY response JSON");
        assert_eq!(body["code"], "PEER_UNAVAILABLE");
        assert_eq!(body["execution"], "not_dispatched");
        assert!(body.get("retryable").is_none());
        assert!(body.get("retry_after_ms").is_none());
    }

    #[tokio::test]
    async fn stream_limit_response_is_exactly_bounded_and_pre_dispatch() {
        let response = stream_limit_response(250);
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded capacity body");
        let body: serde_json::Value =
            serde_json::from_slice(&body).expect("capacity response JSON");
        assert_eq!(body["code"], "STREAM_LIMIT");
        assert_eq!(body["execution"], "not_dispatched");
        assert_eq!(body["retryable"], true);
        assert_eq!(body["retry_after_ms"], 250);

        let clamped = stream_limit_response(60_000);
        let body = axum::body::to_bytes(clamped.into_body(), 1024)
            .await
            .expect("bounded clamped body");
        let body: serde_json::Value =
            serde_json::from_slice(&body).expect("clamped capacity response JSON");
        assert_eq!(body["retry_after_ms"], super::STREAM_LIMIT_RETRY_AFTER_MS);
    }
}

#[cfg(test)]
mod peer_cleanup_tests;

#[cfg(test)]
mod pending_open_abandon_tests;

#[cfg(test)]
mod rotation_refusal_route_tests;

#[cfg(test)]
mod task_closure_tests;

#[cfg(test)]
mod consumer_authentication_status_tests {
    use super::{StatusCode, consumer_authentication_response};
    use tunnel_catalog::{CatalogError, OidcError};

    #[tokio::test]
    async fn a_catalog_failure_is_unavailable_not_a_credential_rejection() {
        // The credential was never evaluated, so calling it rejected tells a
        // consumer holding good credentials that they were refused, and is
        // indistinguishable at the HTTP boundary from a real refusal.
        for error in [
            OidcError::Catalog(CatalogError::Conflict("catalog unreachable")),
            OidcError::InvalidConfiguration,
        ] {
            let response = consumer_authentication_response(&error, "unit");
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(
                !response
                    .headers()
                    .contains_key(super::header::WWW_AUTHENTICATE)
            );
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded body");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("response JSON");
            assert_eq!(body["code"], "AUTHORIZATION_UNAVAILABLE");
            assert_eq!(body["execution"], "not_dispatched");
        }
    }

    #[tokio::test]
    async fn an_evaluated_credential_is_still_rejected_as_unauthorized() {
        // The other direction matters just as much: an availability status
        // must not start swallowing genuine credential rejections.
        // `InsufficientScope` is no longer among them: since M6-C53 it is a
        // `403`, asserted in `consumer_refusal_tests`.
        for error in [
            OidcError::MissingBearer,
            OidcError::InvalidToken,
            OidcError::ClaimsRejected,
            OidcError::DisallowedAlgorithm,
            OidcError::MissingKeyId,
            OidcError::UnknownKey,
            OidcError::UnknownConsumer,
        ] {
            let response = consumer_authentication_response(&error, "unit");
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "an evaluated credential failure must stay a rejection"
            );
            let expected = if matches!(error, OidcError::MissingBearer) {
                "Bearer"
            } else {
                "Bearer error=\"invalid_token\""
            };
            assert_eq!(
                response
                    .headers()
                    .get_all(super::header::WWW_AUTHENTICATE)
                    .iter()
                    .count(),
                1
            );
            assert_eq!(
                response.headers()[super::header::WWW_AUTHENTICATE],
                expected
            );
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded body");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("response JSON");
            assert_eq!(body["code"], "UNAUTHORIZED");
            assert_eq!(body["execution"], "not_dispatched");
        }
    }

    #[tokio::test]
    async fn late_consumer_token_refusals_keep_their_body_and_publish_invalid_token() {
        for message in [
            "consumer token expired before dispatch",
            super::CONSUMER_TOKEN_REFUSED,
        ] {
            let response = super::refused_consumer_token_response(message);
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response.headers()[super::header::WWW_AUTHENTICATE],
                "Bearer error=\"invalid_token\""
            );
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded body");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).expect("response JSON"),
                serde_json::json!({
                    "code": "UNAUTHORIZED", "execution": "not_dispatched", "message": message,
                })
            );
        }
    }

    #[tokio::test]
    async fn opaque_peer_refusals_challenge_only_401_without_inventing_a_scope_verdict() {
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            let response =
                super::peer_failure_response(super::PeerRuntimeError::RemoteStatus(status));
            assert_eq!(response.status(), status);
            let challenge = response.headers().get(super::header::WWW_AUTHENTICATE);
            assert_eq!(
                challenge.and_then(|value| value.to_str().ok()),
                (status == StatusCode::UNAUTHORIZED).then_some("Bearer")
            );
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded body");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("response JSON");
            assert_eq!(body["execution"], "not_dispatched");
            assert_eq!(body["message"], "owner forwarding did not complete");
            assert_eq!(
                body["code"],
                if status == StatusCode::UNAUTHORIZED {
                    "UNAUTHORIZED"
                } else {
                    "FORBIDDEN"
                }
            );
        }
        let grant = super::local_consumer_admission_response("unit", super::RelayError::Forbidden);
        assert_eq!(grant.status(), StatusCode::FORBIDDEN);
        assert!(
            !grant
                .headers()
                .contains_key(super::header::WWW_AUTHENTICATE)
        );
    }
}

#[cfg(test)]
mod tenant_admission_tests;

#[cfg(test)]
mod consumer_refusal_tests;
#[cfg(test)]
mod mcp_authorization_tests;

#[cfg(test)]
mod offline_refusal_tests;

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
