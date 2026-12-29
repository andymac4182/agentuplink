//! The owner's bounded admission hold across a data-rotation freeze (task row
//! M3-15; docs/protocol.md, "Quiesce admission").
//!
//! From `ROTATE_QUIESCE` until the connector's `ROTATE_COMMITTED`, or until
//! the attempt ends without a commit, the owner may not add a stream to the
//! immutable roster it fixed at QUIESCE. Refusing a new request there made
//! every scheduled rotation visible to consumers as a `503`, which rmcp and
//! most HTTP clients do not retry. Instead the owner now **holds** it and runs
//! ordinary admission for it once the freeze ends. Two kinds are held: a
//! consumer stream OPEN (the echo stream, `http-forward/1` and the filesystem
//! upgrade) and a finite unary echo, which carries its request body.
//!
//! The hold is bounded, and none of the bounds is a new unbounded queue:
//!
//! - **Time.** [`hold_bound`]: at most [`MAX_HOLD`] (1.5 s), never more than
//!   the session's negotiated rotation handshake budget, and never more than
//!   half of any deadline that waits on the held request: the relay's
//!   operation timeout, a cluster's peer idle timeout and, for the filesystem
//!   upgrade, the client's handshake budget (the descriptor's
//!   `requestTimeoutSeconds`). None of them can fire first and turn a certain
//!   `not_dispatched` into an ambiguous `unknown`.
//! - **Count per device.** [`per_device_cap`]: at most
//!   [`MAX_HELD_PER_DEVICE`] (8), never more than the device's stream limit.
//! - **Count per tenant.** [`MAX_HELD_PER_TENANT`] (64) across that tenant's
//!   devices, so one tenant cannot take the whole relay's hold.
//! - **Count per relay.** [`MAX_HELD_TOTAL`] (256) across every tenant.
//! - A local proxy with negotiated reservations and the 1 MiB/32 MiB HTTP
//!   pool has an independent metadata-only allowance. Standard sessions use
//!   their configured stream limit, up to 64 per exit. Matched small-256
//!   sessions use 256. They share 256 per tenant and 512 across the
//!   relay. These callers already occupy bounded HTTP admission permits.
//!   They cannot consume the ordinary hold or extend the hold deadline.
//! - **Bytes.** A held stream OPEN carries no request bytes: its body is still
//!   with the consumer (or the ingress, behind HTTP/3 flow control). A held
//!   unary echo carries its body, at most the relay's `max_body_bytes`
//!   (64 KiB, the configuration ceiling). So the held bytes are at most
//!   8 × 64 KiB = 512 KiB per device, 64 × 64 KiB = 4 MiB per tenant and
//!   256 × 64 KiB = 16 MiB per relay.
//!
//! Nothing is sent to the device while a request is held, so the two-socket
//! steady state and the QUIESCE roster are untouched.
//!
//! Every held request leaves the hold exactly once, with an explicit outcome:
//!
//! | End of hold | Stream OPEN | Unary echo |
//! | --- | --- | --- |
//! | attempt committed | ordinary admission on the new carrier | ordinary dispatch |
//! | attempt aborted, old carrier resumed | ordinary admission on the old carrier | ordinary dispatch |
//! | attempt entered recovery | owner-not-ready fault refusal | `RESOURCE_EXHAUSTED`, the echo's existing freeze answer |
//! | freeze outlasted the bound | `ROTATION_FREEZE` | `ROTATION_FREEZE` |
//! | consumer went away | dropped; nothing reached the device | dropped |
//! | session ended, or relay shutdown | `DEVICE_OFFLINE` (task row M6-C147) | `DEVICE_OFFLINE` |
//! | session replaced by a successor | owner-not-ready fault refusal | `DEVICE_OFFLINE` |
//!
//! Every refusal above is `not_dispatched`. When a cap is already full a new
//! request is refused with `ROTATION_FREEZE` at once. That refusal and the
//! bound refusal are the only places the distinct scheduled-freeze reason is
//! spoken; the fault refusals keep their existing bodies.

use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

// The hold's clock is tokio's, so a paused-time test drives the real deadline.
use tokio::time::Instant;

use chrono::{DateTime, Utc};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::AuthenticatedConsumer;
use tunnel_protocol::rotation::RotationPhase;
use uuid::Uuid;

use super::{
    DeviceScope, DeviceSession, DispatchRequest, EchoOutcome, IssuedMap, RelayActor, RelayError,
    SessionKey, StreamAdmissionReply, StreamOpenContext,
};
use crate::runtime::RotationFreezeHoldSnapshot;

/// The longest the owner holds a new OPEN across one rotation freeze.
///
/// **Why 1.5 s.** A healthy freeze is three control round trips —
/// QUIESCE→FROZEN, FROZEN→DRAINED, COMMIT→COMMITTED — plus flushing bytes
/// already queued below the fences, which is bounded by the per-stream credit
/// window. The candidate's mTLS dial and attachment happen **before**
/// QUIESCE, under the handshake budget, so they are not part of the freeze.
/// 1.5 s covers those three round trips at 500 ms each, which is a poor
/// intercontinental or mobile path, and still answers a consumer well inside
/// ordinary HTTP client patience. The M3 gates negotiate a 2 s handshake
/// budget, and [`hold_bound`] never exceeds the negotiated budget, so on the
/// relay's 10 s default the figure is 1.5 s and on a policy tighter than
/// 1.5 s it is that policy's budget. A freeze longer than this is not the
/// scheduled case the hold exists for; the consumer is told so explicitly
/// and may retry.
pub(super) const MAX_HOLD: Duration = Duration::from_millis(1_500);

/// The most ordinary OPENs one device may have held at once.
///
/// An MCP consumer usually has one POST and one standalone GET in flight; a
/// burst of concurrent tool calls in the tens of milliseconds a healthy
/// freeze lasts fits in eight. Beyond that the consumer gets an immediate,
/// explicit, retryable refusal rather than joining a queue.
pub(super) const MAX_HELD_PER_DEVICE: usize = 8;

/// The most ordinary requests one tenant may have held across its devices.
pub(super) const MAX_HELD_PER_TENANT: usize = 64;

/// The most ordinary requests the relay holds across every tenant.
pub(super) const MAX_HELD_TOTAL: usize = 256;

const BUSY_PROXY_PER_TENANT: usize = crate::HTTP_OPEN_SMALL_256_STREAMS;
const BUSY_PROXY_TOTAL: usize = BUSY_PROXY_PER_TENANT * 2;

/// The retry hint carried by a `ROTATION_FREEZE` refusal. It is the existing
/// owner-not-ready hint, so the `Retry-After` header and `retry_after_ms`
/// stay derived from one number.
pub(crate) const ROTATION_FREEZE_RETRY_AFTER_MS: u64 =
    crate::peer_runtime::OWNER_NOT_READY_RETRY_AFTER_MS;

/// The hold bound for one request: [`MAX_HOLD`], capped by the negotiated
/// handshake budget and by half of every deadline in `waiting_deadlines`.
///
/// The waiting deadlines are the ones that would otherwise fire first on a
/// held request: the relay's operation timeout (the ingress wraps admission
/// in it), a cluster's peer idle timeout (a forwarded request's ingress waits
/// for the owner's response head under it) and, for the filesystem upgrade,
/// the client's handshake budget. Either firing first would turn a certain
/// `not_dispatched` answer into an ambiguous one. Halving leaves the other
/// half for the round trip.
pub(super) fn hold_bound(handshake_timeout_ms: u64, waiting_deadlines: &[Duration]) -> Duration {
    waiting_deadlines.iter().fold(
        MAX_HOLD.min(Duration::from_millis(handshake_timeout_ms)),
        |bound, deadline| bound.min(*deadline / 2),
    )
}

/// The per-device hold cap: [`MAX_HELD_PER_DEVICE`], never more than the
/// device's stream limit, and at least one.
pub(super) fn per_device_cap(max_streams_per_device: usize) -> usize {
    MAX_HELD_PER_DEVICE.min(max_streams_per_device).max(1)
}

/// True from QUIESCE until COMMITTED, or until the owner's final ABORTED of an
/// aborted attempt is queued:
/// the scheduled freeze the hold covers. `Recovering` also freezes admission
/// but is a fault state, not a scheduled freeze, so it is excluded and keeps
/// its existing refusal.
pub(super) fn attempt_frozen(session: &DeviceSession) -> bool {
    session.rotation.as_ref().is_some_and(|rotation| {
        matches!(
            rotation.state.phase(),
            RotationPhase::Quiescing
                | RotationPhase::Draining
                | RotationPhase::Committing
                | RotationPhase::Aborting
        ) || rotation.owes_final_aborted()
    })
}

/// What was held, with everything ordinary admission needs.
pub(super) enum HeldKind {
    /// A consumer stream OPEN: the echo stream, `http-forward/1` or the
    /// filesystem upgrade. No request bytes.
    Stream {
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        context: StreamOpenContext,
        consumer_expires_at: DateTime<Utc>,
        request_id: Option<String>,
        response: StreamAdmissionReply,
    },
    /// A finite unary echo, with its body (at most `max_body_bytes`).
    Echo(DispatchRequest),
}

/// One held request.
pub(super) struct HeldOpen {
    pub(super) busy_proxy: bool,
    pub(super) key: SessionKey,
    pub(super) kind: HeldKind,
    pub(super) held_at: Instant,
    pub(super) deadline: Instant,
}

/// Why a held request is refused without being admitted.
#[derive(Clone, Copy)]
enum HoldRefusal {
    /// The freeze outlasted the bound, or the hold was full.
    RotationFreeze,
    /// The device session ended and the device has no session at this
    /// relay, or the relay is shutting down.  The stream answer is the one
    /// ordinary admission gives a device with no session (`DeviceOffline`,
    /// task rows M6-C144 and M6-C147).
    SessionEnded,
    /// The device session was replaced by a successor, which never inherits
    /// a held request.  The device is connected, so a stream keeps the
    /// retryable owner-not-ready refusal rather than being told it is offline.
    SessionReplaced,
    /// The consumer's grant was revoked while it was held (M3-16).
    Revoked,
}

impl HeldOpen {
    fn is_closed(&self) -> bool {
        match &self.kind {
            HeldKind::Stream { response, .. } => response.is_closed(),
            HeldKind::Echo(request) => request.response.is_closed(),
        }
    }

    /// Answer the consumer with an explicit `not_dispatched` refusal.
    fn refuse(self, refusal: HoldRefusal) {
        match self.kind {
            HeldKind::Stream { response, .. } => {
                let _ = response.send(Err(match refusal {
                    HoldRefusal::RotationFreeze => RelayError::RotationFreeze,
                    HoldRefusal::SessionEnded => RelayError::DeviceOffline,
                    HoldRefusal::SessionReplaced => RelayError::OwnerNotReady,
                    HoldRefusal::Revoked => RelayError::Forbidden,
                }));
            }
            HeldKind::Echo(request) => {
                let _ = request.response.send(EchoOutcome::Failure {
                    code: match refusal {
                        HoldRefusal::RotationFreeze => ROTATION_FREEZE_ECHO_CODE,
                        HoldRefusal::SessionEnded | HoldRefusal::SessionReplaced => {
                            "DEVICE_OFFLINE"
                        }
                        HoldRefusal::Revoked => "AUTHORIZATION_REVOKED",
                    },
                    execution: "not_dispatched",
                });
            }
        }
    }
}

/// The unary echo's failure code for the scheduled-freeze refusal; the echo
/// route maps it to the same consumer body as the stream refusal.
pub(crate) const ROTATION_FREEZE_ECHO_CODE: &str = "ROTATION_FREEZE";

/// The relay-wide hold: one FIFO per device and the counters.
#[derive(Default)]
pub(super) struct FreezeHold {
    queues: IssuedMap<DeviceScope, VecDeque<HeldOpen>>,
    // Ordinary and matched local proxy requests keep their relative FIFO order.
    // Account them separately so one busy exit cannot fill the ordinary hold.
    budgets: [HoldBudget; 2],
    counters: RotationFreezeHoldSnapshot,
    /// One signal for each device whose refused callers wait to try again.
    /// They hold no place here. The signal fires when the device can take an
    /// OPEN, or has no session.
    ready: IssuedMap<DeviceScope, CancellationToken>,
}

#[derive(Default)]
struct HoldBudget {
    tenants: HashMap<Uuid, usize>,
    total: usize,
}

impl FreezeHold {
    pub(super) fn is_empty(&self) -> bool {
        self.queues.is_empty()
    }

    /// Held OPENs have no live stream yet, but still need this exit.
    pub(super) fn has_held_opens(&self, scope: &DeviceScope) -> bool {
        self.queues.contains_key(scope)
    }

    /// The signal for the next time this device can take an OPEN. The pass
    /// after this command fires it at once if that is now.
    pub(super) fn when_ready(&mut self, scope: DeviceScope) -> CancellationToken {
        self.ready.entry(scope).or_default().clone()
    }

    /// The earliest deadline of any held OPEN.
    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.queues
            .values()
            .flat_map(|queue| queue.iter().map(|held| held.deadline))
            .min()
    }

    pub(super) fn snapshot(&self) -> RotationFreezeHoldSnapshot {
        RotationFreezeHoldSnapshot {
            currently_held: self.budgets.iter().map(|budget| budget.total as u64).sum(),
            ..self.counters
        }
    }

    /// M3-16 (review of #173): refuse every stream OPEN held on `key` for
    /// `principal_id` on `service_id`, because that consumer's grant was
    /// revoked while it waited.  Without this, a request held across a
    /// freeze would be admitted after the freeze with the grant snapshot it
    /// was held with.  Returns how many were refused.
    pub(super) fn refuse_revoked(
        &mut self,
        key: &SessionKey,
        service: Uuid,
        principal: Uuid,
        now: Instant,
    ) -> u64 {
        let scope = key.scope();
        let queue = self.take(&scope);
        if queue.is_empty() {
            return 0;
        }
        let mut keep = VecDeque::with_capacity(queue.len());
        let mut refused = Vec::new();
        for held in queue {
            let revoked = held.key == *key
                && matches!(
                    &held.kind,
                    HeldKind::Stream { consumer, service_id, .. }
                        if consumer.principal_id == principal && *service_id == service
                );
            if revoked {
                refused.push(held);
            } else {
                keep.push_back(held);
            }
        }
        self.restore(scope, keep);
        let count = refused.len();
        for held in refused {
            self.record_wait(&held, now);
            self.counters.refused_on_revocation += 1;
            held.refuse(HoldRefusal::Revoked);
        }
        count as u64
    }

    /// Drop held OPENs whose consumer has gone. Nothing was dispatched for
    /// them, so dropping is the whole outcome.
    fn sweep_cancelled(&mut self, scope: &DeviceScope) {
        let Some(queue) = self.queues.get_mut(scope) else {
            return;
        };
        let mut removed = [0; 2];
        queue.retain(|held| {
            let closed = held.is_closed();
            removed[usize::from(held.busy_proxy)] += usize::from(closed);
            !closed
        });
        let empty = queue.is_empty();
        self.forget(scope, removed);
        self.counters.cancelled += removed.iter().sum::<usize>() as u64;
        if empty {
            self.queues.remove(scope);
        }
    }

    fn counts(queue: &VecDeque<HeldOpen>) -> [usize; 2] {
        let large = queue.iter().filter(|held| held.busy_proxy).count();
        [queue.len() - large, large]
    }

    fn forget(&mut self, scope: &DeviceScope, removed: [usize; 2]) {
        for (count, budget) in removed.into_iter().zip(&mut self.budgets) {
            if count == 0 {
                continue;
            }
            budget.total -= count;
            if let Some(tenant) = budget.tenants.get_mut(&scope.tenant_id) {
                *tenant -= count;
                if *tenant == 0 {
                    budget.tenants.remove(&scope.tenant_id);
                }
            }
        }
    }

    /// Admit `held` into the hold, or hand it back when a cap is full.
    pub(super) fn try_hold(
        &mut self,
        scope: DeviceScope,
        held: HeldOpen,
        device_cap: usize,
    ) -> Option<HeldOpen> {
        self.sweep_cancelled(&scope);
        let class = usize::from(held.busy_proxy);
        let budget = &mut self.budgets[class];
        let device_held = self
            .queues
            .get(&scope)
            .map_or(0, |q| Self::counts(q)[class]);
        let tenant_held = budget.tenants.get(&scope.tenant_id).copied().unwrap_or(0);
        let (device_cap, tenant_cap, total_cap) = if held.busy_proxy {
            (
                device_cap.min(crate::HTTP_OPEN_SMALL_256_STREAMS),
                BUSY_PROXY_PER_TENANT,
                BUSY_PROXY_TOTAL,
            )
        } else {
            (
                per_device_cap(device_cap),
                MAX_HELD_PER_TENANT,
                MAX_HELD_TOTAL,
            )
        };
        if device_held >= device_cap || tenant_held >= tenant_cap || budget.total >= total_cap {
            self.counters.refused_hold_full += 1;
            return Some(held);
        }
        *budget.tenants.entry(scope.tenant_id).or_default() += 1;
        self.queues.entry(scope).or_default().push_back(held);
        budget.total += 1;
        self.counters.held += 1;
        None
    }

    fn take(&mut self, scope: &DeviceScope) -> VecDeque<HeldOpen> {
        let queue = self.queues.remove(scope).unwrap_or_default();
        self.forget(scope, Self::counts(&queue));
        queue
    }

    fn restore(&mut self, scope: DeviceScope, queue: VecDeque<HeldOpen>) {
        if queue.is_empty() {
            return;
        }
        for (count, budget) in Self::counts(&queue).into_iter().zip(&mut self.budgets) {
            if count > 0 {
                budget.total += count;
                *budget.tenants.entry(scope.tenant_id).or_default() += count;
            }
        }
        self.queues.insert(scope, queue);
    }

    fn record_wait(&mut self, held: &HeldOpen, now: Instant) {
        let waited = now.saturating_duration_since(held.held_at).as_millis();
        let waited = u64::try_from(waited).unwrap_or(u64::MAX);
        self.counters.max_hold_wait_ms = self.counters.max_hold_wait_ms.max(waited);
    }
}

/// Resolve at the earliest hold deadline; never when nothing is held.
pub(super) async fn sleep_until_hold_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Why a held OPEN left the hold for re-admission.
#[derive(Clone, Copy)]
enum Release {
    Commit,
    Abort,
    Recovery,
}

/// What ordinary admission did with one OPEN.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Admission {
    Admitted,
    Refused,
    Held,
}

impl RelayActor {
    /// Group selection and local admission use the same eligibility rule.
    /// Only try_hold reserves space. A partial small-256 negotiation
    /// always keeps the ordinary hold, even if both window options matched.
    pub(super) fn busy_proxy_hold_cap(&self, session: &DeviceSession) -> Option<usize> {
        let negotiated_standard_pool = self.options.limits.http_open_profile
            == crate::HttpOpenProfile::Standard
            && session.http_openings.enabled()
            && session.http_windows.has_large_proxy_pool();
        if !session.http_openings.large_profile() && !negotiated_standard_pool {
            return None;
        }
        Some(Self::stream_limit_for_session(
            self.options.limits.max_streams_per_device,
            session,
            true,
        ))
    }

    /// Service every device with held OPENs. Called after every actor command,
    /// on the maintenance tick and when the earliest hold deadline passes.
    pub(super) fn service_held_opens(&mut self, now: Instant) {
        if !self.freeze_hold.is_empty() {
            let scopes: Vec<DeviceScope> = self.freeze_hold.queues.keys().cloned().collect();
            for scope in scopes {
                self.service_held_scope(&scope, now);
            }
        }
        // After the held OPENs, which came first.
        let sessions = &self.sessions;
        self.freeze_hold.ready.retain(|scope, ready| {
            let waits = sessions.get(scope).is_some_and(|session| {
                Self::owner_not_ready(session)
                    || Self::rotation_frozen(session)
                    || self
                        .leaving
                        .as_ref()
                        .is_some_and(|leaving| leaving.pauses(scope, now))
            });
            if !waits {
                ready.cancel();
            }
            waits
        });
    }

    /// Settle the held OPENs of one device against its current session.
    pub(super) fn service_held_scope(&mut self, scope: &DeviceScope, now: Instant) {
        self.freeze_hold.sweep_cancelled(scope);
        // Most passes while a device rotates have nothing to release.
        // Avoid copying a whole FIFO on every unrelated actor command.
        if let Some(session) = self.sessions.get(scope)
            && attempt_frozen(session)
            && self.freeze_hold.queues.get(scope).is_some_and(|queue| {
                queue
                    .iter()
                    .all(|held| held.key == session.key && now < held.deadline)
            })
        {
            return;
        }
        let queue = self.freeze_hold.take(scope);
        if queue.is_empty() {
            return;
        }
        let mut keep = VecDeque::with_capacity(queue.len());
        let mut readmit = Vec::new();
        for held in queue {
            let session = self
                .sessions
                .get(scope)
                .filter(|session| session.key == held.key);
            match session {
                None => {
                    // The device session ended (or was replaced) while the
                    // request was held. Nothing reached the device, so the
                    // answer is a `not_dispatched` refusal; a successor
                    // session never inherits a held request.  With no session
                    // left the device is offline (M6-C147); with a successor
                    // it is connected and the request may simply be retried.
                    let refusal = if self.sessions.contains_key(scope) {
                        HoldRefusal::SessionReplaced
                    } else {
                        HoldRefusal::SessionEnded
                    };
                    self.freeze_hold.record_wait(&held, now);
                    self.freeze_hold.counters.released_on_session_loss += 1;
                    held.refuse(refusal);
                }
                Some(session) if attempt_frozen(session) => {
                    if now >= held.deadline {
                        self.freeze_hold.record_wait(&held, now);
                        self.freeze_hold.counters.refused_after_bound += 1;
                        held.refuse(HoldRefusal::RotationFreeze);
                    } else {
                        keep.push_back(held);
                    }
                }
                Some(session) => {
                    // The attempt's freeze is over. `Retiring` is reached only
                    // through COMMITTED and `Recovering` only through a fault;
                    // `Active` here means the abort completed.
                    let release = match session.rotation.as_ref().map(|r| r.state.phase()) {
                        Some(RotationPhase::Retiring) => Release::Commit,
                        Some(RotationPhase::Recovering) => Release::Recovery,
                        _ => Release::Abort,
                    };
                    readmit.push((held, release));
                }
            }
        }
        self.freeze_hold.restore(scope.clone(), keep);
        for (held, release) in readmit {
            self.freeze_hold.record_wait(&held, now);
            match release {
                Release::Commit => self.freeze_hold.counters.released_on_commit += 1,
                Release::Abort => self.freeze_hold.counters.released_on_abort += 1,
                Release::Recovery => self.freeze_hold.counters.released_on_recovery += 1,
            }
            // Order: every caller settles the hold after the writer's frozen
            // DATA/FIN/RESET were flushed, so on the data carrier nothing
            // admitted from the hold is sequenced ahead of them.  The held
            // OPEN itself travels on the control socket, which has no order
            // relative to the data carrier.  This counts a release that found
            // deferred writes still queued on the session (frozen or
            // credit-parked).
            if !matches!(release, Release::Recovery)
                && self.sessions.get(scope).is_some_and(|session| {
                    session.streams.values().any(|stream| {
                        !stream.pending_records.is_empty() || stream.pending_terminal.is_some()
                    })
                })
            {
                self.freeze_hold.counters.released_with_deferred_writes += 1;
            }
            let admission = match held.kind {
                HeldKind::Stream {
                    consumer,
                    device_id,
                    service_id,
                    context,
                    consumer_expires_at,
                    request_id,
                    response,
                } => self.admit_consumer_stream(
                    consumer,
                    device_id,
                    service_id,
                    context,
                    consumer_expires_at,
                    request_id,
                    response,
                    false,
                ),
                HeldKind::Echo(request) => self.admit_unary_echo(request, false),
            };
            if admission == Admission::Admitted {
                self.freeze_hold.counters.admitted_after_hold += 1;
            }
        }
    }

    /// Answer every remaining held request at relay shutdown. Sessions are
    /// closed first, so each one is a session loss.
    pub(super) fn release_held_opens_at_shutdown(&mut self) {
        let scopes: Vec<DeviceScope> = self.freeze_hold.queues.keys().cloned().collect();
        let now = Instant::now();
        for scope in scopes {
            for held in self.freeze_hold.take(&scope) {
                if held.is_closed() {
                    self.freeze_hold.counters.cancelled += 1;
                    continue;
                }
                self.freeze_hold.record_wait(&held, now);
                self.freeze_hold.counters.released_on_session_loss += 1;
                held.refuse(HoldRefusal::SessionEnded);
            }
        }
    }

    /// Put `held` in the hold for `session`'s current attempt, or refuse it
    /// with `ROTATION_FREEZE` when a cap is full. `fs_handshake` is the
    /// filesystem client's handshake budget, for a filesystem upgrade.
    pub(super) fn hold_request(
        &mut self,
        scope: DeviceScope,
        session_key: SessionKey,
        handshake_timeout_ms: u64,
        kind: HeldKind,
        fs_handshake: Option<Duration>,
    ) -> Admission {
        let now = Instant::now();
        let mut waiting = vec![self.options.limits.operation_timeout];
        if let Some(cluster) = self.options.cluster.as_ref() {
            waiting.push(Duration::from_secs(cluster.peer_idle_timeout_seconds));
        }
        waiting.extend(fs_handshake);
        let busy_cap = match &kind {
            HeldKind::Stream {
                request_id: None,
                response,
                ..
            } if response.is_local_proxy() => self
                .session_for(&session_key)
                .and_then(|session| self.busy_proxy_hold_cap(session)),
            _ => None,
        };
        let device_cap = busy_cap.unwrap_or(self.options.limits.max_streams_per_device);
        let held = HeldOpen {
            busy_proxy: busy_cap.is_some(),
            key: session_key,
            kind,
            held_at: now,
            deadline: now + hold_bound(handshake_timeout_ms, &waiting),
        };
        match self.freeze_hold.try_hold(scope, held, device_cap) {
            None => Admission::Held,
            Some(refused) => {
                refused.refuse(HoldRefusal::RotationFreeze);
                Admission::Refused
            }
        }
    }
}
