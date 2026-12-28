//! The node boot fence (task row M6-C40; docs/cluster.md, "Node boot fence").
//!
//! A relay that dies without releasing its owner records (SIGKILL, a crash,
//! a lost host) used to leave its devices refused `OWNER_BUSY`, by the
//! restarted relay too, until each owner lease lapsed.  The fence lets a
//! restarted relay take those records over at once, and makes the process it
//! replaced unable to write them in the same step.
//!
//! - **At startup**, before it can claim anything, a relay sets its node's
//!   fence in the catalog to its own boot identifier
//!   (`NodeFence::establish`).  The write is unconditional: the last
//!   process of a node to start holds the fence.
//! - **The catalog's owner scripts** let the boot the fence names take over
//!   a live record written by an earlier boot of the same node, and refuse
//!   every owner write by a boot the fence does not name.
//! - **While it runs**, the relay extends its fence every
//!   [`NODE_FENCE_REFRESH`] (`NodeFence::spawn_checks`).  The refresh
//!   never replaces another boot's fence; it is also how a relay with no
//!   session to renew learns that a newer process started.
//! - **A relay that learns it is fenced** -- from a refused claim, a refused
//!   renewal or a refresh -- ends its sessions with `NODE_FENCED`, answers
//!   `/readyz` not ready and refuses device registrations for as long as the
//!   fence names another boot.  It keeps running: a process that exited
//!   would be restarted by its service manager, take the fence back, and the
//!   two processes would steal each other's devices for as long as both ran.
//! - **It keeps looking**, every [`NODE_FENCE_REFRESH`], with the same
//!   refresh.  That refresh never writes over another boot's fence, so two
//!   live processes cannot trade the fence back and forth: a live holder
//!   extends its fence every period, and a fence that is absent means its
//!   holder stopped (it deletes its own fence when it stops, [`NodeFence::
//!   release`]) or has not reached the catalog for the fence's whole
//!   lifetime.  The refresh takes an absent fence (set-if-absent, one
//!   script), and the relay serves again: new sessions; it kept nothing.
//!   Without this a holder that crashed, failed its start or stopped again
//!   would leave the node with no serving relay for good.
//! - **A relay that takes no fence** (a library caller without
//!   `node_boot_fence`) writes nothing here, ever.  The catalog still
//!   refuses its owner writes while another process of its node holds a
//!   fence, so it latches and reports not ready the same way, and its check
//!   is a read: it is ready again once the fence no longer names another
//!   boot.
//!
//! The one rule: **a process writes over another boot's fence only at its
//! own start.**
//!
//! Diagnostics are identifiers, a phase and counters only.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio_util::sync::CancellationToken;
use tunnel_catalog::{
    CatalogError, NodeFenceState, RelayBeacon, SharedCatalog, clock::MAX_CLUSTER_CLOCK_SKEW,
};

/// The fence's lifetime in the catalog.
///
/// Two bounds pull against each other.  **Below:** it must outlive every
/// owner record a fenced boot could still hold.  Such a record was last
/// renewed before the fence swap and lapses within one owner lease plus the
/// accepted clock skew, so a longer fence cannot lapse while a boot it
/// fenced still has a live record to go on renewing; and it must cover
/// several refresh periods, so a late or failed refresh never lets a running
/// relay's fence lapse (the compile-time bound below: lease, skew and four
/// refreshes, 55 s).  **Above:** it is how long a relay fenced by a process
/// that then died without deleting its fence stays out of service
/// ([`NODE_FENCE_TTL`] plus one check), so it is kept close to the lower
/// bound: 60 s, which is eleven missed refreshes.
pub const NODE_FENCE_TTL: Duration = Duration::from_secs(60);

/// How often a running relay extends its fence, and so the longest a relay
/// with nothing to renew takes to notice a newer process of its node, and
/// the longest a fenced relay takes to notice that the fence is free.
pub const NODE_FENCE_REFRESH: Duration = Duration::from_secs(5);

/// The bound on one fence operation.
pub const NODE_FENCE_OPERATION_DEADLINE: Duration = Duration::from_secs(2);

/// Attempts a starting relay makes to take its node's fence before it
/// refuses to start.
pub const NODE_FENCE_ESTABLISH_ATTEMPTS: u8 = 3;

/// The wait before the second attempt; it doubles before each later one.
pub const NODE_FENCE_ESTABLISH_BACKOFF: Duration = Duration::from_millis(250);

const _: () = assert!(
    NODE_FENCE_TTL.as_secs()
        >= crate::clock::MAX_OWNER_LEASE.as_secs()
            + MAX_CLUSTER_CLOCK_SKEW.as_secs()
            + 4 * NODE_FENCE_REFRESH.as_secs()
);

/// Typed session close reason when this relay ends a device session because
/// a newer process of its node holds the node's boot fence.
pub const NODE_FENCED: &str = "NODE_FENCED";

/// What a fenced relay answers a device registration with.  Untyped to the
/// device, so its reconnect loop retries and reaches the newer process.
pub const NODE_FENCED_REFUSAL: &str = "relay node fence is held by a newer process";

/// Where the relay learned that it is fenced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeFenceEvidence {
    /// The catalog refused an owner claim.
    Claim,
    /// The catalog refused an owner lease renewal.
    Renew,
    /// The periodic fence refresh read another boot's fence.
    Refresh,
}

impl NodeFenceEvidence {
    const fn label(self) -> &'static str {
        match self {
            Self::Claim => "claim_refused",
            Self::Renew => "renew_refused",
            Self::Refresh => "fence_read",
        }
    }
}

/// The fence state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NodeFencePhase {
    /// No newer process of this node has been observed.
    Held = 0,
    /// Another process of this node holds the fence.
    Fenced = 1,
}

/// One observation of the fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeFenceEvent {
    /// The catalog confirmed, in answer to this relay's own check, that
    /// this boot holds the fence (extended, or taken because none existed)
    /// or, for a relay that takes no fence, that no other boot holds one.
    Confirmed,
    /// The catalog reported another boot's fence.
    Lost,
}

impl NodeFencePhase {
    /// The whole table.  A loss is believed from any source; only the
    /// catalog's answer to this relay's own check ends it, and the catalog
    /// gives that answer only when no other boot's fence exists.
    pub const fn on_event(self, event: NodeFenceEvent) -> Self {
        match (self, event) {
            (Self::Held | Self::Fenced, NodeFenceEvent::Confirmed) => Self::Held,
            (Self::Held | Self::Fenced, NodeFenceEvent::Lost) => Self::Fenced,
        }
    }

    pub const fn decode(value: u8) -> Self {
        // A byte no phase encodes to decodes to the fail-closed phase.
        if value == Self::Held as u8 {
            Self::Held
        } else {
            Self::Fenced
        }
    }

    /// The bounded label diagnostics use.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Fenced => "fenced",
        }
    }
}

/// Why a starting relay could not take its node's fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeFenceEstablishFailure {
    /// The catalog did not answer inside the deadline.
    Deadline,
    /// A connection or command failure, or a lost reply.
    Database,
    /// The catalog refused: an inactive incarnation, another Redis run, or
    /// an invalid identifier.  Another attempt cannot change it.
    Refused,
}

impl NodeFenceEstablishFailure {
    fn classify(error: &CatalogError) -> Self {
        match error {
            CatalogError::Database(_) | CatalogError::WriteOutcomeUnknown(_) => Self::Database,
            _ => Self::Refused,
        }
    }

    const fn transient(self) -> bool {
        matches!(self, Self::Deadline | Self::Database)
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Deadline => "deadline",
            Self::Database => "database",
            Self::Refused => "refused",
        }
    }
}

/// A starting relay could not take its node's boot fence; it does not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeFenceNotEstablished {
    pub cause: NodeFenceEstablishFailure,
    pub attempts: u8,
}

impl std::fmt::Display for NodeFenceNotEstablished {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "relay node boot fence could not be taken before startup (cause={}, attempts={})",
            self.cause.label(),
            self.attempts
        )
    }
}

impl std::error::Error for NodeFenceNotEstablished {}

impl NodeFenceNotEstablished {
    /// The word that a failed catalog connection has for this.
    #[must_use]
    pub const fn class(&self) -> &'static str {
        match self.cause {
            NodeFenceEstablishFailure::Deadline => "timeout",
            NodeFenceEstablishFailure::Database => "io",
            NodeFenceEstablishFailure::Refused => "catalog",
        }
    }
}

/// Payload-free counters of this relay's fence activity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeFenceDiagnostics {
    pub phase: NodeFencePhase,
    /// Refreshes the catalog answered `held`.
    pub refreshes: u64,
    /// Refreshes that failed or exceeded their deadline.  Each is retried on
    /// the next period and changes nothing else.
    pub refresh_failures: u64,
    /// Times this relay left `Fenced`: the fence it was fenced by was gone.
    pub recoveries: u64,
}

/// The fence's lifetime and check period.  Production uses
/// [`NodeFenceTiming::PRODUCTION`]; tests shorten both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeFenceTiming {
    pub ttl: Duration,
    pub refresh: Duration,
}

impl NodeFenceTiming {
    pub const PRODUCTION: Self = Self {
        ttl: NODE_FENCE_TTL,
        refresh: NODE_FENCE_REFRESH,
    };
}

/// This relay process's view of its node's boot fence.
pub struct NodeFence {
    identity: RelayBeacon,
    timing: NodeFenceTiming,
    /// Whether this process took the fence at its start.  Only then does it
    /// ever write the fence; otherwise its check is a read.
    takes_fence: AtomicBool,
    /// The encoded [`NodeFencePhase`].
    phase: AtomicU8,
    pub settling: crate::clock::SettlingObserver,
    refreshes: AtomicU64,
    refresh_failures: AtomicU64,
    recoveries: AtomicU64,
}

impl NodeFence {
    pub fn new(deployment_incarnation: &str, node_id: &str, boot_id: &str) -> Arc<Self> {
        Self::with_timing(
            deployment_incarnation,
            node_id,
            boot_id,
            NodeFenceTiming::PRODUCTION,
        )
    }

    pub fn with_timing(
        deployment_incarnation: &str,
        node_id: &str,
        boot_id: &str,
        timing: NodeFenceTiming,
    ) -> Arc<Self> {
        Arc::new(Self {
            identity: RelayBeacon {
                deployment_incarnation: deployment_incarnation.to_owned(),
                node_id: node_id.to_owned(),
                boot_id: boot_id.to_owned(),
            },
            timing,
            takes_fence: AtomicBool::new(false),
            phase: AtomicU8::new(NodeFencePhase::Held as u8),
            settling: Default::default(),
            refreshes: AtomicU64::new(0),
            refresh_failures: AtomicU64::new(0),
            recoveries: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn phase(&self) -> NodeFencePhase {
        NodeFencePhase::decode(self.phase.load(Ordering::Acquire))
    }

    /// Whether another process of this node holds the fence, as far as this
    /// relay knows.  Reads one atomic.
    #[must_use]
    pub fn is_fenced(&self) -> bool {
        self.phase() == NodeFencePhase::Fenced
    }

    /// Whether this process took the node's fence at its start.
    #[must_use]
    pub fn takes_fence(&self) -> bool {
        self.takes_fence.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn diagnostics(&self) -> NodeFenceDiagnostics {
        NodeFenceDiagnostics {
            phase: self.phase(),
            refreshes: self.refreshes.load(Ordering::Relaxed),
            refresh_failures: self.refresh_failures.load(Ordering::Relaxed),
            recoveries: self.recoveries.load(Ordering::Relaxed),
        }
    }

    /// Apply one observation; logs each change of phase once.
    ///
    /// A refusal that was already on its way when a check confirmed the
    /// fence can land afterwards and fence the relay again; the next check
    /// (one period) confirms again.  Fail closed in between.
    fn apply(&self, event: NodeFenceEvent, evidence: NodeFenceEvidence) {
        let next = match event {
            NodeFenceEvent::Confirmed => NodeFencePhase::Held,
            NodeFenceEvent::Lost => NodeFencePhase::Fenced,
        };
        let previous = if let Some(readiness) = self.settling.get() {
            // A refusal can race the catalog check. Invalidate the old
            // period before publishing either edge. If the phase changed
            // concurrently, retry against the phase we actually replace.
            self.phase
                .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    if current != next as u8 {
                        readiness.interrupt_settling();
                    }
                    Some(next as u8)
                })
                .expect("every fence event has a next phase")
        } else {
            self.phase.swap(next as u8, Ordering::AcqRel)
        };
        let previous = NodeFencePhase::decode(previous);
        debug_assert!(previous.on_event(event) == next);
        match (previous, next) {
            (NodeFencePhase::Held, NodeFencePhase::Fenced) => tracing::error!(
                node_id = %self.identity.node_id,
                boot_id = %self.identity.boot_id,
                phase = "node_fenced",
                evidence = evidence.label(),
                "another relay process of this node holds the node boot fence; this process \
                 ends its device sessions and is not ready while that fence exists"
            ),
            (NodeFencePhase::Fenced, NodeFencePhase::Held) => {
                self.recoveries.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    node_id = %self.identity.node_id,
                    boot_id = %self.identity.boot_id,
                    phase = "node_fence_recovered",
                    "the node boot fence that fenced this relay process is gone; this process \
                     serves again"
                );
            }
            _ => {}
        }
    }

    /// Record that the catalog refused an owner write as fenced.  Returns
    /// whether `error` was that refusal.
    pub fn observe_refusal(&self, error: &CatalogError, evidence: NodeFenceEvidence) -> bool {
        let fenced = error.is_node_fenced();
        if fenced {
            self.apply(NodeFenceEvent::Lost, evidence);
        }
        fenced
    }

    /// Take the node's fence for this boot before the relay serves anything.
    /// The only write that replaces another boot's fence.
    ///
    /// Bounded: at most [`NODE_FENCE_ESTABLISH_ATTEMPTS`] attempts of
    /// [`NODE_FENCE_OPERATION_DEADLINE`] each, with a doubling wait from
    /// [`NODE_FENCE_ESTABLISH_BACKOFF`] between them.  The write is the same
    /// for every attempt, so repeating one whose reply was lost is safe.
    ///
    /// # Errors
    /// [`NodeFenceNotEstablished`] when no attempt was acknowledged; the
    /// relay then does not start.  An attempt that timed out may still
    /// reach the catalog afterwards; the caller releases the fence
    /// ([`Self::release`]) and what that misses lapses with its lifetime.
    pub async fn establish(&self, catalog: &SharedCatalog) -> Result<(), NodeFenceNotEstablished> {
        // From the first attempt on a write may have landed.
        self.takes_fence.store(true, Ordering::Release);
        let mut backoff = NODE_FENCE_ESTABLISH_BACKOFF;
        let mut attempts = 0;
        loop {
            attempts += 1;
            let cause = match tokio::time::timeout(
                NODE_FENCE_OPERATION_DEADLINE,
                catalog.establish_node_fence(&self.identity, self.timing.ttl),
            )
            .await
            {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(error)) => NodeFenceEstablishFailure::classify(&error),
                Err(_) => NodeFenceEstablishFailure::Deadline,
            };
            if !cause.transient() || attempts >= NODE_FENCE_ESTABLISH_ATTEMPTS {
                return Err(NodeFenceNotEstablished { cause, attempts });
            }
            tokio::time::sleep(backoff).await;
            backoff = backoff.saturating_mul(2);
        }
    }

    /// One bounded check.
    ///
    /// A relay that took the fence refreshes it: the catalog extends its own
    /// fence, gives it an absent one, and reports another boot's without
    /// writing.  That is the same call whether the relay is fenced or not,
    /// and it is how a fenced relay finds the fence free again.
    ///
    /// A relay that took no fence never writes one: while it is fenced it
    /// reads, and is confirmed once no other boot's fence exists.
    pub async fn check_once(&self, catalog: &SharedCatalog) {
        let takes_fence = self.takes_fence();
        if !takes_fence && !self.is_fenced() {
            return;
        }
        let answer = tokio::time::timeout(NODE_FENCE_OPERATION_DEADLINE, async {
            if takes_fence {
                catalog
                    .refresh_node_fence(&self.identity, self.timing.ttl)
                    .await
            } else {
                catalog.read_node_fence(&self.identity).await
            }
        })
        .await;
        match answer {
            Ok(Ok(NodeFenceState::Held)) => {
                self.refreshes.fetch_add(1, Ordering::Relaxed);
                self.apply(NodeFenceEvent::Confirmed, NodeFenceEvidence::Refresh);
            }
            Ok(Ok(NodeFenceState::Fenced)) => {
                self.apply(NodeFenceEvent::Lost, NodeFenceEvidence::Refresh);
            }
            // Not evidence either way: the catalog being away is judged by
            // the authority and membership checks.
            Ok(Err(_)) | Err(_) => {
                self.refresh_failures.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Delete this boot's fence, if it still names this boot, so a fenced
    /// process of the node is free at its next check instead of after the
    /// fence's lifetime.  Called when the relay has stopped and released
    /// what it owned, and when its start failed after the fence was taken.
    /// Bounded and best effort: a failure leaves the fence to lapse.  A
    /// relay that took no fence deletes nothing.  Returns whether a fence
    /// was deleted.
    pub async fn release(&self, catalog: &SharedCatalog) -> bool {
        if !self.takes_fence() {
            return false;
        }
        let released = matches!(
            tokio::time::timeout(
                NODE_FENCE_OPERATION_DEADLINE,
                catalog.clear_node_fence(&self.identity),
            )
            .await,
            Ok(Ok(true))
        );
        tracing::debug!(
            node_id = %self.identity.node_id,
            boot_id = %self.identity.boot_id,
            released,
            phase = "node_fence_released",
            "relay released its node boot fence"
        );
        released
    }

    /// Check every period until `cancel` fires, fenced or not.
    pub fn spawn_checks(self: &Arc<Self>, catalog: SharedCatalog, cancel: CancellationToken) {
        let fence = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(fence.timing.refresh);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The fence was written a moment ago; the first check is due one
            // period later.
            ticker.tick().await;
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => fence.check_once(&catalog).await,
                }
            }
        });
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn apply_for_test(&self, event: NodeFenceEvent, evidence: NodeFenceEvidence) {
        self.apply(event, evidence);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn check_once_for_test(&self, catalog: &tunnel_catalog::SharedCatalog) {
        self.check_once(catalog).await;
    }
}
