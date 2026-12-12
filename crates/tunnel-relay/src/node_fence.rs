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
//!   ([`NodeFence::establish`]).  The write is unconditional: the last
//!   process of a node to start holds the fence.
//! - **The catalog's owner scripts** let the boot the fence names take over
//!   a live record written by an earlier boot of the same node, and refuse
//!   every owner write by a boot the fence does not name.
//! - **While it runs**, the relay extends its fence every
//!   [`NODE_FENCE_REFRESH`] ([`NodeFence::spawn_refresh`]).  The refresh
//!   never replaces another boot's fence; it is also how a relay with no
//!   session to renew learns that a newer process started.
//! - **A relay that learns it is fenced** -- from a refused claim, a refused
//!   renewal or a refresh -- is fenced for good ([`NodeFencePhase::Fenced`]
//!   has no way out).  It ends its sessions with [`NODE_FENCED`], answers
//!   `/readyz` not ready, refuses device registrations, stops refreshing and
//!   never writes the fence again.  It keeps running: a process that exited
//!   would be restarted by its service manager, take the fence back, and the
//!   two processes would steal each other's devices for as long as both ran.
//!
//! Diagnostics are identifiers, a phase and counters only.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio_util::sync::CancellationToken;
use tunnel_catalog::{
    CatalogError, NodeFenceState, RelayBeacon, SharedCatalog, clock::MAX_CLUSTER_CLOCK_SKEW,
};

/// The fence's lifetime in the catalog.  It only has to outlive every owner
/// record a fenced boot could still hold: such a record was last renewed
/// before the fence swap and lapses within one owner lease plus the accepted
/// clock skew, so a fence that lasts longer than that cannot lapse while a
/// fenced boot still has a live record to renew.  Four leases leave room for
/// a long catalog outage before the fence has to be restored.
pub const NODE_FENCE_TTL: Duration = Duration::from_secs(120);

/// How often a running relay extends its fence, and so the longest a relay
/// with nothing to renew takes to notice a newer process of its node.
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
        >= crate::config::MAX_OWNER_LEASE.as_secs()
            + MAX_CLUSTER_CLOCK_SKEW.as_secs()
            + 4 * NODE_FENCE_REFRESH.as_secs()
);

/// Typed session close reason when this relay ends a device session because
/// a newer process of its node holds the node's boot fence.
pub(crate) const NODE_FENCED: &str = "NODE_FENCED";

/// What a fenced relay answers a device registration with.  Untyped to the
/// device, so its reconnect loop retries and reaches the newer process.
pub(crate) const NODE_FENCED_REFUSAL: &str = "relay node fence is held by a newer process";

/// Where the relay learned that it is fenced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeFenceEvidence {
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

/// The fence state machine.  `Fenced` is absorbing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NodeFencePhase {
    /// No newer process of this node has been observed.
    Held = 0,
    /// A newer process of this node holds the fence.  Final.
    Fenced = 1,
}

/// One observation of the fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeFenceEvent {
    /// The catalog confirmed this boot holds (or restored) the fence.
    Confirmed,
    /// The catalog reported another boot's fence.
    Lost,
}

impl NodeFencePhase {
    /// The only transition.  Nothing leaves `Fenced`: a later confirmation
    /// (which the catalog never gives a fenced boot while the fence lives)
    /// cannot make a relay that ended its sessions serve again.
    pub(crate) const fn on_event(self, event: NodeFenceEvent) -> Self {
        match (self, event) {
            (Self::Held, NodeFenceEvent::Confirmed) => Self::Held,
            (Self::Held, NodeFenceEvent::Lost) | (Self::Fenced, _) => Self::Fenced,
        }
    }

    const fn decode(value: u8) -> Self {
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

/// Payload-free counters of this relay's fence activity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeFenceDiagnostics {
    pub phase: NodeFencePhase,
    /// Refreshes the catalog answered `held`.
    pub refreshes: u64,
    /// Refreshes that failed or exceeded their deadline.  Each is retried on
    /// the next period and changes nothing else.
    pub refresh_failures: u64,
}

/// This relay process's view of its node's boot fence.
pub struct NodeFence {
    identity: RelayBeacon,
    /// The encoded [`NodeFencePhase`].  Only ever moves to `Fenced`.
    phase: AtomicU8,
    refreshes: AtomicU64,
    refresh_failures: AtomicU64,
}

impl NodeFence {
    pub(crate) fn new(deployment_incarnation: &str, node_id: &str, boot_id: &str) -> Arc<Self> {
        Arc::new(Self {
            identity: RelayBeacon {
                deployment_incarnation: deployment_incarnation.to_owned(),
                node_id: node_id.to_owned(),
                boot_id: boot_id.to_owned(),
            },
            phase: AtomicU8::new(NodeFencePhase::Held as u8),
            refreshes: AtomicU64::new(0),
            refresh_failures: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn phase(&self) -> NodeFencePhase {
        NodeFencePhase::decode(self.phase.load(Ordering::Acquire))
    }

    /// Whether a newer process of this node holds the fence.  Final once
    /// true.  Reads one atomic.
    #[must_use]
    pub fn is_fenced(&self) -> bool {
        self.phase() == NodeFencePhase::Fenced
    }

    #[must_use]
    pub fn diagnostics(&self) -> NodeFenceDiagnostics {
        NodeFenceDiagnostics {
            phase: self.phase(),
            refreshes: self.refreshes.load(Ordering::Relaxed),
            refresh_failures: self.refresh_failures.load(Ordering::Relaxed),
        }
    }

    /// Apply one observation; logs the single transition to `Fenced`.
    fn apply(&self, event: NodeFenceEvent, evidence: NodeFenceEvidence) {
        let next = self.phase().on_event(event);
        let previous = NodeFencePhase::decode(self.phase.fetch_max(next as u8, Ordering::AcqRel));
        if previous == NodeFencePhase::Held && next == NodeFencePhase::Fenced {
            tracing::error!(
                node_id = %self.identity.node_id,
                boot_id = %self.identity.boot_id,
                phase = "node_fenced",
                evidence = evidence.label(),
                "a newer relay process of this node holds the node boot fence; this process \
                 ends its device sessions, is not ready and will not serve again"
            );
        }
    }

    /// Record that the catalog refused an owner write as fenced.  Returns
    /// whether `error` was that refusal.
    pub(crate) fn observe_refusal(
        &self,
        error: &CatalogError,
        evidence: NodeFenceEvidence,
    ) -> bool {
        let fenced = error.is_node_fenced();
        if fenced {
            self.apply(NodeFenceEvent::Lost, evidence);
        }
        fenced
    }

    /// Take the node's fence for this boot before the relay serves anything.
    ///
    /// Bounded: at most [`NODE_FENCE_ESTABLISH_ATTEMPTS`] attempts of
    /// [`NODE_FENCE_OPERATION_DEADLINE`] each, with a doubling wait from
    /// [`NODE_FENCE_ESTABLISH_BACKOFF`] between them.  The write is the same
    /// for every attempt, so repeating one whose reply was lost is safe.
    ///
    /// # Errors
    /// [`NodeFenceNotEstablished`] when no attempt was acknowledged; the
    /// relay then does not start.
    pub(crate) async fn establish(
        &self,
        catalog: &SharedCatalog,
    ) -> Result<(), NodeFenceNotEstablished> {
        let mut backoff = NODE_FENCE_ESTABLISH_BACKOFF;
        let mut attempts = 0;
        loop {
            attempts += 1;
            let cause = match tokio::time::timeout(
                NODE_FENCE_OPERATION_DEADLINE,
                catalog.establish_node_fence(&self.identity, NODE_FENCE_TTL),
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

    /// One bounded refresh.  A fenced relay refreshes nothing.
    pub(crate) async fn refresh_once(&self, catalog: &SharedCatalog) {
        if self.is_fenced() {
            return;
        }
        match tokio::time::timeout(
            NODE_FENCE_OPERATION_DEADLINE,
            catalog.refresh_node_fence(&self.identity, NODE_FENCE_TTL),
        )
        .await
        {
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

    /// Refresh every `period` until `cancel` fires or the relay is fenced.
    pub(crate) fn spawn_refresh(
        self: &Arc<Self>,
        catalog: SharedCatalog,
        period: Duration,
        cancel: CancellationToken,
    ) {
        let fence = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The fence was written a moment ago; the first refresh is due
            // one period later.
            ticker.tick().await;
            while !fence.is_fenced() {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => fence.refresh_once(&catalog).await,
                }
            }
        });
    }
}

#[cfg(test)]
#[path = "node_fence_tests.rs"]
mod tests;
