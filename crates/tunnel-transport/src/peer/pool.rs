//! What [`mesh_transport::pool`] needs to know about relay peers.
//!
//! The pool there owns checkout, reuse, dial turns, drains and idle eviction.
//! This is the relay's side of it: how a peer is named, when a connection may
//! be reused, and the bounds.

use std::{
    net::SocketAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use mesh_transport::pool::{Admission, LinkKey, LinkUsage, Pool, PoolError, PoolLimits, PoolLink};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{
    CAPACITY_RELEASE_GRACE, ClientConnection, PeerDestination, PeerTransportError,
    PeerTransportLimits, SharedPeerPins, VerifyPinSnapshot, choice::Choices,
};

/// One client's connections. Started by the first asynchronous use of the
/// client: constructing one needs no runtime.
pub(super) type PeerPool = Arc<OnceLock<Pool<Choices>>>;

/// Names one connection of a [`PeerPool`].
pub(super) type PeerKey = LinkKey<PeerRoute, PeerPolicyId>;

/// Where a relay is, the name its certificate has to carry, and its canonical
/// identity when one was supplied by membership routing.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct PeerRoute {
    address: SocketAddr,
    server_name: String,
    peer_id: Option<String>,
}

/// The local identity and the carriers a client connects with. Every client
/// that is given others gets an id of its own, so clones of one client that
/// differ in them never use each other's connections.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct PeerPolicyId(u64);

impl PeerPolicyId {
    /// An id that nothing else in this process has.
    pub(super) fn unique() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl PeerDestination {
    /// Moves the name: a checkout of a pooled connection copies nothing.
    pub(super) fn into_key(self, policy: PeerPolicyId) -> PeerKey {
        PeerKey {
            destination: PeerRoute {
                address: self.address,
                server_name: self.server_name,
                peer_id: self.peer_id,
            },
            policy,
            link: self.link,
        }
    }

    pub(super) fn from_key(key: PeerKey) -> Self {
        Self {
            address: key.destination.address,
            server_name: key.destination.server_name,
            peer_id: key.destination.peer_id,
            link: key.link,
        }
    }
}

/// The most connections a client keeps draining under a superseded local
/// peer identity at once.
///
/// Each drained predecessor has exactly one replacement dialed under the
/// current identity, so this bounds the **additional outbound** connections a
/// rotation adds to four.  `docs/cluster.md` budgets "at most four additional
/// key-rotation replacement connections per node across both directions";
/// this constant enforces the outbound half.  The inbound half -- connections
/// peers opened to this relay under its predecessor -- is not replaced by
/// this relay at all (task row M8-C47), so it adds none.  When the bound is
/// reached, a destination keeps using its predecessor connection -- whose key
/// is still approved during the overlap -- instead of tearing it down.
pub const MAX_ROTATION_DRAINING_CONNECTIONS: usize = 4;

/// The most requests that wait for the dial of one connection. Far more than
/// one relay is sized for: it only keeps the line finite. Further ones are
/// refused with [`PeerTransportError::Capacity`].
const MAX_DIAL_WAITERS: usize = 65_536;

impl PeerTransportLimits {
    pub(super) fn pool(&self) -> PoolLimits {
        PoolLimits {
            max_destinations: self.max_destinations,
            max_links: self.max_connections,
            reserved_links: self.kept_back(),
            max_streams_per_link: self.max_streams_per_connection,
            max_waiters: MAX_DIAL_WAITERS,
            // With several links, the eighth that is kept for replacements.
            max_draining: if self.spread {
                self.for_successors()
            } else {
                MAX_ROTATION_DRAINING_CONNECTIONS
            },
            spread: self.spread,
            permit_grace: CAPACITY_RELEASE_GRACE,
            drain_timeout: self.drain_timeout,
        }
    }
}

impl From<PoolError> for PeerTransportError {
    fn from(error: PoolError) -> Self {
        match error {
            PoolError::InvalidLimits => Self::InvalidLimits,
            PoolError::Capacity => Self::Capacity,
            PoolError::Timeout => Self::Timeout,
            PoolError::Cancelled => Self::Cancelled,
            PoolError::LinkClosed => Self::Quic("peer connection is closed".to_owned()),
        }
    }
}

/// What a caller trusts when the pool decides whether a connection can be
/// checked out. Pin membership is read at each decision so a dial that began
/// under an earlier revision cannot be admitted after a replacement.
pub(super) struct PeerAdmission {
    pub(super) pin_provider: SharedPeerPins,
    pub(super) local_identity: Option<Arc<crate::RotatingPeerIdentity>>,
}

impl Admission<ClientConnection> for PeerAdmission {
    fn admits(&self, connection: &ClientConnection) -> bool {
        self.pin_provider
            .snapshot()
            .verify(&connection.identity)
            .is_ok()
    }

    fn epoch(&self) -> u64 {
        let identity = self.local_identity.as_ref();
        identity.map_or(0, |identity| identity.generation())
    }
}

impl PoolLink for ClientConnection {
    type Error = PeerTransportError;

    fn usage(&self) -> &LinkUsage {
        &self.usage
    }

    fn cancelled(&self) -> &CancellationToken {
        &self.cancel
    }

    fn is_closed(&self) -> bool {
        self.connection.is_closed()
    }

    fn permits_installation(&self) -> bool {
        self.pin_provider.snapshot().verify(&self.identity).is_ok()
    }

    fn close(&self) {
        self.close_for_shutdown();
    }

    async fn shutdown(&self, deadline: Instant) -> Result<(), PeerTransportError> {
        self.shutdown_until(deadline).await.inspect_err(|error| {
            // One whose peer went silent, for example, reports a timeout.
            tracing::debug!(%error, "a closed relay peer connection had failed");
        })
    }

    fn epoch(&self) -> u64 {
        self.local_generation
    }

    fn rank(&self) -> usize {
        self.carrier
    }

    fn is_silent(&self) -> bool {
        self.is_silent()
    }

    fn refuses_requests(&self) -> bool {
        self.peer_closes_over_tcp()
    }
}
