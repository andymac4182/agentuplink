//! How the way to a peer does: its length, and what it loses.
//!
//! Every connection counts this for what its own side sends. The two relays
//! tell each other, because a lossy link shows only to whoever sends over it.

use std::{sync::Arc, time::Duration};

use super::{
    ClientConnection, PeerCarrier, PeerClient, PeerDestination, PeerLink, PeerServerDiagnostics,
    PoolCommand,
};

/// What one side has seen of the connections between two relays.
///
/// The counts are sums over the connections that are open, so they fall when
/// one closes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerPath {
    /// The round trip now. With several connections, the shortest.
    pub round_trip: Duration,
    /// Packets sent.
    pub sent: u64,
    /// Packets that had to be sent again.
    pub lost: u64,
}

impl PeerPath {
    /// Two connections of the same way.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        Self {
            round_trip: self.round_trip.min(other.round_trip),
            sent: self.sent.saturating_add(other.sent),
            lost: self.lost.saturating_add(other.lost),
        }
    }
}

impl PeerLink {
    /// `None` over TCP where the system does not say, which is everywhere but
    /// on Linux.
    fn path(&self) -> Option<PeerPath> {
        match self {
            Self::Quic(connection) => {
                let path = connection.stats().path;
                Some(PeerPath {
                    round_trip: path.rtt,
                    sent: path.sent_packets,
                    lost: path.lost_packets,
                })
            }
            Self::Tcp(link) => link.path().map(|path| PeerPath {
                round_trip: path.rtt,
                sent: path.sent,
                lost: path.sent_again,
            }),
        }
    }
}

impl PeerClient {
    /// What this side has seen of its own connections to `destination`.
    pub async fn path_to(&self, destination: &PeerDestination) -> Option<PeerPath> {
        let mut path = None;
        for client in self.with_its_nearby() {
            for connection in client.open_to(destination).await {
                // Missing TCP counts alongside QUIC must not look like a
                // loss-free link.
                let seen = connection.connection.path()?;
                path = Some(path.map_or(seen, |prior| seen.and(prior)));
            }
        }
        path
    }

    /// What the connections to `destination` run over, without those that
    /// [`Self::go_nearby`] opened. While they move, the one listed first.
    pub async fn stands_over(&self, destination: &PeerDestination) -> Option<PeerCarrier> {
        let open = self.open_to(destination).await;
        open.iter()
            .min_by_key(|connection| connection.carrier)
            .map(|connection| connection.runs_over)
    }

    async fn open_to(&self, destination: &PeerDestination) -> Vec<Arc<ClientConnection>> {
        let connections = self.ask_pool(|reply| PoolCommand::List { reply }).await;
        let mut connections = connections.unwrap_or_default();
        connections.retain(|connection| {
            let there = &connection.destination;
            there.address == destination.address
                && there.server_name == destination.server_name
                && !connection.connection.is_closed()
        });
        connections
    }
}

impl PeerServerDiagnostics {
    /// What this side has seen of the connections that `peer_node_id` opened:
    /// mostly the answers that it sent there.
    #[must_use]
    pub fn path_from(&self, peer_node_id: &str) -> Option<PeerPath> {
        self.slots
            .iter()
            .filter_map(|cell| cell.borrow().clone())
            .filter(|connection| {
                connection.peer_node_id == peer_node_id && !connection.connection.is_closed()
            })
            .try_fold(None, |prior, connection| {
                let seen = connection.connection.path()?;
                Some(Some(prior.map_or(seen, |prior| seen.and(prior))))
            })
            .flatten()
    }
}
