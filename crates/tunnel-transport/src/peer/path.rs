//! How the way to a peer does: its length, and what it loses.
//!
//! Every connection counts this for what its own side sends. The two relays
//! tell each other, because a lossy link shows only to whoever sends over it.

use std::{sync::Arc, time::Duration};

use tokio::sync::Semaphore;

// A kernel query can block on older Linux versions. Keep the permit inside
// the worker, even if the requesting health stream times out or disappears.
static READERS: Semaphore = Semaphore::const_new(4);
const READ_TIMEOUT: Duration = Duration::from_millis(150);

async fn read_counts<T: Send + 'static>(
    slots: &'static Semaphore,
    read: impl FnOnce() -> Option<T> + Send + 'static,
) -> Option<T> {
    let permit = slots.try_acquire().ok()?;
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read()
    });
    tokio::time::timeout(READ_TIMEOUT, worker)
        .await
        .ok()?
        .ok()?
}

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
    async fn path(&self) -> Option<PeerPath> {
        match self {
            Self::Quic(connection) => {
                let path = connection.stats().path;
                Some(PeerPath {
                    round_trip: path.rtt,
                    sent: path.sent_packets,
                    lost: path.lost_packets,
                })
            }
            Self::Tcp(link) => {
                let reader = link.path_reader()?;
                let path = read_counts(&READERS, move || reader.read().ok()).await?;
                Some(PeerPath {
                    round_trip: path.rtt,
                    sent: path.sent,
                    lost: path.sent_again,
                })
            }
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
                let seen = connection.connection.path().await?;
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
    pub async fn path_from(&self, peer_node_id: &str) -> Option<PeerPath> {
        let mut path = None;
        for slot in self.slots.iter() {
            let Some(connection) = slot.borrow().clone() else {
                continue;
            };
            if connection.peer_node_id == peer_node_id && !connection.connection.is_closed() {
                let seen = connection.connection.path().await?;
                path = Some(path.map_or(seen, |prior| seen.and(prior)));
            }
        }
        path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stalled_path_read_does_not_block_the_runtime_or_free_its_slot() {
        static SLOT: Semaphore = Semaphore::const_new(1);
        let (release, wait) = std::sync::mpsc::channel();
        let (started, ready) = tokio::sync::oneshot::channel();
        let blocked = tokio::spawn(read_counts(&SLOT, move || {
            let _ = started.send(());
            wait.recv_timeout(Duration::from_secs(5)).ok()
        }));
        ready.await.expect("reader started");
        assert_eq!(blocked.await.unwrap(), None);
        assert_eq!(SLOT.available_permits(), 0);
        assert_eq!(read_counts(&SLOT, || Some(())).await, None);
        release.send(()).expect("reader still running");
        let _permit = tokio::time::timeout(Duration::from_secs(2), SLOT.acquire())
            .await
            .unwrap()
            .unwrap();
    }
}
