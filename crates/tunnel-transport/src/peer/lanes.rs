//! Several connections to one peer.
//!
//! A client keeps one pool for each connection it may have to a destination,
//! its lanes. Everything uses the first one until that is busy, and then a
//! request goes to a lane that is quiet. So a small call does not wait behind
//! a transfer that fills the connection, and several transfers are not held
//! to what one flow or one processor can carry.
//!
//! The second lane is dialed with the first: a handshake takes several round
//! trips, so one that began with a transfer would come too late for the calls
//! that wait longest, those in the transfer's first second. Each later lane is
//! dialed when the one before it is busy.
//!
//! A stream stays on the connection it was opened on.

use std::{
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{sync::Notify, time::Instant};

use super::{
    ClientConnection, PeerClient, PeerConnectionHandle, PeerDestination, PeerPoolShared,
    PeerTransportError, PoolCommand,
};

/// The most connections a client keeps to one peer.
pub const MAX_PEER_LANES: usize = 8;

/// Bytes are counted over this long, and the period before it.
const PERIOD: Duration = Duration::from_millis(250);

/// A connection that carried this much in a period is busy: about what a TCP
/// connection has under way before its window has grown.
const BUSY: u64 = 256 * 1024;

/// What a connection carried lately, both ways.
pub(super) struct Load {
    began: Instant,
    period: AtomicU64,
    now: AtomicU64,
    before: AtomicU64,
    /// Told once a period when the connection becomes busy.
    busy: Notify,
}

impl Load {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            began: Instant::now(),
            period: AtomicU64::new(0),
            now: AtomicU64::new(0),
            before: AtomicU64::new(0),
            busy: Notify::new(),
        })
    }

    fn period(&self) -> u64 {
        (self.began.elapsed().as_millis() / PERIOD.as_millis()) as u64
    }

    /// Count `bytes`. Two callers that meet at the end of a period can count
    /// a few bytes in the wrong one, which changes nothing that matters.
    pub(super) fn moved(&self, bytes: usize) {
        let period = self.period();
        let last = self.period.load(Ordering::Acquire);
        if period != last
            && self
                .period
                .compare_exchange(last, period, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let carried = self.now.swap(0, Ordering::AcqRel);
            let before = if period == last + 1 { carried } else { 0 };
            self.before.store(before, Ordering::Release);
        }
        let before = self.now.fetch_add(bytes as u64, Ordering::AcqRel);
        if before < BUSY && before + bytes as u64 >= BUSY {
            self.busy.notify_one();
        }
    }

    /// Bytes in this period and the one before.
    fn recent(&self) -> u64 {
        let now = self.now.load(Ordering::Acquire);
        match self.period() - self.period.load(Ordering::Acquire).min(self.period()) {
            0 => now + self.before.load(Ordering::Acquire),
            1 => now,
            _ => 0,
        }
    }
}

impl ClientConnection {
    /// Whether a new request can go here without waiting.
    fn takes_requests(&self) -> bool {
        !self.connection.is_closed()
            && !self.cancel.is_cancelled()
            && !self.phase().remote_goaway()
            && self.stream_permits.available_permits() > 0
    }
}

impl PeerClient {
    /// Keep up to `connections` to each destination instead of one. Each one
    /// after the second is dialed when the one before it is busy.
    ///
    /// The connections of all of them count against
    /// [`super::PeerTransportLimits::max_connections`], here and at the peer.
    #[must_use]
    pub fn with_connections(mut self, connections: usize) -> Self {
        self.pools = fresh_pools(connections.clamp(1, MAX_PEER_LANES));
        self.state = self.pools[0].clone();
        self
    }

    /// This client, on one lane.
    fn on(&self, lane: &Arc<PeerPoolShared>) -> Self {
        let mut client = self.clone();
        client.state = lane.clone();
        client
    }

    /// Return a pooled connection, dialing at most once concurrently for this
    /// destination.
    pub async fn connect(
        &self,
        destination: PeerDestination,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        if self.pools.len() > 1
            && let Some(lane) = self.quiet_lane(&destination).await
            && let Ok(connection) = self.on(&lane).connect_here(destination.clone()).await
        {
            return Ok(connection);
        }
        self.connect_here(destination).await
    }

    /// The connected lane after the first to use, if that one is busy.
    async fn quiet_lane(&self, destination: &PeerDestination) -> Option<Arc<PeerPoolShared>> {
        let mut least = None;
        for (n, lane) in self.pools.iter().enumerate() {
            let Some(connection) = self.on(lane).pooled(destination).await else {
                // Without a first connection there is nothing to spare.
                if n == 0 {
                    return None;
                }
                continue;
            };
            let recent = if connection.takes_requests() {
                connection.load.recent()
            } else if n == 0 {
                u64::MAX
            } else {
                continue;
            };
            if least.as_ref().is_none_or(|(least, _, _)| recent < *least) {
                least = Some((recent, n, lane));
            }
            if recent < BUSY {
                break;
            }
        }
        least.and_then(|(_, n, lane)| (n > 0).then(|| lane.clone()))
    }

    /// This lane's connection to `destination`, if it has one.
    async fn pooled(&self, destination: &PeerDestination) -> Option<Arc<ClientConnection>> {
        self.state.commands.get()?;
        let destination = destination.clone();
        self.ask_pool(|reply| PoolCommand::Get { destination, reply })
            .await
            .flatten()
    }

    /// Dial the lane after this connection's: the second at once, a later one
    /// when this connection becomes busy, and again if it has gone by then.
    pub(super) fn dial_next_when_busy(&self, connection: &Arc<ClientConnection>) {
        let lane = self
            .pools
            .iter()
            .position(|lane| Arc::ptr_eq(lane, &self.state));
        let Some(next) = lane.map(|lane| lane + 1).filter(|n| *n < self.pools.len()) else {
            return;
        };
        let (load, cancel) = (connection.load.clone(), connection.cancel.clone());
        let destination = connection.destination.clone();
        // It must not keep the pools, and so their connections, alive.
        let pools: Weak<[Arc<PeerPoolShared>]> = Arc::downgrade(&self.pools);
        let mut client = self.clone();
        client.pools = fresh_pools(1);
        client.state = client.pools[0].clone();
        tokio::spawn(async move {
            let mut wait = next > 1;
            loop {
                if wait {
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        () = load.busy.notified() => {}
                    }
                }
                wait = true;
                let Some(pools) = pools.upgrade() else { return };
                let mut lane = client.on(&pools[next]);
                lane.pools = pools;
                if lane.pooled(&destination).await.is_none()
                    && let Err(error) = lane.connect_here(destination.clone()).await
                {
                    tracing::debug!(%error, "no further connection to this relay");
                }
                drop(lane);
                // Not again at once when the peer has no room.
                tokio::time::sleep(PERIOD * 4).await;
            }
        });
    }
}

pub(super) fn fresh_pools(connections: usize) -> Arc<[Arc<PeerPoolShared>]> {
    (0..connections).map(|_| PeerPoolShared::new()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_connection_is_busy_while_it_carries_much() {
        let load = Load::new();
        assert_eq!(load.recent(), 0);
        load.moved(BUSY as usize - 1);
        assert!(load.recent() < BUSY);
        load.moved(1);
        load.busy.notified().await;
        assert_eq!(load.recent(), BUSY);
        // It stays so into the next period, and no longer.
        tokio::time::advance(PERIOD).await;
        load.moved(10);
        assert_eq!(load.recent(), BUSY + 10);
        tokio::time::advance(PERIOD).await;
        assert_eq!(load.recent(), 10);
        tokio::time::advance(PERIOD).await;
        assert_eq!(load.recent(), 0);
    }
}
