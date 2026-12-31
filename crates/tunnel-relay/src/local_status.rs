//! Opt-in, same-user Unix-socket status for the `tunnel-relay` process.
//!
//! The wire response is an explicit projection of the engine and membership
//! snapshots. It never serializes either internal snapshot directly.

mod schema;
#[cfg(test)]
#[path = "local_status/tests.rs"]
mod tests;
#[cfg(unix)]
mod unix;
#[cfg(not(unix))]
mod unsupported;

#[cfg(unix)]
use std::time::Duration;
use std::{io, path::Path};

#[cfg(unix)]
use tunnel_relay::{MembershipSnapshot, RelayStatusSnapshot};
use tunnel_relay::{RunningRelay, startup::ClusterRelay};

#[cfg(unix)]
const REQUEST: &[u8; 9] = b"status/1\n";
#[cfg(unix)]
const IO_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(unix)]
const MIN_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(1);
#[cfg(unix)]
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const MAX_SOCKET_PATH_BYTES: usize = 100;

pub use schema::{RelayLocalStatus, StatusClientError};

/// The serving relay's existing typed snapshots. The status request has no
/// tenant or device selector, so one Unix UID sees one redacted relay view.
pub enum SnapshotSource<'a> {
    Single(&'a RunningRelay),
    Cluster(&'a ClusterRelay),
}

#[cfg(unix)]
impl SnapshotSource<'_> {
    async fn read(self) -> Result<(RelayStatusSnapshot, Option<MembershipSnapshot>), ()> {
        match self {
            Self::Single(relay) => relay
                .relay_status_snapshot()
                .await
                .map(|snapshot| (snapshot, None))
                .map_err(|_| ()),
            Self::Cluster(relay) => {
                let snapshot = relay
                    .running
                    .relay_status_snapshot()
                    .await
                    .map_err(|_| ())?;
                Ok((snapshot, Some(relay.membership_snapshot())))
            }
        }
    }
}

#[cfg(unix)]
pub use unix::StatusIpc;
#[cfg(not(unix))]
pub use unsupported::StatusIpc;

/// Query an opt-in status socket using the caller's effective UID.
pub async fn query(path: &Path) -> Result<RelayLocalStatus, StatusClientError> {
    #[cfg(unix)]
    {
        unix::query(path).await
    }
    #[cfg(not(unix))]
    {
        unsupported::query(path).await
    }
}
