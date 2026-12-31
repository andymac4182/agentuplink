//! Project the actor's existing roster and acknowledged fences into local status.

use super::{Direction, FenceSnapshot, M2Actor, M2Stream};
use crate::stream_cursors::confirmed_cursor;
use crate::{StreamCursorEntry, StreamCursorReport, StreamDirectionProgress};

impl M2Actor {
    /// Copy a small, ordered prefix of the owner actor's stream state. The
    /// live stream table and immutable fence roster are already ordered, so
    /// this path needs neither an allocation nor a sort on status turns.
    pub(super) fn stream_cursor_report(
        &self,
        [peer_frozen, local_frozen]: [bool; 2],
        [peer_drained, local_drained]: [bool; 2],
    ) -> StreamCursorReport {
        // The order is relay to connector, then connector to relay. Only the
        // current attempt may lend its fences to the status projection.
        let peer = self.peer_fence.as_deref().filter(|_| peer_frozen);
        let local = self.local_fence.as_deref().filter(|_| local_frozen);
        let entry = |index: usize, stream_id, stream: Option<&M2Stream>| {
            let progress = |direction, fence: Option<&FenceSnapshot>, drained: bool| {
                let state = stream.map(|stream| stream.sequence.direction(direction));
                let immutable_fence = fence.and_then(|fence| {
                    // Rotation accepts only snapshots in the exact QUIESCE
                    // roster order, including streams whose fence is zero.
                    fence
                        .entries
                        .get(index)
                        .filter(|f| f.stream_id == stream_id)
                        .map(|f| f.last_emitted)
                });
                StreamDirectionProgress {
                    last_emitted: state.map_or(0, |state| state.last_emitted()),
                    peer_acked: state.map_or(0, |state| state.peer_acked()),
                    recv_contiguous: state.map_or(0, |state| state.recv_contiguous()),
                    delivered_contiguous: state.map_or(0, |state| state.delivered_contiguous()),
                    immutable_fence,
                    // Rotation rejects both ACKs above and ACKs below the
                    // immutable fence. No second copy of the proof is needed.
                    drain_ack: confirmed_cursor(immutable_fence, drained),
                }
            };
            StreamCursorEntry {
                stream_id,
                connector_to_relay: progress(Direction::ConnectorToRelay, local, local_drained),
                relay_to_connector: progress(Direction::RelayToConnector, peer, peer_drained),
            }
        };
        if let Some(roster) = local.or(peer) {
            StreamCursorReport::prefix(roster.entries.iter().enumerate().map(|(index, fence)| {
                entry(
                    index,
                    fence.stream_id,
                    self.streams.get(&fence.stream_id).map(Box::as_ref),
                )
            }))
        } else {
            StreamCursorReport::prefix(
                self.streams
                    .iter()
                    .enumerate()
                    .map(|(index, (&id, stream))| entry(index, id, Some(stream.as_ref()))),
            )
        }
    }
}
