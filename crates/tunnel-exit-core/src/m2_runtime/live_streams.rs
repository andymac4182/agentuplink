//! The open streams of one exit, with running totals over them.
//!
//! Every admission of bytes asks what all streams hold, and every status asks
//! what all streams sent and received. Counting that afresh costs work for
//! each open stream at each step, so an exit with 250 calls spent almost all
//! of its one task counting.
//!
//! Only the last stream returned by `get_mut` or inserted can be absent
//! from the running totals. Asking for a different mutable stream ends the
//! previous borrow, so we can count that stream once and keep only the new one
//! out. Repeated queries then read at most one map entry.

use std::collections::BTreeMap;
use std::ops::Deref;

use tunnel_protocol::Direction;

use super::M2Stream;
use super::m2_http::DeviceHttpState;

/// Sums that wrap, so that taking a stream out always undoes counting it in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct StreamTotals {
    pub(super) retained_bytes: usize,
    pub(super) emitted: u64,
    pub(super) received: u64,
    pub(super) replay_frames: usize,
    pub(super) replay_bytes: usize,
    pub(super) unconfirmed: usize,
    pub(super) refreshing: usize,
    pub(super) buffered_inputs: usize,
}

impl StreamTotals {
    fn of(stream: &M2Stream) -> Self {
        let mut totals = Self {
            retained_bytes: stream
                .pending_bytes
                .wrapping_add(stream.record_buffer.len())
                .wrapping_add(
                    stream
                        .http
                        .as_deref()
                        .map_or(0, DeviceHttpState::retained_bytes),
                ),
            unconfirmed: usize::from(!stream.auth.confirmed()),
            refreshing: usize::from(stream.auth.refresh_in_flight()),
            buffered_inputs: stream.pending.len(),
            ..Self::default()
        };
        for direction in [Direction::ConnectorToRelay, Direction::RelayToConnector] {
            let state = stream.sequence.direction(direction);
            totals = totals.plus(Self {
                retained_bytes: state
                    .replay_bytes()
                    .wrapping_add(state.reorder_bytes())
                    .wrapping_add(state.ready_bytes()),
                emitted: state.last_emitted(),
                received: state.recv_contiguous(),
                replay_frames: state.replay_len(),
                replay_bytes: state.replay_bytes(),
                ..Self::default()
            });
        }
        totals
    }

    const fn plus(self, other: Self) -> Self {
        Self {
            retained_bytes: self.retained_bytes.wrapping_add(other.retained_bytes),
            emitted: self.emitted.wrapping_add(other.emitted),
            received: self.received.wrapping_add(other.received),
            replay_frames: self.replay_frames.wrapping_add(other.replay_frames),
            replay_bytes: self.replay_bytes.wrapping_add(other.replay_bytes),
            unconfirmed: self.unconfirmed.wrapping_add(other.unconfirmed),
            refreshing: self.refreshing.wrapping_add(other.refreshing),
            buffered_inputs: self.buffered_inputs.wrapping_add(other.buffered_inputs),
        }
    }

    const fn minus(self, other: Self) -> Self {
        Self {
            retained_bytes: self.retained_bytes.wrapping_sub(other.retained_bytes),
            emitted: self.emitted.wrapping_sub(other.emitted),
            received: self.received.wrapping_sub(other.received),
            replay_frames: self.replay_frames.wrapping_sub(other.replay_frames),
            replay_bytes: self.replay_bytes.wrapping_sub(other.replay_bytes),
            unconfirmed: self.unconfirmed.wrapping_sub(other.unconfirmed),
            refreshing: self.refreshing.wrapping_sub(other.refreshing),
            buffered_inputs: self.buffered_inputs.wrapping_sub(other.buffered_inputs),
        }
    }
}

/// Reads go to the map as before. Every way to change a stream is a method
/// here, so none can change without being loose.
#[derive(Default)]
pub(super) struct LiveStreams {
    /// Boxed: a stream is kilobytes, and the map moves its entries about.
    streams: BTreeMap<u64, Box<M2Stream>>,
    /// The totals of every stream that is not in `loose`.
    settled: StreamTotals,
    loose: Option<u64>,
    /// Bulk mutation is only used by tests; its many outstanding streams need a full recount.
    #[cfg(test)]
    recount_after_values_mut: bool,
}

impl Deref for LiveStreams {
    type Target = BTreeMap<u64, Box<M2Stream>>;

    fn deref(&self) -> &Self::Target {
        &self.streams
    }
}

impl LiveStreams {
    pub(super) fn totals(&self) -> StreamTotals {
        let totals = match self.loose {
            Some(id) => self.settled.plus(StreamTotals::of(&self.streams[&id])),
            None => self.settled,
        };
        #[cfg(test)]
        let totals = if self.recount_after_values_mut {
            self.streams
                .values()
                .fold(StreamTotals::default(), |sum, stream| {
                    sum.plus(StreamTotals::of(stream))
                })
        } else {
            totals
        };
        // Every debug build and test recounts at each question.
        debug_assert_eq!(
            totals,
            self.streams
                .values()
                .fold(StreamTotals::default(), |sum, stream| {
                    sum.plus(StreamTotals::of(stream))
                }),
            "a stream changed without being counted again"
        );
        totals
    }

    pub(super) fn get_mut(&mut self, id: &u64) -> Option<&mut M2Stream> {
        if self.loose == Some(*id) {
            return self.streams.get_mut(id).map(Box::as_mut);
        }
        self.settle();
        let stream = self.streams.get_mut(id)?;
        self.settled = self.settled.minus(StreamTotals::of(stream));
        self.loose = Some(*id);
        Some(stream.as_mut())
    }

    pub(super) fn insert(&mut self, id: u64, stream: M2Stream) -> Option<Box<M2Stream>> {
        let replaced = self.remove(&id);
        self.settle();
        self.streams.insert(id, Box::new(stream));
        self.loose = Some(id);
        replaced
    }

    pub(super) fn remove(&mut self, id: &u64) -> Option<Box<M2Stream>> {
        let removed = self.streams.remove(id)?;
        if self.loose == Some(*id) {
            self.loose = None;
        } else {
            self.settled = self.settled.minus(StreamTotals::of(&removed));
        }
        Some(removed)
    }

    #[cfg(test)]
    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut M2Stream> {
        self.settled = StreamTotals::default();
        self.loose = None;
        self.recount_after_values_mut = true;
        self.streams.values_mut().map(Box::as_mut)
    }

    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    fn settle(&mut self) {
        if let Some(id) = self.loose.take() {
            self.settled = self.settled.plus(StreamTotals::of(&self.streams[&id]));
        }
    }
}
