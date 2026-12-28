//! The open streams of one exit, with running totals over them.
//!
//! Every admission of bytes asks what all streams hold, and every status asks
//! what all streams sent and received. Counting that afresh costs work for
//! each open stream at each step, so an exit with 250 calls spent almost all
//! of its one task counting.
//!
//! A stream is counted into `settled` once nothing may change it. The few
//! streams that were handed out for a change stay in `loose` and are counted
//! when somebody asks, so a total is exact at any moment, also between two
//! changes of the same stream.

use std::collections::BTreeMap;
use std::ops::Deref;

use tunnel_protocol::Direction;

use super::M2Stream;
use super::m2_http::DeviceHttpState;

/// How many streams may be loose. A turn of the actor touches one or two.
const MAX_LOOSE: usize = 4;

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
                        .as_ref()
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
    loose: Vec<u64>,
}

impl Deref for LiveStreams {
    type Target = BTreeMap<u64, Box<M2Stream>>;

    fn deref(&self) -> &Self::Target {
        &self.streams
    }
}

impl LiveStreams {
    pub(super) fn totals(&self) -> StreamTotals {
        let totals = self
            .loose
            .iter()
            .filter_map(|id| self.streams.get(id))
            .fold(self.settled, |sum, stream| {
                sum.plus(StreamTotals::of(stream))
            });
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
        if !self.loose.contains(id) {
            let counted = StreamTotals::of(self.streams.get(id)?);
            self.settled = self.settled.minus(counted);
            self.loosen(*id);
        }
        self.streams.get_mut(id).map(Box::as_mut)
    }

    pub(super) fn insert(&mut self, id: u64, stream: M2Stream) -> Option<Box<M2Stream>> {
        let replaced = self.remove(&id);
        self.streams.insert(id, Box::new(stream));
        self.loosen(id);
        replaced
    }

    pub(super) fn remove(&mut self, id: &u64) -> Option<Box<M2Stream>> {
        let removed = self.streams.remove(id)?;
        if let Some(at) = self.loose.iter().position(|loose| loose == id) {
            self.loose.remove(at);
        } else {
            self.settled = self.settled.minus(StreamTotals::of(&removed));
        }
        Some(removed)
    }

    #[cfg(test)]
    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut M2Stream> {
        self.settled = StreamTotals::default();
        self.loose = self.streams.keys().copied().collect();
        self.streams.values_mut().map(Box::as_mut)
    }

    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    /// `id` is in no total now. Make room for it by settling the oldest.
    fn loosen(&mut self, id: u64) {
        while self.loose.len() >= MAX_LOOSE {
            let oldest = self.loose.remove(0);
            if let Some(stream) = self.streams.get(&oldest) {
                self.settled = self.settled.plus(StreamTotals::of(stream));
            }
        }
        self.loose.push(id);
    }
}
