//! Opt-in relay batching of HTTP response ACKs and read credit (M6-C955).
//! The sequence machine owns receipt. This module only delays publication.

use super::{DeviceSession, Direction, Frame, M2Stream, RelayActor, RotationPhase, SessionKey};
use tunnel_protocol::{MAX_PAYLOAD_LEN, rotation_control::StreamAck};

const FRAMES: usize = 8;
const BYTES: usize = 64 * 1024;

impl DeviceSession {
    /// The existing small-256 response-growth negotiation gives HTTP exports
    /// 128 replay slots. An ordinary exit or a 9P export can have just four.
    pub(super) fn can_batch_confirmations(&self) -> bool {
        self.http_response_growth
            && self
                .active_carrier
                .as_ref()
                .is_some_and(|carrier| carrier.accepts_open_for(self))
            && self.rotation.as_ref().is_none_or(|rotation| {
                rotation.state.phase() == RotationPhase::Active
                    && rotation.attempt.is_none()
                    && rotation.candidate.is_none()
                    && rotation.recovery.is_none()
                    && rotation.pending_recovery.is_none()
            })
    }
}

/// The contiguous DATA prefix deliberately held for the next ACK. A full
/// writer transfers responsibility to the existing bounded owed-ACK table.
#[derive(Debug, Default)]
pub(super) struct PendingAck {
    through: u64,
    frames: usize,
    bytes: usize,
}

impl PendingAck {
    fn defer(&mut self, sequence: u64, len: usize, window: usize) -> bool {
        let bytes = self.bytes.saturating_add(len);
        if self.frames + 1 >= FRAMES || bytes >= BYTES.min(window / 8) {
            return false;
        }
        self.through = sequence;
        self.frames += 1;
        self.bytes = bytes;
        true
    }

    /// Only a queued frame carrying this ACK or a recorded debt covers it.
    pub(super) fn settle(&mut self, through: u64) {
        if self.through != 0 && through >= self.through {
            *self = Self::default();
        }
    }
}

impl M2Stream {
    pub(super) fn defer_http_ack(&mut self, sequence: u64, len: usize) -> bool {
        let incoming = self.sequence.direction(Direction::ConnectorToRelay);
        // received_bytes also counts DATA behind gaps. Count the bytes of
        // this frame only, and immediately ACK a gap or its closure.
        !self.terminal
            && !incoming.discarding_data()
            && incoming.recv_contiguous() == sequence
            && incoming.reorder_len() == 0
            && self.http.as_mut().is_some_and(|http| {
                let window = http.receive_window();
                http.is_http_forward() && http.pending_ack.defer(sequence, len, window)
            })
    }
}

impl RelayActor {
    pub(super) fn settle_batched_ack(&mut self, key: &SessionKey, id: u64, through: u64) {
        if let Some(http) = self
            .session_mut(key)
            .and_then(|session| session.streams.get_mut(&id))
            .and_then(|stream| stream.http.as_mut())
        {
            http.pending_ack.settle(through);
        }
    }

    /// Flush on the maintenance tick, on recovery activation and before
    /// QUIESCE. A full writer must still accept the ACK before its barrier.
    pub(super) fn flush_batched_acks(&mut self, key: &SessionKey) -> Result<bool, &'static str> {
        let Some(session) = self.session_for(key).filter(|s| s.http_response_growth) else {
            return Ok(true);
        };
        let Some(tx) = session.data_tx() else {
            return Ok(false);
        };
        let waiting = session
            .streams
            .iter()
            .filter_map(|(&id, stream)| {
                let through = stream.http.as_ref()?.pending_ack.through;
                (through != 0).then_some(StreamAck::new(id, through))
            })
            .collect::<Vec<_>>();
        if waiting.is_empty() && session.owed_acks.is_empty() {
            return Ok(true);
        }
        let (tx, budget, generation) =
            (tx.clone(), session.queue_budget.clone(), session.generation);
        self.retry_owed_acks(key);
        for ack in waiting {
            let bytes = Frame::ack(key.epoch, generation, ack.stream_id, ack.acknowledged)
                .encode()
                .map_err(|_| "INVALID_SEQUENCE")?;
            self.queue_ack_after_retry(key, &tx, &budget, bytes, generation, ack)?;
        }
        Ok(self.session_for(key).is_some_and(|session| {
            !session.owed_acks.iter().any(|(id, owed)| {
                owed.generation == session.generation
                    && session
                        .streams
                        .get(id)
                        .and_then(|stream| stream.http.as_ref())
                        .is_some_and(|http| http.is_http_forward())
            })
        }))
    }
}

/// Even an exit that cannot split a payload must be able to send a full
/// frame after all its earlier DATA has been read.
pub(super) const fn credit_can_wait(owed: u64, window: usize) -> bool {
    let window = window as u64;
    owed < window / 8
        && owed < BYTES as u64
        && window.saturating_sub(owed) >= MAX_PAYLOAD_LEN as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_covering_ack_resets_frame_and_byte_counts() {
        let mut pending = PendingAck::default();
        for sequence in 1..=7 {
            assert!(pending.defer(sequence, 1, 1 << 20));
        }
        pending.settle(6);
        assert!(!pending.defer(8, 1, 1 << 20));
        pending.settle(8);
        assert!(pending.defer(9, BYTES - 1, 1 << 20));
        assert!(!pending.defer(10, 1, 1 << 20));
        pending.settle(10);
        assert!(!pending.defer(11, 16_384, 128 << 10));
        assert!(!pending.defer(11, 1, 0));
    }

    #[test]
    fn credit_leaves_room_for_a_whole_frame() {
        assert!(!credit_can_wait(1, MAX_PAYLOAD_LEN));
        assert!(credit_can_wait(5, MAX_PAYLOAD_LEN + 5));
        assert!(!credit_can_wait(6, MAX_PAYLOAD_LEN + 5));
        assert!(credit_can_wait(16_383, 128 << 10));
        assert!(!credit_can_wait(16_384, 128 << 10));
        assert!(credit_can_wait(65_535, 1 << 20));
        assert!(!credit_can_wait(65_536, 1 << 20));
        assert!(!credit_can_wait(u64::MAX, 1));
    }
}
