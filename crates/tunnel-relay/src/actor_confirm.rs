//! Opt-in relay batching of HTTP response ACKs and read credit (M6-C955).
//! The sequence machine owns receipt. This module only delays publication.

use super::{DeviceSession, Direction, Frame, M2Stream, RelayActor, RotationPhase, SessionKey};
use tunnel_protocol::{MAX_PAYLOAD_LEN, rotation_control::StreamAck};

const FRAMES: u8 = 8;
const BYTES: usize = 64 * 1024;

impl DeviceSession {
    pub(super) fn pending_http_ack(&mut self, id: u64) -> Option<&mut PendingAck> {
        if !self.http_response_growth {
            return None;
        }
        let http = self.streams.get_mut(&id)?.http.as_mut()?;
        http.is_http_forward().then_some(&mut http.pending_ack)
    }

    /// Only called after the writer accepts DATA, FIN or RESET. A receipt
    /// can already have moved from the batch to the session's retry table.
    pub(super) fn http_ack_carried(&mut self, id: u64, through: u64) {
        if through == 0 && self.owed_acks.is_empty() {
            return;
        }
        let Some(pending) = self.pending_http_ack(id) else {
            return;
        };
        pending.cover(through);
        if self.take_covered_ack(id, through) {
            self.update_owed_ack_deadline(true);
        }
    }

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

/// A piggyback frees replay space, but existing exits retry parked writes
/// only on a standalone ACK or WINDOW_UPDATE. Count toward the next ACK
/// even when the receipt was carried or handed to the owed-ACK table.
#[derive(Debug, Default)]
pub(super) struct PendingAck {
    through: u64,
    frames: u8,
    bytes: usize,
    held: bool,
}

impl PendingAck {
    fn defer(&mut self, sequence: u64, len: usize, window: usize) -> bool {
        self.through = sequence;
        self.frames = self.frames.saturating_add(1);
        self.bytes = self.bytes.saturating_add(len);
        self.held = self.frames < FRAMES && self.bytes < BYTES.min(window / 8);
        self.held
    }

    pub(super) fn cover(&mut self, through: u64) {
        if through >= self.through {
            self.held = false;
        }
    }

    /// Only a successfully queued standalone ACK restarts the cadence.
    pub(super) fn queued(&mut self, through: u64) {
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
                let pending = &stream.http.as_ref()?.pending_ack;
                pending.held.then_some(StreamAck::new(id, pending.through))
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
        pending.queued(6);
        assert!(!pending.defer(8, 1, 1 << 20));
        pending.queued(8);
        assert!(pending.defer(9, BYTES - 1, 1 << 20));
        assert!(!pending.defer(10, 1, 1 << 20));
        pending.queued(10);
        assert!(!pending.defer(11, 16_384, 128 << 10));
        assert!(!pending.defer(11, 1, 0));
    }

    #[test]
    fn coverage_keeps_the_cadence_until_a_standalone_ack_is_queued() {
        let mut pending = PendingAck::default();
        assert!(pending.defer(1, BYTES - 1, 1 << 20));
        pending.cover(0);
        assert!(pending.held);
        pending.cover(1);
        assert!(!pending.held);
        assert!(!pending.defer(2, 1, 1 << 20));
        // The writer refused ACK 2. Carrying it pays the receipt but the
        // next DATA still needs to wake an exit waiting on replay space.
        pending.cover(2);
        pending.queued(1);
        assert!(!pending.defer(3, 1, 1 << 20));
        pending.queued(3);
        assert!(pending.defer(4, 1, 1 << 20));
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
