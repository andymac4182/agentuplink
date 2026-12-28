//! Opt-in relay batching of HTTP response ACKs and read credit (M6-C955).
//! The sequence machine owns receipt. This module only delays publication.

use std::sync::atomic::{AtomicU8, Ordering};

use super::{
    Command, DeviceSession, Direction, Frame, M2Stream, QueueBudget, RelayActor, RotationPhase,
    SessionKey, Terminal, queue_flow_control,
};
use tokio::sync::mpsc;
use tunnel_protocol::{HEADER_LEN, MAX_PAYLOAD_LEN, rotation_control::StreamAck};

const FRAMES: u8 = 8;
const BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
#[repr(u8)]
enum RetryState {
    Idle,
    Waiting,
    Posted,
}

/// A queue release can precede the next actor command by a whole maintenance
/// tick. Signal the owner once, without reserving a writer slot or keeping a
/// session alive. A full actor mailbox leaves the next command or tick to retry.
#[derive(Debug)]
pub(super) struct AckRetry {
    state: AtomicU8,
    owner: mpsc::WeakSender<Command>,
    key: SessionKey,
}

impl AckRetry {
    pub(super) fn arm<'a>(
        budget: &'a QueueBudget,
        owner: &mpsc::Sender<Command>,
        key: &SessionKey,
    ) -> &'a Self {
        let retry = budget.usage.ack_retry.get_or_init(|| {
            Box::new(Self {
                state: AtomicU8::new(RetryState::Idle as u8),
                owner: owner.downgrade(),
                key: key.clone(),
            })
        });
        retry.transition(RetryState::Idle, RetryState::Waiting);
        retry
    }

    fn transition(&self, from: RetryState, to: RetryState) -> bool {
        // Queue releases normally find this idle. Avoid an atomic write on
        // that path and while a single notification is already in flight.
        self.state.load(Ordering::Acquire) == from as u8
            && self
                .state
                .compare_exchange(from as u8, to as u8, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }

    pub(super) fn notify(&self) {
        if !self.transition(RetryState::Waiting, RetryState::Posted) {
            return;
        }
        if let Some(owner) = self.owner.upgrade()
            && let Ok(permit) = owner.try_reserve()
        {
            permit.send(Command::RetryHttpAck(self.key.clone()));
        } else {
            self.transition(RetryState::Posted, RetryState::Waiting);
        }
    }
}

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
        let needs_wake = pending.state == AckState::Standalone && through >= pending.through;
        if self.take_covered_ack(id, through) {
            self.update_owed_ack_deadline(true);
            if needs_wake {
                self.ack_wakes.insert(id, through);
            }
        }
    }

    pub(super) fn note_standalone_ack(&mut self, id: u64, through: u64) {
        if let Some(pending) = self.pending_http_ack(id) {
            pending.queued(through);
        }
        if self.ack_wakes.get(&id).is_some_and(|&due| through >= due) {
            self.ack_wakes.remove(&id);
            if self.ack_wakes.is_empty()
                && let Some(retry) = self.queue_budget.usage.ack_retry.get()
            {
                retry.transition(RetryState::Waiting, RetryState::Idle);
            }
        }
    }

    /// A wake repeats an already carried receipt. Never route its refusal
    /// through queue_ack_after_retry: that would recreate a session deadline.
    /// Visit only indexed streams, once each, stopping at the first refusal.
    pub(super) fn retry_ack_wakes(&mut self, owner: &mpsc::Sender<Command>) {
        if self.ack_wakes.is_empty() || RelayActor::rotation_frozen(self) {
            return;
        }
        let Some(carrier) = self
            .active_carrier
            .as_ref()
            .filter(|c| c.accepts_open_for(self))
        else {
            return;
        };
        let tx = &carrier.tx;
        let budget = &self.queue_budget;
        let room =
            || tx.capacity() != 0 && budget.limit().saturating_sub(budget.used()) >= HEADER_LEN;
        // A sibling FIN can still be refused by the data budget while a
        // header fits the control reserve. Keep listening for its release.
        let controls_pending =
            !self.owed_acks.is_empty() || self.terminal_fin_failure_deadline.is_armed();
        while let Some(wake) = self.ack_wakes.first_entry() {
            let (id, through) = (*wake.key(), *wake.get());
            let Some(stream) = self.streams.get_mut(&id).filter(|stream| {
                !stream.terminal
                    && !matches!(
                        stream
                            .sequence
                            .direction(Direction::RelayToConnector)
                            .send_terminal(),
                        Some(Terminal::Reset(_))
                    )
            }) else {
                wake.remove();
                continue;
            };
            if controls_pending || !room() {
                let retry = AckRetry::arm(budget, owner, &self.key);
                // The socket may have drained between the check and arming.
                if !room() {
                    return;
                }
                if controls_pending {
                    // The priority pass just refused this header. If the
                    // same writer can now take it, recover the missed release
                    // once. Spare control space alone cannot unblock a FIN.
                    if self
                        .owed_acks
                        .first_key_value()
                        .is_some_and(|(_, owed)| tx.same_channel(&owed.tx))
                    {
                        retry.notify();
                    }
                    return;
                }
            }
            if let Some(retry) = budget.usage.ack_retry.get() {
                retry.transition(RetryState::Waiting, RetryState::Idle);
            }
            let ack = Frame::ack(self.key.epoch, self.generation, id, through);
            let Ok(bytes) = ack.encode() else {
                return;
            };
            if queue_flow_control(tx, budget, bytes).is_err() {
                return;
            }
            wake.remove();
            if let Some(http) = stream.http.as_mut() {
                http.pending_ack.queued(through);
            }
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

#[derive(Debug, Default, PartialEq, Eq)]
enum AckState {
    #[default]
    Covered,
    Held,
    Standalone,
}

/// A piggyback frees replay space, but existing exits retry parked writes
/// only on a standalone ACK or WINDOW_UPDATE. Count toward the next ACK
/// even when the receipt was carried or handed to the owed-ACK table.
#[derive(Debug, Default)]
pub(super) struct PendingAck {
    through: u64,
    frames: u8,
    bytes: usize,
    state: AckState,
}

impl PendingAck {
    fn defer(&mut self, sequence: u64, len: usize, window: usize) -> bool {
        self.through = sequence;
        // A larger receive window cannot revoke an already due wake.
        if self.state == AckState::Standalone {
            return false;
        }
        self.frames = self.frames.saturating_add(1);
        self.bytes = self.bytes.saturating_add(len);
        self.state = if self.frames >= FRAMES || self.bytes >= BYTES.min(window / 8) {
            AckState::Standalone
        } else {
            AckState::Held
        };
        self.state == AckState::Held
    }

    pub(super) fn cover(&mut self, through: u64) {
        if through >= self.through && self.state == AckState::Held {
            self.state = AckState::Covered;
        }
    }

    /// Only a successfully queued standalone ACK restarts the cadence.
    fn queued(&mut self, through: u64) {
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
    pub(super) fn http_ack_writer_ready(&mut self, key: &SessionKey) {
        let Some(session) = self.session_for(key) else {
            return;
        };
        let Some(retry) = session.queue_budget.usage.ack_retry.get() else {
            return;
        };
        if !retry.transition(RetryState::Posted, RetryState::Idle) || session.ack_wakes.is_empty() {
            return;
        }
        if !session.owed_acks.is_empty() || session.terminal_fin_failure_deadline.is_armed() {
            self.retry_http_writer_controls(&key.scope());
        }
        self.retry_http_ack_wakes(key);
    }

    fn retry_http_ack_wakes(&mut self, key: &SessionKey) {
        if let Some(session) = self.sessions.get_mut(&key.scope())
            && session.key == *key
        {
            session.retry_ack_wakes(&self.command_tx);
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
                let pending = &stream.http.as_ref()?.pending_ack;
                (pending.state == AckState::Held).then_some(StreamAck::new(id, pending.through))
            })
            .collect::<Vec<_>>();
        if waiting.is_empty() && session.owed_acks.is_empty() && session.ack_wakes.is_empty() {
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
        self.retry_http_ack_wakes(key);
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
        pending.cover(11);
        assert!(!pending.defer(12, 1, 1 << 20));
        pending.queued(12);
        assert!(!pending.defer(13, 1, 0));
    }

    #[test]
    fn coverage_keeps_the_cadence_until_a_standalone_ack_is_queued() {
        let mut pending = PendingAck::default();
        assert!(pending.defer(1, BYTES - 1, 1 << 20));
        pending.cover(0);
        assert_eq!(pending.state, AckState::Held);
        pending.cover(1);
        assert_eq!(pending.state, AckState::Covered);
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
