//! Admission and atomic publication of a length-prefixed echo record.

use super::*;
use crate::round_trip::RoundTrip;
use tokio::sync::{Semaphore, SemaphorePermit};
use tunnel_protocol::{HEADER_LEN, MAX_PAYLOAD_LEN, SequenceError};

const PREFIX: usize = size_of::<u32>();
const MAX_RECORD: usize = wire::MAX_BODY_BYTES + PREFIX;
const MAX_CHARGE: usize = record_charge(MAX_RECORD);
/// Size the local burst for the exit's 256 KiB bulk writer. After
/// two milliseconds another burst may enter, up to half the data budget in
/// flight. Waiting an entire network round trip here would serialize a
/// distant exit into batches of four. Cap even very large sessions.
const BURST_CHARGE: usize = 4 * MAX_CHARGE;
const BURST_INTERVAL: std::time::Duration = std::time::Duration::from_millis(2);
const MAX_TURNS: usize = 64;
const _: () = assert!(wire::MAX_BODY_BYTES <= MAX_PAYLOAD_LEN && PREFIX <= MAX_PAYLOAD_LEN);

/// One copy in replay plus all of the encoded frames in the writer.
const fn record_charge(record: usize) -> usize {
    2 * record + record.div_ceil(MAX_PAYLOAD_LEN) * HEADER_LEN
}

/// A fair, per-device window on *outstanding* large echo requests. The
/// ingress already holds at most one bounded record per admitted stream.
/// Keep it there, inside its normal cancellation and expiry scope, instead
/// of enqueuing a second copy or blocking the owner actor.
///
/// This is pacing, not a replacement for the session budget. Leave room
/// for responses and unrelated streams. Keep at least one turn even on a
/// small session so the actor can explicitly refuse an impossible write.
#[derive(Debug)]
pub(super) struct EchoWindow {
    in_flight: Semaphore,
    burst: Semaphore,
    round_trip: Arc<RoundTrip>,
}

impl EchoWindow {
    pub(super) fn for_session(budget: &QueueBudget, round_trip: &Arc<RoundTrip>) -> Arc<Self> {
        budget
            .usage
            .echo_window
            .get_or_init(|| {
                let capacity = (budget.data_limit() / 2).clamp(MAX_CHARGE, MAX_TURNS * MAX_CHARGE);
                Arc::new(Self {
                    in_flight: Semaphore::new(capacity),
                    burst: Semaphore::new(BURST_CHARGE),
                    round_trip: Arc::clone(round_trip),
                })
            })
            .clone()
    }

    pub(super) async fn enter(&self, body_len: usize) -> Option<SemaphorePermit<'_>> {
        // Never queue short messages behind a bulk transfer. The actor
        // handles a malformed length without waiting for capacity.
        if body_len <= 4 * 1024 || body_len > wire::MAX_BODY_BYTES {
            return None;
        }
        let charge = record_charge(body_len + PREFIX);
        Some(
            self.in_flight
                .acquire_many(charge as u32)
                .await
                .expect("the echo window is never closed"),
        )
    }

    /// Once even the shortest observed round trip spans two local
    /// intervals, a response cannot free the burst in time. Allow six
    /// maximum records per millisecond by counting two thirds of
    /// each charge against this burst only. The in-flight and replay
    /// budgets still count every byte.
    fn burst_parameters(&self, bytes: u32) -> (u32, std::time::Duration) {
        if self
            .round_trip
            .shortest()
            .is_some_and(|rtt| rtt >= BURST_INTERVAL * 2)
        {
            ((2 * bytes).div_ceil(3), BURST_INTERVAL / 2)
        } else {
            (bytes, BURST_INTERVAL)
        }
    }

    /// The flight permit belongs to this exact request until it completes
    /// or ingress cancels it. Timing out the burst only releases pacing
    /// capacity. Continue polling the same operation without resubmitting it.
    pub(super) async fn pace<T>(&self, body_len: usize, send: impl Future<Output = T>) -> T {
        let Some(flight) = self.enter(body_len).await else {
            return send.await;
        };
        let (weight, interval) = self.burst_parameters(flight.num_permits() as u32);
        let burst = self
            .burst
            .acquire_many(weight)
            .await
            .expect("the burst window is never closed");
        tokio::pin!(send);
        match tokio::time::timeout(interval, &mut send).await {
            Ok(result) => result,
            Err(_) => {
                drop(burst);
                send.await
            }
        }
    }
}

fn refused(code: &'static str) -> EchoOutcome {
    EchoOutcome::Failure {
        code,
        execution: "not_dispatched",
    }
}

/// EC-030. Reserve every slot and byte before committing either DATA frame.
/// After the atomic sequence update only infallible permit sends remain.
pub(super) fn publish(
    stream: &mut M2Stream,
    budget: &QueueBudget,
    writer: &mpsc::Sender<DataOutbound>,
    epoch: u64,
    generation: u64,
    stream_id: u64,
    body: StreamWriteBody,
) -> Result<(), EchoOutcome> {
    let record_len = PREFIX + body.len();
    let slots = record_len.div_ceil(MAX_PAYLOAD_LEN);
    let permits = writer.try_reserve_many(slots).map_err(|error| {
        budget.pressure().record_data_refusal();
        // The actor parks a batch that could fit later. Tokio returns Full
        // for a batch larger than the entire channel even when it is closed.
        match error {
            mpsc::error::TrySendError::Full(()) if !writer.is_closed() => {
                refused("RESOURCE_EXHAUSTED")
            }
            _ => refused(REVERSE_CHANNEL_UNAVAILABLE_REASON),
        }
    })?;
    let charge = record_charge(record_len);
    if !budget.reserve_data(charge) {
        budget.pressure().record_data_refusal();
        return Err(refused("RESOURCE_EXHAUSTED"));
    }
    let record = match body {
        StreamWriteBody::Echo(record) => record.into_framed(),
        StreamWriteBody::Vector(body) => {
            let mut record = Vec::with_capacity(record_len);
            record.extend_from_slice(&(body.len() as u32).to_be_bytes());
            record.extend_from_slice(&body);
            record
        }
    };
    let encoded = encode_and_retain(&mut stream.sequence, epoch, generation, stream_id, record);
    let (first, second) = match encoded {
        Ok(pair) => pair,
        Err(error) => {
            budget.release(charge);
            return Err(error);
        }
    };
    stream.budget_bytes += record_len;
    let pressure = budget.pressure();
    for (permit, bytes) in permits.zip(std::iter::once(first).chain(second)) {
        let len = bytes.len();
        permit.send(DataOutbound::Binary(QueuedBytes::new(
            bytes,
            budget.clone(),
        )));
        pressure.record_data_enqueue(len);
    }
    pressure.latch_data_depth(data_occupancy(writer).in_use);
    Ok(())
}

/// Transfer the record into replay. Only a maximum-sized record needs a
/// second allocation, for at most four trailing bytes.
fn encode_and_retain(
    state: &mut StreamState,
    epoch: u64,
    generation: u64,
    stream_id: u64,
    mut payload: Vec<u8>,
) -> Result<(Vec<u8>, Option<Vec<u8>>), EchoOutcome> {
    let direction = Direction::RelayToConnector;
    let last = state.direction(direction).last_emitted();
    let ack = state
        .direction(Direction::ConnectorToRelay)
        .recv_contiguous();
    let tail = (payload.len() > MAX_PAYLOAD_LEN).then(|| payload.split_off(MAX_PAYLOAD_LEN));
    let make = |offset: u64, bytes: Vec<u8>| -> Result<Frame, EchoOutcome> {
        let sequence = last
            .checked_add(offset)
            .ok_or_else(|| refused("STREAM_LIMIT"))?;
        Ok(Frame::data(
            epoch, generation, stream_id, sequence, ack, bytes,
        ))
    };
    let first = make(1, payload)?;
    let second = tail.map(|bytes| make(2, bytes)).transpose()?;
    let encode = |frame: &Frame| frame.encode().map_err(|_| refused("FRAME_LIMIT"));
    let encoded = (encode(&first)?, second.as_ref().map(encode).transpose()?);
    // Only capacity exhaustion can justify a retryable WebSocket close.
    // A counter or sequence mismatch must keep its non-overload outcome.
    state
        .send_data_batch(direction, first, second)
        .map_err(|error| match error {
            SequenceError::ReplayBufferFull { .. } => refused("RESOURCE_EXHAUSTED"),
            SequenceError::CounterExhausted { .. } => refused("STREAM_LIMIT"),
            _ => refused("FRAME_LIMIT"),
        })?;
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(budget: &QueueBudget) -> Arc<EchoWindow> {
        EchoWindow::for_session(budget, &Arc::new(RoundTrip::new()))
    }

    #[test]
    fn only_measured_delay_changes_pacing_and_never_the_flight_budget() {
        let trip = Arc::new(RoundTrip::new());
        let budget = QueueBudget::new(4 * 1024 * 1024);
        let gate = EchoWindow::for_session(&budget, &trip);
        let flight = gate.in_flight.available_permits();
        let limit = MAX_CHARGE as u32;
        let local = (limit, BURST_INTERVAL);
        let remote = ((2 * limit).div_ceil(3), BURST_INTERVAL / 2);
        assert_eq!(gate.burst_parameters(limit), local);
        trip.observe(BURST_INTERVAL * 2);
        assert_eq!(gate.burst_parameters(limit), remote);
        trip.observe(BURST_INTERVAL * 4);
        assert_eq!(gate.burst_parameters(limit), remote);
        trip.observe(BURST_INTERVAL);
        assert_eq!(gate.burst_parameters(limit), local);
        assert_eq!(gate.in_flight.available_permits(), flight);
    }

    #[test]
    fn queued_echo_borrows_both_ids_and_a_racing_close_preserves_them() {
        let registration = Arc::new(ConsumerStreamRegistration {
            echo_window: Some(window(&QueueBudget::new(4 * 1024 * 1024))),
            key: SessionKey::new(SessionIdentity {
                tenant_id: Uuid::from_u128(1),
                device_id: Uuid::from_u128(2),
                session_id: "session".to_owned(),
                epoch: 3,
            }),
            stream_id: 7,
            operation_id: "operation".to_owned(),
            closed: CancellationToken::new(),
            open_refusal: Arc::default(),
            place: None,
        });
        let session = registration.key.session_id.as_ptr();
        let operation = registration.operation_id.as_ptr();
        let target = StreamWriteTarget::Echo(Arc::clone(&registration));
        let (key, id, op) = target.parts();
        assert_eq!(key.session_id.as_ptr(), session);
        assert_eq!(op.as_ptr(), operation);
        let close = registration.into_identity();
        assert_eq!((&close.0, close.1, close.2.as_str()), (key, id, op));
        let (key, _, op) = target.into_parts();
        assert_eq!(key.session_id.as_ptr(), session);
        assert_eq!(op.as_ptr(), operation);
    }

    #[tokio::test]
    async fn bulk_turns_are_fair_cancellable_and_device_scoped() {
        let budget = QueueBudget::new(4 * 1024 * 1024);
        let gate = window(&budget);
        let same = window(&budget.clone());
        let other = window(&QueueBudget::new(budget.limit()));
        let capacity = gate.in_flight.available_permits();
        let mut turns = Vec::new();
        for _ in 0..capacity / MAX_CHARGE {
            turns.push(gate.enter(wire::MAX_BODY_BYTES).await.unwrap());
        }
        assert_eq!(gate.in_flight.available_permits(), capacity % MAX_CHARGE);
        let mut cancel = Box::pin(same.enter(wire::MAX_BODY_BYTES));
        assert!(futures_util::poll!(&mut cancel).is_pending());
        // A short record fits the unused fraction of the window, but it
        // cannot jump ahead of a waiting maximum record.
        assert!(capacity % MAX_CHARGE >= record_charge(8192 + PREFIX));
        let mut small = Box::pin(gate.enter(8192));
        assert!(futures_util::poll!(&mut small).is_pending());
        let mut next = Box::pin(gate.enter(wire::MAX_BODY_BYTES));
        assert!(futures_util::poll!(&mut next).is_pending());
        assert!(same.enter(1024).await.is_none());
        assert!(other.enter(wire::MAX_BODY_BYTES).await.is_some());
        drop(turns.pop());
        // The full turn and the residual bytes can now be used together.
        let spare = futures_util::poll!(&mut small);
        assert!(spare.is_ready());
        // The first waiter holds the newly available turn until cancelled.
        assert!(futures_util::poll!(&mut next).is_pending());
        drop(cancel);
        drop(next.await.unwrap());
        drop(spare);
        drop(turns);
        assert_eq!(gate.in_flight.available_permits(), capacity);
        assert_eq!(budget.current(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn burst_timeout_neither_releases_flight_budget_nor_repeats_the_operation() {
        for (rtt, count) in [(None, 4), (Some(BURST_INTERVAL * 2), 6)] {
            exercise_burst(rtt, count).await;
        }
    }

    async fn exercise_burst(rtt: Option<std::time::Duration>, count: usize) {
        let gate = window(&QueueBudget::new(4 * 1024 * 1024));
        if let Some(rtt) = rtt {
            gate.round_trip.observe(rtt);
        }
        let capacity = gate.in_flight.available_permits();
        let (tx, mut rx) = mpsc::channel(count + 1);
        let mut tasks = Vec::new();
        for id in 0..=count {
            let gate = gate.clone();
            let tx = tx.clone();
            tasks.push(tokio::spawn(async move {
                gate.pace(wire::MAX_BODY_BYTES, async {
                    tx.try_send(id).unwrap();
                    std::future::pending::<()>().await
                })
                .await
            }));
        }
        tokio::task::yield_now().await;
        assert_eq!(rx.len(), count);
        assert_eq!(gate.burst.available_permits(), 0);
        tokio::time::advance(BURST_INTERVAL * 2).await;
        tokio::task::yield_now().await;
        assert_eq!(rx.len(), tasks.len());
        assert_eq!(
            gate.in_flight.available_permits(),
            capacity - tasks.len() * MAX_CHARGE
        );
        tokio::time::advance(BURST_INTERVAL * 2).await;
        tokio::task::yield_now().await;
        assert_eq!(gate.burst.available_permits(), BURST_CHARGE);
        let mut seen = std::collections::BTreeSet::new();
        for task in tasks {
            assert!(seen.insert(rx.try_recv().unwrap()));
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
        assert!(rx.is_empty());
        assert_eq!(gate.in_flight.available_permits(), capacity);
    }

    #[test]
    fn scaled_sessions_leave_half_the_data_lane_for_other_work() {
        for bytes in [512 * 1024, 1024 * 1024, 4 * 1024 * 1024, 32 * 1024 * 1024] {
            let budget = QueueBudget::new(bytes);
            let capacity = window(&budget).in_flight.available_permits();
            assert!(capacity <= budget.data_limit() / 2);
            assert!((MAX_CHARGE..=MAX_TURNS * MAX_CHARGE).contains(&capacity));
        }
    }

    #[tokio::test]
    async fn minimum_session_never_waits_for_more_than_its_entire_window() {
        let gate = window(&QueueBudget::new(256 * 1024));
        let mut first = Box::pin(gate.enter(wire::MAX_BODY_BYTES));
        assert!(futures_util::poll!(&mut first).is_ready());
    }
}
