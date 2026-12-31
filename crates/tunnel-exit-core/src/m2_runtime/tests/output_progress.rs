use super::*;

use futures_util::FutureExt as _;
use tokio::sync::{mpsc, oneshot};

pub(super) fn confirmed_stream(stream_id: u64) -> M2Stream {
    let mut stream = test_stream();
    stream.sequence = StreamState::new(stream_id, 65_536).expect("test sequence");
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    stream
}

fn confirmed_stream_with_credits(
    stream_id: u64,
    send_credit: u64,
    receive_credit: u64,
) -> M2Stream {
    let mut stream = confirmed_stream(stream_id);
    stream.sequence = StreamState::with_credits(stream_id, send_credit, receive_credit)
        .expect("test sequence with explicit credits");
    stream
}

fn queue_output(actor: &mut M2Actor, stream_id: u64, kind: FrameKind, payload: Vec<u8>) {
    actor.pending_output_bytes = actor.pending_output_bytes.saturating_add(payload.len());
    actor.pending_outputs.push_back(PendingOutput {
        stream_id,
        kind,
        payload,
        reset_reason: None,
    });
}

fn queue_real_data_frame(actor: &mut M2Actor, stream_id: u64, payload: Vec<u8>) {
    let mut output = PendingOutput {
        stream_id,
        kind: FrameKind::Data,
        payload,
        reset_reason: None,
    };
    actor
        .emit_output_now(&mut output)
        .expect("real DATA frame is admitted");
}

fn queue_feedback(
    actor: &mut M2Actor,
    key: &CarrierKey,
    stream_id: u64,
    acknowledged: u64,
    released_bytes: usize,
) {
    actor
        .defer_ack(key, stream_id, acknowledged)
        .expect("feedback ACK is retained");
    actor
        .defer_window_update(key, stream_id, released_bytes)
        .expect("feedback window is retained");
}

fn pending_signature(actor: &M2Actor) -> Vec<(u64, FrameKind, Vec<u8>)> {
    actor
        .pending_outputs
        .iter()
        .map(|output| (output.stream_id, output.kind, output.payload.clone()))
        .collect()
}

#[tokio::test]
async fn streaming_echo_window_feedback_stays_coalesced_above_one_record_credit() {
    let (mut actor, key, mut receiver, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let receive_credit = 200_000;
    let body = vec![0x31; 32 * 1024];
    let request = record(&body);
    actor
        .streams
        .insert(1, confirmed_stream_with_credits(1, 200_000, receive_credit));

    actor
        .handle_frame(
            key.clone(),
            Frame::data(1, key.generation, 1, 1, 0, request.clone()),
        )
        .await
        .expect("streaming record is echoed");

    let frames = drain_frames(&mut receiver);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].kind, FrameKind::Data);
    assert_eq!(frames[0].payload, request);
    let pending = actor
        .active
        .pending_controls
        .get(&1)
        .expect("coalesced debt");
    assert_eq!(pending.acknowledged, Some(1));
    assert_eq!(
        pending.window_limit,
        Some(receive_credit + request.len() as u64)
    );
    assert!(!pending.retry_on_capacity);
    assert_eq!(
        actor.streams[&1]
            .sequence
            .direction(Direction::RelayToConnector)
            .receive_credit(),
        receive_credit,
        "credit remains unadvertised while a full record still fits"
    );
}

#[tokio::test]
async fn streaming_echo_flushes_feedback_below_one_maximum_record_credit() {
    let (mut actor, key, mut receiver, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let receive_credit = 100_000;
    let body = vec![0x42; 50_000];
    let request = record(&body);
    actor
        .streams
        .insert(1, confirmed_stream_with_credits(1, 200_000, receive_credit));

    actor
        .handle_frame(
            key.clone(),
            Frame::data(1, key.generation, 1, 1, 0, request.clone()),
        )
        .await
        .expect("streaming record is echoed and its low credit is returned");

    let frames = drain_frames(&mut receiver);
    assert_eq!(
        frames.iter().map(|frame| frame.kind).collect::<Vec<_>>(),
        [FrameKind::Data, FrameKind::Ack, FrameKind::WindowUpdate]
    );
    assert_eq!(frames[0].payload, request);
    assert_eq!(frames[1].ack, 1);
    assert_eq!(frames[2].window, receive_credit + request.len() as u64);
    assert!(actor.active.pending_controls.is_empty());
    assert_eq!(
        actor.streams[&1]
            .sequence
            .direction(Direction::RelayToConnector)
            .receive_credit(),
        receive_credit + request.len() as u64
    );
}

#[tokio::test]
async fn prompt_credit_after_refresh_while_a_maximum_echo_is_buffered() {
    let (mut actor, key, mut receiver, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let initial = 128 * 1024;
    let mut stream = confirmed_stream_with_credits(7, initial, initial);
    stream.auth.transition(AuthEvent::Refresh).unwrap();
    let long =
        DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60)).unwrap();
    stream.auth.deadline = long;
    stream.auth.operation_deadline = long;
    actor.streams.insert(7, stream);
    let request = record(&vec![0x42; M2_MAX_RECORD_BYTES]);
    for (i, part) in request.chunks(MAX_PAYLOAD_LEN).enumerate() {
        actor
            .handle_frame(
                key.clone(),
                Frame::data(1, key.generation, 7, i as u64 + 1, 0, part.to_vec()),
            )
            .await
            .unwrap();
    }
    assert!(drain_frames(&mut receiver).is_empty());
    let receive = Direction::RelayToConnector;
    let incoming = actor.streams[&7].sequence.direction(receive);
    assert_eq!(
        incoming.receive_credit() - incoming.received_bytes(),
        65_532
    );
    actor
        .handle_authorization_confirmed(AuthorizationConfirmed::new(
            "confirmation",
            "challenge-message",
            actor.session.session_id.clone(),
            actor.session.epoch,
            7,
            "challenge",
            "nonce",
            "permission",
            1,
            2_000,
        ))
        .await
        .unwrap();
    // No maintenance tick or unrelated data may be required.
    let frames = drain_frames(&mut receiver);
    let body: Vec<u8> = frames
        .iter()
        .filter(|frame| frame.kind == FrameKind::Data)
        .flat_map(|frame| frame.payload.iter().copied())
        .collect();
    assert_eq!(body.len(), request.len());
    assert_eq!(body, request);
    assert_eq!(frames.last().unwrap().kind, FrameKind::WindowUpdate);
    assert_eq!(
        frames.last().unwrap().window,
        initial + request.len() as u64
    );
    assert!(actor.active.pending_controls.is_empty());
}

#[tokio::test]
async fn streaming_echo_with_a_tiny_window_coalesces_until_half_spent() {
    let (mut actor, key, mut receiver, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor
        .streams
        .insert(1, confirmed_stream_with_credits(1, 1024, 1024));
    let payload = record(&[1; 508]);
    for (seq, part) in [(1, &payload[..511]), (2, &payload[511..])] {
        actor
            .handle_frame(
                key.clone(),
                Frame::data(1, key.generation, 1, seq, 0, part.to_vec()),
            )
            .await
            .unwrap();
        let frames = drain_frames(&mut receiver);
        if seq == 1 {
            assert!(frames.iter().all(|frame| frame.kind == FrameKind::Data));
        } else {
            assert!(
                frames
                    .iter()
                    .any(|frame| frame.kind == FrameKind::WindowUpdate && frame.window == 1536)
            );
        }
    }
}

#[tokio::test]
async fn low_credit_feedback_waits_for_same_stream_output_then_retries_writer_capacity() {
    let capacity = M2_CARRIER_RESERVED_FRAMES + 1;
    let (mut actor, key, mut receiver, _control) = test_actor_with_carrier(capacity);
    let receive_credit = 100_000;
    let body = vec![0x53; 50_000];
    let request = record(&body);
    actor
        .streams
        .insert(1, confirmed_stream_with_credits(1, 200_000, receive_credit));
    let tx = actor.active.tx.clone();
    let held = (0..capacity)
        .map(|_| tx.clone().try_reserve_owned().expect("fill writer"))
        .collect::<Vec<_>>();

    actor
        .handle_frame(
            key.clone(),
            Frame::data(1, key.generation, 1, 1, 0, request.clone()),
        )
        .await
        .expect("input remains retained while writer is full");
    assert_eq!(actor.pending_outputs.len(), 1);
    assert!(actor.active.pending_controls[&1].retry_on_capacity);
    assert!(receiver.try_recv().is_err());

    drop(held);
    assert_eq!(
        actor
            .progress_pending_outputs()
            .await
            .expect("retained echo progresses first"),
        WriterWait::Slots(1)
    );
    let response = drain_frames(&mut receiver);
    assert_eq!(response.len(), 1);
    assert_eq!(response[0].kind, FrameKind::Data);
    assert_eq!(response[0].payload, request);
    assert!(actor.active.pending_controls[&1].retry_on_capacity);

    assert_eq!(
        actor
            .progress_pending_outputs()
            .await
            .expect("urgent feedback retries after output and writer capacity"),
        WriterWait::Idle
    );
    let feedback = drain_frames(&mut receiver);
    assert_eq!(
        feedback.iter().map(|frame| frame.kind).collect::<Vec<_>>(),
        [FrameKind::Ack, FrameKind::WindowUpdate]
    );
    assert_eq!(feedback[1].window, receive_credit + request.len() as u64);
}

#[tokio::test]
async fn low_credit_feedback_retries_when_writer_is_full_without_echo_output() {
    let capacity = M2_CARRIER_QUEUE_FRAMES;
    let (mut actor, key, mut receiver, _control) = test_actor_with_carrier(capacity);
    let receive_credit = 100_000;
    let mut partial_record = (M2_MAX_RECORD_BYTES as u32).to_be_bytes().to_vec();
    partial_record.extend(vec![0x5a; 50_000]);
    actor
        .streams
        .insert(1, confirmed_stream_with_credits(1, 200_000, receive_credit));
    let tx = actor.active.tx.clone();
    let held = (0..capacity)
        .map(|_| tx.clone().try_reserve_owned().expect("fill writer"))
        .collect::<Vec<_>>();

    actor
        .handle_frame(
            key.clone(),
            Frame::data(1, key.generation, 1, 1, 0, partial_record),
        )
        .await
        .expect("partial record is retained and its low credit is queued");
    assert!(actor.pending_outputs.is_empty());
    assert!(actor.active.pending_controls[&1].retry_on_capacity);
    assert!(receiver.try_recv().is_err());

    let wait = actor
        .progress_pending_outputs()
        .await
        .expect("full writer parks only the feedback retry");
    assert_eq!(wait, WriterWait::Slots(1));
    drop(held);
    wait.changed(&actor.active, &actor.data_budget).await;
    assert_eq!(
        actor
            .progress_pending_outputs()
            .await
            .expect("released writer takes the deferred feedback"),
        WriterWait::Idle
    );
    let feedback = drain_frames(&mut receiver);
    assert_eq!(
        feedback.iter().map(|frame| frame.kind).collect::<Vec<_>>(),
        [FrameKind::Ack, FrameKind::WindowUpdate]
    );
    assert_eq!(feedback[1].window, receive_credit + 50_004);
}

#[tokio::test]
async fn low_credit_feedback_is_reissued_on_the_replacement_carrier() {
    let capacity = M2_CARRIER_RESERVED_FRAMES + 1;
    let (mut actor, key, mut old_receiver, _control) = test_actor_with_carrier(capacity);
    let receive_credit = 100_000;
    let body = vec![0x64; 50_000];
    let request = record(&body);
    actor
        .streams
        .insert(1, confirmed_stream_with_credits(1, 200_000, receive_credit));
    let tx = actor.active.tx.clone();
    let held = (0..capacity)
        .map(|_| tx.clone().try_reserve_owned().expect("fill old writer"))
        .collect::<Vec<_>>();

    actor
        .handle_frame(
            key.clone(),
            Frame::data(1, key.generation, 1, 1, 0, request.clone()),
        )
        .await
        .expect("response and feedback wait behind the full old writer");
    assert_eq!(actor.pending_outputs.len(), 1);
    assert!(actor.active.pending_controls[&1].retry_on_capacity);

    let (replacement, _, mut new_receiver, _control) = test_actor_with_carrier(capacity);
    let mut new_active = replacement.active;
    let replacement_key = CarrierKey::new(2, "replacement");
    new_active.key = replacement_key.clone();
    actor.retiring = Some(std::mem::replace(&mut actor.active, new_active));
    actor
        .reissue_active_receive_controls()
        .expect("pending receive controls move to the replacement");

    let old_frames = drain_frames(&mut old_receiver);
    assert!(old_frames.is_empty());
    drop(held);
    // A replacement must reissue cumulative feedback even if application
    // output is still waiting on writer space or receive credit.
    let new_frames = drain_frames(&mut new_receiver);
    assert_eq!(
        new_frames
            .iter()
            .map(|frame| (frame.kind, frame.generation))
            .collect::<Vec<_>>(),
        [(FrameKind::Ack, 2), (FrameKind::WindowUpdate, 2)]
    );
    assert_eq!(new_frames[1].window, receive_credit + request.len() as u64);
    assert_eq!(
        actor.streams[&1]
            .sequence
            .direction(Direction::RelayToConnector)
            .receive_credit(),
        receive_credit + request.len() as u64
    );
    actor
        .progress_pending_outputs()
        .await
        .expect("retained response progresses");
    let response = drain_frames(&mut new_receiver);
    assert_eq!(response.len(), 1);
    assert_eq!(
        (response[0].kind, response[0].generation),
        (FrameKind::Data, 2)
    );
    assert_eq!(response[0].payload, request);
}

pub(super) fn drain_frames(receiver: &mut mpsc::Receiver<CarrierCommand>) -> Vec<Frame> {
    let mut frames = Vec::new();
    while let Ok(command) = receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command {
            frames.push(Frame::decode(&frame.bytes).expect("carrier frame decodes"));
        }
    }
    frames
}

#[tokio::test]
async fn progress_pending_outputs_is_bounded_fifo_across_streams() {
    let (mut actor, _key, mut receiver, _control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, confirmed_stream(1));
    actor.streams.insert(2, confirmed_stream(2));

    let expected = (0..(OUTPUT_PROGRESS_BATCH + 2))
        .map(|index| {
            let stream_id = if index % 2 == 0 { 1 } else { 2 };
            let payload = vec![stream_id as u8, index as u8];
            queue_output(&mut actor, stream_id, FrameKind::Data, payload.clone());
            (stream_id, payload)
        })
        .collect::<Vec<_>>();
    let expected_bytes = expected[OUTPUT_PROGRESS_BATCH..]
        .iter()
        .map(|(_, payload)| payload.len())
        .sum::<usize>();

    assert_eq!(
        actor
            .progress_pending_outputs()
            .await
            .expect("bounded progress succeeds"),
        WriterWait::Slots(M2_CARRIER_RESERVED_FRAMES + 1),
        "the remaining DATA prefix requests a reserved-slot-safe wake"
    );

    let frames = drain_frames(&mut receiver);
    assert_eq!(frames.len(), OUTPUT_PROGRESS_BATCH);
    assert_eq!(
        frames
            .iter()
            .map(|frame| (frame.stream_id, frame.payload.clone()))
            .collect::<Vec<_>>(),
        expected[..OUTPUT_PROGRESS_BATCH]
    );
    assert_eq!(
        frames
            .iter()
            .map(|frame| (frame.stream_id, frame.sequence))
            .collect::<Vec<_>>(),
        (0..OUTPUT_PROGRESS_BATCH as u64)
            .map(|index| (index % 2 + 1, index / 2 + 1))
            .collect::<Vec<_>>()
    );
    assert_eq!(actor.pending_outputs.len(), 2);
    assert_eq!(actor.pending_output_bytes, expected_bytes);
    assert_eq!(
        pending_signature(&actor),
        expected[OUTPUT_PROGRESS_BATCH..]
            .iter()
            .map(|(stream_id, payload)| (*stream_id, FrameKind::Data, payload.clone()))
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn progress_preserves_bulk_reserve_but_uses_one_reserved_slot_for_terminal() {
    let (mut actor, _key, mut receiver, _control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, confirmed_stream(1));
    queue_output(&mut actor, 1, FrameKind::Data, vec![0xaa]);
    let held = (0..(M2_CARRIER_QUEUE_FRAMES - M2_CARRIER_RESERVED_FRAMES))
        .map(|_| {
            actor
                .active
                .tx
                .clone()
                .try_reserve_owned()
                .expect("bulk carrier slots are available")
        })
        .collect::<Vec<_>>();

    assert_eq!(
        actor
            .progress_pending_outputs()
            .await
            .expect("reserved-slot refusal is not fatal"),
        WriterWait::Slots(M2_CARRIER_RESERVED_FRAMES + 1)
    );
    assert!(receiver.try_recv().is_err());
    assert_eq!(
        pending_signature(&actor),
        vec![(1, FrameKind::Data, vec![0xaa])]
    );
    assert_eq!(actor.pending_output_bytes, 1);

    drop(held);
    assert_eq!(
        actor
            .progress_pending_outputs()
            .await
            .expect("DATA progresses after bulk capacity returns"),
        WriterWait::Idle
    );
    let data = drain_frames(&mut receiver);
    assert_eq!(
        data.iter()
            .map(|frame| (frame.kind, frame.sequence, frame.payload.clone()))
            .collect::<Vec<_>>(),
        vec![(FrameKind::Data, 1, vec![0xaa])]
    );

    let (mut terminal_actor, _key, mut terminal_receiver, _control) =
        test_actor_with_carrier(M2_CARRIER_RESERVED_FRAMES);
    terminal_actor.streams.insert(2, confirmed_stream(2));
    queue_output(&mut terminal_actor, 2, FrameKind::Fin, Vec::new());
    let terminal_held = (0..M2_CARRIER_RESERVED_FRAMES)
        .map(|_| {
            terminal_actor
                .active
                .tx
                .clone()
                .try_reserve_owned()
                .expect("terminal carrier slots are available")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        terminal_actor
            .progress_pending_outputs()
            .await
            .expect("terminal refusal is a one-slot wake"),
        WriterWait::Slots(1)
    );
    assert_eq!(
        pending_signature(&terminal_actor),
        vec![(2, FrameKind::Fin, Vec::new())]
    );
    drop(terminal_held);
    assert_eq!(
        terminal_actor
            .progress_pending_outputs()
            .await
            .expect("terminal can use a reserved carrier slot"),
        WriterWait::Idle
    );
    let terminal = drain_frames(&mut terminal_receiver);
    assert_eq!(
        terminal
            .iter()
            .map(|frame| (frame.kind, frame.stream_id, frame.sequence))
            .collect::<Vec<_>>(),
        vec![(FrameKind::Fin, 2, 1)]
    );
}

#[tokio::test]
async fn progress_preserves_pending_bytes_on_refusal_and_charges_exactly_on_progress() {
    let (mut actor, _key, mut receiver, _control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, confirmed_stream(1));
    let payload = vec![0x5a; tunnel_protocol::MAX_PAYLOAD_LEN];
    queue_output(&mut actor, 1, FrameKind::Data, payload.clone());
    let limit = 256 * 1024;
    actor.config.limits.max_queue_bytes = limit;
    // Let a previously queued writer use one byte more than would fit
    // alongside the new replay payload, encoded frame and the projected
    // replay reserve (payload, header and feedback).
    let full_charge = 2 * payload.len() + tunnel_protocol::HEADER_LEN;
    let replay_reserve = payload.len() + tunnel_protocol::HEADER_LEN + M2_FEEDBACK_BYTES;
    let busy = limit - replay_reserve - full_charge + 1;
    actor
        .reserve_carrier_budget(busy, true)
        .expect("prior write fits");
    let before = actor.aggregate_retained_bytes();
    assert_eq!(before, busy + payload.len());
    assert_eq!(actor.data_budget.current(), busy);

    assert_eq!(
        actor
            .progress_pending_outputs()
            .await
            .expect("byte-budget refusal is not fatal"),
        WriterWait::Bytes(busy)
    );
    assert_eq!(actor.pending_output_bytes, payload.len());
    assert_eq!(
        pending_signature(&actor),
        vec![(1, FrameKind::Data, payload.clone())]
    );
    assert_eq!(actor.data_budget.current(), busy);
    assert_eq!(actor.aggregate_retained_bytes(), before);
    assert!(receiver.try_recv().is_err());

    actor.data_budget.release(1);
    assert_eq!(
        actor
            .progress_pending_outputs()
            .await
            .expect("the retained DATA fits exactly after one byte drains"),
        WriterWait::Idle
    );
    assert_eq!(actor.pending_output_bytes, 0);
    assert_eq!(actor.aggregate_retained_bytes(), limit - replay_reserve);
    actor.data_budget.release(busy - 1);
    assert_eq!(
        actor.data_budget.current(),
        tunnel_protocol::MAX_PAYLOAD_LEN + tunnel_protocol::HEADER_LEN
    );
    assert_eq!(
        actor.aggregate_retained_bytes(),
        tunnel_protocol::MAX_PAYLOAD_LEN * 2 + tunnel_protocol::HEADER_LEN
    );
    let frame = drain_frames(&mut receiver)
        .into_iter()
        .next()
        .expect("progressed DATA is on the carrier");
    assert_eq!(frame.kind, FrameKind::Data);
    assert_eq!(frame.sequence, 1);
    assert_eq!(frame.payload, payload);
}

#[tokio::test]
async fn progress_retains_prefix_when_empty_frozen_closed_or_capacity_is_impossible() {
    let (mut empty, _key, _receiver, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    assert_eq!(
        empty
            .progress_pending_outputs()
            .await
            .expect("empty progress is harmless"),
        WriterWait::Idle
    );

    let (mut impossible, _key, _receiver, _control) =
        test_actor_with_carrier(M2_CARRIER_RESERVED_FRAMES);
    impossible.streams.insert(1, confirmed_stream(1));
    queue_output(&mut impossible, 1, FrameKind::Data, vec![1]);
    let impossible_prefix = pending_signature(&impossible);
    assert_eq!(
        impossible
            .progress_pending_outputs()
            .await
            .expect("impossible DATA capacity is harmless"),
        WriterWait::Idle
    );
    assert_eq!(pending_signature(&impossible), impossible_prefix);
    assert_eq!(impossible.pending_output_bytes, 1);

    let (mut frozen, _key, _receiver, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    frozen.streams.insert(1, confirmed_stream(1));
    queue_output(&mut frozen, 1, FrameKind::Data, vec![2]);
    let frozen_prefix = pending_signature(&frozen);
    frozen.admission.apply(AdmissionEvent::Freeze);
    assert_eq!(
        frozen
            .progress_pending_outputs()
            .await
            .expect("frozen progress is harmless"),
        WriterWait::Idle
    );
    assert_eq!(pending_signature(&frozen), frozen_prefix);
    assert_eq!(frozen.pending_output_bytes, 1);

    let (mut closed, _key, mut receiver, _control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    closed.streams.insert(1, confirmed_stream(1));
    queue_output(&mut closed, 1, FrameKind::Data, vec![3]);
    let closed_prefix = pending_signature(&closed);
    receiver.close();
    assert_eq!(
        closed
            .progress_pending_outputs()
            .await
            .expect("closed-writer progress is harmless"),
        WriterWait::Idle
    );
    assert_eq!(pending_signature(&closed), closed_prefix);
    assert_eq!(closed.pending_output_bytes, 1);
}

#[tokio::test]
async fn progress_retries_parked_http_data_and_fin_after_same_stream_prefix() {
    let (mut actor, _key, mut receiver, _control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = http_stream_awaiting_response(1, 1_024);
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    actor.streams.insert(1, stream);
    queue_output(&mut actor, 1, FrameKind::Data, vec![0x01]);

    let (write, mut write_reply) = oneshot::channel();
    actor
        .handle_http_request(HttpActorRequest::Write {
            stream_id: 1,
            data: vec![0x02, 0x03],
            fin: false,
            reply: write,
        })
        .await
        .expect("same-stream pending DATA parks the HTTP write");
    let (finish, mut finish_reply) = oneshot::channel();
    actor
        .handle_http_request(HttpActorRequest::Finish {
            stream_id: 1,
            reply: finish,
        })
        .await
        .expect("FIN parks behind the HTTP write");
    assert!(write_reply.try_recv().is_err());
    assert!(finish_reply.try_recv().is_err());
    assert!(
        actor.streams[&1]
            .http
            .as_ref()
            .expect("HTTP state")
            .ready_for_writer_retry()
    );
    assert_eq!(
        pending_signature(&actor),
        vec![(1, FrameKind::Data, vec![0x01])]
    );

    assert_eq!(
        actor
            .progress_pending_outputs()
            .await
            .expect("prefix progress retries the newly unblocked HTTP writer"),
        WriterWait::Idle
    );
    assert!(matches!(write_reply.try_recv(), Ok(true)));
    assert!(matches!(finish_reply.try_recv(), Ok(true)));
    assert!(actor.pending_outputs.is_empty());
    assert_eq!(actor.pending_output_bytes, 0);
    assert!(
        !actor.streams[&1]
            .http
            .as_ref()
            .expect("HTTP state")
            .ready_for_writer_retry()
    );

    let frames = drain_frames(&mut receiver);
    assert_eq!(
        frames
            .iter()
            .map(|frame| (frame.kind, frame.sequence, frame.payload.clone()))
            .collect::<Vec<_>>(),
        vec![
            (FrameKind::Data, 1, vec![0x01]),
            (FrameKind::Data, 2, vec![0x02, 0x03]),
            (FrameKind::Fin, 3, Vec::new()),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn writer_wait_bytes_is_woken_by_a_real_queued_frame_drop() {
    for early in [true, false] {
        let (mut actor, _, mut rx, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        for id in 1..=2 {
            actor.streams.insert(id, confirmed_stream(id));
        }
        let payload = vec![0x5a; tunnel_protocol::MAX_PAYLOAD_LEN];
        queue_real_data_frame(&mut actor, 1, payload.clone());
        let first = rx.try_recv().expect("in-flight carrier frame");
        let current = actor.data_budget.current();
        // Two payloads and their encoded copies do not fit under the
        // 240 KiB bulk ceiling. Returning the first encoded copy suffices.
        actor.config.limits.max_queue_bytes = 320 * 1024;
        queue_output(&mut actor, 2, FrameKind::Data, payload);
        let wait = actor.progress_pending_outputs().await.unwrap();
        assert_eq!(wait, WriterWait::Bytes(current));
        assert!(rx.try_recv().is_err());
        // An old permit must not trigger progress with unchanged bytes.
        actor.data_budget.carrier_drained.notify_one();
        assert!(
            wait.changed(&actor.active, &actor.data_budget)
                .now_or_never()
                .is_none()
        );

        let start = tokio::time::Instant::now();
        if early {
            drop(first);
            assert!(
                wait.changed(&actor.active, &actor.data_budget)
                    .now_or_never()
                    .is_some()
            );
        } else {
            // The writer is a separate task. Nothing else can repoll the
            // actor before the deadline unless drop actually wakes it.
            let writer = tokio::spawn(async move {
                tokio::task::yield_now().await;
                drop(first);
            });
            tokio::time::timeout(
                M2_DEADLINE_POLL,
                wait.changed(&actor.active, &actor.data_budget),
            )
            .await
            .expect("writer released bytes before the tick");
            writer.await.unwrap();
        }
        assert_eq!(tokio::time::Instant::now(), start);
        assert_eq!(actor.data_budget.current(), 0);
        assert_eq!(
            actor.progress_pending_outputs().await.unwrap(),
            WriterWait::Idle
        );
        assert!(actor.pending_outputs.is_empty());
        assert_eq!(drain_frames(&mut rx)[0].stream_id, 2);
    }
}

#[tokio::test(start_paused = true)]
async fn replay_pressure_alone_does_not_rearm_an_already_ready_writer() {
    let (mut actor, _, mut rx, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    for id in 1..=2 {
        actor.streams.insert(id, confirmed_stream(id));
    }
    let payload = vec![0x5a; tunnel_protocol::MAX_PAYLOAD_LEN];
    queue_real_data_frame(&mut actor, 1, payload.clone());
    drop(rx.try_recv().expect("complete the first frame"));
    assert_eq!(actor.data_budget.current(), 0);
    actor.config.limits.max_queue_bytes = 256 * 1024;
    // The first 64 KiB are still in replay. The second payload, its
    // encoded copy and the header would exceed the 192 KiB bulk limit.
    queue_output(&mut actor, 2, FrameKind::Data, payload);
    assert_eq!(
        actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Idle
    );
    assert_eq!(actor.pending_outputs.len(), 1);
    assert!(rx.try_recv().is_err());
}

fn refuse_feedback(actor: &mut M2Actor, key: &CarrierKey) {
    let tx = actor.active.tx.clone();
    let _full = tx.try_reserve_many(tx.max_capacity()).unwrap();
    actor.streams.insert(1, confirmed_stream(1));
    queue_feedback(actor, key, 1, 7, 64);
    actor.flush_pending_carrier_controls_for_key(key).unwrap();
    assert!(actor.active.pending_controls[&1].retry_on_capacity);
}

#[tokio::test(start_paused = true)]
async fn refused_feedback_uses_each_free_slot_before_unrelated_data() {
    let capacity = M2_CARRIER_RESERVED_FRAMES + 1;
    let (mut actor, key, mut rx, _control) = test_actor_with_carrier(capacity);
    refuse_feedback(&mut actor, &key);
    let credit = |a: &M2Actor| {
        a.streams[&1]
            .sequence
            .direction(Direction::RelayToConnector)
            .receive_credit()
    };
    let initial = credit(&actor);
    let tx = actor.active.tx.clone();
    let held = tx.try_reserve_many(capacity - 1).unwrap();
    let last = tx.try_reserve().unwrap();
    assert!(actor.pending_outputs.is_empty());
    let wait = actor.progress_pending_outputs().await.unwrap();
    assert_eq!(wait, WriterWait::Slots(1));
    assert!(
        wait.changed(&actor.active, &actor.data_budget)
            .now_or_never()
            .is_none()
    );

    actor.streams.insert(2, confirmed_stream(2));
    queue_output(&mut actor, 2, FrameKind::Data, vec![0xa2]);
    drop(last);
    wait.changed(&actor.active, &actor.data_budget).await;
    assert_eq!(
        actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Slots(1)
    );
    assert_eq!(credit(&actor), initial);
    let frames = drain_frames(&mut rx);
    assert_eq!(frames.len(), 1);
    assert_eq!((frames[0].kind, frames[0].ack), (FrameKind::Ack, 7));

    assert_eq!(
        actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Slots(capacity)
    );
    assert_eq!(credit(&actor), initial + 64);
    assert!(actor.active.pending_controls.is_empty());
    let frames = drain_frames(&mut rx);
    assert_eq!(frames.len(), 1);
    assert_eq!(
        (frames[0].kind, frames[0].window),
        (FrameKind::WindowUpdate, initial + 64)
    );

    drop(held);
    assert_eq!(
        actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Idle
    );
    let frames = drain_frames(&mut rx);
    assert_eq!(frames.len(), 1);
    assert_eq!((frames[0].kind, frames[0].stream_id), (FrameKind::Data, 2));
    assert_eq!(credit(&actor), initial + 64);
}

#[tokio::test]
async fn feedback_wait_is_idle_during_freeze_recovery_or_closed_writer() {
    for state in ["frozen", "recovering", "closed"] {
        let (mut actor, key, mut rx, _control) = test_actor_with_carrier(2);
        refuse_feedback(&mut actor, &key);
        match state {
            "frozen" => actor.admission.apply(AdmissionEvent::Freeze),
            "recovering" => installed_recovery_context(&mut actor, &key, 1, "closed"),
            "closed" => rx.close(),
            _ => unreachable!(),
        }
        assert_eq!(
            actor.progress_pending_outputs().await.unwrap(),
            WriterWait::Idle
        );
        assert!(actor.active.pending_controls[&1].retry_on_capacity);
        assert!(rx.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn replacement_window_is_paid_once_in_either_writer_order() {
    for old_first in [false, true] {
        for extra in [0, 31] {
            let (mut actor, old_key, mut old_rx, _control) = test_actor_with_carrier(1);
            actor.streams.insert(1, confirmed_stream(1));
            let credit = |a: &M2Actor| {
                a.streams[&1]
                    .sequence
                    .direction(Direction::RelayToConnector)
                    .receive_credit()
            };
            let initial = credit(&actor);
            let target = initial + 64 + extra as u64;
            let old_slot = actor.active.tx.clone().try_reserve_owned().unwrap();
            actor.defer_window_update(&old_key, 1, 64).unwrap();
            actor
                .flush_pending_carrier_controls_for_key(&old_key)
                .unwrap();
            assert_eq!(credit(&actor), initial);

            let (other, _, mut new_rx, _control) = test_actor_with_carrier(1);
            let mut new = other.active;
            let new_key = CarrierKey::new(2, "replacement");
            new.key = new_key.clone();
            let new_slot = new.tx.clone().try_reserve_owned().unwrap();
            actor.retiring = Some(std::mem::replace(&mut actor.active, new));
            actor.reissue_active_receive_controls().unwrap();
            if extra != 0 {
                actor.defer_window_update(&new_key, 1, extra).unwrap();
            }
            assert_eq!(credit(&actor), initial);

            if old_first {
                drop(old_slot);
                actor
                    .flush_pending_carrier_controls_for_key(&old_key)
                    .unwrap();
                assert_eq!(credit(&actor), initial + 64);
                drop(new_slot);
                actor.progress_pending_outputs().await.unwrap();
            } else {
                drop(new_slot);
                actor.progress_pending_outputs().await.unwrap();
                assert_eq!(
                    credit(&actor),
                    target,
                    "new read extends all unadvertised credit"
                );
                drop(old_slot);
                actor
                    .flush_pending_carrier_controls_for_key(&old_key)
                    .unwrap();
            }
            assert_eq!(
                credit(&actor),
                target,
                "a retiring writer cannot apply credit twice"
            );
            let sent = drain_frames(&mut new_rx);
            assert_eq!(sent.len(), 1);
            assert_eq!(
                (sent[0].kind, sent[0].window),
                (FrameKind::WindowUpdate, target)
            );
            assert!(drain_frames(&mut old_rx).iter().all(|f| f.window <= target));
            actor.reissue_active_receive_controls().unwrap();
            assert_eq!(credit(&actor), target);
        }
    }
}

#[test]
fn cumulative_credit_does_not_wrap_or_count_a_snapshot_twice() {
    let mut pending = PendingCarrierControl::default();
    pending.record_window(500, 0).unwrap();
    assert!(pending.is_empty());
    pending.record_window(500, 17).unwrap();
    let snapshot = pending;
    pending.absorb(snapshot);
    pending.record_window(500, 8).unwrap();
    pending.absorb(snapshot);
    assert_eq!(pending.window_limit, Some(525));
    pending.record_window(550, 10).unwrap();
    assert_eq!(pending.window_limit, Some(560));
    pending.record_window(u64::MAX - 1, 1).unwrap();
    assert!(matches!(
        pending.record_window(550, 1),
        Err(ClientError::Protocol(_))
    ));
    assert_eq!(pending.window_limit, Some(u64::MAX));
}

#[tokio::test]
async fn status_refresh_reuses_buffers_and_reports_the_latest_counters_and_journal() {
    let (mut actor, _key, _writer, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut status = actor.status.subscribe();
    let add = |actor: &mut M2Actor, id| {
        let open = test_open(id);
        let bytes = encode_control(&ControlMessage::Open(open.clone())).unwrap();
        actor
            .open_journal
            .observe(&open.message_id, &bytes, id, &open.operation_id)
            .unwrap();
    };
    for id in 2..=10 {
        add(&mut actor, id);
    }
    actor.publish_status();
    let buffers = |s: &ConnectionStatus| {
        (
            s.phase.as_ptr(),
            s.session_id.as_ref().unwrap().as_ptr(),
            s.active_connection_id.as_ref().unwrap().as_ptr(),
            s.open_journal_stream_ids.as_ptr(),
        )
    };
    let original = buffers(&status.borrow_and_update());
    add(&mut actor, 1);
    actor.streams.insert(1, confirmed_stream(1));
    actor.publish_status();
    assert!(status.has_changed().unwrap());
    let published = status.borrow_and_update();
    assert_eq!(original, buffers(&published));
    assert_eq!(published.streams, 1);
    assert_eq!(published.open_journal_entries, 10);
    assert_eq!(published.open_journal_stream_ids, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(*published, actor.connection_status());
}

/// Revisit a full DATA backlog while waiting for the peer's next credit
/// update. Keep the fixture and all retained bytes alive between barriers.
#[tokio::test]
async fn credit_blocked_output_cost() {
    let (mut actor, _, mut rx, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor
        .streams
        .insert(1, confirmed_stream_with_credits(1, 1, 65_536));
    actor.streams.insert(2, confirmed_stream(2));
    queue_real_data_frame(&mut actor, 1, vec![0]);
    assert_eq!(drain_frames(&mut rx).len(), 1);
    let frames = actor.config.limits.max_queue_frames.min(128) - 1;
    for _ in 0..frames {
        queue_output(&mut actor, 1, FrameKind::Data, vec![7; 1024]);
    }
    let charge = actor.aggregate_retained_bytes();
    assert_eq!(actor.next_pending_output(), None);
    // Normal tests run the same assertions without pausing. The external
    // sampler alone synchronizes each phase with its counter snapshots.
    let profile = std::env::var_os("TUNNEL_PROFILE_BLOCKED_OUTPUT").is_some();
    let rounds = if profile { 100_000 } else { 1 };
    if profile {
        println!("blocked {frames}");
        assert_eq!(std::io::stdin().lines().next().unwrap().unwrap(), "start");
    }
    for _ in 0..rounds {
        assert_eq!(
            std::hint::black_box(&mut actor)
                .progress_pending_outputs()
                .await
                .unwrap(),
            WriterWait::Idle
        );
    }
    assert_eq!(actor.aggregate_retained_bytes(), charge);
    assert_eq!(actor.pending_outputs.len(), frames);
    assert!(rx.is_empty());
    if profile {
        println!("idle verified");
        assert_eq!(std::io::stdin().lines().next().unwrap().unwrap(), "sibling");
    }
    queue_output(&mut actor, 2, FrameKind::Data, vec![8; 1024]);
    for _ in 0..rounds {
        assert_eq!(
            std::hint::black_box(&actor).next_pending_output(),
            Some((frames, 1024))
        );
    }
    assert_eq!(
        actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Idle
    );
    assert_eq!(
        drain_frames(&mut rx),
        [Frame::data(1, 1, 2, 1, 0, vec![8; 1024])]
    );
    assert_eq!(actor.pending_outputs.len(), frames);
    if profile {
        println!("sibling verified");
        assert_eq!(std::io::stdin().lines().next().unwrap().unwrap(), "stop");
    }
}

#[tokio::test]
async fn blocked_run_preserves_order_across_refusal_partial_credit_and_a_new_head() {
    let (mut actor, _, mut rx, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    for id in 1..=3 {
        actor
            .streams
            .insert(id, confirmed_stream_with_credits(id, 1, 65_536));
    }
    queue_real_data_frame(&mut actor, 2, vec![0]);
    drop(rx.try_recv().unwrap());
    for (id, byte) in [(1, 11), (1, 12), (2, 21), (2, 22), (3, 31)] {
        queue_output(&mut actor, id, FrameKind::Data, vec![byte; 2]);
    }
    queue_output(&mut actor, 1, FrameKind::Fin, vec![]);
    queue_output(&mut actor, 2, FrameKind::Fin, vec![]);
    let tx = actor.active.tx.clone();
    let held = tx.try_reserve_many(tx.max_capacity()).unwrap();
    assert_eq!(actor.next_pending_output(), Some((0, 1)));
    assert_eq!(actor.flush_one_pending_output(0, 1).unwrap(), None);
    assert_eq!(actor.pending_outputs.front_data, 2);
    assert_eq!(actor.pending_output_bytes, 10);
    drop(held);
    assert_eq!(actor.flush_one_pending_output(0, 1).unwrap(), Some(1));
    assert_eq!(actor.pending_outputs.front_data, 2);
    assert_eq!(actor.next_pending_output(), Some((4, 1)));
    assert_eq!(actor.flush_one_pending_output(4, 1).unwrap(), Some(3));
    assert_eq!(
        actor.next_pending_output(),
        None,
        "neither FIN may pass DATA"
    );
    assert_eq!(actor.pending_output_bytes, 8);
    actor
        .streams
        .get_mut(&1)
        .unwrap()
        .sequence
        .apply_window_update(Direction::ConnectorToRelay, 4)
        .unwrap();
    for n in [1, 2] {
        assert_eq!(actor.next_pending_output(), Some((0, n)));
        assert_eq!(actor.flush_one_pending_output(0, n).unwrap(), Some(1));
    }
    assert_eq!(actor.pending_outputs.front_data, 2);
    assert_eq!(actor.pending_outputs[0].stream_id, 2);
    assert_eq!(
        actor.next_pending_output(),
        Some((3, 0)),
        "the first FIN is now ready"
    );
    assert_eq!(actor.pending_output_bytes, 5);
    assert_eq!(
        drain_frames(&mut rx),
        [
            Frame::data(1, 1, 1, 1, 0, vec![11]),
            Frame::data(1, 1, 3, 1, 0, vec![31]),
            Frame::data(1, 1, 1, 2, 0, vec![11]),
            Frame::data(1, 1, 1, 3, 0, vec![12; 2]),
        ]
    );
    queue_output(&mut actor, 2, FrameKind::Reset, vec![]);
    assert_eq!(actor.flush_one_pending_output(3, 0).unwrap(), Some(1));
    assert_eq!(
        actor.next_pending_output(),
        Some((4, 0)),
        "RESET can cancel blocked DATA"
    );
}
