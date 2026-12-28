use super::*;

use futures_util::FutureExt as _;
use tokio::sync::{mpsc, oneshot};

pub(super) fn confirmed_stream(stream_id: u64) -> M2Stream {
    let mut stream = test_stream();
    stream.sequence = StreamState::new(stream_id, 65_536).expect("test sequence");
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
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
