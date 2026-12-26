//! A large transfer leaves the way to the writer free for others (M6-C931).
use super::{output_progress::confirmed_stream, *};
use tunnel_protocol::MAX_PAYLOAD_LEN;

fn data(stream_id: u64, payload: Vec<u8>) -> PendingOutput {
    PendingOutput {
        stream_id,
        kind: FrameKind::Data,
        payload,
        reset_reason: None,
    }
}

/// Take one queued frame as the writer does, which frees its bytes.
fn write_one(queue: &mut mpsc::Receiver<CarrierCommand>) -> Option<Frame> {
    match queue.try_recv() {
        Ok(CarrierCommand::Frame(frame)) => {
            Some(Frame::decode(&frame.bytes).expect("a whole frame"))
        }
        _ => None,
    }
}

#[tokio::test]
async fn a_small_frame_has_little_of_a_transfer_ahead_of_it() {
    // What one stream may keep for a replay in this fixture holds 16.
    const PIECES: u8 = 14;
    let (mut actor, _key, mut queue, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.config.limits.max_queue_bytes = 64 * 1024 * 1024;
    let mut transfer = confirmed_stream(1);
    transfer.sequence = StreamState::new(1, 4 * 1024 * 1024).expect("test sequence");
    actor.streams.insert(1, transfer);
    actor.streams.insert(2, confirmed_stream(2));
    for piece in 0..PIECES {
        actor
            .emit_or_defer(data(1, vec![piece; MAX_PAYLOAD_LEN]))
            .await
            .expect("the transfer waits and is not refused");
    }
    let queued = actor.data_budget.current();
    assert!(
        queued < M2_BULK_QUEUE_BYTES + 2 * MAX_PAYLOAD_LEN,
        "{queued} bytes are ahead of the next small frame"
    );
    actor
        .emit_or_defer(data(2, vec![9; 100]))
        .await
        .expect("a small frame is queued");
    assert!(
        !has_pending_output_for_stream(&actor.pending_outputs, 2),
        "a small frame does not wait behind the transfer"
    );

    // The rest of the transfer follows as the writer goes on, whole and in
    // order, and its own last small piece does not overtake it.
    actor
        .emit_or_defer(data(1, vec![PIECES; 100]))
        .await
        .expect("the last piece waits its turn");
    let mut transfer = Vec::new();
    let mut before_the_small_one = None;
    for _ in 0..=PIECES + 1 {
        let frame = write_one(&mut queue).expect("the writer always has a frame");
        if frame.stream_id == 2 {
            before_the_small_one = Some(transfer.len());
        } else {
            transfer.push((frame.sequence, frame.payload[0]));
        }
        actor
            .progress_pending_outputs()
            .await
            .expect("the transfer goes on");
    }
    assert!(before_the_small_one.expect("the small frame is sent") <= 5);
    let whole: Vec<_> = (0..=PIECES)
        .map(|piece| (u64::from(piece) + 1, piece))
        .collect();
    assert_eq!(transfer, whole);
    assert!(actor.pending_outputs.is_empty());
    assert_eq!(actor.data_budget.current(), 0);
}
